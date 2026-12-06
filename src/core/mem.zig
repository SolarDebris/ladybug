//! Guest physical memory: host anonymous mappings that get handed to KVM as
//! memory slots.
//!
//! Everything here is shared with the kernel and with the running guest, so a
//! read is always a snapshot of something that may be changing underneath you.
//! That is inherent to a VMM rather than a flaw, but it is why the accessors
//! take a `*const GuestMemory` and still write: const here means "the set of
//! regions is not changing", not "the bytes are not changing".

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;

const page_align = std.heap.page_size_min;

/// Start of the classic PCI/MMIO hole below 4 GiB. RAM is split around it so
/// guest physical addresses keep their usual meaning; anything the guest
/// touches inside the hole comes back as an MMIO exit instead.
pub const MMIO_GAP_START: u64 = 0xd000_0000;
pub const MMIO_GAP_END: u64 = 0x1_0000_0000;

pub const Error = error{
    /// No RAM is mapped at this guest physical address.
    Unmapped,
    /// The access starts in a region but runs off its end.
    OutOfBounds,
};

/// One contiguous span of guest RAM backed by a host mapping.
pub const Region = struct {
    slot: u32,
    guest_phys_addr: u64,
    host: []align(page_align) u8,

    pub fn end(self: Region) u64 {
        return self.guest_phys_addr + self.host.len;
    }

    pub fn contains(self: Region, gpa: u64) bool {
        return gpa >= self.guest_phys_addr and gpa < self.end();
    }

    /// Host address to give KVM in `kvm_userspace_memory_region`.
    pub fn hostAddr(self: Region) u64 {
        return @intFromPtr(self.host.ptr);
    }
};

pub const GuestMemory = struct {
    regions: []Region,
    gpa: Allocator,

    /// Allocate `total_bytes` of guest RAM, split around the MMIO hole if it
    /// does not fit below it.
    pub fn init(gpa: Allocator, total_bytes: usize) !GuestMemory {
        const wanted: u64 = total_bytes;
        const split = wanted > MMIO_GAP_START;
        const count: usize = if (split) 2 else 1;

        const regions = try gpa.alloc(Region, count);
        errdefer gpa.free(regions);

        var mapped: usize = 0;
        errdefer for (regions[0..mapped]) |r| posix.munmap(r.host);

        const low_len: usize = if (split) @intCast(MMIO_GAP_START) else total_bytes;
        regions[0] = .{ .slot = 0, .guest_phys_addr = 0, .host = try mapAnonymous(low_len) };
        mapped = 1;

        if (split) {
            const high_len: usize = @intCast(wanted - MMIO_GAP_START);
            regions[1] = .{
                .slot = 1,
                .guest_phys_addr = MMIO_GAP_END,
                .host = try mapAnonymous(high_len),
            };
            mapped = 2;
        }

        return .{ .regions = regions, .gpa = gpa };
    }

    pub fn deinit(self: *GuestMemory) void {
        for (self.regions) |r| posix.munmap(r.host);
        self.gpa.free(self.regions);
        self.* = undefined;
    }

    /// Total bytes of RAM across all regions.
    pub fn size(self: *const GuestMemory) usize {
        var total: usize = 0;
        for (self.regions) |r| total += r.host.len;
        return total;
    }

    fn regionFor(self: *const GuestMemory, addr: u64) ?Region {
        for (self.regions) |r| {
            if (r.contains(addr)) return r;
        }
        return null;
    }

    /// Is `[addr, addr+len)` entirely inside one region?
    pub fn isBacked(self: *const GuestMemory, addr: u64, len: usize) bool {
        const r = self.regionFor(addr) orelse return false;
        return addr +| @as(u64, len) <= r.end();
    }

    /// Borrow `[addr, addr+len)`. Fails rather than silently straddling the
    /// MMIO hole, which would hand back bytes the guest cannot see there.
    pub fn slice(self: *const GuestMemory, addr: u64, len: usize) Error![]u8 {
        const r = self.regionFor(addr) orelse return Error.Unmapped;
        const off: usize = @intCast(addr - r.guest_phys_addr);
        if (len > r.host.len - off) return Error.OutOfBounds;
        return r.host[off .. off + len];
    }

    pub fn read(self: *const GuestMemory, addr: u64, buf: []u8) Error!void {
        @memcpy(buf, try self.slice(addr, buf.len));
    }

    pub fn write(self: *const GuestMemory, addr: u64, data: []const u8) Error!void {
        @memcpy(try self.slice(addr, data.len), data);
    }

    /// Read a little-endian integer. This memory backs only KVM's x86 guests;
    /// the emulator's address space (`emu/space.zig`) is the one that takes a
    /// byte order.
    pub fn readInt(self: *const GuestMemory, comptime T: type, addr: u64) Error!T {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        const bytes = try self.slice(addr, n);
        return std.mem.readInt(T, bytes[0..n], .little);
    }

    pub fn writeInt(self: *const GuestMemory, comptime T: type, addr: u64, value: T) Error!void {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        const bytes = try self.slice(addr, n);
        std.mem.writeInt(T, bytes[0..n], value, .little);
    }

    /// Read up to `len` bytes, stopping at the end of the containing region.
    /// For dumping around an address without knowing the layout first.
    pub fn readClamped(self: *const GuestMemory, addr: u64, len: usize) Error![]u8 {
        const r = self.regionFor(addr) orelse return Error.Unmapped;
        const off: usize = @intCast(addr - r.guest_phys_addr);
        const n = @min(len, r.host.len - off);
        return r.host[off .. off + n];
    }

    /// Fill `[addr, addr+len)` with zeroes.
    pub fn zero(self: *const GuestMemory, addr: u64, len: usize) Error!void {
        @memset(try self.slice(addr, len), 0);
    }
};

fn mapAnonymous(len: usize) ![]align(page_align) u8 {
    return posix.mmap(
        null,
        len,
        .{ .READ = true, .WRITE = true },
        // NORESERVE: a 4 GiB guest should not need 4 GiB of commit up front,
        // since most of it is never touched.
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true },
        -1,
        0,
    );
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "small memory is one region at zero" {
    var m = try GuestMemory.init(testing.allocator, 2 << 20);
    defer m.deinit();
    try testing.expectEqual(1, m.regions.len);
    try testing.expectEqual(0, m.regions[0].guest_phys_addr);
    try testing.expectEqual(2 << 20, m.size());
}

test "reads and writes round-trip" {
    var m = try GuestMemory.init(testing.allocator, 1 << 20);
    defer m.deinit();

    try m.write(0x1000, "ladybug");
    var buf: [7]u8 = undefined;
    try m.read(0x1000, &buf);
    try testing.expectEqualStrings("ladybug", &buf);

    try m.writeInt(u64, 0x2000, 0xdead_beef_cafe_babe);
    try testing.expectEqual(0xdead_beef_cafe_babe, try m.readInt(u64, 0x2000));
    // Little-endian, so the low bytes come first.
    try testing.expectEqual(0xcafe_babe, try m.readInt(u32, 0x2000));
    try testing.expectEqual(0xbabe, try m.readInt(u16, 0x2000));
    try testing.expectEqual(0xbe, try m.readInt(u8, 0x2000));
}

test "fresh memory reads as zero" {
    var m = try GuestMemory.init(testing.allocator, 1 << 20);
    defer m.deinit();
    for (try m.slice(0, 4096)) |b| try testing.expectEqual(0, b);
}

test "out of bounds access is an error, not a crash" {
    var m = try GuestMemory.init(testing.allocator, 1 << 20);
    defer m.deinit();

    try testing.expectError(Error.Unmapped, m.slice(1 << 20, 1));
    try testing.expectError(Error.OutOfBounds, m.slice((1 << 20) - 4, 8));
    try testing.expectError(Error.Unmapped, m.write(1 << 21, "x"));

    try testing.expect(!m.isBacked((1 << 20) - 4, 8));
    try testing.expect(m.isBacked((1 << 20) - 8, 8));
    // A length that would overflow the address must not wrap into "backed".
    try testing.expect(!m.isBacked(0x1000, std.math.maxInt(usize)));
}

test "readClamped stops at the region edge" {
    var m = try GuestMemory.init(testing.allocator, 1 << 20);
    defer m.deinit();
    const got = try m.readClamped((1 << 20) - 16, 64);
    try testing.expectEqual(16, got.len);
}

test "large memory splits around the MMIO hole" {
    // 4 GiB: everything below the hole, then the remainder above 4 GiB.
    var m = GuestMemory.init(testing.allocator, 4 << 30) catch |e| switch (e) {
        // A machine too small to reserve this much is not a test failure.
        error.OutOfMemory, error.MemoryMappingNotSupported => return error.SkipZigTest,
        else => return e,
    };
    defer m.deinit();

    try testing.expectEqual(2, m.regions.len);
    try testing.expectEqual(0, m.regions[0].guest_phys_addr);
    try testing.expectEqual(MMIO_GAP_START, m.regions[0].end());
    try testing.expectEqual(MMIO_GAP_END, m.regions[1].guest_phys_addr);
    try testing.expectEqual(4 << 30, m.size());

    // The hole itself is not RAM; the space above it is.
    try testing.expect(!m.isBacked(MMIO_GAP_START, 1));
    try testing.expect(m.isBacked(MMIO_GAP_END, 1));
}

test "each region gets its own KVM slot number" {
    var m = GuestMemory.init(testing.allocator, 4 << 30) catch return error.SkipZigTest;
    defer m.deinit();
    try testing.expectEqual(0, m.regions[0].slot);
    try testing.expectEqual(1, m.regions[1].slot);
    try testing.expect(m.regions[0].hostAddr() != 0);
}

test "a huge length is out of bounds, not an overflow" {
    var m = try GuestMemory.init(testing.allocator, 1 << 20);
    defer m.deinit();
    try testing.expectError(Error.OutOfBounds, m.slice(0x1000, std.math.maxInt(usize)));
}
