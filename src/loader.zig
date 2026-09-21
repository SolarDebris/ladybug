//! Getting code into the guest.
//!
//! "Flat" means the file *is* the memory image: a boot sector, a shellcode
//! blob, a dumped ROM. There is no header, no relocation and no entry point
//! beyond the address you load it at.
//!
//! ELF support lands in M2; `Format` and `Segment` are shaped for it already so
//! that adding it does not disturb callers.

const std = @import("std");
const Allocator = std.mem.Allocator;
const GuestMemory = @import("mem.zig").GuestMemory;

pub const Error = error{
    /// The image will not fit in the RAM the guest has.
    DoesNotFit,
};

pub const Format = enum {
    flat,
    elf32,
    elf64,

    pub fn name(self: Format) []const u8 {
        return switch (self) {
            .flat => "flat",
            .elf32 => "ELF32",
            .elf64 => "ELF64",
        };
    }
};

/// One chunk of a loaded image.
pub const Segment = struct {
    addr: u64,
    /// Bytes to copy in. Borrowed from the `Image`'s buffer.
    data: []const u8,
    /// Bytes to zero past the end of `data`, i.e. `.bss`.
    zero_len: u64 = 0,
    readable: bool = true,
    writable: bool = true,
    executable: bool = true,

    pub fn end(self: Segment) u64 {
        return self.addr + self.data.len + self.zero_len;
    }

    /// `rwx` shorthand, written into `buf`.
    pub fn perms(self: Segment, buf: *[3]u8) []const u8 {
        buf[0] = if (self.readable) 'r' else '-';
        buf[1] = if (self.writable) 'w' else '-';
        buf[2] = if (self.executable) 'x' else '-';
        return buf;
    }
};

/// A program ready to be written into guest memory.
///
/// Owns the file bytes its segments point into, so segments stay valid for the
/// life of the image and no copy is made per segment.
pub const Image = struct {
    entry: u64,
    segments: []Segment,
    format: Format,
    bytes: []u8,
    gpa: Allocator,

    pub fn deinit(self: *Image) void {
        self.gpa.free(self.segments);
        self.gpa.free(self.bytes);
        self.* = undefined;
    }

    /// Copy every segment into guest RAM, zeroing any `.bss` tail.
    pub fn loadInto(self: Image, mem: *const GuestMemory) !void {
        for (self.segments) |seg| {
            const span = seg.data.len + seg.zero_len;
            if (!mem.isBacked(seg.addr, @intCast(span))) return Error.DoesNotFit;
            try mem.write(seg.addr, seg.data);
            if (seg.zero_len > 0) {
                try mem.zero(seg.addr + seg.data.len, @intCast(seg.zero_len));
            }
        }
    }

    /// Highest address the image touches.
    pub fn end(self: Image) u64 {
        var highest: u64 = self.entry;
        for (self.segments) |s| highest = @max(highest, s.end());
        return highest;
    }

    /// Lowest address the image touches.
    pub fn lowest(self: Image) u64 {
        if (self.segments.len == 0) return self.entry;
        var low: u64 = std.math.maxInt(u64);
        for (self.segments) |s| low = @min(low, s.addr);
        return low;
    }
};

/// Largest image ladybug will read off disk. Well past any plausible blob, and
/// small enough that a wrong path cannot exhaust memory.
pub const MAX_IMAGE_BYTES: usize = 1 << 30;

/// Read a file and interpret it. Today everything is a flat image loaded at
/// `flat_addr`; M2 adds ELF detection here.
pub fn loadFile(gpa: Allocator, io: std.Io, path: []const u8, flat_addr: u64) !Image {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_IMAGE_BYTES));
    errdefer gpa.free(bytes);
    return parseOwned(gpa, bytes, flat_addr);
}

/// Take ownership of `bytes` and interpret them as an image.
pub fn parseOwned(gpa: Allocator, bytes: []u8, flat_addr: u64) !Image {
    const segments = try gpa.alloc(Segment, 1);
    errdefer gpa.free(segments);
    segments[0] = .{ .addr = flat_addr, .data = bytes };
    return .{
        .entry = flat_addr,
        .segments = segments,
        .format = .flat,
        .bytes = bytes,
        .gpa = gpa,
    };
}

/// Build a flat image from bytes ladybug does not own, copying them.
pub fn flatImage(gpa: Allocator, bytes: []const u8, addr: u64) !Image {
    const owned = try gpa.dupe(u8, bytes);
    errdefer gpa.free(owned);
    return parseOwned(gpa, owned, addr);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a flat image loads where it was told to" {
    var img = try flatImage(testing.allocator, &.{ 0x90, 0xf4 }, 0x7c00);
    defer img.deinit();

    try testing.expectEqual(Format.flat, img.format);
    try testing.expectEqual(0x7c00, img.entry);
    try testing.expectEqual(1, img.segments.len);
    try testing.expectEqual(0x7c00, img.segments[0].addr);
    try testing.expectEqualSlices(u8, &.{ 0x90, 0xf4 }, img.segments[0].data);
    try testing.expectEqual(0x7c02, img.end());
    try testing.expectEqual(0x7c00, img.lowest());
}

test "loading copies the image into guest RAM" {
    var mem = try GuestMemory.init(testing.allocator, 1 << 20);
    defer mem.deinit();

    var img = try flatImage(testing.allocator, "ladybug", 0x1000);
    defer img.deinit();
    try img.loadInto(&mem);

    try testing.expectEqualSlices(u8, "ladybug", try mem.slice(0x1000, 7));
    // Nothing outside the image is disturbed.
    try testing.expectEqual(0, try mem.readInt(u8, 0x1007));
}

test "an image too large for guest RAM is refused" {
    var mem = try GuestMemory.init(testing.allocator, 64 * 1024);
    defer mem.deinit();

    var img = try flatImage(testing.allocator, &.{ 0x90, 0x90 }, 0xf_0000);
    defer img.deinit();
    try testing.expectError(Error.DoesNotFit, img.loadInto(&mem));
}

test "a bss tail is zeroed in guest memory" {
    var mem = try GuestMemory.init(testing.allocator, 1 << 20);
    defer mem.deinit();
    // Dirty the region first, so the zeroing is observable.
    try mem.write(0x2000, &[_]u8{0xff} ** 64);

    var img = try flatImage(testing.allocator, &[_]u8{0xaa} ** 4, 0x2000);
    defer img.deinit();
    img.segments[0].zero_len = 60;
    try img.loadInto(&mem);

    try testing.expectEqualSlices(u8, &[_]u8{0xaa} ** 4, try mem.slice(0x2000, 4));
    for (try mem.slice(0x2004, 60)) |b| try testing.expectEqual(0, b);
}

test "segment permissions render as rwx" {
    var buf: [3]u8 = undefined;
    const s = Segment{ .addr = 0, .data = "", .writable = false };
    try testing.expectEqualStrings("r-x", s.perms(&buf));
}

test "format names" {
    try testing.expectEqualStrings("flat", Format.flat.name());
    try testing.expectEqualStrings("ELF64", Format.elf64.name());
}
