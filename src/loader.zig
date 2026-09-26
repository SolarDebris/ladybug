//! Getting code into the guest.
//!
//! "Flat" means the file *is* the memory image: a boot sector, a shellcode
//! blob, a dumped ROM. There is no header, no relocation and no entry point
//! beyond the address you load it at.
//!
//! ELF images are placed at their *physical* addresses, which is what a
//! freestanding kernel built with a linker script expects. A reverse
//! engineering tool gets fed malformed files as a matter of course, so every
//! field read here is bounds-checked and every inconsistency is a typed error
//! rather than a panic. The error names the kind of problem (truncated,
//! inconsistent, out of range); it does not yet say which header or segment.

const std = @import("std");
const elf = std.elf;
const Allocator = std.mem.Allocator;
const GuestMemory = @import("mem.zig").GuestMemory;

pub const Error = error{
    /// The image will not fit in the RAM the guest has.
    DoesNotFit,
    /// A header or segment runs past the end of the file.
    TruncatedElf,
    /// Big-endian, or an ELF class that is not 32- or 64-bit.
    UnsupportedElf,
    /// Not an x86 image.
    NotX86,
    /// An ELF for a different architecture from the one asked for.
    WrongMachine,
    /// A segment claims more bytes in the file than it has in memory.
    InconsistentSegment,
    /// A segment whose address plus size runs off the top of the address
    /// space (or, for ELF32, past 4 GiB). Hostile or corrupt; refused here
    /// so nothing downstream has to do overflow-checked arithmetic on it.
    SegmentOutOfRange,
    /// Nothing to load.
    NoLoadableSegments,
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

    /// One past the last byte. `parseElfFor` guarantees this does not
    /// overflow; a hand-built segment that would saturates instead.
    pub fn end(self: Segment) u64 {
        return self.addr +| self.data.len +| self.zero_len;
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
            const span = std.math.add(u64, seg.data.len, seg.zero_len) catch return Error.DoesNotFit;
            const len = std.math.cast(usize, span) orelse return Error.DoesNotFit;
            if (!mem.isBacked(seg.addr, len)) return Error.DoesNotFit;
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

/// Read a file and interpret it: ELF if it looks like ELF, otherwise a flat
/// image loaded at `flat_addr`.
pub fn loadFile(gpa: Allocator, io: std.Io, path: []const u8, flat_addr: u64) !Image {
    return loadFileFor(gpa, io, path, flat_addr, .x86);
}

/// The architectures an ELF image may be for. The KVM half runs x86; the
/// emulator starts with 32-bit ARM.
pub const ElfArch = enum { x86, arm };

/// As `loadFile`, for an image of the given architecture.
pub fn loadFileFor(gpa: Allocator, io: std.Io, path: []const u8, flat_addr: u64, arch: ElfArch) !Image {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_IMAGE_BYTES));
    errdefer gpa.free(bytes);
    return parseOwnedFor(gpa, bytes, flat_addr, arch);
}

/// Take ownership of `bytes` and interpret them as an image.
pub fn parseOwned(gpa: Allocator, bytes: []u8, flat_addr: u64) !Image {
    return parseOwnedFor(gpa, bytes, flat_addr, .x86);
}

pub fn parseOwnedFor(gpa: Allocator, bytes: []u8, flat_addr: u64, arch: ElfArch) !Image {
    if (looksLikeElf(bytes)) return parseElfFor(gpa, bytes, arch);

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

pub fn looksLikeElf(bytes: []const u8) bool {
    return bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], elf.MAGIC);
}

/// Read a `T` at `off`, or fail if the file is too short for it.
fn readStruct(comptime T: type, bytes: []const u8, off: usize, what: []const u8) Error!T {
    _ = what;
    const end = std.math.add(usize, off, @sizeOf(T)) catch return Error.TruncatedElf;
    if (end > bytes.len) return Error.TruncatedElf;
    return std.mem.bytesToValue(T, bytes[off..end]);
}

/// Parse a little-endian x86 ELF32 or ELF64 image, taking its `PT_LOAD`
/// segments at their physical addresses.
pub fn parseElf(gpa: Allocator, bytes: []u8) !Image {
    return parseElfFor(gpa, bytes, .x86);
}

/// As `parseElf`, for an image of the given architecture. Embedded images
/// use physical addresses for the same reason the KVM ones do: firmware is
/// linked to run from flash, and `p_paddr` is where flash is.
pub fn parseElfFor(gpa: Allocator, bytes: []u8, arch: ElfArch) !Image {
    if (bytes.len < elf.EI.NIDENT) return Error.TruncatedElf;
    if (bytes[elf.EI.DATA] != elf.ELFDATA2LSB) return Error.UnsupportedElf;

    const is64 = switch (bytes[elf.EI.CLASS]) {
        elf.ELFCLASS64 => true,
        elf.ELFCLASS32 => false,
        else => return Error.UnsupportedElf,
    };

    // Header fields differ in width between the two classes, so read the right
    // header and normalise to u64 here rather than at every use.
    var entry: u64 = undefined;
    var phoff: usize = undefined;
    var phentsize: usize = undefined;
    var phnum: usize = undefined;

    if (is64) {
        const eh = try readStruct(elf.Elf64_Ehdr, bytes, 0, "ELF64 header");
        if (arch != .x86) return Error.WrongMachine;
        if (eh.e_machine != .X86_64) return Error.NotX86;
        entry = eh.e_entry;
        phoff = @intCast(eh.e_phoff);
        phentsize = eh.e_phentsize;
        phnum = eh.e_phnum;
    } else {
        const eh = try readStruct(elf.Elf32_Ehdr, bytes, 0, "ELF32 header");
        switch (arch) {
            .x86 => if (eh.e_machine != .@"386") return Error.NotX86,
            .arm => if (eh.e_machine != .ARM) return Error.WrongMachine,
        }
        entry = eh.e_entry;
        phoff = eh.e_phoff;
        phentsize = eh.e_phentsize;
        phnum = eh.e_phnum;
    }

    const min_phentsize: usize = if (is64) @sizeOf(elf.Elf64_Phdr) else @sizeOf(elf.Elf32_Phdr);
    if (phentsize < min_phentsize) return Error.TruncatedElf;

    var segments: std.ArrayList(Segment) = .empty;
    errdefer segments.deinit(gpa);

    for (0..phnum) |i| {
        const off = std.math.add(usize, phoff, i * phentsize) catch return Error.TruncatedElf;

        var p_type: u32 = undefined;
        var p_offset: usize = undefined;
        var p_paddr: u64 = undefined;
        var p_filesz: u64 = undefined;
        var p_memsz: u64 = undefined;
        var p_flags: u32 = undefined;

        if (is64) {
            const ph = try readStruct(elf.Elf64_Phdr, bytes, off, "program header");
            p_type = ph.p_type;
            p_offset = @intCast(ph.p_offset);
            p_paddr = ph.p_paddr;
            p_filesz = ph.p_filesz;
            p_memsz = ph.p_memsz;
            p_flags = ph.p_flags;
        } else {
            const ph = try readStruct(elf.Elf32_Phdr, bytes, off, "program header");
            p_type = ph.p_type;
            p_offset = ph.p_offset;
            p_paddr = ph.p_paddr;
            p_filesz = ph.p_filesz;
            p_memsz = ph.p_memsz;
            p_flags = ph.p_flags;
        }

        if (p_type != elf.PT_LOAD or p_memsz == 0) continue;
        if (p_filesz > p_memsz) return Error.InconsistentSegment;
        const seg_end = std.math.add(u64, p_paddr, p_memsz) catch return Error.SegmentOutOfRange;
        if (!is64 and seg_end > (1 << 32)) return Error.SegmentOutOfRange;

        const filesz: usize = std.math.cast(usize, p_filesz) orelse return Error.TruncatedElf;
        const end = std.math.add(usize, p_offset, filesz) catch return Error.TruncatedElf;
        if (end > bytes.len) return Error.TruncatedElf;

        try segments.append(gpa, .{
            .addr = p_paddr,
            .data = bytes[p_offset..end],
            .zero_len = p_memsz - p_filesz,
            .readable = p_flags & elf.PF_R != 0,
            .writable = p_flags & elf.PF_W != 0,
            .executable = p_flags & elf.PF_X != 0,
        });
    }

    if (segments.items.len == 0) return Error.NoLoadableSegments;

    return .{
        .entry = entry,
        .segments = try segments.toOwnedSlice(gpa),
        .format = if (is64) .elf64 else .elf32,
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

/// Build a minimal but well-formed ELF64 with one PT_LOAD segment. Returns
/// memory the caller owns (or that `parseOwned` takes over).
fn buildElf64(gpa: Allocator, entry: u64, paddr: u64, data: []const u8, memsz: u64) ![]u8 {
    const phoff = @sizeOf(elf.Elf64_Ehdr);
    const content_off: usize = 128;
    const buf = try gpa.alloc(u8, content_off + data.len);
    @memset(buf, 0);

    var eh = std.mem.zeroes(elf.Elf64_Ehdr);
    @memcpy(eh.e_ident[0..4], elf.MAGIC);
    eh.e_ident[elf.EI.CLASS] = elf.ELFCLASS64;
    eh.e_ident[elf.EI.DATA] = elf.ELFDATA2LSB;
    eh.e_type = @enumFromInt(2); // ET_EXEC
    eh.e_machine = .X86_64;
    eh.e_entry = entry;
    eh.e_phoff = phoff;
    eh.e_phentsize = @sizeOf(elf.Elf64_Phdr);
    eh.e_phnum = 1;
    @memcpy(buf[0..@sizeOf(elf.Elf64_Ehdr)], std.mem.asBytes(&eh));

    var ph = std.mem.zeroes(elf.Elf64_Phdr);
    ph.p_type = elf.PT_LOAD;
    ph.p_flags = elf.PF_R | elf.PF_X;
    ph.p_offset = content_off;
    ph.p_vaddr = paddr;
    ph.p_paddr = paddr;
    ph.p_filesz = data.len;
    ph.p_memsz = memsz;
    @memcpy(buf[phoff..][0..@sizeOf(elf.Elf64_Phdr)], std.mem.asBytes(&ph));

    @memcpy(buf[content_off..], data);
    return buf;
}

fn buildElf32(gpa: Allocator, entry: u32, paddr: u32, data: []const u8) ![]u8 {
    const phoff = @sizeOf(elf.Elf32_Ehdr);
    const content_off: usize = 96;
    const buf = try gpa.alloc(u8, content_off + data.len);
    @memset(buf, 0);

    var eh = std.mem.zeroes(elf.Elf32_Ehdr);
    @memcpy(eh.e_ident[0..4], elf.MAGIC);
    eh.e_ident[elf.EI.CLASS] = elf.ELFCLASS32;
    eh.e_ident[elf.EI.DATA] = elf.ELFDATA2LSB;
    eh.e_type = @enumFromInt(2);
    eh.e_machine = .@"386";
    eh.e_entry = entry;
    eh.e_phoff = phoff;
    eh.e_phentsize = @sizeOf(elf.Elf32_Phdr);
    eh.e_phnum = 1;
    @memcpy(buf[0..@sizeOf(elf.Elf32_Ehdr)], std.mem.asBytes(&eh));

    var ph = std.mem.zeroes(elf.Elf32_Phdr);
    ph.p_type = elf.PT_LOAD;
    ph.p_flags = elf.PF_R | elf.PF_X;
    ph.p_offset = @intCast(content_off);
    ph.p_vaddr = paddr;
    ph.p_paddr = paddr;
    ph.p_filesz = @intCast(data.len);
    ph.p_memsz = @intCast(data.len);
    @memcpy(buf[phoff..][0..@sizeOf(elf.Elf32_Phdr)], std.mem.asBytes(&ph));

    @memcpy(buf[content_off..], data);
    return buf;
}

test "an ELF64 segment lands at its physical address" {
    const bytes = try buildElf64(testing.allocator, 0x10_0100, 0x10_0000, &.{ 0xcc, 0xcc, 0xcc }, 0x1000);
    var img = try parseOwned(testing.allocator, bytes, 0);
    defer img.deinit();

    try testing.expectEqual(Format.elf64, img.format);
    try testing.expectEqual(0x10_0100, img.entry);
    try testing.expectEqual(1, img.segments.len);

    const seg = img.segments[0];
    try testing.expectEqual(0x10_0000, seg.addr);
    try testing.expectEqualSlices(u8, &.{ 0xcc, 0xcc, 0xcc }, seg.data);
    try testing.expectEqual(0x1000 - 3, seg.zero_len); // the rest of p_memsz is .bss
    try testing.expectEqual(0x10_1000, img.end());

    var perm_buf: [3]u8 = undefined;
    try testing.expectEqualStrings("r-x", seg.perms(&perm_buf));
}

test "an ELF32 image is parsed too" {
    const bytes = try buildElf32(testing.allocator, 0x2000, 0x2000, &.{ 0xeb, 0xfe });
    var img = try parseOwned(testing.allocator, bytes, 0);
    defer img.deinit();

    try testing.expectEqual(Format.elf32, img.format);
    try testing.expectEqual(0x2000, img.entry);
    try testing.expectEqual(0x2000, img.segments[0].addr);
    try testing.expectEqualSlices(u8, &.{ 0xeb, 0xfe }, img.segments[0].data);
}

test "an ELF bss tail is zeroed in guest memory" {
    var mem = try GuestMemory.init(testing.allocator, 1 << 20);
    defer mem.deinit();
    try mem.write(0x1000, &[_]u8{0xff} ** 64); // dirty it first

    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &[_]u8{0xaa} ** 4, 64);
    var img = try parseOwned(testing.allocator, bytes, 0);
    defer img.deinit();
    try img.loadInto(&mem);

    try testing.expectEqualSlices(u8, &[_]u8{0xaa} ** 4, try mem.slice(0x1000, 4));
    for (try mem.slice(0x1004, 60)) |b| try testing.expectEqual(0, b);
}

test "a non-x86 ELF is rejected" {
    const bytes = try buildElf64(testing.allocator, 0, 0, &.{0x90}, 1);
    defer testing.allocator.free(bytes);
    // EM_AARCH64
    std.mem.writeInt(u16, bytes[18..20], 183, .little);
    try testing.expectError(Error.NotX86, parseElf(testing.allocator, bytes));
}

test "a big-endian ELF is rejected" {
    const bytes = try buildElf64(testing.allocator, 0, 0, &.{0x90}, 1);
    defer testing.allocator.free(bytes);
    bytes[elf.EI.DATA] = 2; // ELFDATA2MSB
    try testing.expectError(Error.UnsupportedElf, parseElf(testing.allocator, bytes));
}

test "a truncated ELF is an error, not a panic" {
    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &[_]u8{0x90} ** 8, 8);
    defer testing.allocator.free(bytes);

    for ([_]usize{ 4, 20, 40, 64, 100 }) |cut| {
        const err = parseElf(testing.allocator, bytes[0..cut]);
        try testing.expect(std.meta.isError(err));
    }
}

test "a segment claiming more file than memory is rejected" {
    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &[_]u8{0x90} ** 8, 8);
    defer testing.allocator.free(bytes);
    // p_memsz = 1 while p_filesz = 8.
    const memsz_off = @sizeOf(elf.Elf64_Ehdr) + @offsetOf(elf.Elf64_Phdr, "p_memsz");
    std.mem.writeInt(u64, bytes[memsz_off..][0..8], 1, .little);
    try testing.expectError(Error.InconsistentSegment, parseElf(testing.allocator, bytes));
}

test "an ELF with no loadable segments is rejected" {
    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &.{0x90}, 1);
    defer testing.allocator.free(bytes);
    const type_off = @sizeOf(elf.Elf64_Ehdr) + @offsetOf(elf.Elf64_Phdr, "p_type");
    std.mem.writeInt(u32, bytes[type_off..][0..4], 4, .little); // PT_NOTE
    try testing.expectError(Error.NoLoadableSegments, parseElf(testing.allocator, bytes));
}

test "a segment pointing outside the file is rejected" {
    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &[_]u8{0x90} ** 8, 8);
    defer testing.allocator.free(bytes);
    const off_off = @sizeOf(elf.Elf64_Ehdr) + @offsetOf(elf.Elf64_Phdr, "p_offset");
    std.mem.writeInt(u64, bytes[off_off..][0..8], 0xffff_0000, .little);
    try testing.expectError(Error.TruncatedElf, parseElf(testing.allocator, bytes));
}

test "a program header entry size smaller than the header is rejected" {
    const bytes = try buildElf64(testing.allocator, 0x1000, 0x1000, &.{0x90}, 1);
    defer testing.allocator.free(bytes);
    std.mem.writeInt(u16, bytes[54..56], 8, .little); // e_phentsize
    try testing.expectError(Error.TruncatedElf, parseElf(testing.allocator, bytes));
}

test "a flat image that happens to start with ELF-ish bytes is still detected" {
    try testing.expect(looksLikeElf("\x7fELF and more"));
    try testing.expect(!looksLikeElf("\x7fEL"));
    try testing.expect(!looksLikeElf(&.{ 0x90, 0xf4 }));
}

test "a segment that runs off the top of the address space is refused" {
    // One PT_LOAD at paddr 0xfffffffffffff000 with memsz 0x2000.
    const bytes = try buildElf64(testing.allocator, 0, 0xffff_ffff_ffff_f000, &.{}, 0x2000);
    defer testing.allocator.free(bytes);
    try testing.expectError(Error.SegmentOutOfRange, parseElf(testing.allocator, bytes));
}
