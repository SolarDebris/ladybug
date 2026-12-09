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
const builtin = @import("builtin");
const elf = std.elf;
const Allocator = std.mem.Allocator;
const GuestMemory = @import("../kvm/mem.zig").GuestMemory;
const formats = @import("image_formats.zig");
const cursor = @import("cursor.zig");
/// The file's bytes, every read bounds-checked.
const Cur = cursor.Bytes(Error.TruncatedElf);
pub const FormatDiagnostic = formats.Diagnostic;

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
    /// Intel HEX, Motorola S-records, U-Boot's legacy uImage and FIT, and
    /// Android boot images: `image_formats.zig`.
    ihex,
    srec,
    uimage,
    fit,
    android,

    pub fn name(self: Format) []const u8 {
        return switch (self) {
            .flat => "flat",
            .elf32 => "ELF32",
            .elf64 => "ELF64",
            .ihex => "Intel HEX",
            .srec => "Motorola S-records",
            .uimage => "U-Boot legacy uImage",
            .fit => "U-Boot FIT image",
            .android => "Android boot image",
        };
    }

    /// The format a `--format` word names: "elf", "bin" (or "raw",
    /// "flat"), "ihex" ("hex"), "srec", "uimage", "fit", "android".
    pub fn parse(word: []const u8) ?Format {
        const table = .{
            .{ "flat", Format.flat },     .{ "bin", Format.flat },  .{ "raw", Format.flat },
            .{ "binary", Format.flat },   .{ "elf", Format.elf32 }, .{ "ihex", Format.ihex },
            .{ "hex", Format.ihex },      .{ "srec", Format.srec }, .{ "s19", Format.srec },
            .{ "uimage", Format.uimage }, .{ "fit", Format.fit },   .{ "android", Format.android },
        };
        inline for (table) |e| if (std.ascii.eqlIgnoreCase(word, e[0])) return e[1];
        return null;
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

    /// Does a code address's bit 0 name the instruction set (ARM's Thumb,
    /// MIPS16)? True for anything but an ELF of another machine.
    pub fn isaBitInAddress(self: Image) bool {
        const b = self.bytes;
        if ((self.format != .elf32 and self.format != .elf64) or b.len < 20) return true;
        const m = if (b[elf.EI.DATA] == elf.ELFDATA2MSB) std.mem.readInt(u16, b[18..20], .big) else std.mem.readInt(u16, b[18..20], .little);
        return switch (m) {
            40, 8, 10 => true, // EM_ARM, EM_MIPS, EM_MIPS_RS3_LE
            else => false,
        };
    }

    /// One function or object from the image's symbol table.
    pub const Symbol = struct { name: []const u8, addr: u64, size: u64 };

    /// Walk the ELF symbol table, calling `each` for every named symbol
    /// with an address. Parsed on demand from the image bytes, which the
    /// Image keeps: nothing is built unless something asks (a debugger
    /// resolving a name, `--profile` naming a hot pc).
    pub fn eachSymbol(self: Image, ctx: anytype, comptime each: fn (@TypeOf(ctx), Symbol) void) void {
        const b = self.bytes;
        if (self.format != .elf32 and self.format != .elf64) return;
        if (b.len < elf.EI.NIDENT) return;
        // A big-endian ELF (MIPS) has its tables in its own byte order
        // (PLAN.md M28 RH-2: before, such an image had no symbols at all).
        const big = b[elf.EI.DATA] == elf.ELFDATA2MSB;
        if (!big and b[elf.EI.DATA] != elf.ELFDATA2LSB) return;
        const endian: std.builtin.Endian = if (big) .big else .little;
        const is64 = self.format == .elf64;
        // Every offset and size below is the file's: read through the
        // checked cursor, sums and products checked (PLAN.md M32 BUG-3).
        const c = Cur.init(b);
        var shoff: u64 = 0;
        var shentsize: u64 = 0;
        var shnum: u64 = 0;
        if (is64) {
            const eh = c.structAt(elf.Elf64_Ehdr, 0, endian) catch return;
            shoff = eh.e_shoff;
            shentsize = eh.e_shentsize;
            shnum = eh.e_shnum;
        } else {
            const eh = c.structAt(elf.Elf32_Ehdr, 0, endian) catch return;
            shoff = eh.e_shoff;
            shentsize = eh.e_shentsize;
            shnum = eh.e_shnum;
        }
        if (shoff == 0 or shnum == 0) return;
        for (0..shnum) |i| {
            const sh = sectionAt(c, is64, cursor.entry(shoff, i, shentsize) orelse return, endian) orelse return;
            // SHT_SYMTAB.
            if (sh.type != 2 or sh.entsize == 0) continue;
            // The string table this symbol table names.
            var str: []const u8 = &.{};
            if (sh.link < shnum) {
                if (cursor.entry(shoff, sh.link, shentsize)) |loff| if (sectionAt(c, is64, loff, endian)) |lh| {
                    str = c.at(lh.offset, lh.size) catch &.{};
                };
            }
            if (str.len == 0) continue;
            var k: u64 = 0;
            while (sh.size - k >= sh.entsize) : (k += sh.entsize) {
                const at = std.math.add(u64, sh.offset, k) catch break;
                var nameoff: u64 = 0;
                var value: u64 = 0;
                var size: u64 = 0;
                if (is64) {
                    const sym = c.structAt(elf.Elf64_Sym, at, endian) catch break;
                    nameoff = sym.st_name;
                    value = sym.st_value;
                    size = sym.st_size;
                } else {
                    const sym = c.structAt(elf.Elf32_Sym, at, endian) catch break;
                    nameoff = sym.st_name;
                    value = sym.st_value;
                    size = sym.st_size;
                }
                if (nameoff == 0 or value == 0) continue;
                const name = Cur.init(str).cstr(nameoff) catch continue;
                if (name.len == 0) continue;
                each(ctx, .{ .name = name, .addr = value, .size = size });
            }
        }
    }

    /// The fields of a section header the symbol walk reads, of either
    /// class; null if the header is not all in the file.
    const Section = struct { type: u32, offset: u64, size: u64, link: u64, entsize: u64 };

    fn sectionAt(c: Cur, is64: bool, off: u64, endian: std.builtin.Endian) ?Section {
        if (is64) {
            const sh = c.structAt(elf.Elf64_Shdr, off, endian) catch return null;
            return .{ .type = sh.sh_type, .offset = sh.sh_offset, .size = sh.sh_size, .link = sh.sh_link, .entsize = sh.sh_entsize };
        }
        const sh = c.structAt(elf.Elf32_Shdr, off, endian) catch return null;
        return .{ .type = sh.sh_type, .offset = sh.sh_offset, .size = sh.sh_size, .link = sh.sh_link, .entsize = sh.sh_entsize };
    }

    /// The address of the symbol named `name`, if the image has one.
    /// Thumb (and MIPS16) function symbols have bit 0 set in the table; on
    /// those architectures it is cleared here, so the address is where the
    /// instruction is. Elsewhere (x86, Xtensa) an odd address is an address.
    pub fn symbolAddr(self: Image, name: []const u8) ?u64 {
        const Find = struct {
            want: []const u8,
            mask: u64,
            got: ?u64 = null,
            fn each(c: *@This(), sym: Symbol) void {
                if (c.got == null and std.mem.eql(u8, sym.name, c.want)) c.got = sym.addr & c.mask;
            }
        };
        var f = Find{ .want = name, .mask = if (self.isaBitInAddress()) ~@as(u64, 1) else ~@as(u64, 0) };
        self.eachSymbol(&f, Find.each);
        return f.got;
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
pub const ElfArch = enum { x86, arm, aarch64, mips, mipsel, riscv32, riscv64, xtensa };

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
    return parseOwnedWith(gpa, bytes, .{ .base = flat_addr, .arch = arch });
}

/// How to read an image file.
pub const LoadOptions = struct {
    /// Where a flat image goes (and a uImage of type kernel_noload).
    base: u64 = 0,
    /// The frontend the image must be for. Null: whatever an ELF says
    /// (`ladybug inspect` without a machine), and containers unchecked.
    arch: ?ElfArch = null,
    /// The format, instead of detecting it from the bytes (`--format`).
    format: ?Format = null,
    /// Where a container format's error was (a line, an image name).
    diag: ?*formats.Diagnostic = null,
};

/// Read a file and interpret it as `opts` says.
pub fn loadFileWith(gpa: Allocator, io: std.Io, path: []const u8, opts: LoadOptions) !Image {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_IMAGE_BYTES));
    errdefer gpa.free(bytes);
    return parseOwnedWith(gpa, bytes, opts);
}

/// Take ownership of `bytes` and interpret them: ELF, one of the containers
/// in `image_formats.zig` (detected by content unless `opts.format` says),
/// or else a flat image at `opts.base`.
pub fn parseOwnedWith(gpa: Allocator, bytes: []u8, opts: LoadOptions) !Image {
    const format = opts.format orelse formats.detect(bytes);
    switch (format) {
        .elf32, .elf64 => return parseElfFor(gpa, bytes, opts.arch orelse elfArchOf(bytes) orelse return Error.UnsupportedElf),
        .flat => {},
        // A container decodes into a buffer of its own; the file's bytes
        // are done with once it has.
        .ihex, .srec, .uimage, .fit, .android => {
            const img = try switch (format) {
                .ihex => formats.parseIhex(gpa, bytes, opts.diag),
                .srec => formats.parseSrec(gpa, bytes, opts.diag),
                .uimage => formats.parseUimage(gpa, bytes, opts.base, opts.arch, opts.diag),
                .fit => formats.parseFit(gpa, bytes, opts.arch, opts.diag),
                .android => formats.parseAndroid(gpa, bytes, opts.diag),
                .flat, .elf32, .elf64 => unreachable,
            };
            gpa.free(bytes);
            return img;
        },
    }

    const segments = try gpa.alloc(Segment, 1);
    errdefer gpa.free(segments);
    segments[0] = .{ .addr = opts.base, .data = bytes };
    return .{
        .entry = opts.base,
        .segments = segments,
        .format = .flat,
        .bytes = bytes,
        .gpa = gpa,
    };
}

/// The frontend an ELF's header names, or null.
pub fn elfArchOf(bytes: []const u8) ?ElfArch {
    if (bytes.len < 20 or !looksLikeElf(bytes)) return null;
    const big = bytes[elf.EI.DATA] == elf.ELFDATA2MSB;
    return switch (std.mem.readInt(u16, bytes[18..20], if (big) .big else .little)) {
        3, 62 => .x86,
        40 => .arm,
        183 => .aarch64,
        8 => if (big) .mips else .mipsel,
        243 => if (bytes[elf.EI.CLASS] == elf.ELFCLASS64) .riscv64 else .riscv32,
        94 => .xtensa,
        else => null,
    };
}

pub fn looksLikeElf(bytes: []const u8) bool {
    return bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], elf.MAGIC);
}

/// Read a `T` at `off`, or fail if the file is too short for it.
fn readStruct(comptime T: type, bytes: []const u8, off: usize, what: []const u8) Error!T {
    return readStructEndian(T, bytes, off, what, .little);
}

/// As `readStruct`, from an image of the given byte order (big-endian MIPS).
fn readStructEndian(comptime T: type, bytes: []const u8, off: usize, what: []const u8, endian: std.builtin.Endian) Error!T {
    _ = what;
    return Cur.init(bytes).structAt(T, off, endian);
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
    // Big-endian images are MIPS's (the Malta and most router SoCs).
    const endian: std.builtin.Endian = switch (bytes[elf.EI.DATA]) {
        elf.ELFDATA2LSB => .little,
        elf.ELFDATA2MSB => if (arch == .mips) .big else return Error.UnsupportedElf,
        else => return Error.UnsupportedElf,
    };
    if (arch == .mips and endian != .big) return Error.WrongMachine;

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
        switch (arch) {
            .x86 => if (eh.e_machine != .X86_64) return Error.NotX86,
            .aarch64 => if (eh.e_machine != .AARCH64) return Error.WrongMachine,
            .riscv64 => if (eh.e_machine != .RISCV) return Error.WrongMachine,
            .arm, .mips, .mipsel, .riscv32, .xtensa => return Error.WrongMachine,
        }
        entry = eh.e_entry;
        phoff = @intCast(eh.e_phoff);
        phentsize = eh.e_phentsize;
        phnum = eh.e_phnum;
    } else {
        const eh = try readStructEndian(elf.Elf32_Ehdr, bytes, 0, "ELF32 header", endian);
        switch (arch) {
            .x86 => if (eh.e_machine != .@"386") return Error.NotX86,
            .arm => if (eh.e_machine != .ARM) return Error.WrongMachine,
            .mips, .mipsel => if (eh.e_machine != .MIPS) return Error.WrongMachine,
            .riscv32 => if (eh.e_machine != .RISCV) return Error.WrongMachine,
            .xtensa => if (eh.e_machine != .XTENSA) return Error.WrongMachine,
            .aarch64, .riscv64 => return Error.WrongMachine,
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
        var p_vaddr: u64 = undefined;
        var p_filesz: u64 = undefined;
        var p_memsz: u64 = undefined;
        var p_flags: u32 = undefined;

        if (is64) {
            const ph = try readStruct(elf.Elf64_Phdr, bytes, off, "program header");
            p_type = ph.p_type;
            p_offset = @intCast(ph.p_offset);
            p_paddr = ph.p_paddr;
            p_vaddr = ph.p_vaddr;
            p_filesz = ph.p_filesz;
            p_memsz = ph.p_memsz;
            p_flags = ph.p_flags;
        } else {
            const ph = try readStructEndian(elf.Elf32_Phdr, bytes, off, "program header", endian);
            p_type = ph.p_type;
            p_offset = ph.p_offset;
            p_paddr = ph.p_paddr;
            p_vaddr = ph.p_vaddr;
            p_filesz = ph.p_filesz;
            p_memsz = ph.p_memsz;
            p_flags = ph.p_flags;
        }

        if (p_type != elf.PT_LOAD or p_memsz == 0) continue;
        if (p_filesz > p_memsz) return Error.InconsistentSegment;
        // Only zeros (a .bss) with a load address of its own: nothing of
        // it is in the image (objcopy's flat binary has none of it), and
        // zeroing it there would wipe what the image does hold at that
        // address (tests/firmware/x86's .low follows its payload in ROM).
        // The program clears it where it runs.
        if (p_filesz == 0 and p_paddr != p_vaddr) continue;
        const seg_end = std.math.add(u64, p_paddr, p_memsz) catch return Error.SegmentOutOfRange;
        if (!is64 and seg_end > (1 << 32)) return Error.SegmentOutOfRange;

        try segments.append(gpa, .{
            .addr = p_paddr,
            .data = try Cur.init(bytes).at(p_offset, p_filesz),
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

/// An ELF (32- or 64-bit) with a PT_LOAD, a symbol table and its
/// strings: section 0 null, 1 the symbol table (linking 2), 2 the strings.
/// The caller owns it.
fn symbolElf(gpa: Allocator, comptime is64: bool) ![]u8 {
    const Sym = if (is64) elf.Elf64_Sym else elf.Elf32_Sym;
    const Shdr = if (is64) elf.Elf64_Shdr else elf.Elf32_Shdr;
    const Ehdr = if (is64) elf.Elf64_Ehdr else elf.Elf32_Ehdr;
    const Word = if (is64) u64 else u32;
    const base = if (is64) try buildElf64(gpa, 0x1000, 0x1000, &.{0x90}, 1) else try buildElf32(gpa, 0x1000, 0x1000, &.{0x90});
    defer gpa.free(base);
    const strs = "\x00scribble\x00after_scribble\x00";
    const nsym = 3;
    const symoff = base.len;
    const stroff = symoff + nsym * @sizeOf(Sym);
    const shoff = stroff + strs.len;
    const buf = try gpa.alloc(u8, shoff + 3 * @sizeOf(Shdr));
    @memset(buf, 0);
    @memcpy(buf[0..base.len], base);
    // Symbol 0 is the reserved null entry; then two functions, the first
    // Thumb (low bit set in the table).
    var sym = std.mem.zeroes(Sym);
    sym.st_name = 1; // "scribble"
    sym.st_value = 0x1235;
    sym.st_size = 0x20;
    @memcpy(buf[symoff + @sizeOf(Sym) ..][0..@sizeOf(Sym)], std.mem.asBytes(&sym));
    sym.st_name = 10; // "after_scribble"
    sym.st_value = 0x1260;
    sym.st_size = 4;
    @memcpy(buf[symoff + 2 * @sizeOf(Sym) ..][0..@sizeOf(Sym)], std.mem.asBytes(&sym));
    @memcpy(buf[stroff..][0..strs.len], strs);
    var sh = std.mem.zeroes(Shdr);
    sh.sh_type = 2; // SHT_SYMTAB
    sh.sh_offset = @intCast(symoff);
    sh.sh_size = nsym * @sizeOf(Sym);
    sh.sh_link = 2;
    sh.sh_entsize = @sizeOf(Sym);
    @memcpy(buf[shoff + @sizeOf(Shdr) ..][0..@sizeOf(Shdr)], std.mem.asBytes(&sh));
    sh = std.mem.zeroes(Shdr);
    sh.sh_type = 3; // SHT_STRTAB
    sh.sh_offset = @intCast(stroff);
    sh.sh_size = strs.len;
    @memcpy(buf[shoff + 2 * @sizeOf(Shdr) ..][0..@sizeOf(Shdr)], std.mem.asBytes(&sh));
    std.mem.writeInt(Word, buf[@offsetOf(Ehdr, "e_shoff")..][0..@sizeOf(Word)], @intCast(shoff), .little);
    std.mem.writeInt(u16, buf[@offsetOf(Ehdr, "e_shentsize")..][0..2], @sizeOf(Shdr), .little);
    std.mem.writeInt(u16, buf[@offsetOf(Ehdr, "e_shnum")..][0..2], 3, .little);
    return buf;
}

test "symbols come out of an ELF's symbol table" {
    const buf = try symbolElf(testing.allocator, true);
    defer testing.allocator.free(buf);
    var img = try parseElf(testing.allocator, try testing.allocator.dupe(u8, buf));
    defer img.deinit();
    // On x86 an odd address is an address (M28 RH-2: the bit was cleared
    // on every machine, which put a hook one byte early on x86)...
    try testing.expectEqual(0x1235, img.symbolAddr("scribble").?);
    // ...and on ARM a Thumb symbol's low bit is not part of it.
    const machine = img.bytes[18];
    img.bytes[18] = 40; // EM_ARM
    try testing.expectEqual(0x1234, img.symbolAddr("scribble").?);
    img.bytes[18] = machine;
    try testing.expectEqual(0x1260, img.symbolAddr("after_scribble").?);
    try testing.expect(img.symbolAddr("no_such_symbol") == null);
    const Count = struct {
        n: usize = 0,
        fn each(c: *@This(), _: Image.Symbol) void {
            c.n += 1;
        }
    };
    var c = Count{};
    img.eachSymbol(&c, Count.each);
    try testing.expectEqual(2, c.n);
}

/// Every symbol, for the tests: how many, so the walk is exercised.
fn countSymbols(img: Image) usize {
    const Count = struct {
        n: usize = 0,
        fn each(c: *@This(), _: Image.Symbol) void {
            c.n += 1;
        }
    };
    var c = Count{};
    img.eachSymbol(&c, Count.each);
    _ = img.symbolAddr("scribble");
    return c.n;
}

/// An Image over `bytes`, without segments (the symbol walk reads only
/// the bytes).
fn symbolImage(bytes: []u8, format: Format) Image {
    return .{ .entry = 0, .segments = &.{}, .format = format, .bytes = bytes, .gpa = testing.allocator };
}

test "section headers whose offset plus size overflows are skipped, not a panic (M32 BUG-3)" {
    // ELF32: the string table at 0xfffffff0 with 0x20 bytes: a u32 sum
    // that wraps.
    {
        const b = try symbolElf(testing.allocator, false);
        defer testing.allocator.free(b);
        try testing.expectEqual(2, countSymbols(symbolImage(b, .elf32)));
        const shoff = std.mem.readInt(u32, b[@offsetOf(elf.Elf32_Ehdr, "e_shoff")..][0..4], .little);
        const str = shoff + 2 * @sizeOf(elf.Elf32_Shdr);
        std.mem.writeInt(u32, b[str + @offsetOf(elf.Elf32_Shdr, "sh_offset") ..][0..4], 0xffff_fff0, .little);
        std.mem.writeInt(u32, b[str + @offsetOf(elf.Elf32_Shdr, "sh_size") ..][0..4], 0x20, .little);
        try testing.expectEqual(0, countSymbols(symbolImage(b, .elf32)));
    }
    // ELF64: the same with u64s; and a symbol table whose entry size and
    // size are both 2^64-1.
    {
        const b = try symbolElf(testing.allocator, true);
        defer testing.allocator.free(b);
        const shoff: usize = @intCast(std.mem.readInt(u64, b[@offsetOf(elf.Elf64_Ehdr, "e_shoff")..][0..8], .little));
        const sym = shoff + @sizeOf(elf.Elf64_Shdr);
        const str = shoff + 2 * @sizeOf(elf.Elf64_Shdr);
        const saved = try testing.allocator.dupe(u8, b);
        defer testing.allocator.free(saved);
        std.mem.writeInt(u64, b[str + @offsetOf(elf.Elf64_Shdr, "sh_offset") ..][0..8], std.math.maxInt(u64) - 4, .little);
        std.mem.writeInt(u64, b[str + @offsetOf(elf.Elf64_Shdr, "sh_size") ..][0..8], 8, .little);
        try testing.expectEqual(0, countSymbols(symbolImage(b, .elf64)));
        @memcpy(b, saved);
        std.mem.writeInt(u64, b[sym + @offsetOf(elf.Elf64_Shdr, "sh_entsize") ..][0..8], std.math.maxInt(u64), .little);
        std.mem.writeInt(u64, b[sym + @offsetOf(elf.Elf64_Shdr, "sh_size") ..][0..8], std.math.maxInt(u64), .little);
        try testing.expectEqual(0, countSymbols(symbolImage(b, .elf64)));
    }
}

test "mutated section headers: the symbol walk never panics" {
    var prng = std.Random.DefaultPrng.init(0x5ec7);
    const rand = prng.random();
    inline for (.{ false, true }) |is64| {
        const b = try symbolElf(testing.allocator, is64);
        defer testing.allocator.free(b);
        const saved = try testing.allocator.dupe(u8, b);
        defer testing.allocator.free(saved);
        const Ehdr = if (is64) elf.Elf64_Ehdr else elf.Elf32_Ehdr;
        const Shdr = if (is64) elf.Elf64_Shdr else elf.Elf32_Shdr;
        const W = if (is64) u64 else u32;
        const shoff: usize = @intCast(std.mem.readInt(W, b[@offsetOf(Ehdr, "e_shoff")..][0..@sizeOf(W)], .little));
        for (0..400) |_| {
            @memcpy(b, saved);
            for (0..1 + rand.uintLessThan(usize, 3)) |_| {
                // A word of the ELF header's section fields or of a section
                // header, set to something hostile.
                const hostile = [_]u64{ 0, 1, std.math.maxInt(W), std.math.maxInt(W) - 3, b.len, b.len - 1, rand.int(u64) };
                const v: W = @truncate(hostile[rand.uintLessThan(usize, hostile.len)]);
                const where: usize = switch (rand.uintLessThan(u8, 5)) {
                    0 => @offsetOf(Ehdr, "e_shoff"),
                    // The program header (right after the ELF header).
                    1 => @sizeOf(Ehdr) + 4 * rand.uintLessThan(usize, 8),
                    else => shoff + rand.uintLessThan(usize, 3) * @sizeOf(Shdr) + 4 * rand.uintLessThan(usize, @sizeOf(Shdr) / 4),
                };
                if (where + @sizeOf(W) <= b.len) std.mem.writeInt(W, b[where..][0..@sizeOf(W)], v, .little);
                std.mem.writeInt(u16, b[@offsetOf(Ehdr, "e_shentsize")..][0..2], if (rand.boolean()) @sizeOf(Shdr) else rand.int(u16), .little);
            }
            _ = countSymbols(symbolImage(b, if (is64) .elf64 else .elf32));
            // The program header walk too (the image borrows `b`).
            if (parseElfFor(testing.allocator, b, .x86)) |img| testing.allocator.free(img.segments) else |_| {}
        }
    }
}
