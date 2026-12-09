//! Firmware image containers beyond ELF and flat (PLAN.md M17): what a
//! dump or a vendor update usually is.
//!
//!   Intel HEX       `:llaaaatt...cc` records; extended segment (02) and
//!                   linear (04) addresses; start segment (03) and linear
//!                   (05) addresses give the entry.
//!   Motorola S-rec  S1/S2/S3 data with 16/24/32-bit addresses; S7/S8/S9
//!                   end the file and give the entry; S0 and S5/S6 are
//!                   checked and skipped.
//!   uImage          U-Boot's legacy 64-byte big-endian header: header and
//!                   data CRC32s checked, load and entry addresses taken,
//!                   gzip or no compression (lzma, lzo, bzip2, lz4, zstd
//!                   named and refused); a multi-file image loads its first
//!                   file.
//!   FIT             U-Boot's flattened-image tree: the default (or first)
//!                   configuration's kernel or firmware, and its fdt,
//!                   ramdisk and loadables, each at its `load` address;
//!                   inline `data` or external `data-offset`/`data-position`;
//!                   crc32/md5/sha1/sha256 hash nodes checked.
//!   Android boot    the v0-v2 header: kernel, ramdisk, second stage (and
//!                   v2's dtb) at their addresses; entry the kernel's.
//!
//! Each is detected by content (`detect`). Everything is bounds-checked and
//! a malformed file is a named error with, where it helps, a line number or
//! a detail in `Diagnostic` -- never a panic.

const std = @import("std");
const Allocator = std.mem.Allocator;
const loader = @import("loader.zig");
const fdt = @import("fdt.zig");
const flate = std.compress.flate;
const inflate = @import("inflate.zig");
const cursor = @import("cursor.zig");

pub const Error = error{
    /// A line that is not a record of the format (bad characters, a length
    /// that does not match, an unknown record type).
    BadRecord,
    /// A record whose checksum does not add up.
    BadChecksum,
    /// A record shorter than its byte count says.
    TruncatedRecord,
    /// The file ends without its end record: cut short.
    MissingEndRecord,
    /// A header too short, or one whose fields do not fit the file.
    TruncatedImage,
    /// A header field that makes no sense (page size, sizes table).
    BadHeader,
    /// The uImage header's CRC32 does not match.
    HeaderCrcMismatch,
    /// The uImage payload's CRC32 does not match.
    DataCrcMismatch,
    /// A FIT image's hash node does not match its data.
    HashMismatch,
    /// lzma, lzo, bzip2, lz4, zstd: named, not supported.
    UnsupportedCompression,
    /// A uImage or FIT image type that is not something to load (a script,
    /// a filesystem).
    UnsupportedImageType,
    /// An Android boot image header version past 2.
    UnsupportedVersion,
    /// The gzip stream is corrupt or its CRC does not match.
    BadGzip,
    /// Decompresses to more than `MAX_DECOMPRESSED` bytes.
    TooLarge,
    /// A FIT with no image to load, or a configuration naming one that is
    /// not there.
    MissingImage,
    /// A FIT image to be loaded has no `load` address.
    MissingLoadAddress,
    /// A device tree, but not a FIT one.
    BadFit,
};

/// The most one compressed payload may decompress to.
pub const MAX_DECOMPRESSED: usize = 512 << 20;

/// Where a parse failed, for a message: the record's line (1-based, hex
/// and S-records) and a short detail.
pub const Diagnostic = struct {
    line: usize = 0,
    detail: []const u8 = "",
};

/// What the file looks like, from its bytes alone.
pub fn detect(bytes: []const u8) loader.Format {
    if (loader.looksLikeElf(bytes)) return if (bytes.len > 4 and bytes[4] == 2) .elf64 else .elf32;
    if (bytes.len >= 64 and be32(bytes, 0) == UIMAGE_MAGIC) return .uimage;
    if (bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], ANDROID_MAGIC)) return .android;
    if (bytes.len >= 40 and be32(bytes, 0) == fdt.MAGIC) {
        const f = fdt.Fdt.init(bytes) catch return .flat;
        if ((f.path("/images") catch null) != null) return .fit;
        return .flat;
    }
    const line = firstLine(bytes);
    if (line.len >= 11 and line[0] == ':' and allHex(line[1..])) return .ihex;
    if (line.len >= 10 and line[0] == 'S' and line[1] >= '0' and line[1] <= '9' and allHex(line[2..])) return .srec;
    return .flat;
}

fn firstLine(bytes: []const u8) []const u8 {
    var start: usize = 0;
    while (start < bytes.len and std.ascii.isWhitespace(bytes[start])) start += 1;
    var end = start;
    while (end < bytes.len and end - start < 600 and bytes[end] != '\n' and bytes[end] != '\r') end += 1;
    return bytes[start..end];
}

fn allHex(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

fn be32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .big);
}

fn le32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .little);
}

/// Collects decoded bytes into one buffer and the segments that point into
/// it, merging a chunk that continues the previous one.
const Builder = struct {
    gpa: Allocator,
    buf: std.ArrayList(u8) = .empty,
    segs: std.ArrayList(struct { addr: u64, off: usize, len: usize }) = .empty,

    fn deinit(b: *Builder) void {
        b.buf.deinit(b.gpa);
        b.segs.deinit(b.gpa);
    }

    fn add(b: *Builder, addr: u64, data: []const u8) !void {
        if (data.len == 0) return;
        if (b.buf.items.len + data.len > loader.MAX_IMAGE_BYTES) return Error.TooLarge;
        _ = std.math.add(u64, addr, data.len) catch return loader.Error.SegmentOutOfRange;
        if (b.segs.items.len > 0) {
            const last = &b.segs.items[b.segs.items.len - 1];
            if (last.addr +% last.len == addr and last.off + last.len == b.buf.items.len) {
                try b.buf.appendSlice(b.gpa, data);
                last.len += data.len;
                return;
            }
        }
        try b.segs.append(b.gpa, .{ .addr = addr, .off = b.buf.items.len, .len = data.len });
        try b.buf.appendSlice(b.gpa, data);
    }

    /// Take ownership of `data` as one segment's bytes (a decompressed
    /// payload), without a copy when it is the first.
    fn addOwned(b: *Builder, addr: u64, data: []u8) !void {
        defer b.gpa.free(data);
        try b.add(addr, data);
    }

    /// The image, which owns the buffer. `entry` null: the lowest address.
    fn finish(b: *Builder, entry: ?u64, format: loader.Format) !loader.Image {
        if (b.segs.items.len == 0) return loader.Error.NoLoadableSegments;
        const bytes = try b.buf.toOwnedSlice(b.gpa);
        errdefer b.gpa.free(bytes);
        const segments = try b.gpa.alloc(loader.Segment, b.segs.items.len);
        var low: u64 = std.math.maxInt(u64);
        for (b.segs.items, segments) |s, *seg| {
            seg.* = .{ .addr = s.addr, .data = bytes[s.off..][0..s.len] };
            low = @min(low, s.addr);
        }
        b.segs.clearAndFree(b.gpa);
        return .{ .entry = entry orelse low, .segments = segments, .format = format, .bytes = bytes, .gpa = b.gpa };
    }
};

/// The lines of a text format, numbered, without their line endings;
/// blank lines skipped.
const Lines = struct {
    it: std.mem.SplitIterator(u8, .scalar),
    n: usize = 0,

    fn init(bytes: []const u8) Lines {
        return .{ .it = std.mem.splitScalar(u8, bytes, '\n') };
    }

    fn next(l: *Lines) ?[]const u8 {
        while (l.it.next()) |raw| {
            l.n += 1;
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len > 0) return line;
        }
        return null;
    }
};

/// Decode a line's hex digits into `out`, or fail.
fn unhex(s: []const u8, out: []u8) Error![]u8 {
    if (s.len % 2 != 0) return Error.BadRecord;
    if (s.len / 2 > out.len) return Error.BadRecord;
    for (0..s.len / 2) |i| {
        const hi = std.fmt.charToDigit(s[2 * i], 16) catch return Error.BadRecord;
        const lo = std.fmt.charToDigit(s[2 * i + 1], 16) catch return Error.BadRecord;
        out[i] = hi << 4 | lo;
    }
    return out[0 .. s.len / 2];
}

// ---------------------------------------------------------------------------
// Intel HEX

pub fn parseIhex(gpa: Allocator, text: []const u8, diag: ?*Diagnostic) !loader.Image {
    var b = Builder{ .gpa = gpa };
    defer b.deinit();
    var lines = Lines.init(text);
    // The upper address: a segment base (type 02, <<4) or a linear one
    // (type 04, <<16), whichever came last.
    var upper: u64 = 0;
    var entry: ?u64 = null;
    var ended = false;
    var buf: [5 + 255]u8 = undefined;
    while (lines.next()) |line| {
        errdefer if (diag) |d| {
            d.line = lines.n;
        };
        if (line[0] != ':') return Error.BadRecord;
        const rec = try unhex(line[1..], &buf);
        if (rec.len < 5) return Error.TruncatedRecord;
        const count = rec[0];
        if (rec.len < @as(usize, count) + 5) return Error.TruncatedRecord;
        if (rec.len > @as(usize, count) + 5) return Error.BadRecord;
        var sum: u8 = 0;
        for (rec) |x| sum +%= x;
        if (sum != 0) return Error.BadChecksum;
        const addr16 = std.mem.readInt(u16, rec[1..3], .big);
        const data = rec[4..][0..count];
        switch (rec[3]) {
            0 => try b.add(upper + addr16, data),
            1 => {
                ended = true;
                break;
            },
            2 => {
                if (count != 2) return Error.BadRecord;
                upper = @as(u64, std.mem.readInt(u16, data[0..2], .big)) << 4;
            },
            3 => {
                if (count != 4) return Error.BadRecord;
                const cs: u64 = std.mem.readInt(u16, data[0..2], .big);
                entry = (cs << 4) + std.mem.readInt(u16, data[2..4], .big);
            },
            4 => {
                if (count != 2) return Error.BadRecord;
                upper = @as(u64, std.mem.readInt(u16, data[0..2], .big)) << 16;
            },
            5 => {
                if (count != 4) return Error.BadRecord;
                entry = std.mem.readInt(u32, data[0..4], .big);
            },
            else => return Error.BadRecord,
        }
    }
    if (!ended) {
        if (diag) |d| d.line = lines.n;
        return Error.MissingEndRecord;
    }
    return b.finish(entry, .ihex);
}

// ---------------------------------------------------------------------------
// Motorola S-records

pub fn parseSrec(gpa: Allocator, text: []const u8, diag: ?*Diagnostic) !loader.Image {
    var b = Builder{ .gpa = gpa };
    defer b.deinit();
    var lines = Lines.init(text);
    var entry: ?u64 = null;
    var ended = false;
    var buf: [256]u8 = undefined;
    while (lines.next()) |line| {
        errdefer if (diag) |d| {
            d.line = lines.n;
        };
        if (line.len < 2 or line[0] != 'S') return Error.BadRecord;
        const kind = line[1];
        const rec = try unhex(line[2..], &buf);
        if (rec.len < 1) return Error.TruncatedRecord;
        const count = rec[0];
        if (rec.len < @as(usize, count) + 1) return Error.TruncatedRecord;
        if (rec.len > @as(usize, count) + 1) return Error.BadRecord;
        var sum: u8 = 0;
        for (rec[0 .. rec.len - 1]) |x| sum +%= x;
        if (~sum != rec[rec.len - 1]) return Error.BadChecksum;
        const alen: usize = switch (kind) {
            '0', '1', '5', '9' => 2,
            '2', '6', '8' => 3,
            '3', '7' => 4,
            else => return Error.BadRecord,
        };
        if (count < alen + 1) return Error.TruncatedRecord;
        var addr: u64 = 0;
        for (rec[1..][0..alen]) |x| addr = addr << 8 | x;
        const data = rec[1 + alen .. rec.len - 1];
        switch (kind) {
            '1', '2', '3' => try b.add(addr, data),
            '7', '8', '9' => {
                entry = addr;
                ended = true;
                break;
            },
            else => {}, // S0 header, S5/S6 record counts
        }
    }
    if (!ended) {
        if (diag) |d| d.line = lines.n;
        return Error.MissingEndRecord;
    }
    return b.finish(entry, .srec);
}

// ---------------------------------------------------------------------------
// gzip

/// Decompress a gzip stream (its trailer CRC checked), at most
/// `MAX_DECOMPRESSED` bytes. The caller owns the result.
pub fn gunzip(gpa: Allocator, data: []const u8) ![]u8 {
    return inflate.inflate(gpa, data, .gzip, .{ .at_most = MAX_DECOMPRESSED }) catch |e| switch (e) {
        error.Corrupt => Error.BadGzip,
        error.TooLarge => Error.TooLarge,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn isGzip(data: []const u8) bool {
    return data.len >= 3 and data[0] == 0x1f and data[1] == 0x8b and data[2] == 8;
}

// ---------------------------------------------------------------------------
// U-Boot legacy uImage

pub const UIMAGE_MAGIC: u32 = 0x2705_1956;
const UIMAGE_HEADER = 64;

/// The uImage header, decoded.
pub const UImage = struct {
    hcrc: u32,
    time: u32,
    size: u32,
    load: u32,
    ep: u32,
    dcrc: u32,
    os: u8,
    arch: u8,
    kind: u8,
    comp: u8,
    name: []const u8,

    pub fn read(bytes: []const u8) Error!UImage {
        if (bytes.len < UIMAGE_HEADER) return Error.TruncatedImage;
        const raw_name = bytes[32..64];
        return .{
            .hcrc = be32(bytes, 4),
            .time = be32(bytes, 8),
            .size = be32(bytes, 12),
            .load = be32(bytes, 16),
            .ep = be32(bytes, 20),
            .dcrc = be32(bytes, 24),
            .os = bytes[28],
            .arch = bytes[29],
            .kind = bytes[30],
            .comp = bytes[31],
            .name = raw_name[0 .. std.mem.indexOfScalar(u8, raw_name, 0) orelse raw_name.len],
        };
    }

    /// The header CRC32: over the 64 bytes with the CRC field zeroed.
    pub fn headerCrc(bytes: []const u8) u32 {
        var h = std.hash.Crc32.init();
        h.update(bytes[0..4]);
        h.update(&.{ 0, 0, 0, 0 });
        h.update(bytes[8..UIMAGE_HEADER]);
        return h.final();
    }
};

pub fn compressionName(c: u8) []const u8 {
    return switch (c) {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        else => "unknown",
    };
}

pub fn uimageArchName(a: u8) []const u8 {
    return switch (a) {
        2 => "arm",
        3 => "x86",
        5 => "mips",
        22 => "arm64",
        24 => "x86_64",
        26 => "riscv",
        else => "other",
    };
}

pub fn uimageTypeName(t: u8) []const u8 {
    return switch (t) {
        1 => "standalone",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flat_dt",
        14 => "kernel_noload",
        else => "other",
    };
}

pub fn uimageOsName(o: u8) []const u8 {
    return switch (o) {
        5 => "linux",
        17 => "u-boot",
        19 => "rtems",
        20 => "artos",
        21 => "unity",
        else => "other",
    };
}

/// Does an image for `arch` (uImage `ih_arch` or the FIT `arch` string)
/// run on the frontend `want`?
fn archFits(want: ?loader.ElfArch, ua: ?u8, fa: ?[]const u8) bool {
    const w = want orelse return true;
    const name: []const u8 = if (ua) |a| uimageArchName(a) else (fa orelse return true);
    return switch (w) {
        .arm => std.mem.eql(u8, name, "arm"),
        .aarch64 => std.mem.eql(u8, name, "arm64"),
        .mips, .mipsel => std.mem.eql(u8, name, "mips"),
        .riscv32, .riscv64 => std.mem.eql(u8, name, "riscv"),
        .x86 => std.mem.eql(u8, name, "x86") or std.mem.eql(u8, name, "x86_64"),
        .xtensa => std.mem.eql(u8, name, "xtensa"),
    };
}

/// Decompress `data` by U-Boot's compression name, or copy it: the
/// caller owns the result.
fn decompress(gpa: Allocator, comp: []const u8, data: []const u8, diag: ?*Diagnostic) ![]u8 {
    if (std.mem.eql(u8, comp, "none")) return gpa.dupe(u8, data);
    if (std.mem.eql(u8, comp, "gzip")) return gunzip(gpa, data);
    if (diag) |d| d.detail = comp;
    return Error.UnsupportedCompression;
}

pub fn parseUimage(gpa: Allocator, bytes: []const u8, base: u64, arch: ?loader.ElfArch, diag: ?*Diagnostic) !loader.Image {
    const h = try UImage.read(bytes);
    if (UImage.headerCrc(bytes) != h.hcrc) return Error.HeaderCrcMismatch;
    if (h.size > bytes.len - UIMAGE_HEADER) return Error.TruncatedImage;
    const data = bytes[UIMAGE_HEADER..][0..h.size];
    if (std.hash.Crc32.hash(data) != h.dcrc) return Error.DataCrcMismatch;
    if (!archFits(arch, h.arch, null)) {
        if (diag) |d| d.detail = uimageArchName(h.arch);
        return loader.Error.WrongMachine;
    }
    var payload = data;
    switch (h.kind) {
        1, 2, 3, 5, 8, 14 => {},
        // Multi-file: a zero-terminated table of big-endian sizes, then
        // each file on 4 bytes. The first is the kernel.
        4 => {
            var n: usize = 0;
            while (true) : (n += 1) {
                if (4 * (n + 1) > data.len) return Error.BadHeader;
                if (be32(data, 4 * n) == 0) break;
            }
            const first = be32(data, 0);
            const at = 4 * (n + 1);
            if (n == 0 or first > data.len - at) return Error.BadHeader;
            payload = data[at..][0..first];
        },
        else => {
            if (diag) |d| d.detail = uimageTypeName(h.kind);
            return Error.UnsupportedImageType;
        },
    }
    const out = try decompress(gpa, compressionName(h.comp), payload, diag);
    var b = Builder{ .gpa = gpa };
    defer b.deinit();
    // kernel_noload runs where it is put: --base, its entry kept relative.
    const load: u64 = if (h.kind == 14) base else h.load;
    const entry: u64 = if (h.kind == 14) base +% (h.ep -% h.load) else h.ep;
    try b.addOwned(load, out);
    return b.finish(entry, .uimage);
}

// ---------------------------------------------------------------------------
// FIT

/// A FIT image's sub-image, as found in `/images`.
pub const FitImage = struct {
    name: []const u8,
    kind: []const u8 = "",
    arch: ?[]const u8 = null,
    os: []const u8 = "",
    comp: []const u8 = "none",
    load: ?u64 = null,
    entry: ?u64 = null,
    /// The stored (possibly compressed) bytes.
    data: []const u8,
    /// How many hash nodes were checked.
    hashes: u32 = 0,

    pub fn read(f: fdt.Fdt, file: []const u8, node: fdt.Fdt.Node, diag: ?*Diagnostic) !FitImage {
        errdefer if (diag) |d| {
            if (d.detail.len == 0) d.detail = node.name;
        };
        var img = FitImage{ .name = node.name, .data = &.{} };
        if (try f.prop(node, "type")) |v| img.kind = fdt.str(v) orelse "";
        if (try f.prop(node, "arch")) |v| img.arch = fdt.str(v);
        if (try f.prop(node, "os")) |v| img.os = fdt.str(v) orelse "";
        if (try f.prop(node, "compression")) |v| img.comp = fdt.str(v) orelse "none";
        if (try f.prop(node, "load")) |v| img.load = fdt.cells(v) orelse return Error.BadFit;
        if (try f.prop(node, "entry")) |v| img.entry = fdt.cells(v) orelse return Error.BadFit;
        if (try f.prop(node, "data")) |v| {
            img.data = v;
        } else {
            // External data: `data-position` from the start of the file, or
            // `data-offset` from the end of the tree (on 4 bytes).
            const size = fdt.cells((try f.prop(node, "data-size")) orelse return Error.BadFit) orelse return Error.BadFit;
            const start: u64 = if (try f.prop(node, "data-position")) |v|
                fdt.cells(v) orelse return Error.BadFit
            else if (try f.prop(node, "data-offset")) |v|
                std.math.add(u64, (f.totalSize() + 3) & ~@as(u64, 3), fdt.cells(v) orelse return Error.BadFit) catch return Error.TruncatedImage
            else
                return Error.BadFit;
            img.data = try cursor.Bytes(Error.TruncatedImage).init(file).at(start, size);
        }
        // Hash nodes ("hash-1", "hash@1"): checked over the stored bytes.
        var it = f.items(node);
        while (try it.next()) |item| {
            const h = switch (item) {
                .node => |n| n,
                .prop => continue,
            };
            if (!std.mem.startsWith(u8, h.name, "hash")) continue;
            const algo = fdt.str((try f.prop(h, "algo")) orelse continue) orelse continue;
            const value = (try f.prop(h, "value")) orelse continue;
            if (!try hashMatches(algo, img.data, value)) {
                if (diag) |d| d.detail = node.name;
                return Error.HashMismatch;
            }
            img.hashes += 1;
        }
        return img;
    }
};

/// Check one hash node; an algorithm ladybug does not know is skipped
/// (counted as a match).
fn hashMatches(algo: []const u8, data: []const u8, value: []const u8) !bool {
    if (std.mem.eql(u8, algo, "crc32")) {
        if (value.len != 4) return Error.BadFit;
        return std.hash.Crc32.hash(data) == be32(value, 0);
    }
    inline for (.{ .{ "sha1", std.crypto.hash.Sha1 }, .{ "sha256", std.crypto.hash.sha2.Sha256 }, .{ "md5", std.crypto.hash.Md5 } }) |e| {
        if (std.mem.eql(u8, algo, e[0])) {
            var d: [e[1].digest_length]u8 = undefined;
            e[1].hash(data, &d, .{});
            if (value.len != d.len) return Error.BadFit;
            return std.mem.eql(u8, &d, value);
        }
    }
    return true;
}

/// The FIT configuration to boot: `/configurations`'s `default`, or its
/// first. Null if the tree has no configurations.
pub fn fitConfig(f: fdt.Fdt) !?fdt.Fdt.Node {
    const confs = (try f.path("/configurations")) orelse return null;
    if (try f.prop(confs, "default")) |v| {
        const name = fdt.str(v) orelse return Error.BadFit;
        return (try f.child(confs, name)) orelse Error.MissingImage;
    }
    var it = f.items(confs);
    while (try it.next()) |item| switch (item) {
        .node => |n| return n,
        .prop => {},
    };
    return null;
}

pub fn parseFit(gpa: Allocator, bytes: []const u8, arch: ?loader.ElfArch, diag: ?*Diagnostic) !loader.Image {
    const f = fdt.Fdt.init(bytes) catch return Error.BadFit;
    const images = (try f.path("/images")) orelse return Error.BadFit;
    var b = Builder{ .gpa = gpa };
    defer b.deinit();

    // The images to load: the configuration's kernel (or firmware, or its
    // first loadable) first, since its entry is the image's; then its fdt,
    // ramdisk and loadables. With no configurations, the first kernel or
    // firmware image.
    var names: [16][]const u8 = undefined;
    var n: usize = 0;
    if (try fitConfig(f)) |conf| {
        for ([_][]const u8{ "kernel", "firmware", "loadables", "fdt", "ramdisk" }) |key| {
            const v = (try f.prop(conf, key)) orelse continue;
            var i: usize = 0;
            while (fdt.strAt(v, i)) |name| : (i += 1) {
                if (n == names.len) break;
                if (name.len == 0) continue;
                names[n] = name;
                n += 1;
            }
        }
    } else {
        var it = f.items(images);
        while (try it.next()) |item| switch (item) {
            .node => |node| {
                const t = fdt.str((try f.prop(node, "type")) orelse continue) orelse continue;
                if (std.mem.eql(u8, t, "kernel") or std.mem.eql(u8, t, "firmware") or std.mem.eql(u8, t, "standalone")) {
                    names[0] = node.name;
                    n = 1;
                    break;
                }
            },
            .prop => {},
        };
    }
    if (n == 0) return Error.MissingImage;

    var entry: ?u64 = null;
    for (names[0..n], 0..) |name, i| {
        const node = (try f.child(images, name)) orelse {
            if (diag) |d| d.detail = name;
            return Error.MissingImage;
        };
        const img = try FitImage.read(f, bytes, node, diag);
        const main = i == 0;
        if (main and !archFits(arch, null, img.arch)) {
            if (diag) |d| d.detail = img.arch orelse "";
            return loader.Error.WrongMachine;
        }
        const load = img.load orelse {
            // A device tree or ramdisk with no load address stays where it
            // is in U-Boot; nothing to place here.
            if (!main) continue;
            if (diag) |d| d.detail = name;
            return Error.MissingLoadAddress;
        };
        if (main) entry = img.entry orelse load;
        try b.addOwned(load, try decompress(gpa, img.comp, img.data, diag));
    }
    return b.finish(entry, .fit);
}

// ---------------------------------------------------------------------------
// Android boot images

const ANDROID_MAGIC = "ANDROID!";

/// The v0-v2 boot image header, decoded.
pub const AndroidHeader = struct {
    kernel_size: u32,
    kernel_addr: u32,
    ramdisk_size: u32,
    ramdisk_addr: u32,
    second_size: u32,
    second_addr: u32,
    tags_addr: u32,
    page_size: u32,
    version: u32,
    name: []const u8,
    cmdline: []const u8,
    recovery_dtbo_size: u32 = 0,
    recovery_dtbo_offset: u64 = 0,
    dtb_size: u32 = 0,
    dtb_addr: u64 = 0,

    pub fn read(b: []const u8) Error!AndroidHeader {
        if (b.len < 1632) return Error.TruncatedImage;
        var h = AndroidHeader{
            .kernel_size = le32(b, 8),
            .kernel_addr = le32(b, 12),
            .ramdisk_size = le32(b, 16),
            .ramdisk_addr = le32(b, 20),
            .second_size = le32(b, 24),
            .second_addr = le32(b, 28),
            .tags_addr = le32(b, 32),
            .page_size = le32(b, 36),
            .version = le32(b, 40),
            .name = cstr(b[48..64]),
            .cmdline = cstr(b[64..576]),
        };
        if (h.version > 2) return Error.UnsupportedVersion;
        if (h.version >= 1) {
            if (b.len < 1648) return Error.TruncatedImage;
            h.recovery_dtbo_size = le32(b, 1632);
            h.recovery_dtbo_offset = std.mem.readInt(u64, b[1636..1644], .little);
        }
        if (h.version >= 2) {
            if (b.len < 1660) return Error.TruncatedImage;
            h.dtb_size = le32(b, 1648);
            h.dtb_addr = std.mem.readInt(u64, b[1652..1660], .little);
        }
        if (h.page_size < 512 or h.page_size > 65536 or !std.math.isPowerOfTwo(h.page_size)) return Error.BadHeader;
        return h;
    }
};

fn cstr(b: []const u8) []const u8 {
    return b[0 .. std.mem.indexOfScalar(u8, b, 0) orelse b.len];
}

pub fn parseAndroid(gpa: Allocator, bytes: []const u8, diag: ?*Diagnostic) !loader.Image {
    _ = diag;
    const h = try AndroidHeader.read(bytes);
    var b = Builder{ .gpa = gpa };
    defer b.deinit();
    // Header page, then kernel, ramdisk, second stage, recovery dtbo, dtb,
    // each rounded up to the page size.
    const page: u64 = h.page_size;
    var off: u64 = page;
    const parts = [_]struct { size: u32, addr: u64, gz: bool }{
        .{ .size = h.kernel_size, .addr = h.kernel_addr, .gz = true },
        .{ .size = h.ramdisk_size, .addr = h.ramdisk_addr, .gz = false },
        .{ .size = h.second_size, .addr = h.second_addr, .gz = false },
        .{ .size = h.recovery_dtbo_size, .addr = 0, .gz = false },
        .{ .size = h.dtb_size, .addr = h.dtb_addr, .gz = false },
    };
    for (parts, 0..) |p, i| {
        if (p.size == 0) continue;
        if (off > bytes.len or p.size > bytes.len - off) return Error.TruncatedImage;
        const data = bytes[@intCast(off)..][0..p.size];
        off += (p.size + page - 1) / page * page;
        if (i == 3) continue; // the recovery dtbo has no address
        // A compressed kernel (Image.gz) is what the bootloader inflates.
        if (p.gz and isGzip(data)) try b.addOwned(p.addr, try gunzip(gpa, data)) else try b.add(p.addr, data);
    }
    if (h.kernel_size == 0) return Error.MissingImage;
    return b.finish(h.kernel_addr, .android);
}

// ---------------------------------------------------------------------------
// Describing a file (`ladybug inspect`)

/// The format's own header fields, a line each, indented by two spaces.
pub fn describe(w: *std.Io.Writer, bytes: []const u8, format: loader.Format) !void {
    switch (format) {
        .uimage => {
            const h = UImage.read(bytes) catch return;
            try w.print("  name \"{s}\", os {s}, arch {s}, type {s}, compression {s}\n", .{ h.name, uimageOsName(h.os), uimageArchName(h.arch), uimageTypeName(h.kind), compressionName(h.comp) });
            const hok = UImage.headerCrc(bytes) == h.hcrc;
            const dok = h.size <= bytes.len - UIMAGE_HEADER and std.hash.Crc32.hash(bytes[UIMAGE_HEADER..][0..h.size]) == h.dcrc;
            try w.print("  load 0x{x:0>8}, entry 0x{x:0>8}, {d} bytes of data; header CRC {s}, data CRC {s}\n", .{ h.load, h.ep, h.size, if (hok) "ok" else "BAD", if (dok) "ok" else "BAD" });
        },
        .fit => {
            const f = fdt.Fdt.init(bytes) catch return;
            const images = (f.path("/images") catch return) orelse return;
            if (fitConfig(f) catch null) |conf| try w.print("  configuration {s}\n", .{conf.name});
            var it = f.items(images);
            while (it.next() catch null) |item| switch (item) {
                .node => |node| {
                    var d = Diagnostic{};
                    if (FitImage.read(f, bytes, node, &d)) |img| {
                        try w.print("  image {s}: type {s}, arch {s}, compression {s}, {d} bytes, {d} hash(es) ok", .{ img.name, img.kind, img.arch orelse "-", img.comp, img.data.len, img.hashes });
                        if (img.load) |l| try w.print(", load 0x{x}", .{l});
                        if (img.entry) |e| try w.print(", entry 0x{x}", .{e});
                        try w.writeAll("\n");
                    } else |e| try w.print("  image {s}: {t}\n", .{ node.name, e });
                },
                .prop => {},
            };
        },
        .android => {
            const h = AndroidHeader.read(bytes) catch return;
            try w.print("  header v{d}, page size {d}, name \"{s}\", cmdline \"{s}\"\n", .{ h.version, h.page_size, h.name, h.cmdline });
            try w.print("  kernel {d} bytes at 0x{x:0>8}, ramdisk {d} at 0x{x:0>8}, second {d} at 0x{x:0>8}, tags at 0x{x:0>8}\n", .{ h.kernel_size, h.kernel_addr, h.ramdisk_size, h.ramdisk_addr, h.second_size, h.second_addr, h.tags_addr });
            if (h.version >= 2) try w.print("  dtb {d} bytes at 0x{x:0>8}\n", .{ h.dtb_size, h.dtb_addr });
        },
        else => {},
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn expectSeg(img: loader.Image, i: usize, addr: u64, data: []const u8) !void {
    try testing.expectEqual(addr, img.segments[i].addr);
    try testing.expectEqualSlices(u8, data, img.segments[i].data);
}

test "Intel HEX: data, extended addresses and the entry" {
    const text =
        \\:020000040800F2
        \\:0400000001020304F2
        \\:0400040005060708DE
        \\:020000021000EC
        \\:02000000AABB99
        \\:0400000508000101ED
        \\:00000001FF
        \\
    ;
    var img = try parseIhex(testing.allocator, text, null);
    defer img.deinit();
    try testing.expectEqual(loader.Format.ihex, img.format);
    try testing.expectEqual(2, img.segments.len);
    // Two adjacent records merge into one segment.
    try expectSeg(img, 0, 0x0800_0000, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    // A segment base is << 4.
    try expectSeg(img, 1, 0x10000, &.{ 0xaa, 0xbb });
    try testing.expectEqual(0x0800_0101, img.entry);
}

test "Intel HEX: a start segment address is CS:IP" {
    var img = try parseIhex(testing.allocator, ":0100000000FF\n:040000031000004C9D\n:00000001FF\n", null);
    defer img.deinit();
    try testing.expectEqual(0x1004c, img.entry);
}

test "Intel HEX: malformed files are named errors with a line" {
    var d = Diagnostic{};
    try testing.expectError(Error.BadChecksum, parseIhex(testing.allocator, ":0100000000FF\n:0100000000FE\n:00000001FF\n", &d));
    try testing.expectEqual(2, d.line);
    try testing.expectError(Error.TruncatedRecord, parseIhex(testing.allocator, ":04000000010203\n", null));
    try testing.expectError(Error.MissingEndRecord, parseIhex(testing.allocator, ":0100000000FF\n", null));
    try testing.expectError(Error.BadRecord, parseIhex(testing.allocator, ":01000000zzFF\n:00000001FF\n", null));
    try testing.expectError(Error.BadRecord, parseIhex(testing.allocator, "0100000000FF\n", null));
    try testing.expectError(Error.BadRecord, parseIhex(testing.allocator, ":0000000AF6\n", null));
    try testing.expectError(loader.Error.NoLoadableSegments, parseIhex(testing.allocator, ":00000001FF\n", null));
}

test "S-records: S1/S2/S3 data and the S7 entry" {
    const text =
        \\S00600004844521B
        \\S107000001020304EE
        \\S20801000005060708DC
        \\S3090200000009AABBCCBA
        \\S70500001234B4
        \\
    ;
    var img = try parseSrec(testing.allocator, text, null);
    defer img.deinit();
    try testing.expectEqual(loader.Format.srec, img.format);
    try testing.expectEqual(3, img.segments.len);
    try expectSeg(img, 0, 0, &.{ 1, 2, 3, 4 });
    try expectSeg(img, 1, 0x10000, &.{ 5, 6, 7, 8 });
    try expectSeg(img, 2, 0x2000000, &.{ 9, 0xaa, 0xbb, 0xcc });
    try testing.expectEqual(0x1234, img.entry);
}

test "S-records: malformed files are named errors" {
    var d = Diagnostic{};
    try testing.expectError(Error.BadChecksum, parseSrec(testing.allocator, "S107000001020304EF\nS9030000FC\n", &d));
    try testing.expectEqual(1, d.line);
    try testing.expectError(Error.TruncatedRecord, parseSrec(testing.allocator, "S107000001\n", null));
    try testing.expectError(Error.MissingEndRecord, parseSrec(testing.allocator, "S107000001020304EE\n", null));
    try testing.expectError(Error.BadRecord, parseSrec(testing.allocator, "S4030000FC\n", null));
}

test "detection by content" {
    try testing.expectEqual(loader.Format.ihex, detect(":00000001FF\n"));
    try testing.expectEqual(loader.Format.srec, detect("S00600004844521B\n"));
    try testing.expectEqual(loader.Format.flat, detect("hello, world"));
    try testing.expectEqual(loader.Format.flat, detect(&.{ 0x00, 0x20, 0x00, 0x20, 0xc1, 0x00 }));
    try testing.expectEqual(loader.Format.elf32, detect("\x7fELF\x01"));
}

/// A uImage around `payload` (already compressed if `comp` says so).
fn buildUimage(gpa: Allocator, payload: []const u8, load: u32, ep: u32, arch: u8, kind: u8, comp: u8) ![]u8 {
    const out = try gpa.alloc(u8, UIMAGE_HEADER + payload.len);
    @memset(out[0..UIMAGE_HEADER], 0);
    std.mem.writeInt(u32, out[0..4], UIMAGE_MAGIC, .big);
    std.mem.writeInt(u32, out[12..16], @intCast(payload.len), .big);
    std.mem.writeInt(u32, out[16..20], load, .big);
    std.mem.writeInt(u32, out[20..24], ep, .big);
    std.mem.writeInt(u32, out[24..28], std.hash.Crc32.hash(payload), .big);
    out[28] = 5;
    out[29] = arch;
    out[30] = kind;
    out[31] = comp;
    @memcpy(out[32..36], "test");
    @memcpy(out[UIMAGE_HEADER..], payload);
    std.mem.writeInt(u32, out[4..8], UImage.headerCrc(out), .big);
    return out;
}

fn gzipBytes(gpa: Allocator, data: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = try .initCapacity(gpa, 64);
    errdefer aw.deinit();
    var buf: [flate.max_window_len]u8 = undefined;
    var c = try flate.Compress.init(&aw.writer, &buf, .gzip, .default);
    try c.writer.writeAll(data);
    try c.finish();
    return aw.toOwnedSlice();
}

test "uImage: load and entry taken, gzip inflated, CRCs checked" {
    const gpa = testing.allocator;
    const raw = try gpa.dupe(u8, "the kernel " ** 20);
    defer gpa.free(raw);
    const u = try buildUimage(gpa, raw, 0x8000, 0x8040, 2, 2, 0);
    defer gpa.free(u);
    try testing.expectEqual(loader.Format.uimage, detect(u));
    var img = try parseUimage(gpa, u, 0, .arm, null);
    defer img.deinit();
    try expectSeg(img, 0, 0x8000, raw);
    try testing.expectEqual(0x8040, img.entry);

    const gz = try gzipBytes(gpa, raw);
    defer gpa.free(gz);
    const ug = try buildUimage(gpa, gz, 0x8000, 0x8000, 2, 2, 1);
    defer gpa.free(ug);
    var img2 = try parseUimage(gpa, ug, 0, .arm, null);
    defer img2.deinit();
    try expectSeg(img2, 0, 0x8000, raw);

    // The wrong architecture, a corrupt header, corrupt data.
    try testing.expectError(loader.Error.WrongMachine, parseUimage(gpa, u, 0, .mips, null));
    const bad = try gpa.dupe(u8, u);
    defer gpa.free(bad);
    bad[40] ^= 1;
    try testing.expectError(Error.HeaderCrcMismatch, parseUimage(gpa, bad, 0, null, null));
    @memcpy(bad, u);
    bad[bad.len - 1] ^= 1;
    try testing.expectError(Error.DataCrcMismatch, parseUimage(gpa, bad, 0, null, null));
    try testing.expectError(Error.TruncatedImage, parseUimage(gpa, u[0 .. u.len - 1], 0, null, null));

    // lzma is named and refused.
    const ul = try buildUimage(gpa, raw, 0x8000, 0x8000, 2, 2, 3);
    defer gpa.free(ul);
    var d = Diagnostic{};
    try testing.expectError(Error.UnsupportedCompression, parseUimage(gpa, ul, 0, null, &d));
    try testing.expectEqualStrings("lzma", d.detail);

    // A gzip stream with a corrupt trailer CRC.
    const gzbad = try gpa.dupe(u8, gz);
    defer gpa.free(gzbad);
    gzbad[gzbad.len - 6] ^= 0xff;
    const ugb = try buildUimage(gpa, gzbad, 0x8000, 0x8000, 2, 2, 1);
    defer gpa.free(ugb);
    try testing.expectError(Error.BadGzip, parseUimage(gpa, ugb, 0, null, null));
}

test "uImage: a multi-file image loads its first file" {
    const gpa = testing.allocator;
    const payload = "\x00\x00\x00\x05\x00\x00\x00\x02\x00\x00\x00\x00hello\x00\x00\x00hi";
    const u = try buildUimage(gpa, payload, 0x1000, 0x1000, 2, 4, 0);
    defer gpa.free(u);
    var img = try parseUimage(gpa, u, 0, null, null);
    defer img.deinit();
    try expectSeg(img, 0, 0x1000, "hello");
}

fn buildFit(gpa: Allocator, kernel: []const u8, comp: []const u8, crc: u32, external: bool) ![]u8 {
    var w = fdt.TestWriter{ .gpa = gpa };
    defer w.deinit();
    try w.begin("");
    try w.begin("images");
    try w.begin("kernel-1");
    if (external) {
        try w.propU32("data-offset", 0);
        try w.propU32("data-size", @intCast(kernel.len));
    } else try w.prop("data", kernel);
    try w.propStr("type", "kernel");
    try w.propStr("arch", "arm");
    try w.propStr("compression", comp);
    try w.propU32("load", 0x4000_0000);
    try w.propU32("entry", 0x4000_0010);
    try w.begin("hash-1");
    try w.propStr("algo", "crc32");
    try w.propU32("value", crc);
    try w.end();
    try w.end();
    try w.begin("fdt-1");
    try w.prop("data", "\xd0\x0d\xfe\xed");
    try w.propStr("type", "flat_dt");
    try w.propU32("load", 0x4800_0000);
    try w.end();
    try w.end();
    try w.begin("configurations");
    try w.propStr("default", "conf-1");
    try w.begin("conf-1");
    try w.propStr("kernel", "kernel-1");
    try w.propStr("fdt", "fdt-1");
    try w.end();
    try w.end();
    try w.end();
    const tree = try w.finish();
    if (!external) return tree;
    defer gpa.free(tree);
    const at = (tree.len + 3) & ~@as(usize, 3);
    const out = try gpa.alloc(u8, at + kernel.len);
    @memset(out, 0);
    @memcpy(out[0..tree.len], tree);
    @memcpy(out[at..], kernel);
    return out;
}

test "FIT: the default configuration's kernel and fdt, hashes checked" {
    const gpa = testing.allocator;
    const k = "kernel bytes, a few of them";
    for ([_]bool{ false, true }) |external| {
        const fit = try buildFit(gpa, k, "none", std.hash.Crc32.hash(k), external);
        defer gpa.free(fit);
        try testing.expectEqual(loader.Format.fit, detect(fit));
        var img = try parseFit(gpa, fit, .arm, null);
        defer img.deinit();
        try testing.expectEqual(2, img.segments.len);
        try expectSeg(img, 0, 0x4000_0000, k);
        try expectSeg(img, 1, 0x4800_0000, "\xd0\x0d\xfe\xed");
        try testing.expectEqual(0x4000_0010, img.entry);
    }
    const bad = try buildFit(gpa, k, "none", 1234, false);
    defer gpa.free(bad);
    var d = Diagnostic{};
    try testing.expectError(Error.HashMismatch, parseFit(gpa, bad, .arm, &d));
    try testing.expectEqualStrings("kernel-1", d.detail);
    const good = try buildFit(gpa, k, "none", std.hash.Crc32.hash(k), false);
    defer gpa.free(good);
    try testing.expectError(loader.Error.WrongMachine, parseFit(gpa, good, .riscv32, null));

    const gz = try gzipBytes(gpa, k);
    defer gpa.free(gz);
    const fz = try buildFit(gpa, gz, "gzip", std.hash.Crc32.hash(gz), true);
    defer gpa.free(fz);
    var img = try parseFit(gpa, fz, .arm, null);
    defer img.deinit();
    try expectSeg(img, 0, 0x4000_0000, k);
    const fl = try buildFit(gpa, k, "lzo", std.hash.Crc32.hash(k), false);
    defer gpa.free(fl);
    try testing.expectError(Error.UnsupportedCompression, parseFit(gpa, fl, .arm, null));
}

fn buildAndroid(gpa: Allocator, version: u32, kernel: []const u8, ramdisk: []const u8) ![]u8 {
    const page = 2048;
    const pages = 1 + (kernel.len + page - 1) / page + (ramdisk.len + page - 1) / page + 1;
    const out = try gpa.alloc(u8, pages * page);
    @memset(out, 0);
    @memcpy(out[0..8], ANDROID_MAGIC);
    const words = [_]u32{ @intCast(kernel.len), 0x1000_8000, @intCast(ramdisk.len), 0x1100_0000, 0, 0x10f0_0000, 0x1000_0100, page, version };
    for (words, 0..) |v, i| std.mem.writeInt(u32, out[8 + 4 * i ..][0..4], v, .little);
    @memcpy(out[48..52], "test");
    @memcpy(out[page..][0..kernel.len], kernel);
    const rd_off = page + (kernel.len + page - 1) / page * page;
    @memcpy(out[rd_off..][0..ramdisk.len], ramdisk);
    if (version >= 2) {
        const dtb_off = rd_off + (ramdisk.len + page - 1) / page * page;
        std.mem.writeInt(u32, out[1648..1652], 4, .little);
        std.mem.writeInt(u64, out[1652..1660], 0x1200_0000, .little);
        @memcpy(out[dtb_off..][0..4], "\xd0\x0d\xfe\xed");
    }
    return out;
}

test "Android boot image: kernel, ramdisk and dtb at their addresses" {
    const gpa = testing.allocator;
    for ([_]u32{ 0, 1, 2 }) |v| {
        const a = try buildAndroid(gpa, v, "KERNEL", "RAMDISK");
        defer gpa.free(a);
        try testing.expectEqual(loader.Format.android, detect(a));
        var img = try parseAndroid(gpa, a, null);
        defer img.deinit();
        try testing.expectEqual(@as(usize, if (v >= 2) 3 else 2), img.segments.len);
        try expectSeg(img, 0, 0x1000_8000, "KERNEL");
        try expectSeg(img, 1, 0x1100_0000, "RAMDISK");
        if (v >= 2) try expectSeg(img, 2, 0x1200_0000, "\xd0\x0d\xfe\xed");
        try testing.expectEqual(0x1000_8000, img.entry);
        try testing.expectError(Error.TruncatedImage, parseAndroid(gpa, a[0 .. 2048 + 3], null));
    }
    const a = try buildAndroid(gpa, 3, "K", "R");
    defer gpa.free(a);
    try testing.expectError(Error.UnsupportedVersion, parseAndroid(gpa, a, null));
}

// Every parser over random corruptions and truncations of a valid file:
// an error or an image, never a panic, a leak or a hang.
test "fuzz: the parsers survive corrupt input" {
    const gpa = testing.allocator;
    const k = "kernel " ** 40;
    const gz = try gzipBytes(gpa, k);
    defer gpa.free(gz);
    const seeds = [_][]u8{
        try gpa.dupe(u8, ":020000040800F2\n:0400000001020304F2\n:0400000508000101ED\n:00000001FF\n"),
        try gpa.dupe(u8, "S00600004844521B\nS107000001020304EE\nS3090200000009AABBCCBA\nS70500001234B4\n"),
        try buildUimage(gpa, gz, 0x8000, 0x8000, 2, 2, 1),
        try buildFit(gpa, gz, "gzip", std.hash.Crc32.hash(gz), true),
        try buildAndroid(gpa, 2, gz, "RAMDISK"),
    };
    defer for (seeds) |s| gpa.free(s);
    var prng = std.Random.DefaultPrng.init(0x17);
    const rand = prng.random();
    for (seeds) |seed| {
        const copy = try gpa.alloc(u8, seed.len);
        defer gpa.free(copy);
        for (0..1500) |round| {
            @memcpy(copy, seed);
            var len = copy.len;
            if (round % 3 == 0) len = rand.uintLessThan(usize, copy.len + 1);
            for (0..1 + rand.uintLessThan(usize, 3)) |_| {
                if (len == 0) break;
                const i = rand.uintLessThan(usize, len);
                copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
            }
            const f = copy[0..len];
            var d = Diagnostic{};
            inline for (.{ "ihex", "srec", "uimage", "fit", "android" }) |which| {
                const r = if (comptime std.mem.eql(u8, which, "ihex"))
                    parseIhex(gpa, f, &d)
                else if (comptime std.mem.eql(u8, which, "srec"))
                    parseSrec(gpa, f, &d)
                else if (comptime std.mem.eql(u8, which, "uimage"))
                    parseUimage(gpa, f, 0, null, &d)
                else if (comptime std.mem.eql(u8, which, "fit"))
                    parseFit(gpa, f, null, &d)
                else
                    parseAndroid(gpa, f, &d);
                if (r) |img| {
                    var m = img;
                    m.deinit();
                } else |_| {}
            }
            _ = detect(f);
        }
    }
}

test "a gzip payload cut short is an error, not a panic in the inflater (M32 BUG-3)" {
    // Zig 0.16's std.compress.flate panics on some truncated streams
    // (inflate.zig says where): a uImage with good CRCs over a cut
    // payload reached it.
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x6a1f);
    const rand = prng.random();
    const raw = try gpa.alloc(u8, 3000);
    defer gpa.free(raw);
    for (raw, 0..) |*b, i| b.* = if (i % 7 == 0) rand.int(u8) else "the kernel"[i % 10];
    const gz = try gzipBytes(gpa, raw);
    defer gpa.free(gz);
    for (1..gz.len) |cut| {
        try testing.expectError(Error.BadGzip, gunzip(gpa, gz[0..cut]));
        const u = try buildUimage(gpa, gz[0..cut], 0x8000, 0x8000, 2, 2, 1);
        defer gpa.free(u);
        try testing.expectError(Error.BadGzip, parseUimage(gpa, u, 0, null, null));
    }
    const whole = try gunzip(gpa, gz);
    defer gpa.free(whole);
    try testing.expectEqualSlices(u8, raw, whole);
}

test "a FIT data-offset past the end of the address space is an error (M32 BUG-3)" {
    const gpa = testing.allocator;
    var w = fdt.TestWriter{ .gpa = gpa };
    defer w.deinit();
    try w.begin("");
    try w.begin("images");
    try w.begin("kernel-1");
    try w.prop("data-offset", &[_]u8{0xff} ** 8);
    try w.propU32("data-size", 4);
    try w.propStr("type", "kernel");
    try w.propU32("load", 0x4000_0000);
    try w.end();
    try w.end();
    try w.end();
    const fit = try w.finish();
    defer gpa.free(fit);
    try testing.expectError(Error.TruncatedImage, parseFit(gpa, fit, null, null));
}

test "mutated gzip streams and FIT data offsets: an error or bytes, never a panic" {
    const gpa = testing.allocator;
    const k = "kernel bytes " ** 30;
    const gz = try gzipBytes(gpa, k);
    defer gpa.free(gz);
    const copy = try gpa.dupe(u8, gz);
    defer gpa.free(copy);
    var prng = std.Random.DefaultPrng.init(0x9219);
    const rand = prng.random();
    for (0..600) |round| {
        @memcpy(copy, gz);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| {
            const i = rand.uintLessThan(usize, copy.len);
            copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
        }
        const len = if (round % 2 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
        if (gunzip(gpa, copy[0..len])) |out| gpa.free(out) else |_| {}
    }
    // External data at hostile offsets and sizes.
    const hostile = [_]u64{ 0, 1, 3, 0xffff_fffc, 0xffff_ffff, std.math.maxInt(u64), std.math.maxInt(u64) - 3, 1 << 32 };
    for (hostile) |off| for (hostile) |size| for ([_][]const u8{ "data-offset", "data-position" }) |which| {
        var w = fdt.TestWriter{ .gpa = gpa };
        defer w.deinit();
        try w.begin("");
        try w.begin("images");
        try w.begin("kernel-1");
        var ob: [8]u8 = undefined;
        std.mem.writeInt(u64, &ob, off, .big);
        try w.prop(which, &ob);
        var sb: [8]u8 = undefined;
        std.mem.writeInt(u64, &sb, size, .big);
        try w.prop("data-size", &sb);
        try w.propStr("type", "kernel");
        try w.propU32("load", 0x4000_0000);
        try w.end();
        try w.end();
        try w.end();
        const fit = try w.finish();
        defer gpa.free(fit);
        if (parseFit(gpa, fit, null, null)) |img| {
            var m = img;
            m.deinit();
        } else |_| {}
    };
}
