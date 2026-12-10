//! SquashFS 4.0 (PLAN.md M33 FT-1; the layout of squashfs-tools'
//! squashfs_fs.h, little-endian as every 4.0 image is): the superblock,
//! metadata blocks, the inode and directory tables, data blocks and
//! fragments, with each of the six compressors (decomp.zig). A file whose
//! blocks do not decompress is listed with `bad`; a broken table ends the
//! filesystem with an error.

const std = @import("std");
const types = @import("types.zig");
const decomp = @import("decomp.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const cursor = @import("../../core/cursor.zig");
const Cur = cursor.Bytes(Error.Truncated);

pub const magic = "hsqs";
const metadata_max = 8192;
const no_fragment: u32 = 0xffffffff;
const max_depth = 128;
/// PATH_MAX: a longer path is not one a kernel made, and building every
/// entry's path under a deep tree of long names is quadratic.
const max_path = 4096;

const Super = struct {
    inodes: u32,
    block_size: u32,
    fragments: u32,
    method: decomp.Method,
    flags: u16,
    root: u64,
    bytes_used: u64,
    inode_table: u64,
    dir_table: u64,
    fragment_table: u64,
};

fn method(id: u16) ?decomp.Method {
    return switch (id) {
        1 => .zlib,
        2 => .lzma,
        3 => .lzo,
        4 => .xz,
        5 => .lz4,
        6 => .zstd,
        else => null,
    };
}

const Fs = struct {
    ctx: *Ctx,
    c: Cur,
    sb: Super,
    /// Decompressed metadata blocks by their offset in the image.
    meta: std.AutoHashMapUnmanaged(u64, Meta) = .empty,
    frags: std.AutoHashMapUnmanaged(u32, []const u8) = .empty,
    b: types.Builder,
    visited: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// One data block's worth, shared by every file.
    scratch: []u8 = &.{},

    const Meta = struct { data: []const u8, next: u64 };

    /// The metadata block at `at`: its bytes and where the next starts.
    fn block(fs: *Fs, at: u64) Error!Meta {
        if (fs.meta.get(at)) |m| return m;
        const hdr = try fs.c.int(u16, at, .little);
        const len: u64 = hdr & 0x7fff;
        const raw = try fs.c.at(at + 2, len);
        var bytes: []const u8 = raw;
        if (hdr & 0x8000 == 0) {
            // Each block is decompressed once (cached), its 8 KiB charged:
            // a few bytes of input can name thousands of them.
            try fs.ctx.budget.take(metadata_max);
            const out = try fs.ctx.arena.alloc(u8, metadata_max);
            const n = decomp.block(fs.ctx.gpa, fs.sb.method, raw, out, true) catch |e| return switch (e) {
                error.OutOfMemory => e,
                else => Error.Corrupt,
            };
            bytes = out[0..n];
        } else if (len > metadata_max) return Error.Corrupt;
        const m = Meta{ .data = bytes, .next = at + 2 + len };
        try fs.meta.put(fs.ctx.arena, at, m);
        return m;
    }

    /// A reader of the metadata stream from block `at`, `off` bytes in.
    const Stream = struct {
        fs: *Fs,
        at: u64,
        off: usize,

        fn read(s: *Stream, dst: []u8) Error!void {
            var done: usize = 0;
            var guard: usize = 0;
            while (done < dst.len) {
                const m = try s.fs.block(s.at);
                if (s.off >= m.data.len) {
                    if (s.off > m.data.len or m.data.len == 0) return Error.Corrupt;
                    s.at = m.next;
                    s.off = 0;
                    guard += 1;
                    if (guard > 1 << 16) return Error.Corrupt;
                    continue;
                }
                const n = @min(dst.len - done, m.data.len - s.off);
                @memcpy(dst[done..][0..n], m.data[s.off..][0..n]);
                done += n;
                s.off += n;
            }
        }

        fn int(s: *Stream, comptime T: type) Error!T {
            var buf: [@sizeOf(T)]u8 = undefined;
            try s.read(&buf);
            return std.mem.readInt(T, &buf, .little);
        }

        fn bytes(s: *Stream, n: usize) Error![]u8 {
            if (n > 1 << 24) return Error.Corrupt;
            // A symlink's target, a name: many entries may read the same.
            try s.fs.ctx.budget.take(n);
            const buf = try s.fs.ctx.arena.alloc(u8, n);
            try s.read(buf);
            return buf;
        }
    };

    fn stream(fs: *Fs, table: u64, ref: u64) Error!Stream {
        const blk = std.math.add(u64, table, ref >> 16) catch return Error.Corrupt;
        return .{ .fs = fs, .at = blk, .off = @intCast(ref & 0xffff) };
    }

    /// A data block (or fragment block) of `want` bytes out.
    fn data(fs: *Fs, at: u64, word: u32, want: usize, out: []u8) Error!void {
        const len: u64 = word & 0xffffff;
        if (len == 0) {
            @memset(out[0..want], 0);
            return;
        }
        const raw = try fs.c.at(at, len);
        if (word & (1 << 24) != 0) {
            if (raw.len < want) return Error.Corrupt;
            @memcpy(out[0..want], raw[0..want]);
            return;
        }
        const n = decomp.block(fs.ctx.gpa, fs.sb.method, raw, out, true) catch |e| return switch (e) {
            error.OutOfMemory => e,
            else => Error.Corrupt,
        };
        if (n < want) return Error.Corrupt;
    }

    fn fragment(fs: *Fs, idx: u32) Error![]const u8 {
        if (fs.frags.get(idx)) |f| return f;
        if (idx >= fs.sb.fragments) return Error.Corrupt;
        // The table: u64 locations of metadata blocks of 512 entries each.
        const at = cursor.entry(fs.sb.fragment_table, idx / 512, 8) orelse return Error.Corrupt;
        const loc = try fs.c.int(u64, at, .little);
        var s = Stream{ .fs = fs, .at = loc, .off = @as(usize, idx % 512) * 16 };
        const start = try s.int(u64);
        const word = try s.int(u32);
        const raw = try fs.c.at(start, word & 0xffffff);
        // A fragment block's length is what it decompresses to. Each is
        // decompressed once (cached), its block charged.
        const got = if (word & (1 << 24) != 0) raw[0..@min(raw.len, fs.sb.block_size)] else blk: {
            try fs.ctx.budget.take(fs.sb.block_size);
            const out = try fs.ctx.arena.alloc(u8, fs.sb.block_size);
            const m = decomp.block(fs.ctx.gpa, fs.sb.method, raw, out, true) catch |e| return switch (e) {
                error.OutOfMemory => e,
                else => Error.Corrupt,
            };
            break :blk out[0..m];
        };
        try fs.frags.put(fs.ctx.arena, idx, got);
        return got;
    }

    /// A regular file's contents, or why not.
    fn file(fs: *Fs, s: *Stream, ext: bool) Error!struct { data: []const u8, bad: ?[]const u8 } {
        var start: u64 = 0;
        var size: u64 = 0;
        var frag: u32 = 0;
        var frag_off: u32 = 0;
        if (ext) {
            start = try s.int(u64);
            size = try s.int(u64);
            _ = try s.int(u64); // sparse
            _ = try s.int(u32); // links
            frag = try s.int(u32);
            frag_off = try s.int(u32);
            _ = try s.int(u32); // xattr
        } else {
            start = try s.int(u32);
            frag = try s.int(u32);
            frag_off = try s.int(u32);
            size = try s.int(u32);
        }
        const bs: u64 = fs.sb.block_size;
        // A size of 2^64 - 1 is a declared number: no arithmetic on it
        // that can overflow (PLAN.md M33 FT-1's proofreading).
        const tail_block = frag == no_fragment and size % bs != 0;
        const nblocks: u64 = size / bs + @intFromBool(tail_block);
        if (nblocks > 1 << 22) return Error.Corrupt;
        try fs.ctx.budget.take(size);
        const out = try fs.ctx.arena.alloc(u8, @intCast(size));
        const words = try fs.ctx.gpa.alloc(u32, @intCast(nblocks));
        defer fs.ctx.gpa.free(words);
        for (words) |*w| w.* = try s.int(u32);
        var bad: ?[]const u8 = null;
        var at = start;
        var pos: u64 = 0;
        if (fs.scratch.len == 0) fs.scratch = try fs.ctx.arena.alloc(u8, @intCast(bs));
        const scratch = fs.scratch;
        for (words, 0..) |w, i| {
            const want: usize = @intCast(@min(bs, size - pos));
            fs.data(at, w, want, scratch) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => {
                    bad = try fs.b.print("block {d} corrupt", .{i});
                    break;
                },
            };
            @memcpy(out[@intCast(pos)..][0..want], scratch[0..want]);
            pos += want;
            at = std.math.add(u64, at, w & 0xffffff) catch {
                bad = try fs.b.print("block {d} past the image", .{i + 1});
                break;
            };
        }
        if (bad == null and pos < size) {
            const tail: usize = @intCast(size - pos);
            if (frag == no_fragment) {
                bad = "short";
            } else if (fs.fragment(frag)) |f| {
                if (frag_off > f.len or tail > f.len - frag_off) {
                    bad = "fragment short";
                } else @memcpy(out[@intCast(pos)..], f[frag_off..][0..tail]);
            } else |e| switch (e) {
                error.OutOfMemory => return e,
                else => bad = "fragment corrupt",
            }
        }
        return .{ .data = if (bad == null) out else "", .bad = bad };
    }

    fn dev(raw: u32) struct { u32, u32 } {
        return .{ (raw & 0xfff00) >> 8, (raw & 0xff) | ((raw >> 12) & 0xfff00) };
    }

    /// The inode at `ref`, named `path`; a directory's children after it.
    fn inode(fs: *Fs, ref: u64, path: []const u8, depth: usize) Error!void {
        if (depth > max_depth) return Error.Corrupt;
        var s = try fs.stream(fs.sb.inode_table, ref);
        const ty = try s.int(u16);
        const mode = try s.int(u16);
        _ = try s.int(u16); // uid
        _ = try s.int(u16); // gid
        _ = try s.int(u32); // mtime
        _ = try s.int(u32); // inode number
        switch (ty) {
            1, 8 => {
                var block_index: u32 = 0;
                var size: u32 = 0;
                var block_off: u16 = 0;
                if (ty == 1) {
                    block_index = try s.int(u32);
                    _ = try s.int(u32); // links
                    size = try s.int(u16);
                    block_off = try s.int(u16);
                    _ = try s.int(u32); // parent
                } else {
                    _ = try s.int(u32); // links
                    size = try s.int(u32);
                    block_index = try s.int(u32);
                    _ = try s.int(u32); // parent
                    _ = try s.int(u16); // index count
                    block_off = try s.int(u16);
                }
                if (path.len > 0) try fs.b.add(.{ .path = path, .kind = .dir, .mode = mode & 0o7777 });
                // A directory reached twice is a loop.
                const gop = try fs.visited.getOrPut(fs.ctx.arena, ref);
                if (gop.found_existing) return Error.Corrupt;
                try fs.dir(block_index, block_off, size, path, depth);
            },
            2, 9 => {
                const f = try fs.file(&s, ty == 9);
                try fs.b.add(.{ .path = path, .data = f.data, .bad = f.bad, .mode = mode & 0o7777 });
            },
            3, 10 => {
                _ = try s.int(u32); // links
                const n = try s.int(u32);
                const target = try s.bytes(n);
                try fs.b.add(.{ .path = path, .kind = .symlink, .target = target, .mode = mode & 0o7777 });
            },
            4, 5, 11, 12 => {
                _ = try s.int(u32);
                const d = dev(try s.int(u32));
                try fs.b.add(.{ .path = path, .kind = if (ty == 4 or ty == 11) .blockdev else .chardev, .major = d[0], .minor = d[1], .mode = mode & 0o7777 });
            },
            6, 13 => try fs.b.add(.{ .path = path, .kind = .fifo, .mode = mode & 0o7777 }),
            7, 14 => try fs.b.add(.{ .path = path, .kind = .socket, .mode = mode & 0o7777 }),
            else => return Error.Corrupt,
        }
    }

    fn dir(fs: *Fs, block_index: u32, block_off: u16, size: u32, path: []const u8, depth: usize) Error!void {
        if (size <= 3) return;
        var s = try fs.stream(fs.sb.dir_table, (@as(u64, block_index) << 16) | block_off);
        var left: u64 = size - 3;
        while (left > 0) {
            if (left < 12) return Error.Corrupt;
            const count = try s.int(u32);
            const start = try s.int(u32);
            _ = try s.int(u32); // inode number base
            left -= 12;
            if (count >= 256) return Error.Corrupt;
            for (0..count + 1) |_| {
                if (left < 8) return Error.Corrupt;
                const off = try s.int(u16);
                _ = try s.int(i16);
                _ = try s.int(u16); // type
                const nlen = @as(usize, try s.int(u16)) + 1;
                if (left < 8 + nlen) return Error.Corrupt;
                const name = try s.bytes(nlen);
                left -= 8 + nlen;
                if (path.len + 1 + nlen > max_path) return Error.Corrupt;
                const child = if (path.len == 0) name else blk: {
                    try fs.ctx.budget.take(path.len + 1 + nlen);
                    break :blk try fs.b.print("{s}/{s}", .{ path, name });
                };
                try fs.inode((@as(u64, start) << 16) | off, child, depth + 1);
            }
        }
    }
};

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), magic)) return Error.NotThis;
    const major = try c.int(u16, 28, .little);
    const minor = try c.int(u16, 30, .little);
    if (major != 4 or minor != 0) return Error.Unsupported;
    const comp = try c.int(u16, 20, .little);
    const bs = try c.int(u32, 12, .little);
    const block_log = try c.int(u16, 22, .little);
    if (bs < 4096 or bs > 1 << 20 or block_log > 20 or @as(u32, 1) << @intCast(block_log) != bs) return Error.NotThis;
    const sb = Super{
        .inodes = try c.int(u32, 4, .little),
        .block_size = bs,
        .fragments = try c.int(u32, 16, .little),
        .method = method(comp) orelse return Error.Unsupported,
        .flags = try c.int(u16, 24, .little),
        .root = try c.int(u64, 32, .little),
        .bytes_used = try c.int(u64, 40, .little),
        .inode_table = try c.int(u64, 64, .little),
        .dir_table = try c.int(u64, 72, .little),
        .fragment_table = try c.int(u64, 80, .little),
    };
    if (sb.bytes_used > c.data.len) return Error.Truncated;
    // A broken image is not searched again for a superblock inside it.
    ctx.reach(sb.bytes_used);
    var fs = Fs{ .ctx = ctx, .c = Cur.init(c.data[0..@intCast(sb.bytes_used)]), .sb = sb, .b = .{ .ctx = ctx } };
    try fs.b.str("compression", sb.method.name());
    try fs.b.fact("block_size", .{ .int = bs });
    try fs.b.fact("inodes", .{ .int = sb.inodes });
    try fs.b.fact("fragments", .{ .int = sb.fragments });
    try fs.b.fact("created", .{ .int = try c.int(u32, 8, .little) });
    try fs.inode(sb.root, "", 0);
    return fs.b.done(sb.bytes_used);
}

const testing = std.testing;

const fixtures = [_][]const u8{
    @embedFile("testdata/fs-gzip.sqfs"),
    @embedFile("testdata/fs-lzo.sqfs"),
    @embedFile("testdata/fs-lz4.sqfs"),
    @embedFile("testdata/fs-xz.sqfs"),
    @embedFile("testdata/fs-zstd.sqfs"),
    @embedFile("testdata/fs-lzma.sqfs"),
};

test "squashfs with each compressor: the same tree, the same bytes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    var first: ?Found = null;
    for (fixtures) |img| {
        const f = try parse(&ctx, img, 0);
        try testing.expectEqual(img.len, std.mem.alignForward(u64, f.size, 4096));
        for (f.entries) |e| try testing.expectEqual(null, e.bad);
        if (first) |a| {
            try testing.expectEqual(a.entries.len, f.entries.len);
            for (a.entries, f.entries) |x, y| {
                try testing.expectEqualStrings(x.path, y.path);
                try testing.expectEqualSlices(u8, x.data, y.data);
                try testing.expectEqualStrings(x.target, y.target);
            }
        } else first = f;
    }
    // The fixture's names (mkfixtures.py): a link, a device, a big file.
    var seen_link = false;
    var seen_dev = false;
    for (first.?.entries) |e| {
        if (std.mem.eql(u8, e.path, "bin/sh")) seen_link = std.mem.eql(u8, e.target, "busybox");
        if (std.mem.eql(u8, e.path, "dev/console")) seen_dev = e.kind == .chardev and e.major == 5 and e.minor == 1;
    }
    try testing.expect(seen_link and seen_dev);
}

test "mutated squashfs images: an error or a tree, never a panic" {
    for (fixtures, 0..) |img, i| try types.mutate(parse, img, 300, 80 + i);
}

/// A small image with uncompressed metadata, so every declared number in
/// it is at a known offset: the root directory, a basic file `f` and an
/// extended file `g` (a 4096-byte block and a 10-byte tail in fragment
/// 0), a symlink `l` and a character device `d`.
const Crafted = struct {
    img: [5000]u8 = undefined,
    len: usize = 0,
    // Offsets of the fields the sweep sets.
    root: usize = 0,
    f: usize = 0,
    g: usize = 0,
    l: usize = 0,
    d: usize = 0,
    dir: usize = 0,
    frag_meta: usize = 0,
    frag_index: usize = 0,

    fn put(c: *Crafted, comptime T: type, v: T) void {
        std.mem.writeInt(T, c.img[c.len..][0..@sizeOf(T)], v, .little);
        c.len += @sizeOf(T);
    }
    fn bytes(c: *Crafted, b: []const u8) void {
        @memcpy(c.img[c.len..][0..b.len], b);
        c.len += b.len;
    }
    fn hdr(c: *Crafted, ty: u16, ino: u32) void {
        c.put(u16, ty);
        c.put(u16, 0o644);
        c.put(u16, 0);
        c.put(u16, 0);
        c.put(u32, 0);
        c.put(u32, ino);
    }

    fn build() Crafted {
        var c = Crafted{};
        @memset(&c.img, 0);
        c.len = 96;
        const data_at: u32 = 351;
        const frag_at: u64 = 4447;
        const word: u32 = 4096 | 1 << 24;
        // The inode table: one uncompressed metadata block.
        const inodes = c.len;
        c.put(u16, 177 | 0x8000);
        c.root = c.len;
        c.hdr(1, 1);
        c.put(u32, 0); // the directory's block, from the table
        c.put(u32, 2);
        c.put(u16, 3 + 12 + 4 * 9);
        c.put(u16, 0);
        c.put(u32, 0);
        c.f = c.len;
        c.hdr(2, 2);
        c.put(u32, data_at);
        c.put(u32, 0); // fragment 0
        c.put(u32, 0); // at offset 0 in it
        c.put(u32, 4106);
        c.put(u32, word);
        c.g = c.len;
        c.hdr(9, 3);
        c.put(u64, data_at);
        c.put(u64, 4106);
        c.put(u64, 0);
        c.put(u32, 1);
        c.put(u32, 0);
        c.put(u32, 0);
        c.put(u32, 0xffffffff);
        c.put(u32, word);
        c.l = c.len;
        c.hdr(3, 4);
        c.put(u32, 1);
        c.put(u32, 1);
        c.bytes("f");
        c.d = c.len;
        c.hdr(5, 5);
        c.put(u32, 1);
        c.put(u32, 0x0501);
        std.debug.assert(c.len == inodes + 2 + 177);
        // The directory table: one header, four entries.
        const dirs = c.len;
        c.put(u16, 48 | 0x8000);
        c.dir = c.len;
        c.put(u32, 3);
        c.put(u32, 0);
        c.put(u32, 1);
        for ([_]struct { usize, u16, u8 }{ .{ c.f, 2, 'f' }, .{ c.g, 2, 'g' }, .{ c.l, 3, 'l' }, .{ c.d, 5, 'd' } }, 1..) |e, k| {
            c.put(u16, @intCast(e[0] - inodes - 2));
            c.put(i16, @intCast(k));
            c.put(u16, e[1]);
            c.put(u16, 0);
            c.bytes(&.{e[2]});
        }
        // The fragment table: its one entry, then the index of its block.
        c.frag_meta = c.len;
        c.put(u16, 16 | 0x8000);
        c.put(u64, frag_at);
        c.put(u32, 10 | 1 << 24);
        c.put(u32, 0);
        c.frag_index = c.len;
        c.put(u64, c.frag_meta);
        std.debug.assert(c.len == data_at);
        for (0..4096) |i| c.img[c.len + i] = @truncate(i *% 7);
        c.len += 4096;
        std.debug.assert(c.len == frag_at);
        c.bytes("0123456789");
        // The superblock.
        const sb = c.img[0..96];
        @memcpy(sb[0..4], magic);
        std.mem.writeInt(u32, sb[4..8], 5, .little);
        std.mem.writeInt(u32, sb[12..16], 4096, .little);
        std.mem.writeInt(u32, sb[16..20], 1, .little);
        std.mem.writeInt(u16, sb[20..22], 1, .little);
        std.mem.writeInt(u16, sb[22..24], 12, .little);
        std.mem.writeInt(u16, sb[26..28], 1, .little);
        std.mem.writeInt(u16, sb[28..30], 4, .little);
        std.mem.writeInt(u64, sb[32..40], c.root - inodes - 2, .little);
        std.mem.writeInt(u64, sb[40..48], c.len, .little);
        std.mem.writeInt(u64, sb[48..56], std.math.maxInt(u64), .little);
        std.mem.writeInt(u64, sb[56..64], std.math.maxInt(u64), .little);
        std.mem.writeInt(u64, sb[64..72], inodes, .little);
        std.mem.writeInt(u64, sb[72..80], dirs, .little);
        std.mem.writeInt(u64, sb[80..88], c.frag_index, .little);
        std.mem.writeInt(u64, sb[88..96], std.math.maxInt(u64), .little);
        return c;
    }

    fn slice(c: *const Crafted) []const u8 {
        return c.img[0..c.len];
    }
};

test "the crafted squashfs reads back: two files through block and fragment, a link, a device" {
    const c = Crafted.build();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, c.slice(), 0);
    try testing.expectEqual(4, f.entries.len);
    for (f.entries[0..2]) |e| {
        try testing.expectEqual(null, e.bad);
        try testing.expectEqual(4106, e.data.len);
        try testing.expectEqualStrings("0123456789", e.data[4096..]);
    }
    try testing.expectEqualStrings("f", f.entries[2].target);
    try testing.expectEqual(5, f.entries[3].major);
}

test "squashfs: the proofread's crafted sizes and offsets are errors, not panics" {
    // An extended file of 2^64 - 1 bytes, no fragment: (size + bs - 1)
    // overflowed (poc/size.sqfs).
    {
        var c = Crafted.build();
        std.mem.writeInt(u64, c.img[c.g + 24 ..][0..8], std.math.maxInt(u64), .little);
        std.mem.writeInt(u32, c.img[c.g + 44 ..][0..4], no_fragment, .little);
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var budget = types.Budget{ .left = 1 << 30 };
        var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
        try testing.expectError(Error.Corrupt, parse(&ctx, c.slice(), 0));
    }
    // Fragment 512 of 2^32 - 1, the table at 2^64 - 4: its offset
    // overflowed (poc/frag.sqfs). The file is listed as bad.
    {
        var c = Crafted.build();
        std.mem.writeInt(u32, c.img[16..20], 0xffffffff, .little);
        std.mem.writeInt(u64, c.img[80..88], 0xfffffffffffffffc, .little);
        std.mem.writeInt(u32, c.img[c.f + 20 ..][0..4], 512, .little);
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var budget = types.Budget{ .left = 1 << 30 };
        var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
        const f = try parse(&ctx, c.slice(), 0);
        try testing.expectEqualStrings("fragment corrupt", f.entries[0].bad.?);
    }
}

test "squashfs: every declared size, offset, count and index at its extremes" {
    const c = Crafted.build();
    const F = types.Field;
    var fields: std.ArrayList(F) = .empty;
    defer fields.deinit(testing.allocator);
    const a = testing.allocator;
    // The superblock.
    for ([_]F{ .{ .off = 4, .width = 4 }, .{ .off = 12, .width = 4 }, .{ .off = 16, .width = 4 }, .{ .off = 22, .width = 2 }, .{ .off = 32, .width = 8 }, .{ .off = 40, .width = 8 }, .{ .off = 64, .width = 8 }, .{ .off = 72, .width = 8 }, .{ .off = 80, .width = 8 } }) |x| try fields.append(a, x);
    // The metadata block headers.
    try fields.append(a, .{ .off = 96, .width = 2 });
    try fields.append(a, .{ .off = c.dir - 2, .width = 2 });
    try fields.append(a, .{ .off = c.frag_meta, .width = 2 });
    // The directory inode: its block, size and offset.
    for ([_]usize{ 16, 20, 24, 26 }) |o| try fields.append(a, .{ .off = c.root + o, .width = if (o >= 24) 2 else 4 });
    // The basic file: start, fragment, its offset, size, the block word.
    for ([_]usize{ 16, 20, 24, 28, 32 }) |o| try fields.append(a, .{ .off = c.f + o, .width = 4 });
    // The extended file: start, size, sparse, fragment, offset, the word.
    for ([_]usize{ 16, 24, 32 }) |o| try fields.append(a, .{ .off = c.g + o, .width = 8 });
    for ([_]usize{ 44, 48, 56 }) |o| try fields.append(a, .{ .off = c.g + o, .width = 4 });
    // The symlink's size, the device's number.
    try fields.append(a, .{ .off = c.l + 20, .width = 4 });
    try fields.append(a, .{ .off = c.d + 20, .width = 4 });
    // The directory header (count, block) and each entry's offset, type
    // and name size.
    try fields.append(a, .{ .off = c.dir, .width = 4 });
    try fields.append(a, .{ .off = c.dir + 4, .width = 4 });
    for (0..4) |k| for ([_]usize{ 0, 4, 6 }) |o| try fields.append(a, .{ .off = c.dir + 12 + 9 * k + o, .width = 2 });
    // The fragment entry (start, size word) and the index.
    try fields.append(a, .{ .off = c.frag_meta + 2, .width = 8 });
    try fields.append(a, .{ .off = c.frag_meta + 10, .width = 4 });
    try fields.append(a, .{ .off = c.frag_index, .width = 8 });
    try types.sweep(parse, c.slice(), fields.items, null);
}
