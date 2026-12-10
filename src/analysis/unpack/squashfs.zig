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
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic = "hsqs";
const metadata_max = 8192;
const no_fragment: u32 = 0xffffffff;
const max_depth = 128;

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

    const Meta = struct { data: []const u8, next: u64 };

    /// The metadata block at `at`: its bytes and where the next starts.
    fn block(fs: *Fs, at: u64) Error!Meta {
        if (fs.meta.get(at)) |m| return m;
        const hdr = try fs.c.int(u16, at, .little);
        const len: u64 = hdr & 0x7fff;
        const raw = try fs.c.at(at + 2, len);
        var bytes: []const u8 = raw;
        if (hdr & 0x8000 == 0) {
            const out = try fs.ctx.arena.alloc(u8, metadata_max);
            const n = decomp.block(fs.ctx.arena, fs.sb.method, raw, out, true) catch |e| return switch (e) {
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
        const n = decomp.block(fs.ctx.arena, fs.sb.method, raw, out, true) catch |e| return switch (e) {
            error.OutOfMemory => e,
            else => Error.Corrupt,
        };
        if (n < want) return Error.Corrupt;
    }

    fn fragment(fs: *Fs, idx: u32) Error![]const u8 {
        if (fs.frags.get(idx)) |f| return f;
        if (idx >= fs.sb.fragments) return Error.Corrupt;
        // The table: u64 locations of metadata blocks of 512 entries each.
        const loc = try fs.c.int(u64, fs.sb.fragment_table + @as(u64, idx / 512) * 8, .little);
        var s = Stream{ .fs = fs, .at = loc, .off = @as(usize, idx % 512) * 16 };
        const start = try s.int(u64);
        const word = try s.int(u32);
        const raw = try fs.c.at(start, word & 0xffffff);
        // A fragment block's length is what it decompresses to.
        const got = if (word & (1 << 24) != 0) raw[0..@min(raw.len, fs.sb.block_size)] else blk: {
            const out = try fs.ctx.arena.alloc(u8, fs.sb.block_size);
            const m = decomp.block(fs.ctx.arena, fs.sb.method, raw, out, true) catch |e| return switch (e) {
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
        const nblocks: u64 = if (frag == no_fragment) (size + bs - 1) / bs else size / bs;
        if (nblocks > 1 << 22) return Error.Corrupt;
        try fs.ctx.budget.take(size);
        const out = try fs.ctx.arena.alloc(u8, @intCast(size));
        var words = try fs.ctx.arena.alloc(u32, @intCast(nblocks));
        for (words) |*w| w.* = try s.int(u32);
        var bad: ?[]const u8 = null;
        var at = start;
        var pos: u64 = 0;
        const scratch = try fs.ctx.arena.alloc(u8, @intCast(bs));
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
            at += w & 0xffffff;
        }
        words = &.{};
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
                const child = if (path.len == 0) name else try fs.b.print("{s}/{s}", .{ path, name });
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
    var ctx = Ctx{ .arena = arena.allocator(), .budget = &budget };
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
