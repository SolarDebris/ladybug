//! UBIFS (PLAN.md M33 FT-1; the kernel's fs/ubifs/ubifs-media.h): a UBI
//! volume's logical erase blocks, LEB n at n x `leb_size` -- as ubi.zig
//! lays a volume out (an unmapped block erased) and as mkfs.ubifs writes
//! a bare image. The superblock node (LEB 0) gives the sizes; the newest
//! valid master node of LEBs 1 and 2 names the root of the index, a
//! B-tree whose level-0 nodes name the leaves by key: inode nodes,
//! directory entries and data nodes (a file's 4096-byte blocks: stored,
//! LZO, deflate or zstd). The tree is then named from inode 1.
//!
//! Every node read is checked -- magic, length, type, CRC, its key
//! against the index's -- and charged to the budget, the index nodes
//! visited once each (a second visit is a loop), a directory entered
//! once. A data node that fails makes its file `bad`; anything else that
//! fails ends the filesystem with an error.
//!
//! Not read: the journal (a volume is read as of its last commit; the
//! fact `uncommitted_buds` says when the log names more), extended
//! attributes, encrypted or authenticated volumes (Unsupported), the
//! LEB properties tree and the orphan area.

const std = @import("std");
const types = @import("types.zig");
const decomp = @import("decomp.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

/// UBIFS_NODE_MAGIC, little-endian: every node starts with it; the
/// superblock node starts the volume.
pub const magic = "\x31\x18\x10\x06";

const ch_len = 24;
const sb_len = 4096;
const mst_len = 512;
const ino_len = 160;
const dent_len = 56;
const data_len = 48;
const idx_len = 28;
const branch_len = 20;
const block_size = 4096;
/// The longest leaf: an inode with UBIFS_MAX_INO_DATA, a data node of a
/// block that did not compress.
const max_leaf = 8192;
const max_level = 32;
const max_depth = 128;
const max_path = 4096;

const node_ino = 0;
const node_data = 1;
const node_dent = 2;
const node_sb = 6;
const node_mst = 7;
const node_ref = 8;
const node_idx = 9;

/// crc32(UBIFS_CRC32_INIT, ...): seeded with ~0, no final inversion.
pub fn crc(data: []const u8) u32 {
    return ~std.hash.Crc32.hash(data);
}

const Ino = struct {
    mode: u32,
    size: u64,
    /// A symlink's target, a device's number.
    data: []const u8,
};

const Dent = struct {
    parent: u32,
    inum: u64,
    name: []const u8,
    dtype: u8,
    /// Where the index had it: entries of one directory stay in order.
    seq: u32,
};

const Data = struct {
    inum: u32,
    block: u32,
    /// The compressed bytes; `bad` when the node did not check.
    payload: []const u8,
    size: u16,
    compr: u16,
    bad: bool = false,
};

const Built = struct { data: []const u8, bad: ?[]const u8 };

const Ref = struct { lnum: u32, offs: u32, len: u32, level: ?u16 };

const Fs = struct {
    ctx: *Ctx,
    vol: []const u8,
    leb_size: u32,
    b: types.Builder,
    inodes: std.AutoHashMapUnmanaged(u32, Ino) = .empty,
    dents: std.ArrayList(Dent) = .empty,
    data: std.ArrayList(Data) = .empty,
    seen_idx: std.AutoHashMapUnmanaged(u64, void) = .empty,
    seen_dir: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// The last leaf's key: the index is in key order, and only an
    /// entry's key (a name's hash) may repeat.
    last_key: ?u64 = null,
    /// A file's bytes, built once however many names it has.
    files: std.AutoHashMapUnmanaged(u32, Built) = .empty,
    scratch: [block_size]u8 = undefined,

    /// The node of `len` bytes at lnum:offs, of type `want`: inside its
    /// LEB and the volume, its header's length and type as asked, its
    /// CRC good. Charged: the same node may be named many times.
    fn node(fs: *Fs, lnum: u32, offs: u32, len: u32, want: u8) Error![]const u8 {
        if (len < ch_len or offs > fs.leb_size or len > fs.leb_size - offs) return Error.Corrupt;
        const at = @as(u64, lnum) * fs.leb_size + offs;
        if (at > fs.vol.len or len > fs.vol.len - at) return Error.Truncated;
        const n = fs.vol[@intCast(at)..][0..len];
        if (!std.mem.eql(u8, n[0..4], magic)) return Error.Corrupt;
        if (std.mem.readInt(u32, n[16..20], .little) != len or n[20] != want) return Error.Corrupt;
        try fs.ctx.budget.take(len);
        if (crc(n[8..]) != std.mem.readInt(u32, n[4..8], .little)) return Error.Corrupt;
        return n;
    }

    /// The index from `root` down: every leaf recorded.
    fn index(fs: *Fs, root: Ref) Error!void {
        const a = fs.ctx.arena;
        var stack: std.ArrayList(Ref) = .empty;
        try stack.append(a, root);
        while (stack.pop()) |r| {
            const gop = try fs.seen_idx.getOrPut(a, @as(u64, r.lnum) << 32 | r.offs);
            if (gop.found_existing) return Error.Corrupt;
            if (r.len < idx_len) return Error.Corrupt;
            const n = try fs.node(r.lnum, r.offs, r.len, node_idx);
            const count: usize = std.mem.readInt(u16, n[24..26], .little);
            const level = std.mem.readInt(u16, n[26..28], .little);
            // Levels fall by one to the leaves: no loop, a bounded depth.
            if (level > max_level) return Error.Corrupt;
            if (r.level) |want| if (level != want) return Error.Corrupt;
            if (count * branch_len > n.len - idx_len) return Error.Corrupt;
            if (level > 0) try fs.ctx.budget.take(count * @sizeOf(Ref));
            // Pushed last to first, so they are popped in key order.
            var i = count;
            while (i > 0) {
                i -= 1;
                const br = n[idx_len + i * branch_len ..][0..branch_len];
                const child = Ref{
                    .lnum = std.mem.readInt(u32, br[0..4], .little),
                    .offs = std.mem.readInt(u32, br[4..8], .little),
                    .len = std.mem.readInt(u32, br[8..12], .little),
                    .level = level -| 1,
                };
                if (level > 0) try stack.append(a, child);
            }
            if (level == 0) for (0..count) |k| {
                const br = n[idx_len + k * branch_len ..][0..branch_len];
                try fs.leaf(.{
                    .lnum = std.mem.readInt(u32, br[0..4], .little),
                    .offs = std.mem.readInt(u32, br[4..8], .little),
                    .len = std.mem.readInt(u32, br[8..12], .little),
                    .level = null,
                }, br[12..20]);
            };
        }
    }

    /// A leaf the index names by `key` (inode number; type and a hash or
    /// block number): recorded by its type.
    fn leaf(fs: *Fs, r: Ref, key: *const [8]u8) Error!void {
        const a = fs.ctx.arena;
        const inum = std.mem.readInt(u32, key[0..4], .little);
        const word = std.mem.readInt(u32, key[4..8], .little);
        if (r.len > max_leaf) return Error.Corrupt;
        // Every branch is charged, whatever it names.
        try fs.ctx.budget.take(branch_len);
        const kv = @as(u64, inum) << 32 | word;
        if (fs.last_key) |last| {
            if (kv < last or (kv == last and word >> 29 < 2)) return Error.Corrupt;
        }
        fs.last_key = kv;
        switch (word >> 29) {
            0 => {
                if (r.len < ino_len) return Error.Corrupt;
                const n = try fs.node(r.lnum, r.offs, r.len, node_ino);
                if (!std.mem.eql(u8, n[24..32], key)) return Error.Corrupt;
                const dlen = std.mem.readInt(u32, n[112..116], .little);
                if (dlen > n.len - ino_len) return Error.Corrupt;
                try fs.ctx.budget.take(@sizeOf(Ino) + 16);
                const gop = try fs.inodes.getOrPut(a, inum);
                if (!gop.found_existing) gop.value_ptr.* = .{
                    .mode = std.mem.readInt(u32, n[104..108], .little),
                    .size = std.mem.readInt(u64, n[48..56], .little),
                    .data = n[ino_len..][0..dlen],
                };
            },
            1 => {
                try fs.ctx.budget.take(@sizeOf(Data));
                const n = fs.node(r.lnum, r.offs, r.len, node_data) catch |e| switch (e) {
                    error.OutOfMemory, Error.TooLarge => return e,
                    // Its file is listed as bad, the rest read.
                    else => return fs.data.append(a, .{ .inum = inum, .block = word & 0x1fffffff, .payload = "", .size = 0, .compr = 0, .bad = true }),
                };
                // Shorter than a data node's own header: no size to read.
                const size = if (n.len >= data_len) std.mem.readInt(u32, n[40..44], .little) else 0;
                const good = n.len >= data_len and std.mem.eql(u8, n[24..32], key) and size <= block_size;
                try fs.data.append(a, .{
                    .inum = inum,
                    .block = word & 0x1fffffff,
                    .payload = if (good) n[data_len..] else "",
                    .size = if (good) @intCast(size) else 0,
                    .compr = if (good) std.mem.readInt(u16, n[44..46], .little) else 0,
                    .bad = !good,
                });
            },
            2 => {
                if (r.len < dent_len + 2) return Error.Corrupt;
                const n = try fs.node(r.lnum, r.offs, r.len, node_dent);
                if (!std.mem.eql(u8, n[24..32], key)) return Error.Corrupt;
                const nlen: usize = std.mem.readInt(u16, n[50..52], .little);
                if (nlen == 0 or nlen > 255 or nlen + 1 > n.len - dent_len) return Error.Corrupt;
                const target = std.mem.readInt(u64, n[40..48], .little);
                // Inode 0: the entry of a name since removed.
                if (target == 0) return;
                try fs.ctx.budget.take(@sizeOf(Dent));
                try fs.dents.append(a, .{ .parent = inum, .inum = target, .name = n[dent_len..][0..nlen], .dtype = n[49], .seq = @intCast(fs.dents.items.len) });
            },
            // An extended attribute's entry: not read.
            3 => {},
            else => return Error.Corrupt,
        }
    }

    fn dentLess(_: void, x: Dent, y: Dent) bool {
        return if (x.parent != y.parent) x.parent < y.parent else x.seq < y.seq;
    }

    fn dataLess(_: void, x: Data, y: Data) bool {
        return if (x.inum != y.inum) x.inum < y.inum else x.block < y.block;
    }

    /// A regular file's bytes from its data nodes, or why not.
    fn file(fs: *Fs, inum: u32, size: u64) Error!Built {
        if (fs.files.get(inum)) |built| return built;
        const built = try fs.build(inum, size);
        try fs.ctx.budget.take(@sizeOf(Built) + 16);
        try fs.files.put(fs.ctx.arena, inum, built);
        return built;
    }

    fn build(fs: *Fs, inum: u32, size: u64) Error!Built {
        try fs.ctx.budget.take(size);
        const out = try fs.ctx.arena.alloc(u8, @intCast(size));
        // A block no node holds is a hole.
        @memset(out, 0);
        const all = fs.data.items;
        // The first node of this inode.
        var lo: usize = 0;
        var hi: usize = all.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (all[mid].inum < inum) lo = mid + 1 else hi = mid;
        }
        while (lo < all.len and all[lo].inum == inum) : (lo += 1) {
            const d = all[lo];
            const off = @as(u64, d.block) * block_size;
            if (off >= size) continue;
            if (d.bad) return .{ .data = "", .bad = try fs.b.print("block {d} corrupt", .{d.block}) };
            const n: usize = d.size;
            const dst = fs.scratch[0..n];
            const ok = switch (d.compr) {
                0 => blk: {
                    if (d.payload.len < n) break :blk false;
                    @memcpy(dst, d.payload[0..n]);
                    break :blk true;
                },
                1 => if (decomp.lzo1x(d.payload, dst, false)) |_| true else |_| false,
                2, 3 => blk: {
                    _ = decomp.block(fs.ctx.gpa, if (d.compr == 2) .deflate else .zstd, d.payload, dst, false) catch |e| switch (e) {
                        error.OutOfMemory => return e,
                        else => break :blk false,
                    };
                    break :blk true;
                },
                else => false,
            };
            if (!ok) return .{ .data = "", .bad = try fs.b.print("block {d} corrupt", .{d.block}) };
            const room: usize = @intCast(@min(n, size - off));
            @memcpy(out[@intCast(off)..][0..room], dst[0..room]);
        }
        return .{ .data = out, .bad = null };
    }

    /// The entries of directory `inum`, named under `path`.
    fn dir(fs: *Fs, inum: u64, path: []const u8, depth: usize) Error!void {
        if (depth > max_depth) return Error.Corrupt;
        // A directory has one name: reached twice, it holds itself.
        const gop = try fs.seen_dir.getOrPut(fs.ctx.arena, inum);
        if (gop.found_existing) return Error.Corrupt;
        const all = fs.dents.items;
        var lo: usize = 0;
        var hi: usize = all.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (all[mid].parent < inum) lo = mid + 1 else hi = mid;
        }
        while (lo < all.len and all[lo].parent == inum) : (lo += 1) {
            const d = all[lo];
            if (path.len + 1 + d.name.len > max_path) return Error.Corrupt;
            const child = if (path.len == 0) d.name else blk: {
                try fs.ctx.budget.take(path.len + 1 + d.name.len);
                break :blk try fs.b.print("{s}/{s}", .{ path, d.name });
            };
            const ino = (if (d.inum <= std.math.maxInt(u32)) fs.inodes.get(@intCast(d.inum)) else null) orelse {
                try fs.b.add(.{ .path = child, .kind = dentKind(d.dtype), .bad = "no inode" });
                continue;
            };
            const mode = ino.mode & 0o7777;
            switch (ino.mode & 0o170000) {
                0o040000 => {
                    try fs.b.add(.{ .path = child, .kind = .dir, .mode = mode });
                    try fs.dir(d.inum, child, depth + 1);
                },
                0o100000 => {
                    const f = try fs.file(@intCast(d.inum), ino.size);
                    try fs.b.add(.{ .path = child, .data = f.data, .bad = f.bad, .mode = mode });
                },
                0o120000 => try fs.b.add(.{ .path = child, .kind = .symlink, .target = ino.data, .mode = mode }),
                0o020000, 0o060000 => {
                    // ubifs_dev_desc: new_encode_dev in four bytes, or
                    // huge_encode_dev in eight.
                    const raw: u64 = if (ino.data.len == 4) std.mem.readInt(u32, ino.data[0..4], .little) else if (ino.data.len == 8) std.mem.readInt(u64, ino.data[0..8], .little) else 0;
                    try fs.b.add(.{
                        .path = child,
                        .kind = if (ino.mode & 0o170000 == 0o060000) .blockdev else .chardev,
                        .major = @truncate(if (ino.data.len == 8) raw >> 32 else (raw & 0xfff00) >> 8),
                        .minor = @truncate(if (ino.data.len == 8) raw & 0xffffffff else (raw & 0xff) | ((raw >> 12) & 0xfff00)),
                        .mode = mode,
                    });
                },
                0o010000 => try fs.b.add(.{ .path = child, .kind = .fifo, .mode = mode }),
                0o140000 => try fs.b.add(.{ .path = child, .kind = .socket, .mode = mode }),
                else => try fs.b.add(.{ .path = child, .kind = dentKind(d.dtype), .bad = "an inode of no type" }),
            }
        }
    }

    /// UBIFS_ITYPE_*.
    fn dentKind(t: u8) types.Kind {
        return switch (t) {
            1 => .dir,
            2 => .symlink,
            3 => .blockdev,
            4 => .chardev,
            5 => .fifo,
            6 => .socket,
            else => .file,
        };
    }
};

fn comprName(c: u16) []const u8 {
    return switch (c) {
        0 => "none",
        1 => "lzo",
        2 => "zlib",
        3 => "zstd",
        else => "unknown",
    };
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    const head = try c.at(0, ch_len);
    if (!std.mem.eql(u8, head[0..4], magic)) return Error.NotThis;
    // Any node starts with the magic: only the superblock starts a volume.
    if (head[20] != node_sb or std.mem.readInt(u32, head[16..20], .little) != sb_len) return Error.NotThis;
    const sb = try c.at(0, sb_len);
    if (crc(sb[8..]) != std.mem.readInt(u32, sb[4..8], .little)) return Error.Corrupt;
    const flags = std.mem.readInt(u32, sb[28..32], .little);
    const min_io = std.mem.readInt(u32, sb[32..36], .little);
    const leb_size = std.mem.readInt(u32, sb[36..40], .little);
    const leb_cnt = std.mem.readInt(u32, sb[40..44], .little);
    const log_lebs = std.mem.readInt(u32, sb[56..60], .little);
    // UBIFS_MIN_LEB_SZ is 15 KiB and UBIFS_MAX_LEB_SZ 2 MiB; a LEB holds
    // the superblock node at least.
    if (leb_size < sb_len or leb_size > 2 << 20 or leb_size % 8 != 0 or leb_cnt < 3) return Error.Corrupt;
    const vol_len: u64 = @min(@as(u64, leb_cnt) * leb_size, c.data.len);
    // A broken volume is not searched again for a superblock inside it.
    ctx.reach(vol_len);
    // The simple key format (the only one), the r5 or test hash; a volume
    // that is encrypted or authenticated has other node layouts.
    if (sb[27] != 0) return Error.Unsupported;
    if (flags & 0x30 != 0) return Error.Unsupported;

    var fs = Fs{ .ctx = ctx, .vol = c.data[0..@intCast(vol_len)], .leb_size = leb_size, .b = .{ .ctx = ctx } };
    try fs.b.fact("leb_size", .{ .int = leb_size });
    try fs.b.fact("leb_cnt", .{ .int = leb_cnt });
    try fs.b.fact("fmt_version", .{ .int = std.mem.readInt(u32, sb[80..84], .little) });
    try fs.b.str("compression", comprName(std.mem.readInt(u16, sb[84..86], .little)));

    // The master node: LEBs 1 and 2 hold the same sequence of them, one
    // written per commit; the newest that checks is current.
    const step: u32 = if (min_io >= 8 and min_io <= leb_size and std.math.isPowerOfTwo(min_io)) @intCast(std.mem.alignForward(u64, mst_len, min_io)) else mst_len;
    var master: ?[]const u8 = null;
    var newest: u64 = 0;
    for ([_]u32{ 1, 2 }) |lnum| {
        var off: u32 = 0;
        while (off <= leb_size - mst_len) : (off += step) {
            const m = fs.node(lnum, off, mst_len, node_mst) catch |e| switch (e) {
                error.OutOfMemory, Error.TooLarge => return e,
                else => break,
            };
            const sq = std.mem.readInt(u64, m[8..16], .little);
            if (master == null or sq > newest) {
                master = m;
                newest = sq;
            }
        }
    }
    const mst = master orelse return Error.Corrupt;
    try fs.b.fact("commit", .{ .int = std.mem.readInt(u64, mst[32..40], .little) });

    try fs.index(.{
        .lnum = std.mem.readInt(u32, mst[48..52], .little),
        .offs = std.mem.readInt(u32, mst[52..56], .little),
        .len = std.mem.readInt(u32, mst[56..60], .little),
        .level = null,
    });
    std.mem.sort(Dent, fs.dents.items, {}, Fs.dentLess);
    std.mem.sort(Data, fs.data.items, {}, Fs.dataLess);

    // The log (from LEB 3): reference nodes name journal blocks written
    // since the commit, which are not replayed here.
    var refs: u64 = 0;
    var log_lnum: u64 = 3;
    while (log_lnum < @as(u64, 3) + log_lebs and (log_lnum + 1) * leb_size <= vol_len) : (log_lnum += 1) {
        const leb = fs.vol[@intCast(log_lnum * leb_size)..][0..leb_size];
        var off: usize = 0;
        while (off + ch_len <= leb.len and std.mem.eql(u8, leb[off..][0..4], magic)) {
            const len = std.mem.readInt(u32, leb[off + 16 ..][0..4], .little);
            if (len < ch_len or len > leb.len - off) break;
            if (leb[off + 20] == node_ref) refs += 1;
            off += std.mem.alignForward(usize, len, 8);
        }
    }
    if (refs > 0) try fs.b.fact("uncommitted_buds", .{ .int = refs });

    const root = fs.inodes.get(1) orelse return Error.Corrupt;
    if (root.mode & 0o170000 != 0o040000) return Error.Corrupt;
    try fs.dir(1, "", 0);
    return fs.b.done(vol_len);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const fixtures = [_][]const u8{
    @embedFile("testdata/fs-lzo.ubifs"),
    @embedFile("testdata/fs-zlib.ubifs"),
    @embedFile("testdata/fs-zstd.ubifs"),
    @embedFile("testdata/fs-none.ubifs"),
};

fn find(f: Found, path: []const u8) ?types.Entry {
    for (f.entries) |e| if (std.mem.eql(u8, e.path, path)) return e;
    return null;
}

test "UBIFS with each compressor: the tree, the bytes, holes, a hard link, devices" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    // The SquashFS fixture's busybox is the same payload (mkfixtures.py).
    var busybox: []const u8 = "";
    for ((try @import("squashfs.zig").parse(&ctx, @embedFile("testdata/fs-gzip.sqfs"), 0)).entries) |e| {
        if (std.mem.eql(u8, e.path, "bin/busybox")) busybox = e.data;
    }
    try testing.expectEqual(9000, busybox.len);
    for (fixtures) |img| {
        const f = try parse(&ctx, img, 0);
        try testing.expectEqual(img.len, f.size);
        try testing.expectEqual(11, f.entries.len);
        for (f.entries) |e| try testing.expectEqual(null, e.bad);
        try testing.expectEqual(types.Kind.dir, find(f, "bin").?.kind);
        try testing.expectEqualSlices(u8, busybox, find(f, "bin/busybox").?.data);
        try testing.expectEqual(0o755, find(f, "bin/busybox").?.mode.?);
        try testing.expectEqualSlices(u8, busybox, find(f, "etc/hard").?.data);
        try testing.expectEqualStrings("busybox", find(f, "bin/sh").?.target);
        try testing.expectEqualStrings("#!/bin/sh\necho hi\n", find(f, "etc/rcS").?.data);
        try testing.expectEqual(0, find(f, "etc/empty").?.data.len);
        const holes = find(f, "etc/holes").?.data;
        try testing.expectEqual(8195, holes.len);
        try testing.expect(std.mem.allEqual(u8, holes[0..8192], 0));
        try testing.expectEqualStrings("end", holes[8192..]);
        const con = find(f, "console").?;
        try testing.expect(con.kind == .chardev and con.major == 5 and con.minor == 1);
        const sda = find(f, "sda").?;
        try testing.expect(sda.kind == .blockdev and sda.major == 8 and sda.minor == 0);
        try testing.expectEqual(types.Kind.fifo, find(f, "pipe").?.kind);
    }
}

test "mutated UBIFS images: an error or a tree, never a panic" {
    for (fixtures, 0..) |img, i| try types.mutate(parse, img, 300, 140 + i);
}

/// Every node's CRC made good again (each LEB walked node by node, as
/// the fixture's writer packs them), so a field set by a sweep or a
/// crafted test reaches the reader.
fn fixCrcs(img: []u8) void {
    const leb: usize = std.mem.readInt(u32, @as([]const u8, @embedFile("testdata/fs-none.ubifs"))[36..40], .little);
    var base: usize = 0;
    while (base + leb <= img.len) : (base += leb) {
        var off: usize = 0;
        while (off + ch_len <= leb) {
            const n = img[base + off ..];
            if (!std.mem.eql(u8, n[0..4], magic)) {
                // A master LEB's nodes are 512 apart; elsewhere the next
                // node follows at once.
                off += 8;
                continue;
            }
            const len: usize = std.mem.readInt(u32, n[16..20], .little);
            if (len < ch_len or len > leb - off) {
                off += 8;
                continue;
            }
            std.mem.writeInt(u32, n[4..8], crc(n[8..len]), .little);
            off += std.mem.alignForward(usize, len, 8);
        }
    }
}

test "UBIFS: every byte, word and long of every node at its extremes, the CRCs made good" {
    // The stored fixture: every declared number of the superblock, the
    // master nodes and each index, inode, entry and data node is at some
    // offset of a node's first 64 bytes or of an index node's branches.
    const img = fixtures[3];
    const leb: usize = std.mem.readInt(u32, img[36..40], .little);
    var fields: std.ArrayList(types.Field) = .empty;
    defer fields.deinit(testing.allocator);
    var base: usize = 0;
    while (base + leb <= img.len) : (base += leb) {
        var off: usize = 0;
        while (off + ch_len <= leb and std.mem.eql(u8, img[base + off ..][0..4], magic)) {
            const len: usize = std.mem.readInt(u32, img[base + off + 16 ..][0..4], .little);
            const span = if (img[base + off + 20] == node_idx) len else @min(len, 64);
            // The length and type, then the body (the CRC and sequence
            // number are not the reader's to trust).
            var k: usize = 16;
            while (k < span) : (k += 1) {
                for ([_]u8{ 1, 2, 4, 8 }) |w| {
                    if (k % w == 0 and k + w <= len) try fields.append(testing.allocator, .{ .off = base + off + k, .width = w });
                }
            }
            off += std.mem.alignForward(usize, len, 8);
        }
    }
    try testing.expect(fields.items.len > 500);
    try types.sweep(parse, img, fields.items, fixCrcs);
}

test "UBIFS: every leaf shortened together with its branch -- an error or a tree, never a read past the node" {
    // Proofreading (PLAN.md M33 FT-1): a data node of the common header
    // alone, named by a branch of that length, was read at its size field.
    const img = fixtures[3];
    const leb: usize = std.mem.readInt(u32, img[36..40], .little);
    const copy = try testing.allocator.alloc(u8, img.len);
    defer testing.allocator.free(copy);
    var tried: usize = 0;
    var base: usize = 0;
    while (base + leb <= img.len) : (base += leb) {
        var off: usize = 0;
        while (off + ch_len <= leb and std.mem.eql(u8, img[base + off ..][0..4], magic)) {
            const len: usize = std.mem.readInt(u32, img[base + off + 16 ..][0..4], .little);
            const n = img[base + off ..][0..len];
            if (n[20] == node_idx and std.mem.readInt(u16, n[26..28], .little) == 0) {
                for (0..std.mem.readInt(u16, n[24..26], .little)) |k| {
                    const br = base + off + idx_len + k * branch_len;
                    const lnum: usize = std.mem.readInt(u32, img[br..][0..4], .little);
                    const offs: usize = std.mem.readInt(u32, img[br + 4 ..][0..4], .little);
                    const full = std.mem.readInt(u32, img[br + 8 ..][0..4], .little);
                    for ([_]u32{ 0, 8, 23, 24, 25, 32, 40, 43, 44, 45, 46, 47, 48, 49, 50, 52, 55, 56, 57, 58, 112, 116, 159, 160, 161 }) |short| {
                        if (short >= full) continue;
                        @memcpy(copy, img);
                        std.mem.writeInt(u32, copy[br + 8 ..][0..4], short, .little);
                        std.mem.writeInt(u32, copy[lnum * leb + offs + 16 ..][0..4], short, .little);
                        if (short >= ch_len) std.mem.writeInt(u32, copy[lnum * leb + offs + 4 ..][0..4], crc(copy[lnum * leb + offs + 8 ..][0 .. short - 8]), .little);
                        // The index node's own CRC, its branch changed.
                        std.mem.writeInt(u32, copy[base + off + 4 ..][0..4], crc(copy[base + off + 8 ..][0 .. len - 8]), .little);
                        try types.runOnce(parse, copy);
                        tried += 1;
                    }
                }
            }
            off += std.mem.alignForward(usize, len, 8);
        }
    }
    try testing.expect(tried > 200);
}

test "UBIFS: an inode or data key twice in the index is an error; a name's key may repeat" {
    const img = fixtures[3];
    // The first leaf-level index node's second branch made its first: the
    // root inode's key twice.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            const leb: usize = std.mem.readInt(u32, b[36..40], .little);
            var off: usize = 8 * leb;
            while (!(std.mem.eql(u8, b[off..][0..4], magic) and b[off + 20] == node_idx and b[off + 26] == 0 and b[off + 27] == 0)) off += 8;
            @memcpy(b[off + idx_len + branch_len ..][0..branch_len], b[off + idx_len ..][0..branch_len]);
        }
    }.edit));
    // Keys out of order.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            const leb: usize = std.mem.readInt(u32, b[36..40], .little);
            var off: usize = 8 * leb;
            while (!(std.mem.eql(u8, b[off..][0..4], magic) and b[off + 20] == node_idx and b[off + 26] == 0 and b[off + 27] == 0)) off += 8;
            var t: [branch_len]u8 = undefined;
            @memcpy(&t, b[off + idx_len ..][0..branch_len]);
            @memcpy(b[off + idx_len ..][0..branch_len], b[off + idx_len + branch_len ..][0..branch_len]);
            @memcpy(b[off + idx_len + branch_len ..][0..branch_len], &t);
        }
    }.edit));
}

test "UBIFS: a file with many names is built once (300 entries of one key to one inode)" {
    // Proofreading: file() walked the inode's data nodes again for every
    // entry naming it, and charged its size each time.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 400 << 10 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, @embedFile("testdata/fs-names.ubifs"), 0);
    try testing.expectEqual(300, f.entries.len);
    for (f.entries) |e| {
        try testing.expectEqualStrings("f", e.path);
        try testing.expectEqual(4096, e.data.len);
        try testing.expectEqual(f.entries[0].data.ptr, e.data.ptr);
    }
}

fn parseCopy(img: []const u8, comptime edit: fn ([]u8) void) Error!usize {
    const copy = try testing.allocator.dupe(u8, img);
    defer testing.allocator.free(copy);
    edit(copy);
    fixCrcs(copy);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    return (try parse(&ctx, copy, 0)).entries.len;
}

/// lnum:offs:len of the root index node, from the first master node.
fn rootOf(img: []const u8) [3]u32 {
    const leb: usize = std.mem.readInt(u32, img[36..40], .little);
    const m = img[leb..];
    return .{ std.mem.readInt(u32, m[48..52], .little), std.mem.readInt(u32, m[52..56], .little), std.mem.readInt(u32, m[56..60], .little) };
}

test "UBIFS: an index node that names itself, or one below it twice, is an error" {
    const img = fixtures[3];
    try testing.expectEqual(11, try parseCopy(img, struct {
        fn edit(_: []u8) void {}
    }.edit));
    // The root's first branch names the root.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            const leb: usize = std.mem.readInt(u32, b[36..40], .little);
            const r = rootOf(b);
            const br = b[r[0] * leb + r[1] + idx_len ..][0..12];
            for (r, 0..) |v, i| std.mem.writeInt(u32, br[i * 4 ..][0..4], v, .little);
        }
    }.edit));
    // Its second branch names what the first does.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            const leb: usize = std.mem.readInt(u32, b[36..40], .little);
            const r = rootOf(b);
            const n = b[r[0] * leb + r[1] ..];
            @memcpy(n[idx_len + branch_len ..][0..12], n[idx_len..][0..12]);
        }
    }.edit));
    // The root says it is a leaf-level node while its children are index
    // nodes: their type does not match.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            const leb: usize = std.mem.readInt(u32, b[36..40], .little);
            const r = rootOf(b);
            std.mem.writeInt(u16, b[r[0] * leb + r[1] + 26 ..][0..2], 0, .little);
        }
    }.edit));
}

/// The directory entry named `name` in `b`: its node's offset.
fn dentAt(b: []const u8, name: []const u8) usize {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, b, from, name)) |i| : (from = i + 1) {
        if (i >= dent_len and std.mem.eql(u8, b[i - dent_len ..][0..4], magic) and b[i - dent_len + 20] == node_dent) return i - dent_len;
    }
    unreachable;
}

test "UBIFS: a directory that holds its parent, an entry without an inode" {
    const img = fixtures[3];
    // etc/rcS becomes a name for inode 65 (bin), a directory: bin is then
    // reached twice.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            std.mem.writeInt(u64, b[dentAt(b, "rcS") + 40 ..][0..8], 65, .little);
        }
    }.edit));
    // bin/sh becomes a name for the root.
    try testing.expectError(Error.Corrupt, parseCopy(img, struct {
        fn edit(b: []u8) void {
            std.mem.writeInt(u64, b[dentAt(b, "sh") + 40 ..][0..8], 1, .little);
        }
    }.edit));
    // An entry whose inode is not in the index is listed, not followed.
    const copy = try testing.allocator.dupe(u8, img);
    defer testing.allocator.free(copy);
    std.mem.writeInt(u64, copy[dentAt(copy, "rcS") + 40 ..][0..8], 0x1_0000_0041, .little);
    fixCrcs(copy);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, copy, 0);
    try testing.expectEqualStrings("no inode", find(f, "etc/rcS").?.bad.?);
}

test "UBIFS: a data node that fails its CRC makes its file bad, the rest read" {
    const img = fixtures[0];
    const copy = try testing.allocator.dupe(u8, img);
    defer testing.allocator.free(copy);
    // The first data node (type 1) of the image: busybox's block 0.
    const leb: usize = std.mem.readInt(u32, img[36..40], .little);
    var off: usize = 8 * leb;
    while (!(std.mem.eql(u8, copy[off..][0..4], magic) and copy[off + 20] == node_data)) off += 8;
    copy[off + data_len + 5] ^= 0x40;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, copy, 0);
    try testing.expectEqual(11, f.entries.len);
    try testing.expectEqualStrings("block 0 corrupt", find(f, "bin/busybox").?.bad.?);
    try testing.expectEqualStrings("block 0 corrupt", find(f, "etc/hard").?.bad.?);
    try testing.expectEqual(null, find(f, "etc/rcS").?.bad);
}

test "UBIFS: the newest master node of a LEB is the current one" {
    // Three master nodes in each master LEB, the first two naming an
    // older root (a level-0 node of the same tree: fewer entries).
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, @embedFile("testdata/fs-masters.ubifs"), 0);
    try testing.expectEqual(11, f.entries.len);
    for (f.facts) |fact| {
        if (std.mem.eql(u8, fact.key, "commit")) try testing.expectEqual(2, fact.value.int);
    }
}

test "UBIFS: a file's size is charged before it is built; an encrypted volume is Unsupported" {
    const img = fixtures[3];
    // etc/empty (inode 70) says it is 2^40 bytes: all hole.
    const copy = try testing.allocator.dupe(u8, img);
    defer testing.allocator.free(copy);
    const leb: usize = std.mem.readInt(u32, img[36..40], .little);
    var off: usize = 8 * leb;
    while (!(std.mem.eql(u8, copy[off..][0..4], magic) and copy[off + 20] == node_ino and std.mem.readInt(u32, copy[off + 24 ..][0..4], .little) == 70)) off += 8;
    std.mem.writeInt(u64, copy[off + 48 ..][0..8], 1 << 40, .little);
    fixCrcs(copy);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 20 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    try testing.expectError(Error.TooLarge, parse(&ctx, copy, 0));
    try testing.expectError(Error.Unsupported, parseCopy(img, struct {
        fn edit(b: []u8) void {
            b[28] |= 0x10;
        }
    }.edit));
}
