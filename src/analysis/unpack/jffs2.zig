//! JFFS2 (PLAN.md M33 FT-1; the kernel's jffs2.h and scan.c): a log of
//! nodes in erase blocks, either endian. Directory entries name inodes,
//! the highest version of a name winning (an inode number of 0 deletes
//! it); an inode's data nodes are laid down in version order, its latest
//! node giving its mode and size. Node and data CRCs are checked: a node
//! whose header CRC fails is skipped, one whose data CRC fails leaves its
//! file listed as bad. Compressors: none, zero, rtime, zlib, lzo.

const std = @import("std");
const types = @import("types.zig");
const decomp = @import("decomp.zig");
const cpio = @import("cpio.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic_le = "\x85\x19";
pub const magic_be = "\x19\x85";
const node_accurate: u16 = 0x2000;
const type_dirent: u16 = 0xE001;
const type_inode: u16 = 0xE002;
const root_ino: u32 = 1;

/// The kernel's crc32(0, ...): no inversion before or after.
fn crc(data: []const u8) u32 {
    var h = std.hash.Crc32.init();
    h.crc = 0;
    h.update(data);
    return ~h.final();
}

const Dirent = struct { pino: u32, version: u32, ino: u32, dtype: u8, name: []const u8 };
const Inode = struct {
    ino: u32,
    version: u32,
    mode: u32,
    isize: u32,
    offset: u32,
    dsize: u32,
    compr: u8,
    data: []const u8,
    crc_ok: bool,
};

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    const m = try c.at(0, 2);
    const endian: std.builtin.Endian = if (std.mem.eql(u8, m, magic_le)) .little else if (std.mem.eql(u8, m, magic_be)) .big else return Error.NotThis;
    var dirents: std.ArrayList(Dirent) = .empty;
    var inodes: std.ArrayList(Inode) = .empty;
    var pos: u64 = 0;
    var end: u64 = 0;
    var nodes: u64 = 0;
    var obsolete: u64 = 0;
    var bad_hdr: u64 = 0;
    while (pos + 12 <= c.data.len) {
        const hdr = try c.at(pos, 12);
        const magic = std.mem.readInt(u16, hdr[0..2], endian);
        if (magic != 0x1985) {
            const w = std.mem.readInt(u32, hdr[0..4], .little);
            // Erased or zeroed flash between nodes.
            if (w == 0xffffffff or w == 0) {
                pos += 4;
                continue;
            }
            break;
        }
        const ntype = std.mem.readInt(u16, hdr[2..4], endian);
        const totlen = std.mem.readInt(u32, hdr[4..8], endian);
        var check: [8]u8 = hdr[0..8].*;
        std.mem.writeInt(u16, check[2..4], ntype | node_accurate, endian);
        if (crc(&check) != std.mem.readInt(u32, hdr[8..12], endian) or totlen < 12 or totlen > c.data.len - pos) {
            if (pos == 0) return Error.NotThis;
            bad_hdr += 1;
            pos += 4;
            continue;
        }
        const node = try c.at(pos, totlen);
        nodes += 1;
        if (nodes > 1 << 22) return Error.TooLarge;
        end = pos + totlen;
        // A broken log is not searched again for a node inside it.
        ctx.reach(end);
        pos = std.mem.alignForward(u64, end, 4);
        if (ntype & node_accurate == 0) {
            obsolete += 1;
            continue;
        }
        const n = Cur.init(node);
        switch (ntype) {
            type_dirent => {
                if (totlen < 40) continue;
                if (crc(node[0..32]) != try n.int(u32, 32, endian)) continue;
                const nsize = node[28];
                const name = n.at(40, nsize) catch continue;
                if (crc(name) != try n.int(u32, 36, endian)) continue;
                try dirents.append(ctx.arena, .{
                    .pino = try n.int(u32, 12, endian),
                    .version = try n.int(u32, 16, endian),
                    .ino = try n.int(u32, 20, endian),
                    .dtype = node[29],
                    .name = name,
                });
            },
            type_inode => {
                if (totlen < 68) continue;
                if (crc(node[0..64]) != try n.int(u32, 64, endian)) continue;
                const csize = try n.int(u32, 48, endian);
                const data = n.at(68, csize) catch continue;
                try inodes.append(ctx.arena, .{
                    .ino = try n.int(u32, 12, endian),
                    .version = try n.int(u32, 16, endian),
                    .mode = try n.int(u32, 20, endian),
                    .isize = try n.int(u32, 28, endian),
                    .offset = try n.int(u32, 44, endian),
                    .dsize = try n.int(u32, 52, endian),
                    .compr = node[56],
                    .data = data,
                    .crc_ok = crc(data) == try n.int(u32, 60, endian),
                });
            },
            else => {},
        }
    }
    if (nodes == 0) return Error.NotThis;
    var b = types.Builder{ .ctx = ctx };
    try b.str("endian", @tagName(endian));
    try b.fact("nodes", .{ .int = nodes });
    if (obsolete > 0) try b.fact("obsolete_nodes", .{ .int = obsolete });
    if (bad_hdr > 0) try b.fact("bad_header_crcs", .{ .int = bad_hdr });
    try tree(ctx, &b, dirents.items, inodes.items, endian);
    return b.done(end);
}

fn lessVersion(_: void, a: Inode, b: Inode) bool {
    return a.ino < b.ino or (a.ino == b.ino and a.version < b.version);
}

fn tree(ctx: *Ctx, b: *types.Builder, dirents: []const Dirent, inodes: []Inode, endian: std.builtin.Endian) Error!void {
    // The live name of each (parent, name): its highest version.
    const Key = struct { pino: u32, name: []const u8 };
    const KeyCtx = struct {
        pub fn hash(_: @This(), k: Key) u64 {
            var h = std.hash.Wyhash.init(k.pino);
            h.update(k.name);
            return h.final();
        }
        pub fn eql(_: @This(), a: Key, x: Key) bool {
            return a.pino == x.pino and std.mem.eql(u8, a.name, x.name);
        }
    };
    var live: std.HashMapUnmanaged(Key, Dirent, KeyCtx, 80) = .empty;
    for (dirents) |d| {
        const gop = try live.getOrPut(ctx.arena, .{ .pino = d.pino, .name = d.name });
        if (!gop.found_existing or gop.value_ptr.version < d.version) gop.value_ptr.* = d;
    }
    // Each directory inode's one name, for paths.
    var parent: std.AutoHashMapUnmanaged(u32, Dirent) = .empty;
    var it = live.valueIterator();
    while (it.next()) |d| if (d.ino != 0 and d.dtype == 4) try parent.put(ctx.arena, d.ino, d.*);

    std.mem.sort(Inode, inodes, {}, lessVersion);
    var names: std.ArrayList(Dirent) = .empty;
    it = live.valueIterator();
    while (it.next()) |d| if (d.ino != 0) try names.append(ctx.arena, d.*);
    std.mem.sort(Dirent, names.items, {}, struct {
        fn f(_: void, x: Dirent, y: Dirent) bool {
            return x.pino < y.pino or (x.pino == y.pino and std.mem.order(u8, x.name, y.name) == .lt);
        }
    }.f);
    for (names.items) |d| {
        const path = (try pathOf(ctx, &parent, d)) orelse continue;
        // The inode's nodes, by version.
        var lo: usize = 0;
        var hi: usize = inodes.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (inodes[mid].ino < d.ino) lo = mid + 1 else hi = mid;
        }
        var e_ = lo;
        while (e_ < inodes.len and inodes[e_].ino == d.ino) e_ += 1;
        const nodes = inodes[lo..e_];
        if (nodes.len == 0) {
            try b.add(.{ .path = path, .kind = if (d.dtype == 4) .dir else .file, .bad = if (d.dtype == 4) null else "no inode" });
            continue;
        }
        const latest = nodes[nodes.len - 1];
        const kind = cpio.kindOf(latest.mode);
        var e = types.Entry{ .path = path, .kind = kind, .mode = latest.mode & 0o7777 };
        if (kind != .dir and kind != .fifo and kind != .socket) {
            const r = try contents(ctx, nodes, latest.isize);
            e.bad = r.bad;
            switch (kind) {
                .file => e.data = r.data,
                .symlink => e.target = r.data,
                .chardev, .blockdev => if (r.data.len == 2) {
                    const v = std.mem.readInt(u16, r.data[0..2], endian);
                    e.major = v >> 8;
                    e.minor = v & 0xff;
                } else if (r.data.len == 4) {
                    const v = std.mem.readInt(u32, r.data[0..4], endian);
                    e.major = (v & 0xfff00) >> 8;
                    e.minor = (v & 0xff) | ((v >> 12) & 0xfff00);
                },
                else => {},
            }
        }
        try b.add(e);
    }
}

/// "a/b/c" from the root down, or null for a name not reachable from it
/// (an orphan, a loop).
fn pathOf(ctx: *Ctx, parent: *std.AutoHashMapUnmanaged(u32, Dirent), d: Dirent) Error!?[]const u8 {
    var parts: [64][]const u8 = undefined;
    var n: usize = 0;
    parts[n] = d.name;
    n += 1;
    var p = d.pino;
    while (p != root_ino) {
        if (n == parts.len) return null;
        const up = parent.get(p) orelse return null;
        parts[n] = up.name;
        n += 1;
        p = up.pino;
    }
    var len: usize = n - 1;
    for (parts[0..n]) |part| len += part.len;
    // PATH_MAX; and a path is built for every name, so it is charged.
    if (len > max_path) return null;
    try ctx.budget.take(len);
    var out: std.ArrayList(u8) = .empty;
    var i = n;
    while (i > 0) {
        i -= 1;
        try out.appendSlice(ctx.arena, parts[i]);
        if (i > 0) try out.append(ctx.arena, '/');
    }
    return out.items;
}

const max_path = 4096;
const max_node = 1 << 20;

/// A file's bytes from its nodes. Its size is charged, and each node's
/// decompressed size: a 68-byte node may say 1 MiB of zeros, so 1500 of
/// them are 1.5 GiB of work (and were 1.5 GiB of memory, a buffer each,
/// before the proofreading of PLAN.md M33 FT-1). One buffer serves every
/// node.
fn contents(ctx: *Ctx, nodes: []const Inode, size: u32) Error!struct { data: []const u8, bad: ?[]const u8 } {
    try ctx.budget.take(size);
    const out = try ctx.arena.alloc(u8, size);
    @memset(out, 0);
    var bad: ?[]const u8 = null;
    var page_buf: []u8 = &.{};
    defer ctx.gpa.free(page_buf);
    for (nodes) |n| {
        if (n.dsize == 0) continue;
        if (n.dsize > max_node) return .{ .data = "", .bad = "node larger than 1 MiB" };
        if (!n.crc_ok) bad = "data CRC";
        // What lands in the file: the node's bytes up to its end.
        const k: usize = if (n.offset >= size) 0 else @min(n.dsize, size - n.offset);
        if (n.compr == 1) {
            // Zeros: no buffer, only the bytes they cover.
            if (bad != null) break;
            try ctx.budget.take(k);
            if (k > 0) @memset(out[n.offset..][0..k], 0);
            continue;
        }
        if (n.compr != 0) try ctx.budget.take(n.dsize);
        if (page_buf.len == 0) page_buf = try ctx.gpa.alloc(u8, max_node);
        const page = page_buf[0..n.dsize];
        switch (n.compr) {
            0 => if (n.data.len < n.dsize) {
                bad = "short node";
            } else @memcpy(page, n.data[0..n.dsize]),
            2 => decomp.rtime(n.data, page) catch {
                bad = "rtime stream corrupt";
            },
            6 => _ = decomp.block(ctx.gpa, .zlib, n.data, page, false) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => bad = "zlib stream corrupt",
            },
            7 => _ = decomp.lzo1x(n.data, page, false) catch {
                bad = "lzo stream corrupt";
            },
            else => bad = "a compressor not read here (rubin, lzma)",
        }
        if (bad != null) break;
        if (k > 0) @memcpy(out[n.offset..][0..k], page[0..k]);
    }
    return .{ .data = if (bad == null) out else "", .bad = bad };
}

const testing = std.testing;

test "JFFS2, both endians: versions, deletion, a link, a device, compressors" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    for ([_][]const u8{ @embedFile("testdata/fs-le.jffs2"), @embedFile("testdata/fs-be.jffs2") }) |img| {
        const f = try parse(&ctx, img, 0);
        var seen: usize = 0;
        for (f.entries) |e| {
            try testing.expectEqual(null, e.bad);
            try testing.expect(!std.mem.eql(u8, e.path, "gone"));
            if (std.mem.eql(u8, e.path, "version")) {
                try testing.expectEqualStrings("new", e.data);
                seen += 1;
            }
            if (std.mem.eql(u8, e.path, "etc/init")) {
                try testing.expectEqual(6000, e.data.len);
                seen += 1;
            }
            if (std.mem.eql(u8, e.path, "etc/rc")) {
                try testing.expectEqualStrings("init", e.target);
                seen += 1;
            }
            if (std.mem.eql(u8, e.path, "console")) {
                try testing.expect(e.kind == .chardev and e.major == 5 and e.minor == 1);
                seen += 1;
            }
            if (std.mem.eql(u8, e.path, "zeros")) {
                try testing.expectEqual(4096, e.data.len);
                seen += 1;
            }
        }
        try testing.expectEqual(5, seen);
    }
}

/// Every node's header and node CRCs (and a dirent's name CRC) made good
/// again, so a field set by the sweep reaches the parser.
fn fixCrcs(img: []u8) void {
    if (img.len < 2) return;
    const endian: std.builtin.Endian = if (img[0] == 0x85) .little else .big;
    var p: usize = 0;
    while (p + 12 <= img.len) {
        if (std.mem.readInt(u16, img[p..][0..2], endian) != 0x1985) {
            p += 4;
            continue;
        }
        const ntype = std.mem.readInt(u16, img[p + 2 ..][0..2], endian);
        const totlen = std.mem.readInt(u32, img[p + 4 ..][0..4], endian);
        var check: [8]u8 = img[p..][0..8].*;
        std.mem.writeInt(u16, check[2..4], ntype | node_accurate, endian);
        std.mem.writeInt(u32, img[p + 8 ..][0..4], crc(&check), endian);
        const t = ntype | node_accurate;
        if (t == type_dirent and p + 40 <= img.len) {
            std.mem.writeInt(u32, img[p + 32 ..][0..4], crc(img[p..][0..32]), endian);
            const nsize = img[p + 28];
            if (p + 40 + nsize <= img.len) std.mem.writeInt(u32, img[p + 36 ..][0..4], crc(img[p + 40 ..][0..nsize]), endian);
        } else if (t == type_inode and p + 68 <= img.len) {
            std.mem.writeInt(u32, img[p + 64 ..][0..4], crc(img[p..][0..64]), endian);
        }
        p += if (totlen >= 12 and totlen <= img.len - p) std.mem.alignForward(usize, totlen, 4) else 4;
    }
}

test "JFFS2: every node's declared length, numbers, sizes and offsets at their extremes" {
    const a = testing.allocator;
    for ([_][]const u8{ @embedFile("testdata/fs-le.jffs2"), @embedFile("testdata/fs-be.jffs2") }) |img| {
        const endian: std.builtin.Endian = if (img[0] == 0x85) .little else .big;
        var fields: std.ArrayList(types.Field) = .empty;
        defer fields.deinit(a);
        var p: usize = 0;
        var seen_d: usize = 0;
        var seen_i: usize = 0;
        while (p + 12 <= img.len) {
            if (std.mem.readInt(u16, img[p..][0..2], endian) != 0x1985) {
                p += 4;
                continue;
            }
            const ntype = std.mem.readInt(u16, img[p + 2 ..][0..2], endian);
            const totlen = std.mem.readInt(u32, img[p + 4 ..][0..4], endian);
            // The first few of each kind of node.
            if (ntype == type_dirent and seen_d < 4) {
                seen_d += 1;
                try fields.append(a, .{ .off = p + 4, .width = 4, .endian = endian });
                for ([_]usize{ 12, 16, 20 }) |o| try fields.append(a, .{ .off = p + o, .width = 4, .endian = endian });
                try fields.append(a, .{ .off = p + 28, .width = 1 });
                try fields.append(a, .{ .off = p + 29, .width = 1 });
            } else if (ntype == type_inode and seen_i < 6) {
                seen_i += 1;
                try fields.append(a, .{ .off = p + 4, .width = 4, .endian = endian });
                for ([_]usize{ 12, 16, 20, 28, 44, 48, 52 }) |o| try fields.append(a, .{ .off = p + o, .width = 4, .endian = endian });
                try fields.append(a, .{ .off = p + 56, .width = 1 });
            }
            p += std.mem.alignForward(usize, totlen, 4);
        }
        try testing.expect(seen_d >= 3 and seen_i >= 3);
        try types.sweep(parse, img, fields.items, fixCrcs);
    }
}

/// A file of `n` 68-byte inode nodes, each saying 1 MiB of zeros (or of
/// rtime) for a 16-byte file: poc/bomb.jffs2.
fn bomb(a: std.mem.Allocator, n: usize, compr: u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var d = [_]u8{0} ** 44;
    std.mem.writeInt(u16, d[0..2], 0x1985, .little);
    std.mem.writeInt(u16, d[2..4], type_dirent, .little);
    std.mem.writeInt(u32, d[4..8], 41, .little);
    std.mem.writeInt(u32, d[12..16], root_ino, .little);
    std.mem.writeInt(u32, d[16..20], 1, .little);
    std.mem.writeInt(u32, d[20..24], 2, .little);
    d[28] = 1;
    d[29] = 8;
    d[40] = 'f';
    try out.appendSlice(a, &d);
    for (0..n) |i| {
        var x = [_]u8{0} ** 68;
        std.mem.writeInt(u16, x[0..2], 0x1985, .little);
        std.mem.writeInt(u16, x[2..4], type_inode, .little);
        std.mem.writeInt(u32, x[4..8], 68, .little);
        std.mem.writeInt(u32, x[12..16], 2, .little);
        std.mem.writeInt(u32, x[16..20], @intCast(i + 1), .little);
        std.mem.writeInt(u32, x[20..24], 0o100644, .little);
        std.mem.writeInt(u32, x[28..32], 16, .little);
        std.mem.writeInt(u32, x[52..56], 1 << 20, .little);
        x[56] = compr;
        try out.appendSlice(a, &x);
    }
    fixCrcs(out.items);
    return out.toOwnedSlice(a);
}

test "JFFS2: a node's declared 1 MiB is charged and its buffer shared (poc/bomb.jffs2)" {
    for ([_]u8{ 1, 2 }) |compr| {
        const img = try bomb(testing.allocator, 200, compr);
        defer testing.allocator.free(img);
        var peak = types.Meter{ .child = testing.allocator };
        var arena = std.heap.ArenaAllocator.init(peak.allocator());
        defer arena.deinit();
        var budget = types.Budget{ .left = 1 << 30 };
        var ctx = Ctx{ .arena = arena.allocator(), .gpa = peak.allocator(), .budget = &budget };
        const f = parse(&ctx, img, 0) catch |e| return e;
        try testing.expectEqual(1, f.entries.len);
        // 200 MiB said, a few MiB held: one 1 MiB buffer, not one a node.
        try testing.expect(peak.peak < 4 << 20);
        // Zeros cost what they cover (16 bytes a node); a stream its size.
        const spent = (1 << 30) - budget.left;
        if (compr == 1) try testing.expect(spent < 1 << 16) else try testing.expect(spent >= 1 << 20);
    }
    // Under a small --max-bytes the rtime bomb stops at the budget.
    const img = try bomb(testing.allocator, 200, 2);
    defer testing.allocator.free(img);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 4096 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    try testing.expectError(Error.TooLarge, parse(&ctx, img, 0));
}

test "mutated JFFS2: an error or a tree, never a panic" {
    try types.mutate(parse, @embedFile("testdata/fs-le.jffs2"), 1000, 91);
    try types.mutate(parse, @embedFile("testdata/fs-be.jffs2"), 1000, 92);
}
