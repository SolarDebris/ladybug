//! CPIO archives (PLAN.md M33 FT-1): the SVR4 "newc" format and its
//! "crc" variant (hex fields, 4-byte padding; the initramfs format) and
//! the POSIX "odc" format (octal, no padding), up to TRAILER!!!. A
//! hard link's data is taken from the link that carries it.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic_newc = "070701";
pub const magic_crc = "070702";
pub const magic_odc = "070707";

fn num(field: []const u8, base: u8) Error!u64 {
    return std.fmt.parseInt(u64, field, base) catch Error.Corrupt;
}

pub fn kindOf(mode: u64) types.Kind {
    return switch (mode & 0o170000) {
        0o040000 => .dir,
        0o120000 => .symlink,
        0o020000 => .chardev,
        0o060000 => .blockdev,
        0o010000 => .fifo,
        0o140000 => .socket,
        else => .file,
    };
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    var c = Cur.init(try Cur.init(blob).from(at));
    const first = try c.at(0, 6);
    const odc = std.mem.eql(u8, first, magic_odc);
    if (!odc and !std.mem.eql(u8, first, magic_newc) and !std.mem.eql(u8, first, magic_crc)) return Error.NotThis;
    var b = types.Builder{ .ctx = ctx };
    try b.fact("variant", .{ .str = if (odc) "odc" else if (first[5] == '2') "crc" else "newc" });
    const Link = struct { ino: u64, dev: u64, idx: usize };
    var links: std.ArrayList(Link) = .empty;
    var bad_crc: u64 = 0;
    var trailer = false;
    while (true) {
        const start = c.pos;
        const magic = try c.take(6);
        var ino: u64 = 0;
        var mode: u64 = 0;
        var nlink: u64 = 0;
        var size: u64 = 0;
        var namesize: u64 = 0;
        var dev: u64 = 0;
        var rmaj: u64 = 0;
        var rmin: u64 = 0;
        var check: ?u64 = null;
        if (odc) {
            if (!std.mem.eql(u8, magic, magic_odc)) return Error.Corrupt;
            dev = try num(try c.take(6), 8);
            ino = try num(try c.take(6), 8);
            mode = try num(try c.take(6), 8);
            _ = try c.take(12); // uid, gid
            nlink = try num(try c.take(6), 8);
            const rdev = try num(try c.take(6), 8);
            rmaj = rdev >> 8;
            rmin = rdev & 0xff;
            _ = try c.take(11); // mtime
            namesize = try num(try c.take(6), 8);
            size = try num(try c.take(11), 8);
        } else {
            if (!std.mem.eql(u8, magic, first)) return Error.Corrupt;
            var f: [13]u64 = undefined;
            for (&f) |*v| v.* = try num(try c.take(8), 16);
            ino = f[0];
            mode = f[1];
            nlink = f[4];
            size = f[6];
            dev = (f[7] << 32) | f[8];
            rmaj = f[9];
            rmin = f[10];
            namesize = f[11];
            if (first[5] == '2') check = f[12];
        }
        if (namesize == 0) return Error.Corrupt;
        const name_raw = try c.take(namesize);
        const name = name_raw[0 .. namesize - 1];
        if (!odc) c.pos = std.mem.alignForward(usize, c.pos, 4);
        // A header's padding is relative to the archive's start.
        if (std.mem.eql(u8, name, "TRAILER!!!")) {
            trailer = true;
            break;
        }
        // A broken archive (no trailer) is not searched again for a
        // header inside it: from each, the same headers to the same end.
        ctx.reach(c.pos);
        const data_off = c.pos;
        const data = try c.take(size);
        if (!odc) c.pos = std.mem.alignForward(usize, c.pos, 4);
        if (check) |want| {
            var sum: u32 = 0;
            for (data) |x| sum +%= x;
            if (sum != @as(u32, @truncate(want))) bad_crc += 1;
        }
        _ = start;
        if (std.mem.eql(u8, name, ".")) continue;
        const kind = kindOf(mode);
        try b.add(.{
            .path = name,
            .kind = kind,
            .data = if (kind == .file) data else "",
            .target = if (kind == .symlink) data else "",
            .mode = @truncate(mode & 0o7777),
            .major = @truncate(rmaj),
            .minor = @truncate(rmin),
            .offset = if (kind == .file) data_off else null,
        });
        if (kind == .file and nlink > 1) try links.append(ctx.arena, .{ .ino = ino, .dev = dev, .idx = b.entries.items.len - 1 });
    }
    if (!trailer) return Error.Truncated;
    // Hard links: newc stores the data once, with the last link.
    const es = b.entries.items;
    for (links.items) |l| if (es[l.idx].data.len == 0) {
        for (links.items) |o| if (o.ino == l.ino and o.dev == l.dev and es[o.idx].data.len > 0) {
            es[l.idx].data = es[o.idx].data;
            es[l.idx].offset = es[o.idx].offset;
            break;
        };
    };
    if (bad_crc > 0) try b.fact("crc_mismatches", .{ .int = bad_crc });
    return b.done(c.pos);
}

const testing = std.testing;

test "cpio newc, crc and odc: files, a hard link's data, a device, a symlink" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, @embedFile("testdata/fs.cpio"), 0);
    try testing.expectEqual(6, f.entries.len);
    try testing.expectEqual(types.Kind.dir, f.entries[0].kind);
    try testing.expectEqualStrings("sh", f.entries[2].target);
    try testing.expectEqual(types.Kind.chardev, f.entries[3].kind);
    try testing.expectEqual(3, f.entries[3].minor);
    try testing.expectEqual(40, f.entries[4].data.len);
    try testing.expectEqualSlices(u8, f.entries[5].data, f.entries[4].data);
    const o = try parse(&ctx, @embedFile("testdata/fs.odc.cpio"), 0);
    try testing.expectEqual(77, o.entries[0].data.len);
    const r = try parse(&ctx, @embedFile("testdata/fs.crc.cpio"), 0);
    try testing.expectEqual(78, r.entries[0].data.len);
    for (r.facts) |x| try testing.expect(!std.mem.eql(u8, x.key, "crc_mismatches"));
}

/// Each newc/crc header field set as text to the extremes: 8 hex digits.
fn sweepText(seed: []const u8, hex: bool) !void {
    const gpa = testing.allocator;
    const copy = try gpa.dupe(u8, seed);
    defer gpa.free(copy);
    // The fields of the first three headers.
    var heads: [3]usize = undefined;
    var nh: usize = 0;
    var from: usize = 0;
    while (nh < heads.len) {
        const i = std.mem.indexOfPos(u8, seed, from, "07070") orelse break;
        heads[nh] = i;
        nh += 1;
        from = i + 6;
    }
    const n = seed.len;
    for (heads[0..nh]) |h| {
        // newc: 13 fields of 8 hex digits from 6; odc: 6, 6, 6, 6, 6, 6,
        // 6, 11, 6, 11 octal digits from 6.
        const widths_odc = [_]usize{ 6, 6, 6, 6, 6, 6, 6, 11, 6, 11 };
        var off: usize = h + 6;
        for (0..if (hex) 13 else widths_odc.len) |k| {
            const w: usize = if (hex) 8 else widths_odc[k];
            const vals = [_]u64{ 0, 1, 2, n - 1, n, n + 1, n - off, std.math.maxInt(u64), std.math.maxInt(u32), 0xfffffffe };
            for (vals) |v| {
                @memcpy(copy, seed);
                var buf: [24]u8 = undefined;
                const max_v: u64 = if (hex) std.math.maxInt(u32) else (@as(u64, 1) << @intCast(3 * w)) - 1;
                const t = if (hex)
                    std.fmt.bufPrint(&buf, "{x:0>8}", .{@min(v, max_v)}) catch unreachable
                else
                    std.fmt.bufPrint(&buf, "{o:0>[1]}", .{ @min(v, max_v), w }) catch unreachable;
                @memcpy(copy[off..][0..w], t[0..w]);
                try types.runOnce(parse, copy);
            }
            off += w;
        }
    }
}

test "cpio: every header's sizes and numbers at their extremes, as text" {
    try sweepText(@embedFile("testdata/fs.cpio"), true);
    try sweepText(@embedFile("testdata/fs.crc.cpio"), true);
    try sweepText(@embedFile("testdata/fs.odc.cpio"), false);
}

test "mutated cpio: an error or entries, never a panic" {
    try types.mutate(parse, @embedFile("testdata/fs.cpio"), 1000, 31);
    try types.mutate(parse, @embedFile("testdata/fs.odc.cpio"), 500, 32);
    try types.mutate(parse, @embedFile("testdata/fs.crc.cpio"), 500, 33);
}
