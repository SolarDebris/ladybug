//! Zip archives (PKWARE's APPNOTE, PLAN.md M33 FT-1), read from the
//! central directory: stored and deflated members, each CRC checked; a
//! Unix mode in the external attributes gives directories and symlinks.
//! A `manifest.json` at the top makes it an nRF DFU package (nrfutil's),
//! whose manifest's file names are given as facts. Zip64, encryption and
//! other methods are listed, not extracted.

const std = @import("std");
const types = @import("types.zig");
const decomp = @import("decomp.zig");
const cpio = @import("cpio.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic = "PK\x03\x04";
const eocd_magic = "PK\x05\x06";
const cd_magic = "PK\x01\x02";

/// The end-of-central-directory record of the zip starting at `at`: the
/// first one after it whose directory lies between them. The walk's index
/// has them for the whole blob, found once: a scan from every local
/// header to the end was quadratic in a blob of them (PLAN.md M33 FT-1's
/// proofreading: 256 KiB of "PK\x03\x04" took 5.8 s).
fn findEocd(ctx: *Ctx, blob: []const u8, at: u64, c: Cur) Error!?u64 {
    if (ctx.indexFor(blob)) |ix| {
        const end = (try ix.zipEnd(ctx.gpa, at)) orelse return null;
        return end - at;
    }
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, c.data, from, eocd_magic)) |i| : (from = i + 1) {
        const e = c.at(i, 22) catch return null;
        const cd_size = std.mem.readInt(u32, e[12..16], .little);
        const cd_off = std.mem.readInt(u32, e[16..20], .little);
        if (@as(u64, cd_off) + cd_size == i) return i;
    }
    return null;
}

const Member = struct {
    name: []const u8,
    flags: u16,
    method: u16,
    crc: u32,
    csize: u32,
    usize_: u32,
    made_by: u16,
    ext: u32,
    lho: u64,
    data_off: u64,
    raw: []const u8,
    overlaps: bool = false,
};

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), magic)) return Error.NotThis;
    const eocd = (try findEocd(ctx, blob, at, c)) orelse return Error.Truncated;
    const count = try c.int(u16, eocd + 10, .little);
    const cd_off = try c.int(u32, eocd + 16, .little);
    const comment_len = try c.int(u16, eocd + 20, .little);
    var b = types.Builder{ .ctx = ctx };
    try b.fact("members", .{ .int = count });
    // The central directory first, every member placed; then the bytes.
    const members = try ctx.arena.alloc(Member, count);
    var p: u64 = cd_off;
    for (members) |*m| {
        if (!std.mem.eql(u8, try c.at(p, 4), cd_magic)) return Error.Corrupt;
        const nlen = try c.int(u16, p + 28, .little);
        const xlen = try c.int(u16, p + 30, .little);
        const klen = try c.int(u16, p + 32, .little);
        const lho = try c.int(u32, p + 42, .little);
        m.* = .{
            .flags = try c.int(u16, p + 8, .little),
            .method = try c.int(u16, p + 10, .little),
            .crc = try c.int(u32, p + 16, .little),
            .csize = try c.int(u32, p + 20, .little),
            .usize_ = try c.int(u32, p + 24, .little),
            .made_by = try c.int(u16, p + 4, .little),
            .ext = try c.int(u32, p + 38, .little),
            .name = try c.at(p + 46, nlen),
            .lho = lho,
            .data_off = 0,
            .raw = "",
        };
        p += 46 + @as(u64, nlen) + xlen + klen;
        // The local header's own name and extra lengths place the data.
        if (!std.mem.eql(u8, try c.at(lho, 4), magic)) return Error.Corrupt;
        const lnlen = try c.int(u16, lho + 26, .little);
        const lxlen = try c.int(u16, lho + 28, .little);
        m.data_off = lho + 30 + @as(u64, lnlen) + lxlen;
        m.raw = try c.at(m.data_off, m.csize);
    }
    // Members whose bytes (local header to data's end) overlap another's
    // are not read: no zip writer makes them, and they are how one
    // stored region is checked and hashed again per member (a quadratic
    // walk) or one deflate stream inflated per member (a non-recursive
    // zip bomb). Python's zipfile refuses them too.
    {
        const order = try ctx.gpa.alloc(u32, members.len);
        defer ctx.gpa.free(order);
        for (order, 0..) |*o, i| o.* = @intCast(i);
        std.mem.sort(u32, order, members, struct {
            fn lt(ms: []const Member, x: u32, y: u32) bool {
                return ms[x].lho < ms[y].lho;
            }
        }.lt);
        var end: u64 = 0;
        var last: ?u32 = null;
        for (order) |i| {
            const m = &members[i];
            if (last != null and m.lho < end) {
                m.overlaps = true;
                members[last.?].overlaps = true;
            }
            const e = m.data_off + m.csize;
            if (last == null or e > end) {
                end = e;
                last = i;
            }
        }
    }
    var manifest: ?[]const u8 = null;
    for (members) |m| {
        const name = m.name;
        const unix_mode: u32 = if (m.made_by >> 8 == 3) m.ext >> 16 else 0;
        var kind: types.Kind = if (name.len > 0 and name[name.len - 1] == '/') .dir else .file;
        if (unix_mode != 0 and kind == .file) kind = cpio.kindOf(unix_mode);
        var e = types.Entry{
            .path = name,
            .kind = kind,
            .mode = if (unix_mode != 0) unix_mode & 0o7777 else null,
        };
        if (kind == .file or kind == .symlink) {
            var bad: ?[]const u8 = null;
            var data: []const u8 = "";
            if (m.overlaps) {
                bad = "overlaps another member";
            } else if (m.flags & 1 != 0) {
                bad = "encrypted";
            } else if (m.csize == 0xffffffff or m.usize_ == 0xffffffff) {
                bad = "zip64";
            } else switch (m.method) {
                0 => {
                    data = m.raw;
                    e.offset = m.data_off;
                },
                8 => {
                    try ctx.budget.take(m.usize_);
                    const out = try ctx.arena.alloc(u8, m.usize_);
                    if (decomp.block(ctx.gpa, .deflate, m.raw, out, false)) |_| {
                        data = out;
                    } else |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => bad = "deflate stream corrupt",
                    }
                },
                else => bad = try b.print("method {d}", .{m.method}),
            }
            if (bad == null and data.len != m.usize_) bad = "size";
            if (bad == null and std.hash.Crc32.hash(data) != m.crc) bad = "crc";
            e.bad = bad;
            if (bad == null) {
                if (kind == .symlink) e.target = data else e.data = data;
            }
            if (bad == null and std.mem.eql(u8, name, "manifest.json")) manifest = data;
        }
        try b.add(e);
    }
    if (manifest) |m| try dfu(&b, m);
    return b.done(eocd + 22 + @as(u64, comment_len));
}

/// An nRF DFU package's manifest: each image's kind and its files.
fn dfu(b: *types.Builder, m: []const u8) Error!void {
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, b.ctx.arena, m, .{}) catch return;
    const root = switch (parsed) {
        .object => |o| o,
        else => return,
    };
    const man = switch (root.get("manifest") orelse return) {
        .object => |o| o,
        else => return,
    };
    try b.fact("nrf_dfu", .{ .boolean = true });
    var it = man.iterator();
    while (it.next()) |kv| switch (kv.value_ptr.*) {
        .object => |img| {
            for ([_][]const u8{ "bin_file", "dat_file" }) |k| if (img.get(k)) |v| switch (v) {
                .string => |s| try b.fact(try b.print("{s}.{s}", .{ kv.key_ptr.*, k }), .{ .str = s }),
                else => {},
            };
        },
        else => {},
    };
}

const testing = std.testing;

test "a DFU zip: stored and deflated members, the manifest read" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const img = @embedFile("testdata/dfu.zip");
    const f = try parse(&ctx, img, 0);
    try testing.expectEqual(img.len, f.size);
    try testing.expectEqual(3, f.entries.len);
    for (f.entries) |e| try testing.expect(e.bad == null);
    try testing.expectEqualStrings("app.bin", f.entries[1].path);
    var dfu_seen = false;
    for (f.facts) |x| if (std.mem.eql(u8, x.key, "application.bin_file")) {
        dfu_seen = std.mem.eql(u8, x.value.str, "app.bin");
    };
    try testing.expect(dfu_seen);
}

test "mutated zips: an error or members, never a panic" {
    try types.mutate(parse, @embedFile("testdata/dfu.zip"), 1500, 61);
}

/// The declared numbers of `img`'s end record, its central directory
/// entries and their local headers.
fn zipFields(a: std.mem.Allocator, img: []const u8) !std.ArrayList(types.Field) {
    var fields: std.ArrayList(types.Field) = .empty;
    const e = std.mem.lastIndexOf(u8, img, eocd_magic).?;
    for ([_]u8{ 8, 10, 12, 16, 20 }) |o| try fields.append(a, .{ .off = e + o, .width = if (o == 12 or o == 16) 4 else 2 });
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, img, from, cd_magic)) |p| : (from = p + 4) {
        for ([_]u8{ 8, 10, 28, 30, 32 }) |o| try fields.append(a, .{ .off = p + o, .width = 2 });
        for ([_]u8{ 20, 24, 42 }) |o| try fields.append(a, .{ .off = p + o, .width = 4 });
    }
    from = 0;
    while (std.mem.indexOfPos(u8, img, from, magic)) |p| : (from = p + 4) {
        for ([_]u8{ 26, 28 }) |o| try fields.append(a, .{ .off = p + o, .width = 2 });
    }
    return fields;
}

test "zip: every declared count, size and offset at its extremes" {
    const img = @embedFile("testdata/dfu.zip");
    var fields = try zipFields(testing.allocator, img);
    defer fields.deinit(testing.allocator);
    try types.sweep(parse, img, fields.items, null);
}

test "zip: members sharing bytes are listed as bad, not read again" {
    const img = @embedFile("testdata/dfu.zip");
    const copy = try testing.allocator.dupe(u8, img);
    defer testing.allocator.free(copy);
    // The second central directory entry names the first's local header.
    const cd0 = std.mem.indexOf(u8, copy, cd_magic).?;
    const cd1 = std.mem.indexOfPos(u8, copy, cd0 + 4, cd_magic).?;
    @memcpy(copy[cd1 + 42 ..][0..4], copy[cd0 + 42 ..][0..4]);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const f = try parse(&ctx, copy, 0);
    try testing.expectEqualStrings("overlaps another member", f.entries[0].bad.?);
    try testing.expectEqualStrings("overlaps another member", f.entries[1].bad.?);
    try testing.expectEqual(null, f.entries[2].bad);
}

test "zip: the walk's index finds the end record the scan finds" {
    const img = @embedFile("testdata/dfu.zip");
    const blob = try std.mem.concat(testing.allocator, u8, &.{ "PK\x03\x04junk" ** 3, img, "PK\x05\x06" });
    defer testing.allocator.free(blob);
    var ix = types.Index{ .blob = blob };
    defer ix.deinit(testing.allocator);
    var budget = types.Budget{ .left = 1 << 30 };
    var with = Ctx{ .arena = testing.allocator, .gpa = testing.allocator, .budget = &budget, .index = &ix };
    var without = Ctx{ .arena = testing.allocator, .gpa = testing.allocator, .budget = &budget };
    var starts: usize = 0;
    for (0..blob.len) |at| {
        if (!std.mem.startsWith(u8, blob[at..], magic)) continue;
        const c = Cur.init(blob[at..]);
        try testing.expectEqual(try findEocd(&without, blob, at, c), try findEocd(&with, blob, at, c));
        starts += 1;
    }
    try testing.expect(starts >= 6);
}
