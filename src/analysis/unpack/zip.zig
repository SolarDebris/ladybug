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
/// first one after it whose directory lies between them.
fn findEocd(c: Cur) ?u64 {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, c.data, from, eocd_magic)) |i| : (from = i + 1) {
        const e = c.at(i, 22) catch return null;
        const cd_size = std.mem.readInt(u32, e[12..16], .little);
        const cd_off = std.mem.readInt(u32, e[16..20], .little);
        if (@as(u64, cd_off) + cd_size == i) return i;
    }
    return null;
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), magic)) return Error.NotThis;
    const eocd = findEocd(c) orelse return Error.Truncated;
    const count = try c.int(u16, eocd + 10, .little);
    const cd_off = try c.int(u32, eocd + 16, .little);
    const comment_len = try c.int(u16, eocd + 20, .little);
    var b = types.Builder{ .ctx = ctx };
    try b.fact("members", .{ .int = count });
    var p: u64 = cd_off;
    var manifest: ?[]const u8 = null;
    for (0..count) |_| {
        if (!std.mem.eql(u8, try c.at(p, 4), cd_magic)) return Error.Corrupt;
        const flags = try c.int(u16, p + 8, .little);
        const method = try c.int(u16, p + 10, .little);
        const crc = try c.int(u32, p + 16, .little);
        const csize = try c.int(u32, p + 20, .little);
        const usize_ = try c.int(u32, p + 24, .little);
        const nlen = try c.int(u16, p + 28, .little);
        const xlen = try c.int(u16, p + 30, .little);
        const klen = try c.int(u16, p + 32, .little);
        const made_by = try c.int(u16, p + 4, .little);
        const ext = try c.int(u32, p + 38, .little);
        const lho = try c.int(u32, p + 42, .little);
        const name = try c.at(p + 46, nlen);
        p += 46 + @as(u64, nlen) + xlen + klen;
        // The local header's own name and extra lengths place the data.
        if (!std.mem.eql(u8, try c.at(lho, 4), magic)) return Error.Corrupt;
        const lnlen = try c.int(u16, lho + 26, .little);
        const lxlen = try c.int(u16, lho + 28, .little);
        const data_off = lho + 30 + @as(u64, lnlen) + lxlen;
        const raw = try c.at(data_off, csize);
        const unix_mode: u32 = if (made_by >> 8 == 3) ext >> 16 else 0;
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
            if (flags & 1 != 0) {
                bad = "encrypted";
            } else if (csize == 0xffffffff or usize_ == 0xffffffff) {
                bad = "zip64";
            } else switch (method) {
                0 => {
                    data = raw;
                    e.offset = data_off;
                },
                8 => {
                    try ctx.budget.take(usize_);
                    const out = try ctx.arena.alloc(u8, usize_);
                    if (decomp.block(ctx.arena, .deflate, raw, out, false)) |_| {
                        data = out;
                    } else |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => bad = "deflate stream corrupt",
                    }
                },
                else => bad = try b.print("method {d}", .{method}),
            }
            if (bad == null and data.len != usize_) bad = "size";
            if (bad == null and std.hash.Crc32.hash(data) != crc) bad = "crc";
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
    var ctx = Ctx{ .arena = arena.allocator(), .budget = &budget };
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
