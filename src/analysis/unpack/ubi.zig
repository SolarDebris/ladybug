//! UBI images (PLAN.md M33 FT-1; the kernel's ubi-media.h): physical
//! erase blocks each with an erase-counter header and, when in use, a
//! volume-ID header naming its volume and logical block. The layout
//! volume's table names the volumes; each volume is its logical blocks in
//! order, the highest sequence number winning where a block was written
//! twice, a missing one erased (0xff), as ubinize writes and
//! ubireader_extract_images reads them: whole LEBs for a dynamic volume,
//! `data_size` bytes of each for a static one. The volumes are parts:
//! what they hold (UBIFS, SquashFS) is found when unpack recurses.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic = "UBI#";
const vid_magic = "UBI!";
const layout_vol: u32 = 0x7FFFEFFF;
const max_volumes = 128;
const vtbl_rec = 172;

/// crc32_le(UBI_CRC32_INIT, ...): seeded with ~0, no final inversion.
pub fn crc(data: []const u8) u32 {
    return ~std.hash.Crc32.hash(data);
}

const Ec = struct { vid_off: u32, data_off: u32, image_seq: u32 };

fn ecHeader(c: Cur, at: u64) ?Ec {
    const h = c.at(at, 64) catch return null;
    if (!std.mem.eql(u8, h[0..4], magic) or h[4] != 1) return null;
    if (crc(h[0..60]) != std.mem.readInt(u32, h[60..64], .big)) return null;
    return .{
        .vid_off = std.mem.readInt(u32, h[16..20], .big),
        .data_off = std.mem.readInt(u32, h[20..24], .big),
        .image_seq = std.mem.readInt(u32, h[24..28], .big),
    };
}

const Vid = struct { vol_type: u8, vol_id: u32, lnum: u32, data_size: u32, data_pad: u32, sqnum: u64, peb: u64 };

fn vidHeader(c: Cur, at: u64, peb: u64) ?Vid {
    const h = c.at(at, 64) catch return null;
    if (!std.mem.eql(u8, h[0..4], vid_magic) or h[4] != 1) return null;
    if (crc(h[0..60]) != std.mem.readInt(u32, h[60..64], .big)) return null;
    return .{
        .vol_type = h[5],
        .vol_id = std.mem.readInt(u32, h[8..12], .big),
        .lnum = std.mem.readInt(u32, h[12..16], .big),
        .data_size = std.mem.readInt(u32, h[20..24], .big),
        .data_pad = std.mem.readInt(u32, h[28..32], .big),
        .sqnum = std.mem.readInt(u64, h[40..48], .big),
        .peb = peb,
    };
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    const ec0 = ecHeader(c, 0) orelse return Error.NotThis;
    // The PEB size: where the next erase-counter header is.
    var peb_size: u64 = 0;
    var p: u64 = 2048;
    while (p <= 1 << 22) : (p *= 2) {
        if (ecHeader(c, p) != null) {
            peb_size = p;
            break;
        }
    }
    if (peb_size == 0) return Error.Truncated;
    if (ec0.vid_off < 64 or ec0.vid_off > peb_size - 64 or ec0.data_off < ec0.vid_off + 64 or ec0.data_off >= peb_size) return Error.Corrupt;
    const leb_size = peb_size - ec0.data_off;
    var vids: std.ArrayList(Vid) = .empty;
    var pebs: u64 = 0;
    while (true) : (pebs += 1) {
        const base = pebs * peb_size;
        const ec = ecHeader(c, base) orelse break;
        if (ec.vid_off != ec0.vid_off or ec.data_off != ec0.data_off) return Error.Corrupt;
        if (vidHeader(c, base + ec.vid_off, pebs)) |v| try vids.append(ctx.arena, v);
        if (pebs > 1 << 20) return Error.TooLarge;
    }
    var b = types.Builder{ .ctx = ctx };
    try b.fact("peb_size", .{ .int = peb_size });
    try b.fact("leb_size", .{ .int = leb_size });
    try b.fact("pebs", .{ .int = pebs });
    try b.fact("image_seq", .{ .int = ec0.image_seq });
    // The volume table: the layout volume's LEB 0 (LEB 1 is its copy).
    var layout: ?Vid = null;
    for (vids.items) |v| if (v.vol_id == layout_vol and (layout == null or v.lnum < layout.?.lnum or (v.lnum == layout.?.lnum and v.sqnum > layout.?.sqnum))) {
        layout = v;
    };
    const lv = layout orelse {
        try b.fact("volume_table", .{ .str = "missing" });
        return b.done(pebs * peb_size);
    };
    const table = try c.at(lv.peb * peb_size + ec0.data_off, leb_size);
    const slots = @min(max_volumes, leb_size / vtbl_rec);
    for (0..slots) |i| {
        const r = table[i * vtbl_rec ..][0..vtbl_rec];
        if (crc(r[0..168]) != std.mem.readInt(u32, r[168..172], .big)) continue;
        const reserved = std.mem.readInt(u32, r[0..4], .big);
        if (reserved == 0) continue;
        const vol_type = r[12];
        const name_len = std.mem.readInt(u16, r[14..16], .big);
        if (name_len == 0 or name_len > 127) continue;
        const name = r[16..][0..name_len];
        try volume(ctx, &b, c, vids.items, @intCast(i), name, vol_type == 2, peb_size, ec0.data_off, leb_size);
    }
    return b.done(pebs * peb_size);
}

fn volume(ctx: *Ctx, b: *types.Builder, c: Cur, vids: []const Vid, id: u32, name: []const u8, static: bool, peb_size: u64, data_off: u64, leb_size: u64) Error!void {
    // Each LEB's newest copy.
    var newest: std.AutoHashMapUnmanaged(u32, Vid) = .empty;
    var top: u32 = 0;
    for (vids) |v| if (v.vol_id == id) {
        const gop = try newest.getOrPut(ctx.arena, v.lnum);
        if (!gop.found_existing or gop.value_ptr.sqnum < v.sqnum) gop.value_ptr.* = v;
        top = @max(top, v.lnum + 1);
    };
    if (top > 1 << 20) return Error.TooLarge;
    var size: u64 = 0;
    for (0..top) |l| {
        if (newest.get(@intCast(l))) |v| {
            if (v.data_pad > leb_size or v.data_size > leb_size) return Error.Corrupt;
            size += if (static) v.data_size else leb_size - v.data_pad;
        } else size += leb_size;
    }
    try ctx.budget.take(size);
    const out = try ctx.arena.alloc(u8, @intCast(size));
    var pos: usize = 0;
    var bad: ?[]const u8 = null;
    for (0..top) |l| {
        if (newest.get(@intCast(l))) |v| {
            const n: u64 = if (static) v.data_size else leb_size - v.data_pad;
            const src = c.at(v.peb * peb_size + data_off, n) catch {
                bad = "a block past the image";
                break;
            };
            if (n > leb_size) {
                bad = "a block larger than a LEB";
                break;
            }
            @memcpy(out[pos..][0..@intCast(n)], src);
            pos += @intCast(n);
        } else {
            @memset(out[pos..][0..@intCast(leb_size)], 0xff);
            pos += @intCast(leb_size);
        }
    }
    try b.fact(try b.print("volume {s}", .{try types.fieldStr(ctx.arena, name)}), .{ .str = try b.print("id {d}, {s}, {d} LEBs", .{ id, if (static) "static" else "dynamic", top }) });
    try b.add(.{ .path = name, .data = if (bad == null) out else "", .bad = bad, .part = true });
}

const testing = std.testing;

test "UBI: the volumes by the table, the newest copy of a LEB" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .budget = &budget };
    const img = @embedFile("testdata/fs.ubi");
    const f = try parse(&ctx, img, 0);
    try testing.expectEqual(img.len, f.size);
    try testing.expectEqual(2, f.entries.len);
    try testing.expectEqualStrings("rootfs", f.entries[0].path);
    // Two whole LEBs of 8192 - 128 for 12000 bytes; the stale copy of
    // LEB 0 (0xa5s) lost to the newer one.
    try testing.expectEqual(2 * (8192 - 128), f.entries[0].data.len);
    try testing.expect(f.entries[0].data[0] != 0xa5 or f.entries[0].data[1] != 0xa5);
    try testing.expectEqualStrings("cfg", f.entries[1].path);
    try testing.expectEqual(3000, f.entries[1].data.len);
}

test "mutated UBI: an error or volumes, never a panic" {
    try types.mutate(parse, @embedFile("testdata/fs.ubi"), 1000, 101);
}
