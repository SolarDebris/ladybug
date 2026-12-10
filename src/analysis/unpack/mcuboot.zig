//! MCUboot images (bootutil's image.h, PLAN.md M33 FT-1): the 32-byte
//! header, the payload, the protected and unprotected TLV areas; the
//! SHA-256 TLV is checked over header, payload and protected TLVs.
//! Signatures are listed by type, not verified.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic = "\x3d\xb8\xf3\x96";
const tlv_info_magic: u16 = 0x6907;
const tlv_prot_info_magic: u16 = 0x6908;

fn tlvName(t: u16) []const u8 {
    return switch (t) {
        0x01 => "keyhash",
        0x02 => "pubkey",
        0x10 => "sha256",
        0x11 => "sha384",
        0x12 => "sha512",
        0x20 => "rsa2048_pss",
        0x21 => "ecdsa224",
        0x22 => "ecdsa_sig",
        0x23 => "rsa3072_pss",
        0x24 => "ed25519",
        0x25 => "sig_pure",
        0x30 => "enc_rsa2048",
        0x31 => "enc_kw",
        0x32 => "enc_ec256",
        0x33 => "enc_x25519",
        0x40 => "dependency",
        0x50 => "sec_cnt",
        0x60 => "boot_record",
        else => "other",
    };
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    var c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), magic)) return Error.NotThis;
    const load = try c.int(u32, 4, .little);
    const hdr_size = try c.int(u16, 8, .little);
    const prot_size = try c.int(u16, 10, .little);
    const img_size = try c.int(u32, 12, .little);
    const flags = try c.int(u32, 16, .little);
    const v = try c.at(20, 8);
    if (hdr_size < 32) return Error.NotThis;
    var b = types.Builder{ .ctx = ctx };
    try b.fact("version", .{ .str = try b.print("{d}.{d}.{d}+{d}", .{
        v[0], v[1], std.mem.readInt(u16, v[2..4], .little), std.mem.readInt(u32, v[4..8], .little),
    }) });
    try b.fact("load_addr", .{ .hex = load });
    try b.fact("flags", .{ .hex = flags });
    try b.fact("header_size", .{ .int = hdr_size });
    const body = try c.at(hdr_size, img_size);
    try b.add(.{ .path = "image.bin", .data = body, .offset = hdr_size, .part = true });
    // The TLV areas: the protected one (when its size is given) first.
    c.pos = @as(usize, hdr_size) + img_size;
    const hashed_end = c.pos + @as(usize, prot_size);
    var want_sha: ?[]const u8 = null;
    var area: u2 = 0;
    while (area < 2) : (area += 1) {
        if (area == 0 and prot_size == 0) continue;
        const area_start = c.pos;
        const m = try c.takeInt(u16, .little);
        const tot = try c.takeInt(u16, .little);
        if (m != (if (area == 0) tlv_prot_info_magic else tlv_info_magic)) return Error.Corrupt;
        if (tot < 4) return Error.Corrupt;
        const area_end = area_start + @as(usize, tot);
        if (area == 0 and tot != prot_size) return Error.Corrupt;
        while (c.pos < area_end) {
            const t = try c.takeInt(u16, .little);
            const len = try c.takeInt(u16, .little);
            const val = try c.take(len);
            try b.fact("tlv", .{ .str = try b.print("{s} (0x{x:0>2}, {d} bytes)", .{ tlvName(t), t, len }) });
            if (t == 0x10 and len == 32) want_sha = val;
        }
        if (c.pos != area_end) return Error.Corrupt;
    }
    if (want_sha) |w| {
        var got: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(try c.at(0, hashed_end), &got, .{});
        try b.fact("sha256_ok", .{ .boolean = std.mem.eql(u8, &got, w) });
    }
    return b.done(c.pos);
}

const testing = std.testing;

test "an MCUboot image: payload, TLVs, the hash checked" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = &budget };
    const img = @embedFile("testdata/fw.mcuboot");
    const f = try parse(&ctx, img, 0);
    try testing.expectEqual(img.len, f.size);
    try testing.expectEqual(900, f.entries[0].data.len);
    var ok = false;
    for (f.facts) |x| if (std.mem.eql(u8, x.key, "sha256_ok")) {
        ok = x.value.boolean;
    };
    try testing.expect(ok);
}

test "mutated MCUboot images: an error or a payload, never a panic" {
    try types.mutate(parse, @embedFile("testdata/fw.mcuboot"), 1000, 51);
}

test "MCUboot: the header's sizes and each TLV's length at their extremes" {
    const img = @embedFile("testdata/fw.mcuboot");
    var fields: std.ArrayList(types.Field) = .empty;
    defer fields.deinit(testing.allocator);
    const a = testing.allocator;
    for ([_]types.Field{ .{ .off = 8, .width = 2 }, .{ .off = 10, .width = 2 }, .{ .off = 12, .width = 4 } }) |f| try fields.append(a, f);
    // The TLV areas: each info header's total, each TLV's length.
    const hdr = std.mem.readInt(u16, img[8..10], .little);
    const size = std.mem.readInt(u32, img[12..16], .little);
    var p: usize = hdr + size;
    while (p + 4 <= img.len) {
        const tot = std.mem.readInt(u16, img[p + 2 ..][0..2], .little);
        try fields.append(a, .{ .off = p + 2, .width = 2 });
        const end = p + tot;
        p += 4;
        while (p + 4 <= end) {
            try fields.append(a, .{ .off = p + 2, .width = 2 });
            p += 4 + std.mem.readInt(u16, img[p + 2 ..][0..2], .little);
        }
        p = end;
    }
    try testing.expect(fields.items.len > 4);
    try types.sweep(parse, img, fields.items, null);
}
