//! Vendor update-file headers (PLAN.md M33 FT-1): Broadcom's TRX (v1 and
//! v2, its CRC checked), TP-Link's v1 header (mktplinkfw's), D-Link's
//! SEAMA (its MD5 checked) and Broadcom's BCM63xx image tag (its header
//! CRC checked). Each splits the file into its parts; the parts are
//! searched for what they hold when unpack recurses.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Builder = types.Builder;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

/// CRC-32 with an initial ~0 and no final inversion: TRX's and the
/// image tag's.
fn crcNoInvert(data: []const u8) u32 {
    return ~std.hash.Crc32.hash(data);
}

// ---------------------------------------------------------------------------
// TRX

pub const trx_magic = "HDR0";

pub fn trx(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), trx_magic)) return Error.NotThis;
    const len = try c.int(u32, 4, .little);
    const crc = try c.int(u32, 8, .little);
    const flags = try c.int(u16, 12, .little);
    const version = try c.int(u16, 14, .little);
    if (version != 1 and version != 2) return Error.NotThis;
    const nparts: usize = if (version == 1) 3 else 4;
    const hdr: u32 = if (version == 1) 28 else 32;
    if (len < hdr) return Error.NotThis;
    const body = try c.at(0, len);
    var b = Builder{ .ctx = ctx };
    try b.fact("version", .{ .int = version });
    try b.fact("flags", .{ .hex = flags });
    try b.fact("crc", .{ .hex = crc });
    // The CRC is over the whole body: taken after the offsets are found
    // good, so a header that fails costs nothing however long it says it
    // is, and a "HDR0" every 4 bytes of a blob is not a CRC of the rest
    // from each (PLAN.md M33 FT-1's proofreading).
    const crc_fact = b.facts.items.len;
    try b.fact("crc_ok", .{ .boolean = false });
    var offs: [4]u32 = .{ 0, 0, 0, 0 };
    for (0..nparts) |i| offs[i] = try c.int(u32, 16 + 4 * i, .little);
    for (0..nparts) |i| {
        const o = offs[i];
        if (o == 0) continue;
        if (o < hdr or o > len) return Error.Corrupt;
        var end: u32 = len;
        for (i + 1..nparts) |j| if (offs[j] != 0) {
            end = offs[j];
            break;
        };
        if (end < o or end > len) return Error.Corrupt;
        try b.add(.{
            .path = try b.print("partition{d}", .{i}),
            .data = body[o..end],
            .offset = o,
            .part = true,
        });
    }
    b.facts.items[crc_fact].value = .{ .boolean = crcNoInvert(body[12..]) == crc };
    return b.done(len);
}

// ---------------------------------------------------------------------------
// TP-Link (mktplinkfw's v1 header, 512 bytes, big-endian)

pub fn tplink(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    // HEADER_VERSION_V1 is 0x01000000, stored big-endian.
    if (try c.int(u32, 0, .big) != 0x01000000) return Error.NotThis;
    const vendor = try c.at(4, 24);
    const fw_version = try c.at(28, 36);
    if (!types.isText(vendor)) return Error.NotThis;
    const hw_id = try c.int(u32, 0x40, .big);
    const hw_rev = try c.int(u32, 0x44, .big);
    const kernel_la = try c.int(u32, 0x74, .big);
    const kernel_ep = try c.int(u32, 0x78, .big);
    const fw_length = try c.int(u32, 0x7c, .big);
    const parts = [_]struct { name: []const u8, off: u32 }{
        .{ .name = "kernel", .off = 0x80 },
        .{ .name = "rootfs", .off = 0x88 },
        .{ .name = "bootloader", .off = 0x90 },
    };
    var b = Builder{ .ctx = ctx };
    try b.fact("vendor", .{ .str = try types.fieldStr(ctx.arena, vendor) });
    try b.fact("fw_version", .{ .str = try types.fieldStr(ctx.arena, fw_version) });
    try b.fact("hw_id", .{ .hex = hw_id });
    try b.fact("hw_rev", .{ .hex = hw_rev });
    try b.fact("kernel_load", .{ .hex = kernel_la });
    try b.fact("kernel_entry", .{ .hex = kernel_ep });
    try b.fact("fw_length", .{ .int = fw_length });
    var end: u64 = 0x200;
    for (parts) |p| {
        const off = try c.int(u32, p.off, .big);
        const len = try c.int(u32, p.off + 4, .big);
        if (len == 0) continue;
        if (off < 0x200) return Error.NotThis;
        // A sysupgrade file's fw_length is the flash's; its parts are
        // all there, so a part past the end is the header's lie or a cut.
        const data = c.at(off, len) catch return Error.Truncated;
        try b.add(.{ .path = p.name, .data = data, .offset = off, .part = true });
        end = @max(end, @as(u64, off) + len);
    }
    if (b.entries.items.len == 0) return Error.NotThis;
    return b.done(end);
}

// ---------------------------------------------------------------------------
// D-Link SEAMA

pub const seama_magic = "\x5e\xa3\xa4\x17";

pub fn seama(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(0, 4), seama_magic)) return Error.NotThis;
    if (try c.int(u16, 4, .big) != 0) return Error.NotThis;
    const metasize = try c.int(u16, 6, .big);
    const size = try c.int(u32, 8, .big);
    const digest = try c.at(12, 16);
    const meta = try c.at(28, metasize);
    var b = Builder{ .ctx = ctx };
    // The metadata: NUL-separated "key=value" strings.
    var it = std.mem.tokenizeScalar(u8, meta, 0);
    while (it.next()) |kv| try b.fact("meta", .{ .str = try types.fieldStr(ctx.arena, kv) });
    try b.fact("size", .{ .int = size });
    const start = 28 + @as(u64, metasize);
    // A seal (size 0) is a header over the entities that follow.
    if (size == 0) {
        try b.fact("seal", .{ .boolean = true });
        return b.done(start);
    }
    const image = try c.at(start, size);
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(image, &md5, .{});
    try b.fact("md5_ok", .{ .boolean = std.mem.eql(u8, &md5, digest) });
    try b.add(.{ .path = "image", .data = image, .offset = start, .part = true });
    return b.done(start + size);
}

// ---------------------------------------------------------------------------
// Broadcom BCM63xx image tag (OpenWrt's bcm_tag.h): 256 bytes, its
// numbers as decimal text.

pub const bcm_sig = "Broadcom Corporatio";

fn decimal(field: []const u8) ?u64 {
    const n = std.mem.indexOfScalar(u8, field, 0) orelse field.len;
    const t = std.mem.trim(u8, field[0..n], " ");
    if (t.len == 0) return 0;
    return std.fmt.parseInt(u64, t, 10) catch null;
}

pub fn bcmtag(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    if (!std.mem.eql(u8, try c.at(4, bcm_sig.len), bcm_sig)) return Error.NotThis;
    const hdr = try c.at(0, 256);
    const num = struct {
        fn f(h: []const u8, off: usize, len: usize) Error!u64 {
            return decimal(h[off..][0..len]) orelse Error.Corrupt;
        }
    }.f;
    var b = Builder{ .ctx = ctx };
    try b.fact("tag_version", .{ .str = try types.fieldStr(ctx.arena, hdr[0..4]) });
    try b.fact("chip_id", .{ .str = try types.fieldStr(ctx.arena, hdr[38..44]) });
    try b.fact("board_id", .{ .str = try types.fieldStr(ctx.arena, hdr[44..60]) });
    const total = try num(hdr, 62, 10);
    const cfe_addr = try num(hdr, 72, 12);
    const cfe_len = try num(hdr, 84, 10);
    const rootfs_addr = try num(hdr, 94, 12);
    const rootfs_len = try num(hdr, 106, 10);
    const kernel_addr = try num(hdr, 116, 12);
    const kernel_len = try num(hdr, 128, 10);
    try b.fact("total_length", .{ .int = total });
    const want = std.mem.readInt(u32, hdr[236..240], .big);
    try b.fact("header_crc_ok", .{ .boolean = crcNoInvert(hdr[0..236]) == want });
    // The parts follow the tag in flash order: a part's file offset is
    // its address less the lowest part's, past the tag.
    const Part = struct { name: []const u8, addr: u64, len: u64 };
    const parts = [_]Part{
        .{ .name = "cfe", .addr = cfe_addr, .len = cfe_len },
        .{ .name = "rootfs", .addr = rootfs_addr, .len = rootfs_len },
        .{ .name = "kernel", .addr = kernel_addr, .len = kernel_len },
    };
    var low: u64 = std.math.maxInt(u64);
    for (parts) |p| if (p.len > 0) {
        low = @min(low, p.addr);
    };
    if (low == std.math.maxInt(u64)) return b.done(256);
    var end: u64 = 256;
    for (parts) |p| if (p.len > 0) {
        const off = std.math.add(u64, 256, p.addr - low) catch return Error.Corrupt;
        try b.fact(try b.print("{s}_address", .{p.name}), .{ .hex = p.addr });
        try b.add(.{ .path = p.name, .data = try c.at(off, p.len), .offset = off, .part = true });
        end = @max(end, off + p.len);
    };
    return b.done(end);
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const fixtures = struct {
    const trx1 = @embedFile("testdata/fw.trx");
    const trx2 = @embedFile("testdata/fw2.trx");
    const tplink_fw = @embedFile("testdata/fw.tplink");
    const seama_fw = @embedFile("testdata/fw.seama");
    const bcm = @embedFile("testdata/fw.bcmtag");
};

fn withCtx(comptime f: anytype, bytes: []const u8) !struct { arena: std.heap.ArenaAllocator, found: Found } {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    errdefer arena.deinit();
    const budget = try arena.allocator().create(types.Budget);
    budget.* = .{ .left = 1 << 30 };
    const ctx = try arena.allocator().create(Ctx);
    ctx.* = .{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = budget };
    return .{ .found = try f(ctx, bytes, 0), .arena = arena };
}

test "TRX v1 and v2: the parts between the offsets, the CRC checked" {
    for ([_][]const u8{ fixtures.trx1, fixtures.trx2 }, [_]usize{ 3, 4 }) |img, n| {
        var r = try withCtx(trx, img);
        defer r.arena.deinit();
        try testing.expectEqual(n, r.found.entries.len);
        try testing.expectEqual(img.len, r.found.size);
        for (r.found.facts) |f| if (std.mem.eql(u8, f.key, "crc_ok")) try testing.expect(f.value.boolean);
        try testing.expectEqualStrings("partition0", r.found.entries[0].path);
    }
}

test "TP-Link, SEAMA and the BCM63xx tag: their parts, their checks" {
    {
        var r = try withCtx(tplink, fixtures.tplink_fw);
        defer r.arena.deinit();
        try testing.expectEqual(2, r.found.entries.len);
        try testing.expectEqualStrings("kernel", r.found.entries[0].path);
        try testing.expectEqual(0x200, r.found.entries[0].offset.?);
    }
    {
        var r = try withCtx(seama, fixtures.seama_fw);
        defer r.arena.deinit();
        try testing.expectEqual(1, r.found.entries.len);
        for (r.found.facts) |f| if (std.mem.eql(u8, f.key, "md5_ok")) try testing.expect(f.value.boolean);
    }
    {
        var r = try withCtx(bcmtag, fixtures.bcm);
        defer r.arena.deinit();
        try testing.expectEqual(2, r.found.entries.len);
        for (r.found.facts) |f| if (std.mem.eql(u8, f.key, "header_crc_ok")) try testing.expect(f.value.boolean);
    }
}

test "vendor headers: every declared length, offset and size at its extremes" {
    const F = types.Field;
    // TRX: length, flags, version, the part offsets.
    try types.sweep(trx, fixtures.trx1, &[_]F{ .{ .off = 4, .width = 4 }, .{ .off = 12, .width = 2 }, .{ .off = 14, .width = 2 }, .{ .off = 16, .width = 4 }, .{ .off = 20, .width = 4 }, .{ .off = 24, .width = 4 } }, null);
    try types.sweep(trx, fixtures.trx2, &[_]F{ .{ .off = 4, .width = 4 }, .{ .off = 16, .width = 4 }, .{ .off = 20, .width = 4 }, .{ .off = 24, .width = 4 }, .{ .off = 28, .width = 4 } }, null);
    // TP-Link: fw_length and each part's offset and length.
    var tp: [7]F = undefined;
    tp[0] = .{ .off = 0x7c, .width = 4, .endian = .big };
    for (0..6) |i| tp[1 + i] = .{ .off = 0x80 + 4 * i, .width = 4, .endian = .big };
    try types.sweep(tplink, fixtures.tplink_fw, &tp, null);
    // SEAMA: the metadata size and the image size.
    try types.sweep(seama, fixtures.seama_fw, &[_]F{ .{ .off = 6, .width = 2, .endian = .big }, .{ .off = 8, .width = 4, .endian = .big } }, null);
}

test "the BCM63xx tag: every decimal field at its extremes, as text" {
    const gpa = testing.allocator;
    const copy = try gpa.dupe(u8, fixtures.bcm);
    defer gpa.free(copy);
    const n = fixtures.bcm.len;
    // total, cfe address and length, rootfs address and length, kernel
    // address and length.
    for ([_][2]usize{ .{ 62, 10 }, .{ 72, 12 }, .{ 84, 10 }, .{ 94, 12 }, .{ 106, 10 }, .{ 116, 12 }, .{ 128, 10 } }) |fd| {
        for ([_]u64{ 0, 1, n - 1, n, n + 1, 9999999999, 999999999999, 255 }) |v| {
            @memcpy(copy, fixtures.bcm);
            var buf: [16]u8 = undefined;
            const t = std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable;
            if (t.len > fd[1]) continue;
            @memset(copy[fd[0]..][0..fd[1]], 0);
            @memcpy(copy[fd[0]..][0..t.len], t);
            try types.runOnce(bcmtag, copy);
        }
    }
}

test "mutated vendor headers: an error or parts, never a panic" {
    try types.mutate(trx, fixtures.trx1, 800, 1);
    try types.mutate(trx, fixtures.trx2, 800, 2);
    try types.mutate(tplink, fixtures.tplink_fw, 800, 3);
    try types.mutate(seama, fixtures.seama_fw, 800, 4);
    try types.mutate(bcmtag, fixtures.bcm, 800, 5);
}
