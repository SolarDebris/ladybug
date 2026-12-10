//! Espressif images (PLAN.md M33 FT-1): the app and bootloader image
//! (esptool's ESP32 format: a 24-byte header, segments, the XOR checksum,
//! the appended SHA-256; the app description esp_app_desc_t), and the
//! partition table (ESP-IDF's: 32-byte entries, the MD5 entry), with the
//! OTA data partition's two selects read for which slot boots.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Builder = types.Builder;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub fn chipName(id: u16) ?[]const u8 {
    return switch (id) {
        0 => "esp32",
        2 => "esp32s2",
        5 => "esp32c3",
        9 => "esp32s3",
        12 => "esp32c2",
        13 => "esp32c6",
        16 => "esp32h2",
        18 => "esp32p4",
        20 => "esp32c61",
        23 => "esp32c5",
        else => null,
    };
}

const app_desc_magic: u32 = 0xABCD5432;

// ---------------------------------------------------------------------------
// App and bootloader images

pub fn image(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    var c = Cur.init(try Cur.init(blob).from(at));
    const h = try c.take(24);
    if (h[0] != 0xE9) return Error.NotThis;
    const nseg = h[1];
    if (nseg == 0 or nseg > 16 or h[2] > 5) return Error.NotThis;
    const entry = std.mem.readInt(u32, h[4..8], .little);
    const chip = std.mem.readInt(u16, h[12..14], .little);
    const chip_name = chipName(chip) orelse return Error.NotThis;
    const hash_appended = h[23] == 1;
    var b = Builder{ .ctx = ctx };
    try b.fact("chip", .{ .str = chip_name });
    try b.fact("entry", .{ .hex = entry });
    try b.fact("segments", .{ .int = nseg });
    var sum: u8 = 0xEF;
    for (0..nseg) |i| {
        const addr = try c.takeInt(u32, .little);
        const len = try c.takeInt(u32, .little);
        const off = c.pos;
        const data = try c.take(len);
        for (data) |x| sum ^= x;
        try b.add(.{
            .path = try b.print("segment{d}-0x{x:0>8}.bin", .{ i, addr }),
            .data = data,
            .offset = off,
        });
        if (data.len >= 4 and std.mem.readInt(u32, data[0..4], .little) == app_desc_magic) try appDesc(&b, data);
    }
    // The checksum is the last byte of the 16-byte row the segments end in.
    c.pos = (c.pos | 15);
    const want = (try c.take(1))[0];
    try b.fact("checksum_ok", .{ .boolean = want == sum });
    var size: u64 = c.pos;
    if (hash_appended) {
        const digest = try c.take(32);
        var got: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(c.data[0..size], &got, .{});
        try b.fact("sha256_ok", .{ .boolean = std.mem.eql(u8, &got, digest) });
        size = c.pos;
    }
    return b.done(size);
}

/// esp_app_desc_t: the project, its version and its IDF.
fn appDesc(b: *Builder, d: []const u8) Error!void {
    const s = struct {
        fn f(bb: *Builder, data: []const u8, off: usize, len: usize) Error![]const u8 {
            if (data.len < off + len) return "";
            return types.fieldStr(bb.ctx.arena, data[off..][0..len]);
        }
    }.f;
    try b.fact("version", .{ .str = try s(b, d, 16, 32) });
    try b.fact("project", .{ .str = try s(b, d, 48, 32) });
    try b.fact("time", .{ .str = try s(b, d, 80, 16) });
    try b.fact("date", .{ .str = try s(b, d, 96, 16) });
    try b.fact("idf", .{ .str = try s(b, d, 112, 32) });
}

// ---------------------------------------------------------------------------
// Partition table

pub const table_magic = "\xaa\x50";
const md5_magic = "\xeb\xeb";
const table_max: u64 = 0xC00;

fn typeName(ty: u8, sub: u8) []const u8 {
    return switch (ty) {
        0 => switch (sub) {
            0 => "factory",
            0x10...0x1f => "ota",
            0x20 => "test",
            else => "app",
        },
        1 => switch (sub) {
            0 => "otadata",
            1 => "phy",
            2 => "nvs",
            3 => "coredump",
            4 => "nvs_keys",
            5 => "efuse",
            0x80 => "esphttpd",
            0x81 => "fat",
            0x82 => "spiffs",
            0x83 => "littlefs",
            else => "data",
        },
        2 => "bootloader",
        3 => "partition_table",
        else => "custom",
    };
}

/// The table at `at`; its partitions are taken from `blob` at their
/// offsets (the blob being the flash from address 0, as a dump or a
/// merged image is), clipped to it.
pub fn partitions(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const t = Cur.init(try Cur.init(blob).from(at));
    var b = Builder{ .ctx = ctx };
    var n: u64 = 0;
    var md5_ok: ?bool = null;
    var end: u64 = table_max;
    var ota_slots: u32 = 0;
    var otadata: ?[]const u8 = null;
    while (n * 32 < table_max) : (n += 1) {
        const e = t.at(n * 32, 32) catch break;
        if (std.mem.eql(u8, e[0..2], md5_magic)) {
            var got: [16]u8 = undefined;
            std.crypto.hash.Md5.hash(t.data[0 .. n * 32], &got, .{});
            md5_ok = std.mem.eql(u8, &got, e[16..32]);
            continue;
        }
        if (!std.mem.eql(u8, e[0..2], table_magic)) break;
        const ty = e[2];
        const sub = e[3];
        const off = std.mem.readInt(u32, e[4..8], .little);
        const size = std.mem.readInt(u32, e[8..12], .little);
        const label = e[12..28];
        if (!types.isText(label)) return if (n == 0) Error.NotThis else Error.Corrupt;
        const name = try types.fieldStr(ctx.arena, label);
        try b.fact(try b.print("partition {s}", .{name}), .{ .str = try b.print("{s} 0x{x:0>8} {d} bytes", .{ typeName(ty, sub), off, size }) });
        if (ty == 0 and sub >= 0x10 and sub < 0x20) ota_slots += 1;
        // Its bytes, where the blob has them (a table alone has none).
        if (off >= blob.len) continue;
        const have = @min(@as(u64, size), blob.len - off);
        const data = blob[off..][0..@intCast(have)];
        end = @max(end, std.math.sub(u64, off + have, at) catch 0);
        if (ty == 1 and sub == 0) otadata = data;
        // From the blob's index of erased runs when there is one: a table
        // every 4 KiB of a flash, each naming its whole erased half, was
        // a scan of it per table (PLAN.md M33 FT-1's proofreading).
        const erased = if (ctx.indexFor(blob)) |ix| try ix.erased(ctx.gpa, off, have) else std.mem.allEqual(u8, data, 0xff);
        try b.add(.{
            .path = try b.print("{s}.bin", .{name}),
            .data = data,
            .offset = off,
            .part = true,
            .bad = if (erased) "erased (all 0xff)" else null,
        });
        if (have < size) try b.fact(try b.print("partition {s} cut", .{name}), .{ .int = have });
    }
    if (n == 0 or b.entries.items.len == 0 and b.facts.items.len == 0) return Error.NotThis;
    if (md5_ok) |ok| try b.fact("md5_ok", .{ .boolean = ok });
    if (otadata) |d| try ota(&b, d, ota_slots);
    // Past the table itself only when the partitions were found after it.
    return b.done(end);
}

/// The two esp_ota_select_entry_t (a sector each): the valid one with
/// the highest sequence names the boot slot, (seq - 1) mod the slots.
fn ota(b: *Builder, d: []const u8, slots: u32) Error!void {
    var best: ?u32 = null;
    for (0..2) |i| {
        if (d.len < i * 0x1000 + 32) break;
        const e = d[i * 0x1000 ..][0..32];
        const seq = std.mem.readInt(u32, e[0..4], .little);
        const crc = std.mem.readInt(u32, e[28..32], .little);
        // ESP-IDF's crc32_le(UINT32_MAX, &seq, 4): zlib's crc32 seeded with ~0.
        var h = std.hash.Crc32.init();
        h.crc = 0;
        h.update(e[0..4]);
        const ok = seq != 0xffffffff and h.final() == crc;
        try b.fact(try b.print("otadata {d} seq", .{i}), .{ .int = seq });
        try b.fact(try b.print("otadata {d} crc_ok", .{i}), .{ .boolean = ok });
        if (ok and (best == null or seq > best.?)) best = seq;
    }
    if (best) |s| {
        if (slots > 0 and s > 0) try b.fact("ota_boot", .{ .str = try b.print("ota_{d}", .{(s - 1) % slots}) });
    } else try b.fact("ota_boot", .{ .str = "factory" });
}

const testing = std.testing;

fn ctxFor(arena: *std.heap.ArenaAllocator, budget: *types.Budget) Ctx {
    return .{ .arena = arena.allocator(), .gpa = testing.allocator, .budget = budget };
}

fn factOf(f: Found, key: []const u8) ?types.Value {
    for (f.facts) |x| if (std.mem.eql(u8, x.key, key)) return x.value;
    return null;
}

test "an ESP app image: its segments, checksum and hash" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = ctxFor(&arena, &budget);
    const img = @embedFile("testdata/app.esp");
    const f = try image(&ctx, img, 0);
    try testing.expectEqual(img.len, f.size);
    try testing.expectEqual(2, f.entries.len);
    try testing.expectEqualStrings("segment0-0x42000020.bin", f.entries[0].path);
    try testing.expect(factOf(f, "checksum_ok").?.boolean);
    try testing.expect(factOf(f, "sha256_ok").?.boolean);
    try testing.expectEqualStrings("esp32c3", factOf(f, "chip").?.str);
}

test "an ESP flash: the partitions, the table's MD5, the OTA slot" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = ctxFor(&arena, &budget);
    const img = @embedFile("testdata/flash.esp");
    const f = try partitions(&ctx, img, 0x8000);
    try testing.expectEqual(4, f.entries.len);
    try testing.expect(factOf(f, "md5_ok").?.boolean);
    // Sequences 3 and 2 over two slots: 3 wins, (3-1) % 2 = ota_0.
    try testing.expectEqualStrings("ota_0", factOf(f, "ota_boot").?.str);
    try testing.expectEqualStrings("erased (all 0xff)", f.entries[0].bad.?);
    try testing.expectEqual(0x20000 - 0x8000, f.size);
}

fn partitionsAt8000(ctx: *Ctx, blob: []const u8, _: u64) Error!Found {
    return partitions(ctx, blob, 0x8000);
}

test "mutated ESP images and tables: an error or parts, never a panic" {
    try types.mutate(image, @embedFile("testdata/app.esp"), 1000, 41);
    // Mutations land in the first 512 bytes half the time: the table is
    // given at 0 so they hit it.
    const flash = @embedFile("testdata/flash.esp");
    try types.mutate(partitions, flash[0x8000..], 1000, 42);
    try types.mutate(partitionsAt8000, flash, 300, 43);
}

test "ESP: the image's segment count, lengths and flags, the table's offsets and sizes, at their extremes" {
    const a = testing.allocator;
    {
        const img = @embedFile("testdata/app.esp");
        var fields: std.ArrayList(types.Field) = .empty;
        defer fields.deinit(a);
        for ([_]types.Field{ .{ .off = 1, .width = 1 }, .{ .off = 2, .width = 1 }, .{ .off = 12, .width = 2 }, .{ .off = 23, .width = 1 } }) |f| try fields.append(a, f);
        var p: usize = 24;
        for (0..img[1]) |_| {
            try fields.append(a, .{ .off = p + 4, .width = 4 });
            p += 8 + std.mem.readInt(u32, img[p + 4 ..][0..4], .little);
        }
        try types.sweep(image, img, fields.items, null);
    }
    {
        // The table given at 0 (the flash's 0x8000), each entry's type,
        // subtype, offset and size; and the flash whole, so the offsets
        // reach its partitions and otadata's sequence numbers.
        const flash = @embedFile("testdata/flash.esp");
        var fields: std.ArrayList(types.Field) = .empty;
        defer fields.deinit(a);
        var n: usize = 0;
        while (std.mem.eql(u8, flash[0x8000 + n * 32 ..][0..2], table_magic)) : (n += 1) {
            for ([_]types.Field{ .{ .off = 2, .width = 1 }, .{ .off = 3, .width = 1 }, .{ .off = 4, .width = 4 }, .{ .off = 8, .width = 4 } }) |f|
                try fields.append(a, .{ .off = 0x8000 + n * 32 + f.off, .width = f.width });
        }
        try testing.expect(n >= 4);
        try types.sweep(partitionsAt8000, flash[0..0x12000], fields.items, null);
    }
}
