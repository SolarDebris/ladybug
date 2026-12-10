//! UF2 (Microsoft's specification, PLAN.md M33 FT-1): 512-byte blocks,
//! each a piece of flash at an address. Out: one flat image per family,
//! from its lowest address, gaps zero-filled (uf2conv.py's padding).

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;
const Ctx = types.Ctx;
const Found = types.Found;
const Cur = @import("../../core/cursor.zig").Bytes(Error.Truncated);

pub const magic0 = "UF2\n";
const magic1: u32 = 0x9E5D5157;
const magic_end: u32 = 0x0AB16F30;
const flag_not_main_flash: u32 = 0x0001;
const flag_file_container: u32 = 0x1000;
const flag_family: u32 = 0x2000;
/// The most one family's image may span (gaps included).
const max_span: u64 = 256 << 20;

pub fn familyName(id: u32) ?[]const u8 {
    return switch (id) {
        0xe48bff56 => "rp2040",
        0xe48bff57 => "rp2xxx-absolute",
        0xe48bff58 => "rp2xxx-data",
        0xe48bff59 => "rp2350-arm-s",
        0xe48bff5a => "rp2350-riscv",
        0xe48bff5b => "rp2350-arm-ns",
        0xada52840 => "nrf52840",
        0x1b57745f => "nrf52",
        0x68ed2b88 => "samd21",
        0x55114460 => "samd51",
        0x57755a57 => "stm32f4",
        0xbfdd4eee => "esp32s2",
        0xc47e5767 => "esp32s3",
        0xd42ba06c => "esp32c3",
        0x1c5f21b0 => "esp32",
        else => null,
    };
}

const Block = struct { flags: u32, addr: u32, len: u32, family: ?u32, data: []const u8 };

fn block(c: Cur, off: u64) Error!?Block {
    const b = c.at(off, 512) catch return null;
    const w = struct {
        fn f(s: []const u8, i: usize) u32 {
            return std.mem.readInt(u32, s[i..][0..4], .little);
        }
    }.f;
    if (!std.mem.eql(u8, b[0..4], magic0) or w(b, 4) != magic1 or w(b, 508) != magic_end) return null;
    const flags = w(b, 8);
    const len = w(b, 16);
    if (len > 476) return Error.Corrupt;
    return .{
        .flags = flags,
        .addr = w(b, 12),
        .len = len,
        .family = if (flags & flag_family != 0) w(b, 28) else null,
        .data = b[32..][0..len],
    };
}

pub fn parse(ctx: *Ctx, blob: []const u8, at: u64) Error!Found {
    const c = Cur.init(try Cur.init(blob).from(at));
    var b = types.Builder{ .ctx = ctx };
    // The run of blocks from `at`.
    var n: u64 = 0;
    const Span = struct { family: ?u32, lo: u64, hi: u64 };
    var spans: std.ArrayList(Span) = .empty;
    var skipped: u64 = 0;
    while (try block(c, n * 512)) |blk| : (n += 1) {
        if (blk.flags & (flag_not_main_flash | flag_file_container) != 0) {
            skipped += 1;
            continue;
        }
        const s = for (spans.items) |*s| {
            if (s.family == blk.family) break s;
        } else blk: {
            try spans.append(ctx.arena, .{ .family = blk.family, .lo = blk.addr, .hi = blk.addr });
            break :blk &spans.items[spans.items.len - 1];
        };
        s.lo = @min(s.lo, blk.addr);
        s.hi = @max(s.hi, @as(u64, blk.addr) + blk.len);
    }
    if (n == 0) return Error.NotThis;
    try b.fact("blocks", .{ .int = n });
    if (skipped > 0) try b.fact("blocks_skipped", .{ .int = skipped });
    for (spans.items) |s| {
        const span = s.hi - s.lo;
        if (span > max_span) return Error.TooLarge;
        try ctx.budget.take(span);
        const img = try ctx.arena.alloc(u8, @intCast(span));
        @memset(img, 0);
        var i: u64 = 0;
        while (i < n) : (i += 1) {
            const blk = (try block(c, i * 512)).?;
            if (blk.flags & (flag_not_main_flash | flag_file_container) != 0 or blk.family != s.family) continue;
            @memcpy(img[@intCast(blk.addr - s.lo)..][0..blk.len], blk.data);
        }
        const fam = s.family orelse 0;
        try b.add(.{
            .path = if (s.family) |f|
                try b.print("{s}-0x{x:0>8}.bin", .{ familyName(f) orelse try b.print("0x{x:0>8}", .{f}), s.lo })
            else
                try b.print("flash-0x{x:0>8}.bin", .{s.lo}),
            .data = img,
            .part = true,
        });
        try b.fact(try b.print("family 0x{x:0>8}", .{fam}), .{ .str = familyName(fam) orelse "unknown" });
        try b.fact(try b.print("base 0x{x:0>8}", .{fam}), .{ .hex = s.lo });
    }
    return b.done(n * 512);
}

const testing = std.testing;

test "UF2: one family's blocks, gaps zero-filled, at its lowest address" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var budget = types.Budget{ .left = 1 << 30 };
    var ctx = Ctx{ .arena = arena.allocator(), .budget = &budget };
    const img = @embedFile("testdata/fw.uf2");
    const f = try parse(&ctx, img, 0);
    try testing.expectEqual(img.len, f.size);
    try testing.expectEqual(1, f.entries.len);
    try testing.expectEqualStrings("rp2040-0x10000000.bin", f.entries[0].path);
    // 1000 bytes at 0, 300 at 0x800: zeros between.
    try testing.expectEqual(0x800 + 300, f.entries[0].data.len);
    try testing.expectEqual(0, f.entries[0].data[1000]);
}

test "mutated UF2: an error or images, never a panic" {
    try types.mutate(parse, @embedFile("testdata/fw.uf2"), 1000, 21);
}
