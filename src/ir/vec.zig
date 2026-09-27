//! The vector ops' semantics, on 128-bit values. Pure functions: the
//! interpreter fetches the operands, calls `compute`, and stores the
//! result; an optimiser may call the same code to fold constants.

const std = @import("std");
const op = @import("op.zig");
const Opcode = op.Opcode;
const Vece = op.Vece;
const Cond = op.Cond;

pub const Result = struct {
    value: u128,
    /// The saturating ops: 1 if any lane saturated.
    sat: u64 = 0,
};

fn laneMask(bits: u8) u64 {
    return if (bits >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
}

/// Lane `i` of `v`, `bits` wide, zero-extended.
pub fn lane(v: u128, bits: u8, i: usize) u64 {
    return @as(u64, @truncate(v >> @intCast(i * bits))) & laneMask(bits);
}

/// `v` with lane `i` replaced by the low `bits` of `x`.
pub fn setLane(v: u128, bits: u8, i: usize, x: u64) u128 {
    const sh: u7 = @intCast(i * bits);
    const m: u128 = @as(u128, laneMask(bits)) << sh;
    return (v & ~m) | ((@as(u128, x & laneMask(bits)) << sh) & m);
}

fn sext(x: u64, bits: u8) i64 {
    if (bits >= 64) return @bitCast(x);
    const sh: u6 = @intCast(64 - @as(u8, bits));
    return @as(i64, @bitCast(x << sh)) >> sh;
}

fn smax(bits: u8) i64 {
    return @intCast((@as(u64, 1) << @intCast(bits - 1)) - 1);
}

fn smin(bits: u8) i64 {
    return -smax(bits) - 1;
}

/// `a cond b` over two lanes of `bits`.
pub fn condLanes(c: Cond, a: u64, b: u64, bits: u8) bool {
    return switch (c) {
        .never => false,
        .always => true,
        .eq => a == b,
        .ne => a != b,
        .ltu => a < b,
        .geu => a >= b,
        .leu => a <= b,
        .gtu => a > b,
        .lt => sext(a, bits) < sext(b, bits),
        .ge => sext(a, bits) >= sext(b, bits),
        .le => sext(a, bits) <= sext(b, bits),
        .gt => sext(a, bits) > sext(b, bits),
    };
}

/// A two-operand lane-wise map.
fn map2(a: u128, b: u128, bits: u8, comptime f: fn (x: u64, y: u64, bits: u8, sat: *bool) u64) Result {
    var r: u128 = 0;
    var sat = false;
    const n = 128 / @as(usize, bits);
    for (0..n) |i| r = setLane(r, bits, i, f(lane(a, bits, i), lane(b, bits, i), bits, &sat));
    return .{ .value = r, .sat = @intFromBool(sat) };
}

fn clampS(v: i128, bits: u8, sat: *bool) u64 {
    const hi: i128 = smax(bits);
    const lo: i128 = smin(bits);
    const r = std.math.clamp(v, lo, hi);
    if (r != v) sat.* = true;
    return @truncate(@as(u128, @bitCast(r)));
}

fn clampU(v: i128, bits: u8, sat: *bool) u64 {
    const hi: i128 = laneMask(bits);
    const r = std.math.clamp(v, 0, hi);
    if (r != v) sat.* = true;
    return @intCast(r);
}

const L = struct {
    fn add(x: u64, y: u64, _: u8, _: *bool) u64 {
        return x +% y;
    }
    fn sub(x: u64, y: u64, _: u8, _: *bool) u64 {
        return x -% y;
    }
    fn mul(x: u64, y: u64, _: u8, _: *bool) u64 {
        return x *% y;
    }
    fn ssadd(x: u64, y: u64, bits: u8, s: *bool) u64 {
        return clampS(@as(i128, sext(x, bits)) + sext(y, bits), bits, s);
    }
    fn sssub(x: u64, y: u64, bits: u8, s: *bool) u64 {
        return clampS(@as(i128, sext(x, bits)) - sext(y, bits), bits, s);
    }
    fn usadd(x: u64, y: u64, bits: u8, s: *bool) u64 {
        return clampU(@as(i128, x) + y, bits, s);
    }
    fn ussub(x: u64, y: u64, bits: u8, s: *bool) u64 {
        return clampU(@as(i128, x) - y, bits, s);
    }
    fn sminf(x: u64, y: u64, bits: u8, _: *bool) u64 {
        return if (sext(x, bits) <= sext(y, bits)) x else y;
    }
    fn smaxf(x: u64, y: u64, bits: u8, _: *bool) u64 {
        return if (sext(x, bits) >= sext(y, bits)) x else y;
    }
    fn umin(x: u64, y: u64, _: u8, _: *bool) u64 {
        return @min(x, y);
    }
    fn umax(x: u64, y: u64, _: u8, _: *bool) u64 {
        return @max(x, y);
    }
    fn sshl(x: u64, y: u64, bits: u8, _: *bool) u64 {
        return regShift(x, y, bits, true);
    }
    fn ushl(x: u64, y: u64, bits: u8, _: *bool) u64 {
        return regShift(x, y, bits, false);
    }
};

/// ARM's register-controlled shift of one lane.
fn regShift(x: u64, y: u64, bits: u8, signed: bool) u64 {
    const count: i64 = sext(y & 0xff, 8);
    if (count >= 0) {
        if (count >= bits) return 0;
        return (x << @intCast(count)) & laneMask(bits);
    }
    const n: u64 = @intCast(-count);
    if (signed) {
        const s = sext(x, bits);
        const r = if (n >= bits) (if (s < 0) @as(i64, -1) else 0) else s >> @intCast(n);
        return @as(u64, @bitCast(r)) & laneMask(bits);
    }
    if (n >= bits) return 0;
    return x >> @intCast(n);
}

/// Run vector op `o` (not an FP one) on its operands. `a`, `b`, `c` are
/// the v128 operands, or for the scalar-operand ops the scalar in the low
/// bits. `imm` and `cond` are the instruction's.
pub fn compute(o: Opcode, vece: Vece, imm: u64, cond: Cond, a: u128, b: u128, c: u128) Result {
    const bits = vece.bits();
    const n: usize = vece.lanes();
    switch (o) {
        .mov_vec => return .{ .value = a },
        .dup_vec => {
            var r: u128 = 0;
            for (0..n) |i| r = setLane(r, bits, i, @truncate(a));
            return .{ .value = r };
        },
        .extract_vec => return .{ .value = lane(a, bits, @intCast(imm)) },
        .insert_vec => return .{ .value = setLane(a, bits, @intCast(imm), @truncate(b)) },
        .cat_vec => return .{ .value = (b << 64) | (a & std.math.maxInt(u64)) },
        .and_vec => return .{ .value = a & b },
        .or_vec => return .{ .value = a | b },
        .xor_vec => return .{ .value = a ^ b },
        .andc_vec => return .{ .value = a & ~b },
        .orc_vec => return .{ .value = a | ~b },
        .not_vec => return .{ .value = ~a },
        .bitsel_vec => return .{ .value = (b & a) | (c & ~a) },
        .add_vec => return map2(a, b, bits, L.add),
        .sub_vec => return map2(a, b, bits, L.sub),
        .mul_vec => return map2(a, b, bits, L.mul),
        .ssadd_vec => return map2(a, b, bits, L.ssadd),
        .sssub_vec => return map2(a, b, bits, L.sssub),
        .usadd_vec => return map2(a, b, bits, L.usadd),
        .ussub_vec => return map2(a, b, bits, L.ussub),
        .smin_vec => return map2(a, b, bits, L.sminf),
        .smax_vec => return map2(a, b, bits, L.smaxf),
        .umin_vec => return map2(a, b, bits, L.umin),
        .umax_vec => return map2(a, b, bits, L.umax),
        .sshl_vec => return map2(a, b, bits, L.sshl),
        .ushl_vec => return map2(a, b, bits, L.ushl),
        .neg_vec, .abs_vec, .cnt_vec, .clz_vec, .shli_vec, .shri_vec, .sari_vec => {
            var r: u128 = 0;
            for (0..n) |i| {
                const x = lane(a, bits, i);
                const v: u64 = switch (o) {
                    .neg_vec => 0 -% x,
                    .abs_vec => if (sext(x, bits) < 0) 0 -% x else x,
                    .cnt_vec => @popCount(x),
                    .clz_vec => if (x == 0) bits else @as(u64, @clz(x)) - (64 - @as(u64, bits)),
                    .shli_vec => x << @intCast(imm),
                    .shri_vec => x >> @intCast(imm),
                    .sari_vec => @bitCast(sext(x, bits) >> @intCast(imm)),
                    else => unreachable,
                };
                r = setLane(r, bits, i, v);
            }
            return .{ .value = r };
        },
        .cmp_vec => {
            var r: u128 = 0;
            for (0..n) |i| {
                if (condLanes(cond, lane(a, bits, i), lane(b, bits, i), bits)) r = setLane(r, bits, i, laneMask(bits));
            }
            return .{ .value = r };
        },
        .zip1_vec, .zip2_vec => {
            const base: usize = if (o == .zip1_vec) 0 else n / 2;
            var r: u128 = 0;
            for (0..n / 2) |i| {
                r = setLane(r, bits, 2 * i, lane(a, bits, base + i));
                r = setLane(r, bits, 2 * i + 1, lane(b, bits, base + i));
            }
            return .{ .value = r };
        },
        .uzp1_vec, .uzp2_vec => {
            const odd: usize = if (o == .uzp1_vec) 0 else 1;
            var r: u128 = 0;
            for (0..n) |i| {
                const k = 2 * i + odd;
                r = setLane(r, bits, i, if (k < n) lane(a, bits, k) else lane(b, bits, k - n));
            }
            return .{ .value = r };
        },
        .trn1_vec, .trn2_vec => {
            const odd: usize = if (o == .trn1_vec) 0 else 1;
            var r: u128 = 0;
            for (0..n / 2) |i| {
                r = setLane(r, bits, 2 * i, lane(a, bits, 2 * i + odd));
                r = setLane(r, bits, 2 * i + 1, lane(b, bits, 2 * i + odd));
            }
            return .{ .value = r };
        },
        .ext_vec => {
            if (imm == 0) return .{ .value = a };
            const sh: u7 = @intCast(imm * 8);
            return .{ .value = (a >> sh) | (b << @intCast(128 - @as(u8, sh))) };
        },
        .tbl_vec => {
            var r: u128 = 0;
            for (0..16) |i| {
                const idx = lane(b, 8, i);
                r = setLane(r, 8, i, if (idx < 16) lane(a, 8, @intCast(idx)) else lane(c, 8, i));
            }
            return .{ .value = r };
        },
        .rev_vec => {
            const per: usize = @as(usize, 1) << @intCast(imm - @intFromEnum(vece));
            var r: u128 = 0;
            for (0..n) |i| {
                const group = i / per * per;
                r = setLane(r, bits, i, lane(a, bits, group + (per - 1 - i % per)));
            }
            return .{ .value = r };
        },
        .widenu_vec, .widens_vec => {
            const half = n / 2;
            var r: u128 = 0;
            for (0..half) |i| {
                const x = lane(a, bits, imm * half + i);
                const w: u64 = if (o == .widens_vec) @bitCast(sext(x, bits)) else x;
                r = setLane(r, bits * 2, i, w);
            }
            return .{ .value = r };
        },
        .narrow_vec, .qnarrows_vec, .qnarrowu_vec, .qnarrowsu_vec => {
            const h = bits / 2;
            var r: u128 = 0;
            var sat = false;
            for (0..n) |i| {
                const x = lane(a, bits, i);
                const v: u64 = switch (o) {
                    .narrow_vec => x,
                    .qnarrows_vec => clampS(sext(x, bits), h, &sat),
                    .qnarrowu_vec => clampU(x, h, &sat),
                    .qnarrowsu_vec => clampU(sext(x, bits), h, &sat),
                    else => unreachable,
                };
                r = setLane(r, h, i, v);
            }
            return .{ .value = r, .sat = @intFromBool(sat) };
        },
        else => unreachable,
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn bytes(comptime b: [16]u8) u128 {
    return std.mem.readInt(u128, &b, .little);
}

test "lane-wise add wraps per lane, saturating add clamps and says so" {
    const a: u128 = 0x7f_ff_01_00;
    const b: u128 = 0x01_01_01_01;
    try testing.expectEqual(@as(u128, 0x80_00_02_01), compute(.add_vec, .e8, 0, .always, a, b, 0).value);
    const s = compute(.ssadd_vec, .e8, 0, .always, a, b, 0);
    try testing.expectEqual(@as(u128, 0x7f_00_02_01), s.value);
    try testing.expectEqual(1, s.sat);
    try testing.expectEqual(0, compute(.ssadd_vec, .e64, 0, .always, a, b, 0).sat);
}

test "zip, uzp, trn and ext permute as AArch64 does" {
    const a = bytes(.{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 });
    const b = bytes(.{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 });
    try testing.expectEqual(bytes(.{ 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23 }), compute(.zip1_vec, .e8, 0, .always, a, b, 0).value);
    try testing.expectEqual(bytes(.{ 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31 }), compute(.zip2_vec, .e8, 0, .always, a, b, 0).value);
    try testing.expectEqual(bytes(.{ 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31 }), compute(.uzp2_vec, .e8, 0, .always, a, b, 0).value);
    try testing.expectEqual(bytes(.{ 0, 16, 2, 18, 4, 20, 6, 22, 8, 24, 10, 26, 12, 28, 14, 30 }), compute(.trn1_vec, .e8, 0, .always, a, b, 0).value);
    try testing.expectEqual(bytes(.{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18 }), compute(.ext_vec, .e8, 3, .always, a, b, 0).value);
    // REV32 on bytes.
    try testing.expectEqual(bytes(.{ 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12 }), compute(.rev_vec, .e8, 2, .always, a, 0, 0).value);
}

test "tbl picks bytes and falls back out of range" {
    const table = bytes(.{ 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25 });
    const idx = bytes(.{ 15, 0, 16, 255, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 });
    const r = compute(.tbl_vec, .e8, 0, .always, table, idx, 0).value;
    try testing.expectEqual(25, lane(r, 8, 0));
    try testing.expectEqual(10, lane(r, 8, 1));
    try testing.expectEqual(0, lane(r, 8, 2));
    try testing.expectEqual(0, lane(r, 8, 3));
}

test "register shifts: negative counts shift right, big counts empty the lane" {
    const a: u128 = 0x80; // e8 lane 0 = -128
    try testing.expectEqual(0xc0, lane(compute(.sshl_vec, .e8, 0, .always, a, 0xff, 0).value, 8, 0)); // >> 1 arithmetic
    try testing.expectEqual(0x40, lane(compute(.ushl_vec, .e8, 0, .always, a, 0xff, 0).value, 8, 0));
    try testing.expectEqual(0xff, lane(compute(.sshl_vec, .e8, 0, .always, a, 0xf0, 0).value, 8, 0)); // >> 16: the sign
    try testing.expectEqual(0, lane(compute(.ushl_vec, .e8, 0, .always, a, 8, 0).value, 8, 0));
}

test "widen and narrow, plain and saturating" {
    const a: u128 = 0xff_7f; // e8: 0x7f, 0xff
    const w = compute(.widens_vec, .e8, 0, .always, a, 0, 0).value;
    try testing.expectEqual(0x7f, lane(w, 16, 0));
    try testing.expectEqual(0xffff, lane(w, 16, 1));
    try testing.expectEqual(0xff, lane(compute(.widenu_vec, .e8, 0, .always, a, 0, 0).value, 16, 1));
    const v: u128 = 0x0100_ff80; // e16: 0xff80 (-128), 0x0100 (256)
    const q = compute(.qnarrows_vec, .e16, 0, .always, v, 0, 0);
    try testing.expectEqual(0x80, lane(q.value, 8, 0));
    try testing.expectEqual(0x7f, lane(q.value, 8, 1));
    try testing.expectEqual(1, q.sat);
    const su = compute(.qnarrowsu_vec, .e16, 0, .always, v, 0, 0);
    try testing.expectEqual(0, lane(su.value, 8, 0));
    try testing.expectEqual(0xff, lane(su.value, 8, 1));
    try testing.expectEqual(@as(u128, 0x00_80), compute(.narrow_vec, .e16, 0, .always, v, 0, 0).value);
}

test "compare makes masks, signed and unsigned" {
    const a: u128 = 0x01_ff; // e8: -1, 1
    const r = compute(.cmp_vec, .e8, 0, .lt, a, 0, 0).value;
    try testing.expectEqual(0xff, lane(r, 8, 0));
    try testing.expectEqual(0, lane(r, 8, 1));
    try testing.expectEqual(0, lane(compute(.cmp_vec, .e8, 0, .ltu, a, 0, 0).value, 8, 0));
}
