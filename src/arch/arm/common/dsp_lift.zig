//! The DSP extension (ARMv5TE's halfword multiplies and QADD, ARMv6/v7E-M's
//! SIMD within a register, packing and extending) as IR, for both ARM
//! lifters. The semantics are `dsp.compute`'s, which the interpreter no
//! longer calls: every instruction here is a short sequence of ordinary ops
//! (with `sat_*`/`addsat_*` for saturation), so taint and the optimiser see
//! through it.

const std = @import("std");
const ir = @import("../../../ir.zig");
const TempRef = ir.TempRef;
const emit_mod = @import("emit.zig");
const Emit = emit_mod.Emit;
const dsp = @import("dsp.zig");
const DspOp = dsp.DspOp;

/// Where GE[3:0] and Q live.
pub const Flags = struct { ge: TempRef, q: TempRef };

/// The result of `op` on `a` (Rn), `b` (Rm) and `c` (Ra, a shift/rotation/
/// width constant, or -- long forms -- RdHi:RdLo as an i64): an i32, or
/// for a long form the new RdHi:RdLo as an i64.
pub fn lower(e: *Emit, op: DspOp, a: TempRef, b: TempRef, c: TempRef, c_imm: u32, f: Flags) !TempRef {
    const idx: u32 = @intFromEnum(op);
    if (idx < 36) return parallel(e, op, a, b, f);
    return switch (op) {
        .sel => sel(e, a, b, f),
        .qadd => satQ(e, .addsat_s, b, a, f),
        .qsub => satQ(e, .subsat_s, b, a, f),
        .qdadd, .qdsub => blk: {
            const d = try satQ(e, .addsat_s, a, a, f);
            break :blk satQ(e, if (op == .qdadd) .addsat_s else .subsat_s, b, d, f);
        },
        .usad8, .usada8 => blk: {
            var sum = if (op == .usada8) c else try e.c(0);
            for (0..4) |i| {
                const x = try extract(e, a, @intCast(i * 8), 8, false);
                const y = try extract(e, b, @intCast(i * 8), 8, false);
                const d = try e.bin(.sub, x, y);
                const abs = try e.movcondT(.lt, d, try e.c(0), try e.un(.neg, d), d);
                sum = try e.bin(.add, sum, abs);
            }
            break :blk sum;
        },
        .smulbb, .smulbt, .smultb, .smultt, .smlabb, .smlabt, .smlatb, .smlatt => blk: {
            const n_top = op == .smultb or op == .smultt or op == .smlatb or op == .smlatt;
            const m_top = op == .smulbt or op == .smultt or op == .smlabt or op == .smlatt;
            const p = try e.bin(.mul, try half(e, a, n_top), try half(e, b, m_top));
            if (op.form() == .rrr) break :blk p;
            break :blk addOverflowQ(e, p, c, f);
        },
        .smulwb, .smulwt, .smlawb, .smlawt => blk: {
            const m_top = op == .smulwt or op == .smlawt;
            var p = try e.bin64(.mul, try e.widen(a, true), try e.widen(try half(e, b, m_top), true));
            if (op == .smlawb or op == .smlawt) {
                p = try e.bin64(.add, p, try e.bin64(.shl, try e.widen(c, true), try e.c64(16)));
                const r = try e.bin64(.sar, p, try e.c64(16));
                try fits32Q(e, r, f);
                break :blk e.low(r);
            }
            break :blk e.low(try e.bin64(.sar, p, try e.c64(16)));
        },
        .smuad, .smuadx, .smusd, .smusdx, .smlad, .smladx, .smlsd, .smlsdx => blk: {
            const x = op == .smuadx or op == .smusdx or op == .smladx or op == .smlsdx;
            const m = if (x) try e.bin(.rotr, b, try e.c(16)) else b;
            const p1 = try e.widen(try e.bin(.mul, try half(e, a, false), try half(e, m, false)), true);
            const p2 = try e.widen(try e.bin(.mul, try half(e, a, true), try half(e, m, true)), true);
            const sub = op == .smusd or op == .smusdx or op == .smlsd or op == .smlsdx;
            var r = try e.bin64(if (sub) .sub else .add, p1, p2);
            if (op.form() == .acc) r = try e.bin64(.add, r, try e.widen(c, true));
            try fits32Q(e, r, f);
            break :blk e.low(r);
        },
        .smmul, .smmulr, .smmla, .smmlar, .smmls, .smmlsr => blk: {
            const p = try e.bin64(.mul, try e.widen(a, true), try e.widen(b, true));
            var r = switch (op) {
                .smmul, .smmulr => p,
                .smmla, .smmlar => try e.bin64(.add, try e.bin64(.shl, try e.widen(c, false), try e.c64(32)), p),
                else => try e.bin64(.sub, try e.bin64(.shl, try e.widen(c, false), try e.c64(32)), p),
            };
            if (op == .smmulr or op == .smmlar or op == .smmlsr) r = try e.bin64(.add, r, try e.c64(0x8000_0000));
            break :blk e.high(r);
        },
        .smlalbb, .smlalbt, .smlaltb, .smlaltt => blk: {
            const n_top = op == .smlaltb or op == .smlaltt;
            const m_top = op == .smlalbt or op == .smlaltt;
            const p = try e.bin(.mul, try half(e, a, n_top), try half(e, b, m_top));
            break :blk e.bin64(.add, c, try e.widen(p, true));
        },
        .smlald, .smlaldx, .smlsld, .smlsldx => blk: {
            const x = op == .smlaldx or op == .smlsldx;
            const m = if (x) try e.bin(.rotr, b, try e.c(16)) else b;
            const p1 = try e.widen(try e.bin(.mul, try half(e, a, false), try half(e, m, false)), true);
            const p2 = try e.widen(try e.bin(.mul, try half(e, a, true), try half(e, m, true)), true);
            const d = try e.bin64(if (op == .smlald or op == .smlaldx) .add else .sub, p1, p2);
            break :blk e.bin64(.add, c, d);
        },
        .umaal => blk: {
            // RdHi + RdLo + Rn * Rm: cannot overflow 64 bits.
            const p = try e.bin64(.mul, try e.widen(a, false), try e.widen(b, false));
            const hi = try e.bin64(.shr, c, try e.c64(32));
            const lo = try e.bin64(.bit_and, c, try e.c64(0xffff_ffff));
            break :blk e.bin64(.add, try e.bin64(.add, p, hi), lo);
        },
        .pkhbt => blk: {
            const sh = @min(c_imm, 31);
            const top = try e.bin(.bit_and, try e.bin(.shl, b, try e.c(sh)), try e.c(0xffff_0000));
            break :blk e.bin(.bit_or, try e.bin(.bit_and, a, try e.c(0xffff)), top);
        },
        .pkhtb => blk: {
            // ASR #32 (encoded as 0) fills with the sign bit.
            const sh = @min(c_imm, 31);
            const low16 = try e.bin(.bit_and, try e.bin(.sar, b, try e.c(sh)), try e.c(0xffff));
            break :blk e.bin(.bit_or, try e.bin(.bit_and, a, try e.c(0xffff_0000)), low16);
        },
        .sxtb16, .sxtab16, .uxtb16, .uxtab16 => blk: {
            const rot = c_imm & 31;
            const r = if (rot == 0) b else try e.bin(.rotr, b, try e.c(rot));
            const signed = op == .sxtb16 or op == .sxtab16;
            var lo = try extract(e, r, 0, 8, signed);
            var hi = try extract(e, r, 16, 8, signed);
            if (op == .sxtab16 or op == .uxtab16) {
                lo = try e.bin(.add, lo, try e.bin(.bit_and, a, try e.c(0xffff)));
                hi = try e.bin(.add, hi, try e.bin(.shr, a, try e.c(16)));
            }
            break :blk deposit(e, lo, hi, 16, 16);
        },
        .ssat16, .usat16 => blk: {
            var r = try e.c(0);
            for (0..2) |i| {
                const v = try extract(e, a, @intCast(i * 16), 16, true);
                const s = try sat(e, op == .ssat16, v, c_imm, f);
                r = try deposit(e, r, s, @intCast(i * 16), 16);
            }
            break :blk r;
        },
        else => unreachable,
    };
}

fn extract(e: *Emit, x: TempRef, pos: u8, len: u8, signed: bool) !TempRef {
    const d = try e.tmp();
    try e.b.extract(.i32, d, x, pos, len, signed);
    return d;
}

fn deposit(e: *Emit, into: TempRef, v: TempRef, pos: u8, len: u8) !TempRef {
    const d = try e.tmp();
    try e.b.deposit(.i32, d, into, v, pos, len);
    return d;
}

/// A signed halfword of `x`, sign-extended: the top one if `top`.
fn half(e: *Emit, x: TempRef, top: bool) !TempRef {
    return extract(e, x, if (top) 16 else 0, 16, true);
}

/// Q |= `flag` (0 or 1).
fn setQ(e: *Emit, flag: TempRef, f: Flags) !void {
    try e.b.binop(.bit_or, .i32, f.q, f.q, flag);
}

/// A saturating add/sub whose saturation sets Q.
fn satQ(e: *Emit, o: ir.Opcode, x: TempRef, y: TempRef, f: Flags) !TempRef {
    const r = try e.tmp();
    const flag = try e.tmp();
    try e.b.op2(o, .i32, r, flag, &.{ x, y });
    try setQ(e, flag, f);
    return r;
}

/// `v` saturated to `n` bits (signed or unsigned), setting Q if it did.
fn sat(e: *Emit, signed: bool, v: TempRef, n: u32, f: Flags) !TempRef {
    const r = try e.tmp();
    const flag = try e.tmp();
    try e.b.emit(.{ .op = if (signed) .sat_s else .sat_u, .ty = .i32, .dst = r, .dst2 = flag, .args = .{ v, .none, .none, .none }, .imm = n });
    try setQ(e, flag, f);
    return r;
}

/// p + c, wrapping, with Q set on signed overflow (the multiply-accumulate
/// rule).
fn addOverflowQ(e: *Emit, p: TempRef, c: TempRef, f: Flags) !TempRef {
    const r = try e.bin(.add, p, c);
    const ov = try e.bin(.shr, try e.bin(.bit_and, try e.bin(.bit_xor, p, r), try e.bin(.bit_xor, c, r)), try e.c(31));
    try setQ(e, ov, f);
    return r;
}

/// Q |= (the i64 `r` does not fit in 32 signed bits).
fn fits32Q(e: *Emit, r: TempRef, f: Flags) !void {
    const back = try e.widen(try e.low(r), true);
    const ne = try e.tmp64();
    try e.b.setcond(.i64, .ne, ne, r, back);
    try setQ(e, try e.low(ne), f);
}

/// SEL: each byte from Rn where its GE bit is set, else from Rm.
fn sel(e: *Emit, a: TempRef, b: TempRef, f: Flags) !TempRef {
    var mask = try e.c(0);
    for (0..4) |i| {
        const g = try extract(e, f.ge, @intCast(i), 1, false);
        // 0 or 0xff at byte i.
        const bytemask = try e.bin(.shl, try e.bin(.bit_and, try e.un(.neg, g), try e.c(0xff)), try e.c(@intCast(i * 8)));
        mask = try e.bin(.bit_or, mask, bytemask);
    }
    return e.bin(.bit_or, try e.bin(.bit_and, a, mask), try e.bin(.bit_andc, b, mask));
}

/// The SIMD add/subtract family: six rows (S, Q, SH, U, UQ, UH) of six
/// shapes (ADD16, ASX, SAX, SUB16, ADD8, SUB8), as `dsp.parallel`.
fn parallel(e: *Emit, op: DspOp, a: TempRef, b: TempRef, f: Flags) !TempRef {
    const idx: u32 = @intFromEnum(op);
    const row = idx / 6;
    const shape = idx % 6;
    const signed = row < 3;
    const saturate = row == 1 or row == 4;
    const halve = row == 2 or row == 5;
    const plain = row == 0 or row == 3;
    const lanes: u8 = if (shape >= 4) 4 else 2;
    const w: u8 = if (lanes == 4) 8 else 16;

    var r = try e.c(0);
    var ge = try e.c(0);
    var i: u8 = 0;
    while (i < lanes) : (i += 1) {
        var other = i;
        var add = true;
        switch (shape) {
            0, 4 => {},
            1 => {
                other = 1 - i;
                add = i == 1;
            },
            2 => {
                other = 1 - i;
                add = i == 0;
            },
            else => add = false,
        }
        const va = try extract(e, a, i * w, w, signed);
        const vb = try extract(e, b, other * w, w, signed);
        const v = try e.bin(if (add) .add else .sub, va, vb);
        var lane = v;
        if (saturate) {
            lane = try e.tmp();
            const flag = try e.tmp();
            try e.b.emit(.{ .op = if (signed) .sat_s else .sat_u, .ty = .i32, .dst = lane, .dst2 = flag, .args = .{ v, .none, .none, .none }, .imm = w });
        } else if (halve) {
            lane = try e.bin(.sar, v, try e.c(1));
        }
        r = try deposit(e, r, lane, i * w, w);
        if (plain) {
            const set = if (signed or !add) try e.setcondT(.ge, v, try e.c(0)) else try e.setcondT(.geu, v, try e.c(@as(u32, 1) << @intCast(w)));
            if (lanes == 4) {
                ge = try deposit(e, ge, set, i, 1);
            } else {
                ge = try deposit(e, ge, set, i * 2, 1);
                ge = try deposit(e, ge, set, i * 2 + 1, 1);
            }
        }
    }
    if (plain) try e.b.mov(.i32, f.ge, ge);
    return r;
}
