//! The ARM DSP extension (ARMv7E-M, and the same instructions in ARMv6/v7-A):
//! SIMD add/subtract on halfwords and bytes, saturating arithmetic, the
//! halfword multiplies, SEL, PKH, USAD8 and the 16-bit extends.
//!
//! Shared by the ARM profiles. The lifter calls one helper with a `DspOp`
//! and up to three operands; `compute` is that helper's arithmetic, written
//! from the ARM ARM pseudocode (DDI 0403E, A7.7; the same text as DDI 0406
//! A8.8). The only state it touches is the flags it is given: the four GE
//! bits (SIMD add/subtract set them, SEL reads them) and the sticky Q flag.

const std = @import("std");

pub const DspOp = enum(u8) {
    // SIMD add/subtract: signed, signed saturating, signed halving,
    // unsigned, unsigned saturating, unsigned halving. Rd = Rn op Rm.
    sadd16,
    sasx,
    ssax,
    ssub16,
    sadd8,
    ssub8,
    qadd16,
    qasx,
    qsax,
    qsub16,
    qadd8,
    qsub8,
    shadd16,
    shasx,
    shsax,
    shsub16,
    shadd8,
    shsub8,
    uadd16,
    uasx,
    usax,
    usub16,
    uadd8,
    usub8,
    uqadd16,
    uqasx,
    uqsax,
    uqsub16,
    uqadd8,
    uqsub8,
    uhadd16,
    uhasx,
    uhsax,
    uhsub16,
    uhadd8,
    uhsub8,
    /// Rd = bytes of Rn where GE is set, else of Rm.
    sel,
    // Saturating 32-bit: `qadd Rd, Rm, Rn` is sat(Rm + Rn); the D forms
    // double Rn first. Set Q on saturation.
    qadd,
    qsub,
    qdadd,
    qdsub,
    /// Sum of absolute byte differences (+ Ra for usada8).
    usad8,
    usada8,
    // Halfword multiplies. B/T pick Rn's then Rm's bottom or top half.
    smulbb,
    smulbt,
    smultb,
    smultt,
    smlabb,
    smlabt,
    smlatb,
    smlatt,
    // 32 x 16 -> top 32 of 48.
    smulwb,
    smulwt,
    smlawb,
    smlawt,
    // Dual 16 x 16 multiply, add or subtract the products; X swaps Rm's halves.
    smuad,
    smuadx,
    smusd,
    smusdx,
    smlad,
    smladx,
    smlsd,
    smlsdx,
    // Most significant word multiply; R rounds.
    smmul,
    smmulr,
    smmla,
    smmlar,
    smmls,
    smmlsr,
    // 64-bit accumulate: RdHi:RdLo += ...
    smlalbb,
    smlalbt,
    smlaltb,
    smlaltt,
    smlald,
    smlaldx,
    smlsld,
    smlsldx,
    /// RdHi:RdLo = Rn * Rm + RdHi + RdLo, unsigned.
    umaal,
    /// Pack halfwords: `pkhbt Rd, Rn, Rm, lsl #n`, `pkhtb ... asr #n`.
    pkhbt,
    pkhtb,
    /// Extend bytes 0 and 2 of ROR(Rm, rot) to halfwords (and add to Rn's
    /// halves for the A forms).
    sxtb16,
    sxtab16,
    uxtb16,
    uxtab16,
    /// Saturate each halfword of Rn to `sat` bits.
    ssat16,
    usat16,

    /// The assembler mnemonic.
    pub fn name(self: DspOp) []const u8 {
        return @tagName(self);
    }

    /// How the operands are laid out, for the lifter and the disassembler.
    pub fn form(self: DspOp) Form {
        return switch (self) {
            .smlabb, .smlabt, .smlatb, .smlatt, .smlawb, .smlawt, .smlad, .smladx, .smlsd, .smlsdx, .smmla, .smmlar, .smmls, .smmlsr, .usada8 => .acc,
            .smlalbb, .smlalbt, .smlaltb, .smlaltt, .smlald, .smlaldx, .smlsld, .smlsldx, .umaal => .long,
            .pkhbt, .pkhtb => .pkh,
            .sxtb16, .uxtb16 => .ext,
            .sxtab16, .uxtab16 => .ext_add,
            .ssat16, .usat16 => .sat16,
            .qadd, .qsub, .qdadd, .qdsub => .q,
            else => .rrr,
        };
    }
};

pub const Form = enum {
    /// Rd, Rn, Rm.
    rrr,
    /// Rd, Rm, Rn -- the saturating QADD family writes its operands swapped.
    q,
    /// Rd, Rn, Rm, Ra.
    acc,
    /// RdLo, RdHi, Rn, Rm, with RdHi:RdLo also an input.
    long,
    /// Rd, Rn, Rm, shift #imm.
    pkh,
    /// Rd, Rm, ror #imm.
    ext,
    /// Rd, Rn, Rm, ror #imm.
    ext_add,
    /// Rd, #imm, Rn.
    sat16,
};

/// The flags DSP instructions read and write, as the CPU keeps them.
pub const Flags = struct {
    /// GE[3:0].
    ge: *u32,
    /// Q, sticky: only ever set here.
    q: *u32,
};

/// The result of `op`. `a` is Rn, `b` is Rm, `c` is Ra, the shift or
/// rotation, the saturation width, or (long forms) RdHi:RdLo as one 64-bit
/// value. A long form returns the new RdHi:RdLo; everything else a 32-bit Rd.
pub fn compute(op: DspOp, a32: u32, b32: u32, c: u64, f: Flags) u64 {
    const a: u32 = a32;
    const b: u32 = b32;
    switch (op) {
        .sadd16, .sasx, .ssax, .ssub16, .sadd8, .ssub8, .qadd16, .qasx, .qsax, .qsub16, .qadd8, .qsub8, .shadd16, .shasx, .shsax, .shsub16, .shadd8, .shsub8, .uadd16, .uasx, .usax, .usub16, .uadd8, .usub8, .uqadd16, .uqasx, .uqsax, .uqsub16, .uqadd8, .uqsub8, .uhadd16, .uhasx, .uhsax, .uhsub16, .uhadd8, .uhsub8 => return parallel(op, a, b, f),
        .sel => {
            var r: u32 = 0;
            for (0..4) |i| {
                const sh: u5 = @intCast(i * 8);
                const src = if (f.ge.* & (@as(u32, 1) << @intCast(i)) != 0) a else b;
                r |= src & (@as(u32, 0xff) << sh);
            }
            return r;
        },
        .qadd => return sat32(@as(i64, s32(b)) + s32(a), f),
        .qsub => return sat32(@as(i64, s32(b)) - s32(a), f),
        .qdadd => {
            const d: i64 = s32(@truncate(sat32(2 * @as(i64, s32(a)), f)));
            return sat32(@as(i64, s32(b)) + d, f);
        },
        .qdsub => {
            const d: i64 = s32(@truncate(sat32(2 * @as(i64, s32(a)), f)));
            return sat32(@as(i64, s32(b)) - d, f);
        },
        .usad8, .usada8 => {
            var sum: u32 = if (op == .usada8) @truncate(c) else 0;
            for (0..4) |i| {
                const x: i32 = @intCast(byte(a, i));
                const y: i32 = @intCast(byte(b, i));
                sum +%= @abs(x - y);
            }
            return sum;
        },
        .smulbb, .smulbt, .smultb, .smultt, .smlabb, .smlabt, .smlatb, .smlatt => {
            const n_top = op == .smultb or op == .smultt or op == .smlatb or op == .smlatt;
            const m_top = op == .smulbt or op == .smultt or op == .smlabt or op == .smlatt;
            const p: i64 = @as(i64, half(a, n_top)) * half(b, m_top);
            if (op.form() == .rrr) return @as(u32, @truncate(@as(u64, @bitCast(p))));
            return overflow32(p + s32(@truncate(c)), f);
        },
        .smulwb, .smulwt, .smlawb, .smlawt => {
            const m_top = op == .smulwt or op == .smlawt;
            var p: i64 = @as(i64, s32(a)) * half(b, m_top);
            if (op == .smlawb or op == .smlawt) {
                p += @as(i64, s32(@truncate(c))) << 16;
                const r: i64 = p >> 16;
                if (r != @as(i64, @as(i32, @truncate(r)))) f.q.* = 1;
                return @as(u32, @truncate(@as(u64, @bitCast(r))));
            }
            return @as(u32, @truncate(@as(u64, @bitCast(p >> 16))));
        },
        .smuad, .smuadx, .smusd, .smusdx, .smlad, .smladx, .smlsd, .smlsdx => {
            const x = op == .smuadx or op == .smusdx or op == .smladx or op == .smlsdx;
            const m = if (x) std.math.rotr(u32, b, 16) else b;
            const p1: i64 = @as(i64, half(a, false)) * half(m, false);
            const p2: i64 = @as(i64, half(a, true)) * half(m, true);
            const sub = op == .smusd or op == .smusdx or op == .smlsd or op == .smlsdx;
            var r: i64 = if (sub) p1 - p2 else p1 + p2;
            if (op.form() == .acc) r += s32(@truncate(c));
            // SMUSD cannot overflow; the others set Q if the sum does.
            return overflow32(r, f);
        },
        .smmul, .smmulr, .smmla, .smmlar, .smmls, .smmlsr => {
            const p: i128 = @as(i128, s32(a)) * s32(b);
            var r: i128 = switch (op) {
                .smmul, .smmulr => p,
                .smmla, .smmlar => (@as(i128, s32(@truncate(c))) << 32) + p,
                else => (@as(i128, s32(@truncate(c))) << 32) - p,
            };
            if (op == .smmulr or op == .smmlar or op == .smmlsr) r += 0x8000_0000;
            return @as(u32, @truncate(@as(u128, @bitCast(r)) >> 32));
        },
        .smlalbb, .smlalbt, .smlaltb, .smlaltt => {
            const n_top = op == .smlaltb or op == .smlaltt;
            const m_top = op == .smlalbt or op == .smlaltt;
            const p: i64 = @as(i64, half(a, n_top)) * half(b, m_top);
            return @bitCast(@as(i64, @bitCast(c)) +% p);
        },
        .smlald, .smlaldx, .smlsld, .smlsldx => {
            const x = op == .smlaldx or op == .smlsldx;
            const m = if (x) std.math.rotr(u32, b, 16) else b;
            const p1: i64 = @as(i64, half(a, false)) * half(m, false);
            const p2: i64 = @as(i64, half(a, true)) * half(m, true);
            const d = if (op == .smlald or op == .smlaldx) p1 + p2 else p1 - p2;
            return @bitCast(@as(i64, @bitCast(c)) +% d);
        },
        .umaal => {
            // RdHi + RdLo + Rn * Rm cannot overflow 64 bits.
            return @as(u64, a) * b + (c >> 32) + (c & 0xffff_ffff);
        },
        .pkhbt => {
            const sh: u5 = @intCast(@min(c, 31));
            return (a & 0xffff) | ((b << sh) & 0xffff_0000);
        },
        .pkhtb => {
            // ASR #32 (encoded as 0) fills with the sign bit.
            const sh: u5 = @intCast(@min(c, 31));
            const shifted: u32 = @bitCast(@as(i32, @bitCast(b)) >> sh);
            return (a & 0xffff_0000) | (shifted & 0xffff);
        },
        .sxtb16, .sxtab16, .uxtb16, .uxtab16 => {
            const rot: u5 = @intCast(c & 31);
            const r = std.math.rotr(u32, b, rot);
            const signed = op == .sxtb16 or op == .sxtab16;
            var lo: u32 = if (signed) sxtb(byte(r, 0)) else byte(r, 0);
            var hi: u32 = if (signed) sxtb(byte(r, 2)) else byte(r, 2);
            if (op == .sxtab16 or op == .uxtab16) {
                lo +%= a & 0xffff;
                hi +%= a >> 16;
            }
            return (lo & 0xffff) | ((hi & 0xffff) << 16);
        },
        .ssat16 => {
            // `c` is the width, 1..16.
            const n: u5 = @intCast(c);
            const hi_lim: i32 = (@as(i32, 1) << (n - 1)) - 1;
            const lo_lim: i32 = -(@as(i32, 1) << (n - 1));
            var r: u32 = 0;
            for (0..2) |i| {
                const v: i32 = half(a, i == 1);
                const s = std.math.clamp(v, lo_lim, hi_lim);
                if (s != v) f.q.* = 1;
                r |= (@as(u32, @bitCast(s)) & 0xffff) << @intCast(i * 16);
            }
            return r;
        },
        .usat16 => {
            // `c` is the width, 0..15.
            const n: u5 = @intCast(c);
            const hi_lim: i32 = (@as(i32, 1) << n) - 1;
            var r: u32 = 0;
            for (0..2) |i| {
                const v: i32 = half(a, i == 1);
                const s = std.math.clamp(v, 0, hi_lim);
                if (s != v) f.q.* = 1;
                r |= (@as(u32, @bitCast(s)) & 0xffff) << @intCast(i * 16);
            }
            return r;
        },
    }
}

fn s32(x: u32) i32 {
    return @bitCast(x);
}

fn byte(x: u32, i: usize) u32 {
    return (x >> @intCast(i * 8)) & 0xff;
}

/// A signed halfword: the top one if `top`.
fn half(x: u32, top: bool) i32 {
    const h: u16 = @truncate(if (top) x >> 16 else x);
    return @as(i16, @bitCast(h));
}

/// Signed-saturate to 32 bits, setting Q if it saturated.
fn sat32(v: i64, f: Flags) u64 {
    const r = std.math.clamp(v, std.math.minInt(i32), std.math.maxInt(i32));
    if (r != v) f.q.* = 1;
    return @as(u32, @bitCast(@as(i32, @intCast(r))));
}

/// The low 32 bits, setting Q if the value did not fit in 32 signed bits
/// (the multiply-accumulate rule: wrap, but record the overflow).
fn overflow32(v: i64, f: Flags) u64 {
    const r: i32 = @truncate(v);
    if (@as(i64, r) != v) f.q.* = 1;
    return @as(u32, @bitCast(r));
}

/// The SIMD add/subtract family. `DspOp` lays it out as six rows (S, Q, SH,
/// U, UQ, UH) of six shapes (ADD16, ASX, SAX, SUB16, ADD8, SUB8).
fn parallel(op: DspOp, a: u32, b: u32, f: Flags) u64 {
    const idx: u32 = @intFromEnum(op);
    const row = idx / 6; // 0 S, 1 Q, 2 SH, 3 U, 4 UQ, 5 UH
    const shape = idx % 6;
    const signed = row < 3;
    const saturate = row == 1 or row == 4;
    const halve = row == 2 or row == 5;
    const plain = row == 0 or row == 3;
    const lanes: u32 = if (shape >= 4) 4 else 2;
    const w: u32 = if (lanes == 4) 8 else 16;
    const mask: u32 = if (w == 16) 0xffff else 0xff;
    const top: i64 = @as(i64, 1) << @intCast(w); // 2^w

    var r: u32 = 0;
    var ge: u32 = 0;
    var i: u32 = 0;
    while (i < lanes) : (i += 1) {
        // Which lane of Rm pairs with lane i of Rn, and add or subtract.
        var other = i;
        var add = true;
        switch (shape) {
            0, 4 => {},
            1 => { // asx: lo = a.lo - b.hi, hi = a.hi + b.lo
                other = 1 - i;
                add = i == 1;
            },
            2 => { // sax: lo = a.lo + b.hi, hi = a.hi - b.lo
                other = 1 - i;
                add = i == 0;
            },
            else => add = false, // sub16, sub8
        }
        const xa = (a >> @intCast(i * w)) & mask;
        const xb = (b >> @intCast(other * w)) & mask;
        const va: i64 = if (signed) signExtend(xa, w) else @as(i64, xa);
        const vb: i64 = if (signed) signExtend(xb, w) else @as(i64, xb);
        const v = if (add) va + vb else va - vb;

        var lane: i64 = v;
        if (saturate) {
            lane = if (signed) std.math.clamp(v, -@divExact(top, 2), @divExact(top, 2) - 1) else std.math.clamp(v, 0, top - 1);
        } else if (halve) {
            lane = v >> 1;
        }
        r |= (@as(u32, @truncate(@as(u64, @bitCast(lane)))) & mask) << @intCast(i * w);

        // GE: signed, the result is >= 0; unsigned, an add carried out or a
        // subtract did not borrow.
        if (plain) {
            const set = if (signed) v >= 0 else if (add) v >= top else v >= 0;
            if (set) ge |= if (lanes == 4) @as(u32, 1) << @intCast(i) else @as(u32, 3) << @intCast(i * 2);
        }
    }
    if (plain) f.ge.* = ge;
    return r;
}

fn signExtend(x: u32, w: u32) i64 {
    const sh: u6 = @intCast(64 - w);
    return @as(i64, @bitCast(@as(u64, x) << sh)) >> sh;
}

fn sxtb(x: u32) u32 {
    return @bitCast(@as(i32, @as(i8, @bitCast(@as(u8, @truncate(x))))));
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn run(op: DspOp, a: u32, b: u32, c: u64, ge: *u32, q: *u32) u64 {
    return compute(op, a, b, c, .{ .ge = ge, .q = q });
}

test "SIMD add/subtract: lanes, saturation, halving and GE" {
    var ge: u32 = 0;
    var q: u32 = 0;
    // sadd16: 0x7fff + 1 wraps to 0x8000, but GE comes from the unwrapped
    // sum (+32768 >= 0); -1 + 2 = 1.
    try testing.expectEqual(0x0001_8000, run(.sadd16, 0xffff_7fff, 0x0002_0001, 0, &ge, &q));
    try testing.expectEqual(0b1111, ge);
    // -1 + -1 = -2: GE clear for that lane.
    _ = run(.sadd16, 0x0001_ffff, 0x0001_ffff, 0, &ge, &q);
    try testing.expectEqual(0b1100, ge);
    // qadd16 saturates instead, and leaves GE alone.
    try testing.expectEqual(0x0001_7fff, run(.qadd16, 0xffff_7fff, 0x0002_0001, 0, &ge, &q));
    try testing.expectEqual(0b1100, ge);
    // uadd8: 0xff + 1 carries (GE set), 1 + 1 does not.
    try testing.expectEqual(0x0000_0200, run(.uadd8, 0x0000_01ff, 0x0000_0101, 0, &ge, &q));
    try testing.expectEqual(0b0001, ge);
    // usub16: 5 - 3 no borrow (GE), 3 - 5 borrows.
    try testing.expectEqual(0xfffe_0002, run(.usub16, 0x0003_0005, 0x0005_0003, 0, &ge, &q));
    try testing.expectEqual(0b0011, ge);
    // sasx: lo = a.lo - b.hi, hi = a.hi + b.lo.
    try testing.expectEqual(0x0015_0005, run(.sasx, 0x0010_0007, 0x0002_0005, 0, &ge, &q));
    // shadd8 halves: (100 + 100) >> 1 = 100 without overflow.
    try testing.expectEqual(0x64, run(.shadd8, 0x64, 0x64, 0, &ge, &q) & 0xff);
    // uqsub8 clamps at zero.
    try testing.expectEqual(0, run(.uqsub8, 0x01, 0x05, 0, &ge, &q) & 0xff);
    // sel picks Rn's byte where GE is set: bytes 0 and 2 from Rn.
    ge = 0b0101;
    try testing.expectEqual(0x2211_4433, run(.sel, 0x1111_3333, 0x2222_4444, 0, &ge, &q));
}

test "saturating and halfword multiplies set Q the way the pseudocode says" {
    var ge: u32 = 0;
    var q: u32 = 0;
    try testing.expectEqual(0x7fff_ffff, run(.qadd, 1, 0x7fff_ffff, 0, &ge, &q));
    try testing.expectEqual(1, q);
    q = 0;
    try testing.expectEqual(0x8000_0001, run(.qdsub, 0x4000_0000, 0, 0, &ge, &q)); // 0 - sat(2*2^30)
    try testing.expectEqual(1, q);
    q = 0;
    // smulbb: -2 * 3.
    try testing.expectEqual(0xffff_fffa, run(.smulbb, 0x0000_fffe, 0x0000_0003, 0, &ge, &q));
    // smlatt with accumulate overflow sets Q but wraps.
    try testing.expectEqual(0x8000_0000, run(.smlatt, 0x0001_0000, 0x0001_0000, 0x7fff_ffff, &ge, &q));
    try testing.expectEqual(1, q);
    // smmulr rounds the high word.
    try testing.expectEqual(1, run(.smmulr, 0x8000_0000, 0xffff_ffff, 0, &ge, &q));
    // umaal: 0xffffffff * 0xffffffff + 0xffffffff + 0xffffffff = 2^64 - 1.
    try testing.expectEqual(0xffff_ffff_ffff_ffff, run(.umaal, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff_ffff_ffff, &ge, &q));
    // pkhtb with asr #32 takes the sign of Rm.
    try testing.expectEqual(0x1234_ffff, run(.pkhtb, 0x1234_5678, 0x8000_0000, 32, &ge, &q));
    // ssat16 to 8 bits.
    q = 0;
    try testing.expectEqual(0xff80_007f, run(.ssat16, 0x8000_7fff, 0, 8, &ge, &q));
    try testing.expectEqual(1, q);
    // sxtab16: halves plus sign-extended bytes 0 and 2.
    try testing.expectEqual(0x0000_0000, run(.sxtab16, 0x0001_0001, 0x00ff_00ff, 0, &ge, &q));
}
