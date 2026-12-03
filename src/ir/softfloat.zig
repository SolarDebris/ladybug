//! IEEE 754 binary16/32/64 arithmetic with ARM's semantics, in software.
//!
//! The IR's floating-point operations run on it (ARM semantics are the
//! IR's FP semantics); shared by every ARM profile: the M-profile FPv4-SP/FPv5
//! VFP now, the A-profile VFP/NEON (and AArch64) later. Written from the
//! ARM ARM pseudocode (DDI 0487, "Floating-point" shared/functions: FPRound,
//! FPProcessNaNs(3), FPAdd, FPMul, FPMulAdd, FPDiv, FPSqrt, FPCompare,
//! FPToFixed, FixedToFP, FPConvert, FPRoundInt), so the results, the NaN
//! chosen, and the cumulative exception flags are what the hardware gives.
//!
//! Every function is pure: it takes operands as raw bit patterns and a
//! `Mode` (the relevant FPSCR/FPCR fields) and returns the result bits plus
//! the exception flags it raised. The caller ORs those into its FPSCR.
//!
//! Method: every finite operand is an integer significand times a power of
//! two. An operation computes its exact result in that form in a u128 --
//! exact for add/sub (aligned, the far operand "jammed" into a sticky bit),
//! mul and fma (the full 106-bit product) -- or, for div and sqrt, enough
//! quotient/root bits plus a sticky bit for the remainder. `round` then does
//! FPRound: flush-to-zero, rounding in any of the four modes, overflow,
//! underflow (tininess detected before rounding, as ARM does), and inexact.

const std = @import("std");

/// FPSCR.RMode encoding.
pub const RMode = enum(u2) {
    /// Round to nearest, ties to even.
    nearest = 0,
    /// Toward +infinity.
    plus = 1,
    /// Toward -infinity.
    minus = 2,
    /// Toward zero.
    zero = 3,
};

/// The FPSCR fields that change arithmetic.
pub const Mode = struct {
    rmode: RMode = .nearest,
    /// Flush-to-zero: denormal inputs and tiny results become zero.
    fz: bool = false,
    /// Default NaN: any NaN result is the default NaN.
    dn: bool = false,
    /// Alternative half precision (no infinities or NaNs). Only the half
    /// conversions look at it.
    ahp: bool = false,
    /// `nearest` rounds ties away from zero (RISC-V's RMM) instead of to
    /// even. Not an FPSCR field: the IR's `FpAttr.round` sets it.
    ties_away: bool = false,
    /// RISC-V's flavour, as QEMU's softfloat runs target/riscv (PLAN.md
    /// M24): tininess is detected after rounding, a NaN converts to the
    /// largest integer, and minNum/maxNum are IEEE 754-2019's
    /// minimumNumber/maximumNumber. Not an FPSCR field: `FpAttr.rv`.
    riscv: bool = false,
    /// Round to odd, overflowing to infinity (QEMU's float_round_to_odd_inf,
    /// which AArch32's BF16 dot products use): an inexact result's last
    /// bit is set. Overrides `rmode`.
    odd: bool = false,

    pub fn fromFpscr(fpscr: u32) Mode {
        return .{
            .rmode = @enumFromInt((fpscr >> 22) & 3),
            .fz = fpscr & (1 << 24) != 0,
            .dn = fpscr & (1 << 25) != 0,
            .ahp = fpscr & (1 << 26) != 0,
        };
    }

    fn with(self: Mode, r: RMode) Mode {
        var m = self;
        m.rmode = r;
        return m;
    }
};

/// Cumulative exception flags, at their FPSCR bit positions.
pub const IOC: u32 = 1 << 0; // invalid operation
pub const DZC: u32 = 1 << 1; // division by zero
pub const OFC: u32 = 1 << 2; // overflow
pub const UFC: u32 = 1 << 3; // underflow
pub const IXC: u32 = 1 << 4; // inexact
pub const IDC: u32 = 1 << 7; // input denormal (flushed)

pub fn Result(comptime T: type) type {
    return struct { value: T, flags: u32 = 0 };
}

/// An IEEE binary format.
pub fn Format(comptime exp_bits: u16, comptime frac_bits: u16, comptime B: type) type {
    return struct {
        pub const Bits = B;
        pub const E = exp_bits;
        pub const M = frac_bits;
        pub const bias: i32 = (1 << (E - 1)) - 1;
        /// Unbiased exponent of the smallest normal.
        pub const emin: i32 = 1 - bias;
        pub const exp_max: B = (1 << E) - 1;
        pub const frac_mask: B = (@as(B, 1) << M) - 1;
        pub const sign_bit: B = @as(B, 1) << (E + M);
        pub const quiet_bit: B = @as(B, 1) << (M - 1);
        pub const default_nan: B = (exp_max << M) | quiet_bit;
        pub const inf: B = exp_max << M;
        pub const max_finite: B = ((exp_max - 1) << M) | frac_mask;

        pub fn expField(x: B) B {
            return (x >> M) & exp_max;
        }
        pub fn isNan(x: B) bool {
            return expField(x) == exp_max and x & frac_mask != 0;
        }
        pub fn isSnan(x: B) bool {
            return isNan(x) and x & quiet_bit == 0;
        }
        pub fn isInf(x: B) bool {
            return expField(x) == exp_max and x & frac_mask == 0;
        }
        pub fn isZero(x: B) bool {
            return x & ~sign_bit == 0;
        }
        pub fn isDenormal(x: B) bool {
            return expField(x) == 0 and x & frac_mask != 0;
        }
        pub fn neg(x: B) bool {
            return x & sign_bit != 0;
        }
        pub fn zero(sign: bool) B {
            return if (sign) sign_bit else 0;
        }
        pub fn infinity(sign: bool) B {
            return inf | zero(sign);
        }
    };
}

pub const F16 = Format(5, 10, u16);
pub const F32 = Format(8, 23, u32);
pub const F64 = Format(11, 52, u64);
/// bfloat16: f32's exponent, 7 fraction bits (FEAT_BF16).
pub const BF16 = Format(8, 7, u16);

// -- the building blocks ------------------------------------------------------

/// A finite value: (-1)^sign * sig * 2^exp. `sig` may be zero.
const Unpacked = struct {
    sign: bool,
    sig: u128,
    exp: i32,
};

/// Flush a denormal input to zero if FZ is set (IDC). ARM does this before
/// anything else looks at the operand.
fn flushIn(comptime F: type, x: F.Bits, m: Mode, flags: *u32) F.Bits {
    if (m.fz and F.isDenormal(x)) {
        flags.* |= IDC;
        return x & F.sign_bit;
    }
    return x;
}

/// The value of a finite operand.
fn unpack(comptime F: type, x: F.Bits) Unpacked {
    const e = F.expField(x);
    const frac: u128 = x & F.frac_mask;
    if (e == 0) return .{ .sign = F.neg(x), .sig = frac, .exp = F.emin - F.M };
    return .{ .sign = F.neg(x), .sig = frac | (@as(u128, 1) << F.M), .exp = @as(i32, @intCast(e)) - F.bias - F.M };
}

fn quiet(comptime F: type, x: F.Bits) F.Bits {
    return x | F.quiet_bit;
}

/// FPProcessNaN: a NaN operand's result -- quieted, or the default NaN.
fn processNan(comptime F: type, x: F.Bits, m: Mode, flags: *u32) F.Bits {
    if (F.isSnan(x)) flags.* |= IOC;
    return if (m.dn) F.default_nan else quiet(F, x);
}

/// FPProcessNaNs: a signalling NaN wins over a quiet one, the first operand
/// over the second. Null if neither is a NaN.
fn processNans(comptime F: type, a: F.Bits, b: F.Bits, m: Mode, flags: *u32) ?F.Bits {
    if (F.isSnan(a)) return processNan(F, a, m, flags);
    if (F.isSnan(b)) return processNan(F, b, m, flags);
    if (F.isNan(a)) return processNan(F, a, m, flags);
    if (F.isNan(b)) return processNan(F, b, m, flags);
    return null;
}

/// FPProcessNaNs3, in operand order.
fn processNans3(comptime F: type, a: F.Bits, b: F.Bits, c: F.Bits, m: Mode, flags: *u32) ?F.Bits {
    if (F.isSnan(a)) return processNan(F, a, m, flags);
    if (F.isSnan(b)) return processNan(F, b, m, flags);
    if (F.isSnan(c)) return processNan(F, c, m, flags);
    if (F.isNan(a)) return processNan(F, a, m, flags);
    if (F.isNan(b)) return processNan(F, b, m, flags);
    if (F.isNan(c)) return processNan(F, c, m, flags);
    return null;
}

fn invalid(comptime F: type, flags: *u32) F.Bits {
    flags.* |= IOC;
    return F.default_nan;
}

fn msb(x: u128) i32 {
    return 127 - @as(i32, @clz(x));
}

/// Shift right, ORing everything shifted out into bit 0 ("jamming"), so a
/// later rounding still knows the value was not exact.
fn shiftRightJam(x: u128, n: u32) u128 {
    if (n == 0) return x;
    if (n >= 128) return @intFromBool(x != 0);
    const lost = x & ((@as(u128, 1) << @intCast(n)) - 1);
    return (x >> @intCast(n)) | @intFromBool(lost != 0);
}

/// FPRound: the value (-1)^sign * sig * 2^exp (sig nonzero, bit 0 possibly
/// a sticky bit standing for "and something smaller") to format F.
fn round(comptime F: type, sign: bool, sig: u128, exp: i32, m: Mode, flags: *u32) F.Bits {
    const v = roundFmt(F.M, F.bias, F.exp_max, sign, sig, exp, m, flags) orelse return overflow(F, sign, m, flags);
    return @as(F.Bits, @intCast(v)) | F.zero(sign);
}

/// The rounding itself, for a format with `M` fraction bits and exponent
/// `bias`, where a biased exponent of `field_limit` or more overflows.
/// Returns the magnitude's encoding, or null on overflow.
fn roundFmt(comptime M: u16, comptime bias: i32, comptime field_limit: i64, sign: bool, sig: u128, exp: i32, m: Mode, flags: *u32) ?u128 {
    std.debug.assert(sig != 0);
    const emin: i32 = 1 - bias;
    const p = msb(sig);
    // The unrounded value is 1.xxx * 2^top.
    const top = exp + p;
    if (m.fz and top < emin) {
        // Flush-to-zero output: a tiny result is zero; underflow, not inexact.
        flags.* |= UFC;
        return 0;
    }
    // How many bits of `sig` to drop: to M+1 significant bits for a normal
    // result, or to the fixed scale 2^(emin-M) for a subnormal one.
    const tiny = top < emin;
    const keep_exp: i32 = if (tiny) emin - M else top - M;
    const shift: i32 = keep_exp - exp;

    var mant: u128 = undefined;
    var inexact = false;
    var round_up = false;
    if (shift <= 0) {
        mant = sig << @intCast(-shift);
    } else {
        const s: u32 = @intCast(shift);
        const kept: u128 = if (s >= 128) 0 else sig >> @intCast(s);
        const rem: u128 = if (s >= 128) sig else sig & ((@as(u128, 1) << @intCast(s)) - 1);
        mant = kept;
        inexact = rem != 0;
        if (inexact) round_up = roundsUp(m, sign, kept, rem, s);
    }
    if (round_up) mant += 1;

    if (inexact) {
        flags.* |= IXC;
        // Tininess is decided before rounding (ARM), or after it (RISC-V:
        // a result that rounds to the smallest normal at the format's
        // precision with an unbounded exponent is not tiny).
        if (tiny and (!m.riscv or tinyAfterRounding(M, sign, sig, exp, top, emin, m))) flags.* |= UFC;
    }

    // Encode: for a normal, the hidden bit adds one to the exponent field, so
    // a rounding carry out of the significand bumps the exponent correctly.
    const biased: i64 = if (tiny) 0 else @as(i64, top) + bias - 1;
    const enc: i128 = (@as(i128, biased) << M) + @as(i128, @intCast(mant));
    if (enc >= (@as(i128, field_limit) << M)) return null;
    return @intCast(enc);
}

/// Does dropping the low `s` bits of a value (`kept` above them, `rem` the
/// bits dropped, nonzero) round its magnitude up, in `m`'s mode?
fn roundsUp(m: Mode, sign: bool, kept: u128, rem: u128, s: u32) bool {
    if (m.odd) return kept & 1 == 0;
    return switch (m.rmode) {
        // Ties to even (or away). With 129+ bits dropped, sig is below half.
        .nearest => s <= 128 and blk: {
            const half: u128 = @as(u128, 1) << @intCast(s - 1);
            break :blk rem > half or (rem == half and (m.ties_away or kept & 1 == 1));
        },
        .plus => !sign,
        .minus => sign,
        .zero => false,
    };
}

/// Tininess after rounding (QEMU's uncanon_normal without
/// tininess_before_rounding): a value below 2^emin is tiny unless,
/// rounded to M+1 significant bits as if the exponent were unbounded, it
/// becomes 2^emin.
fn tinyAfterRounding(comptime M: u16, sign: bool, sig: u128, exp: i32, top: i32, emin: i32, m: Mode) bool {
    if (top < emin - 1) return true;
    const shift: i32 = (top - M) - exp;
    if (shift <= 0) return true;
    const s: u32 = @intCast(shift);
    const kept: u128 = if (s >= 128) 0 else sig >> @intCast(s);
    const rem: u128 = if (s >= 128) sig else sig & ((@as(u128, 1) << @intCast(s)) - 1);
    if (rem == 0 or !roundsUp(m, sign, kept, rem, s)) return true;
    return kept + 1 != @as(u128, 1) << (M + 1);
}

fn overflow(comptime F: type, sign: bool, m: Mode, flags: *u32) F.Bits {
    flags.* |= OFC | IXC;
    const to_inf = m.odd or switch (m.rmode) {
        .nearest => true,
        .plus => !sign,
        .minus => sign,
        .zero => false,
    };
    return if (to_inf) F.infinity(sign) else F.max_finite | F.zero(sign);
}

/// Round an exact signed result, where a zero significand is an exact zero
/// whose sign the caller chose.
fn roundOrZero(comptime F: type, sign: bool, sig: u128, exp: i32, zero_sign: bool, m: Mode, flags: *u32) F.Bits {
    if (sig == 0) return F.zero(zero_sign);
    return round(F, sign, sig, exp, m, flags);
}

// -- arithmetic ---------------------------------------------------------------

/// Add two finite unpacked values exactly-enough for rounding. Returns the
/// sum's sign, significand (jammed) and exponent.
fn addUnpacked(a: Unpacked, b: Unpacked) Unpacked {
    if (a.sig == 0) return b;
    if (b.sig == 0) return a;
    // Normalise both so the top bit is at 124, leaving room for a carry.
    var x = a;
    var y = b;
    const sx: i32 = 124 - msb(x.sig);
    const sy: i32 = 124 - msb(y.sig);
    x.sig <<= @intCast(sx);
    x.exp -= sx;
    y.sig <<= @intCast(sy);
    y.exp -= sy;
    if (x.exp < y.exp) std.mem.swap(Unpacked, &x, &y);
    // Align y to x, jamming what falls off.
    const d: u32 = @intCast(x.exp - y.exp);
    y.sig = shiftRightJam(y.sig, d);
    if (x.sign == y.sign) return .{ .sign = x.sign, .sig = x.sig + y.sig, .exp = x.exp };
    if (x.sig >= y.sig) return .{ .sign = x.sign, .sig = x.sig - y.sig, .exp = x.exp };
    return .{ .sign = y.sign, .sig = y.sig - x.sig, .exp = x.exp };
}

/// FPAdd (and FPSub with b's sign flipped by the caller).
pub fn add(comptime F: type, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    if (processNans(F, a, b, m, &fl)) |n| return .{ .value = n, .flags = fl };
    const ia = F.isInf(a);
    const ib = F.isInf(b);
    if (ia and ib and F.neg(a) != F.neg(b)) return .{ .value = invalid(F, &fl), .flags = fl };
    if (ia) return .{ .value = a, .flags = fl };
    if (ib) return .{ .value = b, .flags = fl };
    const za = F.isZero(a);
    const zb = F.isZero(b);
    if (za and zb) {
        // +0 + -0 is +0, except -0 when rounding toward -infinity.
        const s = if (F.neg(a) == F.neg(b)) F.neg(a) else m.rmode == .minus;
        return .{ .value = F.zero(s), .flags = fl };
    }
    const r = addUnpacked(unpack(F, a), unpack(F, b));
    // An exact zero from x + (-x) is +0, or -0 rounding toward -infinity.
    return .{ .value = roundOrZero(F, r.sign, r.sig, r.exp, m.rmode == .minus, m, &fl), .flags = fl };
}

pub fn sub(comptime F: type, a: F.Bits, b: F.Bits, m: Mode) Result(F.Bits) {
    // FPSub = FPAdd with the second operand negated -- but a NaN keeps its
    // own sign, so only negate a non-NaN.
    return add(F, a, if (F.isNan(b)) b else b ^ F.sign_bit, m);
}

pub fn mul(comptime F: type, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    if (processNans(F, a, b, m, &fl)) |n| return .{ .value = n, .flags = fl };
    const sign = F.neg(a) != F.neg(b);
    const ia = F.isInf(a);
    const ib = F.isInf(b);
    const za = F.isZero(a);
    const zb = F.isZero(b);
    if ((ia and zb) or (za and ib)) return .{ .value = invalid(F, &fl), .flags = fl };
    if (ia or ib) return .{ .value = F.infinity(sign), .flags = fl };
    if (za or zb) return .{ .value = F.zero(sign), .flags = fl };
    const x = unpack(F, a);
    const y = unpack(F, b);
    return .{ .value = round(F, sign, x.sig * y.sig, x.exp + y.exp, m, &fl), .flags = fl };
}

/// FPMulAdd: addend + op1 * op2 with a single rounding (VFMA, VFMS, VFNMA,
/// VFNMS negate operands before calling).
pub fn mulAdd(comptime F: type, addend0: F.Bits, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const c = flushIn(F, addend0, m, &fl);
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    const ia = F.isInf(a);
    const ib = F.isInf(b);
    const za = F.isZero(a);
    const zb = F.isZero(b);
    // A quiet-NaN addend with inf * 0 is still an invalid operation.
    if (F.isNan(c) and !F.isSnan(c) and ((ia and zb) or (za and ib))) return .{ .value = invalid(F, &fl), .flags = fl };
    if (processNans3(F, c, a, b, m, &fl)) |n| return .{ .value = n, .flags = fl };
    const psign = F.neg(a) != F.neg(b);
    const pinf = ia or ib;
    const pzero = za or zb;
    if ((ia and zb) or (za and ib)) return .{ .value = invalid(F, &fl), .flags = fl };
    const ic = F.isInf(c);
    if (pinf and ic and psign != F.neg(c)) return .{ .value = invalid(F, &fl), .flags = fl };
    if (pinf) return .{ .value = F.infinity(psign), .flags = fl };
    if (ic) return .{ .value = c, .flags = fl };
    const zc = F.isZero(c);
    if (pzero and zc) {
        const s = if (psign == F.neg(c)) psign else m.rmode == .minus;
        return .{ .value = F.zero(s), .flags = fl };
    }
    const x = unpack(F, a);
    const y = unpack(F, b);
    const prod = Unpacked{ .sign = psign, .sig = x.sig * y.sig, .exp = x.exp + y.exp };
    const r = addUnpacked(prod, unpack(F, c));
    return .{ .value = roundOrZero(F, r.sign, r.sig, r.exp, m.rmode == .minus, m, &fl), .flags = fl };
}

pub fn div(comptime F: type, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    if (processNans(F, a, b, m, &fl)) |n| return .{ .value = n, .flags = fl };
    const sign = F.neg(a) != F.neg(b);
    const ia = F.isInf(a);
    const ib = F.isInf(b);
    const za = F.isZero(a);
    const zb = F.isZero(b);
    if ((ia and ib) or (za and zb)) return .{ .value = invalid(F, &fl), .flags = fl };
    if (ia) return .{ .value = F.infinity(sign), .flags = fl };
    if (zb) {
        fl |= DZC;
        return .{ .value = F.infinity(sign), .flags = fl };
    }
    if (za or ib) return .{ .value = F.zero(sign), .flags = fl };
    var x = unpack(F, a);
    var y = unpack(F, b);
    // Normalise so the quotient has plenty of bits: dividend top bit at 126,
    // divisor top bit at 63 -> about 63 quotient bits.
    const sx: i32 = 126 - msb(x.sig);
    x.sig <<= @intCast(sx);
    x.exp -= sx;
    const sy: i32 = 63 - msb(y.sig);
    if (sy >= 0) {
        y.sig <<= @intCast(sy);
    } else y.sig >>= @intCast(-sy); // cannot lose bits: at most 53 significant
    y.exp -= sy;
    const q = x.sig / y.sig;
    const r = x.sig % y.sig;
    return .{ .value = round(F, sign, q | @intFromBool(r != 0), x.exp - y.exp, m, &fl), .flags = fl };
}

fn isqrt(x: u128) struct { u128, bool } {
    // Bitwise integer square root; exact tells whether x was a square.
    var op = x;
    var res: u128 = 0;
    var one: u128 = @as(u128, 1) << 126;
    while (one > op) one >>= 2;
    while (one != 0) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else res >>= 1;
        one >>= 2;
    }
    return .{ res, op == 0 };
}

pub fn sqrt(comptime F: type, a0: F.Bits, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    if (F.isNan(a)) return .{ .value = processNan(F, a, m, &fl), .flags = fl };
    if (F.isZero(a)) return .{ .value = a, .flags = fl };
    if (F.neg(a)) return .{ .value = invalid(F, &fl), .flags = fl };
    if (F.isInf(a)) return .{ .value = a, .flags = fl };
    var x = unpack(F, a);
    // Scale to ~120 bits with an even exponent, so the root is exact to ~60.
    var s: i32 = 120 - msb(x.sig);
    if (@mod(x.exp - s, 2) != 0) s -= 1;
    x.sig <<= @intCast(s);
    x.exp -= s;
    const r = isqrt(x.sig);
    return .{ .value = round(F, false, r[0] | @intFromBool(!r[1]), @divExact(x.exp, 2), m, &fl), .flags = fl };
}

// -- compare, min/max -----------------------------------------------------------

/// FPCompare as NZCV: equal 0110, less 1000, greater 0010, unordered 0011.
/// `signal`: VCMPE -- any NaN is an invalid operation, not just a signalling
/// one.
pub fn compare(comptime F: type, a0: F.Bits, b0: F.Bits, signal: bool, m: Mode) Result(u4) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    if (F.isNan(a) or F.isNan(b)) {
        if (signal or F.isSnan(a) or F.isSnan(b)) fl |= IOC;
        return .{ .value = 0b0011, .flags = fl };
    }
    const ord = order(F, a, b);
    return .{ .value = switch (ord) {
        .eq => 0b0110,
        .lt => 0b1000,
        .gt => 0b0010,
    }, .flags = fl };
}

/// The order of two non-NaN values (+0 == -0).
fn order(comptime F: type, a: F.Bits, b: F.Bits) std.math.Order {
    if (F.isZero(a) and F.isZero(b)) return .eq;
    const sa = F.neg(a);
    const sb = F.neg(b);
    if (sa != sb) return if (sa) .lt else .gt;
    // Same sign: magnitudes order like the bit patterns.
    const ma = a & ~F.sign_bit;
    const mb = b & ~F.sign_bit;
    const o = std.math.order(ma, mb);
    return if (sa) o.invert() else o;
}

/// FPMax / FPMin (VMAX/VMIN): NaNs propagate.
pub fn max(comptime F: type, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    return minMax(F, a0, b0, true, m);
}
pub fn min(comptime F: type, a0: F.Bits, b0: F.Bits, m: Mode) Result(F.Bits) {
    return minMax(F, a0, b0, false, m);
}

fn minMax(comptime F: type, a0: F.Bits, b0: F.Bits, want_max: bool, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    if (processNans(F, a, b, m, &fl)) |n| return .{ .value = n, .flags = fl };
    if (F.isZero(a) and F.isZero(b)) {
        // max(+0, -0) is +0, min is -0.
        const s = if (want_max) F.neg(a) and F.neg(b) else F.neg(a) or F.neg(b);
        return .{ .value = F.zero(s), .flags = fl };
    }
    const o = order(F, a, b);
    const pick_a = if (want_max) o != .lt else o != .gt;
    return .{ .value = if (pick_a) a else b, .flags = fl };
}

/// FPMaxNum / FPMinNum (VMAXNM/VMINNM): a quiet NaN loses to a number.
pub fn maxNum(comptime F: type, a: F.Bits, b: F.Bits, m: Mode) Result(F.Bits) {
    return minMaxNum(F, a, b, true, m);
}
pub fn minNum(comptime F: type, a: F.Bits, b: F.Bits, m: Mode) Result(F.Bits) {
    return minMaxNum(F, a, b, false, m);
}

fn minMaxNum(comptime F: type, a0: F.Bits, b0: F.Bits, want_max: bool, m: Mode) Result(F.Bits) {
    if (m.riscv) return minMaxNumber(F, a0, b0, want_max, m);
    var a = a0;
    var b = b0;
    const qa = F.isNan(a) and !F.isSnan(a);
    const qb = F.isNan(b) and !F.isSnan(b);
    // A single quiet NaN is replaced by the infinity that loses.
    const loser = F.infinity(want_max);
    if (qa and !qb and !F.isSnan(b)) a = loser else if (qb and !qa and !F.isSnan(a)) b = loser;
    return minMax(F, a, b, want_max, m);
}

/// IEEE 754-2019 minimumNumber/maximumNumber (RISC-V's FMIN/FMAX from
/// priv 1.11, QEMU's minmax with float_minmax_isnumber): a NaN loses to a
/// number, a signalling one raising invalid; two NaNs give the default NaN
/// (invalid if either signals); -0 is below +0.
fn minMaxNumber(comptime F: type, a0: F.Bits, b0: F.Bits, want_max: bool, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const a = flushIn(F, a0, m, &fl);
    const b = flushIn(F, b0, m, &fl);
    const na = F.isNan(a);
    const nb = F.isNan(b);
    if (na or nb) {
        if (F.isSnan(a) or F.isSnan(b)) fl |= IOC;
        if (na and nb) return .{ .value = F.default_nan, .flags = fl };
        return .{ .value = if (na) b else a, .flags = fl };
    }
    return minMax(F, a, b, want_max, m);
}

// -- conversions ----------------------------------------------------------------

/// FPConvert between formats (f16/f32/f64). Half precision ignores FZ, as
/// ARM does; `m.ahp` selects the alternative half format.
pub fn convert(comptime To: type, comptime From: type, x0: From.Bits, m0: Mode) Result(To.Bits) {
    var fl: u32 = 0;
    const half_in = From == F16;
    const half_out = To == F16;
    // FPConvert unpacks and rounds with FZ16 forced off: FZ still flushes a
    // single or double input (and output), never a half-precision one.
    var m_in = m0;
    if (half_in) m_in.fz = false;
    var m = m0;
    if (half_out) m.fz = false;
    const x = flushIn(From, x0, m_in, &fl);
    const sign = From.neg(x);

    if (half_out and m.ahp) return .{ .value = toAhp(From, x, m, &fl), .flags = fl };
    if (half_in and m.ahp) return .{ .value = fromAhp(To, x), .flags = fl };

    if (From.isNan(x)) {
        if (From.isSnan(x)) fl |= IOC;
        if (m.dn) return .{ .value = To.default_nan, .flags = fl };
        // Keep the sign and the top payload bits, quiet.
        const payload: u128 = @as(u128, x & (From.frac_mask >> 1));
        const moved: To.Bits = if (To.M >= From.M)
            @intCast(payload << (To.M - From.M))
        else
            @intCast(payload >> (From.M - To.M));
        return .{ .value = To.zero(sign) | To.inf | To.quiet_bit | moved, .flags = fl };
    }
    if (From.isInf(x)) return .{ .value = To.infinity(sign), .flags = fl };
    if (From.isZero(x)) return .{ .value = To.zero(sign), .flags = fl };
    const u = unpack(From, x);
    return .{ .value = round(To, sign, u.sig, u.exp, m, &fl), .flags = fl };
}

/// To the alternative half format: no infinities or NaNs; exponent 31 is an
/// ordinary exponent. NaN -> zero, infinity or out of range -> the largest
/// magnitude; all three are invalid operations.
fn toAhp(comptime From: type, x: From.Bits, m: Mode, fl: *u32) u16 {
    const s: u16 = if (From.neg(x)) 0x8000 else 0;
    if (From.isNan(x)) {
        fl.* |= IOC;
        return s;
    }
    if (From.isInf(x)) {
        fl.* |= IOC;
        return s | 0x7fff;
    }
    if (From.isZero(x)) return s;
    const u = unpack(From, x);
    var f: u32 = 0;
    const v = roundFmt(10, 15, 32, u.sign, u.sig, u.exp, m, &f) orelse {
        fl.* |= IOC;
        return s | 0x7fff;
    };
    fl.* |= f;
    return s | @as(u16, @intCast(v));
}

fn fromAhp(comptime To: type, x: u16) To.Bits {
    const sign = x & 0x8000 != 0;
    if (x & 0x7fff == 0) return To.zero(sign);
    const e = (x >> 10) & 0x1f;
    const frac: u128 = x & 0x3ff;
    const u: Unpacked = if (e == 0)
        .{ .sign = sign, .sig = frac, .exp = -14 - 10 }
    else
        .{ .sign = sign, .sig = frac | 0x400, .exp = @as(i32, e) - 15 - 10 };
    var f: u32 = 0;
    return round(To, sign, u.sig, u.exp, .{}, &f); // exact
}

/// FEAT_JSCVT's conversion of a double to a 32-bit integer (QEMU's
/// float64_to_int32_modulo, round to zero): the integer part modulo 2^32;
/// a fraction is inexact, a NaN, an infinity or a value outside int32 only
/// invalid (then the low 32 bits of the integer part, 0 for a NaN or
/// infinity); a flushed denormal input is IDC and 0.
pub fn jsConvert(x0: u64, m: Mode) Result(u32) {
    var fl: u32 = 0;
    const x = flushIn(F64, x0, m, &fl);
    if (F64.isNan(x) or F64.isInf(x)) return .{ .value = 0, .flags = fl | IOC };
    if (F64.isZero(x)) return .{ .value = 0, .flags = fl };
    const u = unpack(F64, x);
    var ip: u128 = undefined;
    if (u.exp >= 0) {
        ip = if (u.exp >= 64) 0 else (u.sig << @intCast(u.exp)) & 0xffff_ffff_ffff_ffff;
    } else {
        const s: u32 = @intCast(-u.exp);
        ip = if (s >= 128) 0 else u.sig >> @intCast(s);
        if (s >= 128 or u.sig & ((@as(u128, 1) << @intCast(s)) - 1) != 0) fl |= IXC;
    }
    // In range: below 2^31, or exactly -2^31 (the integer part, as rounded).
    const big = u.exp + 52 >= 63 or (ip > 0x7fff_ffff and !(u.sign and ip == 0x8000_0000));
    if (big) fl = (fl & ~IXC) | IOC;
    const lo: u32 = @truncate(ip);
    return .{ .value = if (u.sign) 0 -% lo else lo, .flags = fl };
}

/// FPToFixed: `x` * 2^fbits to a `bits`-bit integer, signed or not, rounded
/// with `rmode`. NaN gives 0; out of range saturates; both are invalid (and
/// not inexact).
pub fn toInt(comptime F: type, x0: F.Bits, bits: u8, signed: bool, fbits: u8, rmode: RMode, m: Mode) Result(u64) {
    return toIntRounded(F, x0, bits, signed, fbits, rmode, false, m);
}

/// `toInt`, with ties rounded away from zero when `ties_away` (VCVTA).
pub fn toIntRounded(comptime F: type, x0: F.Bits, bits: u8, signed: bool, fbits: u8, rmode: RMode, ties_away: bool, m: Mode) Result(u64) {
    var fl: u32 = 0;
    const x = flushIn(F, x0, m, &fl);
    const maxv: i128 = if (signed) (@as(i128, 1) << @intCast(bits - 1)) - 1 else (@as(i128, 1) << @intCast(bits)) - 1;
    const minv: i128 = if (signed) -(@as(i128, 1) << @intCast(bits - 1)) else 0;
    // A NaN is 0 on ARM, the largest value on RISC-V (QEMU's
    // parts_float_to_sint/uint).
    if (F.isNan(x)) return .{ .value = if (m.riscv) sat(maxv, bits) else 0, .flags = fl | IOC };
    const sign = F.neg(x);
    if (F.isInf(x)) return .{ .value = sat(if (sign) minv else maxv, bits), .flags = fl | IOC };
    if (F.isZero(x)) return .{ .value = 0, .flags = fl };
    const u = unpack(F, x);
    const exp = u.exp + fbits;
    // Integer part and the remainder, rounded per rmode.
    var ip: u128 = undefined;
    var inexact = false;
    var up = false;
    if (exp >= 0) {
        if (exp > 70) return .{ .value = sat(if (sign) minv else maxv, bits), .flags = fl | IOC };
        ip = u.sig << @intCast(exp);
    } else {
        const s: u32 = @intCast(-exp);
        ip = if (s >= 128) 0 else u.sig >> @intCast(s);
        const rem = if (s >= 128) u.sig else u.sig & ((@as(u128, 1) << @intCast(s)) - 1);
        const half: u128 = if (s > 128) 0 else @as(u128, 1) << @intCast(s - 1);
        inexact = rem != 0;
        if (inexact) up = switch (rmode) {
            .nearest => s <= 128 and (rem > half or (rem == half and (ties_away or ip & 1 == 1))),
            .plus => !sign,
            .minus => sign,
            .zero => false,
        };
    }
    if (up) ip += 1;
    const v: i128 = if (sign) -@as(i128, @intCast(ip)) else @intCast(ip);
    if (v > maxv) return .{ .value = sat(maxv, bits), .flags = fl | IOC };
    if (v < minv) return .{ .value = sat(minv, bits), .flags = fl | IOC };
    if (inexact) fl |= IXC;
    return .{ .value = sat(v, bits), .flags = fl };
}

fn sat(v: i128, bits: u8) u64 {
    const mask: u128 = if (bits >= 64) std.math.maxInt(u64) else (@as(u128, 1) << @intCast(bits)) - 1;
    return @intCast(@as(u128, @bitCast(v)) & mask);
}

/// FixedToFP: a `bits`-bit integer (signed or not) / 2^fbits, rounded.
pub fn fromInt(comptime F: type, x: u64, bits: u8, signed: bool, fbits: u8, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const mask: u64 = if (bits >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
    const raw = x & mask;
    var neg = false;
    var mag: u128 = raw;
    if (signed and bits > 0 and (raw >> @intCast(bits - 1)) & 1 == 1) {
        neg = true;
        mag = (@as(u128, 1) << @intCast(bits)) - raw;
    }
    if (mag == 0) return .{ .value = F.zero(false), .flags = fl };
    // FZ does not apply to an integer input; the result can still flush.
    return .{ .value = round(F, neg, mag, -@as(i32, fbits), m, &fl), .flags = fl };
}

/// FPRoundInt (VRINT*): round to an integral value in `rmode`; `exact`
/// (VRINTX) raises inexact when the value changed.
pub fn roundInt(comptime F: type, x0: F.Bits, rmode: RMode, ties_away: bool, exact: bool, m: Mode) Result(F.Bits) {
    var fl: u32 = 0;
    const x = flushIn(F, x0, m, &fl);
    if (F.isNan(x)) return .{ .value = processNan(F, x, m, &fl), .flags = fl };
    if (F.isInf(x) or F.isZero(x)) return .{ .value = x, .flags = fl };
    const u = unpack(F, x);
    if (u.exp >= 0) return .{ .value = x, .flags = fl }; // already integral
    const s: u32 = @intCast(-u.exp);
    var ip: u128 = if (s >= 128) 0 else u.sig >> @intCast(s);
    const rem = if (s >= 128) u.sig else u.sig & ((@as(u128, 1) << @intCast(s)) - 1);
    const half: u128 = if (s > 128) 0 else @as(u128, 1) << @intCast(s - 1);
    const up = rem != 0 and switch (rmode) {
        .nearest => s <= 128 and (rem > half or (rem == half and (ties_away or ip & 1 == 1))),
        .plus => !u.sign,
        .minus => u.sign,
        .zero => false,
    };
    if (up) ip += 1;
    if (exact and rem != 0) fl |= IXC;
    if (ip == 0) return .{ .value = F.zero(u.sign), .flags = fl };
    var f2: u32 = 0;
    return .{ .value = round(F, u.sign, ip, 0, m, &f2), .flags = fl }; // exact
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn f32b(x: f32) u32 {
    return @bitCast(x);
}
fn f64b(x: f64) u64 {
    return @bitCast(x);
}

test "round-to-nearest results match the host FPU bit for bit (random f32/f64)" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    const m = Mode{};
    var i: usize = 0;
    while (i < 300_000) : (i += 1) {
        // Random bit patterns, biased toward interesting exponents.
        var a = r.int(u32);
        var b = r.int(u32);
        if (i % 3 == 0) b = (a & 0xff80_0000) ^ (r.int(u32) & 0x01ff_ffff);
        if (F32.isNan(a) or F32.isNan(b)) continue;
        const fa: f32 = @bitCast(a);
        const fb: f32 = @bitCast(b);
        try testing.expectEqual(f32b(fa + fb), add(F32, a, b, m).value);
        try testing.expectEqual(f32b(fa - fb), sub(F32, a, b, m).value);
        try testing.expectEqual(f32b(fa * fb), mul(F32, a, b, m).value);
        if (!(F32.isZero(a) and F32.isZero(b)) and !(F32.isInf(a) and F32.isInf(b)))
            try testing.expectEqual(f32b(fa / fb), div(F32, a, b, m).value);
        if (!F32.neg(a)) try testing.expectEqual(f32b(@sqrt(fa)), sqrt(F32, a, m).value);
        const c = r.int(u32);
        if (!F32.isNan(c) and !((F32.isInf(a) and F32.isZero(b)) or (F32.isZero(a) and F32.isInf(b)))) {
            const fc: f32 = @bitCast(c);
            const want = @mulAdd(f32, fa, fb, fc);
            if (!std.math.isNan(want)) try testing.expectEqual(f32b(want), mulAdd(F32, c, a, b, m).value);
        }
        // f32 -> f64 -> f32 and conversions to int.
        const wide = convert(F64, F32, a, m).value;
        try testing.expectEqual(f64b(@as(f64, fa)), wide);

        a = r.int(u32);
        _ = &a;
        const da: u64 = r.int(u64);
        const db: u64 = if (i % 3 == 0) (da & 0xfff0_0000_0000_0000) ^ (r.int(u64) & 0x003f_ffff_ffff_ffff) else r.int(u64);
        if (F64.isNan(da) or F64.isNan(db)) continue;
        const xa: f64 = @bitCast(da);
        const xb: f64 = @bitCast(db);
        try testing.expectEqual(f64b(xa + xb), add(F64, da, db, m).value);
        try testing.expectEqual(f64b(xa * xb), mul(F64, da, db, m).value);
        if (!(F64.isZero(da) and F64.isZero(db)) and !(F64.isInf(da) and F64.isInf(db)))
            try testing.expectEqual(f64b(xa / xb), div(F64, da, db, m).value);
        if (!F64.neg(da)) try testing.expectEqual(f64b(@sqrt(xa)), sqrt(F64, da, m).value);
        const narrow: f32 = @floatCast(xa);
        try testing.expectEqual(f32b(narrow), convert(F32, F64, da, m).value);
    }
}

test "integer conversions: truncation, saturation, NaN, and the flags" {
    const m = Mode{};
    const t = toInt(F32, f32b(-2.7), 32, true, 0, .zero, m);
    try testing.expectEqual(@as(u64, @bitCast(@as(i64, -2))) & 0xffff_ffff, t.value);
    try testing.expectEqual(IXC, t.flags);
    try testing.expectEqual(2, toInt(F32, f32b(2.5), 32, true, 0, .nearest, m).value);
    try testing.expectEqual(4, toInt(F32, f32b(3.5), 32, true, 0, .nearest, m).value);
    // Out of range and NaN: saturate / zero, invalid, not inexact.
    const big = toInt(F32, f32b(3e9), 32, true, 0, .zero, m);
    try testing.expectEqual(0x7fff_ffff, big.value);
    try testing.expectEqual(IOC, big.flags);
    try testing.expectEqual(0, toInt(F32, f32b(-1.0), 32, false, 0, .zero, m).value);
    try testing.expectEqual(IOC, toInt(F32, f32b(-1.0), 32, false, 0, .zero, m).flags);
    try testing.expectEqual(0, toInt(F32, 0x7fc0_0000, 32, true, 0, .zero, m).value);
    // -0.5 to unsigned rounds to 0: inexact only.
    try testing.expectEqual(IXC, toInt(F32, f32b(-0.5), 32, false, 0, .zero, m).flags);
    // int -> float, rounding a big u32.
    try testing.expectEqual(f32b(4294967296.0), fromInt(F32, 0xffff_ffff, 32, false, 0, m).value);
    try testing.expectEqual(f32b(-1.0), fromInt(F32, 0xffff_ffff, 32, true, 0, m).value);
    // Fixed point: 1.5 with 8 fraction bits is 384.
    try testing.expectEqual(384, toInt(F32, f32b(1.5), 32, true, 8, .zero, m).value);
    try testing.expectEqual(f32b(1.5), fromInt(F32, 384, 32, true, 8, m).value);
    // Exhaustive-ish: every u16 through s32 conversion round trips.
    var i: u32 = 0;
    while (i < 1 << 16) : (i += 7) {
        const f = fromInt(F32, i, 32, true, 0, m).value;
        try testing.expectEqual(i, toInt(F32, f, 32, true, 0, .zero, m).value);
    }
}

test "ARM NaN rules: signalling beats quiet, first operand beats second, DN" {
    const m = Mode{};
    const qa: u32 = 0x7fc0_0001;
    const qb: u32 = 0x7fc0_0002;
    const sa: u32 = 0x7f80_0003;
    const sb: u32 = 0x7f80_0004;
    try testing.expectEqual(qa, add(F32, qa, qb, m).value);
    try testing.expectEqual(qb, add(F32, 0, qb, m).value);
    // An sNaN in the second operand beats a qNaN in the first, and is quieted.
    const r = add(F32, qa, sb, m);
    try testing.expectEqual(sb | F32.quiet_bit, r.value);
    try testing.expectEqual(IOC, r.flags);
    try testing.expectEqual(sa | F32.quiet_bit, mul(F32, sa, sb, m).value);
    // Default NaN mode: any NaN result is the default NaN; sNaN still IOC.
    const dn = add(F32, sa, 1, .{ .dn = true });
    try testing.expectEqual(F32.default_nan, dn.value);
    try testing.expectEqual(IOC, dn.flags);
    // A NaN keeps its sign through sub.
    try testing.expectEqual(@as(u32, 0xffc0_0005), sub(F32, 0, 0xffc0_0005, m).value);
    // FMA: the addend's NaN comes first; qNaN addend with inf*0 is invalid.
    try testing.expectEqual(qa, mulAdd(F32, qa, qb, 1, m).value);
    const inv = mulAdd(F32, qa, F32.inf, 0, m);
    try testing.expectEqual(F32.default_nan, inv.value);
    try testing.expectEqual(IOC, inv.flags);
    // Invalid operations give the default NaN.
    try testing.expectEqual(F32.default_nan, add(F32, F32.inf, F32.inf | F32.sign_bit, m).value);
    try testing.expectEqual(F32.default_nan, sqrt(F32, f32b(-1.0), m).value);
    try testing.expectEqual(f32b(-0.0), sqrt(F32, f32b(-0.0), m).value);
}

test "rounding modes, overflow, underflow and flush-to-zero" {
    // 1 + 2^-24 is a tie between 1 and 1+2^-23.
    const one = f32b(1.0);
    const tiny = f32b(0x1p-24);
    try testing.expectEqual(one, add(F32, one, tiny, .{}).value);
    try testing.expectEqual(one + 1, add(F32, one, tiny, .{ .rmode = .plus }).value);
    try testing.expectEqual(one, add(F32, one, tiny, .{ .rmode = .minus }).value);
    try testing.expectEqual(one, add(F32, one, tiny, .{ .rmode = .zero }).value);
    try testing.expectEqual(IXC, add(F32, one, tiny, .{}).flags);
    // Overflow: to infinity when rounding to nearest, to max finite toward zero.
    const big = f32b(3e38);
    const o = mul(F32, big, big, .{});
    try testing.expectEqual(F32.inf, o.value);
    try testing.expectEqual(OFC | IXC, o.flags);
    try testing.expectEqual(F32.max_finite, mul(F32, big, big, .{ .rmode = .zero }).value);
    try testing.expectEqual(F32.max_finite | F32.sign_bit, mul(F32, big, big | F32.sign_bit, .{ .rmode = .plus }).value);
    // Underflow: a tiny inexact result sets UFC and IXC.
    const u = mul(F32, f32b(0x1.000002p-100), f32b(0x1p-40), .{});
    try testing.expect(u.flags & UFC != 0 and u.flags & IXC != 0);
    // A tiny exact result is not an underflow.
    try testing.expectEqual(@as(u32, 0), mul(F32, f32b(0x1p-100), f32b(0x1p-40), .{}).flags);
    // Flush to zero: denormal inputs are zero (IDC), tiny results are zero
    // (UFC, not IXC).
    const fz = Mode{ .fz = true };
    const d = add(F32, 1, 0, fz); // smallest denormal + 0
    try testing.expectEqual(@as(u32, 0), d.value);
    try testing.expectEqual(IDC, d.flags);
    const t = mul(F32, f32b(0x1p-100), f32b(0x1p-40), fz);
    try testing.expectEqual(@as(u32, 0), t.value);
    try testing.expectEqual(UFC, t.flags);
    // x - x is -0 only rounding toward minus infinity.
    try testing.expectEqual(@as(u32, 0), sub(F32, one, one, .{}).value);
    try testing.expectEqual(F32.sign_bit, sub(F32, one, one, .{ .rmode = .minus }).value);
    // Division by zero.
    const dz = div(F32, one, 0, .{});
    try testing.expectEqual(F32.inf, dz.value);
    try testing.expectEqual(DZC, dz.flags);
}

test "compare gives ARM's NZCV, and VCMPE signals on any NaN" {
    const m = Mode{};
    try testing.expectEqual(0b0110, compare(F32, f32b(1), f32b(1), false, m).value);
    try testing.expectEqual(0b1000, compare(F32, f32b(-1), f32b(1), false, m).value);
    try testing.expectEqual(0b0010, compare(F32, f32b(2), f32b(1), false, m).value);
    try testing.expectEqual(0b0110, compare(F32, 0, F32.sign_bit, false, m).value);
    const q = compare(F32, 0x7fc0_0000, 0, false, m);
    try testing.expectEqual(0b0011, q.value);
    try testing.expectEqual(0, q.flags);
    try testing.expectEqual(IOC, compare(F32, 0x7fc0_0000, 0, true, m).flags);
    try testing.expectEqual(IOC, compare(F32, 0x7f80_0001, 0, false, m).flags);
}

test "half precision and round-to-integral" {
    const m = Mode{};
    try testing.expectEqual(@as(u16, 0x3c00), convert(F16, F32, f32b(1.0), m).value);
    try testing.expectEqual(@as(u16, 0x7c00), convert(F16, F32, f32b(1e6), m).value); // overflow
    try testing.expectEqual(f32b(65504.0), convert(F32, F16, 0x7bff, m).value);
    try testing.expectEqual(f32b(0x1p-24), convert(F32, F16, 0x0001, m).value); // denormal, FZ ignored
    try testing.expectEqual(f32b(0x1p-24), convert(F32, F16, 0x0001, .{ .fz = true }).value);
    // ...but FZ still flushes a single or double input on the way to half
    // (IDC, not an underflow). Regression: it used to be ignored.
    const flushed = convert(F16, F32, 0x0000_0001, .{ .fz = true });
    try testing.expectEqual(@as(u16, 0), flushed.value);
    try testing.expectEqual(IDC, flushed.flags);
    const flushed_neg = convert(F16, F64, 0x8000_0000_0000_0001, .{ .fz = true });
    try testing.expectEqual(@as(u16, 0x8000), flushed_neg.value);
    try testing.expectEqual(IDC, flushed_neg.flags);
    // AHP: exponent 31 is a number.
    try testing.expectEqual(f32b(131008.0), convert(F32, F16, 0x7fff, .{ .ahp = true }).value);
    try testing.expectEqual(f32b(3.0), roundInt(F32, f32b(2.5), .nearest, true, false, m).value);
    try testing.expectEqual(f32b(2.0), roundInt(F32, f32b(2.5), .nearest, false, false, m).value);
    try testing.expectEqual(f32b(-3.0), roundInt(F32, f32b(-2.1), .minus, false, false, m).value);
    try testing.expectEqual(IXC, roundInt(F32, f32b(-2.1), .minus, false, true, m).flags);
    try testing.expectEqual(f32b(-0.0), roundInt(F32, f32b(-0.4), .nearest, false, false, m).value);
    // maxnm: a quiet NaN loses.
    try testing.expectEqual(f32b(1.0), maxNum(F32, 0x7fc0_0000, f32b(1.0), m).value);
    try testing.expectEqual(0x7fc0_0000, max(F32, 0x7fc0_0000, f32b(1.0), m).value);
    try testing.expectEqual(@as(u32, 0), max(F32, 0, F32.sign_bit, m).value);
    try testing.expectEqual(F32.sign_bit, min(F32, 0, F32.sign_bit, m).value);
}

test "JSCVT's conversion: modulo 2^32, inexact, out of range only invalid" {
    // 2.5 -> 2, inexact; -2^31 exactly; 2^31 + 3 -> wraps, invalid only.
    try testing.expectEqual(Result(u32){ .value = 2, .flags = IXC }, jsConvert(0x4004_0000_0000_0000, .{}));
    try testing.expectEqual(Result(u32){ .value = 0x8000_0000, .flags = 0 }, jsConvert(0xc1e0_0000_0000_0000, .{}));
    try testing.expectEqual(Result(u32){ .value = 0x8000_0003, .flags = IOC }, jsConvert(0x41e0_0000_0060_0000, .{}));
    // -2^31 - 0.5 truncates into range: inexact, not invalid.
    try testing.expectEqual(Result(u32){ .value = 0x8000_0000, .flags = IXC }, jsConvert(0xc1e0_0000_0010_0000, .{}));
    // A NaN or infinity is 0 and invalid; a huge value's low bits are 0.
    try testing.expectEqual(Result(u32){ .value = 0, .flags = IOC }, jsConvert(0x7ff8_0000_0000_0000, .{}));
    try testing.expectEqual(Result(u32){ .value = 0, .flags = IOC }, jsConvert(0x4400_0000_0000_0000, .{}));
    // A denormal under FZ is IDC and 0.
    try testing.expectEqual(Result(u32){ .value = 0, .flags = IDC }, jsConvert(1, .{ .fz = true }));
}

test "round to odd: an inexact result's last bit set, overflow to infinity" {
    const odd = Mode{ .rmode = .zero, .odd = true };
    // 1 + 2^-24 is not a single: rounded to odd it is 1 + 2^-23.
    try testing.expectEqual(@as(u32, 0x3f80_0001), add(F32, 0x3f80_0000, 0x3380_0000, odd).value);
    // 1 + 2^-23 + 2^-24 -> odd already: kept.
    try testing.expectEqual(@as(u32, 0x3f80_0001), add(F32, 0x3f80_0001, 0x3380_0000, odd).value);
    // Exact sums are untouched.
    try testing.expectEqual(@as(u32, 0x4000_0000), add(F32, 0x3f80_0000, 0x3f80_0000, odd).value);
    try testing.expectEqual(F32.inf, mul(F32, F32.max_finite, 0x4000_0000, odd).value);
    // bfloat16 from a single, to nearest even.
    try testing.expectEqual(@as(u16, 0x3f80), convert(BF16, F32, 0x3f80_7fff, .{}).value);
    try testing.expectEqual(@as(u16, 0x3f81), convert(BF16, F32, 0x3f80_c000, .{}).value);
}
