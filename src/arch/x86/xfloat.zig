//! x86 floating point (PLAN.md M14, X86-4): binary32, binary64 and the
//! x87's 80-bit extended format, with the semantics QEMU 11's softfloat
//! gives them under target/i386 -- what the oracle runs, which differs
//! from the hardware in places (noted below) and from ARM's rules, which
//! the IR's FP ops (ir/softfloat.zig) follow. Written from QEMU's
//! fpu/softfloat-parts.c.inc and target/i386's float_status set-up:
//!
//! - NaNs propagate by the x87 rule for SSE too (QEMU's
//!   float_2nan_prop_x87; the SDM has SSE return the first operand): a
//!   QNaN beats an SNaN, between two of a kind the larger significand
//!   wins, then the positive one. An SNaN is quieted and raises IE.
//! - The default NaN is negative (0xffc00000).
//! - Tininess is detected after rounding; FTZ flushes a result that is
//!   tiny after rounding to zero and raises UE and PE; DAZ reads a
//!   denormal operand as zero (keeping its sign) without a flag.
//! - DE: an operation that uses a denormal operand (not a NaN's partner,
//!   not one DAZ flushed) raises it; conversions to integers do not.
//! - The 80-bit format: an exponent of 0x7fff without the integer bit, or
//!   any other non-zero exponent without it (unnormals, pseudo-NaNs and
//!   pseudo-infinities) is an invalid operand: IE and the default NaN. A
//!   pseudo-denormal (exponent 0, integer bit set) is read as a denormal.
//!   x87 precision control rounds the significand to 24 or 53 bits with
//!   the 80-bit exponent range.
//!
//! The exception flags are in MXCSR's (and the x87 status word's) layout:
//! IE DE ZE OE UE PE in bits 0-5.

const std = @import("std");

pub const IE: u32 = 1 << 0;
pub const DE: u32 = 1 << 1;
pub const ZE: u32 = 1 << 2;
pub const OE: u32 = 1 << 3;
pub const UE: u32 = 1 << 4;
pub const PE: u32 = 1 << 5;

/// The rounding control, as MXCSR.RC and FCW.RC encode it.
pub const RC = enum(u2) { nearest = 0, down = 1, up = 2, zero = 3 };

/// What an operation reads of the control word, and the flags it raises.
pub const Env = struct {
    rc: RC = .nearest,
    daz: bool = false,
    ftz: bool = false,
    /// The significand width of an 80-bit result: 24, 53 or 64 (FCW.PC).
    prec: u8 = 64,
    flags: u32 = 0,

    pub fn fromMxcsr(m: u32) Env {
        return .{ .rc = @enumFromInt((m >> 13) & 3), .daz = m & 0x40 != 0, .ftz = m & 0x8000 != 0 };
    }

    /// The x87 control word: RC and PC (PC 1, reserved, is 64 bits).
    pub fn fromFcw(c: u16) Env {
        return .{ .rc = @enumFromInt((c >> 10) & 3), .prec = switch ((c >> 8) & 3) {
            0 => 24,
            2 => 53,
            else => 64,
        } };
    }
};

pub fn Format(comptime E: u16, comptime M: u16, comptime explicit: bool, comptime B: type) type {
    return struct {
        pub const Bits = B;
        pub const exp_bits = E;
        /// Fraction bits in the encoding (the 80-bit format's 64 include
        /// its integer bit).
        pub const frac_bits = M;
        pub const explicit_int = explicit;
        /// The significand's precision.
        pub const P: u16 = if (explicit) M else M + 1;
        pub const bias: i32 = (1 << (E - 1)) - 1;
        pub const emin: i32 = 1 - bias;
        pub const exp_max: u32 = (1 << E) - 1;
        pub const sign_bit: B = @as(B, 1) << (E + M);
        pub const frac_mask: B = (@as(B, 1) << M) - 1;
        pub const exp_field: B = @as(B, exp_max) << M;
        pub const quiet: B = @as(B, 1) << (M - 1 - @intFromBool(explicit));
        pub const int_bit: B = if (explicit) @as(B, 1) << (M - 1) else 0;
        /// Negative, quiet, no payload.
        pub const default_nan: B = sign_bit | exp_field | int_bit | quiet;

        pub fn isNan(x: B) bool {
            return x & exp_field == exp_field and (x & frac_mask) & ~int_bit != 0;
        }
        pub fn isSnan(x: B) bool {
            return isNan(x) and x & quiet == 0;
        }
        pub fn neg(x: B) bool {
            return x & sign_bit != 0;
        }
    };
}

pub const F32 = Format(8, 23, false, u32);
pub const F64 = Format(11, 52, false, u64);
pub const F80 = Format(15, 64, true, u80);

const Cls = enum { zero, normal, inf, qnan, snan };

/// An operand taken apart. `normal` is any finite non-zero value,
/// sig * 2^exp; `denormal` says it was encoded as one.
const Parts = struct {
    cls: Cls,
    sign: bool,
    sig: u128 = 0,
    exp: i32 = 0,
    denormal: bool = false,
    /// A NaN's fraction below the integer bit, left-aligned: the quiet
    /// bit is bit 63.
    payload: u64 = 0,

    fn isNan(p: Parts) bool {
        return p.cls == .qnan or p.cls == .snan;
    }
};

/// Take `x` apart; null for an invalid 80-bit encoding.
fn unpack(comptime F: type, x: F.Bits, env: *const Env) ?Parts {
    const sign = F.neg(x);
    const e: u32 = @intCast((x >> F.frac_bits) & F.exp_max);
    const frac: u64 = @intCast(x & F.frac_mask);
    if (F.explicit_int) {
        const int = frac >> 63 != 0;
        if (e == F.exp_max) {
            if (!int) return null;
            const f = frac << 1;
            if (f == 0) return .{ .cls = .inf, .sign = sign };
            return .{ .cls = if (f >> 63 == 0) .snan else .qnan, .sign = sign, .payload = f };
        }
        if (e == 0) {
            if (frac == 0) return .{ .cls = .zero, .sign = sign };
            if (env.daz) return .{ .cls = .zero, .sign = sign };
            return .{ .cls = .normal, .sign = sign, .sig = frac, .exp = F.emin - 63, .denormal = true };
        }
        if (!int) return null;
        return .{ .cls = .normal, .sign = sign, .sig = frac, .exp = @as(i32, @intCast(e)) - F.bias - 63 };
    }
    if (e == F.exp_max) {
        if (frac == 0) return .{ .cls = .inf, .sign = sign };
        const f = frac << @intCast(64 - F.frac_bits);
        return .{ .cls = if (f >> 63 == 0) .snan else .qnan, .sign = sign, .payload = f };
    }
    if (e == 0) {
        if (frac == 0 or env.daz) return .{ .cls = .zero, .sign = sign };
        return .{ .cls = .normal, .sign = sign, .sig = frac, .exp = F.emin - F.frac_bits, .denormal = true };
    }
    return .{ .cls = .normal, .sign = sign, .sig = frac | (@as(u128, 1) << F.frac_bits), .exp = @as(i32, @intCast(e)) - F.bias - F.frac_bits };
}

fn zero(comptime F: type, sign: bool) F.Bits {
    return if (sign) F.sign_bit else 0;
}

fn inf(comptime F: type, sign: bool) F.Bits {
    return zero(F, sign) | F.exp_field | F.int_bit;
}

fn nanBits(comptime F: type, p: Parts) F.Bits {
    const pl: u64 = p.payload | (1 << 63);
    const frac: F.Bits = if (F.explicit_int) F.int_bit | (pl >> 1) else @intCast(pl >> @intCast(64 - F.frac_bits));
    return zero(F, p.sign) | F.exp_field | frac;
}

fn msb(x: u128) i32 {
    return 127 - @as(i32, @clz(x));
}

/// `sig` shifted right by `s`, rounded by `rc`: the kept value and
/// whether anything was dropped.
fn rshiftRound(sig: u128, s: i32, sign: bool, rc: RC) struct { u128, bool } {
    if (s <= 0) return .{ sig << @intCast(-s), false };
    var kept: u128 = 0;
    var rem_gt_half = false;
    var rem_eq_half = false;
    var inexact = true;
    if (s < 128) {
        const n: u7 = @intCast(s);
        kept = sig >> n;
        const rem = sig & ((@as(u128, 1) << n) - 1);
        const half = @as(u128, 1) << (n - 1);
        inexact = rem != 0;
        rem_gt_half = rem > half;
        rem_eq_half = rem == half;
    } else if (s == 128) {
        const half = @as(u128, 1) << 127;
        rem_gt_half = sig > half;
        rem_eq_half = sig == half;
    }
    if (!inexact) return .{ kept, false };
    const up = switch (rc) {
        .nearest => rem_gt_half or (rem_eq_half and kept & 1 == 1),
        .up => !sign,
        .down => sign,
        .zero => false,
    };
    return .{ kept + @intFromBool(up), true };
}

/// Round sig * 2^exp (sig non-zero) to format F and encode it.
fn round(comptime F: type, sign: bool, sig: u128, exp: i32, env: *Env) F.Bits {
    std.debug.assert(sig != 0);
    const P: i32 = if (F.explicit_int) env.prec else F.P;
    const top = exp + msb(sig);
    var q = top - (P - 1);
    var tiny = false;
    if (top < F.emin) {
        // Tiny after rounding: unless rounding at full precision carries
        // the value up to the smallest normal.
        const r = rshiftRound(sig, q - exp, sign, env.rc);
        tiny = !(top == F.emin - 1 and r[0] >> @intCast(P) != 0);
        if (tiny) {
            if (env.ftz) {
                env.flags |= UE | PE;
                return zero(F, sign);
            }
            q = F.emin - (P - 1);
        }
    }
    var r = rshiftRound(sig, q - exp, sign, env.rc);
    if (r[0] >> @intCast(P) != 0) {
        r[0] >>= 1;
        q += 1;
    }
    if (r[1]) {
        env.flags |= PE;
        if (tiny) env.flags |= UE;
    }
    const m = r[0];
    if (m == 0) return zero(F, sign);
    const normal = m >> @intCast(P - 1) != 0;
    const field: i64 = if (normal) @as(i64, q) + (P - 1) + F.bias else 0;
    if (field >= F.exp_max) {
        env.flags |= OE | PE;
        const to_inf = switch (env.rc) {
            .nearest => true,
            .up => !sign,
            .down => sign,
            .zero => false,
        };
        if (to_inf) return inf(F, sign);
        const max_sig: F.Bits = if (F.explicit_int)
            @intCast(((@as(u128, 1) << @intCast(P)) - 1) << @intCast(64 - P))
        else
            F.frac_mask;
        return zero(F, sign) | (@as(F.Bits, F.exp_max - 1) << F.frac_bits) | max_sig;
    }
    if (F.explicit_int) {
        const mant: u64 = @intCast(m << @intCast(64 - P));
        return zero(F, sign) | (@as(F.Bits, @intCast(field)) << 64) | mant;
    }
    const frac: F.Bits = @intCast(m & ((@as(u128, 1) << F.frac_bits) - 1));
    return zero(F, sign) | (@as(F.Bits, @intCast(field)) << F.frac_bits) | frac;
}

/// A result to encode.
fn pack(comptime F: type, p: Parts, env: *Env) F.Bits {
    return switch (p.cls) {
        .zero => zero(F, p.sign),
        .inf => inf(F, p.sign),
        .qnan, .snan => nanBits(F, p),
        .normal => round(F, p.sign, p.sig, p.exp, env),
    };
}

fn defaultNan() Parts {
    return .{ .cls = .qnan, .sign = true, .payload = 1 << 63 };
}

fn invalidOp(env: *Env) Parts {
    env.flags |= IE;
    return defaultNan();
}

fn silence(p: Parts) Parts {
    var r = p;
    r.cls = .qnan;
    r.payload |= 1 << 63;
    return r;
}

/// A NaN operand's result (QEMU's return_nan): an SNaN raises IE.
fn returnNan(p: Parts, env: *Env) Parts {
    if (p.cls == .snan) env.flags |= IE;
    return silence(p);
}

/// The x87 rule, which QEMU uses for SSE too.
fn pickNan(a: Parts, b: Parts, env: *Env) Parts {
    if (a.cls == .snan or b.cls == .snan) env.flags |= IE;
    const ret = blk: {
        if (a.cls == .snan) {
            if (b.cls != .snan) break :blk if (b.cls == .qnan) b else a;
        } else if (a.cls == .qnan) {
            if (b.cls == .snan or b.cls != .qnan) break :blk a;
        } else break :blk b;
        var cmp = std.math.order(a.payload, b.payload);
        if (cmp == .eq) cmp = if (!a.sign and b.sign) .gt else .lt;
        break :blk if (cmp == .gt) a else b;
    };
    return silence(ret);
}

fn denormalsUsed(a: Parts, b: Parts, env: *Env) void {
    if (a.denormal or b.denormal) env.flags |= DE;
}

/// Exact-enough sum of two finite values for rounding (`sig` jammed).
fn addFinite(a: Parts, b: Parts, rc: RC) Parts {
    var x = a;
    var y = b;
    const sx: i32 = 124 - msb(x.sig);
    const sy: i32 = 124 - msb(y.sig);
    x.sig <<= @intCast(sx);
    x.exp -= sx;
    y.sig <<= @intCast(sy);
    y.exp -= sy;
    if (x.exp < y.exp) std.mem.swap(Parts, &x, &y);
    const d: u32 = @intCast(x.exp - y.exp);
    if (d >= 128) {
        y.sig = 1;
    } else if (d > 0) {
        const lost = y.sig & ((@as(u128, 1) << @intCast(d)) - 1);
        y.sig = (y.sig >> @intCast(d)) | @intFromBool(lost != 0);
    }
    var r = x;
    r.denormal = false;
    if (x.sign == y.sign) {
        r.sig = x.sig + y.sig;
    } else if (x.sig > y.sig) {
        r.sig = x.sig - y.sig;
    } else if (y.sig > x.sig) {
        r.sig = y.sig - x.sig;
        r.sign = y.sign;
    } else {
        return .{ .cls = .zero, .sign = rc == .down };
    }
    return r;
}

fn addParts(a: Parts, b0: Parts, subtract: bool, env: *Env) Parts {
    if (a.isNan() or b0.isNan()) return pickNan(a, b0, env);
    denormalsUsed(a, b0, env);
    var b = b0;
    b.sign = b.sign != subtract;
    if (a.cls == .normal and b.cls == .normal) return addFinite(a, b, env.rc);
    if (a.sign != b.sign) {
        if (a.cls == .zero and b.cls == .zero) return .{ .cls = .zero, .sign = env.rc == .down };
        if (a.cls == .inf and b.cls == .inf) return invalidOp(env);
        if (a.cls == .inf) return a;
        if (b.cls == .inf) return b;
    } else {
        if (a.cls == .zero and b.cls == .zero) return a;
        if (a.cls == .inf or b.cls == .inf) return .{ .cls = .inf, .sign = a.sign };
    }
    return if (b.cls == .zero) a else b;
}

fn mulParts(a: Parts, b: Parts, env: *Env) Parts {
    const sign = a.sign != b.sign;
    if (a.cls == .normal and b.cls == .normal) {
        denormalsUsed(a, b, env);
        // Both significands have at most 64 bits.
        return .{ .cls = .normal, .sign = sign, .sig = a.sig * b.sig, .exp = a.exp + b.exp };
    }
    if ((a.cls == .inf and b.cls == .zero) or (a.cls == .zero and b.cls == .inf)) return invalidOp(env);
    if (a.isNan() or b.isNan()) return pickNan(a, b, env);
    denormalsUsed(a, b, env);
    if (a.cls == .inf or b.cls == .inf) return .{ .cls = .inf, .sign = sign };
    return .{ .cls = .zero, .sign = sign };
}

fn divParts(a: Parts, b: Parts, env: *Env) Parts {
    const sign = a.sign != b.sign;
    if (a.cls == .normal and b.cls == .normal) {
        denormalsUsed(a, b, env);
        // A quotient of 127 or 128 bits, the remainder jammed in.
        const sa: i32 = 190 - msb(a.sig);
        const sb: i32 = 63 - msb(b.sig);
        const n: u256 = @as(u256, a.sig) << @intCast(sa);
        const d: u256 = @as(u256, b.sig) << @intCast(sb);
        const qt: u128 = @intCast(n / d);
        const sig = qt | @intFromBool(n % d != 0);
        return .{ .cls = .normal, .sign = sign, .sig = sig, .exp = (a.exp - sa) - (b.exp - sb) };
    }
    if (a.cls == .zero and b.cls == .zero) return invalidOp(env);
    if (a.cls == .inf and b.cls == .inf) return invalidOp(env);
    if (a.isNan() or b.isNan()) return pickNan(a, b, env);
    if (b.cls != .zero) denormalsUsed(a, b, env);
    if (a.cls == .inf) return .{ .cls = .inf, .sign = sign };
    if (a.cls == .zero) return .{ .cls = .zero, .sign = sign };
    if (b.cls == .inf) return .{ .cls = .zero, .sign = sign };
    env.flags |= ZE;
    return .{ .cls = .inf, .sign = sign };
}

fn isqrt(x: u256) struct { u256, bool } {
    var op = x;
    var res: u256 = 0;
    var one: u256 = @as(u256, 1) << 254;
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

fn sqrtParts(a: Parts, env: *Env) Parts {
    switch (a.cls) {
        .qnan, .snan => return returnNan(a, env),
        .zero => return a,
        .inf => return if (a.sign) invalidOp(env) else a,
        .normal => {},
    }
    if (a.sign) return invalidOp(env);
    if (a.denormal) env.flags |= DE;
    // Scale to ~250 bits with an even exponent: a root of ~125 bits.
    var s: i32 = 250 - msb(a.sig);
    if (@mod(a.exp - s, 2) != 0) s -= 1;
    const x: u256 = @as(u256, a.sig) << @intCast(s);
    const r = isqrt(x);
    return .{ .cls = .normal, .sign = false, .sig = @intCast(r[0] | @intFromBool(!r[1])), .exp = @divExact(a.exp - s, 2) };
}

// -- the operations ------------------------------------------------------------

fn opnd(comptime F: type, x: F.Bits, env: *Env) ?Parts {
    const p = unpack(F, x, env);
    if (p == null) env.flags |= IE;
    return p;
}

pub fn add(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    const pa = opnd(F, a, env) orelse return F.default_nan;
    const pb = opnd(F, b, env) orelse return F.default_nan;
    return pack(F, addParts(pa, pb, false, env), env);
}

pub fn sub(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    const pa = opnd(F, a, env) orelse return F.default_nan;
    const pb = opnd(F, b, env) orelse return F.default_nan;
    return pack(F, addParts(pa, pb, true, env), env);
}

pub fn mul(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    const pa = opnd(F, a, env) orelse return F.default_nan;
    const pb = opnd(F, b, env) orelse return F.default_nan;
    return pack(F, mulParts(pa, pb, env), env);
}

pub fn div(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    const pa = opnd(F, a, env) orelse return F.default_nan;
    const pb = opnd(F, b, env) orelse return F.default_nan;
    return pack(F, divParts(pa, pb, env), env);
}

pub fn sqrt(comptime F: type, a: F.Bits, env: *Env) F.Bits {
    const pa = opnd(F, a, env) orelse return F.default_nan;
    return pack(F, sqrtParts(pa, env), env);
}

pub const Relation = enum { less, equal, greater, unordered };

/// QEMU's compare: `quiet` raises IE only for an SNaN.
pub fn compare(comptime F: type, a: F.Bits, b: F.Bits, quiet: bool, env: *Env) Relation {
    const pa = opnd(F, a, env) orelse return .unordered;
    const pb = opnd(F, b, env) orelse return .unordered;
    if (pa.isNan() or pb.isNan()) {
        if (pa.cls == .snan or pb.cls == .snan or !quiet) env.flags |= IE;
        return .unordered;
    }
    denormalsUsed(pa, pb, env);
    if (pa.cls == .zero and pb.cls == .zero) return .equal;
    if (pa.sign != pb.sign) return if (pa.sign) .less else .greater;
    // Same sign: the magnitudes.
    const o = magOrder(pa, pb);
    const r: Relation = switch (o) {
        .lt => .less,
        .eq => .equal,
        .gt => .greater,
    };
    if (!pa.sign) return r;
    return switch (r) {
        .less => .greater,
        .greater => .less,
        else => r,
    };
}

fn magOrder(a: Parts, b: Parts) std.math.Order {
    const ka: u8 = switch (a.cls) {
        .zero => 0,
        .normal => 1,
        else => 2,
    };
    const kb: u8 = switch (b.cls) {
        .zero => 0,
        .normal => 1,
        else => 2,
    };
    if (ka != kb or ka != 1) return std.math.order(ka, kb);
    const ta = a.exp + msb(a.sig);
    const tb = b.exp + msb(b.sig);
    if (ta != tb) return std.math.order(ta, tb);
    // Same top bit: align the significands.
    const sa: u7 = @intCast(127 - msb(a.sig));
    const sb: u7 = @intCast(127 - msb(b.sig));
    return std.math.order(a.sig << sa, b.sig << sb);
}

/// From one format to another (QEMU's float_to_float): a NaN keeps its
/// sign and the top of its payload, quieted.
pub fn convert(comptime To: type, comptime From: type, x: From.Bits, env: *Env) To.Bits {
    const p = opnd(From, x, env) orelse return To.default_nan;
    return switch (p.cls) {
        .qnan, .snan => nanBits(To, returnNan(p, env)),
        .normal => blk: {
            if (p.denormal) env.flags |= DE;
            break :blk round(To, p.sign, p.sig, p.exp, env);
        },
        else => pack(To, p, env),
    };
}

/// A signed integer of `bits` bits (16, 32 or 64) to F, rounded.
pub fn fromInt(comptime F: type, v: i64, env: *Env) F.Bits {
    if (v == 0) return 0;
    const mag: u128 = @abs(@as(i128, v));
    return round(F, v < 0, mag, 0, env);
}

/// F to a `bits`-bit signed integer, rounded by `rc` (QEMU's
/// float_to_sint): a NaN, an infinity or a value out of range raises IE
/// (only), and gives null for the caller's "integer indefinite".
pub fn toInt(comptime F: type, x: F.Bits, bits: u8, rc: RC, env: *Env) ?i64 {
    const p = opnd(F, x, env) orelse {
        return null;
    };
    switch (p.cls) {
        .qnan, .snan, .inf => {
            env.flags |= IE;
            return null;
        },
        .zero => return 0,
        .normal => {},
    }
    const lim: u128 = @as(u128, 1) << @intCast(bits - 1);
    if (p.exp + msb(p.sig) >= 64) {
        env.flags |= IE;
        return null;
    }
    const r = rshiftRound(p.sig, -p.exp, p.sign, rc);
    if (r[0] > lim or (r[0] == lim and !p.sign)) {
        env.flags |= IE;
        return null;
    }
    if (r[1]) env.flags |= PE;
    const v: i128 = @intCast(r[0]);
    return @intCast(if (p.sign) -v else v);
}

/// Round to an integral value in F (FRNDINT), as QEMU's 128-bit parts
/// do it: to an integer below 2^64, then packed at the precision -- a
/// second rounding (and its flags) when PC is 24 or 53 bits.
pub fn roundInt(comptime F: type, x: F.Bits, env: *Env) F.Bits {
    const p = opnd(F, x, env) orelse return F.default_nan;
    switch (p.cls) {
        .qnan, .snan => return nanBits(F, returnNan(p, env)),
        .zero, .inf => return pack(F, p, env),
        .normal => {},
    }
    const P: i32 = if (F.explicit_int) env.prec else F.P;
    const top = p.exp + msb(p.sig);
    const q: i32 = if (top < 64) 0 else @max(0, top - (P - 1));
    const r = rshiftRound(p.sig, q - p.exp, p.sign, env.rc);
    if (r[1]) env.flags |= PE;
    if (r[0] == 0) return zero(F, p.sign);
    return round(F, p.sign, r[0], q, env);
}

/// x * 2^n (FSCALE's core, QEMU's scalbn).
pub fn scale(comptime F: type, x: F.Bits, n: i32, env: *Env) F.Bits {
    const p = opnd(F, x, env) orelse return F.default_nan;
    switch (p.cls) {
        .qnan, .snan => return nanBits(F, returnNan(p, env)),
        .zero, .inf => return pack(F, p, env),
        .normal => {},
    }
    if (p.denormal) env.flags |= DE;
    const e = std.math.clamp(@as(i64, p.exp) + n, -0x10000, 0x10000);
    return round(F, p.sign, p.sig, @intCast(e), env);
}

/// SSE's MIN and MAX as QEMU has them: `a < b ? a : b` (MAX: `b < a`)
/// by a signalling compare, so a NaN or two zeros give the second
/// operand.
pub fn min(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    return if (compare(F, a, b, false, env) == .less) a else b;
}

pub fn max(comptime F: type, a: F.Bits, b: F.Bits, env: *Env) F.Bits {
    return if (compare(F, b, a, false, env) == .less) a else b;
}

/// (-1)^sign * sig * 2^exp (sig non-zero), rounded to F.
pub fn fromParts(comptime F: type, sign: bool, sig: u128, exp: i32, env: *Env) F.Bits {
    return round(F, sign, sig, exp, env);
}

/// `x` taken apart and packed again: rounded to the precision (QEMU's
/// round-pack of an operand it returns unchanged).
pub fn repack(comptime F: type, x: F.Bits, env: *Env) F.Bits {
    const p = opnd(F, x, env) orelse return F.default_nan;
    return pack(F, p, env);
}

/// Is `x` an invalid 80-bit encoding?
pub fn invalidX80(x: u80) bool {
    const e: u32 = @intCast((x >> 64) & 0x7fff);
    return (x >> 63) & 1 == 0 and e != 0;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn b32(x: f32) u32 {
    return @bitCast(x);
}
fn b64(x: f64) u64 {
    return @bitCast(x);
}

test "binary32/64 arithmetic rounds to nearest as the host does" {
    var prng = std.Random.DefaultPrng.init(0x86f);
    const r = prng.random();
    for (0..20000) |_| {
        const a: f64 = @bitCast(r.int(u64) & 0xbfff_ffff_ffff_ffff);
        const b: f64 = @bitCast(r.int(u64) & 0xbfff_ffff_ffff_ffff);
        if (std.math.isNan(a) or std.math.isNan(b)) continue;
        var e: Env = .{};
        try testing.expectEqual(b64(a + b), add(F64, b64(a), b64(b), &e));
        try testing.expectEqual(b64(a * b), mul(F64, b64(a), b64(b), &e));
        if (b != 0) try testing.expectEqual(b64(a / b), div(F64, b64(a), b64(b), &e));
        try testing.expectEqual(b64(@sqrt(@abs(a))), sqrt(F64, b64(@abs(a)), &e));
        const fa: f32 = @floatCast(a);
        const fb: f32 = @floatCast(b);
        try testing.expectEqual(b32(fa - fb), sub(F32, b32(fa), b32(fb), &e));
        try testing.expectEqual(b32(@floatCast(a)), convert(F32, F64, b64(a), &e));
        try testing.expectEqual(b64(@floatCast(fa)), convert(F64, F32, b32(fa), &e));
    }
}

test "x86 NaNs, flags and the 80-bit format" {
    var e: Env = .{};
    // Invalid: the negative default NaN.
    try testing.expectEqual(@as(u32, 0xffc0_0000), sub(F32, b32(std.math.inf(f32)), b32(std.math.inf(f32)), &e));
    try testing.expectEqual(IE, e.flags);
    // Two QNaNs: the larger significand.
    e = .{};
    try testing.expectEqual(@as(u32, 0xffc0_0002), add(F32, 0x7fc0_0001, 0xffc0_0002, &e));
    try testing.expectEqual(@as(u32, 0), e.flags);
    // SNaN + QNaN: the QNaN, IE.
    try testing.expectEqual(@as(u32, 0xffc0_0000), add(F32, 0x7f80_0001, 0xffc0_0000, &e));
    try testing.expectEqual(IE, e.flags);
    // A denormal operand: DE; with DAZ none, and it is zero.
    e = .{};
    _ = add(F32, 1, b32(1.0), &e);
    try testing.expectEqual(DE | PE, e.flags);
    e = .{ .daz = true };
    try testing.expectEqual(b32(1.0), add(F32, 1, b32(1.0), &e));
    try testing.expectEqual(@as(u32, 0), e.flags);
    // FTZ: a tiny result is zero, UE and PE.
    e = .{ .ftz = true };
    try testing.expectEqual(@as(u32, 0), mul(F32, b32(1e-30), b32(1e-10), &e));
    try testing.expectEqual(UE | PE, e.flags);
    // 1/0: ZE.
    e = .{};
    try testing.expectEqual(b64(std.math.inf(f64)), div(F64, b64(1), 0, &e));
    try testing.expectEqual(ZE, e.flags);
    // 80 bits: 1 + 1 = 2; 1/3 at 64, 53 and 24 bits.
    e = .{};
    const one: u80 = 0x3fff_8000_0000_0000_0000;
    try testing.expectEqual(@as(u80, 0x4000_8000_0000_0000_0000), add(F80, one, one, &e));
    const three = convert(F80, F64, b64(3), &e);
    try testing.expectEqual(@as(u80, 0x3ffd_aaaa_aaaa_aaaa_aaab), div(F80, one, three, &e));
    e = .{ .prec = 53 };
    try testing.expectEqual(@as(u80, 0x3ffd_aaaa_aaaa_aaaa_a800), div(F80, one, three, &e));
    e = .{ .prec = 24 };
    try testing.expectEqual(@as(u80, 0x3ffd_aaaa_ab00_0000_0000), div(F80, one, three, &e));
    // An unnormal is an invalid operand.
    e = .{};
    try testing.expectEqual(F80.default_nan, add(F80, 0x3fff_0000_0000_0000_0001, one, &e));
    try testing.expectEqual(IE, e.flags);
    // To an integer: indefinite on overflow, inexact otherwise.
    e = .{};
    try testing.expectEqual(@as(?i64, null), toInt(F64, b64(3e9), 32, .nearest, &e));
    try testing.expectEqual(IE, e.flags);
    e = .{};
    try testing.expectEqual(@as(?i64, -2), toInt(F64, b64(-2.5), 32, .nearest, &e));
    try testing.expectEqual(@as(?i64, -3), toInt(F64, b64(-2.5), 32, .down, &e));
    try testing.expectEqual(PE, e.flags);
    try testing.expectEqual(@as(?i64, std.math.minInt(i32)), toInt(F64, b64(-2147483648.0), 32, .zero, &e));
    // MIN/MAX: the second operand on a NaN or equal zeros.
    e = .{};
    try testing.expectEqual(b32(-0.0), min(F32, b32(0.0), b32(-0.0), &e));
    try testing.expectEqual(b32(1.0), max(F32, 0x7fc0_0000, b32(1.0), &e));
    try testing.expectEqual(IE, e.flags);
}
