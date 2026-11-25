//! A64 Advanced SIMD data processing (ARMv8.0, DDI 0487 C7), executed on
//! the register file: what the `simd` helper runs for every instruction in
//! the AdvSIMD encoding space -- the vector forms and their scalar
//! counterparts: three same, three different, two-register miscellaneous,
//! across lanes, pairwise, copy, permute, extract, table lookup, modified
//! immediate, shift by immediate, and by element.
//!
//! Floating-point lanes use FPCR as it is (unlike A32's NEON, which forces
//! the "standard" mode), their exception flags accumulating into FPSR as a
//! scalar's do; saturating integer operations set FPSR.QC. A result that
//! is 64 bits wide (Q clear, or a scalar) zeroes the rest of the register.
//!
//! Not here: the cryptographic extensions and half-precision arithmetic
//! (ARMv8.2), which these cores do not report.

const std = @import("std");
const sf = @import("../../../ir/softfloat.zig");
const F32 = sf.F32;
const F64 = sf.F64;
const neon = @import("../common/neon.zig");
const crypto = @import("crypto.zig");

pub const Error = error{Undefined};

const QC: u32 = 1 << 27;

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

fn mask(esize: u32) u64 {
    return if (esize >= 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(esize)) - 1;
}

fn elem(v: u128, i: u32, esize: u32) u64 {
    return @truncate((v >> @intCast(i * esize)) & mask(esize));
}

fn put(v: *u128, i: u32, esize: u32, x: u64) void {
    const sh: u7 = @intCast(i * esize);
    v.* = (v.* & ~(@as(u128, mask(esize)) << sh)) | (@as(u128, x & mask(esize)) << sh);
}

fn sx(x: u64, esize: u32) i128 {
    const s: u7 = @intCast(128 - esize);
    return (@as(i128, @bitCast(@as(u128, x))) << s) >> s;
}

fn num(x: u64, esize: u32, unsigned: bool) i128 {
    return if (unsigned) @as(i128, x & mask(esize)) else sx(x, esize);
}

fn trunc(v: i128) u64 {
    return @truncate(@as(u128, @bitCast(v)));
}

const Ctx = struct {
    r: *[64]u64,
    mode: sf.Mode,
    qc: bool = false,
    fl: u32 = 0,

    /// FPCR's mode, AHP included: what the half-precision conversions use.
    fn modeAhp(self: *const Ctx) sf.Mode {
        return self.mode;
    }

    fn get(self: *Ctx, n: u32) u128 {
        return @as(u128, self.r[2 * n]) | (@as(u128, self.r[2 * n + 1]) << 64);
    }

    /// V<n> = v, the top half zero unless `q`.
    fn set(self: *Ctx, n: u32, v: u128, q: bool) void {
        self.r[2 * n] = @truncate(v);
        self.r[2 * n + 1] = if (q) @truncate(v >> 64) else 0;
    }

    fn sat(self: *Ctx, v: i128, esize: u32, unsigned: bool) u64 {
        return neon.sat(v, esize, unsigned, &self.qc);
    }

    // -- floating point, at the lane's size (32 or 64) -----------------------

    fn take(self: *Ctx, r: anytype) @TypeOf(r.value) {
        self.fl |= r.flags;
        return r.value;
    }

    fn fbin(self: *Ctx, comptime op: anytype, esize: u32, a: u64, b: u64) u64 {
        return if (esize == 64)
            self.take(op(F64, a, b, self.mode))
        else
            self.take(op(F32, @truncate(a), @truncate(b), self.mode));
    }

    fn fadd(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.add, e, a, b);
    }
    fn fsub(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.sub, e, a, b);
    }
    fn fmul(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.mul, e, a, b);
    }
    fn fdiv(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.div, e, a, b);
    }
    fn fmax(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.max, e, a, b);
    }
    fn fmin(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.min, e, a, b);
    }
    fn fmaxnm(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.maxNum, e, a, b);
    }
    fn fminnm(self: *Ctx, e: u32, a: u64, b: u64) u64 {
        return self.fbin(sf.minNum, e, a, b);
    }

    fn fmla(self: *Ctx, e: u32, acc: u64, a: u64, b: u64) u64 {
        return if (e == 64)
            self.take(sf.mulAdd(F64, acc, a, b, self.mode))
        else
            self.take(sf.mulAdd(F32, @truncate(acc), @truncate(a), @truncate(b), self.mode));
    }

    fn fsqrt(self: *Ctx, e: u32, a: u64) u64 {
        return if (e == 64) self.take(sf.sqrt(F64, a, self.mode)) else self.take(sf.sqrt(F32, @truncate(a), self.mode));
    }

    /// NZCV of a comparison.
    fn fcmp(self: *Ctx, e: u32, a: u64, b: u64, signal: bool) u4 {
        return if (e == 64)
            self.take(sf.compare(F64, a, b, signal, self.mode))
        else
            self.take(sf.compare(F32, @truncate(a), @truncate(b), signal, self.mode));
    }

    fn fneg(e: u32, a: u64) u64 {
        return a ^ (@as(u64, 1) << @intCast(e - 1));
    }

    fn fabs(e: u32, a: u64) u64 {
        return a & ~(@as(u64, 1) << @intCast(e - 1));
    }

    /// An input as FZ leaves it: a denormal becomes a zero of its sign,
    /// raising IDC (FPUnpack). What the special cases below test.
    fn flushIn(self: *Ctx, e: u32, a: u64) u64 {
        if (!self.mode.fz or isNan(e, a) or isInf(e, a) or isZero(e, a)) return a;
        const fb: u6 = if (e == 64) 52 else 23;
        const exp_mask: u64 = if (e == 64) 0x7ff else 0xff;
        if ((a >> fb) & exp_mask != 0) return a;
        self.fl |= sf.IDC;
        return a & (@as(u64, 1) << @intCast(e - 1));
    }

    /// FMULX: FMUL, but infinity times zero is 2.0 with the XOR of signs.
    fn fmulx(self: *Ctx, e: u32, a0: u64, b0: u64) u64 {
        const a = self.flushIn(e, a0);
        const b = self.flushIn(e, b0);
        if (infTimesZero(e, a, b)) {
            const sign = ((a ^ b) >> @intCast(e - 1)) & 1;
            return (sign << @intCast(e - 1)) | (if (e == 64) @as(u64, 0x4000_0000_0000_0000) else 0x4000_0000);
        }
        return self.fmul(e, a, b);
    }

    fn infTimesZero(e: u32, a: u64, b: u64) bool {
        if (isNan(e, a) or isNan(e, b)) return false;
        return (isInf(e, a) and isZero(e, b)) or (isZero(e, a) and isInf(e, b));
    }

    /// FRECPS: 2 - a*b, fused; infinity times zero gives 2.0.
    fn frecps(self: *Ctx, e: u32, a0: u64, b0: u64) u64 {
        const a = self.flushIn(e, a0);
        const b = self.flushIn(e, b0);
        const two: u64 = if (e == 64) 0x4000_0000_0000_0000 else 0x4000_0000;
        if (infTimesZero(e, a, b)) return two;
        return self.fmla(e, two, fneg(e, a), b);
    }

    /// FRSQRTS: (3 - a*b) / 2 with one rounding; infinity times zero gives
    /// 1.5. As 1.5 - (a/2)*b, halving whichever operand halves exactly (a
    /// normal above the smallest); when neither does the product is tiny,
    /// and 3 - a*b rounded, then halved, is the same rounding.
    fn frsqrts(self: *Ctx, e: u32, a0: u64, b0: u64) u64 {
        const a = self.flushIn(e, a0);
        const b = self.flushIn(e, b0);
        const one_half: u64 = if (e == 64) 0x3ff8_0000_0000_0000 else 0x3fc0_0000;
        const three: u64 = if (e == 64) 0x4008_0000_0000_0000 else 0x4040_0000;
        if (infTimesZero(e, a, b)) return one_half;
        if (isNan(e, a) or isNan(e, b)) return self.fmla(e, one_half, fneg(e, a), b);
        if (halvesExactly(e, a)) return self.fmla(e, one_half, fneg(e, halve(e, a)), b);
        if (halvesExactly(e, b)) return self.fmla(e, one_half, fneg(e, a), halve(e, b));
        return halve(e, self.fmla(e, three, fneg(e, a), b));
    }

    fn toInt(self: *Ctx, e: u32, a: u64, ibits: u8, signed: bool, fbits: u8, rmode: sf.RMode, away: bool) u64 {
        return if (e == 64)
            self.take(sf.toIntRounded(F64, a, ibits, signed, fbits, rmode, away, self.mode))
        else
            self.take(sf.toIntRounded(F32, @truncate(a), ibits, signed, fbits, rmode, away, self.mode));
    }

    fn fromInt(self: *Ctx, e: u32, a: u64, signed: bool, fbits: u8) u64 {
        return if (e == 64)
            self.take(sf.fromInt(F64, a, 64, signed, fbits, self.mode))
        else
            self.take(sf.fromInt(F32, a & 0xffff_ffff, 32, signed, fbits, self.mode));
    }

    fn roundInt(self: *Ctx, e: u32, a: u64, rmode: sf.RMode, away: bool, exact: bool) u64 {
        return if (e == 64)
            self.take(sf.roundInt(F64, a, rmode, away, exact, self.mode))
        else
            self.take(sf.roundInt(F32, @truncate(a), rmode, away, exact, self.mode));
    }
};

/// Can `a` be halved exactly, staying normal? (A finite normal above the
/// smallest exponent.)
fn halvesExactly(e: u32, a: u64) bool {
    if (isInf(e, a)) return false;
    const fb: u6 = if (e == 64) 52 else 23;
    const exp_mask: u64 = if (e == 64) 0x7ff else 0xff;
    return (a >> fb) & exp_mask > 1;
}

/// a / 2: one off the exponent where that is exact; infinities, NaNs and
/// zeros as they are.
fn halve(e: u32, a: u64) u64 {
    if (isInf(e, a) or isZero(e, a) or isNan(e, a)) return a;
    const fb: u6 = if (e == 64) 52 else 23;
    if (halvesExactly(e, a)) return a - (@as(u64, 1) << fb);
    const sign = a & (@as(u64, 1) << @intCast(e - 1));
    return sign | ((a & ~sign) >> 1);
}

fn isNan(e: u32, a: u64) bool {
    return if (e == 64) F64.isNan(a) else F32.isNan(@truncate(a));
}
fn isInf(e: u32, a: u64) bool {
    return if (e == 64) F64.isInf(a) else F32.isInf(@truncate(a));
}
fn isZero(e: u32, a: u64) bool {
    return if (e == 64) F64.isZero(a) else F32.isZero(@truncate(a));
}

/// Run one Advanced SIMD data-processing instruction.
pub fn exec(x: u32, r: *[64]u64, fpcr: u32, fpsr: *u32) Error!void {
    var c = Ctx{ .r = r, .mode = sf.Mode.fromFpscr(fpcr) };
    defer {
        if (c.qc) fpsr.* |= QC;
        fpsr.* |= c.fl;
    }
    if (bit(x, 31) != 0) return error.Undefined;
    if (try cryptoGroup(&c, x)) return;
    if (bit(x, 28) == 1) {
        if (bit(x, 30) != 1) return error.Undefined;
        return scalarGroup(&c, x);
    }
    return vectorGroup(&c, x);
}

/// The Cryptographic Extension's AES and SHA groups (`crypto.zig`): true
/// if `x` is one of theirs.
fn cryptoGroup(c: *Ctx, x: u32) Error!bool {
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    if (x & 0xfffe_0c00 == 0x4e28_0800) {
        // AES: 0100 1110 0010 100 opcode(5) 10 Rn Rd.
        const dv = c.get(d);
        const nv = c.get(n);
        c.set(d, switch (bits(x, 16, 12)) {
            0b00100 => crypto.aese(dv, nv),
            0b00101 => crypto.aesd(dv, nv),
            0b00110 => crypto.aesmc(nv),
            0b00111 => crypto.aesimc(nv),
            else => return error.Undefined,
        }, true);
        return true;
    }
    if (x & 0xffe0_8c00 == 0x5e00_0000) {
        // SHA, three registers: 0101 1110 000 Rm 0 opcode(3) 00 Rn Rd.
        const dv = c.get(d);
        const nv = c.get(n);
        const mv = c.get(bits(x, 20, 16));
        c.set(d, switch (bits(x, 14, 12)) {
            0b000 => crypto.sha1Hash(dv, @truncate(nv), mv, .c),
            0b001 => crypto.sha1Hash(dv, @truncate(nv), mv, .p),
            0b010 => crypto.sha1Hash(dv, @truncate(nv), mv, .m),
            0b011 => crypto.sha1su0(dv, nv, mv),
            0b100 => crypto.sha256h(dv, nv, mv),
            0b101 => crypto.sha256h2(dv, nv, mv),
            0b110 => crypto.sha256su1(dv, nv, mv),
            else => return error.Undefined,
        }, true);
        return true;
    }
    if (x & 0xfffe_0c00 == 0x5e28_0800) {
        // SHA, two registers: 0101 1110 0010 100 opcode(5) 10 Rn Rd.
        const dv = c.get(d);
        const nv = c.get(n);
        c.set(d, switch (bits(x, 16, 12)) {
            0b00000 => crypto.sha1h(@truncate(nv)),
            0b00001 => crypto.sha1su1(dv, nv),
            0b00010 => crypto.sha256su0(dv, nv),
            else => return error.Undefined,
        }, true);
        return true;
    }
    return false;
}

fn vectorGroup(c: *Ctx, x: u32) Error!void {
    if (bits(x, 28, 24) == 0b01110) {
        if (bit(x, 21) == 1) {
            if (bit(x, 10) == 1) return threeSame(c, x, false);
            if (bits(x, 11, 10) == 0) return threeDiff(c, x, false);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0) return twoMisc(c, x, false);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0b1000) return acrossLanes(c, x);
            return error.Undefined;
        }
        if (bit(x, 15) != 0) return error.Undefined;
        if (bits(x, 23, 22) == 0 and bit(x, 10) == 1) return copy(c, x);
        if (bit(x, 29) == 0 and bits(x, 23, 22) == 0 and bits(x, 11, 10) == 0) return tableLookup(c, x);
        if (bit(x, 29) == 0 and bits(x, 11, 10) == 2) return permute(c, x);
        if (bit(x, 29) == 1 and bits(x, 23, 22) == 0 and bit(x, 10) == 0) return extract(c, x);
        return error.Undefined;
    }
    if (bits(x, 28, 23) == 0b011110 and bit(x, 10) == 1) {
        if (bits(x, 22, 19) == 0) return modifiedImmediate(c, x);
        return shiftImmediate(c, x, false);
    }
    if (bits(x, 28, 24) == 0b01111 and bit(x, 10) == 0) return byElement(c, x, false);
    return error.Undefined;
}

fn scalarGroup(c: *Ctx, x: u32) Error!void {
    if (bits(x, 28, 24) == 0b11110) {
        if (bit(x, 21) == 1) {
            if (bit(x, 10) == 1) return threeSame(c, x, true);
            if (bits(x, 11, 10) == 0) return threeDiff(c, x, true);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0) return twoMisc(c, x, true);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0b1000) return pairwiseScalar(c, x);
            return error.Undefined;
        }
        // DUP (element), scalar: 01 0 11110000 imm5 0 0000 1.
        if (bits(x, 29, 21) == 0b011110000 and bits(x, 15, 10) == 0b000001) {
            const imm5 = bits(x, 20, 16);
            const size: u32 = @ctz(imm5 | 0x20);
            if (size > 3) return error.Undefined;
            const esize: u32 = @as(u32, 8) << @intCast(size);
            const index = imm5 >> @intCast(size + 1);
            c.set(bits(x, 4, 0), elem(c.get(bits(x, 9, 5)), index, esize), false);
            return;
        }
        return error.Undefined;
    }
    if (bits(x, 28, 23) == 0b111110 and bit(x, 10) == 1 and bits(x, 22, 19) != 0) return shiftImmediate(c, x, true);
    if (bits(x, 28, 24) == 0b11111 and bit(x, 10) == 0) return byElement(c, x, true);
    return error.Undefined;
}

// -- three same ---------------------------------------------------------------

fn threeSame(c: *Ctx, x: u32, scalar: bool) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const op = bits(x, 15, 11);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    const m = c.get(bits(x, 20, 16));
    if (op >= 0b11000) return threeSameFp(c, x, scalar, n, m);
    if (op == 0b00011) {
        // Logic, on the whole register.
        if (scalar) return error.Undefined;
        const dv = c.get(d);
        const res: u128 = if (!u) switch (size) {
            0 => n & m,
            1 => n & ~m,
            2 => n | m,
            else => n | ~m,
        } else switch (size) {
            0 => n ^ m,
            1 => (dv & n) | (~dv & m), // BSL
            2 => (dv & ~m) | (n & m), // BIT
            else => (dv & m) | (n & ~m), // BIF
        };
        c.set(d, res, q);
        return;
    }
    const esize: u32 = @as(u32, 8) << @intCast(size);
    if (!scalar and size == 3 and !q) return error.Undefined;
    if (scalar) {
        // The scalar forms: the saturating ones at any size, the rest at 64.
        const ok = switch (op) {
            0b00001, 0b00101, 0b01001, 0b01011 => true,
            0b00110, 0b00111, 0b01000, 0b01010, 0b10000, 0b10001 => size == 3,
            0b10110 => size == 1 or size == 2,
            else => false,
        };
        if (!ok) return error.Undefined;
    }
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    const dv = c.get(d);
    var res: u128 = 0;
    // The pairwise ones read N's pairs into the low half, M's into the top.
    if (op == 0b10100 or op == 0b10101 or op == 0b10111) {
        if (scalar or (op == 0b10111 and u)) return error.Undefined;
        if (size == 3 and op != 0b10111) return error.Undefined;
        const half = elements / 2;
        for (0..elements) |k| {
            const i: u32 = @intCast(k);
            const src = if (i < half) n else m;
            const j = (i % half) * 2;
            const a = elem(src, j, esize);
            const b = elem(src, j + 1, esize);
            const v: u64 = switch (op) {
                0b10111 => a +% b,
                0b10100 => if (num(a, esize, u) >= num(b, esize, u)) a else b,
                else => if (num(a, esize, u) <= num(b, esize, u)) a else b,
            };
            put(&res, i, esize, v);
        }
        c.set(d, res, q);
        return;
    }
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const b = elem(m, i, esize);
        const an = num(a, esize, u);
        const bn = num(b, esize, u);
        const ones = mask(esize);
        const v: u64 = switch (op) {
            0b00000 => trunc((an + bn) >> 1), // SHADD/UHADD
            0b00001 => c.sat(an + bn, esize, u), // SQADD/UQADD
            0b00010 => trunc((an + bn + 1) >> 1), // SRHADD/URHADD
            0b00100 => trunc((an - bn) >> 1), // SHSUB/UHSUB
            0b00101 => c.sat(an - bn, esize, u), // SQSUB/UQSUB
            0b00110 => if (an > bn) ones else 0, // CMGT/CMHI
            0b00111 => if (an >= bn) ones else 0, // CMGE/CMHS
            0b01000 => neon.shiftReg(a, b, esize, u, false, false, &c.qc), // SSHL/USHL
            0b01001 => neon.shiftReg(a, b, esize, u, false, true, &c.qc), // SQSHL/UQSHL
            0b01010 => neon.shiftReg(a, b, esize, u, true, false, &c.qc), // SRSHL/URSHL
            0b01011 => neon.shiftReg(a, b, esize, u, true, true, &c.qc), // SQRSHL/UQRSHL
            0b01100 => if (an >= bn) a else b, // SMAX/UMAX
            0b01101 => if (an <= bn) a else b, // SMIN/UMIN
            0b01110 => trunc(@intCast(@abs(an - bn))), // SABD/UABD
            0b01111 => elem(dv, i, esize) +% trunc(@intCast(@abs(an - bn))), // SABA/UABA
            0b10000 => if (u) a -% b else a +% b, // SUB/ADD
            0b10001 => if (u) (if (a == b) ones else 0) else (if (a & b != 0) ones else 0), // CMEQ/CMTST
            0b10010 => blk: { // MLS/MLA
                if (size == 3) return error.Undefined;
                const p = a *% b;
                break :blk if (u) elem(dv, i, esize) -% p else elem(dv, i, esize) +% p;
            },
            0b10011 => blk: { // PMUL/MUL
                if (size == 3 or (u and size != 0)) return error.Undefined;
                break :blk if (u) neon.polyMul(a, b, esize) else a *% b;
            },
            0b10110 => blk: { // SQDMULH/SQRDMULH
                if (size == 0 or size == 3) return error.Undefined;
                const prod = 2 * sx(a, esize) * sx(b, esize);
                const rnd: i128 = if (u) @as(i128, 1) << @intCast(esize - 1) else 0;
                break :blk c.sat((prod + rnd) >> @intCast(esize), esize, false);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

fn threeSameFp(c: *Ctx, x: u32, scalar: bool, n: u128, m: u128) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const a1 = bit(x, 23) == 1;
    const sz = bit(x, 22);
    const op = bits(x, 13, 11);
    const d = bits(x, 4, 0);
    const esize: u32 = if (sz == 1) 64 else 32;
    if (!scalar and sz == 1 and !q) return error.Undefined;
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    const key = (@as(u32, @intFromBool(u)) << 4) | (@as(u32, @intFromBool(a1)) << 3) | op;
    if (scalar) {
        const ok = switch (key) {
            0b0_0_011, 0b0_0_100, 0b0_0_111, 0b0_1_111, 0b1_0_100, 0b1_0_101, 0b1_1_010, 0b1_1_100, 0b1_1_101 => true,
            else => false,
        };
        if (!ok) return error.Undefined;
    }
    const dv = c.get(d);
    var res: u128 = 0;
    const pairwise = (u and !a1 and (op == 0b000 or op == 0b010 or op == 0b110)) or (u and a1 and (op == 0b000 or op == 0b110));
    if (pairwise and !scalar) {
        const half = elements / 2;
        for (0..elements) |k| {
            const i: u32 = @intCast(k);
            const src = if (i < half) n else m;
            const j = (i % half) * 2;
            const a = elem(src, j, esize);
            const b = elem(src, j + 1, esize);
            const v = switch (key) {
                0b1_0_000 => c.fmaxnm(esize, a, b),
                0b1_0_010 => c.fadd(esize, a, b),
                0b1_0_110 => c.fmax(esize, a, b),
                0b1_1_000 => c.fminnm(esize, a, b),
                0b1_1_110 => c.fmin(esize, a, b),
                else => unreachable,
            };
            put(&res, i, esize, v);
        }
        c.set(d, res, q);
        return;
    }
    const ones = mask(esize);
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const b = elem(m, i, esize);
        const v: u64 = switch (key) {
            0b0_0_000 => c.fmaxnm(esize, a, b),
            0b0_0_001 => c.fmla(esize, elem(dv, i, esize), a, b), // FMLA
            0b0_0_010 => c.fadd(esize, a, b),
            0b0_0_011 => c.fmulx(esize, a, b),
            0b0_0_100 => if (c.fcmp(esize, a, b, false) & 0b0100 != 0) ones else 0, // FCMEQ
            0b0_0_110 => c.fmax(esize, a, b),
            0b0_0_111 => c.frecps(esize, a, b),
            0b0_1_000 => c.fminnm(esize, a, b),
            0b0_1_001 => c.fmla(esize, elem(dv, i, esize), Ctx.fneg(esize, a), b), // FMLS
            0b0_1_010 => c.fsub(esize, a, b),
            0b0_1_110 => c.fmin(esize, a, b),
            0b0_1_111 => c.frsqrts(esize, a, b),
            0b1_0_011 => c.fmul(esize, a, b),
            0b1_0_100 => if (ge(c.fcmp(esize, a, b, true))) ones else 0, // FCMGE
            0b1_0_101 => if (ge(c.fcmp(esize, Ctx.fabs(esize, a), Ctx.fabs(esize, b), true))) ones else 0, // FACGE
            0b1_0_111 => c.fdiv(esize, a, b),
            0b1_1_010 => Ctx.fabs(esize, c.fsub(esize, a, b)), // FABD
            0b1_1_100 => if (gt(c.fcmp(esize, a, b, true))) ones else 0, // FCMGT
            0b1_1_101 => if (gt(c.fcmp(esize, Ctx.fabs(esize, a), Ctx.fabs(esize, b), true))) ones else 0, // FACGT
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

fn ge(f: u4) bool {
    // N == V, and ordered (unordered is 0011).
    return f != 0b0011 and (f >> 3) == (f & 1);
}

fn gt(f: u4) bool {
    return ge(f) and f & 0b0100 == 0;
}

// -- three different ------------------------------------------------------------

fn threeDiff(c: *Ctx, x: u32, scalar: bool) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const op = bits(x, 15, 12);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    const m = c.get(bits(x, 20, 16));
    if (size == 3 and !(op == 0b1110 and !u)) return error.Undefined;
    if (scalar) {
        // SQDMLAL, SQDMLSL, SQDMULL, on H and S.
        if (u or !(op == 0b1001 or op == 0b1011 or op == 0b1101) or size == 0) return error.Undefined;
    }
    const esize: u32 = @as(u32, 8) << @intCast(size);
    const wide = 2 * esize;
    const elements: u32 = if (scalar) 1 else 64 / esize;
    // The "2" forms take the narrow operands from the top half.
    const part: u32 = if (q and !scalar) elements else 0;
    const dv = c.get(d);
    var res: u128 = 0;
    if (op == 0b0100 or op == 0b0110) {
        // ADDHN/RADDHN, SUBHN/RSUBHN: the high half of each wide result,
        // into the low or (2) the high half of Vd.
        if (scalar) return error.Undefined;
        res = if (q) dv else 0;
        for (0..elements) |k| {
            const i: u32 = @intCast(k);
            const a = elem(n, i, wide);
            const b = elem(m, i, wide);
            var s: u128 = if (op == 0b0100) @as(u128, a) + b else @as(u128, a) -% b;
            if (u) s +%= @as(u128, 1) << @intCast(esize - 1);
            put(&res, part + i, esize, @truncate(s >> @intCast(esize)));
        }
        c.set(d, res, true);
        return;
    }
    if (op == 0b1110) {
        // PMULL/PMULL2: polynomial, 8x8->16 (size 0), or the Cryptographic
        // Extension's 64x64->128 (size 3, the .1Q form).
        if (u or size == 1 or size == 2) return error.Undefined;
        if (size == 3) {
            const half: u7 = if (q) 64 else 0;
            c.set(d, crypto.pmull64(@truncate(n >> half), @truncate(m >> half)), true);
            return;
        }
        for (0..elements) |k| {
            const i: u32 = @intCast(k);
            put(&res, i, wide, neon.polyMul(elem(n, part + i, esize), elem(m, part + i, esize), esize));
        }
        c.set(d, res, true);
        return;
    }
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const an = num(elem(n, part + i, esize), esize, u);
        const bn = num(elem(m, part + i, esize), esize, u);
        const wa = num(elem(n, i, wide), wide, u); // the wide N of ADDW/SUBW
        const acc = num(elem(dv, i, wide), wide, u);
        const v: u64 = switch (op) {
            0b0000 => trunc(an + bn), // SADDL/UADDL
            0b0001 => trunc(wa + bn), // SADDW/UADDW
            0b0010 => trunc(an - bn), // SSUBL/USUBL
            0b0011 => trunc(wa - bn), // SSUBW/USUBW
            0b0101 => trunc(acc + @as(i128, @intCast(@abs(an - bn)))), // SABAL/UABAL
            0b0111 => trunc(@intCast(@abs(an - bn))), // SABDL/UABDL
            0b1000 => trunc(acc + an * bn), // SMLAL/UMLAL
            0b1010 => trunc(acc - an * bn), // SMLSL/UMLSL
            0b1100 => trunc(an * bn), // SMULL/UMULL
            0b1001, 0b1011, 0b1101 => blk: { // SQDMLAL, SQDMLSL, SQDMULL
                if (u or size == 0) return error.Undefined;
                const ps = sx(c.sat(2 * an * bn, wide, false), wide);
                const accs = sx(elem(dv, i, wide), wide);
                break :blk switch (op) {
                    0b1001 => c.sat(accs + ps, wide, false),
                    0b1011 => c.sat(accs - ps, wide, false),
                    else => trunc(ps),
                };
            },
            else => return error.Undefined,
        };
        put(&res, i, wide, v);
    }
    c.set(d, res, !scalar or wide == 128);
}

// -- two-register miscellaneous ---------------------------------------------------

fn twoMisc(c: *Ctx, x: u32, scalar: bool) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const op = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    const dv = c.get(d);
    // The floating-point ones (URECPE and URSQRTE with them).
    if (op >= 0b11000 or op == 0b10110 or op == 0b10111 or (op >= 0b01100 and op <= 0b01111)) {
        return twoMiscFp(c, x, scalar, n, dv);
    }
    const esize: u32 = @as(u32, 8) << @intCast(size);
    if (scalar) {
        const ok = switch (op) {
            0b00011, 0b00111 => true, // SUQADD/USQADD, SQABS/SQNEG
            0b01000, 0b01001, 0b01011 => size == 3, // CMGT/CMGE, CMEQ/CMLE, ABS/NEG zero
            0b01010 => size == 3 and !u, // CMLT
            0b10010 => u and size != 3, // SQXTUN
            0b10100 => size != 3, // SQXTN/UQXTN
            else => false,
        };
        if (!ok) return error.Undefined;
    }
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    var res: u128 = 0;
    switch (op) {
        0b00000, 0b00001 => {
            // REV64 / REV32 (00000, U), REV16 (00001): reverse elements
            // within each 64-, 32- or 16-bit container.
            if (scalar) return error.Undefined;
            const container: u32 = if (op == 1) 16 else if (u) 32 else 64;
            if (esize >= container) return error.Undefined;
            const per = container / esize;
            for (0..elements) |k| {
                const i: u32 = @intCast(k);
                const base = i - i % per;
                put(&res, base + (per - 1 - i % per), esize, elem(n, i, esize));
            }
            c.set(d, res, q);
            return;
        },
        0b00010, 0b00110 => {
            // SADDLP/UADDLP, SADALP/UADALP: pairs to double width.
            if (scalar or size == 3) return error.Undefined;
            const wide = 2 * esize;
            for (0..elements / 2) |k| {
                const i: u32 = @intCast(k);
                const s = num(elem(n, 2 * i, esize), esize, u) + num(elem(n, 2 * i + 1, esize), esize, u);
                const acc: i128 = if (op == 0b00110) num(elem(dv, i, wide), wide, u) else 0;
                put(&res, i, wide, trunc(s + acc));
            }
            c.set(d, res, q);
            return;
        },
        0b10010, 0b10100 => {
            // XTN, SQXTUN (U, 10010), SQXTN/UQXTN (10100): narrow, into the
            // low or (2) the high half.
            if (size == 3) return error.Undefined;
            const wide = 2 * esize;
            const count: u32 = if (scalar) 1 else 64 / esize;
            const part: u32 = if (q and !scalar) count else 0;
            res = if (q and !scalar) dv else 0;
            for (0..count) |k| {
                const i: u32 = @intCast(k);
                const v = elem(n, i, wide);
                const nv: u64 = if (op == 0b10010)
                    (if (u) c.sat(sx(v, wide), esize, true) else v)
                else
                    c.sat(num(v, wide, u), esize, u);
                put(&res, part + i, esize, nv);
            }
            c.set(d, res, q and !scalar);
            return;
        },
        0b10011 => {
            // SHLL/SHLL2: widen and shift by the element size.
            if (!u or scalar or size == 3) return error.Undefined;
            const wide = 2 * esize;
            const count = 64 / esize;
            const part: u32 = if (q) count else 0;
            for (0..count) |k| {
                const i: u32 = @intCast(k);
                put(&res, i, wide, elem(n, part + i, esize) << @intCast(esize));
            }
            c.set(d, res, true);
            return;
        },
        else => {},
    }
    if (op == 0b00101) {
        // CNT (U0, size 0); NOT (U1, size 0); RBIT (U1, size 1).
        if (scalar) return error.Undefined;
        for (0..(if (q) @as(u32, 16) else 8)) |k| {
            const i: u32 = @intCast(k);
            const b: u8 = @truncate(elem(n, i, 8));
            const v: u8 = if (!u) blk: {
                if (size != 0) return error.Undefined;
                break :blk @popCount(b);
            } else switch (size) {
                0 => ~b,
                1 => @bitReverse(b),
                else => return error.Undefined,
            };
            put(&res, i, 8, v);
        }
        c.set(d, res, q);
        return;
    }
    if (!scalar and size == 3 and !q) return error.Undefined;
    const ones = mask(esize);
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const s = sx(a, esize);
        const v: u64 = switch (op) {
            0b00011 => blk: { // SUQADD (U0): signed d + unsigned n; USQADD (U1): unsigned d + signed n
                const dval = elem(dv, i, esize);
                break :blk if (!u)
                    c.sat(sx(dval, esize) + @as(i128, a & mask(esize)), esize, false)
                else
                    c.sat(@as(i128, dval & mask(esize)) + s, esize, true);
            },
            0b00100 => blk: { // CLS / CLZ
                if (size == 3) return error.Undefined;
                if (u) break :blk clzN(a, esize);
                const flipped = trunc(s ^ (s >> 1)) & mask(esize);
                break :blk clzN(flipped, esize) - 1;
            },
            0b00111 => if (u) c.sat(-s, esize, false) else c.sat(@intCast(@abs(s)), esize, false), // SQNEG/SQABS
            0b01000 => if (u) (if (s >= 0) ones else 0) else (if (s > 0) ones else 0), // CMGE/CMGT #0
            0b01001 => if (u) (if (s <= 0) ones else 0) else (if (s == 0) ones else 0), // CMLE/CMEQ #0
            0b01010 => if (!u and s < 0) ones else if (u) return error.Undefined else 0, // CMLT #0
            0b01011 => if (u) trunc(-s) else trunc(@intCast(@abs(s))), // NEG / ABS
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

fn clzN(a: u64, esize: u32) u64 {
    const v = a & mask(esize);
    if (v == 0) return esize;
    return @as(u64, @clz(v)) - (64 - esize);
}

fn twoMiscFp(c: *Ctx, x: u32, scalar: bool, n: u128, dv: u128) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const a1 = bit(x, 23) == 1;
    const sz = bit(x, 22);
    const op = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    // FCVTN/FCVTXN (narrow), FCVTL (widen).
    if (op == 0b10110 or op == 0b10111) {
        if (a1) return error.Undefined;
        if (op == 0b10111) {
            if (u or scalar) return error.Undefined;
            // FCVTL/FCVTL2: half->single (sz 0) or single->double (sz 1).
            const part: u32 = if (q) (if (sz == 0) @as(u32, 4) else 2) else 0;
            var res: u128 = 0;
            if (sz == 0) {
                for (0..4) |k| {
                    const i: u32 = @intCast(k);
                    put(&res, i, 32, c.take(sf.convert(F32, sf.F16, @truncate(elem(n, part + i, 16)), c.modeAhp())));
                }
            } else {
                for (0..2) |k| {
                    const i: u32 = @intCast(k);
                    put(&res, i, 64, c.take(sf.convert(F64, F32, @truncate(elem(n, part + i, 32)), c.mode)));
                }
            }
            c.set(d, res, true);
            return;
        }
        // FCVTN/FCVTN2 (U0): single->half, double->single. FCVTXN (U1,
        // sz 1): double->single, rounding to odd.
        if (u and sz == 0) return error.Undefined;
        const count: u32 = if (scalar) 1 else if (sz == 0) 4 else 2;
        if (scalar and !(u and sz == 1)) return error.Undefined;
        const part: u32 = if (q and !scalar) count else 0;
        var res: u128 = if (q and !scalar) dv else 0;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            if (sz == 0) {
                put(&res, part + i, 16, c.take(sf.convert(sf.F16, F32, @truncate(elem(n, i, 32)), c.modeAhp())));
            } else if (u) {
                put(&res, part + i, 32, roundToOdd(c, elem(n, i, 64)));
            } else {
                put(&res, part + i, 32, c.take(sf.convert(F32, F64, elem(n, i, 64), c.mode)));
            }
        }
        c.set(d, res, q and !scalar);
        return;
    }
    const esize: u32 = if (sz == 1) 64 else 32;
    if (!scalar and sz == 1 and !q) return error.Undefined;
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    const key = (@as(u32, @intFromBool(u)) << 6) | (@as(u32, @intFromBool(a1)) << 5) | op;
    if (scalar) {
        const ok = switch (key) {
            // FCMxx #0, FCVT*S/U, SCVTF/UCVTF, FRECPE, FRECPX, FRSQRTE.
            0b0_1_01100, 0b0_1_01101, 0b0_1_01110, 0b1_1_01100, 0b1_1_01101 => true,
            0b0_0_11010, 0b0_0_11011, 0b0_0_11100, 0b0_0_11101, 0b0_1_11010, 0b0_1_11011, 0b0_1_11101, 0b0_1_11111 => true,
            0b1_0_11010, 0b1_0_11011, 0b1_0_11100, 0b1_0_11101, 0b1_1_11010, 0b1_1_11011, 0b1_1_11101 => true,
            else => false,
        };
        if (!ok) return error.Undefined;
    }
    const ones = mask(esize);
    const zero: u64 = 0;
    var res: u128 = 0;
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const ibits: u8 = @intCast(esize);
        const v: u64 = switch (key) {
            0b0_1_01100 => if (gt(c.fcmp(esize, a, zero, true))) ones else 0, // FCMGT #0
            0b0_1_01101 => if (c.fcmp(esize, a, zero, false) & 0b0100 != 0) ones else 0, // FCMEQ #0
            0b0_1_01110 => if (gt(c.fcmp(esize, zero, a, true))) ones else 0, // FCMLT #0
            0b0_1_01111 => Ctx.fabs(esize, a), // FABS
            0b1_1_01100 => if (ge(c.fcmp(esize, a, zero, true))) ones else 0, // FCMGE #0
            0b1_1_01101 => if (ge(c.fcmp(esize, zero, a, true))) ones else 0, // FCMLE #0
            0b1_1_01111 => Ctx.fneg(esize, a), // FNEG
            0b1_1_11111 => c.fsqrt(esize, a), // FSQRT
            // FRINTN, M (U0 a0), P, Z (U0 a1), A, X (U1 a0), I (U1 a1).
            0b0_0_11000 => c.roundInt(esize, a, .nearest, false, false),
            0b0_0_11001 => c.roundInt(esize, a, .minus, false, false),
            0b0_1_11000 => c.roundInt(esize, a, .plus, false, false),
            0b0_1_11001 => c.roundInt(esize, a, .zero, false, false),
            0b1_0_11000 => c.roundInt(esize, a, .nearest, true, false),
            0b1_0_11001 => c.roundInt(esize, a, c.mode.rmode, false, true),
            0b1_1_11001 => c.roundInt(esize, a, c.mode.rmode, false, false),
            // FCVTNS/NU, MS/MU, AS/AU (a0); PS/PU, ZS/ZU (a1).
            0b0_0_11010 => c.toInt(esize, a, ibits, true, 0, .nearest, false),
            0b1_0_11010 => c.toInt(esize, a, ibits, false, 0, .nearest, false),
            0b0_0_11011 => c.toInt(esize, a, ibits, true, 0, .minus, false),
            0b1_0_11011 => c.toInt(esize, a, ibits, false, 0, .minus, false),
            0b0_0_11100 => c.toInt(esize, a, ibits, true, 0, .nearest, true),
            0b1_0_11100 => c.toInt(esize, a, ibits, false, 0, .nearest, true),
            0b0_1_11010 => c.toInt(esize, a, ibits, true, 0, .plus, false),
            0b1_1_11010 => c.toInt(esize, a, ibits, false, 0, .plus, false),
            0b0_1_11011 => c.toInt(esize, a, ibits, true, 0, .zero, false),
            0b1_1_11011 => c.toInt(esize, a, ibits, false, 0, .zero, false),
            0b0_0_11101 => c.fromInt(esize, if (esize == 32) @as(u64, @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(a))))))) else a, true, 0), // SCVTF
            0b1_0_11101 => c.fromInt(esize, a, false, 0), // UCVTF
            0b0_1_11100 => blk: { // URECPE
                if (esize != 32) return error.Undefined;
                break :blk neon.recpeU32(@truncate(a));
            },
            0b1_1_11100 => blk: { // URSQRTE
                if (esize != 32) return error.Undefined;
                break :blk neon.rsqrteU32(@truncate(a));
            },
            0b0_1_11101 => recpe(c, esize, a), // FRECPE
            0b1_1_11101 => rsqrte(c, esize, a), // FRSQRTE
            0b0_1_11111 => recpx(c, esize, a), // FRECPX (scalar)
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

/// FCVTXN: double to single, rounding to odd (inexact results get their
/// lowest bit set), whatever FPCR's rounding mode.
fn roundToOdd(c: *Ctx, a: u64) u64 {
    var m = c.mode;
    m.rmode = .zero;
    const r = sf.convert(F32, F64, a, m);
    c.fl |= r.flags;
    var v: u64 = r.value;
    if (r.flags & sf.IXC != 0 and !F32.isNan(r.value) and !F32.isInf(r.value)) v |= 1;
    return v;
}

// The reciprocal and square-root estimates (DDI 0487, FPRecipEstimate,
// FPRSqrtEstimate, FPRecpX), at single or double precision.

fn recpe(c: *Ctx, e: u32, a: u64) u64 {
    const fb: u6 = if (e == 64) 52 else 23;
    const eb: u6 = if (e == 64) 11 else 8;
    const bias: i32 = if (e == 64) 1023 else 127;
    const sign = (a >> @intCast(e - 1)) & 1;
    const exp_max: u64 = (@as(u64, 1) << eb) - 1;
    var exp: i32 = @intCast((a >> fb) & exp_max);
    var frac: u64 = a & ((@as(u64, 1) << fb) - 1);
    const s_bits: u64 = sign << @intCast(e - 1);
    if (isNan(e, a)) {
        if (isSnan(e, a)) c.fl |= sf.IOC;
        return quietNan(c, e, a);
    }
    if (isInf(e, a)) return s_bits;
    if (exp == 0 and (frac == 0 or c.mode.fz)) {
        if (frac != 0) c.fl |= sf.IDC;
        c.fl |= sf.DZC;
        return s_bits | (exp_max << fb);
    }
    // Too small to have a representable reciprocal: overflow, by rounding.
    if (exp == 0 and frac >> (fb - 2) == 0) {
        c.fl |= sf.OFC | sf.IXC;
        const to_inf = switch (c.mode.rmode) {
            .nearest => true,
            .plus => sign == 0,
            .minus => sign == 1,
            .zero => false,
        };
        return s_bits | (if (to_inf) exp_max << fb else ((exp_max - 1) << fb) | ((@as(u64, 1) << fb) - 1));
    }
    if (c.mode.fz and exp >= 2 * bias - 1) {
        c.fl |= sf.UFC;
        return s_bits;
    }
    // Normalise a denormal into the 0.5 <= frac < 1 form.
    if (exp == 0) {
        if (frac >> (fb - 1) & 1 == 0) {
            exp = -1;
            frac <<= 2;
        } else frac <<= 1;
        frac &= (@as(u64, 1) << fb) - 1;
    }
    const scaled: u32 = @intCast((@as(u64, 1) << 8) | (frac >> (fb - 8)));
    const est = neon.recipEstimate(scaled); // 256..511: the fraction's top 8 bits
    var res_exp: i32 = 2 * bias - 1 - exp;
    var fraction: u64 = @as(u64, est & 0xff) << (fb - 8);
    if (res_exp == 0) {
        fraction = (@as(u64, 1) << (fb - 1)) | (fraction >> 1);
    } else if (res_exp == -1) {
        fraction = (@as(u64, 1) << (fb - 2)) | (fraction >> 2);
        res_exp = 0;
    }
    return s_bits | (@as(u64, @intCast(res_exp)) << fb) | fraction;
}

fn rsqrte(c: *Ctx, e: u32, a: u64) u64 {
    const fb: u6 = if (e == 64) 52 else 23;
    const eb: u6 = if (e == 64) 11 else 8;
    const bias: i32 = if (e == 64) 1023 else 127;
    const sign = (a >> @intCast(e - 1)) & 1;
    const exp_max: u64 = (@as(u64, 1) << eb) - 1;
    var exp: i32 = @intCast((a >> fb) & exp_max);
    var frac: u64 = a & ((@as(u64, 1) << fb) - 1);
    if (isNan(e, a)) {
        if (isSnan(e, a)) c.fl |= sf.IOC;
        return quietNan(c, e, a);
    }
    if (exp == 0 and (frac == 0 or c.mode.fz)) {
        if (frac != 0) c.fl |= sf.IDC;
        c.fl |= sf.DZC;
        return (sign << @intCast(e - 1)) | (exp_max << fb);
    }
    if (sign == 1) {
        c.fl |= sf.IOC;
        return defaultNan(e);
    }
    if (isInf(e, a)) return 0;
    if (exp == 0) {
        while (frac >> (fb - 1) & 1 == 0) {
            frac <<= 1;
            exp -= 1;
        }
        frac = (frac << 1) & ((@as(u64, 1) << fb) - 1);
    }
    // 9 bits: the exponent's parity, then 8 bits of fraction.
    const scaled: u32 = if (@mod(exp, 2) == 0)
        @intCast((@as(u64, 1) << 8) | (frac >> (fb - 8)))
    else
        @intCast((@as(u64, 1) << 7) | (frac >> (fb - 7)));
    const est = neon.rsqrtEstimate(scaled);
    const res_exp: i32 = @divFloor(3 * bias - 1 - exp, 2);
    return (@as(u64, @intCast(res_exp)) << fb) | (@as(u64, est & 0xff) << (fb - 8));
}

/// FRECPX: the exponent inverted, the fraction zero.
fn recpx(c: *Ctx, e: u32, a: u64) u64 {
    const fb: u6 = if (e == 64) 52 else 23;
    const eb: u6 = if (e == 64) 11 else 8;
    const sign = a & (@as(u64, 1) << @intCast(e - 1));
    const exp_max: u64 = (@as(u64, 1) << eb) - 1;
    const exp = (a >> fb) & exp_max;
    if (isNan(e, a)) {
        if (isSnan(e, a)) c.fl |= sf.IOC;
        return quietNan(c, e, a);
    }
    if (exp == 0) {
        if (a & ((@as(u64, 1) << fb) - 1) != 0 and c.mode.fz) c.fl |= sf.IDC;
        return sign | ((exp_max - 1) << fb);
    }
    return sign | ((~exp & exp_max) << fb);
}

fn isSnan(e: u32, a: u64) bool {
    return if (e == 64) F64.isSnan(a) else F32.isSnan(@truncate(a));
}

fn defaultNan(e: u32) u64 {
    return if (e == 64) F64.default_nan else F32.default_nan;
}

fn quietNan(c: *Ctx, e: u32, a: u64) u64 {
    if (c.mode.dn) return defaultNan(e);
    return a | (if (e == 64) @as(u64, 1) << 51 else 1 << 22);
}

// -- across lanes, pairwise (scalar) -------------------------------------------------

fn acrossLanes(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const op = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    if (op == 0b01100 or op == 0b01111) {
        // FMAXNMV/FMINNMV, FMAXV/FMINV: single precision, 4 lanes, as a
        // tree (pairs, then the pair of results).
        if (!u or !q or bit(x, 22) != 0) return error.Undefined;
        const min = bit(x, 23) == 1;
        const f = struct {
            fn red(cc: *Ctx, nm: bool, mn: bool, a: u64, b: u64) u64 {
                return if (nm) (if (mn) cc.fminnm(32, a, b) else cc.fmaxnm(32, a, b)) else (if (mn) cc.fmin(32, a, b) else cc.fmax(32, a, b));
            }
        }.red;
        const nm = op == 0b01100;
        const lo = f(c, nm, min, elem(n, 0, 32), elem(n, 1, 32));
        const hi = f(c, nm, min, elem(n, 2, 32), elem(n, 3, 32));
        c.set(d, f(c, nm, min, lo, hi), false);
        return;
    }
    const esize: u32 = @as(u32, 8) << @intCast(size);
    if (size == 3 or (size == 2 and !q)) return error.Undefined;
    const elements: u32 = (if (q) @as(u32, 128) else 64) / esize;
    switch (op) {
        0b00011 => { // SADDLV/UADDLV
            var s: i128 = 0;
            for (0..elements) |k| s += num(elem(n, @intCast(k), esize), esize, u);
            c.set(d, trunc(s) & mask(2 * esize), false);
        },
        0b01010, 0b11010 => { // SMAXV/UMAXV, SMINV/UMINV
            var best = elem(n, 0, esize);
            for (1..elements) |k| {
                const v = elem(n, @intCast(k), esize);
                const better = if (op == 0b01010) num(v, esize, u) > num(best, esize, u) else num(v, esize, u) < num(best, esize, u);
                if (better) best = v;
            }
            c.set(d, best, false);
        },
        0b11011 => { // ADDV
            if (u) return error.Undefined;
            var s: u64 = 0;
            for (0..elements) |k| s +%= elem(n, @intCast(k), esize);
            c.set(d, s & mask(esize), false);
        },
        else => return error.Undefined,
    }
}

/// ADDP (scalar, the two doublewords) and the FP pairwise reductions of a
/// pair: FMAXNMP, FADDP, FMAXP, FMINNMP, FMINP.
fn pairwiseScalar(c: *Ctx, x: u32) Error!void {
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const op = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    if (!u) {
        if (op != 0b11011 or size != 3) return error.Undefined;
        c.set(d, elem(n, 0, 64) +% elem(n, 1, 64), false);
        return;
    }
    const esize: u32 = if (bit(x, 22) == 1) 64 else 32;
    const a = elem(n, 0, esize);
    const b = elem(n, 1, esize);
    const min = bit(x, 23) == 1;
    const v = switch (op) {
        0b01100 => if (min) c.fminnm(esize, a, b) else c.fmaxnm(esize, a, b),
        0b01101 => if (min) return error.Undefined else c.fadd(esize, a, b),
        0b01111 => if (min) c.fmin(esize, a, b) else c.fmax(esize, a, b),
        else => return error.Undefined,
    };
    c.set(d, v, false);
}

// -- copy, permute, extract, table lookup ----------------------------------------

fn copy(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const op = bit(x, 29);
    const imm5 = bits(x, 20, 16);
    const imm4 = bits(x, 14, 11);
    const d = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const size: u32 = @ctz(imm5 | 0x20);
    if (size > 3) return error.Undefined;
    const esize: u32 = @as(u32, 8) << @intCast(size);
    const index = imm5 >> @intCast(size + 1);
    if (op == 1) {
        // INS (element): Vd[index] = Vn[imm4 >> size].
        var res = c.get(d);
        put(&res, index, esize, elem(c.get(rn), imm4 >> @intCast(size), esize));
        c.set(d, res, true);
        return;
    }
    switch (imm4) {
        0b0000 => { // DUP (element)
            if (size == 3 and !q) return error.Undefined;
            const v = elem(c.get(rn), index, esize);
            var res: u128 = 0;
            for (0..(if (q) @as(u32, 128) else 64) / esize) |k| put(&res, @intCast(k), esize, v);
            c.set(d, res, q);
        },
        // DUP (general), INS (general), SMOV, UMOV move to and from the
        // general registers: lifted, not here.
        else => return error.Undefined,
    }
}

fn permute(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const size = bits(x, 23, 22);
    if (size == 3 and !q) return error.Undefined;
    const esize: u32 = @as(u32, 8) << @intCast(size);
    const elements: u32 = (if (q) @as(u32, 128) else 64) / esize;
    const n = c.get(bits(x, 9, 5));
    const m = c.get(bits(x, 20, 16));
    const op = bits(x, 14, 12);
    const part: u32 = op >> 2; // 1, 2
    var res: u128 = 0;
    const half = elements / 2;
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const v: u64 = switch (op & 3) {
            1 => blk: { // UZP1/UZP2
                const j = 2 * i + part;
                break :blk if (j < elements) elem(n, j, esize) else elem(m, j - elements, esize);
            },
            2 => blk: { // TRN1/TRN2
                const pair = i / 2;
                break :blk if (i % 2 == 0) elem(n, 2 * pair + part, esize) else elem(m, 2 * pair + part, esize);
            },
            3 => blk: { // ZIP1/ZIP2
                const base = part * half;
                break :blk if (i % 2 == 0) elem(n, base + i / 2, esize) else elem(m, base + i / 2, esize);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(bits(x, 4, 0), res, q);
}

fn extract(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const imm4 = bits(x, 14, 11);
    if (!q and imm4 >= 8) return error.Undefined;
    const n = c.get(bits(x, 9, 5));
    const m = c.get(bits(x, 20, 16));
    const bytes: u32 = if (q) 16 else 8;
    var res: u128 = 0;
    for (0..bytes) |k| {
        const i: u32 = @intCast(k) ;
        const j = i + imm4;
        put(&res, i, 8, if (j < bytes) elem(n, j, 8) else elem(m, j - bytes, 8));
    }
    c.set(bits(x, 4, 0), res, q);
}

fn tableLookup(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const len = bits(x, 14, 13) + 1;
    const tbx = bit(x, 12) == 1;
    const rn = bits(x, 9, 5);
    const d = bits(x, 4, 0);
    var table: [64]u8 = undefined;
    for (0..len) |r| {
        const v = c.get(@intCast((rn + r) % 32));
        for (0..16) |j| table[r * 16 + j] = @truncate(v >> @intCast(8 * j));
    }
    const idx = c.get(bits(x, 20, 16));
    const old = c.get(d);
    var res: u128 = 0;
    for (0..(if (q) @as(u32, 16) else 8)) |k| {
        const i: u32 = @intCast(k);
        const ix = elem(idx, i, 8);
        put(&res, i, 8, if (ix < 16 * len) table[@intCast(ix)] else if (tbx) elem(old, i, 8) else 0);
    }
    c.set(d, res, q);
}

// -- modified immediate, shift by immediate ---------------------------------------------

fn modifiedImmediate(c: *Ctx, x: u32) Error!void {
    const q = bit(x, 30) == 1;
    const op = bit(x, 29);
    const cmode = bits(x, 15, 12);
    const imm8 = (bits(x, 18, 16) << 5) | bits(x, 9, 5);
    const d = bits(x, 4, 0);
    if (bit(x, 11) != 0) return error.Undefined; // o2: FMOV (half) is ARMv8.2
    var imm64: u64 = undefined;
    if (cmode == 0b1111) {
        // FMOV (vector, immediate): single (op 0) or double (op 1, Q set).
        if (op == 1) {
            if (!q) return error.Undefined;
            imm64 = @import("fp.zig").expandImm(imm8, true);
        } else {
            const s = @import("fp.zig").expandImm(imm8, false);
            imm64 = s | (s << 32);
        }
    } else if (cmode == 0b1110 and op == 1) {
        // MOVI (64-bit): each bit of imm8 a byte of ones or zeros.
        imm64 = 0;
        for (0..8) |k| {
            if ((imm8 >> @intCast(k)) & 1 != 0) imm64 |= @as(u64, 0xff) << @intCast(8 * k);
        }
    } else {
        imm64 = expandImm(cmode, imm8);
    }
    const imm: u128 = (@as(u128, imm64) << 64) | imm64;
    const dv = c.get(d);
    // ORR/BIC for the shifted 16- and 32-bit forms (cmode 10x1, 0xx1).
    const logic = cmode & 1 == 1 and cmode < 0b1100;
    const res: u128 = if (logic)
        (if (op == 0) dv | imm else dv & ~imm)
    else if (op == 1 and cmode != 0b1110 and cmode != 0b1111)
        ~imm // MVNI
    else
        imm;
    c.set(d, res, q);
}

/// AdvSIMDExpandImm for the integer forms.
fn expandImm(cmode: u32, imm8: u32) u64 {
    const v: u64 = imm8;
    const rep32 = struct {
        fn f(w: u64) u64 {
            return (w << 32) | w;
        }
    }.f;
    const rep16 = struct {
        fn f(w: u64) u64 {
            return w | (w << 16) | (w << 32) | (w << 48);
        }
    }.f;
    return switch (cmode >> 1) {
        0 => rep32(v),
        1 => rep32(v << 8),
        2 => rep32(v << 16),
        3 => rep32(v << 24),
        4 => rep16(v),
        5 => rep16(v << 8),
        6 => if (cmode & 1 == 0) rep32((v << 8) | 0xff) else rep32((v << 16) | 0xffff),
        else => blk: {
            var b: u64 = 0;
            for (0..8) |k| b |= v << @intCast(8 * k);
            break :blk b;
        },
    };
}

fn shiftImmediate(c: *Ctx, x: u32, scalar: bool) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const immh = bits(x, 22, 19);
    const immhb = bits(x, 22, 16);
    const op = bits(x, 15, 11);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    const dv = c.get(d);
    const hsb: u32 = 31 - @clz(immh);
    const esize: u32 = @as(u32, 8) << @intCast(hsb);
    const rshift: u32 = 2 * esize - immhb;
    const lshift: u32 = immhb - esize;
    const narrow = op >= 0b10000 and op <= 0b10011;
    const long = op == 0b10100;
    if (narrow or long) {
        if (immh >= 8) return error.Undefined;
        if (long and scalar) return error.Undefined;
    } else if (!scalar and immh >= 8 and !q) return error.Undefined;
    if (scalar and !narrow) {
        // Most scalar forms are 64-bit only; the saturating left shifts
        // and the FP conversions take any size.
        const any = op == 0b01100 or op == 0b01110 or op == 0b11100 or op == 0b11111;
        if (!any and immh < 8) return error.Undefined;
    }
    var res: u128 = 0;
    if (narrow) {
        // SHRN/RSHRN (U0 100x) and SQSHRUN/SQRSHRUN (U1 100x); SQSHRN/
        // SQRSHRN (U0 101x) and UQSHRN/UQRSHRN (U1 101x). Into the low or
        // (2) the high half.
        const plain = op <= 0b10001 and !u;
        if (scalar and plain) return error.Undefined;
        const wide = 2 * esize;
        const count: u32 = if (scalar) 1 else 64 / esize;
        const part: u32 = if (q and !scalar) count else 0;
        res = if (q and !scalar) dv else 0;
        const round = op & 1 == 1;
        // The source is signed except for SHRN (raw bits) and UQSHRN.
        const src_unsigned = plain or (op >= 0b10010 and u);
        const rnd: i128 = if (round) @as(i128, 1) << @intCast(rshift - 1) else 0;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            const shifted = (num(elem(n, i, wide), wide, src_unsigned) + rnd) >> @intCast(rshift);
            const v: u64 = if (plain)
                trunc(shifted)
            else if (op <= 0b10001)
                c.sat(shifted, esize, true) // SQSHRUN: signed in, unsigned out
            else
                c.sat(shifted, esize, u);
            put(&res, part + i, esize, v);
        }
        c.set(d, res, q and !scalar);
        return;
    }
    if (long) {
        // SSHLL/USHLL (SXTL/UXTL with shift 0), the 2 forms from the top.
        const wide = 2 * esize;
        const count = 64 / esize;
        const part: u32 = if (q) count else 0;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            put(&res, i, wide, trunc(num(elem(n, part + i, esize), esize, u) << @intCast(lshift)));
        }
        c.set(d, res, true);
        return;
    }
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const old = elem(dv, i, esize);
        const v: u64 = switch (op) {
            0b00000, 0b00010, 0b00100, 0b00110 => blk: { // SSHR/USHR, SSRA, SRSHR, SRSRA
                const round = op & 0b100 != 0;
                const rnd: i128 = if (round) @as(i128, 1) << @intCast(rshift - 1) else 0;
                const r = (num(a, esize, u) + rnd) >> @intCast(rshift);
                const acc: i128 = if (op & 0b010 != 0) @as(i128, old) else 0;
                break :blk trunc(r + acc);
            },
            0b01000 => blk: { // SRI
                if (!u) return error.Undefined;
                if (rshift == esize) break :blk old;
                const keep = ~(mask(esize) >> @intCast(rshift)) & mask(esize);
                break :blk (old & keep) | (a >> @intCast(rshift));
            },
            0b01010 => blk: { // SHL / SLI
                const shifted = (a << @intCast(lshift)) & mask(esize);
                if (!u) break :blk shifted;
                // The destination's bits below the shift stay (none at 0).
                const keep = if (lshift == 0) 0 else mask(esize) >> @intCast(esize - lshift);
                break :blk (old & keep) | shifted;
            },
            0b01100 => blk: { // SQSHLU
                if (!u) return error.Undefined;
                break :blk c.sat(sx(a, esize) << @intCast(lshift), esize, true);
            },
            0b01110 => c.sat(num(a, esize, u) << @intCast(lshift), esize, u), // SQSHL/UQSHL
            0b11100 => blk: { // SCVTF/UCVTF (fixed point)
                if (esize < 32) return error.Undefined;
                const v = if (!u and esize == 32) @as(u64, @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(a))))))) else a;
                break :blk c.fromInt(esize, v, !u, @intCast(rshift));
            },
            0b11111 => blk: { // FCVTZS/FCVTZU (fixed point)
                if (esize < 32) return error.Undefined;
                break :blk c.toInt(esize, a, @intCast(esize), !u, @intCast(rshift), .zero, false);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

// -- by element --------------------------------------------------------------------

fn byElement(c: *Ctx, x: u32, scalar: bool) Error!void {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29) == 1;
    const size = bits(x, 23, 22);
    const l = bit(x, 21);
    const m4 = bit(x, 20);
    const op = bits(x, 15, 12);
    const h = bit(x, 11);
    const d = bits(x, 4, 0);
    const n = c.get(bits(x, 9, 5));
    const dv = c.get(d);
    const fp_op = op == 0b0001 or op == 0b0101 or op == 0b1001;
    if (fp_op) {
        // FMLA, FMLS, FMUL (U0) / FMULX (U1, 1001); size<1> must be 1.
        if (size < 2) return error.Undefined;
        if (u and op != 0b1001) return error.Undefined;
        const sz = bit(x, 22);
        const esize: u32 = if (sz == 1) 64 else 32;
        if (sz == 1 and (l == 1 or (!q and !scalar))) return error.Undefined;
        const index: u32 = if (sz == 1) h else (h << 1) | l;
        const rm = (m4 << 4) | bits(x, 19, 16);
        const b = elem(c.get(rm), index, esize);
        const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
        var res: u128 = 0;
        for (0..elements) |k| {
            const i: u32 = @intCast(k);
            const a = elem(n, i, esize);
            const v = switch (op) {
                0b0001 => c.fmla(esize, elem(dv, i, esize), a, b),
                0b0101 => c.fmla(esize, elem(dv, i, esize), Ctx.fneg(esize, a), b),
                else => if (u) c.fmulx(esize, a, b) else c.fmul(esize, a, b),
            };
            put(&res, i, esize, v);
        }
        c.set(d, res, q and !scalar);
        return;
    }
    if (size == 0 or size == 3) return error.Undefined;
    const esize: u32 = @as(u32, 8) << @intCast(size);
    const index: u32 = if (size == 1) (h << 2) | (l << 1) | m4 else (h << 1) | l;
    const rm: u32 = if (size == 1) bits(x, 19, 16) else (m4 << 4) | bits(x, 19, 16);
    const b = elem(c.get(rm), index, esize);
    const wide = 2 * esize;
    const long = switch (op) {
        0b0010, 0b0011, 0b0110, 0b0111, 0b1010, 0b1011 => true,
        else => false,
    };
    if (scalar) {
        const ok = switch (op) {
            0b0011, 0b0111, 0b1011 => !u, // SQDMLAL, SQDMLSL, SQDMULL
            0b1100, 0b1101 => !u, // SQDMULH, SQRDMULH
            else => false,
        };
        if (!ok) return error.Undefined;
    }
    var res: u128 = 0;
    if (long) {
        const count: u32 = if (scalar) 1 else 64 / esize;
        const part: u32 = if (q and !scalar) count else 0;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            const an = num(elem(n, part + i, esize), esize, u);
            const bn = num(b, esize, u);
            const acc = num(elem(dv, i, wide), wide, u);
            const v: u64 = switch (op) {
                0b0010 => trunc(acc + an * bn), // SMLAL/UMLAL
                0b0110 => trunc(acc - an * bn), // SMLSL/UMLSL
                0b1010 => trunc(an * bn), // SMULL/UMULL
                0b0011, 0b0111, 0b1011 => blk: { // SQDMLAL, SQDMLSL, SQDMULL
                    if (u) return error.Undefined;
                    const p = sx(c.sat(2 * an * bn, wide, false), wide);
                    const accs = sx(elem(dv, i, wide), wide);
                    break :blk switch (op) {
                        0b0011 => c.sat(accs + p, wide, false),
                        0b0111 => c.sat(accs - p, wide, false),
                        else => trunc(p),
                    };
                },
                else => unreachable,
            };
            put(&res, i, wide, v);
        }
        c.set(d, res, !scalar or wide == 128);
        return;
    }
    const elements: u32 = if (scalar) 1 else (if (q) @as(u32, 128) else 64) / esize;
    for (0..elements) |k| {
        const i: u32 = @intCast(k);
        const a = elem(n, i, esize);
        const v: u64 = switch (op) {
            0b1000 => if (u) return error.Undefined else a *% b, // MUL
            0b0000 => if (!u) return error.Undefined else elem(dv, i, esize) +% a *% b, // MLA
            0b0100 => if (!u) return error.Undefined else elem(dv, i, esize) -% a *% b, // MLS
            0b1100, 0b1101 => blk: { // SQDMULH, SQRDMULH
                if (u) return error.Undefined;
                const prod = 2 * sx(a, esize) * sx(b, esize);
                const rnd: i128 = if (op == 0b1101) @as(i128, 1) << @intCast(esize - 1) else 0;
                break :blk c.sat((prod + rnd) >> @intCast(esize), esize, false);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    c.set(d, res, q and !scalar);
}

test "every Advanced SIMD encoding runs or is UNDEFINED, without a panic" {
    // Guest-controlled input: random words across the vector and scalar
    // spaces, random registers and FPCR. A Debug build checks every cast.
    var prng = std.Random.DefaultPrng.init(0x5eed_a64);
    const rnd = prng.random();
    var r: [64]u64 = undefined;
    var fpsr: u32 = 0;
    var i: u32 = 0;
    while (i < 400_000) : (i += 1) {
        for (&r) |*w| w.* = rnd.int(u64);
        var x = rnd.int(u32);
        x = if (i % 4 == 0)
            (x & 0x7fff_ffff) | (1 << 30) | (0b1111 << 25) // scalar
        else
            (x & 0x7fff_ffff & ~@as(u32, 0xf << 25)) | (0b0111 << 25); // vector
        const fpcr = @as(u32, rnd.int(u5)) << 22;
        exec(x, &r, fpcr, &fpsr) catch {};
    }
}
