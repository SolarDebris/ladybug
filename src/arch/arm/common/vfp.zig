//! The VFP floating-point instruction set: decoding (T32 encodings, which
//! A32 shares bit for bit in the low 28 bits) and execution against a
//! register file and FPSCR, on top of `softfloat.zig`.
//!
//! Shared by the ARM profiles. The M profile (FPv4-SP, FPv5) uses it now;
//! the A profile's VFPv3/v4 and the scalar half of NEON will reuse it. A
//! profile supplies the register file as 32-bit words -- S<n> is word n and
//! D<n> is words 2n (low) and 2n+1 (high), which is how every ARM profile
//! aliases them -- and says which features it has.
//!
//! Loads, stores and core-register moves are decoded here but lifted as IR
//! (they are memory and register traffic the engine must see); the
//! arithmetic, conversions and compares go through `exec`.

const std = @import("std");
const sf = @import("../../../ir/softfloat.zig");
const F32 = sf.F32;
const F64 = sf.F64;
const F16 = sf.F16;

/// What the implementation has.
pub const Features = struct {
    /// Double precision (FPv5-DP; VFPv3/4 on A-profile).
    double: bool = false,
    /// The FPv5 / ARMv8 additions: VSEL, VMAXNM/VMINNM, VRINT*, VCVTA/N/P/M.
    v8: bool = false,
    /// 32 double registers (A-profile VFPv3-D32); otherwise D0-D15, and an
    /// encoding naming D16-D31 is UNDEFINED.
    d32: bool = false,
    /// Advanced SIMD (NEON), on the same register file.
    neon: bool = false,
    /// What QEMU's `-cpu max` adds to ARMv8's AArch32 (PLAN.md M30 CV-3):
    /// half-precision arithmetic (FEAT_FP16: the scalar forms in
    /// coprocessor 9's encodings, VMOV/VLDR/VSTR of a half, VMOVX, VINS,
    /// and Advanced SIMD's .f16 forms), JSCVT (VJCVT), BF16 (VCVTB/T.BF16
    /// and the Advanced SIMD forms), and the Advanced SIMD RDM, DotProd,
    /// FHM, FCMA and I8MM instructions; SB on the core. Needs `v8`.
    max: bool = false,
    /// VFPv3 without the half-precision extension: MVFR1's SIMDFMAC and
    /// FPHP zero, so VFMA/VFMS/VFNMA/VFNMS and VCVTB/VCVTT to or from a
    /// half are UNDEFINED (QEMU's aa32_simdfmac and aa32_fp16_spconv). The
    /// Cortex-R5F's (PLAN.md M33 FT-2); every other core has both.
    vfpv3: bool = false,
};

pub const Op = enum {
    // Three-operand arithmetic: d = n op m (the MACs accumulate into d).
    vmla,
    vmls,
    vnmla,
    vnmls,
    vmul,
    vnmul,
    vadd,
    vsub,
    vdiv,
    vfma,
    vfms,
    vfnma,
    vfnms,
    // FPv5.
    vmaxnm,
    vminnm,
    /// d = cond ? n : m; `imm` is the condition (0 eq, 1 vs, 2 ge, 3 gt).
    vsel,
    // Two-operand: d = f(m).
    vmov_imm, // d = imm (already expanded, in `imm`/`imm64`)
    vmov,
    vabs,
    vneg,
    vsqrt,
    /// Compare d with m (or with +0.0), setting FPSCR.NZCV.
    vcmp,
    vcmpe,
    vcmp_zero,
    vcmpe_zero,
    /// Between single and double: d (other size) = m (`dp` is the source).
    vcvt_ds,
    /// Half <-> single/double, the bottom (`top` false) or top half of Sd/Sm.
    vcvt_from_f16,
    vcvt_to_f16,
    /// Integer (in Sm) to float: `signed`.
    vcvt_from_int,
    /// Float to integer (in Sd): `signed`; `rmode` null = FPSCR (VCVTR),
    /// else that mode (VCVT: toward zero; VCVTA/N/P/M).
    vcvt_to_int,
    /// Fixed point, in place in d: `imm` fraction bits, `fixed_bits` 16/32.
    vcvt_from_fixed,
    vcvt_to_fixed,
    /// Round to integral: `rmode` null = FPSCR; `exact` raises inexact.
    vrint,
    // FEAT_FP16 (`max`): Sd = Sm's top half (zero-extended); Sd's top half
    // = Sm's bottom half, Sd's bottom half kept.
    vmovx,
    vins,
    /// JSCVT: Sd = the double Dm as a JavaScript int32 (toward zero,
    /// modulo 2^32); FPSCR.NZCV = 0Z00, Z when exact.
    vjcvt,
    /// BF16: the single Sm to bfloat16, into the bottom (`top` false) or
    /// top half of Sd.
    vcvt_to_bf16,
};

pub const Insn = struct {
    op: Op,
    /// Double precision (the operand size; for vcvt_ds the source size).
    dp: bool = false,
    /// Half precision (FEAT_FP16, coprocessor 9): the operands are S
    /// registers' bottom halves, the result written zero-extended.
    hp: bool = false,
    /// Register numbers in their size: S0-S31 or D0-D31.
    d: u8 = 0,
    n: u8 = 0,
    m: u8 = 0,
    imm: u32 = 0,
    imm64: u64 = 0,
    signed: bool = false,
    top: bool = false,
    exact: bool = false,
    ties_away: bool = false,
    rmode: ?sf.RMode = null,
    fixed_bits: u8 = 32,
};

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    const width = hi - lo + 1;
    return (x >> lo) & ((@as(u32, 1) << width) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

/// Sn from a 4-bit field and its extra bit (Vx:X), Dn from X:Vx.
fn sreg(v: u32, x: u32) u8 {
    return @intCast((v << 1) | x);
}
fn dreg(v: u32, x: u32) u8 {
    return @intCast((x << 4) | v);
}

/// VFPExpandImm(N = 16): the 8-bit modified immediate as a half.
pub fn expandImmHalf(imm8: u32) u32 {
    const b6 = bit(imm8, 6);
    const exp: u32 = ((b6 ^ 1) << 4) | (if (b6 == 1) @as(u32, 0b11) << 2 else 0) | bits(imm8, 5, 4);
    return (bit(imm8, 7) << 15) | (exp << 10) | (bits(imm8, 3, 0) << 6);
}

/// VFPExpandImm: the 8-bit modified immediate as a single or double.
pub fn expandImm(imm8: u32, dp: bool) u64 {
    const sign: u64 = bit(imm8, 7);
    const b6: u64 = bit(imm8, 6);
    if (!dp) {
        const exp: u64 = ((b6 ^ 1) << 7) | (if (b6 == 1) @as(u64, 0x1f) << 2 else 0) | bits(imm8, 5, 4);
        return (sign << 31) | (exp << 23) | (@as(u64, bits(imm8, 3, 0)) << 19);
    }
    const exp: u64 = ((b6 ^ 1) << 10) | (if (b6 == 1) @as(u64, 0xff) << 2 else 0) | bits(imm8, 5, 4);
    return (sign << 63) | (exp << 52) | (@as(u64, bits(imm8, 3, 0)) << 48);
}

/// Decode a VFP data-processing encoding (the `1110 1110` space, and FPv5's
/// `1111 1110` space). Null: not a VFP data-processing instruction, or not
/// one this implementation has -- the caller makes that UNDEFINED.
pub fn decodeDataProcessing(hw1: u32, hw2: u32, f: Features) ?Insn {
    const i = decodeDpRaw(hw1, hw2, f) orelse return null;
    if (!f.d32 and !regsFit(i)) return null;
    return i;
}

/// Do the double registers the instruction uses exist on a D16 FPU?
fn regsFit(i: Insn) bool {
    const three = switch (i.op) {
        .vmla, .vmls, .vnmla, .vnmls, .vmul, .vnmul, .vadd, .vsub, .vdiv, .vfma, .vfms, .vfnma, .vfnms, .vmaxnm, .vminnm, .vsel => true,
        else => false,
    };
    // Which operands are double registers (conversions mix sizes).
    const d_is_d = i.dp and switch (i.op) {
        .vcvt_to_int, .vcvt_to_f16, .vjcvt => false,
        .vcvt_ds => false, // double source -> single destination
        else => true,
    } or (!i.dp and i.op == .vcvt_ds);
    const m_is_d = i.dp and switch (i.op) {
        .vcvt_from_int, .vcvt_from_f16, .vmov_imm, .vcmp_zero, .vcmpe_zero => false,
        else => true,
    };
    if (d_is_d and i.d >= 16) return false;
    if (m_is_d and i.m >= 16) return false;
    if (three and i.dp and i.n >= 16) return false;
    return true;
}

fn decodeDpRaw(hw1: u32, hw2: u32, f: Features) ?Insn {
    if (bit(hw2, 4) != 0) return null;
    // Coprocessor 9 is half precision (FEAT_FP16, `max`); 10 single, 11 double.
    const hp = bits(hw2, 11, 8) == 0b1001;
    if (hp and !f.max) return null;
    if (!hp and bits(hw2, 11, 9) != 0b101) return null;
    const dp = !hp and bit(hw2, 8) == 1;
    if (dp and !f.double) return null;
    const D = bit(hw1, 6);
    const N = bit(hw2, 7);
    const M = bit(hw2, 5);
    const Vd = bits(hw2, 15, 12);
    const Vn = bits(hw1, 3, 0);
    const Vm = bits(hw2, 3, 0);
    var i = Insn{
        .op = .vmov,
        .dp = dp,
        .hp = hp,
        .d = if (dp) dreg(Vd, D) else sreg(Vd, D),
        .n = if (dp) dreg(Vn, N) else sreg(Vn, N),
        .m = if (dp) dreg(Vm, M) else sreg(Vm, M),
    };

    if (bits(hw1, 15, 8) == 0xfe) {
        // FPv5 unconditional forms.
        if (!f.v8) return null;
        if (bit(hw1, 7) == 0) {
            if (bit(hw2, 6) != 0) return null;
            i.op = .vsel;
            i.imm = bits(hw1, 5, 4);
            return i;
        }
        switch (bits(hw1, 5, 4)) {
            0b00 => {
                i.op = if (bit(hw2, 6) == 0) .vmaxnm else .vminnm;
                return i;
            },
            0b11 => {
                // VMOVX / VINS (FEAT_FP16): 1111 1110 1.11 0000 .... 1010 x1.0 ....,
                // in the single-precision encoding.
                if (bits(hw1, 3, 0) == 0) {
                    if (!f.max or hp or dp or bit(hw2, 6) != 1) return null;
                    i.op = if (bit(hw2, 7) == 0) .vmovx else .vins;
                    return i;
                }
                const rm: u2 = @intCast(bits(hw1, 1, 0));
                const mode: sf.RMode = switch (rm) {
                    0 => .nearest, // A: ties away
                    1 => .nearest,
                    2 => .plus,
                    3 => .minus,
                };
                if (bit(hw2, 6) != 1) return null;
                if (bits(hw1, 3, 2) == 0b10) {
                    if (bit(hw2, 7) != 0) return null;
                    i.op = .vrint;
                    i.rmode = mode;
                    i.ties_away = rm == 0;
                    return i;
                }
                if (bits(hw1, 3, 2) == 0b11) {
                    i.op = .vcvt_to_int;
                    i.signed = bit(hw2, 7) == 1;
                    i.rmode = mode;
                    i.ties_away = rm == 0;
                    i.d = sreg(Vd, D); // the result is always an S register
                    return i;
                }
                return null;
            },
            else => return null,
        }
    }

    const opc1 = bits(hw1, 7, 4) & 0b1011;
    const op6 = bit(hw2, 6);
    switch (opc1) {
        0b0000 => i.op = if (op6 == 0) .vmla else .vmls,
        0b0001 => i.op = if (op6 == 0) .vnmls else .vnmla,
        0b0010 => i.op = if (op6 == 0) .vmul else .vnmul,
        0b0011 => i.op = if (op6 == 0) .vadd else .vsub,
        0b1000 => {
            if (op6 != 0) return null;
            i.op = .vdiv;
        },
        0b1001 => {
            if (f.vfpv3) return null;
            i.op = if (op6 == 0) .vfnms else .vfnma;
        },
        0b1010 => {
            if (f.vfpv3) return null;
            i.op = if (op6 == 0) .vfma else .vfms;
        },
        0b1011 => return other(hw1, hw2, i, f),
        else => return null,
    }
    return i;
}

/// The two-operand "other" group (opc1 = 1x11).
fn other(hw1: u32, hw2: u32, base: Insn, f: Features) ?Insn {
    var i = base;
    const opc2 = bits(hw1, 3, 0);
    const opc3 = bits(hw2, 7, 6);
    const D = bit(hw1, 6);
    const Vd = bits(hw2, 15, 12);
    const M = bit(hw2, 5);
    const Vm = bits(hw2, 3, 0);
    if (opc3 & 1 == 0) {
        // VMOV (immediate). Bits 7:6... opc3[0] = 0; hw2 bits 5,4 must be 0.
        if (bits(hw2, 7, 4) != 0) return null;
        i.op = .vmov_imm;
        i.imm64 = if (i.hp) expandImmHalf((opc2 << 4) | Vm) else expandImm((opc2 << 4) | Vm, i.dp);
        return i;
    }
    const hi = opc3 == 0b11; // opc3<1>
    if (i.hp) switch (opc2) {
        // Half precision has no register VMOV, no VCVTB/T to or from a
        // half (bfloat16's VCVTB/T are here instead), no VCVT between
        // sizes (QEMU's vfp.decode).
        0b0000 => if (!hi) return null,
        0b0010 => return null,
        0b0011 => {
            i.op = .vcvt_to_bf16;
            i.top = hi;
            i.m = sreg(Vm, M);
            return i;
        },
        0b0111 => if (hi) return null,
        0b1001 => return null,
        else => {},
    };
    switch (opc2) {
        0b0000 => i.op = if (hi) .vabs else .vmov,
        0b0001 => i.op = if (hi) .vsqrt else .vneg,
        0b0010, 0b0011 => {
            // VCVTB/VCVTT: half <-> single (or double, FPv5-DP).
            if (i.dp and !f.v8) return null;
            if (f.vfpv3) return null;
            i.top = hi;
            if (opc2 == 0b0010) {
                i.op = .vcvt_from_f16;
                i.m = sreg(Vm, M); // the half lives in an S register
            } else {
                i.op = .vcvt_to_f16;
                i.d = sreg(Vd, D);
            }
        },
        0b0100 => i.op = if (hi) .vcmpe else .vcmp,
        0b0101 => {
            if (bits(hw2, 5, 5) != 0 or Vm != 0) return null;
            i.op = if (hi) .vcmpe_zero else .vcmp_zero;
        },
        0b0110 => {
            if (!f.v8) return null;
            i.op = .vrint;
            i.rmode = if (hi) .zero else null; // VRINTZ / VRINTR
        },
        0b0111 => {
            if (!hi) {
                if (!f.v8) return null;
                i.op = .vrint;
                i.exact = true; // VRINTX
            } else {
                // VCVT between single and double: needs double precision.
                if (!f.double) return null;
                i.op = .vcvt_ds;
                if (i.dp) {
                    i.d = sreg(Vd, D); // double -> single
                } else {
                    i.d = dreg(Vd, D); // single -> double
                }
            }
        },
        0b1000 => {
            i.op = .vcvt_from_int;
            i.signed = hi;
            i.m = sreg(Vm, M); // the integer is in an S register
        },
        0b1001 => {
            // VJCVT (JSCVT, `max`): a double to an S register.
            if (!f.max or !i.dp or !hi) return null;
            i.op = .vjcvt;
            i.d = sreg(Vd, D);
        },
        0b1010, 0b1011, 0b1110, 0b1111 => {
            // VCVT between floating point and fixed point, in place.
            const to_fixed = bit(opc2, 2) == 1;
            const unsigned = bit(opc2, 0) == 1;
            const size: u8 = if (hi) 32 else 16; // sx
            const imm5 = (Vm << 1) | M;
            if (imm5 > size) return null;
            i.op = if (to_fixed) .vcvt_to_fixed else .vcvt_from_fixed;
            i.signed = !unsigned;
            i.fixed_bits = size;
            i.imm = size - @as(u8, @intCast(imm5));
            i.m = i.d;
        },
        0b1100, 0b1101 => {
            i.op = .vcvt_to_int;
            i.signed = opc2 == 0b1101;
            i.rmode = if (hi) .zero else null;
            i.d = sreg(Vd, D);
        },
        else => return null,
    }
    return i;
}

// -- execution ------------------------------------------------------------------

/// The register file as 32-bit words: S<n> = w[n], D<n> = w[2n] | w[2n+1] << 32.
pub const Regs = struct {
    w: []u32,

    pub fn s(self: Regs, n: u8) u32 {
        return self.w[n];
    }
    pub fn setS(self: Regs, n: u8, v: u32) void {
        self.w[n] = v;
    }
    pub fn d(self: Regs, n: u8) u64 {
        return @as(u64, self.w[2 * @as(usize, n)]) | (@as(u64, self.w[2 * @as(usize, n) + 1]) << 32);
    }
    pub fn setD(self: Regs, n: u8, v: u64) void {
        self.w[2 * @as(usize, n)] = @truncate(v);
        self.w[2 * @as(usize, n) + 1] = @truncate(v >> 32);
    }
};

/// Execute a data-processing instruction. `nzcv` is the APSR flags (for
/// VSEL). Updates the register file and FPSCR (flags, and NZCV for a
/// compare).
pub fn exec(i: Insn, r: Regs, fpscr: *u32, nzcv: u4) void {
    const mode = sf.Mode.fromFpscr(fpscr.*);
    var flags: u32 = 0;
    if (i.dp) {
        execSized(F64, i, r, mode, &flags, fpscr, nzcv);
    } else {
        execSized(F32, i, r, mode, &flags, fpscr, nzcv);
    }
    fpscr.* |= flags;
}

/// A register operand; one past the file (an operand field the op does not
/// use) reads as zero.
fn get(comptime F: type, r: Regs, n: u8) F.Bits {
    if (F == F64) return if (2 * @as(usize, n) + 1 < r.w.len) r.d(n) else 0;
    return if (n < r.w.len) r.s(n) else 0;
}
fn put(comptime F: type, r: Regs, n: u8, v: F.Bits) void {
    if (F == F64) r.setD(n, v) else r.setS(n, v);
}

fn execSized(comptime F: type, i: Insn, r: Regs, mode: sf.Mode, fl: *u32, fpscr: *u32, nzcv: u4) void {
    const d = get(F, r, i.d);
    const n = get(F, r, i.n);
    const m = get(F, r, i.m);
    const neg = struct {
        fn f(x: F.Bits) F.Bits {
            return x ^ F.sign_bit;
        }
    }.f;
    const R = sf.Result(F.Bits);
    const take = struct {
        fn f(res: R, flags: *u32) F.Bits {
            flags.* |= res.flags;
            return res.value;
        }
    }.f;
    const result: ?F.Bits = switch (i.op) {
        .vadd => take(sf.add(F, n, m, mode), fl),
        .vsub => take(sf.sub(F, n, m, mode), fl),
        .vmul => take(sf.mul(F, n, m, mode), fl),
        .vnmul => neg(take(sf.mul(F, n, m, mode), fl)),
        .vdiv => take(sf.div(F, n, m, mode), fl),
        // The non-fused MACs round the product, then the sum.
        .vmla => take(sf.add(F, d, take(sf.mul(F, n, m, mode), fl), mode), fl),
        .vmls => take(sf.add(F, d, neg(take(sf.mul(F, n, m, mode), fl)), mode), fl),
        .vnmla => take(sf.add(F, neg(d), neg(take(sf.mul(F, n, m, mode), fl)), mode), fl),
        .vnmls => take(sf.add(F, neg(d), take(sf.mul(F, n, m, mode), fl), mode), fl),
        // The fused ones round once. VFMS/VFNMA negate operands, not results.
        .vfma => take(sf.mulAdd(F, d, n, m, mode), fl),
        .vfms => take(sf.mulAdd(F, d, neg(n), m, mode), fl),
        .vfnma => take(sf.mulAdd(F, neg(d), neg(n), m, mode), fl),
        .vfnms => take(sf.mulAdd(F, neg(d), n, m, mode), fl),
        .vmaxnm => take(sf.maxNum(F, n, m, mode), fl),
        .vminnm => take(sf.minNum(F, n, m, mode), fl),
        .vsel => if (condHolds(i.imm, nzcv)) n else m,
        .vmov_imm => @truncate(i.imm64),
        .vmov => m,
        .vabs => m & ~F.sign_bit,
        .vneg => neg(m),
        .vsqrt => take(sf.sqrt(F, m, mode), fl),
        .vcmp, .vcmpe, .vcmp_zero, .vcmpe_zero => blk: {
            const rhs = if (i.op == .vcmp_zero or i.op == .vcmpe_zero) 0 else m;
            const res = sf.compare(F, d, rhs, i.op == .vcmpe or i.op == .vcmpe_zero, mode);
            fl.* |= res.flags;
            fpscr.* = (fpscr.* & 0x0fff_ffff) | (@as(u32, res.value) << 28);
            break :blk null;
        },
        .vrint => take(sf.roundInt(F, m, i.rmode orelse mode.rmode, i.ties_away, i.exact, mode), fl),
        .vcvt_ds => blk: {
            // Source size is F; the destination is the other size.
            if (F == F64) {
                r.setS(i.d, take32(sf.convert(F32, F64, m, mode), fl));
            } else {
                r.setD(i.d, take64(sf.convert(F64, F32, r.s(i.m), mode), fl));
            }
            break :blk null;
        },
        .vcvt_from_f16 => blk: {
            const word = r.s(i.m);
            const h: u16 = @truncate(if (i.top) word >> 16 else word);
            const res = sf.convert(F, F16, h, mode);
            fl.* |= res.flags;
            break :blk res.value;
        },
        .vcvt_to_f16 => blk: {
            const res = sf.convert(F16, F, m, mode);
            fl.* |= res.flags;
            const old = r.s(i.d);
            const v: u32 = res.value;
            r.setS(i.d, if (i.top) (old & 0xffff) | (v << 16) else (old & 0xffff_0000) | v);
            break :blk null;
        },
        .vcvt_from_int => blk: {
            const res = sf.fromInt(F, r.s(i.m), 32, i.signed, 0, mode);
            fl.* |= res.flags;
            break :blk res.value;
        },
        .vcvt_to_int => blk: {
            const res = sf.toIntRounded(F, m, 32, i.signed, 0, i.rmode orelse mode.rmode, i.ties_away, mode);
            fl.* |= res.flags;
            r.setS(i.d, @truncate(res.value));
            break :blk null;
        },
        .vcvt_to_fixed => blk: {
            // Toward zero, then sign- or zero-extended to the register.
            const res = sf.toInt(F, d, i.fixed_bits, i.signed, @intCast(i.imm), .zero, mode);
            fl.* |= res.flags;
            const v = if (i.signed) signExtend(res.value, i.fixed_bits) else res.value;
            break :blk @truncate(v);
        },
        .vcvt_from_fixed => blk: {
            const raw: u64 = @as(u64, @truncate(d)) & mask(i.fixed_bits);
            const res = sf.fromInt(F, raw, i.fixed_bits, i.signed, @intCast(i.imm), mode);
            fl.* |= res.flags;
            break :blk res.value;
        },
    };
    if (result) |v| put(F, r, i.d, v);
}

fn take32(res: sf.Result(u32), fl: *u32) u32 {
    fl.* |= res.flags;
    return res.value;
}
fn take64(res: sf.Result(u64), fl: *u32) u64 {
    fl.* |= res.flags;
    return res.value;
}

fn mask(b: u8) u64 {
    return if (b >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(b)) - 1;
}

fn signExtend(v: u64, b: u8) u64 {
    const sh: u6 = @intCast(64 - @as(u32, b));
    return @bitCast(@as(i64, @bitCast(v << sh)) >> sh);
}

/// The VSEL conditions: 0 eq, 1 vs, 2 ge, 3 gt, on NZCV (N bit 3).
fn condHolds(c: u32, nzcv: u4) bool {
    const n = nzcv & 8 != 0;
    const z = nzcv & 4 != 0;
    const v = nzcv & 1 != 0;
    return switch (c) {
        0 => z,
        1 => v,
        2 => n == v,
        else => !z and n == v,
    };
}

// -- load/store and transfer decoding ---------------------------------------------

/// VLDR/VSTR/VLDM/VSTM/VPUSH/VPOP.
pub const LoadStore = struct {
    load: bool,
    dp: bool,
    /// VLDR/VSTR.16 (FEAT_FP16's encoding, `max`): one halfword, aligned,
    /// zero-extended into the S register; the store takes its bottom half.
    hp: bool = false,
    /// First register (S or D number).
    first: u8,
    /// Number of registers (1 for VLDR/VSTR).
    count: u8,
    rn: u4,
    /// VLDR/VSTR: the signed offset. VLDM/VSTM: 0.
    offset: i32 = 0,
    single: bool, // VLDR/VSTR (one register, offset addressing)
    /// VLDM/VSTM: increment after (IA) or decrement before (DB).
    increment: bool = true,
    wback: bool = false,
};

/// Decode the extension-register load/store space (`1110 110x`).
/// Null if not one (or UNDEFINED).
pub fn decodeLoadStore(hw1: u32, hw2: u32, f: Features) ?LoadStore {
    if (bits(hw2, 11, 8) == 0b1001) {
        // VLDR/VSTR.16: imm8 counts halfwords. No VLDM/VSTM of halves.
        if (!f.max or bit(hw1, 8) != 1 or bit(hw1, 5) != 0) return null;
        const off: i32 = @intCast(bits(hw2, 7, 0) << 1);
        return .{
            .load = bit(hw1, 4) == 1,
            .dp = false,
            .hp = true,
            .first = sreg(bits(hw2, 15, 12), bit(hw1, 6)),
            .count = 1,
            .rn = @intCast(bits(hw1, 3, 0)),
            .offset = if (bit(hw1, 7) == 1) off else -off,
            .single = true,
        };
    }
    if (bits(hw2, 11, 9) != 0b101) return null;
    // D registers load and store even on a single-precision FPU (they are
    // pairs of S registers): `vpush {d8}` is how the EABI saves s16/s17.
    const dp = bit(hw2, 8) == 1;
    const P = bit(hw1, 8);
    const U = bit(hw1, 7);
    const D = bit(hw1, 6);
    const W = bit(hw1, 5);
    const L = bit(hw1, 4) == 1;
    const rn: u4 = @intCast(bits(hw1, 3, 0));
    const Vd = bits(hw2, 15, 12);
    const imm8 = bits(hw2, 7, 0);
    const first = if (dp) dreg(Vd, D) else sreg(Vd, D);
    if (P == 1 and W == 0) {
        // VLDR/VSTR.
        const off: i32 = @intCast(imm8 << 2);
        if (dp and !f.d32 and first >= 16) return null;
        return .{ .load = L, .dp = dp, .first = first, .count = 1, .rn = rn, .offset = if (U == 1) off else -off, .single = true };
    }
    if (P == U) return null; // P=U=0 is the 64-bit transfer space; P=U=1 W=1 undefined
    const count: u32 = if (dp) imm8 / 2 else imm8;
    const limit: u32 = if (dp) (if (f.d32) 32 else 16) else 32;
    if (count == 0 or first + count > limit) return null;
    if (dp and imm8 & 1 == 1) return null; // FLDMX/FSTMX: not in M-profile
    return .{
        .load = L,
        .dp = dp,
        .first = first,
        .count = @intCast(count),
        .rn = rn,
        .single = false,
        .increment = U == 1,
        .wback = W == 1,
    };
}

/// VMOV between core and extension registers, and VMRS/VMSR.
pub const Transfer = union(enum) {
    /// Sn <-> Rt.
    core_single: struct { to_core: bool, s: u8, rt: u4 },
    /// VMOV.F16 (FEAT_FP16, `max`): Sn's bottom half to Rt (zero-extended),
    /// or Rt's bottom half to Sn (its top half cleared).
    core_half: struct { to_core: bool, s: u8, rt: u4 },
    /// Two singles Sm, Sm+1 (or Dm) <-> Rt, Rt2.
    core_pair: struct { to_core: bool, dp: bool, m: u8, rt: u4, rt2: u4 },
    /// Dd[index] <-> Rt (32-bit scalar).
    core_scalar: struct { to_core: bool, d: u8, index: u1, rt: u4 },
    /// VMRS Rt, FPSCR (rt 15: APSR_nzcv).
    vmrs: struct { rt: u4, reg: u4 },
    /// VMSR FPSCR, Rt.
    vmsr: struct { rt: u4, reg: u4 },
};

/// The 8/16/32-bit transfer space (`1110 1110 ... xxxx 101x ...1 ....`).
pub fn decodeTransfer(hw1: u32, hw2: u32, f: Features) ?Transfer {
    if (bits(hw2, 11, 8) == 0b1001) {
        // VMOV between a core register and a half: 1110 000L Vn Rt 1001 N001 0000.
        if (!f.max or bits(hw1, 7, 5) != 0 or bits(hw2, 6, 0) != 0b001_0000) return null;
        const rt: u4 = @intCast(bits(hw2, 15, 12));
        if (rt == 15) return null; // UNPREDICTABLE: QEMU UNDEFs
        return .{ .core_half = .{ .to_core = bit(hw1, 4) == 1, .s = sreg(bits(hw1, 3, 0), bit(hw2, 7)), .rt = rt } };
    }
    if (bits(hw2, 11, 9) != 0b101 or bit(hw2, 4) != 1) return null;
    const A = bits(hw1, 7, 5);
    const L = bit(hw1, 4) == 1;
    const C = bit(hw2, 8) == 1;
    const rt: u4 = @intCast(bits(hw2, 15, 12));
    if (!C) {
        if (bits(hw2, 6, 5) != 0 or bits(hw2, 3, 0) != 0) return null;
        return switch (A) {
            0b000 => .{ .core_single = .{ .to_core = L, .s = sreg(bits(hw1, 3, 0), bit(hw2, 7)), .rt = rt } },
            0b111 => if (L) .{ .vmrs = .{ .rt = rt, .reg = @intCast(bits(hw1, 3, 0)) } } else .{ .vmsr = .{ .rt = rt, .reg = @intCast(bits(hw1, 3, 0)) } },
            else => null,
        };
    }
    // Scalar: only the 32-bit form (opc1<1> = 0, opc2 = 00) outside NEON.
    if (bit(hw1, 6) != 0 or bits(hw2, 6, 5) != 0 or bits(hw2, 3, 0) != 0) return null;
    if (!L and bit(hw1, 7) != 0) return null;
    const d = dreg(bits(hw1, 3, 0), bit(hw2, 7));
    if (!f.d32 and d >= 16) return null;
    return .{ .core_scalar = .{ .to_core = L, .d = d, .index = @intCast(bit(hw1, 5)), .rt = rt } };
}

/// The 64-bit transfer space (`1110 1100 010x`).
pub fn decodeTransfer64(hw1: u32, hw2: u32, f: Features) ?Transfer {
    if (bits(hw1, 8, 5) != 0b0010) return null;
    if (bits(hw2, 11, 9) != 0b101 or bits(hw2, 7, 6) != 0 or bit(hw2, 4) != 1) return null;
    const dp = bit(hw2, 8) == 1;
    if (dp and !f.d32 and bit(hw2, 5) == 1) return null;
    const m = if (dp) dreg(bits(hw2, 3, 0), bit(hw2, 5)) else sreg(bits(hw2, 3, 0), bit(hw2, 5));
    if (!dp and m == 31) return null;
    return .{ .core_pair = .{ .to_core = bit(hw1, 4) == 1, .dp = dp, .m = m, .rt = @intCast(bits(hw2, 15, 12)), .rt2 = @intCast(bits(hw1, 3, 0)) } };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "VFP data-processing decodes as the ARM ARM tables say" {
    const f = Features{ .double = true, .v8 = true };
    // vadd.f32 s0, s1, s2 = ee30 0a81
    const add = decodeDataProcessing(0xee30, 0x0a81, f).?;
    try testing.expectEqual(Op.vadd, add.op);
    try testing.expectEqual(0, add.d);
    try testing.expectEqual(1, add.n);
    try testing.expectEqual(2, add.m);
    // vmul.f64 d1, d2, d3 = ee22 1b03
    const mul = decodeDataProcessing(0xee22, 0x1b03, f).?;
    try testing.expectEqual(Op.vmul, mul.op);
    try testing.expect(mul.dp);
    try testing.expectEqual(1, mul.d);
    // vsqrt.f32 s4, s5 = eeb1 2ae2
    try testing.expectEqual(Op.vsqrt, decodeDataProcessing(0xeeb1, 0x2ae2, f).?.op);
    // vcvt.s32.f32 s0, s0 = eebd 0ac0
    const cvt = decodeDataProcessing(0xeebd, 0x0ac0, f).?;
    try testing.expectEqual(Op.vcvt_to_int, cvt.op);
    try testing.expect(cvt.signed and cvt.rmode.? == .zero);
    // vmov.f32 s0, #1.0 = eeb7 0a00
    const imm = decodeDataProcessing(0xeeb7, 0x0a00, f).?;
    try testing.expectEqual(Op.vmov_imm, imm.op);
    try testing.expectEqual(0x3f80_0000, imm.imm64);
    // Double precision is UNDEFINED on FPv4-SP.
    try testing.expect(decodeDataProcessing(0xee22, 0x1b03, .{}) == null);
}

test "VFPv3 without the half-precision extension has no fused MACs or half conversions" {
    const v3 = Features{ .double = true, .vfpv3 = true };
    const v4 = Features{ .double = true };
    // vfma.f32 s0, s1, s2 = eea0 0a81; vfnms.f32 s0, s1, s2 = ee90 0a81
    try testing.expectEqual(Op.vfma, decodeDataProcessing(0xeea0, 0x0a81, v4).?.op);
    try testing.expect(decodeDataProcessing(0xeea0, 0x0a81, v3) == null);
    try testing.expect(decodeDataProcessing(0xee90, 0x0a81, v3) == null);
    // vcvtb.f32.f16 s0, s1 = eeb2 0a60; vcvtb.f16.f32 s0, s1 = eeb3 0a60
    try testing.expectEqual(Op.vcvt_from_f16, decodeDataProcessing(0xeeb2, 0x0a60, v4).?.op);
    try testing.expect(decodeDataProcessing(0xeeb2, 0x0a60, v3) == null);
    try testing.expect(decodeDataProcessing(0xeeb3, 0x0a60, v3) == null);
    // The rest of VFPv3 stays: vadd.f32 s0, s1, s2.
    try testing.expectEqual(Op.vadd, decodeDataProcessing(0xee30, 0x0a81, v3).?.op);
}

test "VFPExpandImm" {
    try testing.expectEqual(0x3f80_0000, expandImm(0x70, false)); // 1.0
    try testing.expectEqual(0x4000_0000, expandImm(0x00, false)); // 2.0
    try testing.expectEqual(0xbf00_0000, expandImm(0xe0, false)); // -0.5
    try testing.expectEqual(0xbfe0_0000, expandImm(0xfc, false)); // -1.75
    try testing.expectEqual(0x3ff0_0000_0000_0000, expandImm(0x70, true));
}

test "D-register loads and stores exist on a single-precision FPU" {
    // vpush {d8} = ed2d 8b02; vldr d1, [r0] = ed90 1b00
    const sp = Features{};
    const push = decodeLoadStore(0xed2d, 0x8b02, sp).?;
    try testing.expect(push.dp and !push.load and push.first == 8 and push.count == 1 and push.wback and !push.increment);
    try testing.expect(decodeLoadStore(0xed90, 0x1b00, sp).?.dp);
    // D16 does not exist on a D16 FPU.
    try testing.expect(decodeLoadStore(0xedd0, 0x0b00, sp) == null); // vldr d16, [r0]
}
