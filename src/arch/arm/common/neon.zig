//! Advanced SIMD (NEON) for ARMv7-A: the data-processing instructions and
//! the core-register transfers, executed against the VFP register file
//! (D0-D31 as 64 words, Q<n> = D<2n>:D<2n+1>), and the element and
//! structure loads and stores described for the lifter, which turns them
//! into guest accesses (DDI 0406C, A7).
//!
//! Instructions are taken in their A32 form; the T32 encodings map onto it
//! (`fromT32`). `exec` is the one definition of what an encoding does: the
//! decoder asks it, on a scratch register file, whether an encoding is
//! defined at all (`valid`), so the two cannot disagree.
//!
//! Floating-point lanes use the "standard FPSCR value" the architecture
//! gives Advanced SIMD -- flush-to-zero, default NaN, round to nearest,
//! FPSCR.AHP kept --
//! and their exception flags accumulate into FPSCR as VFP's do; saturating
//! integer operations set FPSCR.QC.

const std = @import("std");
const sf = @import("../../../ir/softfloat.zig");
const F32 = sf.F32;
const F16 = sf.F16;
const crypto = @import("../a64/crypto.zig");

pub const Error = error{Undefined};

const QC: u32 = 1 << 27;
const standard = sf.Mode.fromFpscr(0x0300_0000);

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

/// The T32 encoding (`hw1 << 16 | hw2`) of an Advanced SIMD instruction in
/// its A32 form, or null when it is not one: data processing (111U 1111
/// becomes 1111 001U) and element/structure loads and stores (1111 1001
/// becomes 1111 0100).
pub fn fromT32(t: u32) ?u32 {
    if (t & 0xef00_0000 == 0xef00_0000) return 0xf200_0000 | (bit(t, 28) << 24) | (t & 0x00ff_ffff);
    if (t & 0xff10_0000 == 0xf900_0000) return 0xf400_0000 | (t & 0x00ff_ffff);
    return null;
}

/// Is this an Advanced SIMD data-processing word (1111 001x) or one of
/// the transfers in the coprocessor-11 space?
pub fn isDataProcessing(x: u32) bool {
    return bits(x, 31, 25) == 0b1111001;
}

pub fn isTransfer(x: u32) bool {
    return bits(x, 27, 24) == 0b1110 and bits(x, 11, 8) == 0b1011 and bit(x, 4) == 1;
}

/// Does `exec` define this encoding, on an ARMv7-A core?
pub fn valid(x: u32) bool {
    return validFor(x, false, false);
}

/// Does `exec` define this encoding, on an ARMv7-A core, on ARMv8-A's
/// AArch32 (`v8`: the `isV8` forms), or with what QEMU's `-cpu max` adds
/// (`max`: the `isMax` forms)?
pub fn validFor(x: u32, v8: bool, max: bool) bool {
    if (!v8 and isV8(x)) return false;
    if (!max and isMax(x)) return false;
    var r: [64]u32 = @splat(0);
    var f: u32 = 0;
    _ = exec(x, &r, &f, 0) catch return false;
    return true;
}

/// Run one data-processing or transfer instruction. `core` is the core
/// register a VMOV/VDUP from the core reads; the result is what a VMOV to
/// the core writes (zero otherwise).
pub fn exec(x: u32, r: *[64]u32, fpscr: *u32, core: u32) Error!u32 {
    if (isShared(x)) {
        try shared(x, r, fpscr);
        return 0;
    }
    if (isDataProcessing(x)) {
        try dataProcessing(x, r, fpscr);
        return 0;
    }
    if (isTransfer(x)) return transfer(x, r, core);
    return error.Undefined;
}

// -- the register file -----------------------------------------------------

fn getD(r: *const [64]u32, n: u32) u64 {
    return @as(u64, r[2 * n]) | (@as(u64, r[2 * n + 1]) << 32);
}

fn setD(r: *[64]u32, n: u32, v: u64) void {
    r[2 * n] = @truncate(v);
    r[2 * n + 1] = @truncate(v >> 32);
}

/// One D register, or the Q register starting at D<n>.
fn get(r: *const [64]u32, n: u32, q: bool) u128 {
    var v: u128 = getD(r, n);
    if (q) v |= @as(u128, getD(r, n + 1)) << 64;
    return v;
}

fn set(r: *[64]u32, n: u32, q: bool, v: u128) void {
    setD(r, n, @truncate(v));
    if (q) setD(r, n + 1, @truncate(v >> 64));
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

fn sext(x: u64, esize: u32) i128 {
    const s: u7 = @intCast(128 - esize);
    return (@as(i128, @bitCast(@as(u128, x))) << s) >> s;
}

/// An element as a number: signed or unsigned.
fn num(x: u64, esize: u32, unsigned: bool) i128 {
    return if (unsigned) @as(i128, x & mask(esize)) else sext(x, esize);
}

/// Saturate `v` to an `esize`-bit signed or unsigned integer.
pub fn sat(v: i128, esize: u32, unsigned: bool, qc: *bool) u64 {
    const lo: i128 = if (unsigned) 0 else -(@as(i128, 1) << @intCast(esize - 1));
    const hi: i128 = if (unsigned) (@as(i128, 1) << @intCast(esize)) - 1 else (@as(i128, 1) << @intCast(esize - 1)) - 1;
    if (v < lo) {
        qc.* = true;
        return @truncate(@as(u128, @bitCast(lo)));
    }
    if (v > hi) {
        qc.* = true;
        return @truncate(@as(u128, @bitCast(hi)));
    }
    return @truncate(@as(u128, @bitCast(v)));
}

fn trunc(v: i128) u64 {
    return @truncate(@as(u128, @bitCast(v)));
}

fn vd(x: u32) u32 {
    return (bit(x, 22) << 4) | bits(x, 15, 12);
}

fn vn(x: u32) u32 {
    return (bit(x, 7) << 4) | bits(x, 19, 16);
}

fn vm(x: u32) u32 {
    return (bit(x, 5) << 4) | bits(x, 3, 0);
}

/// Q-register operands must be even.
fn evens(regs: []const u32) Error!void {
    for (regs) |n| if (n & 1 != 0) return error.Undefined;
}

// -- ARMv8's additions ------------------------------------------------------

/// The ARMv8-A AArch32 Advanced SIMD data-processing encodings (PLAN.md
/// M29 CV-1), all UNDEFINED on ARMv7-A: the Cryptographic Extension
/// (AESE/AESD/AESMC/AESIMC, SHA1C/P/M/SU0/H/SU1, SHA256H/H2/SU0/SU1,
/// VMULL.P64), VMAXNM/VMINNM, VRINT{N,X,A,Z,M,P} and VCVT{A,N,P,M}. An
/// encoding in these slots with a reserved size or a Q bit it may not
/// have is still classed here (and is UNDEFINED on both).
pub fn isV8(x: u32) bool {
    if (!isDataProcessing(x)) return false;
    const a = bits(x, 11, 8);
    if (bit(x, 23) == 0) {
        // Three registers of the same length.
        if (a == 0b1100 and bit(x, 4) == 0 and bit(x, 6) == 1) return true; // SHA 3-same
        if (a == 0b1111 and bit(x, 4) == 1 and bit(x, 24) == 1) return true; // VMAXNM/VMINNM
        return false;
    }
    if (bit(x, 4) == 1) return false;
    if (bits(x, 21, 20) != 0b11) {
        // Three registers of different lengths: VMULL.P64 (size 2).
        return bit(x, 6) == 0 and a == 0b1110 and bit(x, 24) == 0 and bits(x, 21, 20) == 0b10;
    }
    if (bit(x, 24) == 0 or bit(x, 11) == 1) return false;
    // Two registers, miscellaneous: opc in 10:7.
    const opc = bits(x, 10, 7);
    return switch (bits(x, 17, 16)) {
        0b00 => opc == 0b0110 or opc == 0b0111, // AES
        0b01 => opc == 0b0101 and bit(x, 6) == 1, // SHA1H
        0b10 => opc == 0b0111 or (opc >= 0b1000 and opc != 0b1100 and opc != 0b1110), // SHA1SU1, SHA256SU0, VRINT
        else => opc <= 0b0111, // VCVTA/N/P/M
    };
}

// -- what QEMU's -cpu max adds ----------------------------------------------

/// The Advanced SIMD encodings only QEMU's `-cpu max` defines on AArch32
/// (PLAN.md M30 CV-3), UNDEFINED on ARMv7-A and on ARMv8.0: FEAT_FP16's
/// half-precision forms of the floating-point instructions, FEAT_RDM's
/// VQRDMLAH/VQRDMLSH, and the whole `isShared` space (FCMA, DotProd, FHM,
/// BF16, I8MM). As `isV8`, an encoding in these slots that is reserved
/// anyway (a bad size or register) is classed here too.
pub fn isMax(x: u32) bool {
    if (isShared(x)) return true;
    if (!isDataProcessing(x)) return false;
    const a = bits(x, 11, 8);
    const b4 = bit(x, 4);
    if (bit(x, 23) == 0) {
        // Three registers of the same length: RDM, and the FP ops on halves.
        if (bit(x, 24) == 1 and b4 == 1 and (a == 0b1011 or a == 0b1100)) return true;
        return (a >= 0b1101 or (a == 0b1100 and b4 == 1)) and bit(x, 20) == 1;
    }
    if (b4 == 1) {
        // Shift and immediate: VCVT between fixed point and halves.
        if (bits(x, 21, 19) == 0 and bit(x, 7) == 0) return false; // one register and an immediate
        return a == 0b1100 or a == 0b1101;
    }
    if (bits(x, 21, 20) != 0b11) {
        if (bit(x, 6) == 0) return false; // three registers of different lengths
        // By scalar: RDM, and VMLA/VMLS/VMUL.F16.
        if (a == 0b1110 or a == 0b1111) return true;
        return (a == 0b0001 or a == 0b0101 or a == 0b1001) and bits(x, 21, 20) == 0b01;
    }
    if (bit(x, 24) == 0 or bit(x, 11) == 1) return false;
    // Two registers, miscellaneous: the FP forms with size 01 (halves),
    // and VCVT.BF16.F32.
    const size = bits(x, 19, 18);
    const opc = bits(x, 10, 7);
    return switch (bits(x, 17, 16)) {
        0b01 => bit(x, 10) == 1 and size == 1,
        0b10 => bits(x, 10, 6) == 0b11001 or (size == 1 and opc >= 0b1000 and opc != 0b1100 and opc != 0b1110),
        0b11 => size == 1 and (opc <= 0b0111 or opc >= 0b1010),
        else => false,
    };
}

/// QEMU's neon-shared.decode space, the same in A32 and T32: 1111 110x and
/// 1111 1110 with coprocessor field 1000, 1100 or 1101 -- VCMLA, VCADD
/// (FCMA), VSDOT/VUDOT (DotProd), VFMAL/VFMSL (FHM), VUSDOT/VSUDOT and the
/// matrix multiplies (I8MM), VDOT/VMMLA/VFMAB/VFMAT.BF16 (BF16).
pub fn isShared(x: u32) bool {
    const cp = bits(x, 11, 8);
    if (cp != 0b1000 and cp != 0b1100 and cp != 0b1101) return false;
    return bits(x, 31, 25) == 0b1111110 or bits(x, 31, 24) == 0b1111_1110;
}

/// Q-register operands for each set bit of `qmask` (d 4, n 2, m 1), as
/// QEMU's do_neon_ddda checks them.
fn evensQ(qmask: u32, d: u32, n: u32, m: u32) Error!void {
    if (((d & 1) * 4 | (n & 1) * 2 | (m & 1)) & qmask != 0) return error.Undefined;
}

/// A bfloat16 as the single it widens to.
fn bfToF32(h: u32) u32 {
    return (h & 0xffff) << 16;
}

/// QEMU's bfdotadd with is_ebf's AArch32 status: products and sums
/// rounded to odd (overflowing to infinity), FZ, default NaN, and no
/// exception flags kept.
fn bfDotAdd(sum: u32, e1: u32, e2: u32) u32 {
    const m = sf.Mode{ .rmode = .zero, .odd = true, .fz = true, .dn = true };
    const t1 = sf.mul(F32, e1 << 16, e2 << 16, m).value;
    const t2 = sf.mul(F32, e1 & 0xffff_0000, e2 & 0xffff_0000, m).value;
    const t = sf.add(F32, t1, t2, m).value;
    return sf.add(F32, sum, t, m).value;
}

/// float16_to_float32_by_bits: a half widened exactly, its exceptional
/// values kept (a signalling NaN too), a denormal zero if `fz16`; no flags.
fn h2fBits(h0: u32, fz16: bool) u32 {
    const h = h0 & 0xffff;
    const sign = (h >> 15) << 31;
    var exp: u32 = (h >> 10) & 0x1f;
    var frac: u32 = h & 0x3ff;
    if (exp == 0x1f) {
        exp = 0xff;
    } else if (exp == 0) {
        if (frac != 0) {
            if (fz16) {
                frac = 0;
            } else {
                const shift: u5 = @intCast(@clz(frac) - 21);
                frac = (frac << shift) & 0x3ff;
                exp = 127 - 15 - @as(u32, shift) + 1;
            }
        }
    } else {
        exp += 127 - 15;
    }
    return sign | (exp << 23) | (frac << 13);
}

fn dotLane(n: u32, m: u32, n_signed: bool, m_signed: bool) i64 {
    var acc: i64 = 0;
    for (0..4) |k| {
        const sh: u5 = @intCast(8 * k);
        const nb: u8 = @truncate(n >> sh);
        const mb: u8 = @truncate(m >> sh);
        const nv: i64 = if (n_signed) @as(i8, @bitCast(nb)) else nb;
        const mv: i64 = if (m_signed) @as(i8, @bitCast(mb)) else mb;
        acc += nv * mv;
    }
    return acc;
}

/// The neon-shared space (`isShared`), as QEMU's translate-neon.c and
/// vec_helper.c run it.
fn shared(x: u32, r: *[64]u32, fpscr: *u32) Error!void {
    var fp = Fp{ .ahp = fpscr.* & (1 << 26) != 0, .fz16 = fpscr.* & (1 << 19) != 0 };
    defer fpscr.* |= fp.flags;
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const q = bit(x, 6) == 1;
    const cp = bits(x, 11, 8);
    const b4 = bit(x, 4);
    const qm: u32 = if (q) 7 else 0;
    if (bits(x, 31, 25) == 0b1111110) {
        const b2423 = bits(x, 24, 23);
        const b2120 = bits(x, 21, 20);
        if (cp == 0b1000 and b4 == 0) {
            const h = bit(x, 20) == 0; // size: half (0) or single (1)
            const es: u32 = if (h) 16 else 32;
            if (bit(x, 21) == 1) {
                // VCMLA #rot (bits 24:23).
                try evensQ(qm, d, n, m);
                return fcmla(x, r, &fp, h, es, q, d, n, get(r, m, q), b2423, false);
            }
            if (bit(x, 23) != 1) return error.Undefined;
            // VCADD #90 (bit 24 0) / #270.
            try evensQ(qm, d, n, m);
            const N = get(r, n, q);
            const M = get(r, m, q);
            const sign: u32 = if (h) 0x8000 else 0x8000_0000;
            const rot = bit(x, 24) == 1;
            var res: u128 = 0;
            var i: u32 = 0;
            while (i < (if (q) @as(u32, 128) else 64) / es) : (i += 2) {
                const e0: u32 = @truncate(elem(N, i, es));
                var e1: u32 = @truncate(elem(M, i + 1, es));
                const e2: u32 = @truncate(elem(N, i + 1, es));
                var e3: u32 = @truncate(elem(M, i, es));
                if (rot) e3 ^= sign else e1 ^= sign;
                put(&res, i, es, fp.addL(h, e0, e1));
                put(&res, i + 1, es, fp.addL(h, e2, e3));
            }
            set(r, d, q, res);
            return;
        }
        if (cp == 0b1101 and (b2120 == 0b10 or b2120 == 0b00)) {
            // VSDOT/VUDOT (00 10, U bit 4), VUSDOT (01 10), VDOT.BF16 (00 00).
            if (b2120 == 0b10 and b2423 == 0b01 and b4 == 1) return error.Undefined;
            if (b2120 == 0b00 and (b2423 != 0b00 or b4 == 1)) return error.Undefined;
            if (b2120 == 0b10 and b2423 > 0b01) return error.Undefined;
            try evensQ(qm, d, n, m);
            const N = get(r, n, q);
            const M = get(r, m, q);
            const D = get(r, d, q);
            var res: u128 = 0;
            for (0..(if (q) @as(u32, 4) else 2)) |k| {
                const i: u32 = @intCast(k);
                const en: u32 = @truncate(elem(N, i, 32));
                const em: u32 = @truncate(elem(M, i, 32));
                const ed: u32 = @truncate(elem(D, i, 32));
                const v: u32 = if (b2120 == 0b00)
                    bfDotAdd(ed, en, em)
                else if (b2423 == 0b01)
                    ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, false, true)))))
                else
                    ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, b4 == 0, b4 == 0)))));
                put(&res, i, 32, v);
            }
            set(r, d, q, res);
            return;
        }
        if (cp == 0b1000 and b4 == 1 and bit(x, 24) == 0 and b2120 == 0b10) {
            // VFMAL/VFMSL (bit 23 S): Dd += the halves of Sn, Sm widened
            // (Q: Qd += Dn, Dm), unrounded products.
            if (q and d & 1 != 0) return error.Undefined;
            const sub = bit(x, 23) == 1;
            const sn = (bits(x, 19, 16) << 1) | bit(x, 7);
            const sm = (bits(x, 3, 0) << 1) | bit(x, 5);
            const nv: u64 = if (q) getD(r, n) else r[sn];
            const mv: u64 = if (q) getD(r, m) else r[sm];
            return fmlal(r, &fp, d, q, nv, mv, null, sub);
        }
        if (cp == 0b1000 and b4 == 1 and b2423 == 0b00 and b2120 == 0b11) {
            // VFMAB (Q 0) / VFMAT (Q 1).BF16 Qd, Qn, Qm: even or odd lanes.
            try evensQ(7, d, n, m);
            return bfmlal(r, &fp, d, get(r, n, true), get(r, m, true), @intFromBool(q), null);
        }
        if (cp == 0b1100 and q and bit(x, 24) == 0) {
            // VSMMLA, VUMMLA (bit 4), VUSMMLA (bit 23), VMMLA.BF16 (21:20 00).
            try evensQ(7, d, n, m);
            const N = get(r, n, true);
            const M = get(r, m, true);
            const D = get(r, d, true);
            var res: u128 = 0;
            if (b2120 == 0b00) {
                if (bit(x, 23) != 0 or b4 != 0) return error.Undefined;
                // sum[i][j] += bfdot(n row i, m row j), two pairs each.
                for (0..2) |ii| for (0..2) |jj| {
                    const i: u32 = @intCast(ii);
                    const j: u32 = @intCast(jj);
                    var sum: u32 = @truncate(elem(D, 2 * i + j, 32));
                    sum = bfDotAdd(sum, @truncate(elem(N, 2 * i, 32)), @truncate(elem(M, 2 * j, 32)));
                    sum = bfDotAdd(sum, @truncate(elem(N, 2 * i + 1, 32)), @truncate(elem(M, 2 * j + 1, 32)));
                    put(&res, 2 * i + j, 32, sum);
                };
                set(r, d, true, res);
                return;
            }
            if (b2120 != 0b10) return error.Undefined;
            if (bit(x, 23) == 1 and b4 == 1) return error.Undefined;
            const n_signed = bit(x, 23) == 0 and b4 == 0;
            const m_signed = b4 == 0;
            for (0..2) |ii| for (0..2) |jj| {
                const i: u32 = @intCast(ii);
                const j: u32 = @intCast(jj);
                var sum: u32 = @truncate(elem(D, 2 * i + j, 32));
                // Eight byte products of n's row i and m's row j.
                const nrow: u64 = @truncate(N >> @intCast(64 * i));
                const mrow: u64 = @truncate(M >> @intCast(64 * j));
                sum +%= @truncate(@as(u64, @bitCast(dotLane(@truncate(nrow), @truncate(mrow), n_signed, m_signed) +
                    dotLane(@truncate(nrow >> 32), @truncate(mrow >> 32), n_signed, m_signed))));
                put(&res, 2 * i + j, 32, sum);
            };
            set(r, d, true, res);
            return;
        }
        return error.Undefined;
    }
    // 1111 1110: the by-element forms.
    const b23 = bit(x, 23);
    const b2120 = bits(x, 21, 20);
    if (cp == 0b1000 and b4 == 0) {
        // VCMLA (by element) #rot (bits 21:20): F16 Dm[bit 5] (bit 23 0),
        // F32 Dm[0] (bit 23 1).
        const h = b23 == 0;
        const es: u32 = if (h) 16 else 32;
        const mreg = if (h) bits(x, 3, 0) else m;
        const index: u32 = if (h) bit(x, 5) else 0;
        try evensQ(if (q) 6 else 0, d, n, mreg);
        // The pair at `index`, from Dm (and on: QEMU's index within a
        // 16-byte segment).
        const M = get(r, mreg, false);
        const mr: u32 = @truncate(elem(M, 2 * index, es));
        const mi: u32 = @truncate(elem(M, 2 * index + 1, es));
        var pair: u128 = 0;
        var k: u32 = 0;
        while (k < 128 / es) : (k += 2) {
            put(&pair, k, es, mr);
            put(&pair, k + 1, es, mi);
        }
        return fcmla(x, r, &fp, h, es, q, d, n, pair, b2120, true);
    }
    if (cp == 0b1101) {
        // VSDOT/VUDOT Dm[index] (bit 23 0, 21:20 10), VUSDOT/VSUDOT (bit 23
        // 1, 21:20 00), VDOT.BF16 (bit 23 0, 21:20 00).
        const index = bit(x, 5);
        const mreg = bits(x, 3, 0);
        const kind: enum { sdot, udot, usdot, sudot, bfdot } = if (b23 == 0 and b2120 == 0b10)
            (if (b4 == 0) .sdot else .udot)
        else if (b23 == 1 and b2120 == 0b00)
            (if (b4 == 0) .usdot else .sudot)
        else if (b23 == 0 and b2120 == 0b00 and b4 == 0)
            .bfdot
        else
            return error.Undefined;
        try evensQ(if (q) 6 else 0, d, n, mreg);
        const N = get(r, n, q);
        const D = get(r, d, q);
        const em: u32 = r[2 * mreg + index];
        var res: u128 = 0;
        for (0..(if (q) @as(u32, 4) else 2)) |kk| {
            const i: u32 = @intCast(kk);
            const en: u32 = @truncate(elem(N, i, 32));
            const ed: u32 = @truncate(elem(D, i, 32));
            const v: u32 = switch (kind) {
                .bfdot => bfDotAdd(ed, en, em),
                .sdot => ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, true, true))))),
                .udot => ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, false, false))))),
                .usdot => ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, false, true))))),
                .sudot => ed +% @as(u32, @truncate(@as(u64, @bitCast(dotLane(en, em, true, false))))),
            };
            put(&res, i, 32, v);
        }
        set(r, d, q, res);
        return;
    }
    if (cp == 0b1000 and b4 == 1 and b23 == 0 and bit(x, 21) == 0) {
        // VFMAL/VFMSL (by element; bit 20 S): D form Dd, Sn, Sm[index]
        // (Sm = Vm<2:0>:M, index bit 3), Q form Qd, Dn, Dm[index] (Dm
        // Vm<2:0>, index M:bit 3).
        if (q and d & 1 != 0) return error.Undefined;
        const sub = bit(x, 20) == 1;
        const nv: u64 = if (q) getD(r, n) else r[(bits(x, 19, 16) << 1) | bit(x, 7)];
        const mh: u32 = if (q)
            @truncate(getD(r, bits(x, 2, 0)) >> @intCast(16 * ((bit(x, 5) << 1) | bit(x, 3))))
        else
            @truncate(r[(bits(x, 2, 0) << 1) | bit(x, 5)] >> @intCast(16 * bit(x, 3)));
        return fmlal(r, &fp, d, q, nv, 0, mh & 0xffff, sub);
    }
    if (cp == 0b1000 and b4 == 1 and b23 == 0 and b2120 == 0b11) {
        // VFMAB/VFMAT.BF16 Qd, Qn, Dm[index] (Dm Vm<2:0>, index M:bit 3).
        try evensQ(6, d, n, 0);
        const mh: u32 = @truncate(getD(r, bits(x, 2, 0)) >> @intCast(16 * ((bit(x, 5) << 1) | bit(x, 3))));
        return bfmlal(r, &fp, d, get(r, n, true), 0, @intFromBool(q), mh & 0xffff);
    }
    return error.Undefined;
}

/// VCMLA, by vector or (with `pair` holding the element pair in every
/// slot) by element: QEMU's gvec_fcmla{h,s}[_idx] under the standard
/// value (FPST_STD or FPST_STD_F16), fused.
fn fcmla(x: u32, r: *[64]u32, fp: *Fp, h: bool, es: u32, q: bool, d: u32, n: u32, M: u128, rot: u32, idx: bool) Error!void {
    _ = x;
    _ = idx;
    const flip: u32 = rot & 1;
    const negf_imag: u32 = rot >> 1;
    const negf_real = flip ^ negf_imag;
    const sh: u5 = @intCast(es - 1);
    const negx_real: u32 = negf_real << sh;
    const negx_imag: u32 = negf_imag << sh;
    const N = get(r, n, q);
    const D = get(r, d, q);
    var res: u128 = 0;
    var i: u32 = 0;
    while (i < (if (q) @as(u32, 128) else 64) / es) : (i += 2) {
        const e2: u32 = @truncate(elem(N, i + flip, es));
        const e1: u32 = @as(u32, @truncate(elem(M, i + flip, es))) ^ negx_real;
        const e3: u32 = @as(u32, @truncate(elem(M, i + 1 - flip, es))) ^ negx_imag;
        put(&res, i, es, fp.fmaL(h, @truncate(elem(D, i, es)), e2, e1));
        put(&res, i + 1, es, fp.fmaL(h, @truncate(elem(D, i + 1, es)), e2, e3));
    }
    set(r, d, q, res);
}

/// VFMAL/VFMSL: QEMU's do_fmlal[_idx] (FPST_STD) -- the halves of `nv`
/// (the low two, four with Q) widened exactly, negated for VFMSL, times
/// the halves of `mv` or the element `idx_m`, fused into the singles of
/// Dd/Qd.
fn fmlal(r: *[64]u32, fp: *Fp, d: u32, q: bool, nv0: u64, mv: u64, idx_m: ?u32, sub: bool) Error!void {
    const nv = if (sub) nv0 ^ 0x8000_8000_8000_8000 else nv0;
    const D = get(r, d, q);
    var res: u128 = 0;
    for (0..(if (q) @as(u32, 4) else 2)) |k| {
        const i: u32 = @intCast(k);
        const sh: u6 = @intCast(16 * i);
        const n1 = h2fBits(@truncate(nv >> sh), fp.fz16);
        const m1 = h2fBits(if (idx_m) |v| v else @as(u32, @truncate(mv >> sh)), fp.fz16);
        put(&res, i, 32, fp.fma(@truncate(elem(D, i, 32)), n1, m1));
    }
    set(r, d, q, res);
}

/// VFMAB/VFMAT: QEMU's do_bfmlal[_idx] (FPST_STD): the bfloat16 lanes
/// 2i + `sel` of Qn (and Qm, or the element `idx_m`) widened, fused into
/// the singles of Qd.
fn bfmlal(r: *[64]u32, fp: *Fp, d: u32, N: u128, M: u128, sel: u32, idx_m: ?u32) Error!void {
    const D = get(r, d, true);
    var res: u128 = 0;
    for (0..4) |k| {
        const i: u32 = @intCast(k);
        const nn = bfToF32(@truncate(elem(N, 2 * i + sel, 16)));
        const mm = bfToF32(if (idx_m) |v| v else @as(u32, @truncate(elem(M, 2 * i + sel, 16))));
        put(&res, i, 32, fp.fma(@truncate(elem(D, i, 32)), nn, mm));
    }
    set(r, d, true, res);
}

fn v8Ops(x: u32, r: *[64]u32, fp: *Fp) Error!void {
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const a = bits(x, 11, 8);
    if (bit(x, 23) == 0 and a == 0b1100) {
        // SHA1C/P/M/SU0 (U 0), SHA256H/H2/SU1 (U 1): Q registers.
        try evens(&.{ d, n, m });
        const D = get(r, d, true);
        const N = get(r, n, true);
        const M = get(r, m, true);
        const size = bits(x, 21, 20);
        const res: u128 = if (bit(x, 24) == 0) switch (size) {
            0 => crypto.sha1Hash(D, @truncate(N), M, .c),
            1 => crypto.sha1Hash(D, @truncate(N), M, .p),
            2 => crypto.sha1Hash(D, @truncate(N), M, .m),
            else => crypto.sha1su0(D, N, M),
        } else switch (size) {
            0 => crypto.sha256h(D, N, M),
            1 => crypto.sha256h2(D, N, M),
            2 => crypto.sha256su1(D, N, M),
            else => return error.Undefined,
        };
        set(r, d, true, res);
        return;
    }
    if (bit(x, 23) == 0) {
        // VMAXNM/VMINNM (bit 21); bit 20 is half precision (FEAT_FP16,
        // `max` only).
        const h = bit(x, 20) != 0;
        const es: u32 = if (h) 16 else 32;
        const q = bit(x, 6) == 1;
        if (q) try evens(&.{ d, n, m });
        const N = get(r, n, q);
        const M = get(r, m, q);
        var res: u128 = 0;
        const lanes: u32 = (if (q) @as(u32, 128) else 64) / es;
        for (0..lanes) |k| {
            const i: u32 = @intCast(k);
            const e1: u32 = @truncate(elem(N, i, es));
            const e2: u32 = @truncate(elem(M, i, es));
            const v = if (bit(x, 21) == 0) fp.maxNumL(h, e1, e2) else fp.minNumL(h, e1, e2);
            put(&res, i, es, v);
        }
        set(r, d, q, res);
        return;
    }
    if (bits(x, 21, 20) != 0b11) {
        // VMULL.P64 Qd, Dn, Dm.
        try evens(&.{d});
        set(r, d, true, crypto.pmull64(getD(r, n), getD(r, m)));
        return;
    }
    const size = bits(x, 19, 18);
    const opc = bits(x, 10, 7);
    const op = bit(x, 6);
    switch (bits(x, 17, 16)) {
        0b00, 0b01 => {
            // AESE/AESD (opc 0110), AESMC/AESIMC (0111), op in bit 6; SHA1H.
            if (bits(x, 17, 16) == 0b00 and size != 0) return error.Undefined;
            if (bits(x, 17, 16) == 0b01 and size != 2) return error.Undefined;
            try evens(&.{ d, m });
            const D = get(r, d, true);
            const M = get(r, m, true);
            const res: u128 = if (bits(x, 17, 16) == 0b01)
                crypto.sha1h(@truncate(M))
            else if (opc == 0b0110)
                (if (op == 0) crypto.aese(D, M) else crypto.aesd(D, M))
            else
                (if (op == 0) crypto.aesmc(M) else crypto.aesimc(M));
            set(r, d, true, res);
            return;
        },
        0b10 => {
            if (opc == 0b0111) {
                // SHA1SU1 (op 0), SHA256SU0 (op 1).
                if (size != 2) return error.Undefined;
                try evens(&.{ d, m });
                const D = get(r, d, true);
                const M = get(r, m, true);
                set(r, d, true, if (op == 0) crypto.sha1su1(D, M) else crypto.sha256su0(D, M));
                return;
            }
            // VRINT{N,X,A,Z,M,P}: opc 1000, 1001, 1010, 1011, 1101, 1111;
            // size 1 half precision (FEAT_FP16, `max` only).
            if (size != 2 and size != 1) return error.Undefined;
            const h = size == 1;
            const es: u32 = if (h) 16 else 32;
            const q = op == 1;
            if (q) try evens(&.{ d, m });
            const M = get(r, m, q);
            var res: u128 = 0;
            const rm: sf.RMode = switch (opc) {
                0b1000, 0b1001, 0b1010 => .nearest,
                0b1011 => .zero,
                0b1101 => .minus,
                else => .plus,
            };
            const lanes: u32 = (if (q) @as(u32, 128) else 64) / es;
            for (0..lanes) |k| {
                const i: u32 = @intCast(k);
                const e: u32 = @truncate(elem(M, i, es));
                const v = if (h)
                    fp.takeH(sf.roundInt(F16, @truncate(e), rm, opc == 0b1010, opc == 0b1001, fp.m16()))
                else
                    fp.take(sf.roundInt(F32, e, rm, opc == 0b1010, opc == 0b1001, standard));
                put(&res, i, es, v);
            }
            set(r, d, q, res);
            return;
        },
        else => {
            // VCVT{A,N,P,M}{S,U}.F32: opc 00 rm U; size 1 the .F16 forms
            // (16-bit integers; FEAT_FP16, `max` only).
            if (size != 2 and size != 1) return error.Undefined;
            const h = size == 1;
            const es: u32 = if (h) 16 else 32;
            const q = op == 1;
            if (q) try evens(&.{ d, m });
            const M = get(r, m, q);
            var res: u128 = 0;
            const rm: sf.RMode = switch (bits(x, 9, 8)) {
                0, 1 => .nearest,
                2 => .plus,
                else => .minus,
            };
            const signed = bit(x, 7) == 0;
            const lanes: u32 = (if (q) @as(u32, 128) else 64) / es;
            for (0..lanes) |k| {
                const i: u32 = @intCast(k);
                const e: u32 = @truncate(elem(M, i, es));
                if (h) {
                    const c = sf.toIntRounded(F16, @truncate(squashH(fp, e)), 16, signed, 0, rm, bits(x, 9, 8) == 0, fp.m16());
                    fp.flags |= c.flags & ~sf.IDC;
                    put(&res, i, 16, c.value);
                    continue;
                }
                const c = sf.toIntRounded(F32, e, 32, signed, 0, rm, bits(x, 9, 8) == 0, standard);
                fp.flags |= c.flags;
                put(&res, i, 32, c.value);
            }
            set(r, d, q, res);
            return;
        },
    }
}

/// An `isV8` encoding as capstone and objdump write it (PLAN.md M29
/// CV-1's disassembler check); one with a reserved field as `.word`.
pub fn formatV8(w: *std.Io.Writer, x: u32) !void {
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const a = bits(x, 11, 8);
    const q = bit(x, 6) == 1;
    if (bit(x, 23) == 0 and a == 0b1100) {
        const size = bits(x, 21, 20);
        if ((d | n | m) & 1 != 0) return badV8(w, x);
        const names = [2][4][]const u8{
            .{ "sha1c.32", "sha1p.32", "sha1m.32", "sha1su0.32" },
            .{ "sha256h.32", "sha256h2.32", "sha256su1.32", "" },
        };
        const name = names[bit(x, 24)][size];
        if (name.len == 0) return badV8(w, x);
        return w.print("{s} q{d}, q{d}, q{d}", .{ name, d / 2, n / 2, m / 2 });
    }
    if (bit(x, 23) == 0) {
        if (bit(x, 20) != 0 or (q and (d | n | m) & 1 != 0)) return badV8(w, x);
        try w.print("{s}.f32 ", .{if (bit(x, 21) == 0) "vmaxnm" else "vminnm"});
        return regsV8(w, q, &.{ d, n, m });
    }
    if (bits(x, 21, 20) != 0b11) {
        if (d & 1 != 0) return badV8(w, x);
        return w.print("vmull.p64 q{d}, d{d}, d{d}", .{ d / 2, n, m });
    }
    const size = bits(x, 19, 18);
    const opc = bits(x, 10, 7);
    const op = bit(x, 6);
    switch (bits(x, 17, 16)) {
        0b00, 0b01 => {
            const sha = bits(x, 17, 16) == 0b01;
            if (size != (if (sha) @as(u32, 2) else 0) or (d | m) & 1 != 0) return badV8(w, x);
            const name = if (sha) "sha1h.32" else if (opc == 0b0110) (if (op == 0) "aese.8" else "aesd.8") else (if (op == 0) "aesmc.8" else "aesimc.8");
            return w.print("{s} q{d}, q{d}", .{ name, d / 2, m / 2 });
        },
        0b10 => {
            if (size != 2) return badV8(w, x);
            if (opc == 0b0111) {
                if ((d | m) & 1 != 0) return badV8(w, x);
                return w.print("{s} q{d}, q{d}", .{ if (op == 0) "sha1su1.32" else "sha256su0.32", d / 2, m / 2 });
            }
            if (q and (d | m) & 1 != 0) return badV8(w, x);
            const name = switch (opc) {
                0b1000 => "vrintn",
                0b1001 => "vrintx",
                0b1010 => "vrinta",
                0b1011 => "vrintz",
                0b1101 => "vrintm",
                else => "vrintp",
            };
            try w.print("{s}.f32 ", .{name});
            return regsV8(w, q, &.{ d, m });
        },
        else => {
            if (size != 2 or (q and (d | m) & 1 != 0)) return badV8(w, x);
            const rm = "anpm"[bits(x, 9, 8)];
            try w.print("vcvt{c}.{s}32.f32 ", .{ rm, if (bit(x, 7) == 0) "s" else "u" });
            return regsV8(w, q, &.{ d, m });
        },
    }
}

/// An immediate as capstone prints it: decimal up to 9, else hex.
pub fn capImm(w: *std.Io.Writer, v: u32) !void {
    if (v > 9) return w.print("#0x{x}", .{v});
    return w.print("#{d}", .{v});
}

fn regMax(w: *std.Io.Writer, q: bool, n: u32) !void {
    if (q) try w.print("q{d}", .{n / 2}) else try w.print("d{d}", .{n});
}

/// An `isMax` encoding (one `validFor` admits with `max`) as capstone 5
/// writes it, or -- where capstone has no decoding (FHM, BF16, I8MM) --
/// as LLVM's disassembler does (PLAN.md M30 CV-3's disassembler check).
pub fn formatMax(w: *std.Io.Writer, x: u32) !void {
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const q = bit(x, 6) == 1;
    const a = bits(x, 11, 8);
    const b4 = bit(x, 4);
    if (isShared(x)) return formatShared(w, x);
    if (bit(x, 23) == 0) {
        const u = bit(x, 24) == 1;
        if (u and b4 == 1 and (a == 0b1011 or a == 0b1100)) {
            try w.print("{s}.s{d} ", .{ if (a == 0b1011) "vqrdmlah" else "vqrdmlsh", @as(u32, 8) << @intCast(bits(x, 21, 20)) });
            return regsV8(w, q, &.{ d, n, m });
        }
        const op = bit(x, 21);
        const name: []const u8 = switch (a) {
            0b1100 => if (op == 0) "vfma" else "vfms",
            0b1101 => if (b4 == 0) (if (!u) (if (op == 0) "vadd" else "vsub") else (if (op == 0) "vpadd" else "vabd")) else (if (!u) (if (op == 0) "vmla" else "vmls") else "vmul"),
            0b1110 => if (b4 == 0) (if (!u) "vceq" else if (op == 0) "vcge" else "vcgt") else (if (op == 0) "vacge" else "vacgt"),
            else => if (b4 == 0) (if (!u) (if (op == 0) "vmax" else "vmin") else (if (op == 0) "vpmax" else "vpmin")) else (if (!u) (if (op == 0) "vrecps" else "vrsqrts") else (if (op == 0) "vmaxnm" else "vminnm")),
        };
        try w.print("{s}.f16 ", .{name});
        return regsV8(w, q, &.{ d, n, m });
    }
    if (b4 == 1) {
        // VCVT between fixed point and halves.
        const t: []const u8 = if (bit(x, 24) == 1) "u16" else "s16";
        if (a == 0b1100) try w.print("vcvt.f16.{s} ", .{t}) else try w.print("vcvt.{s}.f16 ", .{t});
        try regsV8(w, q, &.{ d, m });
        try w.writeAll(", ");
        return capImm(w, 16 - bits(x, 19, 16));
    }
    if (bits(x, 21, 20) != 0b11) {
        // By scalar: Q is bit 24.
        const qq = bit(x, 24) == 1;
        const size = bits(x, 21, 20);
        const sm = if (size == 1) bits(x, 2, 0) else bits(x, 3, 0);
        const idx = if (size == 1) (bit(x, 5) << 1) | bit(x, 3) else bit(x, 5);
        if (a == 0b1110 or a == 0b1111) {
            try w.print("{s}.s{d} ", .{ if (a == 0b1110) "vqrdmlah" else "vqrdmlsh", @as(u32, 8) << @intCast(size) });
        } else {
            try w.print("{s}.f16 ", .{switch (a) {
                0b0001 => "vmla",
                0b0101 => "vmls",
                else => "vmul",
            }});
        }
        try regsV8(w, qq, &.{ d, n });
        return w.print(", d{d}[{d}]", .{ sm, idx });
    }
    const opc = bits(x, 10, 7);
    switch (bits(x, 17, 16)) {
        0b01 => {
            const names = [8][]const u8{ "vcgt", "vcge", "vceq", "vcle", "vclt", "", "vabs", "vneg" };
            const op = bits(x, 9, 7);
            try w.print("{s}.f16 ", .{names[op]});
            try regsV8(w, q, &.{ d, m });
            if (op <= 0b100) try w.writeAll(", #0");
        },
        0b10 => {
            if (bits(x, 10, 6) == 0b11001) return w.print("vcvt.bf16.f32 d{d}, q{d}", .{ d, m / 2 });
            const name = switch (opc) {
                0b1000 => "vrintn",
                0b1001 => "vrintx",
                0b1010 => "vrinta",
                0b1011 => "vrintz",
                0b1101 => "vrintm",
                else => "vrintp",
            };
            try w.print("{s}.f16 ", .{name});
            try regsV8(w, q, &.{ d, m });
        },
        else => {
            const u: []const u8 = if (bit(x, 7) == 1) "u16" else "s16";
            if (opc <= 0b0111) {
                try w.print("vcvt{c}.{s}.f16 ", .{ "anpm"[bits(x, 9, 8)], u });
            } else if (opc == 0b1010 or opc == 0b1011) {
                try w.print("{s}.f16 ", .{if (opc == 0b1010) "vrecpe" else "vrsqrte"});
            } else {
                const t: []const u8 = switch (bits(x, 8, 7)) {
                    0 => "f16.s16",
                    1 => "f16.u16",
                    2 => "s16.f16",
                    else => "u16.f16",
                };
                try w.print("vcvt.{s} ", .{t});
            }
            try regsV8(w, q, &.{ d, m });
        },
    }
}

fn formatShared(w: *std.Io.Writer, x: u32) !void {
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const q = bit(x, 6) == 1;
    const cp = bits(x, 11, 8);
    const b4 = bit(x, 4);
    if (bits(x, 31, 25) == 0b1111110) {
        const b2423 = bits(x, 24, 23);
        const b2120 = bits(x, 21, 20);
        if (cp == 0b1000 and b4 == 0) {
            const ty: []const u8 = if (bit(x, 20) == 0) "f16" else "f32";
            if (bit(x, 21) == 1) {
                try w.print("vcmla.{s} ", .{ty});
                try regsV8(w, q, &.{ d, n, m });
                try w.writeAll(", ");
                return capImm(w, 90 * b2423);
            }
            try w.print("vcadd.{s} ", .{ty});
            try regsV8(w, q, &.{ d, n, m });
            try w.writeAll(", ");
            return capImm(w, if (bit(x, 24) == 1) 270 else 90);
        }
        if (cp == 0b1101) {
            const name: []const u8 = if (b2120 == 0b00) "vdot.bf16" else if (b2423 == 0b01) "vusdot.s8" else if (b4 == 1) "vudot.u8" else "vsdot.s8";
            try w.print("{s} ", .{name});
            return regsV8(w, q, &.{ d, n, m });
        }
        if (cp == 0b1000 and b2120 == 0b10) {
            try w.print("{s}.f16 ", .{if (bit(x, 23) == 1) "vfmsl" else "vfmal"});
            if (q) return w.print("q{d}, d{d}, d{d}", .{ d / 2, n, m });
            return w.print("d{d}, s{d}, s{d}", .{ d, (bits(x, 19, 16) << 1) | bit(x, 7), (bits(x, 3, 0) << 1) | bit(x, 5) });
        }
        if (cp == 0b1000) {
            try w.print("{s}.bf16 ", .{if (q) "vfmat" else "vfmab"});
            return regsV8(w, true, &.{ d, n, m });
        }
        const name: []const u8 = if (b2120 == 0b00) "vmmla.bf16" else if (bit(x, 23) == 1) "vusmmla.s8" else if (b4 == 1) "vummla.u8" else "vsmmla.s8";
        try w.print("{s} ", .{name});
        return regsV8(w, true, &.{ d, n, m });
    }
    const b23 = bit(x, 23);
    const b2120 = bits(x, 21, 20);
    if (cp == 0b1000 and b4 == 0) {
        const h = b23 == 0;
        try w.print("vcmla.{s} ", .{if (h) "f16" else "f32"});
        try regsV8(w, q, &.{ d, n });
        if (h) try w.print(", d{d}[{d}], ", .{ bits(x, 3, 0), bit(x, 5) }) else try w.print(", d{d}[0], ", .{m});
        return capImm(w, 90 * b2120);
    }
    if (cp == 0b1101) {
        const name: []const u8 = if (b23 == 0 and b2120 == 0b10)
            (if (b4 == 0) "vsdot.s8" else "vudot.u8")
        else if (b23 == 1)
            (if (b4 == 0) "vusdot.s8" else "vsudot.u8")
        else
            "vdot.bf16";
        try w.print("{s} ", .{name});
        try regsV8(w, q, &.{ d, n });
        return w.print(", d{d}[{d}]", .{ bits(x, 3, 0), bit(x, 5) });
    }
    if (b2120 == 0b11) {
        try w.print("{s}.bf16 q{d}, q{d}, d{d}[{d}]", .{ if (q) "vfmat" else "vfmab", d / 2, n / 2, bits(x, 2, 0), (bit(x, 5) << 1) | bit(x, 3) });
        return;
    }
    try w.print("{s}.f16 ", .{if (bit(x, 20) == 1) "vfmsl" else "vfmal"});
    if (q) return w.print("q{d}, d{d}, d{d}[{d}]", .{ d / 2, n, bits(x, 2, 0), (bit(x, 5) << 1) | bit(x, 3) });
    return w.print("d{d}, s{d}, s{d}[{d}]", .{ d, (bits(x, 19, 16) << 1) | bit(x, 7), (bits(x, 2, 0) << 1) | bit(x, 5), bit(x, 3) });
}

fn badV8(w: *std.Io.Writer, x: u32) !void {
    return w.print(".word 0x{x:0>8}", .{x});
}

fn regsV8(w: *std.Io.Writer, q: bool, regs: []const u32) !void {
    for (regs, 0..) |r, k| {
        if (k != 0) try w.writeAll(", ");
        if (q) try w.print("q{d}", .{r / 2}) else try w.print("d{d}", .{r});
    }
}

// -- floating point lanes ---------------------------------------------------

const Fp = struct {
    flags: u32 = 0,
    /// FPSCR.AHP: the standard FPSCR value keeps it, so the half
    /// conversions follow it.
    ahp: bool = false,
    /// FPSCR.FZ16: half-precision lanes (FEAT_FP16) use QEMU's
    /// FPST_STD_F16 -- round to nearest, default NaN, FZ16's flush (which
    /// raises no IDC) -- not the single-precision standard value.
    fz16: bool = false,

    fn m16(self: *const Fp) sf.Mode {
        return .{ .dn = true, .fz = self.fz16 };
    }
    fn takeH(self: *Fp, res: sf.Result(u16)) u32 {
        self.flags |= res.flags & ~sf.IDC;
        return res.value;
    }
    // Lane ops at either precision: `h` half (the low 16 bits), else single.
    fn addL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.add(F16, @truncate(a), @truncate(b), self.m16())) else self.add(a, b);
    }
    fn subL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.sub(F16, @truncate(a), @truncate(b), self.m16())) else self.sub(a, b);
    }
    fn mulL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.mul(F16, @truncate(a), @truncate(b), self.m16())) else self.mul(a, b);
    }
    fn divL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.div(F16, @truncate(a), @truncate(b), self.m16())) else self.take(sf.div(F32, a, b, standard));
    }
    fn fmaL(self: *Fp, h: bool, acc: u32, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.mulAdd(F16, @truncate(acc), @truncate(a), @truncate(b), self.m16())) else self.fma(acc, a, b);
    }
    fn maxL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.max(F16, @truncate(a), @truncate(b), self.m16())) else self.max(a, b);
    }
    fn minL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.min(F16, @truncate(a), @truncate(b), self.m16())) else self.min(a, b);
    }
    fn maxNumL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.maxNum(F16, @truncate(a), @truncate(b), self.m16())) else self.take(sf.maxNum(F32, a, b, standard));
    }
    fn minNumL(self: *Fp, h: bool, a: u32, b: u32) u32 {
        return if (h) self.takeH(sf.minNum(F16, @truncate(a), @truncate(b), self.m16())) else self.take(sf.minNum(F32, a, b, standard));
    }
    fn cmpL(self: *Fp, h: bool, a: u32, b: u32, signal: bool) u4 {
        if (!h) return self.cmp(a, b, signal);
        const res = sf.compare(F16, @truncate(a), @truncate(b), signal, self.m16());
        self.flags |= res.flags & ~sf.IDC;
        return res.value;
    }

    fn take(self: *Fp, res: sf.Result(u32)) u32 {
        self.flags |= res.flags;
        return res.value;
    }

    fn add(self: *Fp, a: u32, b: u32) u32 {
        return self.take(sf.add(F32, a, b, standard));
    }
    fn sub(self: *Fp, a: u32, b: u32) u32 {
        return self.take(sf.sub(F32, a, b, standard));
    }
    fn mul(self: *Fp, a: u32, b: u32) u32 {
        return self.take(sf.mul(F32, a, b, standard));
    }
    fn fma(self: *Fp, acc: u32, a: u32, b: u32) u32 {
        return self.take(sf.mulAdd(F32, acc, a, b, standard));
    }
    fn max(self: *Fp, a: u32, b: u32) u32 {
        return self.take(sf.max(F32, a, b, standard));
    }
    fn min(self: *Fp, a: u32, b: u32) u32 {
        return self.take(sf.min(F32, a, b, standard));
    }
    /// The compare's NZCV: 0110 equal, 1000 less, 0010 greater, 0011
    /// unordered.
    fn cmp(self: *Fp, a: u32, b: u32, signal: bool) u4 {
        const res = sf.compare(F32, a, b, signal, standard);
        self.flags |= res.flags;
        return res.value;
    }
    fn abs(a: u32) u32 {
        return a & 0x7fff_ffff;
    }
};

const two: u32 = 0x4000_0000;
const three: u32 = 0x4040_0000;
const one_half: u32 = 0x3fc0_0000;

fn isNan(a: u32) bool {
    return a & 0x7f80_0000 == 0x7f80_0000 and a & 0x007f_ffff != 0;
}

fn isInf(a: u32) bool {
    return a & 0x7fff_ffff == 0x7f80_0000;
}

/// A flushed zero: zero, or a denormal standard mode treats as one.
fn isZeroish(a: u32) bool {
    return a & 0x7f80_0000 == 0;
}

/// VRECPS: 2 - a*b, with infinity times zero giving 2 (FPRecipStep).
fn recipStep(fp: *Fp, a: u32, b: u32) u32 {
    if (isNan(a) or isNan(b)) return fp.add(a, b);
    if ((isInf(a) and isZeroish(b)) or (isZeroish(a) and isInf(b))) {
        if (a & 0x007f_ffff != 0 and isZeroish(a)) fp.flags |= sf.IDC;
        if (b & 0x007f_ffff != 0 and isZeroish(b)) fp.flags |= sf.IDC;
        return two;
    }
    return fp.sub(two, fp.mul(a, b));
}

/// VRSQRTS: (3 - a*b) / 2, with infinity times zero giving 1.5.
fn rsqrtStep(fp: *Fp, a: u32, b: u32) u32 {
    if (isNan(a) or isNan(b)) return fp.add(a, b);
    if ((isInf(a) and isZeroish(b)) or (isZeroish(a) and isInf(b))) {
        if (a & 0x007f_ffff != 0 and isZeroish(a)) fp.flags |= sf.IDC;
        if (b & 0x007f_ffff != 0 and isZeroish(b)) fp.flags |= sf.IDC;
        return one_half;
    }
    const p = fp.mul(a, b);
    const d = fp.sub(three, p);
    // Halve exactly: the architecture divides by two without rounding
    // error beyond what the subtraction made.
    return fp.mul(d, 0x3f00_0000);
}

/// VRECPS.F16 (QEMU's float16_recps_nf): inputs flushed by FZ16, then
/// 2 - a*b, infinity times zero giving 2.
fn recipStepH(fp: *Fp, a0: u32, b0: u32) u32 {
    const a = squashH(fp, a0);
    const b = squashH(fp, b0);
    if ((isInfH(a) and b & 0x7fff == 0) or (isInfH(b) and a & 0x7fff == 0)) return 0x4000;
    return fp.subL(true, 0x4000, fp.mulL(true, a, b));
}

/// VRSQRTS.F16 (float16_rsqrts_nf): (3 - a*b) / 2, infinity times zero 1.5.
fn rsqrtStepH(fp: *Fp, a0: u32, b0: u32) u32 {
    const a = squashH(fp, a0);
    const b = squashH(fp, b0);
    if ((isInfH(a) and b & 0x7fff == 0) or (isInfH(b) and a & 0x7fff == 0)) return 0x3e00;
    return fp.divL(true, fp.subL(true, 0x4200, fp.mulL(true, a, b)), 0x4000);
}

fn isInfH(a: u32) bool {
    return a & 0x7fff == 0x7c00;
}

fn isNanH(a: u32) bool {
    return a & 0x7c00 == 0x7c00 and a & 0x3ff != 0;
}

/// float16_squash_input_denormal under FPST_STD_F16: a denormal is zero
/// when FZ16 is set (no IDC: FZ16's flush raises none).
fn squashH(fp: *const Fp, a: u32) u32 {
    const v = a & 0xffff;
    if (fp.fz16 and v & 0x7c00 == 0 and v & 0x3ff != 0) return v & 0x8000;
    return v;
}

/// FEAT_RDM's VQRDMLAH/VQRDMLSH lane (QEMU's do_sqrdmlah_h/_s): the
/// rounded doubled product's high half added to (or, `sub`, the negated
/// product to) the accumulator, saturated.
fn rdmlah(n: u64, m: u64, acc: u64, esize: u32, sub: bool, qc: *bool) u64 {
    var p: i128 = sext(n, esize) * sext(m, esize);
    if (sub) p = -p;
    const sh: u7 = @intCast(esize - 1);
    p += (sext(acc, esize) << sh) + (@as(i128, 1) << (sh - 1));
    return sat(p >> sh, esize, false, qc);
}

/// VRECPE.F16 (QEMU's HELPER(recpe_f16) with FPST_STD_F16).
fn recpeF16(fp: *Fp, x0: u32) u32 {
    const x = squashH(fp, x0);
    const sign = x & 0x8000;
    if (isNanH(x)) {
        if (x & 0x200 == 0) fp.flags |= sf.IOC;
        return 0x7e00;
    }
    if (isInfH(x)) return sign;
    if (x & 0x7fff == 0) {
        fp.flags |= sf.DZC;
        return sign | 0x7c00;
    }
    if (x & 0x7fff < (1 << 8)) {
        // Below 2^-16: overflows; round to nearest goes to infinity.
        fp.flags |= sf.OFC | sf.IXC;
        return sign | 0x7c00;
    }
    var exp: i32 = @intCast((x >> 10) & 0x1f);
    if (exp >= 29 and fp.fz16) {
        fp.flags |= sf.UFC;
        return sign;
    }
    const frac = callRecipEstimate(&exp, 29, @as(u64, x & 0x3ff) << 42);
    return sign | (@as(u32, @intCast(exp & 0x1f)) << 10) | @as(u32, @intCast((frac >> 42) & 0x3ff));
}

/// call_recip_estimate (8-bit precision): `exp` and the fraction with its
/// binary point at bit 52; the result's fraction, `exp` the result's.
fn callRecipEstimate(exp: *i32, exp_off: i32, frac0: u64) u64 {
    var frac = frac0;
    if (exp.* == 0) {
        if ((frac >> 51) & 1 == 0) {
            exp.* = -1;
            frac <<= 2;
        } else {
            frac <<= 1;
        }
    }
    const scaled: u32 = (1 << 8) | @as(u32, @intCast((frac >> 44) & 0xff));
    const est = recipEstimate(scaled);
    var rexp = exp_off - exp.*;
    var rfrac: u64 = @as(u64, est & 0xff) << 44;
    if (rexp == 0) {
        rfrac = (rfrac >> 1) | (@as(u64, 1) << 51);
    } else if (rexp == -1) {
        rfrac = (rfrac >> 2) | (@as(u64, 1) << 50);
        rexp = 0;
    }
    exp.* = rexp;
    return rfrac;
}

/// VRSQRTE.F16 (QEMU's HELPER(rsqrte_f16)).
fn rsqrteF16(fp: *Fp, x0: u32) u32 {
    const x = squashH(fp, x0);
    if (isNanH(x)) {
        if (x & 0x200 == 0) fp.flags |= sf.IOC;
        return 0x7e00;
    }
    if (x & 0x7fff == 0) {
        fp.flags |= sf.DZC;
        return (x & 0x8000) | 0x7c00;
    }
    if (x & 0x8000 != 0) {
        fp.flags |= sf.IOC;
        return 0x7e00;
    }
    if (isInfH(x)) return 0;
    var exp: i32 = @intCast((x >> 10) & 0x1f);
    var frac: u64 = @as(u64, x & 0x3ff) << 42;
    if (exp == 0) {
        while ((frac >> 51) & 1 == 0) {
            frac <<= 1;
            exp -= 1;
        }
        frac = (frac & ((@as(u64, 1) << 51) - 1)) << 1;
    }
    const scaled: u32 = if (exp & 1 != 0)
        (1 << 7) | @as(u32, @intCast((frac >> 45) & 0x7f))
    else
        (1 << 8) | @as(u32, @intCast((frac >> 44) & 0xff));
    const est = rsqrtEstimate(scaled);
    const rexp = @divTrunc(44 - exp, 2);
    return (@as(u32, @intCast(rexp & 0x1f)) << 10) | ((est & 0xff) << 2);
}

/// The 9-bit reciprocal estimate (RecipEstimate, ARMv7).
pub fn recipEstimate(a: u32) u32 {
    const aa = a * 2 + 1;
    const b = (@as(u32, 1) << 19) / aa;
    return (b + 1) >> 1;
}

/// The 9-bit reciprocal square root estimate (RecipSqrtEstimate, ARMv7):
/// `a` in [128, 512), already scaled.
pub fn rsqrtEstimate(a0: u32) u32 {
    var a = a0;
    if (a < 256) {
        a = a * 2 + 1;
    } else {
        a = (a >> 1) << 1;
        a = (a + 1) * 2;
    }
    var b: u32 = 512;
    while (a * (b + 1) * (b + 1) < (@as(u32, 1) << 28)) b += 1;
    return (b + 1) >> 1;
}

/// VRECPE.F32 (FPRecipEstimate with the standard FPSCR value).
fn recpeF32(fp: *Fp, x: u32) u32 {
    const sign = x & 0x8000_0000;
    if (isNan(x)) {
        if (x & 0x0040_0000 == 0) fp.flags |= sf.IOC;
        return 0x7fc0_0000;
    }
    if (isInf(x)) return sign;
    if (isZeroish(x)) {
        if (x & 0x007f_ffff != 0) fp.flags |= sf.IDC;
        fp.flags |= sf.DZC;
        return sign | 0x7f80_0000;
    }
    const exp = (x >> 23) & 0xff;
    if (exp >= 253) {
        // The reciprocal is below the normal range: flushed to zero.
        fp.flags |= sf.UFC;
        return sign;
    }
    const scaled = 256 | ((x >> 15) & 0xff);
    const est = recipEstimate(scaled);
    const rexp = 253 - exp;
    return sign | (rexp << 23) | ((est & 0xff) << 15);
}

/// VRSQRTE.F32.
fn rsqrteF32(fp: *Fp, x: u32) u32 {
    if (isNan(x)) {
        if (x & 0x0040_0000 == 0) fp.flags |= sf.IOC;
        return 0x7fc0_0000;
    }
    if (isZeroish(x)) {
        if (x & 0x007f_ffff != 0) fp.flags |= sf.IDC;
        fp.flags |= sf.DZC;
        return (x & 0x8000_0000) | 0x7f80_0000;
    }
    if (x & 0x8000_0000 != 0) {
        fp.flags |= sf.IOC;
        return 0x7fc0_0000;
    }
    if (isInf(x)) return 0;
    const exp = (x >> 23) & 0xff;
    const frac = x & 0x007f_ffff;
    // Odd exponents scale into [128, 256), even ones into [256, 512).
    const scaled = if (exp & 1 == 0) 256 | (frac >> 15) else 128 | (frac >> 16);
    const est = rsqrtEstimate(scaled);
    const rexp = (380 - exp) / 2;
    return (rexp << 23) | ((est & 0xff) << 15);
}

/// VRECPE.U32 (UnsignedRecipEstimate).
pub fn recpeU32(x: u32) u32 {
    if (x & 0x8000_0000 == 0) return 0xffff_ffff;
    return recipEstimate(x >> 23) << 23;
}

/// VRSQRTE.U32 (UnsignedRSqrtEstimate).
pub fn rsqrteU32(x: u32) u32 {
    if (x & 0xc000_0000 == 0) return 0xffff_ffff;
    return rsqrtEstimate(x >> 23) << 23;
}

// -- data processing --------------------------------------------------------

fn dataProcessing(x: u32, r: *[64]u32, fpscr: *u32) Error!void {
    var qc = false;
    var fp = Fp{ .ahp = fpscr.* & (1 << 26) != 0, .fz16 = fpscr.* & (1 << 19) != 0 };
    defer {
        if (qc) fpscr.* |= QC;
        fpscr.* |= fp.flags;
    }
    if (isV8(x)) return v8Ops(x, r, &fp);
    if (bit(x, 23) == 0) return threeSame(x, r, &qc, &fp);
    if (bit(x, 4) == 1) {
        if (bits(x, 21, 19) == 0 and bit(x, 7) == 0) return modifiedImmediate(x, r);
        return shiftImmediate(x, r, &qc, &fp);
    }
    if (bits(x, 21, 20) != 0b11) {
        if (bit(x, 6) == 0) return threeDifferent(x, r, &qc);
        return byScalar(x, r, &qc, &fp);
    }
    if (bit(x, 24) == 0) return vext(x, r);
    if (bit(x, 11) == 0) return twoMisc(x, r, &qc, &fp);
    if (bits(x, 11, 10) == 0b10) return vtbl(x, r);
    if (bits(x, 11, 7) == 0b11000) return vdupScalar(x, r);
    return error.Undefined;
}

/// The shift-by-register family: `v` shifted by the signed low byte of
/// `sh`, rounding and saturating as asked.
pub fn shiftReg(v: u64, sh: u64, esize: u32, unsigned: bool, round: bool, saturate: bool, qc: *bool) u64 {
    const s: i32 = @as(i8, @bitCast(@as(u8, @truncate(sh))));
    const a = num(v, esize, unsigned);
    var res: i128 = undefined;
    if (s >= 64) {
        // Everything shifted out: zero, or saturated by the sign.
        if (!saturate or a == 0) return 0;
        res = if (a > 0) @as(i128, 1) << 100 else -(@as(i128, 1) << 100);
    } else if (s >= 0) {
        res = a << @intCast(s); // below 2^127: a < 2^64, s < 64
    } else {
        const n: u7 = @intCast(@min(-s, 100));
        const rnd: i128 = if (round) @as(i128, 1) << (n - 1) else 0;
        res = (a + rnd) >> n;
    }
    return if (saturate) sat(res, esize, unsigned, qc) else trunc(res);
}

fn threeSame(x: u32, r: *[64]u32, qc: *bool, fp: *Fp) Error!void {
    const u = bit(x, 24) == 1;
    const q = bit(x, 6) == 1;
    const size = bits(x, 21, 20);
    const a = bits(x, 11, 8);
    const b = bit(x, 4);
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    if (q) try evens(&.{ d, n, m });
    const N = get(r, n, q);
    const M = get(r, m, q);
    const D = get(r, d, q);
    const regs: u32 = if (q) 2 else 1;

    // The logical operations work on the whole register.
    if (a == 0b0001 and b == 1) {
        const res: u128 = if (!u) switch (size) {
            0 => N & M, // VAND
            1 => N & ~M, // VBIC
            2 => N | M, // VORR (VMOV)
            else => N | ~M, // VORN
        } else switch (size) {
            0 => N ^ M, // VEOR
            1 => (D & N) | (~D & M), // VBSL
            2 => (N & M) | (D & ~M), // VBIT
            else => (D & M) | (N & ~M), // VBIF
        };
        set(r, d, q, res);
        return;
    }

    // VQRDMLAH (1011) and VQRDMLSH (1100), U 1 and bit 4 set (FEAT_RDM).
    if (u and b == 1 and (a == 0b1011 or a == 0b1100)) {
        if (size != 1 and size != 2) return error.Undefined;
        const esize = @as(u32, 8) << @intCast(size);
        var res: u128 = 0;
        for (0..64 * regs / esize) |k| {
            const i: u32 = @intCast(k);
            put(&res, i, esize, rdmlah(elem(N, i, esize), elem(M, i, esize), elem(D, i, esize), esize, a == 0b1100, qc));
        }
        set(r, d, q, res);
        return;
    }

    // Floating point: size<0> is the precision -- single, or half
    // (FEAT_FP16, which `validFor` admits only with `max`).
    if (a >= 0b1101 or (a == 0b1100 and b == 1)) {
        const h = size & 1 != 0;
        const es: u32 = if (h) 16 else 32;
        const sign: u32 = if (h) 0x8000 else 0x8000_0000;
        const ones: u32 = @truncate(mask(es));
        const op = size >> 1;
        const lanes = (64 / es) * regs;
        var res: u128 = D;
        const pairwise = a == 0b1101 and b == 0 and u and op == 0 or (a == 0b1111 and b == 0 and u);
        if (pairwise) {
            if (q) return error.Undefined;
            // The low half of the result from N's pairs, the high from M's.
            const per = 64 / es;
            for (0..per) |k| {
                const i: u32 = @intCast(k);
                const src = if (i < per / 2) N else M;
                const j = (i % (per / 2)) * 2;
                const e0: u32 = @truncate(elem(src, j, es));
                const e1: u32 = @truncate(elem(src, j + 1, es));
                const v = if (a == 0b1101) fp.addL(h, e0, e1) else if (op == 0) fp.maxL(h, e0, e1) else fp.minL(h, e0, e1);
                put(&res, i, es, v);
            }
            set(r, d, q, res);
            return;
        }
        for (0..lanes) |k| {
            const i: u32 = @intCast(k);
            const e1: u32 = @truncate(elem(N, i, es));
            const e2: u32 = @truncate(elem(M, i, es));
            const ed: u32 = @truncate(elem(D, i, es));
            const v: u32 = switch (a) {
                0b1100 => if (u) return error.Undefined else fp.fmaL(h, ed, if (op == 1) e1 ^ sign else e1, e2), // VFMA/VFMS
                0b1101 => if (b == 0) blk: {
                    if (!u) break :blk if (op == 0) fp.addL(h, e1, e2) else fp.subL(h, e1, e2);
                    // VABD: |a - b|
                    break :blk fp.subL(h, e1, e2) & ~sign;
                } else blk: {
                    if (!u) {
                        const p = fp.mulL(h, e1, e2);
                        break :blk if (op == 0) fp.addL(h, ed, p) else fp.subL(h, ed, p);
                    }
                    if (op != 0) return error.Undefined;
                    break :blk fp.mulL(h, e1, e2);
                },
                0b1110 => if (b == 0) blk: {
                    if (!u) {
                        if (op != 0) return error.Undefined;
                        break :blk if (fp.cmpL(h, e1, e2, false) == 0b0110) ones else 0; // VCEQ
                    }
                    const c = fp.cmpL(h, e1, e2, true);
                    const ge = c == 0b0110 or c == 0b0010;
                    break :blk if ((op == 0 and ge) or (op == 1 and c == 0b0010)) ones else 0; // VCGE, VCGT
                } else blk: {
                    if (!u) return error.Undefined;
                    const c = fp.cmpL(h, e1 & ~sign, e2 & ~sign, true);
                    const ge = c == 0b0110 or c == 0b0010;
                    break :blk if ((op == 0 and ge) or (op == 1 and c == 0b0010)) ones else 0; // VACGE, VACGT
                },
                else => if (b == 0) (if (op == 0) fp.maxL(h, e1, e2) else fp.minL(h, e1, e2)) else blk: {
                    if (u) return error.Undefined;
                    if (h) break :blk if (op == 0) recipStepH(fp, e1, e2) else rsqrtStepH(fp, e1, e2);
                    break :blk if (op == 0) recipStep(fp, e1, e2) else rsqrtStep(fp, e1, e2);
                },
            };
            put(&res, i, es, v);
        }
        set(r, d, q, res);
        return;
    }

    const esize = @as(u32, 8) << @intCast(size);
    const count = 64 * regs / esize;
    // Only VQADD, VQSUB, the register shifts, VADD and VSUB have 64-bit
    // elements.
    const allow64 = (a == 0b0000 and b == 1) or (a == 0b0010 and b == 1) or a == 0b0100 or a == 0b0101 or (a == 0b1000 and b == 0);
    if (size == 3 and !allow64) return error.Undefined;

    // Pairwise (D only): the low half of the result from N's pairs, the
    // high half from M's.
    if (a == 0b1010 or (a == 0b1011 and b == 1)) {
        if (q) return error.Undefined;
        if (a == 0b1011 and u) return error.Undefined;
        var res: u128 = 0;
        const half = count / 2;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            const src = if (i < half) N else M;
            const j = (i % half) * 2;
            const p = num(elem(src, j, esize), esize, u);
            const s = num(elem(src, j + 1, esize), esize, u);
            const v: i128 = if (a == 0b1011) p + s else if (b == 0) @max(p, s) else @min(p, s);
            put(&res, i, esize, trunc(v));
        }
        set(r, d, q, res);
        return;
    }

    var res: u128 = 0;
    for (0..count) |k| {
        const i: u32 = @intCast(k);
        const e1 = elem(N, i, esize);
        const e2 = elem(M, i, esize);
        const ed = elem(D, i, esize);
        const x1 = num(e1, esize, u);
        const x2 = num(e2, esize, u);
        const v: u64 = switch (a) {
            0b0000 => if (b == 0) trunc((x1 + x2) >> 1) else sat(x1 + x2, esize, u, qc), // VHADD, VQADD
            0b0001 => trunc((x1 + x2 + 1) >> 1), // VRHADD
            0b0010 => if (b == 0) trunc((x1 - x2) >> 1) else sat(x1 - x2, esize, u, qc), // VHSUB, VQSUB
            0b0011 => if ((b == 0 and x1 > x2) or (b == 1 and x1 >= x2)) mask(esize) else 0, // VCGT, VCGE
            // The shifts take the value from Vm and the shift from Vn.
            0b0100 => shiftReg(e2, e1, esize, u, false, b == 1, qc), // VSHL, VQSHL
            0b0101 => shiftReg(e2, e1, esize, u, true, b == 1, qc), // VRSHL, VQRSHL
            0b0110 => trunc(if (b == 0) @max(x1, x2) else @min(x1, x2)), // VMAX, VMIN
            0b0111 => blk: {
                const diff = if (x1 > x2) x1 - x2 else x2 - x1;
                break :blk trunc(if (b == 0) diff else @as(i128, ed) + diff); // VABD, VABA
            },
            0b1000 => if (b == 0)
                trunc(if (u) @as(i128, e1) - e2 else @as(i128, e1) + e2) // VADD, VSUB
            else if (!u)
                (if (e1 & e2 != 0) mask(esize) else 0) // VTST
            else
                (if (e1 == e2) mask(esize) else 0), // VCEQ
            0b1001 => if (b == 0) blk: {
                const p = @as(i128, e1) * e2;
                break :blk trunc(if (u) @as(i128, ed) - p else @as(i128, ed) + p); // VMLA, VMLS
            } else if (!u) trunc(@as(i128, e1) * e2) else blk: {
                if (size != 0) return error.Undefined;
                break :blk polyMul(e1, e2, 8); // VMUL.P8
            },
            0b1011 => blk: {
                // VQDMULH, VQRDMULH: the high half of the doubled product.
                if (size == 0) return error.Undefined;
                const s1 = sext(e1, esize);
                const s2 = sext(e2, esize);
                const rnd: i128 = if (u) @as(i128, 1) << @intCast(esize - 1) else 0;
                break :blk sat((2 * s1 * s2 + rnd) >> @intCast(esize), esize, false, qc);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    set(r, d, q, res);
}

/// Carry-less multiply of two `w`-bit polynomials.
pub fn polyMul(a: u64, b: u64, w: u32) u64 {
    var res: u64 = 0;
    for (0..w) |k| {
        if ((b >> @intCast(k)) & 1 != 0) res ^= a << @intCast(k);
    }
    return res;
}

/// AdvSIMDExpandImm.
fn expandImm(op: u32, cmode: u32, imm8: u32) Error!u64 {
    const i: u64 = imm8;
    const rep32 = struct {
        fn f(v: u64) u64 {
            return v | (v << 32);
        }
    }.f;
    const rep16 = struct {
        fn f(v: u64) u64 {
            return v | (v << 16) | (v << 32) | (v << 48);
        }
    }.f;
    return switch (cmode >> 1) {
        0 => rep32(i),
        1 => rep32(i << 8),
        2 => rep32(i << 16),
        3 => rep32(i << 24),
        4 => rep16(i),
        5 => rep16(i << 8),
        6 => rep32(if (cmode & 1 == 0) (i << 8) | 0xff else (i << 16) | 0xffff),
        else => if (cmode & 1 == 0) blk: {
            if (op == 0) break :blk i * 0x0101_0101_0101_0101;
            var v: u64 = 0;
            for (0..8) |k| if ((imm8 >> @intCast(k)) & 1 != 0) {
                v |= @as(u64, 0xff) << @intCast(8 * k);
            };
            break :blk v;
        } else blk: {
            if (op == 1) return error.Undefined;
            // a:NOT(b):bbbbb:cdefgh:Zeros(19)
            const b6 = (imm8 >> 6) & 1;
            const f: u64 = (@as(u64, imm8 >> 7) << 31) | (@as(u64, b6 ^ 1) << 30) |
                (@as(u64, if (b6 == 1) 0x1f else 0) << 25) | (@as(u64, imm8 & 0x3f) << 19);
            break :blk rep32(f);
        },
    };
}

fn modifiedImmediate(x: u32, r: *[64]u32) Error!void {
    const q = bit(x, 6) == 1;
    const d = vd(x);
    if (q) try evens(&.{d});
    const op = bit(x, 5);
    const cmode = bits(x, 11, 8);
    const imm8 = (bit(x, 24) << 7) | (bits(x, 18, 16) << 4) | bits(x, 3, 0);
    const imm = try expandImm(op, cmode, imm8);
    const wide: u128 = @as(u128, imm) | (if (q) @as(u128, imm) << 64 else 0);
    const D = get(r, d, q);
    const orr_bic = cmode & 1 == 1 and cmode < 0b1100;
    const res: u128 = if (orr_bic)
        (if (op == 0) D | wide else D & ~wide)
    else if (op == 1 and cmode != 0b1110)
        ~wide
    else
        wide;
    set(r, d, q, if (q) res else res & 0xffff_ffff_ffff_ffff);
}

fn shiftImmediate(x: u32, r: *[64]u32, qc: *bool, fp: *Fp) Error!void {
    const u = bit(x, 24) == 1;
    const l = bit(x, 7);
    const imm6 = bits(x, 21, 16);
    const a = bits(x, 11, 8);
    const q = bit(x, 6) == 1;
    const d = vd(x);
    const m = vm(x);
    const imm7 = (l << 6) | imm6;
    const esize: u32 = if (l == 1) 64 else if (imm6 >= 32) 32 else if (imm6 >= 16) 16 else 8;
    const right: u32 = 2 * esize - imm7; // for the right shifts
    const left: u32 = imm7 - esize; // for the left shifts

    // The narrowing shifts (Q source, D result) and VSHLL.
    if (a == 0b1000 or a == 0b1001 or a == 0b1010) {
        if (l == 1) return error.Undefined;
        if (a == 0b1010) {
            // VSHLL / VMOVL: D source, Q result; bit 6 must be clear.
            if (q) return error.Undefined;
            try evens(&.{d});
            const M = get(r, m, false);
            var res: u128 = 0;
            for (0..64 / esize) |k| {
                const i: u32 = @intCast(k);
                put(&res, i, 2 * esize, trunc(num(elem(M, i, esize), esize, u) << @intCast(left)));
            }
            set(r, d, true, res);
            return;
        }
        try evens(&.{m});
        const M = get(r, m, true);
        const round = q; // bit 6 selects the rounding forms here
        var res: u128 = 0;
        for (0..64 / esize) |k| {
            const i: u32 = @intCast(k);
            const e = elem(M, i, 2 * esize);
            const rnd: i128 = if (round) @as(i128, 1) << @intCast(right - 1) else 0;
            const v: u64 = if (a == 0b1000 and !u)
                trunc((@as(i128, e) + rnd) >> @intCast(right)) // VSHRN, VRSHRN
            else if (a == 0b1000)
                sat((sext(e, 2 * esize) + rnd) >> @intCast(right), esize, true, qc) // VQSHRUN, VQRSHRUN
            else
                sat((num(e, 2 * esize, u) + rnd) >> @intCast(right), esize, u, qc); // VQSHRN, VQRSHRN
            put(&res, i, esize, v);
        }
        set(r, d, false, res);
        return;
    }
    if (q) try evens(&.{ d, m });
    const regs: u32 = if (q) 2 else 1;
    const count = 64 * regs / esize;
    const M = get(r, m, q);
    const D = get(r, d, q);

    if (a == 0b1100 or a == 0b1101) {
        // VCVT between 16-bit fixed point and halves (FEAT_FP16, `max`
        // only): imm6 11xxxx, 16 - imm6<3:0> fraction bits; to a half
        // rounded to nearest, from one toward zero.
        if (l == 1 or bits(x, 21, 20) != 0b11) return error.Undefined;
        const fbits: u8 = @intCast(16 - bits(x, 19, 16));
        var res: u128 = 0;
        for (0..(if (q) @as(u32, 8) else 4)) |k| {
            const i: u32 = @intCast(k);
            const e = elem(M, i, 16);
            const v: u64 = if (a == 0b1100)
                fp.takeH(sf.fromInt(F16, if (u) e else @bitCast(@as(i64, @as(i16, @bitCast(@as(u16, @truncate(e)))))), 16, !u, fbits, fp.m16()))
            else blk: {
                const c = sf.toInt(F16, @truncate(e), 16, !u, fbits, .zero, fp.m16());
                fp.flags |= c.flags & ~sf.IDC;
                break :blk c.value & 0xffff;
            };
            put(&res, i, 16, v);
        }
        set(r, d, q, res);
        return;
    }
    if (a >= 0b1110) {
        // VCVT between fixed point and single precision: esize 32 only.
        if (imm6 < 32) return error.Undefined;
        const fbits: u8 = @intCast(64 - imm6);
        var res: u128 = 0;
        for (0..count) |k| {
            const i: u32 = @intCast(k);
            const e = elem(M, i, 32);
            const v: u64 = if (a == 0b1110) blk: {
                const res1 = sf.fromInt(F32, if (u) e else @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(e)))))), 32, !u, fbits, standard);
                fp.flags |= res1.flags;
                break :blk res1.value;
            } else blk: {
                const res1 = sf.toInt(F32, @truncate(e), 32, !u, fbits, .zero, standard);
                fp.flags |= res1.flags;
                break :blk res1.value;
            };
            put(&res, i, 32, v);
        }
        set(r, d, q, res);
        return;
    }

    var res: u128 = 0;
    for (0..count) |k| {
        const i: u32 = @intCast(k);
        const e = elem(M, i, esize);
        const ed = elem(D, i, esize);
        const xv = num(e, esize, u);
        const v: u64 = switch (a) {
            0b0000, 0b0001, 0b0010, 0b0011 => blk: {
                // VSHR, VSRA, VRSHR, VRSRA.
                const rnd: i128 = if (a & 2 != 0) @as(i128, 1) << @intCast(right - 1) else 0;
                const sh = (xv + rnd) >> @intCast(right);
                break :blk trunc(if (a & 1 != 0) @as(i128, ed) + sh else sh);
            },
            0b0100 => blk: {
                // VSRI: the shifted value's bits, the rest kept.
                if (!u) return error.Undefined;
                const keep: u64 = if (right >= esize) mask(esize) else ~(mask(esize) >> @intCast(right)) & mask(esize);
                const sh: u64 = if (right >= esize) 0 else e >> @intCast(right);
                break :blk (ed & keep) | sh;
            },
            0b0101 => blk: {
                const sh: u64 = trunc(@as(i128, e) << @intCast(left));
                if (!u) break :blk sh; // VSHL
                const keep: u64 = if (left == 0) 0 else mask(esize) >> @intCast(esize - left); // VSLI
                break :blk (ed & keep) | (sh & mask(esize));
            },
            0b0110 => blk: {
                // VQSHLU: signed in, unsigned out.
                if (!u) return error.Undefined;
                break :blk sat(sext(e, esize) << @intCast(left), esize, true, qc);
            },
            0b0111 => sat(xv << @intCast(left), esize, u, qc), // VQSHL
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    set(r, d, q, res);
}

fn threeDifferent(x: u32, r: *[64]u32, qc: *bool) Error!void {
    const u = bit(x, 24) == 1;
    const size = bits(x, 21, 20);
    const a = bits(x, 11, 8);
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    const esize = @as(u32, 8) << @intCast(size);
    const count = 64 / esize;
    const wide_n = a == 0b0001 or a == 0b0011; // VADDW, VSUBW
    const narrow = a == 0b0100 or a == 0b0110; // the HN forms
    if (narrow) try evens(&.{ n, m }) else try evens(&.{d});
    if (wide_n) try evens(&.{n});
    const N = get(r, n, wide_n or narrow);
    const M = get(r, m, narrow);
    const D = get(r, d, !narrow);
    var res: u128 = if (narrow) 0 else D;
    const doubling = a == 0b1001 or a == 0b1011 or a == 0b1101;
    if (doubling and (u or size == 0)) return error.Undefined;
    if (a == 0b1110 and (u or size != 0)) return error.Undefined;
    if (a == 0b1111) return error.Undefined;
    for (0..count) |k| {
        const i: u32 = @intCast(k);
        if (narrow) {
            // VADDHN, VRADDHN, VSUBHN, VRSUBHN: the high half of a
            // double-width sum or difference.
            const e1 = elem(N, i, 2 * esize);
            const e2 = elem(M, i, 2 * esize);
            const s: i128 = if (a == 0b0100) @as(i128, e1) + e2 else @as(i128, e1) - e2;
            const rnd: i128 = if (u) @as(i128, 1) << @intCast(esize - 1) else 0;
            put(&res, i, esize, trunc((s + rnd) >> @intCast(esize)));
            continue;
        }
        const x1: i128 = if (wide_n) num(elem(N, i, 2 * esize), 2 * esize, u) else num(elem(N, i, esize), esize, u);
        const x2 = num(elem(M, i, esize), esize, u);
        const acc = num(elem(D, i, 2 * esize), 2 * esize, u);
        const v: u64 = switch (a) {
            0b0000, 0b0001 => trunc(x1 + x2), // VADDL, VADDW
            0b0010, 0b0011 => trunc(x1 - x2), // VSUBL, VSUBW
            0b0101 => trunc(acc + @as(i128, @intCast(@abs(x1 - x2)))), // VABAL
            0b0111 => trunc(@intCast(@abs(x1 - x2))), // VABDL
            0b1000 => trunc(acc + x1 * x2), // VMLAL
            0b1010 => trunc(acc - x1 * x2), // VMLSL
            0b1100 => trunc(x1 * x2), // VMULL
            0b1001, 0b1011 => blk: {
                // VQDMLAL, VQDMLSL: the doubled product saturated, then
                // the accumulation saturated.
                const p = sext(sat(2 * x1 * x2, 2 * esize, false, qc), 2 * esize);
                const acc_s = sext(elem(D, i, 2 * esize), 2 * esize);
                break :blk sat(if (a == 0b1001) acc_s + p else acc_s - p, 2 * esize, false, qc);
            },
            0b1101 => sat(2 * x1 * x2, 2 * esize, false, qc), // VQDMULL
            0b1110 => polyMul(elem(N, i, 8), elem(M, i, 8), 8), // VMULL.P8
            else => return error.Undefined,
        };
        put(&res, i, 2 * esize, v);
    }
    set(r, d, !narrow, res);
}

fn byScalar(x: u32, r: *[64]u32, qc: *bool, fp: *Fp) Error!void {
    const u = bit(x, 24) == 1;
    const size = bits(x, 21, 20);
    const a = bits(x, 11, 8);
    const d = vd(x);
    const n = vn(x);
    if (size == 0) return error.Undefined;
    const esize = @as(u32, 8) << @intCast(size);
    const sm = if (size == 1) bits(x, 2, 0) else bits(x, 3, 0);
    const idx = if (size == 1) (bit(x, 5) << 1) | bit(x, 3) else bit(x, 5);
    const scalar = elem(get(r, sm, false), idx, esize);
    const long = a == 0b0010 or a == 0b0011 or a == 0b0110 or a == 0b0111 or a == 0b1010 or a == 0b1011;
    if (long) {
        // VMLAL, VQDMLAL, VMLSL, VQDMLSL, VMULL, VQDMULL: D source, Q result.
        try evens(&.{d});
        const doubling = a & 1 == 1;
        if (doubling and u) return error.Undefined;
        const N = get(r, n, false);
        const D = get(r, d, true);
        var res: u128 = D;
        for (0..64 / esize) |k| {
            const i: u32 = @intCast(k);
            const x1 = num(elem(N, i, esize), esize, u);
            const x2 = num(scalar, esize, u);
            const acc = num(elem(D, i, 2 * esize), 2 * esize, u);
            const v: u64 = if (!doubling) switch (a) {
                0b0010 => trunc(acc + x1 * x2),
                0b0110 => trunc(acc - x1 * x2),
                else => trunc(x1 * x2),
            } else blk: {
                const p = sext(sat(2 * x1 * x2, 2 * esize, false, qc), 2 * esize);
                break :blk switch (a) {
                    0b0011 => sat(acc + p, 2 * esize, false, qc),
                    0b0111 => sat(acc - p, 2 * esize, false, qc),
                    else => trunc(p),
                };
            };
            put(&res, i, 2 * esize, v);
        }
        set(r, d, true, res);
        return;
    }
    // The rest: Q is bit 24 here.
    const q = u;
    if (q) try evens(&.{ d, n });
    const rdm = a == 0b1110 or a == 0b1111; // VQRDMLAH, VQRDMLSH (FEAT_RDM)
    const float = !rdm and (a & 0b1110 != 0b1100) and bit(x, 8) == 1;
    // Single precision, or half (FEAT_FP16, `max` only).
    if (float and size == 3) return error.Undefined;
    const h = float and size == 1;
    const N = get(r, n, q);
    const D = get(r, d, q);
    var res: u128 = D;
    const count = 64 * @as(u32, if (q) 2 else 1) / esize;
    for (0..count) |k| {
        const i: u32 = @intCast(k);
        const e = elem(N, i, esize);
        const ed = elem(D, i, esize);
        const v: u64 = switch (a) {
            0b0000, 0b0001 => if (float) fp.addL(h, @truncate(ed), fp.mulL(h, @truncate(e), @truncate(scalar))) else trunc(@as(i128, ed) + @as(i128, e) * scalar), // VMLA
            0b0100, 0b0101 => if (float) fp.subL(h, @truncate(ed), fp.mulL(h, @truncate(e), @truncate(scalar))) else trunc(@as(i128, ed) - @as(i128, e) * scalar), // VMLS
            0b1000, 0b1001 => if (float) fp.mulL(h, @truncate(e), @truncate(scalar)) else trunc(@as(i128, e) * scalar), // VMUL
            0b1110, 0b1111 => rdmlah(e, scalar, ed, esize, a == 0b1111, qc),
            0b1100, 0b1101 => blk: {
                // VQDMULH, VQRDMULH.
                const rnd: i128 = if (a == 0b1101) @as(i128, 1) << @intCast(esize - 1) else 0;
                break :blk sat((2 * sext(e, esize) * sext(scalar, esize) + rnd) >> @intCast(esize), esize, false, qc);
            },
            else => return error.Undefined,
        };
        put(&res, i, esize, v);
    }
    set(r, d, q, res);
}

fn twoMisc(x: u32, r: *[64]u32, qc: *bool, fp: *Fp) Error!void {
    const size = bits(x, 19, 18);
    const a = bits(x, 17, 16);
    const b = bits(x, 10, 6);
    const q = bit(x, 6) == 1;
    const d = vd(x);
    const m = vm(x);
    const esize = @as(u32, 8) << @intCast(size);
    const regs: u32 = if (q) 2 else 1;
    const count = 64 * regs / esize;

    // The narrowing moves and VSHLL (Q source or result, so Q is not bit 6).
    if (a == 0b10 and (b >> 2) == 0b010 or (a == 0b10 and b == 0b01100)) {
        if (b == 0b01100) {
            // VSHLL #esize: D source, Q result.
            if (size == 3) return error.Undefined;
            try evens(&.{d});
            const M = get(r, m, false);
            var res: u128 = 0;
            for (0..64 / esize) |k| {
                const i: u32 = @intCast(k);
                put(&res, i, 2 * esize, elem(M, i, esize) << @intCast(esize));
            }
            set(r, d, true, res);
            return;
        }
        // VMOVN (01000), VQMOVUN (01001), VQMOVN (0101x, bit 6 U).
        if (size == 3) return error.Undefined;
        try evens(&.{m});
        const M = get(r, m, true);
        var res: u128 = 0;
        for (0..64 / esize) |k| {
            const i: u32 = @intCast(k);
            const e = elem(M, i, 2 * esize);
            const v: u64 = switch (b) {
                0b01000 => e,
                0b01001 => sat(sext(e, 2 * esize), esize, true, qc),
                0b01010 => sat(sext(e, 2 * esize), esize, false, qc),
                else => sat(@as(i128, e), esize, true, qc),
            };
            put(&res, i, esize, v);
        }
        set(r, d, false, res);
        return;
    }
    if (a == 0b10 and b == 0b11001) {
        // VCVT.BF16.F32 Dd, Qm (FEAT_BF16): QEMU's bfcvt_pair under the
        // standard value (FZ, default NaN, round to nearest).
        if (size != 1 or m & 1 != 0) return error.Undefined;
        const M = get(r, m, true);
        var res: u128 = 0;
        for (0..4) |k| {
            const i: u32 = @intCast(k);
            const c = sf.convert(sf.BF16, F32, @truncate(elem(M, i, 32)), standard);
            fp.flags |= c.flags;
            put(&res, i, 16, c.value);
        }
        set(r, d, false, res);
        return;
    }
    if (a == 0b10 and (b == 0b11000 or b == 0b11100)) {
        // VCVT between half and single precision.
        if (size != 1) return error.Undefined;
        const to_half = b == 0b11000;
        if (to_half) try evens(&.{m}) else try evens(&.{d});
        // Four lanes: a Q of singles in, a D of halves out, or the reverse.
        const M = get(r, m, to_half);
        var res: u128 = 0;
        var mode = standard;
        mode.ahp = fp.ahp;
        for (0..4) |k| {
            const i: u32 = @intCast(k);
            if (to_half) {
                const c = sf.convert(sf.F16, F32, @truncate(elem(M, i, 32)), mode);
                fp.flags |= c.flags;
                put(&res, i, 16, c.value);
            } else {
                const c = sf.convert(F32, sf.F16, @truncate(elem(M, i, 16)), mode);
                fp.flags |= c.flags;
                put(&res, i, 32, c.value);
            }
        }
        set(r, d, !to_half, res);
        return;
    }

    if (q) try evens(&.{ d, m });
    const M = get(r, m, q);
    const D = get(r, d, q);
    var res: u128 = 0;
    switch (a) {
        0b00 => switch (b >> 1) {
            0b0000, 0b0001, 0b0010 => {
                // VREV64, VREV32, VREV16: reverse the elements in each
                // 64-, 32- or 16-bit group.
                const group: u32 = @as(u32, 64) >> @intCast(b >> 1);
                if (esize >= group) return error.Undefined;
                const per = group / esize;
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const base = i - i % per;
                    put(&res, i, esize, elem(M, base + (per - 1 - i % per), esize));
                }
            },
            0b0100, 0b0101, 0b1100, 0b1101 => {
                // VPADDL, VPADAL (bit 7 U): pairs added into double width.
                if (size == 3) return error.Undefined;
                const u = bit(x, 7) == 1;
                const acc = b >> 3 == 0b11;
                for (0..count / 2) |k| {
                    const i: u32 = @intCast(k);
                    const s = num(elem(M, 2 * i, esize), esize, u) + num(elem(M, 2 * i + 1, esize), esize, u);
                    const prev: i128 = if (acc) @as(i128, elem(D, i, 2 * esize)) else 0;
                    put(&res, i, 2 * esize, trunc(prev + s));
                }
            },
            0b1000, 0b1001, 0b1010 => {
                if (size == 3) return error.Undefined;
                if (b >> 1 == 0b1010 and size != 0) return error.Undefined;
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const e = elem(M, i, esize);
                    const v: u64 = switch (b >> 1) {
                        0b1000 => blk: {
                            // VCLS: leading bits equal to the sign, less one.
                            const s = sext(e, esize);
                            const t: u64 = if (s < 0) ~e & mask(esize) else e;
                            break :blk clz(t, esize) - 1;
                        },
                        0b1001 => clz(e, esize), // VCLZ
                        else => @popCount(e), // VCNT
                    };
                    put(&res, i, esize, v);
                }
            },
            0b1011 => {
                if (size != 0) return error.Undefined;
                res = ~M; // VMVN
            },
            0b1110, 0b1111 => {
                // VQABS, VQNEG.
                if (size == 3) return error.Undefined;
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const s = sext(elem(M, i, esize), esize);
                    put(&res, i, esize, sat(if (b >> 1 == 0b1110) (if (s < 0) -s else s) else -s, esize, false, qc));
                }
            },
            else => return error.Undefined,
        },
        0b01 => {
            // Compares with zero, VABS and VNEG; bit 10 F for floating
            // point: single, or half (FEAT_FP16, `max` only).
            const float = bit(x, 10) == 1;
            const op = (b >> 1) & 0b0111;
            if (size == 3 or (float and size != 2 and size != 1)) return error.Undefined;
            const h = float and size == 1;
            const sign: u32 = if (h) 0x8000 else 0x8000_0000;
            const ones: u64 = mask(esize);
            for (0..count) |k| {
                const i: u32 = @intCast(k);
                const e = elem(M, i, esize);
                const v: u64 = if (float) blk: {
                    const f: u32 = @truncate(e);
                    const c = if (op <= 0b100) fp.cmpL(h, f, 0, op != 0b010) else 0;
                    const gt = c == 0b0010;
                    const eq = c == 0b0110;
                    const lt = c == 0b1000;
                    break :blk switch (op) {
                        0b000 => if (gt) ones else 0,
                        0b001 => if (gt or eq) ones else 0,
                        0b010 => if (eq) ones else 0,
                        0b011 => if (lt or eq) ones else 0,
                        0b100 => if (lt) ones else 0,
                        0b110 => f & ~sign,
                        0b111 => f ^ sign,
                        else => return error.Undefined,
                    };
                } else blk: {
                    const s = sext(e, esize);
                    break :blk switch (op) {
                        0b000 => if (s > 0) mask(esize) else 0,
                        0b001 => if (s >= 0) mask(esize) else 0,
                        0b010 => if (s == 0) mask(esize) else 0,
                        0b011 => if (s <= 0) mask(esize) else 0,
                        0b100 => if (s < 0) mask(esize) else 0,
                        0b110 => trunc(if (s < 0) -s else s),
                        0b111 => trunc(-s),
                        else => return error.Undefined,
                    };
                };
                put(&res, i, esize, v);
            }
        },
        0b10 => switch (b >> 1) {
            0b0000 => {
                // VSWP: whole registers.
                if (size != 0) return error.Undefined;
                set(r, m, q, D);
                set(r, d, q, M);
                return;
            },
            0b0001 => {
                // VTRN: transpose pairs of elements.
                if (size == 3) return error.Undefined;
                var dv = D;
                var mv = M;
                var k: u32 = 0;
                while (k < count) : (k += 2) {
                    const t = elem(dv, k + 1, esize);
                    put(&dv, k + 1, esize, elem(mv, k, esize));
                    put(&mv, k, esize, t);
                }
                set(r, d, q, dv);
                set(r, m, q, mv);
                return;
            },
            0b0010, 0b0011 => {
                // VUZP, VZIP over the D:M concatenation.
                if (size == 3 or (!q and size == 2)) return error.Undefined;
                var dv: u128 = 0;
                var mv: u128 = 0;
                const unzip = b >> 1 == 0b0010;
                for (0..2 * count) |k| {
                    const i: u32 = @intCast(k);
                    // The source element i of D:M, and where it goes.
                    const src = if (i < count) elem(D, i, esize) else elem(M, i - count, esize);
                    const to = if (unzip)
                        (if (i % 2 == 0) i / 2 else count + i / 2)
                    else
                        (if (i < count) 2 * i else 2 * (i - count) + 1);
                    if (to < count) put(&dv, to, esize, src) else put(&mv, to - count, esize, src);
                }
                set(r, d, q, dv);
                set(r, m, q, mv);
                return;
            },
            else => return error.Undefined,
        },
        else => {
            // VRECPE, VRSQRTE (10x0x / 10x1x, bit 8 F), VCVT (11xxx).
            if (b >> 3 == 0b10 and size == 1 and bit(x, 8) == 1) {
                // VRECPE.F16, VRSQRTE.F16 (FEAT_FP16).
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const e: u32 = @truncate(elem(M, i, 16));
                    put(&res, i, 16, if (bit(x, 7) == 1) rsqrteF16(fp, e) else recpeF16(fp, e));
                }
            } else if (b >> 3 == 0b11 and size == 1) {
                // VCVT between halves and 16-bit integers (FEAT_FP16):
                // from S/U rounded to nearest, to S/U toward zero.
                const op = bits(x, 8, 7);
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const e = elem(M, i, 16);
                    const v: u64 = if (op < 2) blk: {
                        const signed = op == 0;
                        const c = sf.fromInt(F16, if (signed) @bitCast(@as(i64, @as(i16, @bitCast(@as(u16, @truncate(e)))))) else e, 16, signed, 0, fp.m16());
                        break :blk fp.takeH(c);
                    } else blk: {
                        const c = sf.toInt(F16, @truncate(squashH(fp, @truncate(e))), 16, op == 2, 0, .zero, fp.m16());
                        fp.flags |= c.flags & ~sf.IDC;
                        break :blk c.value & 0xffff;
                    };
                    put(&res, i, 16, v);
                }
            } else if (b >> 3 == 0b10) {
                if (size != 2) return error.Undefined;
                const float = bit(x, 8) == 1;
                const sqrt = bit(x, 7) == 1;
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const e: u32 = @truncate(elem(M, i, 32));
                    const v: u32 = if (float)
                        (if (sqrt) rsqrteF32(fp, e) else recpeF32(fp, e))
                    else
                        (if (sqrt) rsqrteU32(e) else recpeU32(e));
                    put(&res, i, 32, v);
                }
            } else if (b >> 3 == 0b11) {
                if (size != 2) return error.Undefined;
                const op = bits(x, 8, 7); // to float from S/U, or to S/U
                for (0..count) |k| {
                    const i: u32 = @intCast(k);
                    const e = elem(M, i, 32);
                    const v: u64 = if (op < 2) blk: {
                        const signed = op == 0;
                        const c = sf.fromInt(F32, if (signed) @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(e)))))) else e, 32, signed, 0, standard);
                        fp.flags |= c.flags;
                        break :blk c.value;
                    } else blk: {
                        const c = sf.toInt(F32, @truncate(e), 32, op == 2, 0, .zero, standard);
                        fp.flags |= c.flags;
                        break :blk c.value;
                    };
                    put(&res, i, 32, v);
                }
            } else return error.Undefined;
        },
    }
    set(r, d, q, res);
}

fn clz(e: u64, esize: u32) u64 {
    var n: u64 = 0;
    var k: u32 = esize;
    while (k > 0) {
        k -= 1;
        if ((e >> @intCast(k)) & 1 != 0) break;
        n += 1;
    }
    return n;
}

fn vext(x: u32, r: *[64]u32) Error!void {
    const q = bit(x, 6) == 1;
    const imm4 = bits(x, 11, 8);
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    if (q) try evens(&.{ d, n, m });
    if (!q and imm4 > 7) return error.Undefined;
    const bytes: u32 = if (q) 16 else 8;
    var res: u128 = 0;
    const N = get(r, n, q);
    const M = get(r, m, q);
    for (0..bytes) |k| {
        const i: u32 = @intCast(k);
        const src = i + imm4;
        put(&res, i, 8, if (src < bytes) elem(N, src, 8) else elem(M, src - bytes, 8));
    }
    set(r, d, q, res);
}

fn vtbl(x: u32, r: *[64]u32) Error!void {
    const len = bits(x, 9, 8) + 1;
    const tbx = bit(x, 6) == 1;
    const d = vd(x);
    const n = vn(x);
    const m = vm(x);
    if (n + len > 32) return error.Undefined;
    var table: [32]u8 = undefined;
    for (0..len) |k| {
        const v = getD(r, n + @as(u32, @intCast(k)));
        for (0..8) |j| table[k * 8 + j] = @truncate(v >> @intCast(8 * j));
    }
    const idx = getD(r, m);
    const old = getD(r, d);
    var res: u64 = 0;
    for (0..8) |j| {
        const ix: u8 = @truncate(idx >> @intCast(8 * j));
        const v: u64 = if (ix < 8 * len) table[ix] else if (tbx) (old >> @intCast(8 * j)) & 0xff else 0;
        res |= v << @intCast(8 * j);
    }
    setD(r, d, res);
}

fn vdupScalar(x: u32, r: *[64]u32) Error!void {
    const q = bit(x, 6) == 1;
    const d = vd(x);
    const m = vm(x);
    if (q) try evens(&.{d});
    const imm4 = bits(x, 19, 16);
    const esize: u32, const idx: u32 = if (imm4 & 1 != 0) .{ 8, imm4 >> 1 } else if (imm4 & 2 != 0) .{ 16, imm4 >> 2 } else if (imm4 & 4 != 0) .{ 32, imm4 >> 3 } else return error.Undefined;
    const v = elem(get(r, m, false), idx, esize);
    var res: u128 = 0;
    for (0..64 * @as(u32, if (q) 2 else 1) / esize) |k| put(&res, @intCast(k), esize, v);
    set(r, d, q, res);
}

/// VMOV between a core register and a scalar (8, 16 or 32 bits), and VDUP
/// from a core register.
fn transfer(x: u32, r: *[64]u32, core: u32) Error!u32 {
    const l = bit(x, 20) == 1;
    const opc1 = bits(x, 22, 21);
    const opc2 = bits(x, 6, 5);
    const dn = (bit(x, 7) << 4) | bits(x, 19, 16);
    if (!l and bit(x, 23) == 1) {
        // VDUP: B (22) and E (5) the size, bit 21 Q.
        if (bit(x, 6) != 0 or bits(x, 3, 0) != 0) return error.Undefined;
        const q = bit(x, 21) == 1;
        if (q) try evens(&.{dn});
        const esize: u32 = switch ((bit(x, 22) << 1) | bit(x, 5)) {
            0b00 => 32,
            0b01 => 16,
            0b10 => 8,
            else => return error.Undefined,
        };
        var res: u128 = 0;
        for (0..64 * @as(u32, if (q) 2 else 1) / esize) |k| put(&res, @intCast(k), esize, core);
        set(r, dn, q, res);
        return 0;
    }
    if (bits(x, 3, 0) != 0) return error.Undefined;
    const esize: u32, const idx: u32 = if (opc1 & 2 != 0)
        .{ 8, ((opc1 & 1) << 2) | opc2 }
    else if (opc2 & 1 != 0)
        .{ 16, ((opc1 & 1) << 1) | (opc2 >> 1) }
    else if (opc2 & 2 == 0)
        .{ 32, opc1 & 1 }
    else
        return error.Undefined;
    var v = get(r, dn, false);
    if (!l) {
        if (bit(x, 23) != 0) return error.Undefined;
        put(&v, idx, esize, core);
        set(r, dn, false, v);
        return 0;
    }
    const u = bit(x, 23) == 1;
    if (u and esize == 32) return error.Undefined;
    const e = elem(v, idx, esize);
    return @truncate(if (u) e else trunc(sext(e, esize)));
}

// -- element and structure loads and stores ---------------------------------

/// One element access of a VLDn/VSTn: `bytes` at `offset` from the base
/// address, to or from byte `reg_byte` of the register file (`replicate`:
/// a load copied into every lane of `lanes` registers starting there, each
/// `stride` bytes apart).
pub const Access = struct {
    offset: u32,
    bytes: u8,
    reg_byte: u32,
    /// For a load to all lanes: how many copies, each `bytes` further on,
    /// and how many registers (each 8 bytes on, or 16 when double-spaced).
    copies: u8 = 1,
};

pub const LoadStore = struct {
    load: bool,
    rn: u4,
    /// 15: no writeback; 13: by the transfer size; else by Rm.
    rm: u4,
    accesses: [32]Access = undefined,
    count: u32 = 0,
    /// The bytes transferred, for writeback.
    total: u32 = 0,
    /// The address must be a multiple of this (0: no requirement).
    alignment: u32 = 0,
};

/// Decode VLD1-4 / VST1-4 (A32 form, 1111 0100 A D L 0 Rn Vd type size
/// align Rm). Null when the encoding is undefined.
pub fn decodeLoadStore(x: u32) ?LoadStore {
    if (bits(x, 31, 24) != 0b1111_0100 or bit(x, 20) != 0) return null;
    var ls = LoadStore{ .load = bit(x, 21) == 1, .rn = @intCast(bits(x, 19, 16)), .rm = @intCast(bits(x, 3, 0)) };
    if (ls.rn == 15) return null;
    const d = vd(x);
    if (bit(x, 23) == 0) return multiple(x, d, &ls);
    if (bits(x, 11, 10) == 0b11) return allLanes(x, d, &ls);
    return oneLane(x, d, &ls);
}

/// VLDn/VSTn (multiple structures): for each pass, each element, each of
/// the n registers d + pass + k*inc, the next `ebytes` of memory.
fn multiple(x: u32, d: u32, ls: *LoadStore) ?LoadStore {
    const typ = bits(x, 11, 8);
    const size = bits(x, 7, 6);
    const align_f = bits(x, 5, 4);
    const n: u32, const passes: u32, const inc: u32 = switch (typ) {
        0b0111 => .{ 1, 1, 1 },
        0b1010 => .{ 1, 2, 1 },
        0b0110 => .{ 1, 3, 1 },
        0b0010 => .{ 1, 4, 1 },
        0b1000 => .{ 2, 1, 1 },
        0b1001 => .{ 2, 1, 2 },
        0b0011 => .{ 2, 2, 2 },
        0b0100 => .{ 3, 1, 1 },
        0b0101 => .{ 3, 1, 2 },
        0b0000 => .{ 4, 1, 1 },
        0b0001 => .{ 4, 1, 2 },
        else => return null,
    };
    switch (n) {
        1 => if ((passes == 1 or passes == 3) and align_f & 2 != 0) return null,
        2 => if (size == 3 or (passes == 1 and align_f == 3)) return null,
        3 => if (size == 3 or align_f & 2 != 0) return null,
        else => if (size == 3) return null,
    }
    // The last register used must exist.
    const last = d + (passes - 1) + (n - 1) * inc;
    if (last > 31) return null;
    if (align_f != 0) ls.alignment = @as(u32, 4) << @intCast(align_f);
    const ebytes: u32 = @as(u32, 1) << @intCast(size);
    var off: u32 = 0;
    for (0..passes) |p| {
        for (0..8 / ebytes) |e| {
            for (0..n) |k| {
                const reg = d + @as(u32, @intCast(p)) + @as(u32, @intCast(k)) * inc;
                ls.accesses[ls.count] = .{ .offset = off, .bytes = @intCast(ebytes), .reg_byte = 8 * reg + @as(u32, @intCast(e)) * ebytes };
                ls.count += 1;
                off += ebytes;
            }
        }
    }
    ls.total = off;
    return ls.*;
}

/// VLDn (single structure to all lanes): one structure, each member
/// copied into every lane of its register (two registers for VLD1 with
/// T set).
fn allLanes(x: u32, d: u32, ls: *LoadStore) ?LoadStore {
    if (!ls.load) return null;
    const n = bits(x, 9, 8) + 1;
    const size = bits(x, 7, 6);
    const t = bit(x, 5);
    const a = bit(x, 4);
    if (size == 3 and !(n == 4 and a == 1)) return null;
    if (n == 3 and a == 1) return null;
    const ebytes: u32 = if (size == 3) 4 else @as(u32, 1) << @intCast(size);
    if (a == 1) ls.alignment = switch (n) {
        1 => ebytes,
        2 => 2 * ebytes,
        else => if (size == 3) 16 else if (size == 2) 8 else 4 * ebytes,
    };
    if (n == 1) {
        const regs: u32 = if (t == 1) 2 else 1;
        if (d + regs > 32) return null;
        ls.accesses[0] = .{ .offset = 0, .bytes = @intCast(ebytes), .reg_byte = 8 * d, .copies = @intCast(regs * 8 / ebytes) };
        ls.count = 1;
        ls.total = ebytes;
        return ls.*;
    }
    const inc: u32 = if (t == 1) 2 else 1;
    if (d + (n - 1) * inc > 31) return null;
    var off: u32 = 0;
    for (0..n) |k| {
        ls.accesses[ls.count] = .{ .offset = off, .bytes = @intCast(ebytes), .reg_byte = 8 * (d + @as(u32, @intCast(k)) * inc), .copies = @intCast(8 / ebytes) };
        ls.count += 1;
        off += ebytes;
    }
    ls.total = off;
    return ls.*;
}

/// VLDn/VSTn (single structure to or from one lane).
fn oneLane(x: u32, d: u32, ls: *LoadStore) ?LoadStore {
    const n = bits(x, 9, 8) + 1;
    const sz = bits(x, 11, 10);
    const ia = bits(x, 7, 4);
    const ebytes: u32 = @as(u32, 1) << @intCast(sz);
    const idx: u32 = ia >> @intCast(sz + 1);
    const inc: u32 = switch (sz) {
        0 => 1,
        1 => if (ia & 2 != 0) 2 else 1,
        else => if (ia & 4 != 0) 2 else 1,
    };
    // The index_align bits that must be zero (or not 11).
    switch (n) {
        1 => switch (sz) {
            0 => if (ia & 1 != 0) return null,
            1 => if (ia & 2 != 0) return null,
            else => if (ia & 4 != 0 or (ia & 3 != 0 and ia & 3 != 3)) return null,
        },
        2 => if (sz == 2 and ia & 2 != 0) return null,
        3 => if ((sz < 2 and ia & 1 != 0) or (sz == 2 and ia & 3 != 0)) return null,
        else => if (sz == 2 and ia & 3 == 3) return null,
    }
    if (n == 1 and ia & 1 != 0) ls.alignment = ebytes;
    if (d + (n - 1) * inc > 31) return null;
    var off: u32 = 0;
    for (0..n) |k| {
        ls.accesses[ls.count] = .{ .offset = off, .bytes = @intCast(ebytes), .reg_byte = 8 * (d + @as(u32, @intCast(k)) * inc) + idx * ebytes };
        ls.count += 1;
        off += ebytes;
    }
    ls.total = off;
    return ls.*;
}
