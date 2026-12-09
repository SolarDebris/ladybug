//! MMX and SSE to SSE3 as the `sse` helper executes them (PLAN.md M14,
//! X86-4): the operations the lifter does not express in IR, on the
//! register file. Operands are register numbers (`Reg`); a memory operand
//! reaches here already loaded into `State.xtmp`. Floating point runs on
//! xfloat.zig with MXCSR's rounding, DAZ and FTZ, its flags ORed into
//! MXCSR; nothing raises #XM (QEMU never does). An MMX operation works on
//! 64 bits, an SSE one on 128.
//!
//! Where QEMU's helpers are not the SDM, they are followed: RCP and RSQRT
//! are exact (a division and a square root) and raise no flag; MIN and MAX
//! use a signalling compare.

const std = @import("std");
const cpu = @import("cpu.zig");
const State = cpu.State;
const xf = @import("xfloat.zig");
const F32 = xf.F32;
const F64 = xf.F64;

/// Register operands: XMM0-15, the memory operand's bytes, MM0-7, the
/// memory operand as an MMX value.
pub const Reg = struct {
    pub const xtmp: u8 = 16;
    pub const mm0: u8 = 32;
    pub const mtmp: u8 = 40;

    pub fn isMmx(r: u8) bool {
        return r >= mm0;
    }
};

/// What the helper does: `dst = op(dst, src)` unless said otherwise.
pub const Op = enum(u8) {
    // Floating point, packed and scalar.
    addps,
    addpd,
    addss,
    addsd,
    subps,
    subpd,
    subss,
    subsd,
    mulps,
    mulpd,
    mulss,
    mulsd,
    divps,
    divpd,
    divss,
    divsd,
    minps,
    minpd,
    minss,
    minsd,
    maxps,
    maxpd,
    maxss,
    maxsd,
    /// dst = sqrt(src); the scalar forms keep the rest of dst.
    sqrtps,
    sqrtpd,
    sqrtss,
    sqrtsd,
    rcpps,
    rcpss,
    rsqrtps,
    rsqrtss,
    haddps,
    haddpd,
    hsubps,
    hsubpd,
    addsubps,
    addsubpd,
    /// The predicate in `imm` (0-7).
    cmpps,
    cmppd,
    cmpss,
    cmpsd,
    cvtps2pd,
    cvtpd2ps,
    cvtss2sd,
    cvtsd2ss,
    cvtdq2ps,
    cvtps2dq,
    cvttps2dq,
    cvtdq2pd,
    cvtpd2dq,
    cvttpd2dq,
    /// MMX source or destination.
    cvtpi2ps,
    cvtpi2pd,
    cvtps2pi,
    cvttps2pi,
    cvtpd2pi,
    cvttpd2pi,
    /// `src` is a GPR's value, `imm` its width in bits.
    cvtsi2ss,
    cvtsi2sd,
    /// -> the integer (`imm`: 32 or 64 bits).
    cvtss2si,
    cvttss2si,
    cvtsd2si,
    cvttsd2si,
    /// -> ZF | PF | CF as RFLAGS has them.
    comiss,
    ucomiss,
    comisd,
    ucomisd,
    // Integer.
    paddb,
    paddw,
    paddd,
    paddq,
    psubb,
    psubw,
    psubd,
    psubq,
    paddsb,
    paddsw,
    paddusb,
    paddusw,
    psubsb,
    psubsw,
    psubusb,
    psubusw,
    pmullw,
    pmulhw,
    pmulhuw,
    pmuludq,
    pmaddwd,
    psadbw,
    pavgb,
    pavgw,
    pminub,
    pmaxub,
    pminsw,
    pmaxsw,
    pcmpeqb,
    pcmpeqw,
    pcmpeqd,
    pcmpgtb,
    pcmpgtw,
    pcmpgtd,
    pand,
    pandn,
    por,
    pxor,
    packsswb,
    packssdw,
    packuswb,
    punpcklbw,
    punpcklwd,
    punpckldq,
    punpcklqdq,
    punpckhbw,
    punpckhwd,
    punpckhdq,
    punpckhqdq,
    /// By the count in src's low 64 bits.
    psrlw,
    psrld,
    psrlq,
    psraw,
    psrad,
    psllw,
    pslld,
    psllq,
    /// By `imm` (dst is the operand).
    psrlwi,
    psrldi,
    psrlqi,
    psrawi,
    psradi,
    psllwi,
    pslldi,
    psllqi,
    psrldq,
    pslldq,
    /// dst = shuffle(src) by `imm`.
    pshufd,
    pshufhw,
    pshuflw,
    pshufw,
    /// dst = shuffle(dst, src) by `imm`.
    shufps,
    shufpd,
    /// dst = dup(src).
    movsldup,
    movshdup,
    movddup,
    /// -> the mask.
    movmskps,
    movmskpd,
    pmovmskb,
    /// -> word `imm` of src.
    pextrw,
    /// Word `imm` of dst = `src` (a value).
    pinsrw,
    /// MXCSR = `src`.
    ldmxcsr,
    _,
};

fn get(st: *const State, r: u8) u128 {
    if (r < 16) return @as(u128, st.xmm[2 * r]) | (@as(u128, st.xmm[2 * r + 1]) << 64);
    if (r == Reg.xtmp) return @as(u128, st.xtmp[0]) | (@as(u128, st.xtmp[1]) << 64);
    if (r == Reg.mtmp) return st.xtmp[0];
    return st.fpr[r - Reg.mm0];
}

fn set(st: *State, r: u8, v: u128) void {
    if (r < 16) {
        st.xmm[2 * r] = @truncate(v);
        st.xmm[2 * r + 1] = @truncate(v >> 64);
    } else if (r >= Reg.mm0 and r < Reg.mtmp) {
        st.fpr[r - Reg.mm0] = @truncate(v);
    }
}

fn mask(bits: u32) u128 {
    return if (bits >= 128) ~@as(u128, 0) else (@as(u128, 1) << @intCast(bits)) - 1;
}

fn lane(v: u128, i: u32, esize: u32) u64 {
    return @truncate((v >> @intCast(i * esize)) & mask(esize));
}

fn put(v: *u128, i: u32, esize: u32, x: u64) void {
    const sh: u7 = @intCast(i * esize);
    v.* = (v.* & ~(mask(esize) << sh)) | ((@as(u128, x) & mask(esize)) << sh);
}

fn sx(x: u64, esize: u32) i64 {
    const s: u6 = @intCast(64 - esize);
    return @as(i64, @bitCast(x << s)) >> s;
}

fn satS(v: i64, esize: u32) u64 {
    const hi: i64 = (@as(i64, 1) << @intCast(esize - 1)) - 1;
    const lo: i64 = -hi - 1;
    return @bitCast(std.math.clamp(v, lo, hi));
}

fn satU(v: i64, esize: u32) u64 {
    const hi: i64 = (@as(i64, 1) << @intCast(esize)) - 1;
    return @intCast(std.math.clamp(v, 0, hi));
}

/// A lane-wise integer operation over `width` bytes.
fn lanes(a: u128, b: u128, width: u32, esize: u32, f: *const fn (u64, u64, u32) u64) u128 {
    var r: u128 = 0;
    var i: u32 = 0;
    while (i < width * 8 / esize) : (i += 1) put(&r, i, esize, f(lane(a, i, esize), lane(b, i, esize), esize));
    return r;
}

const I = struct {
    fn add(a: u64, b: u64, _: u32) u64 {
        return a +% b;
    }
    fn sub(a: u64, b: u64, _: u32) u64 {
        return a -% b;
    }
    fn adds(a: u64, b: u64, e: u32) u64 {
        return satS(sx(a, e) + sx(b, e), e);
    }
    fn subs(a: u64, b: u64, e: u32) u64 {
        return satS(sx(a, e) - sx(b, e), e);
    }
    fn addus(a: u64, b: u64, e: u32) u64 {
        return satU(@intCast(a + b), e);
    }
    fn subus(a: u64, b: u64, e: u32) u64 {
        return satU(@as(i64, @intCast(a)) - @as(i64, @intCast(b)), e);
    }
    fn mullo(a: u64, b: u64, _: u32) u64 {
        return a *% b;
    }
    fn mulhs(a: u64, b: u64, e: u32) u64 {
        return @bitCast((sx(a, e) * sx(b, e)) >> @intCast(e));
    }
    fn mulhu(a: u64, b: u64, e: u32) u64 {
        return (a * b) >> @intCast(e);
    }
    fn avg(a: u64, b: u64, _: u32) u64 {
        return (a + b + 1) >> 1;
    }
    fn minu(a: u64, b: u64, _: u32) u64 {
        return @min(a, b);
    }
    fn maxu(a: u64, b: u64, _: u32) u64 {
        return @max(a, b);
    }
    fn mins(a: u64, b: u64, e: u32) u64 {
        return if (sx(a, e) < sx(b, e)) a else b;
    }
    fn maxs(a: u64, b: u64, e: u32) u64 {
        return if (sx(a, e) > sx(b, e)) a else b;
    }
    fn eq(a: u64, b: u64, _: u32) u64 {
        return if (a == b) ~@as(u64, 0) else 0;
    }
    fn gt(a: u64, b: u64, e: u32) u64 {
        return if (sx(a, e) > sx(b, e)) ~@as(u64, 0) else 0;
    }
};

/// PUNPCKL/H: interleave the low (or high) halves' lanes, dst's first.
fn unpack(a: u128, b: u128, width: u32, esize: u32, high: bool) u128 {
    const n = width * 8 / esize / 2;
    const base: u32 = if (high) n else 0;
    var r: u128 = 0;
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        put(&r, 2 * i, esize, lane(a, base + i, esize));
        put(&r, 2 * i + 1, esize, lane(b, base + i, esize));
    }
    return r;
}

/// PACKSS/PACKUS: dst's lanes then src's, narrowed with saturation.
fn pack(a: u128, b: u128, width: u32, esize: u32, signed: bool) u128 {
    const n = width * 8 / esize;
    const half = esize / 2;
    var r: u128 = 0;
    var i: u32 = 0;
    while (i < 2 * n) : (i += 1) {
        const x = sx(if (i < n) lane(a, i, esize) else lane(b, i - n, esize), esize);
        put(&r, i, half, if (signed) satS(x, half) else satU(x, half));
    }
    return r;
}

fn shift(a: u128, width: u32, esize: u32, count: u64, kind: enum { l, rl, ra }) u128 {
    var r: u128 = 0;
    var i: u32 = 0;
    while (i < width * 8 / esize) : (i += 1) {
        const x = lane(a, i, esize);
        const v: u64 = switch (kind) {
            .l => if (count >= esize) 0 else x << @intCast(count),
            .rl => if (count >= esize) 0 else x >> @intCast(count),
            .ra => @bitCast(sx(x, esize) >> @intCast(@min(count, esize - 1))),
        };
        put(&r, i, esize, v);
    }
    return r;
}

// -- floating point ----------------------------------------------------------------

fn f32Lane(v: u128, i: u32) u32 {
    return @truncate(v >> @intCast(32 * i));
}

fn f64Lane(v: u128, i: u32) u64 {
    return @truncate(v >> @intCast(64 * i));
}

const Fp = struct {
    env: xf.Env,

    fn bin(self: *Fp, comptime F: type, op: Op, a: F.Bits, b: F.Bits) F.Bits {
        const e = &self.env;
        return switch (op) {
            .addps, .addpd, .addss, .addsd => xf.add(F, a, b, e),
            .subps, .subpd, .subss, .subsd => xf.sub(F, a, b, e),
            .mulps, .mulpd, .mulss, .mulsd => xf.mul(F, a, b, e),
            .divps, .divpd, .divss, .divsd => xf.div(F, a, b, e),
            .minps, .minpd, .minss, .minsd => xf.min(F, a, b, e),
            .maxps, .maxpd, .maxss, .maxsd => xf.max(F, a, b, e),
            else => unreachable,
        };
    }

    /// CMPccPS's predicate 0-7: EQ LT LE UNORD NEQ NLT NLE ORD (LT, LE
    /// and their negations signal on a QNaN).
    fn cmp(self: *Fp, comptime F: type, pred: u3, a: F.Bits, b: F.Bits) F.Bits {
        const quiet = switch (pred) {
            1, 2, 5, 6 => false,
            else => true,
        };
        const r = xf.compare(F, a, b, quiet, &self.env);
        const t = switch (pred) {
            0 => r == .equal,
            1 => r == .less,
            2 => r == .less or r == .equal,
            3 => r == .unordered,
            4 => r != .equal,
            5 => r != .less,
            6 => !(r == .less or r == .equal),
            7 => r != .unordered,
        };
        return if (t) ~@as(F.Bits, 0) else 0;
    }

    /// To a 32- or 64-bit integer, the indefinite value on IE.
    fn toInt(self: *Fp, comptime F: type, x: F.Bits, bits: u8, trunc: bool) u64 {
        const rc: xf.RC = if (trunc) .zero else self.env.rc;
        const v = xf.toInt(F, x, bits, rc, &self.env) orelse return @as(u64, 1) << @intCast(bits - 1);
        return @as(u64, @bitCast(v)) & @as(u64, @truncate(mask(bits)));
    }
};

fn fp1(fp: *Fp, comptime F: type, op: Op, a: F.Bits) F.Bits {
    const e = &fp.env;
    return switch (op) {
        .sqrtps, .sqrtpd, .sqrtss, .sqrtsd => xf.sqrt(F, a, e),
        .rcpps, .rcpss => blk: {
            var t = e.*;
            break :blk xf.div(F, 0x3f80_0000, a, &t);
        },
        .rsqrtps, .rsqrtss => blk: {
            var t = e.*;
            break :blk xf.div(F, 0x3f80_0000, xf.sqrt(F, a, &t), &t);
        },
        else => unreachable,
    };
}

/// Run `op`; returns what goes to a GPR or RFLAGS (0 otherwise).
pub fn exec(st: *State, op: Op, dst: u8, src: u8, imm: u64) u64 {
    const width: u32 = if (Reg.isMmx(dst) and op != .cvtpi2ps and op != .cvtpi2pd) 8 else 16;
    const a = get(st, dst);
    const b = get(st, src);
    var fp: Fp = .{ .env = xf.Env.fromMxcsr(st.mxcsr) };
    var ret: u64 = 0;
    var r: u128 = a;
    switch (op) {
        .addps, .subps, .mulps, .divps, .minps, .maxps => {
            for (0..4) |i| put(&r, @intCast(i), 32, fp.bin(F32, op, f32Lane(a, @intCast(i)), f32Lane(b, @intCast(i))));
        },
        .addpd, .subpd, .mulpd, .divpd, .minpd, .maxpd => {
            for (0..2) |i| put(&r, @intCast(i), 64, fp.bin(F64, op, f64Lane(a, @intCast(i)), f64Lane(b, @intCast(i))));
        },
        .addss, .subss, .mulss, .divss, .minss, .maxss => put(&r, 0, 32, fp.bin(F32, op, f32Lane(a, 0), f32Lane(b, 0))),
        .addsd, .subsd, .mulsd, .divsd, .minsd, .maxsd => put(&r, 0, 64, fp.bin(F64, op, f64Lane(a, 0), f64Lane(b, 0))),
        .sqrtps, .rcpps, .rsqrtps => {
            for (0..4) |i| put(&r, @intCast(i), 32, fp1(&fp, F32, op, f32Lane(b, @intCast(i))));
        },
        .sqrtpd => {
            for (0..2) |i| put(&r, @intCast(i), 64, fp1(&fp, F64, op, f64Lane(b, @intCast(i))));
        },
        .sqrtss, .rcpss, .rsqrtss => put(&r, 0, 32, fp1(&fp, F32, op, f32Lane(b, 0))),
        .sqrtsd => put(&r, 0, 64, fp1(&fp, F64, op, f64Lane(b, 0))),
        .haddps, .hsubps => {
            const add = op == .haddps;
            const e = &fp.env;
            var v: [4]u32 = undefined;
            for (0..2) |i| {
                const x = f32Lane(a, @intCast(2 * i));
                const y = f32Lane(a, @intCast(2 * i + 1));
                v[i] = if (add) xf.add(F32, x, y, e) else xf.sub(F32, x, y, e);
            }
            for (0..2) |i| {
                const x = f32Lane(b, @intCast(2 * i));
                const y = f32Lane(b, @intCast(2 * i + 1));
                v[2 + i] = if (add) xf.add(F32, x, y, e) else xf.sub(F32, x, y, e);
            }
            for (v, 0..) |x, i| put(&r, @intCast(i), 32, x);
        },
        .haddpd, .hsubpd => {
            const e = &fp.env;
            const add = op == .haddpd;
            const lo = if (add) xf.add(F64, f64Lane(a, 0), f64Lane(a, 1), e) else xf.sub(F64, f64Lane(a, 0), f64Lane(a, 1), e);
            const hi = if (add) xf.add(F64, f64Lane(b, 0), f64Lane(b, 1), e) else xf.sub(F64, f64Lane(b, 0), f64Lane(b, 1), e);
            r = @as(u128, lo) | (@as(u128, hi) << 64);
        },
        .addsubps => {
            const e = &fp.env;
            for (0..4) |i| {
                const x = f32Lane(a, @intCast(i));
                const y = f32Lane(b, @intCast(i));
                put(&r, @intCast(i), 32, if (i & 1 == 0) xf.sub(F32, x, y, e) else xf.add(F32, x, y, e));
            }
        },
        .addsubpd => {
            const e = &fp.env;
            const lo = xf.sub(F64, f64Lane(a, 0), f64Lane(b, 0), e);
            const hi = xf.add(F64, f64Lane(a, 1), f64Lane(b, 1), e);
            r = @as(u128, lo) | (@as(u128, hi) << 64);
        },
        .cmpps => for (0..4) |i| put(&r, @intCast(i), 32, fp.cmp(F32, @truncate(imm), f32Lane(a, @intCast(i)), f32Lane(b, @intCast(i)))),
        .cmppd => for (0..2) |i| put(&r, @intCast(i), 64, fp.cmp(F64, @truncate(imm), f64Lane(a, @intCast(i)), f64Lane(b, @intCast(i)))),
        .cmpss => put(&r, 0, 32, fp.cmp(F32, @truncate(imm), f32Lane(a, 0), f32Lane(b, 0))),
        .cmpsd => put(&r, 0, 64, fp.cmp(F64, @truncate(imm), f64Lane(a, 0), f64Lane(b, 0))),
        .cvtps2pd => {
            const lo = xf.convert(F64, F32, f32Lane(b, 0), &fp.env);
            const hi = xf.convert(F64, F32, f32Lane(b, 1), &fp.env);
            r = @as(u128, lo) | (@as(u128, hi) << 64);
        },
        .cvtpd2ps => {
            const lo = xf.convert(F32, F64, f64Lane(b, 0), &fp.env);
            const hi = xf.convert(F32, F64, f64Lane(b, 1), &fp.env);
            r = @as(u128, lo) | (@as(u128, hi) << 32);
        },
        .cvtss2sd => put(&r, 0, 64, xf.convert(F64, F32, f32Lane(b, 0), &fp.env)),
        .cvtsd2ss => put(&r, 0, 32, xf.convert(F32, F64, f64Lane(b, 0), &fp.env)),
        .cvtdq2ps => for (0..4) |i| put(&r, @intCast(i), 32, xf.fromInt(F32, sx(lane(b, @intCast(i), 32), 32), &fp.env)),
        .cvtdq2pd => {
            const lo = xf.fromInt(F64, sx(lane(b, 0, 32), 32), &fp.env);
            const hi = xf.fromInt(F64, sx(lane(b, 1, 32), 32), &fp.env);
            r = @as(u128, lo) | (@as(u128, hi) << 64);
        },
        .cvtps2dq, .cvttps2dq => for (0..4) |i| put(&r, @intCast(i), 32, fp.toInt(F32, f32Lane(b, @intCast(i)), 32, op == .cvttps2dq)),
        .cvtpd2dq, .cvttpd2dq => {
            const t = op == .cvttpd2dq;
            r = fp.toInt(F64, f64Lane(b, 0), 32, t) | (@as(u128, fp.toInt(F64, f64Lane(b, 1), 32, t)) << 32);
        },
        .cvtpi2ps => {
            put(&r, 0, 32, xf.fromInt(F32, sx(lane(b, 0, 32), 32), &fp.env));
            put(&r, 1, 32, xf.fromInt(F32, sx(lane(b, 1, 32), 32), &fp.env));
        },
        .cvtpi2pd => {
            const lo = xf.fromInt(F64, sx(lane(b, 0, 32), 32), &fp.env);
            const hi = xf.fromInt(F64, sx(lane(b, 1, 32), 32), &fp.env);
            r = @as(u128, lo) | (@as(u128, hi) << 64);
        },
        .cvtps2pi, .cvttps2pi => {
            const t = op == .cvttps2pi;
            r = fp.toInt(F32, f32Lane(b, 0), 32, t) | (@as(u128, fp.toInt(F32, f32Lane(b, 1), 32, t)) << 32);
        },
        .cvtpd2pi, .cvttpd2pi => {
            const t = op == .cvttpd2pi;
            r = fp.toInt(F64, f64Lane(b, 0), 32, t) | (@as(u128, fp.toInt(F64, f64Lane(b, 1), 32, t)) << 32);
        },
        .cvtsi2ss => {
            const v: i64 = if (imm == 64) @bitCast(@as(u64, @truncate(b))) else sx(@truncate(b), 32);
            put(&r, 0, 32, xf.fromInt(F32, v, &fp.env));
        },
        .cvtsi2sd => {
            const v: i64 = if (imm == 64) @bitCast(@as(u64, @truncate(b))) else sx(@truncate(b), 32);
            put(&r, 0, 64, xf.fromInt(F64, v, &fp.env));
        },
        .cvtss2si, .cvttss2si => ret = fp.toInt(F32, f32Lane(b, 0), @intCast(imm), op == .cvttss2si),
        .cvtsd2si, .cvttsd2si => ret = fp.toInt(F64, f64Lane(b, 0), @intCast(imm), op == .cvttsd2si),
        .comiss, .ucomiss, .comisd, .ucomisd => {
            const quiet = op == .ucomiss or op == .ucomisd;
            const rel = if (op == .comiss or op == .ucomiss)
                xf.compare(F32, f32Lane(a, 0), f32Lane(b, 0), quiet, &fp.env)
            else
                xf.compare(F64, f64Lane(a, 0), f64Lane(b, 0), quiet, &fp.env);
            ret = switch (rel) {
                .less => 1,
                .equal => 0x40,
                .greater => 0,
                .unordered => 0x45,
            };
        },
        .paddb, .paddw, .paddd, .paddq => r = lanes(a, b, width, esizeOf(op, .paddb), I.add),
        .psubb, .psubw, .psubd, .psubq => r = lanes(a, b, width, esizeOf(op, .psubb), I.sub),
        .paddsb, .paddsw => r = lanes(a, b, width, esizeOf(op, .paddsb), I.adds),
        .paddusb, .paddusw => r = lanes(a, b, width, esizeOf(op, .paddusb), I.addus),
        .psubsb, .psubsw => r = lanes(a, b, width, esizeOf(op, .psubsb), I.subs),
        .psubusb, .psubusw => r = lanes(a, b, width, esizeOf(op, .psubusb), I.subus),
        .pmullw => r = lanes(a, b, width, 16, I.mullo),
        .pmulhw => r = lanes(a, b, width, 16, I.mulhs),
        .pmulhuw => r = lanes(a, b, width, 16, I.mulhu),
        .pavgb => r = lanes(a, b, width, 8, I.avg),
        .pavgw => r = lanes(a, b, width, 16, I.avg),
        .pminub => r = lanes(a, b, width, 8, I.minu),
        .pmaxub => r = lanes(a, b, width, 8, I.maxu),
        .pminsw => r = lanes(a, b, width, 16, I.mins),
        .pmaxsw => r = lanes(a, b, width, 16, I.maxs),
        .pcmpeqb, .pcmpeqw, .pcmpeqd => r = lanes(a, b, width, esizeOf(op, .pcmpeqb), I.eq),
        .pcmpgtb, .pcmpgtw, .pcmpgtd => r = lanes(a, b, width, esizeOf(op, .pcmpgtb), I.gt),
        .pmuludq => {
            r = 0;
            var i: u32 = 0;
            while (i < width / 8) : (i += 1) put(&r, i, 64, lane(a, 2 * i, 32) * lane(b, 2 * i, 32));
        },
        .pmaddwd => {
            r = 0;
            var i: u32 = 0;
            while (i < width / 4) : (i += 1) {
                const v = sx(lane(a, 2 * i, 16), 16) * sx(lane(b, 2 * i, 16), 16) + sx(lane(a, 2 * i + 1, 16), 16) * sx(lane(b, 2 * i + 1, 16), 16);
                put(&r, i, 32, @bitCast(v));
            }
        },
        .psadbw => {
            r = 0;
            var q: u32 = 0;
            while (q < width / 8) : (q += 1) {
                var sum: u64 = 0;
                for (0..8) |j| {
                    const x = lane(a, q * 8 + @as(u32, @intCast(j)), 8);
                    const y = lane(b, q * 8 + @as(u32, @intCast(j)), 8);
                    sum += if (x > y) x - y else y - x;
                }
                put(&r, q, 64, sum);
            }
        },
        .pand => r = (a & b) & mask(width * 8),
        .pandn => r = (~a & b) & mask(width * 8),
        .por => r = (a | b) & mask(width * 8),
        .pxor => r = (a ^ b) & mask(width * 8),
        .packsswb => r = pack(a, b, width, 16, true),
        .packssdw => r = pack(a, b, width, 32, true),
        .packuswb => r = pack(a, b, width, 16, false),
        .punpcklbw, .punpcklwd, .punpckldq, .punpcklqdq => r = unpack(a, b, width, esizeOf(op, .punpcklbw), false),
        .punpckhbw, .punpckhwd, .punpckhdq, .punpckhqdq => r = unpack(a, b, width, esizeOf(op, .punpckhbw), true),
        .psrlw, .psrld, .psrlq => r = shift(a, width, esizeOf(op, .psrlw) * 2, @truncate(b), .rl),
        .psraw, .psrad => r = shift(a, width, esizeOf(op, .psraw) * 2, @truncate(b), .ra),
        .psllw, .pslld, .psllq => r = shift(a, width, esizeOf(op, .psllw) * 2, @truncate(b), .l),
        .psrlwi, .psrldi, .psrlqi => r = shift(a, width, esizeOf(op, .psrlwi) * 2, imm & 0xff, .rl),
        .psrawi, .psradi => r = shift(a, width, esizeOf(op, .psrawi) * 2, imm & 0xff, .ra),
        .psllwi, .pslldi, .psllqi => r = shift(a, width, esizeOf(op, .psllwi) * 2, imm & 0xff, .l),
        .psrldq => r = if (imm & 0xff >= 16) 0 else a >> @intCast((imm & 0xff) * 8),
        .pslldq => r = if (imm & 0xff >= 16) 0 else a << @intCast((imm & 0xff) * 8),
        .pshufd => {
            r = 0;
            for (0..4) |i| put(&r, @intCast(i), 32, lane(b, @intCast((imm >> @intCast(2 * i)) & 3), 32));
        },
        .pshuflw, .pshufw => {
            r = b;
            for (0..4) |i| put(&r, @intCast(i), 16, lane(b, @intCast((imm >> @intCast(2 * i)) & 3), 16));
            if (op == .pshufw) r &= mask(64);
        },
        .pshufhw => {
            r = b;
            for (0..4) |i| put(&r, @intCast(4 + i), 16, lane(b, @intCast(4 + ((imm >> @intCast(2 * i)) & 3)), 16));
        },
        .shufps => {
            r = 0;
            put(&r, 0, 32, lane(a, @intCast(imm & 3), 32));
            put(&r, 1, 32, lane(a, @intCast((imm >> 2) & 3), 32));
            put(&r, 2, 32, lane(b, @intCast((imm >> 4) & 3), 32));
            put(&r, 3, 32, lane(b, @intCast((imm >> 6) & 3), 32));
        },
        .shufpd => r = @as(u128, lane(a, @intCast(imm & 1), 64)) | (@as(u128, lane(b, @intCast((imm >> 1) & 1), 64)) << 64),
        .movsldup => for (0..4) |i| put(&r, @intCast(i), 32, lane(b, @intCast(i & 2), 32)),
        .movshdup => for (0..4) |i| put(&r, @intCast(i), 32, lane(b, @intCast(i | 1), 32)),
        .movddup => r = @as(u128, lane(b, 0, 64)) | (@as(u128, lane(b, 0, 64)) << 64),
        .movmskps => {
            for (0..4) |i| ret |= @as(u64, @intCast((b >> @intCast(32 * i + 31)) & 1)) << @intCast(i);
            return ret;
        },
        .movmskpd => return @intCast(((b >> 63) & 1) | ((b >> 126) & 2)),
        .pmovmskb => {
            const n: u32 = if (Reg.isMmx(src)) 8 else 16;
            for (0..n) |i| ret |= @as(u64, @intCast((b >> @intCast(8 * i + 7)) & 1)) << @intCast(i);
            return ret;
        },
        .pextrw => return lane(b, @intCast(imm & (if (Reg.isMmx(src)) @as(u64, 3) else 7)), 16),
        .pinsrw => put(&r, @intCast(imm & (if (Reg.isMmx(dst)) @as(u64, 3) else 7)), 16, @truncate(b)),
        .ldmxcsr => {
            st.mxcsr = @truncate(b);
            return 0;
        },
        _ => unreachable,
    }
    st.mxcsr |= fp.env.flags;
    switch (op) {
        .cvtss2si, .cvttss2si, .cvtsd2si, .cvttsd2si, .comiss, .ucomiss, .comisd, .ucomisd => return ret,
        else => {},
    }
    set(st, dst, if (width == 8) r & mask(64) else r);
    return 0;
}

/// The lane size of a family's member: the members are declared in order
/// of size (b, w, d, q) after `first`.
fn esizeOf(op: Op, first: Op) u32 {
    return @as(u32, 8) << @intCast(@intFromEnum(op) - @intFromEnum(first));
}

test "integer lanes, packs and shuffles" {
    const t = std.testing;
    var st: State = .{};
    // xmm0 = 0x7f 0x80 ... ; paddsb with 1 saturates the first byte.
    st.xmm[0] = 0x0000_0000_0000_807f;
    st.xmm[2] = 0x0000_0000_0000_ff01;
    _ = exec(&st, .paddsb, 0, 1, 0);
    try t.expectEqual(@as(u64, 0x807f), st.xmm[0]);
    // pshufd 0x1b reverses the dwords.
    st.xmm[2] = 0x0000_0002_0000_0001;
    st.xmm[3] = 0x0000_0004_0000_0003;
    _ = exec(&st, .pshufd, 0, 1, 0x1b);
    try t.expectEqual(@as(u64, 0x0000_0003_0000_0004), st.xmm[0]);
    try t.expectEqual(@as(u64, 0x0000_0001_0000_0002), st.xmm[1]);
    // packuswb: words to bytes, clamped to 0..255.
    st.xmm[0] = 0x0100_00ff_ffff_0010;
    st.xmm[1] = 0;
    st.xmm[2] = 0;
    st.xmm[3] = 0;
    _ = exec(&st, .packuswb, 0, 1, 0);
    try t.expectEqual(@as(u64, 0xff_ff_00_10), st.xmm[0]);
    // MMX psrlw by 4, on mm1.
    st.fpr[1] = 0x1230_4560_7890_abc0;
    _ = exec(&st, .psrlwi, Reg.mm0 + 1, 0, 4);
    try t.expectEqual(@as(u64, 0x0123_0456_0789_0abc), st.fpr[1]);
    // cvttsd2si of 2.9 is 2; of NaN the indefinite integer, IE in MXCSR.
    st.xmm[2] = @bitCast(@as(f64, 2.9));
    try t.expectEqual(@as(u64, 2), exec(&st, .cvttsd2si, 0, 1, 64));
    st.xmm[2] = 0x7ff8_0000_0000_0000;
    try t.expectEqual(@as(u64, 0x8000_0000), exec(&st, .cvtsd2si, 0, 1, 32));
    try t.expectEqual(@as(u32, 0x1fa1), st.mxcsr);
    // ucomisd: unordered is ZF PF CF.
    try t.expectEqual(@as(u64, 0x45), exec(&st, .ucomisd, 0, 1, 0));
}
