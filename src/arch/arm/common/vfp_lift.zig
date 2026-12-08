//! VFP data processing as IR, for both ARM lifters. The semantics are
//! `vfp.exec`'s, which the interpreter no longer calls: arithmetic,
//! compares, conversions and rounding are the IR's floating-point ops
//! (`fadd` .. `fcvt`), each given FPSCR as its control word and yielding the
//! exception flags it raised, which are ORed into FPSCR's cumulative bits.
//! Moves, VABS, VNEG and VSEL are bit operations. Taint and the optimiser
//! see every step.

const ir = @import("../../../ir.zig");
const TempRef = ir.TempRef;
const FpKind = ir.op.FpKind;
const FpAttr = ir.op.FpAttr;
const FpRound = ir.op.FpRound;
const Emit = @import("emit.zig").Emit;
const vfp = @import("vfp.zig");
const sf = @import("../../../ir/softfloat.zig");

/// Where the register file (32-bit words, S<n> at `fp + 4n`) and FPSCR live
/// in the CPU state.
pub const Where = struct { fp: u32, fpscr: u32 };

const Ctx = struct {
    e: *Emit,
    w: Where,
    /// FPSCR as the instruction found it: the control word for every op.
    ctl: TempRef,
    /// The flags raised so far, ORed together.
    acc: ?TempRef = null,
    /// Half precision: operands are S registers' bottom halves (QEMU's
    /// vfp_load_reg16), results written zero-extended.
    hp: bool = false,

    fn s(self: *Ctx, n: u8) !TempRef {
        const v = try self.e.tmp();
        try self.e.b.loadState(.i32, v, self.w.fp + 4 * @as(u32, n), .{ .size = .l });
        return v;
    }

    fn d(self: *Ctx, n: u8) !TempRef {
        const v = try self.e.tmp64();
        try self.e.b.loadState(.i64, v, self.w.fp + 8 * @as(u32, n), .{ .size = .q });
        return v;
    }

    fn get(self: *Ctx, dp: bool, n: u8) !TempRef {
        if (self.hp) return self.e.bin(.bit_and, try self.s(n), try self.e.c(0xffff));
        return if (dp) self.d(n) else self.s(n);
    }

    fn put(self: *Ctx, dp: bool, n: u8, v: TempRef) !void {
        if (dp) {
            try self.e.b.storeState(.i64, v, self.w.fp + 8 * @as(u32, n), .{ .size = .q });
        } else {
            try self.e.b.storeState(.i32, v, self.w.fp + 4 * @as(u32, n), .{ .size = .l });
        }
    }

    /// An FP op on `vals` (in `attr.fmt`), its result of type `ty`.
    fn op(self: *Ctx, o: ir.Opcode, ty: ir.Type, attr: FpAttr, vals: []const TempRef) !TempRef {
        var args = [4]TempRef{ .none, .none, .none, .none };
        for (vals, 0..) |v, k| args[k] = v;
        args[vals.len] = self.ctl;
        const dst = try self.e.b.newTemp(ty);
        const fl = try self.e.tmp();
        try self.e.b.emit(.{ .op = o, .ty = ty, .dst = dst, .dst2 = fl, .args = args, .fp = attr });
        self.acc = if (self.acc) |a| try self.e.bin(.bit_or, a, fl) else fl;
        return dst;
    }

    fn signBit(self: *Ctx, dp: bool) !TempRef {
        if (self.hp) return self.e.c(1 << 15);
        return if (dp) self.e.c64(1 << 63) else self.e.c(1 << 31);
    }

    fn neg(self: *Ctx, dp: bool, v: TempRef) !TempRef {
        const sb = try self.signBit(dp);
        return if (dp) self.e.bin64(.bit_xor, v, sb) else self.e.bin(.bit_xor, v, sb);
    }
};

fn round(rmode: ?sf.RMode, ties_away: bool) FpRound {
    const r = rmode orelse return .control;
    if (ties_away) return .away;
    return switch (r) {
        .nearest => .nearest,
        .plus => .plus,
        .minus => .minus,
        .zero => .zero,
    };
}

/// Lift one VFP data-processing instruction.
pub fn lower(e: *Emit, i: vfp.Insn, w: Where) !void {
    const ctl = try e.tmp();
    try e.b.loadState(.i32, ctl, w.fpscr, .{ .size = .l });
    var x = Ctx{ .e = e, .w = w, .ctl = ctl, .hp = i.hp };
    const dp = i.dp;
    const fmt: FpKind = if (i.hp) .f16 else if (dp) .f64 else .f32;
    const ty = fmt.ty();
    const at = FpAttr{ .fmt = fmt };
    // Set by a compare: the new NZCV, in bits 3:0.
    var nzcv: ?TempRef = null;

    switch (i.op) {
        .vadd, .vsub, .vmul, .vdiv, .vnmul, .vmaxnm, .vminnm => {
            const o: ir.Opcode = switch (i.op) {
                .vadd => .fadd,
                .vsub => .fsub,
                .vmul, .vnmul => .fmul,
                .vdiv => .fdiv,
                .vmaxnm => .fmaxnm,
                else => .fminnm,
            };
            const n = try x.get(dp, i.n);
            const m = try x.get(dp, i.m);
            var r = try x.op(o, ty, at, &.{ n, m });
            if (i.op == .vnmul) r = try x.neg(dp, r);
            try x.put(dp, i.d, r);
        },
        // The non-fused MACs round the product, then the sum.
        .vmla, .vmls, .vnmla, .vnmls => {
            const d = try x.get(dp, i.d);
            const n = try x.get(dp, i.n);
            const m = try x.get(dp, i.m);
            var p = try x.op(.fmul, ty, at, &.{ n, m });
            if (i.op == .vmls or i.op == .vnmla) p = try x.neg(dp, p);
            const acc = if (i.op == .vnmla or i.op == .vnmls) try x.neg(dp, d) else d;
            try x.put(dp, i.d, try x.op(.fadd, ty, at, &.{ acc, p }));
        },
        // The fused ones round once; VFMS/VFNMA negate operands, not results.
        .vfma, .vfms, .vfnma, .vfnms => {
            const d0 = try x.get(dp, i.d);
            const n0 = try x.get(dp, i.n);
            const m = try x.get(dp, i.m);
            const d = if (i.op == .vfnma or i.op == .vfnms) try x.neg(dp, d0) else d0;
            const n = if (i.op == .vfms or i.op == .vfnma) try x.neg(dp, n0) else n0;
            try x.put(dp, i.d, try x.op(.fmuladd, ty, at, &.{ d, n, m }));
        },
        .vsel => {
            const cond: @import("decode.zig").Cond = switch (i.imm) {
                0 => .eq,
                1 => .vs,
                2 => .ge,
                else => .gt,
            };
            const t = try e.condTemp(cond);
            const n = try x.get(dp, i.n);
            const m = try x.get(dp, i.m);
            const r = try e.b.newTemp(ty);
            const c = if (dp) try e.widen(t, false) else t;
            const zero = if (dp) try e.c64(0) else try e.c(0);
            try e.b.movcond(ty, .ne, r, c, zero, n, m);
            try x.put(dp, i.d, r);
        },
        .vmov_imm => try x.put(dp, i.d, if (dp) try e.c64(i.imm64) else try e.c(@truncate(i.imm64))),
        .vmov => try x.put(dp, i.d, try x.get(dp, i.m)),
        .vabs => {
            const m = try x.get(dp, i.m);
            const sb = try x.signBit(dp);
            try x.put(dp, i.d, if (dp) try e.bin64(.bit_andc, m, sb) else try e.bin(.bit_andc, m, sb));
        },
        .vneg => try x.put(dp, i.d, try x.neg(dp, try x.get(dp, i.m))),
        .vsqrt => try x.put(dp, i.d, try x.op(.fsqrt, ty, at, &.{try x.get(dp, i.m)})),
        .vcmp, .vcmpe, .vcmp_zero, .vcmpe_zero => {
            const d = try x.get(dp, i.d);
            const zero_form = i.op == .vcmp_zero or i.op == .vcmpe_zero;
            const m = if (zero_form) (if (dp) try e.c64(0) else try e.c(0)) else try x.get(dp, i.m);
            var a = at;
            a.signal = i.op == .vcmpe or i.op == .vcmpe_zero;
            nzcv = try x.op(.fcmp, .i32, a, &.{ d, m });
        },
        .vrint => {
            var a = at;
            a.round = round(i.rmode, i.ties_away);
            a.exact = i.exact;
            try x.put(dp, i.d, try x.op(.frint, ty, a, &.{try x.get(dp, i.m)}));
        },
        .vcvt_ds => {
            // `dp` is the source size; the destination is the other.
            var a = at;
            a.to = if (dp) .f32 else .f64;
            const r = try x.op(.fcvt, a.to.ty(), a, &.{try x.get(dp, i.m)});
            try x.put(!dp, i.d, r);
        },
        .vcvt_from_f16 => {
            const word = try x.s(i.m);
            const h = if (i.top) try e.bin(.shr, word, try e.c(16)) else word;
            try x.put(dp, i.d, try x.op(.fcvt, ty, .{ .fmt = .f16, .to = fmt }, &.{h}));
        },
        .vcvt_to_f16 => {
            var a = at;
            a.to = .f16;
            const h = try x.op(.fcvt, .i32, a, &.{try x.get(dp, i.m)});
            const r = try e.tmp();
            try e.b.deposit(.i32, r, try x.s(i.d), h, if (i.top) 16 else 0, 16);
            try x.put(false, i.d, r);
        },
        .vcvt_from_int => {
            const src: FpKind = if (i.signed) .s32 else .u32;
            try x.put(dp, i.d, try x.op(.fcvt, ty, .{ .fmt = src, .to = fmt }, &.{try x.s(i.m)}));
        },
        .vcvt_to_int => {
            var a = at;
            a.to = if (i.signed) .s32 else .u32;
            a.round = round(i.rmode, i.ties_away);
            try x.put(false, i.d, try x.op(.fcvt, .i32, a, &.{try x.get(dp, i.m)}));
        },
        .vcvt_to_fixed => {
            // Toward zero, then sign- or zero-extended to the register.
            var a = at;
            a.to = fixedKind(i);
            a.frac = @intCast(i.imm);
            a.round = .zero;
            const r = try x.op(.fcvt, .i32, a, &.{try x.get(dp, i.d)});
            try x.put(dp, i.d, if (dp) try e.widen(r, i.signed) else r);
        },
        .vcvt_from_fixed => {
            // The whole register is the fixed-point value, for a half too;
            // rounded to nearest whatever FPSCR says (QEMU's
            // vfp_*to*_round_to_nearest).
            const v = if (i.hp) try x.s(i.d) else try x.get(dp, i.d);
            const raw = if (dp) try e.low(v) else v;
            try x.put(dp, i.d, try x.op(.fcvt, ty, .{ .fmt = fixedKind(i), .to = fmt, .frac = @intCast(i.imm), .round = .nearest }, &.{raw}));
        },
        .vmovx => {
            // Sd = Sm >> 16 (VMOVX); Sd<31:16> = Sm<15:0> (VINS).
            try x.put(false, i.d, try e.bin(.shr, try x.s(i.m), try e.c(16)));
        },
        .vins => {
            const r = try e.tmp();
            const low = try e.bin(.bit_and, try x.s(i.d), try e.c(0xffff));
            try e.b.deposit(.i32, r, low, try x.s(i.m), 16, 16);
            try x.put(false, i.d, r);
        },
        .vjcvt => {
            // FPSCR.NZCV = 0Z00, Z when the conversion was exact and the
            // double not -0.0 (QEMU's HELPER(vjcvt)).
            const m = try x.d(i.m);
            const r = try e.b.newTemp(.i32);
            const fl = try e.tmp();
            try e.b.emit(.{ .op = .fcvt, .ty = .i32, .dst = r, .dst2 = fl, .args = .{ m, ctl, .none, .none }, .fp = .{ .fmt = .f64, .to = .s32, .round = .zero, .js = true } });
            x.acc = fl;
            try x.put(false, i.d, r);
            const bad = try e.bin(.bit_and, fl, try e.c(sf.IOC | sf.IXC | sf.IDC));
            const exact = try e.tmp();
            try e.b.setcond(.i32, .eq, exact, bad, try e.c(0));
            const minus_zero = try e.tmp64();
            try e.b.setcond(.i64, .eq, minus_zero, m, try e.c64(1 << 63));
            const z = try e.bin(.bit_andc, exact, try e.low(minus_zero));
            // NZCV in bits 3:0: Z is bit 2.
            nzcv = try e.bin(.shl, z, try e.c(2));
        },
        .vcvt_to_bf16 => {
            // BFCVT: FPSCR's rounding, FZ and DN (QEMU's FPST_A32), into
            // the bottom or top half of Sd.
            const h = try x.op(.fcvt, .i32, .{ .fmt = .f32, .to = .bf16 }, &.{try x.s(i.m)});
            const r = try e.tmp();
            try e.b.deposit(.i32, r, try x.s(i.d), h, if (i.top) 16 else 0, 16);
            try x.put(false, i.d, r);
        },
    }

    if (x.acc == null and nzcv == null) return;
    var new = ctl;
    if (nzcv) |f| {
        const top = try e.bin(.shl, f, try e.c(28));
        new = try e.bin(.bit_or, try e.bin(.bit_and, ctl, try e.c(0x0fff_ffff)), top);
    }
    if (x.acc) |a| new = try e.bin(.bit_or, new, a);
    try e.b.storeState(.i32, new, w.fpscr, .{ .size = .l });
}

fn fixedKind(i: vfp.Insn) FpKind {
    return if (i.fixed_bits == 16)
        (if (i.signed) .s16 else .u16)
    else
        (if (i.signed) .s32 else .u32);
}
