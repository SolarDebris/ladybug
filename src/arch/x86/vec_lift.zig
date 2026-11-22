//! Lifting MMX, SSE to SSE3, the x87 and their state instructions
//! (PLAN.md M14, X86-4). Moves between XMM registers and memory are IR
//! (v128 loads and stores); the arithmetic is the `sse` helper
//! (simd.zig) and the `x87` helper (x87.zig), with a memory operand
//! loaded by the IR first (into `State.xtmp`, for the SSE helper), so a
//! fault comes before any register changes.
//!
//! The checks are QEMU's (decode-new.c.inc, by its vex classes): SSE is
//! #UD without CR4.OSFXSR, then #NM with CR0.TS, then #UD with CR0.EM;
//! an MMX form skips the OSFXSR check; CVTPI2PS/CVT(T)PS2PI and friends,
//! EMMS, MOVNTI and the fences have no check at all; the x87, FXSAVE and
//! FXRSTOR are #NM with EM or TS; WAIT is #NM with MP and TS. A 16-byte
//! memory operand is #GP(0) unless 16-byte aligned, but MOVUPS, MOVUPD,
//! MOVDQU, LDDQU and CVT(T)PD2PI's.

const std = @import("std");
const ir = @import("../../ir.zig");
const TempRef = ir.TempRef;
const dec = @import("decode.zig");
const Reg = dec.Reg;
const Operand = dec.Operand;
const lifter = @import("lift.zig");
const L = lifter.L;
const Flow = lifter.Flow;
const Vec = lifter.Vec;
const M = lifter.M;
const F = lifter.F;
const State = @import("cpu.zig").State;
const simd = @import("simd.zig");
const SOp = simd.Op;
const x87 = @import("x87.zig");

/// What `HelperId.fpu` does (pc, op | data32 << 8, address, next).
pub const Fpu = struct {
    pub const fxsave: u64 = 0;
    pub const fxrstor: u64 = 1;
    pub const fnstenv: u64 = 2;
    pub const fldenv: u64 = 3;
    pub const fnsave: u64 = 4;
    pub const frstor: u64 = 5;
    /// FWAIT (and FNOP): #MF for a pending unmasked exception under
    /// CR0.NE.
    pub const fwait: u64 = 6;
};

const nm: u32 = 7;

fn xmmOff(n: u8) u32 {
    return @offsetOf(State, "xmm") + 16 * @as(u32, n);
}
const xtmp_off: u32 = @offsetOf(State, "xtmp");

fn isXmm(r: Reg) bool {
    return @intFromEnum(r) >= @intFromEnum(Reg.xmm0) and @intFromEnum(r) <= @intFromEnum(Reg.xmm15);
}
fn isMm(r: Reg) bool {
    return @intFromEnum(r) >= @intFromEnum(Reg.mm0) and @intFromEnum(r) <= @intFromEnum(Reg.mm7);
}

/// The helper's number for a register operand.
fn regNum(r: Reg) u8 {
    return if (isMm(r)) simd.Reg.mm0 + @as(u8, r.num()) else r.num();
}

fn opIsMmx(o: Operand) bool {
    return switch (o) {
        .reg => |r| isMm(r),
        else => false,
    };
}

const Class = enum { sse, mmx, none };

/// The #UD/#NM checks of `class`; a Flow if one raised.
fn check(l: *L, class: Class) !?Flow {
    switch (class) {
        .none => return null,
        .sse => if (l.mode & M.osfxsr == 0) return try l.ud(),
        .mmx => {},
    }
    if (l.mode & M.ts != 0) return try l.raise(nm, null);
    if (l.mode & M.em != 0) return try l.ud();
    return null;
}

/// #GP(0) unless `a0` is 16-byte aligned; the address again, in a local
/// (a temp does not live past the label).
fn alignCheck(l: *L, a0: TempRef) !TempRef {
    const a = try local(l, a0);
    const ok = try l.b.newLabel();
    try l.b.brcond(.i64, .eq, try l.bini(.bit_and, a, 15), try l.k(0), ok);
    _ = try l.raise(Vec.gp, 0);
    try l.b.setLabel(ok);
    return a;
}

fn loadV(l: *L, a: TempRef) !TempRef {
    const v = try l.b.newTemp(.v128);
    try l.b.guestLoad(.v128, v, a, .{ .size = .o, .endian = .little });
    return v;
}

fn getX(l: *L, n: u8) !TempRef {
    const v = try l.b.newTemp(.v128);
    try l.b.loadState(.v128, v, xmmOff(n), .{ .size = .o });
    return v;
}

fn putX(l: *L, n: u8, v: TempRef) !void {
    try l.b.storeState(.v128, v, xmmOff(n), .{ .size = .o });
}

/// A 64-bit piece of state at `off`.
fn getQ(l: *L, off: u32) !TempRef {
    const v = try l.tmp();
    try l.b.loadState(.i64, v, off, .{ .size = .q });
    return v;
}

fn putQ(l: *L, off: u32, v: TempRef) !void {
    try l.b.storeState(.i64, v, off, .{ .size = .q });
}

fn mmOff(r: Reg) u32 {
    return @offsetOf(State, "fpr") + 8 * @as(u32, r.num());
}

/// MMX's entry (QEMU's enter_mmx): TOP 0, every register in use.
fn enterMmx(l: *L) !void {
    try l.b.storeState(.i64, try l.k(0), @offsetOf(State, "fpstt"), .{ .size = .b });
    try putQ(l, @offsetOf(State, "fptags"), try l.k(0));
}

/// The source operand for the helper: a register's number, or a memory
/// operand of `bytes` loaded into `xtmp` (16-byte aligned if `aligned`).
fn source(l: *L, o: Operand, bytes: u8, aligned: bool, mmx: bool) !u8 {
    switch (o) {
        .reg => |r| return regNum(r),
        .mem => |m| {
            var a = try l.addr(m);
            if (bytes == 16) {
                if (aligned) a = try alignCheck(l, a);
                try l.b.storeState(.v128, try loadV(l, a), xtmp_off, .{ .size = .o });
            } else {
                try putQ(l, xtmp_off, try l.load(a, bytes));
            }
            return if (mmx) simd.Reg.mtmp else simd.Reg.xtmp;
        },
        else => unreachable,
    }
}

/// A value for the helper as its source operand (in `xtmp`).
fn sourceValue(l: *L, v: TempRef) !u8 {
    try putQ(l, xtmp_off, v);
    return simd.Reg.xtmp;
}

fn callSse(l: *L, op: SOp, dst: u8, src: u8, imm: u64, ret: ?TempRef) !void {
    try l.call(.sse, ret, &.{ try l.k(@intFromEnum(op)), try l.k(dst), try l.k(src), try l.k(imm) });
}

/// `op dst, src` through the helper: dst is operand 0 (a register), the
/// source operand 1 of `bytes` (16 for a full register), the immediate
/// operand 2.
fn helperOp(l: *L, op: SOp, bytes: u8) !Flow {
    const i = &l.i;
    const mmx = opIsMmx(i.ops[0]);
    if (try check(l, if (mmx) .mmx else .sse)) |f| return f;
    if (mmx) try enterMmx(l);
    const src_bytes: u8 = if (mmx and bytes == 16) 8 else bytes;
    const src = try source(l, i.ops[1], src_bytes, true, mmx);
    const imm: u64 = if (i.nops > 2) i.ops[2].imm.value else 0;
    try callSse(l, op, regNum(i.ops[0].reg), src, imm, null);
    return .next;
}

/// The SSE helper's op for a decoded instruction whose form is `op V, W`.
fn simdOp(op: dec.Op) ?struct { SOp, u8 } {
    const T = struct { SOp, u8 };
    return switch (op) {
        inline .addps, .addpd, .subps, .subpd, .mulps, .mulpd, .divps, .divpd, .minps, .minpd, .maxps, .maxpd, .sqrtps, .sqrtpd, .rcpps, .rsqrtps, .haddps, .haddpd, .hsubps, .hsubpd, .addsubps, .addsubpd, .cmpps, .cmppd, .cvtpd2ps, .cvtdq2ps, .cvtps2dq, .cvttps2dq, .cvtpd2dq, .cvttpd2dq => |o| T{ @field(SOp, @tagName(o)), 16 },
        inline .addss, .subss, .mulss, .divss, .minss, .maxss, .sqrtss, .rcpss, .rsqrtss, .cmpss, .cvtss2sd => |o| T{ @field(SOp, @tagName(o)), 4 },
        inline .addsd, .subsd, .mulsd, .divsd, .minsd, .maxsd, .sqrtsd, .cmpsd, .cvtsd2ss, .cvtps2pd, .cvtdq2pd, .movddup => |o| T{ @field(SOp, @tagName(o)), 8 },
        inline .paddb, .paddw, .paddd, .paddq, .psubb, .psubw, .psubd, .psubq, .paddsb, .paddsw, .paddusb, .paddusw, .psubsb, .psubsw, .psubusb, .psubusw, .pmullw, .pmulhw, .pmulhuw, .pmuludq, .pmaddwd, .psadbw, .pavgb, .pavgw, .pminub, .pmaxub, .pminsw, .pmaxsw, .pcmpeqb, .pcmpeqw, .pcmpeqd, .pcmpgtb, .pcmpgtw, .pcmpgtd, .pand, .pandn, .por, .pxor, .packsswb, .packssdw, .packuswb, .punpckhbw, .punpckhwd, .punpckhdq, .punpckhqdq, .punpcklqdq, .pshufd, .pshufhw, .pshuflw, .pshufw, .shufps, .shufpd, .movsldup, .movshdup => |o| T{ @field(SOp, @tagName(o)), 16 },
        // An MMX PUNPCKL reads 32 bits of memory, an SSE one 128.
        inline .punpcklbw, .punpcklwd, .punpckldq => |o| T{ @field(SOp, @tagName(o)), 16 },
        .andps, .andpd => T{ .pand, 16 },
        .andnps, .andnpd => T{ .pandn, 16 },
        .orps, .orpd => T{ .por, 16 },
        .xorps, .xorpd => T{ .pxor, 16 },
        .unpcklps => T{ .punpckldq, 16 },
        .unpcklpd => T{ .punpcklqdq, 16 },
        .unpckhps => T{ .punpckhdq, 16 },
        .unpckhpd => T{ .punpckhqdq, 16 },
        else => null,
    };
}

/// Lift `l.i` if it is one of this file's; null otherwise.
pub fn lift(l: *L) !?Flow {
    const i = &l.i;
    if (i.map == .one and i.opcode >= 0xd8 and i.opcode <= 0xdf) return try x87Insn(l);
    switch (i.op) {
        .wait => {
            if (l.mode & M.mp != 0 and l.mode & M.ts != 0) return try l.raise(nm, null);
            try fpuCall(l, Fpu.fwait, try l.k(0));
            return .next;
        },
        .emms => {
            try putQ(l, @offsetOf(State, "fptags"), try l.k(0x0101_0101_0101_0101));
            return .next;
        },
        .fxsave, .fxsave64, .fxrstor, .fxrstor64 => {
            if (l.mode & (M.em | M.ts) != 0) return try l.raise(nm, null);
            const a = try l.addr(i.ops[0].mem);
            try fpuCall(l, if (i.op == .fxsave or i.op == .fxsave64) Fpu.fxsave else Fpu.fxrstor, a);
            return .next;
        },
        .ldmxcsr => {
            if (try check(l, .sse)) |f| return f;
            const v = try l.load(try l.addr(i.ops[0].mem), 4);
            try callSse(l, .ldmxcsr, 0, try sourceValue(l, v), 0, null);
            return .next;
        },
        .stmxcsr => {
            if (try check(l, .sse)) |f| return f;
            const a = try l.addr(i.ops[0].mem);
            const v = try l.tmp();
            try l.b.loadState(.i64, v, @offsetOf(State, "mxcsr"), .{ .size = .l });
            try l.store(a, v, 4);
            return .next;
        },
        else => {},
    }
    if (simdOp(i.op)) |s| {
        // The shift-by-immediate groups share their tags with the shifts
        // by register.
        return try helperOp(l, s[0], s[1]);
    }
    return switch (i.op) {
        .psrlw, .psrld, .psrlq, .psraw, .psrad, .psllw, .pslld, .psllq => try shiftOp(l),
        .psrldq, .pslldq => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            try callSse(l, if (i.op == .psrldq) .psrldq else .pslldq, regNum(i.ops[0].reg), 0, i.ops[1].imm.value, null);
            break :blk .next;
        },
        .comiss, .ucomiss, .comisd, .ucomisd => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const bytes: u8 = if (i.op == .comiss or i.op == .ucomiss) 4 else 8;
            const src = try source(l, i.ops[1], bytes, false, false);
            const r = try l.tmp();
            try callSse(l, byName(i.op), regNum(i.ops[0].reg), src, 0, r);
            try l.setFlagsFrom(r, F.arith);
            break :blk .next;
        },
        .cvtsi2ss, .cvtsi2sd => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const sz = lifter.opSize(i.ops[1]);
            const v = try l.read(i.ops[1], sz);
            try callSse(l, if (i.op == .cvtsi2ss) .cvtsi2ss else .cvtsi2sd, regNum(i.ops[0].reg), try sourceValue(l, v), @as(u64, sz) * 8, null);
            break :blk .next;
        },
        .cvtss2si, .cvttss2si, .cvtsd2si, .cvttsd2si => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const d = i.ops[0].reg;
            const bytes: u8 = if (i.op == .cvtss2si or i.op == .cvttss2si) 4 else 8;
            const src = try source(l, i.ops[1], bytes, false, false);
            const r = try l.tmp();
            try callSse(l, byName(i.op), 0, src, d.bits(), r);
            try l.setReg(d, r);
            break :blk .next;
        },
        .cvtpi2ps, .cvtpi2pd => blk: {
            // No checks (QEMU's vex class 0); MMX's entry after the load.
            const src = try source(l, i.ops[1], 8, false, true);
            try enterMmx(l);
            try callSse(l, if (i.op == .cvtpi2ps) .cvtpi2ps else .cvtpi2pd, regNum(i.ops[0].reg), src, 0, null);
            break :blk .next;
        },
        .cvtps2pi, .cvttps2pi, .cvtpd2pi, .cvttpd2pi => blk: {
            const wide = i.op == .cvtpd2pi or i.op == .cvttpd2pi;
            const src = try source(l, i.ops[1], if (wide) 16 else 8, false, false);
            try enterMmx(l);
            try callSse(l, byName(i.op), regNum(i.ops[0].reg), src, 0, null);
            break :blk .next;
        },
        .movmskps, .movmskpd, .pmovmskb => blk: {
            const mmx = opIsMmx(i.ops[1]);
            if (try check(l, if (mmx) .mmx else .sse)) |f| break :blk f;
            if (mmx) try enterMmx(l);
            const r = try l.tmp();
            try callSse(l, byName(i.op), 0, regNum(i.ops[1].reg), 0, r);
            try l.setReg(i.ops[0].reg, r);
            break :blk .next;
        },
        .pextrw => blk: {
            const mmx = opIsMmx(i.ops[1]);
            if (try check(l, if (mmx) .mmx else .sse)) |f| break :blk f;
            if (mmx) try enterMmx(l);
            const r = try l.tmp();
            try callSse(l, .pextrw, 0, regNum(i.ops[1].reg), i.ops[2].imm.value, r);
            try l.setReg(i.ops[0].reg, r);
            break :blk .next;
        },
        .pinsrw => blk: {
            const mmx = opIsMmx(i.ops[0]);
            if (try check(l, if (mmx) .mmx else .sse)) |f| break :blk f;
            if (mmx) try enterMmx(l);
            const v = try l.read(i.ops[1], 2);
            try callSse(l, .pinsrw, regNum(i.ops[0].reg), try sourceValue(l, v), i.ops[2].imm.value, null);
            break :blk .next;
        },
        .movups, .movupd, .movaps, .movapd, .movdqa, .movdqu, .lddqu, .movntps, .movntpd, .movntdq => try move16(l),
        .movss, .movsd => try moveScalar(l, if (i.op == .movss) 4 else 8),
        .movlps, .movlpd, .movhps, .movhpd => try moveHalf(l, i.op == .movhps or i.op == .movhpd),
        .movhlps, .movlhps => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const d = regNum(i.ops[0].reg);
            const s = regNum(i.ops[1].reg);
            if (i.op == .movhlps) {
                try putQ(l, xmmOff(d), try getQ(l, xmmOff(s) + 8));
            } else try putQ(l, xmmOff(d) + 8, try getQ(l, xmmOff(s)));
            break :blk .next;
        },
        .movd, .movq => try moveDq(l),
        .movntq => blk: {
            if (try check(l, .mmx)) |f| break :blk f;
            try enterMmx(l);
            try l.store(try l.addr(i.ops[0].mem), try getQ(l, mmOff(i.ops[1].reg)), 8);
            break :blk .next;
        },
        .movq2dq => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const v = try getQ(l, mmOff(i.ops[1].reg));
            try enterMmx(l);
            const d = regNum(i.ops[0].reg);
            try putQ(l, xmmOff(d), v);
            try putQ(l, xmmOff(d) + 8, try l.k(0));
            break :blk .next;
        },
        .movdq2q => blk: {
            if (try check(l, .sse)) |f| break :blk f;
            const v = try getQ(l, xmmOff(regNum(i.ops[1].reg)));
            try enterMmx(l);
            try putQ(l, mmOff(i.ops[0].reg), v);
            break :blk .next;
        },
        .maskmovq, .maskmovdqu => try maskMove(l),
        else => null,
    };
}

fn shiftOp(l: *L) !Flow {
    const i = &l.i;
    const by_imm = i.ops[1] == .imm;
    const base: SOp = switch (i.op) {
        .psrlw => .psrlw,
        .psrld => .psrld,
        .psrlq => .psrlq,
        .psraw => .psraw,
        .psrad => .psrad,
        .psllw => .psllw,
        .pslld => .pslld,
        else => .psllq,
    };
    if (!by_imm) return helperOp(l, base, 16);
    const mmx = opIsMmx(i.ops[0]);
    if (try check(l, if (mmx) .mmx else .sse)) |f| return f;
    if (mmx) try enterMmx(l);
    const op: SOp = @enumFromInt(@intFromEnum(base) + (@intFromEnum(SOp.psrlwi) - @intFromEnum(SOp.psrlw)));
    try callSse(l, op, regNum(i.ops[0].reg), 0, i.ops[1].imm.value, null);
    return .next;
}

/// MOVUPS and the other 16-byte moves.
fn move16(l: *L) !Flow {
    const i = &l.i;
    if (try check(l, .sse)) |f| return f;
    const aligned = switch (i.op) {
        .movups, .movupd, .movdqu, .lddqu => false,
        else => true,
    };
    switch (i.ops[0]) {
        .reg => |d| {
            const v = switch (i.ops[1]) {
                .reg => |s| try getX(l, regNum(s)),
                .mem => |m| blk: {
                    var a = try l.addr(m);
                    if (aligned) a = try alignCheck(l, a);
                    break :blk try loadV(l, a);
                },
                else => unreachable,
            };
            try putX(l, regNum(d), v);
        },
        .mem => |m| {
            var a = try l.addr(m);
            if (aligned) a = try alignCheck(l, a);
            try l.b.guestStore(.v128, a, try getX(l, regNum(i.ops[1].reg)), .{ .size = .o, .endian = .little });
        },
        else => unreachable,
    }
    return .next;
}

/// MOVSS and MOVSD: a load zero-extends, a register move merges.
fn moveScalar(l: *L, bytes: u8) !Flow {
    const i = &l.i;
    if (try check(l, .sse)) |f| return f;
    switch (i.ops[0]) {
        .reg => |dr| {
            const d = regNum(dr);
            switch (i.ops[1]) {
                .mem => |m| {
                    const v = try l.load(try l.addr(m), bytes);
                    try putQ(l, xmmOff(d), v);
                    try putQ(l, xmmOff(d) + 8, try l.k(0));
                },
                .reg => |sr| {
                    const s = try getQ(l, xmmOff(regNum(sr)));
                    if (bytes == 8) {
                        try putQ(l, xmmOff(d), s);
                    } else {
                        const old = try getQ(l, xmmOff(d));
                        const v = try l.tmp();
                        try l.b.deposit(.i64, v, old, s, 0, 32);
                        try putQ(l, xmmOff(d), v);
                    }
                },
                else => unreachable,
            }
        },
        .mem => |m| try l.store(try l.addr(m), try getQ(l, xmmOff(regNum(i.ops[1].reg))), bytes),
        else => unreachable,
    }
    return .next;
}

/// MOVLPS/MOVLPD/MOVHPS/MOVHPD: one half to or from memory.
fn moveHalf(l: *L, high: bool) !Flow {
    const i = &l.i;
    if (try check(l, .sse)) |f| return f;
    const off: u32 = if (high) 8 else 0;
    switch (i.ops[0]) {
        .reg => |d| try putQ(l, xmmOff(regNum(d)) + off, try l.load(try l.addr(i.ops[1].mem), 8)),
        .mem => |m| try l.store(try l.addr(m), try getQ(l, xmmOff(regNum(i.ops[1].reg)) + off), 8),
        else => unreachable,
    }
    return .next;
}

/// MOVD and MOVQ in their forms: GPR or memory to and from MMX and XMM
/// (zero-extended into XMM), and the 64-bit moves.
fn moveDq(l: *L) !Flow {
    const i = &l.i;
    const d = i.ops[0];
    const s = i.ops[1];
    const mmx = (opIsMmx(d) or opIsMmx(s)) and !i.opsize and i.rep == .none;
    if (try check(l, if (mmx) .mmx else .sse)) |f| return f;
    if (mmx) try enterMmx(l);
    // The value moved, 32 or 64 bits.
    const sz: u8 = if (i.op == .movq) 8 else blk: {
        const o = if (d == .reg and (isXmm(d.reg) or isMm(d.reg))) s else d;
        break :blk lifter.opSize(o);
    };
    const v = switch (s) {
        .reg => |r| if (isXmm(r))
            try getQ(l, xmmOff(regNum(r)))
        else if (isMm(r))
            try getQ(l, mmOff(r))
        else
            try l.getReg(r),
        .mem => |m| try l.load(try l.addr(m), sz),
        else => unreachable,
    };
    const val = if (sz == 4) try l.trunc(v, 4) else v;
    switch (d) {
        .reg => |r| if (isXmm(r)) {
            try putQ(l, xmmOff(regNum(r)), val);
            try putQ(l, xmmOff(regNum(r)) + 8, try l.k(0));
        } else if (isMm(r)) {
            try putQ(l, mmOff(r), val);
        } else try l.setReg(r, val),
        .mem => |m| try l.store(try l.addr(m), val, sz),
        else => unreachable,
    }
    return .next;
}

/// MASKMOVQ/MASKMOVDQU: the bytes of the first operand whose mask byte's
/// top bit is set, to [rDI] through DS (or the override), one at a time.
fn maskMove(l: *L) !Flow {
    const i = &l.i;
    const mmx = opIsMmx(i.ops[0]);
    if (try check(l, if (mmx) .mmx else .sse)) |f| return f;
    if (mmx) try enterMmx(l);
    const n: u8 = if (mmx) 8 else 16;
    // Locals: they live across the branches.
    const base = try local(l, try l.segAddr(i.seg orelse .ds, try l.trunc(try l.getGpr(8, 7), l.asz())));
    var q: u8 = 0;
    while (q < n / 8) : (q += 1) {
        const data = try local(l, if (mmx) try getQ(l, mmOff(i.ops[0].reg)) else try getQ(l, xmmOff(regNum(i.ops[0].reg)) + 8 * @as(u32, q)));
        const m = try local(l, if (mmx) try getQ(l, mmOff(i.ops[1].reg)) else try getQ(l, xmmOff(regNum(i.ops[1].reg)) + 8 * @as(u32, q)));
        for (0..8) |j| {
            const skip = try l.b.newLabel();
            try l.b.brcond(.i64, .eq, try l.bit(m, @intCast(8 * j + 7)), try l.k(0), skip);
            const byte = try l.tmp();
            try l.b.extract(.i64, byte, data, @intCast(8 * j), 8, false);
            try l.store(try l.linAdd(base, 8 * @as(u64, q) + j), byte, 1);
            try l.b.setLabel(skip);
        }
    }
    return .next;
}

fn fpuCall(l: *L, op: u64, a: TempRef) !void {
    try l.call(.fpu, null, &.{ try l.k(l.pc), try l.k(op | @as(u64, @intFromBool(l.i.osize != 16)) << 8), a, try l.k(l.next) });
}

// -- the x87 -----------------------------------------------------------------------

fn x87Call(l: *L, code: x87.Code, a: TempRef, b: TempRef, ret: ?TempRef) !void {
    try l.call(.x87, ret, &.{ try l.k(@bitCast(code)), a, b });
}

/// FIP and FCS: this instruction's RIP and CS's selector.
fn updateFip(l: *L) !void {
    const sel = try l.tmp();
    try l.b.loadState(.i64, sel, @offsetOf(State, "seg_sel") + 2, .{ .size = .w });
    try l.b.storeState(.i64, sel, @offsetOf(State, "fpcs"), .{ .size = .w });
    try l.b.storeState(.i64, try l.k(l.ripOf(l.pc)), @offsetOf(State, "fpip"), .{ .size = .q });
}

fn x87Insn(l: *L) !Flow {
    const i = &l.i;
    if (l.mode & (M.em | M.ts) != 0) return l.raise(nm, null);
    const modrm = i.modrm orelse return l.ud();
    const reg: u6 = @intCast((modrm >> 3) & 7);
    const rm: u3 = @intCast(modrm & 7);
    const op: u6 = (@as(u6, @intCast(i.opcode & 7)) << 3) | reg;
    const zero = try l.k(0);
    if (modrm >> 6 != 3) {
        const m = i.ops[0].mem;
        const off = try l.ea(m, null);
        const a = try l.segAddr(m.seg, off);
        var fdp = true;
        var fip = true;
        const code: x87.Code = .{ .op = op, .mem = true };
        switch (op) {
            0x00...0x08, 0x10...0x18, 0x20...0x28, 0x30...0x38, 0x3d => {
                // By the escape byte: D8-DB m32, DC/DD m64, DE/DF m16
                // (FILD m64 aside).
                const sz: u8 = switch (op >> 3) {
                    0...3 => 4,
                    4, 5 => 8,
                    else => if (op == 0x3d) 8 else 2,
                };
                try x87Call(l, code, try l.load(a, sz), zero, null);
            },
            0x1d, 0x3c => {
                const lo = try l.load(a, 8);
                const hi = try l.load(try l.linAdd(a, 8), 2);
                try x87Call(l, code, lo, hi, null);
            },
            0x3e => {
                // FBSTP: the 10 bytes, then the pop.
                const lo = try l.tmp();
                const hi = try l.tmp();
                try x87Call(l, code, zero, zero, lo);
                var c2 = code;
                c2.phase = 2;
                try x87Call(l, c2, zero, zero, hi);
                try l.store(a, lo, 8);
                try l.store(try l.linAdd(a, 8), hi, 2);
                var c1 = code;
                c1.phase = 1;
                try x87Call(l, c1, zero, zero, null);
            },
            0x19, 0x29, 0x39, 0x0a, 0x0b, 0x1a, 0x1b, 0x2a, 0x2b, 0x3a, 0x3b, 0x3f, 0x1f, 0x0f, 0x2f => {
                const sz: u8 = switch (op) {
                    0x29, 0x2a, 0x2b, 0x3f, 0x1f => 8,
                    0x39, 0x3a, 0x3b, 0x0f, 0x2f => 2,
                    else => 4,
                };
                const v = try l.tmp();
                try x87Call(l, code, zero, zero, v);
                try l.store(a, v, sz);
                if (op == 0x1f) {
                    const hi = try l.tmp();
                    var c2 = code;
                    c2.phase = 2;
                    try x87Call(l, c2, zero, zero, hi);
                    try l.store(try l.linAdd(a, 8), hi, 2);
                }
                switch (op) {
                    0x0a, 0x1a, 0x2a, 0x3a, 0x0f, 0x2f => {},
                    else => {
                        var c1 = code;
                        c1.phase = 1;
                        try x87Call(l, c1, zero, zero, null);
                    },
                }
                if (op == 0x0f or op == 0x2f) {
                    fdp = false;
                    fip = false;
                }
            },
            0x0d => {
                try x87Call(l, code, try l.load(a, 2), zero, null);
                fdp = false;
                fip = false;
            },
            0x0c, 0x0e, 0x2c, 0x2e => {
                try fpuCall(l, switch (op) {
                    0x0c => Fpu.fldenv,
                    0x0e => Fpu.fnstenv,
                    0x2c => Fpu.frstor,
                    else => Fpu.fnsave,
                }, a);
                fdp = false;
                fip = false;
            },
            else => return l.ud(),
        }
        if (fdp) {
            const sel = try l.tmp();
            try l.b.loadState(.i64, sel, @offsetOf(State, "seg_sel") + 2 * @as(u32, m.seg.num()), .{ .size = .w });
            try l.b.storeState(.i64, sel, @offsetOf(State, "fpds"), .{ .size = .w });
            try l.b.storeState(.i64, off, @offsetOf(State, "fpdp"), .{ .size = .q });
        }
        if (fip) try updateFip(l);
        return .next;
    }
    const valid = switch (op) {
        0x0a => rm == 0,
        0x0c => rm != 2 and rm != 3 and rm != 6 and rm != 7,
        0x0d => rm != 7,
        0x15, 0x33 => rm == 1,
        0x1c => rm <= 4,
        0x3c => rm == 0,
        0x08, 0x09, 0x29, 0x39, 0x0e, 0x0f, 0x00...0x07, 0x22, 0x23, 0x32, 0x20, 0x21, 0x24...0x27, 0x30, 0x31, 0x34...0x37, 0x1d, 0x3d, 0x1e, 0x3e, 0x28, 0x38, 0x2a, 0x2b, 0x0b, 0x3a, 0x3b, 0x2c, 0x2d, 0x10...0x13, 0x18...0x1b => true,
        else => false,
    };
    if (!valid) return l.ud();
    const code: x87.Code = .{ .op = op, .rm = rm };
    var fip = true;
    switch (op) {
        0x0a => {
            try fpuCall(l, Fpu.fwait, zero);
            fip = false;
        },
        0x3c => {
            const r = try l.tmp();
            try x87Call(l, code, zero, zero, r);
            try l.setReg(.ax, r);
        },
        0x1d, 0x3d, 0x1e, 0x3e => {
            const r = try l.tmp();
            try x87Call(l, code, zero, zero, r);
            try l.setFlagsFrom(r, F.arith);
        },
        0x10...0x13, 0x18...0x1b => {
            // FCMOVcc: B, E, BE, U, and their negations.
            const base: u4 = switch (op & 3) {
                0 => 2,
                1 => 4,
                2 => 6,
                else => 10,
            };
            const cc = base | @as(u4, @intFromBool(op >= 0x18));
            try x87Call(l, code, try l.cond(cc), zero, null);
        },
        else => {
            try x87Call(l, code, zero, zero, null);
            if (op == 0x1c and (rm == 2 or rm == 3)) fip = false;
        },
    }
    if (fip) try updateFip(l);
    return .next;
}

/// The helper's op of the same name.
fn byName(op: dec.Op) SOp {
    return std.meta.stringToEnum(SOp, @tagName(op)).?;
}

fn local(l: *L, v: TempRef) !TempRef {
    const t = try l.b.newLocal(.i64);
    try l.b.mov(.i64, t, v);
    return t;
}
