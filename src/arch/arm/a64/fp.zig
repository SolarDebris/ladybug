//! A64 SIMD&FP, the parts lifted to IR: the loads and stores of the SIMD&FP
//! registers -- B/H/S/D/Q in every addressing mode, the pairs, literal
//! loads, and the element and structure loads and stores (LD1-LD4,
//! ST1-ST4, one lane or replicated) -- and scalar floating point on the
//! IR's FP ops, with FPCR as each op's control word (its RMode, FZ, DN and
//! AHP sit where FPSCR's do) and the flags an op raises ORed into FPSR.
//!
//! V<n> is 16 bytes at `layout.v + 16n`, least significant first. Writing
//! a scalar (B, H, S, D) or a 64-bit vector zeroes the rest of the
//! register, as the architecture says; a lane insert keeps it.
//!
//! The Cortex-A53/A57 are ARMv8.0: no half-precision arithmetic (FP16 is
//! ARMv8.2), so `ptype` 11 is only for the conversions and FMOV.

const std = @import("std");
const ir = @import("../../../ir.zig");
const TempRef = ir.TempRef;
const Type = ir.Type;
const MemOp = ir.MemOp;
const FpKind = ir.op.FpKind;
const FpAttr = ir.op.FpAttr;
const FpRound = ir.op.FpRound;
const lift = @import("lift.zig");
const L = lift.L;
const Flow = lift.Flow;
const bits = lift.bits;
const bit = lift.bit;
const sext = lift.sext;

// -- the register file ---------------------------------------------------------

fn vOff(l: *L, n: u32) u32 {
    return l.layout.v + 16 * n;
}

/// The low `bytes` of V<n>, zero-extended into an i32 (up to 4) or i64.
fn getV(l: *L, n: u32, bytes: u32) !TempRef {
    const t: Type = if (bytes == 8) .i64 else .i32;
    const v = try l.tmp(t);
    try l.b.loadState(t, v, vOff(l, n), .{ .size = sizeOf(bytes) });
    return v;
}

/// Bytes 8-15 of V<n>.
fn getHigh(l: *L, n: u32) !TempRef {
    const v = try l.tmp(.i64);
    try l.b.loadState(.i64, v, vOff(l, n) + 8, .{ .size = .q });
    return v;
}

/// V<n> = `v` (`bytes` of it, zero-extended), the rest zero.
fn putV(l: *L, n: u32, bytes: u32, v: TempRef) !void {
    const wide = if (bytes == 8) v else blk: {
        const masked = if (bytes == 4) v else try l.bin(.i32, .bit_and, v, try l.k(.i32, (@as(u64, 1) << @intCast(8 * bytes)) - 1));
        break :blk try l.zext64(masked);
    };
    try l.b.storeState(.i64, wide, vOff(l, n), .{ .size = .q });
    try l.b.storeState(.i64, try l.k(.i64, 0), vOff(l, n) + 8, .{ .size = .q });
}

/// V<n> = hi:lo.
fn putQ(l: *L, n: u32, lo: TempRef, hi: TempRef) !void {
    try l.b.storeState(.i64, lo, vOff(l, n), .{ .size = .q });
    try l.b.storeState(.i64, hi, vOff(l, n) + 8, .{ .size = .q });
}

fn sizeOf(bytes: u32) MemOp.Size {
    return switch (bytes) {
        1 => .b,
        2 => .w,
        4 => .l,
        else => .q,
    };
}

fn guestMem(bytes: u32) MemOp {
    return .{ .size = sizeOf(bytes), .unaligned_traps = bytes != 1 };
}

// -- loads and stores ------------------------------------------------------------

pub fn loadStore(l: *L) !Flow {
    const x = l.w;
    if (bits(x, 29, 24) == 0b001100 and bit(x, 31) == 0) return multiple(l);
    if (bits(x, 29, 24) == 0b001101 and bit(x, 31) == 0) return single(l);
    const op0 = bits(x, 29, 28);
    if (op0 == 0b01 and bits(x, 25, 24) == 0b00) return literal(l);
    if (op0 == 0b10) return pair(l);
    if (op0 == 0b11) {
        if (bits(x, 25, 24) == 0b01) return scalarLdSt(l, .unsigned_offset);
        if (bit(x, 21) == 0) return scalarLdSt(l, switch (bits(x, 11, 10)) {
            0 => .unscaled,
            1 => .post,
            3 => .pre,
            else => return l.undef(), // no unprivileged SIMD&FP forms
        });
        if (bits(x, 11, 10) == 0b10) return scalarLdSt(l, .register);
    }
    return l.undef();
}

/// Load `bytes` (1-16) into V<rt> from `addr`, the rest of it zero.
fn loadV(l: *L, rt: u32, bytes: u32, addr: TempRef) !void {
    if (bytes == 16) {
        const lo = try l.tmp(.i64);
        const hi = try l.tmp(.i64);
        try l.b.guestLoad(.i64, lo, addr, guestMem(8));
        try l.b.guestLoad(.i64, hi, try l.bin(.i64, .add, addr, try l.k(.i64, 8)), guestMem(8));
        try putQ(l, rt, lo, hi);
        return;
    }
    const t: Type = if (bytes == 8) .i64 else .i32;
    const v = try l.tmp(t);
    try l.b.guestLoad(t, v, addr, guestMem(bytes));
    try putV(l, rt, bytes, v);
}

fn storeV(l: *L, rt: u32, bytes: u32, addr: TempRef) !void {
    if (bytes == 16) {
        try l.b.guestStore(.i64, addr, try getV(l, rt, 8), guestMem(8));
        try l.b.guestStore(.i64, try l.bin(.i64, .add, addr, try l.k(.i64, 8)), try getHigh(l, rt), guestMem(8));
        return;
    }
    const t: Type = if (bytes == 8) .i64 else .i32;
    try l.b.guestStore(t, addr, try getV(l, rt, bytes), guestMem(bytes));
}

/// LDR/STR (and LDUR/STUR) of B, H, S, D and Q.
fn scalarLdSt(l: *L, mode: L.Addressing) !Flow {
    const x = l.w;
    const size = bits(x, 31, 30);
    const opc = bits(x, 23, 22);
    // Q is size 00 with opc's top bit set.
    const q = size == 0 and opc & 2 != 0;
    if (!q and opc & 2 != 0) return l.undef();
    const scale: u6 = if (q) 4 else @intCast(size);
    const bytes: u32 = @as(u32, 1) << @intCast(scale);
    const load = opc & 1 == 1;
    const rt = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const base = try l.regSp(rn, .i64);
    const offset: TempRef = switch (mode) {
        .unsigned_offset => try l.k(.i64, @as(u64, bits(x, 21, 10)) << scale),
        .unscaled, .pre => try l.k(.i64, sext(bits(x, 20, 12), 9)),
        .post => try l.k(.i64, 0),
        .register => blk: {
            const option = bits(x, 15, 13);
            if (option & 2 == 0) return l.undef();
            const s: u32 = if (bit(x, 12) == 1) scale else 0;
            break :blk try l.extendReg(.i64, bits(x, 20, 16), option, s);
        },
        .unprivileged => unreachable,
    };
    const addr = try l.bin(.i64, .add, base, offset);
    if (load) try loadV(l, rt, bytes, addr) else try storeV(l, rt, bytes, addr);
    if (try l.writebackValue(mode, base, addr, x)) |nb| try l.setRegSp(rn, .i64, nb);
    return .next;
}

/// LDR (literal) of S, D, Q.
fn literal(l: *L) !Flow {
    const x = l.w;
    const bytes: u32 = switch (bits(x, 31, 30)) {
        0 => 4,
        1 => 8,
        2 => 16,
        else => return l.undef(),
    };
    const addr = try l.k(.i64, l.pc +% (sext(bits(x, 23, 5), 19) << 2));
    try loadV(l, bits(x, 4, 0), bytes, addr);
    return .next;
}

/// LDP/STP (and the no-allocate forms) of S, D, Q.
fn pair(l: *L) !Flow {
    const x = l.w;
    const opc = bits(x, 31, 30);
    if (opc == 3) return l.undef();
    const scale: u6 = @intCast(2 + opc);
    const bytes: u32 = @as(u32, 1) << @intCast(scale);
    const load = bit(x, 22) == 1;
    const mode = bits(x, 24, 23);
    const imm = sext(bits(x, 21, 15), 7) << scale;
    const rt = bits(x, 4, 0);
    const rt2 = bits(x, 14, 10);
    const rn = bits(x, 9, 5);
    if (load and rt == rt2) return l.undef();
    const base = try l.regSp(rn, .i64);
    const addr = if (mode == 1) base else try l.bin(.i64, .add, base, try l.k(.i64, imm));
    const addr2 = try l.bin(.i64, .add, addr, try l.k(.i64, bytes));
    const wb = try l.bin(.i64, .add, base, try l.k(.i64, imm));
    if (load) {
        try loadV(l, rt, bytes, addr);
        try loadV(l, rt2, bytes, addr2);
    } else {
        try storeV(l, rt, bytes, addr);
        try storeV(l, rt2, bytes, addr2);
    }
    if (mode == 1 or mode == 3) try l.setRegSp(rn, .i64, wb);
    return .next;
}

/// Byte offset of lane `e` (of `esize` bytes) of V<n> in the state.
fn laneOff(l: *L, n: u32, e: u32, esize: u32) u32 {
    return vOff(l, n % 32) + e * esize;
}

fn loadLane(l: *L, n: u32, e: u32, esize: u32, addr: TempRef) !void {
    const t: Type = if (esize == 8) .i64 else .i32;
    const v = try l.tmp(t);
    try l.b.guestLoad(t, v, addr, guestMem(esize));
    try l.b.storeState(t, v, laneOff(l, n, e, esize), .{ .size = sizeOf(esize) });
}

fn storeLane(l: *L, n: u32, e: u32, esize: u32, addr: TempRef) !void {
    const t: Type = if (esize == 8) .i64 else .i32;
    const v = try l.tmp(t);
    try l.b.loadState(t, v, laneOff(l, n, e, esize), .{ .size = sizeOf(esize) });
    try l.b.guestStore(t, addr, v, guestMem(esize));
}

fn zeroHigh(l: *L, n: u32) !void {
    try l.b.storeState(.i64, try l.k(.i64, 0), vOff(l, n % 32) + 8, .{ .size = .q });
}

/// Post-index writeback for the structure forms: Rm 31 the immediate
/// (the bytes transferred), else Rm.
fn structWriteback(l: *L, rn: u32, base: TempRef, total: u64) !void {
    const x = l.w;
    if (bit(x, 23) == 0) return;
    const rm = bits(x, 20, 16);
    const step = if (rm == 31) try l.k(.i64, total) else try l.reg(rm, .i64);
    try l.setRegSp(rn, .i64, try l.bin(.i64, .add, base, step));
}

/// LD1-LD4 / ST1-ST4 (multiple structures): `regs` registers of `selem`-
/// element structures, element by element. A load writes all of each
/// register it names (64-bit ones zeroing their top half).
fn multiple(l: *L) !Flow {
    const x = l.w;
    const q = bit(x, 30) == 1;
    const load = bit(x, 22) == 1;
    if (bit(x, 23) == 0 and bits(x, 20, 16) != 0) return l.undef();
    const size = bits(x, 11, 10);
    const rpt_selem: [2]u32 = switch (bits(x, 15, 12)) {
        0b0000 => .{ 1, 4 },
        0b0010 => .{ 4, 1 },
        0b0100 => .{ 1, 3 },
        0b0110 => .{ 3, 1 },
        0b0111 => .{ 1, 1 },
        0b1000 => .{ 1, 2 },
        0b1010 => .{ 2, 1 },
        else => return l.undef(),
    };
    const rpt = rpt_selem[0];
    const selem = rpt_selem[1];
    if (size == 3 and !q and selem != 1) return l.undef();
    const esize: u32 = @as(u32, 1) << @intCast(size);
    const elements: u32 = (if (q) @as(u32, 16) else 8) / esize;
    const rt = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const base = try l.regSp(rn, .i64);
    var off: u64 = 0;
    var r: u32 = 0;
    while (r < rpt) : (r += 1) {
        var e: u32 = 0;
        while (e < elements) : (e += 1) {
            var s: u32 = 0;
            while (s < selem) : (s += 1) {
                const t = rt + r + s;
                const a = if (off == 0) base else try l.bin(.i64, .add, base, try l.k(.i64, off));
                if (load) try loadLane(l, t, e, esize, a) else try storeLane(l, t, e, esize, a);
                off += esize;
            }
        }
    }
    if (load and !q) {
        var t: u32 = 0;
        while (t < rpt * selem) : (t += 1) try zeroHigh(l, rt + t);
    }
    try structWriteback(l, rn, base, off);
    return .next;
}

/// LD1-LD4 / ST1-ST4 (single structure) and LD1R-LD4R (replicate).
fn single(l: *L) !Flow {
    const x = l.w;
    const q = bit(x, 30) == 1;
    const load = bit(x, 22) == 1;
    if (bit(x, 23) == 0 and bits(x, 20, 16) != 0) return l.undef();
    const r = bit(x, 21);
    const opcode = bits(x, 15, 13);
    const s = bit(x, 12);
    const size = bits(x, 11, 10);
    const selem: u32 = ((opcode & 1) << 1 | r) + 1;
    const rt = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const base = try l.regSp(rn, .i64);
    var scale: u32 = opcode >> 1;
    var index: u32 = 0;
    var replicate = false;
    switch (scale) {
        3 => {
            if (!load or s == 1) return l.undef();
            scale = size;
            replicate = true;
        },
        0 => index = (@as(u32, bit(x, 30)) << 3) | (s << 2) | size,
        1 => {
            if (size & 1 != 0) return l.undef();
            index = (@as(u32, bit(x, 30)) << 2) | (s << 1) | (size >> 1);
        },
        2 => {
            if (size & 2 != 0) return l.undef();
            if (size & 1 == 0) {
                index = (@as(u32, bit(x, 30)) << 1) | s;
            } else {
                if (s != 0) return l.undef();
                index = bit(x, 30);
                scale = 3;
            }
        },
        else => unreachable,
    }
    const esize: u32 = @as(u32, 1) << @intCast(scale);
    var off: u64 = 0;
    var k: u32 = 0;
    while (k < selem) : (k += 1) {
        const a = if (off == 0) base else try l.bin(.i64, .add, base, try l.k(.i64, off));
        const t = rt + k;
        if (replicate) {
            // One element, into every lane of the register.
            const ty: Type = if (esize == 8) .i64 else .i32;
            const v = try l.tmp(ty);
            try l.b.guestLoad(ty, v, a, guestMem(esize));
            const lanes = (if (q) @as(u32, 16) else 8) / esize;
            var e: u32 = 0;
            while (e < lanes) : (e += 1) try l.b.storeState(ty, v, laneOff(l, t, e, esize), .{ .size = sizeOf(esize) });
            if (!q) try zeroHigh(l, t);
        } else if (load) {
            try loadLane(l, t, index, esize, a);
        } else {
            try storeLane(l, t, index, esize, a);
        }
        off += esize;
    }
    try structWriteback(l, rn, base, off);
    return .next;
}

// -- AdvSIMD copies to and from the general registers ------------------------

/// DUP (general), INS (general), SMOV, UMOV: `0 Q 0 01110000 imm5 0 imm4
/// 1 Rn Rd` with imm4 0001, 0011, 0101, 0111. Null for anything else in
/// the AdvSIMD space, which the executor runs.
pub fn copyGeneral(l: *L) !?Flow {
    const x = l.w;
    if (bits(x, 31, 31) != 0 or bits(x, 29, 21) != 0b001110000 or bit(x, 15) != 0 or bit(x, 10) != 1) return null;
    const imm4 = bits(x, 14, 11);
    if (imm4 != 0b0001 and imm4 != 0b0011 and imm4 != 0b0101 and imm4 != 0b0111) return null;
    const q = bit(x, 30) == 1;
    const imm5 = bits(x, 20, 16);
    const size: u32 = @ctz(imm5 | 0x20);
    if (size > 3) return try l.undef();
    const esize: u32 = @as(u32, 1) << @intCast(size);
    const index = imm5 >> @intCast(size + 1);
    const rn = bits(x, 9, 5);
    const rd = bits(x, 4, 0);
    const et: Type = if (esize == 8) .i64 else .i32;
    switch (imm4) {
        0b0001 => {
            // DUP (general): every lane = the low element of Wn/Xn.
            if (size == 3 and !q) return try l.undef();
            const v = try l.reg(rn, et);
            const lanes = (if (q) @as(u32, 16) else 8) / esize;
            var e: u32 = 0;
            while (e < lanes) : (e += 1) try l.b.storeState(et, v, laneOff(l, rd, e, esize), .{ .size = sizeOf(esize) });
            if (!q) try zeroHigh(l, rd);
        },
        0b0011 => {
            // INS (general): one lane, the rest kept.
            try l.b.storeState(et, try l.reg(rn, et), laneOff(l, rd, index, esize), .{ .size = sizeOf(esize) });
        },
        0b0101, 0b0111 => {
            // SMOV (sign-extend into W or X), UMOV (zero-extend: W for 8-32
            // bits, X for 64).
            const signed = imm4 == 0b0101;
            const ok = if (signed) (if (q) size <= 2 else size <= 1) else (if (q) size == 3 else size <= 2);
            if (!ok) return try l.undef();
            const t: Type = if (q) .i64 else .i32;
            const v = try l.tmp(t);
            try l.b.loadState(t, v, laneOff(l, rn, index, esize), .{ .size = sizeOf(esize), .signed = signed });
            try l.setReg(rd, t, v);
        },
        else => unreachable,
    }
    return .next;
}

// -- scalar floating point -------------------------------------------------------------

/// The FP ops' plumbing for one instruction: FPCR as the control word, the
/// flags raised so far.
const Ctx = struct {
    l: *L,
    ctl: TempRef,
    acc: ?TempRef = null,

    fn init(l: *L) !Ctx {
        const ctl = try l.tmp(.i32);
        try l.b.loadState(.i32, ctl, l.layout.fpcr, .{ .size = .l });
        return .{ .l = l, .ctl = ctl };
    }

    /// An FP op on `vals` (in `attr.fmt`), its result of type `ty`.
    fn op(self: *Ctx, o: ir.Opcode, ty: Type, attr: FpAttr, vals: []const TempRef) !TempRef {
        var args = [4]TempRef{ .none, .none, .none, .none };
        for (vals, 0..) |v, i| args[i] = v;
        args[vals.len] = self.ctl;
        const dst = try self.l.b.newTemp(ty);
        const fl = try self.l.tmp(.i32);
        try self.l.b.emit(.{ .op = o, .ty = ty, .dst = dst, .dst2 = fl, .args = args, .fp = attr });
        self.acc = if (self.acc) |a| try self.l.bin(.i32, .bit_or, a, fl) else fl;
        return dst;
    }

    /// FPSR |= the flags the instruction raised.
    fn finish(self: *Ctx) !void {
        const a = self.acc orelse return;
        const old = try self.l.tmp(.i32);
        try self.l.b.loadState(.i32, old, self.l.layout.fpsr, .{ .size = .l });
        try self.l.b.storeState(.i32, try self.l.bin(.i32, .bit_or, old, a), self.l.layout.fpsr, .{ .size = .l });
    }
};

/// The format `ptype` names, if this core has arithmetic on it.
fn arith(ptype: u32) ?FpKind {
    return switch (ptype) {
        0 => .f32,
        1 => .f64,
        else => null,
    };
}

fn fbytes(k: FpKind) u32 {
    return switch (k) {
        .f16 => 2,
        .f32 => 4,
        else => 8,
    };
}

fn signBit(l: *L, k: FpKind) !TempRef {
    return if (k == .f64) l.k(.i64, 1 << 63) else l.k(.i32, if (k == .f32) 1 << 31 else 1 << 15);
}

fn neg(l: *L, k: FpKind, v: TempRef) !TempRef {
    return l.bin(k.ty(), .bit_xor, v, try signBit(l, k));
}

/// VFPExpandImm: an 8-bit FMOV immediate as a single or double.
pub fn expandImm(imm8: u32, double: bool) u64 {
    const sign: u64 = imm8 >> 7;
    const b6: u64 = (imm8 >> 6) & 1;
    const cd: u64 = (imm8 >> 4) & 3;
    const frac4: u64 = imm8 & 0xf;
    if (double) {
        const exp = ((b6 ^ 1) << 10) | ((if (b6 == 1) @as(u64, 0xff) else 0) << 2) | cd;
        return (sign << 63) | (exp << 52) | (frac4 << 48);
    }
    const exp = ((b6 ^ 1) << 7) | ((if (b6 == 1) @as(u64, 0x1f) else 0) << 2) | cd;
    return (sign << 31) | (exp << 23) | (frac4 << 19);
}

fn rounding(rmode: u32) FpRound {
    return switch (rmode) {
        0 => .nearest,
        1 => .plus,
        2 => .minus,
        else => .zero,
    };
}

/// Set NZCV from an `fcmp` result (NZCV in bits 3:0).
fn setNzcv(l: *L, f: TempRef) !void {
    try l.setFlags(.{
        .n = try l.bin(.i32, .bit_and, try l.bin(.i32, .shr, f, try l.k(.i32, 3)), try l.k(.i32, 1)),
        .z = try l.bin(.i32, .bit_and, try l.bin(.i32, .shr, f, try l.k(.i32, 2)), try l.k(.i32, 1)),
        .c = try l.bin(.i32, .bit_and, try l.bin(.i32, .shr, f, try l.k(.i32, 1)), try l.k(.i32, 1)),
        .v = try l.bin(.i32, .bit_and, f, try l.k(.i32, 1)),
    });
}

pub fn scalar(l: *L) !Flow {
    const x = l.w;
    if (bit(x, 24) == 1) return threeSource(l);
    if (bit(x, 21) == 0) return fixedConvert(l);
    if (bits(x, 15, 10) == 0) return intConvert(l);
    if (bit(x, 31) != 0 or bit(x, 29) != 0) return l.undef();
    if (bits(x, 14, 10) == 0b10000) return oneSource(l);
    if (bits(x, 13, 10) == 0b1000) return compare(l);
    if (bits(x, 12, 10) == 0b100) return immediate(l);
    return switch (bits(x, 11, 10)) {
        1 => condCompare(l),
        2 => twoSource(l),
        3 => condSelect(l),
        else => l.undef(),
    };
}

fn oneSource(l: *L) !Flow {
    const x = l.w;
    const ptype = bits(x, 23, 22);
    const opcode = bits(x, 20, 15);
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    var c = try Ctx.init(l);
    // FCVT between precisions: the half forms too.
    if (opcode & 0b111100 == 0b000100) {
        const from: FpKind = switch (ptype) {
            0 => .f32,
            1 => .f64,
            3 => .f16,
            else => return l.undef(),
        };
        const to: FpKind = switch (opcode & 3) {
            0 => .f32,
            1 => .f64,
            3 => .f16,
            else => return l.undef(),
        };
        if (from == to) return l.undef();
        const v = try getV(l, rn, fbytes(from));
        const r = try c.op(.fcvt, to.ty(), .{ .fmt = from, .to = to }, &.{v});
        try putV(l, rd, fbytes(to), r);
        try c.finish();
        return .next;
    }
    const k = arith(ptype) orelse return l.undef();
    const t = k.ty();
    const v = try getV(l, rn, fbytes(k));
    const r = switch (opcode) {
        0 => v, // FMOV
        1 => try l.bin(t, .bit_andc, v, try signBit(l, k)), // FABS
        2 => try neg(l, k, v), // FNEG
        3 => try c.op(.fsqrt, t, .{ .fmt = k }, &.{v}),
        0b001000, 0b001001, 0b001010, 0b001011, 0b001100, 0b001110, 0b001111 => blk: {
            // FRINTN, P, M, Z, A, X, I.
            const a = FpAttr{
                .fmt = k,
                .round = switch (opcode & 7) {
                    0 => .nearest,
                    1 => .plus,
                    2 => .minus,
                    3 => .zero,
                    4 => .away,
                    else => .control,
                },
                .exact = opcode & 7 == 6,
            };
            break :blk try c.op(.frint, t, a, &.{v});
        },
        else => return l.undef(),
    };
    try putV(l, rd, fbytes(k), r);
    try c.finish();
    return .next;
}

fn twoSource(l: *L) !Flow {
    const x = l.w;
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const t = k.ty();
    const n = try getV(l, bits(x, 9, 5), fbytes(k));
    const m = try getV(l, bits(x, 20, 16), fbytes(k));
    var c = try Ctx.init(l);
    const a = FpAttr{ .fmt = k };
    const r = switch (bits(x, 15, 12)) {
        0 => try c.op(.fmul, t, a, &.{ n, m }),
        1 => try c.op(.fdiv, t, a, &.{ n, m }),
        2 => try c.op(.fadd, t, a, &.{ n, m }),
        3 => try c.op(.fsub, t, a, &.{ n, m }),
        4 => try c.op(.fmax, t, a, &.{ n, m }),
        5 => try c.op(.fmin, t, a, &.{ n, m }),
        6 => try c.op(.fmaxnm, t, a, &.{ n, m }),
        7 => try c.op(.fminnm, t, a, &.{ n, m }),
        8 => try neg(l, k, try c.op(.fmul, t, a, &.{ n, m })), // FNMUL
        else => return l.undef(),
    };
    try putV(l, bits(x, 4, 0), fbytes(k), r);
    try c.finish();
    return .next;
}

/// FMADD, FMSUB, FNMADD, FNMSUB: one rounding, the negations on operands.
fn threeSource(l: *L) !Flow {
    const x = l.w;
    if (bit(x, 31) != 0 or bit(x, 29) != 0) return l.undef();
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const t = k.ty();
    const n0 = try getV(l, bits(x, 9, 5), fbytes(k));
    const m = try getV(l, bits(x, 20, 16), fbytes(k));
    const a0 = try getV(l, bits(x, 14, 10), fbytes(k));
    const o1 = bit(x, 21);
    const o0 = bit(x, 15);
    const a = if (o1 == 1) try neg(l, k, a0) else a0;
    const n = if (o0 != o1) try neg(l, k, n0) else n0;
    var c = try Ctx.init(l);
    const r = try c.op(.fmuladd, t, .{ .fmt = k }, &.{ a, n, m });
    try putV(l, bits(x, 4, 0), fbytes(k), r);
    try c.finish();
    return .next;
}

fn compare(l: *L) !Flow {
    const x = l.w;
    if (bits(x, 15, 14) != 0 or bits(x, 2, 0) != 0) return l.undef();
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const opc = bits(x, 4, 3);
    const n = try getV(l, bits(x, 9, 5), fbytes(k));
    const m = if (opc & 1 == 1) try l.k(k.ty(), 0) else try getV(l, bits(x, 20, 16), fbytes(k));
    var c = try Ctx.init(l);
    const f = try c.op(.fcmp, .i32, .{ .fmt = k, .signal = opc & 2 != 0 }, &.{ n, m });
    try setNzcv(l, f);
    try c.finish();
    return .next;
}

/// FCCMP, FCCMPE: the comparison's flags if the condition holds, else the
/// immediate NZCV -- and only a comparison made raises its flags.
fn condCompare(l: *L) !Flow {
    const x = l.w;
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const cnd = try l.cond(bits(x, 15, 12));
    const skip = try l.b.newLabel();
    const done = try l.b.newLabel();
    try l.b.brcond(.i32, .eq, cnd, try l.k(.i32, 0), skip);
    {
        const n = try getV(l, bits(x, 9, 5), fbytes(k));
        const m = try getV(l, bits(x, 20, 16), fbytes(k));
        var c = try Ctx.init(l);
        const f = try c.op(.fcmp, .i32, .{ .fmt = k, .signal = bit(x, 4) == 1 }, &.{ n, m });
        try setNzcv(l, f);
        try c.finish();
        try l.b.br(done);
    }
    try l.b.setLabel(skip);
    try setNzcv(l, try l.k(.i32, bits(x, 3, 0)));
    try l.b.setLabel(done);
    return .next;
}

fn condSelect(l: *L) !Flow {
    const x = l.w;
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const t = k.ty();
    const cnd = try l.cond(bits(x, 15, 12));
    const n = try getV(l, bits(x, 9, 5), fbytes(k));
    const m = try getV(l, bits(x, 20, 16), fbytes(k));
    const c = if (t == .i64) try l.zext64(cnd) else cnd;
    const r = try l.movcond(t, .ne, c, try l.k(t, 0), n, m);
    try putV(l, bits(x, 4, 0), fbytes(k), r);
    return .next;
}

fn immediate(l: *L) !Flow {
    const x = l.w;
    if (bits(x, 9, 5) != 0) return l.undef();
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const v = expandImm(bits(x, 20, 13), k == .f64);
    try putV(l, bits(x, 4, 0), fbytes(k), try l.k(k.ty(), v));
    return .next;
}

/// Between floating point and integers: FCVT{N,P,M,Z,A}{S,U}, SCVTF,
/// UCVTF, and FMOV to and from the general registers.
fn intConvert(l: *L) !Flow {
    const x = l.w;
    if (bit(x, 29) != 0) return l.undef();
    const sf = bit(x, 31) == 1;
    const ptype = bits(x, 23, 22);
    const rmode = bits(x, 20, 19);
    const opcode = bits(x, 18, 16);
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const it: Type = if (sf) .i64 else .i32;
    // FMOV: the bits, no conversion.
    if (opcode >= 6) {
        const to_fp = opcode == 7;
        if (sf and ptype == 2 and rmode == 1) {
            // X <-> V.D[1]: the top half of the vector, the rest kept.
            if (to_fp) {
                try l.b.storeState(.i64, try l.reg(rn, .i64), vOff(l, rd) + 8, .{ .size = .q });
            } else try l.setReg(rd, .i64, try getHigh(l, rn));
            return .next;
        }
        if (rmode != 0 or !((!sf and ptype == 0) or (sf and ptype == 1))) return l.undef();
        const bytes: u32 = if (sf) 8 else 4;
        if (to_fp) try putV(l, rd, bytes, try l.reg(rn, it)) else try l.setReg(rd, it, try getV(l, rn, bytes));
        return .next;
    }
    const k = arith(ptype) orelse return l.undef();
    const ik: FpKind = if (sf) (if (opcode & 1 == 0) .s64 else .u64) else (if (opcode & 1 == 0) .s32 else .u32);
    var c = try Ctx.init(l);
    if (opcode == 2 or opcode == 3) {
        // SCVTF, UCVTF: rounded by FPCR.
        if (rmode != 0) return l.undef();
        const r = try c.op(.fcvt, k.ty(), .{ .fmt = ik, .to = k }, &.{try l.reg(rn, it)});
        try putV(l, rd, fbytes(k), r);
    } else {
        // FCVT*S/U: the rounding named, saturating.
        if (opcode >= 4 and rmode != 0) return l.undef();
        const rnd: FpRound = if (opcode >= 4) .away else rounding(rmode);
        const r = try c.op(.fcvt, it, .{ .fmt = k, .to = ik, .round = rnd }, &.{try getV(l, rn, fbytes(k))});
        try l.setReg(rd, it, r);
    }
    try c.finish();
    return .next;
}

/// Between floating point and fixed point: SCVTF, UCVTF, FCVTZS, FCVTZU
/// with a scale.
fn fixedConvert(l: *L) !Flow {
    const x = l.w;
    if (bit(x, 29) != 0) return l.undef();
    const sf = bit(x, 31) == 1;
    const k = arith(bits(x, 23, 22)) orelse return l.undef();
    const rmode = bits(x, 20, 19);
    const opcode = bits(x, 18, 16);
    const scale = bits(x, 15, 10);
    if (!sf and scale < 32) return l.undef();
    const fbits: u8 = @intCast(64 - scale);
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const it: Type = if (sf) .i64 else .i32;
    const ik: FpKind = if (sf) (if (opcode & 1 == 0) .s64 else .u64) else (if (opcode & 1 == 0) .s32 else .u32);
    var c = try Ctx.init(l);
    if (rmode == 0 and (opcode == 2 or opcode == 3)) {
        const r = try c.op(.fcvt, k.ty(), .{ .fmt = ik, .to = k, .frac = fbits }, &.{try l.reg(rn, it)});
        try putV(l, rd, fbytes(k), r);
    } else if (rmode == 3 and opcode <= 1) {
        const r = try c.op(.fcvt, it, .{ .fmt = k, .to = ik, .frac = fbits, .round = .zero }, &.{try getV(l, rn, fbytes(k))});
        try l.setReg(rd, it, r);
    } else return l.undef();
    try c.finish();
    return .next;
}

test "VFPExpandImm" {
    // fmov s0, #1.0 (imm8 0x70), fmov d0, #-2.5 (imm8 0x84)
    try std.testing.expectEqual(@as(u64, 0x3f80_0000), expandImm(0x70, false));
    try std.testing.expectEqual(@as(u64, 0xc004_0000_0000_0000), expandImm(0x84, true));
}
