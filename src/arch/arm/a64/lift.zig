//! The A64 lifter (ARMv8-A, AArch64 state): one instruction at a time into
//! the IR, decoding as it goes -- A64's fixed 32-bit encodings are regular
//! enough that a separate decoded form would only be copied out again.
//!
//! Integer operations are lifted at their own width: a W-register operand
//! is an i32 temp, and writing a W register zero-extends into the X global.
//! NZCV are four 0/1 globals, as for A32, so the shared `Emit.condTemp`
//! reads A64's conditions (the encodings are A32's, and `nv` is "always"
//! in both). Register 31 is the zero register or SP, as each operand says.
//!
//! What is here (A64-1, PLAN.md M12.4 part 5): the integer ISA of ARMv8.0
//! -- data processing (immediate and register), branches, and loads and
//! stores in every addressing mode with the exclusives and acquire/release
//! -- and the few system instructions bare-metal code needs before the
//! exception model exists: the hints, barriers, MRS/MSR of NZCV, and
//! everything else system-level through helpers that, for now, stop.

const std = @import("std");
const ir = @import("../../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const LabelRef = ir.LabelRef;
const Type = ir.Type;
const Opcode = ir.Opcode;
const MemOp = ir.MemOp;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;
const emit_mod = @import("../common/emit.zig");
const fp = @import("fp.zig");
const advsimd = @import("advsimd.zig");
const Cond = @import("../common/decode.zig").Cond;

/// The helpers lifted A64 code calls, by index; the CPU supplies a table
/// in this order.
pub const HelperId = enum(u32) {
    /// (pc, encoding): an instruction ladybug does not implement, or one
    /// the architecture leaves UNDEFINED.
    undefined_insn,
    /// (pc, imm16): SVC. The lifter has pointed PC at the next instruction.
    svc,
    /// (pc, imm16): HVC, likewise.
    hvc,
    /// (pc, imm16): SMC, likewise.
    smc,
    /// (pc, imm16): BRK. PC is the instruction's own.
    brk,
    /// (pc): WFI. PC is the next instruction.
    wfi,
    /// (encoding, pc) -> value: MRS of a system register.
    mrs,
    /// (encoding, value, pc): MSR of a system register.
    msr,
    /// (op, imm, pc): MSR to a PSTATE field (op1:op2 in `op`, CRm in `imm`).
    msr_pstate,
    /// (encoding, value, pc): SYS (DC, IC, TLBI, AT).
    sys,
    /// (pc): ERET.
    eret,
    /// (): a block boundary a superblock trace swallowed (see the A32
    /// lifter's helper of the same name). Touches no guest state.
    clock_sync,
    /// (pc): a SIMD&FP instruction while CPACR_EL1.FPEN traps them: the
    /// Access to SIMD&FP exception (EC 0x07).
    fp_trap,
    /// (encoding, pc): an Advanced SIMD data-processing instruction, run
    /// on the register file by `advsimd.zig`.
    simd,
    /// (accumulator, data, bytes | castagnoli << 8) -> value: CRC32 and
    /// CRC32C (`crypto.crc32`). Pure.
    crc32,
    /// (pc): the instruction after an illegal exception return, with
    /// PSTATE.IL set: the Illegal State exception (EC 0x0e).
    illegal_state,
    /// (pc, hint): YIELD (1), WFE (2), SEV (4) or SEVL (5) on one of
    /// several cores. PC is the next instruction's.
    yield,
    /// (value): the second doubleword LDXP of two X registers read, kept
    /// beside the exclusive monitor (which holds the first).
    excl_hi,
    /// (value): STXP's: the second doubleword as it is now -- unless it is
    /// what LDXP read, the monitor goes (QEMU compares all 128 bits).
    /// (0, address, low, high) -> 1, 0 or 2, under `"schedule": "threads"`:
    /// the whole STXP as one host 128-bit compare-and-swap, 2 when it
    /// cannot be one (the plain sequence then runs).
    excl_hi_check,
};

/// Where the lifter's globals live in the CPU state.
pub const Layout = struct {
    x: u32,
    sp: u32,
    pc: u32,
    nf: u32,
    zf: u32,
    cf: u32,
    vf: u32,
    /// V0-V31, 16 bytes each, least significant first.
    v: u32,
    fpcr: u32,
    fpsr: u32,
};

/// What the lifter needs to know about the core.
pub const Target = struct {
    /// DC ZVA zeroes this many bytes (DCZID_EL0: 4 << BS).
    dcz_bytes: u64 = 64,
    /// One of several cores (PLAN.md M19): YIELD ends the core's turn, as
    /// it does in QEMU's round-robin (non-parallel) TCG.
    smp: bool = false,
};

/// The block key's mode word: the exception level (0 or 1). EL0 fetches
/// are unprivileged, so a block fetched at EL1 must not be reused at EL0.
pub const MODE_EL_MASK: u64 = 3;

/// SIMD&FP instructions may run (CPACR_EL1.FPEN allows them at this EL);
/// otherwise each traps.
pub const MODE_FP: u64 = 1 << 2;

/// PSTATE.IL: an illegal exception return left it set, and the block's
/// first instruction is an Illegal State exception instead.
pub const MODE_IL: u64 = 1 << 3;

/// PSTATE.nRW (PLAN.md M25 EL-2): AArch32 at EL0. The block is the shared
/// A32/T32 lifter's, and the rest of the word is that lifter's mode word
/// (ITSTATE in bits 7:0, Thumb, FP-ready, big-endian) -- none of A64's bits
/// above apply.
pub const MODE_AA32: u64 = 1 << 16;

/// AArch32 with PSTATE.IL set: the block is the Illegal State exception.
pub const MODE_AA32_IL: u64 = 1 << 17;

const G = struct {
    x: [31]TempRef,
    sp: TempRef,
    pc: TempRef,
    nf: TempRef,
    zf: TempRef,
    cf: TempRef,
    vf: TempRef,
};

fn globals(b: *Block, l: Layout) !G {
    const names = comptime blk: {
        @setEvalBranchQuota(20_000);
        var n: [31][]const u8 = undefined;
        for (0..31) |i| n[i] = std.fmt.comptimePrint("x{d}", .{i});
        break :blk n;
    };
    var g: G = undefined;
    for (0..31) |i| g.x[i] = try b.addGlobal(names[i], .i64, l.x + @as(u32, @intCast(i)) * 8);
    g.sp = try b.addGlobal("sp", .i64, l.sp);
    g.pc = try b.addGlobal("pc", .i64, l.pc);
    g.nf = try b.addGlobal("NF", .i32, l.nf);
    g.zf = try b.addGlobal("ZF", .i32, l.zf);
    g.cf = try b.addGlobal("CF", .i32, l.cf);
    g.vf = try b.addGlobal("VF", .i32, l.vf);
    return g;
}

/// Lift a block of A64 instructions starting at `start`.
pub fn translate(space: *AddressSpace, layout: Layout, target: Target, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    const g = try globals(b, layout);
    var pc = start;
    var n: u32 = 0;
    while (n < max_insns) {
        const raw = space.fetch(pc, 4, .little) catch {
            if (n == 0) return TranslateError.FetchFault;
            break;
        };
        const next = pc +% 4;
        try b.insnStart(pc, 0);
        n += 1;
        if (mode & MODE_IL != 0) {
            try b.movi(.i64, g.pc, pc);
            const at = try b.constant(.i64, pc);
            try b.callHelper(@intFromEnum(HelperId.illegal_state), .i64, null, &.{at}, .{});
            try b.exitTb(0);
            b.pc_end = next;
            return;
        }
        var l = L{
            .b = b,
            .g = &g,
            .e = .{ .b = b, .f = .{ .nf = g.nf, .zf = g.zf, .cf = g.cf, .vf = g.vf } },
            .pc = pc,
            .next = next,
            .w = @truncate(raw),
            .target = target,
            .layout = layout,
            .fp_ok = mode & MODE_FP != 0,
            .parallel = space.schedule.parallel(),
        };
        switch (try l.liftOne()) {
            .next => {},
            .jumped => {
                b.pc_end = next;
                return;
            },
            .end => {
                try b.movi(.i64, g.pc, next);
                try b.exitTb(0);
                b.pc_end = next;
                return;
            },
        }
        pc = next;
    }
    try b.movi(.i64, g.pc, pc);
    try gotoTb(b);
    b.pc_end = pc;
}

/// A direct exit: PC already holds a constant. The first two in a block
/// are its linkable exits (`goto_tb` 0 and 1); any further one leaves
/// through `lookup_and_goto_ptr`.
fn gotoTb(b: *Block) !void {
    var n: u64 = 0;
    for (b.insts.items) |inst| {
        if (inst.op == .goto_tb) n += 1;
    }
    if (n < 2) return b.emit(.{ .op = .goto_tb, .imm = n });
    try b.emit(.{ .op = .lookup_and_goto_ptr });
}

pub const Flow = enum {
    /// Fall through to the next instruction.
    next,
    /// The instruction left the block itself.
    jumped,
    /// End the block after this instruction (state the next one's
    /// translation depends on changed).
    end,
};

pub fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

pub fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

pub fn sext(v: u64, comptime width: u7) u64 {
    const shift: u6 = @intCast(64 - width);
    return @bitCast(@as(i64, @bitCast(v << shift)) >> shift);
}

pub fn ones(n: u7) u64 {
    return if (n >= 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(n)) - 1;
}

fn rorN(x: u64, r: u7, esize: u7) u64 {
    if (r == 0) return x;
    const m = ones(esize);
    return ((x >> @intCast(r)) | (x << @intCast(esize - r))) & m;
}

/// DecodeBitMasks (DDI 0487, J1): the (wmask, tmask) pair for a logical
/// immediate (`immediate`) or a bitfield operation, or null when the
/// encoding is reserved.
pub fn decodeBitMasks(n: u32, imms: u32, immr: u32, immediate: bool, datasize: u7) ?struct { w: u64, t: u64 } {
    const combined = (n << 6) | (~imms & 0x3f);
    if (combined == 0) return null;
    const len: u7 = @intCast(31 - @clz(@as(u32, combined)));
    if (len < 1) return null;
    const esize: u7 = @as(u7, 1) << @intCast(len);
    if (esize > datasize) return null;
    const levels: u32 = @intCast(esize - 1);
    if (immediate and (imms & levels) == levels) return null;
    const s: u7 = @intCast(imms & levels);
    const r: u7 = @intCast(immr & levels);
    const diff: u7 = (s -% r) & @as(u7, @intCast(levels));
    const welem = ones(s + 1);
    const telem = ones(diff + 1);
    const wpat = rorN(welem, r, esize);
    var w: u64 = 0;
    var t: u64 = 0;
    var i: u7 = 0;
    while (i < datasize) : (i += esize) {
        w |= wpat << @intCast(i);
        t |= telem << @intCast(i);
    }
    return .{ .w = w & ones(datasize), .t = t & ones(datasize) };
}

/// Flags as temps (i32, each 0 or 1), before they are committed.
pub const Nzcv = struct { n: TempRef, z: TempRef, c: TempRef, v: TempRef };

/// The carry into an addition.
const Cin = union(enum) { zero, one, reg: TempRef };

pub const L = struct {
    b: *Block,
    g: *const G,
    e: emit_mod.Emit,
    pc: u64,
    next: u64,
    w: u32,
    target: Target,
    layout: Layout,
    /// SIMD&FP instructions are enabled (MODE_FP).
    fp_ok: bool,
    /// Each core on its own host thread (`"schedule": "threads"`): STXP's
    /// 128 bits are one host compare-and-swap (`exclusivePair128`).
    parallel: bool = false,

    // -- temps and constants ---------------------------------------------

    pub fn k(self: *L, t: Type, v: u64) !TempRef {
        return self.b.constant(t, if (t == .i32) v & 0xffff_ffff else v);
    }

    pub fn tmp(self: *L, t: Type) !TempRef {
        return self.b.newTemp(t);
    }

    pub fn bin(self: *L, t: Type, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp(t);
        try self.b.binop(o, t, d, a, x);
        return d;
    }

    pub fn un(self: *L, t: Type, o: Opcode, a: TempRef) !TempRef {
        const d = try self.tmp(t);
        try self.b.unop(o, t, d, a);
        return d;
    }

    /// A value of type `t` as i32 (its low word), for a flag.
    pub fn low32(self: *L, t: Type, v: TempRef) !TempRef {
        if (t == .i32) return v;
        return self.un(.i32, .extrl_i64_i32, v);
    }

    pub fn zext64(self: *L, v: TempRef) !TempRef {
        return self.un(.i64, .extu_i32_i64, v);
    }

    pub fn sext64(self: *L, v: TempRef) !TempRef {
        return self.un(.i64, .ext_i32_i64, v);
    }

    pub fn setcond(self: *L, t: Type, cc: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp(t);
        try self.b.setcond(t, cc, d, a, x);
        return d;
    }

    pub fn movcond(self: *L, t: Type, cc: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        const d = try self.tmp(t);
        try self.b.movcond(t, cc, d, a, x, yes, no);
        return d;
    }

    pub fn call(self: *L, id: HelperId, ret: Type, dst: ?TempRef, args: []const TempRef, flags: ir.op.CallFlags) !void {
        try self.b.callHelper(@intFromEnum(id), ret, dst, args, flags);
    }

    // -- registers --------------------------------------------------------

    /// Xn or Wn; 31 is the zero register.
    pub fn reg(self: *L, n: u32, t: Type) !TempRef {
        if (n == 31) return self.k(t, 0);
        if (t == .i64) return self.g.x[n];
        return self.un(.i32, .extrl_i64_i32, self.g.x[n]);
    }

    /// Xn or Wn; 31 is SP (WSP).
    pub fn regSp(self: *L, n: u32, t: Type) !TempRef {
        if (n != 31) return self.reg(n, t);
        if (t == .i64) return self.g.sp;
        return self.un(.i32, .extrl_i64_i32, self.g.sp);
    }

    pub fn put(self: *L, dst: TempRef, t: Type, v: TempRef) !void {
        if (t == .i64) return self.b.mov(.i64, dst, v);
        try self.b.unop(.extu_i32_i64, .i64, dst, v);
    }

    /// Write Xn or Wn (zero-extended); 31 is the zero register.
    pub fn setReg(self: *L, n: u32, t: Type, v: TempRef) !void {
        if (n == 31) return;
        try self.put(self.g.x[n], t, v);
    }

    /// Write Xn or Wn; 31 is SP.
    pub fn setRegSp(self: *L, n: u32, t: Type, v: TempRef) !void {
        if (n == 31) return self.put(self.g.sp, t, v);
        try self.setReg(n, t, v);
    }

    // -- flags --------------------------------------------------------------

    pub fn nz(self: *L, t: Type, res: TempRef) !struct { n: TempRef, z: TempRef } {
        const top: u64 = if (t == .i64) 63 else 31;
        const n = try self.low32(t, try self.bin(t, .shr, res, try self.k(t, top)));
        const z = try self.low32(t, try self.setcond(t, .eq, res, try self.k(t, 0)));
        return .{ .n = n, .z = z };
    }

    /// `a + x + cin` and its flags (AddWithCarry).
    pub fn addWithCarry(self: *L, t: Type, a: TempRef, x: TempRef, cin: Cin) !struct { res: TempRef, f: Nzcv } {
        var res = try self.bin(t, .add, a, x);
        const c = switch (cin) {
            .zero => try self.setcond(t, .ltu, res, a),
            .one => blk: {
                res = try self.bin(t, .add, res, try self.k(t, 1));
                break :blk try self.setcond(t, .leu, res, a);
            },
            .reg => |r| blk: {
                const wide = if (t == .i64) try self.zext64(r) else r;
                res = try self.bin(t, .add, res, wide);
                const le = try self.setcond(t, .leu, res, a);
                const lt = try self.setcond(t, .ltu, res, a);
                break :blk try self.movcond(t, .ne, wide, try self.k(t, 0), le, lt);
            },
        };
        const top: u64 = if (t == .i64) 63 else 31;
        const ov = try self.bin(t, .bit_and, try self.bin(t, .bit_xor, a, res), try self.bin(t, .bit_xor, x, res));
        const v = try self.low32(t, try self.bin(t, .shr, ov, try self.k(t, top)));
        const f = try self.nz(t, res);
        return .{ .res = res, .f = .{ .n = f.n, .z = f.z, .c = try self.low32(t, c), .v = v } };
    }

    pub fn setFlags(self: *L, f: Nzcv) !void {
        try self.b.mov(.i32, self.g.nf, f.n);
        try self.b.mov(.i32, self.g.zf, f.z);
        try self.b.mov(.i32, self.g.cf, f.c);
        try self.b.mov(.i32, self.g.vf, f.v);
    }

    /// N and Z from a logical result; C and V cleared.
    pub fn setLogicalFlags(self: *L, t: Type, res: TempRef) !void {
        const f = try self.nz(t, res);
        const zero = try self.k(.i32, 0);
        try self.setFlags(.{ .n = f.n, .z = f.z, .c = zero, .v = zero });
    }

    pub fn cond(self: *L, c: u32) !TempRef {
        return self.e.condTemp(@enumFromInt(c));
    }

    // -- exits ------------------------------------------------------------

    pub fn exitTo(self: *L, target: u64) !Flow {
        try self.b.movi(.i64, self.g.pc, target);
        try gotoTb(self.b);
        return .jumped;
    }

    pub fn branchTo(self: *L, v: TempRef) !Flow {
        try self.b.mov(.i64, self.g.pc, v);
        try self.b.emit(.{ .op = .lookup_and_goto_ptr });
        return .jumped;
    }

    /// Branch to `target` if `c` (an i32 0/1) is set, else fall to `next`.
    pub fn condBranch(self: *L, c: TempRef, target: u64) !Flow {
        const skip = try self.b.newLabel();
        try self.b.brcond(.i32, .eq, c, try self.k(.i32, 0), skip);
        _ = try self.exitTo(target);
        try self.b.setLabel(skip);
        return self.exitTo(self.next);
    }

    pub fn undef(self: *L) !Flow {
        try self.b.movi(.i64, self.g.pc, self.pc);
        try self.call(.undefined_insn, .i64, null, &.{ try self.k(.i64, self.pc), try self.k(.i64, self.w) }, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    // -- dispatch -----------------------------------------------------------

    pub fn liftOne(self: *L) !Flow {
        const x = self.w;
        const op0 = bits(x, 28, 25);
        return switch (op0) {
            0b1000, 0b1001 => self.dpImm(),
            0b1010, 0b1011 => self.branchSys(),
            0b0100, 0b0110, 0b1100, 0b1110 => self.loadStore(),
            0b0101, 0b1101 => self.dpReg(),
            0b0111, 0b1111 => if (!self.fp_ok) self.fpTrap() else if (bit(x, 28) == 1 and bit(x, 30) == 0) fp.scalar(self) else self.simd(),
            else => self.undef(),
        };
    }

    /// A SIMD&FP instruction while CPACR_EL1.FPEN traps it -- if it is
    /// one: an unallocated encoding in that space is UNDEFINED, as QEMU
    /// decodes before it checks access (M21: the FP16 encodings on a core
    /// without FEAT_FP16).
    pub fn fpTrap(self: *L) !Flow {
        if (!self.fpAllocated()) return self.undef();
        return self.fpTrapAllocated();
    }

    fn fpTrapAllocated(self: *L) !Flow {
        try self.b.movi(.i64, self.g.pc, self.pc);
        try self.call(.fp_trap, .i64, null, &.{try self.k(.i64, self.pc)}, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    /// Would this SIMD&FP instruction be anything but UNDEFINED with
    /// SIMD&FP enabled? Lifted on its own into a scratch block, which
    /// either calls the UNDEFINED helper or does not -- or, for the
    /// Advanced SIMD helper, decided as that helper decides, on a scratch
    /// register file.
    /// (A probe that fails to lift is taken as allocated: the trap, as
    /// before.)
    fn fpAllocated(self: *L) bool {
        var b = Block.init(self.b.gpa);
        defer b.deinit();
        const g = globals(&b, self.layout) catch return true;
        var l = L{
            .b = &b,
            .g = &g,
            .e = .{ .b = &b, .f = .{ .nf = g.nf, .zf = g.zf, .cf = g.cf, .vf = g.vf } },
            .pc = self.pc,
            .next = self.next,
            .w = self.w,
            .target = self.target,
            .layout = self.layout,
            .fp_ok = true,
        };
        _ = l.liftOne() catch return true;
        for (b.insts.items) |inst| {
            if (inst.op != .call) continue;
            if (inst.imm == @intFromEnum(HelperId.undefined_insn)) return false;
            if (inst.imm == @intFromEnum(HelperId.simd)) {
                var v: [64]u64 = @splat(0);
                var fpsr: u32 = 0;
                advsimd.exec(self.w, &v, 0, &fpsr) catch return false;
            }
        }
        return true;
    }

    /// Advanced SIMD data processing: a helper on the register file (but
    /// the copies to and from the general registers, which are lifted).
    pub fn simd(self: *L) !Flow {
        if (try fp.copyGeneral(self)) |f| return f;
        try self.call(.simd, .i64, null, &.{ try self.k(.i64, self.w), try self.k(.i64, self.pc) }, .{});
        return .next;
    }

    // -- data processing, immediate -------------------------------------------

    pub fn dpImm(self: *L) !Flow {
        const x = self.w;
        const sf = bit(x, 31) == 1;
        const t: Type = if (sf) .i64 else .i32;
        const rd = bits(x, 4, 0);
        const rn = bits(x, 9, 5);
        switch (bits(x, 25, 23)) {
            0b000, 0b001 => {
                // ADR / ADRP.
                const imm = sext((bits(x, 23, 5) << 2) | bits(x, 30, 29), 21);
                const v = if (bit(x, 31) == 1)
                    (self.pc & ~@as(u64, 0xfff)) +% (imm << 12)
                else
                    self.pc +% imm;
                try self.setReg(rd, .i64, try self.k(.i64, v));
                return .next;
            },
            0b010 => {
                // ADD/SUB (immediate), optionally setting flags.
                if (bit(x, 22) == 1 and bits(x, 23, 23) == 1) return self.undef();
                var imm: u64 = bits(x, 21, 10);
                if (bit(x, 22) == 1) imm <<= 12;
                const sub = bit(x, 30) == 1;
                const s = bit(x, 29) == 1;
                const a = try self.regSp(rn, t);
                const r = try self.addSub(t, a, try self.k(t, imm), sub, s);
                if (s) try self.setReg(rd, t, r) else try self.setRegSp(rd, t, r);
                return .next;
            },
            0b100 => {
                // Logical (immediate).
                const n = bit(x, 22);
                if (!sf and n == 1) return self.undef();
                const m = decodeBitMasks(n, bits(x, 15, 10), bits(x, 21, 16), true, if (sf) 64 else 32) orelse return self.undef();
                const a = try self.reg(rn, t);
                const imm = try self.k(t, m.w);
                const opc = bits(x, 30, 29);
                const r = try self.bin(t, switch (opc) {
                    0, 3 => .bit_and,
                    1 => .bit_or,
                    else => .bit_xor,
                }, a, imm);
                if (opc == 3) {
                    try self.setLogicalFlags(t, r);
                    try self.setReg(rd, t, r);
                } else try self.setRegSp(rd, t, r);
                return .next;
            },
            0b101 => {
                // MOVN / MOVZ / MOVK.
                const hw = bits(x, 22, 21);
                if (!sf and hw >= 2) return self.undef();
                const shift: u6 = @intCast(hw * 16);
                const imm: u64 = @as(u64, bits(x, 20, 5)) << shift;
                switch (bits(x, 30, 29)) {
                    0 => try self.setReg(rd, t, try self.k(t, ~imm)),
                    2 => try self.setReg(rd, t, try self.k(t, imm)),
                    3 => {
                        const old = try self.reg(rd, t);
                        const kept = try self.bin(t, .bit_and, old, try self.k(t, ~(@as(u64, 0xffff) << shift)));
                        try self.setReg(rd, t, try self.bin(t, .bit_or, kept, try self.k(t, imm)));
                    },
                    else => return self.undef(),
                }
                return .next;
            },
            0b110 => return self.bitfield(t, sf),
            0b111 => {
                // EXTR: (Rn:Rm) >> lsb.
                if (bits(x, 30, 29) != 0 or bit(x, 21) != 0) return self.undef();
                const n = bit(x, 22);
                if (n != @intFromBool(sf)) return self.undef();
                const lsb = bits(x, 15, 10);
                if (!sf and lsb >= 32) return self.undef();
                const rm = bits(x, 20, 16);
                const lo = try self.reg(rm, t);
                if (lsb == 0) {
                    try self.setReg(rd, t, lo);
                    return .next;
                }
                const hi = try self.reg(rn, t);
                const width: u64 = if (sf) 64 else 32;
                const r = try self.bin(t, .bit_or, try self.bin(t, .shr, lo, try self.k(t, lsb)), try self.bin(t, .shl, hi, try self.k(t, width - lsb)));
                try self.setReg(rd, t, r);
                return .next;
            },
            else => return self.undef(),
        }
    }

    /// `a + x` or `a - x`, setting NZCV if `s`.
    pub fn addSub(self: *L, t: Type, a: TempRef, x: TempRef, sub: bool, s: bool) !TempRef {
        if (!s) return self.bin(t, if (sub) .sub else .add, a, x);
        const r = if (sub)
            try self.addWithCarry(t, a, try self.un(t, .bit_not, x), .one)
        else
            try self.addWithCarry(t, a, x, .zero);
        try self.setFlags(r.f);
        return r.res;
    }

    /// SBFM, BFM, UBFM -- with their aliases (LSL/LSR/ASR by immediate,
    /// SXTB/UXTH, SBFX/UBFX, BFI/BFXIL) -- by the architecture's own
    /// definition: rotate, mask, and for SBFM the replicated sign.
    pub fn bitfield(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        const opc = bits(x, 30, 29);
        const n = bit(x, 22);
        if (opc == 3 or n != @intFromBool(sf)) return self.undef();
        const immr = bits(x, 21, 16);
        const imms = bits(x, 15, 10);
        const datasize: u7 = if (sf) 64 else 32;
        if (!sf and (immr >= 32 or imms >= 32)) return self.undef();
        const m = decodeBitMasks(n, imms, immr, false, datasize) orelse return self.undef();
        const rd = bits(x, 4, 0);
        const src = try self.reg(bits(x, 9, 5), t);
        const rot = if (immr == 0) src else try self.bin(t, .rotr, src, try self.k(t, immr));
        const bot0 = try self.bin(t, .bit_and, rot, try self.k(t, m.w));
        const r = switch (opc) {
            2 => try self.bin(t, .bit_and, bot0, try self.k(t, m.t)), // UBFM
            0 => blk: { // SBFM
                const top_shift: u64 = datasize - 1 - imms;
                const sign = try self.bin(t, .sar, try self.bin(t, .shl, src, try self.k(t, top_shift)), try self.k(t, datasize - 1));
                const hi = try self.bin(t, .bit_and, sign, try self.k(t, ~m.t));
                const lo = try self.bin(t, .bit_and, bot0, try self.k(t, m.t));
                break :blk try self.bin(t, .bit_or, hi, lo);
            },
            else => blk: { // BFM
                const dst = try self.reg(rd, t);
                const bot = try self.bin(t, .bit_or, try self.bin(t, .bit_and, dst, try self.k(t, ~m.w)), bot0);
                const hi = try self.bin(t, .bit_and, dst, try self.k(t, ~m.t));
                const lo = try self.bin(t, .bit_and, bot, try self.k(t, m.t));
                break :blk try self.bin(t, .bit_or, hi, lo);
            },
        };
        try self.setReg(rd, t, r);
        return .next;
    }

    // -- branches, exceptions, system ------------------------------------------

    pub fn branchSys(self: *L) !Flow {
        const x = self.w;
        // B / BL.
        if (bits(x, 30, 26) == 0b00101) {
            const target = self.pc +% (sext(bits(x, 25, 0), 26) << 2);
            if (bit(x, 31) == 1) try self.setReg(30, .i64, try self.k(.i64, self.next));
            return self.exitTo(target);
        }
        // CBZ / CBNZ.
        if (bits(x, 30, 25) == 0b011010) {
            const t: Type = if (bit(x, 31) == 1) .i64 else .i32;
            const v = try self.reg(bits(x, 4, 0), t);
            const c = try self.low32(t, try self.setcond(t, if (bit(x, 24) == 1) .ne else .eq, v, try self.k(t, 0)));
            return self.condBranch(c, self.pc +% (sext(bits(x, 23, 5), 19) << 2));
        }
        // TBZ / TBNZ.
        if (bits(x, 30, 25) == 0b011011) {
            const pos: u64 = (@as(u64, bit(x, 31)) << 5) | bits(x, 23, 19);
            const v = try self.reg(bits(x, 4, 0), .i64);
            const b = try self.bin(.i64, .bit_and, try self.bin(.i64, .shr, v, try self.k(.i64, pos)), try self.k(.i64, 1));
            const set = try self.low32(.i64, b);
            const c = if (bit(x, 24) == 1) set else try self.bin(.i32, .bit_xor, set, try self.k(.i32, 1));
            return self.condBranch(c, self.pc +% (sext(bits(x, 18, 5), 14) << 2));
        }
        // B.cond.
        if (bits(x, 31, 24) == 0b0101_0100 and bit(x, 4) == 0) {
            const target = self.pc +% (sext(bits(x, 23, 5), 19) << 2);
            const cc = bits(x, 3, 0);
            if (cc >= 14) return self.exitTo(target);
            return self.condBranch(try self.cond(cc), target);
        }
        // Exception generation.
        if (bits(x, 31, 24) == 0b1101_0100) return self.exceptionGen();
        // System.
        if (bits(x, 31, 22) == 0b1101_0101_00) return self.system();
        // Unconditional branch (register).
        if (bits(x, 31, 25) == 0b1101011) return self.branchReg();
        return self.undef();
    }

    pub fn exceptionGen(self: *L) !Flow {
        const x = self.w;
        if (bits(x, 4, 2) != 0) return self.undef();
        const imm = try self.k(.i64, bits(x, 20, 5));
        const here = try self.k(.i64, self.pc);
        const id: HelperId = switch ((bits(x, 23, 21) << 2) | bits(x, 1, 0)) {
            0b000_01 => .svc,
            0b000_10 => .hvc,
            0b000_11 => .smc,
            0b001_00 => .brk,
            else => return self.undef(),
        };
        // SVC, HVC and SMC return to the next instruction; BRK is taken at
        // its own.
        try self.b.movi(.i64, self.g.pc, if (id == .brk) self.pc else self.next);
        try self.call(id, .i64, null, &.{ here, imm }, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    pub fn system(self: *L) !Flow {
        const x = self.w;
        const l = bit(x, 21);
        const op0 = bits(x, 20, 19);
        const op1 = bits(x, 18, 16);
        const crn = bits(x, 15, 12);
        const crm = bits(x, 11, 8);
        const op2 = bits(x, 7, 5);
        const rt = bits(x, 4, 0);
        if (l == 0 and op0 == 0) {
            if (crn == 0b0010 and rt == 31) {
                // Hints. WFI and WFE wait; SEV and SEVL set the event
                // register; YIELD ends the turn of one of several cores; the
                // rest (NOP and those this core does not have) do nothing.
                const hint = (crm << 3) | op2;
                // WFE on one core or several (QEMU 11's helper_wfe halts
                // either way; PLAN.md M31 EX-6), YIELD of several cores
                // (PLAN.md M29 EX-1): each ends the block (QEMU's DISAS_WFE,
                // DISAS_YIELD), SEV and SEVL do not.
                if (hint == 2 or (hint == 1 and self.target.smp)) {
                    try self.b.movi(.i64, self.g.pc, self.next);
                    try self.call(.yield, .i64, null, &.{ try self.k(.i64, self.next), try self.k(.i64, hint) }, .{});
                    try self.b.exitTb(0);
                    return .jumped;
                }
                if (hint == 4 or hint == 5) {
                    try self.call(.yield, .i64, null, &.{ try self.k(.i64, self.next), try self.k(.i64, hint) }, .{});
                    return .next;
                }
                if (hint == 3) {
                    try self.b.movi(.i64, self.g.pc, self.next);
                    try self.call(.wfi, .i64, null, &.{try self.k(.i64, self.pc)}, .{});
                    try self.b.exitTb(0);
                    return .jumped;
                }
                return .next;
            }
            if (crn == 0b0011 and rt == 31) {
                // Barriers: CLREX, DSB, DMB, ISB (one core, in order).
                switch (op2) {
                    2 => {
                        try self.b.emit(.{ .op = .excl_clear });
                        return .next;
                    },
                    4, 5 => return .next,
                    6 => return .end, // ISB: the next fetch sees what came before
                    else => return self.undef(),
                }
            }
            if (crn == 0b0100 and rt == 31) {
                // MSR (immediate) to a PSTATE field.
                try self.b.movi(.i64, self.g.pc, self.next);
                try self.call(.msr_pstate, .i64, null, &.{ try self.k(.i64, (op1 << 3) | op2), try self.k(.i64, crm), try self.k(.i64, self.pc) }, .{});
                return .end;
            }
            return self.undef();
        }
        if (op0 == 1) {
            // SYS / SYSL: DC, IC, TLBI, AT.
            if (l == 1) return self.undef();
            if (op1 == 3 and crn == 7 and crm == 4 and op2 == 1) {
                // DC ZVA: zero the aligned block holding Xt, as stores (so
                // translation and faults are a store's), a doubleword at a
                // time.
                const n = self.target.dcz_bytes;
                const base = try self.bin(.i64, .bit_and, try self.reg(rt, .i64), try self.k(.i64, ~(n - 1)));
                const zero = try self.k(.i64, 0);
                var off: u64 = 0;
                while (off < n) : (off += 8) {
                    const a = if (off == 0) base else try self.bin(.i64, .add, base, try self.k(.i64, off));
                    try self.b.guestStore(.i64, a, zero, .{ .size = .q });
                }
                return .next;
            }
            try self.call(.sys, .i64, null, &.{ try self.k(.i64, x), try self.reg(rt, .i64), try self.k(.i64, self.pc) }, .{});
            return .end;
        }
        if (op0 >= 2) {
            const enc = (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2;
            // NZCV: S3_3_C4_C2_0, in the flags themselves.
            if (enc == sysreg(3, 3, 4, 2, 0)) {
                if (l == 1) {
                    const v = try self.nzcvValue();
                    try self.setReg(rt, .i64, v);
                } else {
                    const v = try self.reg(rt, .i64);
                    inline for (.{ .{ "nf", 31 }, .{ "zf", 30 }, .{ "cf", 29 }, .{ "vf", 28 } }) |f| {
                        const b = try self.bin(.i64, .bit_and, try self.bin(.i64, .shr, v, try self.k(.i64, f[1])), try self.k(.i64, 1));
                        try self.b.mov(.i32, @field(self.g, f[0]), try self.low32(.i64, b));
                    }
                }
                return .next;
            }
            if (l == 1) {
                const v = try self.tmp(.i64);
                try self.call(.mrs, .i64, v, &.{ try self.k(.i64, enc | (rt << 16)), try self.k(.i64, self.pc) }, .{});
                try self.setReg(rt, .i64, v);
                return .next;
            }
            try self.call(.msr, .i64, null, &.{ try self.k(.i64, enc | (rt << 16)), try self.reg(rt, .i64), try self.k(.i64, self.pc) }, .{});
            return .end;
        }
        return self.undef();
    }

    /// NZCV in bits 31:28 of an X register.
    pub fn nzcvValue(self: *L) !TempRef {
        var acc = try self.k(.i64, 0);
        inline for (.{ .{ "nf", 31 }, .{ "zf", 30 }, .{ "cf", 29 }, .{ "vf", 28 } }) |f| {
            const w = try self.zext64(@field(self.g, f[0]));
            acc = try self.bin(.i64, .bit_or, acc, try self.bin(.i64, .shl, w, try self.k(.i64, f[1])));
        }
        return acc;
    }

    pub fn branchReg(self: *L) !Flow {
        const x = self.w;
        const opc = bits(x, 24, 21);
        if (bits(x, 20, 16) != 0b11111 or bits(x, 15, 10) != 0 or bits(x, 4, 0) != 0) {
            return self.undef();
        }
        const rn = bits(x, 9, 5);
        switch (opc) {
            0, 2 => return self.branchTo(try self.reg(rn, .i64)), // BR, RET
            1 => {
                // BLR: the target is read before X30 is written.
                const target = try self.tmp(.i64);
                try self.b.mov(.i64, target, try self.reg(rn, .i64));
                try self.setReg(30, .i64, try self.k(.i64, self.next));
                return self.branchTo(target);
            },
            4 => {
                if (rn != 31) return self.undef();
                try self.b.movi(.i64, self.g.pc, self.pc);
                try self.call(.eret, .i64, null, &.{try self.k(.i64, self.pc)}, .{});
                try self.b.exitTb(0);
                return .jumped;
            },
            else => return self.undef(),
        }
    }

    // -- data processing, register ----------------------------------------------

    pub fn dpReg(self: *L) !Flow {
        const x = self.w;
        const sf = bit(x, 31) == 1;
        const t: Type = if (sf) .i64 else .i32;
        const op1 = bit(x, 28);
        const op2 = bits(x, 24, 21);
        if (op1 == 0) {
            if (op2 & 0b1000 == 0) return self.logicalShifted(t, sf);
            if (op2 & 0b1001 == 0b1000) return self.addSubShifted(t, sf);
            return self.addSubExtended(t);
        }
        switch (op2) {
            0b0000 => return self.addSubCarry(t),
            0b0010 => return self.condCompare(t),
            0b0100 => return self.condSelect(t),
            0b0110 => return if (bit(x, 30) == 1) self.dp1(t, sf) else self.dp2(t, sf),
            else => {
                if (op2 & 0b1000 != 0) return self.dp3(t, sf);
                return self.undef();
            },
        }
    }

    pub fn shifted(self: *L, t: Type, v: TempRef, kind: u32, amount: u32) !TempRef {
        if (amount == 0 and kind != 3) return v;
        const a = try self.k(t, amount);
        return self.bin(t, switch (kind) {
            0 => .shl,
            1 => .shr,
            2 => .sar,
            else => .rotr,
        }, v, a);
    }

    pub fn logicalShifted(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        const imm6 = bits(x, 15, 10);
        if (!sf and imm6 >= 32) return self.undef();
        const opc = bits(x, 30, 29);
        const neg = bit(x, 21) == 1;
        var m = try self.shifted(t, try self.reg(bits(x, 20, 16), t), bits(x, 23, 22), imm6);
        if (neg) m = try self.un(t, .bit_not, m);
        const a = try self.reg(bits(x, 9, 5), t);
        const r = try self.bin(t, switch (opc) {
            0, 3 => .bit_and,
            1 => .bit_or,
            else => .bit_xor,
        }, a, m);
        if (opc == 3) try self.setLogicalFlags(t, r);
        try self.setReg(bits(x, 4, 0), t, r);
        return .next;
    }

    pub fn addSubShifted(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        const kind = bits(x, 23, 22);
        const imm6 = bits(x, 15, 10);
        if (kind == 3 or (!sf and imm6 >= 32)) return self.undef();
        const m = try self.shifted(t, try self.reg(bits(x, 20, 16), t), kind, imm6);
        const a = try self.reg(bits(x, 9, 5), t);
        const r = try self.addSub(t, a, m, bit(x, 30) == 1, bit(x, 29) == 1);
        try self.setReg(bits(x, 4, 0), t, r);
        return .next;
    }

    /// ExtendReg: the low byte, halfword, word or all of Rm, extended,
    /// then shifted left by 0-4.
    pub fn extendReg(self: *L, t: Type, rm: u32, option: u32, shift: u32) !TempRef {
        const src = try self.reg(rm, .i64);
        const v = switch (option) {
            0 => try self.un(.i64, .ext8u, src),
            1 => try self.un(.i64, .ext16u, src),
            2 => try self.un(.i64, .ext32u, src),
            4 => try self.un(.i64, .ext8s, src),
            5 => try self.un(.i64, .ext16s, src),
            6 => try self.un(.i64, .ext32s, src),
            else => src,
        };
        const s = if (shift == 0) v else try self.bin(.i64, .shl, v, try self.k(.i64, shift));
        return if (t == .i64) s else self.low32(.i64, s);
    }

    pub fn addSubExtended(self: *L, t: Type) !Flow {
        const x = self.w;
        const shift = bits(x, 12, 10);
        if (bits(x, 23, 22) != 0 or shift > 4) return self.undef();
        const m = try self.extendReg(t, bits(x, 20, 16), bits(x, 15, 13), shift);
        const a = try self.regSp(bits(x, 9, 5), t);
        const s = bit(x, 29) == 1;
        const r = try self.addSub(t, a, m, bit(x, 30) == 1, s);
        if (s) try self.setReg(bits(x, 4, 0), t, r) else try self.setRegSp(bits(x, 4, 0), t, r);
        return .next;
    }

    pub fn addSubCarry(self: *L, t: Type) !Flow {
        const x = self.w;
        if (bits(x, 15, 10) != 0) return self.undef();
        const sub = bit(x, 30) == 1;
        const s = bit(x, 29) == 1;
        const a = try self.reg(bits(x, 9, 5), t);
        var m = try self.reg(bits(x, 20, 16), t);
        if (sub) m = try self.un(t, .bit_not, m);
        const r = try self.addWithCarry(t, a, m, .{ .reg = self.g.cf });
        if (s) try self.setFlags(r.f);
        try self.setReg(bits(x, 4, 0), t, r.res);
        return .next;
    }

    /// CCMN/CCMP (register or immediate): the comparison's flags if the
    /// condition holds, else the immediate NZCV.
    pub fn condCompare(self: *L, t: Type) !Flow {
        const x = self.w;
        if (bit(x, 29) == 0 or bit(x, 10) != 0 or bit(x, 4) != 0) return self.undef();
        const sub = bit(x, 30) == 1;
        const c = try self.cond(bits(x, 15, 12));
        const a = try self.reg(bits(x, 9, 5), t);
        var m = if (bit(x, 11) == 1) try self.k(t, bits(x, 20, 16)) else try self.reg(bits(x, 20, 16), t);
        const r = if (sub) blk: {
            m = try self.un(t, .bit_not, m);
            break :blk try self.addWithCarry(t, a, m, .one);
        } else try self.addWithCarry(t, a, m, .zero);
        const nzcv = bits(x, 3, 0);
        const zero = try self.k(.i32, 0);
        try self.setFlags(.{
            .n = try self.movcond(.i32, .ne, c, zero, r.f.n, try self.k(.i32, (nzcv >> 3) & 1)),
            .z = try self.movcond(.i32, .ne, c, zero, r.f.z, try self.k(.i32, (nzcv >> 2) & 1)),
            .c = try self.movcond(.i32, .ne, c, zero, r.f.c, try self.k(.i32, (nzcv >> 1) & 1)),
            .v = try self.movcond(.i32, .ne, c, zero, r.f.v, try self.k(.i32, nzcv & 1)),
        });
        return .next;
    }

    /// CSEL, CSINC, CSINV, CSNEG.
    pub fn condSelect(self: *L, t: Type) !Flow {
        const x = self.w;
        if (bit(x, 29) != 0 or bit(x, 11) != 0) return self.undef();
        const c = try self.cond(bits(x, 15, 12));
        const n = try self.reg(bits(x, 9, 5), t);
        var m = try self.reg(bits(x, 20, 16), t);
        const op = (bit(x, 30) << 1) | bit(x, 10);
        m = switch (op) {
            0 => m,
            1 => try self.bin(t, .add, m, try self.k(t, 1)),
            2 => try self.un(t, .bit_not, m),
            else => try self.un(t, .neg, m),
        };
        const wide_c = if (t == .i64) try self.zext64(c) else c;
        const r = try self.movcond(t, .ne, wide_c, try self.k(t, 0), n, m);
        try self.setReg(bits(x, 4, 0), t, r);
        return .next;
    }

    /// Data processing, one source: RBIT, REV16, REV32, REV, CLZ, CLS.
    pub fn dp1(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        if (bit(x, 29) != 0 or bits(x, 20, 16) != 0) return self.undef();
        const v = try self.reg(bits(x, 9, 5), t);
        const r = switch (bits(x, 15, 10)) {
            0 => try self.un(t, .rbit, v),
            1 => blk: { // REV16: bytes swapped within each halfword
                const m: u64 = 0x00ff_00ff_00ff_00ff;
                const lo = try self.bin(t, .bit_and, try self.bin(t, .shr, v, try self.k(t, 8)), try self.k(t, m));
                const hi = try self.bin(t, .shl, try self.bin(t, .bit_and, v, try self.k(t, m)), try self.k(t, 8));
                break :blk try self.bin(t, .bit_or, lo, hi);
            },
            2 => blk: {
                if (!sf) break :blk try self.un(.i32, .bswap32, v); // REV (32)
                // REV32: bytes swapped within each word.
                break :blk try self.bin(.i64, .rotr, try self.un(.i64, .bswap64, v), try self.k(.i64, 32));
            },
            3 => blk: {
                if (!sf) return self.undef();
                break :blk try self.un(.i64, .bswap64, v);
            },
            4 => try self.un(t, .clz, v),
            5 => blk: { // CLS: leading sign bits, not counting the sign
                const width: u64 = if (sf) 64 else 32;
                const sx = try self.bin(t, .bit_xor, v, try self.bin(t, .sar, v, try self.k(t, width - 1)));
                const lead = try self.un(t, .clz, try self.bin(t, .shl, sx, try self.k(t, 1)));
                // clz of zero is the width; CLS of 0 or -1 is width - 1.
                const capped = try self.movcond(t, .gtu, lead, try self.k(t, width - 1), try self.k(t, width - 1), lead);
                break :blk capped;
            },
            else => return self.undef(),
        };
        try self.setReg(bits(x, 4, 0), t, r);
        return .next;
    }

    /// CRC32{B,H,W,X} and CRC32C{B,H,W,X} Wd, Wn, Rm: the accumulator in
    /// Wn updated with Rm's low 1, 2, 4 or 8 bytes. X (sz 3) wants sf set,
    /// the others clear.
    fn crc32(self: *L, sf: bool) !Flow {
        const x = self.w;
        const sz = bits(x, 11, 10);
        if (sf != (sz == 3)) return self.undef();
        // The helper takes Wn's low 32 bits of the X register.
        const acc = try self.reg(bits(x, 9, 5), .i64);
        const data = try self.reg(bits(x, 20, 16), .i64);
        const how = try self.k(.i64, (@as(u64, 1) << @intCast(sz)) | (@as(u64, bit(x, 12)) << 8));
        const r = try self.tmp(.i32);
        try self.call(.crc32, .i32, r, &.{ acc, data, how }, .{ .pure = true, .reads_globals = false, .writes_globals = false });
        try self.setReg(bits(x, 4, 0), .i32, r);
        return .next;
    }

    /// Data processing, two sources: UDIV, SDIV, LSLV, LSRV, ASRV, RORV,
    /// CRC32 and CRC32C.
    pub fn dp2(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        if (bit(x, 29) != 0) return self.undef();
        if (bits(x, 15, 13) == 0b010) return self.crc32(sf);
        const a = try self.reg(bits(x, 9, 5), t);
        const m = try self.reg(bits(x, 20, 16), t);
        const width: u64 = if (sf) 64 else 32;
        const r = switch (bits(x, 15, 10)) {
            0b000010 => try self.bin(t, .divu, a, m),
            0b000011 => try self.bin(t, .divs, a, m),
            0b001000, 0b001001, 0b001010, 0b001011 => blk: {
                const amt = try self.bin(t, .bit_and, m, try self.k(t, width - 1));
                break :blk try self.bin(t, switch (bits(x, 11, 10)) {
                    0 => .shl,
                    1 => .shr,
                    2 => .sar,
                    else => .rotr,
                }, a, amt);
            },
            else => return self.undef(),
        };
        try self.setReg(bits(x, 4, 0), t, r);
        return .next;
    }

    /// Data processing, three sources: MADD, MSUB, SMADDL, SMSUBL, SMULH,
    /// UMADDL, UMSUBL, UMULH.
    pub fn dp3(self: *L, t: Type, sf: bool) !Flow {
        const x = self.w;
        if (bits(x, 30, 29) != 0) return self.undef();
        const op31 = bits(x, 23, 21);
        const o0 = bit(x, 15);
        const rd = bits(x, 4, 0);
        const rn = bits(x, 9, 5);
        const rm = bits(x, 20, 16);
        const ra = bits(x, 14, 10);
        switch (op31) {
            0 => {
                const p = try self.bin(t, .mul, try self.reg(rn, t), try self.reg(rm, t));
                const acc = try self.reg(ra, t);
                try self.setReg(rd, t, try self.bin(t, if (o0 == 1) .sub else .add, acc, p));
            },
            1, 5 => {
                // SMADDL/SMSUBL, UMADDL/UMSUBL: 32 x 32 -> 64, plus Xa.
                if (!sf) return self.undef();
                const signed = op31 == 1;
                const a = try self.reg(rn, .i32);
                const b = try self.reg(rm, .i32);
                const wa = if (signed) try self.sext64(a) else try self.zext64(a);
                const wb = if (signed) try self.sext64(b) else try self.zext64(b);
                const p = try self.bin(.i64, .mul, wa, wb);
                const acc = try self.reg(ra, .i64);
                try self.setReg(rd, .i64, try self.bin(.i64, if (o0 == 1) .sub else .add, acc, p));
            },
            2, 6 => {
                // SMULH, UMULH: the high half of the 128-bit product. Ra is
                // should-be-one; QEMU ignores it, and so does this.
                if (!sf or o0 != 0) return self.undef();
                const lo = try self.tmp(.i64);
                const hi = try self.tmp(.i64);
                try self.b.op2(if (op31 == 2) .muls2 else .mulu2, .i64, lo, hi, &.{ try self.reg(rn, .i64), try self.reg(rm, .i64) });
                try self.setReg(rd, .i64, hi);
            },
            else => return self.undef(),
        }
        return .next;
    }

    // -- loads and stores ---------------------------------------------------

    pub fn memop(size: u32, signed: bool) MemOp {
        return .{
            .size = switch (size) {
                0 => .b,
                1 => .w,
                2 => .l,
                else => .q,
            },
            .signed = signed,
            // A single access faults on misalignment where the CPU says
            // (SCTLR_EL1.A, or Device memory with the MMU off).
            .unaligned_traps = size != 0,
        };
    }

    pub fn loadStore(self: *L) !Flow {
        const x = self.w;
        if (bit(x, 26) == 1) {
            if (!self.fp_ok) return self.fpTrap();
            return fp.loadStore(self);
        }
        const op0 = bits(x, 29, 28);
        if (bits(x, 29, 24) == 0b001000) return self.exclusive();
        if (op0 == 0b01 and bits(x, 25, 24) == 0b00) return self.literal();
        if (op0 == 0b10) return self.pair();
        if (op0 == 0b11) {
            if (bits(x, 25, 24) == 0b01) return self.single(.unsigned_offset);
            if (bit(x, 21) == 0) return self.single(switch (bits(x, 11, 10)) {
                0 => .unscaled,
                1 => .post,
                2 => .unprivileged,
                else => .pre,
            });
            if (bits(x, 11, 10) == 0b10) return self.single(.register);
            return self.undef(); // atomics (ARMv8.1): not on these cores
        }
        return self.undef();
    }

    pub const Addressing = enum { unsigned_offset, unscaled, post, pre, unprivileged, register };

    /// LDR/STR and their sized, signed and unprivileged forms, in every
    /// addressing mode; PRFM is a no-op.
    pub fn single(self: *L, mode: Addressing) !Flow {
        const x = self.w;
        const size = bits(x, 31, 30);
        const opc = bits(x, 23, 22);
        const rt = bits(x, 4, 0);
        const rn = bits(x, 9, 5);
        // What the access is: store, load (zero-extended), or a signed load
        // into 64 or 32 bits; PRFM in the slot an X-sized signed load would
        // take.
        const Kind = enum { store, load, load_s64, load_s32, prefetch };
        const kind: Kind = switch (opc) {
            0 => .store,
            1 => .load,
            2 => if (size == 3) .prefetch else if (size == 2 and mode == .unprivileged) .load_s64 else .load_s64,
            else => if (size >= 2) return self.undef() else .load_s32,
        };
        if (kind == .prefetch and (mode == .post or mode == .pre or mode == .unprivileged)) return self.undef();
        const base = try self.regSp(rn, .i64);
        const offset: TempRef = switch (mode) {
            .unsigned_offset => try self.k(.i64, @as(u64, bits(x, 21, 10)) << @intCast(size)),
            .unscaled, .unprivileged, .pre => try self.k(.i64, sext(bits(x, 20, 12), 9)),
            .post => try self.k(.i64, 0),
            .register => blk: {
                const option = bits(x, 15, 13);
                if (option & 2 == 0) return self.undef();
                const s: u32 = if (bit(x, 12) == 1) size else 0;
                break :blk try self.extendReg(.i64, bits(x, 20, 16), option, s);
            },
        };
        if (kind == .prefetch) return .next;
        const addr = try self.bin(.i64, .add, base, offset);
        var mo = memop(size, kind == .load_s64 or kind == .load_s32);
        if (mode == .unprivileged) mo.unpriv = true;
        switch (kind) {
            .store => {
                const t: Type = if (size == 3) .i64 else .i32;
                const v = try self.reg(rt, t);
                try self.b.guestStore(t, addr, v, mo);
            },
            .load, .load_s64, .load_s32 => {
                const t: Type = if (kind == .load_s64 or size == 3) .i64 else .i32;
                const v = try self.tmp(t);
                try self.b.guestLoad(t, v, addr, mo);
                // Rt, then the writeback: when Rt is Rn the writeback wins
                // (CONSTRAINED UNPREDICTABLE; QEMU's order). Its address is
                // computed first: `base` is Rn's global, which Rt may be.
                const wb = try self.writebackValue(mode, base, addr, x);
                try self.setReg(rt, t, v);
                if (wb) |nb| try self.setRegSp(rn, .i64, nb);
                return .next;
            },
            .prefetch => unreachable,
        }
        if (try self.writebackValue(mode, base, addr, x)) |nb| try self.setRegSp(rn, .i64, nb);
        return .next;
    }

    /// What Rn becomes after a pre- or post-indexed access, if it changes.
    pub fn writebackValue(self: *L, mode: Addressing, base: TempRef, addr: TempRef, x: u32) !?TempRef {
        return switch (mode) {
            .pre => addr,
            .post => try self.bin(.i64, .add, base, try self.k(.i64, sext(bits(x, 20, 12), 9))),
            else => null,
        };
    }

    /// LDR (literal), LDRSW (literal), PRFM (literal).
    pub fn literal(self: *L) !Flow {
        const x = self.w;
        const addr = self.pc +% (sext(bits(x, 23, 5), 19) << 2);
        const rt = bits(x, 4, 0);
        const a = try self.k(.i64, addr);
        switch (bits(x, 31, 30)) {
            0 => {
                const v = try self.tmp(.i32);
                try self.b.guestLoad(.i32, v, a, memop(2, false));
                try self.setReg(rt, .i32, v);
            },
            1 => {
                const v = try self.tmp(.i64);
                try self.b.guestLoad(.i64, v, a, memop(3, false));
                try self.setReg(rt, .i64, v);
            },
            2 => {
                const v = try self.tmp(.i64);
                try self.b.guestLoad(.i64, v, a, memop(2, true));
                try self.setReg(rt, .i64, v);
            },
            else => {}, // PRFM
        }
        return .next;
    }

    /// LDP/STP/LDPSW and the no-allocate forms: two registers from or to
    /// consecutive locations, both loads before either register is
    /// written.
    pub fn pair(self: *L) !Flow {
        const x = self.w;
        const opc = bits(x, 31, 30);
        const load = bit(x, 22) == 1;
        const mode = bits(x, 24, 23); // 00 no-alloc offset, 01 post, 10 offset, 11 pre
        if (opc == 3 or (opc == 1 and (!load or mode == 0))) return self.undef();
        const size: u32 = if (opc == 2) 3 else 2;
        const signed = opc == 1;
        const scale: u6 = @intCast(size);
        const imm = sext(bits(x, 21, 15), 7) << scale;
        const rt = bits(x, 4, 0);
        const rt2 = bits(x, 14, 10);
        const rn = bits(x, 9, 5);
        const base = try self.regSp(rn, .i64);
        const addr = if (mode == 1) base else try self.bin(.i64, .add, base, try self.k(.i64, imm));
        const addr2 = try self.bin(.i64, .add, addr, try self.k(.i64, @as(u64, 1) << scale));
        const t: Type = if (size == 3 or signed) .i64 else .i32;
        const mo = memop(size, signed);
        if (load) {
            const v1 = try self.tmp(t);
            const v2 = try self.tmp(t);
            try self.b.guestLoad(t, v1, addr, mo);
            try self.b.guestLoad(t, v2, addr2, mo);
            // The registers, then the writeback (which wins over a loaded
            // Rn, as in QEMU).
            const wb = try self.bin(.i64, .add, base, try self.k(.i64, imm));
            try self.setReg(rt, t, v1);
            try self.setReg(rt2, t, v2);
            if (mode == 1 or mode == 3) try self.setRegSp(rn, .i64, wb);
        } else {
            try self.b.guestStore(t, addr, try self.reg(rt, t), mo);
            try self.b.guestStore(t, addr2, try self.reg(rt2, t), mo);
            if (mode == 1 or mode == 3) try self.setRegSp(rn, .i64, try self.bin(.i64, .add, base, try self.k(.i64, imm)));
        }
        return .next;
    }

    /// The exclusives (LDXR/STXR, their acquire/release forms, the 32-bit
    /// pairs) and LDAR/STLR. One core runs in order, so acquire and release
    /// add nothing beyond the access itself.
    pub fn exclusive(self: *L) !Flow {
        const x = self.w;
        const size = bits(x, 31, 30);
        const o2 = bit(x, 23);
        const load = bit(x, 22) == 1;
        const o1 = bit(x, 21);
        const rs = bits(x, 20, 16);
        const rt2 = bits(x, 14, 10);
        const rn = bits(x, 9, 5);
        const rt = bits(x, 4, 0);
        const addr = try self.regSp(rn, .i64);
        if (o2 == 1) {
            // LDAR/STLR (o0 = 1); LDLAR/STLLR and CAS are ARMv8.1.
            if (o1 != 0 or bit(x, 15) != 1) return self.undef();
            var mo = memop(size, false);
            mo.align_required = size != 0;
            mo.unaligned_traps = false;
            const t: Type = if (size == 3) .i64 else .i32;
            if (load) {
                const v = try self.tmp(t);
                try self.b.guestLoad(t, v, addr, mo);
                try self.setReg(rt, t, v);
            } else try self.b.guestStore(t, addr, try self.reg(rt, t), mo);
            return .next;
        }
        // A pair of doublewords: 128 bits, wider than the IR's exclusives.
        // One core runs in order, so the monitor need only guard the first
        // doubleword: an exclusive access to it, a plain one to the second
        // (the store only if the first succeeded); 16-byte aligned.
        if (o1 == 1 and size == 3) return self.exclusivePair128(load, addr, rt, rt2, rs);
        // The pairs of words: two words as one doubleword access.
        if (o1 == 1 and size != 2) return self.undef();
        const access: u32 = if (o1 == 1) 3 else size;
        var mo = memop(access, false);
        mo.align_required = true;
        mo.unaligned_traps = false;
        const t: Type = if (access == 3) .i64 else .i32;
        if (load) {
            const v = try self.tmp(t);
            try self.b.emit(.{ .op = .guest_ld_excl, .ty = t, .dst = v, .args = .{ addr, .none, .none, .none }, .mem = mo });
            if (o1 == 1) {
                try self.setReg(rt, .i32, try self.un(.i32, .extrl_i64_i32, v));
                try self.setReg(rt2, .i32, try self.un(.i32, .extrh_i64_i32, v));
            } else try self.setReg(rt, t, v);
            return .next;
        }
        const v = if (o1 == 1) blk: {
            const lo = try self.zext64(try self.reg(rt, .i32));
            const hi = try self.bin(.i64, .shl, try self.zext64(try self.reg(rt2, .i32)), try self.k(.i64, 32));
            break :blk try self.bin(.i64, .bit_or, lo, hi);
        } else try self.reg(rt, t);
        const ok = try self.tmp(t);
        try self.b.emit(.{ .op = .guest_st_cond, .ty = t, .dst = ok, .args = .{ addr, v, .none, .none }, .mem = mo });
        // Ws: 0 on success, 1 on failure.
        const status = try self.bin(.i32, .bit_xor, try self.low32(t, ok), try self.k(.i32, 1));
        try self.setReg(rs, .i32, status);
        return .next;
    }

    /// LDXP/LDAXP and STXP/STLXP of two X registers (see `exclusive`).
    /// The conditional store compares the first doubleword; the second's
    /// compare is `excl_hi_check`'s, before it.
    pub fn exclusivePair128(self: *L, load: bool, addr: TempRef, rt: u32, rt2: u32, rs: u32) !Flow {
        const first = MemOp{ .size = .q, .align_to = 16 };
        const second = MemOp{ .size = .q };
        if (load) {
            const addr2 = try self.bin(.i64, .add, addr, try self.k(.i64, 8));
            const lo = try self.tmp(.i64);
            const hi = try self.tmp(.i64);
            try self.b.emit(.{ .op = .guest_ld_excl, .ty = .i64, .dst = lo, .args = .{ addr, .none, .none, .none }, .mem = first });
            try self.b.guestLoad(.i64, hi, addr2, second);
            try self.call(.excl_hi, .i64, null, &.{hi}, .{});
            try self.setReg(rt, .i64, lo);
            try self.setReg(rt2, .i64, hi);
            return .next;
        }
        // The address survives the branch in a local (a temp would not).
        const a = try self.b.newLocal(.i64);
        try self.b.mov(.i64, a, addr);
        // Several host threads: all 128 bits compared and stored as one
        // host atomic (SLUB's cmpxchg_double must not interleave with
        // another core's). The helper says 2 when it cannot be one (a
        // fault to take, not RAM): the sequence below then runs, and
        // takes it.
        const end = if (self.parallel) try self.b.newLabel() else undefined;
        if (self.parallel) {
            const pok = try self.b.newLocal(.i64);
            const slow = try self.b.newLabel();
            try self.call(.excl_hi_check, .i64, pok, &.{ try self.k(.i64, 0), a, try self.reg(rt, .i64), try self.reg(rt2, .i64) }, .{});
            try self.b.brcond(.i64, .eq, pok, try self.k(.i64, 2), slow);
            try self.setReg(rs, .i32, try self.bin(.i32, .bit_xor, try self.low32(.i64, pok), try self.k(.i32, 1)));
            try self.b.br(end);
            try self.b.setLabel(slow);
        }
        const hi_now = try self.tmp(.i64);
        try self.b.guestLoad(.i64, hi_now, try self.bin(.i64, .add, a, try self.k(.i64, 8)), second);
        try self.call(.excl_hi_check, .i64, null, &.{hi_now}, .{});
        const ok = try self.b.newLocal(.i64);
        try self.b.emit(.{ .op = .guest_st_cond, .ty = .i64, .dst = ok, .args = .{ a, try self.reg(rt, .i64), .none, .none }, .mem = first });
        const failed = try self.b.newLabel();
        try self.b.brcond(.i64, .eq, ok, try self.k(.i64, 0), failed);
        const addr2 = try self.bin(.i64, .add, a, try self.k(.i64, 8));
        try self.b.guestStore(.i64, addr2, try self.reg(rt2, .i64), second);
        try self.b.setLabel(failed);
        const status = try self.bin(.i32, .bit_xor, try self.low32(.i64, ok), try self.k(.i32, 1));
        try self.setReg(rs, .i32, status);
        if (self.parallel) try self.b.setLabel(end);
        return .next;
    }
};

/// A system register's encoding as the MRS/MSR helpers see it:
/// op0:op1:CRn:CRm:op2 in bits 15:0.
pub fn sysreg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) u32 {
    return (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2;
}

const testing = std.testing;

test "decodeBitMasks matches the logical immediates the assembler makes" {
    // and x0, x1, #0xff : N=1 immr=0 imms=7
    try testing.expectEqual(@as(u64, 0xff), decodeBitMasks(1, 7, 0, true, 64).?.w);
    // orr w0, w1, #0x80000001 : N=0 immr=1 imms=1
    try testing.expectEqual(@as(u64, 0x8000_0001), decodeBitMasks(0, 1, 1, true, 32).?.w);
    // and x0, x1, #0x5555555555555555 : N=0 immr=0 imms=0b111100
    try testing.expectEqual(@as(u64, 0x5555_5555_5555_5555), decodeBitMasks(0, 0b111100, 0, true, 64).?.w);
    // All ones is not a logical immediate.
    try testing.expect(decodeBitMasks(1, 0b111111, 0, true, 64) == null);
}

test "every A64 encoding lifts to IR that verifies, or to UNDEFINED, without a panic" {
    // Guest-controlled input: random words, at EL0 and EL1, SIMD&FP on and
    // off. A Debug build checks every cast; `verify` checks the IR.
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x1000);
    const layout = Layout{ .x = 0, .sp = 248, .pc = 256, .nf = 264, .zf = 268, .cf = 272, .vf = 276, .v = 304, .fpcr = 288, .fpsr = 292 };
    var prng = std.Random.DefaultPrng.init(0xa64_11f7);
    const rnd = prng.random();
    var i: u32 = 0;
    while (i < 200_000) : (i += 1) {
        var w: [4]u8 = undefined;
        std.mem.writeInt(u32, &w, rnd.int(u32), .little);
        try space.writeBytes(0x100, &w);
        var b = Block.init(testing.allocator);
        defer b.deinit();
        const mode: u64 = rnd.int(u2) & 1 | (if (rnd.boolean()) MODE_FP else 0);
        try translate(&space, layout, .{}, 0x100, mode, 1, &b);
        try b.verify();
    }
}
