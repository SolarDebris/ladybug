//! Lifting T32 (Thumb and Thumb-2) to the IR, shared by the ARM profiles.
//!
//! Profile-neutral: the CPU state layout comes in as a `Layout` (the offsets
//! of r0-r15 and the flags in the profile's state struct) and everything
//! system-level goes through a `HelperId` call the profile implements. The
//! decoder is gated by the profile (`decode.Profile`).
//!
//! One translation block is a run of instructions from `start` until a
//! branch, a write to PC, an instruction that must end the block (MSR, CPS,
//! SVC, WFI, ISB), or `max_insns`. Each instruction begins with
//! `insn_start pc, itstate`, so a stop inside the block can put both back.
//!
//! The rules every instruction here follows (PLAN.md, "IR rules"):
//!
//! - Compute into temps; write registers only after the last guest access
//!   that can fault. A faulting `POP {r4, pc}` leaves SP and r4 alone.
//! - If the instruction changes ITSTATE, the new value is written right after
//!   its `insn_start`, so every exit and every retire hook sees the state
//!   *after* the instruction, and the `insn_start` extra word has the state
//!   *before* it for a restart.
//! - A condition from an IT block skips the body with a forward branch that
//!   never crosses an `insn_start`.

const std = @import("std");
const ir = @import("../../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const LabelRef = ir.LabelRef;
const Opcode = ir.Opcode;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;

const decode = @import("decode.zig");
const Insn = decode.Insn;
const Cond = decode.Cond;
const Shift = decode.Shift;
const ShiftType = decode.ShiftType;

/// Where the lifter finds the architectural registers in the profile's CPU
/// state: byte offsets of 32-bit fields. r0-r15 are consecutive and fixed --
/// an A-profile core swaps banked registers in and out on a mode change, as
/// QEMU does, so lifted code never indexes by mode.
///
/// This is the single description of the register state the T32 lifter and
/// its helpers work on. Fields a profile does not have are null.
pub const Layout = struct {
    r: u32,
    nf: u32,
    zf: u32,
    cf: u32,
    vf: u32,
    itstate: u32,
    /// The sticky saturation flag, and APSR.GE[3:0] (DSP).
    qf: ?u32 = null,
    ge: ?u32 = null,
    /// The FP register file: 32-bit words, S<n> at fp + 4n, D<n> the two
    /// words at fp + 8n (low first).
    fp: ?u32 = null,
    fpscr: ?u32 = null,
    /// ARMv8-M: the stack limit that applies right now (MSPLIM or PSPLIM of
    /// the current Security state, for whichever stack r13 is). Lifted code
    /// checks every limit-checked SP write against it and calls
    /// `stack_limit` below it. Null: no stack limits.
    splim: ?u32 = null,
};

/// The ARMv8-M Security Extension, as the lifter sees it: where an
/// instruction fetch may happen. The block key's `MODE_NS` bit is the
/// current Security state.
pub const Security = struct {
    ctx: *anyopaque,
    /// The security attribution of the instruction at `addr`.
    attr: *const fn (ctx: *anyopaque, addr: u32) Attr,

    pub const Attr = enum {
        secure,
        /// Secure and Non-secure callable: a Non-secure caller may enter
        /// only at an SG.
        nsc,
        non_secure,
        /// Exempt from attribution (the system space): runs in either state.
        exempt,
    };
};

/// What `translate` needs from the profile.
pub const Target = struct {
    profile: decode.Profile,
    layout: Layout,
    /// The floating-point unit, or null for none.
    fpu: ?decode.vfp.Features = null,
    /// The Security Extension, or null for none.
    security: ?Security = null,
};

/// Set in the block key's mode word when the core is in Non-secure state.
pub const MODE_NS: u64 = 1 << 9;

/// Bits of the block key's mode word the lifter reads. Bits 7:0 are
/// ITSTATE.
pub const MODE_FP_READY: u64 = 1 << 8;
/// Set when an FP instruction needs no check first: the FPU is enabled for
/// the current privilege, CONTROL.FPCA is set and no lazy state preservation
/// is pending. Otherwise each FP instruction calls `fp_check`.
/// The helpers lifted T32 code calls, by index. Every ARM profile's CPU
/// supplies a table in this order; what each does (an SVC, an MSR, an
/// exception return) is that profile's business, which is what keeps this
/// lifter profile-neutral.
pub const HelperId = enum(u32) {
    /// (target, pc): an interworking branch -- BX, BLX, POP/LDR into PC. Takes
    /// the exception-return path for EXC_RETURN values in handler mode.
    bx_write_pc,
    /// (pc, encoding): stop on an instruction ladybug cannot run.
    undefined_insn,
    /// (pc): SVC. The lifter has already pointed PC at the next instruction.
    svc,
    /// (pc): WFI. Likewise.
    wfi,
    /// (pc): a branch to itself -- the idle loop at the end of so much
    /// firmware. Treated as a WFI that halts if nothing can ever interrupt.
    idle,
    /// (pc, imm): BKPT, and semihosting through BKPT 0xAB.
    bkpt,
    /// (sysm) -> value: MRS.
    mrs,
    /// (sysm, mask, value): MSR.
    msr,
    /// (bits, disable): CPSIE/CPSID.
    cps,
    /// (x) -> reversed bits.
    rbit,
    /// (value, bits) -> saturated, signed; sets Q.
    ssat,
    /// (value, bits) -> saturated, unsigned; sets Q.
    usat,
    /// (addr, size): arm the local exclusive monitor for a LDREX.
    excl_set,
    /// (addr, size) -> 1 if a STREX to this address is allowed, else 0;
    /// clears the monitor either way.
    excl_check,
    /// (): CLREX clears the monitor.
    clrex,
    /// (pc): a divide by zero; UsageFault if CCR.DIV_0_TRP, else nothing.
    div0,
    /// (op, rn, rm, c) -> result: a DSP-extension instruction; see
    /// `dsp.compute` (which the profile calls with its GE and Q flags). `c`
    /// is Ra, the shift/rotation/width, or RdHi:RdLo as one 64-bit value, and
    /// a long form's result is the new RdHi:RdLo.
    dsp,
    /// (pc): before a floating-point instruction when the block was not
    /// translated FP-ready: the enable check (a NOCP fault), lazy state
    /// preservation, and the FP context becoming active.
    fp_check,
    /// (encoding): a VFP data-processing instruction, on the FP registers.
    vfp,
    /// (reg) -> value: VMRS.
    vmrs,
    /// (reg, value): VMSR.
    vmsr,
    /// (addr, op) -> response: TT, TTT, TTA, TTAT (`op` bit 0 T, bit 1 A).
    tt,
    /// (pc): SG entered from Non-secure state at a Non-secure-callable
    /// address: the switch to Secure state. The lifter has pointed PC at
    /// the next instruction.
    sg,
    /// (target, pc): BXNS.
    bxns,
    /// (target, pc, next): BLXNS.
    blxns,
    /// (pc): an SP write below the stack limit (ARMv8-M STKOF).
    stack_limit,
    /// (pc): an instruction fetch the current Security state may not make
    /// (Non-secure code in Secure memory, or the reverse).
    sec_fetch,
    /// (rn, load, pc): VLSTM (load 0) / VLLDM (load 1).
    vlsm,
};

const G = struct {
    r: [16]TempRef,
    nf: TempRef,
    zf: TempRef,
    cf: TempRef,
    vf: TempRef,
    itstate: TempRef,
};

const reg_names = [16][]const u8{ "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc" };

fn globals(b: *Block, l: Layout) !G {
    var g: G = undefined;
    for (0..16) |i| {
        g.r[i] = try b.addGlobal(reg_names[i], .i32, l.r + @as(u32, @intCast(i)) * 4);
    }
    g.nf = try b.addGlobal("NF", .i32, l.nf);
    g.zf = try b.addGlobal("ZF", .i32, l.zf);
    g.cf = try b.addGlobal("CF", .i32, l.cf);
    g.vf = try b.addGlobal("VF", .i32, l.vf);
    g.itstate = try b.addGlobal("itstate", .i32, l.itstate);
    return g;
}

fn fetch16(space: *AddressSpace, addr: u32) ?u16 {
    const v = space.fetch(addr, 2, .little) catch return null;
    return @truncate(v);
}

/// ITSTATE after one instruction of the block has executed.
pub fn advanceIt(it: u8) u8 {
    if (it & 0x7 == 0) return 0;
    return (it & 0xe0) | ((it << 1) & 0x1f);
}

/// Lift a block starting at `start`, with ITSTATE `it0`.
pub fn translate(space: *AddressSpace, target: Target, start: u32, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    const profile = target.profile;
    const fp_ready = mode & MODE_FP_READY != 0;
    const ns = target.security != null and mode & MODE_NS != 0;
    const g = try globals(b, target.layout);
    var pc = start;
    var it: u8 = @truncate(mode & 0xff);
    var n: u32 = 0;

    while (n < max_insns) {
        // The Security Extension: code runs only from memory of its own
        // Security state. A block stops before an address that changes the
        // attribution; one that starts at one is the fault, except that
        // Non-secure code may enter Non-secure-callable memory at an SG.
        var sg_gate = false;
        if (target.security) |sec| {
            const a = sec.attr(sec.ctx, pc);
            const ok = switch (a) {
                .exempt => true,
                .non_secure => ns,
                .secure, .nsc => !ns,
            };
            if (!ok) {
                if (n > 0) break;
                if (ns and a == .nsc) {
                    sg_gate = true;
                } else return secFetchBlock(b, target.layout, pc, @truncate(mode & 0xff));
            }
        }
        const hw1 = fetch16(space, pc) orelse {
            if (n == 0) return TranslateError.FetchFault;
            break;
        };
        var hw2: u16 = 0;
        var len: u32 = 2;
        if (decode.is32(hw1)) {
            hw2 = fetch16(space, pc + 2) orelse {
                if (n == 0) return TranslateError.FetchFault;
                break;
            };
            len = 4;
        }
        const in_it = it & 0xf != 0;
        const insn = decode.decodeWith(profile, target.fpu, hw1, hw2, in_it);
        if (sg_gate and insn.op != .sg) return secFetchBlock(b, target.layout, pc, @truncate(mode & 0xff));
        const next = pc +% len;
        const it_next: u8 = if (insn.op == .it and !in_it) @truncate((insn.imm << 4) | insn.imm2) else advanceIt(it);

        try b.insnStart(pc, it);
        if (it_next != it) try b.movi(.i32, g.itstate, it_next);
        n += 1;

        var l = L{ .b = b, .g = &g, .pc = pc, .next = next, .i = insn, .in_it = in_it, .layout = &target.layout, .fp_ready = fp_ready, .sec_ext = target.security != null, .ns = ns, .sg_gate = sg_gate };

        // An IT block's condition wraps the whole body. (A base condition of
        // `al` is legal and means "always"; `nv` is decoded as undefined.)
        const cond: Cond = if (in_it) @enumFromInt(it >> 4) else .al;
        var skip: ?LabelRef = null;
        if (cond != .al) {
            skip = try b.newLabel();
            const t = try l.condTemp(cond);
            try b.brcond(.i32, .eq, t, try l.c(0), skip.?);
        }

        const flow = try l.liftOne();

        if (skip) |lbl| {
            try b.setLabel(lbl);
            if (flow != .next) {
                // Either path ends the block: the body jumped, or must end
                // it anyway; the skipped path goes on to the next insn.
                try b.movi(.i32, g.r[15], next);
                try b.exitTb(0);
                b.pc_end = next;
                return;
            }
        } else switch (flow) {
            .next => {},
            .jumped => {
                b.pc_end = next;
                return;
            },
            .end => {
                try b.movi(.i32, g.r[15], next);
                try b.exitTb(0);
                b.pc_end = next;
                return;
            },
        }

        pc = next;
        it = it_next;
    }
    try b.movi(.i32, g.r[15], pc);
    try b.exitTb(0);
    b.pc_end = pc;
}

/// A block that is only the Security Extension's fetch fault at `pc`.
fn secFetchBlock(b: *Block, layout: Layout, pc: u32, it: u8) TranslateError!void {
    _ = layout;
    try b.insnStart(pc, it);
    try b.callHelper(@intFromEnum(HelperId.sec_fetch), .i32, null, &.{try b.constant(.i32, pc)}, .{});
    try b.exitTb(0);
    b.pc_end = pc +% 2;
}

const Flow = enum {
    /// Carry on with the next instruction in the block.
    next,
    /// The body wrote PC and exited; the block is over.
    jumped,
    /// The block must end after this instruction (it changed something the
    /// engine has to see between blocks), with PC at the next instruction.
    end,
};

const Operand = struct { v: TempRef, c: ?TempRef = null };

const L = struct {
    b: *Block,
    g: *const G,
    pc: u32,
    next: u32,
    i: Insn,
    in_it: bool,
    layout: *const Layout,
    fp_ready: bool,
    /// The Security Extension is implemented; the core is in Non-secure
    /// state; and this instruction is at a Non-secure-callable entry.
    sec_ext: bool = false,
    ns: bool = false,
    sg_gate: bool = false,

    fn c(self: *L, v: u32) !TempRef {
        return self.b.constant(.i32, v);
    }

    fn c64(self: *L, v: u64) !TempRef {
        return self.b.constant(.i64, v);
    }

    fn tmp(self: *L) !TempRef {
        return self.b.newTemp(.i32);
    }

    /// A temporary that survives a branch or label within the instruction.
    fn local(self: *L) !TempRef {
        return self.b.newLocal(.i32);
    }

    fn tmp64(self: *L) !TempRef {
        return self.b.newTemp(.i64);
    }

    /// Read a register. PC reads as the instruction's address plus 4.
    fn reg(self: *L, r: u4) !TempRef {
        if (r == 15) return self.c(self.pc +% 4);
        return self.g.r[r];
    }

    fn bin(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.binop(o, .i32, d, a, x);
        return d;
    }

    fn un(self: *L, o: Opcode, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(o, .i32, d, a);
        return d;
    }

    fn bin64(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp64();
        try self.b.binop(o, .i64, d, a, x);
        return d;
    }

    fn widen(self: *L, a: TempRef, signed: bool) !TempRef {
        const d = try self.tmp64();
        try self.b.unop(if (signed) .ext_i32_i64 else .extu_i32_i64, .i64, d, a);
        return d;
    }

    fn low(self: *L, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(.extrl_i64_i32, .i32, d, a);
        return d;
    }

    fn high(self: *L, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(.extrh_i64_i32, .i32, d, a);
        return d;
    }

    fn bit(self: *L, a: TempRef, pos: u8) !TempRef {
        const d = try self.tmp();
        try self.b.extract(.i32, d, a, pos, 1, false);
        return d;
    }

    fn setcondT(self: *L, cond: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.setcond(.i32, cond, d, a, x);
        return d;
    }

    fn movcondT(self: *L, cond: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.movcond(.i32, cond, d, a, x, yes, no);
        return d;
    }

    fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef, flags: ir.op.CallFlags) !void {
        try self.b.callHelper(@intFromEnum(id), .i32, dst, args, flags);
    }

    fn exitTo(self: *L, target: u32) !Flow {
        try self.b.movi(.i32, self.g.r[15], target);
        try self.b.exitTb(0);
        return .jumped;
    }

    /// BranchWritePC: a computed branch that does not interwork.
    fn branchTo(self: *L, v: TempRef) !Flow {
        const aligned = try self.bin(.bit_and, v, try self.c(0xffff_fffe));
        try self.setReg(15, aligned);
        try self.b.exitTb(0);
        return .jumped;
    }

    /// BXWritePC / LoadWritePC: interworking, and exception return.
    fn bxTo(self: *L, v: TempRef) !Flow {
        try self.call(.bx_write_pc, null, &.{ v, try self.c(self.pc) }, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    fn writeReg(self: *L, r: u4, v: TempRef) !Flow {
        if (r == 15) return self.branchTo(v);
        try self.setReg(r, v);
        return .next;
    }

    /// The one place a register global is written (other than PC's branch
    /// paths). SP[1:0] are RES0 in the M profile: any write to r13 -- an
    /// explicit `mov sp`, `ldr sp`, or a base-register writeback such as
    /// `ldr r0, [sp], #1` -- forces the low two bits to zero, as the ARM
    /// pseudocode's SP write does. Without it a firmware whose _estack is
    /// not word-aligned (P2IM CNC's 0x2001ffff) takes an unaligned fault on
    /// its first PUSH.
    fn setReg(self: *L, r: u4, v: TempRef) !void {
        if (r == 13) {
            const aligned = try self.bin(.bit_and, v, try self.c(~@as(u32, 3)));
            return self.b.mov(.i32, self.g.r[13], aligned);
        }
        try self.b.mov(.i32, self.g.r[r], v);
    }

    /// ARMv8-M stack limit check: `v` is about to become SP (or is the lowest
    /// address a stack access with SP writeback touches). Below the current
    /// limit, `stack_limit` takes the fault and nothing of the instruction
    /// happens. Returns `v` as a local, since the check branches.
    fn spLimit(self: *L, v: TempRef) !TempRef {
        const off = self.layout.splim orelse return v;
        const keep = try self.local();
        try self.b.mov(.i32, keep, v);
        const lim = try self.tmp();
        try self.b.loadState(.i32, lim, off, .{ .size = .l });
        const ok = try self.b.newLabel();
        try self.b.brcond(.i32, .geu, keep, lim, ok);
        try self.call(.stack_limit, null, &.{try self.c(self.pc)}, .{});
        try self.b.setLabel(ok);
        return keep;
    }

    /// Does SP writeback on this instruction need a limit check?
    fn checksSp(self: *L, rn: u4, wback: bool) bool {
        return self.layout.splim != null and rn == 13 and wback;
    }

    // -- floating point ------------------------------------------------------

    /// Before any FP instruction, unless the block was translated FP-ready.
    fn fpCheck(self: *L) !void {
        if (!self.fp_ready) try self.call(.fp_check, null, &.{try self.c(self.pc)}, .{});
    }

    /// The state offset of FP register word `w`.
    fn fpWord(self: *L, w: u32) u32 {
        return self.layout.fp.? + 4 * w;
    }

    fn fpDataProcessing(self: *L) !Flow {
        try self.fpCheck();
        try self.call(.vfp, null, &.{try self.c(self.i.raw)}, .{});
        return .next;
    }

    fn fpLoadStore(self: *L) !Flow {
        const l = self.i.fp.ls;
        try self.fpCheck();
        const per: u32 = if (l.dp) 2 else 1;
        const first_word: u32 = @as(u32, l.first) * per;
        const words: u32 = @as(u32, l.count) * per;
        if (!l.single and self.checksSp(l.rn, l.wback)) {
            _ = try self.spLimit(if (l.increment) self.g.r[13] else try self.bin(.sub, self.g.r[13], try self.c(4 * words)));
        }
        // PC as a base (VLDR literal) is Align(PC, 4).
        const base = if (l.rn == 15) try self.c((self.pc +% 4) & ~@as(u32, 3)) else try self.reg(l.rn);
        const start = if (l.single)
            try self.bin(.add, base, try self.c(@bitCast(l.offset)))
        else if (l.increment) base else try self.bin(.sub, base, try self.c(4 * words));
        const mo = ir.MemOp{ .size = .l, .align_required = true };
        if (l.load) {
            // Every load first; only then the registers.
            var vals: [64]TempRef = undefined;
            for (0..words) |k| {
                const addr = if (k == 0) start else try self.bin(.add, start, try self.c(@intCast(4 * k)));
                vals[k] = try self.tmp();
                try self.b.guestLoad(.i32, vals[k], addr, mo);
            }
            for (0..words) |k| try self.b.storeState(.i32, vals[k], self.fpWord(first_word + @as(u32, @intCast(k))), .{ .size = .l });
        } else {
            for (0..words) |k| {
                const addr = if (k == 0) start else try self.bin(.add, start, try self.c(@intCast(4 * k)));
                const v = try self.tmp();
                try self.b.loadState(.i32, v, self.fpWord(first_word + @as(u32, @intCast(k))), .{ .size = .l });
                try self.b.guestStore(.i32, addr, v, mo);
            }
        }
        if (l.wback) {
            const nb = if (l.increment) try self.bin(.add, base, try self.c(4 * words)) else start;
            try self.setReg(l.rn, nb);
        }
        return .next;
    }

    fn fpTransfer(self: *L) !Flow {
        try self.fpCheck();
        switch (self.i.fp.xfer) {
            .core_single => |x| return self.fpMove(x.to_core, x.rt, x.s),
            .core_scalar => |x| return self.fpMove(x.to_core, x.rt, @as(u32, x.d) * 2 + x.index),
            .core_pair => |x| {
                const w0: u32 = if (x.dp) @as(u32, x.m) * 2 else x.m;
                if (x.to_core) {
                    const a = try self.tmp();
                    const b2 = try self.tmp();
                    try self.b.loadState(.i32, a, self.fpWord(w0), .{ .size = .l });
                    try self.b.loadState(.i32, b2, self.fpWord(w0 + 1), .{ .size = .l });
                    try self.setReg(x.rt, a);
                    try self.setReg(x.rt2, b2);
                } else {
                    try self.b.storeState(.i32, try self.reg(x.rt), self.fpWord(w0), .{ .size = .l });
                    try self.b.storeState(.i32, try self.reg(x.rt2), self.fpWord(w0 + 1), .{ .size = .l });
                }
                return .next;
            },
            .vmrs => |x| {
                const v = try self.tmp();
                try self.call(.vmrs, v, &.{try self.c(x.reg)}, .{});
                if (x.rt != 15) return self.writeReg(x.rt, v);
                // VMRS APSR_nzcv, FPSCR: the FP flags into the core's.
                const g = self.g;
                const one = try self.c(1);
                try self.b.binop(.bit_and, .i32, g.nf, try self.bin(.shr, v, try self.c(31)), one);
                try self.b.binop(.bit_and, .i32, g.zf, try self.bin(.shr, v, try self.c(30)), one);
                try self.b.binop(.bit_and, .i32, g.cf, try self.bin(.shr, v, try self.c(29)), one);
                try self.b.binop(.bit_and, .i32, g.vf, try self.bin(.shr, v, try self.c(28)), one);
                return .next;
            },
            .vmsr => |x| {
                try self.call(.vmsr, null, &.{ try self.c(x.reg), try self.reg(x.rt) }, .{});
                return .next;
            },
        }
    }

    /// Rt <-> FP register word `w`.
    fn fpMove(self: *L, to_core: bool, rt: u4, w: u32) !Flow {
        if (to_core) {
            const v = try self.tmp();
            try self.b.loadState(.i32, v, self.fpWord(w), .{ .size = .l });
            return self.writeReg(rt, v);
        }
        try self.b.storeState(.i32, try self.reg(rt), self.fpWord(w), .{ .size = .l });
        return .next;
    }

    fn dspInsn(self: *L) !Flow {
        const i = self.i;
        const op = try self.c(@intFromEnum(i.dsp));
        const form = i.dsp.form();
        const rn = if (form == .ext) try self.c(0) else try self.reg(i.rn);
        const rm = if (form == .sat16) try self.c(0) else try self.reg(i.rm);
        switch (form) {
            .long => {
                // RdHi:RdLo in, RdHi:RdLo out, through one 64-bit value.
                const lo = try self.tmp64();
                const hi = try self.tmp64();
                try self.b.unop(.extu_i32_i64, .i64, lo, try self.reg(i.rd));
                try self.b.unop(.extu_i32_i64, .i64, hi, try self.reg(i.ra));
                const acc = try self.bin64(.bit_or, lo, try self.bin64(.shl, hi, try self.b.constant(.i64, 32)));
                const r = try self.tmp64();
                try self.b.callHelper(@intFromEnum(HelperId.dsp), .i64, r, &.{ op, rn, rm, acc }, .{});
                const rlo = try self.tmp();
                const rhi = try self.tmp();
                try self.b.unop(.extrl_i64_i32, .i32, rlo, r);
                try self.b.unop(.extrh_i64_i32, .i32, rhi, r);
                // RdLo is `rd`, RdHi is `ra`.
                _ = try self.writeReg(i.rd, rlo);
                return self.writeReg(i.ra, rhi);
            },
            else => {
                const c_arg = switch (form) {
                    .acc => try self.reg(i.ra),
                    .pkh, .ext, .ext_add, .sat16 => try self.c(i.imm),
                    else => try self.c(0),
                };
                const r = try self.tmp();
                try self.call(.dsp, r, &.{ op, rn, rm, c_arg }, .{});
                return self.writeReg(i.rd, r);
            },
        }
    }

    fn undefined_(self: *L) !Flow {
        try self.call(.undefined_insn, null, &.{ try self.c(self.pc), try self.c(self.i.raw) }, .{});
        return self.exitTo(self.next);
    }

    // -- conditions and flags ----------------------------------------------

    /// 1 if `cond` holds on the current flags, else 0.
    fn condTemp(self: *L, cond: Cond) !TempRef {
        const g = self.g;
        const one = try self.c(1);
        return switch (cond) {
            .eq => g.zf,
            .ne => self.bin(.bit_xor, g.zf, one),
            .cs => g.cf,
            .cc => self.bin(.bit_xor, g.cf, one),
            .mi => g.nf,
            .pl => self.bin(.bit_xor, g.nf, one),
            .vs => g.vf,
            .vc => self.bin(.bit_xor, g.vf, one),
            .hi => self.bin(.bit_andc, g.cf, g.zf),
            .ls => self.bin(.bit_xor, try self.bin(.bit_andc, g.cf, g.zf), one),
            .ge => self.setcondT(.eq, g.nf, g.vf),
            .lt => self.setcondT(.ne, g.nf, g.vf),
            .gt => self.bin(.bit_andc, try self.setcondT(.eq, g.nf, g.vf), g.zf),
            .le => self.bin(.bit_xor, try self.bin(.bit_andc, try self.setcondT(.eq, g.nf, g.vf), g.zf), one),
            .al, .nv => one,
        };
    }

    fn setNZ(self: *L, res: TempRef) !void {
        try self.b.binop(.shr, .i32, self.g.nf, res, try self.c(31));
        try self.b.setcond(.i32, .eq, self.g.zf, res, try self.c(0));
    }

    /// AddWithCarry(a, x, cin), setting NZCV if `s`.
    fn addc(self: *L, a: TempRef, x: TempRef, cin: TempRef, s: bool) !TempRef {
        if (!s) {
            const sum = try self.bin(.add, a, x);
            return self.bin(.add, sum, cin);
        }
        const wide = try self.bin64(.add, try self.bin64(.add, try self.widen(a, false), try self.widen(x, false)), try self.widen(cin, false));
        const res = try self.low(wide);
        const carry = try self.high(wide);
        const ov = try self.bin(.shr, try self.bin(.bit_and, try self.bin(.bit_xor, a, res), try self.bin(.bit_xor, x, res)), try self.c(31));
        // All inputs are consumed; now commit the flags.
        try self.b.mov(.i32, self.g.cf, carry);
        try self.b.mov(.i32, self.g.vf, ov);
        try self.setNZ(res);
        return res;
    }

    // -- the shifter -------------------------------------------------------

    fn shiftImm(self: *L, rm: TempRef, sh: Shift, want_carry: bool) !Operand {
        const n = sh.n;
        switch (sh.t) {
            .lsl => {
                if (n == 0) return .{ .v = rm };
                return .{ .v = try self.bin(.shl, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(32 - @as(u16, n))) else null };
            },
            .lsr => {
                if (n == 32) return .{ .v = try self.c(0), .c = if (want_carry) try self.bit(rm, 31) else null };
                return .{ .v = try self.bin(.shr, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(n - 1)) else null };
            },
            .asr => {
                if (n == 32) return .{ .v = try self.bin(.sar, rm, try self.c(31)), .c = if (want_carry) try self.bit(rm, 31) else null };
                return .{ .v = try self.bin(.sar, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(n - 1)) else null };
            },
            .ror => {
                const v = try self.bin(.rotr, rm, try self.c(n));
                return .{ .v = v, .c = if (want_carry) try self.bit(v, 31) else null };
            },
            .rrx => {
                const shifted = try self.bin(.shr, rm, try self.c(1));
                const v = try self.tmp();
                try self.b.deposit(.i32, v, shifted, self.g.cf, 31, 1);
                return .{ .v = v, .c = if (want_carry) try self.bit(rm, 0) else null };
            },
        }
    }

    /// A shift by the bottom byte of a register: counts of 32 and more are
    /// meaningful here (unlike the IR's shifts, which wrap), so work in 64
    /// bits with the count clamped.
    fn shiftReg(self: *L, rm: TempRef, rs: TempRef, st: ShiftType, want_carry: bool) !Operand {
        const amt = try self.bin(.bit_and, rs, try self.c(0xff));
        const zero = try self.c(0);
        var v: TempRef = undefined;
        var cy: ?TempRef = null;
        switch (st) {
            .lsl, .lsr => {
                const capped = try self.movcondT(.gtu, amt, try self.c(33), try self.c(33), amt);
                const cap64 = try self.widen(capped, false);
                const r64 = try self.widen(rm, false);
                if (st == .lsl) {
                    const s = try self.bin64(.shl, r64, cap64);
                    v = try self.low(s);
                    if (want_carry) cy = try self.bin(.bit_and, try self.high(s), try self.c(1));
                } else {
                    v = try self.low(try self.bin64(.shr, r64, cap64));
                    if (want_carry) {
                        const s = try self.bin64(.shr, try self.bin64(.shl, r64, try self.c64(1)), cap64);
                        cy = try self.bin(.bit_and, try self.low(s), try self.c(1));
                    }
                }
            },
            .asr => {
                const capped = try self.movcondT(.gtu, amt, try self.c(32), try self.c(32), amt);
                const cap64 = try self.widen(capped, false);
                const s64 = try self.widen(rm, true);
                v = try self.low(try self.bin64(.sar, s64, cap64));
                if (want_carry) {
                    const s = try self.bin64(.sar, try self.bin64(.shl, s64, try self.c64(1)), cap64);
                    cy = try self.bin(.bit_and, try self.low(s), try self.c(1));
                }
            },
            .ror, .rrx => {
                v = try self.bin(.rotr, rm, try self.bin(.bit_and, amt, try self.c(31)));
                if (want_carry) cy = try self.bit(v, 31);
            },
        }
        // A shift by zero leaves the carry alone.
        if (cy) |x| cy = try self.movcondT(.eq, amt, zero, self.g.cf, x);
        return .{ .v = v, .c = cy };
    }

    fn operand2(self: *L, want_carry: bool) !Operand {
        return switch (self.i.op2) {
            .none => .{ .v = try self.c(0) },
            .imm => |im| .{ .v = try self.c(im.value), .c = if (want_carry and im.carry != null) try self.c(im.carry.?) else null },
            .reg => |r| self.shiftImm(try self.reg(r.rm), r.shift, want_carry),
            .reg_shift => |r| self.shiftReg(try self.reg(r.rm), try self.reg(r.rs), r.t, want_carry),
        };
    }

    // -- instruction classes -----------------------------------------------

    fn liftOne(self: *L) !Flow {
        const i = self.i;
        return switch (i.op) {
            .@"and", .eor, .orr, .orn, .bic, .mov, .mvn, .lsl, .lsr, .asr, .ror, .rrx, .tst, .teq => self.logical(),
            .add, .adc, .sub, .sbc, .rsb, .cmp, .cmn => self.arith(),
            .mul, .mla, .mls, .umull, .smull, .umlal, .smlal, .udiv, .sdiv => self.multiply(),
            .clz, .rbit, .rev, .rev16, .revsh, .sxtb, .sxth, .uxtb, .uxth, .sxtab, .sxtah, .uxtab, .uxtah => self.bitops(),
            .bfi, .bfc, .ubfx, .sbfx, .ssat, .usat, .movw, .movt, .adr => self.fields(),
            .ldr, .ldrb, .ldrh, .ldrsb, .ldrsh => self.load(),
            .ldrex, .ldrexb, .ldrexh, .ldaex, .ldaexb, .ldaexh => self.loadExclusive(),
            .str, .strb, .strh => self.store(),
            .strex, .strexb, .strexh, .stlex, .stlexb, .stlexh => self.storeExclusive(),
            .lda, .ldab, .ldah, .stl, .stlb, .stlh => self.acquireRelease(),
            .tt => self.testTarget(),
            .sg => blk: {
                // Only an SG entered from Non-secure state at a Non-secure-
                // callable address does anything; anywhere else it is a NOP.
                if (!self.sg_gate) break :blk .next;
                try self.call(.sg, null, &.{try self.c(self.pc)}, .{});
                break :blk .end;
            },
            .bxns, .blxns => self.branchNs(),
            .csel => self.condSelect(),
            .dls => self.writeReg(14, try self.reg(i.rn)),
            .wls => blk: {
                // Rn == 0 skips the loop; otherwise LR = Rn and fall in.
                const skip = try self.b.newLabel();
                try self.b.brcond(.i32, .eq, try self.reg(i.rn), try self.c(0), skip);
                try self.setReg(14, try self.reg(i.rn));
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.b.exitTb(0);
                try self.b.setLabel(skip);
                break :blk self.exitTo(self.pc +% 4 +% i.imm);
            },
            .le => blk: {
                // LE: while LR > 1, decrement it and branch back (QEMU's
                // choice of never caching the loop). LE without LR (the
                // loop-forever form) always branches.
                const target = self.pc +% 4 -% i.imm;
                if (i.imm2 == 1) break :blk self.exitTo(target);
                const done = try self.b.newLabel();
                try self.b.brcond(.i32, .leu, self.g.r[14], try self.c(1), done);
                try self.setReg(14, try self.bin(.sub, self.g.r[14], try self.c(1)));
                try self.b.movi(.i32, self.g.r[15], target);
                try self.b.exitTb(0);
                try self.b.setLabel(done);
                break :blk self.exitTo(self.next);
            },
            .bf => .next,
            .clrm => blk: {
                if (!self.sec_ext) break :blk self.undefined_();
                const zero = try self.c(0);
                for (0..15) |r| {
                    if (i.list & (@as(u16, 1) << @intCast(r)) != 0) try self.setReg(@intCast(r), zero);
                }
                if (i.list & 0x8000 != 0) {
                    // APSR: NZCVQ and GE.
                    for ([_]TempRef{ self.g.nf, self.g.zf, self.g.cf, self.g.vf }) |f| try self.b.mov(.i32, f, zero);
                    if (self.layout.qf) |o| try self.b.storeState(.i32, zero, o, .{ .size = .l });
                    if (self.layout.ge) |o| try self.b.storeState(.i32, zero, o, .{ .size = .l });
                }
                break :blk .next;
            },
            .vscclrm => blk: {
                if (!self.sec_ext or self.ns or self.layout.fp == null) break :blk self.undefined_();
                try self.fpCheck();
                const zero = try self.c(0);
                var k: u32 = 0;
                while (k < i.imm2) : (k += 1) {
                    if (i.imm + k < 32) try self.b.storeState(.i32, zero, self.fpWord(i.imm + k), .{ .size = .l });
                }
                break :blk .next;
            },
            .vlstm, .vlldm => blk: {
                // Secure state only; it changes FPCA, so the block ends.
                if (!self.sec_ext or self.ns) break :blk self.undefined_();
                try self.call(.vlsm, null, &.{ try self.reg(i.rn), try self.c(@intFromBool(i.op == .vlldm)), try self.c(self.pc) }, .{});
                break :blk .end;
            },
            .ldrd, .strd => self.dual(),
            .ldm, .ldmdb, .pop => self.loadMultiple(),
            .stm, .stmdb, .push => self.storeMultiple(),
            .b, .bl, .bx, .blx, .cbz, .cbnz, .tbb, .tbh => self.branch(),
            .clrex => blk: {
                try self.call(.clrex, null, &.{}, .{});
                break :blk .next;
            },
            .it, .nop, .yield, .sev, .wfe, .pld, .dmb, .dsb => .next,
            // ISB: whatever came before must be visible to the next fetch,
            // so end the block.
            .isb => .end,
            .wfi => blk: {
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.wfi, null, &.{try self.c(self.pc)}, .{});
                try self.b.exitTb(0);
                break :blk .jumped;
            },
            .svc => blk: {
                // The exception returns to the next instruction.
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.svc, null, &.{try self.c(self.pc)}, .{});
                try self.b.exitTb(0);
                break :blk .jumped;
            },
            .bkpt => blk: {
                try self.call(.bkpt, null, &.{ try self.c(self.pc), try self.c(i.imm) }, .{});
                break :blk .next;
            },
            .mrs => blk: {
                const v = try self.tmp();
                try self.call(.mrs, v, &.{try self.c(i.imm)}, .{ .writes_globals = false });
                break :blk self.writeReg(i.rd, v);
            },
            .msr => blk: {
                // May unmask an interrupt; the engine has to look.
                try self.call(.msr, null, &.{ try self.c(i.imm), try self.c(i.imm2), try self.reg(i.rn) }, .{});
                break :blk .end;
            },
            .cpsie, .cpsid => blk: {
                try self.call(.cps, null, &.{ try self.c(i.imm), try self.c(@intFromBool(i.op == .cpsid)) }, .{});
                break :blk .end;
            },
            .dsp => self.dspInsn(),
            .vfp => self.fpDataProcessing(),
            .vldst => self.fpLoadStore(),
            .vxfer => self.fpTransfer(),
            .udf, .undefined => self.undefined_(),
        };
    }

    fn logical(self: *L) !Flow {
        const i = self.i;
        if (i.rd == 13 and self.layout.splim != null and i.op != .tst and i.op != .teq) {
            // Check the new SP before anything (flags included) changes.
            const o0 = try self.operand2(false);
            _ = try self.spLimit(try self.logicalResult(o0.v));
        }
        const o = try self.operand2(i.s);
        const res = try self.logicalResult(o.v);
        if (i.s) {
            try self.setNZ(res);
            if (o.c) |cy| try self.b.mov(.i32, self.g.cf, cy);
        }
        if (i.op == .tst or i.op == .teq) return .next;
        return self.writeReg(i.rd, res);
    }

    fn logicalResult(self: *L, v: TempRef) !TempRef {
        const i = self.i;
        return switch (i.op) {
            .mov, .lsl, .lsr, .asr, .ror, .rrx => v,
            .mvn => try self.un(.bit_not, v),
            .@"and", .tst => try self.bin(.bit_and, try self.reg(i.rn), v),
            .eor, .teq => try self.bin(.bit_xor, try self.reg(i.rn), v),
            .orr => try self.bin(.bit_or, try self.reg(i.rn), v),
            .orn => try self.bin(.bit_orc, try self.reg(i.rn), v),
            .bic => try self.bin(.bit_andc, try self.reg(i.rn), v),
            else => unreachable,
        };
    }

    fn arith(self: *L) !Flow {
        const i = self.i;
        if (i.rd == 13 and self.layout.splim != null and i.op != .cmp and i.op != .cmn) {
            // Check the new SP before anything (flags included) changes.
            const o0 = try self.operand2(false);
            _ = try self.spLimit(try self.arithResult(try self.reg(i.rn), o0.v, false));
        }
        const o = try self.operand2(false);
        const rn = try self.reg(i.rn);
        // CMP and CMN always set flags; their 32-bit encodings are the
        // flag-setting forms with Rd == PC, so Rd is no guide for them. For
        // the rest, Rd == PC with S is UNPREDICTABLE and treated as a branch
        // that leaves the flags alone.
        const s = i.s and (i.rd != 15 or i.op == .cmp or i.op == .cmn);
        const res = try self.arithResult(rn, o.v, s);
        if (i.op == .cmp or i.op == .cmn) return .next;
        return self.writeReg(i.rd, res);
    }

    fn arithResult(self: *L, rn: TempRef, v: TempRef, s: bool) !TempRef {
        return switch (self.i.op) {
            .add, .cmn => try self.addc(rn, v, try self.c(0), s),
            .adc => try self.addc(rn, v, self.g.cf, s),
            .sub, .cmp => try self.addc(rn, try self.un(.bit_not, v), try self.c(1), s),
            .sbc => try self.addc(rn, try self.un(.bit_not, v), self.g.cf, s),
            .rsb => try self.addc(try self.un(.bit_not, rn), v, try self.c(1), s),
            else => unreachable,
        };
    }

    fn multiply(self: *L) !Flow {
        const i = self.i;
        const rn = try self.reg(i.rn);
        const rm = try self.reg(i.rm);
        switch (i.op) {
            .mul, .mla, .mls => {
                const p = try self.bin(.mul, rn, rm);
                const res = switch (i.op) {
                    .mul => p,
                    .mla => try self.bin(.add, p, try self.reg(i.ra)),
                    .mls => try self.bin(.sub, try self.reg(i.ra), p),
                    else => unreachable,
                };
                if (i.s) try self.setNZ(res);
                return self.writeReg(i.rd, res);
            },
            .udiv, .sdiv => {
                // Division by zero gives zero, unless CCR.DIV_0_TRP is set, in
                // which case it is a UsageFault. Check the divisor first.
                const nonzero = try self.b.newLabel();
                try self.b.brcond(.i32, .ne, rm, try self.c(0), nonzero);
                try self.call(.div0, null, &.{try self.c(self.pc)}, .{});
                try self.setReg(i.rd, try self.c(0));
                const done = try self.b.newLabel();
                try self.b.br(done);
                try self.b.setLabel(nonzero);
                try self.setReg(i.rd, try self.bin(if (i.op == .udiv) .divu else .divs, rn, rm));
                try self.b.setLabel(done);
                return .next;
            },
            .umull, .smull, .umlal, .smlal => {
                const lo = try self.tmp();
                const hi = try self.tmp();
                const signed = i.op == .smull or i.op == .smlal;
                try self.b.op2(if (signed) .muls2 else .mulu2, .i32, lo, hi, &.{ rn, rm });
                var rlo = lo;
                var rhi = hi;
                if (i.op == .umlal or i.op == .smlal) {
                    rlo = try self.tmp();
                    rhi = try self.tmp();
                    try self.b.op2(.add2, .i32, rlo, rhi, &.{ lo, hi, try self.reg(i.rd), try self.reg(i.ra) });
                }
                // RdLo is `rd`, RdHi is `ra`.
                _ = try self.writeReg(i.rd, rlo);
                return self.writeReg(i.ra, rhi);
            },
            else => unreachable,
        }
    }

    fn bitops(self: *L) !Flow {
        const i = self.i;
        const rm = try self.reg(i.rm);
        const res: TempRef = switch (i.op) {
            .clz => try self.un(.clz, rm),
            .rbit => blk: {
                const d = try self.tmp();
                try self.call(.rbit, d, &.{rm}, .{ .pure = true, .reads_globals = false, .writes_globals = false });
                break :blk d;
            },
            .rev => try self.un(.bswap32, rm),
            .rev16 => try self.bin(
                .bit_or,
                try self.bin(.bit_and, try self.bin(.shr, rm, try self.c(8)), try self.c(0x00ff_00ff)),
                try self.bin(.bit_and, try self.bin(.shl, rm, try self.c(8)), try self.c(0xff00_ff00)),
            ),
            .revsh => try self.un(.ext16s, try self.un(.bswap16, rm)),
            else => blk: {
                const rotated = if (i.imm != 0) try self.bin(.rotr, rm, try self.c(i.imm)) else rm;
                const ext: Opcode = switch (i.op) {
                    .sxtb, .sxtab => .ext8s,
                    .sxth, .sxtah => .ext16s,
                    .uxtb, .uxtab => .ext8u,
                    else => .ext16u,
                };
                const e = try self.un(ext, rotated);
                break :blk switch (i.op) {
                    .sxtab, .sxtah, .uxtab, .uxtah => try self.bin(.add, try self.reg(i.rn), e),
                    else => e,
                };
            },
        };
        return self.writeReg(i.rd, res);
    }

    fn fields(self: *L) !Flow {
        const i = self.i;
        switch (i.op) {
            .bfi, .bfc => {
                const src = if (i.op == .bfi) try self.reg(i.rn) else try self.c(0);
                const d = try self.tmp();
                try self.b.deposit(.i32, d, try self.reg(i.rd), src, @intCast(i.imm), @intCast(i.imm2));
                return self.writeReg(i.rd, d);
            },
            .ubfx, .sbfx => {
                if (i.imm + i.imm2 > 32) return self.undefined_();
                const d = try self.tmp();
                try self.b.extract(.i32, d, try self.reg(i.rn), @intCast(i.imm), @intCast(i.imm2), i.op == .sbfx);
                return self.writeReg(i.rd, d);
            },
            .ssat, .usat => {
                const o = try self.operand2(false);
                const d = try self.tmp();
                try self.call(if (i.op == .ssat) .ssat else .usat, d, &.{ o.v, try self.c(i.imm2) }, .{ .reads_globals = false });
                return self.writeReg(i.rd, d);
            },
            .movw => return self.writeReg(i.rd, try self.c(i.imm)),
            .movt => {
                const d = try self.tmp();
                try self.b.deposit(.i32, d, try self.reg(i.rd), try self.c(i.imm), 16, 16);
                return self.writeReg(i.rd, d);
            },
            .adr => return self.writeReg(i.rd, try self.c(((self.pc +% 4) & ~@as(u32, 3)) +% i.imm)),
            else => unreachable,
        }
    }

    // -- memory ------------------------------------------------------------

    const Addr = struct { addr: TempRef, wb: ?TempRef };

    fn address(self: *L) !Addr {
        const m = self.i.mem;
        if (m.literal) {
            const base = (self.pc +% 4) & ~@as(u32, 3);
            const off: u32 = @bitCast(m.offset.imm);
            return .{ .addr = try self.c(base +% off), .wb = null };
        }
        const base = try self.reg(m.rn);
        const offaddr = switch (m.offset) {
            .imm => |off| if (off == 0) base else try self.bin(.add, base, try self.c(@bitCast(off))),
            .reg => |r| try self.bin(.add, base, if (r.lsl == 0) try self.reg(r.rm) else try self.bin(.shl, try self.reg(r.rm), try self.c(r.lsl))),
        };
        return .{ .addr = if (m.index) offaddr else base, .wb = if (m.wback) offaddr else null };
    }

    fn memop(size: u8, signed: bool) ir.MemOp {
        return .{
            .size = switch (size) {
                1 => .b,
                2 => .w,
                else => .l,
            },
            .signed = signed,
        };
    }

    /// The limit check for a single load/store with SP writeback: the lower
    /// of the old and the new SP (QEMU checks the same).
    fn singleSpCheck(self: *L) !void {
        const m = self.i.mem;
        if (!self.checksSp(m.rn, m.wback)) return;
        const off: i32 = switch (m.offset) {
            .imm => |o| o,
            .reg => 0,
        };
        const lowest = if (off < 0) try self.bin(.add, self.g.r[13], try self.c(@bitCast(off))) else self.g.r[13];
        _ = try self.spLimit(lowest);
    }

    fn load(self: *L) !Flow {
        const i = self.i;
        try self.singleSpCheck();
        const a = try self.address();
        const v = try self.tmp();
        var mo = memop(i.mem.size, i.mem.signed);
        // A single word/halfword access faults on misalignment only if
        // CCR.UNALIGN_TRP is set, checked at run time.
        mo.unaligned_traps = i.mem.size != 1;
        mo.unpriv = i.mem.unpriv;
        try self.b.guestLoad(.i32, v, a.addr, mo);
        // The access is done; now commit.
        if (a.wb) |wb| try self.setReg(i.mem.rn, wb);
        if (i.ra == 15) return self.bxTo(v);
        return self.writeReg(i.ra, v);
    }

    fn store(self: *L) !Flow {
        const i = self.i;
        try self.singleSpCheck();
        const a = try self.address();
        const v = try self.reg(i.ra);
        var mo = memop(i.mem.size, false);
        mo.unaligned_traps = i.mem.size != 1;
        mo.unpriv = i.mem.unpriv;
        try self.b.guestStore(.i32, a.addr, v, mo);
        if (a.wb) |wb| try self.setReg(i.mem.rn, wb);
        return .next;
    }

    /// LDREX{,B,H}: an aligned load that arms the local exclusive monitor.
    fn loadExclusive(self: *L) !Flow {
        const i = self.i;
        const addr = (try self.address()).addr;
        const v = try self.tmp();
        var mo = memop(i.mem.size, false);
        mo.align_required = i.mem.size != 1;
        try self.b.guestLoad(.i32, v, addr, mo);
        try self.call(.excl_set, null, &.{ addr, try self.c(i.mem.size) }, .{});
        return self.writeReg(i.ra, v);
    }

    /// STREX{,B,H}: store only if the monitor still holds this address, and
    /// set Rd to 0 on success or 1 on failure.
    fn storeExclusive(self: *L) !Flow {
        const i = self.i;
        const addr = try self.local();
        try self.b.mov(.i32, addr, (try self.address()).addr);
        const status = try self.local();
        try self.call(.excl_check, status, &.{ addr, try self.c(i.mem.size) }, .{});
        const skip = try self.b.newLabel();
        // status 0 means the reservation was lost: skip the store.
        try self.b.brcond(.i32, .eq, status, try self.c(0), skip);
        var mo = memop(i.mem.size, false);
        mo.align_required = i.mem.size != 1;
        try self.b.guestStore(.i32, addr, try self.reg(i.ra), mo);
        try self.b.setLabel(skip);
        // Rd = 1 - status: 0 on success, 1 on failure.
        return self.writeReg(i.rd, try self.bin(.bit_xor, status, try self.c(1)));
    }

    /// LDA/STL{B,H}: an ordinary access that must be aligned. (ladybug
    /// runs one core in order, so acquire/release adds nothing more.)
    fn acquireRelease(self: *L) !Flow {
        const i = self.i;
        const addr = try self.reg(i.mem.rn);
        var mo = memop(i.mem.size, false);
        mo.align_required = i.mem.size != 1;
        switch (i.op) {
            .lda, .ldab, .ldah => {
                const v = try self.tmp();
                try self.b.guestLoad(.i32, v, addr, mo);
                return self.writeReg(i.ra, v);
            },
            else => {
                try self.b.guestStore(.i32, addr, try self.reg(i.ra), mo);
                return .next;
            },
        }
    }

    /// TT, TTT, TTA, TTAT. The A forms exist only in Secure state.
    fn testTarget(self: *L) !Flow {
        const i = self.i;
        if (i.imm & 2 != 0 and (!self.sec_ext or self.ns)) return self.undefined_();
        const v = try self.tmp();
        try self.call(.tt, v, &.{ try self.reg(i.rn), try self.c(i.imm) }, .{ .writes_globals = false });
        return self.writeReg(i.rd, v);
    }

    /// CSEL, CSINC, CSINV, CSNEG: Rd = cond ? Rn : op(Rm); a register
    /// field of 15 reads as zero.
    fn condSelect(self: *L) !Flow {
        const i = self.i;
        const rn = if (i.rn == 15) try self.c(0) else try self.reg(i.rn);
        const rm0 = if (i.rm == 15) try self.c(0) else try self.reg(i.rm);
        const rm = switch (i.imm & 3) {
            0 => rm0,
            1 => try self.bin(.add, rm0, try self.c(1)),
            2 => try self.un(.bit_not, rm0),
            else => try self.bin(.sub, try self.c(0), rm0),
        };
        const cond = try self.condTemp(@enumFromInt(i.imm2));
        return self.writeReg(i.rd, try self.movcondT(.ne, cond, try self.c(0), rn, rm));
    }

    /// BXNS / BLXNS: Secure state only.
    fn branchNs(self: *L) !Flow {
        const i = self.i;
        if (!self.sec_ext or self.ns) return self.undefined_();
        const dest = try self.tmp();
        try self.b.mov(.i32, dest, try self.reg(i.rm));
        if (i.op == .bxns) {
            try self.call(.bxns, null, &.{ dest, try self.c(self.pc) }, .{});
        } else {
            try self.call(.blxns, null, &.{ dest, try self.c(self.pc), try self.c(self.next) }, .{});
        }
        try self.b.exitTb(0);
        return .jumped;
    }

    fn dual(self: *L) !Flow {
        const i = self.i;
        try self.singleSpCheck();
        const a = try self.address();
        const a2 = try self.bin(.add, a.addr, try self.c(4));
        if (i.op == .ldrd) {
            const v1 = try self.tmp();
            const v2 = try self.tmp();
            try self.b.guestLoad(.i32, v1, a.addr, .{ .size = .l, .align_required = true });
            try self.b.guestLoad(.i32, v2, a2, .{ .size = .l, .align_required = true });
            if (a.wb) |wb| try self.setReg(i.mem.rn, wb);
            _ = try self.writeReg(i.ra, v1);
            return self.writeReg(i.rm, v2);
        }
        try self.b.guestStore(.i32, a.addr, try self.reg(i.ra), .{ .size = .l, .align_required = true });
        try self.b.guestStore(.i32, a2, try self.reg(i.rm), .{ .size = .l, .align_required = true });
        if (a.wb) |wb| try self.setReg(i.mem.rn, wb);
        return .next;
    }

    fn loadMultiple(self: *L) !Flow {
        const i = self.i;
        const rn: u4 = if (i.op == .pop) 13 else i.rn;
        const wback = i.op == .pop or i.wback;
        const count: u32 = @popCount(i.list);
        if (self.checksSp(rn, wback)) {
            // The lowest address the access touches (QEMU checks the same).
            _ = try self.spLimit(if (i.op == .ldmdb) try self.bin(.sub, self.g.r[13], try self.c(count * 4)) else self.g.r[13]);
        }
        const base = try self.reg(rn);
        const start = if (i.op == .ldmdb) try self.bin(.sub, base, try self.c(count * 4)) else base;

        // Every load first, into temps; only then touch registers.
        var vals: [16]TempRef = undefined;
        var k: u32 = 0;
        for (0..16) |r| {
            if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
            const addr = if (k == 0) start else try self.bin(.add, start, try self.c(k * 4));
            vals[r] = try self.tmp();
            try self.b.guestLoad(.i32, vals[r], addr, .{ .size = .l, .align_required = true });
            k += 1;
        }
        if (wback) {
            const nb = if (i.op == .ldmdb) start else try self.bin(.add, base, try self.c(count * 4));
            try self.setReg(rn, nb);
        }
        for (0..15) |r| {
            if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
            try self.setReg(@intCast(r), vals[r]);
        }
        if (i.list & 0x8000 != 0) return self.bxTo(vals[15]);
        return .next;
    }

    fn storeMultiple(self: *L) !Flow {
        const i = self.i;
        const rn: u4 = if (i.op == .push) 13 else i.rn;
        const wback = i.op == .push or i.wback;
        const count: u32 = @popCount(i.list);
        if (self.checksSp(rn, wback)) {
            _ = try self.spLimit(if (i.op == .stm) self.g.r[13] else try self.bin(.sub, self.g.r[13], try self.c(count * 4)));
        }
        const base = try self.reg(rn);
        const start = if (i.op == .stm) base else try self.bin(.sub, base, try self.c(count * 4));
        var k: u32 = 0;
        for (0..16) |r| {
            if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
            const addr = if (k == 0) start else try self.bin(.add, start, try self.c(k * 4));
            try self.b.guestStore(.i32, addr, try self.reg(@intCast(r)), .{ .size = .l, .align_required = true });
            k += 1;
        }
        if (wback) {
            const nb = if (i.op == .stm) try self.bin(.add, base, try self.c(count * 4)) else start;
            try self.setReg(rn, nb);
        }
        return .next;
    }

    // -- branches ----------------------------------------------------------

    /// Branch to `target` if `t` is nonzero, else fall through to the next
    /// instruction. Both paths leave the block.
    fn condBranch(self: *L, flag: TempRef, target: u32) !Flow {
        const taken = try self.b.newLabel();
        try self.b.brcond(.i32, .ne, flag, try self.c(0), taken);
        try self.b.movi(.i32, self.g.r[15], self.next);
        try self.b.exitTb(0);
        try self.b.setLabel(taken);
        return self.exitTo(target);
    }

    fn branch(self: *L) !Flow {
        const i = self.i;
        const target = self.pc +% 4 +% i.imm;
        switch (i.op) {
            .b => {
                if (i.cond != .al) return self.condBranch(try self.condTemp(i.cond), target);
                // `b .` with nothing else in the block is the idle loop at the
                // end of firmware: sleep until an interrupt, or halt if none
                // can ever come.
                if (target == self.pc and !self.in_it) {
                    try self.call(.idle, null, &.{try self.c(self.pc)}, .{});
                }
                return self.exitTo(target);
            },
            .bl => {
                try self.b.movi(.i32, self.g.r[14], self.next | 1);
                return self.exitTo(target);
            },
            .bx => return self.bxTo(try self.reg(i.rm)),
            .blx => {
                // Read the target before LR changes: `blx lr` is legal.
                const dest = try self.tmp();
                try self.b.mov(.i32, dest, try self.reg(i.rm));
                try self.b.movi(.i32, self.g.r[14], self.next | 1);
                return self.bxTo(dest);
            },
            .cbz, .cbnz => {
                const flag = try self.setcondT(if (i.op == .cbz) .eq else .ne, try self.reg(i.rn), try self.c(0));
                return self.condBranch(flag, target);
            },
            .tbb, .tbh => {
                const base = try self.reg(i.rn);
                const idx = try self.reg(i.rm);
                const addr = if (i.op == .tbb) try self.bin(.add, base, idx) else try self.bin(.add, base, try self.bin(.shl, idx, try self.c(1)));
                const v = try self.tmp();
                try self.b.guestLoad(.i32, v, addr, .{ .size = if (i.op == .tbb) .b else .w });
                const dest = try self.bin(.add, try self.c(self.pc +% 4), try self.bin(.shl, v, try self.c(1)));
                try self.setReg(15, dest);
                try self.b.exitTb(0);
                return .jumped;
            },
            else => unreachable,
        }
    }
};

// ---------------------------------------------------------------------------

test "ITSTATE advances through a block and clears at its end" {
    // ITTE EQ encodes firstcond 0000, mask 0110: ITSTATE starts at 0x06 and
    // each instruction shifts the low five bits left. The condition for each
    // instruction is ITSTATE[7:4]: eq, eq, then ne for the else.
    var it: u8 = 0x06;
    it = advanceIt(it);
    try std.testing.expectEqual(0x0c, it);
    it = advanceIt(it);
    try std.testing.expectEqual(0x18, it);
    it = advanceIt(it);
    try std.testing.expectEqual(0, it);
}
