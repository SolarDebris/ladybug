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
const decode_a32 = @import("decode_a32.zig");
const neon = @import("neon.zig");
const crypto = @import("../a64/crypto.zig");
const interp = ir.interp;
const dsp_lift = @import("dsp_lift.zig");
const vfp_lift = @import("vfp_lift.zig");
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
    /// Bytes from one of r0-r14 to the next: 4, or 8 where they are the
    /// low words of 64-bit registers (AArch32 at EL0 on an AArch64 core,
    /// r0-r14 over x0-x14: PLAN.md M25 EL-2).
    stride: u32 = 4,
    /// Where r15 lives, if not after r14 (the AArch64 core's PC).
    pc: ?u32 = null,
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
    /// The M profile's SP[1:0] are RES0: every write to r13 clears them.
    /// The A profile keeps what is written.
    sp_align: bool = true,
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
    /// The A profile: the ARM instruction set version. Null for the M
    /// profile. The block key's MODE_THUMB bit says which instruction set
    /// a block is in.
    a_arch: ?decode_a32.Arch = null,
    /// SDIV and UDIV exist (in both instruction sets on the A profile).
    /// Cortex-A9 has neither; Cortex-A15 (ARMv7VE) has both.
    idiv: bool = true,
    /// One of several cores (PLAN.md M25 MC-2): WFE and YIELD end its turn
    /// (`HelperId.yield`), as QEMU's EXCP_YIELD in a round-robin TB.
    smp: bool = false,
    /// The A profile with Hyp mode (the Cortex-R52, PLAN.md M33 FT-2
    /// stage 3): ERET, banked MRS/MSR and T32's HVC are its instructions.
    el2: bool = false,
};

/// A profile: set in the block key when the core is in Thumb state.
pub const MODE_THUMB: u64 = 1 << 10;

/// A-profile: the core is in User mode, so a fetch is unprivileged. Part
/// of the key because a block fetched from a privileged-only page must not
/// be reused in User mode, where the fetch has to abort.
pub const MODE_UNPRIV: u64 = 1 << 11;

/// Set in the block key's mode word when the core is in Non-secure state.
pub const MODE_NS: u64 = 1 << 9;

/// A profile: CPSR.E is set, so data accesses are big-endian (BE8: byte
/// order swapped per access; instruction fetches stay little-endian).
pub const MODE_BE: u64 = 1 << 12;

/// M profile: an MPU checks fetches (PLAN.md M33 FT-2), so a block lifted
/// under it was fetched with its permissions -- privileged, or with
/// `MODE_UNPRIV` not -- and is not one lifted without. Only the block key
/// reads it.
pub const MODE_MPU: u64 = 1 << 13;

/// A profile with Hyp mode (the Cortex-R52, PLAN.md M33 FT-2 stage 3): the
/// core is in Hyp mode, whose fetches EL2's MPU checks. Only the block key
/// reads it.
pub const MODE_HYP: u64 = 1 << 14;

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
    /// (pc, imm): SVC. The lifter has already pointed PC at the next
    /// instruction.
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
    /// (pc): a divide by zero; UsageFault if CCR.DIV_0_TRP, else nothing.
    div0,
    /// (pc): before a floating-point instruction when the block was not
    /// translated FP-ready: the enable check (a NOCP fault), lazy state
    /// preservation, and the FP context becoming active.
    fp_check,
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
    // -- the A profile --------------------------------------------------------
    /// (target, pc, alu): CPSR = SPSR, then branch to `target` in the
    /// restored instruction set -- an S-flagged data-processing write to
    /// PC (alu 1: UNDEFINED in User mode, as QEMU has it), or an LDM with
    /// PC and ^ (alu 0).
    exc_return,
    /// (r) -> value: user-mode r8-r14, for STM ^.
    user_get,
    /// (r, value): user-mode r8-r14, for LDM ^ without PC.
    user_set,
    /// (encoding, pc) -> value: MRC (the packed operand of `Insn.imm`).
    cp_read,
    /// (encoding, value, pc): MCR.
    cp_write,
    /// (encoding, pc) -> value: MRRC, the whole 64 bits (Rt is the low
    /// word, Rt2 the high one).
    cp_read64,
    /// (encoding, value, pc): MCRR, likewise.
    cp_write64,
    /// (): a block boundary a superblock trace swallowed -- the engine
    /// refreshes the machine clock, so a device read after it sees the
    /// time it would have seen had the blocks run separately. Touches no
    /// guest state.
    clock_sync,
    /// (spsr) -> value: MRS of CPSR (with the flags from the state) or SPSR.
    psr_read,
    /// (spsr, mask, value, pc): MSR.
    psr_write,
    /// (pc, imm): HVC. The lifter has pointed PC at the next instruction.
    hvc,
    /// (encoding, core) -> value: an Advanced SIMD data-processing
    /// instruction or transfer, in its A32 form; `core` is the register a
    /// transfer from the core reads, the result what one to it writes.
    neon,
    /// (e): SETEND, CPSR.E = e. The block ends after it (E is in the key).
    setend,
    /// (mode, pc, next) -> value: SRS's base, the SP of `mode`; UNDEFINED
    /// (at `pc`, returning to `next`) in User or System mode, or for a
    /// mode that does not exist.
    banked_sp,
    /// (mode, value): SRS's writeback to the SP of `mode`.
    banked_sp_set,
    /// (cpsr, target): RFE -- CPSR = `cpsr` (the instruction set too),
    /// then branch to `target`.
    rfe,
    /// (pc, hint): the A profile's hints -- YIELD (1) on one of several
    /// cores, its turn ends (`Target.smp`); WFE (2), SEV (4), SEVL (5) as
    /// QEMU 11's helpers have them (PLAN.md M30 EX-4).
    yield,
    /// (accumulator, data, bytes | castagnoli << 8) -> value: ARMv8-A's
    /// CRC32 and CRC32C (`crc32Helper`, the same for every core). Pure.
    crc32,
};

/// `HelperId.crc32`, which needs nothing of the core.
pub fn crc32Helper(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
    _ = ctx;
    return crypto.crc32(@truncate(args[0]), args[1], @truncate(args[2] & 0xf), args[2] >> 8 & 1 != 0);
}

const G = struct {
    r: [16]TempRef,
    nf: TempRef,
    zf: TempRef,
    cf: TempRef,
    vf: TempRef,
    itstate: TempRef,
    /// Q and GE[3:0], where the profile has them.
    qf: TempRef = .none,
    ge: TempRef = .none,
};

const reg_names = [16][]const u8{ "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc" };

fn globals(b: *Block, l: Layout) !G {
    var g: G = undefined;
    for (0..16) |i| {
        const at = if (i == 15 and l.pc != null) l.pc.? else l.r + @as(u32, @intCast(i)) * l.stride;
        g.r[i] = try b.addGlobal(reg_names[i], .i32, at);
    }
    g.nf = try b.addGlobal("NF", .i32, l.nf);
    g.zf = try b.addGlobal("ZF", .i32, l.zf);
    g.cf = try b.addGlobal("CF", .i32, l.cf);
    g.vf = try b.addGlobal("VF", .i32, l.vf);
    g.itstate = try b.addGlobal("itstate", .i32, l.itstate);
    g.qf = if (l.qf) |o| try b.addGlobal("Q", .i32, o) else .none;
    g.ge = if (l.ge) |o| try b.addGlobal("GE", .i32, o) else .none;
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
    if (target.a_arch) |arch| if (mode & MODE_THUMB == 0) {
        try translateA32(space, target, arch, start, mode, max_insns, b);
    } else {
        try translateT32(space, target, start, mode, max_insns, b);
    } else try translateT32(space, target, start, mode, max_insns, b);
    // BE8: every data access the block makes is big-endian, element by
    // element. What a multi-word access has to do on top of that (the
    // word order of a doubleword) the lifter did itself.
    if (mode & MODE_BE != 0) for (b.insts.items) |*inst| switch (inst.op) {
        .guest_ld, .guest_st, .guest_ld_excl, .guest_st_cond => inst.mem.endian = .big,
        else => {},
    };
}

fn translateT32(space: *AddressSpace, target: Target, start: u32, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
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

        var l = L{ .a_arch = target.a_arch, .idiv = target.idiv, .smp = target.smp, .el2 = target.el2, .e = .{ .b = b, .f = .{ .nf = g.nf, .zf = g.zf, .cf = g.cf, .vf = g.vf } }, .b = b, .g = &g, .pc = pc, .next = next, .i = insn, .in_it = in_it, .layout = &target.layout, .fp_ready = fp_ready, .sec_ext = target.security != null, .ns = ns, .sg_gate = sg_gate, .be = mode & MODE_BE != 0 };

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
                try gotoTb(b);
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
    try gotoTb(b);
    b.pc_end = pc;
}

/// Lift a block of A32 instructions. Each instruction's condition skips its
/// body with a forward branch (there is no IT state; the extra word is 0).
fn translateA32(space: *AddressSpace, target: Target, arch: decode_a32.Arch, start: u32, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    const g = try globals(b, target.layout);
    var pc = start;
    var n: u32 = 0;
    while (n < max_insns) {
        const raw = space.fetch(pc, 4, .little) catch {
            if (n == 0) return TranslateError.FetchFault;
            break;
        };
        var insn = decode_a32.decodeA32With(arch, target.fpu, @truncate(raw));
        const next = pc +% 4;
        try b.insnStart(pc, 0);
        n += 1;
        const cond = insn.cond;
        insn.cond = .al;
        var l = L{
            .e = .{ .b = b, .f = .{ .nf = g.nf, .zf = g.zf, .cf = g.cf, .vf = g.vf } },
            .b = b,
            .g = &g,
            .pc = pc,
            .next = next,
            .i = insn,
            .in_it = false,
            .layout = &target.layout,
            .fp_ready = mode & MODE_FP_READY != 0,
            .arm = true,
            .be = mode & MODE_BE != 0,
            .a_arch = arch,
            .idiv = target.idiv,
            .smp = target.smp,
            .el2 = target.el2,
        };
        var skip: ?LabelRef = null;
        if (cond != .al and insn.op != .undefined) {
            skip = try b.newLabel();
            const t = try l.condTemp(cond);
            try b.brcond(.i32, .eq, t, try l.c(0), skip.?);
        }
        const flow = try l.liftOne();
        if (skip) |lbl| {
            try b.setLabel(lbl);
            if (flow != .next) {
                try b.movi(.i32, g.r[15], next);
                try gotoTb(b);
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
    }
    try b.movi(.i32, g.r[15], pc);
    try gotoTb(b);
    b.pc_end = pc;
}

/// A direct exit: PC already holds a constant. The first two in a block
/// are its linkable exits 0 and 1 (`goto_tb`); any further one leaves
/// through `lookup_and_goto_ptr`, which finds the same block by PC.
fn gotoTb(b: *Block) !void {
    var n: u64 = 0;
    for (b.insts.items) |inst| {
        if (inst.op == .goto_tb) n += 1;
    }
    if (n < 2) return b.emit(.{ .op = .goto_tb, .imm = n });
    try b.emit(.{ .op = .lookup_and_goto_ptr });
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

const emit = @import("emit.zig");
const Emit = emit.Emit;
const Operand = emit.Operand;

const L = struct {
    /// The emitters shared with the A32 lifter, over this block and flags.
    e: Emit,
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
    idiv: bool = true,
    smp: bool = false,
    el2: bool = false,
    /// The A profile: the ARM version, and whether this instruction is A32
    /// (PC reads 8 ahead, and no Thumb bit in link values).
    a_arch: ?decode_a32.Arch = null,
    arm: bool = false,
    /// CPSR.E (MODE_BE): data is big-endian.
    be: bool = false,

    /// What PC reads as: the instruction's address plus 8 (A32) or 4.
    fn pcRead(self: *L) u32 {
        return self.pc +% (if (self.arm) @as(u32, 8) else 4);
    }

    /// The link value for a call: the next instruction, with the Thumb bit
    /// in Thumb state.
    fn link(self: *L) u32 {
        return if (self.arm) self.next else self.next | 1;
    }

    /// Does a load to PC interwork (LoadWritePC)? From ARMv5T on, and
    /// always on the M profile.
    fn loadInterworks(self: *L) bool {
        const a = self.a_arch orelse return true;
        return a != .v4t;
    }

    /// Read a register. PC reads as the instruction's address plus 4.
    fn reg(self: *L, r: u4) !TempRef {
        if (r == 15) return self.c(self.pcRead());
        return self.g.r[r];
    }

    fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef, flags: ir.op.CallFlags) !void {
        try self.b.callHelper(@intFromEnum(id), .i32, dst, args, flags);
    }

    /// Leave the block for the fixed address `target`: a direct exit.
    fn exitTo(self: *L, target: u32) !Flow {
        try self.b.movi(.i32, self.g.r[15], target);
        try gotoTb(self.b);
        return .jumped;
    }

    /// BranchWritePC: a computed branch that does not interwork.
    fn branchTo(self: *L, v: TempRef) !Flow {
        // ARM state: bits 1:0 clear; Thumb: bit 0.
        const aligned = try self.bin(.bit_and, v, try self.c(if (self.arm) 0xffff_fffc else 0xffff_fffe));
        try self.setReg(15, aligned);
        try self.b.emit(.{ .op = .lookup_and_goto_ptr });
        return .jumped;
    }

    /// BXWritePC / LoadWritePC: interworking, and exception return.
    fn bxTo(self: *L, v: TempRef) !Flow {
        try self.call(.bx_write_pc, null, &.{ v, try self.c(self.pc) }, .{});
        // On an A-profile core the helper only writes PC and the T bit: the
        // next block is found by PC (and mode), as QEMU's gen_bx does
        // (DISAS_JUMP), so a return or an interworking call chains through
        // the jump cache (PLAN.md M30 SP-4). M-profile's may return from an
        // exception.
        if (self.a_arch != null) {
            try self.b.emit(.{ .op = .lookup_and_goto_ptr });
        } else try self.b.exitTb(0);
        return .jumped;
    }

    fn writeReg(self: *L, r: u4, v: TempRef) !Flow {
        if (r == 15) {
            // ARMv7 A32 data processing interworks (ALUWritePC).
            if (self.arm and self.a_arch != null and self.a_arch.?.atLeast(.v7a)) return self.bxTo(v);
            return self.branchTo(v);
        }
        try self.setReg(r, v);
        return .next;
    }

    /// A value loaded into PC: LoadWritePC.
    fn loadPc(self: *L, v: TempRef) !Flow {
        if (self.loadInterworks()) return self.bxTo(v);
        return self.branchTo(v);
    }

    /// SRS: LR and SPSR to the stack of mode `imm`, two words from the
    /// address P and U pick as LDM's would (DDI 0406C B9.3.16).
    fn srs(self: *L) !Flow {
        const i = self.i;
        const mode = try self.c(i.imm);
        const base = try self.tmp();
        try self.call(.banked_sp, base, &.{ mode, try self.c(self.pc), try self.c(self.next) }, .{ .writes_globals = false });
        const inc = i.imm2 & 2 != 0;
        const higher = (i.imm2 >> 2) & 1 == (i.imm2 >> 1) & 1;
        var off: u32 = if (inc) 0 else @bitCast(@as(i32, -8));
        if (higher) off +%= 4;
        const addr = try self.bin(.add, base, try self.c(off));
        const mo = ir.MemOp{ .size = .l, .align_required = true };
        try self.b.guestStore(.i32, addr, try self.reg(14), mo);
        const spsr = try self.tmp();
        try self.call(.psr_read, spsr, &.{try self.c(1)}, .{ .writes_globals = false });
        try self.b.guestStore(.i32, try self.bin(.add, addr, try self.c(4)), spsr, mo);
        if (i.imm2 & 1 != 0) {
            const nb = try self.bin(.add, base, try self.c(if (inc) 8 else @as(u32, @bitCast(@as(i32, -8)))));
            try self.call(.banked_sp_set, null, &.{ mode, nb }, .{});
        }
        return .next;
    }

    /// RFE: PC and CPSR from [Rn], two words addressed as SRS's are; both
    /// loads before anything is written, so an abort changes nothing.
    fn rfe(self: *L) !Flow {
        const i = self.i;
        const base = try self.reg(i.rn);
        const inc = i.imm2 & 2 != 0;
        const higher = (i.imm2 >> 2) & 1 == (i.imm2 >> 1) & 1;
        var off: u32 = if (inc) 0 else @bitCast(@as(i32, -8));
        if (higher) off +%= 4;
        const addr = try self.bin(.add, base, try self.c(off));
        const mo = ir.MemOp{ .size = .l, .align_required = true };
        const target = try self.tmp();
        try self.b.guestLoad(.i32, target, addr, mo);
        const psr = try self.tmp();
        try self.b.guestLoad(.i32, psr, try self.bin(.add, addr, try self.c(4)), mo);
        if (i.imm2 & 1 != 0) try self.setReg(i.rn, try self.bin(.add, base, try self.c(if (inc) 8 else @as(u32, @bitCast(@as(i32, -8))))));
        try self.call(.rfe, null, &.{ psr, target }, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    /// An S-flagged write to PC: the exception return. `alu`: a
    /// data-processing form (SUBS PC, LR and friends), not LDM ^.
    fn excReturn(self: *L, v: TempRef, alu: bool) !Flow {
        return self.excReturnKind(v, @intFromBool(alu));
    }

    /// ...with `kind` 0 LDM ^, 1 a data-processing form, 2 ERET.
    fn excReturnKind(self: *L, v: TempRef, kind: u32) !Flow {
        try self.call(.exc_return, null, &.{ v, try self.c(self.pc), try self.c(kind) }, .{});
        try self.b.exitTb(0);
        return .jumped;
    }

    /// The one place a register global is written (other than PC's branch
    /// paths). SP[1:0] are RES0 in the M profile: any write to r13 -- an
    /// explicit `mov sp`, `ldr sp`, or a base-register writeback such as
    /// `ldr r0, [sp], #1` -- forces the low two bits to zero, as the ARM
    /// pseudocode's SP write does. Without it a firmware whose _estack is
    /// not word-aligned (P2IM CNC's 0x2001ffff) takes an unaligned fault on
    /// its first PUSH.
    fn setReg(self: *L, r: u4, v: TempRef) !void {
        if (r == 13 and self.layout.sp_align) {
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
        const fp = self.layout.fp orelse return self.undefined_();
        const fpscr = self.layout.fpscr orelse return self.undefined_();
        try vfp_lift.lower(&self.e, self.i.fp.dp, .{ .fp = fp, .fpscr = fpscr });
        return .next;
    }

    fn fpLoadStore(self: *L) !Flow {
        const l = self.i.fp.ls;
        try self.fpCheck();
        if (l.hp) {
            // VLDR/VSTR.16: one aligned halfword, zero-extended into Sd /
            // Sd's bottom half (QEMU's MO_UW | MO_ALIGN).
            const base = if (l.rn == 15) try self.c(self.pcRead() & ~@as(u32, 3)) else try self.reg(l.rn);
            const addr = try self.bin(.add, base, try self.c(@bitCast(l.offset)));
            const mo = ir.MemOp{ .size = .w, .align_required = true };
            const v = try self.tmp();
            if (l.load) {
                try self.b.guestLoad(.i32, v, addr, mo);
                try self.b.storeState(.i32, v, self.fpWord(l.first), .{ .size = .l });
            } else {
                try self.b.loadState(.i32, v, self.fpWord(l.first), .{ .size = .l });
                try self.b.guestStore(.i32, addr, v, mo);
            }
            return .next;
        }
        const per: u32 = if (l.dp) 2 else 1;
        const first_word: u32 = @as(u32, l.first) * per;
        const words: u32 = @as(u32, l.count) * per;
        if (!l.single and self.checksSp(l.rn, l.wback)) {
            _ = try self.spLimit(if (l.increment) self.g.r[13] else try self.bin(.sub, self.g.r[13], try self.c(4 * words)));
        }
        // PC as a base (VLDR literal) is Align(PC, 4): this instruction's
        // address plus 4 in T32, plus 8 in A32.
        const base = if (l.rn == 15) try self.c(self.pcRead() & ~@as(u32, 3)) else try self.reg(l.rn);
        const start = if (l.single)
            try self.bin(.add, base, try self.c(@bitCast(l.offset)))
        else if (l.increment) base else try self.bin(.sub, base, try self.c(4 * words));
        const mo = ir.MemOp{ .size = .l, .align_required = true };
        // A double is two word accesses; big-endian, the word at the lower
        // address is its high half.
        const swap: u32 = if (l.dp and self.be) 1 else 0;
        if (l.load) {
            // Every load first; only then the registers.
            var vals: [64]TempRef = undefined;
            for (0..words) |k| {
                const addr = if (k == 0) start else try self.bin(.add, start, try self.c(@intCast(4 * k)));
                vals[k] = try self.tmp();
                try self.b.guestLoad(.i32, vals[k], addr, mo);
            }
            for (0..words) |k| try self.b.storeState(.i32, vals[k], self.fpWord(first_word + (@as(u32, @intCast(k)) ^ swap)), .{ .size = .l });
        } else {
            for (0..words) |k| {
                const addr = if (k == 0) start else try self.bin(.add, start, try self.c(@intCast(4 * k)));
                const v = try self.tmp();
                try self.b.loadState(.i32, v, self.fpWord(first_word + (@as(u32, @intCast(k)) ^ swap)), .{ .size = .l });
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
        // On the A profile VMRS and VMSR check their own access: the ID
        // registers and FPEXC are reachable with the FPU disabled, which
        // is how a kernel finds and turns it on.
        const sys = self.a_arch != null and (self.i.fp.xfer == .vmrs or self.i.fp.xfer == .vmsr);
        if (!sys) try self.fpCheck();
        switch (self.i.fp.xfer) {
            .core_single => |x| return self.fpMove(x.to_core, x.rt, x.s),
            .core_half => |x| {
                const v = try self.tmp();
                if (x.to_core) {
                    try self.b.loadState(.i32, v, self.fpWord(x.s), .{ .size = .l });
                    return self.writeReg(x.rt, try self.bin(.bit_and, v, try self.c(0xffff)));
                }
                try self.b.storeState(.i32, try self.bin(.bit_and, try self.reg(x.rt), try self.c(0xffff)), self.fpWord(x.s), .{ .size = .l });
                return .next;
            },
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
                try self.call(.vmrs, v, &.{ try self.c(x.reg), try self.c(self.pc) }, .{});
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
                try self.call(.vmsr, null, &.{ try self.c(x.reg), try self.reg(x.rt), try self.c(self.pc) }, .{});
                // FPEXC decides whether blocks are FP-ready: re-key.
                return if (self.a_arch != null) .end else .next;
            },
        }
    }

    fn neonInsn(self: *L) !Flow {
        try self.fpCheck();
        const x = self.i.imm;
        if (neon.isTransfer(x)) {
            const rt: u4 = @truncate(x >> 12);
            if (x & (1 << 20) != 0) {
                // A scalar to the core.
                const v = try self.tmp();
                try self.call(.neon, v, &.{ try self.c(x), try self.c(0) }, .{});
                return self.writeReg(rt, v);
            }
            try self.call(.neon, null, &.{ try self.c(x), try self.reg(rt) }, .{});
            return .next;
        }
        try self.call(.neon, null, &.{ try self.c(x), try self.c(0) }, .{});
        return .next;
    }

    /// VLDn/VSTn: each element a guest access of its own size, to or from
    /// its place in the register file; every load before any register is
    /// written, so a fault leaves the registers as they were. The
    /// alignment an encoding asks for is checked on the access at the base
    /// address, whatever SCTLR.A says.
    fn neonLoadStore(self: *L) !Flow {
        try self.fpCheck();
        const ls = neon.decodeLoadStore(self.i.imm).?;
        const base = try self.reg(ls.rn);
        var vals: [32]TempRef = undefined;
        for (ls.accesses[0..ls.count], 0..) |acc, k| {
            const addr = if (acc.offset == 0) base else try self.bin(.add, base, try self.c(acc.offset));
            const mo = ir.MemOp{ .size = switch (acc.bytes) {
                1 => .b,
                2 => .w,
                4 => .l,
                else => .q,
            }, .align_to = if (acc.offset == 0) @intCast(ls.alignment) else 0 };
            const ty: ir.Type = if (acc.bytes == 8) .i64 else .i32;
            const at = self.fpWord(0) + acc.reg_byte;
            if (ls.load) {
                vals[k] = if (acc.bytes == 8) try self.tmp64() else try self.tmp();
                try self.b.guestLoad(ty, vals[k], addr, mo);
            } else {
                const v = if (acc.bytes == 8) try self.tmp64() else try self.tmp();
                try self.b.loadState(ty, v, at, mo);
                try self.b.guestStore(ty, addr, v, mo);
            }
        }
        if (ls.load) for (ls.accesses[0..ls.count], 0..) |acc, k| {
            const ty: ir.Type = if (acc.bytes == 8) .i64 else .i32;
            const mo = ir.MemOp{ .size = switch (acc.bytes) {
                1 => .b,
                2 => .w,
                4 => .l,
                else => .q,
            } };
            for (0..acc.copies) |cpy| {
                try self.b.storeState(ty, vals[k], self.fpWord(0) + acc.reg_byte + @as(u32, @intCast(cpy)) * acc.bytes, mo);
            }
        };
        switch (ls.rm) {
            15 => {},
            13 => try self.setReg(ls.rn, try self.bin(.add, base, try self.c(ls.total))),
            else => try self.setReg(ls.rn, try self.bin(.add, base, try self.reg(ls.rm))),
        }
        return .next;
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

    /// A DSP instruction, lowered to ordinary ops (`dsp_lift.zig`).
    fn dspInsn(self: *L) !Flow {
        const i = self.i;
        const form = i.dsp.form();
        const rn = if (form == .ext) try self.c(0) else try self.reg(i.rn);
        const rm = if (form == .sat16) try self.c(0) else try self.reg(i.rm);
        const f = dsp_lift.Flags{ .ge = self.g.ge, .q = self.g.qf };
        switch (form) {
            .long => {
                // RdHi:RdLo in, RdHi:RdLo out, through one 64-bit value.
                const lo = try self.tmp64();
                const hi = try self.tmp64();
                try self.b.unop(.extu_i32_i64, .i64, lo, try self.reg(i.rd));
                try self.b.unop(.extu_i32_i64, .i64, hi, try self.reg(i.ra));
                const acc = try self.bin64(.bit_or, lo, try self.bin64(.shl, hi, try self.b.constant(.i64, 32)));
                const r = try dsp_lift.lower(&self.e, i.dsp, rn, rm, acc, 0, f);
                const rlo = try self.tmp();
                const rhi = try self.tmp();
                try self.b.unop(.extrl_i64_i32, .i32, rlo, r);
                try self.b.unop(.extrh_i64_i32, .i32, rhi, r);
                // RdLo is `rd`, RdHi is `ra`.
                _ = try self.writeReg(i.rd, rlo);
                return self.writeReg(i.ra, rhi);
            },
            else => {
                const c_arg = if (form == .acc) try self.reg(i.ra) else try self.c(0);
                const r = try dsp_lift.lower(&self.e, i.dsp, rn, rm, c_arg, i.imm, f);
                return self.writeReg(i.rd, r);
            },
        }
    }

    /// A banked MRS/MSR's selector for `psr_read`/`psr_write` (the core's
    /// `bankedSel`).
    fn bankedSel(i: Insn) u32 {
        return 2 | (i.imm2 << 2) | (@as(u32, i.list) << 3);
    }

    fn undefined_(self: *L) !Flow {
        try self.call(.undefined_insn, null, &.{ try self.c(self.pc), try self.c(self.i.raw) }, .{});
        return self.exitTo(self.next);
    }

    // -- the shared emitters (emit.zig) ---------------------------------

    fn c(self: *L, v: u32) !TempRef {
        return self.e.c(v);
    }

    fn c64(self: *L, v: u64) !TempRef {
        return self.e.c64(v);
    }

    fn tmp(self: *L) !TempRef {
        return self.e.tmp();
    }

    fn local(self: *L) !TempRef {
        return self.e.local();
    }

    fn tmp64(self: *L) !TempRef {
        return self.e.tmp64();
    }

    fn bin(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        return self.e.bin(o, a, x);
    }

    fn un(self: *L, o: Opcode, a: TempRef) !TempRef {
        return self.e.un(o, a);
    }

    fn bin64(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        return self.e.bin64(o, a, x);
    }

    fn widen(self: *L, a: TempRef, signed: bool) !TempRef {
        return self.e.widen(a, signed);
    }

    fn low(self: *L, a: TempRef) !TempRef {
        return self.e.low(a);
    }

    fn high(self: *L, a: TempRef) !TempRef {
        return self.e.high(a);
    }

    fn bit(self: *L, a: TempRef, pos: u8) !TempRef {
        return self.e.bit(a, pos);
    }

    fn setcondT(self: *L, cond: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        return self.e.setcondT(cond, a, x);
    }

    fn movcondT(self: *L, cond: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        return self.e.movcondT(cond, a, x, yes, no);
    }

    fn condTemp(self: *L, cond: Cond) !TempRef {
        return self.e.condTemp(cond);
    }

    fn setNZ(self: *L, res: TempRef) !void {
        return self.e.setNZ(res);
    }

    fn addc(self: *L, a: TempRef, x: TempRef, cin: TempRef, s: bool) !TempRef {
        return self.e.addc(a, x, cin, s);
    }

    fn shiftImm(self: *L, rm: TempRef, sh: Shift, want_carry: bool) !Operand {
        return self.e.shiftImm(rm, sh, want_carry);
    }

    fn shiftReg(self: *L, rm: TempRef, rs: TempRef, st: ShiftType, want_carry: bool) !Operand {
        return self.e.shiftReg(rm, rs, st, want_carry);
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
            .add, .adc, .sub, .sbc, .rsb, .rsc, .cmp, .cmn => self.arith(),
            .mul, .mla, .mls, .umull, .smull, .umlal, .smlal => self.multiply(),
            .udiv, .sdiv => if (self.idiv) self.multiply() else self.undefined_(),
            .clz, .rbit, .rev, .rev16, .revsh, .sxtb, .sxth, .uxtb, .uxth, .sxtab, .sxtah, .uxtab, .uxtah => self.bitops(),
            .bfi, .bfc, .ubfx, .sbfx, .ssat, .usat, .movw, .movt, .adr => self.fields(),
            .ldr, .ldrb, .ldrh, .ldrsb, .ldrsh => self.load(),
            .ldrex, .ldrexb, .ldrexh, .ldrexd, .ldaex, .ldaexb, .ldaexh, .ldaexd => self.loadExclusive(),
            .str, .strb, .strh => self.store(),
            .strex, .strexb, .strexh, .strexd, .stlex, .stlexb, .stlexh, .stlexd => self.storeExclusive(),
            .crc32 => blk: {
                // Rd = CRC32(Rn, Rm's low 1, 2 or 4 bytes).
                const sz = i.imm & 3;
                const how = (@as(u32, 1) << @intCast(sz)) | ((i.imm >> 2) << 8);
                const data = try self.reg(i.rm);
                const r = try self.tmp();
                try self.call(.crc32, r, &.{ try self.reg(i.rn), data, try self.c(how) }, .{ .pure = true, .reads_globals = false, .writes_globals = false });
                break :blk self.writeReg(i.rd, r);
            },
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
            .b, .bl, .bx, .blx, .blx_i, .cbz, .cbnz, .tbb, .tbh => self.branch(),
            .ldmib, .ldmda => self.loadMultiple(),
            .stmib, .stmda => self.storeMultiple(),
            .swp, .swpb => blk: {
                // The load, then the store, of the same address.
                const addr = try self.local();
                try self.b.mov(.i32, addr, try self.reg(i.mem.rn));
                const mo = memop(i.mem.size, false);
                const old = try self.tmp();
                try self.b.guestLoad(.i32, old, addr, mo);
                const keep = try self.local();
                try self.b.mov(.i32, keep, old);
                try self.b.guestStore(.i32, addr, try self.reg(i.rm), mo);
                break :blk self.writeReg(i.ra, keep);
            },
            .mrc => blk: {
                const v = try self.tmp();
                try self.call(.cp_read, v, &.{ try self.c(i.imm), try self.c(self.pc) }, .{});
                if (i.ra != 15) break :blk self.writeReg(i.ra, v);
                // MRC to APSR_nzcv: the top four bits become the flags.
                const g = self.g;
                const one = try self.c(1);
                try self.b.binop(.bit_and, .i32, g.nf, try self.bin(.shr, v, try self.c(31)), one);
                try self.b.binop(.bit_and, .i32, g.zf, try self.bin(.shr, v, try self.c(30)), one);
                try self.b.binop(.bit_and, .i32, g.cf, try self.bin(.shr, v, try self.c(29)), one);
                try self.b.binop(.bit_and, .i32, g.vf, try self.bin(.shr, v, try self.c(28)), one);
                break :blk .next;
            },
            .mcr => blk: {
                // May change the vectors, the MMU or the caches: end the block.
                try self.call(.cp_write, null, &.{ try self.c(i.imm), try self.reg(i.ra), try self.c(self.pc) }, .{});
                break :blk .end;
            },
            .mrrc => blk: {
                // One 64-bit result, split across the pair: Rt is the low
                // word and Rt2 the high one.
                const v = try self.tmp64();
                try self.b.callHelper(@intFromEnum(HelperId.cp_read64), .i64, v, &.{ try self.c(i.imm), try self.c(self.pc) }, .{});
                const rlo = try self.tmp();
                const rhi = try self.tmp();
                try self.b.unop(.extrl_i64_i32, .i32, rlo, v);
                try self.b.unop(.extrh_i64_i32, .i32, rhi, v);
                _ = try self.writeReg(i.ra, rlo);
                break :blk self.writeReg(i.rm, rhi);
            },
            .mcrr => blk: {
                // ...and one 64-bit value assembled from the pair.
                const lo = try self.tmp64();
                const hi = try self.tmp64();
                try self.b.unop(.extu_i32_i64, .i64, lo, try self.reg(i.ra));
                try self.b.unop(.extu_i32_i64, .i64, hi, try self.reg(i.rm));
                const wide = try self.bin64(.bit_or, lo, try self.bin64(.shl, hi, try self.b.constant(.i64, 32)));
                try self.call(.cp_write64, null, &.{ try self.c(i.imm), wide, try self.c(self.pc) }, .{});
                break :blk .end;
            },
            .mrs_psr => blk: {
                const v = try self.tmp();
                try self.call(.psr_read, v, &.{try self.c(i.imm2)}, .{ .writes_globals = false });
                break :blk self.writeReg(i.rd, v);
            },
            .msr_psr => blk: {
                const o = try self.operand2(false);
                try self.call(.psr_write, null, &.{ try self.c(i.imm2), try self.c(i.imm), o.v, try self.c(self.pc) }, .{});
                break :blk .end;
            },
            // Banked MRS/MSR: a core with Hyp mode's. Elsewhere A32 lifts
            // them as the plain forms (what ladybug always did) and T32
            // leaves them UNDEFINED.
            .mrs_bank => blk: {
                if (!self.el2) {
                    if (!self.arm) break :blk self.undefined_();
                    const v = try self.tmp();
                    try self.call(.psr_read, v, &.{try self.c(i.imm2)}, .{ .writes_globals = false });
                    break :blk self.writeReg(i.rd, v);
                }
                const v = try self.tmp();
                try self.call(.psr_read, v, &.{ try self.c(bankedSel(i)), try self.c(self.pc) }, .{});
                _ = try self.writeReg(i.rd, v);
                break :blk .end;
            },
            .msr_bank => blk: {
                const o = try self.operand2(false);
                if (!self.el2) {
                    if (!self.arm) break :blk self.undefined_();
                    try self.call(.psr_write, null, &.{ try self.c(i.imm2), try self.c(i.imm), o.v, try self.c(self.pc) }, .{});
                    break :blk .end;
                }
                if (i.op2.reg.rm == 15) break :blk self.undefined_();
                try self.call(.psr_write, null, &.{ try self.c(bankedSel(i)), try self.c(0), o.v, try self.c(self.pc) }, .{});
                break :blk .end;
            },
            .eret => blk: {
                if (!self.el2) break :blk self.undefined_();
                break :blk self.excReturnKind(try self.reg(14), 2);
            },
            .clrex => blk: {
                try self.b.emit(.{ .op = .excl_clear });
                break :blk .next;
            },
            .srs => self.srs(),
            .rfe => self.rfe(),
            .setend => blk: {
                // Nothing to do when E already has that value; otherwise
                // the block ends, for E is in the key.
                if ((i.imm != 0) == self.be) break :blk .next;
                try self.call(.setend, null, &.{try self.c(i.imm)}, .{ .writes_globals = false });
                break :blk .end;
            },
            // YIELD on one of several cores ends its turn (QEMU's
            // DISAS_YIELD); WFE on the A profile from ARMv6K (QEMU's
            // DISAS_WFE: helper_wfe, then the TB ends), on one core or
            // several. SEV and SEVL set event registers and go on
            // (helper_sev, gen_event_reg). PLAN.md M30 EX-4.
            .yield, .wfe => blk: {
                const wfe = i.op == .wfe and self.a_arch != null and self.a_arch.?.atLeast(.v7a);
                if (!self.smp and !wfe) break :blk .next;
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.yield, null, &.{ try self.c(self.pc), try self.c(if (i.op == .wfe) 2 else 1) }, .{});
                try self.b.exitTb(0);
                break :blk .jumped;
            },
            .sev, .sevl => blk: {
                // The M profile: only on one of several cores (PLAN.md M32
                // RE-6); on one, SEV is a NOP as before.
                const m_smp = self.a_arch == null and self.smp;
                if (!m_smp and (self.a_arch == null or !self.a_arch.?.atLeast(.v7a))) break :blk .next;
                try self.call(.yield, null, &.{ try self.c(self.pc), try self.c(if (i.op == .sev) 4 else 5) }, .{});
                break :blk .next;
            },
            .it, .nop, .pld, .dmb, .dsb => .next,
            // ISB: whatever came before must be visible to the next fetch,
            // so end the block.
            .isb, .sb => .end,
            .wfi => blk: {
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.wfi, null, &.{try self.c(self.pc)}, .{});
                try self.b.exitTb(0);
                break :blk .jumped;
            },
            .hvc => blk: {
                // T32's HVC (`imm2` 1) only on a core with Hyp mode.
                if (i.imm2 == 1 and !self.el2) break :blk self.undefined_();
                // Firmware (PSCI) answers in r0, or it is UNDEFINED; either
                // way the block ends here.
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.hvc, null, &.{ try self.c(self.pc), try self.c(i.imm) }, .{});
                try self.b.exitTb(0);
                break :blk .jumped;
            },
            .svc => blk: {
                // The exception returns to the next instruction.
                try self.b.movi(.i32, self.g.r[15], self.next);
                try self.call(.svc, null, &.{ try self.c(self.pc), try self.c(i.imm) }, .{});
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
                // The third argument is the A profile's optional mode
                // change (`imm2`: 0x100 | mode, or 0); the M profile's
                // helper ignores it.
                try self.call(.cps, null, &.{ try self.c(i.imm), try self.c(@intFromBool(i.op == .cpsid)), try self.c(i.imm2) }, .{});
                break :blk .end;
            },
            .dsp => self.dspInsn(),
            .neon => self.neonInsn(),
            .neon_ls => self.neonLoadStore(),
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
        const compare = i.op == .tst or i.op == .teq;
        if (self.arm and i.s and i.rd == 15 and !compare) {
            // MOVS pc, lr and friends: CPSR = SPSR, no flags from the ALU.
            const o0 = try self.operand2(false);
            return self.excReturn(try self.logicalResult(o0.v), true);
        }
        const o = try self.operand2(i.s);
        const res = try self.logicalResult(o.v);
        if (i.s) {
            try self.setNZ(res);
            if (o.c) |cy| try self.b.mov(.i32, self.g.cf, cy);
        }
        if (compare) return .next;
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
        // T32's one S-flagged SUB to PC is SUBS PC, LR, #imm8 (the decoder's
        // A-profile form; every other T32 encoding with Rd = PC and S is a
        // compare).
        if (i.s and i.rd == 15 and i.op != .cmp and i.op != .cmn and (self.arm or (self.a_arch != null and i.op == .sub))) {
            // SUBS pc, lr, #4 and friends: CPSR = SPSR, no flags. T32's
            // SUBS PC, LR, #0 is ERET on a core with Hyp mode.
            const o0 = try self.operand2(false);
            const eret = self.el2 and !self.arm and i.op == .sub and i.rn == 14 and i.op2 == .imm and i.op2.imm.value == 0;
            return self.excReturnKind(try self.arithResult(try self.reg(i.rn), o0.v, false), if (eret) 2 else 1);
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
            .sub, .cmp => try self.e.subc(rn, v, s),
            .sbc => try self.addc(rn, try self.un(.bit_not, v), self.g.cf, s),
            .rsb => try self.e.subc(v, rn, s),
            .rsc => try self.addc(try self.un(.bit_not, rn), v, self.g.cf, s),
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
                // A32 with S: N from bit 63, Z from all 64 bits.
                if (i.s) {
                    try self.b.binop(.shr, .i32, self.g.nf, rhi, try self.c(31));
                    try self.b.setcond(.i32, .eq, self.g.zf, try self.bin(.bit_or, rlo, rhi), try self.c(0));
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
            .rbit => try self.un(.rbit, rm),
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
                const flag = try self.tmp();
                try self.b.emit(.{ .op = if (i.op == .ssat) .sat_s else .sat_u, .ty = .i32, .dst = d, .dst2 = flag, .args = .{ o.v, .none, .none, .none }, .imm = i.imm2 });
                try self.b.binop(.bit_or, .i32, self.g.qf, self.g.qf, flag);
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
            const base = self.pcRead() & ~@as(u32, 3);
            const off: u32 = @bitCast(m.offset.imm);
            return .{ .addr = try self.c(base +% off), .wb = null };
        }
        const base = try self.reg(m.rn);
        const offaddr = switch (m.offset) {
            .imm => |off| if (off == 0) base else try self.bin(.add, base, try self.c(@bitCast(off))),
            .reg => |r| try self.bin(.add, base, if (r.lsl == 0) try self.reg(r.rm) else try self.bin(.shl, try self.reg(r.rm), try self.c(r.lsl))),
            .reg_shift => |r| blk: {
                const off = (try self.shiftImm(try self.reg(r.rm), r.shift, false)).v;
                break :blk try self.bin(if (r.sub) .sub else .add, base, off);
            },
        };
        return .{ .addr = if (m.index) offaddr else base, .wb = if (m.wback) offaddr else null };
    }

    fn memop(size: u8, signed: bool) ir.MemOp {
        return .{
            .size = switch (size) {
                1 => .b,
                2 => .w,
                8 => .q,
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
            .reg, .reg_shift => 0,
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
        if (i.ra == 15) return self.loadPc(v);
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
        if (i.mem.size == 8) {
            // LDREXD: one doubleword access, Rt the low word -- or, big-
            // endian, the high one: Rt is always the word at the address.
            const v = try self.tmp64();
            var mo = memop(8, false);
            mo.align_required = true;
            try self.b.emit(.{ .op = .guest_ld_excl, .ty = .i64, .dst = v, .args = .{ addr, .none, .none, .none }, .mem = mo });
            const lo = try self.tmp();
            const hi = try self.tmp();
            try self.b.unop(.extrl_i64_i32, .i32, lo, v);
            try self.b.unop(.extrh_i64_i32, .i32, hi, v);
            _ = try self.writeReg(i.ra, if (self.be) hi else lo);
            return self.writeReg(i.rm, if (self.be) lo else hi);
        }
        const v = try self.tmp();
        var mo = memop(i.mem.size, false);
        mo.align_required = i.mem.size != 1;
        try self.b.emit(.{ .op = .guest_ld_excl, .ty = .i32, .dst = v, .args = .{ addr, .none, .none, .none }, .mem = mo });
        return self.writeReg(i.ra, v);
    }

    /// STREX{,B,H}: store only if the monitor still holds this address, and
    /// set Rd to 0 on success or 1 on failure.
    fn storeExclusive(self: *L) !Flow {
        const i = self.i;
        const addr = (try self.address()).addr;
        if (i.mem.size == 8) {
            // STREXD: Rt the low word, Rt+1 the high (big-endian, the
            // reverse: Rt is always the word at the address).
            const lo = try self.tmp64();
            const hi = try self.tmp64();
            try self.b.unop(.extu_i32_i64, .i64, lo, try self.reg(if (self.be) i.rm else i.ra));
            try self.b.unop(.extu_i32_i64, .i64, hi, try self.reg(if (self.be) i.ra else i.rm));
            const v = try self.bin64(.bit_or, lo, try self.bin64(.shl, hi, try self.b.constant(.i64, 32)));
            var mo = memop(8, false);
            mo.align_required = true;
            const ok = try self.tmp64();
            try self.b.emit(.{ .op = .guest_st_cond, .ty = .i64, .dst = ok, .args = .{ addr, v, .none, .none }, .mem = mo });
            const ok32 = try self.tmp();
            try self.b.unop(.extrl_i64_i32, .i32, ok32, ok);
            return self.writeReg(i.rd, try self.bin(.bit_xor, ok32, try self.c(1)));
        }
        var mo = memop(i.mem.size, false);
        mo.align_required = i.mem.size != 1;
        const ok = try self.tmp();
        try self.b.emit(.{ .op = .guest_st_cond, .ty = .i32, .dst = ok, .args = .{ addr, try self.reg(i.ra), .none, .none }, .mem = mo });
        return self.writeReg(i.rd, try self.bin(.bit_xor, ok, try self.c(1)));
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

    /// The lowest address an LDM/STM touches, and the written-back base.
    fn blockAddrs(self: *L, base: TempRef, count: u32) !struct { start: TempRef, wb: TempRef } {
        const n4 = try self.c(count * 4);
        return switch (self.i.op) {
            .ldm, .stm, .pop => .{ .start = base, .wb = try self.bin(.add, base, n4) },
            .ldmib, .stmib => .{ .start = try self.bin(.add, base, try self.c(4)), .wb = try self.bin(.add, base, n4) },
            .ldmda, .stmda => blk: {
                const wb = try self.bin(.sub, base, n4);
                break :blk .{ .start = try self.bin(.add, wb, try self.c(4)), .wb = wb };
            },
            else => blk: { // ldmdb, stmdb, push
                const wb = try self.bin(.sub, base, n4);
                break :blk .{ .start = wb, .wb = wb };
            },
        };
    }

    fn loadMultiple(self: *L) !Flow {
        const i = self.i;
        const rn: u4 = if (i.op == .pop) 13 else i.rn;
        const wback = i.op == .pop or i.wback;
        const count: u32 = @popCount(i.list);
        if (self.arm) return self.loadMultipleA32(rn, wback, count);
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

    /// A32 LDM, every addressing mode, with ^: the user bank (no PC), or
    /// the exception return (PC in the list).
    fn loadMultipleA32(self: *L, rn: u4, wback: bool, count: u32) !Flow {
        const i = self.i;
        const base = try self.reg(rn);
        const ad = try self.blockAddrs(base, count);
        var vals: [16]TempRef = undefined;
        var k: u32 = 0;
        for (0..16) |r| {
            if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
            const addr = if (k == 0) ad.start else try self.bin(.add, ad.start, try self.c(k * 4));
            vals[r] = try self.tmp();
            try self.b.guestLoad(.i32, vals[r], addr, .{ .size = .l, .align_required = true });
            k += 1;
        }
        const user = i.s and i.list & 0x8000 == 0;
        // The loaded base wins over the written-back one.
        if (wback and i.list & (@as(u16, 1) << rn) == 0) try self.setReg(rn, ad.wb);
        for (0..15) |r| {
            if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
            if (user and r >= 8) {
                try self.call(.user_set, null, &.{ try self.c(@intCast(r)), vals[r] }, .{});
            } else try self.setReg(@intCast(r), vals[r]);
        }
        if (i.list & 0x8000 != 0) {
            if (i.s) return self.excReturn(vals[15], false);
            return self.loadPc(vals[15]);
        }
        return .next;
    }

    fn storeMultiple(self: *L) !Flow {
        const i = self.i;
        const rn: u4 = if (i.op == .push) 13 else i.rn;
        const wback = i.op == .push or i.wback;
        const count: u32 = @popCount(i.list);
        if (self.arm) {
            // A32 STM, every addressing mode; ^ stores the user bank.
            const base = try self.reg(rn);
            const ad = try self.blockAddrs(base, count);
            var k: u32 = 0;
            for (0..16) |r| {
                if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
                const addr = if (k == 0) ad.start else try self.bin(.add, ad.start, try self.c(k * 4));
                const v = if (i.s and r >= 8 and r <= 14) blk: {
                    const t = try self.tmp();
                    try self.call(.user_get, t, &.{try self.c(@intCast(r))}, .{ .writes_globals = false });
                    break :blk t;
                } else try self.reg(@intCast(r));
                try self.b.guestStore(.i32, addr, v, .{ .size = .l, .align_required = true });
                k += 1;
            }
            if (wback) try self.setReg(rn, ad.wb);
            return .next;
        }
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
        try gotoTb(self.b);
        try self.b.setLabel(taken);
        return self.exitTo(target);
    }

    fn branch(self: *L) !Flow {
        const i = self.i;
        const target = self.pcRead() +% i.imm;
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
                try self.b.movi(.i32, self.g.r[14], self.link());
                return self.exitTo(target);
            },
            .blx_i => {
                // To the other instruction set: from A32 the target is
                // Thumb; from Thumb it is word-aligned A32.
                try self.b.movi(.i32, self.g.r[14], self.link());
                const dest = if (self.arm) target | 1 else (self.pcRead() & ~@as(u32, 3)) +% i.imm;
                return self.bxTo(try self.c(dest));
            },
            .bx => return self.bxTo(try self.reg(i.rm)),
            .blx => {
                // Read the target before LR changes: `blx lr` is legal.
                const dest = try self.tmp();
                try self.b.mov(.i32, dest, try self.reg(i.rm));
                try self.b.movi(.i32, self.g.r[14], self.link());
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
                try self.b.emit(.{ .op = .lookup_and_goto_ptr });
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
