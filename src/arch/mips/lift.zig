//! The MIPS32 lifter (MIPS32 Release 2, the user ISA of a 24Kc): one
//! instruction at a time into the IR, decoding as it goes, in either byte
//! order (PLAN.md M13, MIPS-1).
//!
//! GPRs are i32 globals, r0 the constant zero; HI and LO are globals too.
//!
//! **Delay slots.** A branch's condition and target are computed into temps
//! (and its link register written), then the instruction in its delay slot
//! is lifted, then the branch is taken -- as QEMU does. Both keep their own
//! `insn_start`, so a trace has both lines and an instruction budget can end
//! between them; the delay slot's carries `EXTRA_DELAY_SLOT`, and the branch
//! leaves its final target in the `btarget` global first, so the CPU can
//! resume a delay slot whose branch already retired: `restoreState` sets the
//! state's `ds` flag, which is the block key's `MODE_DS`, and a block lifted
//! in that mode runs one instruction and then jumps to `btarget`. A block
//! never ends between a branch and its delay slot otherwise: one that would
//! is cut before the branch, unless the branch is its first instruction.
//! A branch-likely that is not taken annuls its delay slot: nothing of it
//! runs and it has no `insn_start`, as QEMU's trace has no line for it.
//!
//! What is here: the MIPS32r2 integer ISA -- ALU, shifts and rotates, HI/LO
//! multiply and divide, the SPECIAL2 and SPECIAL3 additions (MUL, MADD,
//! CLZ, EXT/INS, WSBH/SEB/SEH), every load and store including LWL/LWR/
//! SWL/SWR and LL/SC, branches and jumps with their likely and linking
//! forms, and the traps. Coprocessor 0, SYSCALL/BREAK, ERET, WAIT and the
//! TLB instructions go through helpers: the CPU decides what they do.
//!
//! **MIPS16e** (MIPS-5). The ISA mode is bit 0 of the PC, as EPC, a link
//! register and a JR target already carry it: a block at an odd address
//! is MIPS16 code, fetched from the even one, and every `insn_start`,
//! `btarget` and PC value keeps the bit, so a jump or ERET switches mode
//! by its target alone. The decode follows QEMU's decode_ase_mips16e form
//! for form (target/mips/tcg/mips16e_translate.c.inc). B, BEQZ, BNEZ,
//! BTEQZ, BTNEZ, JRC and JALRC are compact: they leave the block at once.
//! JR and JALR have a 16-bit delay slot, JAL and JALX (32-bit) too; an
//! exception in the slot of a 16-bit jump has EPC 2 bytes back, so the
//! slot's extra word and `ds` say how long its branch was (`EXTRA_DS16`).

const std = @import("std");
const ir = @import("../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const Type = ir.Type;
const Opcode = ir.Opcode;
const MemOp = ir.MemOp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;

/// The helpers lifted MIPS code calls, by index; the CPU supplies a table
/// in this order.
pub const HelperId = enum(u32) {
    /// (pc, code, word, bd): take exception `code` (Cause.ExcCode) at
    /// `pc`: SYSCALL, BREAK, a trap, an overflow, a reserved instruction
    /// or a coprocessor unusable (`word` the instruction, for the fault
    /// log and Cause.CE; `bd` 1 in a delay slot). PC is the instruction's
    /// own.
    exception,
    /// (sel, pc) -> value: MFC0 of CP0 register `sel` (rd << 3 | sel).
    mfc0,
    /// (sel, value, pc, slot): MTC0 (`slot` nonzero in a delay slot).
    mtc0,
    /// (op, pc, slot): a CP0 operation: TLBR, TLBWI, TLBWR, TLBP, ERET,
    /// WAIT, DI/EI (`op` is the funct, or 0x100 | rt-and-sc for DI/EI; the
    /// helper returns the old Status for DI/EI; `slot` as MTC0's).
    cop0,
    /// (): a block boundary a superblock trace swallowed. Touches no guest
    /// state.
    clock_sync,
    /// (pc, word, bd): RDHWR. Returns the hardware register's value, or
    /// raises Reserved Instruction.
    rdhwr,
};

/// Cause.ExcCode values the lifter raises.
pub const Exc = struct {
    pub const sys: u32 = 8;
    pub const bp: u32 = 9;
    pub const ri: u32 = 10;
    pub const cpu: u32 = 11;
    pub const ov: u32 = 12;
    pub const tr: u32 = 13;
};

/// Where the lifter's globals live in the CPU state.
pub const Layout = struct {
    r: u32,
    hi: u32,
    lo: u32,
    pc: u32,
    btarget: u32,
    ds: u32,
};

/// The block key's mode word. `MODE_DS`: the block starts in a delay slot
/// whose branch has retired (see the file comment). The CPU adds its own
/// bits above (privilege, byte order).
pub const MODE_DS: u64 = 1;

/// ... and the branch is 16 bits long (a MIPS16 JR or JALR).
pub const MODE_DS16: u64 = 8;

/// The block runs in supervisor or user mode.
pub const MODE_USER: u64 = 2;
/// ... with Status.CU0 clear: CP0 instructions are Coprocessor Unusable.
pub const MODE_NO_CP0: u64 = 4;

/// An `insn_start` extra: this instruction is in a delay slot.
pub const EXTRA_DELAY_SLOT: u32 = 1;
/// ... of a 16-bit branch. These two bits are also `ds`'s values.
pub const EXTRA_DS16: u32 = 2;

pub const Options = struct {
    endian: std.builtin.Endian,
    /// CP0 instructions raise Coprocessor Unusable (MODE_NO_CP0).
    no_cp0: bool = false,
};

const G = struct {
    r: [32]TempRef,
    hi: TempRef,
    lo: TempRef,
    pc: TempRef,
    btarget: TempRef,
    ds: TempRef,
};

pub const reg_names = [32][]const u8{
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0",   "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0",   "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8",   "t9", "k0", "k1", "gp", "sp", "fp", "ra",
};

fn globals(b: *Block, l: Layout) !G {
    var g: G = undefined;
    g.r[0] = .none;
    for (1..32) |i| g.r[i] = try b.addGlobal(reg_names[i], .i32, l.r + @as(u32, @intCast(i)) * 4);
    g.hi = try b.addGlobal("hi", .i32, l.hi);
    g.lo = try b.addGlobal("lo", .i32, l.lo);
    g.pc = try b.addGlobal("pc", .i32, l.pc);
    g.btarget = try b.addGlobal("btarget", .i32, l.btarget);
    g.ds = try b.addGlobal("ds", .i32, l.ds);
    return g;
}

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn sext16(x: u32) u32 {
    return @bitCast(@as(i32, @as(i16, @bitCast(@as(u16, @truncate(x))))));
}

/// Does `w` have a delay slot (a branch or jump)? The translate loop must
/// know before lifting it, to keep the pair in one block.
pub fn hasDelaySlot(w: u32) bool {
    const op = w >> 26;
    return switch (op) {
        0 => switch (w & 0x3f) {
            8, 9 => true, // JR, JALR
            else => false,
        },
        1 => switch (bits(w, 20, 16)) {
            0, 1, 2, 3, 16, 17, 18, 19 => true,
            else => false,
        },
        2, 3, 4, 5, 6, 7, 20, 21, 22, 23, 29 => true,
        else => false,
    };
}

/// How a branch leaves, once its delay slot has run.
const Branch = struct {
    const Target = union(enum) { direct: u32, reg: TempRef };
    target: Target,
    /// An i32 0/1 temp: taken? Null: always.
    cond: ?TempRef = null,
    /// Branch-likely: the delay slot runs only when taken.
    likely: bool = false,
};

const Flow = union(enum) {
    /// Fall through to the next instruction.
    next,
    /// The instruction left the block itself.
    jumped,
    /// End the block after this instruction (state the next one's
    /// translation depends on changed).
    end,
    /// A branch: its delay slot comes next.
    branch: Branch,
};

/// Lift a block of MIPS32 (or, at an odd `start`, MIPS16e) instructions
/// starting at `start`.
pub fn translate(space: *AddressSpace, layout: Layout, opts_in: Options, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    const g = try globals(b, layout);
    var opts = opts_in;
    opts.no_cp0 = mode & MODE_NO_CP0 != 0;
    var pc: u32 = @truncate(start);
    const m16 = pc & 1 != 0;
    var n: u32 = 0;
    // A jump to a misaligned address faults on the fetch (AdEL, with the
    // address in BadVAddr).
    if (!m16 and pc & 3 != 0) {
        space.last_fault = .{ .kind = .fetch, .va = pc, .pa = null, .err = error.Unaligned };
        return TranslateError.FetchFault;
    }
    if (mode & MODE_DS != 0) {
        // The delay slot of a branch that has retired: run it, then go
        // where the branch said.
        const in = fetchInsn(space, pc, opts.endian) catch return TranslateError.FetchFault;
        const code = EXTRA_DELAY_SLOT | (if (mode & MODE_DS16 != 0) EXTRA_DS16 else 0);
        var l = L{ .b = b, .g = &g, .opts = opts, .pc = pc, .w = in.w, .size = in.size, .slot = code };
        try b.insnStart(pc, code);
        const f = try l.liftSlot();
        b.pc_end = pc +% in.size;
        if (f == .jumped) return;
        try b.mov(.i32, g.pc, g.btarget);
        try b.movi(.i32, g.ds, 0);
        if (f == .end) return b.exitTb(0);
        return b.emit(.{ .op = .lookup_and_goto_ptr });
    }
    while (n < max_insns) {
        // MIPS16 blocks end at a page boundary, as QEMU's TBs do: an
        // instruction that starts on the next page starts a block.
        if (m16 and n > 0 and (pc ^ @as(u32, @truncate(start))) & ~@as(u32, 0xfff) != 0) break;
        const in = fetchInsn(space, pc, opts.endian) catch |e| {
            // An extended instruction or JAL whose second halfword is on a
            // page that faults: QEMU meets it translating the block and
            // takes the fault before any of the block runs, with the
            // block's start as EPC -- and so does this.
            if (n == 0 or e == error.SecondHalf) return TranslateError.FetchFault;
            break;
        };
        // A branch whose delay slot will not fit waits for the next block,
        // unless it is the first instruction: then it leaves the slot to
        // a block of its own (MODE_DS).
        const delayed = if (m16) m16HasDelaySlot(in.w, in.size) else hasDelaySlot(in.w);
        if (delayed and n > 0 and n + 1 >= max_insns) break;
        try b.insnStart(pc, 0);
        n += 1;
        var l = L{ .b = b, .g = &g, .opts = opts, .pc = pc, .w = in.w, .size = in.size };
        switch (try if (m16) l.liftM16() else l.liftOne()) {
            .next => {},
            .jumped => {
                b.pc_end = pc +% in.size;
                return;
            },
            .end => {
                try b.movi(.i32, g.pc, pc +% in.size);
                try b.exitTb(0);
                b.pc_end = pc +% in.size;
                return;
            },
            .branch => |br| {
                try l.branch(space, br, n < max_insns);
                b.pc_end = pc +% in.size +% 4;
                return;
            },
        }
        pc +%= in.size;
    }
    try b.movi(.i32, g.pc, pc);
    try gotoTb(b);
    b.pc_end = pc;
}

/// An instruction as fetched: MIPS32's word, or MIPS16's halfword -- with
/// EXTEND's in the upper half for an extended one, and JAL/JALX's first
/// halfword in the upper half and its second in the lower.
const Insn = struct { w: u32, size: u32 };

/// Fetch the instruction at `pc` (odd: MIPS16, from `pc` - 1); on a fault
/// `space.last_fault` says where, and `SecondHalf` that only a MIPS16
/// instruction's second halfword faulted.
fn fetchInsn(space: *AddressSpace, pc: u32, endian: std.builtin.Endian) error{ Fault, SecondHalf }!Insn {
    if (pc & 1 == 0) {
        const raw = space.fetch(pc, 4, endian) catch return error.Fault;
        return .{ .w = @truncate(raw), .size = 4 };
    }
    const at = pc & ~@as(u32, 1);
    const h: u32 = @truncate(space.fetch(at, 2, endian) catch return error.Fault);
    const op = h >> 11;
    if (op != 3 and op != 30) return .{ .w = h, .size = 2 };
    const h2: u32 = @truncate(space.fetch(at +% 2, 2, endian) catch return error.SecondHalf);
    return .{ .w = h << 16 | h2, .size = 4 };
}

/// Does the MIPS16 instruction have a delay slot (JR, JALR, JAL, JALX)?
pub fn m16HasDelaySlot(w: u32, size: u32) bool {
    if (size == 4) return w >> 27 == 3;
    return w >> 11 == 29 and w & 0x1f == 0 and w & 0x80 == 0;
}

/// Is it any MIPS16 branch or jump -- reserved in a delay slot?
fn m16IsBranch(w: u32, size: u32) bool {
    const x = if (size == 4 and w >> 27 == 30) w & 0xffff else w;
    if (size == 4 and w >> 27 == 3) return true;
    return switch (x >> 11) {
        2, 4, 5 => true,
        12 => (x >> 8) & 7 <= 1,
        29 => size == 2 and x & 0x1f == 0,
        else => false,
    };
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

const L = struct {
    b: *Block,
    g: *const G,
    opts: Options,
    /// With the ISA bit: odd in MIPS16 code.
    pc: u32,
    w: u32,
    /// 2 or 4 bytes (an extended MIPS16 instruction, JAL and JALX are 4).
    size: u32 = 4,
    /// In a delay slot (`EXTRA_DELAY_SLOT`, with `EXTRA_DS16` after a
    /// 16-bit jump): an exception's EPC is the branch, with Cause.BD.
    slot: u32 = 0,

    // -- temps and constants ---------------------------------------------

    fn k(self: *L, v: u32) !TempRef {
        return self.b.constant(.i32, v);
    }

    fn tmp(self: *L) !TempRef {
        return self.b.newTemp(.i32);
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

    /// `v` in a local: a value that must outlive a label (a temp dies at
    /// one).
    fn local(self: *L, v: TempRef) !TempRef {
        const d = try self.b.newLocal(.i32);
        try self.b.mov(.i32, d, v);
        return d;
    }

    fn setcond(self: *L, cc: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.setcond(.i32, cc, d, a, x);
        return d;
    }

    fn movcond(self: *L, cc: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.movcond(.i32, cc, d, a, x, yes, no);
        return d;
    }

    fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef) !void {
        try self.b.callHelper(@intFromEnum(id), .i32, dst, args, .{});
    }

    // -- registers --------------------------------------------------------

    fn reg(self: *L, n: u32) !TempRef {
        if (n == 0) return self.k(0);
        return self.g.r[n];
    }

    /// A register's value now, in a temp of its own: what a branch reads
    /// must not change when its delay slot writes the register.
    fn regCopy(self: *L, n: u32) !TempRef {
        if (n == 0) return self.k(0);
        const d = try self.tmp();
        try self.b.mov(.i32, d, self.g.r[n]);
        return d;
    }

    fn setReg(self: *L, n: u32, v: TempRef) !void {
        if (n == 0) return;
        try self.b.mov(.i32, self.g.r[n], v);
    }

    fn rs(self: *L) u32 {
        return bits(self.w, 25, 21);
    }
    fn rt(self: *L) u32 {
        return bits(self.w, 20, 16);
    }
    fn rd(self: *L) u32 {
        return bits(self.w, 15, 11);
    }
    fn sa(self: *L) u32 {
        return bits(self.w, 10, 6);
    }
    /// The DSP accumulator a HI/LO instruction names (bits 12:11): QEMU
    /// decodes only these of the rd field.
    fn acc(self: *L) u32 {
        return bits(self.w, 12, 11);
    }
    fn imm(self: *L) u32 {
        return self.w & 0xffff;
    }
    fn simm(self: *L) u32 {
        return sext16(self.w);
    }

    // -- exits ------------------------------------------------------------

    /// Raise exception `code` at this instruction.
    fn exception(self: *L, code: u32) !Flow {
        try self.b.movi(.i32, self.g.pc, self.pc);
        try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(code), try self.k(self.w), try self.k(self.slot) });
        try self.b.exitTb(0);
        return .jumped;
    }

    fn reserved(self: *L) !Flow {
        return self.exception(Exc.ri);
    }

    /// Raise exception `code` if `c` (an i32 0/1) is set, else go on.
    fn exceptionIf(self: *L, c: TempRef, code: u32) !void {
        const skip = try self.b.newLabel();
        try self.b.brcond(.i32, .eq, c, try self.k(0), skip);
        _ = try self.exception(code);
        try self.b.setLabel(skip);
    }

    fn exitTo(self: *L, target: u32) !void {
        try self.b.movi(.i32, self.g.pc, target);
        try gotoTb(self.b);
    }

    /// The rest of a branch, after its own effects: the delay slot, then
    /// the jump. `room`: may the delay slot go in this block?
    fn branch(self: *L, space: *AddressSpace, br: Branch, room: bool) !void {
        const b = self.b;
        const slot = self.pc +% self.size;
        const after = self.pc +% 8;
        const code = EXTRA_DELAY_SLOT | (if (self.size == 2) EXTRA_DS16 else 0);
        const target: TempRef = switch (br.target) {
            .direct => |t| try self.k(t),
            .reg => |t| t,
        };
        // A branch-likely not taken skips its delay slot altogether.
        if (br.likely) {
            const taken = try b.newLabel();
            try b.brcond(.i32, .ne, br.cond.?, try self.k(0), taken);
            try self.exitTo(after);
            try b.setLabel(taken);
        }
        // Where the branch goes, for a stop in the delay slot. What the
        // jump after the slot reads lives in locals: the slot may have
        // labels of its own.
        const final = if (br.cond != null and !br.likely)
            try self.local(try self.movcond(.ne, br.cond.?, try self.k(0), target, try self.k(after)))
        else if (br.target == .reg) try self.local(target) else target;
        try b.mov(.i32, self.g.btarget, final);
        const in = if (room) fetchInsn(space, slot, self.opts.endian) catch null else null;
        if (in == null) {
            // The delay slot is a block of its own.
            try b.movi(.i32, self.g.ds, code);
            try b.movi(.i32, self.g.pc, slot);
            try b.exitTb(0);
            return;
        }
        try b.insnStart(slot, code);
        var l = L{ .b = b, .g = self.g, .opts = self.opts, .pc = slot, .w = in.?.w, .size = in.?.size, .slot = code };
        switch (try l.liftSlot()) {
            .jumped => return,
            .end => {
                try b.mov(.i32, self.g.pc, self.g.btarget);
                try b.exitTb(0);
            },
            .next => switch (br.target) {
                .direct => |t| {
                    if (br.cond != null and !br.likely) {
                        const no = try b.newLabel();
                        try b.brcond(.i32, .ne, final, try self.k(t), no);
                        try self.exitTo(t);
                        try b.setLabel(no);
                        try self.exitTo(after);
                    } else try self.exitTo(t);
                },
                .reg => {
                    try b.mov(.i32, self.g.pc, final);
                    try b.emit(.{ .op = .lookup_and_goto_ptr });
                },
            },
            .branch => unreachable,
        }
    }

    // -- dispatch -----------------------------------------------------------

    /// An instruction in a delay slot: a branch there is reserved.
    fn liftSlot(self: *L) !Flow {
        if (self.pc & 1 != 0) {
            if (m16IsBranch(self.w, self.size)) return self.reserved();
            return self.liftM16();
        }
        if (hasDelaySlot(self.w)) return self.reserved();
        return self.liftOne();
    }

    pub fn liftOne(self: *L) !Flow {
        const x = self.w;
        return switch (x >> 26) {
            0 => self.special(),
            1 => self.regimm(),
            2, 3, 29 => self.jump(),
            4, 5, 6, 7, 20, 21, 22, 23 => self.branchImm(),
            8...15 => self.aluImm(),
            16 => self.cop0(),
            // No FPU and no CP2: Coprocessor Unusable, CE = the unit.
            17, 18, 19, 49, 50, 53, 54, 57, 58, 61, 62 => self.exception(Exc.cpu),
            28 => self.special2(),
            31 => self.special3(),
            32...38, 40...43, 46 => self.loadStore(),
            // CACHE: caches are not modelled, but it is privileged.
            47 => if (self.opts.no_cp0) self.exception(Exc.cpu) else .next,
            48 => self.ll(),
            51 => .next, // PREF
            56 => self.sc(),
            else => self.reserved(),
        };
    }

    // -- SPECIAL ------------------------------------------------------------

    fn special(self: *L) !Flow {
        const x = self.w;
        const funct = x & 0x3f;
        switch (funct) {
            0, 2, 3 => {
                // SLL (NOP, SSNOP, EHB), SRL/ROTR, SRA. Only SRL's rs
                // field is decoded (1 is ROTR), as QEMU has it.
                if (funct == 2 and self.rs() > 1) return self.reserved();
                const o: Opcode = switch (funct) {
                    0 => .shl,
                    2 => if (self.rs() == 1) .rotr else .shr,
                    else => .sar,
                };
                if (self.rd() == 0) return .next;
                try self.setReg(self.rd(), try self.bin(o, try self.reg(self.rt()), try self.k(self.sa())));
            },
            4, 6, 7 => {
                // SLLV, SRLV/ROTRV, SRAV: the shift is rs's low five bits.
                if (funct == 6 and self.sa() > 1) return self.reserved();
                const o: Opcode = switch (funct) {
                    4 => .shl,
                    6 => if (self.sa() == 1) .rotr else .shr,
                    else => .sar,
                };
                const s = try self.bin(.bit_and, try self.reg(self.rs()), try self.k(31));
                try self.setReg(self.rd(), try self.bin(o, try self.reg(self.rt()), s));
            },
            8 => {
                // JR (and JR.HB).
                return .{ .branch = .{ .target = .{ .reg = try self.regCopy(self.rs()) } } };
            },
            9 => {
                // JALR (and JALR.HB): the link is written before the delay slot.
                const t = try self.regCopy(self.rs());
                try self.setReg(self.rd(), try self.k(self.pc +% 8));
                return .{ .branch = .{ .target = .{ .reg = t } } };
            },
            10, 11 => {
                // MOVZ, MOVN.
                if (self.rd() == 0) return .next;
                const cc: ir.Cond = if (funct == 10) .eq else .ne;
                const v = try self.movcond(cc, try self.reg(self.rt()), try self.k(0), try self.reg(self.rs()), try self.reg(self.rd()));
                try self.setReg(self.rd(), v);
            },
            12 => return self.exception(Exc.sys),
            13 => return self.exception(Exc.bp),
            15 => {}, // SYNC
            // MFHI, MTHI, MFLO, MTLO. A nonzero accumulator field is the
            // DSP ASE's, which this core lacks.
            16, 18 => {
                if (bits(x, 22, 21) != 0) return self.reserved();
                try self.setReg(self.rd(), if (funct == 16) self.g.hi else self.g.lo);
            },
            17, 19 => {
                if (self.acc() != 0) return self.reserved();
                try self.b.mov(.i32, if (funct == 17) self.g.hi else self.g.lo, try self.reg(self.rs()));
            },
            24, 25 => {
                // MULT, MULTU.
                if (self.acc() != 0) return self.reserved();
                try self.b.op2(if (funct == 24) .muls2 else .mulu2, .i32, self.g.lo, self.g.hi, &.{ try self.reg(self.rs()), try self.reg(self.rt()) });
            },
            26, 27 => {
                if (self.acc() != 0) return self.reserved();
                try self.divide(funct == 26, try self.reg(self.rs()), try self.reg(self.rt()));
            },
            32, 34 => {
                // ADD, SUB: trap on signed overflow, leaving rd alone.
                const a = try self.reg(self.rs());
                const c = try self.reg(self.rt());
                const r = try self.local(try self.bin(if (funct == 32) .add else .sub, a, c));
                try self.overflowCheck(funct == 32, a, c, r);
                try self.setReg(self.rd(), r);
            },
            33, 35, 36, 37, 38, 39, 42, 43 => {
                if (self.rd() == 0) return .next;
                const a = try self.reg(self.rs());
                const c = try self.reg(self.rt());
                const r = switch (funct) {
                    33 => try self.bin(.add, a, c),
                    35 => try self.bin(.sub, a, c),
                    36 => try self.bin(.bit_and, a, c),
                    37 => try self.bin(.bit_or, a, c),
                    38 => try self.bin(.bit_xor, a, c),
                    39 => try self.un(.bit_not, try self.bin(.bit_or, a, c)),
                    42 => try self.setcond(.lt, a, c),
                    else => try self.setcond(.ltu, a, c),
                };
                try self.setReg(self.rd(), r);
            },
            48, 49, 50, 51, 52, 54 => {
                // TGE, TGEU, TLT, TLTU, TEQ, TNE.
                const cc: ir.Cond = switch (funct) {
                    48 => .ge,
                    49 => .geu,
                    50 => .lt,
                    51 => .ltu,
                    52 => .eq,
                    else => .ne,
                };
                try self.exceptionIf(try self.setcond(cc, try self.reg(self.rs()), try self.reg(self.rt())), Exc.tr);
            },
            else => return self.reserved(),
        }
        return .next;
    }

    /// DIV, DIVU into LO (quotient) and HI (remainder). The result of a
    /// division by zero (and, for DIV, of 0x80000000 / -1) is UNPREDICTABLE;
    /// QEMU divides by 1 instead, leaving LO the dividend and HI zero, and
    /// so does this.
    fn divide(self: *L, signed: bool, a: TempRef, d: TempRef) !void {
        const zero = try self.k(0);
        var bad = try self.setcond(.eq, d, zero);
        if (signed) {
            const ov = try self.bin(.bit_and, try self.setcond(.eq, a, try self.k(0x8000_0000)), try self.setcond(.eq, d, try self.k(0xffff_ffff)));
            bad = try self.bin(.bit_or, bad, ov);
        }
        const div = try self.movcond(.ne, bad, zero, try self.k(1), d);
        const q = try self.bin(if (signed) .divs else .divu, a, div);
        const r = try self.bin(if (signed) .rems else .remu, a, div);
        try self.b.mov(.i32, self.g.lo, q);
        try self.b.mov(.i32, self.g.hi, r);
    }

    /// ADD/SUB/ADDI: Integer Overflow when the signed result wrapped.
    fn overflowCheck(self: *L, add: bool, a: TempRef, c: TempRef, r: TempRef) !void {
        // Overflow: the operands' signs agree (add) or differ (sub), and
        // the result's differs from a's.
        const ar = try self.bin(.bit_xor, a, r);
        const ac = try self.bin(.bit_xor, a, c);
        const v = if (add)
            try self.bin(.bit_and, ar, try self.un(.bit_not, ac))
        else
            try self.bin(.bit_and, ar, ac);
        try self.exceptionIf(try self.bin(.shr, v, try self.k(31)), Exc.ov);
    }

    // -- REGIMM -------------------------------------------------------------

    fn regimm(self: *L) !Flow {
        const op = self.rt();
        const a = try self.reg(self.rs());
        const zero = try self.k(0);
        switch (op) {
            0, 1, 2, 3, 16, 17, 18, 19 => {
                // BLTZ, BGEZ, and their likely and linking forms.
                const cond = try self.setcond(if (op & 1 == 0) .lt else .ge, a, zero);
                if (op >= 16) try self.setReg(31, try self.k(self.pc +% 8));
                return .{ .branch = .{
                    .target = .{ .direct = self.pc +% 4 +% (self.simm() << 2) },
                    .cond = cond,
                    .likely = op & 2 != 0,
                } };
            },
            8, 9, 10, 11, 12, 14 => {
                // TGEI, TGEIU, TLTI, TLTIU, TEQI, TNEI.
                const cc: ir.Cond = switch (op) {
                    8 => .ge,
                    9 => .geu,
                    10 => .lt,
                    11 => .ltu,
                    12 => .eq,
                    else => .ne,
                };
                try self.exceptionIf(try self.setcond(cc, a, try self.k(self.simm())), Exc.tr);
                return .next;
            },
            31 => return .next, // SYNCI: no caches to synchronise
            else => return self.reserved(),
        }
    }

    // -- jumps and branches -------------------------------------------------

    /// J, JAL, and JALX, which goes to MIPS16 code.
    fn jump(self: *L) !Flow {
        const op = self.w >> 26;
        const target = ((self.pc +% 4) & 0xf000_0000) | ((self.w & 0x03ff_ffff) << 2) | @intFromBool(op == 29);
        if (op != 2) try self.setReg(31, try self.k(self.pc +% 8));
        return .{ .branch = .{ .target = .{ .direct = target } } };
    }

    fn branchImm(self: *L) !Flow {
        const op = self.w >> 26;
        const a = try self.reg(self.rs());
        const c = try self.reg(self.rt());
        const zero = try self.k(0);
        const base = op & 0x7;
        if ((base == 6 or base == 7) and self.rt() != 0) return self.reserved();
        const target = self.pc +% 4 +% (self.simm() << 2);
        // BEQ with rs = rt (B, and BEQL alike) is always taken.
        if (base == 4 and self.rs() == self.rt()) return .{ .branch = .{ .target = .{ .direct = target } } };
        const cond = switch (base) {
            4 => try self.setcond(.eq, a, c),
            5 => try self.setcond(.ne, a, c),
            6 => try self.setcond(.le, a, zero),
            else => try self.setcond(.gt, a, zero),
        };
        return .{ .branch = .{ .target = .{ .direct = target }, .cond = cond, .likely = op >= 20 } };
    }

    // -- immediates ---------------------------------------------------------

    fn aluImm(self: *L) !Flow {
        const op = self.w >> 26;
        const a = try self.reg(self.rs());
        const t = self.rt();
        switch (op) {
            8 => {
                // ADDI: trap on overflow.
                const c = try self.k(self.simm());
                const r = try self.local(try self.bin(.add, a, c));
                try self.overflowCheck(true, a, c, r);
                try self.setReg(t, r);
                return .next;
            },
            15 => {
                if (self.rs() != 0) return self.reserved();
                try self.setReg(t, try self.k(self.imm() << 16));
                return .next;
            },
            else => {},
        }
        if (t == 0) return .next;
        const r = switch (op) {
            9 => try self.bin(.add, a, try self.k(self.simm())),
            10 => try self.setcond(.lt, a, try self.k(self.simm())),
            11 => try self.setcond(.ltu, a, try self.k(self.simm())),
            12 => try self.bin(.bit_and, a, try self.k(self.imm())),
            13 => try self.bin(.bit_or, a, try self.k(self.imm())),
            else => try self.bin(.bit_xor, a, try self.k(self.imm())),
        };
        try self.setReg(t, r);
        return .next;
    }

    // -- SPECIAL2, SPECIAL3 -------------------------------------------------

    fn special2(self: *L) !Flow {
        const funct = self.w & 0x3f;
        const a = try self.reg(self.rs());
        const c = try self.reg(self.rt());
        switch (funct) {
            0, 1, 4, 5 => {
                // MADD, MADDU, MSUB, MSUBU: HI:LO +/-= rs * rt.
                if (self.acc() != 0) return self.reserved();
                const lo = try self.tmp();
                const hi = try self.tmp();
                try self.b.op2(if (funct & 1 == 0) .muls2 else .mulu2, .i32, lo, hi, &.{ a, c });
                const sum_lo = try self.tmp();
                const sum_hi = try self.tmp();
                try self.b.op2(if (funct < 4) .add2 else .sub2, .i32, sum_lo, sum_hi, &.{ self.g.lo, self.g.hi, lo, hi });
                try self.b.mov(.i32, self.g.lo, sum_lo);
                try self.b.mov(.i32, self.g.hi, sum_hi);
            },
            2 => {
                // MUL: the low word; HI and LO are UNPREDICTABLE after it,
                // and QEMU leaves them alone.
                if (self.sa() != 0) return self.reserved();
                try self.setReg(self.rd(), try self.bin(.mul, a, c));
            },
            32, 33 => {
                // CLZ, CLO. Release 1 required rt = rd; Release 2 cores
                // (and QEMU) do not check.
                if (self.sa() != 0) return self.reserved();
                const v = if (funct == 33) try self.un(.bit_not, a) else a;
                try self.setReg(self.rd(), try self.un(.clz, v));
            },
            63 => return self.exception(Exc.bp), // SDBBP: no EJTAG probe
            else => return self.reserved(),
        }
        return .next;
    }

    fn special3(self: *L) !Flow {
        const funct = self.w & 0x3f;
        const lsb = self.sa();
        const msb = self.rd();
        switch (funct) {
            0 => {
                // EXT: rt = rs[lsb + size - 1 : lsb], size = msbd + 1.
                const size = msb + 1;
                if (lsb + size > 32) return self.reserved();
                if (self.rt() == 0) return .next;
                const d = try self.tmp();
                try self.b.extract(.i32, d, try self.reg(self.rs()), @intCast(lsb), @intCast(size), false);
                try self.setReg(self.rt(), d);
            },
            4 => {
                // INS: rt[msb:lsb] = rs[msb - lsb:0].
                if (msb < lsb) return self.reserved();
                if (self.rt() == 0) return .next;
                const d = try self.tmp();
                try self.b.deposit(.i32, d, try self.reg(self.rt()), try self.reg(self.rs()), @intCast(lsb), @intCast(msb - lsb + 1));
                try self.setReg(self.rt(), d);
            },
            32 => {
                // BSHFL: WSBH, SEB, SEH.
                if (self.rs() != 0) return self.reserved();
                const v = try self.reg(self.rt());
                const r = switch (lsb) {
                    2 => blk: {
                        // Swap the bytes within each halfword.
                        const hi = try self.bin(.bit_and, try self.bin(.shl, v, try self.k(8)), try self.k(0xff00_ff00));
                        const lo = try self.bin(.bit_and, try self.bin(.shr, v, try self.k(8)), try self.k(0x00ff_00ff));
                        break :blk try self.bin(.bit_or, hi, lo);
                    },
                    16 => try self.un(.ext8s, v),
                    24 => try self.un(.ext16s, v),
                    else => return self.reserved(),
                };
                try self.setReg(self.rd(), r);
            },
            59 => {
                // RDHWR.
                if (self.rs() != 0 or lsb != 0) return self.reserved();
                const d = try self.tmp();
                try self.b.movi(.i32, self.g.pc, self.pc);
                try self.call(.rdhwr, d, &.{ try self.k(self.pc), try self.k(self.w), try self.k(self.slot) });
                try self.setReg(self.rt(), d);
            },
            else => return self.reserved(),
        }
        return .next;
    }

    // -- coprocessor 0 ------------------------------------------------------

    fn cop0(self: *L) !Flow {
        const x = self.w;
        if (self.opts.no_cp0) return self.exception(Exc.cpu);
        const sel = (self.rd() << 3) | (x & 7);
        switch (self.rs()) {
            0 => {
                // MFC0.
                if (bits(x, 10, 3) != 0) return self.reserved();
                const d = try self.tmp();
                try self.b.movi(.i32, self.g.pc, self.pc);
                try self.call(.mfc0, d, &.{ try self.k(sel), try self.k(self.pc) });
                try self.setReg(self.rt(), d);
                return .next;
            },
            4 => {
                // MTC0: what it changes may change the next instruction's
                // translation or let an interrupt in.
                if (bits(x, 10, 3) != 0) return self.reserved();
                try self.b.movi(.i32, self.g.pc, self.pc);
                try self.call(.mtc0, null, &.{ try self.k(sel), try self.reg(self.rt()), try self.k(self.pc), try self.k(self.slot) });
                return .end;
            },
            11 => {
                // MFMC0: DI and EI.
                if (self.rd() != 12 or bits(x, 10, 6) != 0 or x & 0x1f != 0) return self.reserved();
                const d = try self.tmp();
                try self.b.movi(.i32, self.g.pc, self.pc);
                try self.call(.cop0, d, &.{ try self.k(0x100 | bit5(x)), try self.k(self.pc), try self.k(self.slot) });
                try self.setReg(self.rt(), d);
                return .end;
            },
            16...31 => {
                // CO: TLBR 1, TLBWI 2, TLBWR 6, TLBP 8, ERET 24, WAIT 32.
                const funct = x & 0x3f;
                switch (funct) {
                    1, 2, 6, 8, 24, 32 => {},
                    else => return self.reserved(),
                }
                try self.b.movi(.i32, self.g.pc, self.pc);
                try self.call(.cop0, null, &.{ try self.k(funct), try self.k(self.pc), try self.k(self.slot) });
                // ERET and WAIT set PC themselves; the TLB ones change what
                // addresses mean. ERET leaves by exit_tb, as QEMU's
                // DISAS_EXIT: no lookup of the pc it returns to (PLAN.md
                // M32 EX-7).
                if (funct == 24) {
                    try self.b.exitTb(0);
                    return .jumped;
                }
                if (funct == 32) {
                    try self.b.movi(.i32, self.g.pc, self.pc +% 4);
                    try self.b.exitTb(0);
                    return .jumped;
                }
                return .end;
            },
            else => return self.reserved(),
        }
    }

    fn bit5(x: u32) u32 {
        return (x >> 5) & 1;
    }

    // -- loads and stores ---------------------------------------------------

    fn memop(self: *L, size: MemOp.Size, signed: bool) MemOp {
        return .{ .size = size, .signed = signed, .endian = self.opts.endian, .align_required = size != .b };
    }

    fn addr(self: *L) !TempRef {
        if (self.rs() == 0) return self.k(self.simm());
        return self.bin(.add, try self.reg(self.rs()), try self.k(self.simm()));
    }

    fn loadStore(self: *L) !Flow {
        const op = self.w >> 26;
        const a = try self.addr();
        switch (op) {
            32, 33, 35, 36, 37 => {
                const mo: MemOp = switch (op) {
                    32 => self.memop(.b, true),
                    33 => self.memop(.w, true),
                    35 => self.memop(.l, false),
                    36 => self.memop(.b, false),
                    else => self.memop(.w, false),
                };
                const d = try self.tmp();
                try self.b.guestLoad(.i32, d, a, mo);
                try self.setReg(self.rt(), d);
            },
            40, 41, 43 => {
                const mo: MemOp = switch (op) {
                    40 => self.memop(.b, false),
                    41 => self.memop(.w, false),
                    else => self.memop(.l, false),
                };
                try self.b.guestStore(.i32, a, try self.reg(self.rt()), mo);
            },
            34, 38 => try self.loadUnaligned(op == 34, a),
            42, 46 => try self.storeUnaligned(op == 42, a),
            else => unreachable,
        }
        return .next;
    }

    /// The byte of the aligned word an unaligned access starts at, counted
    /// from the word's most significant byte (as a big-endian core does; a
    /// little-endian one's LWL is a big-endian one's LWR on the mirrored
    /// byte, so its count runs the other way).
    fn byteInWord(self: *L, a: TempRef) !struct { aligned: TempRef, shift8: TempRef } {
        var byte = try self.bin(.bit_and, a, try self.k(3));
        if (self.opts.endian == .little) byte = try self.bin(.bit_xor, byte, try self.k(3));
        return .{
            .aligned = try self.bin(.bit_and, a, try self.k(0xffff_fffc)),
            .shift8 = try self.bin(.shl, byte, try self.k(3)),
        };
    }

    /// LWL (left: the word's most significant bytes) and LWR, by merging
    /// the aligned word into rt.
    fn loadUnaligned(self: *L, left: bool, a: TempRef) !void {
        const p = try self.byteInWord(a);
        const w = try self.tmp();
        var mo = self.memop(.l, false);
        mo.align_required = false;
        try self.b.guestLoad(.i32, w, p.aligned, mo);
        const old = try self.reg(self.rt());
        const ones = try self.k(0xffff_ffff);
        const r = if (left) blk: {
            // rt = w << 8b | rt's low 8b bits.
            const keep = try self.un(.bit_not, try self.bin(.shl, ones, p.shift8));
            break :blk try self.bin(.bit_or, try self.bin(.shl, w, p.shift8), try self.bin(.bit_and, old, keep));
        } else blk: {
            // rt = w >> 8(3-b) | rt's high bits above those.
            const s = try self.bin(.sub, try self.k(24), p.shift8);
            const keep = try self.un(.bit_not, try self.bin(.shr, ones, s));
            break :blk try self.bin(.bit_or, try self.bin(.shr, w, s), try self.bin(.bit_and, old, keep));
        };
        try self.setReg(self.rt(), r);
    }

    /// SWL and SWR, as QEMU's helper_swl and helper_swr: byte stores,
    /// the first at the address itself, then on toward the word's end
    /// (SWL: up in a big-endian core) or start (SWR) -- so a fault is a
    /// store's (TLBS, TLB Modified), at the first byte that faults.
    fn storeUnaligned(self: *L, left: bool, a: TempRef) !void {
        const ea = try self.local(a);
        const v = try self.local(try self.reg(self.rt()));
        // lmask: the byte in the word, counted from the big-endian end.
        var lm = try self.bin(.bit_and, ea, try self.k(3));
        if (self.opts.endian == .little) lm = try self.bin(.bit_xor, lm, try self.k(3));
        lm = try self.local(lm);
        const up = (self.opts.endian == .big) == left;
        const mo = self.memop(.b, false);
        const done = try self.b.newLabel();
        for (0..4) |i| {
            const n: u32 = @intCast(i);
            if (n > 0) {
                // SWL stores byte n while lmask <= 3 - n, SWR while lmask >= n.
                if (left)
                    try self.b.brcond(.i32, .gtu, lm, try self.k(3 - n), done)
                else
                    try self.b.brcond(.i32, .ltu, lm, try self.k(n), done);
            }
            const at = if (n == 0) ea else try self.bin(if (up) .add else .sub, ea, try self.k(n));
            const shift: u32 = if (left) 24 - 8 * n else 8 * n;
            try self.b.guestStore(.i32, at, try self.bin(.shr, v, try self.k(shift)), mo);
        }
        try self.b.setLabel(done);
    }

    // -- MIPS16e --------------------------------------------------------------

    /// The registers a 3-bit MIPS16 field names.
    const xlat = [8]u32{ 16, 17, 2, 3, 4, 5, 6, 7 };

    fn sextN(x: u32, comptime n: u5) u32 {
        const sh: u5 = 32 - @as(u6, n);
        return @bitCast(@as(i32, @bitCast(x << sh)) >> sh);
    }

    /// One MIPS16e instruction (see QEMU's decode_ase_mips16e).
    fn liftM16(self: *L) !Flow {
        if (self.size == 4 and self.w >> 27 == 30) return self.liftM16Ext();
        if (self.size == 4) return self.jal16();
        const x = self.w;
        const rx = xlat[(x >> 8) & 7];
        const ry = xlat[(x >> 5) & 7];
        const off5 = x & 0x1f;
        const imm8 = x & 0xff;
        switch (x >> 11) {
            0 => try self.addiu(rx, 29, imm8 << 2), // ADDIUSP
            1 => return self.addiupc(rx, imm8 << 2, false),
            2 => return self.compact(null, sextN(x & 0x7ff, 11) << 1), // B
            4, 5 => return self.compact(try self.setcond(if (x >> 11 == 4) .eq else .ne, try self.reg(rx), try self.k(0)), sextN(imm8, 8) << 1),
            6 => {
                const amt = (x >> 2) & 7;
                return self.shift16(x & 3, rx, ry, if (amt == 0) 8 else amt);
            },
            8 => {
                // RRI-A: ADDIU ry, rx, imm4 (bit 4 is MIPS64's DADDIU).
                if ((x >> 4) & 1 != 0) return self.reserved();
                try self.addiu(ry, rx, sextN(x & 0xf, 4));
            },
            9 => try self.addiu(rx, rx, sextN(imm8, 8)), // ADDIU8
            10 => try self.setReg(24, try self.setcond(.lt, try self.reg(rx), try self.k(imm8))), // SLTI
            11 => try self.setReg(24, try self.setcond(.ltu, try self.reg(rx), try self.k(imm8))), // SLTIU
            12 => return self.group8(x, null),
            13 => try self.setReg(rx, try self.k(imm8)), // LI
            14 => try self.setReg(24, try self.bin(.bit_xor, try self.reg(rx), try self.k(imm8))), // CMPI
            16 => try self.load16(self.memop(.b, true), ry, rx, off5),
            17 => try self.load16(self.memop(.w, true), ry, rx, off5 << 1),
            18 => try self.load16(self.memop(.l, false), rx, 29, imm8 << 2), // LWSP
            19 => try self.load16(self.memop(.l, false), ry, rx, off5 << 2),
            20 => try self.load16(self.memop(.b, false), ry, rx, off5),
            21 => try self.load16(self.memop(.w, false), ry, rx, off5 << 1),
            22 => try self.lwpc(rx, imm8 << 2),
            24 => try self.store16(.b, ry, rx, off5),
            25 => try self.store16(.w, ry, rx, off5 << 1),
            26 => try self.store16(.l, rx, 29, imm8 << 2), // SWSP
            27 => try self.store16(.l, ry, rx, off5 << 2),
            28 => {
                // RRR: ADDU, SUBU rz, rx, ry (0 and 2 are MIPS64's).
                const rz = xlat[(x >> 2) & 7];
                const o: Opcode = switch (x & 3) {
                    1 => .add,
                    3 => .sub,
                    else => return self.reserved(),
                };
                try self.setReg(rz, try self.bin(o, try self.reg(rx), try self.reg(ry)));
            },
            29 => return self.rr(x, rx, ry),
            else => return self.reserved(), // LD, SD, LWU, I64: MIPS64
        }
        return .next;
    }

    /// An EXTENDed instruction: the extend's 11 bits widen the immediate.
    fn liftM16Ext(self: *L) !Flow {
        const e = (self.w >> 16) & 0x7ff;
        const x = self.w & 0xffff;
        const rx = xlat[(x >> 8) & 7];
        const ry = xlat[(x >> 5) & 7];
        const v16 = sextN((e & 0x1f) << 11 | ((e >> 5) & 0x3f) << 5 | (x & 0x1f), 16);
        switch (x >> 11) {
            0 => try self.addiu(rx, 29, v16),
            1 => return self.addiupc(rx, v16, true),
            2 => return self.compact(null, v16 << 1),
            4, 5 => return self.compact(try self.setcond(if (x >> 11 == 4) .eq else .ne, try self.reg(rx), try self.k(0)), v16 << 1),
            6 => return self.shift16(x & 3, rx, ry, e >> 6),
            8 => {
                if ((x >> 4) & 1 != 0) return self.reserved();
                try self.addiu(ry, rx, sextN((x & 0xf) | ((e >> 4) & 0x7f) << 4 | (e & 0xf) << 11, 15));
            },
            9 => try self.addiu(rx, rx, v16),
            10 => try self.setReg(24, try self.setcond(.lt, try self.reg(rx), try self.k(v16))),
            11 => try self.setReg(24, try self.setcond(.ltu, try self.reg(rx), try self.k(v16))),
            12 => return self.group8(x, e),
            13 => try self.setReg(rx, try self.k(v16 & 0xffff)),
            14 => try self.setReg(24, try self.bin(.bit_xor, try self.reg(rx), try self.k(v16 & 0xffff))),
            16 => try self.load16(self.memop(.b, true), ry, rx, v16),
            17 => try self.load16(self.memop(.w, true), ry, rx, v16),
            18 => try self.load16(self.memop(.l, false), rx, 29, v16),
            19 => try self.load16(self.memop(.l, false), ry, rx, v16),
            20 => try self.load16(self.memop(.b, false), ry, rx, v16),
            21 => try self.load16(self.memop(.w, false), ry, rx, v16),
            22 => try self.lwpc(rx, v16),
            24 => try self.store16(.b, ry, rx, v16),
            25 => try self.store16(.w, ry, rx, v16),
            26 => try self.store16(.l, rx, 29, v16),
            27 => try self.store16(.l, ry, rx, v16),
            else => return self.reserved(),
        }
        return .next;
    }

    /// The I8 group; `e` the extend's bits, if extended.
    fn group8(self: *L, x: u32, e: ?u32) !Flow {
        const imm8 = x & 0xff;
        const ext_imm = if (e) |v| sextN((v & 0x1f) << 11 | ((v >> 5) & 0x3f) << 5 | (x & 0x1f), 16) else 0;
        switch ((x >> 8) & 7) {
            0, 1 => {
                // BTEQZ, BTNEZ.
                const c = try self.setcond(if ((x >> 8) & 1 == 0) .eq else .ne, try self.reg(24), try self.k(0));
                return self.compact(c, if (e != null) ext_imm << 1 else sextN(imm8, 8) << 1);
            },
            2 => try self.store16(.l, 31, 29, if (e != null) ext_imm else imm8 << 2), // SWRASP
            3 => try self.addiu(29, 29, if (e != null) ext_imm else sextN(imm8, 8) << 3), // ADJSP
            4 => {
                // SAVE, RESTORE.
                const xsregs, const aregs, const frame = if (e) |v|
                    .{ v >> 8, v & 0xf, (((v >> 4) & 0xf) << 4 | (x & 0xf)) << 3 }
                else
                    .{ 0, 0, if (x & 0xf == 0) 128 else (x & 0xf) << 3 };
                return self.saveRestore(x & 0x80 != 0, xsregs, aregs, x & 0x40 != 0, x & 0x20 != 0, x & 0x10 != 0, frame);
            },
            5 => {
                // MOV32R r32, rz: r32's field is split, its low bits above.
                if (e != null) return self.reserved();
                const r32 = ((x >> 3) & 3) << 3 | ((x >> 5) & 7);
                try self.setReg(r32, try self.reg(xlat[x & 7]));
            },
            7 => {
                // MOVR32 ry, r32.
                if (e != null) return self.reserved();
                try self.setReg(xlat[(x >> 5) & 7], try self.reg(x & 0x1f));
            },
            else => return self.reserved(),
        }
        return .next;
    }

    /// The RR group.
    fn rr(self: *L, x: u32, rx: u32, ry: u32) !Flow {
        const a = try self.reg(rx);
        const c = try self.reg(ry);
        switch (x & 0x1f) {
            0 => {
                // JR, JALR, JRC, JALRC: bit 7 no delay slot, bit 6 link,
                // bit 5 through ra.
                const nd = x & 0x80 != 0;
                const t = try self.regCopy(if (x & 0x20 != 0) 31 else rx);
                if (x & 0x40 != 0) try self.setReg(31, try self.k(self.pc +% 2 +% @as(u32, if (nd) 0 else 2)));
                if (!nd) return .{ .branch = .{ .target = .{ .reg = t } } };
                try self.b.mov(.i32, self.g.pc, t);
                try self.b.emit(.{ .op = .lookup_and_goto_ptr });
                return .jumped;
            },
            1 => return self.exception(Exc.bp), // SDBBP, as MIPS32's
            2 => try self.setReg(24, try self.setcond(.lt, a, c)),
            3 => try self.setReg(24, try self.setcond(.ltu, a, c)),
            4, 6, 7 => {
                // SLLV, SRLV, SRAV ry, rx: ry shifted by rx.
                const o: Opcode = switch (x & 0x1f) {
                    4 => .shl,
                    6 => .shr,
                    else => .sar,
                };
                try self.setReg(ry, try self.bin(o, c, try self.bin(.bit_and, a, try self.k(31))));
            },
            5 => return self.exception(Exc.bp),
            10 => try self.setReg(24, try self.bin(.bit_xor, a, c)), // CMP
            11 => try self.setReg(rx, try self.bin(.sub, try self.k(0), c)), // NEG
            12 => try self.setReg(rx, try self.bin(.bit_and, a, c)),
            13 => try self.setReg(rx, try self.bin(.bit_or, a, c)),
            14 => try self.setReg(rx, try self.bin(.bit_xor, a, c)),
            15 => try self.setReg(rx, try self.un(.bit_not, c)),
            16 => try self.setReg(rx, self.g.hi),
            18 => try self.setReg(rx, self.g.lo),
            17 => {
                // CNVT: ZEB, ZEH, SEB, SEH rx (by the ry field).
                const r = switch ((x >> 5) & 7) {
                    0 => try self.bin(.bit_and, a, try self.k(0xff)),
                    1 => try self.bin(.bit_and, a, try self.k(0xffff)),
                    4 => try self.un(.ext8s, a),
                    5 => try self.un(.ext16s, a),
                    else => return self.reserved(),
                };
                try self.setReg(rx, r);
            },
            24, 25 => try self.b.op2(if (x & 1 == 0) .muls2 else .mulu2, .i32, self.g.lo, self.g.hi, &.{ a, c }),
            26, 27 => try self.divide(x & 1 == 0, a, c),
            else => return self.reserved(),
        }
        return .next;
    }

    /// JAL, JALX: a 26-bit target, its high five bits in the first
    /// halfword. QEMU keeps bit 27 of the PC for JAL (a 0xf8000000 mask),
    /// so this does too. JALX goes to MIPS32 code.
    fn jal16(self: *L) !Flow {
        const h = self.w >> 16;
        const off = ((h & 0x1f) << 21 | ((h >> 5) & 0x1f) << 16 | (self.w & 0xffff)) << 2;
        const next = (self.pc & ~@as(u32, 1)) +% 4;
        const x = (h >> 10) & 1 != 0;
        const target = if (x) (next & 0xf000_0000) | off else (next & 0xf800_0000) | off | 1;
        try self.setReg(31, try self.k(self.pc +% 6));
        return .{ .branch = .{ .target = .{ .direct = target } } };
    }

    /// A compact branch: taken (`c` set, or always) to this instruction's
    /// end plus `off`, else on.
    fn compact(self: *L, c: ?TempRef, off: u32) !Flow {
        const next = self.pc +% self.size;
        if (c) |cond| {
            const no = try self.b.newLabel();
            try self.b.brcond(.i32, .eq, cond, try self.k(0), no);
            try self.exitTo(next +% off);
            try self.b.setLabel(no);
        } else {
            try self.exitTo(next +% off);
            return .jumped;
        }
        try self.exitTo(next);
        return .jumped;
    }

    fn shift16(self: *L, f: u32, rx: u32, ry: u32, amt: u32) !Flow {
        const o: Opcode = switch (f) {
            0 => .shl,
            2 => .shr,
            3 => .sar,
            else => return self.reserved(), // DSLL
        };
        try self.setReg(rx, try self.bin(o, try self.reg(ry), try self.k(amt)));
        return .next;
    }

    fn addiu(self: *L, dst: u32, src: u32, v16: u32) !void {
        try self.setReg(dst, try self.bin(.add, try self.reg(src), try self.k(v16)));
    }

    /// The base of ADDIUPC and LWPC: this instruction's word-aligned
    /// address -- in a delay slot, 2 bytes back (QEMU's pc_relative_pc).
    fn pcBase(self: *L) u32 {
        const at = (self.pc & ~@as(u32, 1)) -% @as(u32, if (self.slot != 0) 2 else 0);
        return at & ~@as(u32, 3);
    }

    fn addiupc(self: *L, rx: u32, v16: u32, extended: bool) !Flow {
        if (extended and self.slot != 0) return self.reserved();
        try self.setReg(rx, try self.k(self.pcBase() +% v16));
        return .next;
    }

    fn lwpc(self: *L, rx: u32, off: u32) !void {
        const d = try self.tmp();
        try self.b.guestLoad(.i32, d, try self.k(self.pcBase() +% off), self.memop(.l, false));
        try self.setReg(rx, d);
    }

    fn load16(self: *L, mo: MemOp, dst: u32, base: u32, off: u32) !void {
        const d = try self.tmp();
        try self.b.guestLoad(.i32, d, try self.bin(.add, try self.reg(base), try self.k(off)), mo);
        try self.setReg(dst, d);
    }

    fn store16(self: *L, size: MemOp.Size, src: u32, base: u32, off: u32) !void {
        try self.b.guestStore(.i32, try self.bin(.add, try self.reg(base), try self.k(off)), try self.reg(src), self.memop(size, false));
    }

    /// SAVE and RESTORE, access for access as QEMU's gen_mips16_save and
    /// gen_mips16_restore: the argument registers `aregs` names go above
    /// the frame (SAVE only), then ra, the extra statics (s2-s8), s1, s0
    /// and the static argument registers below sp, top down; sp moves last.
    fn saveRestore(self: *L, save: bool, xsregs: u32, aregs: u32, ra: bool, s0: bool, s1: bool, frame: u32) !Flow {
        const args: u32, const astatic: u32 = switch (aregs) {
            0 => .{ 0, 0 },
            1 => .{ 0, 1 },
            2 => .{ 0, 2 },
            3 => .{ 0, 3 },
            4 => .{ 1, 0 },
            5 => .{ 1, 1 },
            6 => .{ 1, 2 },
            7 => .{ 1, 3 },
            8 => .{ 2, 0 },
            9 => .{ 2, 1 },
            10 => .{ 2, 2 },
            11 => .{ 0, 4 },
            12 => .{ 3, 0 },
            13 => .{ 3, 1 },
            14 => .{ 4, 0 },
            // QEMU's SAVE checks first; its RESTORE has loaded the rest.
            else => .{ 0, 0xff },
        };
        if (save and astatic == 0xff) return self.reserved();
        var regs: [16]u32 = undefined;
        var n: usize = 0;
        if (ra) {
            regs[n] = 31;
            n += 1;
        }
        const xs = [7]u32{ 30, 23, 22, 21, 20, 19, 18 };
        if (xsregs > 0) for (xs[7 - xsregs ..]) |r| {
            regs[n] = r;
            n += 1;
        };
        if (s1) {
            regs[n] = 17;
            n += 1;
        }
        if (s0) {
            regs[n] = 16;
            n += 1;
        }
        if (astatic != 0xff) for (0..astatic) |i| {
            regs[n] = 7 - @as(u32, @intCast(i));
            n += 1;
        };
        const sp = try self.reg(29);
        const mo = self.memop(.l, false);
        if (save) {
            var i: u32 = args;
            while (i > 0) {
                i -= 1;
                try self.b.guestStore(.i32, try self.bin(.add, sp, try self.k(i * 4)), try self.reg(4 + i), mo);
            }
            const base = try self.local(sp);
            for (regs[0..n], 1..) |r, j| {
                try self.b.guestStore(.i32, try self.bin(.sub, base, try self.k(@intCast(j * 4))), try self.reg(r), mo);
            }
            try self.setReg(29, try self.bin(.sub, base, try self.k(frame)));
        } else {
            const top = try self.local(try self.bin(.add, sp, try self.k(frame)));
            for (regs[0..n], 1..) |r, j| {
                const d = try self.tmp();
                try self.b.guestLoad(.i32, d, try self.bin(.sub, top, try self.k(@intCast(j * 4))), mo);
                try self.setReg(r, d);
            }
            if (astatic == 0xff) return self.reserved();
            try self.setReg(29, top);
        }
        return .next;
    }

    fn ll(self: *L) !Flow {
        const a = try self.addr();
        const d = try self.tmp();
        try self.b.emit(.{ .op = .guest_ld_excl, .ty = .i32, .dst = d, .args = .{ a, .none, .none, .none }, .mem = self.memop(.l, false) });
        try self.setReg(self.rt(), d);
        return .next;
    }

    fn sc(self: *L) !Flow {
        const a = try self.addr();
        const ok = try self.tmp();
        try self.b.emit(.{ .op = .guest_st_cond, .ty = .i32, .dst = ok, .args = .{ a, try self.reg(self.rt()), .none, .none }, .mem = self.memop(.l, false) });
        try self.setReg(self.rt(), ok);
        return .next;
    }
};

test "the delay-slot predicate knows every branch and jump" {
    const t = std.testing;
    try t.expect(hasDelaySlot(0x1000_ffff)); // beq
    try t.expect(hasDelaySlot(0x0c04_0000)); // jal
    try t.expect(hasDelaySlot(0x03e0_0008)); // jr ra
    try t.expect(hasDelaySlot(0x0411_0003)); // bal
    try t.expect(!hasDelaySlot(0x2408_0001)); // addiu
    try t.expect(!hasDelaySlot(0x0000_000c)); // syscall
    try t.expect(!hasDelaySlot(0x0408_0000)); // tgei
}
