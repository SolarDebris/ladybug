//! The RISC-V lifter (RV32IMAC and RV64IMAC with Zicsr and Zifencei;
//! PLAN.md M13 RV-1, M20 RV64-1): one instruction at a time into the IR,
//! decoding as it goes; `Lifter(xlen)` is the one for each width.
//!
//! GPRs are i32 (i64) globals, x0 the constant zero. A compressed instruction is
//! expanded to the 32-bit instruction it stands for (`expand`) and lifted
//! as that, with its own length for the next pc and a link register.
//! Encodings the pinned core does not have -- F/D and their compressed
//! loads and stores, the B extensions, the other width's forms, reserved fields --
//! are illegal instructions, as QEMU's decoder has them.
//!
//! What touches the privileged state goes through helpers, and the CPU
//! decides: the CSR instructions, ECALL/EBREAK and the illegal
//! instruction exception, MRET/SRET, WFI and SFENCE.VMA. A block ends
//! after anything that may change how the next instruction translates
//! (a CSR write, FENCE.I, the trap returns).

const std = @import("std");
const ir = @import("../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const Opcode = ir.Opcode;
const MemOp = ir.MemOp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;

/// The helpers lifted RISC-V code calls, by index; the CPU supplies a
/// table in this order.
pub const HelperId = enum(u32) {
    /// (pc, cause, tval): take synchronous exception `cause` at `pc`:
    /// an illegal instruction (`tval` its bits) or EBREAK (`tval` the pc).
    /// ECALL passes `Cause.ecall_u`; the CPU adds the privilege.
    exception,
    /// (pc, word, value) -> old: a CSR instruction (`word` the instruction,
    /// `value` rs1's or the immediate). Returns what rd gets, or raises
    /// an illegal instruction.
    csr,
    /// (op, pc): MRET, SRET, WFI, SFENCE.VMA (`op` a `Sys` value).
    system,
    /// (): a block boundary a superblock trace swallowed. Touches no guest
    /// state.
    clock_sync,
    /// (raised): mstatus.FS = Dirty if `raised` is not 0 (PLAN.md M24: an
    /// instruction that wrote the F state, or raised a flag fflags lacked).
    fs_dirty,
    /// (pc, word): an illegal instruction found at run time -- QEMU's
    /// set_rounding_mode refusing a rounding mode -- which, as a CSR's
    /// refusal, the clock does not count.
    illegal_rt,
    /// (bits, is_double) -> FCLASS's mask. Pure.
    fclass,
    /// (x) -> ORC.B. Pure.
    orc_b,
    /// (a, b, kind) -> CLMUL (kind 0), CLMULH (1), CLMULR (2). Pure.
    clmul,
    /// (pc, word, addr) -> value: HLV.*/HLVX.* (PLAN.md M24 RVF-4), the
    /// access through the guest's two stages; may raise.
    hlv,
    /// (pc, word, addr, value): HSV.*.
    hsv,
};

/// The exception causes (mcause) the lifter raises.
pub const Cause = struct {
    pub const illegal: u32 = 2;
    pub const breakpoint: u32 = 3;
    /// Environment call from U-mode; S is 9, M 11.
    pub const ecall_u: u32 = 8;
};

/// The privileged instructions `HelperId.system` performs.
pub const Sys = struct {
    pub const mret: u32 = 0;
    pub const sret: u32 = 1;
    pub const wfi: u32 = 2;
    pub const sfence_vma: u32 = 3;
    /// The H extension's (PLAN.md M24 RVF-4).
    pub const hfence_vvma: u32 = 4;
    pub const hfence_gvma: u32 = 5;
};

/// Where the lifter's globals live in the CPU state.
pub const Layout = struct {
    x: u32,
    pc: u32,
    res_addr: u32,
    res_val: u32,
    /// f0-f31 (64 bits each) and fflags (32 bits, RISC-V's layout).
    f: u32 = 0,
    fflags: u32 = 0,
};

/// The block key's mode word: the privilege (0 U, 1 S, 3 M), which the
/// helpers check; on a hart with F, mstatus.FS (`MODE_FS`) and frm
/// (`MODE_FRM`), as QEMU's TB flags carry FS and its translator frm.
pub const MODE_PRIV: u64 = 3;
pub const MODE_FS_SHIFT: u6 = 2;
pub const MODE_FRM_SHIFT: u6 = 4;
/// ... and on a hart with H, V (PLAN.md M24 RVF-4): a guest's blocks are
/// not the hypervisor's, though the privilege is the same.
pub const MODE_V_SHIFT: u6 = 7;

/// The extensions beyond RV32IMAC/RV64IMAC a hart has (PLAN.md M24).
pub const Options = struct {
    f: bool = false,
    d: bool = false,
    zba: bool = false,
    zbb: bool = false,
    zbc: bool = false,
    zbs: bool = false,
    zicond: bool = false,
    /// The hypervisor extension (PLAN.md M24 RVF-4): HLV/HLVX/HSV and
    /// HFENCE decode; without it they are illegal, as before.
    h: bool = false,
};

const G = struct {
    x: [32]TempRef,
    pc: TempRef,
    res_addr: TempRef,
    res_val: TempRef,
    f: [32]TempRef,
    fflags: TempRef,
};

pub const freg_names = [32][]const u8{
    "ft0", "ft1", "ft2",  "ft3",  "ft4", "ft5", "ft6",  "ft7",
    "fs0", "fs1", "fa0",  "fa1",  "fa2", "fa3", "fa4",  "fa5",
    "fa6", "fa7", "fs2",  "fs3",  "fs4", "fs5", "fs6",  "fs7",
    "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
};

pub const reg_names = [32][]const u8{
    "zero", "ra", "sp",  "gp",  "tp", "t0", "t1", "t2",
    "s0",   "s1", "a0",  "a1",  "a2", "a3", "a4", "a5",
    "a6",   "a7", "s2",  "s3",  "s4", "s5", "s6", "s7",
    "s8",   "s9", "s10", "s11", "t3", "t4", "t5", "t6",
};

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

/// Sign-extend the low `n` bits of `x`.
fn sext(x: u32, comptime n: u6) u32 {
    const sh: u5 = @intCast(32 - n);
    return @bitCast(@as(i32, @bitCast(x << sh)) >> sh);
}

// -- the compressed instructions ---------------------------------------------

fn encI(op: u32, rd: u32, f3: u32, rs1: u32, imm: u32) u32 {
    return (imm & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op;
}

fn encR(op: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) u32 {
    return f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op;
}

fn encS(f3: u32, rs1: u32, rs2: u32, imm: u32) u32 {
    return encSop(0x23, f3, rs1, rs2, imm);
}

fn encSop(op: u32, f3: u32, rs1: u32, rs2: u32, imm: u32) u32 {
    return bits(imm, 11, 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | bits(imm, 4, 0) << 7 | op;
}

fn encB(f3: u32, rs1: u32, rs2: u32, imm: u32) u32 {
    return bit(imm, 12) << 31 | bits(imm, 10, 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 |
        bits(imm, 4, 1) << 8 | bit(imm, 11) << 7 | 0x63;
}

fn encJ(rd: u32, imm: u32) u32 {
    return bit(imm, 20) << 31 | bits(imm, 10, 1) << 21 | bit(imm, 11) << 20 | bits(imm, 19, 12) << 12 | rd << 7 | 0x6f;
}

/// C.J and C.JAL's offset.
fn cjImm(h: u32) u32 {
    const v = bit(h, 12) << 11 | bit(h, 11) << 4 | bits(h, 10, 9) << 8 | bit(h, 8) << 10 |
        bit(h, 7) << 6 | bit(h, 6) << 7 | bits(h, 5, 3) << 1 | bit(h, 2) << 5;
    return sext(v, 12);
}

/// C.BEQZ and C.BNEZ's offset.
fn cbImm(h: u32) u32 {
    const v = bit(h, 12) << 8 | bits(h, 11, 10) << 3 | bits(h, 6, 5) << 6 | bits(h, 4, 3) << 1 | bit(h, 2) << 5;
    return sext(v, 9);
}

/// The 32-bit instruction compressed instruction `h` stands for on RV32,
/// or null if `h` is illegal there.
pub fn expand(h: u32) ?u32 {
    return expandX(32, h);
}

/// ... on an `xlen`-bit core without F or D (Zca only, no Zcb). RV64 has
/// C.LD/C.SD/C.LDSP/C.SDSP where RV32 has the F forms, C.ADDIW where
/// RV32 has C.JAL, C.ADDW/C.SUBW, and six-bit shift amounts.
pub fn expandX(comptime xlen: u8, h: u32) ?u32 {
    return expandExt(xlen, h, .{});
}

/// ... on a hart with `opts`' extensions: with D, C.FLD/C.FSD/C.FLDSP/
/// C.FSDSP; with F on RV32, C.FLW/C.FSW/C.FLWSP/C.FSWSP (PLAN.md M24).
pub fn expandExt(comptime xlen: u8, h: u32, opts: Options) ?u32 {
    const rv64 = xlen == 64;
    const f3 = bits(h, 15, 13);
    const rdp = bits(h, 4, 2) + 8; // rd' / rs2'
    const rs1p = bits(h, 9, 7) + 8; // rs1' / rd'
    const rd = bits(h, 11, 7);
    const rs2 = bits(h, 6, 2);
    const imm6 = sext(bit(h, 12) << 5 | bits(h, 6, 2), 6);
    // A shift amount: shamt[5] is RV64's (RV32 reserves it).
    const shamt = bit(h, 12) << 5 | rs2;
    switch (h & 3) {
        0 => switch (f3) {
            0 => {
                // C.ADDI4SPN; nzuimm 0 (and the all-zero halfword) is illegal.
                const u = bits(h, 12, 11) << 4 | bits(h, 10, 7) << 6 | bit(h, 6) << 2 | bit(h, 5) << 3;
                if (u == 0) return null;
                return encI(0x13, rdp, 0, 2, u);
            },
            2, 6 => {
                // C.LW, C.SW.
                const u = bits(h, 12, 10) << 3 | bit(h, 6) << 2 | bit(h, 5) << 6;
                return if (f3 == 2) encI(0x03, rdp, 2, rs1p, u) else encS(2, rs1p, rdp, u);
            },
            3, 7 => {
                // C.LD, C.SD; RV32's C.FLW, C.FSW.
                if (!rv64) {
                    if (!opts.f) return null;
                    const u = bits(h, 12, 10) << 3 | bit(h, 6) << 2 | bit(h, 5) << 6;
                    return if (f3 == 3) encI(0x07, rdp, 2, rs1p, u) else encSop(0x27, 2, rs1p, rdp, u);
                }
                const u = bits(h, 12, 10) << 3 | bits(h, 6, 5) << 6;
                return if (f3 == 3) encI(0x03, rdp, 3, rs1p, u) else encS(3, rs1p, rdp, u);
            },
            1, 5 => {
                // C.FLD, C.FSD.
                if (!opts.d) return null;
                const u = bits(h, 12, 10) << 3 | bits(h, 6, 5) << 6;
                return if (f3 == 1) encI(0x07, rdp, 3, rs1p, u) else encSop(0x27, 3, rs1p, rdp, u);
            },
            else => return null,
        },
        1 => switch (f3) {
            0 => return encI(0x13, rd, 0, rd, imm6), // C.ADDI (C.NOP)
            1 => {
                if (!rv64) return encJ(1, cjImm(h)); // C.JAL
                // C.ADDIW; rd 0 is reserved.
                if (rd == 0) return null;
                return encI(0x1b, rd, 0, rd, imm6);
            },
            2 => return encI(0x13, rd, 0, 0, imm6), // C.LI
            3 => {
                if (rd == 2) {
                    // C.ADDI16SP.
                    const v = bit(h, 12) << 9 | bit(h, 6) << 4 | bit(h, 5) << 6 | bits(h, 4, 3) << 7 | bit(h, 2) << 5;
                    if (v == 0) return null;
                    return encI(0x13, 2, 0, 2, sext(v, 10));
                }
                // C.LUI.
                if (imm6 == 0) return null;
                return (imm6 << 12) | rd << 7 | 0x37;
            },
            4 => switch (bits(h, 11, 10)) {
                0, 1 => {
                    // C.SRLI, C.SRAI: shamt[5] must be clear on RV32.
                    if (!rv64 and bit(h, 12) != 0) return null;
                    const f7: u32 = if (bits(h, 11, 10) == 1) 0x20 else 0;
                    return encI(0x13, rs1p, 5, rs1p, f7 << 5 | shamt);
                },
                2 => return encI(0x13, rs1p, 7, rs1p, imm6), // C.ANDI
                else => {
                    if (bit(h, 12) != 0) {
                        // RV64's C.SUBW and C.ADDW.
                        if (!rv64) return null;
                        return switch (bits(h, 6, 5)) {
                            0 => encR(0x3b, rs1p, 0, rs1p, rdp, 0x20),
                            1 => encR(0x3b, rs1p, 0, rs1p, rdp, 0),
                            else => null,
                        };
                    }
                    return switch (bits(h, 6, 5)) {
                        0 => encR(0x33, rs1p, 0, rs1p, rdp, 0x20), // C.SUB
                        1 => encR(0x33, rs1p, 4, rs1p, rdp, 0), // C.XOR
                        2 => encR(0x33, rs1p, 6, rs1p, rdp, 0), // C.OR
                        else => encR(0x33, rs1p, 7, rs1p, rdp, 0), // C.AND
                    };
                },
            },
            5 => return encJ(0, cjImm(h)), // C.J
            6 => return encB(0, rs1p, 0, cbImm(h)), // C.BEQZ
            else => return encB(1, rs1p, 0, cbImm(h)), // C.BNEZ
        },
        2 => switch (f3) {
            0 => {
                // C.SLLI.
                if (!rv64 and bit(h, 12) != 0) return null;
                return encI(0x13, rd, 1, rd, shamt);
            },
            2 => {
                // C.LWSP; rd 0 is reserved.
                if (rd == 0) return null;
                const u = bit(h, 12) << 5 | bits(h, 6, 4) << 2 | bits(h, 3, 2) << 6;
                return encI(0x03, rd, 2, 2, u);
            },
            1 => {
                // C.FLDSP (any fd).
                if (!opts.d) return null;
                const u = bit(h, 12) << 5 | bits(h, 6, 5) << 3 | bits(h, 4, 2) << 6;
                return encI(0x07, rd, 3, 2, u);
            },
            3 => {
                // C.LDSP (rd 0 reserved); RV32's C.FLWSP (any fd).
                if (!rv64) {
                    if (!opts.f) return null;
                    const u = bit(h, 12) << 5 | bits(h, 6, 4) << 2 | bits(h, 3, 2) << 6;
                    return encI(0x07, rd, 2, 2, u);
                }
                if (rd == 0) return null;
                const u = bit(h, 12) << 5 | bits(h, 6, 5) << 3 | bits(h, 4, 2) << 6;
                return encI(0x03, rd, 3, 2, u);
            },
            5 => {
                // C.FSDSP.
                if (!opts.d) return null;
                const u = bits(h, 12, 10) << 3 | bits(h, 9, 7) << 6;
                return encSop(0x27, 3, 2, rs2, u);
            },
            4 => {
                if (bit(h, 12) == 0) {
                    if (rs2 == 0) {
                        // C.JR; rs1 0 is reserved.
                        if (rd == 0) return null;
                        return encI(0x67, 0, 0, rd, 0);
                    }
                    return encR(0x33, rd, 0, 0, rs2, 0); // C.MV
                }
                if (rs2 == 0) {
                    if (rd == 0) return 0x0010_0073; // C.EBREAK
                    return encI(0x67, 1, 0, rd, 0); // C.JALR
                }
                return encR(0x33, rd, 0, rd, rs2, 0); // C.ADD
            },
            6 => {
                // C.SWSP.
                const u = bits(h, 12, 9) << 2 | bits(h, 8, 7) << 6;
                return encS(2, 2, rs2, u);
            },
            7 => {
                // C.SDSP; RV32's C.FSWSP.
                if (!rv64) {
                    if (!opts.f) return null;
                    const u = bits(h, 12, 9) << 2 | bits(h, 8, 7) << 6;
                    return encSop(0x27, 2, 2, rs2, u);
                }
                const u = bits(h, 12, 10) << 3 | bits(h, 9, 7) << 6;
                return encS(3, 2, rs2, u);
            },
            else => return null,
        },
        else => unreachable,
    }
}

// -- translation --------------------------------------------------------------

/// An instruction as fetched: the 32-bit word (a compressed one expanded,
/// or null if it has no expansion), its bits as fetched, and its length.
const Insn = struct { w: ?u32, raw: u32, size: u32 };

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

const Flow = enum {
    /// Fall through to the next instruction.
    next,
    /// The instruction left the block itself.
    jumped,
    /// End the block after this instruction (state the next one's
    /// translation depends on changed).
    end,
};

/// Lift an RV32 block (`Lifter(32).translate`).
pub fn translate(space: *AddressSpace, layout: Layout, opts: Options, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    return Lifter(32).translate(space, layout, opts, start, mode, max_insns, b);
}

/// The lifter for an `xlen`-bit hart (32 or 64): GPRs and the pc are
/// i32 or i64 globals; RV64's W instructions compute in 64 bits and
/// sign-extend the low word.
pub fn Lifter(comptime xlen: u8) type {
    comptime std.debug.assert(xlen == 32 or xlen == 64);
    return struct {
        const rv64 = xlen == 64;
        /// A register's value.
        pub const W = if (rv64) u64 else u32;
        const SW = if (rv64) i64 else i32;
        /// The IR type of a register.
        const T: ir.Type = if (rv64) .i64 else .i32;

        /// `v`, a 32-bit value, sign-extended to a register's width.
        fn sx(v: u32) W {
            return @bitCast(@as(SW, @as(i32, @bitCast(v))));
        }

        fn globals(b: *Block, l: Layout, opts: Options) !G {
            var g: G = undefined;
            g.x[0] = .none;
            for (1..32) |i| g.x[i] = try b.addGlobal(reg_names[i], T, l.x + @as(u32, @intCast(i)) * (xlen / 8));
            g.pc = try b.addGlobal("pc", T, l.pc);
            g.res_addr = try b.addGlobal("res_addr", T, l.res_addr);
            g.res_val = try b.addGlobal("res_val", T, l.res_val);
            // The F state only on a hart with it: other blocks are as before.
            g.f = @splat(.none);
            g.fflags = .none;
            if (opts.f) {
                for (0..32) |i| g.f[i] = try b.addGlobal(freg_names[i], .i64, l.f + @as(u32, @intCast(i)) * 8);
                g.fflags = try b.addGlobal("fflags", .i32, l.fflags);
            }
            return g;
        }

        /// Fetch the instruction at `pc`; on a fault `space.last_fault` says
        /// where (for a 32-bit instruction whose second half faults, the second
        /// half's address), and `SecondHalf` that only that half did.
        fn fetchInsn(space: *AddressSpace, pc: W, opts: Options) error{ Fault, SecondHalf }!Insn {
            const lo: u32 = @truncate(space.fetch(pc, 2, .little) catch return error.Fault);
            if (lo & 3 != 3) return .{ .w = expandExt(xlen, lo, opts), .raw = lo, .size = 2 };
            const hi: u32 = @truncate(space.fetch(pc +% 2, 2, .little) catch return error.SecondHalf);
            const w = hi << 16 | lo;
            // 48-bit and longer encodings: none on this core.
            return .{ .w = if (lo & 0x1c == 0x1c) null else w, .raw = w, .size = 4 };
        }

        /// Lift a block of instructions starting at `start`. A block ends at a
        /// jump or branch, after `max_insns`, and before an instruction that
        /// starts on the next page (as QEMU's TBs do).
        pub fn translate(space: *AddressSpace, layout: Layout, opts: Options, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
            const g = try globals(b, layout, opts);
            const first: W = @truncate(start);
            var pc: W = first;
            var n: u32 = 0;
            // FS marked Dirty by an instruction of this block already.
            var marked = false;
            while (n < max_insns) {
                if (n > 0 and (pc ^ first) & ~@as(W, 0xfff) != 0) break;
                const in = fetchInsn(space, pc, opts) catch |e| {
                    // A 32-bit instruction whose second half is on a page that
                    // faults: QEMU takes the fault translating the block, before
                    // any of it runs -- here too, at the block's start.
                    if (n == 0 or e == error.SecondHalf) return TranslateError.FetchFault;
                    break;
                };
                try b.insnStart(pc, 0);
                n += 1;
                var l = L{
                    .b = b,
                    .g = &g,
                    .pc = pc,
                    .raw = in.raw,
                    .size = in.size,
                    .priv = @truncate(mode & MODE_PRIV),
                    .opts = opts,
                    .fs = @truncate(mode >> MODE_FS_SHIFT),
                    .frm = @truncate(mode >> MODE_FRM_SHIFT),
                    .marked = &marked,
                    .parallel = space.schedule.parallel(),
                };
                const f = if (in.w) |w| blk: {
                    l.w = w;
                    break :blk try l.liftOne();
                } else try l.illegal();
                switch (f) {
                    .next => {},
                    .jumped => {
                        b.pc_end = pc +% in.size;
                        return;
                    },
                    .end => {
                        try b.movi(T, g.pc, pc +% in.size);
                        try b.exitTb(0);
                        b.pc_end = pc +% in.size;
                        return;
                    },
                }
                pc +%= in.size;
            }
            try b.movi(T, g.pc, pc);
            try gotoTb(b);
            b.pc_end = pc;
        }

        const L = struct {
            b: *Block,
            g: *const G,
            pc: W,
            /// The instruction as a 32-bit one (a compressed one expanded).
            w: u32 = 0,
            /// Its bits as fetched, for an illegal instruction's mtval.
            raw: u32,
            /// 2 or 4.
            size: u32,
            priv: u2,
            opts: Options = .{},
            /// mstatus.FS and frm, from the block's key.
            fs: u2 = 0,
            frm: u3 = 0,
            marked: *bool = undefined,
            /// Other harts run on other host threads (PLAN.md M32 SP-6):
            /// an AMO is a compare-and-swap loop, never a load and a store
            /// another hart's AMO could come between.
            parallel: bool = false,

            // -- temps and constants ---------------------------------------------

            fn k(self: *L, v: W) !TempRef {
                return self.b.constant(T, v);
            }

            fn tmp(self: *L) !TempRef {
                return self.b.newTemp(T);
            }

            fn bin(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.binop(o, T, d, a, x);
                return d;
            }

            fn un(self: *L, o: Opcode, a: TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.unop(o, T, d, a);
                return d;
            }

            /// `v` in a local: a value that must outlive a label (a temp dies at
            /// one).
            fn local(self: *L, v: TempRef) !TempRef {
                const d = try self.b.newLocal(T);
                try self.b.mov(T, d, v);
                return d;
            }

            fn setcond(self: *L, cc: ir.Cond, a: TempRef, x: TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.setcond(T, cc, d, a, x);
                return d;
            }

            fn movcond(self: *L, cc: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.movcond(T, cc, d, a, x, yes, no);
                return d;
            }

            fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef) !void {
                try self.b.callHelper(@intFromEnum(id), T, dst, args, .{});
            }

            // -- registers and fields -------------------------------------------------

            fn reg(self: *L, n: u32) !TempRef {
                if (n == 0) return self.k(0);
                return self.g.x[n];
            }

            fn setReg(self: *L, n: u32, v: TempRef) !void {
                if (n == 0) return;
                try self.b.mov(T, self.g.x[n], v);
            }

            fn rd(self: *L) u32 {
                return bits(self.w, 11, 7);
            }
            fn rs1(self: *L) u32 {
                return bits(self.w, 19, 15);
            }
            fn rs2(self: *L) u32 {
                return bits(self.w, 24, 20);
            }
            fn funct3(self: *L) u32 {
                return bits(self.w, 14, 12);
            }
            fn funct7(self: *L) u32 {
                return self.w >> 25;
            }
            fn immI(self: *L) W {
                return sx(sext(self.w >> 20, 12));
            }
            fn immS(self: *L) W {
                return sx(sext(bits(self.w, 31, 25) << 5 | bits(self.w, 11, 7), 12));
            }
            fn immB(self: *L) W {
                const w = self.w;
                return sx(sext(bit(w, 31) << 12 | bit(w, 7) << 11 | bits(w, 30, 25) << 5 | bits(w, 11, 8) << 1, 13));
            }
            fn immJ(self: *L) W {
                const w = self.w;
                return sx(sext(bit(w, 31) << 20 | bits(w, 19, 12) << 12 | bit(w, 20) << 11 | bits(w, 30, 21) << 1, 21));
            }
            fn immU(self: *L) W {
                return sx(self.w & 0xffff_f000);
            }

            // -- exits ------------------------------------------------------------

            /// Raise exception `cause` at this instruction.
            fn exception(self: *L, cause: u32, tval: W) !Flow {
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(cause), try self.k(tval) });
                try self.b.exitTb(0);
                return .jumped;
            }

            fn illegal(self: *L) !Flow {
                return self.exception(Cause.illegal, self.raw);
            }

            fn exitTo(self: *L, target: W) !void {
                try self.b.movi(T, self.g.pc, target);
                try gotoTb(self.b);
            }

            // -- dispatch -----------------------------------------------------------

            pub fn liftOne(self: *L) !Flow {
                return switch (self.w & 0x7f) {
                    0x37 => {
                        // LUI.
                        try self.setReg(self.rd(), try self.k(self.immU()));
                        return .next;
                    },
                    0x17 => {
                        // AUIPC.
                        try self.setReg(self.rd(), try self.k(self.pc +% self.immU()));
                        return .next;
                    },
                    0x6f => {
                        // JAL.
                        try self.setReg(self.rd(), try self.k(self.pc +% self.size));
                        try self.exitTo(self.pc +% self.immJ());
                        return .jumped;
                    },
                    0x67 => self.jalr(),
                    0x63 => self.branch(),
                    0x03 => self.load(),
                    0x23 => self.store(),
                    0x13 => self.opImm(),
                    0x33 => self.op(),
                    0x1b => if (rv64) self.opImm32() else self.illegal(),
                    0x3b => if (rv64) self.op32() else self.illegal(),
                    0x0f => self.miscMem(),
                    0x73 => self.system(),
                    0x2f => self.amo(),
                    0x07 => self.fpLoad(),
                    0x27 => self.fpStore(),
                    0x43, 0x47, 0x4b, 0x4f => self.fpFused(),
                    0x53 => self.opFp(),
                    else => self.illegal(),
                };
            }

            fn jalr(self: *L) !Flow {
                if (self.funct3() != 0) return self.illegal();
                // The target before the link: rd may be rs1.
                const t = try self.bin(.bit_and, try self.bin(.add, try self.reg(self.rs1()), try self.k(self.immI())), try self.k(~@as(W, 1)));
                try self.b.mov(T, self.g.pc, t);
                try self.setReg(self.rd(), try self.k(self.pc +% self.size));
                try self.b.emit(.{ .op = .lookup_and_goto_ptr });
                return .jumped;
            }

            fn branch(self: *L) !Flow {
                const cc: ir.Cond = switch (self.funct3()) {
                    0 => .eq,
                    1 => .ne,
                    4 => .lt,
                    5 => .ge,
                    6 => .ltu,
                    7 => .geu,
                    else => return self.illegal(),
                };
                const taken = try self.b.newLabel();
                try self.b.brcond(T, cc, try self.reg(self.rs1()), try self.reg(self.rs2()), taken);
                try self.exitTo(self.pc +% self.size);
                try self.b.setLabel(taken);
                try self.exitTo(self.pc +% self.immB());
                return .jumped;
            }

            // -- loads and stores ---------------------------------------------------

            fn memop(size: MemOp.Size, signed: bool) MemOp {
                return .{ .size = size, .signed = signed, .endian = .little };
            }

            fn addr(self: *L, off: W) !TempRef {
                if (self.rs1() == 0) return self.k(off);
                return self.bin(.add, try self.reg(self.rs1()), try self.k(off));
            }

            fn load(self: *L) !Flow {
                const mo: MemOp = switch (self.funct3()) {
                    0 => memop(.b, true),
                    1 => memop(.w, true),
                    2 => memop(.l, rv64), // LW sign-extends on RV64
                    3 => if (rv64) memop(.q, false) else return self.illegal(), // LD
                    4 => memop(.b, false),
                    5 => memop(.w, false),
                    6 => if (rv64) memop(.l, false) else return self.illegal(), // LWU
                    else => return self.illegal(),
                };
                const d = try self.tmp();
                try self.b.guestLoad(T, d, try self.addr(self.immI()), mo);
                try self.setReg(self.rd(), d);
                return .next;
            }

            fn store(self: *L) !Flow {
                const mo: MemOp = switch (self.funct3()) {
                    0 => memop(.b, false),
                    1 => memop(.w, false),
                    2 => memop(.l, false),
                    3 => if (rv64) memop(.q, false) else return self.illegal(), // SD
                    else => return self.illegal(),
                };
                try self.b.guestStore(T, try self.addr(self.immS()), try self.reg(self.rs2()), mo);
                return .next;
            }

            // -- arithmetic -----------------------------------------------------------

            fn opImm(self: *L) !Flow {
                const a = try self.reg(self.rs1());
                const imm = self.immI();
                const f3 = self.funct3();
                // The shifts: funct7 0 (SRAI 0x20) with shamt[5] clear on
                // RV32; on RV64 funct6 0 (SRAI 0x10) and a six-bit shamt.
                const shamt = try self.k(imm & (xlen - 1));
                const f = if (rv64) self.w >> 26 else self.funct7();
                const sra: u32 = if (rv64) 0x10 else 0x20;
                const r = switch (f3) {
                    0 => try self.bin(.add, a, try self.k(imm)),
                    2 => try self.setcond(.lt, a, try self.k(imm)),
                    3 => try self.setcond(.ltu, a, try self.k(imm)),
                    4 => try self.bin(.bit_xor, a, try self.k(imm)),
                    6 => try self.bin(.bit_or, a, try self.k(imm)),
                    7 => try self.bin(.bit_and, a, try self.k(imm)),
                    1 => if (f == 0) try self.bin(.shl, a, shamt) else (try self.bitImm(a)) orelse return self.illegal(),
                    else => if (f == 0)
                        try self.bin(.shr, a, shamt)
                    else if (f == sra)
                        try self.bin(.sar, a, shamt)
                    else
                        (try self.bitImm(a)) orelse return self.illegal(),
                };
                try self.setReg(self.rd(), r);
                return .next;
            }

            fn op(self: *L) !Flow {
                const a = try self.reg(self.rs1());
                const c = try self.reg(self.rs2());
                const f3 = self.funct3();
                const r = switch (self.funct7()) {
                    0 => switch (f3) {
                        0 => try self.bin(.add, a, c),
                        1 => try self.bin(.shl, a, try self.bin(.bit_and, c, try self.k(xlen - 1))),
                        2 => try self.setcond(.lt, a, c),
                        3 => try self.setcond(.ltu, a, c),
                        4 => try self.bin(.bit_xor, a, c),
                        5 => try self.bin(.shr, a, try self.bin(.bit_and, c, try self.k(xlen - 1))),
                        6 => try self.bin(.bit_or, a, c),
                        else => try self.bin(.bit_and, a, c),
                    },
                    0x20 => switch (f3) {
                        0 => try self.bin(.sub, a, c),
                        5 => try self.bin(.sar, a, try self.bin(.bit_and, c, try self.k(xlen - 1))),
                        // Zbb's ANDN, ORN, XNOR.
                        7 => if (self.opts.zbb) try self.bin(.bit_andc, a, c) else return self.illegal(),
                        6 => if (self.opts.zbb) try self.bin(.bit_orc, a, c) else return self.illegal(),
                        4 => if (self.opts.zbb) try self.un(.bit_not, try self.bin(.bit_xor, a, c)) else return self.illegal(),
                        else => return self.illegal(),
                    },
                    1 => try self.mulDiv(f3, a, c),
                    else => (try self.bitOp(a, c)) orelse return self.illegal(),
                };
                try self.setReg(self.rd(), r);
                return .next;
            }

            // -- Zba, Zbb, Zbc, Zbs, Zicond (PLAN.md M24) ---------------------------

            /// A shift amount: `c`'s low log2(XLEN) bits.
            fn shamtOf(self: *L, c: TempRef) !TempRef {
                return self.bin(.bit_and, c, try self.k(xlen - 1));
            }

            /// 1 << (c mod XLEN): Zbs's bit.
            fn bitMask(self: *L, c: TempRef) !TempRef {
                return self.bin(.shl, try self.k(1), try self.shamtOf(c));
            }

            fn helper1(self: *L, id: HelperId, args: []const TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.callHelper(@intFromEnum(id), T, d, args, pure);
                return d;
            }

            /// OP with the B parts' and Zicond's funct7s; null if not one.
            fn bitOp(self: *L, a: TempRef, c: TempRef) !?TempRef {
                const f3 = self.funct3();
                const o = self.opts;
                const zero = try self.k(0);
                return switch (self.funct7()) {
                    // SH1ADD, SH2ADD, SH3ADD.
                    0x10 => if (o.zba and (f3 == 2 or f3 == 4 or f3 == 6))
                        try self.bin(.add, try self.bin(.shl, a, try self.k(f3 >> 1)), c)
                    else
                        null,
                    0x05 => switch (f3) {
                        4 => if (o.zbb) try self.movcond(.lt, a, c, a, c) else null, // MIN
                        5 => if (o.zbb) try self.movcond(.ltu, a, c, a, c) else null, // MINU
                        6 => if (o.zbb) try self.movcond(.gt, a, c, a, c) else null, // MAX
                        7 => if (o.zbb) try self.movcond(.gtu, a, c, a, c) else null, // MAXU
                        // CLMUL, CLMULR, CLMULH.
                        1 => if (o.zbc) try self.helper1(.clmul, &.{ a, c, try self.k(0) }) else null,
                        2 => if (o.zbc) try self.helper1(.clmul, &.{ a, c, try self.k(2) }) else null,
                        3 => if (o.zbc) try self.helper1(.clmul, &.{ a, c, try self.k(1) }) else null,
                        else => null,
                    },
                    0x30 => switch (f3) {
                        1 => if (o.zbb) try self.bin(.rotl, a, try self.shamtOf(c)) else null, // ROL
                        5 => if (o.zbb) try self.bin(.rotr, a, try self.shamtOf(c)) else null, // ROR
                        else => null,
                    },
                    // RV32's ZEXT.H (PACK with rs2 0; PACK itself is Zbkb's).
                    0x04 => if (o.zbb and !rv64 and f3 == 4 and self.rs2() == 0) try self.un(.ext16u, a) else null,
                    0x24 => switch (f3) {
                        1 => if (o.zbs) try self.bin(.bit_andc, a, try self.bitMask(c)) else null, // BCLR
                        5 => if (o.zbs) try self.bin(.bit_and, try self.bin(.shr, a, try self.shamtOf(c)), try self.k(1)) else null, // BEXT
                        else => null,
                    },
                    0x34 => if (o.zbs and f3 == 1) try self.bin(.bit_xor, a, try self.bitMask(c)) else null, // BINV
                    0x14 => if (o.zbs and f3 == 1) try self.bin(.bit_or, a, try self.bitMask(c)) else null, // BSET
                    0x07 => switch (f3) {
                        5 => if (o.zicond) try self.movcond(.eq, c, zero, zero, a) else null, // CZERO.EQZ
                        7 => if (o.zicond) try self.movcond(.ne, c, zero, zero, a) else null, // CZERO.NEZ
                        else => null,
                    },
                    else => null,
                };
            }

            /// OP-IMM's B forms (funct3 1 and 5 past the base shifts); null if
            /// not one. Shift amounts are XLEN's (six bits on RV64).
            fn bitImm(self: *L, a: TempRef) !?TempRef {
                const f3 = self.funct3();
                const o = self.opts;
                const imm12 = self.w >> 20;
                if (f3 == 1 and o.zbb) switch (imm12) {
                    0x600 => return try self.un(.clz, a),
                    0x601 => return try self.un(.ctz, a),
                    0x602 => return try self.un(.ctpop, a),
                    0x604 => return try self.un(.ext8s, a),
                    0x605 => return try self.un(.ext16s, a),
                    else => {},
                };
                if (f3 == 5 and o.zbb) {
                    if (imm12 == 0x287) return try self.helper1(.orc_b, &.{a}); // ORC.B
                    if (imm12 == (if (rv64) 0x6b8 else 0x698)) return try self.un(if (rv64) .bswap64 else .bswap32, a); // REV8
                }
                // The shift-immediate forms: bits 31:27 say which; the shamt
                // must be below XLEN.
                const hi = self.w >> 26;
                if (if (rv64) hi & 1 != 0 else bits(self.w, 26, 25) != 0) return null;
                const sh = try self.k(if (rv64) bits(self.w, 25, 20) else bits(self.w, 24, 20));
                const one = try self.k(1);
                return switch (self.w >> 27) {
                    0x0c => if (f3 == 5 and o.zbb) try self.bin(.rotr, a, sh) else null, // RORI
                    0x09 => if (!o.zbs) null else if (f3 == 1)
                        try self.bin(.bit_andc, a, try self.bin(.shl, one, sh)) // BCLRI
                    else
                        try self.bin(.bit_and, try self.bin(.shr, a, sh), one), // BEXTI
                    0x0d => if (f3 == 1 and o.zbs) try self.bin(.bit_xor, a, try self.bin(.shl, one, sh)) else null, // BINVI
                    0x05 => if (f3 == 1 and o.zbs) try self.bin(.bit_or, a, try self.bin(.shl, one, sh)) else null, // BSETI
                    else => null,
                };
            }

            /// RV64's word value as 32 bits (i32).
            fn low32(self: *L, v: TempRef) !TempRef {
                return self.unT(.i32, .extrl_i64_i32, v);
            }

            /// RV64's word result: the low 32 bits of `v`, sign-extended.
            fn word(self: *L, v: TempRef) !TempRef {
                return self.un(.ext32s, v);
            }

            /// RV64's ADDIW, SLLIW, SRLIW, SRAIW (shamt[5] reserved).
            fn opImm32(self: *L) !Flow {
                const a = try self.reg(self.rs1());
                const imm = self.immI();
                const shamt = try self.k(imm & 31);
                const f7 = self.funct7();
                const o = self.opts;
                const r = switch (self.funct3()) {
                    0 => try self.word(try self.bin(.add, a, try self.k(imm))),
                    1 => if (f7 == 0)
                        try self.word(try self.bin(.shl, a, shamt))
                    else if (f7 == 0x30 and o.zbb) switch (self.rs2()) {
                        // CLZW, CTZW, CPOPW: on the low word.
                        0 => try self.un(.clz, try self.bin(.bit_or, try self.bin(.shl, a, try self.k(32)), try self.k(0x8000_0000))),
                        1 => try self.un(.ctz, try self.bin(.bit_or, a, try self.k(0x1_0000_0000))),
                        2 => try self.un(.ctpop, try self.un(.ext32u, a)),
                        else => return self.illegal(),
                    } else if (self.w >> 26 == 0x02 and o.zba)
                        // SLLI.UW (a six-bit shamt).
                        try self.bin(.shl, try self.un(.ext32u, a), try self.k(bits(self.w, 25, 20)))
                    else
                        return self.illegal(),
                    5 => switch (f7) {
                        0 => try self.word(try self.bin(.shr, try self.un(.ext32u, a), shamt)),
                        0x20 => try self.bin(.sar, try self.word(a), shamt),
                        // RORIW.
                        0x30 => if (o.zbb) try self.unT(.i64, .ext_i32_i64, try self.binT(.i32, .rotr, try self.low32(a), try self.kT(.i32, self.rs2()))) else return self.illegal(),
                        else => return self.illegal(),
                    },
                    else => return self.illegal(),
                };
                try self.setReg(self.rd(), r);
                return .next;
            }

            /// RV64's OP-32: ADDW, SUBW, SLLW, SRLW, SRAW, and M's W forms.
            fn op32(self: *L) !Flow {
                const a = try self.reg(self.rs1());
                const c = try self.reg(self.rs2());
                const f3 = self.funct3();
                const r = switch (self.funct7()) {
                    0 => switch (f3) {
                        0 => try self.word(try self.bin(.add, a, c)),
                        1 => try self.word(try self.bin(.shl, a, try self.bin(.bit_and, c, try self.k(31)))),
                        5 => try self.word(try self.bin(.shr, try self.un(.ext32u, a), try self.bin(.bit_and, c, try self.k(31)))),
                        else => return self.illegal(),
                    },
                    0x20 => switch (f3) {
                        0 => try self.word(try self.bin(.sub, a, c)),
                        5 => try self.bin(.sar, try self.word(a), try self.bin(.bit_and, c, try self.k(31))),
                        else => return self.illegal(),
                    },
                    // ADD.UW, ZEXT.H (RV64's encoding; PACKW is Zbkb's).
                    0x04 => if (f3 == 0 and self.opts.zba)
                        try self.bin(.add, try self.un(.ext32u, a), c)
                    else if (f3 == 4 and self.rs2() == 0 and self.opts.zbb)
                        try self.un(.ext16u, a)
                    else
                        return self.illegal(),
                    // SH1ADD.UW, SH2ADD.UW, SH3ADD.UW.
                    0x10 => if (self.opts.zba and (f3 == 2 or f3 == 4 or f3 == 6))
                        try self.bin(.add, try self.bin(.shl, try self.un(.ext32u, a), try self.k(f3 >> 1)), c)
                    else
                        return self.illegal(),
                    // ROLW, RORW: on the low word, sign-extended.
                    0x30 => if (self.opts.zbb and (f3 == 1 or f3 == 5))
                        try self.unT(.i64, .ext_i32_i64, try self.binT(.i32, if (f3 == 1) .rotl else .rotr, try self.low32(a), try self.binT(.i32, .bit_and, try self.low32(c), try self.kT(.i32, 31))))
                    else
                        return self.illegal(),
                    1 => switch (f3) {
                        0 => try self.word(try self.bin(.mul, a, c)),
                        4, 5, 6, 7 => blk: {
                            // In 64 bits on the words extended as the
                            // operation reads them, which cannot overflow:
                            // -2^31 / -1 is 2^31, whose low word is the
                            // dividend RV64 wants.
                            const signed = f3 == 4 or f3 == 6;
                            const ext: Opcode = if (signed) .ext32s else .ext32u;
                            break :blk try self.word(try self.divRem(f3, try self.un(ext, a), try self.un(ext, c), false));
                        },
                        else => return self.illegal(),
                    },
                    else => return self.illegal(),
                };
                try self.setReg(self.rd(), r);
                return .next;
            }

            /// The M extension. Division by zero gives all ones (DIV, DIVU) and
            /// the dividend (REM, REMU); the one signed overflow, the most
            /// negative value / -1, gives the dividend and a remainder of 0 --
            /// no traps.
            fn mulDiv(self: *L, f3: u32, a: TempRef, c: TempRef) !TempRef {
                if (f3 < 4) {
                    const lo = try self.tmp();
                    const hi = try self.tmp();
                    switch (f3) {
                        0 => {
                            try self.b.binop(.mul, T, lo, a, c);
                            return lo;
                        },
                        1 => try self.b.op2(.muls2, T, lo, hi, &.{ a, c }),
                        3 => try self.b.op2(.mulu2, T, lo, hi, &.{ a, c }),
                        else => {
                            // MULHSU: the unsigned high half, less rs2 if rs1 is
                            // negative.
                            try self.b.op2(.mulu2, T, lo, hi, &.{ a, c });
                            const neg = try self.bin(.sar, a, try self.k(xlen - 1));
                            return self.bin(.sub, hi, try self.bin(.bit_and, neg, c));
                        },
                    }
                    return hi;
                }
                return self.divRem(f3, a, c, true);
            }

            /// DIV(U)/REM(U) (`f3` 4-7); `overflow`: the signed overflow can
            /// happen (it cannot for RV64's W forms, done in 64 bits).
            fn divRem(self: *L, f3: u32, a: TempRef, c: TempRef, overflow: bool) !TempRef {
                const signed = f3 == 4 or f3 == 6;
                const zero = try self.k(0);
                const by_zero = try self.setcond(.eq, c, zero);
                var bad = by_zero;
                if (signed and overflow) {
                    const min: W = @as(W, 1) << (xlen - 1);
                    const ov = try self.bin(.bit_and, try self.setcond(.eq, a, try self.k(min)), try self.setcond(.eq, c, try self.k(~@as(W, 0))));
                    bad = try self.bin(.bit_or, bad, ov);
                }
                // A safe divisor; the results for the special cases are chosen after.
                const div = try self.movcond(.ne, bad, zero, try self.k(1), c);
                if (f3 == 4 or f3 == 5) {
                    // DIV, DIVU: by zero, all ones; the overflow divides by 1.
                    const q = try self.bin(if (signed) .divs else .divu, a, div);
                    return self.movcond(.ne, by_zero, zero, try self.k(~@as(W, 0)), q);
                }
                // REM, REMU: by zero, the dividend; the overflow, 0 (a % 1).
                const r = try self.bin(if (signed) .rems else .remu, a, div);
                return self.movcond(.ne, by_zero, zero, a, r);
            }

            // -- FENCE, FENCE.I -----------------------------------------------------

            fn miscMem(self: *L) !Flow {
                return switch (self.funct3()) {
                    0 => .next, // FENCE (and PAUSE): nothing to order on one hart
                    // FENCE.I: the next instruction is fetched again, after any
                    // store that changed it.
                    1 => .end,
                    else => self.illegal(),
                };
            }

            // -- SYSTEM -------------------------------------------------------------

            fn system(self: *L) !Flow {
                const w = self.w;
                const f3 = self.funct3();
                if (f3 == 0) {
                    switch (w) {
                        0x0000_0073 => return self.exception(Cause.ecall_u, 0),
                        0x0010_0073 => return self.exception(Cause.breakpoint, self.pc),
                        0x3020_0073 => return self.sys(Sys.mret),
                        0x1020_0073 => return self.sys(Sys.sret),
                        0x1050_0073 => return self.sys(Sys.wfi),
                        else => {},
                    }
                    // SFENCE.VMA rs1, rs2.
                    if (w >> 25 == 0x09 and bits(w, 11, 7) == 0) return self.sys(Sys.sfence_vma);
                    // HFENCE.VVMA and HFENCE.GVMA.
                    if (self.opts.h and bits(w, 11, 7) == 0) {
                        if (w >> 25 == 0x11) return self.sys(Sys.hfence_vvma);
                        if (w >> 25 == 0x31) return self.sys(Sys.hfence_gvma);
                    }
                    return self.illegal();
                }
                if (f3 == 4) return if (self.opts.h) self.hlvHsv() else self.illegal();
                // CSRRW, CSRRS, CSRRC and their immediate forms.
                const v = if (f3 >= 5) try self.k(self.rs1()) else try self.reg(self.rs1());
                const d = try self.tmp();
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.csr, d, &.{ try self.k(self.pc), try self.k(w), v });
                try self.setReg(self.rd(), d);
                return .end;
            }

            /// MRET, SRET, WFI, SFENCE.VMA: the helper decides (it may raise an
            /// illegal instruction); the trap returns set the pc themselves
            /// and leave by exit_tb, as trans_mret and trans_sret ("no
            /// chaining"): no lookup of the pc they return to, so a fault
            /// there waits for the next block (PLAN.md M32 EX-7).
            fn sys(self: *L, what: u32) !Flow {
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.system, null, &.{ try self.k(what), try self.k(self.pc), try self.k(self.raw) });
                if (what == Sys.mret or what == Sys.sret) {
                    try self.b.exitTb(0);
                    return .jumped;
                }
                if (what == Sys.wfi) {
                    try self.b.movi(T, self.g.pc, self.pc +% self.size);
                    try self.b.exitTb(0);
                    return .jumped;
                }
                return .end;
            }

            /// HLV.B/BU/H/HU/W/WU/D, HLVX.HU/WU and HSV.B/H/W/D (insn32.decode's
            /// encodings; the .WU and .D forms RV64's): the helper does the
            /// access as the guest would and decides whether it may.
            fn hlvHsv(self: *L) !Flow {
                const w = self.w;
                const f7 = w >> 25;
                const r2 = self.rs2();
                const is_load = switch (f7) {
                    0x30 => r2 <= 1,
                    0x32, 0x34 => r2 <= 1 or r2 == 3,
                    0x36 => rv64 and r2 == 0,
                    else => false,
                };
                if (f7 == 0x34 and r2 == 1 and !rv64) return self.illegal();
                const is_store = (f7 == 0x31 or f7 == 0x33 or f7 == 0x35 or (rv64 and f7 == 0x37)) and self.rd() == 0;
                if (!is_load and !is_store) return self.illegal();
                try self.b.movi(T, self.g.pc, self.pc);
                const a = try self.reg(self.rs1());
                if (is_load) {
                    const d = try self.tmp();
                    try self.call(.hlv, d, &.{ try self.k(self.pc), try self.k(w), a });
                    try self.setReg(self.rd(), d);
                } else {
                    try self.call(.hsv, null, &.{ try self.k(self.pc), try self.k(w), a, try self.reg(r2) });
                }
                return .next;
            }

            // -- the A extension ------------------------------------------------------

            fn amo(self: *L) !Flow {
                // .W, and RV64's .D.
                const size: MemOp.Size = switch (self.funct3()) {
                    2 => .l,
                    3 => if (rv64) .q else return self.illegal(),
                    else => return self.illegal(),
                };
                const f5 = self.w >> 27;
                // A word is sign-extended into an RV64 register.
                var mo = memop(size, rv64 and size == .l);
                mo.align_required = true;
                const a = try self.reg(self.rs1());
                switch (f5) {
                    2 => {
                        // LR: the reservation is the address and the value read.
                        if (self.rs2() != 0) return self.illegal();
                        const d = try self.tmp();
                        const ea = try self.local(a);
                        try self.b.guestLoad(T, d, ea, mo);
                        try self.b.mov(T, self.g.res_addr, ea);
                        try self.b.mov(T, self.g.res_val, d);
                        try self.setReg(self.rd(), d);
                    },
                    3 => {
                        // SC, as QEMU does it: at the reserved address, a
                        // compare-and-swap against the value LR read (so a store
                        // that changed the word in between fails it); elsewhere a
                        // failure with no access. rd is 0 on success; the
                        // reservation goes either way.
                        const ea = try self.local(a);
                        const v = try self.local(try self.reg(self.rs2()));
                        const res = try self.local(self.g.res_addr);
                        const done = try self.b.newLabel();
                        try self.b.movi(T, self.g.res_addr, ~@as(W, 0));
                        const r = try self.b.newLocal(T);
                        try self.b.movi(T, r, 1);
                        try self.b.brcond(T, .ne, ea, res, done);
                        const old = try self.tmp();
                        try self.b.emit(.{ .op = .cmpxchg, .ty = T, .dst = old, .args = .{ ea, self.g.res_val, v, .none }, .mem = mo });
                        // (The word read comes back zero-extended.)
                        const got = if (rv64 and size == .l) try self.word(old) else old;
                        try self.b.mov(T, r, try self.setcond(.ne, got, self.g.res_val));
                        try self.b.setLabel(done);
                        try self.setReg(self.rd(), r);
                    },
                    0, 1, 4, 8, 12, 16, 20, 24, 28 => if (self.parallel) {
                        // Under threads: load, compute, compare-and-swap
                        // (`Env.parallel` makes it a host one), again until
                        // nothing came between -- QEMU's MTTCG atomics.
                        const ea = try self.local(a);
                        var c0 = try self.reg(self.rs2());
                        if (rv64 and size == .l and (f5 >= 16)) c0 = try self.word(c0);
                        const c = try self.local(c0);
                        const old = try self.b.newLocal(T);
                        const again = try self.b.newLabel();
                        try self.b.setLabel(again);
                        // `rmw_imm` on the read and the compare-and-swap:
                        // a device's word is read once, and stored without
                        // being read again (AddressSpace.memLoad), as on
                        // one hart.
                        try self.b.emit(.{ .op = .guest_ld, .ty = T, .dst = old, .args = .{ ea, .none, .none, .none }, .mem = mo, .imm = ir.rmw_imm });
                        const new = switch (f5) {
                            1 => c,
                            0 => try self.bin(.add, old, c),
                            4 => try self.bin(.bit_xor, old, c),
                            12 => try self.bin(.bit_and, old, c),
                            8 => try self.bin(.bit_or, old, c),
                            16 => try self.movcond(.lt, old, c, old, c),
                            20 => try self.movcond(.gt, old, c, old, c),
                            24 => try self.movcond(.ltu, old, c, old, c),
                            else => try self.movcond(.gtu, old, c, old, c),
                        };
                        const got = try self.tmp();
                        try self.b.emit(.{ .op = .cmpxchg, .ty = T, .dst = got, .args = .{ ea, old, new, .none }, .mem = mo, .imm = ir.rmw_imm });
                        // (The word read comes back zero-extended.)
                        const was = if (rv64 and size == .l) try self.word(got) else got;
                        try self.b.brcond(T, .ne, was, old, again);
                        try self.setReg(self.rd(), old);
                    } else {
                        // The AMOs: one read-modify-write (a single hart: nothing
                        // comes between). A fault in either half is the store's
                        // (the CPU knows an AMO by its opcode). An RV64 .W
                        // compares and adds the sign-extended words.
                        const old = try self.tmp();
                        try self.b.guestLoad(T, old, a, mo);
                        var c = try self.reg(self.rs2());
                        if (rv64 and size == .l and (f5 >= 16)) c = try self.word(c);
                        const new = switch (f5) {
                            1 => c,
                            0 => try self.bin(.add, old, c),
                            4 => try self.bin(.bit_xor, old, c),
                            12 => try self.bin(.bit_and, old, c),
                            8 => try self.bin(.bit_or, old, c),
                            16 => try self.movcond(.lt, old, c, old, c),
                            20 => try self.movcond(.gt, old, c, old, c),
                            24 => try self.movcond(.ltu, old, c, old, c),
                            else => try self.movcond(.gtu, old, c, old, c),
                        };
                        try self.b.guestStore(T, a, new, mo);
                        try self.setReg(self.rd(), old);
                    },
                    else => return self.illegal(),
                }
                return .next;
            }

            // -- F and D (PLAN.md M24) ------------------------------------------------

            const Fmt = enum { s, d };

            /// The instruction's F state is usable: the hart has F (and D for
            /// `dbl`), and FS is not Off -- else QEMU's decoder refuses it
            /// (REQUIRE_FPU, REQUIRE_EXT).
            fn fpOk(self: *L, dbl: bool) bool {
                return self.opts.f and (!dbl or self.opts.d) and self.fs != 0;
            }

            fn tmpT(self: *L, ty: ir.Type) !TempRef {
                return self.b.newTemp(ty);
            }

            fn kT(self: *L, ty: ir.Type, v: u64) !TempRef {
                return self.b.constant(ty, v);
            }

            fn binT(self: *L, ty: ir.Type, o: Opcode, a: TempRef, x: TempRef) !TempRef {
                const d = try self.tmpT(ty);
                try self.b.binop(o, ty, d, a, x);
                return d;
            }

            fn unT(self: *L, ty: ir.Type, o: Opcode, a: TempRef) !TempRef {
                const d = try self.tmpT(ty);
                try self.b.unop(o, ty, d, a);
                return d;
            }

            const box: u64 = 0xffff_ffff_0000_0000;

            /// f[n] as a single (i32): its low word if NaN-boxed, else the
            /// canonical NaN (QEMU's check_nanbox_s).
            fn getS(self: *L, n: u32) !TempRef {
                const f = self.g.f[n];
                const v = try self.tmpT(.i64);
                try self.b.movcond(.i64, .geu, v, f, try self.kT(.i64, box), f, try self.kT(.i64, 0x7fc0_0000));
                return self.unT(.i32, .extrl_i64_i32, v);
            }

            fn getF(self: *L, fmt: Fmt, n: u32) !TempRef {
                return if (fmt == .s) self.getS(n) else self.g.f[n];
            }

            /// f[n] = a single (i32), NaN-boxed.
            fn setS(self: *L, n: u32, v: TempRef) !void {
                const w = try self.unT(.i64, .extu_i32_i64, v);
                try self.b.binop(.bit_or, .i64, self.g.f[n], w, try self.kT(.i64, box));
            }

            fn setF(self: *L, fmt: Fmt, n: u32, v: TempRef) !void {
                if (fmt == .s) return self.setS(n, v);
                try self.b.mov(.i64, self.g.f[n], v);
            }

            fn fty(fmt: Fmt) ir.Type {
                return if (fmt == .s) .i32 else .i64;
            }

            fn fkind(fmt: Fmt) ir.op.FpKind {
                return if (fmt == .s) .f32 else .f64;
            }

            fn signBit(fmt: Fmt) u64 {
                return if (fmt == .s) 0x8000_0000 else 0x8000_0000_0000_0000;
            }

            /// The rounding of an instruction's rm field, frm for 7 (DYN), or
            /// null for one QEMU refuses (5, 6; frm 5-7).
            fn rounding(self: *L) ?ir.op.FpRound {
                var rm = self.funct3();
                if (rm == 7) rm = self.frm;
                return switch (rm) {
                    0 => .nearest,
                    1 => .zero,
                    2 => .minus,
                    3 => .plus,
                    4 => .away,
                    else => null,
                };
            }

            /// QEMU's set_rounding_mode raising the illegal instruction, at run
            /// time.
            fn badRounding(self: *L) !Flow {
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.illegal_rt, null, &.{ try self.k(self.pc), try self.k(self.raw) });
                try self.b.exitTb(0);
                return .jumped;
            }

            /// An FP op on `vals`, its result of type `ty`; the flags it raises
            /// go into fflags (FPSCR's layout turned around: NV DZ OF UF NX).
            /// Returns the result and the flags it raised.
            fn fop(self: *L, o: Opcode, ty: ir.Type, attr: ir.op.FpAttr, vals: []const TempRef) !struct { TempRef, TempRef } {
                var args = [4]TempRef{ .none, .none, .none, .none };
                for (vals, 0..) |v, i| args[i] = v;
                // The control word: the default NaN; the rounding is attr's.
                args[vals.len] = try self.kT(.i32, 1 << 25);
                var a = attr;
                a.rv = true;
                const dst = try self.tmpT(ty);
                const fl = try self.tmpT(.i32);
                try self.b.emit(.{ .op = o, .ty = ty, .dst = dst, .dst2 = fl, .args = args, .fp = a });
                const raised = try self.binT(.i32, .shr, try self.unT(.i32, .rbit, fl), try self.kT(.i32, 27));
                try self.b.binop(.bit_or, .i32, self.g.fflags, self.g.fflags, raised);
                return .{ dst, raised };
            }

            /// FS = Dirty after an instruction that wrote the F state (QEMU's
            /// mark_fs_dirty: once per block while the key says otherwise).
            fn markDirty(self: *L) !void {
                if (self.fs == 3 or self.marked.*) return;
                self.marked.* = true;
                try self.call(.fs_dirty, null, &.{try self.k(1)});
            }

            /// ... after one that only raised flags (FEQ/FLT/FLE, FCVT to an
            /// integer): Dirty if it raised one fflags lacked (QEMU's
            /// riscv_cpu_check_fflags). `old` is fflags before. The block ends
            /// when it does, so no later block of this key runs on a stale FS.
            /// Last in its instruction: temps die at the label.
            fn markDirtyIf(self: *L, raised: TempRef, old: TempRef) !void {
                if (self.fs == 3 or self.marked.*) return;
                const new = try self.binT(.i32, .bit_andc, raised, old);
                const skip = try self.b.newLabel();
                try self.b.brcond(.i32, .eq, new, try self.kT(.i32, 0), skip);
                try self.call(.fs_dirty, null, &.{try self.k(1)});
                try self.b.movi(T, self.g.pc, self.pc +% self.size);
                try self.b.exitTb(0);
                try self.b.setLabel(skip);
            }

            /// FLW, FLD: a single is NaN-boxed.
            fn fpLoad(self: *L) !Flow {
                const f3 = self.funct3();
                if (f3 != 2 and f3 != 3) return self.illegal();
                if (!self.fpOk(f3 == 3)) return self.illegal();
                const v = try self.tmpT(.i64);
                try self.b.guestLoad(.i64, v, try self.addr(self.immI()), memop(if (f3 == 3) .q else .l, false));
                const d_reg = self.rd();
                if (f3 == 2) {
                    try self.b.binop(.bit_or, .i64, self.g.f[d_reg], v, try self.kT(.i64, box));
                } else try self.b.mov(.i64, self.g.f[d_reg], v);
                try self.markDirty();
                return .next;
            }

            /// FSW, FSD: FSW stores the low word as it is.
            fn fpStore(self: *L) !Flow {
                const f3 = self.funct3();
                if (f3 != 2 and f3 != 3) return self.illegal();
                if (!self.fpOk(f3 == 3)) return self.illegal();
                try self.b.guestStore(.i64, try self.addr(self.immS()), self.g.f[self.rs2()], memop(if (f3 == 3) .q else .l, false));
                return .next;
            }

            /// FMADD, FMSUB, FNMSUB, FNMADD: one fused op, with the operands
            /// negated as QEMU's negate_c and negate_product do.
            fn fpFused(self: *L) !Flow {
                const fb = bits(self.w, 26, 25);
                if (fb > 1) return self.illegal();
                const fmt: Fmt = if (fb == 1) .d else .s;
                if (!self.fpOk(fmt == .d)) return self.illegal();
                const round = self.rounding() orelse return self.badRounding();
                const ty = fty(fmt);
                var a = try self.getF(fmt, self.rs1());
                const x = try self.getF(fmt, self.rs2());
                var c = try self.getF(fmt, self.w >> 27);
                const sign = try self.kT(ty, signBit(fmt));
                const op7 = self.w & 0x7f;
                if (op7 == 0x4b or op7 == 0x4f) a = try self.binT(ty, .bit_xor, a, sign);
                if (op7 == 0x47 or op7 == 0x4f) c = try self.binT(ty, .bit_xor, c, sign);
                const r, _ = try self.fop(.fmuladd, ty, .{ .fmt = fkind(fmt), .round = round }, &.{ c, a, x });
                try self.setF(fmt, self.rd(), r);
                try self.markDirty();
                return .next;
            }

            /// OP-FP.
            fn opFp(self: *L) !Flow {
                const f7 = self.funct7();
                if (f7 & 3 > 1) return self.illegal();
                const fmt: Fmt = if (f7 & 1 == 1) .d else .s;
                const f3 = self.funct3();
                const r2 = self.rs2();
                const d_reg = self.rd();
                const ty = fty(fmt);
                const kind = fkind(fmt);
                // Decode first: what is reserved is illegal before anything else.
                const valid = switch (f7 >> 2) {
                    0, 1, 2, 3 => true, // FADD FSUB FMUL FDIV
                    0x0b => r2 == 0, // FSQRT
                    0x04 => f3 <= 2, // FSGNJ FSGNJN FSGNJX
                    0x05 => f3 <= 1, // FMIN FMAX
                    0x08 => (f7 == 0x20 and r2 == 1) or (f7 == 0x21 and r2 == 0), // FCVT.S.D, FCVT.D.S
                    0x14 => f3 <= 2, // FLE FLT FEQ
                    0x18, 0x1a => r2 <= 1 or (rv64 and r2 <= 3), // FCVT to/from W WU L LU
                    0x1c => r2 == 0 and (f3 == 1 or (f3 == 0 and (fmt == .s or rv64))), // FMV.X.W/D, FCLASS
                    0x1e => r2 == 0 and f3 == 0 and (fmt == .s or rv64), // FMV.W.X, FMV.D.X
                    else => false,
                };
                if (!valid) return self.illegal();
                // FCVT.S.D needs D too.
                if (!self.fpOk(fmt == .d or f7 == 0x20)) return self.illegal();
                switch (f7 >> 2) {
                    0, 1, 2, 3, 0x0b => {
                        const round = self.rounding() orelse return self.badRounding();
                        const a = try self.getF(fmt, self.rs1());
                        const o: Opcode = switch (f7 >> 2) {
                            0 => .fadd,
                            1 => .fsub,
                            2 => .fmul,
                            3 => .fdiv,
                            else => .fsqrt,
                        };
                        const r, _ = if (o == .fsqrt)
                            try self.fop(o, ty, .{ .fmt = kind, .round = round }, &.{a})
                        else
                            try self.fop(o, ty, .{ .fmt = kind, .round = round }, &.{ a, try self.getF(fmt, r2) });
                        try self.setF(fmt, d_reg, r);
                    },
                    0x04 => {
                        // The sign injections, on the (checked) bits; the result
                        // keeps rs1's box (QEMU's deposit/and/or formulations).
                        const a = try self.getF(fmt, self.rs1());
                        const x = try self.getF(fmt, r2);
                        const sign = try self.kT(ty, signBit(fmt));
                        const sb = switch (f3) {
                            0 => try self.binT(ty, .bit_and, x, sign),
                            1 => try self.binT(ty, .bit_andc, sign, x),
                            else => try self.binT(ty, .bit_xor, try self.binT(ty, .bit_and, x, sign), try self.binT(ty, .bit_and, a, sign)),
                        };
                        const r = try self.binT(ty, .bit_or, try self.binT(ty, .bit_andc, a, sign), sb);
                        try self.setF(fmt, d_reg, r);
                    },
                    0x05 => {
                        const o: Opcode = if (f3 == 0) .fminnm else .fmaxnm;
                        const r, _ = try self.fop(o, ty, .{ .fmt = kind }, &.{ try self.getF(fmt, self.rs1()), try self.getF(fmt, r2) });
                        try self.setF(fmt, d_reg, r);
                    },
                    0x08 => {
                        const round = self.rounding() orelse return self.badRounding();
                        if (f7 == 0x20) {
                            // FCVT.S.D.
                            const r, _ = try self.fop(.fcvt, .i32, .{ .fmt = .f64, .to = .f32, .round = round }, &.{self.g.f[self.rs1()]});
                            try self.setS(d_reg, r);
                        } else {
                            const r, _ = try self.fop(.fcvt, .i64, .{ .fmt = .f32, .to = .f64, .round = round }, &.{try self.getS(self.rs1())});
                            try self.setF(.d, d_reg, r);
                        }
                    },
                    0x14 => {
                        // FLE, FLT (signalling), FEQ (quiet): ARM's NZCV, less
                        // 1000, equal 0110.
                        const old = try self.local32(self.g.fflags);
                        const c, const raised = try self.fop(.fcmp, .i32, .{ .fmt = kind, .signal = f3 != 2 }, &.{ try self.getF(fmt, self.rs1()), try self.getF(fmt, r2) });
                        const mask: u64 = switch (f3) {
                            0 => 0xc,
                            1 => 0x8,
                            else => 0x4,
                        };
                        const hit = try self.binT(.i32, .bit_and, c, try self.kT(.i32, mask));
                        const v = try self.tmpT(.i32);
                        try self.b.setcond(.i32, .ne, v, hit, try self.kT(.i32, 0));
                        try self.setReg(d_reg, try self.widen(v));
                        try self.markDirtyIf(raised, old);
                        return .next;
                    },
                    0x18 => {
                        // FCVT.W/WU/L/LU: a word result is sign-extended (QEMU's
                        // (int32_t) of the unsigned one too).
                        const round = self.rounding() orelse return self.badRounding();
                        const to: ir.op.FpKind = switch (r2) {
                            0 => .s32,
                            1 => .u32,
                            2 => .s64,
                            else => .u64,
                        };
                        const old = try self.local32(self.g.fflags);
                        const r, const raised = try self.fop(.fcvt, to.ty(), .{ .fmt = kind, .to = to, .round = round }, &.{try self.getF(fmt, self.rs1())});
                        const v = if (to.ty() == .i32) try self.widenS(r) else r;
                        try self.setReg(d_reg, v);
                        try self.markDirtyIf(raised, old);
                        return .next;
                    },
                    0x1a => {
                        // FCVT.S/D.W/WU/L/LU: from rs1's low word or all of it.
                        const round = self.rounding() orelse return self.badRounding();
                        const from: ir.op.FpKind = switch (r2) {
                            0 => .s32,
                            1 => .u32,
                            2 => .s64,
                            else => .u64,
                        };
                        var src = try self.reg(self.rs1());
                        if (rv64 and from.ty() == .i32) src = try self.unT(.i32, .extrl_i64_i32, src);
                        const r, _ = try self.fop(.fcvt, ty, .{ .fmt = from, .to = kind, .round = round }, &.{src});
                        try self.setF(fmt, d_reg, r);
                    },
                    0x1c => {
                        if (f3 == 1) {
                            // FCLASS.
                            const v = try self.tmpT(T);
                            const src = if (fmt == .s) try self.getS(self.rs1()) else self.g.f[self.rs1()];
                            const arg = if (fmt == .s) try self.unT(.i64, .extu_i32_i64, src) else src;
                            try self.b.callHelper(@intFromEnum(HelperId.fclass), T, v, &.{ arg, try self.k(@intFromBool(fmt == .d)) }, pure);
                            try self.setReg(d_reg, v);
                        } else if (fmt == .s) {
                            // FMV.X.W: the low word, sign-extended, unchecked.
                            const lo = try self.unT(.i32, .extrl_i64_i32, self.g.f[self.rs1()]);
                            try self.setReg(d_reg, try self.widenS(lo));
                        } else {
                            try self.setReg(d_reg, self.g.f[self.rs1()]); // FMV.X.D
                        }
                        return .next;
                    },
                    0x1e => {
                        // FMV.W.X (boxed), FMV.D.X.
                        const x = try self.reg(self.rs1());
                        if (fmt == .s) {
                            try self.setS(d_reg, if (rv64) try self.unT(.i32, .extrl_i64_i32, x) else x);
                        } else try self.b.mov(.i64, self.g.f[d_reg], x);
                    },
                    else => unreachable,
                }
                try self.markDirty();
                return .next;
            }

            /// fflags as it was, in a local (a value kept past a label).
            fn local32(self: *L, v: TempRef) !TempRef {
                const d = try self.b.newLocal(.i32);
                try self.b.mov(.i32, d, v);
                return d;
            }

            /// An i32 0 or 1 as a register's value.
            fn widen(self: *L, v: TempRef) !TempRef {
                return if (rv64) self.unT(.i64, .extu_i32_i64, v) else v;
            }

            /// An i32 sign-extended to a register.
            fn widenS(self: *L, v: TempRef) !TempRef {
                return if (rv64) self.unT(.i64, .ext_i32_i64, v) else v;
            }

            const pure: ir.op.CallFlags = .{ .pure = true, .reads_globals = false, .writes_globals = false };
        };
    };
}

test "compressed instructions expand to their 32-bit forms" {
    const t = std.testing;
    // Encodings from llvm-mc -triple riscv32 -mattr=+c --show-encoding.
    try t.expectEqual(@as(?u32, null), expand(0x0000)); // the illegal halfword
    try t.expectEqual(@as(?u32, 0x00410413), expand(0x0040)); // c.addi4spn s0, sp, 4
    try t.expectEqual(@as(?u32, 0x00452403), expand(0x4140)); // c.lw s0, 4(a0)
    try t.expectEqual(@as(?u32, 0x00852223), expand(0xc140)); // c.sw s0, 4(a0)
    try t.expectEqual(@as(?u32, 0xfff50513), expand(0x157d)); // c.addi a0, -1
    try t.expectEqual(@as(?u32, 0x00000013), expand(0x0001)); // c.nop
    try t.expectEqual(@as(?u32, 0x01f00513), expand(0x457d)); // c.li a0, 31
    try t.expectEqual(@as(?u32, 0x0001f537), expand(0x657d)); // c.lui a0, 31
    try t.expectEqual(@as(?u32, 0x01010113), expand(0x6141)); // c.addi16sp sp, 16
    try t.expectEqual(@as(?u32, 0x00145413), expand(0x8005)); // c.srli s0, 1
    try t.expectEqual(@as(?u32, 0x40145413), expand(0x8405)); // c.srai s0, 1
    try t.expectEqual(@as(?u32, 0x00f47413), expand(0x883d)); // c.andi s0, 15
    try t.expectEqual(@as(?u32, 0x40b40433), expand(0x8c0d)); // c.sub s0, a1
    try t.expectEqual(@as(?u32, 0x00b47433), expand(0x8c6d)); // c.and s0, a1
    try t.expectEqual(@as(?u32, 0x00151513), expand(0x0506)); // c.slli a0, 1
    try t.expectEqual(@as(?u32, 0x00412503), expand(0x4512)); // c.lwsp a0, 4(sp)
    try t.expectEqual(@as(?u32, 0x00050067), expand(0x8502)); // c.jr a0
    try t.expectEqual(@as(?u32, 0x000500e7), expand(0x9502)); // c.jalr a0
    try t.expectEqual(@as(?u32, 0x00b00533), expand(0x852e)); // c.mv a0, a1
    try t.expectEqual(@as(?u32, 0x00b50533), expand(0x952e)); // c.add a0, a1
    try t.expectEqual(@as(?u32, 0x00a12223), expand(0xc22a)); // c.swsp a0, 4(sp)
    try t.expectEqual(@as(?u32, 0x00100073), expand(0x9002)); // c.ebreak
    try t.expectEqual(@as(?u32, null), expand(0x1006)); // c.slli with shamt[5]
    try t.expectEqual(@as(?u32, null), expand(0x2502)); // c.fldsp
}

test "RV64's compressed instructions expand to their 32-bit forms" {
    const t = std.testing;
    // Encodings from llvm-mc -triple riscv64 -mattr=+c --show-encoding.
    try t.expectEqual(@as(?u32, 0x00853403), expandX(64, 0x6500)); // c.ld s0, 8(a0)
    try t.expectEqual(@as(?u32, 0x00853423), expandX(64, 0xe500)); // c.sd s0, 8(a0)
    try t.expectEqual(@as(?u32, 0x00813503), expandX(64, 0x6522)); // c.ldsp a0, 8(sp)
    try t.expectEqual(@as(?u32, 0x00a13423), expandX(64, 0xe42a)); // c.sdsp a0, 8(sp)
    try t.expectEqual(@as(?u32, 0xfff5051b), expandX(64, 0x357d)); // c.addiw a0, -1
    try t.expectEqual(@as(?u32, 0x00b4043b), expandX(64, 0x9c2d)); // c.addw s0, a1
    try t.expectEqual(@as(?u32, 0x40b4043b), expandX(64, 0x9c0d)); // c.subw s0, a1
    try t.expectEqual(@as(?u32, 0x03f51513), expandX(64, 0x157e)); // c.slli a0, 63
    try t.expectEqual(@as(?u32, 0x42145413), expandX(64, 0x9405)); // c.srai s0, 33
    try t.expectEqual(@as(?u32, null), expandX(64, 0x2001)); // c.addiw to x0
    try t.expectEqual(@as(?u32, null), expandX(64, 0x2502)); // c.fldsp
    try t.expectEqual(@as(?u32, null), expand(0x6500)); // RV32's c.flw
}
