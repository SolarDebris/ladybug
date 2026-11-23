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
};

/// Where the lifter's globals live in the CPU state.
pub const Layout = struct {
    x: u32,
    pc: u32,
    res_addr: u32,
    res_val: u32,
};

/// The block key's mode word: the privilege (0 U, 1 S, 3 M), which the
/// helpers check; the CPU may add bits above.
pub const MODE_PRIV: u64 = 3;

pub const Options = struct {
    /// The ESP32-C3 (cpu.zig's `esp32c3` model): RV32IMC in M-mode only --
    /// no A extension, no SRET or SFENCE.VMA.
    m_only_imc: bool = false,
};

const G = struct {
    x: [32]TempRef,
    pc: TempRef,
    res_addr: TempRef,
    res_val: TempRef,
};

pub const reg_names = [32][]const u8{
    "zero", "ra", "sp", "gp", "tp",  "t0",  "t1", "t2",
    "s0",   "s1", "a0", "a1", "a2",  "a3",  "a4", "a5",
    "a6",   "a7", "s2", "s3", "s4",  "s5",  "s6", "s7",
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
    return bits(imm, 11, 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | bits(imm, 4, 0) << 7 | 0x23;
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

/// ... on an `xlen`-bit core (Zca only: no F/D forms, no Zcb). RV64 has
/// C.LD/C.SD/C.LDSP/C.SDSP where RV32 has the F forms, C.ADDIW where
/// RV32 has C.JAL, C.ADDW/C.SUBW, and six-bit shift amounts.
pub fn expandX(comptime xlen: u8, h: u32) ?u32 {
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
                // C.LD, C.SD (RV32's C.FLW, C.FSW: no F).
                if (!rv64) return null;
                const u = bits(h, 12, 10) << 3 | bits(h, 6, 5) << 6;
                return if (f3 == 3) encI(0x03, rdp, 3, rs1p, u) else encS(3, rs1p, rdp, u);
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
            3 => {
                // C.LDSP (RV32's C.FLWSP); rd 0 is reserved.
                if (!rv64 or rd == 0) return null;
                const u = bit(h, 12) << 5 | bits(h, 6, 5) << 3 | bits(h, 4, 2) << 6;
                return encI(0x03, rd, 3, 2, u);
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
                // C.SDSP (RV32's C.FSWSP).
                if (!rv64) return null;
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

        fn globals(b: *Block, l: Layout) !G {
            var g: G = undefined;
            g.x[0] = .none;
            for (1..32) |i| g.x[i] = try b.addGlobal(reg_names[i], T, l.x + @as(u32, @intCast(i)) * (xlen / 8));
            g.pc = try b.addGlobal("pc", T, l.pc);
            g.res_addr = try b.addGlobal("res_addr", T, l.res_addr);
            g.res_val = try b.addGlobal("res_val", T, l.res_val);
            return g;
        }

        /// Fetch the instruction at `pc`; on a fault `space.last_fault` says
        /// where (for a 32-bit instruction whose second half faults, the second
        /// half's address), and `SecondHalf` that only that half did.
        fn fetchInsn(space: *AddressSpace, pc: W) error{ Fault, SecondHalf }!Insn {
            const lo: u32 = @truncate(space.fetch(pc, 2, .little) catch return error.Fault);
            if (lo & 3 != 3) return .{ .w = expandX(xlen, lo), .raw = lo, .size = 2 };
            const hi: u32 = @truncate(space.fetch(pc +% 2, 2, .little) catch return error.SecondHalf);
            const w = hi << 16 | lo;
            // 48-bit and longer encodings: none on this core.
            return .{ .w = if (lo & 0x1c == 0x1c) null else w, .raw = w, .size = 4 };
        }

        /// Lift a block of instructions starting at `start`. A block ends at a
        /// jump or branch, after `max_insns`, and before an instruction that
        /// starts on the next page (as QEMU's TBs do).
        pub fn translate(space: *AddressSpace, layout: Layout, opts: Options, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
            const g = try globals(b, layout);
            const first: W = @truncate(start);
            var pc: W = first;
            var n: u32 = 0;
            while (n < max_insns) {
                if (n > 0 and (pc ^ first) & ~@as(W, 0xfff) != 0) break;
                const in = fetchInsn(space, pc) catch |e| {
                    // A 32-bit instruction whose second half is on a page that
                    // faults: QEMU takes the fault translating the block, before
                    // any of it runs -- here too, at the block's start.
                    if (n == 0 or e == error.SecondHalf) return TranslateError.FetchFault;
                    break;
                };
                try b.insnStart(pc, 0);
                n += 1;
                var l = L{ .b = b, .g = &g, .pc = pc, .raw = in.raw, .size = in.size, .priv = @truncate(mode & MODE_PRIV), .imc = opts.m_only_imc };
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
            /// Options.m_only_imc.
            imc: bool = false,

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
                    0x2f => if (self.imc) self.illegal() else self.amo(),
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
                    1 => if (f == 0) try self.bin(.shl, a, shamt) else return self.illegal(),
                    else => if (f == 0)
                        try self.bin(.shr, a, shamt)
                    else if (f == sra)
                        try self.bin(.sar, a, shamt)
                    else
                        return self.illegal(),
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
                        else => return self.illegal(),
                    },
                    1 => try self.mulDiv(f3, a, c),
                    else => return self.illegal(),
                };
                try self.setReg(self.rd(), r);
                return .next;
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
                const r = switch (self.funct3()) {
                    0 => try self.word(try self.bin(.add, a, try self.k(imm))),
                    1 => if (f7 == 0) try self.word(try self.bin(.shl, a, shamt)) else return self.illegal(),
                    5 => switch (f7) {
                        0 => try self.word(try self.bin(.shr, try self.un(.ext32u, a), shamt)),
                        0x20 => try self.bin(.sar, try self.word(a), shamt),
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
                        0x1020_0073 => return if (self.imc) self.illegal() else self.sys(Sys.sret),
                        0x1050_0073 => return self.sys(Sys.wfi),
                        else => {},
                    }
                    // SFENCE.VMA rs1, rs2.
                    if (w >> 25 == 0x09 and bits(w, 11, 7) == 0 and !self.imc) return self.sys(Sys.sfence_vma);
                    return self.illegal();
                }
                if (f3 == 4) return self.illegal();
                // CSRRW, CSRRS, CSRRC and their immediate forms.
                const v = if (f3 >= 5) try self.k(self.rs1()) else try self.reg(self.rs1());
                const d = try self.tmp();
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.csr, d, &.{ try self.k(self.pc), try self.k(w), v });
                try self.setReg(self.rd(), d);
                return .end;
            }

            /// MRET, SRET, WFI, SFENCE.VMA: the helper decides (it may raise an
            /// illegal instruction); the trap returns set the pc themselves.
            fn sys(self: *L, what: u32) !Flow {
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.system, null, &.{ try self.k(what), try self.k(self.pc), try self.k(self.raw) });
                if (what == Sys.mret or what == Sys.sret) {
                    try self.b.emit(.{ .op = .lookup_and_goto_ptr });
                    return .jumped;
                }
                if (what == Sys.wfi) {
                    try self.b.movi(T, self.g.pc, self.pc +% self.size);
                    try self.b.exitTb(0);
                    return .jumped;
                }
                return .end;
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
                    0, 1, 4, 8, 12, 16, 20, 24, 28 => {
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
