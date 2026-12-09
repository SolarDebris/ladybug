//! The Xtensa lifter (PLAN.md M20, XT-2 to XT-5): one instruction at a
//! time into the IR, as QEMU's target/xtensa/translate.c translates it --
//! the same order of checks (an illegal encoding, privilege, SYSCALL, a
//! debug BREAK, the register window, RETW's underflow, MOVSP's alloca,
//! division by zero), the same block ends, and the zero-overhead loop's
//! back edge where an instruction ends at LEND. `Lifter(cfg)` is the one for
//! a core configuration.
//!
//! a0-a15 (the current window) and the special registers are globals in
//! `State`; what moves the window (ENTRY, RETW, ROTW, WSR WINDOWBASE, the
//! RFWO/RFWU returns) and what touches state the CPU keeps (the timers,
//! the interrupts, the TLBs) are helpers.

const std = @import("std");
const ir = @import("../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const Opcode = ir.Opcode;
const MemOp = ir.MemOp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;

const config = @import("config.zig");
const Config = config.Config;
const SR = config.SR;
const UR = config.UR;
const dec = @import("decode.zig");
const Insn = dec.Insn;
const tie = @import("tie.zig");
const tie_isa = dec.tie_isa;

/// The state the IR sees: the current window, the pc, the special
/// registers by number (`sr[n]`), the two user registers, and S32EX's
/// reservation.
pub const State = extern struct {
    a: [16]u32 = @splat(0),
    pc: u32 = 0,
    sr: [256]u32 = @splat(0),
    threadptr: u32 = 0,
    expstate: u32 = 0,
    /// The FPU (coprocessor 0): f0-f15, FCR, and the exception flags QEMU
    /// keeps in its float_status (softfloat's, as `softfloat.zig` gives
    /// them), which RUR FSR reads and WUR FSR sets.
    f: [16]u32 = @splat(0),
    fcr: u32 = 0,
    fflags: u32 = 0,
};

pub const off_a: u32 = @offsetOf(State, "a");
pub const off_f: u32 = @offsetOf(State, "f");
pub const off_pc: u32 = @offsetOf(State, "pc");
pub fn offSr(n: u32) u32 {
    return @offsetOf(State, "sr") + n * 4;
}

/// The helpers lifted code calls, by index; the CPU supplies a table in
/// this order. Each that raises an exception sets the pc to the vector and
/// stops the block.
pub const HelperId = enum(u32) {
    /// (pc, cause): an exception (QEMU's exception_cause).
    exception,
    /// (pc, cause): a debug exception (BREAK, BREAK.N).
    debug_exception,
    /// (pc, w): an access past the window: the overflow exception.
    window_check,
    /// (pc, s, imm): ENTRY, the window moved on.
    entry,
    /// (pc) -> target: RETW: its illegal-instruction and underflow checks,
    /// then the window back.
    retw,
    /// (pc): MOVSP's alloca exception.
    movsp,
    /// (n): ROTW.
    rotw,
    /// (sr) -> value: RSR of what the CPU computes (CCOUNT, INTERRUPT).
    rsr,
    /// (sr, value): WSR of what the CPU acts on.
    wsr,
    /// (op, level) -> target: RFE, RFDE, RFWO, RFWU, RFI.
    rfx,
    /// (level) -> old PS: RSIL.
    rsil,
    /// (pc_next, level): WAITI.
    waiti,
    /// (pc, vaddr): S32C1I's ATOMCTL check.
    check_atomctl,
    /// (pc, vaddr): IHI, IHU, IPFL's ITLB hit test (QEMU's
    /// itlb_hit_test): a fetch's translation, refilling or raising.
    itlb_hit,
    /// (old PS): WSR PS changed the ring accesses are checked at, maybe.
    ps_written,
    /// (op, a, b) -> result: the TLB instructions (`Tlb`).
    tlb,
    /// (): a block boundary a superblock trace swallowed.
    clock_sync,
    /// (op, x, y, z) -> result: an FPU operation (`Fp`) on raw float32
    /// bits, rounding by FCR, its flags into `State.fflags`.
    fp,
    /// (ctl, x, y, z) -> result: one of the ESP32-S3 TIE's helpers
    /// (tie.zig's `helper`; `ctl` names it and its constants).
    tie,
};

/// `HelperId.fp`'s operations.
pub const Fp = enum(u32) {
    add,
    sub,
    mul,
    /// x + y * z.
    madd,
    /// x - y * z.
    msub,
    /// y / x (MKDADJ.S: fr = fs / fr).
    div_rev,
    sqrt,
    /// (x, mode, scale) -> int: ROUND/TRUNC/FLOOR/CEIL.S, UTRUNC.S.
    ftoi,
    ftoui,
    /// (x, scale): FLOAT.S, UFLOAT.S.
    itof,
    uitof,
    un,
    oeq,
    ueq,
    olt,
    ult,
    ole,
    ule,
    /// (v): WUR FCR, WUR FSR; RUR FSR.
    wfcr,
    wfsr,
    rfsr,
};

/// `HelperId.rfx`'s operations.
pub const Rfx = struct {
    pub const rfe: u32 = 0;
    pub const rfde: u32 = 1;
    pub const rfwo: u32 = 2;
    pub const rfwu: u32 = 3;
    pub const rfi: u32 = 4;
};

/// `HelperId.tlb`'s operations (bit 4: the DTLB).
pub const Tlb = struct {
    pub const ritlb0: u32 = 0;
    pub const ritlb1: u32 = 1;
    pub const iitlb: u32 = 2;
    pub const pitlb: u32 = 3;
    pub const witlb: u32 = 4;
    pub const dtlb: u32 = 16;
};

/// The exception causes the lifter raises.
pub const Cause = struct {
    pub const illegal: u32 = 0;
    pub const syscall: u32 = 1;
    pub const fetch_error: u32 = 2;
    pub const load_store_error: u32 = 3;
    pub const level1_interrupt: u32 = 4;
    pub const alloca: u32 = 5;
    pub const divide_by_zero: u32 = 6;
    pub const privileged: u32 = 8;
    pub const alignment: u32 = 9;
    pub const instr_pif_addr: u32 = 14;
    pub const coprocessor0_disabled: u32 = 32;
    pub const load_store_pif_addr: u32 = 15;
};

pub const DebugCause = struct {
    pub const ic: u32 = 1 << 0;
    pub const ib: u32 = 1 << 1;
    pub const db: u32 = 1 << 2;
    pub const bi: u32 = 1 << 3;
    pub const bn: u32 = 1 << 4;
};

/// PS fields.
pub const PS = struct {
    pub const intlevel: u32 = 0xf;
    pub const excm: u32 = 0x10;
    pub const um: u32 = 0x20;
    pub const ring: u32 = 0xc0;
    pub const ring_shift = 6;
    pub const owb: u32 = 0xf00;
    pub const owb_shift = 8;
    pub const callinc: u32 = 0x30000;
    pub const callinc_shift = 16;
    pub const woe: u32 = 0x40000;
};

/// The block key (`mode`), QEMU's TB flags and cs_base: the ring, EXCM, the
/// LITBASE bit, the debug flag, CPENABLE, the free window frames, CWOE and
/// CALLINC in the low 32 bits; LEND's distance from the block's page and
/// LBEG's from LEND (QEMU's cs_base) in the high 32.
pub const Mode = struct {
    pub const ring: u64 = 0x3;
    pub const excm: u64 = 0x4;
    pub const litbase: u64 = 0x8;
    pub const debug: u64 = 0x10;
    pub const cpenable_shift = 6;
    pub const window_shift = 15;
    pub const cwoe: u64 = 0x40000;
    pub const callinc_shift = 19;
    pub const lend_shift = 32;
    pub const lbeg_off_shift = 48;
};

const Flow = enum { next, jumped, end, end_slot0 };

/// A direct exit: PC already holds a constant. The first two in a block
/// are its linkable exits; any further one leaves through
/// `lookup_and_goto_ptr`.
fn gotoTb(b: *Block) !void {
    var n: u64 = 0;
    for (b.insts.items) |inst| {
        if (inst.op == .goto_tb) n += 1;
    }
    if (n < 2) return b.emit(.{ .op = .goto_tb, .imm = n });
    try b.emit(.{ .op = .lookup_and_goto_ptr });
}

pub fn Lifter(comptime cfg: Config) type {
    return struct {
        const T: ir.Type = .i32;

        /// Fetch the instruction at `pc`: its bytes (as a word, low byte
        /// first) and length; 0 for a first byte with no length.
        fn fetch(space: *AddressSpace, pc: u32) error{Fault}!struct { w: u32, len: u8 } {
            const b0: u32 = @truncate(space.fetch(pc, 1, .little) catch return error.Fault);
            const len = dec.length(cfg, @truncate(b0));
            if (len == 0) return .{ .w = b0, .len = 0 };
            var w = b0;
            for (1..len) |k| {
                const bk: u32 = @truncate(space.fetch(pc +% @as(u32, @intCast(k)), 1, .little) catch return error.Fault);
                w |= bk << @intCast(8 * k);
            }
            return .{ .w = w, .len = len };
        }

        pub fn translate(space: *AddressSpace, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
            var g = G{ .b = b };
            for (0..16) |i| g.a[i] = try b.addGlobal(areg_names[i], T, off_a + @as(u32, @intCast(i)) * 4);
            g.pc = try b.addGlobal("pc", T, off_pc);
            const first: u32 = @truncate(start);
            const page = first & ~@as(u32, 0xfff);
            const lend_dist: u32 = @truncate((mode >> Mode.lend_shift) & 0xffff);
            var l = L{
                .b = b,
                .g = &g,
                .ring = @truncate(mode & Mode.ring),
                .cring = if (mode & Mode.excm != 0) 0 else @truncate(mode & Mode.ring),
                .litbase = mode & Mode.litbase != 0,
                .debug = mode & Mode.debug != 0,
                .window = @truncate((mode >> Mode.window_shift) & 3),
                .cwoe = mode & Mode.cwoe != 0,
                .callinc = @truncate((mode >> Mode.callinc_shift) & 3),
                .lend = if (lend_dist != 0) page +% lend_dist else 0,
                .lbeg_off = @truncate((mode >> Mode.lbeg_off_shift) & 0xff),
                .cpenable = @truncate((mode >> Mode.cpenable_shift) & 0xff),
                .pc = first,
                .next = first,
                .in = undefined,
            };
            var pc = first;
            var n: u32 = 0;
            while (n < max_insns) {
                const f = fetch(space, pc) catch {
                    if (n == 0) return TranslateError.FetchFault;
                    break;
                };
                try b.insnStart(pc, 0);
                n += 1;
                l.pc = pc;
                if (f.len == 0) {
                    // No length: illegal, and QEMU moves on by a byte.
                    l.next = pc +% 1;
                    _ = try l.exception(Cause.illegal);
                    b.pc_end = pc +% 1;
                    return;
                }
                l.next = pc +% f.len;
                l.in = dec.decode(cfg, f.w, pc);
                const flow = try l.liftOne();
                switch (flow) {
                    .next => {},
                    .jumped => {
                        b.pc_end = l.next;
                        return;
                    },
                    .end, .end_slot0 => {
                        // QEMU's EXIT_TB_M1 (what changes the block key: the
                        // window, PS, the loop registers...) leaves unchained,
                        // so no joined trace runs past it on a stale key.
                        l.unchained = flow == .end;
                        try l.jumpNextCheckLoopEnd();
                        b.pc_end = l.next;
                        return;
                    },
                }
                // The loop's back edge, after an instruction that ends at LEND.
                if (l.next == l.lend and l.lend != 0) {
                    try l.loopEnd();
                    b.pc_end = l.next;
                    return;
                }
                pc = l.next;
                // End before an instruction that would cross into the next page.
                if (pc - page >= 0x1000) break;
                const b0: u8 = @truncate(space.fetch(pc, 1, .little) catch break);
                const nl = dec.length(cfg, b0);
                if (pc - page + @max(nl, 1) > 0x1000) break;
            }
            try b.movi(T, g.pc, pc);
            try gotoTb(b);
            b.pc_end = pc;
        }

        const G = struct {
            b: *Block,
            a: [16]TempRef = undefined,
            pc: TempRef = undefined,
            srs: [256]TempRef = @splat(.none),
            threadptr: TempRef = .none,
            expstate: TempRef = .none,
            fs: [16]TempRef = @splat(.none),
            fcr: TempRef = .none,

            fn sr(self: *G, n: u32) !TempRef {
                if (self.srs[n] == .none) self.srs[n] = try self.b.addGlobal("sr", T, offSr(n));
                return self.srs[n];
            }

            fn f(self: *G, n: u32) !TempRef {
                if (self.fs[n] == .none) self.fs[n] = try self.b.addGlobal(freg_names[n], T, off_f + n * 4);
                return self.fs[n];
            }
        };

        const L = struct {
            b: *Block,
            g: *G,
            ring: u2,
            cring: u2,
            litbase: bool,
            debug: bool,
            window: u2,
            cwoe: bool,
            callinc: u2,
            lend: u32,
            lbeg_off: u8,
            cpenable: u8 = 0xff,
            pc: u32,
            next: u32,
            in: Insn,
            /// Exits are not linkable (QEMU's slot -1).
            unchained: bool = false,

            fn k(self: *L, v: u32) !TempRef {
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
            fn ar(self: *L, n: u32) TempRef {
                return self.g.a[n];
            }
            fn setAr(self: *L, n: u32, v: TempRef) !void {
                try self.b.mov(T, self.g.a[n], v);
            }
            fn sr(self: *L, n: u32) !TempRef {
                return self.g.sr(n);
            }
            fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef) !void {
                try self.b.callHelper(@intFromEnum(id), T, dst, args, .{});
            }
            fn local(self: *L, v: TempRef) !TempRef {
                const d = try self.b.newLocal(T);
                try self.b.mov(T, d, v);
                return d;
            }

            // -- exits --------------------------------------------------------

            /// Raise `cause` at this instruction (the helper leaves the block).
            fn exception(self: *L, cause: u32) !Flow {
                try self.b.movi(T, self.g.pc, self.pc);
                try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(cause) });
                try self.b.exitTb(0);
                return .jumped;
            }

            fn illegal(self: *L) !Flow {
                return self.exception(Cause.illegal);
            }

            fn jumpTo(self: *L, target: u32) !void {
                try self.b.movi(T, self.g.pc, target);
                if (self.unchained) return self.b.emit(.{ .op = .lookup_and_goto_ptr });
                try gotoTb(self.b);
            }

            /// pc = `v` (a value), leave through the jump cache.
            fn jumpReg(self: *L, v: TempRef) !void {
                try self.b.mov(T, self.g.pc, v);
                try self.b.emit(.{ .op = .lookup_and_goto_ptr });
            }

            /// QEMU's gen_check_loop_end at an instruction that ends at LEND:
            /// LCOUNT != 0 goes back to LBEG (one less), else on.
            fn loopEnd(self: *L) !void {
                const done = try self.b.newLabel();
                const lcount = try self.sr(SR.LCOUNT);
                try self.b.brcond(T, .eq, lcount, try self.k(0), done);
                try self.b.binop(.sub, T, lcount, lcount, try self.k(1));
                if (self.lbeg_off != 0) {
                    try self.jumpTo(self.next -% self.lbeg_off);
                } else {
                    try self.jumpReg(try self.sr(SR.LBEG));
                }
                try self.b.setLabel(done);
                try self.jumpTo(self.next);
            }

            /// On to the next instruction, through the loop's back edge if it
            /// is at LEND.
            fn jumpNextCheckLoopEnd(self: *L) !void {
                if (self.next == self.lend and self.lend != 0) return self.loopEnd();
                try self.jumpTo(self.next);
            }

            /// A branch: taken to `target`, else on (through the loop's edge).
            fn brcond(self: *L, cc: ir.Cond, a: TempRef, x: TempRef, target: u32) !Flow {
                const taken = try self.b.newLabel();
                try self.b.brcond(T, cc, a, x, taken);
                try self.jumpNextCheckLoopEnd();
                try self.b.setLabel(taken);
                try self.jumpTo(target);
                return .jumped;
            }

            // -- the checks before an instruction --------------------------

            /// The AR registers an instruction names, as a mask (QEMU's
            /// windowed_register, with the implicit ones).
            fn arMask(self: *L) u32 {
                const i = self.in;
                const r = @as(u32, 1) << @intCast(i.r);
                const s = @as(u32, 1) << @intCast(i.s);
                const t = @as(u32, 1) << @intCast(i.t);
                return switch (i.op) {
                    .add,
                    .sub,
                    .addx2,
                    .addx4,
                    .addx8,
                    .subx2,
                    .subx4,
                    .subx8,
                    .@"and",
                    .@"or",
                    .xor,
                    .src,
                    .mul16u,
                    .mul16s,
                    .mull,
                    .muluh,
                    .mulsh,
                    .quou,
                    .quos,
                    .remu,
                    .rems,
                    .min,
                    .max,
                    .minu,
                    .maxu,
                    .moveqz,
                    .movnez,
                    .movltz,
                    .movgez,
                    .add_n,
                    => r | s | t,
                    .extui, .neg, .abs, .srai, .srli, .srl, .sra => r | t,
                    .slli, .sll, .sext, .clamps, .addi_n => r | s,
                    .rur => r,
                    .movsp,
                    .l32e,
                    .s32e,
                    .nsa,
                    .nsau,
                    .rer,
                    .wer,
                    .ritlb0,
                    .ritlb1,
                    .rdtlb0,
                    .rdtlb1,
                    .pitlb,
                    .pdtlb,
                    .witlb,
                    .wdtlb,
                    .lict,
                    .licw,
                    .sict,
                    .sicw,
                    .ldct,
                    .sdct,
                    .l8ui,
                    .l16ui,
                    .l16si,
                    .l32i,
                    .s8i,
                    .s16i,
                    .s32i,
                    .l32ai,
                    .s32ri,
                    .s32c1i,
                    .addi,
                    .addmi,
                    .bnone,
                    .beq,
                    .blt,
                    .bltu,
                    .ball,
                    .bbc,
                    .bany,
                    .bne,
                    .bge,
                    .bgeu,
                    .bnall,
                    .bbs,
                    .mov_n,
                    .l32i_n,
                    .s32i_n,
                    => s | t,
                    .iitlb,
                    .idtlb,
                    .dpfr,
                    .dpfw,
                    .dpfro,
                    .dpfwo,
                    .dhwb,
                    .dhwbi,
                    .dhi,
                    .dii,
                    .dpfl,
                    .dhu,
                    .diu,
                    .diwb,
                    .diwbi,
                    .ipf,
                    .ipfl,
                    .ihu,
                    .iiu,
                    .ihi,
                    .iii,
                    .jx,
                    .ssr,
                    .ssl,
                    .ssa8l,
                    .ssa8b,
                    .beqz,
                    .bnez,
                    .bltz,
                    .bgez,
                    .beqi,
                    .bnei,
                    .blti,
                    .bgei,
                    .bltui,
                    .bgeui,
                    .bbci,
                    .bbsi,
                    .loop,
                    .loopnez,
                    .loopgtz,
                    .beqz_n,
                    .bnez_n,
                    .movi_n,
                    => s,
                    .rsr, .wsr, .xsr, .wur, .movi, .l32r, .rsil => t,
                    .callx0 => s | 1,
                    .callx4 => s | (1 << 4),
                    .callx8 => s | (1 << 8),
                    .callx12 => s | (1 << 12),
                    .call0, .ret, .ret_n, .retw, .retw_n => 1,
                    .call4 => 1 << 4,
                    .call8 => 1 << 8,
                    .call12 => 1 << 12,
                    .entry => s | (@as(u32, 1) << (@as(u5, self.callinc) * 4)),
                    .s32nb, .lsx, .lsxp, .ssx, .ssxp => s | t,
                    .salt, .saltu => r | s | t,
                    // Every AR operand of a TIE instruction.
                    .tie => blk: {
                        var m: u32 = 0;
                        const ops = tie_isa.operands(i.tie.tie().?);
                        for (ops, 0..) |o, n| {
                            if (o.kind == .ar) m |= @as(u32, 1) << @intCast(i.tie.v[n]);
                        }
                        break :blk m;
                    },
                    .lsi, .ssi, .lsip, .ssip, .wfr, .float_s, .ufloat_s => s,
                    .rfr, .round_s, .trunc_s, .floor_s, .ceil_s, .utrunc_s => r,
                    .moveqz_s, .movnez_s, .movltz_s, .movgez_s => t,
                    .movf, .movt => r | s,
                    .mac16 => switch (i.mac.src) {
                        .aa => s | t,
                        .ad => s,
                        .da => if (i.mac.ld != 0) s | t else t,
                        .dd => if (i.mac.ld != 0) s else 0,
                    },
                    else => 0,
                };
            }

            fn privileged(self: *L) bool {
                return switch (self.in.op) {
                    .dhi,
                    .dhu,
                    .dii,
                    .diu,
                    .diwb,
                    .diwbi,
                    .dpfl,
                    .idtlb,
                    .ihu,
                    .iii,
                    .iitlb,
                    .iiu,
                    .ipfl,
                    .l32e,
                    .s32e,
                    .ldct,
                    .lict,
                    .licw,
                    .sdct,
                    .sict,
                    .sicw,
                    .pdtlb,
                    .pitlb,
                    .rdtlb0,
                    .rdtlb1,
                    .ritlb0,
                    .ritlb1,
                    .wdtlb,
                    .witlb,
                    .rer,
                    .wer,
                    .rfde,
                    .rfe,
                    .rfi,
                    .rfwo,
                    .rfwu,
                    .rotw,
                    .rsil,
                    .waiti,
                    .simcall,
                    => true,
                    .rsr, .wsr, .xsr => srPrivileged(self.in.imm),
                    else => false,
                };
            }

            fn srPrivileged(n: u32) bool {
                return switch (n) {
                    SR.LBEG,
                    SR.LEND,
                    SR.LCOUNT,
                    SR.SAR,
                    SR.BR,
                    SR.LITBASE,
                    SR.SCOMPARE1,
                    SR.ACCLO,
                    SR.ACCHI,
                    SR.M0,
                    SR.M0 + 1,
                    SR.M0 + 2,
                    SR.M0 + 3,
                    => false,
                    else => true,
                };
            }

            /// Is SR `n` there to read (`w` false) or write, on this core?
            fn srOk(n: u32, comptime what: enum { r, w, x }) bool {
                if (n > 255 or !cfg.hasSr(@intCast(n))) return false;
                return switch (n) {
                    SR.CONFIGID0, SR.CONFIGID1, SR.PRID, SR.DEBUGCAUSE => what == .r,
                    SR.INTSET, SR.INTCLEAR => what != .x and (what == .w or n == SR.INTSET),
                    SR.MMID => what == .w,
                    else => true,
                };
            }

            pub fn liftOne(self: *L) !Flow {
                const i = self.in;
                if (i.op == .invalid) return self.illegal();
                // test_exceptions.
                switch (i.op) {
                    .entry => if (i.s > 3 or !self.cwoe) return self.illegal(),
                    .retw, .retw_n => if (!self.cwoe) return self.illegal(),
                    // SIMCALL with semihosting off: illegal on these cores (RE.2 and earlier).
                    .simcall => return self.illegal(),
                    .rsr => if (!srOk(i.imm, .r)) return self.illegal(),
                    .wsr => if (!srOk(i.imm, .w)) return self.illegal(),
                    .xsr => if (!srOk(i.imm, .x)) return self.illegal(),
                    .rur => if (!urOk(i.imm)) return self.illegal(),
                    .wur => if (!urOk(i.imm)) return self.illegal(),
                    .ill, .ill_n => return self.illegal(),
                    // In the ISA, but QEMU has no translator for them.
                    .recip0_s, .rsqrt0_s => return self.illegal(),
                    .ritlb0,
                    .ritlb1,
                    .iitlb,
                    .pitlb,
                    .witlb,
                    .rdtlb0,
                    .rdtlb1,
                    .idtlb,
                    .pdtlb,
                    .wdtlb,
                    => {},
                    else => {},
                }
                // RETW's illegal-instruction test comes first (it is emitted
                // from its test_exceptions), then the rest in QEMU's order.
                if (self.privileged() and self.cring != 0) return self.exception(Cause.privileged);
                if (i.op == .syscall) return self.exception(Cause.syscall);
                if (i.op == .@"break" or i.op == .break_n) {
                    if (self.debug) {
                        try self.b.movi(T, self.g.pc, self.pc);
                        try self.call(.debug_exception, null, &.{ try self.k(self.pc), try self.k(if (i.op == .@"break") DebugCause.bi else DebugCause.bn) });
                        try self.b.exitTb(0);
                        return .jumped;
                    }
                    return .next;
                }
                if (cfg.windowed) {
                    const mask = self.arMask();
                    if (mask != 0) {
                        const top: u32 = 31 - @clz(mask);
                        if (top / 4 > self.window) {
                            try self.b.movi(T, self.g.pc, self.pc);
                            try self.call(.window_check, null, &.{ try self.k(self.pc), try self.k(top / 4) });
                            try self.b.exitTb(0);
                            return .jumped;
                        }
                    }
                }
                // gen_check_cpenable: coprocessor 0 (the FPU) disabled.
                if (cfg.fpu and self.cpenable & 1 == 0 and self.isCp0()) return self.exception(Cause.coprocessor0_disabled);
                switch (i.op) {
                    .quou, .quos, .remu, .rems => {
                        const ok = try self.b.newLabel();
                        try self.b.brcond(T, .ne, self.ar(i.t), try self.k(0), ok);
                        try self.b.movi(T, self.g.pc, self.pc);
                        try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(Cause.divide_by_zero) });
                        try self.b.exitTb(0);
                        try self.b.setLabel(ok);
                    },
                    else => {},
                }
                return self.op();
            }

            fn urOk(n: u32) bool {
                return switch (n) {
                    UR.THREADPTR => cfg.threadptr,
                    UR.EXPSTATE => cfg.expstate,
                    UR.FCR, UR.FSR, UR.F64R_LO, UR.F64R_HI, UR.F64S => cfg.fpu,
                    else => false,
                };
            }

            /// An FPU instruction (QEMU's `.coprocessor = 0x1`): the FP ops and
            /// RUR/WUR of FCR and FSR.
            fn isCp0(self: *L) bool {
                const i = self.in;
                if (i.op.isFpu()) return true;
                return (i.op == .rur or i.op == .wur) and (i.imm == UR.FCR or i.imm == UR.FSR);
            }

            // -- the instructions ---------------------------------------------

            fn mo(size: MemOp.Size, signed: bool, aligned: bool) MemOp {
                // A core whose hardware does unaligned accesses (and has no
                // alignment exception) needs none (gen_load_store_alignment).
                return .{ .size = size, .signed = signed, .endian = .little, .align_required = aligned and size != .b and !cfg.unaligned_hw };
            }

            /// An address QEMU accesses MO_ALIGN: on a core with no alignment
            /// exception it is rounded down to the access's size instead.
            fn alignedAddr(self: *L, a: TempRef) !TempRef {
                if (!cfg.unaligned_hw) return a;
                return self.local(try self.bin(.bit_and, a, try self.k(0xfffffffc)));
            }

            fn addr(self: *L, reg: u32, off: u32) !TempRef {
                if (off == 0) return self.local(self.ar(reg));
                return self.bin(.add, self.ar(reg), try self.k(off));
            }

            fn load(self: *L, size: MemOp.Size, signed: bool) !Flow {
                const i = self.in;
                const d = try self.tmp();
                try self.b.guestLoad(T, d, try self.addr(i.s, i.imm), mo(size, signed, true));
                try self.setAr(i.t, d);
                return .next;
            }

            fn store(self: *L, size: MemOp.Size) !Flow {
                const i = self.in;
                try self.b.guestStore(T, try self.addr(i.s, i.imm), self.ar(i.t), mo(size, false, true));
                return .next;
            }

            /// Shifts by SAR, 0-63, as QEMU computes them in 64 bits.
            fn shiftSar(self: *L, comptime kind: enum { sll, srl, sra, src }) !Flow {
                const i = self.in;
                const b = self.b;
                const sar = try self.sr(SR.SAR);
                const v = try b.newTemp(.i64);
                switch (kind) {
                    .sll => try b.unop(.extu_i32_i64, .i64, v, self.ar(i.s)),
                    .srl => try b.unop(.extu_i32_i64, .i64, v, self.ar(i.t)),
                    .sra => try b.unop(.ext_i32_i64, .i64, v, self.ar(i.t)),
                    .src => {
                        const lo = try b.newTemp(.i64);
                        try b.unop(.extu_i32_i64, .i64, lo, self.ar(i.t));
                        const hi = try b.newTemp(.i64);
                        try b.unop(.extu_i32_i64, .i64, hi, self.ar(i.s));
                        const hs = try b.newTemp(.i64);
                        try b.binop(.shl, .i64, hs, hi, try b.constant(.i64, 32));
                        try b.binop(.bit_or, .i64, v, hs, lo);
                    },
                }
                const amt32 = if (kind == .sll)
                    try self.bin(.bit_and, try self.bin(.sub, try self.k(32), sar), try self.k(0x3f))
                else
                    sar;
                const amt = try b.newTemp(.i64);
                try b.unop(.extu_i32_i64, .i64, amt, amt32);
                const r64 = try b.newTemp(.i64);
                try b.binop(switch (kind) {
                    .sll => .shl,
                    .sra => .sar,
                    else => .shr,
                }, .i64, r64, v, amt);
                const r = try self.tmp();
                try b.unop(.extrl_i64_i32, T, r, r64);
                try self.setAr(i.r, r);
                return .next;
            }

            // -- the ESP32-S3's TIE (translate_tie_esp32s3.c) ----------------

            /// Visible operand `n`'s value: a register's number, an immediate.
            fn tv(self: *L, n: usize) u32 {
                return self.in.tie.v[n];
            }
            /// AR operand `n`.
            fn ta(self: *L, n: usize) TempRef {
                return self.ar(self.in.tie.v[n]);
            }
            fn tcall(self: *L, f: tie.Fn, consts: []const u32, args: []const TempRef, ty: ir.Type) !TempRef {
                var a: [4]TempRef = undefined;
                a[0] = try self.b.constant(.i64, tie.ctl(f, consts));
                for (args, 1..) |x, n| a[n] = x;
                const d = try self.b.newTemp(ty);
                try self.b.callHelper(@intFromEnum(HelperId.tie), ty, d, a[0 .. args.len + 1], .{});
                return d;
            }
            fn tdo(self: *L, f: tie.Fn, consts: []const u32, args: []const TempRef) !void {
                _ = try self.tcall(f, consts, args, T);
            }
            /// (AR operand `n` & mask) + off: the fork's aligned addresses.
            fn taddr(self: *L, n: usize, mask: u32, off: u32) !TempRef {
                const a = try self.bin(.bit_and, self.ta(n), try self.k(mask));
                return if (off == 0) a else self.bin(.add, a, try self.k(off));
            }
            fn tld(self: *L, ty: ir.Type, size: MemOp.Size, a: TempRef) !TempRef {
                const d = try self.b.newTemp(ty);
                try self.b.guestLoad(ty, d, a, mo(size, false, false));
                return d;
            }
            fn tst(self: *L, ty: ir.Type, size: MemOp.Size, a: TempRef, v: TempRef) !void {
                try self.b.guestStore(ty, a, v, mo(size, false, false));
            }
            /// AR operand `n` += `by` (an immediate operand's value).
            fn tinc(self: *L, n: usize, by: u32) !void {
                try self.setAr(self.tv(n), try self.bin(.add, self.ta(n), try self.k(by)));
            }
            /// AR operand `n` += AR operand `m`.
            fn tincr(self: *L, n: usize, m: usize) !void {
                try self.setAr(self.tv(n), try self.bin(.add, self.ta(n), self.ta(m)));
            }
            /// The fork's ip/xp address updates: operand 1 by operand 2.
            fn tupd(self: *L, mode: u32, n: usize, m: usize) !void {
                switch (mode) {
                    tie.Addr.ip => try self.tinc(n, self.tv(m)),
                    tie.Addr.xp => try self.tincr(n, m),
                    else => {},
                }
            }
            /// store_qreg_to_memory: Q operand 0 at AR operand 1, 16-aligned.
            fn tstoreQ(self: *L) !void {
                for (0..2) |h| {
                    const a = try self.taddr(1, 0xfffffff0, @intCast(h * 8));
                    const d = try self.tcall(.vst_64, &.{ self.tv(0), @intCast(h) }, &.{}, .i64);
                    try self.tst(.i64, .q, a, d);
                }
            }
            /// load_qreg_from_memory: Q operand 0 from AR operand 1.
            fn tloadQ(self: *L) !void {
                for (0..2) |h| {
                    const a = try self.taddr(1, 0xfffffff0, @intCast(h * 8));
                    const d = try self.tld(.i64, .q, a);
                    try self.tdo(.vld_64, &.{ self.tv(0), @intCast(h) }, &.{d});
                }
            }
            fn tsar(self: *L) !TempRef {
                return self.sr(SR.SAR);
            }

            /// translate_vldbc_s3 with parameters (mode, bits).
            fn tvldbc(self: *L, mode: u32, bits: u32) !void {
                const mask: u32, const size: MemOp.Size = switch (bits) {
                    tie.Vldbc.b8 => .{ 0xffffffff, .b },
                    tie.Vldbc.b16 => .{ 0xfffffffe, .w },
                    else => .{ 0xfffffffc, .l },
                };
                const a = try self.taddr(1, mask, 0);
                const d = try self.tld(T, size, a);
                try self.tdo(.vldbc, &.{ self.tv(0), bits }, &.{d});
                switch (mode) {
                    tie.Addr.ip => try self.tinc(1, self.tv(2)),
                    tie.Addr.xp => try self.tincr(1, 2),
                    tie.Addr.ldbc_inc1 => switch (bits) {
                        tie.Vldbc.b8 => try self.tinc(1, 1),
                        tie.Vldbc.b16 => try self.tinc(1, 2),
                        else => {},
                    },
                    else => {},
                }
            }

            /// A TIE instruction, as the fork's translator for it emits it.
            fn tieOp(self: *L) !Flow {
                const top = self.in.tie.tie().?;
                const sem = tie_isa.semantics(top);
                const p = sem.par;
                switch (sem.xl) {
                    .vld_64_s3 => {
                        const a = try self.taddr(1, 0xfffffff8, 0);
                        const d = try self.tld(.i64, .q, a);
                        try self.tdo(.vld_64, &.{ self.tv(0), p[1] }, &.{d});
                        try self.tupd(p[0], 1, 2);
                    },
                    .vld_128_s3, .ld_usar_128_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(1, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tld(.i64, .q, a);
                            try self.tdo(.vld_64, &.{ self.tv(0), @intCast(h) }, &.{d});
                        }
                        if (sem.xl == .ld_usar_128_s3) {
                            const s = try self.bin(.bit_and, self.ta(1), try self.k(0xf));
                            try self.tdo(.set_sar_byte, &.{}, &.{s});
                        }
                        try self.tupd(p[0], 1, 2);
                    },
                    .ld_qr_s3, .st_qr_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(1, 0xfffffff0, self.tv(2) +% @as(u32, @intCast(h * 8)));
                            if (sem.xl == .ld_qr_s3) {
                                const d = try self.tld(.i64, .q, a);
                                try self.tdo(.vld_64, &.{ self.tv(0), @intCast(h) }, &.{d});
                            } else {
                                const d = try self.tcall(.vst_64, &.{ self.tv(0), @intCast(h) }, &.{}, .i64);
                                try self.tst(.i64, .q, a, d);
                            }
                        }
                    },
                    .ldqa_128_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(0, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tld(.i64, .q, a);
                            try self.tdo(.ldqa_64, &.{ p[1], @intCast(h) }, &.{d});
                        }
                        try self.tupd(p[0], 0, 1);
                    },
                    .vldbc_s3 => try self.tvldbc(p[0], p[1]),
                    .vldhbc_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(2, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tld(.i64, .q, a);
                            try self.tdo(.vldhbc_16, &.{self.tv(h)}, &.{d});
                        }
                        try self.tinc(2, 16);
                    },
                    .vst_64_s3 => {
                        const a = try self.taddr(1, 0xfffffff8, 0);
                        const d = try self.tcall(.vst_64, &.{ self.tv(0), p[1] }, &.{}, .i64);
                        try self.tst(.i64, .q, a, d);
                        try self.tupd(p[0], 1, 2);
                    },
                    .vst_128_s3 => {
                        try self.tstoreQ();
                        try self.tupd(p[0], 1, 2);
                    },
                    .mv_qr_s3 => try self.tdo(.mv_qr, &.{ self.tv(0), self.tv(1) }, &.{}),
                    .fft_vst_decp_s3 => {
                        const lo = try self.taddr(1, 0xfffffff0, 0);
                        const hi = try self.taddr(1, 0xfffffff0, 8);
                        const dl = try self.tcall(.fft_vst_64, &.{ self.tv(0), self.tv(2), 0 }, &.{}, .i64);
                        const dh = try self.tcall(.fft_vst_64, &.{ self.tv(0), self.tv(2), 1 }, &.{}, .i64);
                        try self.tst(.i64, .q, lo, dl);
                        try self.tst(.i64, .q, hi, dh);
                        try self.setAr(self.tv(1), try self.bin(.sub, self.ta(1), try self.k(16)));
                    },
                    .ldf_128_ip, .ldf_128_xp, .stf_128_ip, .stf_128_xp, .ldf_64_ip, .ldf_64_xp, .stf_64_ip, .stf_64_xp => {
                        const wide = switch (sem.xl) {
                            .ldf_128_ip, .ldf_128_xp, .stf_128_ip, .stf_128_xp => true,
                            else => false,
                        };
                        const is_load = switch (sem.xl) {
                            .ldf_128_ip, .ldf_128_xp, .ldf_64_ip, .ldf_64_xp => true,
                            else => false,
                        };
                        const xp = switch (sem.xl) {
                            .ldf_128_xp, .stf_128_xp, .ldf_64_xp, .stf_64_xp => true,
                            else => false,
                        };
                        const n: usize = if (wide) 4 else 2;
                        for (0..n) |w| {
                            const a = try self.taddr(n, if (wide) 0xfffffff0 else 0xfffffff8, @intCast(w * 4));
                            const f = try self.g.f(self.tv(n - 1 - w));
                            if (is_load) {
                                try self.b.guestLoad(T, f, a, mo(.l, false, false));
                            } else {
                                try self.b.guestStore(T, a, f, mo(.l, false, false));
                            }
                        }
                        if (xp) try self.tincr(n, n + 1) else try self.tinc(n, self.tv(n + 1));
                    },
                    .mov_qacc_s3 => try self.tdo(.mov_qacc, &.{ p[0], self.tv(0) }, &.{}),
                    .movi_s3 => if (p[0] == tie.Movi.a) {
                        const d = try self.tcall(.movi_a, &.{ self.tv(0), self.tv(2) }, &.{}, T);
                        try self.setAr(self.tv(1), d);
                    } else {
                        try self.tdo(.movi_q, &.{ self.tv(0), self.tv(2) }, &.{self.ta(1)});
                    },
                    .zip_s3 => try self.tdo(if (p[0] == 0) .vzip else .vunzip, &.{ self.tv(0), self.tv(1), p[1] }, &.{}),
                    .vadds_s3, .vmul_s3, .vmax_s3, .vmin_s3 => {
                        const inc = p[1] == tie.Addr.inc16;
                        const s: usize = if (inc) 2 else 0;
                        if (inc and p[2] == tie.Ldst.store) try self.tstoreQ();
                        const q = [3]u32{ self.tv(s), self.tv(s + 1), self.tv(s + 2) };
                        switch (sem.xl) {
                            .vadds_s3 => try self.tdo(if (p[3] == tie.Arith.add) .vadds else .vsubs, &.{ q[0], q[1], q[2], p[0] }, &.{}),
                            .vmul_s3 => try self.tdo(.vmul, &.{ q[0], q[1], q[2], p[0] }, &.{try self.tsar()}),
                            .vmax_s3 => try self.tdo(.vmax, &.{ q[0], q[1], q[2], p[0] }, &.{}),
                            else => try self.tdo(.vmin, &.{ q[0], q[1], q[2], p[0] }, &.{}),
                        }
                        if (inc) {
                            if (p[2] == tie.Ldst.load) try self.tloadQ();
                            try self.tinc(1, 16);
                        }
                    },
                    .cmul_s3 => {
                        const inc = p[0] == tie.Addr.inc16;
                        if (inc and p[1] == tie.Ldst.store) try self.tstoreQ();
                        const s: usize = if (p[0] == tie.Addr.nop) 0 else 2;
                        try self.tdo(.cmul, &.{ self.tv(s), self.tv(s + 1), self.tv(s + 2), self.tv(s + 3) }, &.{try self.tsar()});
                        if (inc and p[1] == tie.Ldst.load) try self.tloadQ();
                        if (inc) try self.tinc(1, 16);
                    },
                    .vmulas_accx_s3 => {
                        const s: usize = if (p[1] == tie.Addr.nop) 0 else 3;
                        try self.tdo(.vmulas_accx, &.{ self.tv(s), self.tv(s + 1), p[0] }, &.{});
                        if (p[1] != tie.Addr.nop) try self.tloadQ();
                        try self.tupd(p[1], 1, 2);
                        if (p[2] == tie.Vmul.qup) try self.tdo(.vmulas_qup, &.{ self.tv(s + 2), self.tv(s + 3) }, &.{});
                    },
                    .vmulas_qacc_s3 => {
                        const s: usize = switch (p[1]) {
                            tie.Addr.nop => 0,
                            tie.Addr.ldbc_inc1 => 2,
                            else => 3,
                        };
                        try self.tdo(.vmulas_qacc, &.{ self.tv(s), self.tv(s + 1), p[0] }, &.{});
                        if (p[1] == tie.Addr.ldbc_inc1) {
                            if (p[0] == tie.Vmul.s8 or p[0] == tie.Vmul.u8_) try self.tvldbc(tie.Addr.ldbc_inc1, tie.Vldbc.b8);
                            if (p[0] == tie.Vmul.s16 or p[0] == tie.Vmul.u16_) try self.tvldbc(tie.Addr.ldbc_inc1, tie.Vldbc.b16);
                        }
                        if (p[1] == tie.Addr.ip or p[1] == tie.Addr.xp) {
                            try self.tloadQ();
                            try self.tupd(p[1], 1, 2);
                        }
                        if (p[2] == tie.Vmul.qup) try self.tdo(.vmulas_qup, &.{ self.tv(s + 2), self.tv(s + 3) }, &.{});
                    },
                    .vsmulas_qacc_s3 => {
                        const s: usize = if (p[1] == tie.Addr.inc16) 2 else 0;
                        try self.tdo(.vsmulas, &.{ self.tv(s), self.tv(s + 1), p[0], self.tv(s + 2) }, &.{});
                        if (p[1] == tie.Addr.inc16) {
                            try self.tloadQ();
                            try self.tinc(1, 16);
                        }
                    },
                    .srcmb_qacc_s3 => try self.tdo(.srcmb_qacc, &.{ self.tv(0), p[0], self.tv(2) }, &.{self.ta(1)}),
                    .vrelu_s3 => try self.tdo(.vrelu, &.{ self.tv(0), p[0] }, &.{ self.ta(1), self.ta(2) }),
                    .vprelu_s3 => try self.tdo(.vprelu, &.{ self.tv(0), self.tv(1), self.tv(2), p[0] }, &.{self.ta(3)}),
                    .vcmp_s3 => try self.tdo(.vcmp, &.{ self.tv(0), self.tv(1), self.tv(2), p[0], p[1] }, &.{}),
                    .bw_logic_s3 => {
                        const y: usize = if (p[0] == tie.Bw.not) 1 else 2;
                        try self.tdo(.bw_logic, &.{ self.tv(0), self.tv(1), self.tv(y), p[0] }, &.{});
                    },
                    // The fork's qs0 is operand 1, qs1 operand 0.
                    .sxci_2q_s3 => try self.tdo(.sxci_2q, &.{ self.tv(1), self.tv(0), p[0] }, &.{try self.k(self.tv(2))}),
                    .sxcxxp_2q_s3 => {
                        try self.tdo(.sxci_2q, &.{ self.tv(1), self.tv(0), p[0] }, &.{self.ta(2)});
                        try self.tincr(2, 3);
                    },
                    .srcq_128_st_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(2, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tcall(.srcq_64_rd, &.{ self.tv(0), self.tv(1), @intCast(h) }, &.{}, .i64);
                            try self.tst(.i64, .q, a, d);
                        }
                        try self.tinc(2, 16);
                    },
                    .vsx32_s3 => try self.tdo(.vsx32, &.{ self.tv(0), self.tv(1), p[0] }, &.{try self.tsar()}),
                    .src_q_s3 => if (p[0] == tie.Addr.nop) {
                        try self.tdo(.src_q, &.{ self.tv(0), self.tv(1), self.tv(2), p[1] }, &.{});
                    } else {
                        try self.tdo(.vmulas_qup, &.{ self.tv(3), self.tv(4) }, &.{});
                        try self.tloadQ();
                        try self.tupd(p[0], 1, 2);
                    },
                    .r2bf_st_s3 => {
                        const lo = try self.taddr(3, 0xfffffff0, 0);
                        const hi = try self.taddr(3, 0xfffffff0, 8);
                        const c = [_]u32{ self.tv(0), self.tv(1), self.tv(2), self.tv(4) };
                        const dl = try self.tcall(.r2bf_st_low, &c, &.{}, .i64);
                        try self.tst(.i64, .q, lo, dl);
                        const dh = try self.tcall(.r2bf_st_high, &c, &.{}, .i64);
                        try self.tst(.i64, .q, hi, dh);
                        try self.tinc(3, 16);
                    },
                    .r2bf_s3 => try self.tdo(.r2bf, &.{ self.tv(0), self.tv(1), self.tv(2), self.tv(3), self.tv(4) }, &.{}),
                    .fft_cmul_ld_s3 => {
                        try self.tdo(.fft_cmul_ld, &.{ self.tv(3), self.tv(4), self.tv(5), self.tv(6) }, &.{try self.tsar()});
                        try self.tloadQ();
                        try self.tincr(1, 2);
                    },
                    .fft_cmul_st_s3 => {
                        const lo = try self.taddr(3, 0xfffffff0, 0);
                        const hi = try self.taddr(3, 0xfffffff0, 8);
                        const c = [_]u32{ self.tv(0), self.tv(1), self.tv(2), self.tv(5), self.tv(6), self.tv(7) };
                        const dl = try self.tcall(.fft_cmul_st_low, &c, &.{try self.tsar()}, .i64);
                        try self.tst(.i64, .q, lo, dl);
                        const dh = try self.tcall(.fft_cmul_st_high, &c, &.{try self.tsar()}, .i64);
                        try self.tst(.i64, .q, hi, dh);
                        try self.tincr(3, 4);
                    },
                    .bitrev_s3 => {
                        try self.tdo(.bitrev, &.{self.tv(0)}, &.{self.ta(1)});
                        try self.tinc(1, 8);
                    },
                    .fft_ams_s16_ld_incp, .fft_ams_s16_ld_decp => {
                        const c = [_]u32{ self.tv(2), self.tv(3), self.tv(4), self.tv(5), self.tv(6), self.tv(7) };
                        const decp = sem.xl == .fft_ams_s16_ld_decp;
                        try self.tdo(if (decp) .fft_ams_s16_decp else .fft_ams_s16, &c, &.{try self.tsar()});
                        try self.tloadQ();
                        if (decp) {
                            try self.tdo(.fft_ams_exchange_q, &.{self.tv(0)}, &.{});
                            try self.setAr(self.tv(1), try self.bin(.sub, self.ta(1), try self.k(16)));
                        } else {
                            try self.tinc(1, 16);
                        }
                    },
                    .fft_ams_s16_ld_incp_uaup => {
                        const c = [_]u32{ self.tv(2), self.tv(3), self.tv(4), self.tv(5), self.tv(6), self.tv(7) };
                        try self.tdo(.fft_ams_s16_uqup, &c, &.{try self.tsar()});
                        const lo = try self.taddr(1, 0xfffffff0, 0);
                        const hi = try self.taddr(1, 0xfffffff0, 8);
                        const dl = try self.tld(.i64, .q, lo);
                        const dh = try self.tld(.i64, .q, hi);
                        try self.tdo(.fft_ams_ld_uaup, &.{self.tv(0)}, &.{ dl, dh });
                        try self.tinc(1, 16);
                    },
                    .fft_ams_s16_st_incp => {
                        const c = [_]u32{ self.tv(0), self.tv(1), self.tv(4), self.tv(5), self.tv(6) };
                        const one = self.tv(7) != 0;
                        const sar = try self.tsar();
                        const dl = try self.tcall(if (one) .fft_ams_st_1_low else .fft_ams_st_0_low, &c, &.{ self.ta(2), sar }, .i64);
                        const dh = try self.tcall(if (one) .fft_ams_st_1_high else .fft_ams_st_0_high, &c, &.{ self.ta(2), sar }, .i64);
                        const lo = try self.taddr(3, 0xfffffff0, 0);
                        const hi = try self.taddr(3, 0xfffffff0, 8);
                        try self.tst(.i64, .q, lo, dl);
                        try self.tst(.i64, .q, hi, dh);
                        const at = try self.tcall(.fft_ams_st_at, &.{}, &.{}, T);
                        try self.setAr(self.tv(2), at);
                        try self.tinc(3, 16);
                    },
                    .wr_mask_gpio_out_s3 => switch (p[0]) {
                        tie.Gpio.mask => try self.tdo(.wr_mask_gpio, &.{p[0]}, &.{ self.ta(0), self.ta(1) }),
                        tie.Gpio.set, tie.Gpio.clr => try self.tdo(.wr_mask_gpio, &.{p[0]}, &.{ try self.k(self.tv(0)), try self.k(p[0]) }),
                        else => {
                            const d = try self.tcall(.wr_mask_gpio, &.{p[0]}, &.{ try self.k(p[0]), try self.k(p[0]) }, T);
                            try self.setAr(self.tv(0), d);
                        },
                    },
                    .ld_accx_ip_s3 => {
                        const a = try self.taddr(0, 0xfffffff8, 0);
                        const d = try self.tld(.i64, .q, a);
                        try self.tdo(.ld_accx, &.{}, &.{d});
                        try self.tinc(0, self.tv(1));
                    },
                    .srs_accx_s3 => {
                        const sh = try self.bin(.bit_and, self.ta(1), try self.k(0x3f));
                        const d = try self.tcall(.srs_accx, &.{}, &.{sh}, T);
                        try self.setAr(self.tv(0), d);
                    },
                    .ld_qacc_x_h_32_ip_s3 => {
                        const a = try self.taddr(0, 0xfffffffc, 0);
                        const d = try self.tld(T, .l, a);
                        try self.tdo(.ld_qacc_h_32, &.{p[0]}, &.{d});
                        try self.tinc(0, self.tv(1));
                    },
                    .ld_qacc_x_l_128_ip_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(0, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tld(.i64, .q, a);
                            try self.tdo(.ld_qacc_l_128, &.{ p[0], @intCast(h) }, &.{d});
                        }
                        try self.tinc(0, self.tv(1));
                    },
                    .st_qacc_x_h_32_ip_s3 => {
                        const a = try self.taddr(0, 0xfffffffc, 0);
                        const d = try self.tcall(.st_qacc_h_32, &.{p[0]}, &.{}, T);
                        try self.tst(T, .l, a, d);
                        try self.tinc(0, self.tv(1));
                    },
                    .st_qacc_x_l_128_ip_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(0, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tcall(.st_qacc_l_128, &.{ p[0], @intCast(h) }, &.{}, .i64);
                            try self.tst(.i64, .q, a, d);
                        }
                        try self.tinc(0, self.tv(1));
                    },
                    .st_accx_ip_s3 => {
                        const a = try self.taddr(0, 0xfffffff8, 0);
                        const d = try self.tcall(.st_accx, &.{}, &.{}, .i64);
                        try self.tst(.i64, .q, a, d);
                        try self.tinc(0, self.tv(1));
                    },
                    .ld_ua_state_ip_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(0, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tld(.i64, .q, a);
                            try self.tdo(.ld_ua_state, &.{@intCast(h)}, &.{d});
                        }
                        try self.tinc(0, self.tv(1));
                    },
                    .st_ua_state_ip_s3 => {
                        for (0..2) |h| {
                            const a = try self.taddr(0, 0xfffffff0, @intCast(h * 8));
                            const d = try self.tcall(.st_ua_state, &.{@intCast(h)}, &.{}, .i64);
                            try self.tst(.i64, .q, a, d);
                        }
                        try self.tinc(0, self.tv(1));
                    },
                    .ldxq_32_s3, .stxq_32_s3 => {
                        const ld = sem.xl == .ldxq_32_s3;
                        const data = if (ld) .none else try self.tcall(.stxq_32, &.{ self.tv(0), self.tv(3) }, &.{}, T);
                        const off = try self.tcall(.ldstxq_addr, &.{ self.tv(1), self.tv(4) }, &.{}, T);
                        const a = try self.bin(.bit_and, try self.bin(.add, self.ta(2), off), try self.k(0xfffffffc));
                        if (ld) {
                            const d = try self.tld(T, .l, a);
                            try self.tdo(.ldxq_32, &.{ self.tv(0), self.tv(3) }, &.{d});
                        } else {
                            try self.tst(T, .l, a, data);
                        }
                    },
                    .zero => if (p[0] == tie.Zero.qx) {
                        try self.tdo(.zero, &.{ p[0], self.tv(0) }, &.{});
                    } else {
                        try self.tdo(.zero, &.{ p[0], 0 }, &.{});
                    },
                    .wur => try self.tdo(.wur, &.{p[0]}, &.{self.ta(0)}),
                    .rur => try self.setAr(self.tv(0), try self.tcall(.rur, &.{p[0]}, &.{}, T)),
                }
                return .next;
            }

            fn mac16(self: *L) !Flow {
                const i = self.in;
                const b = self.b;
                const m = i.mac;
                var vaddr: TempRef = .none;
                var mem: TempRef = .none;
                if (m.ld != 0) {
                    vaddr = try self.local(try self.bin(.add, self.ar(i.s), try self.k(@bitCast(@as(i32, m.ld)))));
                    mem = try b.newLocal(T);
                    try b.guestLoad(T, mem, vaddr, mo(.l, false, true));
                }
                if (m.kind != .none) {
                    const xa = switch (m.src) {
                        .aa, .ad => self.ar(i.s),
                        .da, .dd => try self.sr(SR.M0 + i.mx),
                    };
                    const ya = switch (m.src) {
                        .aa, .da => self.ar(i.t),
                        .ad, .dd => try self.sr(SR.M0 + i.my),
                    };
                    const unsigned = m.kind == .umul;
                    const m1 = try self.half(xa, m.half & 1 != 0, unsigned);
                    const m2 = try self.half(ya, m.half & 2 != 0, unsigned);
                    const acclo = try self.sr(SR.ACCLO);
                    const acchi = try self.sr(SR.ACCHI);
                    if (m.kind == .mul or m.kind == .umul) {
                        try b.binop(.mul, T, acclo, m1, m2);
                        if (m.kind == .umul) {
                            try b.movi(T, acchi, 0);
                        } else {
                            try b.binop(.sar, T, acchi, acclo, try self.k(31));
                        }
                    } else {
                        const lo = try self.bin(.mul, m1, m2);
                        const hi = try self.bin(.sar, lo, try self.k(31));
                        const nlo = try self.tmp();
                        const nhi = try self.tmp();
                        try b.op2(if (m.kind == .mula) .add2 else .sub2, T, nlo, nhi, &.{ acclo, acchi, lo, hi });
                        try b.mov(T, acclo, nlo);
                        try b.unop(.ext8s, T, acchi, nhi);
                    }
                }
                if (m.ld != 0) {
                    try self.setAr(i.s, vaddr);
                    try b.mov(T, try self.sr(SR.M0 + i.mw), mem);
                }
                return .next;
            }

            fn half(self: *L, v: TempRef, hi: bool, unsigned: bool) !TempRef {
                if (hi) return self.bin(if (unsigned) .shr else .sar, v, try self.k(16));
                return self.un(if (unsigned) .ext16u else .ext16s, v);
            }

            fn callw(self: *L, n: u32, target: ?u32) !Flow {
                const b = self.b;
                const dest = if (target) |t| try self.k(t) else try self.local(self.ar(self.in.s));
                const ps = try self.sr(SR.PS);
                try b.deposit(T, ps, ps, try self.k(n), PS.callinc_shift, 2);
                try self.setAr(n << 2, try self.k((n << 30) | (self.next & 0x3fffffff)));
                if (target) |t| {
                    // QEMU leaves a windowed call's TB through slot 0 only when
                    // the target is on the same page.
                    try self.jumpTo(t);
                } else {
                    try self.jumpReg(dest);
                }
                return .jumped;
            }

            /// RSR (and XSR's read): the SR's value.
            fn readSr(self: *L, n: u32) !TempRef {
                return switch (n) {
                    SR.CCOUNT, SR.INTSET => blk: {
                        const d = try self.tmp();
                        try self.call(.rsr, d, &.{try self.k(n)});
                        break :blk d;
                    },
                    SR.PTEVADDR => blk: {
                        const v = try self.bin(.shr, try self.sr(SR.EXCVADDR), try self.k(10));
                        const o = try self.bin(.bit_or, v, try self.sr(SR.PTEVADDR));
                        break :blk self.bin(.bit_and, o, try self.k(0xfffffffc));
                    },
                    else => self.local(try self.sr(n)),
                };
            }

            /// WSR (and XSR's write): the value written, and whether the block
            /// ends after it (and how).
            fn writeSr(self: *L, n: u32, v: TempRef) !Flow {
                const b = self.b;
                switch (n) {
                    SR.SAR => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0x3f));
                        return .next;
                    },
                    SR.ACCHI => {
                        try b.unop(.ext8s, T, try self.sr(n), v);
                        return .next;
                    },
                    SR.BR => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0xffff));
                        return .next;
                    },
                    SR.MEMCTL => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(cfg.memctl_mask orelse 0));
                        return .next;
                    },
                    SR.ATOMCTL => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0x3f));
                        return .next;
                    },
                    SR.CPENABLE => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0xff));
                        return .end;
                    },
                    SR.ITLBCFG, SR.DTLBCFG => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0x01130000));
                        return .next;
                    },
                    SR.ICOUNTLEVEL => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0xf));
                        return .end;
                    },
                    SR.LITBASE => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0xfffff001));
                        return .end;
                    },
                    SR.PTEVADDR => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(0xffc00000));
                        return .next;
                    },
                    SR.WINDOWSTART => {
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k((@as(u32, 1) << (cfg.nareg / 4)) - 1));
                        return .end;
                    },
                    SR.PS => {
                        var mask: u32 = PS.woe | PS.callinc | PS.owb | PS.um | PS.excm | PS.intlevel;
                        if (cfg.mmu == .ptp) mask |= PS.ring;
                        if (cfg.mmu != .ptp) {
                            try b.binop(.bit_and, T, try self.sr(n), v, try self.k(mask));
                            return .end;
                        }
                        // The fast path's translations were checked at the old
                        // ring (they carry none of their own).
                        const old = try self.local(try self.sr(n));
                        try b.binop(.bit_and, T, try self.sr(n), v, try self.k(mask));
                        try self.call(.ps_written, null, &.{old});
                        return .end;
                    },
                    SR.LBEG, SR.LEND => {
                        try b.mov(T, try self.sr(n), v);
                        return .end;
                    },
                    SR.INTENABLE => {
                        try b.mov(T, try self.sr(n), v);
                        return .end_slot0;
                    },
                    SR.WINDOWBASE,
                    SR.RASID,
                    SR.CCOUNT,
                    SR.INTSET,
                    SR.INTCLEAR,
                    SR.CCOMPARE0,
                    SR.CCOMPARE0 + 1,
                    SR.CCOMPARE0 + 2,
                    SR.IBREAKENABLE,
                    SR.IBREAKA0,
                    SR.IBREAKA0 + 1,
                    => {
                        try self.call(.wsr, null, &.{ try self.k(n), v });
                        return switch (n) {
                            SR.WINDOWBASE, SR.RASID => .end,
                            else => .end_slot0,
                        };
                    },
                    SR.DBREAKA0, SR.DBREAKA0 + 1, SR.DBREAKC0, SR.DBREAKC0 + 1 => {
                        try self.call(.wsr, null, &.{ try self.k(n), v });
                        return .next;
                    },
                    else => {
                        try b.mov(T, try self.sr(n), v);
                        return .next;
                    },
                }
            }

            fn op(self: *L) !Flow {
                const i = self.in;
                const b = self.b;
                switch (i.op) {
                    .abs => try self.setAr(i.r, try self.absv(self.ar(i.t))),
                    .add, .add_n => try self.setAr(i.r, try self.bin(.add, self.ar(i.s), self.ar(i.t))),
                    .addi, .addmi, .addi_n => {
                        const src = if (i.op == .addi_n) i.s else i.s;
                        const dst = if (i.op == .addi_n) i.r else i.t;
                        try self.setAr(dst, try self.bin(.add, self.ar(src), try self.k(i.imm)));
                    },
                    .addx2, .addx4, .addx8 => {
                        const sh: u32 = switch (i.op) {
                            .addx2 => 1,
                            .addx4 => 2,
                            else => 3,
                        };
                        try self.setAr(i.r, try self.bin(.add, try self.bin(.shl, self.ar(i.s), try self.k(sh)), self.ar(i.t)));
                    },
                    .subx2, .subx4, .subx8 => {
                        const sh: u32 = switch (i.op) {
                            .subx2 => 1,
                            .subx4 => 2,
                            else => 3,
                        };
                        try self.setAr(i.r, try self.bin(.sub, try self.bin(.shl, self.ar(i.s), try self.k(sh)), self.ar(i.t)));
                    },
                    .sub => try self.setAr(i.r, try self.bin(.sub, self.ar(i.s), self.ar(i.t))),
                    .@"and" => try self.setAr(i.r, try self.bin(.bit_and, self.ar(i.s), self.ar(i.t))),
                    .@"or" => try self.setAr(i.r, try self.bin(.bit_or, self.ar(i.s), self.ar(i.t))),
                    .xor => try self.setAr(i.r, try self.bin(.bit_xor, self.ar(i.s), self.ar(i.t))),
                    .neg => try self.setAr(i.r, try self.un(.neg, self.ar(i.t))),
                    .mov_n => try self.setAr(i.t, self.ar(i.s)),
                    .movi => try self.setAr(i.t, try self.k(i.imm)),
                    .movi_n => try self.setAr(i.s, try self.k(i.imm)),
                    .moveqz, .movnez, .movltz, .movgez => {
                        const cc: ir.Cond = switch (i.op) {
                            .moveqz => .eq,
                            .movnez => .ne,
                            .movltz => .lt,
                            else => .ge,
                        };
                        const d = try self.tmp();
                        try b.movcond(T, cc, d, self.ar(i.t), try self.k(0), self.ar(i.s), self.ar(i.r));
                        try self.setAr(i.r, d);
                    },
                    .extui => {
                        const v = try self.bin(.shr, self.ar(i.t), try self.k(i.imm));
                        const mask: u32 = @truncate((@as(u64, 1) << @intCast(i.imm2)) - 1);
                        try self.setAr(i.r, try self.bin(.bit_and, v, try self.k(mask)));
                    },
                    .slli => try self.setAr(i.r, try self.bin(.shl, self.ar(i.s), try self.k(i.imm & 0x1f))),
                    .srai => try self.setAr(i.r, try self.bin(.sar, self.ar(i.t), try self.k(i.imm))),
                    .srli => try self.setAr(i.r, try self.bin(.shr, self.ar(i.t), try self.k(i.imm))),
                    .sll => return self.shiftSar(.sll),
                    .srl => return self.shiftSar(.srl),
                    .sra => return self.shiftSar(.sra),
                    .src => return self.shiftSar(.src),
                    .ssr, .ssa8l => {
                        const v = if (i.op == .ssa8l) try self.bin(.shl, self.ar(i.s), try self.k(3)) else self.ar(i.s);
                        try b.binop(.bit_and, T, try self.sr(SR.SAR), v, try self.k(0x1f));
                    },
                    .ssl, .ssa8b => {
                        const v = if (i.op == .ssa8b) try self.bin(.shl, self.ar(i.s), try self.k(3)) else self.ar(i.s);
                        const m = try self.bin(.bit_and, v, try self.k(0x1f));
                        try b.binop(.sub, T, try self.sr(SR.SAR), try self.k(32), m);
                    },
                    .ssai => try b.movi(T, try self.sr(SR.SAR), i.imm),
                    .nsa => {
                        const x = self.ar(i.s);
                        const y = try self.bin(.bit_xor, x, try self.bin(.sar, x, try self.k(31)));
                        try self.setAr(i.t, try self.bin(.sub, try self.un(.clz, y), try self.k(1)));
                    },
                    .nsau => try self.setAr(i.t, try self.un(.clz, self.ar(i.s))),
                    .min, .max, .minu, .maxu => {
                        const cc: ir.Cond = switch (i.op) {
                            .min => .lt,
                            .max => .gt,
                            .minu => .ltu,
                            else => .gtu,
                        };
                        const d = try self.tmp();
                        try b.movcond(T, cc, d, self.ar(i.s), self.ar(i.t), self.ar(i.s), self.ar(i.t));
                        try self.setAr(i.r, d);
                    },
                    .sext => {
                        const d = try self.tmp();
                        try b.extract(T, d, self.ar(i.s), 0, @intCast(i.imm + 1), true);
                        try self.setAr(i.r, d);
                    },
                    .clamps => {
                        const lo: u32 = @bitCast(@as(i32, -1) << @intCast(i.imm));
                        const hi: u32 = (@as(u32, 1) << @intCast(i.imm)) - 1;
                        const x = self.ar(i.s);
                        const d1 = try self.tmp();
                        try b.movcond(T, .gt, d1, x, try self.k(lo), x, try self.k(lo));
                        const d2 = try self.tmp();
                        try b.movcond(T, .lt, d2, d1, try self.k(hi), d1, try self.k(hi));
                        try self.setAr(i.r, d2);
                    },
                    .mul16u, .mul16s => {
                        const o: Opcode = if (i.op == .mul16s) .ext16s else .ext16u;
                        try self.setAr(i.r, try self.bin(.mul, try self.un(o, self.ar(i.s)), try self.un(o, self.ar(i.t))));
                    },
                    .mull => try self.setAr(i.r, try self.bin(.mul, self.ar(i.s), self.ar(i.t))),
                    .salt, .saltu => {
                        const d = try self.tmp();
                        try b.setcond(T, if (i.op == .salt) .lt else .ltu, d, self.ar(i.s), self.ar(i.t));
                        try self.setAr(i.r, d);
                    },
                    .tie => return self.tieOp(),
                    .muluh, .mulsh => {
                        const lo = try self.tmp();
                        const hi = try self.tmp();
                        try b.op2(if (i.op == .mulsh) .muls2 else .mulu2, T, lo, hi, &.{ self.ar(i.s), self.ar(i.t) });
                        try self.setAr(i.r, hi);
                    },
                    .quou => try self.setAr(i.r, try self.bin(.divu, self.ar(i.s), self.ar(i.t))),
                    .remu => try self.setAr(i.r, try self.bin(.remu, self.ar(i.s), self.ar(i.t))),
                    .quos, .rems => {
                        // 0x80000000 / -1: QUOS gives 0x80000000, REMS 0.
                        const d = try b.newLocal(T);
                        const normal = try b.newLabel();
                        const done = try b.newLabel();
                        try b.brcond(T, .ne, self.ar(i.s), try self.k(0x80000000), normal);
                        try b.brcond(T, .ne, self.ar(i.t), try self.k(0xffffffff), normal);
                        try b.movi(T, d, if (i.op == .quos) 0x80000000 else 0);
                        try b.br(done);
                        try b.setLabel(normal);
                        try b.binop(if (i.op == .quos) .divs else .rems, T, d, self.ar(i.s), self.ar(i.t));
                        try b.setLabel(done);
                        try self.setAr(i.r, d);
                    },
                    .l8ui => return self.load(.b, false),
                    .l16ui => return self.load(.w, false),
                    .l16si => return self.load(.w, true),
                    .l32i, .l32i_n => return self.load(.l, false),
                    .l32ai => {
                        const d = try self.tmp();
                        try b.guestLoad(T, d, try self.alignedAddr(try self.addr(i.s, i.imm)), mo(.l, false, true));
                        try self.setAr(i.t, d);
                    },
                    .s8i => return self.store(.b),
                    .s16i => return self.store(.w),
                    .s32i, .s32i_n, .s32nb => return self.store(.l),
                    .s32ri => try b.guestStore(T, try self.alignedAddr(try self.addr(i.s, i.imm)), self.ar(i.t), mo(.l, false, true)),
                    .l32e, .s32e => {
                        const a = try self.addr(i.s, i.imm);
                        var m = mo(.l, false, true);
                        // The ring PS.RING says, not EXCM's ring 0.
                        m.unpriv = true;
                        if (i.op == .l32e) {
                            const d = try self.tmp();
                            try b.guestLoad(T, d, a, m);
                            try self.setAr(i.t, d);
                        } else {
                            try b.guestStore(T, a, self.ar(i.t), m);
                        }
                    },
                    .l32r => {
                        const a = if (self.litbase)
                            try self.bin(.add, try self.bin(.bit_and, try self.sr(SR.LITBASE), try self.k(0xfffff000)), try self.k(i.imm -% (((self.pc +% 3) & ~@as(u32, 3)))))
                        else
                            try self.k(i.imm);
                        const d = try self.tmp();
                        try b.guestLoad(T, d, a, mo(.l, false, false));
                        try self.setAr(i.t, d);
                    },
                    .s32c1i => {
                        const a = try self.alignedAddr(try self.local(try self.bin(.add, self.ar(i.s), try self.k(i.imm))));
                        const v = try self.local(self.ar(i.t));
                        try self.call(.check_atomctl, null, &.{ try self.k(self.pc), a });
                        const old = try self.tmp();
                        try b.emit(.{ .op = .cmpxchg, .ty = T, .dst = old, .args = .{ a, try self.sr(SR.SCOMPARE1), v, .none }, .mem = mo(.l, false, true) });
                        try self.setAr(i.t, old);
                    },
                    .memw, .extw, .isync, .rsync, .esync, .dsync, .excw, .nop, .nop_n => {},
                    .dpfr, .dpfw, .dpfro, .dpfwo, .dii, .diu, .diwb, .diwbi, .iii, .iiu, .ipf, .licw, .sicw, .sdct, .sict => {},
                    .dhi, .dhu, .dhwb, .dhwbi, .dpfl => {
                        // QEMU loads a byte (for the access check) and drops it.
                        const d = try self.tmp();
                        try b.guestLoad(T, d, try self.bin(.add, self.ar(i.s), try self.k(i.imm)), mo(.b, false, false));
                    },
                    .ihi, .ihu, .ipfl => {
                        // QEMU's itlb_hit_test: the address translated for a
                        // fetch -- an ITLB refill, or the fetch's exception.
                        const a = try self.local(try self.bin(.add, self.ar(i.s), try self.k(i.imm)));
                        try self.call(.itlb_hit, null, &.{ try self.k(self.pc), a });
                    },
                    .ldct, .lict => try self.setAr(i.t, try self.k(0)),
                    .rer => try self.setAr(i.t, try self.k(0)),
                    .wer => {},
                    .j => {
                        try self.jumpTo(i.imm);
                        return .jumped;
                    },
                    .jx => {
                        try self.jumpReg(try self.local(self.ar(i.s)));
                        return .jumped;
                    },
                    .call0 => {
                        try self.setAr(0, try self.k(self.next));
                        try self.jumpTo(i.imm);
                        return .jumped;
                    },
                    .callx0 => {
                        const t = try self.local(self.ar(i.s));
                        try self.setAr(0, try self.k(self.next));
                        try self.jumpReg(t);
                        return .jumped;
                    },
                    .call4 => return self.callw(1, i.imm),
                    .call8 => return self.callw(2, i.imm),
                    .call12 => return self.callw(3, i.imm),
                    .callx4 => return self.callw(1, null),
                    .callx8 => return self.callw(2, null),
                    .callx12 => return self.callw(3, null),
                    .ret, .ret_n => {
                        try self.jumpReg(try self.local(self.ar(0)));
                        return .jumped;
                    },
                    .retw, .retw_n => {
                        try b.movi(T, self.g.pc, self.pc);
                        const t = try self.tmp();
                        try self.call(.retw, t, &.{try self.k(self.pc)});
                        try self.jumpReg(t);
                        return .jumped;
                    },
                    .entry => {
                        try b.movi(T, self.g.pc, self.pc);
                        try self.call(.entry, null, &.{ try self.k(self.pc), try self.k(i.s), try self.k(i.imm) });
                        return .end;
                    },
                    .movsp => {
                        try b.movi(T, self.g.pc, self.pc);
                        try self.call(.movsp, null, &.{try self.k(self.pc)});
                        try self.setAr(i.t, self.ar(i.s));
                    },
                    .rotw => {
                        try self.call(.rotw, null, &.{try self.k(i.imm)});
                        return .end;
                    },
                    .beqz, .beqz_n => return self.brcond(.eq, self.ar(i.s), try self.k(0), i.imm),
                    .bnez, .bnez_n => return self.brcond(.ne, self.ar(i.s), try self.k(0), i.imm),
                    .bltz => return self.brcond(.lt, self.ar(i.s), try self.k(0), i.imm),
                    .bgez => return self.brcond(.ge, self.ar(i.s), try self.k(0), i.imm),
                    .beqi => return self.brcond(.eq, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .bnei => return self.brcond(.ne, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .blti => return self.brcond(.lt, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .bgei => return self.brcond(.ge, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .bltui => return self.brcond(.ltu, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .bgeui => return self.brcond(.geu, self.ar(i.s), try self.k(i.imm2), i.imm),
                    .beq => return self.brcond(.eq, self.ar(i.s), self.ar(i.t), i.imm),
                    .bne => return self.brcond(.ne, self.ar(i.s), self.ar(i.t), i.imm),
                    .blt => return self.brcond(.lt, self.ar(i.s), self.ar(i.t), i.imm),
                    .bge => return self.brcond(.ge, self.ar(i.s), self.ar(i.t), i.imm),
                    .bltu => return self.brcond(.ltu, self.ar(i.s), self.ar(i.t), i.imm),
                    .bgeu => return self.brcond(.geu, self.ar(i.s), self.ar(i.t), i.imm),
                    .bany, .bnone => {
                        const v = try self.bin(.bit_and, self.ar(i.s), self.ar(i.t));
                        return self.brcond(if (i.op == .bany) .ne else .eq, v, try self.k(0), i.imm);
                    },
                    .ball, .bnall => {
                        const v = try self.bin(.bit_and, self.ar(i.s), self.ar(i.t));
                        return self.brcond(if (i.op == .ball) .eq else .ne, v, self.ar(i.t), i.imm);
                    },
                    .bbc, .bbs => {
                        const bitn = try self.bin(.bit_and, self.ar(i.t), try self.k(0x1f));
                        const m = try self.bin(.shl, try self.k(1), bitn);
                        const v = try self.bin(.bit_and, self.ar(i.s), m);
                        return self.brcond(if (i.op == .bbc) .eq else .ne, v, try self.k(0), i.imm);
                    },
                    .bbci, .bbsi => {
                        const v = try self.bin(.bit_and, self.ar(i.s), try self.k(@as(u32, 1) << @intCast(i.imm2)));
                        return self.brcond(if (i.op == .bbci) .eq else .ne, v, try self.k(0), i.imm);
                    },
                    .loop, .loopnez, .loopgtz => {
                        const cnt = try self.local(self.ar(i.s));
                        try b.binop(.sub, T, try self.sr(SR.LCOUNT), cnt, try self.k(1));
                        try b.movi(T, try self.sr(SR.LBEG), self.next);
                        try b.movi(T, try self.sr(SR.LEND), i.imm);
                        if (i.op != .loop) {
                            const go = try b.newLabel();
                            try b.brcond(T, if (i.op == .loopnez) .ne else .gt, cnt, try self.k(0), go);
                            try self.jumpTo(i.imm);
                            try b.setLabel(go);
                        }
                        try self.jumpTo(self.next);
                        return .jumped;
                    },
                    .rsr => try self.setAr(i.t, try self.readSr(i.imm)),
                    .wsr => return self.writeSr(i.imm, try self.local(self.ar(i.t))),
                    .xsr => {
                        // aT gets the register as it is (PTEVADDR's too, not
                        // RSR's view of it), written before the new value
                        // acts: XSR WINDOWBASE's lands in the window it named.
                        const nv = try self.local(self.ar(i.t));
                        const old = try self.local(if (i.imm == SR.PTEVADDR) try self.sr(SR.PTEVADDR) else try self.readSr(i.imm));
                        try self.setAr(i.t, old);
                        return self.writeSr(i.imm, nv);
                    },
                    .rur => switch (i.imm) {
                        // QEMU's translate_xur_f64: nothing, not even aR.
                        UR.F64R_LO, UR.F64R_HI, UR.F64S => {},
                        UR.FCR => try self.setAr(i.r, try self.local(try self.fcrReg())),
                        UR.FSR => try self.setAr(i.r, try self.fp(.rfsr, &.{})),
                        else => try self.setAr(i.r, try self.local(try self.urReg(i.imm))),
                    },
                    .wur => switch (i.imm) {
                        UR.F64R_LO, UR.F64R_HI, UR.F64S => {},
                        UR.FCR => _ = try self.fp(.wfcr, &.{self.ar(i.t)}),
                        UR.FSR => _ = try self.fp(.wfsr, &.{self.ar(i.t)}),
                        else => try b.mov(T, try self.urReg(i.imm), self.ar(i.t)),
                    },
                    .rsil => {
                        const old = try self.tmp();
                        try self.call(.rsil, old, &.{try self.k(i.imm)});
                        try self.setAr(i.t, old);
                        return .end_slot0;
                    },
                    .waiti => {
                        try b.movi(T, self.g.pc, self.next);
                        try self.call(.waiti, null, &.{ try self.k(self.next), try self.k(i.imm) });
                        return .end_slot0;
                    },
                    .rfe, .rfde, .rfwo, .rfwu, .rfi => {
                        const o: u32 = switch (i.op) {
                            .rfe => Rfx.rfe,
                            .rfde => Rfx.rfde,
                            .rfwo => Rfx.rfwo,
                            .rfwu => Rfx.rfwu,
                            else => Rfx.rfi,
                        };
                        if (i.op == .rfi and (i.imm < 2 or i.imm > cfg.nlevel)) return self.illegal();
                        const t = try self.tmp();
                        try self.call(.rfx, t, &.{ try self.k(o), try self.k(i.imm) });
                        try self.jumpReg(t);
                        return .jumped;
                    },
                    .ritlb0, .ritlb1, .rdtlb0, .rdtlb1, .pitlb, .pdtlb => {
                        const o: u32 = switch (i.op) {
                            .ritlb0 => Tlb.ritlb0,
                            .ritlb1 => Tlb.ritlb1,
                            .rdtlb0 => Tlb.ritlb0 | Tlb.dtlb,
                            .rdtlb1 => Tlb.ritlb1 | Tlb.dtlb,
                            .pitlb => Tlb.pitlb,
                            else => Tlb.pitlb | Tlb.dtlb,
                        };
                        if (i.op == .pitlb or i.op == .pdtlb) try b.movi(T, self.g.pc, self.pc);
                        const d = try self.tmp();
                        try self.call(.tlb, d, &.{ try self.k(o), self.ar(i.s), try self.k(0) });
                        try self.setAr(i.t, d);
                    },
                    .iitlb, .idtlb, .witlb, .wdtlb => {
                        const o: u32 = switch (i.op) {
                            .iitlb => Tlb.iitlb,
                            .idtlb => Tlb.iitlb | Tlb.dtlb,
                            .witlb => Tlb.witlb,
                            else => Tlb.witlb | Tlb.dtlb,
                        };
                        try self.call(.tlb, null, &.{ try self.k(o), self.ar(i.s), self.ar(i.t) });
                        return .end;
                    },
                    .mac16 => return self.mac16(),
                    .andb, .andbc, .orb, .orbc, .xorb => {
                        const br = try self.sr(SR.BR);
                        const x = try self.bin(.shr, br, try self.k(i.s));
                        const y = try self.bin(.shr, br, try self.k(i.t));
                        const v = try self.bin(switch (i.op) {
                            .andb => .bit_and,
                            .andbc => .bit_andc,
                            .orb => .bit_or,
                            .orbc => .bit_orc,
                            else => .bit_xor,
                        }, x, y);
                        try b.deposit(T, br, br, v, @intCast(i.r), 1);
                    },
                    .any4, .all4, .any8, .all8 => {
                        // QEMU's translate_all: a carry out of the group.
                        // The group is bs's aligned one (the operand's low
                        // bits are not decoded).
                        const n: u5 = if (i.op == .any4 or i.op == .all4) 4 else 8;
                        const all = i.op == .all4 or i.op == .all8;
                        const bs: u32 = i.s & ~@as(u32, n - 1);
                        const br = try self.sr(SR.BR);
                        const mask: u32 = ((@as(u32, 1) << n) - 1) << @intCast(bs);
                        const m = try self.bin(.bit_and, br, try self.k(mask));
                        const sum = try self.bin(.add, m, try self.k(if (all) @as(u32, 1) << @intCast(bs) else mask));
                        const v = try self.bin(.shr, sum, try self.k(bs + n));
                        try b.deposit(T, br, br, v, @intCast(i.t), 1);
                    },
                    .bf, .bt => {
                        const v = try self.bin(.bit_and, try self.sr(SR.BR), try self.k(@as(u32, 1) << @intCast(i.s)));
                        return self.brcond(if (i.op == .bf) .eq else .ne, v, try self.k(0), i.imm);
                    },
                    .movf, .movt => {
                        const v = try self.bin(.bit_and, try self.sr(SR.BR), try self.k(@as(u32, 1) << @intCast(i.t)));
                        const d = try self.tmp();
                        try b.movcond(T, if (i.op == .movf) .eq else .ne, d, v, try self.k(0), self.ar(i.s), self.ar(i.r));
                        try self.setAr(i.r, d);
                    },
                    // The FPU.
                    .lsi, .lsip, .ssi, .ssip, .lsx, .lsxp, .ssx, .ssxp => {
                        const post = i.op == .lsip or i.op == .ssip or i.op == .lsxp or i.op == .ssxp;
                        const indexed = i.op == .lsx or i.op == .lsxp or i.op == .ssx or i.op == .ssxp;
                        const off = if (indexed) self.ar(i.t) else try self.k(i.imm);
                        const a = if (post) try self.local(self.ar(i.s)) else try self.local(try self.bin(.add, self.ar(i.s), off));
                        const fr = try self.g.f(if (indexed) i.r else i.t);
                        if (i.op == .lsi or i.op == .lsip or i.op == .lsx or i.op == .lsxp) {
                            const d = try self.tmp();
                            try b.guestLoad(T, d, a, mo(.l, false, true));
                            try b.mov(T, fr, d);
                        } else {
                            try b.guestStore(T, a, fr, mo(.l, false, true));
                        }
                        if (post) try self.setAr(i.s, try self.bin(.add, a, off));
                    },
                    .add_s, .sub_s, .mul_s => {
                        const o: Fp = switch (i.op) {
                            .add_s => .add,
                            .sub_s => .sub,
                            else => .mul,
                        };
                        try b.mov(T, try self.g.f(i.r), try self.fp(o, &.{ try self.g.f(i.s), try self.g.f(i.t) }));
                    },
                    .madd_s, .msub_s => {
                        const fr = try self.g.f(i.r);
                        try b.mov(T, fr, try self.fp(if (i.op == .madd_s) .madd else .msub, &.{ fr, try self.g.f(i.s), try self.g.f(i.t) }));
                    },
                    .mkdadj_s => {
                        const fr = try self.g.f(i.r);
                        try b.mov(T, fr, try self.fp(.div_rev, &.{ fr, try self.g.f(i.s) }));
                    },
                    .mksadj_s => try b.mov(T, try self.g.f(i.r), try self.fp(.sqrt, &.{try self.g.f(i.s)})),
                    // The divide and square root sequences' steps QEMU leaves
                    // undone (MKDADJ.S and MKSADJ.S compute the whole result).
                    .maddn_s, .divn_s, .div0_s, .sqrt0_s, .nexp01_s, .addexp_s => {},
                    .round_s, .trunc_s, .floor_s, .ceil_s, .utrunc_s => {
                        // QEMU's rounding mode, FCR's encoding: nearest, to
                        // zero, up, down.
                        const rm: u32 = switch (i.op) {
                            .round_s => 0,
                            .trunc_s, .utrunc_s => 1,
                            .ceil_s => 2,
                            else => 3,
                        };
                        try self.setAr(i.r, try self.fp(if (i.op == .utrunc_s) .ftoui else .ftoi, &.{ try self.g.f(i.s), try self.k(rm), try self.k(i.imm) }));
                    },
                    .float_s, .ufloat_s => try b.mov(T, try self.g.f(i.r), try self.fp(if (i.op == .float_s) .itof else .uitof, &.{ self.ar(i.s), try self.k(i.imm) })),
                    .mov_s, .addexpm_s => try b.mov(T, try self.g.f(i.r), try self.g.f(i.s)),
                    .abs_s => try b.binop(.bit_and, T, try self.g.f(i.r), try self.g.f(i.s), try self.k(0x7fffffff)),
                    .neg_s => try b.binop(.bit_xor, T, try self.g.f(i.r), try self.g.f(i.s), try self.k(0x80000000)),
                    .const_s => {
                        const v = [4]u32{ 0x00000000, 0x3f800000, 0x40000000, 0x3f000000 };
                        try b.movi(T, try self.g.f(i.r), v[i.imm % 4]);
                    },
                    .rfr => try self.setAr(i.r, try self.local(try self.g.f(i.s))),
                    .wfr => try b.mov(T, try self.g.f(i.r), self.ar(i.s)),
                    .un_s, .oeq_s, .ueq_s, .olt_s, .ult_s, .ole_s, .ule_s => {
                        const o: Fp = switch (i.op) {
                            .un_s => .un,
                            .oeq_s => .oeq,
                            .ueq_s => .ueq,
                            .olt_s => .olt,
                            .ult_s => .ult,
                            .ole_s => .ole,
                            else => .ule,
                        };
                        const res = try self.fp(o, &.{ try self.g.f(i.s), try self.g.f(i.t) });
                        const br = try self.sr(SR.BR);
                        try b.deposit(T, br, br, res, @intCast(i.r), 1);
                    },
                    .moveqz_s, .movnez_s, .movltz_s, .movgez_s => {
                        const cc: ir.Cond = switch (i.op) {
                            .moveqz_s => .eq,
                            .movnez_s => .ne,
                            .movltz_s => .lt,
                            else => .ge,
                        };
                        const fr = try self.g.f(i.r);
                        const d = try self.tmp();
                        try b.movcond(T, cc, d, self.ar(i.t), try self.k(0), try self.g.f(i.s), fr);
                        try b.mov(T, fr, d);
                    },
                    .movf_s, .movt_s => {
                        const v = try self.bin(.bit_and, try self.sr(SR.BR), try self.k(@as(u32, 1) << @intCast(i.t)));
                        const fr = try self.g.f(i.r);
                        const d = try self.tmp();
                        try b.movcond(T, if (i.op == .movf_s) .eq else .ne, d, v, try self.k(0), try self.g.f(i.s), fr);
                        try b.mov(T, fr, d);
                    },
                    else => return self.illegal(),
                }
                return .next;
            }

            /// `HelperId.fp`: the operation `o` on up to three operands.
            fn fp(self: *L, o: Fp, args: []const TempRef) !TempRef {
                var all: [4]TempRef = undefined;
                all[0] = try self.k(@intFromEnum(o));
                for (args, 0..) |a, j| all[j + 1] = a;
                const d = try self.tmp();
                try self.call(.fp, d, all[0 .. args.len + 1]);
                return d;
            }

            fn fcrReg(self: *L) !TempRef {
                if (self.g.fcr == .none) self.g.fcr = try self.b.addGlobal("fcr", T, @offsetOf(State, "fcr"));
                return self.g.fcr;
            }

            fn urReg(self: *L, n: u32) !TempRef {
                const field = if (n == UR.THREADPTR) "threadptr" else "expstate";
                const off: u32 = if (n == UR.THREADPTR) @offsetOf(State, "threadptr") else @offsetOf(State, "expstate");
                if (n == UR.THREADPTR) {
                    if (self.g.threadptr == .none) self.g.threadptr = try self.b.addGlobal(field, T, off);
                    return self.g.threadptr;
                }
                if (self.g.expstate == .none) self.g.expstate = try self.b.addGlobal(field, T, off);
                return self.g.expstate;
            }

            fn absv(self: *L, x: TempRef) !TempRef {
                const d = try self.tmp();
                try self.b.movcond(T, .lt, d, x, try self.k(0), try self.un(.neg, x), x);
                return d;
            }
        };
    };
}

pub const freg_names = [16][]const u8{
    "f0", "f1", "f2",  "f3",  "f4",  "f5",  "f6",  "f7",
    "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15",
};

pub const areg_names = [16][]const u8{
    "a0", "a1", "a2",  "a3",  "a4",  "a5",  "a6",  "a7",
    "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15",
};
