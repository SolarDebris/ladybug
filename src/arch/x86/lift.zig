//! The x86 lifter (PLAN.md M14, X86-2): one instruction at a time into the
//! IR, decoded by decode.zig.
//!
//! The general registers are i64 globals; a 32-bit write zero-extends into
//! the whole register, a 16- or 8-bit one deposits. Every value is carried
//! in an i64 temp, zero-extended from its operation size. The arithmetic
//! flags are one global each holding 0 or 1 (CF, AF, ZF, SF, OF, and DF
//! beside them), except PF, which holds the result and is reduced to its
//! low byte's parity where it is read. The rest of RFLAGS -- bit 1, TF, IF,
//! IOPL, NT, RF, VM, AC, VIF, VIP, ID -- is the `eflags` global.
//!
//! The flags are QEMU's as its oracle runs it: one instruction per TB, so
//! every instruction starts from CC_OP_DYNAMIC. Where the SDM leaves a flag
//! undefined, that is what decides it: BT* leave all but CF alone, BSF/BSR
//! set the logic flags of their source, a shift by more than one sets OF
//! from the last step, MUL's ZF/SF/PF follow the low half. Flags a count of
//! zero leaves alone are left alone at run time.
//!
//! An instruction does its guest accesses before it writes any register or
//! flag, so a fault leaves the state its `insn_start` had: the engine puts
//! back only the pc. The pc a block is keyed on is the linear one, CS.base
//! + RIP; `rip` is written only where a block leaves (and by the engine
//! after a mid-block stop). The block key (`M`) carries what QEMU's hflags
//! do, CS.base among them.
//!
//! REP string instructions are one iteration a pass, as QEMU runs them
//! under -icount: an iteration jumps back to its own instruction with RF
//! set, and the pass that finds the count zero goes on to the next.
//!
//! Ports are a 64 KiB window of the physical space at `io_base`: IN, OUT,
//! INS and OUTS are guest accesses there, so a device a machine file maps
//! with `"io"` needs nothing else.
//!
//! What touches the system state goes through helpers (`HelperId`), and so
//! do CPUID, RDTSC, the MSRs, DIV and IDIV (128-bit dividends, #DE) and
//! exceptions, and so do the far transfers, IRET, the fast system calls and
//! TF's single step (`control`), which set CS and RIP themselves and end
//! the block. MMX, SSE and the x87 are vec_lift.zig's. What ladybug does
//! not lift (ARPL, BOUND, LAR, LSL, VERR, VERW) raises the
//! `not_implemented` pseudo vector, which the CPU turns into a stop.

const std = @import("std");
const ir = @import("../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const Opcode = ir.Opcode;
const MemOp = ir.MemOp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const TranslateError = emu.engine.TranslateError;
const dec = @import("decode.zig");
const vec_lift = @import("vec_lift.zig");
const Reg = dec.Reg;
const Operand = dec.Operand;
const Insn = dec.Insn;

/// Where port 0 is in the physical address space: above anything the CPU
/// can address (52 bits), so no RAM or MMIO collides with it.
pub const io_base = emu.space.io_base;

/// The helpers lifted x86 code calls, by index; the CPU supplies a table in
/// this order.
pub const HelperId = enum(u32) {
    /// (pc, code, error, next): raise exception `code & 0xff` (`Vec`) at
    /// linear `pc`; bit 8 of `code`: it pushes `error`; bit 9: a software
    /// interrupt (INT n, INT3, INTO), whose return address is `next`.
    /// `Vec.not_implemented` is an instruction ladybug does not lift yet.
    exception,
    /// (): CPUID, from EAX and ECX into EAX, EBX, ECX and EDX.
    cpuid,
    /// (pc): RDTSC into EDX:EAX (#GP at CPL > 0 under CR4.TSD).
    rdtsc,
    /// (pc): RDMSR (ECX) into EDX:EAX.
    rdmsr,
    /// (pc): WRMSR (ECX) from EDX:EAX.
    wrmsr,
    /// (pc, cr | write << 4, value) -> value: MOV from or to CRn.
    mov_cr,
    /// (pc, size | signed << 4, divisor): DIV and IDIV of rDX:rAX (AX for a
    /// byte) by `divisor`, into the quotient and remainder registers; #DE.
    div,
    /// (pc, next): HLT.
    hlt,
    /// (pc, seg, selector): load a segment register.
    load_seg,
    /// (op, a, b) -> value: the descriptor-table instructions (`Sys`).
    sys,
    /// (pc, op | osize << 8 | selector << 16, value, next): far
    /// transfers, the fast system calls, and TF's single step (`Ctl`).
    control,
    /// (pc, op, imm): DAA, DAS, AAA, AAS, AAM, AAD (`Bcd`).
    bcd,
    /// (): a block boundary a superblock trace swallowed. Touches no guest
    /// state.
    clock_sync,
    /// (op, dst, src, imm) -> value: an MMX or SSE operation on the
    /// register file (simd.zig), a memory operand already in `xtmp`.
    sse,
    /// (code, a, b) -> value: an x87 operation (x87.zig's `Code`).
    x87,
    /// (pc, op | data32 << 8, address, next): FXSAVE, FXRSTOR, FNSTENV,
    /// FLDENV, FNSAVE, FRSTOR and FWAIT (vec_lift.zig's `Fpu`).
    fpu,
};

/// Exception vectors.
pub const Vec = struct {
    pub const de: u32 = 0;
    pub const db: u32 = 1;
    pub const bp: u32 = 3;
    pub const of: u32 = 4;
    pub const ud: u32 = 6;
    pub const df: u32 = 8;
    pub const ts: u32 = 10;
    pub const np: u32 = 11;
    pub const ss: u32 = 12;
    pub const gp: u32 = 13;
    pub const pf: u32 = 14;
    /// Not an exception: an instruction ladybug does not lift (yet).
    pub const not_implemented: u32 = 0xff;
    pub const has_error: u32 = 1 << 8;
    pub const soft: u32 = 1 << 9;
    /// A trap: it returns past the instruction (INT1).
    pub const trap: u32 = 1 << 10;
};

/// What `HelperId.control` does.
pub const Ctl = struct {
    pub const jmp_far: u8 = 0;
    pub const call_far: u8 = 1;
    /// `value` is RET's immediate.
    pub const ret_far: u8 = 2;
    pub const iret: u8 = 3;
    pub const syscall: u8 = 4;
    pub const sysret: u8 = 5;
    pub const sysenter: u8 = 6;
    pub const sysexit: u8 = 7;
    pub const swapgs: u8 = 8;
    /// #DB after an instruction that began with TF set, at the RIP it left.
    pub const single_step: u8 = 9;
    /// The interrupt shadow after STI, MOV SS and POP SS: `value` 1 to
    /// set it, 0 to clear it (QEMU's gen_eob_inhibit_irq: one already in
    /// a shadow clears it).
    pub const inhibit: u8 = 10;
};

/// What `HelperId.bcd` does.
pub const Bcd = struct {
    pub const daa: u64 = 0;
    pub const das: u64 = 1;
    pub const aaa: u64 = 2;
    pub const aas: u64 = 3;
    pub const aam: u64 = 4;
    pub const aad: u64 = 5;
};

/// What `HelperId.sys` does.
pub const Sys = struct {
    pub const lgdt: u64 = 0;
    pub const lidt: u64 = 1;
    /// -> the base; `sgdt_limit`/`sidt_limit` the limit.
    pub const sgdt_base: u64 = 2;
    pub const sgdt_limit: u64 = 3;
    pub const sidt_base: u64 = 4;
    pub const sidt_limit: u64 = 5;
    pub const str: u64 = 6;
    pub const sldt: u64 = 7;
    pub const smsw: u64 = 8;
    pub const clts: u64 = 9;
    pub const invlpg: u64 = 10;
    pub const ltr: u64 = 11;
    pub const lldt: u64 = 12;
    /// -> segment register `op - sel_base`'s selector.
    pub const sel_base: u64 = 16;
    /// `dr_read + n` (pc) -> DRn; `dr_write + n` (pc, value).
    pub const dr_read: u64 = 32;
    pub const dr_write: u64 = 40;
};

/// RFLAGS bits.
pub const F = struct {
    pub const cf: u64 = 1 << 0;
    pub const pf: u64 = 1 << 2;
    pub const af: u64 = 1 << 4;
    pub const zf: u64 = 1 << 6;
    pub const sf: u64 = 1 << 7;
    pub const tf: u64 = 1 << 8;
    pub const if_: u64 = 1 << 9;
    pub const df: u64 = 1 << 10;
    pub const of: u64 = 1 << 11;
    pub const iopl: u64 = 3 << 12;
    pub const nt: u64 = 1 << 14;
    pub const rf: u64 = 1 << 16;
    pub const vm: u64 = 1 << 17;
    pub const ac: u64 = 1 << 18;
    pub const id: u64 = 1 << 21;
    /// The ones kept in a global each (and PF's result).
    pub const arith: u64 = cf | pf | af | zf | sf | of;
};

/// The block key's mode word, QEMU's hflags as far as decoding cares: the
/// code size, the stack size, CPL, the mode, whether DS, ES and SS have no
/// base, TF, the interrupt shadow, RF, IOPL; CS.base in the high half
/// (zero in 64-bit code).
pub const M = struct {
    /// 0: 16-bit code, 1: 32-bit, 2: 64-bit.
    pub const code: u64 = 3;
    /// SS.B: a 32-bit stack (outside 64-bit code).
    pub const ss32: u64 = 1 << 2;
    pub const cpl_shift = 3;
    pub const cpl: u64 = 3 << cpl_shift;
    /// CR0.PE.
    pub const pe: u64 = 1 << 5;
    pub const vm86: u64 = 1 << 6;
    /// EFER.LMA.
    pub const lma: u64 = 1 << 7;
    /// DS, ES and SS have base 0: an access through them adds none.
    pub const flat: u64 = 1 << 8;
    pub const tf: u64 = 1 << 9;
    /// The interrupt shadow (after STI or MOV SS).
    pub const shadow: u64 = 1 << 10;
    pub const rf: u64 = 1 << 11;
    pub const iopl_shift = 12;
    /// CR0.EM, CR0.TS and CR0.MP, CR4.OSFXSR: the FPU and SSE checks.
    pub const em: u64 = 1 << 14;
    pub const ts: u64 = 1 << 15;
    pub const mp: u64 = 1 << 16;
    pub const osfxsr: u64 = 1 << 17;
    pub const cs_base_shift = 32;
};

/// Where the lifter's globals live in the CPU state.
pub const Layout = struct {
    r: u32,
    rip: u32,
    cf: u32,
    pf: u32,
    af: u32,
    zf: u32,
    sf: u32,
    of: u32,
    df: u32,
    eflags: u32,
    /// Six u64s: ES, CS, SS, DS, FS, GS.
    seg_base: u32,
};

pub const reg_names = [16][]const u8{
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
};

const seg_names = [6][]const u8{ "es_base", "cs_base", "ss_base", "ds_base", "fs_base", "gs_base" };

const G = struct {
    r: [16]TempRef,
    rip: TempRef,
    cf: TempRef,
    pf: TempRef,
    af: TempRef,
    zf: TempRef,
    sf: TempRef,
    of: TempRef,
    df: TempRef,
    eflags: TempRef,
    seg_base: [6]TempRef,
};

fn globals(b: *Block, l: Layout) !G {
    var g: G = undefined;
    for (0..16) |i| g.r[i] = try b.addGlobal(reg_names[i], .i64, l.r + @as(u32, @intCast(i)) * 8);
    g.rip = try b.addGlobal("rip", .i64, l.rip);
    g.cf = try b.addGlobal("cf", .i64, l.cf);
    g.pf = try b.addGlobal("pf", .i64, l.pf);
    g.af = try b.addGlobal("af", .i64, l.af);
    g.zf = try b.addGlobal("zf", .i64, l.zf);
    g.sf = try b.addGlobal("sf", .i64, l.sf);
    g.of = try b.addGlobal("of", .i64, l.of);
    g.df = try b.addGlobal("df", .i64, l.df);
    g.eflags = try b.addGlobal("eflags", .i64, l.eflags);
    for (0..6) |i| g.seg_base[i] = try b.addGlobal(seg_names[i], .i64, l.seg_base + @as(u32, @intCast(i)) * 8);
    return g;
}

/// The decoder's mode for a block key.
pub fn decodeMode(mode: u64) dec.Mode {
    return switch (mode & M.code) {
        0 => .m16,
        1 => .m32,
        else => .m64,
    };
}

/// The mask of a linear address: 64 bits in 64-bit code, else 32.
fn linMask(mode: u64) u64 {
    return if (mode & M.code == 2) std.math.maxInt(u64) else 0xffff_ffff;
}

pub fn sizeMask(sz: u8) u64 {
    return if (sz >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(sz * 8)) - 1;
}

fn memOp(sz: u8) MemOp {
    return .{ .size = switch (sz) {
        1 => .b,
        2 => .w,
        4 => .l,
        else => .q,
    }, .endian = .little };
}

/// An instruction as fetched: decoded, or why not.
const Fetched = union(enum) {
    insn: Insn,
    /// #UD.
    invalid: [4]u8,
    /// #GP: a 16th byte.
    too_long,
    /// A byte of it could not be fetched (`space.last_fault` says which).
    fault,
};

/// Fetch and decode the instruction at linear `pc`: the bytes to the end
/// of its page first, then (if it needs them) the next page's one at a
/// time, so an instruction that ends on its page never touches the next.
fn fetchInsn(space: *AddressSpace, pc: u64, mode: u64) Fetched {
    var buf: [15]u8 = undefined;
    var have: usize = 0;
    const lm = linMask(mode);
    var want: usize = @intCast(@min(15, 0x1000 - (pc & 0xfff)));
    var stuck = false;
    while (true) {
        while (have < want) : (have += 1) {
            const v = space.fetch((pc +% have) & lm, 1, .little) catch {
                stuck = true;
                break;
            };
            buf[have] = @truncate(v);
        }
        if (dec.decode(decodeMode(mode), buf[0..have])) |i| {
            return .{ .insn = i };
        } else |e| switch (e) {
            error.Invalid => {
                var w: [4]u8 = @splat(0);
                @memcpy(w[0..@min(4, have)], buf[0..@min(4, have)]);
                return .{ .invalid = w };
            },
            error.TooLong => return .too_long,
            error.Truncated => {
                if (stuck or have == 15) return .fault;
                want = have + 1;
            },
        }
    }
}

/// A direct exit: RIP already holds a constant. The first two in a block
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
    /// End the block after this instruction (what the next one's
    /// translation depends on may have changed).
    end,
};

/// Lift a block of instructions starting at linear `start`. A block ends at
/// a jump or branch, after `max_insns`, and before an instruction that
/// starts on another page.
pub fn translate(space: *AddressSpace, layout: Layout, start: u64, mode: u64, max_insns: u32, b: *Block) TranslateError!void {
    const g = try globals(b, layout);
    var pc = start;
    var n: u32 = 0;
    const cs_base = mode >> M.cs_base_shift;
    // TF: one instruction, then #DB (QEMU's single step). In an
    // interrupt shadow, one instruction: the shadow ends after it.
    const limit: u32 = if (mode & (M.tf | M.shadow) != 0) 1 else max_insns;
    while (n < limit) {
        if (n > 0 and (pc ^ start) >> 12 != 0) break;
        const f = fetchInsn(space, pc, mode);
        if (f == .fault) {
            if (n == 0) return TranslateError.FetchFault;
            break;
        }
        try b.insnStart(pc, 0);
        n += 1;
        var l = L{ .b = b, .g = &g, .pc = pc, .mode = mode, .cs_base = cs_base };
        // RF lasts one instruction: QEMU clears it at the end of the TB
        // that started with it. (A REP pass sets it again.)
        if (n == 1 and mode & M.rf != 0) try b.binop(.bit_and, .i64, g.eflags, g.eflags, try l.k(~F.rf));
        const flow = switch (f) {
            .insn => |i| blk: {
                l.i = i;
                l.next = (pc +% i.len) & linMask(mode);
                break :blk try l.liftOne();
            },
            .invalid => |w| try l.raiseBytes(Vec.ud, w),
            .too_long => blk: {
                l.next = pc;
                break :blk try l.raise(Vec.gp, 0);
            },
            .fault => unreachable,
        };
        switch (flow) {
            .next => {},
            .jumped => {
                b.pc_end = l.next;
                return;
            },
            .end => {
                try b.movi(.i64, g.rip, l.ripOf(l.next));
                try l.stepTrap();
                try b.exitTb(0);
                b.pc_end = l.next;
                return;
            },
        }
        pc = l.next;
    }
    try b.movi(.i64, g.rip, (pc -% cs_base) & ipMask(mode));
    if (mode & M.tf != 0) {
        var l = L{ .b = b, .g = &g, .pc = pc, .mode = mode, .cs_base = cs_base };
        try l.stepTrap();
        try b.exitTb(0);
    } else if (!jmpOpt(mode)) try b.exitTb(0) else try gotoTb(b);
    b.pc_end = pc;
}

/// QEMU's jmp_opt: a direct exit may chain (goto_tb, or the lookup of
/// another page) unless the block began with TF, RF or the interrupt
/// shadow -- then gen_jmp_rel ends it with DISAS_EOB_ONLY, an exit_tb
/// whose next pc nothing looks up (PLAN.md M32 EX-7).
fn jmpOpt(mode: u64) bool {
    return mode & (M.tf | M.rf | M.shadow) == 0;
}

fn ipMask(mode: u64) u64 {
    return if (mode & M.code == 2) std.math.maxInt(u64) else 0xffff_ffff;
}

/// Where a register operand is: its GPR and whether it is AH-BH.
pub fn gprOf(r: Reg) struct { n: u4, high: bool } {
    return switch (r) {
        .ah, .ch, .dh, .bh => .{ .n = @intCast(@as(u8, r.num()) - 4), .high = true },
        else => .{ .n = r.num(), .high = false },
    };
}

pub fn memBytes(s: dec.MemSize) u8 {
    return switch (s) {
        .byte => 1,
        .word => 2,
        .dword => 4,
        .qword => 8,
        .xmmword => 16,
        else => 0,
    };
}

/// An operand's size in bytes.
pub fn opSize(o: Operand) u8 {
    return switch (o) {
        .reg => |r| r.bits() / 8,
        .mem => |m| memBytes(m.size),
        .imm => |i| i.size,
        else => 0,
    };
}

fn isIn(r: Reg, lo: Reg, hi: Reg) bool {
    return @intFromEnum(r) >= @intFromEnum(lo) and @intFromEnum(r) <= @intFromEnum(hi);
}

fn isSeg(r: Reg) bool {
    return isIn(r, .es, .gs);
}

/// A destination resolved once for a read-modify-write: a register, or a
/// linear address.
pub const Place = union(enum) { reg: Reg, mem: TempRef };

pub const L = struct {
    b: *Block,
    g: *const G,
    i: Insn = .{},
    /// This instruction's linear address, and the next's.
    pc: u64,
    next: u64 = 0,
    mode: u64,
    cs_base: u64,

    // -- temps and constants ---------------------------------------------

    pub fn k(self: *L, v: u64) !TempRef {
        return self.b.constant(.i64, v);
    }

    pub fn tmp(self: *L) !TempRef {
        return self.b.newTemp(.i64);
    }

    pub fn bin(self: *L, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.binop(o, .i64, d, a, x);
        return d;
    }

    pub fn bini(self: *L, o: Opcode, a: TempRef, v: u64) !TempRef {
        return self.bin(o, a, try self.k(v));
    }

    pub fn un(self: *L, o: Opcode, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(o, .i64, d, a);
        return d;
    }

    pub fn setc(self: *L, cc: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.setcond(.i64, cc, d, a, x);
        return d;
    }

    pub fn mvc(self: *L, cc: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.movcond(.i64, cc, d, a, x, yes, no);
        return d;
    }

    pub fn bit(self: *L, v: TempRef, pos: u8) !TempRef {
        const d = try self.tmp();
        try self.b.extract(.i64, d, v, pos, 1, false);
        return d;
    }

    /// The sign bit of a `sz`-byte value.
    pub fn msb(self: *L, v: TempRef, sz: u8) !TempRef {
        return self.bit(v, sz * 8 - 1);
    }

    /// `v` truncated to `sz` bytes, zero-extended.
    pub fn trunc(self: *L, v: TempRef, sz: u8) !TempRef {
        return switch (sz) {
            1 => self.un(.ext8u, v),
            2 => self.un(.ext16u, v),
            4 => self.un(.ext32u, v),
            else => v,
        };
    }

    /// `v` truncated to `sz` bytes, sign-extended.
    pub fn sext(self: *L, v: TempRef, sz: u8) !TempRef {
        return switch (sz) {
            1 => self.un(.ext8s, v),
            2 => self.un(.ext16s, v),
            4 => self.un(.ext32s, v),
            else => v,
        };
    }

    pub fn call(self: *L, id: HelperId, dst: ?TempRef, args: []const TempRef) !void {
        try self.b.callHelper(@intFromEnum(id), .i64, dst, args, .{});
    }

    pub fn m64(self: *const L) bool {
        return self.mode & M.code == 2;
    }

    /// The RIP of linear address `lin`.
    pub fn ripOf(self: *const L, lin: u64) u64 {
        return (lin -% self.cs_base) & ipMask(self.mode);
    }

    pub fn linOf(self: *const L, rip: u64) u64 {
        return (rip +% self.cs_base) & linMask(self.mode);
    }

    // -- registers -----------------------------------------------------------

    /// A general register's value, zero-extended from its size.
    pub fn getReg(self: *L, r: Reg) !TempRef {
        const p = gprOf(r);
        const full = self.g.r[p.n];
        if (p.high) {
            const d = try self.tmp();
            try self.b.extract(.i64, d, full, 8, 8, false);
            return d;
        }
        // A copy, even of a whole register: the caller may write the
        // register and still use what it read (the optimiser drops the
        // copy).
        if (r.bits() == 64) {
            const d = try self.tmp();
            try self.b.mov(.i64, d, full);
            return d;
        }
        return self.trunc(full, r.bits() / 8);
    }

    /// Write a general register: 64 and 32 bits replace the register (32
    /// zero-extended), 16 and 8 bits deposit into it.
    pub fn setReg(self: *L, r: Reg, v: TempRef) !void {
        const p = gprOf(r);
        const full = self.g.r[p.n];
        if (p.high) return self.b.deposit(.i64, full, full, v, 8, 8);
        switch (r.bits()) {
            64 => try self.b.mov(.i64, full, v),
            32 => try self.b.unop(.ext32u, .i64, full, v),
            16 => try self.b.deposit(.i64, full, full, v, 0, 16),
            else => try self.b.deposit(.i64, full, full, v, 0, 8),
        }
    }

    /// The whole register `r` is part of, as writing `v` to `r` would
    /// leave it (unwritten).
    pub fn regAfter(self: *L, r: Reg, v: TempRef) !TempRef {
        const p = gprOf(r);
        const full = self.g.r[p.n];
        const d = try self.tmp();
        if (p.high) {
            try self.b.deposit(.i64, d, full, v, 8, 8);
            return d;
        }
        switch (r.bits()) {
            64 => try self.b.mov(.i64, d, v),
            32 => try self.b.unop(.ext32u, .i64, d, v),
            16 => try self.b.deposit(.i64, d, full, v, 0, 16),
            else => try self.b.deposit(.i64, d, full, v, 0, 8),
        }
        return d;
    }

    /// GPR `n` at `sz` bytes.
    pub fn gpr(sz: u8, n: u4) Reg {
        return Reg.gpr(sz * 8, n, true);
    }

    pub fn getGpr(self: *L, sz: u8, n: u4) !TempRef {
        return self.getReg(gpr(sz, n));
    }

    pub fn setGpr(self: *L, sz: u8, n: u4, v: TempRef) !void {
        return self.setReg(gpr(sz, n), v);
    }

    // -- addresses and memory -------------------------------------------------

    pub fn asz(self: *const L) u8 {
        return self.i.asize / 8;
    }

    /// The offset of a memory operand (plus `extra`, BT's bit offset in
    /// bytes), wrapped to the address size.
    pub fn ea(self: *L, m: dec.Mem, extra: ?TempRef) !TempRef {
        var a: ?TempRef = null;
        if (m.base) |base| switch (base) {
            .rip, .eip => a = try self.k(self.ripOf(self.next)),
            else => a = try self.getReg(base),
        };
        if (m.index) |idx| {
            var x = try self.getReg(idx);
            if (m.scale > 1) x = try self.bini(.shl, x, std.math.log2_int(u8, m.scale));
            a = if (a) |v| try self.bin(.add, v, x) else x;
        }
        if (m.disp != 0 or a == null) {
            const d = try self.k(@bitCast(m.disp));
            a = if (a) |v| try self.bin(.add, v, d) else d;
        }
        if (extra) |e| a = try self.bin(.add, a.?, e);
        return self.trunc(a.?, self.asz());
    }

    /// The linear address of offset `off` through segment `seg`.
    pub fn segAddr(self: *L, seg: Reg, off: TempRef) !TempRef {
        const s = seg.num();
        if (self.m64()) {
            if (seg != .fs and seg != .gs) return off;
            return self.bin(.add, off, self.g.seg_base[s]);
        }
        const flat = self.mode & M.flat != 0 and (seg == .ds or seg == .es or seg == .ss);
        if (flat) return off;
        const base = if (seg == .cs) try self.k(self.cs_base) else self.g.seg_base[s];
        return self.trunc(try self.bin(.add, off, base), 4);
    }

    pub fn addr(self: *L, m: dec.Mem) !TempRef {
        return self.segAddr(m.seg, try self.ea(m, null));
    }

    pub fn load(self: *L, a: TempRef, sz: u8) !TempRef {
        const d = try self.tmp();
        try self.b.guestLoad(.i64, d, a, memOp(sz));
        return d;
    }

    pub fn store(self: *L, a: TempRef, v: TempRef, sz: u8) !void {
        try self.b.guestStore(.i64, a, v, memOp(sz));
    }

    pub fn place(self: *L, o: Operand) !Place {
        return switch (o) {
            .reg => |r| .{ .reg = r },
            .mem => |m| .{ .mem = try self.addr(m) },
            else => unreachable,
        };
    }

    pub fn readPlace(self: *L, p: Place, sz: u8) !TempRef {
        return switch (p) {
            .reg => |r| self.getReg(r),
            .mem => |a| self.load(a, sz),
        };
    }

    pub fn writePlace(self: *L, p: Place, sz: u8, v: TempRef) !void {
        return switch (p) {
            .reg => |r| self.setReg(r, v),
            .mem => |a| self.store(a, v, sz),
        };
    }

    /// A source operand's value at `sz` bytes.
    pub fn read(self: *L, o: Operand, sz: u8) !TempRef {
        return switch (o) {
            .reg => |r| self.getReg(r),
            .mem => |m| self.load(try self.addr(m), sz),
            .imm => |i| self.k(i.value & sizeMask(sz)),
            else => unreachable,
        };
    }

    // -- the stack -------------------------------------------------------------

    /// The stack's address size: 8 in 64-bit code, else SS.B's.
    pub fn ssz(self: *const L) u8 {
        if (self.m64()) return 8;
        return if (self.mode & M.ss32 != 0) 4 else 2;
    }

    pub fn stackAddr(self: *L, sp: TempRef) !TempRef {
        return self.segAddr(.ss, try self.trunc(sp, self.ssz()));
    }

    /// RSP less `n`, wrapped to the stack size (unwritten).
    pub fn spMinus(self: *L, n: u64) !TempRef {
        return self.trunc(try self.bini(.sub, self.g.r[4], n), self.ssz());
    }

    pub fn setSp(self: *L, v: TempRef) !void {
        return self.setGpr(self.ssz(), 4, v);
    }

    /// Push `v` (`sz` bytes): the store, then RSP.
    pub fn push(self: *L, v: TempRef, sz: u8) !void {
        const sp = try self.spMinus(sz);
        try self.store(try self.stackAddr(sp), v, sz);
        try self.setSp(sp);
    }

    /// The value on top of the stack (`sz` bytes), and RSP past it
    /// (unwritten).
    pub fn pop(self: *L, sz: u8) !struct { v: TempRef, sp: TempRef } {
        const sp = self.g.r[4];
        const v = try self.load(try self.stackAddr(sp), sz);
        return .{ .v = v, .sp = try self.trunc(try self.bini(.add, sp, sz), self.ssz()) };
    }

    /// PUSH/POP's operand size: 64 or 16 in 64-bit code, else 32 or 16.
    pub fn stackOp(self: *const L) u8 {
        return self.i.osize / 8;
    }

    // -- flags -----------------------------------------------------------------

    pub fn setFlag(self: *L, f: TempRef, v: TempRef) !void {
        try self.b.mov(.i64, f, v);
    }

    /// ZF, SF and PF from a result truncated to `sz`.
    pub fn zsp(self: *L, r: TempRef, sz: u8) !void {
        const z = try self.setc(.eq, r, try self.k(0));
        const s = try self.msb(r, sz);
        try self.setFlag(self.g.zf, z);
        try self.setFlag(self.g.sf, s);
        try self.setFlag(self.g.pf, r);
    }

    pub fn flagsLogic(self: *L, r: TempRef, sz: u8) !void {
        const zero = try self.k(0);
        try self.zsp(r, sz);
        try self.setFlag(self.g.cf, zero);
        try self.setFlag(self.g.of, zero);
        try self.setFlag(self.g.af, zero);
    }

    /// r = a + b (+ carry), all truncated to `sz`.
    pub fn flagsAdd(self: *L, a: TempRef, x: TempRef, r: TempRef, sz: u8, carry: ?TempRef, keep_cf: bool) !void {
        var cf = try self.setc(.ltu, r, a);
        if (carry) |c| cf = try self.bin(.bit_or, cf, try self.bin(.bit_and, c, try self.setc(.eq, r, a)));
        const of = try self.msb(try self.bin(.bit_and, try self.bin(.bit_xor, a, r), try self.bin(.bit_xor, x, r)), sz);
        const af = try self.bit(try self.bin(.bit_xor, try self.bin(.bit_xor, a, x), r), 4);
        try self.zsp(r, sz);
        if (!keep_cf) try self.setFlag(self.g.cf, cf);
        try self.setFlag(self.g.of, of);
        try self.setFlag(self.g.af, af);
    }

    /// r = a - b (- borrow), all truncated to `sz`.
    pub fn flagsSub(self: *L, a: TempRef, x: TempRef, r: TempRef, sz: u8, borrow: ?TempRef, keep_cf: bool) !void {
        var cf = try self.setc(.ltu, a, x);
        if (borrow) |c| cf = try self.bin(.bit_or, cf, try self.bin(.bit_and, c, try self.setc(.eq, a, x)));
        const of = try self.msb(try self.bin(.bit_and, try self.bin(.bit_xor, a, x), try self.bin(.bit_xor, a, r)), sz);
        const af = try self.bit(try self.bin(.bit_xor, try self.bin(.bit_xor, a, x), r), 4);
        try self.zsp(r, sz);
        if (!keep_cf) try self.setFlag(self.g.cf, cf);
        try self.setFlag(self.g.of, of);
        try self.setFlag(self.g.af, af);
    }

    /// PF as a bit: the parity of the result's low byte.
    pub fn parity(self: *L) !TempRef {
        const c = try self.un(.ctpop, try self.bini(.bit_and, self.g.pf, 0xff));
        return self.bini(.bit_xor, try self.bini(.bit_and, c, 1), 1);
    }

    /// Condition `cc` (the opcode's low nibble) as 0 or 1.
    pub fn cond(self: *L, cc: u4) !TempRef {
        const g = self.g;
        const v = switch (cc >> 1) {
            0 => g.of,
            1 => g.cf,
            2 => g.zf,
            3 => try self.bin(.bit_or, g.cf, g.zf),
            4 => g.sf,
            5 => try self.parity(),
            6 => try self.bin(.bit_xor, g.sf, g.of),
            else => try self.bin(.bit_or, g.zf, try self.bin(.bit_xor, g.sf, g.of)),
        };
        if (cc & 1 == 0) return v;
        return self.bini(.bit_xor, v, 1);
    }

    /// RFLAGS as the flags make it.
    pub fn rflags(self: *L) !TempRef {
        const g = self.g;
        var v = g.eflags;
        v = try self.bin(.bit_or, v, g.cf);
        v = try self.bin(.bit_or, v, try self.bini(.shl, try self.parity(), 2));
        v = try self.bin(.bit_or, v, try self.bini(.shl, g.af, 4));
        v = try self.bin(.bit_or, v, try self.bini(.shl, g.zf, 6));
        v = try self.bin(.bit_or, v, try self.bini(.shl, g.sf, 7));
        v = try self.bin(.bit_or, v, try self.bini(.shl, g.df, 10));
        return self.bin(.bit_or, v, try self.bini(.shl, g.of, 11));
    }

    /// Set the arithmetic flags from the bits of `v` in `mask` (a subset
    /// of CF PF AF ZF SF, and OF and DF).
    pub fn setFlagsFrom(self: *L, v: TempRef, mask: u64) !void {
        const g = self.g;
        if (mask & F.cf != 0) try self.setFlag(g.cf, try self.bit(v, 0));
        if (mask & F.pf != 0) try self.setFlag(g.pf, try self.bini(.bit_xor, try self.bit(v, 2), 1));
        if (mask & F.af != 0) try self.setFlag(g.af, try self.bit(v, 4));
        if (mask & F.zf != 0) try self.setFlag(g.zf, try self.bit(v, 6));
        if (mask & F.sf != 0) try self.setFlag(g.sf, try self.bit(v, 7));
        if (mask & F.df != 0) try self.setFlag(g.df, try self.bit(v, 10));
        if (mask & F.of != 0) try self.setFlag(g.of, try self.bit(v, 11));
    }

    // -- exits -------------------------------------------------------------------

    /// Raise exception `vec` (with error code `err`, if it has one) at this
    /// instruction.
    pub fn raise(self: *L, vec: u32, err: ?u32) !Flow {
        const code = vec | (if (err != null) Vec.has_error else 0);
        try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(code), try self.k(err orelse 0), try self.k(self.next) });
        try self.b.exitTb(0);
        return .jumped;
    }

    /// #UD, `w` the instruction's first bytes (for the stop's report).
    pub fn raiseBytes(self: *L, vec: u32, w: [4]u8) !Flow {
        self.next = self.pc;
        try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(vec), try self.k(std.mem.readInt(u32, &w, .little)), try self.k(self.pc) });
        try self.b.exitTb(0);
        return .jumped;
    }

    pub fn ud(self: *L) !Flow {
        return self.raise(Vec.ud, null);
    }

    pub fn notImplemented(self: *L) !Flow {
        return self.raise(Vec.not_implemented, null);
    }

    /// With TF set as the instruction began: #DB once it is done, at the
    /// RIP it left (written by then).
    pub fn stepTrap(self: *L) !void {
        if (self.mode & M.tf == 0) return;
        try self.call(.control, null, &.{ try self.k(self.pc), try self.k(Ctl.single_step), try self.k(0), try self.k(0) });
    }

    /// Jump to RIP `target` (a constant).
    pub fn exitTo(self: *L, target: u64) !void {
        try self.b.movi(.i64, self.g.rip, target);
        if (self.mode & M.tf != 0) {
            try self.stepTrap();
            return self.b.exitTb(0);
        }
        if (!jmpOpt(self.mode)) return self.b.exitTb(0);
        try gotoTb(self.b);
    }

    /// Jump to the RIP in `v`.
    pub fn exitDyn(self: *L, v: TempRef) !void {
        try self.b.mov(.i64, self.g.rip, v);
        return self.exitJump();
    }

    /// QEMU's gen_eob(DISAS_JUMP), RIP written: the lookup of the next
    /// block (lookup_and_goto_ptr) -- unless TF traps first, or the block
    /// began in an interrupt shadow, which it resets ("give irqs a
    /// chance"): then exit_tb (PLAN.md M32 EX-7).
    fn exitJump(self: *L) !void {
        if (self.mode & M.tf != 0) {
            try self.stepTrap();
            return self.b.exitTb(0);
        }
        if (self.mode & M.shadow != 0) return self.b.exitTb(0);
        try self.b.emit(.{ .op = .lookup_and_goto_ptr });
    }

    /// After a helper that set CS and RIP itself: leave the block. A far
    /// JMP or CALL is QEMU's DISAS_JUMP (gen_far_jmp, gen_far_call: the
    /// lookup); RETF, IRET and the fast system calls end the block with
    /// exit_tb (DISAS_EOB_ONLY, DISAS_EOB_RECHECK_TF).
    pub fn exitHelper(self: *L) !Flow {
        try self.stepTrap();
        try self.b.exitTb(0);
        return .jumped;
    }

    /// The far transfers and fast system calls (`Ctl`): `sel` the target
    /// selector (a constant or a temp), `v` the offset or immediate.
    /// The interrupt shadow after this instruction (QEMU's
    /// gen_eob_inhibit_irq).
    fn inhibit(self: *L) !void {
        const on: u64 = @intFromBool(self.mode & M.shadow == 0);
        try self.call(.control, null, &.{ try self.k(self.pc), try self.k(Ctl.inhibit), try self.k(on), try self.k(self.next) });
    }

    pub fn control(self: *L, op: u8, sel: ?TempRef, v: TempRef) !Flow {
        var packed_op = try self.k(op | @as(u64, self.i.osize / 8) << 8);
        if (sel) |s| packed_op = try self.bin(.bit_or, packed_op, try self.bini(.shl, try self.trunc(s, 2), 16));
        try self.call(.control, null, &.{ try self.k(self.pc), packed_op, v, try self.k(self.next) });
        if (op == Ctl.jmp_far or op == Ctl.call_far) {
            try self.exitJump();
            return .jumped;
        }
        return self.exitHelper();
    }

    /// A near branch's target RIP: the next RIP plus `rel`, at the operand
    /// size.
    pub fn relTarget(self: *L, rel: i64) u64 {
        return (self.ripOf(self.next) +% @as(u64, @bitCast(rel))) & sizeMask(self.i.osize / 8) & ipMask(self.mode);
    }

    /// Branch to `target` if `c` (0 or 1) is set, else fall through.
    pub fn branchIf(self: *L, c: TempRef, target: u64) !Flow {
        const taken = try self.b.newLabel();
        try self.b.brcond(.i64, .ne, c, try self.k(0), taken);
        try self.exitTo(self.ripOf(self.next));
        try self.b.setLabel(taken);
        try self.exitTo(target);
        return .jumped;
    }

    // -- dispatch ---------------------------------------------------------------

    pub fn op0(self: *const L) Operand {
        return self.i.ops[0];
    }
    pub fn op1(self: *const L) Operand {
        return self.i.ops[1];
    }

    pub fn liftOne(self: *L) !Flow {
        const i = &self.i;
        if (try vec_lift.lift(self)) |f| return f;
        return switch (i.op) {
            .add, .@"or", .adc, .sbb, .@"and", .sub, .xor, .cmp, .@"test" => self.alu(),
            .inc, .dec => self.incDec(),
            .not, .neg => self.notNeg(),
            .mov => self.mov(),
            .movzx, .movsx, .movsxd => self.movx(),
            .lea => {
                const v = try self.ea(self.op1().mem, null);
                try self.setReg(self.op0().reg, try self.trunc(v, i.osize / 8));
                return .next;
            },
            .xchg => self.xchg(),
            .cmpxchg => self.cmpxchg(),
            .cmpxchg8b, .cmpxchg16b => self.cmpxchgWide(),
            .xadd => self.xadd(),
            .bswap => {
                const r = self.op0().reg;
                const v = try self.getReg(r);
                if (r.bits() == 64) {
                    try self.setReg(r, try self.un(.bswap64, v));
                } else {
                    // A 16-bit BSWAP is a 32-bit one, as QEMU does it.
                    const r32 = gpr(4, gprOf(r).n);
                    try self.setReg(r32, try self.trunc(try self.un(.bswap32, try self.getReg(r32)), 4));
                }
                return .next;
            },
            .cbw => {
                // CBW, CWDE, CDQE.
                const sz = i.osize / 8;
                const v = try self.sext(try self.getGpr(sz / 2, 0), sz / 2);
                try self.setGpr(sz, 0, try self.trunc(v, sz));
                return .next;
            },
            .cwd => {
                // CWD, CDQ, CQO.
                const sz = i.osize / 8;
                const v = try self.sext(try self.getGpr(sz, 0), sz);
                try self.setGpr(sz, 2, try self.trunc(try self.bini(.sar, v, 63), sz));
                return .next;
            },
            .push => self.pushOp(),
            .pop => self.popOp(),
            .pushf => {
                const v = try self.bini(.bit_and, try self.rflags(), ~(F.vm | F.rf));
                try self.push(try self.trunc(v, self.stackOp()), self.stackOp());
                return .next;
            },
            .popf => self.popf(),
            .lahf => {
                const g = self.g;
                var v = try self.bin(.bit_or, try self.k(2), g.cf);
                v = try self.bin(.bit_or, v, try self.bini(.shl, try self.parity(), 2));
                v = try self.bin(.bit_or, v, try self.bini(.shl, g.af, 4));
                v = try self.bin(.bit_or, v, try self.bini(.shl, g.zf, 6));
                v = try self.bin(.bit_or, v, try self.bini(.shl, g.sf, 7));
                try self.setReg(.ah, v);
                return .next;
            },
            .sahf => {
                try self.setFlagsFrom(try self.getReg(.ah), F.cf | F.pf | F.af | F.zf | F.sf);
                return .next;
            },
            .enter => self.enter(),
            .leave => {
                const sz = self.stackOp();
                const bp = try self.trunc(self.g.r[5], self.ssz());
                const v = try self.load(try self.segAddr(.ss, bp), sz);
                try self.setSp(try self.trunc(try self.bini(.add, bp, sz), self.ssz()));
                try self.setGpr(sz, 5, v);
                return .next;
            },
            .jmp => switch (self.op0()) {
                .rel => |rel| {
                    try self.exitTo(self.relTarget(rel));
                    return .jumped;
                },
                else => {
                    const sz = i.osize / 8;
                    try self.exitDyn(try self.read(self.op0(), sz));
                    return .jumped;
                },
            },
            .jcc => self.branchIf(try self.cond(i.cond), self.relTarget(self.op0().rel)),
            .call => self.callNear(),
            .ret => self.ret(),
            .loop, .loope, .loopne => {
                const a = self.asz();
                const c = try self.trunc(try self.bini(.sub, try self.getGpr(a, 1), 1), a);
                try self.setGpr(a, 1, c);
                var t = try self.setc(.ne, c, try self.k(0));
                if (i.op == .loope) t = try self.bin(.bit_and, t, self.g.zf);
                if (i.op == .loopne) t = try self.bin(.bit_and, t, try self.bini(.bit_xor, self.g.zf, 1));
                return self.branchIf(t, self.relTarget(self.op0().rel));
            },
            .jcxz => {
                const t = try self.setc(.eq, try self.getGpr(self.asz(), 1), try self.k(0));
                return self.branchIf(t, self.relTarget(self.op0().rel));
            },
            .setcc => {
                const c = try self.cond(i.cond);
                const p = try self.place(self.op0());
                try self.writePlace(p, 1, c);
                return .next;
            },
            .cmovcc => {
                const sz = i.osize / 8;
                const v = try self.read(self.op1(), sz);
                const d = self.op0().reg;
                const r = try self.mvc(.ne, try self.cond(i.cond), try self.k(0), v, try self.getReg(d));
                try self.setReg(d, r);
                return .next;
            },
            .rol, .ror, .rcl, .rcr, .shl, .sal, .shr, .sar => self.shift(),
            .shld, .shrd => self.shiftDouble(),
            .bt, .bts, .btr, .btc => self.bitTest(),
            .bsf, .bsr, .tzcnt, .lzcnt => self.bitScan(),
            .mul, .imul => self.multiply(),
            .div, .idiv => {
                const sz = opSize(self.op0());
                const v = try self.read(self.op0(), sz);
                const kind: u64 = sz | (if (i.op == .idiv) @as(u64, 16) else 0);
                try self.call(.div, null, &.{ try self.k(self.pc), try self.k(kind), v });
                return .next;
            },
            .movs, .cmps, .stos, .lods, .scas => self.string(),
            .ins, .outs => if (!self.ioOk()) self.raise(Vec.gp, 0) else self.string(),
            .in => {
                if (!self.ioOk()) return self.raise(Vec.gp, 0);
                const sz = opSize(self.op0());
                const port = try self.portOf(self.op1());
                const v = try self.load(try self.bini(.add, port, io_base), sz);
                try self.setGpr(sz, 0, v);
                return .next;
            },
            .out => {
                if (!self.ioOk()) return self.raise(Vec.gp, 0);
                const sz = opSize(self.op1());
                const port = try self.portOf(self.op0());
                try self.store(try self.bini(.add, port, io_base), try self.getGpr(sz, 0), sz);
                return .next;
            },
            .xlat => {
                const a = self.asz();
                const off = try self.trunc(try self.bin(.add, try self.getGpr(a, 3), try self.getReg(.al)), a);
                const v = try self.load(try self.segAddr(i.seg orelse .ds, off), 1);
                try self.setReg(.al, v);
                return .next;
            },
            .clc, .stc, .cmc => {
                const v = switch (i.op) {
                    .clc => try self.k(0),
                    .stc => try self.k(1),
                    else => try self.bini(.bit_xor, self.g.cf, 1),
                };
                try self.setFlag(self.g.cf, v);
                return .next;
            },
            .cld, .std => {
                try self.setFlag(self.g.df, try self.k(@intFromBool(i.op == .std)));
                return .next;
            },
            .cli => {
                if (!self.ioplOk()) return self.raise(Vec.gp, 0);
                try self.b.binop(.bit_and, .i64, self.g.eflags, self.g.eflags, try self.k(~F.if_));
                return .next;
            },
            .sti => {
                if (!self.ioplOk()) return self.raise(Vec.gp, 0);
                try self.b.binop(.bit_or, .i64, self.g.eflags, self.g.eflags, try self.k(F.if_));
                // An interrupt may now be taken, after the next instruction.
                try self.inhibit();
                return .end;
            },
            .hlt => {
                if (self.cpl() != 0) return self.raise(Vec.gp, 0);
                try self.call(.hlt, null, &.{ try self.k(self.pc), try self.k(self.next) });
                try self.exitTo(self.ripOf(self.next));
                return .jumped;
            },
            .nop, .pause, .endbr64, .endbr32, .lfence, .mfence, .sfence, .prefetch, .prefetchw, .prefetchnta, .prefetcht0, .prefetcht1, .prefetcht2, .clflush => .next,
            .movnti => {
                const sz = opSize(self.op1());
                try self.store(try self.addr(self.op0().mem), try self.getReg(self.op1().reg), sz);
                return .next;
            },
            .cpuid => {
                try self.call(.cpuid, null, &.{});
                return .next;
            },
            .rdtsc => {
                try self.call(.rdtsc, null, &.{try self.k(self.pc)});
                return .next;
            },
            .rdmsr, .wrmsr => {
                if (self.cpl() != 0) return self.raise(Vec.gp, 0);
                try self.call(if (i.op == .rdmsr) .rdmsr else .wrmsr, null, &.{try self.k(self.pc)});
                return if (i.op == .wrmsr) .end else .next;
            },
            .int3 => self.softInt(Vec.bp),
            .int => self.softInt(@intCast(self.op0().imm.value)),
            .into => {
                // #OF when OF is set (a software interrupt), else nothing.
                const take = try self.b.newLabel();
                try self.b.brcond(.i64, .ne, self.g.of, try self.k(0), take);
                try self.exitTo(self.ripOf(self.next));
                try self.b.setLabel(take);
                return self.softInt(Vec.of);
            },
            .int1 => {
                try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(Vec.db | Vec.trap), try self.k(0), try self.k(self.next) });
                try self.b.exitTb(0);
                return .jumped;
            },
            .jmp_far, .call_far => {
                const op: u8 = if (i.op == .jmp_far) Ctl.jmp_far else Ctl.call_far;
                switch (self.op0()) {
                    .far => |f| return self.control(op, try self.k(f.seg), try self.k(f.off & sizeMask(i.osize / 8))),
                    else => |o| {
                        const osz = i.osize / 8;
                        const a = try self.addr(o.mem);
                        const off = try self.load(a, osz);
                        const sel = try self.load(try self.linAdd(a, osz), 2);
                        return self.control(op, sel, off);
                    },
                }
            },
            .ret_far => return self.control(Ctl.ret_far, null, try self.k(if (i.nops > 0) self.op0().imm.value & 0xffff else 0)),
            .iret => return self.control(Ctl.iret, null, try self.k(0)),
            .syscall => return self.control(Ctl.syscall, null, try self.k(0)),
            .sysret => return self.control(Ctl.sysret, null, try self.k(0)),
            .sysenter => return self.control(Ctl.sysenter, null, try self.k(0)),
            .sysexit => return self.control(Ctl.sysexit, null, try self.k(0)),
            .swapgs => {
                try self.call(.control, null, &.{ try self.k(self.pc), try self.k(Ctl.swapgs), try self.k(0), try self.k(self.next) });
                return .next;
            },
            .lds, .les, .lss, .lfs, .lgs => {
                // A far pointer: the offset at the operand size, then the
                // selector; the segment is loaded before the register.
                const osz = i.osize / 8;
                const a = try self.addr(self.op1().mem);
                const off = try self.load(a, osz);
                const sel = try self.load(try self.linAdd(a, osz), 2);
                const seg: Reg = switch (i.op) {
                    .lds => .ds,
                    .les => .es,
                    .lss => .ss,
                    .lfs => .fs,
                    else => .gs,
                };
                try self.call(.load_seg, null, &.{ try self.k(self.pc), try self.k(seg.num()), sel });
                try self.setReg(self.op0().reg, off);
                return .end;
            },
            .pusha => self.pusha(),
            .popa => self.popa(),
            .daa, .das, .aaa, .aas, .aam, .aad => {
                const op: u64 = switch (i.op) {
                    .daa => Bcd.daa,
                    .das => Bcd.das,
                    .aaa => Bcd.aaa,
                    .aas => Bcd.aas,
                    .aam => Bcd.aam,
                    else => Bcd.aad,
                };
                const imm: u64 = if (i.nops > 0) self.op0().imm.value & 0xff else 10;
                try self.call(.bcd, null, &.{ try self.k(self.pc), try self.k(op), try self.k(imm) });
                return .next;
            },
            .salc => {
                try self.setReg(.al, try self.un(.neg, self.g.cf));
                return .next;
            },
            .ud2, .ud0, .ud1 => self.ud(),
            .lgdt, .lidt, .sgdt, .sidt, .str, .sldt, .smsw, .lmsw, .clts, .invlpg, .ltr, .lldt, .invd, .wbinvd => self.system(),
            else => self.other(),
        };
    }

    /// What is neither in X86-2 nor an encoding the qemu64 CPU has.
    pub fn other(self: *L) !Flow {
        const i = &self.i;
        // MOV to and from CRn, and segment registers, come in as `mov`;
        // what remains: the instructions qemu64 lacks (#UD), and the rest
        // of the ISA, which later phases lift.
        return switch (i.op) {
            .popcnt, .movbe, .crc32, .rdrand, .rdseed, .rdtscp, .monitor, .mwait, .xgetbv, .xsetbv, .getsec, .femms, .rsm => self.ud(),
            .pshufb, .phaddw, .phaddd, .phaddsw, .pmaddubsw, .phsubw, .phsubd, .phsubsw, .psignb, .psignw, .psignd, .pmulhrsw, .pabsb, .pabsw, .pabsd, .palignr => self.ud(),
            .pblendvb, .blendvps, .blendvpd, .ptest, .pmovsxbw, .pmovsxbd, .pmovsxbq, .pmovsxwd, .pmovsxwq, .pmovsxdq, .pmuldq, .pcmpeqq, .movntdqa, .packusdw, .pmovzxbw, .pmovzxbd, .pmovzxbq, .pmovzxwd, .pmovzxwq, .pmovzxdq, .pcmpgtq, .pminsb, .pminsd, .pminuw, .pminud, .pmaxsb, .pmaxsd, .pmaxuw, .pmaxud, .pmulld, .phminposuw => self.ud(),
            .roundps, .roundpd, .roundss, .roundsd, .blendps, .blendpd, .pblendw, .pextrb, .pextrd, .pextrq, .extractps, .pinsrb, .insertps, .pinsrd, .pinsrq, .dpps, .dppd, .mpsadbw, .pcmpestrm, .pcmpestri, .pcmpistrm, .pcmpistri => self.ud(),
            else => self.notImplemented(),
        };
    }

    pub fn cpl(self: *const L) u2 {
        return @intCast((self.mode & M.cpl) >> M.cpl_shift);
    }

    /// CLI/STI's check: CPL at most IOPL (the key carries both).
    pub fn ioplOk(self: *const L) bool {
        return self.cpl() <= (self.mode >> M.iopl_shift) & 3;
    }

    /// IN, OUT, INS and OUTS: in protected mode CPL at most IOPL, and not
    /// in virtual-8086 mode (the TSS's I/O bitmap is not consulted: as if
    /// it denied every port).
    pub fn ioOk(self: *const L) bool {
        if (self.mode & M.pe == 0) return true;
        return self.mode & M.vm86 == 0 and self.ioplOk();
    }

    /// Linear `a` plus `n`, wrapped as linear addresses are.
    pub fn linAdd(self: *L, a: TempRef, n: u64) !TempRef {
        const v = try self.bini(.add, a, n);
        return if (self.m64()) v else self.trunc(v, 4);
    }

    /// PUSHA: AX CX DX BX, the SP before, BP SI DI, every store before SP
    /// moves.
    pub fn pusha(self: *L) !Flow {
        const sz = self.stackOp();
        const sp0 = try self.getGpr(8, 4);
        for (0..8) |n| {
            const at = try self.stackAddr(try self.trunc(try self.bini(.sub, sp0, sz * (n + 1)), self.ssz()));
            try self.store(at, try self.getGpr(sz, @intCast(n)), sz);
        }
        try self.setSp(try self.trunc(try self.bini(.sub, sp0, sz * 8), self.ssz()));
        return .next;
    }

    /// POPA: DI SI BP, SP's slot skipped, BX DX CX AX; the loads first.
    pub fn popa(self: *L) !Flow {
        const sz = self.stackOp();
        const sp0 = try self.getGpr(8, 4);
        var v: [8]TempRef = undefined;
        for (0..8) |n| {
            v[n] = try self.load(try self.stackAddr(try self.trunc(try self.bini(.add, sp0, sz * n), self.ssz())), sz);
        }
        for (0..8) |n| {
            if (n == 3) continue;
            try self.setGpr(sz, @intCast(7 - n), v[n]);
        }
        try self.setSp(try self.trunc(try self.bini(.add, sp0, sz * 8), self.ssz()));
        return .next;
    }

    pub fn softInt(self: *L, vec: u32) !Flow {
        try self.call(.exception, null, &.{ try self.k(self.pc), try self.k(vec | Vec.soft), try self.k(0), try self.k(self.next) });
        try self.b.exitTb(0);
        return .jumped;
    }

    // -- arithmetic --------------------------------------------------------------

    pub fn alu(self: *L) !Flow {
        const i = &self.i;
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const a = try self.readPlace(p, sz);
        const x = try self.read(self.op1(), sz);
        const r = switch (i.op) {
            .add => try self.trunc(try self.bin(.add, a, x), sz),
            .adc => try self.trunc(try self.bin(.add, try self.bin(.add, a, x), self.g.cf), sz),
            .sub, .cmp => try self.trunc(try self.bin(.sub, a, x), sz),
            .sbb => try self.trunc(try self.bin(.sub, try self.bin(.sub, a, x), self.g.cf), sz),
            .@"and", .@"test" => try self.bin(.bit_and, a, x),
            .@"or" => try self.bin(.bit_or, a, x),
            else => try self.bin(.bit_xor, a, x),
        };
        const cin: ?TempRef = switch (i.op) {
            .adc, .sbb => self.g.cf,
            else => null,
        };
        if (i.op != .cmp and i.op != .@"test") try self.writePlace(p, sz, r);
        switch (i.op) {
            .add, .adc => try self.flagsAdd(a, x, r, sz, cin, false),
            .sub, .cmp, .sbb => try self.flagsSub(a, x, r, sz, cin, false),
            else => try self.flagsLogic(r, sz),
        }
        return .next;
    }

    pub fn incDec(self: *L) !Flow {
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const a = try self.readPlace(p, sz);
        const one = try self.k(1);
        const inc = self.i.op == .inc;
        const r = try self.trunc(try self.bin(if (inc) .add else .sub, a, one), sz);
        try self.writePlace(p, sz, r);
        if (inc) try self.flagsAdd(a, one, r, sz, null, true) else try self.flagsSub(a, one, r, sz, null, true);
        return .next;
    }

    pub fn notNeg(self: *L) !Flow {
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const a = try self.readPlace(p, sz);
        if (self.i.op == .not) {
            try self.writePlace(p, sz, try self.trunc(try self.un(.bit_not, a), sz));
            return .next;
        }
        const zero = try self.k(0);
        const r = try self.trunc(try self.un(.neg, a), sz);
        try self.writePlace(p, sz, r);
        try self.flagsSub(zero, a, r, sz, null, false);
        return .next;
    }

    pub fn mov(self: *L) !Flow {
        const d = self.op0();
        const s = self.op1();
        // Segment registers.
        if (s == .reg and isSeg(s.reg)) {
            const v = try self.call1(s.reg);
            switch (d) {
                .reg => |r| try self.setReg(r, try self.trunc(v, r.bits() / 8)),
                .mem => |m| try self.store(try self.addr(m), v, 2),
                else => unreachable,
            }
            return .next;
        }
        if (d == .reg and isSeg(d.reg)) {
            const v = try self.read(s, 2);
            try self.call(.load_seg, null, &.{ try self.k(self.pc), try self.k(d.reg.num()), v });
            if (d.reg == .ss) try self.inhibit();
            return .end;
        }
        if (d == .reg and isIn(d.reg, .cr0, .cr15)) {
            if (self.cpl() != 0) return self.raise(Vec.gp, 0);
            const v = try self.getReg(s.reg);
            try self.call(.mov_cr, null, &.{ try self.k(self.pc), try self.k(@as(u64, d.reg.num()) | 16), v });
            return .end;
        }
        if (s == .reg and isIn(s.reg, .cr0, .cr15)) {
            if (self.cpl() != 0) return self.raise(Vec.gp, 0);
            const v = try self.tmp();
            try self.call(.mov_cr, v, &.{ try self.k(self.pc), try self.k(s.reg.num()), try self.k(0) });
            try self.setReg(d.reg, try self.trunc(v, d.reg.bits() / 8));
            return .next;
        }
        if (d == .reg and isIn(d.reg, .dr0, .dr15)) {
            if (self.cpl() != 0) return self.raise(Vec.gp, 0);
            const v = try self.getReg(s.reg);
            try self.call(.sys, null, &.{ try self.k(Sys.dr_write + (d.reg.num() & 7)), try self.k(self.pc), v });
            return .next;
        }
        if (s == .reg and isIn(s.reg, .dr0, .dr15)) {
            if (self.cpl() != 0) return self.raise(Vec.gp, 0);
            const v = try self.tmp();
            try self.call(.sys, v, &.{ try self.k(Sys.dr_read + (s.reg.num() & 7)), try self.k(self.pc), try self.k(0) });
            try self.setReg(d.reg, try self.trunc(v, d.reg.bits() / 8));
            return .next;
        }
        const sz = opSize(d);
        const v = try self.read(s, sz);
        switch (d) {
            .reg => |r| try self.setReg(r, v),
            .mem => |m| try self.store(try self.addr(m), v, sz),
            else => unreachable,
        }
        return .next;
    }

    /// A segment register's selector (from the CPU state, which the trace
    /// shows; the lifter has no global for it).
    pub fn call1(self: *L, seg: Reg) !TempRef {
        const v = try self.tmp();
        try self.call(.sys, v, &.{ try self.k(Sys.sel_base + seg.num()), try self.k(0), try self.k(0) });
        return v;
    }

    pub fn movx(self: *L) !Flow {
        const d = self.op0().reg;
        const s = self.op1();
        const from = opSize(s);
        const v = try self.read(s, from);
        const r = if (self.i.op == .movzx) v else try self.sext(v, from);
        try self.setReg(d, try self.trunc(r, d.bits() / 8));
        return .next;
    }

    pub fn xchg(self: *L) !Flow {
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const r = self.op1().reg;
        const a = try self.readPlace(p, sz);
        const x = try self.getReg(r);
        try self.writePlace(p, sz, x);
        try self.setReg(r, a);
        return .next;
    }

    pub fn xadd(self: *L) !Flow {
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const r = self.op1().reg;
        const a = try self.readPlace(p, sz);
        const x = try self.getReg(r);
        const sum = try self.trunc(try self.bin(.add, a, x), sz);
        if (p == .mem) try self.writePlace(p, sz, sum);
        try self.setReg(r, a);
        if (p == .reg) try self.writePlace(p, sz, sum);
        try self.flagsAdd(a, x, sum, sz, null, false);
        return .next;
    }

    pub fn cmpxchg(self: *L) !Flow {
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const acc = try self.getGpr(sz, 0);
        const src = try self.getReg(self.op1().reg);
        const zero = try self.k(0);
        var a: TempRef = undefined;
        if (p == .mem and self.i.lock) {
            // Locked: one atomic step, which writes nothing when the
            // compare fails.
            a = try self.tmp();
            try self.b.emit(.{ .op = .cmpxchg, .ty = .i64, .dst = a, .args = .{ p.mem, acc, src, .none }, .mem = memOp(sz) });
        } else a = try self.readPlace(p, sz);
        const eq = try self.setc(.eq, acc, a);
        const r = try self.trunc(try self.bin(.sub, acc, a), sz);
        switch (p) {
            // Without LOCK memory is written either way, with its own value
            // when the compare fails.
            .mem => if (!self.i.lock) try self.writePlace(p, sz, try self.mvc(.ne, eq, zero, src, a)),
            // A register only when it succeeds (QEMU 11: a failed 32-bit
            // compare leaves the high half).
            .reg => |d| {
                const full = self.g.r[gprOf(d).n];
                try self.b.mov(.i64, full, try self.mvc(.ne, eq, zero, try self.regAfter(d, src), full));
            },
        }
        // The accumulator takes the old value only when the compare failed.
        const rax = self.g.r[0];
        const failed = switch (sz) {
            8, 4 => a,
            2 => try self.depositT(rax, a, 16),
            else => try self.depositT(rax, a, 8),
        };
        try self.b.mov(.i64, rax, try self.mvc(.ne, eq, zero, rax, failed));
        try self.flagsSub(acc, a, r, sz, null, false);
        return .next;
    }

    pub fn depositT(self: *L, into: TempRef, v: TempRef, len: u8) !TempRef {
        const d = try self.tmp();
        try self.b.deposit(.i64, d, into, v, 0, len);
        return d;
    }

    pub fn cmpxchgWide(self: *L) !Flow {
        const wide = self.i.op == .cmpxchg16b;
        const h: u8 = if (wide) 8 else 4;
        const a = try self.addr(self.op0().mem);
        if (wide) {
            // #GP unless 16-byte aligned.
            const ok = try self.b.newLabel();
            try self.b.brcond(.i64, .eq, try self.bini(.bit_and, a, 15), try self.k(0), ok);
            _ = try self.raise(Vec.gp, 0);
            try self.b.setLabel(ok);
        }
        const a2 = try self.addr(self.op0().mem);
        const lo = try self.load(a2, h);
        const hi = try self.load(try self.bini(.add, a2, h), h);
        const eq = try self.bin(.bit_and, try self.setc(.eq, lo, try self.getGpr(h, 0)), try self.setc(.eq, hi, try self.getGpr(h, 2)));
        const zero = try self.k(0);
        const nlo = try self.mvc(.ne, eq, zero, try self.getGpr(h, 3), lo);
        const nhi = try self.mvc(.ne, eq, zero, try self.getGpr(h, 1), hi);
        try self.store(a2, nlo, h);
        try self.store(try self.bini(.add, a2, h), nhi, h);
        // Failed: rDX:rAX get what memory held.
        const rax = try self.mvc(.ne, eq, zero, self.g.r[0], try self.trunc(lo, h));
        const rdx = try self.mvc(.ne, eq, zero, self.g.r[2], try self.trunc(hi, h));
        try self.b.mov(.i64, self.g.r[0], rax);
        try self.b.mov(.i64, self.g.r[2], rdx);
        try self.setFlag(self.g.zf, eq);
        return .next;
    }

    pub fn portOf(self: *L, o: Operand) !TempRef {
        return switch (o) {
            .imm => |v| self.k(v.value & 0xff),
            else => self.getReg(.dx),
        };
    }

    // -- the stack ------------------------------------------------------------------

    pub fn pushOp(self: *L) !Flow {
        const sz = self.stackOp();
        const o = self.op0();
        if (o == .reg and isSeg(o.reg)) {
            try self.push(try self.call1(o.reg), sz);
            return .next;
        }
        const v = switch (o) {
            .imm => |x| try self.k(x.value & sizeMask(sz)),
            else => try self.read(o, sz),
        };
        try self.push(v, sz);
        return .next;
    }

    pub fn popOp(self: *L) !Flow {
        const sz = self.stackOp();
        const o = self.op0();
        const p = try self.pop(sz);
        if (o == .reg and isSeg(o.reg)) {
            try self.call(.load_seg, null, &.{ try self.k(self.pc), try self.k(o.reg.num()), p.v });
            try self.setSp(p.sp);
            if (o.reg == .ss) try self.inhibit();
            return .end;
        }
        switch (o) {
            .reg => |r| {
                // POP RSP: the value popped wins.
                try self.setSp(p.sp);
                try self.setReg(r, p.v);
            },
            .mem => |m| {
                // The address is computed with RSP already past the value;
                // RSP goes back before the store, which may fault.
                const old = try self.tmp();
                try self.b.mov(.i64, old, self.g.r[4]);
                try self.setSp(p.sp);
                const a = try self.addr(m);
                try self.b.mov(.i64, self.g.r[4], old);
                try self.store(a, p.v, sz);
                try self.setSp(p.sp);
            },
            else => unreachable,
        }
        return .next;
    }

    pub fn popf(self: *L) !Flow {
        const sz = self.stackOp();
        const p = try self.pop(sz);
        // What POPF may change: at CPL 0 everything but VM, VIF and VIP
        // (and RF, which it clears); IF only at CPL <= IOPL, IOPL only at
        // CPL 0.
        var mask: u64 = F.arith | F.tf | F.df | F.nt | F.ac | F.id;
        if (self.cpl() == 0) mask |= F.iopl;
        if (self.ioplOk()) mask |= F.if_;
        if (sz == 2) mask &= 0xffff;
        const keep = try self.bini(.bit_and, self.g.eflags, ~(mask | F.rf));
        const rest = try self.bin(.bit_or, keep, try self.bini(.bit_and, p.v, mask & ~(F.arith | F.df)));
        try self.setSp(p.sp);
        try self.setFlagsFrom(p.v, mask & (F.arith | F.df));
        try self.b.mov(.i64, self.g.eflags, rest);
        return .end;
    }

    pub fn enter(self: *L) !Flow {
        const sz = self.stackOp();
        const ss = self.ssz();
        const frame: u64 = self.op0().imm.value;
        const level: u64 = self.op1().imm.value & 31;
        // Push RBP; the frame pointer is where it went.
        const ft = try self.spMinus(sz);
        try self.store(try self.stackAddr(ft), try self.getGpr(sz, 5), sz);
        if (level != 0) {
            var n: u64 = 1;
            while (n < level) : (n += 1) {
                const from = try self.trunc(try self.bini(.sub, self.g.r[5], sz * n), ss);
                const v = try self.load(try self.segAddr(.ss, from), sz);
                const to = try self.trunc(try self.bini(.sub, ft, sz * n), ss);
                try self.store(try self.segAddr(.ss, to), v, sz);
            }
            const last = try self.trunc(try self.bini(.sub, ft, sz * level), ss);
            try self.store(try self.segAddr(.ss, last), ft, sz);
        }
        try self.setGpr(sz, 5, try self.trunc(ft, sz));
        try self.setSp(try self.trunc(try self.bini(.sub, ft, frame + sz * level), ss));
        return .next;
    }

    pub fn callNear(self: *L) !Flow {
        const sz = self.i.osize / 8;
        const ret_rip = try self.k(self.ripOf(self.next) & sizeMask(sz));
        switch (self.op0()) {
            .rel => |rel| {
                try self.push(ret_rip, sz);
                try self.exitTo(self.relTarget(rel));
            },
            else => |o| {
                const t = try self.read(o, sz);
                try self.push(ret_rip, sz);
                try self.exitDyn(t);
            },
        }
        return .jumped;
    }

    pub fn ret(self: *L) !Flow {
        const sz = self.i.osize / 8;
        const p = try self.pop(sz);
        var sp = p.sp;
        if (self.i.nops > 0) sp = try self.trunc(try self.bini(.add, sp, self.op0().imm.value), self.ssz());
        try self.setSp(sp);
        try self.exitDyn(p.v);
        return .jumped;
    }

    // -- shifts and rotates -------------------------------------------------------

    /// The count operand, masked as the hardware masks it (31, 63 for 64-bit
    /// operands).
    pub fn count(self: *L, o: Operand, sz: u8) !TempRef {
        const m: u64 = if (sz == 8) 63 else 31;
        return switch (o) {
            .imm => |v| self.k(v.value & m),
            else => self.bini(.bit_and, try self.getReg(.cl), m),
        };
    }

    /// `flag = c == 0 ? flag : v` -- or just `v` when the count is a
    /// non-zero constant.
    pub fn flagUnlessZero(self: *L, f: TempRef, c: TempRef, v: TempRef, const_count: bool) !void {
        if (const_count) return self.setFlag(f, v);
        try self.setFlag(f, try self.mvc(.eq, c, try self.k(0), f, v));
    }

    pub fn shift(self: *L) !Flow {
        const i = &self.i;
        const sz = opSize(self.op0());
        const bits: u64 = @as(u64, sz) * 8;
        const p = try self.place(self.op0());
        const a = try self.readPlace(p, sz);
        const c = try self.count(self.op1(), sz);
        const imm = self.op1() == .imm;
        const cv: u64 = if (imm) self.op1().imm.value & (if (sz == 8) @as(u64, 63) else 31) else 0;
        if (imm and cv == 0) {
            // Nothing moves and no flag changes; the write still happens
            // (a 32-bit register's high half is cleared).
            try self.writePlace(p, sz, a);
            return .next;
        }
        const one = try self.k(1);
        const zero = try self.k(0);
        const g = self.g;
        switch (i.op) {
            .shl, .sal, .shr, .sar => {
                const cm1 = try self.bin(.sub, c, one);
                const src = if (i.op == .sar) try self.sext(a, sz) else a;
                // The value one step short: CF is its last bit out.
                const pre = switch (i.op) {
                    .shl, .sal => try self.trunc(try self.bin(.shl, src, cm1), sz),
                    .shr => try self.bin(.shr, src, cm1),
                    else => try self.trunc(try self.bin(.sar, src, cm1), sz),
                };
                const r = switch (i.op) {
                    .shl, .sal => try self.trunc(try self.bin(.shl, src, c), sz),
                    .shr => try self.bin(.shr, src, c),
                    else => try self.trunc(try self.bin(.sar, src, c), sz),
                };
                try self.writePlace(p, sz, r);
                const cf = if (i.op == .shl or i.op == .sal) try self.msb(pre, sz) else try self.bin(.bit_and, pre, one);
                const of = try self.msb(try self.bin(.bit_xor, pre, r), sz);
                const zf = try self.setc(.eq, r, zero);
                const sf = try self.msb(r, sz);
                try self.flagUnlessZero(g.cf, c, cf, imm);
                try self.flagUnlessZero(g.of, c, of, imm);
                try self.flagUnlessZero(g.zf, c, zf, imm);
                try self.flagUnlessZero(g.sf, c, sf, imm);
                try self.flagUnlessZero(g.pf, c, r, imm);
                try self.flagUnlessZero(g.af, c, zero, imm);
            },
            .rol, .ror => {
                // By the count modulo the width; the flags change whenever
                // the masked count is not zero.
                const n = try self.bini(.bit_and, c, bits - 1);
                const back = try self.bini(.bit_and, try self.bin(.sub, try self.k(bits), n), bits - 1);
                const r = if (i.op == .rol)
                    try self.trunc(try self.bin(.bit_or, try self.bin(.shl, a, n), try self.bin(.shr, a, back)), sz)
                else
                    try self.trunc(try self.bin(.bit_or, try self.bin(.shr, a, n), try self.bin(.shl, a, back)), sz);
                try self.writePlace(p, sz, r);
                const cf = if (i.op == .rol) try self.bin(.bit_and, r, one) else try self.msb(r, sz);
                // QEMU 11's OF for any count: the sign bit's change (for a
                // count of one, the SDM's MSB(r) xor CF, and for ROR its two
                // top bits).
                const of = try self.msb(try self.bin(.bit_xor, a, r), sz);
                try self.flagUnlessZero(g.cf, c, cf, imm);
                try self.flagUnlessZero(g.of, c, of, imm);
            },
            else => {
                // RCL, RCR: through CF, by the count modulo width + 1 (as
                // QEMU's helpers); a count that comes to zero changes
                // nothing.
                const n = if (sz <= 2) try self.bin(.remu, c, try self.k(bits + 1)) else c;
                const cin = g.cf;
                const nm1 = try self.bin(.sub, n, one);
                var r: TempRef = undefined;
                var cf: TempRef = undefined;
                const wrap = try self.bin(.sub, try self.k(bits + 1), n);
                if (i.op == .rcl) {
                    r = try self.bin(.bit_or, try self.bin(.shl, a, n), try self.bin(.shl, cin, nm1));
                    const more = try self.mvc(.gtu, n, one, try self.bin(.shr, a, wrap), zero);
                    r = try self.trunc(try self.bin(.bit_or, r, more), sz);
                    cf = try self.bin(.bit_and, try self.bin(.shr, a, try self.bin(.sub, try self.k(bits), n)), one);
                } else {
                    r = try self.bin(.bit_or, try self.bin(.shr, a, n), try self.bin(.shl, cin, try self.bin(.sub, try self.k(bits), n)));
                    const more = try self.mvc(.gtu, n, one, try self.bin(.shl, a, wrap), zero);
                    r = try self.trunc(try self.bin(.bit_or, r, more), sz);
                    cf = try self.bin(.bit_and, try self.bin(.shr, a, nm1), one);
                }
                // A count of zero leaves the value as it was.
                r = try self.mvc(.eq, n, zero, a, r);
                try self.writePlace(p, sz, r);
                const of = try self.msb(try self.bin(.bit_xor, a, r), sz);
                try self.flagUnlessZero(g.cf, n, cf, false);
                try self.flagUnlessZero(g.of, n, of, false);
            },
        }
        return .next;
    }

    /// SHLD and SHRD, as QEMU does them: 16-bit operands concatenate
    /// A:B:A (Intel's behaviour for counts above 16), 16 and 32 shift a
    /// 64-bit concatenation, 64 shift each half.
    pub fn shiftDouble(self: *L) !Flow {
        const right = self.i.op == .shrd;
        const sz = opSize(self.op0());
        const p = try self.place(self.op0());
        const a = try self.readPlace(p, sz);
        const x = try self.getReg(self.op1().reg);
        const c = try self.count(self.op2(), sz);
        const imm = self.op2() == .imm;
        if (imm and self.op2().imm.value & (if (sz == 8) @as(u64, 63) else 31) == 0) {
            try self.writePlace(p, sz, a);
            return .next;
        }
        const one = try self.k(1);
        const zero = try self.k(0);
        const cm1 = try self.bin(.sub, c, one);
        var r: TempRef = undefined;
        var pre: TempRef = undefined;
        if (sz < 8) {
            // The 64-bit value to shift: right, hi:lo = B:A (16: A:B:A);
            // left, A:B (16: A:B:A as well).
            var v: TempRef = undefined;
            if (sz == 2) {
                // Either way A:B:A, A in bits 32-47 and 0-15.
                const ba = try self.bin(.bit_or, a, try self.bini(.shl, x, 16));
                v = try self.bin(.bit_or, ba, try self.bini(.shl, a, 32));
            } else {
                v = if (right) try self.bin(.bit_or, a, try self.bini(.shl, x, 32)) else try self.bin(.bit_or, x, try self.bini(.shl, a, 32));
            }
            if (right) {
                pre = try self.bin(.shr, v, cm1);
                r = try self.bin(.shr, v, c);
            } else {
                pre = try self.bini(.shr, try self.bin(.shl, v, cm1), 32);
                r = try self.bini(.shr, try self.bin(.shl, v, c), 32);
            }
            pre = try self.trunc(pre, sz);
            r = try self.trunc(r, sz);
        } else {
            const back = try self.bin(.sub, try self.k(64), c);
            if (right) {
                pre = try self.bin(.shr, a, cm1);
                r = try self.bin(.bit_or, try self.bin(.shr, a, c), try self.bin(.shl, x, back));
            } else {
                pre = try self.bin(.shl, a, cm1);
                r = try self.bin(.bit_or, try self.bin(.shl, a, c), try self.bin(.shr, x, back));
            }
        }
        // A variable count of zero: the 64-bit form's other half shifted
        // by 64 is nothing, not all of it.
        if (sz == 8 and !imm) r = try self.mvc(.eq, c, zero, a, r);
        try self.writePlace(p, sz, r);
        const g = self.g;
        const cf = if (right) try self.bin(.bit_and, pre, one) else try self.msb(pre, sz);
        const of = try self.msb(try self.bin(.bit_xor, pre, r), sz);
        try self.flagUnlessZero(g.cf, c, cf, imm);
        try self.flagUnlessZero(g.of, c, of, imm);
        try self.flagUnlessZero(g.zf, c, try self.setc(.eq, r, zero), imm);
        try self.flagUnlessZero(g.sf, c, try self.msb(r, sz), imm);
        try self.flagUnlessZero(g.pf, c, r, imm);
        try self.flagUnlessZero(g.af, c, zero, imm);
        return .next;
    }

    pub fn op2(self: *const L) Operand {
        return self.i.ops[2];
    }

    // -- bits -------------------------------------------------------------------

    /// BT, BTS, BTR, BTC. A register bit offset into memory addresses the
    /// word it names (signed); only CF changes.
    pub fn bitTest(self: *L) !Flow {
        const i = &self.i;
        const sz = opSize(self.op0());
        const bits: u64 = @as(u64, sz) * 8;
        const log: u6 = switch (sz) {
            2 => 4,
            4 => 5,
            else => 6,
        };
        var p: Place = undefined;
        var n: TempRef = undefined;
        switch (self.op1()) {
            .imm => |v| {
                p = try self.place(self.op0());
                n = try self.k(v.value & (bits - 1));
            },
            else => |o| {
                const off = try self.getReg(o.reg);
                n = try self.bini(.bit_and, off, bits - 1);
                p = switch (self.op0()) {
                    .reg => |r| .{ .reg = r },
                    .mem => |m| blk: {
                        const words = try self.bini(.sar, try self.sext(off, sz), log);
                        const disp = try self.bini(.shl, words, std.math.log2_int(u8, sz));
                        break :blk .{ .mem = try self.segAddr(m.seg, try self.ea(m, disp)) };
                    },
                    else => unreachable,
                };
            },
        }
        const v = try self.readPlace(p, sz);
        const cf = try self.bini(.bit_and, try self.bin(.shr, v, n), 1);
        const m = try self.bin(.shl, try self.k(1), n);
        const nv = switch (i.op) {
            .bts => try self.bin(.bit_or, v, m),
            .btr => try self.bin(.bit_andc, v, m),
            .btc => try self.bin(.bit_xor, v, m),
            else => null,
        };
        if (nv) |w| try self.writePlace(p, sz, w);
        try self.setFlag(self.g.cf, cf);
        return .next;
    }

    /// BSF and BSR (TZCNT and LZCNT are these on qemu64, which lacks BMI1
    /// and ABM): a zero source leaves the destination's value (a 32-bit one
    /// still zero-extends); the flags are the logic flags of the source.
    pub fn bitScan(self: *L) !Flow {
        const sz = opSize(self.op0());
        const d = self.op0().reg;
        const s = try self.read(self.op1(), sz);
        const zero = try self.k(0);
        const forward = self.i.op == .bsf or self.i.op == .tzcnt;
        const idx = if (forward) try self.un(.ctz, s) else try self.bin(.sub, try self.k(63), try self.un(.clz, s));
        const r = try self.mvc(.eq, s, zero, try self.getReg(d), idx);
        try self.setReg(d, r);
        try self.flagsLogic(s, sz);
        return .next;
    }

    // -- multiplication ------------------------------------------------------------

    pub fn multiply(self: *L) !Flow {
        const i = &self.i;
        const signed = i.op == .imul;
        const zero = try self.k(0);
        if (i.nops == 1) {
            // rDX:rAX (AX) = rAX * src.
            const sz = opSize(self.op0());
            const x = try self.read(self.op0(), sz);
            const a = try self.getGpr(sz, 0);
            var lo: TempRef = undefined;
            var hi: TempRef = undefined;
            var ovf: TempRef = undefined;
            if (sz == 8) {
                lo = try self.tmp();
                hi = try self.tmp();
                try self.b.op2(if (signed) .muls2 else .mulu2, .i64, lo, hi, &.{ a, x });
                ovf = if (signed) try self.setc(.ne, hi, try self.bini(.sar, lo, 63)) else try self.setc(.ne, hi, zero);
            } else {
                const full = if (signed) try self.bin(.mul, try self.sext(a, sz), try self.sext(x, sz)) else try self.bin(.mul, a, x);
                lo = try self.trunc(full, sz);
                hi = try self.trunc(try self.bini(.shr, full, sz * 8), sz);
                ovf = if (signed) try self.setc(.ne, full, try self.sext(lo, sz)) else try self.setc(.ne, hi, zero);
            }
            if (sz == 1) {
                try self.setReg(.ax, try self.bin(.bit_or, lo, try self.bini(.shl, hi, 8)));
            } else {
                try self.setGpr(sz, 0, lo);
                try self.setGpr(sz, 2, hi);
            }
            try self.mulFlags(lo, ovf, sz);
            return .next;
        }
        // IMUL r, r/m (, imm): the low half, CF/OF when it is not the
        // whole product.
        const sz = opSize(self.op0());
        const a = if (i.nops == 3) try self.read(self.op1(), sz) else try self.getReg(self.op0().reg);
        const x = if (i.nops == 3) try self.k(self.op2().imm.value & sizeMask(sz)) else try self.read(self.op1(), sz);
        var lo: TempRef = undefined;
        var ovf: TempRef = undefined;
        if (sz == 8) {
            lo = try self.tmp();
            const hi = try self.tmp();
            try self.b.op2(.muls2, .i64, lo, hi, &.{ a, x });
            ovf = try self.setc(.ne, hi, try self.bini(.sar, lo, 63));
        } else {
            const full = try self.bin(.mul, try self.sext(a, sz), try self.sext(x, sz));
            lo = try self.trunc(full, sz);
            ovf = try self.setc(.ne, full, try self.sext(lo, sz));
        }
        try self.setReg(self.op0().reg, lo);
        try self.mulFlags(lo, ovf, sz);
        return .next;
    }

    /// QEMU's CC_OP_MUL: CF = OF = the overflow, ZF/SF/PF of the low half,
    /// AF clear.
    pub fn mulFlags(self: *L, lo: TempRef, ovf: TempRef, sz: u8) !void {
        try self.zsp(lo, sz);
        try self.setFlag(self.g.cf, ovf);
        try self.setFlag(self.g.of, ovf);
        try self.setFlag(self.g.af, try self.k(0));
    }

    // -- strings ------------------------------------------------------------------

    /// rSI or rDI (`n`) moved on by `delta` at the address size.
    pub fn advance(self: *L, n: u4, delta: TempRef) !void {
        const a = self.asz();
        try self.setGpr(a, n, try self.trunc(try self.bin(.add, try self.getGpr(a, n), delta), a));
    }

    pub fn string(self: *L) !Flow {
        const i = &self.i;
        const cmp = i.op == .cmps or i.op == .scas;
        if (i.rep == .none) {
            try self.stringBody();
            return .next;
        }
        const a = self.asz();
        const done = try self.b.newLabel();
        try self.b.brcond(.i64, .eq, try self.getGpr(a, 1), try self.k(0), done);
        try self.stringBody();
        try self.setGpr(a, 1, try self.trunc(try self.bini(.sub, try self.getGpr(a, 1), 1), a));
        if (cmp) {
            // REPE stops when ZF is clear, REPNE when it is set.
            const stop: u64 = if (i.rep == .rep) 0 else 1;
            try self.b.brcond(.i64, .eq, self.g.zf, try self.k(stop), done);
        }
        try self.b.binop(.bit_or, .i64, self.g.eflags, self.g.eflags, try self.k(F.rf));
        try self.exitTo(self.ripOf(self.pc));
        try self.b.setLabel(done);
        try self.exitTo(self.ripOf(self.next));
        return .jumped;
    }

    /// One iteration of a string instruction.
    pub fn stringBody(self: *L) !void {
        const i = &self.i;
        // The operands: X (DS:rSI, overridable) and Y (ES:rDI).
        var xseg: Reg = .ds;
        var sz: u8 = 0;
        for (i.operands()) |o| switch (o) {
            .mem => |m| {
                if (gprOf(m.base.?).n == 6) xseg = m.seg;
                sz = memBytes(m.size);
            },
            else => {},
        };
        const a = self.asz();
        const si = try self.segAddr(xseg, try self.getGpr(a, 6));
        const di = try self.segAddr(.es, try self.getGpr(a, 7));
        const step = try self.mvc(.ne, self.g.df, try self.k(0), try self.k(@bitCast(-@as(i64, sz))), try self.k(sz));
        switch (i.op) {
            .movs => {
                const v = try self.load(si, sz);
                try self.store(di, v, sz);
                try self.advance(6, step);
                try self.advance(7, step);
            },
            .stos => {
                try self.store(di, try self.getGpr(sz, 0), sz);
                try self.advance(7, step);
            },
            .lods => {
                const v = try self.load(si, sz);
                try self.setGpr(sz, 0, v);
                try self.advance(6, step);
            },
            .scas => {
                const v = try self.load(di, sz);
                const acc = try self.getGpr(sz, 0);
                const r = try self.trunc(try self.bin(.sub, acc, v), sz);
                try self.advance(7, step);
                try self.flagsSub(acc, v, r, sz, null, false);
            },
            .cmps => {
                const x = try self.load(si, sz);
                const y = try self.load(di, sz);
                const r = try self.trunc(try self.bin(.sub, x, y), sz);
                try self.advance(6, step);
                try self.advance(7, step);
                try self.flagsSub(x, y, r, sz, null, false);
            },
            .ins => {
                const v = try self.load(try self.bini(.add, try self.getReg(.dx), io_base), sz);
                try self.store(di, v, sz);
                try self.advance(7, step);
            },
            .outs => {
                const v = try self.load(si, sz);
                try self.store(try self.bini(.add, try self.getReg(.dx), io_base), v, sz);
                try self.advance(6, step);
            },
            else => unreachable,
        }
    }

    // -- system ------------------------------------------------------------------

    pub fn system(self: *L) !Flow {
        const i = &self.i;
        if (self.cpl() != 0 and i.op != .sgdt and i.op != .sidt and i.op != .str and i.op != .sldt and i.op != .smsw)
            return self.raise(Vec.gp, 0);
        const zero = try self.k(0);
        switch (i.op) {
            .lgdt, .lidt => {
                const a = try self.addr(self.op0().mem);
                const lim = try self.load(a, 2);
                var base = try self.load(try self.bini(.add, a, 2), if (self.m64()) 8 else 4);
                if (!self.m64() and i.osize == 16) base = try self.bini(.bit_and, base, 0xff_ffff);
                try self.call(.sys, null, &.{ try self.k(if (i.op == .lgdt) Sys.lgdt else Sys.lidt), base, lim });
                return .next;
            },
            .sgdt, .sidt => {
                const a = try self.addr(self.op0().mem);
                const base = try self.tmp();
                const lim = try self.tmp();
                const g = i.op == .sgdt;
                try self.call(.sys, base, &.{ try self.k(if (g) Sys.sgdt_base else Sys.sidt_base), zero, zero });
                try self.call(.sys, lim, &.{ try self.k(if (g) Sys.sgdt_limit else Sys.sidt_limit), zero, zero });
                try self.store(a, lim, 2);
                try self.store(try self.bini(.add, a, 2), base, if (self.m64()) 8 else 4);
                return .next;
            },
            .str, .sldt, .smsw => {
                const v = try self.tmp();
                try self.call(.sys, v, &.{ try self.k(switch (i.op) {
                    .str => Sys.str,
                    .sldt => Sys.sldt,
                    else => Sys.smsw,
                }), zero, zero });
                switch (self.op0()) {
                    .reg => |r| try self.setReg(r, try self.trunc(v, r.bits() / 8)),
                    .mem => |m| try self.store(try self.addr(m), v, 2),
                    else => unreachable,
                }
                return .next;
            },
            .ltr, .lldt => {
                const v = try self.read(self.op0(), 2);
                try self.call(.sys, null, &.{ try self.k(if (i.op == .ltr) Sys.ltr else Sys.lldt), v, try self.k(self.pc) });
                return .next;
            },
            .clts => {
                try self.call(.sys, null, &.{ try self.k(Sys.clts), zero, zero });
                return .end;
            },
            .lmsw => {
                const v = try self.read(self.op0(), 2);
                try self.call(.mov_cr, null, &.{ try self.k(self.pc), try self.k(16 | 32), v });
                return .end;
            },
            .invlpg => {
                const a = try self.addr(self.op0().mem);
                try self.call(.sys, null, &.{ try self.k(Sys.invlpg), a, zero });
                return .end;
            },
            .invd, .wbinvd => return .next,
            else => return self.notImplemented(),
        }
    }
};

const testing = std.testing;

test "every x86 encoding lifts to IR that verifies, or to an exception, without a panic" {
    // Guest-controlled input: random bytes in each mode, with random key
    // bits. A Debug build checks every cast; `verify` checks the IR.
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x2000);
    const layout = Layout{ .r = 0, .rip = 128, .cf = 136, .pf = 144, .af = 152, .zf = 160, .sf = 168, .of = 176, .df = 184, .eflags = 192, .seg_base = 200 };
    var prng = std.Random.DefaultPrng.init(0x86_2);
    const rnd = prng.random();
    var i: u32 = 0;
    while (i < 60_000) : (i += 1) {
        var w: [16]u8 = undefined;
        rnd.bytes(&w);
        // Bias towards the interesting maps: often a 0F escape.
        if (rnd.boolean()) w[rnd.uintLessThan(usize, 3)] = 0x0f;
        try space.writeBytes(0x100, &w);
        var b = Block.init(testing.allocator);
        defer b.deinit();
        var mode: u64 = rnd.uintLessThan(u64, 3) | (rnd.int(u64) & 0xfffc & ~M.code);
        if (mode & M.code != 2) mode |= @as(u64, rnd.int(u16)) << M.cs_base_shift;
        translate(&space, layout, 0x100, mode, 1, &b) catch |e| {
            std.debug.print("translate {x} mode {x}: {t}\n", .{ w, mode, e });
            return e;
        };
        b.verify() catch |e| {
            std.debug.print("verify {x} mode {x}: {t}\n", .{ w, mode, e });
            return e;
        };
    }
}
