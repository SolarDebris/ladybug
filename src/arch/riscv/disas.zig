//! A RISC-V disassembler (RV32IMAC and RV64IMAC, Zicsr, Zifencei and the
//! privileged instructions; PLAN.md M13 RV-5, M20 RV64-4) whose output is
//! capstone 5's (its RISCV32 or RISCV64), word for
//! word: its aliases (nop, mv, not, neg, seqz/snez/sltz/sgtz, the
//! zero-operand branches, j/jal/jr/jalr/ret, the csrr/csrw/csrs/csrc
//! family, rdcycle/rdtime/rdinstret, the FP CSR aliases, unimp), CSR names
//! (its table, 0x3bd and 0x3be swapped as it has them; other numbers in
//! decimal), compressed instructions as `c.` forms, branch and jump
//! targets as offsets, and immediates in decimal to 9 and hex beyond.
//! tools/riscv_disas_diff.py holds it to capstone. What the hart treats
//! as illegal -- the other width's forms, RV32 shifts by 32-63, and
//! without `Ext` F/D and the B parts -- it leaves as data, as capstone
//! sometimes does not.
//!
//! With `Ext` (the gc harts, PLAN.md M24): F and D (capstone's forms and
//! aliases: the rounding mode named unless DYN, fmv/fneg/fabs) and their
//! compressed loads and stores; Zba, Zbb, Zbc, Zbs and Zicond, which
//! capstone 5 does not decode, as LLVM's llvm-objdump prints them (zext.w
//! for add.uw with x0) -- as it prints the forms capstone 5 refuses: the
//! exact FCVT.D.S/W/WU with a rounding mode other than RNE (", dyn"
//! included).

const std = @import("std");
const Writer = std.Io.Writer;
const Error = Writer.Error;

const lift = @import("lift.zig");
const reg_names = lift.reg_names;
const freg_names = lift.freg_names;
/// The extensions past IMAC to decode.
pub const Ext = lift.Options;

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

fn sext(x: u32, comptime n: u6) i32 {
    const sh: u5 = @intCast(32 - n);
    return @as(i32, @bitCast(x << sh)) >> sh;
}

/// An immediate as capstone prints one: decimal up to 9, hex beyond.
fn imm(w: *Writer, v: i64) Error!void {
    if (v >= 0) {
        if (v > 9) try w.print("0x{x}", .{v}) else try w.print("{d}", .{v});
    } else {
        const m: u64 = @intCast(-v);
        if (m > 9) try w.print("-0x{x}", .{m}) else try w.print("-{d}", .{m});
    }
}

fn reg(w: *Writer, n: u32) Error!void {
    try w.writeAll(reg_names[n]);
}

/// Capstone's name for CSR `n`, or its number in decimal.
fn csr(w: *Writer, n: u32, h: bool) Error!void {
    // An H hart's (PLAN.md M24 RVF-4): LLVM's names, capstone 5 has none.
    if (h) if (hCsrName(n)) |s| return w.writeAll(s);
    const name: ?[]const u8 = switch (n) {
        0x000 => "ustatus",
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0x004 => "uie",
        0x005 => "utvec",
        0x040 => "uscratch",
        0x041 => "uepc",
        0x042 => "ucause",
        0x043 => "utval",
        0x044 => "uip",
        0x100 => "sstatus",
        0x102 => "sedeleg",
        0x103 => "sideleg",
        0x104 => "sie",
        0x105 => "stvec",
        0x106 => "scounteren",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x180 => "satp",
        0x300 => "mstatus",
        0x301 => "misa",
        0x302 => "medeleg",
        0x303 => "mideleg",
        0x304 => "mie",
        0x305 => "mtvec",
        0x306 => "mcounteren",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0x7a0 => "tselect",
        0x7a1 => "tdata1",
        0x7a2 => "tdata2",
        0x7a3 => "tdata3",
        0x7b0 => "dcsr",
        0x7b1 => "dpc",
        0x7b2 => "dscratch",
        0xb00 => "mcycle",
        0xb02 => "minstret",
        0xb80 => "mcycleh",
        0xb82 => "minstreth",
        0xc00 => "cycle",
        0xc01 => "time",
        0xc02 => "instret",
        0xc80 => "cycleh",
        0xc81 => "timeh",
        0xc82 => "instreth",
        0xf11 => "mvendorid",
        0xf12 => "marchid",
        0xf13 => "mimpid",
        0xf14 => "mhartid",
        else => null,
    };
    if (name) |s| return w.writeAll(s);
    switch (n) {
        0x323...0x33f => try w.print("mhpmevent{d}", .{n - 0x320}),
        0x3a0...0x3a3 => try w.print("pmpcfg{d}", .{n - 0x3a0}),
        // Capstone's table has these two swapped.
        0x3bd => try w.writeAll("pmpaddr14"),
        0x3be => try w.writeAll("pmpaddr13"),
        0x3b0...0x3bc, 0x3bf => try w.print("pmpaddr{d}", .{n - 0x3b0}),
        0xb03...0xb1f => try w.print("mhpmcounter{d}", .{n - 0xb00}),
        0xb83...0xb9f => try w.print("mhpmcounter{d}h", .{n - 0xb80}),
        0xc03...0xc1f => try w.print("hpmcounter{d}", .{n - 0xc00}),
        0xc83...0xc9f => try w.print("hpmcounter{d}h", .{n - 0xc80}),
        else => try w.print("{d}", .{n}),
    }
}

/// The H CSRs' names (LLVM's).
fn hCsrName(n: u32) ?[]const u8 {
    return switch (n) {
        0x200 => "vsstatus",
        0x204 => "vsie",
        0x205 => "vstvec",
        0x240 => "vsscratch",
        0x241 => "vsepc",
        0x242 => "vscause",
        0x243 => "vstval",
        0x244 => "vsip",
        0x280 => "vsatp",
        0x34a => "mtinst",
        0x34b => "mtval2",
        0x600 => "hstatus",
        0x602 => "hedeleg",
        0x603 => "hideleg",
        0x604 => "hie",
        0x605 => "htimedelta",
        0x606 => "hcounteren",
        0x607 => "hgeie",
        0x60a => "henvcfg",
        0x643 => "htval",
        0x644 => "hip",
        0x645 => "hvip",
        0x64a => "htinst",
        0x680 => "hgatp",
        0xe12 => "hgeip",
        else => null,
    };
}

/// HLV/HLVX/HSV and HFENCE (an H hart's), as LLVM prints them; null for
/// any other SYSTEM instruction.
fn hypInsn(comptime xlen: u8, w: *Writer, x: u32) Error!?bool {
    const rd = bits(x, 11, 7);
    const rs1 = bits(x, 19, 15);
    const rs2 = bits(x, 24, 20);
    const f3 = bits(x, 14, 12);
    const f7 = x >> 25;
    if (f3 == 0) {
        if (rd != 0 or (f7 != 0x11 and f7 != 0x31)) return null;
        try w.writeAll(if (f7 == 0x11) "hfence.vvma" else "hfence.gvma");
        if (rs1 != 0 or rs2 != 0) try w.print(" {s}", .{reg_names[rs1]});
        if (rs2 != 0) try w.print(", {s}", .{reg_names[rs2]});
        return true;
    }
    if (f3 != 4) return null;
    const rv64 = xlen == 64;
    const store: ?[]const u8 = switch (f7) {
        0x31 => "hsv.b",
        0x33 => "hsv.h",
        0x35 => "hsv.w",
        0x37 => if (rv64) "hsv.d" else null,
        else => null,
    };
    if (store) |mn| {
        if (rd != 0) return false;
        try w.print("{s} {s}, ({s})", .{ mn, reg_names[rs2], reg_names[rs1] });
        return true;
    }
    const mn: ?[]const u8 = switch (f7 << 5 | rs2) {
        0x30 << 5 | 0 => "hlv.b",
        0x30 << 5 | 1 => "hlv.bu",
        0x32 << 5 | 0 => "hlv.h",
        0x32 << 5 | 1 => "hlv.hu",
        0x32 << 5 | 3 => "hlvx.hu",
        0x34 << 5 | 0 => "hlv.w",
        0x34 << 5 | 1 => if (rv64) "hlv.wu" else null,
        0x34 << 5 | 3 => "hlvx.wu",
        0x36 << 5 | 0 => if (rv64) "hlv.d" else null,
        else => null,
    };
    const m = mn orelse return false;
    try w.print("{s} {s}, ({s})", .{ m, reg_names[rd], reg_names[rs1] });
    return true;
}

/// A fence's predecessor or successor set: some of `iorw`, or capstone's
/// "unknown" for none.
fn fenceSet(w: *Writer, s: u32) Error!void {
    if (s == 0) return w.writeAll("unknown");
    if (s & 8 != 0) try w.writeByte('i');
    if (s & 4 != 0) try w.writeByte('o');
    if (s & 2 != 0) try w.writeByte('r');
    if (s & 1 != 0) try w.writeByte('w');
}

/// Disassemble the instruction `x` (a compressed one in its low 16 bits
/// when `x & 3 != 3`) at `pc`. False if it is not one the hart runs.
pub fn format(w: *Writer, x: u32, pc: u32) Error!bool {
    return formatX(32, w, x, pc);
}

/// ... on an `xlen`-bit hart.
pub fn formatX(comptime xlen: u8, w: *Writer, x: u32, pc: u64) Error!bool {
    return formatExt(xlen, .{}, w, x, pc);
}

/// ... with extensions `ext`.
pub fn formatExt(comptime xlen: u8, ext: Ext, w: *Writer, x: u32, pc: u64) Error!bool {
    _ = pc;
    if (x & 3 != 3) return compressed(xlen, ext, w, x & 0xffff);
    if (try extra(xlen, ext, w, x)) |done| return done;
    return full(xlen, ext.h, w, x);
}

/// A listing of `code` at `at`: a line per instruction, 2 or 4 bytes; what
/// is not one as `.2byte`/`.word`.
pub fn listing(w: *Writer, code: []const u8, at: u32) Error!void {
    return listingX(32, w, code, at);
}

/// RV64's listing (addresses in 16 digits).
pub fn listing64(w: *Writer, code: []const u8, at: u64) Error!void {
    return listingX(64, w, code, at);
}

/// A listing with extensions `ext` (the gc harts).
pub fn listingExt(comptime xlen: u8, ext: Ext, w: *Writer, code: []const u8, at: u64) Error!void {
    return listingE(xlen, ext, w, code, @truncate(at));
}

fn listingX(comptime xlen: u8, w: *Writer, code: []const u8, at: if (xlen == 64) u64 else u32) Error!void {
    return listingE(xlen, .{}, w, code, at);
}

fn listingE(comptime xlen: u8, ext: Ext, w: *Writer, code: []const u8, at: if (xlen == 64) u64 else u32) Error!void {
    const A = @TypeOf(at);
    const digits = if (xlen == 64) "16" else "8";
    var off: usize = 0;
    while (off + 2 <= code.len) {
        const pc = at +% @as(A, @intCast(off));
        const lo: u32 = std.mem.readInt(u16, code[off..][0..2], .little);
        if (lo & 3 != 3) {
            try w.print("{x:0>" ++ digits ++ "}:  {x:0>4}       ", .{ pc, lo });
            if (!try formatExt(xlen, ext, w, lo, pc)) try w.print(".2byte 0x{x:0>4}", .{lo});
            try w.writeByte('\n');
            off += 2;
            continue;
        }
        if (off + 4 > code.len) {
            try w.print("{x:0>" ++ digits ++ "}:  {x:0>4}       .2byte 0x{x:0>4}\n", .{ pc, lo, lo });
            break;
        }
        const x = std.mem.readInt(u32, code[off..][0..4], .little);
        try w.print("{x:0>" ++ digits ++ "}:  {x:0>8}   ", .{ pc, x });
        if (!try formatExt(xlen, ext, w, x, pc)) try w.print(".word 0x{x:0>8}", .{x});
        try w.writeByte('\n');
        off += 4;
    }
}

// -- 32-bit instructions --------------------------------------------------

fn full(comptime xlen: u8, h: bool, w: *Writer, x: u32) Error!bool {
    const rv64 = xlen == 64;
    const rd = bits(x, 11, 7);
    const rs1 = bits(x, 19, 15);
    const rs2 = bits(x, 24, 20);
    const f3 = bits(x, 14, 12);
    const f7 = x >> 25;
    const immi: i64 = sext(x >> 20, 12);
    switch (x & 0x7f) {
        0x37, 0x17 => {
            try w.print("{s} {s}, ", .{ if (x & 0x7f == 0x37) "lui" else "auipc", reg_names[rd] });
            try imm(w, x >> 12);
        },
        0x6f => {
            const off: i64 = sext(bit(x, 31) << 20 | bits(x, 19, 12) << 12 | bit(x, 20) << 11 | bits(x, 30, 21) << 1, 21);
            switch (rd) {
                0 => try w.writeAll("j "),
                1 => try w.writeAll("jal "),
                else => try w.print("jal {s}, ", .{reg_names[rd]}),
            }
            try imm(w, off);
        },
        0x67 => {
            if (f3 != 0) return false;
            if (immi == 0 and rd == 0) {
                if (rs1 == 1) try w.writeAll("ret") else try w.print("jr {s}", .{reg_names[rs1]});
            } else if (immi == 0 and rd == 1) {
                try w.print("jalr {s}", .{reg_names[rs1]});
            } else {
                try w.print("jalr {s}, {s}, ", .{ reg_names[rd], reg_names[rs1] });
                try imm(w, immi);
            }
        },
        0x63 => {
            const off: i64 = sext(bit(x, 31) << 12 | bit(x, 7) << 11 | bits(x, 30, 25) << 5 | bits(x, 11, 8) << 1, 13);
            const mn = switch (f3) {
                0 => "beq",
                1 => "bne",
                4 => "blt",
                5 => "bge",
                6 => "bltu",
                7 => "bgeu",
                else => return false,
            };
            // With x0 for both: capstone's BLT is bltz, its BGE blez.
            if (rs1 == 0 and (f3 == 5 or (f3 == 4 and rs2 != 0))) {
                try w.print("{s} {s}, ", .{ if (f3 == 4) "bgtz" else "blez", reg_names[rs2] });
            } else if (rs2 == 0 and f3 <= 5) {
                const z = switch (f3) {
                    0 => "beqz",
                    1 => "bnez",
                    4 => "bltz",
                    else => "bgez",
                };
                try w.print("{s} {s}, ", .{ z, reg_names[rs1] });
            } else try w.print("{s} {s}, {s}, ", .{ mn, reg_names[rs1], reg_names[rs2] });
            try imm(w, off);
        },
        0x03 => {
            const mn = switch (f3) {
                0 => "lb",
                1 => "lh",
                2 => "lw",
                3 => if (rv64) "ld" else return false,
                4 => "lbu",
                5 => "lhu",
                6 => if (rv64) "lwu" else return false,
                else => return false,
            };
            try w.print("{s} {s}, ", .{ mn, reg_names[rd] });
            try imm(w, immi);
            try w.print("({s})", .{reg_names[rs1]});
        },
        0x23 => {
            const mn = switch (f3) {
                0 => "sb",
                1 => "sh",
                2 => "sw",
                3 => if (rv64) "sd" else return false,
                else => return false,
            };
            try w.print("{s} {s}, ", .{ mn, reg_names[rs2] });
            try imm(w, sext(f7 << 5 | rd, 12));
            try w.print("({s})", .{reg_names[rs1]});
        },
        0x13 => {
            if (f3 == 1 or f3 == 5) {
                // The shifts: shamt[5] set is RV64's.
                const f6 = if (rv64) x >> 26 else f7;
                const sra: u32 = if (rv64) 0x10 else 0x20;
                if (f6 != 0 and !(f3 == 5 and f6 == sra)) return false;
                const mn = if (f3 == 1) "slli" else if (f6 == 0) "srli" else "srai";
                try w.print("{s} {s}, {s}, ", .{ mn, reg_names[rd], reg_names[rs1] });
                try imm(w, if (rv64) bits(x, 25, 20) else rs2);
                return true;
            }
            if (f3 == 0 and immi == 0) {
                if (rd == 0 and rs1 == 0) try w.writeAll("nop") else try w.print("mv {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                return true;
            }
            if (f3 == 4 and immi == -1) {
                try w.print("not {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                return true;
            }
            if (f3 == 3 and immi == 1) {
                try w.print("seqz {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                return true;
            }
            const mn = switch (f3) {
                0 => "addi",
                2 => "slti",
                3 => "sltiu",
                4 => "xori",
                6 => "ori",
                else => "andi",
            };
            try w.print("{s} {s}, {s}, ", .{ mn, reg_names[rd], reg_names[rs1] });
            try imm(w, immi);
        },
        0x33 => {
            const mn = switch (f7) {
                0 => switch (f3) {
                    0 => "add",
                    1 => "sll",
                    2 => "slt",
                    3 => "sltu",
                    4 => "xor",
                    5 => "srl",
                    6 => "or",
                    else => "and",
                },
                0x20 => switch (f3) {
                    0 => "sub",
                    5 => "sra",
                    else => return false,
                },
                1 => switch (f3) {
                    0 => "mul",
                    1 => "mulh",
                    2 => "mulhsu",
                    3 => "mulhu",
                    4 => "div",
                    5 => "divu",
                    6 => "rem",
                    else => "remu",
                },
                else => return false,
            };
            if (f7 == 0x20 and f3 == 0 and rs1 == 0) {
                try w.print("neg {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
            } else if (f7 == 0 and f3 == 3 and rs1 == 0) {
                try w.print("snez {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
            } else if (f7 == 0 and f3 == 2 and rs2 == 0) {
                try w.print("sltz {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
            } else if (f7 == 0 and f3 == 2 and rs1 == 0) {
                try w.print("sgtz {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
            } else try w.print("{s} {s}, {s}, {s}", .{ mn, reg_names[rd], reg_names[rs1], reg_names[rs2] });
        },
        0x1b => {
            // RV64's OP-IMM-32.
            if (!rv64) return false;
            switch (f3) {
                0 => if (immi == 0) {
                    try w.print("sext.w {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                } else {
                    try w.print("addiw {s}, {s}, ", .{ reg_names[rd], reg_names[rs1] });
                    try imm(w, immi);
                },
                1, 5 => {
                    if (f7 != 0 and !(f3 == 5 and f7 == 0x20)) return false;
                    const mn = if (f3 == 1) "slliw" else if (f7 == 0) "srliw" else "sraiw";
                    try w.print("{s} {s}, {s}, ", .{ mn, reg_names[rd], reg_names[rs1] });
                    try imm(w, rs2);
                },
                else => return false,
            }
        },
        0x3b => {
            // RV64's OP-32.
            if (!rv64) return false;
            const mn = switch (f7) {
                0 => switch (f3) {
                    0 => "addw",
                    1 => "sllw",
                    5 => "srlw",
                    else => return false,
                },
                0x20 => switch (f3) {
                    0 => "subw",
                    5 => "sraw",
                    else => return false,
                },
                1 => switch (f3) {
                    0 => "mulw",
                    4 => "divw",
                    5 => "divuw",
                    6 => "remw",
                    7 => "remuw",
                    else => return false,
                },
                else => return false,
            };
            if (f7 == 0x20 and f3 == 0 and rs1 == 0) {
                try w.print("negw {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
            } else try w.print("{s} {s}, {s}, {s}", .{ mn, reg_names[rd], reg_names[rs1], reg_names[rs2] });
        },
        0x0f => {
            if (rd != 0 or rs1 != 0) return false;
            if (f3 == 1) {
                if (x >> 20 != 0) return false;
                try w.writeAll("fence.i");
                return true;
            }
            if (f3 != 0) return false;
            const fm = x >> 28;
            const pred = bits(x, 27, 24);
            const succ = bits(x, 23, 20);
            if (fm == 8 and pred == 3 and succ == 3) {
                try w.writeAll("fence.tso");
            } else if (fm != 0) {
                return false;
            } else if (pred == 15 and succ == 15) {
                try w.writeAll("fence");
            } else {
                try w.writeAll("fence ");
                try fenceSet(w, pred);
                try w.writeAll(", ");
                try fenceSet(w, succ);
            }
        },
        0x73 => return system(xlen, h, w, x),
        0x2f => {
            if (f3 != 2 and !(rv64 and f3 == 3)) return false;
            const f5 = x >> 27;
            const mn0 = switch (f5) {
                2 => "lr",
                3 => "sc",
                1 => "amoswap",
                0 => "amoadd",
                4 => "amoxor",
                12 => "amoand",
                8 => "amoor",
                16 => "amomin",
                20 => "amomax",
                24 => "amominu",
                28 => "amomaxu",
                else => return false,
            };
            var mbuf: [16]u8 = undefined;
            const mn = std.fmt.bufPrint(&mbuf, "{s}.{s}", .{ mn0, if (f3 == 3) "d" else "w" }) catch unreachable;
            if (f5 == 2 and rs2 != 0) return false;
            const order = switch (bits(x, 26, 25)) {
                0 => "",
                1 => ".rl",
                2 => ".aq",
                else => ".aqrl",
            };
            if (f5 == 2) {
                try w.print("{s}{s} {s}, ({s})", .{ mn, order, reg_names[rd], reg_names[rs1] });
            } else try w.print("{s}{s} {s}, {s}, ({s})", .{ mn, order, reg_names[rd], reg_names[rs2], reg_names[rs1] });
        },
        else => return false,
    }
    return true;
}

fn system(comptime xlen: u8, h: bool, w: *Writer, x: u32) Error!bool {
    const rd = bits(x, 11, 7);
    const rs1 = bits(x, 19, 15);
    const f3 = bits(x, 14, 12);
    const n = x >> 20;
    if (h) if (try hypInsn(xlen, w, x)) |done| return done;
    if (f3 == 0) {
        switch (x) {
            0x0000_0073 => try w.writeAll("ecall"),
            0x0010_0073 => try w.writeAll("ebreak"),
            0x3020_0073 => try w.writeAll("mret"),
            0x1020_0073 => try w.writeAll("sret"),
            0x1050_0073 => try w.writeAll("wfi"),
            else => {
                if (x >> 25 != 0x09 or rd != 0) return false;
                const rs2 = bits(x, 24, 20);
                try w.writeAll("sfence.vma");
                if (rs1 != 0 or rs2 != 0) try w.print(" {s}", .{reg_names[rs1]});
                if (rs2 != 0) try w.print(", {s}", .{reg_names[rs2]});
            },
        }
        return true;
    }
    if (f3 == 4) return false;
    const fp: ?u2 = if (n >= 1 and n <= 3) @intCast(n) else null;
    const counter = (n >= 0xc00 and n <= 0xc02) or (n >= 0xc80 and n <= 0xc82);
    // (capstone names RV32's rd*h on RV64 too: xlen does not matter here)
    switch (f3) {
        1 => {
            if (fp) |f| {
                try w.print("{s} ", .{([_][]const u8{ "", "fsflags", "fsrm", "fscsr" })[f]});
                if (rd != 0) try w.print("{s}, ", .{reg_names[rd]});
                try reg(w, rs1);
            } else if (rd == 0) {
                if (n == 0xc00 and rs1 == 0) {
                    try w.writeAll("unimp");
                } else {
                    try w.writeAll("csrw ");
                    try csr(w, n, h);
                    try w.print(", {s}", .{reg_names[rs1]});
                }
            } else {
                try w.print("csrrw {s}, ", .{reg_names[rd]});
                try csr(w, n, h);
                try w.print(", {s}", .{reg_names[rs1]});
            }
        },
        2 => {
            if (rs1 == 0) {
                if (fp) |f| {
                    try w.print("{s} {s}", .{ ([_][]const u8{ "", "frflags", "frrm", "frcsr" })[f], reg_names[rd] });
                } else if (counter) {
                    const which = ([_][]const u8{ "cycle", "time", "instret" })[n & 3];
                    try w.print("rd{s}{s} {s}", .{ which, if (n >= 0xc80) "h" else "", reg_names[rd] });
                } else {
                    try w.print("csrr {s}, ", .{reg_names[rd]});
                    try csr(w, n, h);
                }
            } else if (rd == 0) {
                try w.writeAll("csrs ");
                try csr(w, n, h);
                try w.print(", {s}", .{reg_names[rs1]});
            } else {
                try w.print("csrrs {s}, ", .{reg_names[rd]});
                try csr(w, n, h);
                try w.print(", {s}", .{reg_names[rs1]});
            }
        },
        3 => {
            if (rd == 0) {
                try w.writeAll("csrc ");
            } else try w.print("csrrc {s}, ", .{reg_names[rd]});
            try csr(w, n, h);
            try w.print(", {s}", .{reg_names[rs1]});
        },
        5, 6, 7 => {
            const base = ([_][]const u8{ "w", "s", "c" })[f3 - 5];
            if (f3 == 5 and fp != null and fp.? != 3) {
                try w.print("{s} ", .{if (fp.? == 1) "fsflagsi" else "fsrmi"});
                if (rd != 0) try w.print("{s}, ", .{reg_names[rd]});
            } else {
                if (rd == 0) try w.print("csr{s}i ", .{base}) else try w.print("csrr{s}i {s}, ", .{ base, reg_names[rd] });
                try csr(w, n, h);
                try w.writeAll(", ");
            }
            try imm(w, rs1);
        },
        else => unreachable,
    }
    return true;
}

// -- compressed instructions ------------------------------------------------

fn compressed(comptime xlen: u8, ext: Ext, w: *Writer, h: u32) Error!bool {
    const rv64 = xlen == 64;
    const f3 = bits(h, 15, 13);
    if (try compressedFp(xlen, ext, w, h)) |done| return done;
    const rdp = reg_names[bits(h, 4, 2) + 8];
    const rs1p = reg_names[bits(h, 9, 7) + 8];
    const rd = bits(h, 11, 7);
    const rs2 = bits(h, 6, 2);
    const imm6: i64 = sext(bit(h, 12) << 5 | bits(h, 6, 2), 6);
    switch (h & 3) {
        0 => switch (f3) {
            0 => {
                const u = bits(h, 12, 11) << 4 | bits(h, 10, 7) << 6 | bit(h, 6) << 2 | bit(h, 5) << 3;
                if (u == 0) return false;
                try w.print("c.addi4spn {s}, sp, ", .{rdp});
                try imm(w, u);
            },
            2, 6 => {
                const u = bits(h, 12, 10) << 3 | bit(h, 6) << 2 | bit(h, 5) << 6;
                try w.print("{s} {s}, ", .{ if (f3 == 2) "c.lw" else "c.sw", rdp });
                try imm(w, u);
                try w.print("({s})", .{rs1p});
            },
            3, 7 => {
                if (!rv64) return false;
                const u = bits(h, 12, 10) << 3 | bits(h, 6, 5) << 6;
                try w.print("{s} {s}, ", .{ if (f3 == 3) "c.ld" else "c.sd", rdp });
                try imm(w, u);
                try w.print("({s})", .{rs1p});
            },
            else => return false,
        },
        1 => switch (f3) {
            0 => {
                // C.ADDI to x0 is capstone's c.nop, if the immediate is
                // not negative.
                if (rd == 0) {
                    if (imm6 < 0) return false;
                    try w.writeAll("c.nop");
                } else {
                    try w.print("c.addi {s}, ", .{reg_names[rd]});
                    try imm(w, imm6);
                }
            },
            1 => if (rv64) {
                if (rd == 0) return false;
                try w.print("c.addiw {s}, ", .{reg_names[rd]});
                try imm(w, imm6);
            } else return cj(w, h, "c.jal "),
            5 => return cj(w, h, "c.j "),
            2 => {
                // The hints that write x0 are not capstone's.
                if (rd == 0) return false;
                try w.print("c.li {s}, ", .{reg_names[rd]});
                try imm(w, imm6);
            },
            3 => {
                if (rd == 2) {
                    const v = bit(h, 12) << 9 | bit(h, 6) << 4 | bit(h, 5) << 6 | bits(h, 4, 3) << 7 | bit(h, 2) << 5;
                    if (v == 0) return false;
                    try w.writeAll("c.addi16sp sp, ");
                    try imm(w, sext(v, 10));
                } else {
                    if (imm6 == 0 or rd == 0) return false;
                    try w.print("c.lui {s}, ", .{reg_names[rd]});
                    try imm(w, @as(u32, @bitCast(@as(i32, @intCast(imm6)))) & 0xfffff);
                }
            },
            4 => switch (bits(h, 11, 10)) {
                0, 1 => {
                    if (!rv64 and bit(h, 12) != 0) return false;
                    try w.print("{s} {s}, ", .{ if (bits(h, 11, 10) == 0) "c.srli" else "c.srai", rs1p });
                    try imm(w, bit(h, 12) << 5 | rs2);
                },
                2 => {
                    try w.print("c.andi {s}, ", .{rs1p});
                    try imm(w, imm6);
                },
                else => {
                    if (bit(h, 12) != 0) {
                        if (!rv64 or bits(h, 6, 5) >= 2) return false;
                        try w.print("{s} {s}, {s}", .{ if (bits(h, 6, 5) == 0) "c.subw" else "c.addw", rs1p, rdp });
                        return true;
                    }
                    const mn = ([_][]const u8{ "c.sub", "c.xor", "c.or", "c.and" })[bits(h, 6, 5)];
                    try w.print("{s} {s}, {s}", .{ mn, rs1p, rdp });
                },
            },
            6, 7 => {
                const v = bit(h, 12) << 8 | bits(h, 11, 10) << 3 | bits(h, 6, 5) << 6 | bits(h, 4, 3) << 1 | bit(h, 2) << 5;
                try w.print("{s} {s}, ", .{ if (f3 == 6) "c.beqz" else "c.bnez", rs1p });
                try imm(w, sext(v, 9));
            },
            else => unreachable,
        },
        2 => switch (f3) {
            0 => {
                if ((!rv64 and bit(h, 12) != 0) or rd == 0) return false;
                try w.print("c.slli {s}, ", .{reg_names[rd]});
                try imm(w, bit(h, 12) << 5 | rs2);
            },
            3 => {
                if (!rv64 or rd == 0) return false;
                const u = bit(h, 12) << 5 | bits(h, 6, 5) << 3 | bits(h, 4, 2) << 6;
                try w.print("c.ldsp {s}, ", .{reg_names[rd]});
                try imm(w, u);
                try w.writeAll("(sp)");
            },
            7 => {
                if (!rv64) return false;
                const u = bits(h, 12, 10) << 3 | bits(h, 9, 7) << 6;
                try w.print("c.sdsp {s}, ", .{reg_names[rs2]});
                try imm(w, u);
                try w.writeAll("(sp)");
            },
            2 => {
                if (rd == 0) return false;
                const u = bit(h, 12) << 5 | bits(h, 6, 4) << 2 | bits(h, 3, 2) << 6;
                try w.print("c.lwsp {s}, ", .{reg_names[rd]});
                try imm(w, u);
                try w.writeAll("(sp)");
            },
            4 => {
                if (bit(h, 12) == 0) {
                    if (rd == 0) return false;
                    if (rs2 == 0) {
                        try w.print("c.jr {s}", .{reg_names[rd]});
                    } else try w.print("c.mv {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
                } else if (rs2 == 0) {
                    if (rd == 0) try w.writeAll("c.ebreak") else try w.print("c.jalr {s}", .{reg_names[rd]});
                } else {
                    if (rd == 0) return false;
                    try w.print("c.add {s}, {s}", .{ reg_names[rd], reg_names[rs2] });
                }
            },
            6 => {
                const u = bits(h, 12, 9) << 2 | bits(h, 8, 7) << 6;
                try w.print("c.swsp {s}, ", .{reg_names[rs2]});
                try imm(w, u);
                try w.writeAll("(sp)");
            },
            else => return false,
        },
        else => unreachable,
    }
    return true;
}


// -- the gc harts' extensions (PLAN.md M24) -------------------------------

const rm_names = [8][]const u8{ "rne", "rtz", "rdn", "rup", "rmm", "", "", "dyn" };

fn freg(n: u32) []const u8 {
    return freg_names[n];
}

/// ", rm" as capstone (and llvm-objdump) print it: nothing for DYN, or (an
/// exact conversion's) for RNE; false for a reserved one.
fn roundSuffix(w: *Writer, rm: u32, exact: bool) Error!bool {
    if (rm == 5 or rm == 6) return false;
    if (exact) {
        if (rm != 0) try w.print(", {s}", .{rm_names[rm]});
    } else if (rm != 7) try w.print(", {s}", .{rm_names[rm]});
    return true;
}

/// Does the instruction have a rounding mode field, and is it reserved
/// (5, 6)? Then neither capstone nor LLVM has it.
fn badRounding(x: u32) bool {
    const rm = bits(x, 14, 12);
    if (rm != 5 and rm != 6) return false;
    return switch (x & 0x7f) {
        0x43, 0x47, 0x4b, 0x4f => true,
        0x53 => switch (x >> 27) {
            0, 1, 2, 3, 0x0b, 0x08, 0x18, 0x1a => true,
            else => false,
        },
        else => false,
    };
}

/// The F/D/B/Zicond instructions; null for anything else (`full` then
/// decides).
fn extra(comptime xlen: u8, ext: Ext, w: *Writer, x: u32) Error!?bool {
    if (badRounding(x)) return false;
    const rv64 = xlen == 64;
    const rd = bits(x, 11, 7);
    const rs1 = bits(x, 19, 15);
    const rs2 = bits(x, 24, 20);
    const f3 = bits(x, 14, 12);
    const f7 = x >> 25;
    switch (x & 0x7f) {
        0x07, 0x27 => {
            if (!ext.f or !(f3 == 2 or (f3 == 3 and ext.d))) return false;
            const st = x & 0x7f == 0x27;
            const mn = if (f3 == 2) (if (st) "fsw" else "flw") else if (st) "fsd" else "fld";
            const off: i64 = if (st) sext(f7 << 5 | rd, 12) else sext(x >> 20, 12);
            try w.print("{s} {s}, ", .{ mn, freg(if (st) rs2 else rd) });
            try imm(w, off);
            try w.print("({s})", .{reg_names[rs1]});
            return true;
        },
        0x43, 0x47, 0x4b, 0x4f => {
            const fmt = bits(x, 26, 25);
            if (!ext.f or fmt > 1 or (fmt == 1 and !ext.d)) return false;
            const base = switch (x & 0x7f) {
                0x43 => "fmadd",
                0x47 => "fmsub",
                0x4b => "fnmsub",
                else => "fnmadd",
            };
            try w.print("{s}.{s} {s}, {s}, {s}, {s}", .{ base, if (fmt == 1) "d" else "s", freg(rd), freg(rs1), freg(rs2), freg(x >> 27) });
            return try roundSuffix(w, f3, false);
        },
        0x53 => return try opFp(xlen, ext, w, x),
        0x33 => {
            const mn: []const u8 = switch (f7) {
                0x10 => if (ext.zba) switch (f3) {
                    2 => "sh1add",
                    4 => "sh2add",
                    6 => "sh3add",
                    else => return null,
                } else return null,
                0x20 => if (ext.zbb) switch (f3) {
                    7 => "andn",
                    6 => "orn",
                    4 => "xnor",
                    else => return null,
                } else return null,
                0x05 => switch (f3) {
                    4, 5, 6, 7 => if (ext.zbb) ([_][]const u8{ "min", "minu", "max", "maxu" })[f3 - 4] else return null,
                    1, 2, 3 => if (ext.zbc) ([_][]const u8{ "clmul", "clmulr", "clmulh" })[f3 - 1] else return null,
                    else => return null,
                },
                0x30 => if (ext.zbb) switch (f3) {
                    1 => "rol",
                    5 => "ror",
                    else => return null,
                } else return null,
                0x04 => {
                    // ZEXT.H (RV32's encoding).
                    if (!ext.zbb or rv64 or f3 != 4 or rs2 != 0) return null;
                    try w.print("zext.h {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                    return true;
                },
                0x24 => if (ext.zbs) switch (f3) {
                    1 => "bclr",
                    5 => "bext",
                    else => return null,
                } else return null,
                0x34 => if (ext.zbs and f3 == 1) "binv" else return null,
                0x14 => if (ext.zbs and f3 == 1) "bset" else return null,
                0x07 => if (ext.zicond) switch (f3) {
                    5 => "czero.eqz",
                    7 => "czero.nez",
                    else => return null,
                } else return null,
                else => return null,
            };
            try w.print("{s} {s}, {s}, {s}", .{ mn, reg_names[rd], reg_names[rs1], reg_names[rs2] });
            return true;
        },
        0x13 => {
            if (f3 != 1 and f3 != 5) return null;
            const imm12 = x >> 20;
            // The single-operand ones, by their whole immediate.
            const unary: ?[]const u8 = if (f3 == 1 and ext.zbb) switch (imm12) {
                0x600 => "clz",
                0x601 => "ctz",
                0x602 => "cpop",
                0x604 => "sext.b",
                0x605 => "sext.h",
                else => null,
            } else if (f3 == 5 and ext.zbb) switch (imm12) {
                0x287 => "orc.b",
                0x698 => if (rv64) null else "rev8",
                0x6b8 => if (rv64) "rev8" else null,
                else => null,
            } else null;
            if (unary) |mn| {
                try w.print("{s} {s}, {s}", .{ mn, reg_names[rd], reg_names[rs1] });
                return true;
            }
            // The shift-immediate forms: bits 31:27 select, then the shamt
            // (six bits on RV64, five on RV32).
            const sel = x >> 27;
            const shamt = if (rv64) bits(x, 25, 20) else rs2;
            if (if (rv64) bit(x, 26) != 0 else bits(x, 26, 25) != 0) return null;
            const mn: []const u8 = switch (sel) {
                0x0c => if (f3 == 5 and ext.zbb) "rori" else return null,
                0x09 => if (ext.zbs) (if (f3 == 1) "bclri" else "bexti") else return null,
                0x0d => if (f3 == 1 and ext.zbs) "binvi" else return null,
                0x05 => if (f3 == 1 and ext.zbs) "bseti" else return null,
                else => return null,
            };
            try w.print("{s} {s}, {s}, ", .{ mn, reg_names[rd], reg_names[rs1] });
            try imm(w, shamt);
            return true;
        },
        0x3b => {
            if (!rv64) return null;
            if (f7 == 0x04 and f3 == 0 and ext.zba) {
                if (rs2 == 0) {
                    try w.print("zext.w {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                } else try w.print("add.uw {s}, {s}, {s}", .{ reg_names[rd], reg_names[rs1], reg_names[rs2] });
                return true;
            }
            if (f7 == 0x04 and f3 == 4 and rs2 == 0 and ext.zbb) {
                try w.print("zext.h {s}, {s}", .{ reg_names[rd], reg_names[rs1] });
                return true;
            }
            const mn: []const u8 = switch (f7) {
                0x10 => if (ext.zba) switch (f3) {
                    2 => "sh1add.uw",
                    4 => "sh2add.uw",
                    6 => "sh3add.uw",
                    else => return null,
                } else return null,
                0x30 => if (ext.zbb) switch (f3) {
                    1 => "rolw",
                    5 => "rorw",
                    else => return null,
                } else return null,
                else => return null,
            };
            try w.print("{s} {s}, {s}, {s}", .{ mn, reg_names[rd], reg_names[rs1], reg_names[rs2] });
            return true;
        },
        0x1b => {
            if (!rv64) return null;
            if (f3 == 1 and f7 == 0x30 and ext.zbb and rs2 <= 2) {
                try w.print("{s} {s}, {s}", .{ ([_][]const u8{ "clzw", "ctzw", "cpopw" })[rs2], reg_names[rd], reg_names[rs1] });
                return true;
            }
            if (f3 == 5 and f7 == 0x30 and ext.zbb) {
                try w.print("roriw {s}, {s}, ", .{ reg_names[rd], reg_names[rs1] });
                try imm(w, rs2);
                return true;
            }
            if (f3 == 1 and x >> 26 == 0x02 and ext.zba) {
                try w.print("slli.uw {s}, {s}, ", .{ reg_names[rd], reg_names[rs1] });
                try imm(w, bits(x, 25, 20));
                return true;
            }
            return null;
        },
        else => return null,
    }
}

/// OP-FP.
fn opFp(comptime xlen: u8, ext: Ext, w: *Writer, x: u32) Error!bool {
    const rv64 = xlen == 64;
    const rd = bits(x, 11, 7);
    const rs1 = bits(x, 19, 15);
    const rs2 = bits(x, 24, 20);
    const f3 = bits(x, 14, 12);
    const f7 = x >> 25;
    if (!ext.f or f7 & 3 > 1) return false;
    const dbl = f7 & 1 == 1;
    if (dbl and !ext.d) return false;
    const sfx = if (dbl) "d" else "s";
    switch (f7 >> 2) {
        0, 1, 2, 3 => {
            const mn = ([_][]const u8{ "fadd", "fsub", "fmul", "fdiv" })[f7 >> 2];
            try w.print("{s}.{s} {s}, {s}, {s}", .{ mn, sfx, freg(rd), freg(rs1), freg(rs2) });
            return roundSuffix(w, f3, false);
        },
        0x0b => {
            if (rs2 != 0) return false;
            try w.print("fsqrt.{s} {s}, {s}", .{ sfx, freg(rd), freg(rs1) });
            return roundSuffix(w, f3, false);
        },
        0x04 => {
            if (f3 > 2) return false;
            if (rs1 == rs2) {
                const mn = ([_][]const u8{ "fmv", "fneg", "fabs" })[f3];
                try w.print("{s}.{s} {s}, {s}", .{ mn, sfx, freg(rd), freg(rs1) });
            } else {
                const mn = ([_][]const u8{ "fsgnj", "fsgnjn", "fsgnjx" })[f3];
                try w.print("{s}.{s} {s}, {s}, {s}", .{ mn, sfx, freg(rd), freg(rs1), freg(rs2) });
            }
        },
        0x05 => {
            if (f3 > 1) return false;
            try w.print("{s}.{s} {s}, {s}, {s}", .{ if (f3 == 0) "fmin" else "fmax", sfx, freg(rd), freg(rs1), freg(rs2) });
        },
        0x08 => {
            // FCVT.S.D (rounds), FCVT.D.S (exact).
            if (!ext.d) return false;
            if (f7 == 0x20 and rs2 == 1) {
                try w.print("fcvt.s.d {s}, {s}", .{ freg(rd), freg(rs1) });
                return roundSuffix(w, f3, false);
            }
            if (f7 == 0x21 and rs2 == 0) {
                try w.print("fcvt.d.s {s}, {s}", .{ freg(rd), freg(rs1) });
                return roundSuffix(w, f3, true);
            }
            return false;
        },
        0x14 => {
            if (f3 > 2) return false;
            const mn = ([_][]const u8{ "fle", "flt", "feq" })[f3];
            try w.print("{s}.{s} {s}, {s}, {s}", .{ mn, sfx, reg_names[rd], freg(rs1), freg(rs2) });
        },
        0x18, 0x1a => {
            if (rs2 > 3 or (rs2 >= 2 and !rv64)) return false;
            const int = ([_][]const u8{ "w", "wu", "l", "lu" })[rs2];
            if (f7 >> 2 == 0x18) {
                try w.print("fcvt.{s}.{s} {s}, {s}", .{ int, sfx, reg_names[rd], freg(rs1) });
                return roundSuffix(w, f3, false);
            }
            try w.print("fcvt.{s}.{s} {s}, {s}", .{ sfx, int, freg(rd), reg_names[rs1] });
            // A word into a double is exact.
            return roundSuffix(w, f3, dbl and rs2 < 2);
        },
        0x1c => {
            if (rs2 != 0) return false;
            if (f3 == 1) {
                try w.print("fclass.{s} {s}, {s}", .{ sfx, reg_names[rd], freg(rs1) });
            } else if (f3 == 0 and (!dbl or rv64)) {
                try w.print("fmv.x.{s} {s}, {s}", .{ if (dbl) "d" else "w", reg_names[rd], freg(rs1) });
            } else return false;
        },
        0x1e => {
            if (rs2 != 0 or f3 != 0 or (dbl and !rv64)) return false;
            try w.print("fmv.{s}.x {s}, {s}", .{ if (dbl) "d" else "w", freg(rd), reg_names[rs1] });
        },
        else => return false,
    }
    return true;
}

/// The compressed F/D loads and stores; null for the rest.
fn compressedFp(comptime xlen: u8, ext: Ext, w: *Writer, h: u32) Error!?bool {
    const rv64 = xlen == 64;
    const f3 = bits(h, 15, 13);
    const q = h & 3;
    const rdp = bits(h, 4, 2) + 8;
    const rs1p = reg_names[bits(h, 9, 7) + 8];
    const rd = bits(h, 11, 7);
    const rs2 = bits(h, 6, 2);
    // Doubles: f3 1 (load) and 5 (store); RV32's singles: 3 and 7.
    const dbl = f3 == 1 or f3 == 5;
    const sgl = !rv64 and (f3 == 3 or f3 == 7);
    if (q == 3 or !(dbl and ext.d) and !(sgl and ext.f)) return null;
    const load = f3 == 1 or f3 == 3;
    const sz = if (dbl) "d" else "w";
    if (q == 0) {
        const u = if (dbl) bits(h, 12, 10) << 3 | bits(h, 6, 5) << 6 else bits(h, 12, 10) << 3 | bit(h, 6) << 2 | bit(h, 5) << 6;
        try w.print("c.f{s}{s} {s}, ", .{ if (load) "l" else "s", sz, freg(rdp) });
        try imm(w, u);
        try w.print("({s})", .{rs1p});
        return true;
    }
    if (q != 2) return null;
    const u = if (load)
        (if (dbl) bit(h, 12) << 5 | bits(h, 6, 5) << 3 | bits(h, 4, 2) << 6 else bit(h, 12) << 5 | bits(h, 6, 4) << 2 | bits(h, 3, 2) << 6)
    else if (dbl) bits(h, 12, 10) << 3 | bits(h, 9, 7) << 6 else bits(h, 12, 9) << 2 | bits(h, 8, 7) << 6;
    try w.print("c.f{s}{s}sp {s}, ", .{ if (load) "l" else "s", sz, freg(if (load) rd else rs2) });
    try imm(w, u);
    try w.writeAll("(sp)");
    return true;
}

/// C.J and RV32's C.JAL.
fn cj(w: *Writer, h: u32, mn: []const u8) Error!bool {
    const v = bit(h, 12) << 11 | bit(h, 11) << 4 | bits(h, 10, 9) << 8 | bit(h, 8) << 10 |
        bit(h, 7) << 6 | bit(h, 6) << 7 | bits(h, 5, 3) << 1 | bit(h, 2) << 5;
    try w.writeAll(mn);
    try imm(w, sext(v, 12));
    return true;
}

test "a few lines as capstone prints them" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { x: u32, s: []const u8 }{
        .{ .x = 0x00000013, .s = "nop" },
        .{ .x = 0x00058513, .s = "mv a0, a1" },
        .{ .x = 0x8005a503, .s = "lw a0, -0x800(a1)" },
        .{ .x = 0x00008067, .s = "ret" },
        .{ .x = 0x004500e7, .s = "jalr ra, a0, 4" },
        .{ .x = 0x00a05863, .s = "blez a0, 0x10" },
        .{ .x = 0xc0001073, .s = "unimp" },
        .{ .x = 0x30002573, .s = "csrr a0, mstatus" },
        .{ .x = 0x3bd02573, .s = "csrr a0, pmpaddr14" },
        .{ .x = 0x7c059573, .s = "csrrw a0, 1984, a1" },
        .{ .x = 0x0120000f, .s = "fence w, r" },
        .{ .x = 0x0100000f, .s = "fence w, unknown" },
        .{ .x = 0x1ec5a52f, .s = "sc.w.aqrl a0, a2, (a1)" },
        .{ .x = 0x757d, .s = "c.lui a0, 0xfffff" },
        .{ .x = 0xb701, .s = "c.j -0x100" },
    };
    for (cases) |c| {
        var w: Writer = .fixed(&buf);
        try std.testing.expect(try format(&w, c.x, 0x1000));
        try std.testing.expectEqualStrings(c.s, w.buffered());
    }
}

test "RV64 lines as capstone's RISCV64 prints them" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { x: u32, s: []const u8 }{
        .{ .x = 0x6500, .s = "c.ld s0, 8(a0)" },
        .{ .x = 0x357d, .s = "c.addiw a0, -1" },
        .{ .x = 0x9c0d, .s = "c.subw s0, a1" },
        .{ .x = 0x0085e503, .s = "lwu a0, 8(a1)" },
        .{ .x = 0xfff5851b, .s = "addiw a0, a1, -1" },
        .{ .x = 0x4035d51b, .s = "sraiw a0, a1, 3" },
        .{ .x = 0x40c5853b, .s = "subw a0, a1, a2" },
        .{ .x = 0x02c5f53b, .s = "remuw a0, a1, a2" },
        .{ .x = 0x43f5d513, .s = "srai a0, a1, 0x3f" },
        .{ .x = 0xe6c5b52f, .s = "amomaxu.d.aqrl a0, a2, (a1)" },
    };
    for (cases) |c| {
        var w: Writer = .fixed(&buf);
        try std.testing.expect(try formatX(64, &w, c.x, 0x1000));
        try std.testing.expectEqualStrings(c.s, w.buffered());
    }
}

test "an H hart's instructions and CSRs as LLVM prints them (PLAN.md M24 RVF-4)" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { x: u32, s: ?[]const u8 }{
        .{ .x = 0x6c05c573, .s = "hlv.d a0, (a1)" },
        .{ .x = 0x6815c573, .s = "hlv.wu a0, (a1)" },
        .{ .x = 0x6435c573, .s = "hlvx.hu a0, (a1)" },
        .{ .x = 0x6ea5c073, .s = "hsv.d a0, (a1)" },
        .{ .x = 0x62000073, .s = "hfence.gvma" },
        .{ .x = 0x22b50073, .s = "hfence.vvma a0, a1" },
        .{ .x = 0x60002573, .s = "csrr a0, hstatus" },
        .{ .x = 0x28059073, .s = "csrw vsatp, a1" },
        .{ .x = 0x6ea5c0f3, .s = null }, // HSV with rd != 0
        .{ .x = 0x6425c573, .s = null }, // HLV.H with rs2 2
    };
    for (cases) |c| {
        var w: Writer = .fixed(&buf);
        const ok = try formatExt(64, .{ .h = true }, &w, c.x, 0x1000);
        if (c.s) |want| {
            try std.testing.expect(ok);
            try std.testing.expectEqualStrings(want, w.buffered());
        } else try std.testing.expect(!ok);
    }
    // Without H they are not instructions, and the CSRs are numbers.
    var w: Writer = .fixed(&buf);
    try std.testing.expect(!try formatExt(64, .{}, &w, 0x6c05c573, 0x1000));
    w = .fixed(&buf);
    try std.testing.expect(try formatExt(64, .{}, &w, 0x60002573, 0x1000));
    try std.testing.expectEqualStrings("csrr a0, 1536", w.buffered());
}
