//! A MIPS32 disassembler (PLAN.md M13, MIPS-6), in the syntax capstone 5
//! prints: LLVM's register names and preferred aliases (nop, ssnop, ehb,
//! pause, move, neg, negu, not, b, bal, beqz, bnez), capstone's immediates
//! (decimal up to 9, hex above; negative likewise), a zero offset as
//! `($r)`, CP0 registers by the GPR name of their number with the select,
//! and branch targets as absolute addresses. It covers what the lifter
//! runs -- the MIPS32r2 integer ISA, CP0, the traps -- and nothing it
//! would not: anything else (the FPU, COP2, the ASEs a 24Kc lacks, an
//! encoding the lifter calls reserved) it says so (`format` returns false)
//! rather than guess. tools/mips_disas_diff.py holds every line it does
//! print to capstone's. MIPS16e is not here: capstone has no MIPS16.

const std = @import("std");
const Writer = std.Io.Writer;
const lift = @import("lift.zig");

const Error = Writer.Error;

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn sext16(x: u32) i32 {
    return @as(i16, @bitCast(@as(u16, @truncate(x))));
}

/// Capstone's immediate: decimal up to 9, hex above; negative likewise.
fn imm(w: *Writer, v: i64) Error!void {
    if (v >= 0) {
        if (v > 9) try w.print("0x{x}", .{v}) else try w.print("{d}", .{v});
    } else {
        const m: u64 = @intCast(-v);
        if (m > 9) try w.print("-0x{x}", .{m}) else try w.print("-{d}", .{m});
    }
}

fn reg(w: *Writer, n: u32) Error!void {
    try w.print("${s}", .{lift.reg_names[n]});
}

/// `offset(base)`, or `(base)` for a zero offset.
fn mem(w: *Writer, x: u32) Error!void {
    const off = sext16(x);
    if (off != 0) try imm(w, off);
    try w.writeByte('(');
    try reg(w, bits(x, 25, 21));
    try w.writeByte(')');
}

fn target(w: *Writer, a: u32) Error!void {
    try imm(w, a);
}

/// Disassemble `x` at `pc` onto `w`. False: not an instruction this knows
/// (nothing is written then).
pub fn format(w: *Writer, x: u32, pc: u32) Error!bool {
    var buf: [96]u8 = undefined;
    var f: Writer = .fixed(&buf);
    const ok = decode(&f, x, pc) catch |e| switch (e) {
        error.WriteFailed => return false,
    };
    if (!ok) return false;
    try w.writeAll(f.buffered());
    return true;
}

/// A listing: `address:  word   text`, one line per word, in `endian`.
pub fn listing(w: *Writer, code: []const u8, at: u32, endian: std.builtin.Endian) Error!void {
    var off: usize = 0;
    while (off + 4 <= code.len) : (off += 4) {
        const x = std.mem.readInt(u32, code[off..][0..4], endian);
        const pc = at +% @as(u32, @intCast(off));
        try w.print("{x:0>8}:  {x:0>8}   ", .{ pc, x });
        if (!try format(w, x, pc)) try w.print(".word 0x{x:0>8}", .{x});
        try w.writeByte('\n');
    }
}

fn decode(w: *Writer, x: u32, pc: u32) Error!bool {
    const rs = bits(x, 25, 21);
    const rt = bits(x, 20, 16);
    const branch = pc +% 4 +% @as(u32, @bitCast(sext16(x) << 2));
    switch (x >> 26) {
        0 => return special(w, x),
        1 => return regimm(w, x, branch),
        2, 3, 29 => {
            const names = [_][]const u8{ "j", "jal" };
            const op = x >> 26;
            try w.writeAll(if (op == 29) "jalx " else names[op - 2]);
            if (op != 29) try w.writeByte(' ');
            try target(w, ((pc +% 4) & 0xf000_0000) | ((x & 0x03ff_ffff) << 2));
        },
        4, 5, 20, 21 => {
            const likely = x >> 26 >= 20;
            const ne = (x >> 26) & 1 != 0;
            if (!likely and !ne and rs == 0 and rt == 0) {
                try w.writeAll("b ");
            } else if (!likely and rt == 0) {
                try w.print("{s} ", .{if (ne) "bnez" else "beqz"});
                try reg(w, rs);
                try w.writeAll(", ");
            } else {
                try w.print("{s}{s} ", .{ if (ne) "bne" else "beq", if (likely) "l" else "" });
                try reg(w, rs);
                try w.writeAll(", ");
                try reg(w, rt);
                try w.writeAll(", ");
            }
            try target(w, branch);
        },
        6, 7, 22, 23 => {
            if (rt != 0) return false;
            const names = [_][]const u8{ "blez", "bgtz" };
            try w.print("{s}{s} ", .{ names[(x >> 26) & 1], if (x >> 26 >= 22) "l" else "" });
            try reg(w, rs);
            try w.writeAll(", ");
            try target(w, branch);
        },
        8, 9, 10, 11 => {
            const names = [_][]const u8{ "addi", "addiu", "slti", "sltiu" };
            try w.print("{s} ", .{names[(x >> 26) - 8]});
            try reg(w, rt);
            try w.writeAll(", ");
            try reg(w, rs);
            try w.writeAll(", ");
            try imm(w, sext16(x));
        },
        12, 13, 14 => {
            const names = [_][]const u8{ "andi", "ori", "xori" };
            try w.print("{s} ", .{names[(x >> 26) - 12]});
            try reg(w, rt);
            try w.writeAll(", ");
            try reg(w, rs);
            try w.writeAll(", ");
            try imm(w, x & 0xffff);
        },
        15 => {
            if (rs != 0) return false;
            try w.writeAll("lui ");
            try reg(w, rt);
            try w.writeAll(", ");
            try imm(w, x & 0xffff);
        },
        16 => return cop0(w, x),
        28 => return special2(w, x),
        31 => return special3(w, x),
        32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 46, 48, 56 => {
            const names = [_][]const u8{
                "lb", "lh", "lwl", "lw", "lbu", "lhu", "lwr", "", "sb", "sh", "swl", "sw", "", "", "swr", "",
                "ll", "",   "",    "",   "",    "",    "",    "", "sc",
            };
            try w.print("{s} ", .{names[(x >> 26) - 32]});
            try reg(w, rt);
            try w.writeAll(", ");
            try mem(w, x);
        },
        47, 51 => {
            try w.writeAll(if (x >> 26 == 47) "cache " else "pref ");
            try imm(w, rt);
            try w.writeAll(", ");
            try mem(w, x);
        },
        else => return false,
    }
    return true;
}

fn rrr(w: *Writer, name: []const u8, a: u32, b: u32, c: u32) Error!void {
    try w.print("{s} ", .{name});
    try reg(w, a);
    try w.writeAll(", ");
    try reg(w, b);
    try w.writeAll(", ");
    try reg(w, c);
}

fn rr(w: *Writer, name: []const u8, a: u32, b: u32) Error!void {
    try w.print("{s} ", .{name});
    try reg(w, a);
    try w.writeAll(", ");
    try reg(w, b);
}

fn special(w: *Writer, x: u32) Error!bool {
    const rs = bits(x, 25, 21);
    const rt = bits(x, 20, 16);
    const rd = bits(x, 15, 11);
    const sa = bits(x, 10, 6);
    // Capstone wants the fields an encoding does not use zero (QEMU, and
    // so the lifter, ignores them): a word with them set it calls
    // undefined, and so does this.
    switch (x & 0x3f) {
        4, 6, 7 => {},
        10, 11, 32...39, 42, 43 => if (sa != 0) return false,
        8 => if (rt != 0 or rd != 0 or (sa != 0 and sa != 0x10)) return false,
        9 => if (rt != 0 or (sa != 0 and sa != 0x10)) return false,
        16, 18 => if (rs != 0 or rt != 0 or sa != 0) return false,
        17, 19 => if (rt != 0 or rd != 0 or sa != 0) return false,
        24...27 => if (rd != 0 or sa != 0) return false,
        else => {},
    }
    switch (x & 0x3f) {
        0, 2, 3 => {
            const funct = x & 0x3f;
            if (funct == 0 and rs == 0 and rd == 0 and rt == 0) {
                switch (sa) {
                    0 => try w.writeAll("nop"),
                    1 => try w.writeAll("ssnop"),
                    3 => try w.writeAll("ehb"),
                    5 => try w.writeAll("pause"),
                    else => return shiftImm(w, "sll", rd, rt, sa),
                }
                return true;
            }
            if (funct == 2 and rs > 1) return false;
            if (funct != 2 and rs != 0) return false;
            const name = switch (funct) {
                0 => "sll",
                2 => if (rs == 1) "rotr" else "srl",
                else => "sra",
            };
            return shiftImm(w, name, rd, rt, sa);
        },
        4, 6, 7 => {
            const funct = x & 0x3f;
            if (funct == 6 and sa > 1) return false;
            if (funct != 6 and sa != 0) return false;
            const name = switch (funct) {
                4 => "sllv",
                6 => if (sa == 1) "rotrv" else "srlv",
                else => "srav",
            };
            try rrr(w, name, rd, rt, rs);
        },
        8 => {
            try w.print("jr{s} ", .{if (x & 0x400 != 0) ".hb" else ""});
            try reg(w, rs);
        },
        9 => {
            // JALR without a link is JR (but JALR.HB stays itself).
            const hb = x & 0x400 != 0;
            try w.print("{s}{s} ", .{ if (rd == 0 and !hb) "jr" else "jalr", if (hb) ".hb" else "" });
            if (rd == 0 and !hb) {
                try reg(w, rs);
                return true;
            }
            if (rd != 31) {
                try reg(w, rd);
                try w.writeAll(", ");
            }
            try reg(w, rs);
        },
        10 => try rrr(w, "movz", rd, rs, rt),
        11 => try rrr(w, "movn", rd, rs, rt),
        12 => {
            const code = bits(x, 25, 6);
            try w.writeAll("syscall");
            if (code != 0) {
                try w.writeByte(' ');
                try imm(w, code);
            }
        },
        13 => {
            const c1 = bits(x, 25, 16);
            const c2 = bits(x, 15, 6);
            try w.writeAll("break");
            if (c1 != 0 or c2 != 0) {
                try w.writeByte(' ');
                try imm(w, c1);
                if (c2 != 0) {
                    try w.writeAll(", ");
                    try imm(w, c2);
                }
            }
        },
        15 => {
            try w.writeAll("sync");
            if (sa != 0) {
                try w.writeByte(' ');
                try imm(w, sa);
            }
        },
        16, 18 => {
            if (bits(x, 22, 21) != 0) return false;
            try w.print("{s} ", .{if (x & 0x3f == 16) "mfhi" else "mflo"});
            try reg(w, rd);
        },
        17, 19 => {
            if (bits(x, 12, 11) != 0) return false;
            try w.print("{s} ", .{if (x & 0x3f == 17) "mthi" else "mtlo"});
            try reg(w, rs);
        },
        24, 25 => {
            if (bits(x, 12, 11) != 0) return false;
            try rr(w, if (x & 1 == 0) "mult" else "multu", rs, rt);
        },
        26, 27 => {
            if (bits(x, 12, 11) != 0) return false;
            try rrr(w, if (x & 1 == 0) "div" else "divu", 0, rs, rt);
        },
        32 => try rrr(w, "add", rd, rs, rt),
        33, 37 => {
            if (rt == 0) {
                try rr(w, "move", rd, rs);
            } else try rrr(w, if (x & 0x3f == 33) "addu" else "or", rd, rs, rt);
        },
        34, 35 => {
            const name = if (x & 0x3f == 34) "sub" else "subu";
            if (rs == 0) {
                try rr(w, if (x & 0x3f == 34) "neg" else "negu", rd, rt);
            } else try rrr(w, name, rd, rs, rt);
        },
        36 => try rrr(w, "and", rd, rs, rt),
        38 => try rrr(w, "xor", rd, rs, rt),
        39 => {
            if (rt == 0) {
                try rr(w, "not", rd, rs);
            } else try rrr(w, "nor", rd, rs, rt);
        },
        42 => try rrr(w, "slt", rd, rs, rt),
        43 => try rrr(w, "sltu", rd, rs, rt),
        48, 49, 50, 51, 52, 54 => {
            const names = [_][]const u8{ "tge", "tgeu", "tlt", "tltu", "teq", "", "tne" };
            try rr(w, names[(x & 0x3f) - 48], rs, rt);
            const code = bits(x, 15, 6);
            if (code != 0) {
                try w.writeAll(", ");
                try imm(w, code);
            }
        },
        else => return false,
    }
    return true;
}

fn shiftImm(w: *Writer, name: []const u8, rd: u32, rt: u32, sa: u32) Error!bool {
    try rr(w, name, rd, rt);
    try w.writeAll(", ");
    try imm(w, sa);
    return true;
}

fn regimm(w: *Writer, x: u32, branch: u32) Error!bool {
    const rs = bits(x, 25, 21);
    const op = bits(x, 20, 16);
    switch (op) {
        0, 1, 2, 3, 16, 17, 18, 19 => {
            if (op == 17 and rs == 0) {
                try w.writeAll("bal ");
            } else {
                const names = [_][]const u8{ "bltz", "bgez", "bltzl", "bgezl" };
                try w.print("{s}{s}", .{ names[op & 3][0..4], if (op >= 16) "al" else "" });
                try w.print("{s} ", .{names[op & 3][4..]});
                try reg(w, rs);
                try w.writeAll(", ");
            }
            try target(w, branch);
        },
        8, 9, 10, 11, 12, 14 => {
            const names = [_][]const u8{ "tgei", "tgeiu", "tlti", "tltiu", "teqi", "", "tnei" };
            try w.print("{s} ", .{names[op - 8]});
            try reg(w, rs);
            try w.writeAll(", ");
            try imm(w, x & 0xffff);
        },
        31 => {
            try w.writeAll("synci ");
            try mem(w, x);
        },
        else => return false,
    }
    return true;
}

fn cop0(w: *Writer, x: u32) Error!bool {
    const rt = bits(x, 20, 16);
    const rd = bits(x, 15, 11);
    switch (bits(x, 25, 21)) {
        0, 4 => {
            if (bits(x, 10, 3) != 0) return false;
            try w.print("{s} ", .{if (bits(x, 25, 21) == 0) "mfc0" else "mtc0"});
            try reg(w, rt);
            try w.writeAll(", ");
            try reg(w, rd);
            try w.writeAll(", ");
            try imm(w, x & 7);
        },
        11 => {
            if (rd != 12 or bits(x, 10, 6) != 0 or x & 0x1f != 0) return false;
            try w.writeAll(if (x & 0x20 != 0) "ei" else "di");
            if (rt != 0) {
                try w.writeByte(' ');
                try reg(w, rt);
            }
        },
        16...31 => {
            if (bits(x, 24, 6) != 0) return false;
            try w.writeAll(switch (x & 0x3f) {
                1 => "tlbr",
                2 => "tlbwi",
                6 => "tlbwr",
                8 => "tlbp",
                24 => "eret",
                32 => "wait",
                else => return false,
            });
        },
        else => return false,
    }
    return true;
}

fn special2(w: *Writer, x: u32) Error!bool {
    const rs = bits(x, 25, 21);
    const rt = bits(x, 20, 16);
    const rd = bits(x, 15, 11);
    switch (x & 0x3f) {
        0, 1, 4, 5 => {
            if (rd != 0 or bits(x, 10, 6) != 0) return false;
            const names = [_][]const u8{ "madd", "maddu", "", "", "msub", "msubu" };
            try rr(w, names[x & 0x3f], rs, rt);
        },
        2 => {
            if (bits(x, 10, 6) != 0) return false;
            try rrr(w, "mul", rd, rs, rt);
        },
        32, 33 => {
            // Release 1 wants rt = rd; capstone prints rt when it is set.
            if (bits(x, 10, 6) != 0 or (rt != rd and rt != 0)) return false;
            try rr(w, if (x & 1 == 0) "clz" else "clo", rd, rs);
        },
        63 => {
            const code = bits(x, 25, 6);
            try w.writeAll("sdbbp");
            if (code != 0) {
                try w.writeByte(' ');
                try imm(w, code);
            }
        },
        else => return false,
    }
    return true;
}

fn special3(w: *Writer, x: u32) Error!bool {
    const rs = bits(x, 25, 21);
    const rt = bits(x, 20, 16);
    const rd = bits(x, 15, 11);
    const sa = bits(x, 10, 6);
    switch (x & 0x3f) {
        0 => {
            if (sa + rd + 1 > 32) return false;
            try rr(w, "ext", rt, rs);
            try w.writeAll(", ");
            try imm(w, sa);
            try w.writeAll(", ");
            try imm(w, rd + 1);
        },
        4 => {
            if (rd < sa) return false;
            try rr(w, "ins", rt, rs);
            try w.writeAll(", ");
            try imm(w, sa);
            try w.writeAll(", ");
            try imm(w, rd - sa + 1);
        },
        32 => {
            if (rs != 0) return false;
            const name = switch (sa) {
                2 => "wsbh",
                16 => "seb",
                24 => "seh",
                else => return false,
            };
            try rr(w, name, rd, rt);
        },
        59 => {
            // Capstone knows RDHWR only of 29 (UserLocal).
            if (rs != 0 or sa != 0 or rd != 29) return false;
            try w.writeAll("rdhwr ");
            try reg(w, rt);
            try w.print(", ${d}", .{rd});
        },
        else => return false,
    }
    return true;
}

test "a few lines as capstone prints them" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { x: u32, s: []const u8 }{
        .{ .x = 0x27bdffe0, .s = "addiu $sp, $sp, -0x20" },
        .{ .x = 0x8c820000, .s = "lw $v0, ($a0)" },
        .{ .x = 0x00e0f821, .s = "move $ra, $a3" },
        .{ .x = 0x40086000, .s = "mfc0 $t0, $t4, 0" },
        .{ .x = 0x0085001a, .s = "div $zero, $a0, $a1" },
        .{ .x = 0x10000003, .s = "b 0x80100010" },
        .{ .x = 0x0001000d, .s = "break 1" },
        .{ .x = 0x7c03e83b, .s = "rdhwr $v1, $29" },
    };
    for (cases) |c| {
        var w: Writer = .fixed(&buf);
        try std.testing.expect(try format(&w, c.x, 0x8010_0000));
        try std.testing.expectEqualStrings(c.s, w.buffered());
    }
}
