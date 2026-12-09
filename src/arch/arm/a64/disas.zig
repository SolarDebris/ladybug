//! An A64 disassembler, in the syntax capstone prints (LLVM's, with its
//! preferred aliases and capstone's immediates: decimal up to 9, hex above;
//! branch and literal targets as absolute addresses). Anything it does not
//! know -- an encoding outside ARMv8.0 or not covered yet -- it says so
//! (`format` returns false) rather than guess: tools/a64_disas_diff.py
//! holds every line it does print to capstone's.
//!
//! The names of system registers, SYS operations, hints, barriers and
//! PSTATE fields come from `gen/sysnames.zig`, generated from capstone.

const std = @import("std");
const Writer = std.Io.Writer;
const names = @import("gen/sysnames.zig");

const Error = Writer.Error;

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    return (x >> lo) & ((@as(u32, 1) << (hi - lo + 1)) - 1);
}

fn bit(x: u32, comptime n: u5) u32 {
    return (x >> n) & 1;
}

fn sext(v: u64, width: u7) i64 {
    const s: u6 = @intCast(64 - width);
    return @as(i64, @bitCast(v << s)) >> s;
}

/// Capstone's immediate: decimal up to 9, hex above; negative likewise.
fn imm(w: *Writer, v: i64) Error!void {
    if (v >= 0) {
        if (v > 9) try w.print("#0x{x}", .{v}) else try w.print("#{d}", .{v});
    } else {
        const m: u64 = @bitCast(-%v);
        if (m > 9) try w.print("#-0x{x}", .{m}) else try w.print("#-{d}", .{m});
    }
}

fn uimm(w: *Writer, v: u64) Error!void {
    if (v > 9) try w.print("#0x{x}", .{v}) else try w.print("#{d}", .{v});
}

/// A logical or MOV immediate as capstone prints it: a MOV alias's as a
/// signed value of its register's width, ANDS's (TST's) as signed when the
/// register is X, the other logical instructions' unsigned.
fn wideImm(w: *Writer, v: u64, x64: bool, signed: bool) Error!void {
    if (!signed) return uimm(w, if (x64) v else v & 0xffff_ffff);
    if (x64) return imm(w, @bitCast(v));
    return imm(w, @as(i32, @bitCast(@as(u32, @truncate(v)))));
}

/// A general register: Xn/Wn, 31 the zero register or SP.
fn gpr(w: *Writer, n: u32, x64: bool, sp: bool) Error!void {
    if (n == 31) {
        try w.writeAll(if (sp) (if (x64) "sp" else "wsp") else (if (x64) "xzr" else "wzr"));
    } else try w.print("{c}{d}", .{ @as(u8, if (x64) 'x' else 'w'), n });
}

const conds = [16][]const u8{ "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv" };
const shifts = [4][]const u8{ "lsl", "lsr", "asr", "ror" };
const extends = [8][]const u8{ "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx" };

/// Disassemble `x` at `pc` onto `w`. False: not an instruction this knows
/// (nothing is written then).
pub fn format(w: *Writer, x: u32, pc: u64) Error!bool {
    var buf: [128]u8 = undefined;
    var f: Writer = .fixed(&buf);
    const ok = decode(&f, x, pc) catch |e| switch (e) {
        error.WriteFailed => return false,
    };
    if (!ok) return false;
    try w.writeAll(f.buffered());
    return true;
}

/// A listing: `address:  word   text`, one line per word.
pub fn listing(w: *Writer, code: []const u8, at: u64) Error!void {
    var off: usize = 0;
    while (off + 4 <= code.len) : (off += 4) {
        const x = std.mem.readInt(u32, code[off..][0..4], .little);
        const pc = at + off;
        try w.print("{x:0>16}:  {x:0>8}   ", .{ pc, x });
        if (!try format(w, x, pc)) try w.print(".inst 0x{x:0>8}", .{x});
        try w.writeByte('\n');
    }
}

fn decode(w: *Writer, x: u32, pc: u64) Error!bool {
    const op0 = bits(x, 28, 25);
    return switch (op0) {
        0b1000, 0b1001 => dpImm(w, x, pc),
        0b1010, 0b1011 => branchSys(w, x, pc),
        0b0100, 0b0110, 0b1100, 0b1110 => loadStore(w, x, pc),
        0b0101, 0b1101 => dpReg(w, x),
        0b0111, 0b1111 => fpSimd(w, x),
        else => false,
    };
}

// -- data processing, immediate ------------------------------------------------

/// DecodeBitMasks: the logical immediate, or null if reserved.
fn bitMask(n: u32, immr: u32, imms: u32, x64: bool) ?u64 {
    const combined = (n << 6) | (~imms & 0x3f);
    if (combined == 0) return null;
    const len: u3 = @intCast(31 - @clz(@as(u32, combined)));
    if (len < 1) return null;
    if (!x64 and len > 5) return null;
    const size: u7 = @as(u7, 1) << len;
    const levels: u32 = (size - 1);
    const s = imms & levels;
    const r = immr & levels;
    if (s == levels) return null;
    const welem: u64 = (@as(u64, 2) << @intCast(s)) - 1;
    const mask: u64 = if (size == 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(size)) - 1;
    const rot: u64 = if (r == 0) welem else ((welem >> @intCast(r)) | (welem << @intCast(size - r))) & mask;
    var v: u64 = 0;
    var i: u7 = 0;
    const total: u7 = if (x64) 64 else 32;
    while (i < total) : (i += size) v |= rot << @intCast(i);
    return v;
}

fn dpImm(w: *Writer, x: u32, pc: u64) Error!bool {
    const sf = bit(x, 31) == 1;
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    switch (bits(x, 25, 23)) {
        0b000, 0b001 => {
            const immv: u64 = (bits(x, 23, 5) << 2) | bits(x, 30, 29);
            if (bit(x, 31) == 0) {
                try w.writeAll("adr ");
                try gpr(w, rd, true, false);
                try w.writeAll(", ");
                try uimm(w, pc +% @as(u64, @bitCast(sext(immv, 21))));
            } else {
                try w.writeAll("adrp ");
                try gpr(w, rd, true, false);
                try w.writeAll(", ");
                try uimm(w, (pc & ~@as(u64, 0xfff)) +% @as(u64, @bitCast(sext(immv, 21) << 12)));
            }
            return true;
        },
        0b010 => {
            if (bit(x, 23) != 0) return false;
            const sub = bit(x, 30) == 1;
            const s = bit(x, 29) == 1;
            const sh = bit(x, 22) == 1;
            const v = bits(x, 21, 10);
            if (!sub and !s and !sh and v == 0 and (rd == 31 or rn == 31)) {
                try w.writeAll("mov ");
                try gpr(w, rd, sf, true);
                try w.writeAll(", ");
                try gpr(w, rn, sf, true);
                return true;
            }
            if (s and rd == 31) {
                try w.writeAll(if (sub) "cmp " else "cmn ");
            } else {
                try w.writeAll(if (sub) (if (s) "subs " else "sub ") else (if (s) "adds " else "add "));
                try gpr(w, rd, sf, !s);
                try w.writeAll(", ");
            }
            try gpr(w, rn, sf, true);
            try w.writeAll(", ");
            try uimm(w, v);
            if (sh) try w.writeAll(", lsl #12");
            return true;
        },
        0b100 => {
            const opc = bits(x, 30, 29);
            const n = bit(x, 22);
            if (!sf and n == 1) return false;
            const v = bitMask(n, bits(x, 21, 16), bits(x, 15, 10), sf) orelse return false;
            if (opc == 1 and rn == 31) {
                try w.writeAll("mov ");
                try gpr(w, rd, sf, true);
                try w.writeAll(", ");
                try wideImm(w, v, sf, true);
                return true;
            }
            if (opc == 3 and rd == 31) {
                try w.writeAll("tst ");
            } else {
                try w.writeAll(([4][]const u8{ "and ", "orr ", "eor ", "ands " })[opc]);
                try gpr(w, rd, sf, opc != 3);
                try w.writeAll(", ");
            }
            try gpr(w, rn, sf, false);
            try w.writeAll(", ");
            try wideImm(w, v, sf, opc == 3 and sf);
            return true;
        },
        0b101 => {
            const opc = bits(x, 30, 29);
            const hw = bits(x, 22, 21);
            const v16: u64 = bits(x, 20, 5);
            if (opc == 1 or (!sf and hw >= 2)) return false;
            const sh: u6 = @intCast(hw * 16);
            switch (opc) {
                0 => if (!(v16 == 0 and hw != 0) and (sf or v16 != 0xffff)) {
                    // MOVN: the inverted value, signed.
                    const val: u64 = ~(v16 << sh);
                    try w.writeAll("mov ");
                    try gpr(w, rd, sf, false);
                    try w.writeAll(", ");
                    try wideImm(w, val, sf, true);
                    return true;
                },
                2 => if (!(v16 == 0 and hw != 0)) {
                    try w.writeAll("mov ");
                    try gpr(w, rd, sf, false);
                    try w.writeAll(", ");
                    try wideImm(w, v16 << sh, sf, true);
                    return true;
                },
                else => {},
            }
            try w.writeAll(([4][]const u8{ "movn ", "", "movz ", "movk " })[opc]);
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try uimm(w, v16);
            if (hw != 0) try w.print(", lsl #{d}", .{sh});
            return true;
        },
        0b110 => return bitfield(w, x),
        0b111 => {
            if (bits(x, 30, 29) != 0 or bit(x, 21) != 0 or bit(x, 22) != bit(x, 31)) return false;
            const imms = bits(x, 15, 10);
            if (!sf and imms >= 32) return false;
            const rm = bits(x, 20, 16);
            try w.writeAll(if (rn == rm) "ror " else "extr ");
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try gpr(w, rn, sf, false);
            if (rn != rm) {
                try w.writeAll(", ");
                try gpr(w, rm, sf, false);
            }
            try w.writeAll(", ");
            try uimm(w, imms);
            return true;
        },
        else => return false,
    }
}

fn bitfield(w: *Writer, x: u32) Error!bool {
    const sf = bit(x, 31) == 1;
    const opc = bits(x, 30, 29);
    if (opc == 3 or bit(x, 22) != bit(x, 31)) return false;
    const immr = bits(x, 21, 16);
    const imms = bits(x, 15, 10);
    const size: u32 = if (sf) 64 else 32;
    if (immr >= size or imms >= size) return false;
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const Form = struct { m: []const u8, a: ?u32 = null, b: ?u32 = null, rn_w: bool = false };
    const form: Form = switch (opc) {
        0 => if (imms == size - 1)
            .{ .m = "asr", .a = immr }
        else if (immr == 0 and imms == 7)
            .{ .m = "sxtb", .rn_w = true }
        else if (immr == 0 and imms == 15)
            .{ .m = "sxth", .rn_w = true }
        else if (immr == 0 and imms == 31 and sf)
            .{ .m = "sxtw", .rn_w = true }
        else if (imms < immr)
            .{ .m = "sbfiz", .a = size - immr, .b = imms + 1 }
        else
            .{ .m = "sbfx", .a = immr, .b = imms - immr + 1 },
        // BFC (capstone prints it from the zero register when the field
        // is an insertion, or starts at bit 0).
        1 => if (rn == 31 and (imms < immr or immr == 0))
            .{ .m = "bfc", .a = (size - immr) % size, .b = imms + 1 }
        else if (imms < immr)
            .{ .m = "bfi", .a = size - immr, .b = imms + 1 }
        else
            .{ .m = "bfxil", .a = immr, .b = imms - immr + 1 },
        else => if (imms == size - 1)
            .{ .m = "lsr", .a = immr }
        else if (imms + 1 == immr)
            .{ .m = "lsl", .a = size - 1 - imms }
        else if (immr == 0 and imms == 7 and !sf)
            .{ .m = "uxtb" }
        else if (immr == 0 and imms == 15 and !sf)
            .{ .m = "uxth" }
        else if (imms < immr)
            .{ .m = "ubfiz", .a = size - immr, .b = imms + 1 }
        else
            .{ .m = "ubfx", .a = immr, .b = imms - immr + 1 },
    };
    try w.print("{s} ", .{form.m});
    try gpr(w, rd, sf, false);
    if (!std.mem.eql(u8, form.m, "bfc")) {
        try w.writeAll(", ");
        try gpr(w, rn, sf and !form.rn_w, false);
    }
    if (form.a) |a| {
        try w.writeAll(", ");
        try uimm(w, a);
    }
    if (form.b) |b| {
        try w.writeAll(", ");
        try uimm(w, b);
    }
    return true;
}

// -- branches, exceptions, system ----------------------------------------------

fn target(w: *Writer, pc: u64, off: i64) Error!void {
    try uimm(w, pc +% @as(u64, @bitCast(off)));
}

fn branchSys(w: *Writer, x: u32, pc: u64) Error!bool {
    if (bits(x, 30, 26) == 0b00101) {
        try w.writeAll(if (bit(x, 31) == 1) "bl " else "b ");
        try target(w, pc, sext(bits(x, 25, 0), 26) * 4);
        return true;
    }
    if (bits(x, 30, 25) == 0b011010) {
        const sf = bit(x, 31) == 1;
        try w.writeAll(if (bit(x, 24) == 1) "cbnz " else "cbz ");
        try gpr(w, bits(x, 4, 0), sf, false);
        try w.writeAll(", ");
        try target(w, pc, sext(bits(x, 23, 5), 19) * 4);
        return true;
    }
    if (bits(x, 30, 25) == 0b011011) {
        const b5 = bit(x, 31);
        try w.writeAll(if (bit(x, 24) == 1) "tbnz " else "tbz ");
        try gpr(w, bits(x, 4, 0), b5 == 1, false);
        try w.writeAll(", ");
        try uimm(w, (b5 << 5) | bits(x, 23, 19));
        try w.writeAll(", ");
        try target(w, pc, sext(bits(x, 18, 5), 14) * 4);
        return true;
    }
    if (bits(x, 31, 24) == 0x54) {
        if (bit(x, 4) != 0) return false;
        try w.print("b.{s} ", .{conds[bits(x, 3, 0)]});
        try target(w, pc, sext(bits(x, 23, 5), 19) * 4);
        return true;
    }
    if (bits(x, 31, 24) == 0xd4) {
        const opc = bits(x, 23, 21);
        const ll = bits(x, 1, 0);
        if (bits(x, 4, 2) != 0) return false;
        const m: []const u8 = switch (opc) {
            0 => switch (ll) {
                1 => "svc",
                2 => "hvc",
                3 => "smc",
                else => return false,
            },
            1 => if (ll == 0) "brk" else return false,
            2 => if (ll == 0) "hlt" else return false,
            5 => switch (ll) {
                1 => "dcps1",
                2 => "dcps2",
                3 => "dcps3",
                else => return false,
            },
            else => return false,
        };
        try w.print("{s} ", .{m});
        try uimm(w, bits(x, 20, 5));
        return true;
    }
    if (bits(x, 31, 22) == 0b1101010100) return system(w, x);
    if (bits(x, 31, 25) == 0b1101011) {
        const opc = bits(x, 24, 21);
        if (bits(x, 20, 16) != 0x1f or bits(x, 15, 10) != 0 or bits(x, 4, 0) != 0) return false;
        const rn = bits(x, 9, 5);
        switch (opc) {
            0, 1 => {
                try w.writeAll(if (opc == 0) "br " else "blr ");
                try gpr(w, rn, true, false);
            },
            2 => {
                try w.writeAll("ret");
                if (rn != 30) {
                    try w.writeByte(' ');
                    try gpr(w, rn, true, false);
                }
            },
            4, 5 => {
                if (rn != 31) return false;
                try w.writeAll(if (opc == 4) "eret" else "drps");
            },
            else => return false,
        }
        return true;
    }
    return false;
}

fn findReg(table: []const names.Reg, enc: u16) ?[]const u8 {
    var lo: usize = 0;
    var hi: usize = table.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (table[mid].enc == enc) return table[mid].name;
        if (table[mid].enc < enc) lo = mid + 1 else hi = mid;
    }
    return null;
}

fn system(w: *Writer, x: u32) Error!bool {
    const l = bit(x, 21) == 1;
    const op0 = bits(x, 20, 19);
    const rt = bits(x, 4, 0);
    if (op0 == 0 and !l and rt == 31) {
        // A hint, a barrier or a PSTATE write; anything else in op0 0 is
        // printed as an MRS/MSR of a generic register name, as capstone
        // prints it.
        var lo: usize = 0;
        var hi: usize = names.fixed.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (names.fixed[mid].word == x) {
                try w.writeAll(names.fixed[mid].text);
                return true;
            }
            if (names.fixed[mid].word < x) lo = mid + 1 else hi = mid;
        }
    }
    const op1 = bits(x, 18, 16);
    const crn = bits(x, 15, 12);
    const crm = bits(x, 11, 8);
    const op2 = bits(x, 7, 5);
    if (op0 == 1) {
        if (l) {
            try w.writeAll("sysl ");
            try gpr(w, rt, true, false);
            try w.print(", #{d}, c{d}, c{d}, #{d}", .{ op1, crn, crm, op2 });
            return true;
        }
        const enc: u16 = @truncate(bits(x, 18, 5));
        for (names.sys) |s| {
            if (s.enc != enc) continue;
            try w.print("{s} {s}", .{ s.op, s.name });
            if (s.xt) {
                try w.writeAll(", ");
                try gpr(w, rt, true, false);
            }
            return true;
        }
        try w.print("sys #{d}, c{d}, c{d}, #{d}", .{ op1, crn, crm, op2 });
        if (rt != 31) {
            try w.writeAll(", ");
            try gpr(w, rt, true, false);
        }
        return true;
    }
    // The tables hold op0 2 and 3 (o0 is bit 19); op0 0 has no names.
    const enc: u16 = @truncate(bits(x, 19, 5));
    const name = if (op0 >= 2) findReg(if (l) &names.mrs else &names.msr, enc) else null;
    if (l) {
        try w.writeAll("mrs ");
        try gpr(w, rt, true, false);
        try w.writeAll(", ");
    } else try w.writeAll("msr ");
    if (name) |n| try w.writeAll(n) else try w.print("s{d}_{d}_c{d}_c{d}_{d}", .{ op0, op1, crn, crm, op2 });
    if (!l) {
        try w.writeAll(", ");
        try gpr(w, rt, true, false);
    }
    return true;
}

// -- loads and stores ----------------------------------------------------------

/// A SIMD&FP register by its size: b, h, s, d or q.
fn vreg(w: *Writer, n: u32, scale: u32) Error!void {
    try w.print("{c}{d}", .{ "bhsdq"[scale], n });
}

fn base(w: *Writer, rn: u32) Error!void {
    try w.writeByte('[');
    try gpr(w, rn, true, true);
}

fn loadStore(w: *Writer, x: u32, pc: u64) Error!bool {
    const v = bit(x, 26) == 1;
    const rt = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    // Exclusives and load-acquire/store-release.
    if (bits(x, 29, 24) == 0b001000 and !v) return exclusive(w, x);
    // Load register (literal).
    if (bits(x, 29, 27) == 0b011 and bits(x, 25, 24) == 0) {
        const opc = bits(x, 31, 30);
        const off = sext(bits(x, 23, 5), 19) * 4;
        if (v) {
            if (opc == 3) return false;
            try w.writeAll("ldr ");
            try vreg(w, rt, 2 + opc);
        } else switch (opc) {
            0, 1 => {
                try w.writeAll("ldr ");
                try gpr(w, rt, opc == 1, false);
            },
            2 => {
                try w.writeAll("ldrsw ");
                try gpr(w, rt, true, false);
            },
            else => {
                try w.writeAll("prfm ");
                try prfop(w, rt);
            },
        }
        try w.writeAll(", ");
        try target(w, pc, off);
        return true;
    }
    // SIMD structures, multiple and single.
    if (bit(x, 31) == 0 and bits(x, 29, 25) == 0b00110) return structure(w, x);
    // Load/store pair.
    if (bits(x, 29, 27) == 0b101) return pair(w, x);
    if (bits(x, 29, 27) == 0b111) return single(w, x, v, rt, rn);
    return false;
}

fn prfop(w: *Writer, rt: u32) Error!void {
    const kind = rt >> 3;
    const target_l = (rt >> 1) & 3;
    if (kind <= 2 and target_l <= 2) {
        try w.print("{s}l{d}{s}", .{ ([3][]const u8{ "pld", "pli", "pst" })[kind], target_l + 1, if (rt & 1 == 0) "keep" else "strm" });
    }
    // Capstone prints nothing for an operation it has no name for.
}

fn exclusive(w: *Writer, x: u32) Error!bool {
    const size = bits(x, 31, 30);
    const o2 = bit(x, 23);
    const l = bit(x, 22) == 1;
    const o1 = bit(x, 21);
    const o0 = bit(x, 15);
    const rs = bits(x, 20, 16);
    const rt2 = bits(x, 14, 10);
    const rn = bits(x, 9, 5);
    const rt = bits(x, 4, 0);
    const suffix: []const u8 = switch (size) {
        0 => "b",
        1 => "h",
        else => "",
    };
    const x64 = size == 3;
    if (o2 == 0 and o1 == 0) {
        // STXR/STLXR, LDXR/LDAXR. The fields that should be ones: a load
        // wants both (capstone rejects it otherwise), a store neither.
        if (l) {
            if (rs != 31 or rt2 != 31) return false;
            try w.print("{s}xr{s} ", .{ if (o0 == 1) "lda" else "ld", suffix });
        } else {
            try w.print("{s}xr{s} ", .{ if (o0 == 1) "stl" else "st", suffix });
            try gpr(w, rs, false, false);
            try w.writeAll(", ");
        }
        try gpr(w, rt, x64, false);
        try w.writeAll(", ");
        try base(w, bits(x, 9, 5));
        try w.writeByte(']');
        return true;
    }
    if (o2 == 0 and o1 == 1) {
        // The pairs: words and doublewords only.
        if (size < 2) return false;
        if (l) {
            if (rt == rt2) return false;
            try w.writeAll(if (o0 == 1) "ldaxp " else "ldxp ");
        } else {
            try w.writeAll(if (o0 == 1) "stlxp " else "stxp ");
            try gpr(w, rs, false, false);
            try w.writeAll(", ");
        }
        try gpr(w, rt, x64, false);
        try w.writeAll(", ");
        try gpr(w, rt2, x64, false);
        try w.writeAll(", ");
        try base(w, rn);
        try w.writeByte(']');
        return true;
    }
    if (o2 == 1 and o1 == 0) {
        // STLR/LDAR (o0 1); STLLR/LDLAR (o0 0, ARMv8.1) are not ARMv8.0.
        if (o0 == 0 or rs != 31 or rt2 != 31) return false;
        try w.print("{s}{s} ", .{ if (l) "ldar" else "stlr", suffix });
        try gpr(w, rt, x64, false);
        try w.writeAll(", ");
        try base(w, rn);
        try w.writeByte(']');
        return true;
    }
    return false;
}

fn pair(w: *Writer, x: u32) Error!bool {
    const opc = bits(x, 31, 30);
    const v = bit(x, 26) == 1;
    const idx = bits(x, 24, 23);
    const l = bit(x, 22) == 1;
    if (opc == 3) return false;
    const scale: u32 = if (v) 2 + opc else 2 + (opc >> 1);
    const x64 = !v and opc == 2;
    const m: []const u8 = if (idx == 0)
        (if (l) "ldnp" else "stnp")
    else if (!v and opc == 1)
        (if (l) "ldpsw" else return false)
    else if (l) "ldp" else "stp";
    if (idx == 0 and !v and opc == 1) return false;
    // What capstone rejects as UNPREDICTABLE: a load of one register twice,
    // and a writeback to a base that is also transferred.
    const rt = bits(x, 4, 0);
    const rt2 = bits(x, 14, 10);
    const rn = bits(x, 9, 5);
    if (l and rt == rt2) return false;
    if ((idx == 1 or idx == 3) and !v and rn != 31 and (rn == rt or rn == rt2)) return false;
    const off = sext(bits(x, 21, 15), 7) << @intCast(scale);
    try w.print("{s} ", .{m});
    if (v) try vreg(w, bits(x, 4, 0), scale) else try gpr(w, bits(x, 4, 0), x64 or opc == 1, false);
    try w.writeAll(", ");
    if (v) try vreg(w, bits(x, 14, 10), scale) else try gpr(w, bits(x, 14, 10), x64 or opc == 1, false);
    try w.writeAll(", ");
    try base(w, bits(x, 9, 5));
    switch (idx) {
        1 => {
            try w.writeAll("], ");
            try imm(w, off);
        },
        3 => {
            try w.writeAll(", ");
            try imm(w, off);
            try w.writeAll("]!");
        },
        else => {
            if (off != 0) {
                try w.writeAll(", ");
                try imm(w, off);
            }
            try w.writeByte(']');
        },
    }
    return true;
}

/// The single-register loads and stores: unscaled, pre/post-indexed,
/// unprivileged, unsigned offset, register offset.
fn single(w: *Writer, x: u32, v: bool, rt: u32, rn: u32) Error!bool {
    const size = bits(x, 31, 30);
    const opc = bits(x, 23, 22);
    // What the access is: mnemonic stem, register and scale.
    var scale: u32 = size;
    var reg64 = size == 3;
    var load = opc != 0;
    var sign = false;
    var prfm = false;
    if (v) {
        if (opc >= 2) {
            if (size != 0) return false;
            scale = 4;
        }
        load = opc & 1 == 1;
    } else switch (opc) {
        0, 1 => {},
        2 => {
            if (size == 3) {
                prfm = true;
            } else {
                sign = true;
                reg64 = true;
                load = true;
            }
        },
        else => {
            if (size >= 2) return false;
            sign = true;
            reg64 = false;
            load = true;
        },
    }
    const suffix: []const u8 = if (v) "" else switch (size) {
        0 => "b",
        1 => "h",
        2 => if (sign) "w" else "",
        else => "",
    };
    if (bit(x, 24) == 1) {
        // Unsigned offset.
        const off: u64 = @as(u64, bits(x, 21, 10)) << @intCast(scale);
        try access(w, if (prfm) "prfm" else if (load) "ldr" else "str", sign, suffix, v, rt, scale, reg64, prfm);
        try base(w, rn);
        if (off != 0) {
            try w.writeAll(", ");
            try uimm(w, off);
        }
        try w.writeByte(']');
        return true;
    }
    if (bit(x, 21) == 1) {
        // Register offset.
        if (bits(x, 11, 10) != 2) return false;
        const option = bits(x, 15, 13);
        if (option & 2 == 0) return false;
        const s = bit(x, 12) == 1;
        try access(w, if (prfm) "prfm" else if (load) "ldr" else "str", sign, suffix, v, rt, scale, reg64, prfm);
        try base(w, rn);
        try w.writeAll(", ");
        try gpr(w, bits(x, 20, 16), option & 1 == 1, false);
        if (option == 3) {
            if (s) try w.print(", lsl #{d}", .{scale});
        } else {
            try w.print(", {s}", .{extends[option]});
            if (s) try w.print(" #{d}", .{scale});
        }
        try w.writeByte(']');
        return true;
    }
    const off = sext(bits(x, 20, 12), 9);
    switch (bits(x, 11, 10)) {
        0 => {
            try access(w, if (prfm) "prfum" else if (load) "ldur" else "stur", sign, suffix, v, rt, scale, reg64, prfm);
            try base(w, rn);
            if (off != 0) {
                try w.writeAll(", ");
                try imm(w, off);
            }
            try w.writeByte(']');
        },
        2 => {
            if (v or prfm) return false;
            if (load and rn == rt and rn != 31 and !(sign and reg64)) return false;
            try access(w, if (load) "ldtr" else "sttr", sign, suffix, false, rt, scale, reg64, false);
            try base(w, rn);
            if (off != 0) {
                try w.writeAll(", ");
                try imm(w, off);
            }
            try w.writeByte(']');
        },
        else => |k| {
            if (prfm) return false;
            // A load that writes back to its own destination: capstone's
            // UNPREDICTABLE -- except a sign-extending one into X.
            if (load and !v and rn == rt and rn != 31 and !(sign and reg64)) return false;
            try access(w, if (load) "ldr" else "str", sign, suffix, v, rt, scale, reg64, false);
            try base(w, rn);
            if (k == 1) {
                try w.writeAll("], ");
                // Capstone prints a single register's post-index as an
                // unsigned 64-bit value.
                try uimm(w, @bitCast(off));
            } else {
                try w.writeAll(", ");
                try imm(w, off);
                try w.writeAll("]!");
            }
        },
    }
    return true;
}

fn access(w: *Writer, stem: []const u8, sign: bool, suffix: []const u8, v: bool, rt: u32, scale: u32, reg64: bool, prfm: bool) Error!void {
    // ldr + s + b, ldtr + s + h, ...: the sign letter goes after the stem.
    try w.print("{s}{s}{s} ", .{ stem, if (sign) "s" else "", suffix });
    if (prfm) {
        try prfop(w, rt);
    } else if (v) try vreg(w, rt, scale) else try gpr(w, rt, reg64, false);
    try w.writeAll(", ");
}

// -- data processing, register -------------------------------------------------

fn shifted(w: *Writer, x: u32) Error!void {
    const amount = bits(x, 15, 10);
    const sh = bits(x, 23, 22);
    if (amount != 0 or sh != 0) try w.print(", {s} #{d}", .{ shifts[sh], amount });
}

fn dpReg(w: *Writer, x: u32) Error!bool {
    const sf = bit(x, 31) == 1;
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const rm = bits(x, 20, 16);
    if (bit(x, 28) == 0) {
        if (bit(x, 24) == 0) {
            // Logical (shifted register).
            if (!sf and bit(x, 15) == 1) return false;
            const opc = bits(x, 30, 29);
            const n = bit(x, 21);
            const op = (opc << 1) | n;
            if (op == 2 and rn == 31 and bits(x, 15, 10) == 0 and bits(x, 23, 22) == 0) {
                try w.writeAll("mov ");
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
                try gpr(w, rm, sf, false);
                return true;
            }
            if (op == 3 and rn == 31) {
                try w.writeAll("mvn ");
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
                try gpr(w, rm, sf, false);
                try shifted(w, x);
                return true;
            }
            if (op == 6 and rd == 31) {
                try w.writeAll("tst ");
            } else {
                try w.writeAll(([8][]const u8{ "and ", "bic ", "orr ", "orn ", "eor ", "eon ", "ands ", "bics " })[op]);
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
            }
            try gpr(w, rn, sf, false);
            try w.writeAll(", ");
            try gpr(w, rm, sf, false);
            try shifted(w, x);
            return true;
        }
        const sub = bit(x, 30) == 1;
        const s = bit(x, 29) == 1;
        if (bit(x, 21) == 0) {
            // Add/subtract (shifted register).
            if (bits(x, 23, 22) == 3 or (!sf and bit(x, 15) == 1)) return false;
            if (s and rd == 31) {
                try w.writeAll(if (sub) "cmp " else "cmn ");
                try gpr(w, rn, sf, false);
            } else if (sub and rn == 31) {
                try w.writeAll(if (s) "negs " else "neg ");
                try gpr(w, rd, sf, false);
            } else {
                try w.writeAll(if (sub) (if (s) "subs " else "sub ") else (if (s) "adds " else "add "));
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
                try gpr(w, rn, sf, false);
            }
            try w.writeAll(", ");
            try gpr(w, rm, sf, false);
            try shifted(w, x);
            return true;
        }
        // Add/subtract (extended register).
        if (bits(x, 23, 22) != 0) return false;
        const option = bits(x, 15, 13);
        const amount = bits(x, 12, 10);
        if (amount > 4) return false;
        if (s and rd == 31) {
            try w.writeAll(if (sub) "cmp " else "cmn ");
        } else {
            try w.writeAll(if (sub) (if (s) "subs " else "sub ") else (if (s) "adds " else "add "));
            try gpr(w, rd, sf, !s);
            try w.writeAll(", ");
        }
        try gpr(w, rn, sf, true);
        try w.writeAll(", ");
        try gpr(w, rm, sf and option & 3 == 3, false);
        const lsl = (rd == 31 and !s or rn == 31) and option == (if (sf) @as(u32, 3) else 2);
        if (lsl) {
            if (amount != 0) try w.print(", lsl #{d}", .{amount});
        } else {
            try w.print(", {s}", .{extends[option]});
            if (amount != 0) try w.print(" #{d}", .{amount});
        }
        return true;
    }
    switch (bits(x, 24, 21)) {
        0b0000 => {
            // ADC, ADCS, SBC, SBCS.
            if (bits(x, 15, 10) != 0) return false;
            const sub = bit(x, 30) == 1;
            const s = bit(x, 29) == 1;
            if (sub and rn == 31) {
                try w.writeAll(if (s) "ngcs " else "ngc ");
                try gpr(w, rd, sf, false);
            } else {
                try w.writeAll(if (sub) (if (s) "sbcs " else "sbc ") else (if (s) "adcs " else "adc "));
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
                try gpr(w, rn, sf, false);
            }
            try w.writeAll(", ");
            try gpr(w, rm, sf, false);
            return true;
        },
        0b0010 => {
            // CCMN, CCMP (register or immediate).
            if (bit(x, 29) != 1 or bit(x, 10) != 0 or bit(x, 4) != 0) return false;
            try w.writeAll(if (bit(x, 30) == 1) "ccmp " else "ccmn ");
            try gpr(w, rn, sf, false);
            try w.writeAll(", ");
            if (bit(x, 11) == 1) try uimm(w, rm) else try gpr(w, rm, sf, false);
            try w.writeAll(", ");
            try uimm(w, bits(x, 3, 0));
            try w.print(", {s}", .{conds[bits(x, 15, 12)]});
            return true;
        },
        0b0100 => {
            // CSEL, CSINC, CSINV, CSNEG.
            if (bit(x, 29) != 0 or bit(x, 11) != 0) return false;
            const op = (bit(x, 30) << 1) | bit(x, 10);
            const cond = bits(x, 15, 12);
            if (op != 0 and rm == rn and cond < 14) {
                if (rn == 31 and op != 3) {
                    try w.writeAll(if (op == 1) "cset " else "csetm ");
                    try gpr(w, rd, sf, false);
                } else {
                    try w.writeAll(([4][]const u8{ "", "cinc ", "cinv ", "cneg " })[op]);
                    try gpr(w, rd, sf, false);
                    try w.writeAll(", ");
                    try gpr(w, rn, sf, false);
                }
                try w.print(", {s}", .{conds[cond ^ 1]});
                return true;
            }
            try w.writeAll(([4][]const u8{ "csel ", "csinc ", "csinv ", "csneg " })[op]);
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try gpr(w, rn, sf, false);
            try w.writeAll(", ");
            try gpr(w, rm, sf, false);
            try w.print(", {s}", .{conds[cond]});
            return true;
        },
        0b0110 => {
            if (bit(x, 30) == 1) {
                // Data processing, one source.
                if (bit(x, 29) != 0 or rm != 0) return false;
                const m: []const u8 = switch (bits(x, 15, 10)) {
                    0 => "rbit",
                    1 => "rev16",
                    2 => if (sf) "rev32" else "rev",
                    3 => if (sf) "rev" else return false,
                    4 => "clz",
                    5 => "cls",
                    else => return false,
                };
                try w.print("{s} ", .{m});
                try gpr(w, rd, sf, false);
                try w.writeAll(", ");
                try gpr(w, rn, sf, false);
                return true;
            }
            // Data processing, two sources.
            if (bit(x, 29) != 0) return false;
            const opcode = bits(x, 15, 10);
            if (opcode >> 3 == 0b010) {
                // CRC32{B,H,W,X}, CRC32C{B,H,W,X}.
                const sz = opcode & 3;
                if (sf != (sz == 3)) return false;
                try w.print("crc32{s}{c} ", .{ if (opcode & 4 != 0) "c" else "", "bhwx"[sz] });
                try gpr(w, rd, false, false);
                try w.writeAll(", ");
                try gpr(w, rn, false, false);
                try w.writeAll(", ");
                try gpr(w, rm, sz == 3, false);
                return true;
            }
            const m: []const u8 = switch (opcode) {
                2 => "udiv",
                3 => "sdiv",
                8 => "lsl",
                9 => "lsr",
                10 => "asr",
                11 => "ror",
                else => return false,
            };
            try w.print("{s} ", .{m});
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try gpr(w, rn, sf, false);
            try w.writeAll(", ");
            try gpr(w, rm, sf, false);
            return true;
        },
        else => {
            if (bit(x, 24) != 1) return false;
            // Data processing, three sources.
            if (bits(x, 30, 29) != 0) return false;
            const op31 = bits(x, 23, 21);
            const o0 = bit(x, 15);
            const ra = bits(x, 14, 10);
            const Form = struct { m: []const u8, alias: []const u8, long: bool = false, no_ra: bool = false };
            const form: Form = switch (op31) {
                0 => if (o0 == 0) .{ .m = "madd", .alias = "mul" } else .{ .m = "msub", .alias = "mneg" },
                1 => if (o0 == 0) .{ .m = "smaddl", .alias = "smull", .long = true } else .{ .m = "smsubl", .alias = "smnegl", .long = true },
                2 => if (o0 == 0) .{ .m = "smulh", .alias = "smulh", .no_ra = true } else return false,
                5 => if (o0 == 0) .{ .m = "umaddl", .alias = "umull", .long = true } else .{ .m = "umsubl", .alias = "umnegl", .long = true },
                6 => if (o0 == 0) .{ .m = "umulh", .alias = "umulh", .no_ra = true } else return false,
                else => return false,
            };
            if (op31 != 0 and !sf) return false;
            const short = ra == 31 or form.no_ra;
            try w.print("{s} ", .{if (short) form.alias else form.m});
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try gpr(w, rn, sf and !form.long, false);
            try w.writeAll(", ");
            try gpr(w, rm, sf and !form.long, false);
            if (!short) {
                try w.writeAll(", ");
                try gpr(w, ra, sf, false);
            }
            return true;
        },
    }
}

// -- floating point (scalar) and Advanced SIMD ---------------------------------

/// The scalar FP register for `type`: s (0), d (1), h (3).
fn ftype(t: u32) ?u32 {
    return switch (t) {
        0 => 2,
        1 => 3,
        3 => 1,
        else => null,
    };
}

/// VFPExpandImm: imm8 to the value, as capstone prints it (%.8f).
fn fpImm(w: *Writer, imm8: u32) Error!void {
    // imm8 = a:b:cd:efgh is (-1)^a * (16 + efgh) / 16 * 2^e, with e = cd + 1
    // when b is clear and cd - 3 when it is set (1.0 is 0x70).
    const sign = imm8 >> 7 & 1;
    const cd: i32 = @intCast((imm8 >> 4) & 3);
    const e: i32 = if (imm8 & 0x40 != 0) cd - 3 else cd + 1;
    const frac: f64 = @as(f64, @floatFromInt(16 + (imm8 & 15))) / 16.0;
    var val = std.math.ldexp(frac, e);
    if (sign == 1) val = -val;
    try w.print("#{d:.8}", .{val});
}

/// Scalar floating point (bits 28:24 11110, or 11111 for the three-source
/// forms, with bit 30 clear), and Advanced SIMD.
fn fpSimd(w: *Writer, x: u32) Error!bool {
    if (bit(x, 31) == 0 and try simd(w, x)) return true;
    if (bit(x, 30) != 0) return false;
    if (bits(x, 28, 24) == 0b11110) return fpScalar(w, x);
    if (bits(x, 28, 24) == 0b11111 and bits(x, 31, 29) == 0) return fp3(w, x);
    return false;
}

fn fp3(w: *Writer, x: u32) Error!bool {
    const sz = ftype(bits(x, 23, 22)) orelse return false;
    if (sz == 1) return false;
    const op = (bit(x, 21) << 1) | bit(x, 15);
    try w.writeAll(([4][]const u8{ "fmadd ", "fmsub ", "fnmadd ", "fnmsub " })[op]);
    try vreg(w, bits(x, 4, 0), sz);
    try w.writeAll(", ");
    try vreg(w, bits(x, 9, 5), sz);
    try w.writeAll(", ");
    try vreg(w, bits(x, 20, 16), sz);
    try w.writeAll(", ");
    try vreg(w, bits(x, 14, 10), sz);
    return true;
}

fn fpScalar(w: *Writer, x: u32) Error!bool {
    const sf = bit(x, 31) == 1;
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const rm = bits(x, 20, 16);
    const t = bits(x, 23, 22);
    if (bit(x, 29) != 0) return false;
    if (bit(x, 21) == 0) {
        // Conversion between FP and fixed point.
        const sz = ftype(t) orelse return false;
        if (sz == 1) return false;
        const rmode = bits(x, 20, 19);
        const opcode = bits(x, 18, 16);
        const scale = bits(x, 15, 10);
        if (!sf and scale < 32) return false;
        const fbits = 64 - scale;
        const m: []const u8 = switch ((rmode << 3) | opcode) {
            0b00_010 => "scvtf",
            0b00_011 => "ucvtf",
            0b11_000 => "fcvtzs",
            0b11_001 => "fcvtzu",
            else => return false,
        };
        try w.print("{s} ", .{m});
        if (opcode >= 2) {
            try vreg(w, rd, sz);
            try w.writeAll(", ");
            try gpr(w, rn, sf, false);
        } else {
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try vreg(w, rn, sz);
        }
        try w.writeAll(", ");
        try uimm(w, fbits);
        return true;
    }
    switch (bits(x, 11, 10)) {
        0 => {
            if (bits(x, 15, 12) == 0) return fpInt(w, x);
            if (sf) return false;
            const sz = ftype(t) orelse return false;
            if (sz == 1) return false;
            if (bits(x, 14, 10) == 0b10000) {
                // Data processing, one source.
                const opcode = bits(x, 20, 15);
                const m: []const u8 = switch (opcode) {
                    0 => "fmov",
                    1 => "fabs",
                    2 => "fneg",
                    3 => "fsqrt",
                    8 => "frintn",
                    9 => "frintp",
                    10 => "frintm",
                    11 => "frintz",
                    12 => "frinta",
                    14 => "frintx",
                    15 => "frinti",
                    4, 5, 7 => "fcvt",
                    else => return false,
                };
                const dsz: u32 = if (opcode >= 4 and opcode <= 7) (ftype(opcode & 3) orelse return false) else sz;
                if (opcode >= 4 and opcode <= 7 and dsz == sz) return false;
                try w.print("{s} ", .{m});
                try vreg(w, rd, dsz);
                try w.writeAll(", ");
                try vreg(w, rn, sz);
                return true;
            }
            if (bits(x, 13, 10) == 0b1000) {
                // Compare.
                if (bits(x, 15, 14) != 0 or bits(x, 2, 0) != 0) return false;
                const opc2 = bits(x, 4, 3);
                try w.writeAll(if (opc2 & 2 != 0) "fcmpe " else "fcmp ");
                try vreg(w, rn, sz);
                try w.writeAll(", ");
                if (opc2 & 1 != 0) {
                    if (rm != 0) return false;
                    try w.writeAll("#0.0");
                } else try vreg(w, rm, sz);
                return true;
            }
            if (bits(x, 12, 10) == 0b100) {
                // Immediate.
                if (bits(x, 9, 5) != 0) return false;
                try w.writeAll("fmov ");
                try vreg(w, rd, sz);
                try w.writeAll(", ");
                try fpImm(w, bits(x, 20, 13));
                return true;
            }
            return false;
        },
        1 => {
            // Conditional compare.
            if (sf) return false;
            const sz = ftype(t) orelse return false;
            if (sz == 1) return false;
            try w.writeAll(if (bit(x, 4) == 1) "fccmpe " else "fccmp ");
            try vreg(w, rn, sz);
            try w.writeAll(", ");
            try vreg(w, rm, sz);
            try w.writeAll(", ");
            try uimm(w, bits(x, 3, 0));
            try w.print(", {s}", .{conds[bits(x, 15, 12)]});
            return true;
        },
        2 => {
            // Data processing, two sources.
            if (sf) return false;
            const sz = ftype(t) orelse return false;
            if (sz == 1) return false;
            const m: []const u8 = switch (bits(x, 15, 12)) {
                0 => "fmul",
                1 => "fdiv",
                2 => "fadd",
                3 => "fsub",
                4 => "fmax",
                5 => "fmin",
                6 => "fmaxnm",
                7 => "fminnm",
                8 => "fnmul",
                else => return false,
            };
            try w.print("{s} ", .{m});
            try vreg(w, rd, sz);
            try w.writeAll(", ");
            try vreg(w, rn, sz);
            try w.writeAll(", ");
            try vreg(w, rm, sz);
            return true;
        },
        else => {
            // Conditional select.
            if (sf) return false;
            const sz = ftype(t) orelse return false;
            if (sz == 1) return false;
            try w.writeAll("fcsel ");
            try vreg(w, rd, sz);
            try w.writeAll(", ");
            try vreg(w, rn, sz);
            try w.writeAll(", ");
            try vreg(w, rm, sz);
            try w.print(", {s}", .{conds[bits(x, 15, 12)]});
            return true;
        },
    }
}

/// Conversion between FP and integer, FMOV between FP and general.
fn fpInt(w: *Writer, x: u32) Error!bool {
    const sf = bit(x, 31) == 1;
    const rd = bits(x, 4, 0);
    const rn = bits(x, 9, 5);
    const t = bits(x, 23, 22);
    const rmode = bits(x, 20, 19);
    const opcode = bits(x, 18, 16);
    if (opcode >= 6) {
        // FMOV: general <-> FP, or the top half of a vector.
        const to_fp = opcode == 7;
        if (t == 2) {
            if (!sf or rmode != 1) return false;
            try w.writeAll("fmov ");
            if (to_fp) {
                try w.print("v{d}.d[1], ", .{rd});
                try gpr(w, rn, true, false);
            } else {
                try gpr(w, rd, true, false);
                try w.print(", v{d}.d[1]", .{rn});
            }
            return true;
        }
        if (rmode != 0 or t == 3) return false;
        if (sf != (t == 1)) return false;
        const sz: u32 = if (t == 1) 3 else 2;
        try w.writeAll("fmov ");
        if (to_fp) {
            try vreg(w, rd, sz);
            try w.writeAll(", ");
            try gpr(w, rn, sf, false);
        } else {
            try gpr(w, rd, sf, false);
            try w.writeAll(", ");
            try vreg(w, rn, sz);
        }
        return true;
    }
    const sz = ftype(t) orelse return false;
    if (sz == 1) return false;
    const m: []const u8 = switch ((rmode << 3) | opcode) {
        0b00_000 => "fcvtns",
        0b00_001 => "fcvtnu",
        0b00_010 => "scvtf",
        0b00_011 => "ucvtf",
        0b00_100 => "fcvtas",
        0b00_101 => "fcvtau",
        0b01_000 => "fcvtps",
        0b01_001 => "fcvtpu",
        0b10_000 => "fcvtms",
        0b10_001 => "fcvtmu",
        0b11_000 => "fcvtzs",
        0b11_001 => "fcvtzu",
        else => return false,
    };
    try w.print("{s} ", .{m});
    if (opcode == 2 or opcode == 3) {
        try vreg(w, rd, sz);
        try w.writeAll(", ");
        try gpr(w, rn, sf, false);
    } else {
        try gpr(w, rd, sf, false);
        try w.writeAll(", ");
        try vreg(w, rn, sz);
    }
    return true;
}

// -- Advanced SIMD -----------------------------------------------------------

/// An arrangement: 8b 16b 4h 8h 2s 4s 1d 2d by element size and Q.
const arrs = [4][2][]const u8{ .{ "8b", "16b" }, .{ "4h", "8h" }, .{ "2s", "4s" }, .{ "1d", "2d" } };

fn vec(w: *Writer, n: u32, size: u32, q: bool) Error!void {
    try w.print("v{d}.{s}", .{ n, arrs[size][@intFromBool(q)] });
}

fn velem(w: *Writer, n: u32, size: u32, index: u32) Error!void {
    try w.print("v{d}.{c}[", .{ n, "bhsd"[size] });
    try lane(w, index);
    try w.writeByte(']');
}

/// A lane number, as capstone prints it: decimal to 9, hex above.
fn lane(w: *Writer, index: u32) Error!void {
    if (index > 9) try w.print("0x{x}", .{index}) else try w.print("{d}", .{index});
}

/// `Vd.T, Vn.T[, Vm.T]` with one arrangement.
fn vecs(w: *Writer, m: []const u8, regs: []const u32, size: u32, q: bool) Error!void {
    try w.print("{s} ", .{m});
    for (regs, 0..) |r, i| {
        if (i != 0) try w.writeAll(", ");
        try vec(w, r, size, q);
    }
}

/// `Sd, Sn[, Sm]`: scalar registers of one size.
fn scal(w: *Writer, m: []const u8, regs: []const u32, size: u32) Error!void {
    try w.print("{s} ", .{m});
    for (regs, 0..) |r, i| {
        if (i != 0) try w.writeAll(", ");
        try vreg(w, r, size);
    }
}

fn simd(w: *Writer, x: u32) Error!bool {
    const scalar = bit(x, 28) == 1;
    if (scalar and bit(x, 30) == 0) return false;
    // The Cryptographic Extension (AES 0x4e28..., SHA 0x5e...).
    if (x & 0xfffe_0c00 == 0x4e28_0800) return aes(w, x);
    if (x & 0xffe0_8c00 == 0x5e00_0000) return sha3reg(w, x);
    if (x & 0xfffe_0c00 == 0x5e28_0800) return sha2reg(w, x);
    const top = bits(x, 28, 24);
    if (top == 0b01110 or top == 0b11110) {
        if (bit(x, 21) == 1) {
            if (bit(x, 10) == 1) return threeSame(w, x, scalar);
            if (bits(x, 11, 10) == 0) return threeDiff(w, x, scalar);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0) return twoMisc(w, x, scalar);
            if (bits(x, 11, 10) == 2 and bits(x, 20, 17) == 0b1000) return if (scalar) pairwise(w, x) else across(w, x);
            return false;
        }
        if (bits(x, 23, 22) == 0 and bit(x, 15) == 0 and bit(x, 10) == 1) return copy(w, x, scalar);
        if (scalar) return false;
        if (bit(x, 29) == 0 and bits(x, 23, 22) == 0 and bits(x, 11, 10) == 0 and bit(x, 15) == 0) return tableLookup(w, x);
        if (bit(x, 29) == 0 and bits(x, 11, 10) == 2 and bit(x, 15) == 0) return permute(w, x);
        if (bit(x, 29) == 1 and bits(x, 23, 22) == 0 and bit(x, 15) == 0 and bit(x, 10) == 0) return extract(w, x);
        return false;
    }
    if ((top == 0b01111 or top == 0b11111) and bit(x, 23) == 0 and bit(x, 10) == 1) {
        if (bits(x, 22, 19) == 0) return if (scalar) false else modImm(w, x);
        return shiftImm(w, x, scalar);
    }
    if ((top == 0b01111 or top == 0b11111) and bit(x, 10) == 0) return byElement(w, x, scalar);
    return false;
}

fn aes(w: *Writer, x: u32) Error!bool {
    const m: []const u8 = switch (bits(x, 16, 12)) {
        0b00100 => "aese",
        0b00101 => "aesd",
        0b00110 => "aesmc",
        0b00111 => "aesimc",
        else => return false,
    };
    try vecs(w, m, &.{ bits(x, 4, 0), bits(x, 9, 5) }, 0, true);
    return true;
}

fn sha3reg(w: *Writer, x: u32) Error!bool {
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    const mm = bits(x, 20, 16);
    switch (bits(x, 14, 12)) {
        0, 1, 2 => |op| try w.print("{s} q{d}, s{d}, v{d}.4s", .{ ([3][]const u8{ "sha1c", "sha1p", "sha1m" })[op], d, n, mm }),
        3 => try vecs(w, "sha1su0", &.{ d, n, mm }, 2, true),
        4, 5 => |op| try w.print("{s} q{d}, q{d}, v{d}.4s", .{ if (op == 4) "sha256h" else "sha256h2", d, n, mm }),
        6 => try vecs(w, "sha256su1", &.{ d, n, mm }, 2, true),
        else => return false,
    }
    return true;
}

fn sha2reg(w: *Writer, x: u32) Error!bool {
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    switch (bits(x, 16, 12)) {
        0 => try w.print("sha1h s{d}, s{d}", .{ d, n }),
        1 => try vecs(w, "sha1su1", &.{ d, n }, 2, true),
        2 => try vecs(w, "sha256su0", &.{ d, n }, 2, true),
        else => return false,
    }
    return true;
}

/// Three registers of the same type, vector and scalar.
fn threeSame(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 15, 11);
    const regs = [_]u32{ bits(x, 4, 0), bits(x, 9, 5), bits(x, 20, 16) };
    if (opc >= 0x18) {
        // Floating point: bit 23 picks the variant, bit 22 the size.
        const a = size >> 1;
        const sz = size & 1;
        const table = [2][2][8]?[]const u8{
            .{ .{ "fmaxnm", "fmla", "fadd", "fmulx", "fcmeq", null, "fmax", "frecps" }, .{ "fminnm", "fmls", "fsub", null, null, null, "fmin", "frsqrts" } },
            .{ .{ "fmaxnmp", null, "faddp", "fmul", "fcmge", "facge", "fmaxp", "fdiv" }, .{ "fminnmp", null, "fabd", null, "fcmgt", "facgt", "fminp", null } },
        };
        const m = table[u][a][opc - 0x18] orelse return false;
        if (scalar) {
            // FMULX, FCMEQ, FRECPS, FRSQRTS, FCMGE, FACGE, FABD, FCMGT, FACGT.
            const ok = switch (opc - 0x18) {
                3 => u == 0 and a == 0,
                4 => true,
                5 => u == 1,
                7 => u == 0,
                2 => u == 1 and a == 1,
                else => false,
            };
            if (!ok) return false;
            try scal(w, m, &regs, 2 + sz);
            return true;
        }
        if (sz == 1 and !q) return false;
        try vecs(w, m, &regs, 2 + sz, q);
        return true;
    }
    if (opc == 0x03) {
        if (scalar) return false;
        const logic = [2][4][]const u8{ .{ "and", "bic", "orr", "orn" }, .{ "eor", "bsl", "bit", "bif" } };
        if (u == 0 and size == 2 and regs[1] == regs[2]) {
            try vecs(w, "mov", regs[0..2], 0, q);
            return true;
        }
        try vecs(w, logic[u][size], &regs, 0, q);
        return true;
    }
    const names3 = [2][0x18]?[]const u8{
        .{ "shadd", "sqadd", "srhadd", null, "shsub", "sqsub", "cmgt", "cmge", "sshl", "sqshl", "srshl", "sqrshl", "smax", "smin", "sabd", "saba", "add", "cmtst", "mla", "mul", "smaxp", "sminp", "sqdmulh", "addp" },
        .{ "uhadd", "uqadd", "urhadd", null, "uhsub", "uqsub", "cmhi", "cmhs", "ushl", "uqshl", "urshl", "uqrshl", "umax", "umin", "uabd", "uaba", "sub", "cmeq", "mls", "pmul", "umaxp", "uminp", "sqrdmulh", null },
    };
    const m = names3[u][opc] orelse return false;
    if (scalar) {
        // The saturating ops at any size; the rest on D only; SQDMULH and
        // SQRDMULH on H and S.
        switch (opc) {
            0x01, 0x05, 0x09, 0x0b => {},
            0x06, 0x07, 0x08, 0x0a, 0x10, 0x11 => if (size != 3) return false,
            0x16 => if (size == 0 or size == 3) return false,
            else => return false,
        }
        try scal(w, m, &regs, size);
        return true;
    }
    switch (opc) {
        // No 64-bit lanes.
        0x00, 0x02, 0x04, 0x0c, 0x0d, 0x0e, 0x0f, 0x12, 0x14, 0x15 => if (size == 3) return false,
        0x13 => if (if (u == 1) size != 0 else size == 3) return false,
        0x16 => if (size == 0 or size == 3) return false,
        else => {},
    }
    if (size == 3 and !q) return false;
    try vecs(w, m, &regs, size, q);
    return true;
}

/// Three registers of different types: long, wide and narrow.
fn threeDiff(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 15, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    const m = bits(x, 20, 16);
    if (scalar) {
        if (u == 1 or size == 0 or size == 3) return false;
        const name: []const u8 = switch (opc) {
            9 => "sqdmlal",
            11 => "sqdmlsl",
            13 => "sqdmull",
            else => return false,
        };
        try w.print("{s} ", .{name});
        try vreg(w, d, size + 1);
        try w.writeAll(", ");
        try vreg(w, n, size);
        try w.writeAll(", ");
        try vreg(w, m, size);
        return true;
    }
    const diff_names = [2][15]?[]const u8{
        .{ "saddl", "saddw", "ssubl", "ssubw", "addhn", "sabal", "subhn", "sabdl", "smlal", "sqdmlal", "smlsl", "sqdmlsl", "smull", "sqdmull", "pmull" },
        .{ "uaddl", "uaddw", "usubl", "usubw", "raddhn", "uabal", "rsubhn", "uabdl", "umlal", null, "umlsl", null, "umull", null, null },
    };
    if (opc == 15) return false;
    const name = diff_names[u][opc] orelse return false;
    if (opc == 14) {
        if (size == 1 or size == 2) return false;
    } else if (size == 3) return false;
    if ((opc == 9 or opc == 11 or opc == 13) and size == 0) return false;
    try w.print("{s}{s} ", .{ name, if (q) "2" else "" });
    const wide = struct {
        fn t(ww: *Writer, r: u32, s: u32) Error!void {
            if (s == 3) try ww.print("v{d}.1q", .{r}) else try vec(ww, r, s + 1, true);
        }
    };
    switch (opc) {
        1, 3 => {
            try wide.t(w, d, size);
            try w.writeAll(", ");
            try wide.t(w, n, size);
            try w.writeAll(", ");
            try vec(w, m, size, q);
        },
        4, 6 => {
            try vec(w, d, size, q);
            try w.writeAll(", ");
            try wide.t(w, n, size);
            try w.writeAll(", ");
            try wide.t(w, m, size);
        },
        else => {
            try wide.t(w, d, size);
            try w.writeAll(", ");
            try vec(w, n, size, q);
            try w.writeAll(", ");
            try vec(w, m, size, q);
        },
    }
    return true;
}

/// Two-register miscellaneous, vector and scalar.
fn twoMisc(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    // Floating point: opcode 01100-01111 with bit 23 set, and 10110-11111.
    if ((opc >= 0b01100 and opc <= 0b01111 and size >= 2) or opc >= 0b10110) {
        return twoMiscFp(w, x, scalar);
    }
    const Op = struct { m: []const u8, sizes: u4, zero: bool = false, narrow: bool = false, long: bool = false };
    const table = [2][20]?Op{
        .{
            .{ .m = "rev64", .sizes = 0b0111 },                .{ .m = "rev16", .sizes = 0b0001 },              .{ .m = "saddlp", .sizes = 0b0111, .long = true },
            .{ .m = "suqadd", .sizes = 0b1111 },               .{ .m = "cls", .sizes = 0b0111 },                .{ .m = "cnt", .sizes = 0b0001 },
            .{ .m = "sadalp", .sizes = 0b0111, .long = true }, .{ .m = "sqabs", .sizes = 0b1111 },              .{ .m = "cmgt", .sizes = 0b1111, .zero = true },
            .{ .m = "cmeq", .sizes = 0b1111, .zero = true },   .{ .m = "cmlt", .sizes = 0b1111, .zero = true }, .{ .m = "abs", .sizes = 0b1111 },
            null,                                              null,                                            null,
            null,                                              null,                                            null,
            .{ .m = "xtn", .sizes = 0b0111, .narrow = true },  null,
        },
        .{
            .{ .m = "rev32", .sizes = 0b0011 },                  null,                               .{ .m = "uaddlp", .sizes = 0b0111, .long = true },
            .{ .m = "usqadd", .sizes = 0b1111 },                 .{ .m = "clz", .sizes = 0b0111 },   .{ .m = "mvn", .sizes = 0b0011 },
            .{ .m = "uadalp", .sizes = 0b0111, .long = true },   .{ .m = "sqneg", .sizes = 0b1111 }, .{ .m = "cmge", .sizes = 0b1111, .zero = true },
            .{ .m = "cmle", .sizes = 0b1111, .zero = true },     null,                               .{ .m = "neg", .sizes = 0b1111 },
            null,                                                null,                               null,
            null,                                                null,                               null,
            .{ .m = "sqxtun", .sizes = 0b0111, .narrow = true }, .{ .m = "shll", .sizes = 0b0111 },
        },
    };
    var op: Op = if (opc < 20) (table[u][opc] orelse return false) else if (opc == 0b10100)
        (if (u == 0) Op{ .m = "sqxtn", .sizes = 0b0111, .narrow = true } else Op{ .m = "uqxtn", .sizes = 0b0111, .narrow = true })
    else
        return false;
    if (opc == 0b10100) {} else if (opc >= 20) return false;
    if (u == 1 and opc == 5 and size == 1) op.m = "rbit";
    if (op.sizes >> @intCast(size) & 1 == 0) return false;
    if (scalar) {
        // SUQADD/USQADD, SQABS/SQNEG, SQXTN/UQXTN/SQXTUN at any size; the
        // compares with zero, ABS and NEG on D.
        switch (opc) {
            3, 7 => {},
            8, 9, 10, 11 => if (size != 3) return false,
            0b10010 => if (u == 0) return false,
            0b10100 => {},
            else => return false,
        }
        if (op.narrow) {
            try scal(w, op.m, &.{d}, size);
            try w.writeAll(", ");
            try vreg(w, n, size + 1);
        } else {
            try scal(w, op.m, &.{ d, n }, size);
            if (op.zero) try w.writeAll(", #0");
        }
        return true;
    }
    if (op.narrow) {
        try w.print("{s}{s} ", .{ op.m, if (q) "2" else "" });
        try vec(w, d, size, q);
        try w.writeAll(", ");
        try vec(w, n, size + 1, true);
        return true;
    }
    if (opc == 0b10011) {
        // SHLL: the shift is the element size.
        try w.print("shll{s} ", .{if (q) "2" else ""});
        try vec(w, d, size + 1, true);
        try w.writeAll(", ");
        try vec(w, n, size, q);
        try w.print(", #{d}", .{@as(u32, 8) << @intCast(size)});
        return true;
    }
    if (size == 3 and !q) return false;
    if (op.long) {
        try w.print("{s} ", .{op.m});
        try vec(w, d, size + 1, q);
        try w.writeAll(", ");
        try vec(w, n, size, q);
        return true;
    }
    try vecs(w, op.m, &.{ d, n }, size, q);
    if (op.zero) try w.writeAll(", #0");
    return true;
}

fn twoMiscFp(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const a = bit(x, 23);
    const sz = bit(x, 22);
    const opc = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    // The narrowing and lengthening conversions (bit 23 clear).
    if (opc == 0b10110 or opc == 0b10111) {
        if (a != 0) return false;
        if (opc == 0b10110 and u == 1) {
            // FCVTXN: double to single only.
            if (sz == 0) return false;
            if (scalar) {
                try w.print("fcvtxn s{d}, d{d}", .{ d, n });
                return true;
            }
            try w.print("fcvtxn{s} ", .{if (q) "2" else ""});
            try vec(w, d, 2, q);
            try w.writeAll(", ");
            try vec(w, n, 3, true);
            return true;
        }
        if (scalar or u == 1) return false;
        const narrow = opc == 0b10110;
        try w.print("{s}{s} ", .{ if (narrow) "fcvtn" else "fcvtl", if (q) "2" else "" });
        if (narrow) {
            try vec(w, d, 1 + sz, q);
            try w.writeAll(", ");
            try vec(w, n, 2 + sz, true);
        } else {
            try vec(w, d, 2 + sz, true);
            try w.writeAll(", ");
            try vec(w, n, 1 + sz, q);
        }
        return true;
    }
    const Op = struct { m: []const u8, zero: bool = false, scalar_ok: bool = true, single: bool = false };
    // By U, a, opcode - 0b01100 (01100..11111).
    const t = [2][2][20]?Op{
        .{
            .{ null, null, null, null, null, null, null, null, null, null, null, null, .{ .m = "frintn", .scalar_ok = false }, .{ .m = "frintm", .scalar_ok = false }, .{ .m = "fcvtns" }, .{ .m = "fcvtms" }, .{ .m = "fcvtas" }, .{ .m = "scvtf" }, null, null },
            .{ .{ .m = "fcmgt", .zero = true }, .{ .m = "fcmeq", .zero = true }, .{ .m = "fcmlt", .zero = true }, .{ .m = "fabs", .scalar_ok = false }, null, null, null, null, null, null, null, null, .{ .m = "frintp", .scalar_ok = false }, .{ .m = "frintz", .scalar_ok = false }, .{ .m = "fcvtps" }, .{ .m = "fcvtzs" }, .{ .m = "urecpe", .scalar_ok = false, .single = true }, .{ .m = "frecpe" }, null, .{ .m = "frecpx" } },
        },
        .{
            .{ null, null, null, null, null, null, null, null, null, null, null, null, .{ .m = "frinta", .scalar_ok = false }, .{ .m = "frintx", .scalar_ok = false }, .{ .m = "fcvtnu" }, .{ .m = "fcvtmu" }, .{ .m = "fcvtau" }, .{ .m = "ucvtf" }, null, null },
            .{ .{ .m = "fcmge", .zero = true }, .{ .m = "fcmle", .zero = true }, null, .{ .m = "fneg", .scalar_ok = false }, null, null, null, null, null, null, null, null, null, .{ .m = "frinti", .scalar_ok = false }, .{ .m = "fcvtpu" }, .{ .m = "fcvtzu" }, .{ .m = "ursqrte", .scalar_ok = false, .single = true }, .{ .m = "frsqrte" }, null, .{ .m = "fsqrt", .scalar_ok = false } },
        },
    };
    if (opc < 0b01100) return false;
    const op = t[u][a][opc - 0b01100] orelse return false;
    if (std.mem.eql(u8, op.m, "frecpx") and !scalar) return false;
    if (scalar) {
        if (!op.scalar_ok) return false;
        try scal(w, op.m, &.{ d, n }, 2 + sz);
        if (op.zero) try w.writeAll(", #0.0");
        return true;
    }
    if (op.single and sz == 1) return false;
    if (sz == 1 and !q) return false;
    try vecs(w, op.m, &.{ d, n }, 2 + sz, q);
    if (op.zero) try w.writeAll(", #0.0");
    return true;
}

/// Across lanes: ADDV, the long add, the maxima and minima.
fn across(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    if (opc == 0b01100 or opc == 0b01111) {
        // FMAXNMV/FMINNMV, FMAXV/FMINV: on 4S only (U set).
        if (u == 0 or size & 1 != 0 or !q) return false;
        const min = size >> 1 == 1;
        try w.print("{s} s{d}, ", .{ if (opc == 0b01100) (if (min) "fminnmv" else "fmaxnmv") else (if (min) "fminv" else "fmaxv"), d });
        try vec(w, n, 2, true);
        return true;
    }
    const m: []const u8 = switch (opc) {
        0b00011 => if (u == 0) "saddlv" else "uaddlv",
        0b01010 => if (u == 0) "smaxv" else "umaxv",
        0b11010 => if (u == 0) "sminv" else "uminv",
        0b11011 => if (u == 0) "addv" else return false,
        else => return false,
    };
    if (size == 3 or (size == 2 and !q)) return false;
    try w.print("{s} ", .{m});
    try vreg(w, d, if (opc == 0b00011) size + 1 else size);
    try w.writeAll(", ");
    try vec(w, n, size, q);
    return true;
}

/// Scalar pairwise: ADDP on D, and the FP pairwise reductions.
fn pairwise(w: *Writer, x: u32) Error!bool {
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 16, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    if (u == 0) {
        if (opc != 0b11011 or size != 3) return false;
        try w.print("addp d{d}, ", .{d});
        try vec(w, n, 3, true);
        return true;
    }
    const a = size >> 1;
    const sz = size & 1;
    const m: []const u8 = switch (opc) {
        0b01100 => if (a == 0) "fmaxnmp" else "fminnmp",
        0b01101 => if (a == 0) "faddp" else return false,
        0b01111 => if (a == 0) "fmaxp" else "fminp",
        else => return false,
    };
    try w.print("{s} ", .{m});
    try vreg(w, d, 2 + sz);
    try w.writeAll(", ");
    try vec(w, n, 2 + sz, sz == 1);
    return true;
}

/// DUP, INS, SMOV, UMOV (and their MOV aliases).
fn copy(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const op = bit(x, 29);
    const imm5 = bits(x, 20, 16);
    const imm4 = bits(x, 14, 11);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    if (imm5 & 0xf == 0) return false;
    const size: u32 = @ctz(imm5);
    const index = imm5 >> @intCast(size + 1);
    if (scalar) {
        // DUP (element), scalar: capstone prints MOV.
        if (op != 0 or imm4 != 0) return false;
        try w.writeAll("mov ");
        try vreg(w, d, size);
        try w.writeAll(", ");
        try velem(w, n, size, index);
        return true;
    }
    if (op == 1) {
        // INS (element).
        if (!q) return false;
        try w.writeAll("mov ");
        try velem(w, d, size, index);
        try w.writeAll(", ");
        try velem(w, n, size, imm4 >> @intCast(size));
        return true;
    }
    switch (imm4) {
        0 => {
            if (size == 3 and !q) return false;
            try w.writeAll("dup ");
            try vec(w, d, size, q);
            try w.writeAll(", ");
            try velem(w, n, size, index);
        },
        1 => {
            if (size == 3 and !q) return false;
            try w.writeAll("dup ");
            try vec(w, d, size, q);
            try w.writeAll(", ");
            try gpr(w, n, size == 3, false);
        },
        3 => {
            if (!q) return false;
            try w.writeAll("mov ");
            try velem(w, d, size, index);
            try w.writeAll(", ");
            try gpr(w, n, size == 3, false);
        },
        5 => {
            if (size == 3 or (size == 2 and !q)) return false;
            try w.writeAll("smov ");
            try gpr(w, d, q, false);
            try w.writeAll(", ");
            try velem(w, n, size, index);
        },
        7 => {
            if (q != (size == 3)) return false;
            try w.writeAll(if (size >= 2) "mov " else "umov ");
            try gpr(w, d, q, false);
            try w.writeAll(", ");
            try velem(w, n, size, index);
        },
        else => return false,
    }
    return true;
}

fn regList(w: *Writer, first: u32, count: u32, size: u32, q: bool, elem: bool) Error!void {
    try w.writeByte('{');
    for (0..count) |i| {
        if (i != 0) try w.writeAll(", ");
        const r = (first + @as(u32, @intCast(i))) % 32;
        if (elem) try w.print("v{d}.{c}", .{ r, "bhsd"[size] }) else try vec(w, r, size, q);
    }
    try w.writeByte('}');
}

fn tableLookup(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    try w.print("{s} ", .{if (bit(x, 12) == 1) "tbx" else "tbl"});
    try vec(w, bits(x, 4, 0), 0, q);
    try w.writeAll(", ");
    try regList(w, bits(x, 9, 5), bits(x, 14, 13) + 1, 0, true, false);
    try w.writeAll(", ");
    try vec(w, bits(x, 20, 16), 0, q);
    return true;
}

fn permute(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    const size = bits(x, 23, 22);
    const m: []const u8 = switch (bits(x, 14, 12)) {
        1 => "uzp1",
        2 => "trn1",
        3 => "zip1",
        5 => "uzp2",
        6 => "trn2",
        7 => "zip2",
        else => return false,
    };
    if (size == 3 and !q) return false;
    try vecs(w, m, &.{ bits(x, 4, 0), bits(x, 9, 5), bits(x, 20, 16) }, size, q);
    return true;
}

fn extract(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    const pos = bits(x, 14, 11);
    if (!q and pos >= 8) return false;
    try vecs(w, "ext", &.{ bits(x, 4, 0), bits(x, 9, 5), bits(x, 20, 16) }, 0, q);
    try w.writeAll(", ");
    try uimm(w, pos);
    return true;
}

/// MOVI, MVNI, ORR, BIC (vector, immediate) and FMOV (vector, immediate).
fn modImm(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    const op = bit(x, 29);
    const cmode = bits(x, 15, 12);
    if (bit(x, 11) != 0) return false;
    const d = bits(x, 4, 0);
    const imm8: u32 = (bits(x, 18, 16) << 5) | bits(x, 9, 5);
    if (cmode == 0b1111) {
        if (op == 1 and !q) return false;
        try w.writeAll("fmov ");
        try vec(w, d, if (op == 1) 3 else 2, q);
        try w.writeAll(", ");
        try fpImm(w, imm8);
        return true;
    }
    if (cmode == 0b1110) {
        if (op == 0) {
            try w.writeAll("movi ");
            try vec(w, d, 0, q);
            try w.writeAll(", ");
            try uimm(w, imm8);
            return true;
        }
        var v: u64 = 0;
        for (0..8) |k| {
            if (imm8 >> @intCast(k) & 1 != 0) v |= @as(u64, 0xff) << @intCast(8 * k);
        }
        try w.writeAll("movi ");
        if (q) try w.print("v{d}.2d", .{d}) else try w.print("d{d}", .{d});
        // Capstone's "%#016llx": sixteen characters with the 0x, and none
        // for zero.
        if (v == 0) {
            try w.writeAll(", #0000000000000000");
        } else try w.print(", #0x{x:0>14}", .{v});
        return true;
    }
    const sixteen = cmode >> 2 == 0b10;
    const ones = cmode >> 1 == 0b110;
    const logic = cmode & 1 == 1 and !ones;
    const m: []const u8 = if (logic) (if (op == 0) "orr" else "bic") else (if (op == 0) "movi" else "mvni");
    try w.print("{s} ", .{m});
    try vec(w, d, if (sixteen) 1 else 2, q);
    try w.writeAll(", ");
    try uimm(w, imm8);
    if (ones) {
        try w.print(", msl #{d}", .{@as(u32, 8) << @intCast(cmode & 1)});
    } else {
        const amount = 8 * ((cmode >> 1) & (if (sixteen) @as(u32, 1) else 3));
        if (amount != 0) try w.print(", lsl #{d}", .{amount});
    }
    return true;
}

/// Shift by immediate, vector and scalar.
fn shiftImm(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const immh = bits(x, 22, 19);
    const immhb = bits(x, 22, 16);
    const opc = bits(x, 15, 11);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    const size: u32 = 31 - @clz(immh);
    const esize: u32 = @as(u32, 8) << @intCast(size);
    const right = 2 * esize - immhb;
    const left = immhb - esize;
    const Kind = enum { right, left, narrow, long, fixed };
    const Op = struct { m: []const u8, kind: Kind };
    const op: Op = switch (opc) {
        0b00000 => .{ .m = if (u == 0) "sshr" else "ushr", .kind = .right },
        0b00010 => .{ .m = if (u == 0) "ssra" else "usra", .kind = .right },
        0b00100 => .{ .m = if (u == 0) "srshr" else "urshr", .kind = .right },
        0b00110 => .{ .m = if (u == 0) "srsra" else "ursra", .kind = .right },
        0b01000 => if (u == 1) .{ .m = "sri", .kind = .right } else return false,
        0b01010 => .{ .m = if (u == 0) "shl" else "sli", .kind = .left },
        0b01100 => if (u == 1) .{ .m = "sqshlu", .kind = .left } else return false,
        0b01110 => .{ .m = if (u == 0) "sqshl" else "uqshl", .kind = .left },
        0b10000 => .{ .m = if (u == 0) "shrn" else "sqshrun", .kind = .narrow },
        0b10001 => .{ .m = if (u == 0) "rshrn" else "sqrshrun", .kind = .narrow },
        0b10010 => .{ .m = if (u == 0) "sqshrn" else "uqshrn", .kind = .narrow },
        0b10011 => .{ .m = if (u == 0) "sqrshrn" else "uqrshrn", .kind = .narrow },
        0b10100 => .{ .m = if (u == 0) "sshll" else "ushll", .kind = .long },
        0b11100 => .{ .m = if (u == 0) "scvtf" else "ucvtf", .kind = .fixed },
        0b11111 => .{ .m = if (u == 0) "fcvtzs" else "fcvtzu", .kind = .fixed },
        else => return false,
    };
    if (op.kind == .fixed) {
        // On S and D (H is ARMv8.2).
        if (size < 2) return false;
        if (scalar) {
            try scal(w, op.m, &.{ d, n }, size);
        } else {
            if (size == 3 and !q) return false;
            try vecs(w, op.m, &.{ d, n }, size, q);
        }
        try w.writeAll(", ");
        try uimm(w, right);
        return true;
    }
    if (op.kind == .narrow or op.kind == .long) {
        if (size == 3) return false;
        if (scalar) {
            if (op.kind == .long or (u == 0 and (opc == 0b10000 or opc == 0b10001))) return false;
            try scal(w, op.m, &.{d}, size);
            try w.writeAll(", ");
            try vreg(w, n, size + 1);
            try w.writeAll(", ");
            try uimm(w, right);
            return true;
        }
        try w.print("{s}{s} ", .{ op.m, if (q) "2" else "" });
        if (op.kind == .narrow) {
            try vec(w, d, size, q);
            try w.writeAll(", ");
            try vec(w, n, size + 1, true);
            try w.writeAll(", ");
            try uimm(w, right);
        } else {
            try vec(w, d, size + 1, true);
            try w.writeAll(", ");
            try vec(w, n, size, q);
            try w.writeAll(", ");
            try uimm(w, left);
        }
        return true;
    }
    if (scalar) {
        // The saturating left shifts at any size; the rest on D only.
        if (opc != 0b01100 and opc != 0b01110 and size != 3) return false;
        try scal(w, op.m, &.{ d, n }, size);
    } else {
        if (size == 3 and !q) return false;
        try vecs(w, op.m, &.{ d, n }, size, q);
    }
    try w.writeAll(", ");
    try uimm(w, if (op.kind == .right) right else left);
    return true;
}

/// By element (an indexed lane of Vm), vector and scalar.
fn byElement(w: *Writer, x: u32, scalar: bool) Error!bool {
    const q = bit(x, 30) == 1;
    const u = bit(x, 29);
    const size = bits(x, 23, 22);
    const opc = bits(x, 15, 12);
    const d = bits(x, 4, 0);
    const n = bits(x, 9, 5);
    const l = bit(x, 21);
    const mbit = bit(x, 20);
    const h = bit(x, 11);
    const fp = u == 0 and (opc == 1 or opc == 5 or opc == 9) or u == 1 and opc == 9;
    // The lane and Vm: H:L:M with Vm in v0-v15 for halfwords, H:L for
    // words, H for doublewords.
    var rm = bits(x, 19, 16);
    var index: u32 = 0;
    var esize: u32 = size;
    if (fp) {
        // FP: S (size 10) and D (11); H (00) is ARMv8.2.
        if (size < 2) return false;
        esize = size;
        if (size == 3) {
            if (l != 0 or (!q and !scalar)) return false;
            index = h;
        } else index = (h << 1) | l;
        rm |= mbit << 4;
    } else switch (size) {
        1 => index = (h << 2) | (l << 1) | mbit,
        2 => {
            index = (h << 1) | l;
            rm |= mbit << 4;
        },
        else => return false,
    }
    const Op = struct { m: []const u8, long: bool = false };
    const op: Op = if (u == 0) switch (opc) {
        1 => .{ .m = "fmla" },
        5 => .{ .m = "fmls" },
        9 => .{ .m = "fmul" },
        2 => .{ .m = "smlal", .long = true },
        3 => .{ .m = "sqdmlal", .long = true },
        6 => .{ .m = "smlsl", .long = true },
        7 => .{ .m = "sqdmlsl", .long = true },
        8 => .{ .m = "mul" },
        10 => .{ .m = "smull", .long = true },
        11 => .{ .m = "sqdmull", .long = true },
        12 => .{ .m = "sqdmulh" },
        13 => .{ .m = "sqrdmulh" },
        else => return false,
    } else switch (opc) {
        0 => .{ .m = "mla" },
        2 => .{ .m = "umlal", .long = true },
        4 => .{ .m = "mls" },
        6 => .{ .m = "umlsl", .long = true },
        9 => .{ .m = "fmulx" },
        10 => .{ .m = "umull", .long = true },
        else => return false,
    };
    if (scalar) {
        // FP, and the saturating doubling ones.
        const ok = fp or opc == 3 or opc == 7 or opc == 11 or opc == 12 or opc == 13;
        if (!ok or u == 1 and !fp) return false;
        try w.print("{s} ", .{op.m});
        try vreg(w, d, if (op.long) esize + 1 else esize);
        try w.writeAll(", ");
        try vreg(w, n, esize);
        try w.writeAll(", ");
        try velem(w, rm, esize, index);
        return true;
    }
    if (op.long) {
        try w.print("{s}{s} ", .{ op.m, if (q) "2" else "" });
        try vec(w, d, esize + 1, true);
        try w.writeAll(", ");
        try vec(w, n, esize, q);
    } else {
        try w.print("{s} ", .{op.m});
        try vec(w, d, esize, q);
        try w.writeAll(", ");
        try vec(w, n, esize, q);
    }
    try w.writeAll(", ");
    try velem(w, rm, esize, index);
    return true;
}

/// LD1-LD4/ST1-ST4, multiple and single structures, and LD1R-LD4R.
fn structure(w: *Writer, x: u32) Error!bool {
    const q = bit(x, 30) == 1;
    const l = bit(x, 22) == 1;
    const post = bit(x, 23) == 1;
    const rm = bits(x, 20, 16);
    const rn = bits(x, 9, 5);
    const rt = bits(x, 4, 0);
    const size = bits(x, 11, 10);
    if (!post and rm != 0) return false;
    var bytes: u32 = 0;
    if (bit(x, 24) == 0) {
        // Multiple structures.
        if (bit(x, 21) != 0) return false;
        const Form = struct { selem: u32, regs: u32 };
        const form: Form = switch (bits(x, 15, 12)) {
            0b0000 => .{ .selem = 4, .regs = 4 },
            0b0010 => .{ .selem = 1, .regs = 4 },
            0b0100 => .{ .selem = 3, .regs = 3 },
            0b0110 => .{ .selem = 1, .regs = 3 },
            0b0111 => .{ .selem = 1, .regs = 1 },
            0b1000 => .{ .selem = 2, .regs = 2 },
            0b1010 => .{ .selem = 1, .regs = 2 },
            else => return false,
        };
        if (size == 3 and !q and form.selem != 1) return false;
        try w.print("{s}{d} ", .{ if (l) "ld" else "st", form.selem });
        try regList(w, rt, form.regs, size, q, false);
        bytes = form.regs * (if (q) @as(u32, 16) else 8);
    } else {
        // Single structure, or replicate.
        const opcode = bits(x, 15, 13);
        const s = bit(x, 12);
        const r = bit(x, 21);
        const selem = ((opcode & 1) << 1 | r) + 1;
        if (opcode >= 6) {
            if (!l or s != 0) return false;
            try w.print("ld{d}r ", .{selem});
            try regList(w, rt, selem, size, q, false);
            bytes = selem << @intCast(size);
        } else {
            var esize: u32 = undefined;
            var index: u32 = undefined;
            switch (opcode >> 1) {
                0 => {
                    esize = 0;
                    index = (@as(u32, @intFromBool(q)) << 3) | (s << 2) | size;
                },
                1 => {
                    if (size & 1 != 0) return false;
                    esize = 1;
                    index = (@as(u32, @intFromBool(q)) << 2) | (s << 1) | (size >> 1);
                },
                else => {
                    if (size == 0) {
                        esize = 2;
                        index = (@as(u32, @intFromBool(q)) << 1) | s;
                    } else if (size == 1 and s == 0) {
                        esize = 3;
                        index = @intFromBool(q);
                    } else return false;
                },
            }
            try w.print("{s}{d} ", .{ if (l) "ld" else "st", selem });
            try regList(w, rt, selem, esize, q, true);
            try w.writeByte('[');
            try lane(w, index);
            try w.writeByte(']');
            bytes = selem << @intCast(esize);
        }
    }
    try w.writeAll(", ");
    try base(w, rn);
    try w.writeByte(']');
    if (post) {
        if (rm == 31) try w.print(", #{d}", .{bytes}) else {
            try w.writeAll(", ");
            try gpr(w, rm, true, false);
        }
    }
    return true;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn expectDis(x: u32, pc: u64, want: []const u8) !void {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try testing.expect(try format(&w, x, pc));
    try testing.expectEqualStrings(want, w.buffered());
}

test "a few of each class, as capstone prints them" {
    try expectDis(0x91004020, 0x1000, "add x0, x1, #0x10");
    try expectDis(0xd2a24680, 0x1000, "mov x0, #0x12340000");
    try expectDis(0x92800000, 0x1000, "mov x0, #-1");
    try expectDis(0xf9400420, 0x1000, "ldr x0, [x1, #8]");
    try expectDis(0xa9bf7bfd, 0x1000, "stp x29, x30, [sp, #-0x10]!");
    try expectDis(0x54000041, 0x1044, "b.ne #0x104c");
    try expectDis(0xd65f03c0, 0x1000, "ret");
    try expectDis(0xd5381000, 0x1000, "mrs x0, sctlr_el1");
    try expectDis(0xd508871f, 0x1000, "tlbi vmalle1");
    try expectDis(0xd503201f, 0x1000, "nop");
    try expectDis(0x1ac24020, 0x1000, "crc32b w0, w1, w2");
    try expectDis(0x1e2e1000, 0x1000, "fmov s0, #1.00000000");
    try expectDis(0x9a9f17e0, 0x1000, "cset x0, eq");
    // Advanced SIMD and the structures.
    try expectDis(0x4ea28420, 0x1000, "add v0.4s, v1.4s, v2.4s");
    try expectDis(0x4ea11c20, 0x1000, "mov v0.16b, v1.16b");
    try expectDis(0x0e143c20, 0x1000, "mov w0, v1.s[2]");
    try expectDis(0x4c40a000, 0x1000, "ld1 {v0.16b, v1.16b}, [x0]");
    try expectDis(0x6e035ccc, 0x1000, "mov v12.b[1], v6.b[0xb]");
    try expectDis(0x6f01e490, 0x1000, "movi v16.2d, #0x00ff0000ff0000");
    try expectDis(0x4e284820, 0x1000, "aese v0.16b, v1.16b");
}

test "an unknown encoding prints nothing" {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try testing.expect(!try format(&w, 0, 0));
    try testing.expectEqual(0, w.buffered().len);
}
