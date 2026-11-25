//! An x86 disassembler (PLAN.md M14, X86-1) for 16-, 32- and 64-bit code,
//! in the Intel syntax capstone 5 prints, word for word: its sized memory
//! operands (`dword ptr`, `xword ptr` for 80 bits, a bare `ptr` or none
//! where it has no size), segment overrides as `cs:[...]`, `riz` for a
//! SIB with no index, branch targets as absolute addresses, the prefixes
//! it names (lock, rep/repe/repne, bnd, xacquire/xrelease), and its
//! immediates: decimal up to 9 and hex beyond, negative when the encoding
//! was sign-extended, but masked to the operand size for the logical
//! operations and MOV. tools/x86_disas_diff.py holds it to capstone. What
//! capstone prints differently from the hardware -- its idea of UD1's
//! length, a 16-bit branch target it does not wrap, CR1 -- and what it
//! prints oddly is left undecoded (`format` returns false) rather than
//! printed some other way.

const std = @import("std");
const Writer = std.Io.Writer;
const Error = Writer.Error;

const decode = @import("decode.zig");
const Insn = decode.Insn;
const Mode = decode.Mode;
const Reg = decode.Reg;
const Op = decode.Op;
const Operand = decode.Operand;
const Mem = decode.Mem;
const Imm = decode.Imm;

const cc = [16][]const u8{ "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g" };
const fcc = [8][]const u8{ "b", "e", "be", "u", "nb", "ne", "nbe", "nu" };

/// Disassemble `insn`, decoded from `code` (its bytes, at least `insn.len`
/// of them) at `pc`. False if it is one capstone would not print as this
/// module does; nothing is written then.
pub fn format(w: *Writer, insn: *const Insn, code: []const u8, pc: u64) Error!bool {
    var buf: [160]u8 = undefined;
    var b: Writer = .fixed(&buf);
    const ok = text(&b, insn, prefixBytes(insn, code), pc) catch return false;
    if (!ok) return false;
    try w.writeAll(std.mem.trimEnd(u8, b.buffered(), " "));
    return true;
}

/// A listing of `code` at `at`: a line per instruction with its bytes;
/// what does not decode as `.byte`.
pub fn listing(w: *Writer, code: []const u8, at: u64, mode: Mode) Error!void {
    var off: usize = 0;
    while (off < code.len) {
        off += try line(w, code[off..], at +% off, mode);
    }
}

/// As `listing`, but one instruction at the start of each `stride`-byte
/// slot, whatever its length: for holding single instructions, which a
/// stream would lose sync on, to another disassembler.
pub fn listingStride(w: *Writer, code: []const u8, at: u64, mode: Mode, stride: usize) Error!void {
    var off: usize = 0;
    while (off < code.len) : (off += stride) {
        _ = try line(w, code[off..@min(code.len, off + stride)], at +% off, mode);
    }
}

fn line(w: *Writer, code: []const u8, pc: u64, mode: Mode) Error!usize {
    try w.print("{x:0>8}:  ", .{pc});
    if (decode.decode(mode, code)) |insn| {
        var buf: [160]u8 = undefined;
        var b: Writer = .fixed(&buf);
        if (try format(&b, &insn, code, pc)) {
            for (code[0..insn.len]) |c| try w.print("{x:0>2}", .{c});
            try w.splatByteAll(' ', 3 + 2 * (15 - @as(usize, insn.len)));
            try w.print("{s}\n", .{b.buffered()});
            return insn.len;
        }
    } else |_| {}
    try w.print("{x:0>2}{s}.byte 0x{x:0>2}\n", .{ code[0], " " ** 31, code[0] });
    return 1;
}

/// The legacy prefixes and REX bytes before the opcode.
fn prefixBytes(i: *const Insn, code: []const u8) []const u8 {
    var n: usize = 0;
    while (n < i.len) : (n += 1) switch (code[n]) {
        0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67 => {},
        0x40...0x4f => if (i.mode != .m64) break,
        else => break,
    };
    return code[0..n];
}

fn text(w: *Writer, i: *const Insn, pfx: []const u8, pc: u64) Error!bool {
    if (!printable(i)) return false;
    const ops = i.operands();

    // The prefixes capstone names. Of F0, F2 and F3 it keeps the last. An
    // F2 or F3 that is the first byte and is followed by F0, or by XCHG's
    // opcode, is xacquire or xrelease.
    var last: u8 = 0;
    for (pfx) |b| if (b == 0xf0 or b == 0xf2 or b == 0xf3) {
        last = b;
    };
    const hle: u8 = if (pfx.len > 0 and (pfx[0] == 0xf2 or pfx[0] == 0xf3)) pfx[0] else 0;
    const after: u8 = if (pfx.len > 1) pfx[1] else i.opcode;
    const string = switch (i.op) {
        .movs, .cmps, .stos, .lods, .scas, .ins, .outs => true,
        else => false,
    };
    if (i.lock) {
        // A LOCK that a later F2/F3 hides, capstone prints without it.
        if (last != 0xf0) return false;
        if (hle != 0 and after == 0xf0) try w.writeAll(if (hle == 0xf2) "xacquire " else "xrelease ");
        try w.writeAll("lock ");
    } else if (string) {
        const cmp = i.op == .cmps or i.op == .scas;
        switch (i.rep) {
            .rep => try w.writeAll(if (cmp) "repe " else "rep "),
            // Not on MOVSD, which capstone would take for SSE's.
            .repne => if (!(i.op == .movs and ops[0].mem.size == .dword)) try w.writeAll("repne "),
            .none => {},
        }
    } else if (i.op == .xchg and i.map == .one and hle != 0 and pfx.len == 1 and ops[0] == .mem) {
        try w.writeAll(if (hle == 0xf2) "xacquire " else "xrelease ");
    } else if (i.rep == .repne and (isBranch(i.op) or ((i.op == .call_far or i.op == .jmp_far) and ops[0] == .mem and i.osize == 32))) {
        try w.writeAll("bnd ");
    } else if (i.rep == .rep and i.op == .ret and i.map == .one) {
        try w.writeAll("repz ");
    }
    // CET's no-track hint: a DS override on a near call or jump.
    if ((i.op == .call or i.op == .jmp or ((i.op == .call_far or i.op == .jmp_far) and ops[0] == .mem and i.osize == 32)) and i.seg == .ds)
        try w.writeAll("notrack ");

    // CMPccPS and friends: the predicate in the name when it is one of SSE's
    // eight, with the immediate gone.
    var nops = ops.len;
    switch (i.op) {
        .cmpps, .cmppd, .cmpss, .cmpsd => {
            const p = ops[2].imm.value;
            if (p < 8) {
                const preds = [8][]const u8{ "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord" };
                try w.print("cmp{s}{s}", .{ preds[p], @tagName(i.op)[3..] });
                nops = 2;
            } else try mnemonic(w, i);
        },
        else => try mnemonic(w, i),
    }
    if (ops.len == 0) return true;
    try w.writeByte(' ');
    switch (i.op) {
        .call_far, .jmp_far => if (ops[0] == .far) {
            const f = ops[0].far;
            try imm(w, f.seg);
            try w.writeAll(if (i.op == .jmp_far) ":" else ", ");
            try imm(w, f.off);
            return true;
        },
        else => {},
    }
    // x87's register forms: capstone leaves out the ST(0) of D8's, of
    // FUCOMI/FCOMI and of the pops, but not DC's or FCMOVcc's.
    var skip: ?usize = null;
    if (i.map == .one and i.opcode >= 0xd8 and i.opcode <= 0xdf and ops.len == 2 and ops[1] == .reg) {
        switch (i.opcode) {
            0xd8, 0xdf => skip = 0,
            0xdb => if (i.op != .fcmovcc) {
                skip = 0;
            },
            0xde => skip = 1,
            else => {},
        }
    }
    // RCL by 1 of memory: capstone leaves the 1 out.
    if (i.op == .rcl and ops[0] == .mem and ops[1] == .imm and ops[1].imm.enc == 0) skip = 1;
    var first = true;
    for (ops[0..nops], 0..) |o, n| {
        if (skip == n) continue;
        if (!first) try w.writeAll(", ");
        first = false;
        try operand(w, i, o, pc);
    }
    // 0F 19's register form: capstone prints ModRM.reg too.
    if (i.map == .x0f and i.opcode == 0x19 and ops[0] == .reg) {
        const r: u4 = @intCast(((i.modrm.? >> 3) & 7) | ((i.rex & 4) << 1));
        try w.writeAll(", ");
        try regName(w, Reg.gpr(i.osize, r, true));
    }
    return true;
}

fn isBranch(op: Op) bool {
    return switch (op) {
        .call, .jmp, .ret, .ret_far, .jcc, .jcxz => true,
        else => false,
    };
}

/// Whether capstone prints `i` as this module would.
fn printable(i: *const Insn) bool {
    const m = i.modrm orelse 0;
    // Capstone takes 66 on a near branch in long mode as rel16 (as AMD
    // does; Intel and QEMU ignore it), and gets the target of a rel16/32
    // JMP or Jcc whose operand or address size is not the mode's wrong.
    switch (i.op) {
        .jcc, .jmp, .call, .ret, .loop, .loope, .loopne, .jcxz => if (i.opsize and i.mode == .m64) return false,
        else => {},
    }
    if ((i.op == .jcc or i.op == .jmp) and (i.opsize or i.adsize) and i.mode != .m64 and i.ops[0] == .rel and
        (i.map != .one or i.opcode == 0xe9)) return false;
    switch (i.map) {
        .one => switch (i.op) {
            // Where REX.W and 66 meet, capstone lets 66 win in these.
            .push, .pop => if (i.opsize and i.rexW() and i.ops[0] != .reg) return false,
            .pushf, .popf, .in, .out, .ins, .outs => if (i.opsize and i.rexW()) return false,
            .pause => if (i.opsize or i.rexW() or (i.adsize and i.mode != .m64)) return false,
            .jcxz => if (i.adsize and i.rexW()) return false,
            // 66 F3 90 is not PAUSE to capstone, with REX.B or not.
            .xchg => if (i.opcode == 0x90 and i.opsize and i.rep == .rep) return false,
            .mov => if (i.opcode >= 0xa0 and i.opcode <= 0xa3 and i.adsize and i.opsize and i.rexW()) return false,
            // Capstone has no MOVSXD with a 67.
            .movsxd => if (i.adsize and !i.rexW()) return false,
            else => {},
        },
        else => {
            // Capstone's choice among 66 and F2/F3 when both are there
            // depends on their order and on what lies between.
            if (i.opsize and i.rep != .none) return false;
            // In 16-bit code capstone takes no 66 as a mandatory prefix.
            if (mandatory(i.op) and i.opsize and i.mode == .m16) return false;
            // Outside long mode it rejects some F2/F3 and 67 pairs, and in
            // 16-bit code lets an F2/F3 size the operation.
            if (i.mode != .m64 and i.rep != .none and i.adsize) return false;
            if (i.mode == .m16 and i.rep != .none and !mandatory(i.op)) return false;
            switch (i.op) {
                .lfence, .mfence, .sfence => if (m & 7 != 0) return false,
                // F3 0F 09 is WBNOINVD to capstone.
                .wbinvd => if (i.rep == .rep) return false,
                .rdrand, .rdseed => if (i.rep != .none) return false,
                .movbe => if (i.opsize and i.rexW()) return false,
                .bsf, .bsr => if (i.rep == .repne or (i.opsize and i.rexW())) return false,
                // 0F 0D's and 0F 1A-1E's hint NOPs, which capstone makes
                // MPX's, CET's and CLDEMOTE or rejects.
                .nop => if ((i.opcode == 0x18 and ((i.mode == .m16 and i.opsize) or (m >= 0xc0 and m & 0x20 == 0))) or i.opcode == 0x0d or (i.opcode >= 0x1a and i.opcode <= 0x1c) or
                    ((i.opcode == 0x1d or i.opcode == 0x1e) and m >= 0xc0)) return false,
                else => {},
            }
        },
    }
    return true;
}

/// Whether a prefix of 66, F2 or F3 chose the instruction.
fn mandatory(op: Op) bool {
    return switch (op) {
        .popcnt, .tzcnt, .lzcnt, .endbr32, .endbr64 => true,
        else => @intFromEnum(op) >= @intFromEnum(Op.movups),
    };
}

fn suffix(bits: u8) []const u8 {
    return switch (bits) {
        8 => "b",
        16 => "w",
        32 => "d",
        else => "q",
    };
}

fn mnemonic(w: *Writer, i: *const Insn) Error!void {
    const ops = i.operands();
    switch (i.op) {
        .jcc => return w.print("j{s}", .{cc[i.cond]}),
        .setcc => return w.print("set{s}", .{cc[i.cond]}),
        .cmovcc => return w.print("cmov{s}", .{cc[i.cond]}),
        .fcmovcc => return w.print("fcmov{s}", .{fcc[i.cond & 7]}),
        .movs, .cmps, .stos, .lods, .scas, .ins, .outs => {
            // Sized by the memory operand.
            var bits: u8 = 8;
            for (ops) |o| if (o == .mem) {
                bits = switch (o.mem.size) {
                    .byte => 8,
                    .word => 16,
                    .dword => 32,
                    else => 64,
                };
            };
            return w.print("{s}{s}", .{ @tagName(i.op), suffix(bits) });
        },
        // Capstone's 16-bit names are the 32-bit ones.
        .cbw => return w.writeAll(if (i.mode == .m16) "cwde" else switch (i.osize) {
            16 => "cbw",
            32 => "cwde",
            else => "cdqe",
        }),
        .cwd => return w.writeAll(if (i.mode == .m16) "cdq" else switch (i.osize) {
            16 => "cwd",
            32 => "cdq",
            else => "cqo",
        }),
        .pushf, .popf => return w.print("{s}{s}", .{ @tagName(i.op), switch (i.osize) {
            16 => "",
            32 => "d",
            else => "q",
        } }),
        .pusha, .popa => return w.print("{s}{s}", .{ @tagName(i.op), if (i.osize == 16) "w" else "l" }),
        .iret => return w.writeAll(switch (i.osize) {
            16 => "iret",
            32 => "iretd",
            else => "iretq",
        }),
        .ret_far => return w.writeAll(if (i.osize == 64) "retfq" else "retf"),
        // An indirect far branch at 32 bits is `call ptr [m]`, else lcall.
        .call_far => return w.writeAll(if (ops[0] == .mem and i.osize == 32) "call" else "lcall"),
        .jmp_far => return w.writeAll(if (ops[0] == .mem and i.osize == 32) "jmp" else "ljmp"),
        .sysret, .sysexit => return w.print("{s}{s}", .{ @tagName(i.op), if (i.rexW()) "q" else "" }),
        .movd => return w.writeAll(if (i.rexW()) "movq" else "movd"),
        .jcxz => return w.writeAll(switch (i.asize) {
            16 => "jcxz",
            32 => "jecxz",
            else => "jrcxz",
        }),
        .xlat => return w.writeAll("xlatb"),
        .fucomip => return w.writeAll("fucompi"),
        .feni => return w.writeAll("feni8087_nop"),
        .fdisi => return w.writeAll("fdisi8087_nop"),
        .fstp => return w.writeAll(if (i.opcode == 0xd9 and ops[0] == .reg) "fstpnce" else "fstp"),
        .fcomip => return w.writeAll("fcompi"),
        .mov => {
            // A 64-bit immediate or moffs is movabs.
            if (ops.len == 2 and ops[1] == .imm and ops[1].imm.enc == 8) return w.writeAll("movabs");
            if (i.map == .one and i.opcode >= 0xa0 and i.opcode <= 0xa3 and i.mode == .m64) {
                // So capstone has it, with a 67 on the byte forms too.
                const byte = i.opcode & 1 == 0;
                if (i.asize == 64 or (byte and (i.rexW() or i.opsize))) return w.writeAll("movabs");
            }
            return w.writeAll("mov");
        },
        else => return w.writeAll(@tagName(i.op)),
    }
}

fn regName(w: *Writer, r: Reg) Error!void {
    switch (r) {
        .st0, .st1, .st2, .st3, .st4, .st5, .st6, .st7 => try w.print("st({d})", .{r.num() & 7}),
        else => try w.writeAll(@tagName(r)),
    }
}

/// Capstone's immediate: decimal up to 9, hex beyond, with a minus sign.
fn imm(w: *Writer, v: i64) Error!void {
    if (v >= 0) {
        if (v > 9) try w.print("0x{x}", .{v}) else try w.print("{d}", .{v});
    } else if (v == std.math.minInt(i64)) {
        try w.writeAll("0x8000000000000000");
    } else {
        const m: u64 = @intCast(-v);
        if (m > 9) try w.print("-0x{x}", .{m}) else try w.print("-{d}", .{m});
    }
}

fn hexOrDec(w: *Writer, v: u64) Error!void {
    if (v > 9) try w.print("0x{x}", .{v}) else try w.print("{d}", .{v});
}

fn sext(v: u64, bytes: u8) i64 {
    if (bytes >= 8) return @bitCast(v);
    const sh: u6 = @intCast(64 - 8 * @as(u32, bytes));
    return @as(i64, @bitCast(v << sh)) >> sh;
}

/// Operations whose immediates capstone prints unsigned at their size.
fn positive(op: Op) bool {
    return switch (op) {
        .@"and", .@"or", .xor, .mov => true,
        else => false,
    };
}

fn immOperand(w: *Writer, i: *const Insn, x: Imm) Error!void {
    // Sign-extended encodings print signed; the rest unsigned.
    const v: i64 = if (x.enc != 0 and x.enc < x.size) sext(x.value, x.size) else if (x.size >= 8) @bitCast(x.value) else @intCast(x.value);
    if (v < 0 and positive(i.op)) {
        var size: u8 = x.size;
        const ops = i.operands();
        if (ops.len > 0) switch (ops[0]) {
            .reg => |r| if (r.bits() != 0) {
                size = r.bits() / 8;
            },
            else => {},
        };
        const u: u64 = @bitCast(v);
        return hexOrDec(w, if (size >= 8) u else u & ((@as(u64, 1) << @intCast(8 * @as(u32, size))) - 1));
    }
    return imm(w, v);
}

fn memSize(w: *Writer, i: *const Insn, m: Mem) Error!void {
    // Capstone's own sizes.
    if (i.op == .comisd) return w.writeAll("xmmword ptr ");
    if (i.op == .fxsave64 or i.op == .fxrstor64) return w.writeAll("ptr ");
    if (i.op == .nop and i.opcode != 0x1f and i.rexW()) return w.writeAll(if (i.opsize) "word ptr " else "dword ptr ");
    if (i.op == .nop and i.opcode == 0x18 and i.mode == .m16) return w.writeAll("dword ptr ");
    try w.writeAll(switch (m.size) {
        .byte => "byte ptr ",
        .word => "word ptr ",
        .dword => "dword ptr ",
        .qword => "qword ptr ",
        .tbyte => "xword ptr ",
        .bcd => "tbyte ptr ",
        .xmmword => "xmmword ptr ",
        .far => if ((i.op == .call_far or i.op == .jmp_far) and i.osize != 32) "" else "ptr ",
        .fpstate => "dword ptr ",
        .none, .desc, .env, .fx => "",
    });
}

fn memOperand(w: *Writer, i: *const Insn, m: Mem) Error!void {
    try memSize(w, i, m);
    const dest = switch (i.op) {
        .movs, .cmps, .stos, .scas, .ins => m.base != null and m.base.?.num() == 7,
        else => false,
    };
    if (dest) {
        // A string destination's ES, which no prefix overrides and capstone
        // prints outside long mode.
        if (i.mode != .m64) try w.writeAll("es:");
    } else if (i.seg) |s| {
        try w.print("{s}:", .{@tagName(s)});
    }
    try w.writeByte('[');
    var any = false;
    if (m.base) |r| {
        try regName(w, r);
        any = true;
    }
    if (m.index) |r| {
        if (any) try w.writeAll(" + ");
        try regName(w, r);
        if (m.scale != 1) try w.print("*{d}", .{m.scale});
        any = true;
    } else if (m.sib_no_index and i.asize == 64 and (m.scale != 1 or (m.base != null and m.base.?.num() & 7 != 4))) {
        // Capstone's riz, but for [rsp] and [r12], and never an eiz.
        if (any) try w.writeAll(" + ");
        try w.writeAll("riz");
        if (m.scale != 1) try w.print("*{d}", .{m.scale});
        any = true;
    }
    if (!any) {
        // An absolute address: a negative displacement at the mode's size.
        const u: u64 = @bitCast(m.disp);
        const bits: u8 = switch (i.mode) {
            .m16 => 16,
            .m32 => 32,
            .m64 => 64,
        };
        try hexOrDec(w, if (bits == 64 or m.disp >= 0) u else u & ((@as(u64, 1) << @intCast(bits)) - 1));
    } else if (m.disp > 0) {
        try w.writeAll(" + ");
        try imm(w, m.disp);
    } else if (m.disp < 0) {
        try w.writeAll(" - ");
        try imm(w, -m.disp);
    }
    try w.writeByte(']');
}

fn operand(w: *Writer, i: *const Insn, o: Operand, pc: u64) Error!void {
    switch (o) {
        .none => {},
        .reg => |r| try regName(w, r),
        .mem => |m| try memOperand(w, i, m),
        .imm => |x| if (i.op == .enter or (i.op == .ret_far and i.osize == 64) or
            (i.op == .@"test" and i.opcode == 0xf6 and (i.modrm.? >> 3) & 7 == 1))
        {
            // ENTER's two, RETFQ's and F6 /1's print signed at their size.
            try imm(w, sext(x.value, x.enc));
        } else try immOperand(w, i, x),
        .rel => |r| {
            var t = pc +% i.len +% @as(u64, @bitCast(r));
            if (i.mode != .m64) t &= 0xffff_ffff;
            try hexOrDec(w, t);
        },
        .far => |f| try w.print("0x{x}:0x{x}", .{ f.seg, f.off }),
    }
}

test "a few lines as capstone prints them" {
    var buf: [128]u8 = undefined;
    const cases = [_]struct { m: Mode, code: []const u8, s: []const u8 }{
        .{ .m = .m64, .code = &.{ 0x48, 0x83, 0xe0, 0xff }, .s = "and rax, 0xffffffffffffffff" },
        .{ .m = .m64, .code = &.{ 0x83, 0xc0, 0xff }, .s = "add eax, -1" },
        .{ .m = .m64, .code = &.{ 0x8b, 0x05, 0xff, 0xff, 0xff, 0xff }, .s = "mov eax, dword ptr [rip - 1]" },
        .{ .m = .m64, .code = &.{ 0xf3, 0xa4 }, .s = "rep movsb byte ptr [rdi], byte ptr [rsi]" },
        .{ .m = .m32, .code = &.{0xa4}, .s = "movsb byte ptr es:[edi], byte ptr [esi]" },
        .{ .m = .m16, .code = &.{ 0x8b, 0x42, 0x80 }, .s = "mov ax, word ptr [bp + si - 0x80]" },
        .{ .m = .m64, .code = &.{ 0x8b, 0x0c, 0x64 }, .s = "mov ecx, dword ptr [rsp + riz*2]" },
        .{ .m = .m64, .code = &.{ 0x8b, 0x44, 0x25, 0x00 }, .s = "mov eax, dword ptr [rbp + riz]" },
        .{ .m = .m64, .code = &.{ 0xf2, 0xf0, 0x01, 0x00 }, .s = "xacquire lock add dword ptr [rax], eax" },
        .{ .m = .m64, .code = &.{ 0x3e, 0xff, 0xe0 }, .s = "notrack jmp rax" },
        .{ .m = .m64, .code = &.{ 0xf2, 0xc3 }, .s = "bnd ret" },
        .{ .m = .m64, .code = &.{ 0xd8, 0xc1 }, .s = "fadd st(1)" },
        .{ .m = .m64, .code = &.{ 0xdc, 0xc1 }, .s = "fadd st(1), st(0)" },
        .{ .m = .m64, .code = &.{ 0xdb, 0x28 }, .s = "fld xword ptr [rax]" },
        .{ .m = .m64, .code = &.{ 0x0f, 0xc2, 0xc1, 0x01 }, .s = "cmpltps xmm0, xmm1" },
        .{ .m = .m64, .code = &.{ 0x48, 0x0f, 0x7e, 0xc0 }, .s = "movq rax, mm0" },
        .{ .m = .m64, .code = &.{ 0xc8, 0x05, 0x27, 0xc0 }, .s = "enter 0x2705, -0x40" },
        .{ .m = .m32, .code = &.{ 0xff, 0x18 }, .s = "call ptr [eax]" },
        .{ .m = .m32, .code = &.{ 0x66, 0xff, 0x18 }, .s = "lcall [eax]" },
        .{ .m = .m32, .code = &.{ 0xea, 0, 0, 0, 0, 0x10, 0 }, .s = "ljmp 0x10:0" },
        .{ .m = .m16, .code = &.{ 0xe9, 0x00, 0x80 }, .s = "jmp 0xffff9003" },
        .{ .m = .m16, .code = &.{ 0x98 }, .s = "cwde" },
    };
    for (cases) |c| {
        var w: Writer = .fixed(&buf);
        const insn = try decode.decode(c.m, c.code);
        try std.testing.expect(try format(&w, &insn, c.code, 0x1000));
        try std.testing.expectEqualStrings(c.s, w.buffered());
    }
}
