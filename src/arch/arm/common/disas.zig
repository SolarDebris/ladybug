//! Rendering a decoded Thumb instruction as assembly text.
//!
//! Follows the unified syntax closely enough to diff against capstone and
//! objdump, which is how the decoder is tested (`tools/thumb_diff.py`). It is
//! not a round-trippable assembler syntax, and does not try to reproduce
//! every alias.

const std = @import("std");
const decode = @import("decode.zig");
const Insn = decode.Insn;
const Op = decode.Op;
const Shift = decode.Shift;

const reg_names = [16][]const u8{
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
    "r8", "r9", "sl", "fp", "ip", "sp", "lr", "pc",
};

pub fn regName(r: u4) []const u8 {
    return reg_names[r];
}

/// The mnemonic, with its `s` suffix and branch condition, but no width
/// qualifier.
pub fn mnemonic(i: Insn, buf: []u8) []const u8 {
    const base: []const u8 = switch (i.op) {
        .@"and" => "and",
        .dsp => i.dsp.name(),
        else => @tagName(i.op),
    };
    const s = if (i.s and switch (i.op) {
        .cmp, .cmn, .tst, .teq => false,
        else => true,
    }) "s" else "";
    const t = if (i.mem.unpriv) "t" else "";
    return std.fmt.bufPrint(buf, "{s}{s}{s}{s}", .{ base, t, s, i.cond.name() }) catch base;
}

fn writeShift(w: *std.Io.Writer, sh: Shift) !void {
    if (sh.isNone()) return;
    if (sh.t == .rrx) return w.writeAll(", rrx");
    try w.print(", {s} #{d}", .{ @tagName(sh.t), sh.n });
}

fn writeList(w: *std.Io.Writer, list: u16) !void {
    try w.writeByte('{');
    var first = true;
    for (0..16) |r| {
        if (list & (@as(u16, 1) << @intCast(r)) == 0) continue;
        if (!first) try w.writeAll(", ");
        first = false;
        try w.writeAll(reg_names[r]);
    }
    try w.writeByte('}');
}

fn writeOp2(w: *std.Io.Writer, op2: decode.Operand2) !void {
    switch (op2) {
        .none => {},
        .imm => |im| try w.print("#0x{x}", .{im.value}),
        .reg => |r| {
            try w.writeAll(reg_names[r.rm]);
            try writeShift(w, r.shift);
        },
        .reg_shift => |r| try w.print("{s}, {s}", .{ reg_names[r.rm], reg_names[r.rs] }),
    }
}

fn writeMem(w: *std.Io.Writer, i: Insn, pc: u32) !void {
    const m = i.mem;
    if (m.literal) {
        const base = (pc +% 4) & ~@as(u32, 3);
        const addr = base +% @as(u32, @bitCast(m.offset.imm));
        return w.print("[pc, #{d}]  ; 0x{x}", .{ m.offset.imm, addr });
    }
    try w.print("[{s}", .{reg_names[m.rn]});
    switch (m.offset) {
        .imm => |off| {
            if (!m.index) {
                try w.print("], #{d}", .{off});
                return;
            }
            if (off != 0) try w.print(", #{d}", .{off});
        },
        .reg => |r| {
            try w.print(", {s}", .{reg_names[r.rm]});
            if (r.lsl != 0) try w.print(", lsl #{d}", .{r.lsl});
        },
    }
    try w.writeByte(']');
    if (m.wback) try w.writeByte('!');
}

/// `mnemonic operands`, for the instruction at `pc`.
pub fn format(w: *std.Io.Writer, i: Insn, pc: u32) !void {
    var mbuf: [16]u8 = undefined;
    const mn = mnemonic(i, &mbuf);
    try w.writeAll(mn);

    const target = pc +% 4 +% i.imm;
    switch (i.op) {
        .dsp => {
            const rd = reg_names[i.rd];
            const rn = reg_names[i.rn];
            const rm = reg_names[i.rm];
            switch (i.dsp.form()) {
                .rrr => try w.print(" {s}, {s}, {s}", .{ rd, rn, rm }),
                .q => try w.print(" {s}, {s}, {s}", .{ rd, rm, rn }),
                .acc => try w.print(" {s}, {s}, {s}, {s}", .{ rd, rn, rm, reg_names[i.ra] }),
                .long => try w.print(" {s}, {s}, {s}, {s}", .{ rd, reg_names[i.ra], rn, rm }),
                .pkh => {
                    try w.print(" {s}, {s}, {s}", .{ rd, rn, rm });
                    if (i.dsp == .pkhtb) try w.print(", asr #{d}", .{i.imm}) else if (i.imm != 0) try w.print(", lsl #{d}", .{i.imm});
                },
                .ext => {
                    try w.print(" {s}, {s}", .{ rd, rm });
                    if (i.imm != 0) try w.print(", ror #{d}", .{i.imm});
                },
                .ext_add => {
                    try w.print(" {s}, {s}, {s}", .{ rd, rn, rm });
                    if (i.imm != 0) try w.print(", ror #{d}", .{i.imm});
                },
                .sat16 => try w.print(" {s}, #{d}, {s}", .{ rd, i.imm, rn }),
            }
        },
        .@"and", .eor, .orr, .orn, .bic, .add, .adc, .sub, .sbc, .rsb => {
            try w.print(" {s}, {s}, ", .{ reg_names[i.rd], reg_names[i.rn] });
            try writeOp2(w, i.op2);
        },
        .mov, .mvn => {
            try w.print(" {s}, ", .{reg_names[i.rd]});
            try writeOp2(w, i.op2);
        },
        .lsl, .lsr, .asr, .ror, .rrx => switch (i.op2) {
            .reg => |r| {
                try w.print(" {s}, {s}", .{ reg_names[i.rd], reg_names[r.rm] });
                if (r.shift.t != .rrx) try w.print(", #{d}", .{r.shift.n});
            },
            .reg_shift => |r| try w.print(" {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[r.rm], reg_names[r.rs] }),
            else => {},
        },
        .cmp, .cmn, .tst, .teq => {
            try w.print(" {s}, ", .{reg_names[i.rn]});
            try writeOp2(w, i.op2);
        },
        .mul, .udiv, .sdiv => try w.print(" {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[i.rn], reg_names[i.rm] }),
        .mla, .mls => try w.print(" {s}, {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[i.rn], reg_names[i.rm], reg_names[i.ra] }),
        .umull, .smull, .umlal, .smlal => try w.print(" {s}, {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[i.ra], reg_names[i.rn], reg_names[i.rm] }),
        .clz, .rbit, .rev, .rev16, .revsh => try w.print(" {s}, {s}", .{ reg_names[i.rd], reg_names[i.rm] }),
        .sxtb, .sxth, .uxtb, .uxth => {
            try w.print(" {s}, {s}", .{ reg_names[i.rd], reg_names[i.rm] });
            if (i.imm != 0) try w.print(", ror #{d}", .{i.imm});
        },
        .sxtab, .sxtah, .uxtab, .uxtah => {
            try w.print(" {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[i.rn], reg_names[i.rm] });
            if (i.imm != 0) try w.print(", ror #{d}", .{i.imm});
        },
        .bfi, .ubfx, .sbfx => try w.print(" {s}, {s}, #{d}, #{d}", .{ reg_names[i.rd], reg_names[i.rn], i.imm, i.imm2 }),
        .bfc => try w.print(" {s}, #{d}, #{d}", .{ reg_names[i.rd], i.imm, i.imm2 }),
        .ssat, .usat => {
            try w.print(" {s}, #{d}, ", .{ reg_names[i.rd], i.imm2 });
            try writeOp2(w, i.op2);
        },
        .movw, .movt => try w.print(" {s}, #0x{x}", .{ reg_names[i.rd], i.imm }),
        .adr => try w.print(" {s}, 0x{x}", .{ reg_names[i.rd], ((pc +% 4) & ~@as(u32, 3)) +% i.imm }),
        .ldr, .ldrb, .ldrh, .ldrsb, .ldrsh, .str, .strb, .strh, .ldrex, .ldrexb, .ldrexh, .pld => {
            if (i.op != .pld) try w.print(" {s},", .{reg_names[i.ra]});
            try w.writeByte(' ');
            try writeMem(w, i, pc);
        },
        .ldrd, .strd => {
            try w.print(" {s}, {s}, ", .{ reg_names[i.ra], reg_names[i.rm] });
            try writeMem(w, i, pc);
        },
        .strex, .strexb, .strexh => {
            try w.print(" {s}, {s}, ", .{ reg_names[i.rd], reg_names[i.ra] });
            try writeMem(w, i, pc);
        },
        .ldm, .ldmdb, .stm, .stmdb => {
            try w.print(" {s}{s}, ", .{ reg_names[i.rn], if (i.wback) "!" else "" });
            try writeList(w, i.list);
        },
        .push, .pop => {
            try w.writeByte(' ');
            try writeList(w, i.list);
        },
        .b, .bl => try w.print(" 0x{x}", .{target}),
        .cbz, .cbnz => try w.print(" {s}, 0x{x}", .{ reg_names[i.rn], target }),
        .bx, .blx => try w.print(" {s}", .{reg_names[i.rm]}),
        .tbb => try w.print(" [{s}, {s}]", .{ reg_names[i.rn], reg_names[i.rm] }),
        .tbh => try w.print(" [{s}, {s}, lsl #1]", .{ reg_names[i.rn], reg_names[i.rm] }),
        .it => {
            // The lowest set bit of the mask ends it; each bit above that
            // says whether the next instruction is a then (matches the base
            // condition's low bit) or an else.
            const first = i.imm & 1;
            const tz: u5 = @ctz(@as(u4, @intCast(i.imm2)));
            var k: u5 = 0;
            while (k < 3 - tz) : (k += 1) {
                const b = (i.imm2 >> @intCast(3 - k)) & 1;
                try w.writeByte(if (b == first) 't' else 'e');
            }
            const c: decode.Cond = @enumFromInt(i.imm);
            try w.print(" {s}", .{@tagName(c)});
        },
        .svc, .bkpt, .udf => try w.print(" #{d}", .{i.imm}),
        .mrs => try w.print(" {s}, {s}", .{ reg_names[i.rd], sysmName(i.imm) }),
        .msr => try w.print(" {s}, {s}", .{ sysmName(i.imm), reg_names[i.rn] }),
        .cpsie, .cpsid => try w.print(" {s}{s}", .{ if (i.imm & 2 != 0) "i" else "", if (i.imm & 1 != 0) "f" else "" }),
        .dmb, .dsb => try w.print(" {s}", .{barrierOption(i.imm)}),
        .isb, .nop, .yield, .wfe, .wfi, .sev, .clrex => {},
        .undefined => try w.print(" 0x{x}", .{i.raw}),
    }
}

/// A listing of `bytes` as Thumb code starting at `base`: address, the
/// halfwords as objdump shows them, and the instruction. A trailing odd byte
/// or a 32-bit instruction cut off by the end is shown as data.
pub fn listing(w: *std.Io.Writer, bytes: []const u8, base: u32) !void {
    return listingFor(w, .v7m, bytes, base);
}

/// `listing` for a given M profile: on ARMv6-M, an encoding it lacks shows as
/// `undefined`, exactly as the CPU would treat it.
pub fn listingFor(w: *std.Io.Writer, profile: decode.Profile, bytes: []const u8, base: u32) !void {
    var off: usize = 0;
    while (off + 2 <= bytes.len) {
        const pc = base +% @as(u32, @intCast(off));
        const hw1 = std.mem.readInt(u16, bytes[off..][0..2], .little);
        if (decode.is32(hw1)) {
            if (off + 4 > bytes.len) {
                try w.print("{x:0>8}:  {x:0>4}       .short 0x{x:0>4}\n", .{ pc, hw1, hw1 });
                break;
            }
            const hw2 = std.mem.readInt(u16, bytes[off + 2 ..][0..2], .little);
            try w.print("{x:0>8}:  {x:0>4} {x:0>4}  ", .{ pc, hw1, hw2 });
            try format(w, decode.decodeFor(profile, hw1, hw2, false), pc);
            off += 4;
        } else {
            try w.print("{x:0>8}:  {x:0>4}       ", .{ pc, hw1 });
            try format(w, decode.decodeFor(profile, hw1, 0, false), pc);
            off += 2;
        }
        try w.writeByte('\n');
    }
    if (off < bytes.len and bytes.len - off == 1) {
        try w.print("{x:0>8}:  {x:0>2}         .byte 0x{x:0>2}\n", .{ base +% @as(u32, @intCast(off)), bytes[off], bytes[off] });
    }
}

/// The memory-barrier option field, as the assembler spells it.
pub fn barrierOption(opt: u32) []const u8 {
    return switch (opt) {
        0xf => "sy",
        0xe => "st",
        0xb => "ish",
        0xa => "ishst",
        0x7 => "nsh",
        0x6 => "nshst",
        0x3 => "osh",
        0x2 => "oshst",
        else => "sy",
    };
}

pub fn sysmName(sysm: u32) []const u8 {
    return switch (sysm) {
        0 => "apsr",
        1 => "iapsr",
        2 => "eapsr",
        3 => "xpsr",
        5 => "ipsr",
        6 => "epsr",
        7 => "iepsr",
        8 => "msp",
        9 => "psp",
        16 => "primask",
        17 => "basepri",
        18 => "basepri_max",
        19 => "faultmask",
        20 => "control",
        else => "?",
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn text(buf: []u8, hw1: u16, hw2: u16, pc: u32) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try format(&w, decode.decode(hw1, hw2, false), pc);
    return w.buffered();
}

test "instructions format in unified syntax" {
    var buf: [96]u8 = undefined;
    try testing.expectEqualStrings("movs r0, #0x2a", try text(&buf, 0x202a, 0, 0));
    try testing.expectEqualStrings("adds r1, r2, r3", try text(&buf, 0x18d1, 0, 0));
    try testing.expectEqualStrings("bx lr", try text(&buf, 0x4770, 0, 0));
    try testing.expectEqualStrings("push {r4, lr}", try text(&buf, 0xb510, 0, 0));
    try testing.expectEqualStrings("str r1, [r2, #4]", try text(&buf, 0x6051, 0, 0));
    try testing.expectEqualStrings("b 0x100", try text(&buf, 0xe7fe, 0, 0x100));
    try testing.expectEqualStrings("bl 0x204", try text(&buf, 0xf000, 0xf880, 0x100));
    try testing.expectEqualStrings("ldr r0, [r1], #4", try text(&buf, 0xf851, 0x0b04, 0));
    try testing.expectEqualStrings("add r0, r1, r2, lsl #2", try text(&buf, 0xeb01, 0x0082, 0));
    try testing.expectEqualStrings("mrs r0, primask", try text(&buf, 0xf3ef, 0x8010, 0));
    try testing.expectEqualStrings("ite eq", try text(&buf, 0xbf0c, 0, 0));
    try testing.expectEqualStrings("it ne", try text(&buf, 0xbf18, 0, 0));
    // One of each length, checked against cstool.
    try testing.expectEqualStrings("itt eq", try text(&buf, 0xbf04, 0, 0));
    try testing.expectEqualStrings("ittt ne", try text(&buf, 0xbf1e, 0, 0));
    try testing.expectEqualStrings("dmb ish", try text(&buf, 0xf3bf, 0x8f5b, 0));
    try testing.expectEqualStrings("dmb sy", try text(&buf, 0xf3bf, 0x8f5f, 0));
}
