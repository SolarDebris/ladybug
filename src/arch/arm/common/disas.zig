//! Rendering a decoded Thumb instruction as assembly text.
//!
//! Follows the unified syntax closely enough to diff against capstone and
//! objdump, which is how the decoder is tested (`tools/thumb_diff.py`). It is
//! not a round-trippable assembler syntax, and does not try to reproduce
//! every alias.

const std = @import("std");
const decode = @import("decode.zig");
const vfp = decode.vfp;
const neon = decode.neon;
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
/// SRS/RFE's addressing mode from P << 2 | U << 1, written straight after
/// the mnemonic: `srsdb`, `rfeia`.
fn ldmSuffix(pu: u32) []const u8 {
    return switch ((pu >> 1) & 3) {
        0 => "da",
        1 => "ia",
        2 => "db",
        else => "ib",
    };
}

/// A banked MRS/MSR's register by R and SYSm (the Arm ARM's F5.2.3).
fn bankedName(r: bool, sysm: u32) []const u8 {
    if (r) return switch (sysm) {
        0xe => "spsr_fiq",
        0x10 => "spsr_irq",
        0x12 => "spsr_svc",
        0x14 => "spsr_abt",
        0x16 => "spsr_und",
        0x1c => "spsr_mon",
        0x1e => "spsr_hyp",
        else => "?",
    };
    const names = [32][]const u8{
        "r8_usr", "r9_usr", "r10_usr", "r11_usr", "r12_usr", "sp_usr", "lr_usr",  "?",
        "r8_fiq", "r9_fiq", "r10_fiq", "r11_fiq", "r12_fiq", "sp_fiq", "lr_fiq",  "?",
        "lr_irq", "sp_irq", "lr_svc",  "sp_svc",  "lr_abt",  "sp_abt", "lr_und",  "sp_und",
        "?",      "?",      "?",       "?",       "lr_mon",  "sp_mon", "elr_hyp", "sp_hyp",
    };
    return names[sysm & 31];
}

pub fn mnemonic(i: Insn, buf: []u8) []const u8 {
    const base: []const u8 = switch (i.op) {
        .@"and" => "and",
        .dsp => i.dsp.name(),
        .csel => switch (i.imm & 3) {
            0 => "csel",
            1 => "csinc",
            2 => "csinv",
            else => "csneg",
        },
        .crc32 => ([_][]const u8{ "crc32b", "crc32h", "crc32w", "crc32w", "crc32cb", "crc32ch", "crc32cw", "crc32cw" })[i.imm & 7],
        .tt => switch (i.imm & 3) {
            0 => "tt",
            1 => "ttt",
            2 => "tta",
            else => "ttat",
        },
        .mrs_bank => "mrs",
        .msr_bank => "msr",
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
        .reg_shift => |r| {
            try w.writeAll(if (m.index) ", " else "], ");
            try w.print("{s}{s}", .{ if (r.sub) "-" else "", reg_names[r.rm] });
            try writeShift(w, r.shift);
            if (!m.index) return;
        },
    }
    try w.writeByte(']');
    if (m.wback) try w.writeByte('!');
}

/// `mnemonic operands`, for the instruction at `pc`.
pub fn format(w: *std.Io.Writer, i: Insn, pc: u32) !void {
    switch (i.fp) {
        .dp => |d| return formatFpDp(w, d),
        .ls => |l| return formatFpLs(w, l),
        .xfer => |x| return formatFpXfer(w, x),
        .none => {},
    }
    if (i.op == .neon and neon.isMax(i.imm)) return neon.formatMax(w, i.imm);
    if (i.op == .neon and neon.isV8(i.imm)) return neon.formatV8(w, i.imm);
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
        .@"and", .eor, .orr, .orn, .bic, .add, .adc, .sub, .sbc, .rsb, .rsc => {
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
        .mul, .udiv, .sdiv, .crc32 => try w.print(" {s}, {s}, {s}", .{ reg_names[i.rd], reg_names[i.rn], reg_names[i.rm] }),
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
        .ldr, .ldrb, .ldrh, .ldrsb, .ldrsh, .str, .strb, .strh, .ldrex, .ldrexb, .ldrexh, .pld, .lda, .ldab, .ldah, .stl, .stlb, .stlh, .ldaex, .ldaexb, .ldaexh => {
            if (i.op != .pld) try w.print(" {s},", .{reg_names[i.ra]});
            try w.writeByte(' ');
            try writeMem(w, i, pc);
        },
        .ldrd, .strd, .ldrexd, .ldaexd => {
            try w.print(" {s}, {s}, ", .{ reg_names[i.ra], reg_names[i.rm] });
            try writeMem(w, i, pc);
        },
        .strexd, .stlexd => {
            try w.print(" {s}, {s}, {s}, ", .{ reg_names[i.rd], reg_names[i.ra], reg_names[i.rm] });
            try writeMem(w, i, pc);
        },
        .strex, .strexb, .strexh, .stlex, .stlexb, .stlexh => {
            try w.print(" {s}, {s}, ", .{ reg_names[i.rd], reg_names[i.ra] });
            try writeMem(w, i, pc);
        },
        .ldm, .ldmdb, .stm, .stmdb, .ldmib, .ldmda, .stmib, .stmda => {
            try w.print(" {s}{s}, ", .{ reg_names[i.rn], if (i.wback) "!" else "" });
            try writeList(w, i.list);
            if (i.s) try w.writeByte('^');
        },
        .swp, .swpb => try w.print(" {s}, {s}, [{s}]", .{ reg_names[i.ra], reg_names[i.rm], reg_names[i.mem.rn] }),
        .mrc, .mcr => try w.print(" p{d}, {d}, {s}, c{d}, c{d}, {d}", .{ (i.imm >> 16) & 0xf, (i.imm >> 12) & 7, reg_names[i.ra], (i.imm >> 8) & 0xf, (i.imm >> 4) & 0xf, i.imm & 7 }),
        // The 64-bit pair: Rt, Rt2 and no CRn.
        .mrrc, .mcrr => try w.print(" p{d}, {d}, {s}, {s}, c{d}", .{ (i.imm >> 16) & 0xf, (i.imm >> 12) & 0xf, reg_names[i.ra], reg_names[i.rm], i.imm & 0xf }),
        .mrs_psr => try w.print(" {s}, {s}", .{ reg_names[i.rd], if (i.imm2 == 1) "spsr" else "cpsr" }),
        .msr_psr => {
            try w.print(" {s}_{s}{s}{s}{s}, ", .{ if (i.imm2 == 1) "spsr" else "cpsr", if (i.imm & 8 != 0) "f" else "", if (i.imm & 4 != 0) "s" else "", if (i.imm & 2 != 0) "x" else "", if (i.imm & 1 != 0) "c" else "" });
            try writeOp2(w, i.op2);
        },
        .mrs_bank => try w.print(" {s}, {s}", .{ reg_names[i.rd], bankedName(i.imm2 == 1, i.list) }),
        .msr_bank => {
            try w.print(" {s}, ", .{bankedName(i.imm2 == 1, i.list)});
            try writeOp2(w, i.op2);
        },
        .eret => {},
        .blx_i => try w.print(" 0x{x}", .{target}),
        .push, .pop => {
            try w.writeByte(' ');
            try writeList(w, i.list);
        },
        .b, .bl => try w.print(" 0x{x}", .{target}),
        .cbz, .cbnz => try w.print(" {s}, 0x{x}", .{ reg_names[i.rn], target }),
        .bx, .blx, .bxns, .blxns => try w.print(" {s}", .{reg_names[i.rm]}),
        .tt => try w.print(" {s}, {s}", .{ reg_names[i.rd], reg_names[i.rn] }),
        .vlstm, .vlldm => try w.print(" {s}", .{reg_names[i.rn]}),
        .csel => {
            const zr = [2][]const u8{ reg_names[i.rn], reg_names[i.rm] };
            try w.print(" {s}, {s}, {s}, {s}", .{ reg_names[i.rd], if (i.rn == 15) "zr" else zr[0], if (i.rm == 15) "zr" else zr[1], @tagName(@as(decode.Cond, @enumFromInt(i.imm2))) });
        },
        .dls => try w.print(" lr, {s}", .{reg_names[i.rn]}),
        .wls => try w.print(" lr, {s}, 0x{x}", .{ reg_names[i.rn], pc +% 4 +% i.imm }),
        .le => if (i.imm2 == 1) try w.print(" 0x{x}", .{pc +% 4 -% i.imm}) else try w.print(" lr, 0x{x}", .{pc +% 4 -% i.imm}),
        .bf => {},
        .clrm => {
            try w.writeByte(' ');
            try w.writeByte('{');
            var first = true;
            for (0..16) |r| {
                if (i.list & (@as(u16, 1) << @intCast(r)) == 0) continue;
                if (!first) try w.writeAll(", ");
                first = false;
                try w.writeAll(if (r == 15) "apsr" else reg_names[r]);
            }
            try w.writeByte('}');
        },
        .vscclrm => try w.print(" {{s{d}-s{d}, vpr}}", .{ i.imm, i.imm + i.imm2 - 1 }),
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
        .svc, .bkpt, .udf, .hvc => try w.print(" #{d}", .{i.imm}),
        // Advanced SIMD has no listing of its own yet, but for ARMv8's
        // additions (`neon.formatV8`): the A32 encoding.
        .neon => try w.print(" 0x{x:0>8}", .{i.imm}),
        .neon_ls => try w.print(" 0x{x:0>8}", .{i.imm}),
        .mrs => try w.print(" {s}, {s}", .{ reg_names[i.rd], sysmName(i.imm) }),
        .msr => try w.print(" {s}, {s}", .{ sysmName(i.imm), reg_names[i.rn] }),
        .setend => try w.writeAll(if (i.imm != 0) " be" else " le"),
        .srs => try w.print("{s} sp{s}, #{d}", .{ ldmSuffix(i.imm2), if (i.imm2 & 1 != 0) "!" else "", i.imm }),
        .rfe => try w.print("{s} {s}{s}", .{ ldmSuffix(i.imm2), reg_names[i.rn], if (i.imm2 & 1 != 0) "!" else "" }),
        .cpsie, .cpsid => try w.print(" {s}{s}", .{ if (i.imm & 2 != 0) "i" else "", if (i.imm & 1 != 0) "f" else "" }),
        .dmb, .dsb => try w.print(" {s}", .{barrierOption(i.imm)}),
        .isb, .sb, .nop, .yield, .wfe, .wfi, .sev, .sevl, .clrex, .sg => {},
        .undefined => try w.print(" 0x{x}", .{i.raw}),
        .vfp, .vldst, .vxfer => unreachable, // formatted above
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
    // ITSTATE, followed through the listing so instructions in an IT block
    // print with their condition (`addeq`, `bxne`) as objdump does.
    var it: u8 = 0;
    while (off + 2 <= bytes.len) {
        const pc = base +% @as(u32, @intCast(off));
        const hw1 = std.mem.readInt(u16, bytes[off..][0..2], .little);
        const in_it = it & 0xf != 0;
        var insn: decode.Insn = undefined;
        if (decode.is32(hw1)) {
            if (off + 4 > bytes.len) {
                try w.print("{x:0>8}:  {x:0>4}       .short 0x{x:0>4}\n", .{ pc, hw1, hw1 });
                break;
            }
            const hw2 = std.mem.readInt(u16, bytes[off + 2 ..][0..2], .little);
            try w.print("{x:0>8}:  {x:0>4} {x:0>4}  ", .{ pc, hw1, hw2 });
            insn = decode.decodeFor(profile, hw1, hw2, in_it);
            off += 4;
        } else {
            try w.print("{x:0>8}:  {x:0>4}       ", .{ pc, hw1 });
            insn = decode.decodeFor(profile, hw1, 0, in_it);
            off += 2;
        }
        var shown = insn;
        if (in_it and insn.cond == .al) shown.cond = @enumFromInt(it >> 4);
        try format(w, shown, pc);
        it = if (insn.op == .it and !in_it) @truncate((insn.imm << 4) | insn.imm2) else advanceIt(it);
        try w.writeByte('\n');
    }
    if (off < bytes.len and bytes.len - off == 1) {
        try w.print("{x:0>8}:  {x:0>2}         .byte 0x{x:0>2}\n", .{ base +% @as(u32, @intCast(off)), bytes[off], bytes[off] });
    }
}

/// ITSTATE after one instruction (as the lifter's `advanceIt`).
fn advanceIt(it: u8) u8 {
    if (it & 0x7 == 0) return 0;
    return (it & 0xe0) | ((it << 1) & 0x1f);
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
        10 => "msplim",
        11 => "psplim",
        0x88 => "msp_ns",
        0x89 => "psp_ns",
        0x8a => "msplim_ns",
        0x8b => "psplim_ns",
        0x90 => "primask_ns",
        0x91 => "basepri_ns",
        0x93 => "faultmask_ns",
        0x94 => "control_ns",
        0x98 => "sp_ns",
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

test "a listing shows the IT condition on the instructions it covers" {
    // ite eq ; addeq r0, #1 ; bxne lr ; nop
    const code = [_]u8{ 0x0c, 0xbf, 0x01, 0x30, 0x70, 0x47, 0x00, 0xbf };
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try listingFor(&w, .v7m, &code, 0);
    const out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "adds") == null); // no S inside IT
    try testing.expect(std.mem.indexOf(u8, out, "addeq r0, r0, #0x1") != null);
    try testing.expect(std.mem.indexOf(u8, out, "bxne lr") != null);
    try testing.expect(std.mem.indexOf(u8, out, "nop\n") != null);
}

// -- floating point ---------------------------------------------------------------

fn fpReg(w: *std.Io.Writer, dp: bool, n: u8) !void {
    try w.print("{c}{d}", .{ @as(u8, if (dp) 'd' else 's'), n });
}

/// A floating-point immediate as capstone prints it: C's `%.6e`
/// ("#2.000000e+00"). VFP's immediates are exact in six digits.
pub fn formatFpImm(w: *std.Io.Writer, v: f64) !void {
    var buf: [64]u8 = undefined;
    const t = try std.fmt.bufPrint(&buf, "{e:.6}", .{v});
    const at = std.mem.indexOfScalar(u8, t, 'e') orelse return w.writeAll(t);
    const exp = try std.fmt.parseInt(i32, t[at + 1 ..], 10);
    try w.print("{s}e{c}{d:0>2}", .{ t[0..at], @as(u8, if (exp < 0) '-' else '+'), @abs(exp) });
}

fn formatFpDp(w: *std.Io.Writer, d: vfp.Insn) !void {
    const ty: []const u8 = if (d.hp) "f16" else if (d.dp) "f64" else "f32";
    const itype: []const u8 = if (d.signed) "s32" else "u32";
    switch (d.op) {
        .vmla, .vmls, .vnmla, .vnmls, .vmul, .vnmul, .vadd, .vsub, .vdiv, .vfma, .vfms, .vfnma, .vfnms, .vmaxnm, .vminnm => {
            try w.print("{s}.{s} ", .{ @tagName(d.op), ty });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.n);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vsel => {
            const conds = [_][]const u8{ "eq", "vs", "ge", "gt" };
            try w.print("vsel{s}.{s} ", .{ conds[d.imm & 3], ty });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.n);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vmov_imm => {
            try w.print("vmov.{s} ", .{ty});
            try fpReg(w, d.dp, d.d);
            const val: f64 = if (d.hp) @as(f16, @bitCast(@as(u16, @truncate(d.imm64)))) else if (d.dp) @bitCast(d.imm64) else @as(f32, @bitCast(@as(u32, @truncate(d.imm64))));
            try w.writeAll(", #");
            try formatFpImm(w, val);
        },
        .vmov, .vabs, .vneg, .vsqrt, .vcmp, .vcmpe => {
            try w.print("{s}.{s} ", .{ @tagName(d.op), ty });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vcmp_zero, .vcmpe_zero => {
            try w.print("{s}.{s} ", .{ if (d.op == .vcmp_zero) "vcmp" else "vcmpe", ty });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", #0");
        },
        .vrint => {
            const suffix: []const u8 = if (d.exact) "x" else if (d.rmode) |r| (if (d.ties_away) "a" else switch (r) {
                .nearest => "n",
                .plus => "p",
                .minus => "m",
                .zero => "z",
            }) else "r";
            try w.print("vrint{s}.{s} ", .{ suffix, ty });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vcvt_ds => {
            try w.print("vcvt.{s}.{s} ", .{ if (d.dp) "f32" else "f64", ty });
            try fpReg(w, !d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vcvt_from_f16, .vcvt_to_f16 => {
            const from = d.op == .vcvt_from_f16;
            try w.print("vcvt{s}.{s}.{s} ", .{ if (d.top) "t" else "b", if (from) ty else "f16", if (from) "f16" else ty });
            try fpReg(w, if (from) d.dp else false, d.d);
            try w.writeAll(", ");
            try fpReg(w, if (from) false else d.dp, d.m);
        },
        .vcvt_from_int => {
            try w.print("vcvt.{s}.{s} ", .{ ty, itype });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, false, d.m);
        },
        .vcvt_to_int => {
            const pre: []const u8 = if (d.ties_away) "a" else if (d.rmode) |r| switch (r) {
                .zero => "",
                .nearest => "n",
                .plus => "p",
                .minus => "m",
            } else "r";
            try w.print("vcvt{s}.{s}.{s} ", .{ pre, itype, ty });
            try fpReg(w, false, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.m);
        },
        .vcvt_to_fixed, .vcvt_from_fixed => {
            const fx: []const u8 = if (d.fixed_bits == 16) (if (d.signed) "s16" else "u16") else (if (d.signed) "s32" else "u32");
            if (d.op == .vcvt_to_fixed) try w.print("vcvt.{s}.{s} ", .{ fx, ty }) else try w.print("vcvt.{s}.{s} ", .{ ty, fx });
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try fpReg(w, d.dp, d.d);
            try w.writeAll(", ");
            try neon.capImm(w, d.imm);
        },
        .vmovx, .vins => {
            try w.print("{s}.f16 ", .{@tagName(d.op)});
            try fpReg(w, false, d.d);
            try w.writeAll(", ");
            try fpReg(w, false, d.m);
        },
        .vjcvt => {
            try w.writeAll("vjcvt.s32.f64 ");
            try fpReg(w, false, d.d);
            try w.writeAll(", ");
            try fpReg(w, true, d.m);
        },
        .vcvt_to_bf16 => {
            try w.print("vcvt{s}.bf16.f32 ", .{if (d.top) "t" else "b"});
            try fpReg(w, false, d.d);
            try w.writeAll(", ");
            try fpReg(w, false, d.m);
        },
    }
}

fn formatFpLs(w: *std.Io.Writer, l: vfp.LoadStore) !void {
    if (l.single) {
        try w.print("{s}{s} ", .{ if (l.load) "vldr" else "vstr", if (l.hp) ".16" else "" });
        try fpReg(w, l.dp, l.first);
        try w.print(", [{s}", .{reg_names[l.rn]});
        if (l.offset != 0) {
            // The .16 form's offset as capstone writes it (hex past 9).
            const mag: u32 = @abs(l.offset);
            if (l.hp and mag > 9) try w.print(", #{s}0x{x}", .{ if (l.offset < 0) "-" else "", mag }) else try w.print(", #{d}", .{l.offset});
        }
        try w.writeByte(']');
        return;
    }
    const stack = l.rn == 13 and l.wback and ((l.load and l.increment) or (!l.load and !l.increment));
    if (stack) {
        try w.print("{s} {{", .{if (l.load) "vpop" else "vpush"});
    } else {
        try w.print("{s}{s} {s}{s}, {{", .{ if (l.load) "vldm" else "vstm", if (l.increment) "" else "db", reg_names[l.rn], if (l.wback) "!" else "" });
    }
    try fpReg(w, l.dp, l.first);
    if (l.count > 1) {
        try w.writeAll("-");
        try fpReg(w, l.dp, l.first + l.count - 1);
    }
    try w.writeByte('}');
}

fn formatFpXfer(w: *std.Io.Writer, x: vfp.Transfer) !void {
    switch (x) {
        .core_single => |c| {
            try w.writeAll("vmov ");
            if (c.to_core) {
                try w.print("{s}, ", .{reg_names[c.rt]});
                try fpReg(w, false, c.s);
            } else {
                try fpReg(w, false, c.s);
                try w.print(", {s}", .{reg_names[c.rt]});
            }
        },
        .core_half => |c| {
            try w.writeAll("vmov.f16 ");
            if (c.to_core) try w.print("{s}, s{d}", .{ reg_names[c.rt], c.s }) else try w.print("s{d}, {s}", .{ c.s, reg_names[c.rt] });
        },
        .core_pair => |c| {
            try w.writeAll("vmov ");
            if (c.to_core) try w.print("{s}, {s}, ", .{ reg_names[c.rt], reg_names[c.rt2] });
            if (c.dp) try fpReg(w, true, c.m) else {
                try fpReg(w, false, c.m);
                try w.writeAll(", ");
                try fpReg(w, false, c.m + 1);
            }
            if (!c.to_core) try w.print(", {s}, {s}", .{ reg_names[c.rt], reg_names[c.rt2] });
        },
        .core_scalar => |c| {
            try w.writeAll("vmov.32 ");
            if (c.to_core) try w.print("{s}, d{d}[{d}]", .{ reg_names[c.rt], c.d, c.index }) else try w.print("d{d}[{d}], {s}", .{ c.d, c.index, reg_names[c.rt] });
        },
        .vmrs => |v| try w.print("vmrs {s}, fpscr", .{if (v.rt == 15) "APSR_nzcv" else reg_names[v.rt]}),
        .vmsr => |v| try w.print("vmsr fpscr, {s}", .{reg_names[v.rt]}),
    }
}
