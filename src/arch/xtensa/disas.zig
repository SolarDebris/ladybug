//! The Xtensa disassembler (PLAN.md M20, XT-6): `decode.zig`'s instructions
//! as binutils' objdump prints them for the configuration -- the
//! reference, since capstone 5 has no Xtensa: `rsr.ps a2` for the special
//! registers, immediates in decimal between -255 and 255 and in hex
//! beyond, targets as absolute addresses.

const std = @import("std");
const config = @import("config.zig");
const Config = config.Config;
const SR = config.SR;
const dec = @import("decode.zig");
const Insn = dec.Insn;

/// The special registers' names as the dc233c and lx106 ISAs give them.
pub fn srName(n: u32) ?[]const u8 {
    return switch (n) {
        SR.LBEG => "lbeg",
        SR.LEND => "lend",
        SR.LCOUNT => "lcount",
        SR.SAR => "sar",
        SR.BR => "br",
        SR.LITBASE => "litbase",
        SR.SCOMPARE1 => "scompare1",
        SR.ACCLO => "acclo",
        SR.ACCHI => "acchi",
        SR.M0 => "m0",
        SR.M0 + 1 => "m1",
        SR.M0 + 2 => "m2",
        SR.M0 + 3 => "m3",
        SR.WINDOWBASE => "windowbase",
        SR.WINDOWSTART => "windowstart",
        SR.PTEVADDR => "ptevaddr",
        SR.MMID => "mmid",
        SR.RASID => "rasid",
        SR.ITLBCFG => "itlbcfg",
        SR.DTLBCFG => "dtlbcfg",
        SR.IBREAKENABLE => "ibreakenable",
        SR.MEMCTL => "memctl",
        SR.CACHEATTR => "cacheattr",
        SR.ATOMCTL => "atomctl",
        SR.DDR => "ddr",
        SR.IBREAKA0 => "ibreaka0",
        SR.IBREAKA0 + 1 => "ibreaka1",
        SR.DBREAKA0 => "dbreaka0",
        SR.DBREAKA0 + 1 => "dbreaka1",
        SR.DBREAKC0 => "dbreakc0",
        SR.DBREAKC0 + 1 => "dbreakc1",
        SR.CONFIGID0 => "176",
        SR.EPC1 => "epc1",
        SR.EPC1 + 1 => "epc2",
        SR.EPC1 + 2 => "epc3",
        SR.EPC1 + 3 => "epc4",
        SR.EPC1 + 4 => "epc5",
        SR.EPC1 + 5 => "epc6",
        SR.EPC1 + 6 => "epc7",
        SR.DEPC => "depc",
        SR.EPS2 => "eps2",
        SR.EPS2 + 1 => "eps3",
        SR.EPS2 + 2 => "eps4",
        SR.EPS2 + 3 => "eps5",
        SR.EPS2 + 4 => "eps6",
        SR.EPS2 + 5 => "eps7",
        SR.CONFIGID1 => "208",
        SR.EXCSAVE1 => "excsave1",
        SR.EXCSAVE1 + 1 => "excsave2",
        SR.EXCSAVE1 + 2 => "excsave3",
        SR.EXCSAVE1 + 3 => "excsave4",
        SR.EXCSAVE1 + 4 => "excsave5",
        SR.EXCSAVE1 + 5 => "excsave6",
        SR.EXCSAVE1 + 6 => "excsave7",
        SR.CPENABLE => "cpenable",
        SR.INTSET => "interrupt",
        SR.INTCLEAR => "intclear",
        SR.INTENABLE => "intenable",
        SR.PS => "ps",
        SR.VECBASE => "vecbase",
        SR.EXCCAUSE => "exccause",
        SR.DEBUGCAUSE => "debugcause",
        SR.CCOUNT => "ccount",
        SR.PRID => "prid",
        SR.ICOUNT => "icount",
        SR.ICOUNTLEVEL => "icountlevel",
        SR.EXCVADDR => "excvaddr",
        SR.CCOMPARE0 => "ccompare0",
        SR.CCOMPARE0 + 1 => "ccompare1",
        SR.CCOMPARE0 + 2 => "ccompare2",
        SR.MISC0 => "misc0",
        SR.MISC0 + 1 => "misc1",
        SR.MISC0 + 2 => "misc2",
        SR.MISC0 + 3 => "misc3",
        else => null,
    };
}

fn urName(n: u32) ?[]const u8 {
    return switch (n) {
        config.UR.THREADPTR => "threadptr",
        config.UR.EXPSTATE => "expstate",
        else => null,
    };
}

fn imm(w: *std.Io.Writer, v: u32) !void {
    const s: i32 = @bitCast(v);
    if (s > -256 and s < 256) return w.print("{d}", .{s});
    try w.print("0x{x}", .{v});
}

/// One instruction in objdump's syntax (mnemonic, a tab, the operands), or
/// false for an encoding the configuration does not decode.
pub fn format(comptime cfg: Config, w: *std.Io.Writer, i: Insn) !bool {
    const r = i.r;
    const s = i.s;
    const t = i.t;
    switch (i.op) {
        .invalid => return false,
        .ill, .ret, .retw, .isync, .rsync, .esync, .dsync, .excw, .memw, .extw, .nop, .rfe, .rfde, .rfwo, .rfwu,
        .syscall, .simcall, .ret_n, .retw_n, .nop_n, .ill_n, .rer, .wer,
        => try w.writeAll(mnemonic(i.op)),
        .jx, .callx0, .callx4, .callx8, .callx12, .ssr, .ssl, .ssa8l, .ssa8b, .iitlb, .idtlb => try w.print("{s}\ta{d}", .{ mnemonic(i.op), s }),
        .movsp, .nsa, .nsau, .ritlb0, .ritlb1, .rdtlb0, .rdtlb1, .pitlb, .pdtlb, .witlb, .wdtlb, .lict, .licw, .sict, .sicw, .ldct, .sdct, .mov_n => try w.print("{s}\ta{d}, a{d}", .{ mnemonic(i.op), t, s }),
        .rfi, .waiti, .ssai, .break_n => {
            try w.print("{s}\t", .{mnemonic(i.op)});
            try imm(w, i.imm);
        },
        .rotw => {
            try w.writeAll("rotw\t");
            try imm(w, i.imm);
        },
        .@"break" => try w.print("break\t{d}, {d}", .{ s, t }),
        .rsil => try w.print("rsil\ta{d}, {d}", .{ t, i.imm }),
        .@"and", .@"or", .xor, .add, .addx2, .addx4, .addx8, .sub, .subx2, .subx4, .subx8, .src, .mul16u, .mul16s, .mull, .muluh, .mulsh, .quou, .quos, .remu, .rems, .min, .max, .minu, .maxu, .moveqz, .movnez, .movltz, .movgez, .add_n => try w.print("{s}\ta{d}, a{d}, a{d}", .{ mnemonic(i.op), r, s, t }),
        .neg, .abs, .srl, .sra => try w.print("{s}\ta{d}, a{d}", .{ mnemonic(i.op), r, t }),
        .sll => try w.print("sll\ta{d}, a{d}", .{ r, s }),
        .slli => try w.print("slli\ta{d}, a{d}, {d}", .{ r, s, i.imm }),
        .srai, .srli => try w.print("{s}\ta{d}, a{d}, {d}", .{ mnemonic(i.op), r, t, i.imm }),
        .sext, .clamps => try w.print("{s}\ta{d}, a{d}, {d}", .{ mnemonic(i.op), r, s, i.imm }),
        .extui => try w.print("extui\ta{d}, a{d}, {d}, {d}", .{ r, t, i.imm, i.imm2 }),
        .rsr, .wsr, .xsr => {
            var n = srName(i.imm) orelse return false;
            if (!cfg.hasSr(@intCast(i.imm))) return false;
            // Which of the three the ISA has for the read-only and write-only
            // registers (binutils' decode: wsr.176 is there, xsr.176 not).
            const ok = switch (i.imm) {
                SR.MMID, SR.INTCLEAR => i.op == .wsr,
                SR.CONFIGID0, SR.INTSET => i.op != .xsr,
                SR.CONFIGID1, SR.PRID => i.op == .rsr,
                else => true,
            };
            if (!ok) return false;
            if (i.imm == SR.INTSET and i.op == .wsr) n = "intset";
            try w.print("{s}.{s}\ta{d}", .{ mnemonic(i.op), n, t });
        },
        .rur => {
            const n = urName(i.imm) orelse return false;
            try w.print("rur.{s}\ta{d}", .{ n, r });
        },
        .wur => {
            const n = urName(i.imm) orelse return false;
            try w.print("wur.{s}\ta{d}", .{ n, t });
        },
        .l32e, .s32e => {
            try w.print("{s}\ta{d}, a{d}, ", .{ mnemonic(i.op), t, s });
            try imm(w, i.imm);
        },
        .l8ui, .l16ui, .l16si, .l32i, .s8i, .s16i, .s32i, .l32ai, .s32ri, .s32c1i, .addi, .addmi, .l32i_n, .s32i_n => {
            try w.print("{s}\ta{d}, a{d}, ", .{ mnemonic(i.op), t, s });
            try imm(w, i.imm);
        },
        .addi_n => {
            try w.print("addi.n\ta{d}, a{d}, ", .{ r, s });
            try imm(w, i.imm);
        },
        .movi => {
            try w.print("movi\ta{d}, ", .{t});
            try imm(w, i.imm);
        },
        .movi_n => {
            try w.print("movi.n\ta{d}, ", .{s});
            try imm(w, i.imm);
        },
        .dpfr, .dpfw, .dpfro, .dpfwo, .dhwb, .dhwbi, .dhi, .dii, .dpfl, .dhu, .diu, .diwb, .diwbi, .ipf, .ipfl, .ihu, .iiu, .ihi, .iii => {
            try w.print("{s}\ta{d}, ", .{ mnemonic(i.op), s });
            try imm(w, i.imm);
        },
        .l32r => try w.print("l32r\ta{d}, 0x{x}", .{ t, i.imm }),
        .call0, .call4, .call8, .call12, .j => try w.print("{s}\t0x{x}", .{ mnemonic(i.op), i.imm }),
        .beqz, .bnez, .bltz, .bgez, .beqz_n, .bnez_n, .loop, .loopnez, .loopgtz => try w.print("{s}\ta{d}, 0x{x}", .{ mnemonic(i.op), s, i.imm }),
        .beqi, .bnei, .blti, .bgei, .bltui, .bgeui => {
            try w.print("{s}\ta{d}, ", .{ mnemonic(i.op), s });
            try imm(w, i.imm2);
            try w.print(", 0x{x}", .{i.imm});
        },
        .bbci, .bbsi => try w.print("{s}\ta{d}, {d}, 0x{x}", .{ mnemonic(i.op), s, i.imm2, i.imm }),
        .bnone, .beq, .blt, .bltu, .ball, .bbc, .bany, .bne, .bge, .bgeu, .bnall, .bbs => try w.print("{s}\ta{d}, a{d}, 0x{x}", .{ mnemonic(i.op), s, t, i.imm }),
        .entry => {
            try w.print("entry\ta{d}, ", .{s});
            try imm(w, i.imm);
        },
        .mac16 => try formatMac(w, i),
    }
    return true;
}

fn formatMac(w: *std.Io.Writer, i: Insn) !void {
    const m = i.mac;
    if (m.kind == .none) {
        try w.print("{s}\tm{d}, a{d}", .{ if (m.ld > 0) "ldinc" else "lddec", i.mw, i.s });
        return;
    }
    const kn: []const u8 = switch (m.kind) {
        .umul => "umul",
        .mul => "mul",
        .mula => "mula",
        .muls => "muls",
        .none => unreachable,
    };
    const src: []const u8 = switch (m.src) {
        .aa => "aa",
        .ad => "ad",
        .da => "da",
        .dd => "dd",
    };
    const hl: []const u8 = switch (m.half) {
        0 => "ll",
        1 => "hl",
        2 => "lh",
        3 => "hh",
    };
    try w.print("{s}.{s}.{s}", .{ kn, src, hl });
    if (m.ld != 0) {
        try w.print(".{s}\tm{d}, a{d}, ", .{ if (m.ld > 0) "ldinc" else "lddec", i.mw, i.s });
    } else {
        try w.writeByte('\t');
    }
    switch (m.src) {
        .aa => try w.print("a{d}, a{d}", .{ i.s, i.t }),
        .ad => try w.print("a{d}, m{d}", .{ i.s, i.my }),
        .da => try w.print("m{d}, a{d}", .{ i.mx, i.t }),
        .dd => try w.print("m{d}, m{d}", .{ i.mx, i.my }),
    }
}

fn mnemonic(op: dec.Op) []const u8 {
    return switch (op) {
        .l32i_n => "l32i.n",
        .s32i_n => "s32i.n",
        .add_n => "add.n",
        .addi_n => "addi.n",
        .movi_n => "movi.n",
        .beqz_n => "beqz.n",
        .bnez_n => "bnez.n",
        .mov_n => "mov.n",
        .ret_n => "ret.n",
        .retw_n => "retw.n",
        .break_n => "break.n",
        .nop_n => "nop.n",
        .ill_n => "ill.n",
        else => @tagName(op),
    };
}

/// A listing of `bytes` at `addr`: address, the bytes as objdump shows
/// them (high byte first), the instruction.
pub fn listing(comptime cfg: Config, w: *std.Io.Writer, bytes: []const u8, addr: u32) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const len = dec.length(cfg, bytes[off]);
        if (len == 0 or off + len > bytes.len) {
            try w.print("{x:>8}:\t{x:0>2}      \t.byte 0x{x}\n", .{ addr + off, bytes[off], bytes[off] });
            off += 1;
            continue;
        }
        var word: u32 = 0;
        for (0..len) |k| word |= @as(u32, bytes[off + k]) << @intCast(8 * k);
        const insn = dec.decode(cfg, word, addr +% @as(u32, @intCast(off)));
        try w.print("{x:>8}:\t", .{addr + off});
        if (len == 3) try w.print("{x:0>6}  \t", .{word}) else try w.print("{x:0>4}    \t", .{word});
        if (!try format(cfg, w, insn)) try w.writeAll(".word (undecoded)");
        try w.writeByte('\n');
        off += len;
    }
}
