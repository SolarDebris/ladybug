//! The Xtensa instruction decoder (PLAN.md M20, XT-2 and XT-6): one
//! instruction's bytes to an `Insn` -- its opcode and operand fields -- as
//! the core configuration has it; shared by the lifter and the
//! disassembler. 24-bit instructions and the code density option's 16-bit
//! ones, little-endian: op0 is bits 3-0 of the first byte, t 7-4, s 11-8,
//! r 15-12, op1 19-16, op2 23-20.

const std = @import("std");
const Config = @import("config.zig").Config;
pub const tie_isa = @import("gen/tie_esp32s3.zig");

pub const Op = enum {
    invalid,
    // RST0
    ill,
    ret,
    retw,
    jx,
    callx0,
    callx4,
    callx8,
    callx12,
    movsp,
    isync,
    rsync,
    esync,
    dsync,
    excw,
    memw,
    extw,
    nop,
    rfe,
    rfde,
    rfwo,
    rfwu,
    rfi,
    @"break",
    syscall,
    simcall,
    rsil,
    waiti,
    @"and",
    @"or",
    xor,
    ssr,
    ssl,
    ssa8l,
    ssa8b,
    ssai,
    rer,
    wer,
    rotw,
    nsa,
    nsau,
    ritlb0,
    iitlb,
    pitlb,
    witlb,
    ritlb1,
    rdtlb0,
    idtlb,
    pdtlb,
    wdtlb,
    rdtlb1,
    neg,
    abs,
    add,
    addx2,
    addx4,
    addx8,
    sub,
    subx2,
    subx4,
    subx8,
    // RST1
    slli,
    srai,
    srli,
    xsr,
    src,
    srl,
    sll,
    sra,
    mul16u,
    mul16s,
    lict,
    sict,
    licw,
    sicw,
    ldct,
    sdct,
    // RST2
    mull,
    muluh,
    mulsh,
    quou,
    quos,
    remu,
    rems,
    salt,
    saltu,
    /// A TIE instruction (the ESP32-S3's): `Insn.tie` holds it.
    tie,
    // RST3
    rsr,
    wsr,
    sext,
    clamps,
    min,
    max,
    minu,
    maxu,
    moveqz,
    movnez,
    movltz,
    movgez,
    rur,
    wur,
    extui,
    l32e,
    s32e,
    l32r,
    // LSAI
    l8ui,
    l16ui,
    l32i,
    s8i,
    s16i,
    s32i,
    l16si,
    movi,
    l32ai,
    addi,
    addmi,
    s32c1i,
    s32ri,
    dpfr,
    dpfw,
    dpfro,
    dpfwo,
    dhwb,
    dhwbi,
    dhi,
    dii,
    dpfl,
    dhu,
    diu,
    diwb,
    diwbi,
    ipf,
    ipfl,
    ihu,
    iiu,
    ihi,
    iii,
    // MAC16
    mac16,
    // CALLN, SI, B
    call0,
    call4,
    call8,
    call12,
    j,
    beqz,
    bnez,
    bltz,
    bgez,
    beqi,
    bnei,
    blti,
    bgei,
    entry,
    loop,
    loopnez,
    loopgtz,
    bltui,
    bgeui,
    bnone,
    beq,
    blt,
    bltu,
    ball,
    bbc,
    bbci,
    bany,
    bne,
    bge,
    bgeu,
    bnall,
    bbs,
    bbsi,
    // narrow
    l32i_n,
    s32i_n,
    add_n,
    addi_n,
    movi_n,
    beqz_n,
    bnez_n,
    mov_n,
    ret_n,
    retw_n,
    break_n,
    nop_n,
    ill_n,
    // booleans
    andb,
    andbc,
    orb,
    orbc,
    xorb,
    any4,
    all4,
    any8,
    all8,
    bf,
    bt,
    movf,
    movt,
    s32nb,
    // the FPU (coprocessor 0): loads and stores
    lsi,
    lsip,
    ssi,
    ssip,
    lsx,
    lsxp,
    ssx,
    ssxp,
    // FP0
    add_s,
    sub_s,
    mul_s,
    madd_s,
    msub_s,
    maddn_s,
    divn_s,
    round_s,
    trunc_s,
    floor_s,
    ceil_s,
    float_s,
    ufloat_s,
    utrunc_s,
    // FP1OP
    mov_s,
    abs_s,
    const_s,
    rfr,
    wfr,
    neg_s,
    div0_s,
    recip0_s,
    sqrt0_s,
    rsqrt0_s,
    nexp01_s,
    mksadj_s,
    mkdadj_s,
    addexp_s,
    addexpm_s,
    // FP1
    un_s,
    oeq_s,
    ueq_s,
    olt_s,
    ult_s,
    ole_s,
    ule_s,
    moveqz_s,
    movnez_s,
    movltz_s,
    movgez_s,
    movf_s,
    movt_s,

    /// A coprocessor 0 (FPU) instruction: CPENABLE's bit 0 must be set.
    pub fn isFpu(op: Op) bool {
        return @intFromEnum(op) >= @intFromEnum(Op.lsi) and @intFromEnum(op) <= @intFromEnum(Op.movt_s);
    }
};

/// MAC16's operations, the operand sources and the halves.
pub const Mac = struct {
    pub const Kind = enum { umul, mul, mula, muls, none };
    pub const Src = enum { aa, ad, da, dd };
    kind: Kind,
    src: Src,
    /// bit 0: the first operand's high half; bit 1: the second's.
    half: u2,
    /// 0, or +4/-4: the MR load and the address update (.ldinc, .lddec,
    /// and LDINC/LDDEC themselves).
    ld: i8,
};

pub const Insn = struct {
    op: Op,
    len: u8,
    /// The fields: the register numbers or small immediates they hold.
    r: u8 = 0,
    s: u8 = 0,
    t: u8 = 0,
    /// The immediate: an offset, a constant, a shift amount, an SR number,
    /// a branch or call target (absolute).
    imm: u32 = 0,
    /// A second immediate (EXTUI's mask width, BBCI's bit, B*I's constant).
    imm2: u32 = 0,
    mac: Mac = .{ .kind = .none, .src = .aa, .half = 0, .ld = 0 },
    /// MAC16: the MR operands (m registers 0-3), w the one loaded.
    mx: u8 = 0,
    my: u8 = 0,
    mw: u8 = 0,
    /// A TIE instruction (`op` .tie): libisa's opcode and its operands.
    tie: tie_isa.Decoded = .{ .opc = 0, .fmt = .x24 },
};

pub const b4const = [16]u32{ 0xffffffff, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256 };
pub const b4constu = [16]u32{ 32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256 };

fn sext(v: u32, comptime bits: u5) u32 {
    const sh: u5 = 32 - @as(u6, bits);
    return @bitCast(@as(i32, @bitCast(v << sh)) >> sh);
}

/// The length of the instruction whose first byte is `b0`: 2 for the
/// density forms (op0 8-13), 3 for the rest, 0 for op0 14-15 (no length:
/// QEMU raises an illegal instruction and moves on by a byte).
pub fn length(comptime cfg: Config, b0: u8) u8 {
    // The ESP32-S3: format_32 (op0 14, 15) is 4 bytes (libisa's length
    // table).
    if (cfg.tie) return tie_isa.length(b0);
    const op0 = b0 & 0xf;
    if (op0 < 8) return 3;
    if (op0 < 14) return 2;
    return 0;
}

/// Decode the instruction at `pc` whose bytes (the first `len` of `w`, low
/// byte first) are `w`.
pub fn decode(comptime cfg: Config, w: u32, pc: u32) Insn {
    const op0: u8 = @truncate(w & 0xf);
    const t: u8 = @truncate((w >> 4) & 0xf);
    const s: u8 = @truncate((w >> 8) & 0xf);
    const r: u8 = @truncate((w >> 12) & 0xf);
    const op1: u8 = @truncate((w >> 16) & 0xf);
    const op2: u8 = @truncate((w >> 20) & 0xf);
    const imm8: u32 = (w >> 16) & 0xff;
    var i = Insn{ .op = .invalid, .len = 3, .r = r, .s = s, .t = t };
    if (cfg.tie) {
        // libisa first: what its tables do not decode is illegal (QEMU's
        // "unrecognized opcode"), a TIE opcode is the TIE's, the rest the
        // core's below. format_32's only core opcode is its NOP.
        const fmt = tie_isa.format(w);
        if (fmt == .x24 or fmt == .format_32) {
            i.len = if (fmt == .x24) 3 else 4;
            const d = tie_isa.decode(if (fmt == .x24) w & 0xffffff else w) orelse return i;
            if (d.tie() != null) {
                i.op = .tie;
                i.tie = d;
                return i;
            }
            if (fmt == .format_32) {
                i.op = .nop;
                return i;
            }
        }
    }
    if (op0 >= 8) {
        i.len = 2;
        if (op0 >= 14) {
            i.len = 0;
            return i;
        }
        switch (op0) {
            8 => {
                i.op = .l32i_n;
                i.imm = @as(u32, r) * 4;
            },
            9 => {
                i.op = .s32i_n;
                i.imm = @as(u32, r) * 4;
            },
            10 => i.op = .add_n,
            11 => {
                i.op = .addi_n;
                i.imm = if (t == 0) 0xffffffff else t;
            },
            12 => {
                if (t & 8 == 0) {
                    i.op = .movi_n;
                    const v: u32 = @as(u32, r) | (@as(u32, t & 7) << 4);
                    i.imm = if (v & 0x60 == 0x60) v -% 128 else v;
                } else {
                    i.op = if (t & 4 == 0) .beqz_n else .bnez_n;
                    i.imm = pc +% 4 +% (@as(u32, r) | (@as(u32, t & 3) << 4));
                }
            },
            13 => {
                if (r == 0) {
                    i.op = .mov_n;
                } else if (r == 15) {
                    i.op = switch (t) {
                        // RET.N and RETW.N do not look at s (binutils' and
                        // QEMU's libisa decode them whatever it holds).
                        0 => .ret_n,
                        1 => if (cfg.windowed) .retw_n else .invalid,
                        2 => .break_n,
                        3 => if (s == 0) .nop_n else .invalid,
                        6 => if (s == 0) .ill_n else .invalid,
                        else => .invalid,
                    };
                    if (i.op == .break_n) i.imm = s;
                }
            },
            else => {},
        }
        return i;
    }
    switch (op0) {
        0 => decodeQrst(cfg, &i, w, op1, op2),
        1 => {
            i.op = .l32r;
            const off: u32 = (0xffff0000 | (w >> 8)) << 2;
            i.imm = ((pc +% 3) & ~@as(u32, 3)) +% off;
        },
        2 => decodeLsai(cfg, &i, w, imm8),
        3 => if (cfg.fpu) {
            // LSCI: LSI, SSI, and the DFPU's post-increment LSIP, SSIP.
            i.op = switch (r) {
                0 => .lsi,
                4 => .ssi,
                8 => .lsip,
                12 => .ssip,
                else => .invalid,
            };
            i.imm = imm8 * 4;
        },
        4 => if (cfg.mac16) decodeMac16(&i, w, op1, op2),
        5 => {
            const n = (w >> 4) & 3;
            if (n != 0 and !cfg.windowed) return i;
            i.op = switch (n) {
                0 => .call0,
                1 => .call4,
                2 => .call8,
                else => .call12,
            };
            i.imm = (pc & ~@as(u32, 3)) +% (sext(w >> 6, 18) << 2) +% 4;
        },
        6 => decodeSi(cfg, &i, w, pc, imm8),
        7 => {
            const tgt = pc +% 4 +% sext(imm8, 8);
            i.imm = tgt;
            i.op = switch (r) {
                0 => .bnone,
                1 => .beq,
                2 => .blt,
                3 => .bltu,
                4 => .ball,
                5 => .bbc,
                6, 7 => .bbci,
                8 => .bany,
                9 => .bne,
                10 => .bge,
                11 => .bgeu,
                12 => .bnall,
                13 => .bbs,
                else => .bbsi,
            };
            if (i.op == .bbci or i.op == .bbsi) i.imm2 = (@as(u32, r & 1) << 4) | t;
        },
        else => {},
    }
    return i;
}

fn decodeQrst(comptime cfg: Config, i: *Insn, w: u32, op1: u8, op2: u8) void {
    const r = i.r;
    const s = i.s;
    const t = i.t;
    switch (op1) {
        0 => switch (op2) {
            0 => switch (r) {
                0 => {
                    const m = t >> 2;
                    const n = t & 3;
                    i.op = switch (m) {
                        0 => if (n == 0 and s == 0) .ill else .invalid,
                        2 => switch (n) {
                            // As RET.N: s is not looked at.
                            0 => .ret,
                            1 => if (cfg.windowed) .retw else .invalid,
                            2 => .jx,
                            else => .invalid,
                        },
                        3 => switch (n) {
                            0 => .callx0,
                            1 => if (cfg.windowed) .callx4 else .invalid,
                            2 => if (cfg.windowed) .callx8 else .invalid,
                            else => if (cfg.windowed) .callx12 else .invalid,
                        },
                        else => .invalid,
                    };
                },
                1 => i.op = if (cfg.windowed) .movsp else .invalid,
                2 => {
                    if (s != 0) return;
                    i.op = switch (t) {
                        0 => .isync,
                        1 => .rsync,
                        2 => .esync,
                        3 => .dsync,
                        8 => .excw,
                        12 => .memw,
                        13 => .extw,
                        15 => .nop,
                        else => .invalid,
                    };
                },
                3 => switch (t) {
                    0 => i.op = switch (s) {
                        0 => .rfe,
                        2 => .rfde,
                        4 => if (cfg.windowed) .rfwo else .invalid,
                        5 => if (cfg.windowed) .rfwu else .invalid,
                        else => .invalid,
                    },
                    1 => {
                        i.op = .rfi;
                        i.imm = s;
                    },
                    else => {},
                },
                4 => i.op = .@"break",
                5 => {
                    if (t != 0) return;
                    i.op = switch (s) {
                        0 => .syscall,
                        1 => .simcall,
                        else => .invalid,
                    };
                },
                6 => {
                    i.op = .rsil;
                    i.imm = s;
                },
                7 => {
                    if (t != 0) return;
                    i.op = .waiti;
                    i.imm = s;
                },
                8, 9, 10, 11 => {
                    if (!cfg.booleans) return;
                    i.op = switch (r) {
                        8 => .any4,
                        9 => .all4,
                        10 => .any8,
                        else => .all8,
                    };
                },
                else => {},
            },
            1 => i.op = .@"and",
            2 => i.op = .@"or",
            3 => i.op = .xor,
            4 => switch (r) {
                0 => i.op = if (t == 0) .ssr else .invalid,
                1 => i.op = if (t == 0) .ssl else .invalid,
                2 => i.op = if (t == 0) .ssa8l else .invalid,
                3 => i.op = if (t == 0) .ssa8b else .invalid,
                4 => {
                    if (t & 0xe != 0) return;
                    i.op = .ssai;
                    i.imm = s | (@as(u32, t & 1) << 4);
                },
                6 => i.op = .rer,
                7 => i.op = .wer,
                8 => {
                    if (s != 0 or !cfg.windowed) return;
                    i.op = .rotw;
                    i.imm = sext(t, 4);
                },
                14 => i.op = if (cfg.nsa) .nsa else .invalid,
                15 => i.op = if (cfg.nsa) .nsau else .invalid,
                else => {},
            },
            5 => {
                if (cfg.mmu == .region) {
                    // Region protection: the TLB instructions on way 0's 8
                    // entries; the 1 forms and PxTLB as well.
                }
                i.op = switch (r) {
                    3 => .ritlb0,
                    4 => if (t == 0) .iitlb else .invalid,
                    5 => .pitlb,
                    6 => .witlb,
                    7 => .ritlb1,
                    11 => .rdtlb0,
                    12 => if (t == 0) .idtlb else .invalid,
                    13 => .pdtlb,
                    14 => .wdtlb,
                    15 => .rdtlb1,
                    else => .invalid,
                };
            },
            6 => i.op = switch (s) {
                0 => .neg,
                1 => .abs,
                else => .invalid,
            },
            8 => i.op = .add,
            9 => i.op = .addx2,
            10 => i.op = .addx4,
            11 => i.op = .addx8,
            12 => i.op = .sub,
            13 => i.op = .subx2,
            14 => i.op = .subx4,
            15 => i.op = .subx8,
            else => {},
        },
        1 => switch (op2) {
            0, 1 => {
                i.op = .slli;
                // The field holds 32 - the shift.
                i.imm = 32 - ((@as(u32, op2 & 1) << 4) | t);
            },
            2, 3 => {
                i.op = .srai;
                i.imm = (@as(u32, op2 & 1) << 4) | s;
            },
            4 => {
                i.op = .srli;
                i.imm = s;
            },
            6 => {
                i.op = .xsr;
                i.imm = (@as(u32, r) << 4) | s;
            },
            8 => i.op = .src,
            9 => i.op = if (s == 0) .srl else .invalid,
            10 => i.op = if (t == 0) .sll else .invalid,
            11 => i.op = if (s == 0) .sra else .invalid,
            12 => i.op = if (cfg.mul16) .mul16u else .invalid,
            13 => i.op = if (cfg.mul16) .mul16s else .invalid,
            15 => i.op = if (!cfg.cache_ops) .invalid else switch (r) {
                0 => .lict,
                1 => .sict,
                2 => .licw,
                3 => .sicw,
                8 => .ldct,
                9 => .sdct,
                else => .invalid,
            },
            else => {},
        },
        2 => i.op = switch (op2) {
            0 => if (cfg.booleans) .andb else .invalid,
            1 => if (cfg.booleans) .andbc else .invalid,
            2 => if (cfg.booleans) .orb else .invalid,
            3 => if (cfg.booleans) .orbc else .invalid,
            4 => if (cfg.booleans) .xorb else .invalid,
            6 => if (cfg.salt) .saltu else .invalid,
            7 => if (cfg.salt) .salt else .invalid,
            8 => if (cfg.mul32) .mull else .invalid,
            10 => if (cfg.mul32_high) .muluh else .invalid,
            11 => if (cfg.mul32_high) .mulsh else .invalid,
            12 => if (cfg.div32) .quou else .invalid,
            13 => if (cfg.div32) .quos else .invalid,
            14 => if (cfg.div32) .remu else .invalid,
            15 => if (cfg.div32) .rems else .invalid,
            else => .invalid,
        },
        3 => switch (op2) {
            0 => {
                i.op = .rsr;
                i.imm = (@as(u32, r) << 4) | s;
            },
            1 => {
                i.op = .wsr;
                i.imm = (@as(u32, r) << 4) | s;
            },
            2 => {
                i.op = if (cfg.sext) .sext else .invalid;
                i.imm = @as(u32, t) + 7;
            },
            3 => {
                i.op = if (cfg.clamps) .clamps else .invalid;
                i.imm = @as(u32, t) + 7;
            },
            4 => i.op = if (cfg.minmax) .min else .invalid,
            5 => i.op = if (cfg.minmax) .max else .invalid,
            6 => i.op = if (cfg.minmax) .minu else .invalid,
            7 => i.op = if (cfg.minmax) .maxu else .invalid,
            8 => i.op = .moveqz,
            9 => i.op = .movnez,
            10 => i.op = .movltz,
            11 => i.op = .movgez,
            12 => i.op = if (cfg.booleans) .movf else .invalid,
            13 => i.op = if (cfg.booleans) .movt else .invalid,
            14 => {
                i.op = .rur;
                i.imm = (@as(u32, s) << 4) | t;
            },
            15 => {
                i.op = .wur;
                i.imm = (@as(u32, r) << 4) | s;
            },
            else => {},
        },
        4, 5 => {
            i.op = .extui;
            i.imm = (@as(u32, op1 & 1) << 4) | s;
            i.imm2 = @as(u32, op2) + 1;
        },
        8 => if (cfg.fpu) {
            // LSCX.
            i.op = switch (op2) {
                0 => .lsx,
                1 => .lsxp,
                4 => .ssx,
                5 => .ssxp,
                else => .invalid,
            };
        },
        9 => switch (op2) {
            0 => {
                if (!cfg.windowed) return;
                i.op = .l32e;
                i.imm = (@as(u32, r) << 2) -% 64;
            },
            4 => {
                if (!cfg.windowed) return;
                i.op = .s32e;
                i.imm = (@as(u32, r) << 2) -% 64;
            },
            5 => {
                if (!cfg.s32nb) return;
                i.op = .s32nb;
                i.imm = @as(u32, r) << 2;
            },
            else => {},
        },
        10 => if (cfg.fpu) {
            // FP0; op2 15 is FP1OP, by t.
            i.op = switch (op2) {
                0 => .add_s,
                1 => .sub_s,
                2 => .mul_s,
                4 => .madd_s,
                5 => .msub_s,
                6 => .maddn_s,
                7 => .divn_s,
                8 => .round_s,
                9 => .trunc_s,
                10 => .floor_s,
                11 => .ceil_s,
                12 => .float_s,
                13 => .ufloat_s,
                14 => .utrunc_s,
                15 => switch (t) {
                    0 => .mov_s,
                    1 => .abs_s,
                    3 => .const_s,
                    4 => .rfr,
                    5 => .wfr,
                    6 => .neg_s,
                    7 => .div0_s,
                    8 => .recip0_s,
                    9 => .sqrt0_s,
                    10 => .rsqrt0_s,
                    11 => .nexp01_s,
                    12 => .mksadj_s,
                    13 => .mkdadj_s,
                    14 => .addexp_s,
                    15 => .addexpm_s,
                    else => .invalid,
                },
                else => .invalid,
            };
            // The scale of ROUND.S ... (t), FLOAT.S's (t); CONST.S's value (s).
            i.imm = if (i.op == .const_s) s else t;
        },
        11 => if (cfg.fpu) {
            i.op = switch (op2) {
                1 => .un_s,
                2 => .oeq_s,
                3 => .ueq_s,
                4 => .olt_s,
                5 => .ult_s,
                6 => .ole_s,
                7 => .ule_s,
                8 => .moveqz_s,
                9 => .movnez_s,
                10 => .movltz_s,
                11 => .movgez_s,
                12 => .movf_s,
                13 => .movt_s,
                else => .invalid,
            };
        },
        else => {},
    }
    _ = w;
}

fn decodeLsai(comptime cfg: Config, i: *Insn, w: u32, imm8: u32) void {
    const t = i.t;
    switch (i.r) {
        0 => {
            i.op = .l8ui;
            i.imm = imm8;
        },
        1 => {
            i.op = .l16ui;
            i.imm = imm8 * 2;
        },
        2 => {
            i.op = .l32i;
            i.imm = imm8 * 4;
        },
        4 => {
            i.op = .s8i;
            i.imm = imm8;
        },
        5 => {
            i.op = .s16i;
            i.imm = imm8 * 2;
        },
        6 => {
            i.op = .s32i;
            i.imm = imm8 * 4;
        },
        7 => {
            // The cache instructions; a core with no caches has none (the
            // ESP32's ISA leaves op0 2, r 7 undefined: illegal).
            if (!cfg.cache_ops) return;
            switch (t) {
                0...7, 12, 14, 15 => {
                    i.op = switch (t) {
                        0 => .dpfr,
                        1 => .dpfw,
                        2 => .dpfro,
                        3 => .dpfwo,
                        4 => .dhwb,
                        5 => .dhwbi,
                        6 => .dhi,
                        7 => .dii,
                        12 => .ipf,
                        14 => .ihi,
                        else => .iii,
                    };
                    i.imm = imm8 * 4;
                },
                8 => {
                    i.op = switch (imm8 & 0xf) {
                        0 => .dpfl,
                        2 => .dhu,
                        3 => .diu,
                        4 => .diwb,
                        5 => .diwbi,
                        else => .invalid,
                    };
                    i.imm = (imm8 >> 4) * 16;
                },
                13 => {
                    i.op = switch (imm8 & 0xf) {
                        0 => .ipfl,
                        2 => .ihu,
                        3 => .iiu,
                        else => .invalid,
                    };
                    i.imm = (imm8 >> 4) * 16;
                },
                else => {},
            }
        },
        9 => {
            i.op = .l16si;
            i.imm = imm8 * 2;
        },
        10 => {
            i.op = .movi;
            i.imm = sext((@as(u32, i.s) << 8) | imm8, 12);
        },
        11 => {
            if (!cfg.release_sync) return;
            i.op = .l32ai;
            i.imm = imm8 * 4;
        },
        12 => {
            i.op = .addi;
            i.imm = sext(imm8, 8);
        },
        13 => {
            i.op = .addmi;
            i.imm = sext(imm8, 8) << 8;
        },
        14 => {
            if (!cfg.s32c1i) return;
            i.op = .s32c1i;
            i.imm = imm8 * 4;
        },
        15 => {
            if (!cfg.release_sync) return;
            i.op = .s32ri;
            i.imm = imm8 * 4;
        },
        else => {},
    }
    _ = w;
}

fn decodeSi(comptime cfg: Config, i: *Insn, w: u32, pc: u32, imm8: u32) void {
    const n = (w >> 4) & 3;
    const m = (w >> 6) & 3;
    const r = i.r;
    switch (n) {
        0 => {
            i.op = .j;
            i.imm = pc +% 4 +% sext(w >> 6, 18);
        },
        1 => {
            i.op = switch (m) {
                0 => .beqz,
                1 => .bnez,
                2 => .bltz,
                else => .bgez,
            };
            i.imm = pc +% 4 +% sext(w >> 12, 12);
        },
        2 => {
            i.op = switch (m) {
                0 => .beqi,
                1 => .bnei,
                2 => .blti,
                else => .bgei,
            };
            i.imm = pc +% 4 +% sext(imm8, 8);
            i.imm2 = b4const[r];
        },
        else => switch (m) {
            0 => {
                if (!cfg.windowed) return;
                i.op = .entry;
                i.imm = (w >> 12) * 8;
            },
            1 => {
                switch (r) {
                    0 => i.op = if (cfg.booleans) .bf else .invalid,
                    1 => i.op = if (cfg.booleans) .bt else .invalid,
                    8 => i.op = if (cfg.loops) .loop else .invalid,
                    9 => i.op = if (cfg.loops) .loopnez else .invalid,
                    10 => i.op = if (cfg.loops) .loopgtz else .invalid,
                    else => return,
                }
                // LOOP's offset is unsigned; BF's and BT's a branch's.
                i.imm = if (i.op == .bf or i.op == .bt) pc +% 4 +% sext(imm8, 8) else pc +% 4 +% imm8;
            },
            2, 3 => {
                i.op = if (m == 2) .bltui else .bgeui;
                i.imm = pc +% 4 +% sext(imm8, 8);
                i.imm2 = b4constu[r];
            },
            else => unreachable,
        },
    }
}

/// MAC16 (op0 4): op2 picks the operation and operand sources, op1 the
/// halves (bits 1-0) and the operation (3-2); the .ldinc/.lddec forms load
/// MR w (r's bits 1-0... see binutils' table).
fn decodeMac16(i: *Insn, w: u32, op1: u8, op2: u8) void {
    _ = w;
    const kind: Mac.Kind = switch (op1 >> 2) {
        0 => .umul, // only with half 0-3 in op1 0-3
        1 => .mul,
        2 => .mula,
        else => .muls,
    };
    const half: u2 = @truncate(op1 & 3);
    // The MR operands: x is r's bit 2 (m0/m1), y is t's bit 2 + 2 (m2/m3).
    i.mx = (i.r >> 2) & 1;
    i.my = ((i.t >> 2) & 1) + 2;
    i.mw = i.r & 3;
    const r = i.r;
    const s = i.s;
    const t = i.t;
    // The MR operands' fields hold nothing but the register bit: r's bits
    // 1-0 (mx) and t's bits 3, 1-0 (my) are zero, and so is a field an
    // operand does not use.
    const mx_ok = r & 0xb == 0;
    const my_ok = t & 0xb == 0;
    switch (op2) {
        // MACAA: as, at.
        7 => {
            if (r != 0) return;
            if (kind == .umul and op1 >= 4) return;
            i.op = .mac16;
            i.mac = .{ .kind = kind, .src = .aa, .half = half, .ld = 0 };
        },
        // MACAD: as, my.
        3 => {
            if (kind == .umul or r != 0 or !my_ok) return;
            i.op = .mac16;
            i.mac = .{ .kind = kind, .src = .ad, .half = half, .ld = 0 };
        },
        // MACDA: mx, at.
        6 => {
            if (kind == .umul or s != 0 or !mx_ok) return;
            i.op = .mac16;
            i.mac = .{ .kind = kind, .src = .da, .half = half, .ld = 0 };
        },
        // MACDD: mx, my.
        2 => {
            if (kind == .umul or s != 0 or !mx_ok or !my_ok) return;
            i.op = .mac16;
            i.mac = .{ .kind = kind, .src = .dd, .half = half, .ld = 0 };
        },
        // MACDA with a load: .ldinc (4), .lddec (5).
        4, 5 => {
            if (kind != .mula or r & 8 != 0) return;
            i.op = .mac16;
            i.mac = .{ .kind = .mula, .src = .da, .half = half, .ld = if (op2 == 4) 4 else -4 };
        },
        // MACDD with a load: .ldinc (0), .lddec (1).
        0, 1 => {
            if (kind != .mula or !my_ok or r & 8 != 0) return;
            i.op = .mac16;
            i.mac = .{ .kind = .mula, .src = .dd, .half = half, .ld = if (op2 == 0) 4 else -4 };
        },
        // LDINC (8), LDDEC (9): op1 0, t 0, r's top bits 0.
        8, 9 => {
            if (op1 != 0 or t != 0 or r & 0xc != 0) return;
            i.op = .mac16;
            i.mac = .{ .kind = .none, .src = .aa, .half = 0, .ld = if (op2 == 8) 4 else -4 };
        },
        else => {},
    }
}

test "esp32s3: libisa's decode, the TIE's operands, what the S3 lacks" {
    const cfg = @import("config.zig");
    const t = std.testing;
    // ee.vld.128.ip q1, a2, 16 (24-bit, op0 4: MAC16's space on the ESP32).
    var i = decode(cfg.esp32s3, 0x838124, 0);
    try t.expectEqual(Op.tie, i.op);
    try t.expectEqual(@as(u8, 3), i.len);
    try t.expectEqualStrings("ee.vld.128.ip", tie_isa.names[i.tie.opc]);
    try t.expectEqualSlices(u32, &.{ 1, 2, 16 }, i.tie.v[0..i.tie.n]);
    // ee.vmulas.s16.accx.ld.ip.qup q2, a3, -128, q4, q5, q6, q7 (format_32).
    try t.expectEqual(@as(u8, 4), length(cfg.esp32s3, 0x3f));
    i = decode(cfg.esp32s3, 0x0de7283f, 0);
    try t.expectEqualStrings("ee.vmulas.s16.accx.ld.ip.qup", tie_isa.names[i.tie.opc]);
    try t.expectEqualSlices(u32, &.{ 2, 3, @bitCast(@as(i32, -128)), 4, 5, 6, 7 }, i.tie.v[0..i.tie.n]);
    // SALT a1, a2, a3: the S3's, not the ESP32's.
    try t.expectEqual(Op.salt, decode(cfg.esp32s3, 0x721230, 0).op);
    try t.expectEqual(Op.invalid, decode(cfg.esp32, 0x721230, 0).op);
    // RUR a2, F64R_LO (234): the ESP32's DFPU accelerator, not the S3's.
    try t.expectEqual(Op.rur, decode(cfg.esp32, 0xe32ea0, 0).op);
    try t.expectEqual(Op.invalid, decode(cfg.esp32s3, 0xe32ea0, 0).op);
    // op0 14 on the ESP32 has no length; on the S3 it is format_32.
    try t.expectEqual(@as(u8, 0), length(cfg.esp32, 0x0e));
}
