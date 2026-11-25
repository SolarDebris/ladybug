/* MIPS16e by hand: clang cannot emit MIPS16, so t_mips16's code is these
 * assembler macros, one per form, encoding as QEMU decodes
 * (target/mips/tcg/mips16e_translate.c.inc). Include from a .S file.
 *
 * The code goes in section .m16, which the linker script puts at M16_BASE,
 * starting with the label m16_base: JAL's target and the PC-relative forms
 * need absolute addresses, which are M16_BASE plus a label's offset.
 *
 * Register operands are the 3-bit fields (S0 S1 V0 V1 A0-A3); MOV32R,
 * MOVR32 and the JR family's "ra" forms name a 32-bit register by number.
 * Branch targets are labels; memory offsets and immediates are in bytes
 * or plain values, scaled here. A name ending in _x is the EXTENDed form. */
#ifndef LBM_MIPS16_H
#define LBM_MIPS16_H

#define M16_BASE 0x80180000

    .equ S0, 0
    .equ S1, 1
    .equ V0, 2
    .equ V1, 3
    .equ A0, 4
    .equ A1, 5
    .equ A2, 6
    .equ A3, 7

/* An absolute address in .m16. */
#define M16_ABS(l) (M16_BASE + ((l) - m16_base))

/* EXTEND for a 16-bit immediate: its bits 15:11 and 10:5; the instruction
 * keeps 4:0. */
.macro m16_ext imm
    .2byte 0xf000 | (((\imm) >> 11) & 0x1f) | ((((\imm) >> 5) & 0x3f) << 5)
.endm

/* Op `op` (bits 15:11 and the rest) with an 8-bit field; _x: 16 bits. */
.macro m16_i8 op, rx, imm
    .2byte (\op) | ((\rx) << 8) | ((\imm) & 0xff)
.endm
.macro m16_i8x op, rx, imm
    m16_ext (\imm)
    .2byte (\op) | ((\rx) << 8) | ((\imm) & 0x1f)
.endm

.macro addiusp rx, b
    m16_i8 0x0000, \rx, (\b) >> 2
.endm
.macro addiusp_x rx, imm
    m16_i8x 0x0000, \rx, \imm
.endm
/* ADDIUPC rx, label: the label's address, from this instruction's
 * word-aligned one. */
.macro addiupc rx, l
.Lm\@:
    m16_i8 0x0800, \rx, ((M16_ABS(\l) - (M16_ABS(.Lm\@) & ~3)) >> 2)
.endm
.macro lwpc rx, l
.Lm\@:
    m16_i8 0xb000, \rx, ((M16_ABS(\l) - (M16_ABS(.Lm\@) & ~3)) >> 2)
.endm
.macro lwpc_x rx, l
.Lm\@:
    m16_i8x 0xb000, \rx, (M16_ABS(\l) - (M16_ABS(.Lm\@) & ~3))
.endm

/* Compact branches: the offset is from the next instruction. */
.macro b16 l
.Lm\@:
    .2byte 0x1000 | (((\l - .Lm\@ - 2) >> 1) & 0x7ff)
.endm
.macro b16_x l
.Lm\@:
    m16_i8x 0x1000, 0, ((\l - .Lm\@ - 4) >> 1)
.endm
.macro beqz rx, l
.Lm\@:
    m16_i8 0x2000, \rx, ((\l - .Lm\@ - 2) >> 1)
.endm
.macro bnez rx, l
.Lm\@:
    m16_i8 0x2800, \rx, ((\l - .Lm\@ - 2) >> 1)
.endm
.macro beqz_x rx, l
.Lm\@:
    m16_i8x 0x2000, \rx, ((\l - .Lm\@ - 4) >> 1)
.endm
.macro bnez_x rx, l
.Lm\@:
    m16_i8x 0x2800, \rx, ((\l - .Lm\@ - 4) >> 1)
.endm
.macro bteqz l
.Lm\@:
    m16_i8 0x6000, 0, ((\l - .Lm\@ - 2) >> 1)
.endm
.macro btnez l
.Lm\@:
    m16_i8 0x6100, 0, ((\l - .Lm\@ - 2) >> 1)
.endm
.macro bteqz_x l
.Lm\@:
    m16_i8x 0x6000, 0, ((\l - .Lm\@ - 4) >> 1)
.endm
.macro btnez_x l
.Lm\@:
    m16_i8x 0x6100, 0, ((\l - .Lm\@ - 4) >> 1)
.endm

/* JAL (stays in MIPS16) and JALX (to MIPS32 code), with a delay slot. */
.macro jal16 l, x=0
    .2byte 0x1800 | ((\x) << 10) | (((M16_ABS(\l) >> 18) & 0x1f) << 5) | ((M16_ABS(\l) >> 23) & 0x1f)
    .2byte (M16_ABS(\l) >> 2) & 0xffff
.endm
.macro jalx16 l
    jal16 \l, 1
.endm

/* SLL/SRL/SRA rx, ry, sa (1-8); _x: 0-31. */
.macro shift f, rx, ry, sa
    .2byte 0x3000 | ((\rx) << 8) | ((\ry) << 5) | (((\sa) & 7) << 2) | (\f)
.endm
.macro sll16 rx, ry, sa
    shift 0, \rx, \ry, \sa
.endm
.macro srl16 rx, ry, sa
    shift 2, \rx, \ry, \sa
.endm
.macro sra16 rx, ry, sa
    shift 3, \rx, \ry, \sa
.endm
.macro shift_x f, rx, ry, sa
    .2byte 0xf000 | ((\sa) << 6)
    .2byte 0x3000 | ((\rx) << 8) | ((\ry) << 5) | (\f)
.endm

/* ADDIU ry, rx, imm4 (RRI-A); _x: 15 bits. */
.macro addiu3 ry, rx, imm
    .2byte 0x4000 | ((\rx) << 8) | ((\ry) << 5) | ((\imm) & 0xf)
.endm
.macro addiu3_x ry, rx, imm
    .2byte 0xf000 | (((\imm) >> 11) & 0xf) | ((((\imm) >> 4) & 0x7f) << 4)
    .2byte 0x4000 | ((\rx) << 8) | ((\ry) << 5) | ((\imm) & 0xf)
.endm
.macro addiu8 rx, imm
    m16_i8 0x4800, \rx, \imm
.endm
.macro addiu8_x rx, imm
    m16_i8x 0x4800, \rx, \imm
.endm
.macro slti rx, imm
    m16_i8 0x5000, \rx, \imm
.endm
.macro slti_x rx, imm
    m16_i8x 0x5000, \rx, \imm
.endm
.macro sltiu rx, imm
    m16_i8 0x5800, \rx, \imm
.endm
.macro sltiu_x rx, imm
    m16_i8x 0x5800, \rx, \imm
.endm
.macro li16 rx, imm
    m16_i8 0x6800, \rx, \imm
.endm
.macro li16_x rx, imm
    m16_i8x 0x6800, \rx, \imm
.endm
.macro cmpi rx, imm
    m16_i8 0x7000, \rx, \imm
.endm
.macro cmpi_x rx, imm
    m16_i8x 0x7000, \rx, \imm
.endm

/* The I8 group. */
.macro swrasp b
    .2byte 0x6200 | ((\b) >> 2)
.endm
.macro swrasp_x imm
    m16_i8x 0x6200, 0, \imm
.endm
.macro adjsp b
    .2byte 0x6300 | (((\b) >> 3) & 0xff)
.endm
.macro adjsp_x imm
    m16_i8x 0x6300, 0, \imm
.endm
/* SAVE/RESTORE frame (8-128), ra, s0, s1; _x: also s2.. (xsregs) and the
 * argument registers (aregs), frame 0-2040. */
.macro save16 frame, ra=0, s0=0, s1=0
    .2byte 0x6480 | ((\ra) << 6) | ((\s0) << 5) | ((\s1) << 4) | (((\frame) >> 3) & 0xf)
.endm
.macro restore16 frame, ra=0, s0=0, s1=0
    .2byte 0x6400 | ((\ra) << 6) | ((\s0) << 5) | ((\s1) << 4) | (((\frame) >> 3) & 0xf)
.endm
.macro save16_x frame, ra, s0, s1, xsregs, aregs
    .2byte 0xf000 | ((\xsregs) << 8) | ((((\frame) >> 7) & 0xf) << 4) | (\aregs)
    .2byte 0x6480 | ((\ra) << 6) | ((\s0) << 5) | ((\s1) << 4) | (((\frame) >> 3) & 0xf)
.endm
.macro restore16_x frame, ra, s0, s1, xsregs, aregs
    .2byte 0xf000 | ((\xsregs) << 8) | ((((\frame) >> 7) & 0xf) << 4) | (\aregs)
    .2byte 0x6400 | ((\ra) << 6) | ((\s0) << 5) | ((\s1) << 4) | (((\frame) >> 3) & 0xf)
.endm
/* MOV32R r32, rz (r32's field split: its low three bits above);
 * MOVR32 ry, r32. */
.macro mov32r r32, rz
    .2byte 0x6500 | (((\r32) & 7) << 5) | (((\r32) >> 3) << 3) | (\rz)
.endm
.macro movr32 ry, r32
    .2byte 0x6700 | ((\ry) << 5) | (\r32)
.endm
.macro nop16
    .2byte 0x6500
.endm

/* Loads and stores: op ry, offset(rx). */
.macro m16_mem op, scale, ry, off, rx
    .2byte (\op) | ((\rx) << 8) | ((\ry) << 5) | (((\off) >> (\scale)) & 0x1f)
.endm
.macro m16_mem_x op, ry, off, rx
    m16_ext (\off)
    .2byte (\op) | ((\rx) << 8) | ((\ry) << 5) | ((\off) & 0x1f)
.endm
.macro lb16 ry, off, rx
    m16_mem 0x8000, 0, \ry, \off, \rx
.endm
.macro lh16 ry, off, rx
    m16_mem 0x8800, 1, \ry, \off, \rx
.endm
.macro lw16 ry, off, rx
    m16_mem 0x9800, 2, \ry, \off, \rx
.endm
.macro lbu16 ry, off, rx
    m16_mem 0xa000, 0, \ry, \off, \rx
.endm
.macro lhu16 ry, off, rx
    m16_mem 0xa800, 1, \ry, \off, \rx
.endm
.macro sb16 ry, off, rx
    m16_mem 0xc000, 0, \ry, \off, \rx
.endm
.macro sh16 ry, off, rx
    m16_mem 0xc800, 1, \ry, \off, \rx
.endm
.macro sw16 ry, off, rx
    m16_mem 0xd800, 2, \ry, \off, \rx
.endm
.macro lb16_x ry, off, rx
    m16_mem_x 0x8000, \ry, \off, \rx
.endm
.macro lh16_x ry, off, rx
    m16_mem_x 0x8800, \ry, \off, \rx
.endm
.macro lw16_x ry, off, rx
    m16_mem_x 0x9800, \ry, \off, \rx
.endm
.macro lbu16_x ry, off, rx
    m16_mem_x 0xa000, \ry, \off, \rx
.endm
.macro lhu16_x ry, off, rx
    m16_mem_x 0xa800, \ry, \off, \rx
.endm
.macro sb16_x ry, off, rx
    m16_mem_x 0xc000, \ry, \off, \rx
.endm
.macro sh16_x ry, off, rx
    m16_mem_x 0xc800, \ry, \off, \rx
.endm
.macro sw16_x ry, off, rx
    m16_mem_x 0xd800, \ry, \off, \rx
.endm
.macro lwsp rx, b
    m16_i8 0x9000, \rx, (\b) >> 2
.endm
.macro swsp rx, b
    m16_i8 0xd000, \rx, (\b) >> 2
.endm
.macro lwsp_x rx, imm
    m16_i8x 0x9000, \rx, \imm
.endm
.macro swsp_x rx, imm
    m16_i8x 0xd000, \rx, \imm
.endm

/* RRR: ADDU, SUBU rz, rx, ry. */
.macro addu16 rz, rx, ry
    .2byte 0xe000 | ((\rx) << 8) | ((\ry) << 5) | ((\rz) << 2) | 1
.endm
.macro subu16 rz, rx, ry
    .2byte 0xe000 | ((\rx) << 8) | ((\ry) << 5) | ((\rz) << 2) | 3
.endm

/* RR. */
.macro rr rx, ry, f
    .2byte 0xe800 | ((\rx) << 8) | ((\ry) << 5) | (\f)
.endm
.macro jr16 rx
    rr \rx, 0, 0
.endm
.macro jr16_ra
    rr 0, 1, 0
.endm
.macro jalr16 rx
    rr \rx, 2, 0
.endm
.macro jrc16 rx
    rr \rx, 4, 0
.endm
.macro jrc16_ra
    rr 0, 5, 0
.endm
.macro jalrc16 rx
    rr \rx, 6, 0
.endm
.macro sdbbp16
    rr 0, 0, 1
.endm
.macro slt16 rx, ry
    rr \rx, \ry, 2
.endm
.macro sltu16 rx, ry
    rr \rx, \ry, 3
.endm
/* SLLV/SRLV/SRAV ry, rx: ry shifted by rx. */
.macro sllv16 ry, rx
    rr \rx, \ry, 4
.endm
.macro break16 code=0
    rr ((\code) >> 3), ((\code) & 7), 5
.endm
.macro srlv16 ry, rx
    rr \rx, \ry, 6
.endm
.macro srav16 ry, rx
    rr \rx, \ry, 7
.endm
.macro cmp16 rx, ry
    rr \rx, \ry, 10
.endm
.macro neg16 rx, ry
    rr \rx, \ry, 11
.endm
.macro and16 rx, ry
    rr \rx, \ry, 12
.endm
.macro or16 rx, ry
    rr \rx, \ry, 13
.endm
.macro xor16 rx, ry
    rr \rx, \ry, 14
.endm
.macro not16 rx, ry
    rr \rx, \ry, 15
.endm
.macro mfhi16 rx
    rr \rx, 0, 16
.endm
.macro mflo16 rx
    rr \rx, 0, 18
.endm
.macro zeb16 rx
    rr \rx, 0, 17
.endm
.macro zeh16 rx
    rr \rx, 1, 17
.endm
.macro seb16 rx
    rr \rx, 4, 17
.endm
.macro seh16 rx
    rr \rx, 5, 17
.endm
.macro mult16 rx, ry
    rr \rx, \ry, 24
.endm
.macro multu16 rx, ry
    rr \rx, \ry, 25
.endm
.macro div16 rx, ry
    rr \rx, \ry, 26
.endm
.macro divu16 rx, ry
    rr \rx, \ry, 27
.endm

#endif
