/* t_mips16's MIPS16e code (see t_mips16.c), hand-encoded with mips16.h.
 * Each function is entered at its odd address from MIPS32 C code and
 * returns with JR ra, which takes the caller's even address back to
 * MIPS32. */
#include "mips16.h"

    .set noreorder
    .set noat
    .section .m16, "ax"
    .globl m16_base
m16_base:

/* u32 m16_alu(u32 *out, u32 x, u32 y): every ALU form into out[]; returns
 * the number of words. */
    .globl m16_alu
    .p2align 2
m16_alu:
    save16      32, 1, 1, 1
    addiu3      S0, A1, 0               /* s0 = x, s1 = y */
    addiu3      S1, A2, 0
    li16        V0, 0xa5
    sw16        V0, 0, A0
    li16_x      V1, 0xbeef
    sw16        V1, 4, A0
    addiu8      V0, -3
    addiu8_x    V0, -0x1234
    sw16        V0, 8, A0
    addiu3      V1, S0, -5
    addiu3_x    V1, V1, -16000
    sw16        V1, 12, A0
    addu16      V0, S0, S1
    subu16      V1, S0, S1
    sw16        V0, 16, A0
    sw16        V1, 20, A0
    slt16       S0, S1
    movr32      V0, 24
    sw16        V0, 24, A0
    sltu16      S0, S1
    movr32      V0, 24
    sw16        V0, 28, A0
    slti        S0, 0x80
    movr32      V0, 24
    sw16        V0, 32, A0
    sltiu_x     S0, -2
    movr32      V0, 24
    sw16        V0, 36, A0
    cmpi        S0, 0x5a
    movr32      V0, 24
    sw16        V0, 40, A0
    cmp16       S0, S1
    movr32      V0, 24
    sw16        V0, 44, A0
    cmpi_x      S1, 0xf00d
    movr32      V0, 24
    sw16        V0, 48, A0
    sll16       V0, S0, 8               /* sa field 0 is 8 */
    sw16        V0, 52, A0
    srl16       V1, S1, 3
    sw16        V1, 56, A0
    sra16       V0, S1, 1
    sw16        V0, 60, A0
    shift_x     0, V0, S0, 31
    sw16        V0, 64, A0
    shift_x     3, V1, S1, 17
    sw16        V1, 68, A0
    shift_x     2, V0, S1, 0
    sw16        V0, 72, A0
    li16        V1, 35                  /* shifts use the low five bits */
    addiu3      V0, S0, 0
    sllv16      V0, V1
    sw16        V0, 76, A0
    addiu3      V0, S1, 0
    srav16      V0, V1
    sw16        V0, 80, A0
    addiu3      V0, S1, 0
    srlv16      V0, V1
    sw16        V0, 84, A0
    neg16       V0, S1
    sw16        V0, 88, A0
    addiu3      V0, S0, 0
    and16       V0, S1
    sw16        V0, 92, A0
    addiu3      V0, S0, 0
    or16        V0, S1
    sw16        V0, 96, A0
    addiu3      V0, S0, 0
    xor16       V0, S1
    sw16        V0, 100, A0
    not16       V0, S1
    sw16        V0, 104, A0
    addiu3      V0, S1, 0
    zeb16       V0
    sw16        V0, 108, A0
    addiu3      V0, S1, 0
    zeh16       V0
    sw16        V0, 112, A0
    addiu3      V0, S1, 0
    seb16       V0
    sw16        V0, 116, A0
    addiu3      V0, S1, 0
    seh16       V0
    sw16        V0, 120, A0
    mult16      S0, S1
    mfhi16      V0
    mflo16      V1
    sw16        V0, 124, A0
    sw16_x      V1, 128, A0
    multu16     S0, S1
    mfhi16      V0
    mflo16      V1
    sw16_x      V0, 132, A0
    sw16_x      V1, 136, A0
    div16       S0, S1
    mfhi16      V0
    mflo16      V1
    sw16_x      V0, 140, A0
    sw16_x      V1, 144, A0
    divu16      S0, S1
    mfhi16      V0
    mflo16      V1
    sw16_x      V0, 148, A0
    sw16_x      V1, 152, A0
    mov32r      8, S0                   /* t0 = x; v0 = t0 + 1 */
    movr32      V0, 8
    addiu8      V0, 1
    sw16_x      V0, 156, A0
    addiusp     V0, 1020
    addiusp_x   V1, -4
    subu16      V0, V0, V1
    sw16_x      V0, 160, A0
    li16        V0, 41
    restore16   32, 1, 1, 1
    jr16_ra
    nop16

/* u32 m16_mem(u32 *out, u8 *buf): loads and stores of each size, through
 * a register, $sp and the PC; returns the number of words. */
    .globl m16_mem
    .p2align 2
m16_mem:
    save16      16, 1
    lb16        V0, 1, A1
    sw16        V0, 0, A0
    lbu16       V0, 3, A1
    sw16        V0, 4, A0
    lh16        V0, 2, A1
    sw16        V0, 8, A0
    lhu16       V0, 6, A1
    sw16        V0, 12, A0
    lw16        V0, 4, A1
    sw16        V0, 16, A0
    addiu3_x    A3, A1, 16
    lb16_x      V0, -13, A3
    sw16        V0, 20, A0
    lh16_x      V0, -10, A3
    sw16        V0, 24, A0
    lw16_x      V0, -12, A3
    sw16        V0, 28, A0
    lbu16_x     V0, -9, A3
    lhu16_x     V1, -2, A3
    addu16      V0, V0, V1
    sw16        V0, 32, A0
    li16        V0, 0x77
    sb16        V0, 0, A1
    li16_x      V0, 0x1234
    sh16        V0, 10, A1
    li16        V0, 0x5a
    sw16        V0, 12, A1
    li16        V0, 0x81
    sb16_x      V0, -1, A3
    sh16_x      V0, -8, A3
    sw16_x      V0, 4, A3
    li16_x      V1, 0x9999
    swsp        V1, 4
    lwsp        V0, 4
    sw16        V0, 36, A0
    swrasp      8
    lwsp        V0, 8
    sw16        V0, 40, A0
    swsp_x      V1, 0
    lwsp_x      V0, 0
    sw16        V0, 44, A0
    swrasp_x    0
    adjsp       -8
    adjsp       8
    adjsp_x     -64
    lwsp_x      V0, 64
    adjsp_x     64
    sw16        V0, 48, A0
    lwpc        V0, 1f
    sw16        V0, 52, A0
    lwpc_x      V0, 2f
    sw16        V0, 56, A0
    addiupc     V0, 1f
    sw16        V0, 60, A0
    addiusp_x   V0, 0
    sw16_x      V0, 64, A0
    li16        V0, 17
    restore16   16, 1
    jr16_ra
    nop16
    .p2align 2
1:  .word 0xcafef00d
2:  .word 0x12345678

/* u32 m16_branch(void): compact branches both ways, a loop, JAL, JALX to
 * MIPS32, JALR, JALRC, JR, JRC; returns the trail of what ran. */
    .globl m16_branch
    .p2align 2
m16_branch:
    save16      32, 1, 1, 1
    li16        V1, 0
    b16         1f
    addiu8      V1, 100
1:  addiu8      V1, 1
    li16        V0, 0
    beqz        V0, 1f
    addiu8      V1, 100
1:  bnez        V0, 1f
    addiu8      V1, 2
1:  cmpi        V0, 0
    bteqz       1f
    addiu8      V1, 100
1:  btnez       1f
    addiu8      V1, 4
1:  b16_x       1f
    addiu8      V1, 100
1:  beqz_x      V0, 1f
    addiu8      V1, 100
1:  bnez_x      V0, 1f
    addiu8      V1, 8
1:  bteqz_x     1f
    addiu8      V1, 100
1:  btnez_x     1f
    addiu8      V1, 16
1:  li16        V0, 5                   /* a loop: v1 += 5 * 32 */
2:  addiu8      V1, 32
    addiu8      V0, -1
    bnez        V0, 2b
    sll16       V1, V1, 4
    jal16       m16_leaf                /* +0x40 in the leaf, +1 in the slot */
    addiu8      V1, 1
    jalx16      m32_leaf                /* +0x100 in MIPS32, +2 in the slot */
    addiu8      V1, 2
    addiupc     A2, m16_leaf2
    addiu8      A2, 1
    jalr16      A2                      /* the leaf: +0x200 */
    addiu8      V1, 4
    addiupc     A3, m16_leaf2
    addiu8      A3, 1
    jalrc16     A3
    addiupc     A2, 1f
    addiu8      A2, 1
    jr16        A2
    addiu8      V1, 8
    addiu8      V1, 100
    .p2align 2
1:  addiupc     A2, 1f
    addiu8      A2, 1
    jrc16       A2
    addiu8      V1, 100
    .p2align 2
1:  addiupc     A2, m32_leaf
    jalr16      A2                      /* to MIPS32 by an even target */
    nop16
    addiu3      V0, V1, 0
    restore16   32, 1, 1, 1
    jr16_ra
    nop16

    .p2align 2                          /* JAL and JALX targets are words */
m16_leaf:
    addiu8      V1, 0x40
    jr16_ra
    nop16
    .p2align 2
m16_leaf2:
    addiu8_x    V1, 0x200
    jrc16_ra

/* A MIPS32 leaf, called by JALX and by JALR: back by JR ra, whose bit 0
 * says MIPS16. */
    .p2align 2
m32_leaf:
    jr          $ra
    addiu       $v1, $v1, 0x100

/* Exceptions, each a function of its own (t_mips16.c's handler resumes at
 * `resume_at` if it is set, else after the instruction). */
    .globl m16_break, m16_adel, m16_slot, m16_slot_resume, m16_jal_slot
    .globl m16_jal_slot_resume, m16_ri, m16_ri_resume, m16_branch_slot
    .globl m16_branch_slot_resume, m32_jalx_slot, m32_jalx_slot_resume
    .p2align 2
m16_break:                              /* BREAK; ERET to MIPS16 */
    break16     9
    li16        V0, 1
    jr16_ra
    nop16
    .p2align 2
m16_adel:                               /* u32 m16_adel(u32 *misaligned) */
    li16        V0, 3
    lw16        V0, 0, A0
    jr16_ra
    nop16
    .p2align 2
m16_slot:                               /* a fault in JR's slot */
    addiupc     A2, m16_slot_resume
    addiu8      A2, 1
    jr16        A2
    lw16        V0, 0, A0
    .p2align 2
m16_slot_resume:
    li16        V0, 5
    jr16_ra
    nop16
    .p2align 2
m16_jal_slot:                           /* ... in JAL's */
    addiu3      V1, A0, 0
    save16      8, 1
    jal16       m16_leaf
    lw16        V0, 0, V1
m16_jal_slot_resume:
    restore16   8, 1
    li16        V0, 7
    jr16_ra
    nop16
    .p2align 2
m16_ri:                                 /* SAVE with aregs 15 */
    save16_x    8, 1, 0, 0, 0, 15
m16_ri_resume:
    li16        V0, 9
    jr16_ra
    nop16
    .p2align 2
m16_branch_slot:                        /* a branch in JR's slot */
    addiupc     A2, m16_branch_slot_resume
    addiu8      A2, 1
    jr16        A2
    b16         m16_branch_slot_resume
    .p2align 2
m16_branch_slot_resume:
    li16        V0, 11
    jr16_ra
    nop16
    .p2align 2
m32_jalx_slot:                          /* MIPS32: a fault in JALX's slot */
    move        $t0, $ra
    .word       (29 << 26) | ((M16_ABS(m16_leaf) >> 2) & 0x3ffffff)     /* jalx m16_leaf */
    lw          $v0, 0($a0)
m32_jalx_slot_resume:
    jr          $t0
    li          $v0, 13
