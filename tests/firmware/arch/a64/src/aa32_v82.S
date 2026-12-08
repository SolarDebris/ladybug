/* t_aa32v82's EL0 program (PLAN.md M30 CV-3): what QEMU's `-cpu max` adds
 * to AArch32, at EL0 under t_aa32.c's AArch64 EL1 -- FEAT_FP16's scalar and
 * Advanced SIMD forms, VMOV/VLDR/VSTR of halves, VMOVX/VINS, JSCVT, BF16,
 * RDM, DotProd, I8MM, FHM, FCMA and SB, in A32 and then in T32. Each group
 * folds D0-D7 and FPSCR into one result word. r0 is the results buffer (32
 * words; 28-31 scratch); SVC #0xff goes back to EL1. Position independent,
 * as aa32_user.S. */
    .syntax unified
    .text

/* D0-D7 and FPSCR into one word at [r4, #off]. */
.macro FOLD off
    vmov r5, r6, d0
    vmov r7, r8, d1
    eor r5, r5, r6, ror #7
    eor r5, r5, r7, ror #13
    eor r5, r5, r8, ror #19
    vmov r6, r7, d2
    vmov r8, r9, d3
    eor r5, r5, r6, ror #3
    eor r5, r5, r7, ror #11
    eor r5, r5, r8, ror #17
    eor r5, r5, r9, ror #23
    vmov r6, r7, d4
    vmov r8, r9, d5
    eor r5, r5, r6, ror #5
    eor r5, r5, r7, ror #9
    eor r5, r5, r8, ror #21
    eor r5, r5, r9, ror #27
    vmov r6, r7, d6
    vmov r8, r9, d7
    eor r5, r5, r6, ror #1
    eor r5, r5, r7, ror #15
    eor r5, r5, r8, ror #25
    eor r5, r5, r9, ror #29
    vmrs r6, fpscr
    eor r5, r5, r6
    str r5, [r4, #\off]
.endm

/* D0-D7 from the data (r10), FPSCR = \fpscr. */
.macro LOAD data, fpscr
    vldm r10, {d0-d7}
    ldr r1, =\fpscr
    vmsr fpscr, r1
.endm

/* The groups, at results word \base / 4 on. */
.macro GROUPS base, data
    LOAD \data, 0
    vadd.f16 s0, s1, s2
    vfma.f16 s3, s4, s5
    vdiv.f16 s6, s7, s8
    vsqrt.f16 s9, s10
    vcvt.s32.f16 s11, s12
    vcvt.f16.u32 s13, s14
    vrinta.f16 s15, s0
    vmaxnm.f16 s1, s2, s3
    vcmpe.f16 s4, s5
    vmrs APSR_nzcv, fpscr
    vselgt.f16 s5, s6, s7
    FOLD \base
    LOAD \data, 0x00080000
    vmul.f16 s0, s1, s2
    vnmla.f16 s3, s4, s5
    vcvt.s16.f16 s6, s6, #4
    vcvt.f16.s16 s7, s7, #2
    vmovx.f16 s8, s9
    vins.f16 s10, s11
    vmov.f16 r1, s12
    vmov.f16 s13, r1
    vstr.16 s14, [r4, #114]
    vldr.16 s15, [r4, #114]
    vldr.16 s1, [r4, #2]
    vmov.f16 s2, #-1.75
    FOLD (\base + 4)
    LOAD \data, 0x01c00000
    vjcvt.s32.f64 s0, d1
    vmrs r1, fpscr
    vmov s1, r1
    vjcvt.s32.f64 s2, d2
    vcvtb.bf16.f32 s6, s7
    vcvtt.bf16.f32 s8, s9
    FOLD (\base + 8)
    LOAD \data, 0
    vadd.f16 q0, q1, q2
    vcge.f16 d6, d7, d0
    vrecpe.f16 d7, d1
    vrsqrts.f16 d5, d2, d3
    vcvt.s16.f16 q4, q3, #3
    vmla.f16 d1, d2, d3[2]
    vrintm.f16 d2, d4
    vcvta.u16.f16 d3, d5
    FOLD (\base + 12)
    LOAD \data, 0x00080000
    vabd.f16 q0, q1, q2
    vpadd.f16 d6, d7, d0
    vcvt.f16.u16 d7, d1
    vminnm.f16 d5, d2, d3
    vrsqrte.f16 d4, d3
    FOLD (\base + 16)
    LOAD \data, 0
    vqrdmlah.s16 d0, d1, d2
    vqrdmlsh.s32 q1, q2, q3
    vqrdmlah.s32 d6, d7, d5[1]
    vsdot.s8 d7, d6, d5
    vudot.u8 q2, q3, d4[1]
    FOLD (\base + 20)
    LOAD \data, 0
    vusdot.s8 d0, d1, d2
    vsudot.u8 d1, d2, d3[0]
    vsmmla.s8 q2, q3, q1
    vummla.u8 q3, q0, q2
    vusmmla.s8 q1, q2, q0
    sb
    FOLD (\base + 24)
    LOAD \data, 0
    vfmal.f16 d0, s2, s3
    vfmsl.f16 q1, d4, d5
    vfmal.f16 d6, s4, s5[1]
    vcadd.f16 d7, d1, d2, #90
    vcmla.f32 q2, q3, q0, #270
    vcmla.f16 d3, d4, d5[1], #180
    FOLD (\base + 28)
    LOAD \data, 0
    vdot.bf16 d0, d1, d2
    vdot.bf16 q1, q2, d6[1]
    vmmla.bf16 q3, q0, q1
    vfmab.bf16 q2, q3, q0
    vfmat.bf16 q0, q1, d4[3]
    vcvt.bf16.f32 d7, q2
    FOLD (\base + 32)
.endm

    .arm
    .global aa32_v82
aa32_v82:
    b 1f
    .balign 8
data_a:
    .word 0x3c003e00, 0xc1007bff, 0x00010400, 0x7c00fc00, 0x7e005640, 0x3555c8b0, 0x38004248, 0x02008155
    .word 0x9999999a, 0x400c9999, 0xffc00000, 0xc1dfffff, 0x3f8ccccd, 0x7f7fffff, 0x01ff80fe, 0x7f017fe3
    .word 0x47003fc0, 0xbf800000, 0x12345678, 0x9abcdef0, 0x0badf00d, 0xfeedface, 0x80018000, 0x7fff7fff
    .word 0x3c00bc00, 0x6400fbff, 0x03ff0001, 0x00800000, 0xc8b03555, 0x4248b800, 0x7bfe0401, 0x3e01c0ff
1:  mov r4, r0
    adr r10, data_a
    GROUPS 0, data_a
    /* T32: the same groups. */
    adr r1, v82_t + 1
    bx r1
    .ltorg

    .thumb
    .balign 4
v82_t:
    b 1f
    .balign 8
data_t:
    .word 0x3c003e00, 0xc1007bff, 0x00010400, 0x7c00fc00, 0x7e005640, 0x3555c8b0, 0x38004248, 0x02008155
    .word 0x9999999a, 0x400c9999, 0xffc00000, 0xc1dfffff, 0x3f8ccccd, 0x7f7fffff, 0x01ff80fe, 0x7f017fe3
    .word 0x47003fc0, 0xbf800000, 0x12345678, 0x9abcdef0, 0x0badf00d, 0xfeedface, 0x80018000, 0x7fff7fff
    .word 0x3c00bc00, 0x6400fbff, 0x03ff0001, 0x00800000, 0xc8b03555, 0x4248b800, 0x7bfe0401, 0x3e01c0ff
1:  adr r10, data_t
    GROUPS 36, data_t
    adr r1, v82_end
    bx r1
    .ltorg

    .arm
    .balign 4
v82_end:
    mov r0, #0x99
    svc #0xff
    b .
    .ltorg
