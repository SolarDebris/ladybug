/* t_aa32's EL0 program (PLAN.md M25 EL-2): A32 and T32 at EL0 under the
 * AArch64 EL1 of t_aa32.c, which ERETs here in A32 state with r0 the
 * results buffer and sp a stack of its own. Position independent (it is
 * assembled for ARMv7-A and included into the AArch64 image as a blob):
 * PC-relative literals only. Each exception it raises EL1 logs and skips
 * (or, for an SVC, answers in r0); SVC #0xff goes back to EL1 for good. */
    .syntax unified
    .arch armv7-a
    .fpu neon-vfpv4
    .arch_extension idiv
    .arch_extension mp
    .text
    .arm
    .global aa32_user
aa32_user:
    mov r4, r0
    /* ALU, flags, multiply and divide. */
    mov r1, #0x80000000
    adds r2, r1, r1                  @ Z, C and V
    mrs r3, apsr
    str r3, [r4, #0]
    movw r5, #0x1234
    movt r5, #0x5678
    mul r6, r5, r5
    str r6, [r4, #4]
    umull r7, r8, r5, r5
    str r7, [r4, #8]
    str r8, [r4, #12]
    sdiv r9, r6, r5
    str r9, [r4, #16]
    cmp r5, r6
    movlt r10, #1
    movge r10, #2
    str r10, [r4, #20]
    push {r4-r10, lr}
    mov r5, #0
    mov r6, #0
    pop {r4-r10, lr}
    msr APSR_nzcvq, #0xf8000000
    mrs r3, apsr
    str r3, [r4, #24]
    msr APSR_nzcvq, #0
    /* SVC from A32: EL1 answers in r0. */
    mov r0, #0x11
    svc #0x123456
    str r0, [r4, #28]
    /* The thread ID registers; a CP15 barrier. */
    mrc p15, 0, r1, c13, c0, 3       @ TPIDRURO
    str r1, [r4, #32]
    ldr r2, =0xcafef00d
    mcr p15, 0, r2, c13, c0, 2       @ TPIDRURW
    mrc p15, 0, r3, c13, c0, 2
    str r3, [r4, #36]
    mcr p15, 0, r0, c7, c10, 5       @ CP15DMB
    /* A Data Abort: an unaligned word, the MMU off (Device memory). */
    add r1, r4, #1
    ldr r2, [r1]
    /* UNDEFINED: SCTLR is not EL0's; nor is MRS of SPSR. */
    mrc p15, 0, r2, c1, c0, 0
    mrs r2, spsr
    /* VFP and Advanced SIMD; FPSCR. */
    vmov.f64 d0, #1.5
    vmov.f64 d1, #2.5
    vadd.f64 d2, d0, d1
    vmov r5, r6, d2
    str r5, [r4, #40]
    str r6, [r4, #44]
    vmov.f32 s8, #0.5
    vdiv.f32 s9, s8, s8
    vmov r7, s9
    str r7, [r4, #48]
    vmrs r7, fpscr
    str r7, [r4, #52]
    vmov.i32 q3, #3
    vadd.i32 q4, q3, q3
    vmov r5, r6, d9
    add r5, r5, r6
    str r5, [r4, #56]
    /* Big-endian data for one load. */
    setend be
    ldr r8, [r4, #4]
    setend le
    str r8, [r4, #60]
    /* The exclusives. */
    ldrex r5, [r4]
    strex r6, r5, [r4]
    str r6, [r4, #64]
    /* To Thumb. */
    adr r1, thumb_part + 1
    bx r1

    .thumb
    .balign 4
thumb_part:
    movs r1, #5
    cmp r1, #5
    itte eq
    addeq r1, #1
    svceq #0x42                      @ 16 bits, in an IT block
    subne r1, #10
    str r1, [r4, #68]
    /* UNDEFINED in an IT block: EL1 sees the ITSTATE before it. */
    cmp r1, r1
    ite eq
    mrceq p15, 0, r2, c1, c0, 0
    movne r2, #7
    str r2, [r4, #72]
    bkpt #0x17
    wfi                              @ trapped: SCTLR_EL1.nTWI is clear
    /* Thumb-2. */
    ldr r0, =0x12345678
    rev r1, r0
    clz r2, r1
    ubfx r3, r0, #4, #8
    bfi r0, r3, #20, #4
    adds r1, r1, r2
    str r0, [r4, #76]
    str r1, [r4, #80]
    strd r2, r3, [r4, #84]
    ldrd r5, r6, [r4, #84]
    add r5, r6
    str r5, [r4, #92]
    movs r0, #0
    cbz r0, 1f
    movs r0, #9
1:  adds r0, #2
    tbb [pc, r0]
2:  .byte 0, 1, 2, 3
3:  movs r7, #0x33
    b 4f
    nop
4:  str r7, [r4, #96]
    mrs r3, apsr
    str r3, [r4, #100]
    /* Back to A32, then home. */
    adr r1, arm_end
    bx r1
    .ltorg

    .arm
    .balign 4
arm_end:
    mov r0, #0x99
    svc #0xff
    b .
    .ltorg
