/* t_aa32v8's EL0 program (PLAN.md M29 CV-1): ARMv8-A's AArch32 additions
 * at EL0 under t_aa32.c's AArch64 EL1 -- load-acquire/store-release and the
 * acquire/release exclusives, CRC32, VSEL, VMAXNM, VRINT, VCVTA, VCVTB/T
 * with doubles and the Advanced SIMD crypto, VMAXNM, VRINT and VCVT forms,
 * in A32 and then in T32. r0 is the results buffer (32 words); SVC #0xff
 * goes back to EL1. Position independent, as aa32_user.S. */
    .syntax unified
    .arch armv8-a
    .fpu crypto-neon-fp-armv8
    .arch_extension crc
    .text
    .arm
    .global aa32_v8
aa32_v8:
    mov r4, r0
    /* Load-acquire / store-release, plain and exclusive. */
    add r7, r4, #120
    add r9, r4, #124
    ldr r1, =0x80c0ffee
    stl r1, [r7]
    lda r2, [r7]
    ldab r3, [r7]
    add r2, r2, r3
    stlh r2, [r9]
    ldaexh r5, [r9]
    add r5, r5, #1
    stlexh r6, r5, [r9]
    lsl r6, r6, #16
    add r5, r5, r6
    str r5, [r4, #0]
    mov r8, #0x11
    mov r9, #0x22
    ldaexd r10, r11, [r7]
    stlexd r12, r8, r9, [r7]
    add r10, r10, r11
    add r10, r10, r12
    str r10, [r4, #4]
    ldr r8, [r7]
    ldr r9, [r7, #4]
    add r8, r8, r9, lsl #4
    str r8, [r4, #8]
    /* CRC32 and CRC32C. */
    mvn r1, #0
    ldr r2, =0x12345678
    crc32b r3, r1, r2
    crc32h r3, r3, r2
    crc32w r3, r3, r2
    str r3, [r4, #12]
    crc32cb r3, r1, r2
    crc32ch r3, r3, r2
    crc32cw r3, r3, r2
    str r3, [r4, #16]
    /* VFP: VSEL, VMAXNM, VRINTA/X, VCVTA/M, VCVTB/T with doubles. */
    vmov.f32 s0, #1.5
    vmov.f32 s1, #-2.5
    cmp r1, r2
    vselgt.f32 s2, s0, s1
    vselge.f32 s3, s1, s0
    vmaxnm.f32 s4, s0, s1
    vminnm.f32 s5, s0, s1
    vrinta.f32 s6, s1
    vcvtm.s32.f32 s7, s1
    vmov r5, r6, s2, s3
    eor r5, r5, r6, ror #7
    vmov r6, r7, s4, s5
    eor r5, r5, r6, ror #11
    eor r5, r5, r7, ror #13
    vmov r6, r7, s6, s7
    eor r5, r5, r6, ror #17
    eor r5, r5, r7, ror #19
    str r5, [r4, #20]
    vmov.f64 d4, #2.5
    vrintx.f64 d5, d4
    vcvta.u32.f64 s12, d4
    vcvtb.f16.f64 s13, d4
    vcvtt.f16.f64 s13, d5
    vcvtt.f64.f16 d7, s13
    vmov r5, r6, d5
    vmov r7, r8, s12, s13
    eor r5, r5, r6
    eor r5, r5, r7, ror #3
    eor r5, r5, r8, ror #5
    vmov r6, r7, d7
    eor r5, r5, r6
    eor r5, r5, r7, ror #9
    str r5, [r4, #24]
    vmrs r5, fpscr
    str r5, [r4, #28]
    /* Advanced SIMD: AES, SHA-1, SHA-256, VMULL.P64. */
    ldr r1, =0x01234567
    ldr r2, =0x89abcdef
    ldr r3, =0x0f1e2d3c
    vmov d0, r1, r2
    vmov d1, r3, r1
    vmov d2, r2, r3
    vmov d3, r3, r2
    aese.8 q0, q1
    aesmc.8 q2, q0
    aesd.8 q2, q1
    aesimc.8 q3, q2
    vmov r5, r6, d6
    vmov r7, r8, d7
    eor r5, r5, r6
    eor r5, r5, r7, ror #8
    eor r5, r5, r8, ror #16
    str r5, [r4, #32]
    sha1c.32 q0, q1, q3
    sha1su0.32 q1, q2, q3
    sha1h.32 q2, q0
    sha256h.32 q3, q0, q1
    sha256su1.32 q1, q2, q3
    vmull.p64 q2, d0, d7
    veor q0, q0, q1
    veor q0, q0, q2
    veor q0, q0, q3
    vmov r5, r6, d0
    vmov r7, r8, d1
    eor r5, r5, r6
    eor r5, r5, r7, ror #8
    eor r5, r5, r8, ror #16
    str r5, [r4, #36]
    /* Advanced SIMD floating point. */
    vmov.f32 q4, #0.75
    vmov.f32 q5, #-3.5
    vmaxnm.f32 q6, q4, q5
    vrintp.f32 q7, q5
    vcvta.s32.f32 q8, q7
    vcvtn.u32.f32 d18, d8
    vadd.i32 q8, q8, q6
    vadd.i32 q8, q8, q7
    vmov r5, r6, d16
    vmov r7, r8, d18
    add r5, r5, r6
    add r5, r5, r7, ror #3
    add r5, r5, r8, ror #5
    str r5, [r4, #40]
    /* To Thumb. */
    adr r1, v8_thumb + 1
    bx r1
    .ltorg

    .thumb
    .balign 4
v8_thumb:
    add r7, r4, #112
    add r9, r4, #113
    ldr r1, =0x5eed1234
    stl r1, [r7]
    ldah r2, [r7]
    ldaexb r3, [r9]
    adds r2, r2, r3
    stlexb r5, r2, [r9]
    adds r2, r2, r5
    str r2, [r4, #44]
    ldaexd r8, r9, [r7]
    adds r8, r8, #1
    stlexd r10, r8, r9, [r7]
    lda r11, [r7]
    adds r11, r11, r10
    str r11, [r4, #48]
    mvn r1, #0
    ldr r2, =0xfedcba98
    crc32w r3, r1, r2
    crc32ch r3, r3, r2
    str r3, [r4, #52]
    vmov.f32 s0, #0.5
    vmov.f32 s1, #-0.5
    cmp r2, r1
    vseleq.f32 s2, s0, s1
    vrintn.f32 s3, s0
    vrinta.f32 s4, s0
    vcvtp.u32.f32 s5, s1
    vmaxnm.f32 s6, s1, s0
    vmov r5, r6, s2, s3
    vmov r7, r8, s4, s5
    eors r5, r5, r6
    eor r5, r5, r7, ror #7
    eor r5, r5, r8, ror #9
    vmov r6, s6
    eor r5, r5, r6, ror #11
    str r5, [r4, #56]
    ldr r1, =0x13579bdf
    ldr r2, =0x2468ace0
    vmov d0, r1, r2
    vmov d1, r2, r1
    vmov d2, r1, r1
    vmov d3, r2, r2
    aese.8 q0, q1
    aesmc.8 q0, q0
    sha256h2.32 q0, q1, q0
    sha256su0.32 q1, q0
    sha1p.32 q0, q1, q1
    sha1m.32 q1, q0, q0
    sha1su1.32 q0, q1
    vmull.p64 q1, d1, d2
    veor q0, q0, q1
    vmov r5, r6, d0
    vmov r7, r8, d1
    eors r5, r5, r6
    eor r5, r5, r7, ror #8
    eor r5, r5, r8, ror #16
    str r5, [r4, #60]
    vmov.f32 q2, #1.25
    vrintz.f32 q3, q2
    vrintm.f32 d6, d5
    vcvtm.s32.f32 q4, q2
    vminnm.f32 d9, d4, d5
    vmov r5, r6, d6
    vmov r7, r8, d8
    adds r5, r5, r6
    add r5, r5, r7, ror #3
    add r5, r5, r8, ror #5
    vmov r6, r7, d9
    add r5, r5, r6
    add r5, r5, r7
    str r5, [r4, #64]
    vmrs r5, fpscr
    str r5, [r4, #68]
    mrs r3, apsr
    str r3, [r4, #72]
    /* Back to A32, then home. */
    adr r1, v8_end
    bx r1
    .ltorg

    .arm
    .balign 4
v8_end:
    mov r0, #0x99
    svc #0xff
    b .
    .ltorg
