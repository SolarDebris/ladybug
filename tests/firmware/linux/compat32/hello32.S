/* A 32-bit static Linux program (ARM EABI, no libc) for the armsr armv8
 * kernel's compat layer (PLAN.md M25 EL-2): A32 calling Thumb, SVCs from
 * both, uname(2) (the machine compat reports), set_tls and TPIDRURO, VFP
 * and Advanced SIMD, IT blocks, LDREX/STREX. Built by
 * linux/armsr_armv8_aa32.py: clang --target=armv7a-linux-gnueabihf,
 * ld.lld -static at 0x3e000000. Everything it prints is a fixed string or
 * a value it computed, so QEMU's run and ladybug's print the same. */
    .syntax unified
    .arch armv7-a
    .fpu neon-vfpv4
    .text
    .arm
    .global _start
_start:
    adr r0, hello
    blx puts
    /* uname: the machine is utsname's fifth field (4 * 65 bytes in). */
    sub sp, sp, #392
    mov r0, sp
    mov r7, #122
    svc #0
    add r0, sp, #260
    blx puts
    adr r0, nl
    blx puts
    add sp, sp, #392
    /* set_tls (ARM's private syscall 0xf0005), read back from TPIDRURO. */
    ldr r0, =0x13572468
    movw r7, #5
    movt r7, #0xf
    svc #0
    mrc p15, 0, r0, c13, c0, 3
    blx puthex
    /* VFP: 1.5 * 2.5, both words. */
    vmov.f64 d0, #1.5
    vmov.f64 d1, #2.5
    vmul.f64 d2, d0, d1
    vmov r4, r5, d2
    mov r0, r5
    blx puthex
    mov r0, r4
    blx puthex
    /* Advanced SIMD: (7 + 7) * 3 in each lane, summed. */
    vmov.i32 q0, #7
    vmov.i32 q1, #3
    vadd.i32 q2, q0, q0
    vmul.i32 q3, q2, q1
    vpadd.i32 d8, d6, d7
    vmov r0, r1, d8
    add r0, r0, r1
    blx puthex
    /* An exclusive increment of a word on the stack. */
    sub sp, sp, #8
    mov r1, #41
    str r1, [sp]
1:  ldrex r1, [sp]
    add r1, r1, #1
    strex r2, r1, [sp]
    cmp r2, #0
    bne 1b
    ldr r0, [sp]
    add sp, sp, #8
    blx puthex
    /* Thumb: the Collatz steps of 27. */
    mov r0, #27
    blx collatz
    blx puthex
    adr r0, bye
    blx puts
    mov r0, #42
    mov r7, #1
    svc #0
    b .
hello:
    .asciz "hello from aarch32\n"
nl:
    .asciz "\n"
bye:
    .asciz "bye\n"
    .balign 4
    .ltorg

    .thumb
    .balign 2
    /* write(1, r0, strlen(r0)) */
    .thumb_func
puts:
    push {r4, r7, lr}
    mov r1, r0
    movs r2, #0
1:  ldrb r3, [r1, r2]
    cbz r3, 2f
    adds r2, #1
    b 1b
2:  movs r0, #1
    movs r7, #4
    svc #0
    pop {r4, r7, pc}

    /* r0 as eight hex digits and a newline. */
    .thumb_func
puthex:
    push {r4-r7, lr}
    sub sp, #12
    mov r4, sp
    movs r5, #28
1:  lsr.w r6, r0, r5
    and r6, r6, #15
    cmp r6, #10
    ite lo
    addlo r6, #48
    addhs r6, #87
    strb r6, [r4], #1
    subs r5, #4
    bpl 1b
    movs r6, #10
    strb r6, [r4]
    mov r1, sp
    movs r0, #1
    movs r2, #9
    movs r7, #4
    svc #0
    add sp, #12
    pop {r4-r7, pc}

    /* The steps from r0 to 1: n/2 when even, 3n + 1 when odd. */
    .thumb_func
collatz:
    movs r1, #0
1:  cmp r0, #1
    beq 2f
    tst r0, #1
    ite eq
    lsreq r0, r0, #1
    addne.w r0, r0, r0, lsl #1
    it ne
    addne r0, #1
    adds r1, #1
    b 1b
2:  mov r0, r1
    bx lr
