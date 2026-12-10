/*
 * One byte over UART1 at a chosen instruction (PLAN.md M33 FT-12, the
 * link-uart check's "slices" part): a delay loop of NLOOP rounds, then a
 * block of PAD nops and the store, so the store runs with exactly
 * 2 + 2*NLOOP + 1 + PAD instructions retired before it -- placed by the
 * check in the middle of a block that a slice's boundary cuts, or at a
 * boundary's first tick. Then it sleeps for good.
 */
    .syntax unified
    .thumb
    .section .vectors, "a"
    .word 0x20001000
    .word reset
    .text
    .thumb_func
reset:
    ldr r1, =0x4000d000
    ldr r0, =NLOOP
1:  subs r0, #1
    bne 1b
    movs r2, #'p'
    .rept PAD
    nop
    .endr
    str r2, [r1]
2:  wfi
    b 2b
    .ltorg
