/*
 * A receiver that asks its UART for a byte every few ticks (PLAN.md M33
 * FT-12, the link-uart check's "slices" part): it reads UART1's DR in a
 * three-instruction loop -- every read a query of the link's timeline --
 * until a byte comes, prints it on UART0 and exits by semihosting. Its
 * trace says to the instruction when the byte was first seen.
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
    ldr r3, =0x4000c000
1:  ldr r0, [r1]
    cmp r0, #0
    beq 1b
    str r0, [r3]
    movs r0, #10
    str r0, [r3]
    movs r0, #0x18
    ldr r1, =0x20026
    bkpt 0xab
2:  b 2b
    .ltorg
