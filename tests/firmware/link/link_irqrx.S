/*
 * A receiver that learns of a byte from its UART's interrupt (PLAN.md M33
 * FT-12, the link-uart check's "slices" part): UART1's receive interrupt
 * on, then a one-instruction spin -- so its trace counts, to the tick,
 * when uart.lua's console poll (every 100000 ticks) raised it. The
 * handler prints the byte on UART0 and exits by semihosting.
 */
    .syntax unified
    .thumb
    .section .vectors, "a"
    .word 0x20001000
    .word reset
    .rept 20
    .word 0
    .endr
    .word uart1_isr         /* IRQ 6: exception 22 */
    .text
    .thumb_func
reset:
    ldr r1, =0x4000d000
    movs r0, #0x10          /* IMSC: RX */
    str r0, [r1, #0x38]
    ldr r2, =0xe000e100     /* NVIC_ISER0 */
    movs r0, #0x40          /* IRQ 6 */
    str r0, [r2]
1:  b 1b
    .thumb_func
uart1_isr:
    ldr r1, =0x4000d000
    ldr r0, [r1]
    ldr r3, =0x4000c000
    str r0, [r3]
    movs r0, #10
    str r0, [r3]
    movs r0, #0x18
    ldr r1, =0x20026
    bkpt 0xab
2:  b 2b
    .ltorg
