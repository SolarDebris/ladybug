/* ARMv6-M behaviour test, for ladybug vs QEMU -M microbit (Cortex-M0).
 *
 * Checks: the Thumb-1 core, CPUID/CCR as a Cortex-M0 reports them, and that
 * every fault -- an unaligned word load, a v7-M-only 32-bit instruction
 * (SDIV) and a UDF -- is taken as a HardFault (ARMv6-M has no UsageFault).
 *
 * Not here: a v7-M-only 16-bit encoding such as CBZ. The architecture makes
 * it UNDEFINED on ARMv6-M (HardFault, which ladybug does), but QEMU's
 * Cortex-M0 executes it anyway, so it cannot be compared; the unit tests
 * cover it instead. The HardFault handler counts faults in r7
 * and skips the faulting instruction. Ends in a WFI loop with interrupts
 * masked.
 *
 * Build: clang --target=thumbv6m-none-eabi -mcpu=cortex-m0 -c v6m_test.S &&
 *        ld.lld -N --image-base=0 -Ttext=0 -e reset v6m_test.o -o v6m_test.elf
 */
    .syntax unified
    .cpu cortex-m0
    .thumb

    .section .text
    .word 0x20004000        @ initial SP
    .word reset             @ reset
    .word hardfault         @ NMI (unused)
    .word hardfault         @ HardFault

    .thumb_func
    .global reset
reset:
    movs r0, #5
    movs r1, #7
    adds r2, r0, r1         @ 12
    subs r3, r1, r0         @ 2
    muls r3, r2, r3         @ 24
    lsls r4, r3, #3         @ 192
    movs r7, #0             @ fault counter
    cpsid i
    mrs r0, primask         @ 1
    ldr r1, =0xe000ed00
    ldr r5, [r1]            @ CPUID
    ldr r6, [r1, #0x14]     @ CCR: STKALIGN | UNALIGN_TRP
    ldr r0, =0x20000001
    ldr r0, [r0]            @ unaligned: HardFault #1
    .inst.w 0xfb90f0f1      @ sdiv r0, r0, r1: v7-M only, HardFault #2
    udf #7                  @ HardFault #3
    mov r0, r7              @ 3
1:  wfi
    b 1b

    .thumb_func
hardfault:
    ldr r0, [sp, #24]       @ stacked pc
    ldrh r1, [r0]
    lsrs r1, r1, #11
    cmp r1, #0x1d           @ first halfword of a 32-bit encoding?
    blo 2f
    adds r0, #2
2:  adds r0, #2
    str r0, [sp, #24]
    adds r7, #1
    bx lr
    .ltorg
