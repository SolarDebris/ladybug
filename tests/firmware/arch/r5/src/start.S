/* Cortex-R5F bare metal on QEMU's xlnx-zcu102 RPU (PLAN.md M33 FT-2): the
 * ELF is loaded into DDR at 0x00100000 and entered in SVC mode with
 * SCTLR.V set (the RPU resets to the high vectors). VBAR takes the vectors
 * and SCTLR.V goes; each mode gets a stack, the UART its transmitter, the
 * bss its zeros; then main(). */
    .syntax unified
    .arm
    .section .text.boot, "ax"
    .global _start
_start:
    ldr r0, =_vectors
    mcr p15, 0, r0, c12, c0, 0     @ VBAR
    mrc p15, 0, r0, c1, c0, 0
    bic r0, r0, #0x2000            @ SCTLR.V: the vectors at VBAR
    mcr p15, 0, r0, c1, c0, 0
    isb
    ldr r0, =0xff000000            @ UART0 CR: TX and RX enabled
    mov r1, #0x14
    str r1, [r0]
    mrs r0, cpsr
    bic r0, r0, #0x1f
    orr r1, r0, #0x12
    msr cpsr_c, r1
    ldr sp, =_stack_irq
    orr r1, r0, #0x1b
    msr cpsr_c, r1
    ldr sp, =_stack_und
    orr r1, r0, #0x17
    msr cpsr_c, r1
    ldr sp, =_stack_abt
    orr r1, r0, #0x1f
    msr cpsr_c, r1
    ldr sp, =_stack_sys
    orr r1, r0, #0x13
    msr cpsr_c, r1
    ldr sp, =_stack_svc
    ldr r0, =_sbss
    ldr r1, =_ebss
    mov r2, #0
1:  cmp r0, r1
    strlo r2, [r0], #4
    blo 1b
    bl main
    bl finish
2:  b 2b
    .ltorg

    .balign 32
    .global _vectors
_vectors:
    b .          @ reset (unused)
    b undef_v
    b svc_v
    b pabt_v
    b dabt_v
    b .
    b .          @ irq
    b .          @ fiq

/* Each exception's return address into LR, then the common frame. */
undef_v:
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #1
    b exc_common
svc_v:
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #2
    b exc_common
pabt_v:
    sub lr, lr, #4
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #3
    b exc_common
dabt_v:
    sub lr, lr, #8
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #4
    b exc_common

/* r0-r12 are in the frame; SP_usr, LR_usr, the return address and the
 * SPSR go after them. exc_c(frame, n) may rewrite any of it. */
exc_common:
    add r0, sp, #52
    stmia r0, {sp, lr}^
    nop
    str lr, [sp, #60]
    mrs r2, spsr
    str r2, [sp, #64]
    mov r0, sp
    bl exc_c
    ldr r1, [sp, #64]
    msr spsr_cxsf, r1
    ldr lr, [sp, #60]
    add r0, sp, #52
    ldmia r0, {sp, lr}^
    nop
    ldmia sp, {r0-r12}
    add sp, sp, #68
    movs pc, lr
