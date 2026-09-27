/* ARMv7-A bare-metal on QEMU virt: -kernel loads a 32-bit ELF at 0x40010000,
 * enters at EL... (SVC mode, MMU off). Set VBAR to our vectors (no copy to 0),
 * per-mode stacks, zero bss, call main(). PL011 UART @ 0x09000000. */
    .section .text.boot, "ax"
    .global _start
_start:
    ldr r0, =_vectors
    mcr p15, 0, r0, c12, c0, 0     @ VBAR = _vectors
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

    .balign 32
    .global _vectors
_vectors:
    b .          @ reset (unused)
    b undef_h
    b svc_v
    b .          @ pabt
    b .          @ dabt
    b .
    b .          @ irq
    b .          @ fiq
undef_h: b undef_h
svc_v:
    stmfd sp!, {r0-r3, r12, lr}
    ldr r0, [lr, #-4]
    bic r0, r0, #0xff000000
    ldr r1, =svc_imm
    str r0, [r1]
    ldmfd sp!, {r0-r3, r12, pc}^
    .ltorg
