/* A32 vectors + reset for versatilepb (loaded at 0x10000). Sets up stacks for
 * SVC/IRQ/FIQ/System modes, zeroes .bss, then calls main() in SVC mode. */
    .section .vectors, "ax"
    .global _vectors
_vectors:
    ldr pc, =reset
    ldr pc, =undef_h
    ldr pc, =svc_h
    ldr pc, =pabt_h
    ldr pc, =dabt_h
    nop
    ldr pc, =irq_h
    ldr pc, =fiq_h

    .text
    .global reset
reset:
    /* copy vectors to 0 so exceptions work (versatilepb runs from 0x10000) */
    ldr r0, =_vectors
    mov r1, #0
    ldmia r0!, {r2-r9}
    stmia r1!, {r2-r9}
    ldmia r0!, {r2-r9}          @ the literal pool (8 words after 8 vectors)
    stmia r1!, {r2-r9}
    /* per-mode stacks */
    mrs r0, cpsr
    bic r0, r0, #0x1f
    orr r1, r0, #0x12           @ IRQ mode
    msr cpsr_c, r1
    ldr sp, =_stack_irq
    orr r1, r0, #0x11           @ FIQ
    msr cpsr_c, r1
    ldr sp, =_stack_fiq
    orr r1, r0, #0x1b           @ Undef
    msr cpsr_c, r1
    ldr sp, =_stack_und
    orr r1, r0, #0x17           @ Abort
    msr cpsr_c, r1
    ldr sp, =_stack_abt
    orr r1, r0, #0x13           @ back to SVC
    msr cpsr_c, r1
    ldr sp, =_stack_svc
    /* zero bss */
    ldr r0, =_sbss
    ldr r1, =_ebss
    mov r2, #0
1:  cmp r0, r1
    strlo r2, [r0], #4
    blo 1b
    bl main
    bl finish
2:  b 2b

    .weak undef_h
    .weak svc_h
    .weak pabt_h
    .weak dabt_h
    .weak irq_h
    .weak fiq_h
undef_h: b default_h
svc_h:   b default_h
pabt_h:  b default_h
dabt_h:  b default_h
irq_h:   b default_h
fiq_h:   b default_h
default_h:
    ldr r0, =default_msg
    bl puts_
3:  b 3b
    .section .rodata
default_msg: .asciz "UNHANDLED\n"
