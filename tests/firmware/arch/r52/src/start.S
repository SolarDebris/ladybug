/* Cortex-R52 bare metal on QEMU's mps3-an536 (PLAN.md M33 FT-2 stage 3):
 * the ELF is loaded into DDR at 0x20000000 and entered in Hyp mode with
 * every MPU off. HVBAR and VBAR take the two vector tables, each mode its
 * stack (through banked MSR), the UART its transmitter, the bss its zeros;
 * hyp_boot() runs in Hyp mode, then ERET drops to SVC mode for main(). */
    .syntax unified
    .arm
    .section .text.boot, "ax"
    .global _start
_start:
#ifdef SMP
    mrc p15, 0, r0, c0, c0, 5      @ MPIDR: QEMU starts every core here
    ands r0, r0, #0xff
    bne sec_start                  @ core 1: the test's own entry
#endif
    ldr r0, =_hvectors
    mcr p15, 4, r0, c12, c0, 0     @ HVBAR
    ldr r0, =_vectors
    mcr p15, 0, r0, c12, c0, 0     @ VBAR
    isb
    ldr r0, =0xe7c00000            @ UART0: BAUDDIV 16, TX enabled
    mov r1, #16
    str r1, [r0, #0x10]
    mov r1, #1
    str r1, [r0, #8]
    ldr sp, =_stack_hyp
    ldr r0, =_stack_svc
    msr sp_svc, r0
    ldr r0, =_stack_irq
    msr sp_irq, r0
    ldr r0, =_stack_fiq
    msr sp_fiq, r0
    ldr r0, =_stack_abt
    msr sp_abt, r0
    ldr r0, =_stack_und
    msr sp_und, r0
    ldr r0, =_stack_usr
    msr sp_usr, r0
    ldr r0, =_sbss
    ldr r1, =_ebss
    mov r2, #0
1:  cmp r0, r1
    strlo r2, [r0], #4
    blo 1b
    bl hyp_boot
    mov r0, #0x1d3                 @ SVC, A, I and F masked
    msr spsr_hyp, r0
    adr r0, 2f
    msr elr_hyp, r0
    eret
2:  bl main
    bl finish
3:  b 3b
    .ltorg

/* Hyp mode's vectors (HVBAR): the frame is r0-r12, LR (User mode's: Hyp
 * mode has none of its own), ELR_hyp and SPSR_hyp; hyp_c(frame, offset)
 * may rewrite any of it. */
    .balign 32
    .global _hvectors
_hvectors:
    b .                            @ 0x00: reset (unused)
    b hv_undef
    b hv_svc                       @ 0x08: SVC in Hyp mode, HVC
    b hv_pabt
    b hv_dabt
    b hv_trap                      @ 0x14: the Hyp trap
    b hv_irq
    b hv_fiq
hv_undef:
    push {r0-r12, lr}
    mov r1, #0x04
    b hyp_common
hv_svc:
    push {r0-r12, lr}
    mov r1, #0x08
    b hyp_common
hv_pabt:
    push {r0-r12, lr}
    mov r1, #0x0c
    b hyp_common
hv_dabt:
    push {r0-r12, lr}
    mov r1, #0x10
    b hyp_common
hv_trap:
    push {r0-r12, lr}
    mov r1, #0x14
    b hyp_common
hv_irq:
    push {r0-r12, lr}
    mov r1, #0x18
    b hyp_common
hv_fiq:
    push {r0-r12, lr}
    mov r1, #0x1c
hyp_common:
    mrs r2, elr_hyp
    mrs r3, spsr_hyp
    push {r2, r3}
    add r0, sp, #0                 @ f[0] ELR_hyp, f[1] SPSR_hyp, f[2..] r0-r12, LR
    bl hyp_c
    pop {r2, r3}
    msr elr_hyp, r2
    msr spsr_hyp, r3
    pop {r0-r12, lr}
    eret

/* EL1's vectors (VBAR), as the R5 suite's: r0-r12, SP_usr, LR_usr, the
 * return address and the SPSR; exc_c(frame, n) may rewrite any of it. */
    .balign 32
    .global _vectors
_vectors:
    b .          @ reset (unused)
    b undef_v
    b svc_v
    b pabt_v
    b dabt_v
    b .
    b irq_v
    b fiq_v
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
irq_v:
    sub lr, lr, #4
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #5
    b exc_common
fiq_v:
    sub lr, lr, #4
    sub sp, sp, #68
    stmia sp, {r0-r12}
    mov r1, #6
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
