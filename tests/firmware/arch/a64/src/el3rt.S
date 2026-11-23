/* The EL2/EL3 tests' vector tables and run_at(): see el3rt.h. */
    .section .bss
    .balign 8
    .global lg_el, lg_esr, lg_elr, lg_spsr, lg_far, nlog, back_pc, back_spsr
lg_el:   .skip 8*96
lg_esr:  .skip 8*96
lg_elr:  .skip 8*96
lg_spsr: .skip 8*96
lg_far:  .skip 8*96
nlog:    .skip 8
back_pc:   .skip 8*4
back_spsr: .skip 8*4

    .section .text

/* A vector table for EL\el: synchronous entries go to take_el\el, IRQ and
 * FIQ entries to irq_el\el, SError spins. */
.macro VECTORS el
    .balign 2048
    .global vec_el\el
vec_el\el:
    .rept 4
    .balign 0x80
    b take_el\el
    .balign 0x80
    b irq1_el\el
    .balign 0x80
    b irq2_el\el
    .balign 0x80
    b .
    .endr

irq1_el\el:
    stp x0, x1, [sp, #-16]!
    mov x1, #1
    b irq_el\el
irq2_el\el:
    stp x0, x1, [sp, #-16]!
    mov x1, #2
irq_el\el:
    stp x2, x3, [sp, #-16]!
    stp x4, x5, [sp, #-16]!
    stp x6, x7, [sp, #-16]!
    stp x8, x9, [sp, #-16]!
    stp x10, x11, [sp, #-16]!
    stp x12, x13, [sp, #-16]!
    stp x14, x15, [sp, #-16]!
    stp x16, x17, [sp, #-16]!
    stp x18, x30, [sp, #-16]!
    mrs x2, ELR_EL\el
    mrs x3, SPSR_EL\el
    stp x2, x3, [sp, #-16]!
    mov x0, #\el
    bl irq_handler
    ldp x2, x3, [sp], #16
    msr ELR_EL\el, x2
    msr SPSR_EL\el, x3
    ldp x18, x30, [sp], #16
    ldp x16, x17, [sp], #16
    ldp x14, x15, [sp], #16
    ldp x12, x13, [sp], #16
    ldp x10, x11, [sp], #16
    ldp x8, x9, [sp], #16
    ldp x6, x7, [sp], #16
    ldp x4, x5, [sp], #16
    ldp x2, x3, [sp], #16
    ldp x0, x1, [sp], #16
    eret

take_el\el:
    stp x0, x1, [sp, #-32]!
    stp x2, x3, [sp, #16]
    adrp x0, nlog
    add x0, x0, :lo12:nlog
    ldr x1, [x0]
    add x2, x1, #1
    cmp x1, #95
    csel x2, x1, x2, hs
    str x2, [x0]
    lsl x1, x1, #3
    mov x2, #\el
    adrp x0, lg_el
    add x0, x0, :lo12:lg_el
    str x2, [x0, x1]
    adrp x0, lg_elr
    add x0, x0, :lo12:lg_elr
    mrs x3, ELR_EL\el
    str x3, [x0, x1]
    adrp x0, lg_spsr
    add x0, x0, :lo12:lg_spsr
    mrs x3, SPSR_EL\el
    str x3, [x0, x1]
    adrp x0, lg_far
    add x0, x0, :lo12:lg_far
    mrs x3, FAR_EL\el
    str x3, [x0, x1]
    adrp x0, lg_esr
    add x0, x0, :lo12:lg_esr
    mrs x2, ESR_EL\el
    str x2, [x0, x1]
    ubfx x0, x2, #26, #6
    cmp x0, #0x0e
    b.eq 3f
    cmp x0, #0x15
    b.lo 1f
    cmp x0, #0x17
    b.hi 1f
    and x3, x2, #0xffff
.if \el == 2
    /* An SMC at EL2 is HCR_EL2.TSC's trap, which returns to the SMC: skip. */
    cmp x0, #0x17
    b.eq 1f
    /* HVC #0x60 at EL2: clear HCR_EL2.VI and VF (the virtual interrupts
     * EL1's handler has taken). */
    cmp x3, #0x60
    b.ne 4f
    mrs x0, HCR_EL2
    bic x0, x0, #0xc0
    msr HCR_EL2, x0
    b 2f
4:
.endif
    cmp x3, #0xff
    b.ne 2f
    /* A return to run_at() at this EL. */
    adrp x0, back_pc
    add x0, x0, :lo12:back_pc
    ldr x1, [x0, #8*\el]
    msr ELR_EL\el, x1
    adrp x0, back_spsr
    add x0, x0, :lo12:back_spsr
    ldr x1, [x0, #8*\el]
    msr SPSR_EL\el, x1
    b 2f
3:  /* Illegal State: clear SPSR.IL, run the instruction. */
    mrs x0, SPSR_EL\el
    bic x0, x0, #(1 << 20)
    msr SPSR_EL\el, x0
    b 2f
1:  mrs x0, ELR_EL\el
    add x0, x0, #4
    msr ELR_EL\el, x0
2:  ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp], #32
    eret
.endm

    VECTORS 1
    VECTORS 2
    VECTORS 3

/* run_at(fn, spsr, stack): see el3rt.h. */
    .balign 4
    .global run_at
run_at:
    stp x29, x30, [sp, #-96]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    mrs x4, CurrentEL
    lsr x4, x4, #2
    adr x5, 9f
    adrp x6, back_pc
    add x6, x6, :lo12:back_pc
    str x5, [x6, x4, lsl #3]
    mrs x7, DAIF
    orr x7, x7, x4, lsl #2
    orr x7, x7, #1
    adrp x6, back_spsr
    add x6, x6, :lo12:back_spsr
    str x7, [x6, x4, lsl #3]
    /* The target EL's stack. */
    ubfx x8, x1, #2, #2
    cbnz x8, 1f
    msr SP_EL0, x2
    b 4f
1:  cmp x8, #1
    b.ne 2f
    msr SP_EL1, x2
    b 4f
2:  cmp x8, #2
    b.ne 4f
    msr SP_EL2, x2
4:  cmp x4, #3
    b.ne 5f
    msr ELR_EL3, x0
    msr SPSR_EL3, x1
    eret
5:  cmp x4, #2
    b.ne 6f
    msr ELR_EL2, x0
    msr SPSR_EL2, x1
    eret
6:  msr ELR_EL1, x0
    msr SPSR_EL1, x1
    eret
9:  ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #96
    ret

    .global back_svc, back_hvc, back_smc
back_svc:
    mov x0, #0
    svc #0xff
    b .
back_hvc:
    mov x0, #0
    hvc #0xff
    b .
back_smc:
    mov x0, #0
    smc #0xff
    b .

    .weak irq_handler
irq_handler:
    ret
