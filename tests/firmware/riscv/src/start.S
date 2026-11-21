/* Entry: QEMU's virt with -bios none enters here in M-mode. Set up a stack,
 * zero .bss, point mtvec at our vector, run main(), then finish(). */
    .section .text.start, "ax"
    .globl _start
_start:
    .option push
    .option norelax
    la      gp, __global_pointer$
    .option pop
    la      sp, _stack_top
    la      t0, _sbss
    la      t1, _ebss
1:  beq     t0, t1, 2f
    sw      zero, 0(t0)
    addi    t0, t0, 4
    j       1b
2:  la      t0, trap_vector
    csrw    mtvec, t0
    call    main
    call    finish
3:  j       3b

/* The trap vector (direct mode): save the caller-saved registers, call the C
 * handler with mcause, mepc and mtval, resume at the mepc it returns. */
    .balign 4
    .globl trap_vector
trap_vector:
    addi    sp, sp, -64
    sw      ra, 60(sp)
    sw      t0, 56(sp)
    sw      t1, 52(sp)
    sw      t2, 48(sp)
    sw      a0, 44(sp)
    sw      a1, 40(sp)
    sw      a2, 36(sp)
    sw      a3, 32(sp)
    sw      a4, 28(sp)
    sw      a5, 24(sp)
    sw      a6, 20(sp)
    sw      a7, 16(sp)
    sw      t3, 12(sp)
    sw      t4, 8(sp)
    sw      t5, 4(sp)
    sw      t6, 0(sp)
    csrr    a0, mcause
    csrr    a1, mepc
    csrr    a2, mtval
    call    trap_c
    csrw    mepc, a0
    lw      ra, 60(sp)
    lw      t0, 56(sp)
    lw      t1, 52(sp)
    lw      t2, 48(sp)
    lw      a0, 44(sp)
    lw      a1, 40(sp)
    lw      a2, 36(sp)
    lw      a3, 32(sp)
    lw      a4, 28(sp)
    lw      a5, 24(sp)
    lw      a6, 20(sp)
    lw      a7, 16(sp)
    lw      t3, 12(sp)
    lw      t4, 8(sp)
    lw      t5, 4(sp)
    lw      t6, 0(sp)
    addi    sp, sp, 64
    mret

/* run_in(priv, f): run f() in U-mode (0) or S-mode (1). It comes back by
 * the ECALL at run_in_ecall when f returns, which a test's trap_c answers
 * with lower_return(). Callee-saved registers survive. */
    .globl run_in, run_in_ecall, run_in_resume
run_in:
    addi    sp, sp, -64
    sw      ra, 60(sp)
    sw      s0, 56(sp)
    sw      s1, 52(sp)
    sw      s2, 48(sp)
    sw      s3, 44(sp)
    sw      s4, 40(sp)
    sw      s5, 36(sp)
    sw      s6, 32(sp)
    sw      s7, 28(sp)
    sw      s8, 24(sp)
    sw      s9, 20(sp)
    sw      s10, 16(sp)
    sw      s11, 12(sp)
    la      t0, run_sp
    sw      sp, 0(t0)
    csrw    mepc, a1
    li      t0, 3 << 11
    csrc    mstatus, t0
    slli    a0, a0, 11
    csrs    mstatus, a0
    la      ra, run_in_ecall
    mret
run_in_ecall:
    ecall
run_in_resume:
    la      t0, run_sp
    lw      sp, 0(t0)
    lw      ra, 60(sp)
    lw      s0, 56(sp)
    lw      s1, 52(sp)
    lw      s2, 48(sp)
    lw      s3, 44(sp)
    lw      s4, 40(sp)
    lw      s5, 36(sp)
    lw      s6, 32(sp)
    lw      s7, 28(sp)
    lw      s8, 24(sp)
    lw      s9, 20(sp)
    lw      s10, 16(sp)
    lw      s11, 12(sp)
    addi    sp, sp, 64
    ret

/* An S-mode trap vector for delegated traps: records scause, sepc and
 * stval in s_rec[0..2] and resumes after the (4-byte) instruction -- or,
 * for an interrupt (SSIP), clears it and resumes at sepc. */
    .balign 4
    .globl s_vector
s_vector:
    csrw    sscratch, t0
    la      t0, s_rec
    sw      t1, 12(t0)
    csrr    t1, scause
    sw      t1, 0(t0)
    csrr    t1, sepc
    sw      t1, 4(t0)
    csrr    t1, stval
    sw      t1, 8(t0)
    csrr    t1, scause
    bltz    t1, 1f
    csrr    t1, sepc
    addi    t1, t1, 4
    csrw    sepc, t1
    j       2f
1:  csrci   sip, 2          /* an interrupt: SSIP (and t_timer's STIP, which */
    li      t1, 1 << 5      /* S cannot clear: M-mode does, in mip) */
    csrc    sie, t1
2:  lw      t1, 12(t0)
    csrr    t0, sscratch
    sret

    .data
run_sp: .word 0
    .globl s_rec
s_rec:  .word 0, 0, 0, 0
