/* Entry: QEMU's virt with -bios none enters here in M-mode. Set up a stack,
 * zero .bss, point mtvec at our vector, run main(), then finish(). RV32 and
 * RV64 alike: SR/LR store and load a register, RB is its size. */
#if __riscv_xlen == 64
#define SR sd
#define LR ld
#define RB 8
#else
#define SR sw
#define LR lw
#define RB 4
#endif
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
    addi    sp, sp, -16*RB
    SR      ra, 15*RB(sp)
    SR      t0, 14*RB(sp)
    SR      t1, 13*RB(sp)
    SR      t2, 12*RB(sp)
    SR      a0, 11*RB(sp)
    SR      a1, 10*RB(sp)
    SR      a2, 9*RB(sp)
    SR      a3, 8*RB(sp)
    SR      a4, 7*RB(sp)
    SR      a5, 6*RB(sp)
    SR      a6, 5*RB(sp)
    SR      a7, 4*RB(sp)
    SR      t3, 3*RB(sp)
    SR      t4, 2*RB(sp)
    SR      t5, 1*RB(sp)
    SR      t6, 0*RB(sp)
    csrr    a0, mcause
    csrr    a1, mepc
    csrr    a2, mtval
    call    trap_c
    csrw    mepc, a0
    LR      ra, 15*RB(sp)
    LR      t0, 14*RB(sp)
    LR      t1, 13*RB(sp)
    LR      t2, 12*RB(sp)
    LR      a0, 11*RB(sp)
    LR      a1, 10*RB(sp)
    LR      a2, 9*RB(sp)
    LR      a3, 8*RB(sp)
    LR      a4, 7*RB(sp)
    LR      a5, 6*RB(sp)
    LR      a6, 5*RB(sp)
    LR      a7, 4*RB(sp)
    LR      t3, 3*RB(sp)
    LR      t4, 2*RB(sp)
    LR      t5, 1*RB(sp)
    LR      t6, 0*RB(sp)
    addi    sp, sp, 16*RB
    mret

/* run_in(priv, f): run f() in U-mode (0) or S-mode (1). It comes back by
 * the ECALL at run_in_ecall when f returns, which a test's trap_c answers
 * with lower_return(). Callee-saved registers survive. */
    .globl run_in, run_in_ecall, run_in_resume
run_in:
    addi    sp, sp, -16*RB
    SR      ra, 15*RB(sp)
    SR      s0, 14*RB(sp)
    SR      s1, 13*RB(sp)
    SR      s2, 12*RB(sp)
    SR      s3, 11*RB(sp)
    SR      s4, 10*RB(sp)
    SR      s5, 9*RB(sp)
    SR      s6, 8*RB(sp)
    SR      s7, 7*RB(sp)
    SR      s8, 6*RB(sp)
    SR      s9, 5*RB(sp)
    SR      s10, 4*RB(sp)
    SR      s11, 3*RB(sp)
    la      t0, run_sp
    SR      sp, 0(t0)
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
    LR      sp, 0(t0)
    LR      ra, 15*RB(sp)
    LR      s0, 14*RB(sp)
    LR      s1, 13*RB(sp)
    LR      s2, 12*RB(sp)
    LR      s3, 11*RB(sp)
    LR      s4, 10*RB(sp)
    LR      s5, 9*RB(sp)
    LR      s6, 8*RB(sp)
    LR      s7, 7*RB(sp)
    LR      s8, 6*RB(sp)
    LR      s9, 5*RB(sp)
    LR      s10, 4*RB(sp)
    LR      s11, 3*RB(sp)
    addi    sp, sp, 16*RB
    ret

/* An S-mode trap vector for delegated traps: records scause, sepc and
 * stval in s_rec[0..2] and resumes after the (4-byte) instruction -- or,
 * for an interrupt (SSIP), clears it and resumes at sepc. */
    .balign 4
    .globl s_vector
s_vector:
    csrw    sscratch, t0
    la      t0, s_rec
    SR      t1, 3*RB(t0)
    csrr    t1, scause
    SR      t1, 0(t0)
    csrr    t1, sepc
    SR      t1, RB(t0)
    csrr    t1, stval
    SR      t1, 2*RB(t0)
    csrr    t1, scause
    bltz    t1, 1f
    csrr    t1, sepc
    addi    t1, t1, 4
    csrw    sepc, t1
    j       2f
1:  csrci   sip, 2          /* an interrupt: SSIP (and t_timer's STIP, which */
    li      t1, 1 << 5      /* S cannot clear: M-mode does, in mip) */
    csrc    sie, t1
2:  LR      t1, 3*RB(t0)
    csrr    t0, sscratch
    sret

    .data
    .balign RB
run_sp: .space RB
    .globl s_rec
s_rec:  .space 4*RB
