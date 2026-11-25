/* Entry: set up a stack, zero .bss, point exceptions at our vector, run
 * main(), then finish(). QEMU's Malta board enters here in kernel mode. */
    .set noreorder
    .section .text.start, "ax"
    .globl _start
_start:
    la      $sp, _stack_top
    la      $t0, _sbss
    la      $t1, _ebss
1:  beq     $t0, $t1, 2f
    nop
    sw      $zero, 0($t0)
    b       1b
    addiu   $t0, $t0, 4
2:
    /* Status: clear BEV (bit 22), ERL (2), EXL (1), IE (0): vectors in RAM */
    mfc0    $t0, $12
    li      $t1, ~((1 << 22) | 7)
    and     $t0, $t0, $t1
    mtc0    $t0, $12
    ehb
    jal     main
    nop
    jal     finish
    nop
3:  b       3b
    nop

/* TLB refill vector (EXL clear, BEV clear): count it, then the general
 * handler, which sees the same Cause. */
    .section .tlb_refill, "ax"
    .globl tlb_refill
tlb_refill:
    lui     $k0, %hi(refill_count)
    lw      $k1, %lo(refill_count)($k0)
    addiu   $k1, $k1, 1
    sw      $k1, %lo(refill_count)($k0)
    j       exc_vector
    nop

/* General exception vector: save state and call the C handler, which
 * returns the new EPC. */
    .section .exc_vector, "ax"
    .globl exc_vector
exc_vector:
    addiu   $sp, $sp, -32
    sw      $ra, 28($sp)
    sw      $a0, 24($sp)
    sw      $a1, 20($sp)
    sw      $v0, 16($sp)
    mfc0    $a0, $13          /* Cause */
    mfc0    $a1, $14          /* EPC */
    la      $k0, exc_c
    jalr    $k0
    nop
    mtc0    $v0, $14
    lw      $ra, 28($sp)
    lw      $a0, 24($sp)
    lw      $a1, 20($sp)
    lw      $v0, 16($sp)
    addiu   $sp, $sp, 32
    ehb
    eret
    nop
