/* The ESP32-C3 target's entry: the mask ROM loads the image from flash as
 * a second-stage bootloader and jumps here (on its own stack). Set ours,
 * zero .bss, run main(). No trap vector: the fuzzer stops at a fault. */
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
2:  call    main
3:  j       3b
