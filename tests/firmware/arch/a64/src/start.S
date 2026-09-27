/* AArch64 bare-metal on QEMU virt: -kernel loads at 0x40080000, EL1, one CPU.
 * Set a stack, zero bss, call main(), then spin. PL011 UART at 0x09000000. */
    .section .text.boot, "ax"
    .global _start
_start:
    ldr x0, =_stack_top
    mov sp, x0
    ldr x1, =_sbss
    ldr x2, =_ebss
1:  cmp x1, x2
    b.hs 2f
    str xzr, [x1], #8
    b 1b
2:  bl main
    bl finish
3:  wfe
    b 3b
