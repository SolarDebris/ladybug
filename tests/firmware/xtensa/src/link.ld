/* QEMU's xtfpga boards with -kernel: the ELF is loaded where it is linked
 * (dc233c's reset MMU maps virtual to physical 1:1 in 512 MiB bypass
 * regions; lx106 has region protection only) and entered after the boot
 * stub at the reset vector. RAM: dc233c's sysram at 0, lx106's at
 * 0x60000000 (RAM_ORIGIN, from the Makefile). The entry is the reset
 * vector (RESET_VECTOR, in the board's system ROM), so the board writes no
 * boot stub of its own: it cannot, the ROM ignores the write. */
ENTRY(_reset)
SECTIONS
{
    .reset RESET_VECTOR : { KEEP(*(.reset)) }
    . = RAM_ORIGIN + 0x1000;
    .vectors : { KEEP(*(.vectors)) }
    .text : { *(.literal .text .literal.* .text.*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) *(.sdata*) }
    .bss : { _sbss = .; *(.bss*) *(.sbss*) *(COMMON) . = ALIGN(4); _ebss = .; }
    . = ALIGN(16);
    . = . + 0x10000;
    _stack_top = .;
    . = . + 0x4000;
    _exc_stack_top = .;
    /DISCARD/ : { *(.xtensa.info) *(.comment) }
}
