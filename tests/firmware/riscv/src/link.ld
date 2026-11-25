/* QEMU virt (qemu-system-riscv32 -M virt -bios none): RAM at 0x80000000,
 * where the reset ROM jumps. */
ENTRY(_start)
SECTIONS
{
    .text 0x80000000 : { KEEP(*(.text.start)) *(.text*) }
    .rodata : { *(.rodata*) *(.srodata*) }
    .data : { *(.data*) *(.sdata*) }
    __global_pointer$ = . + 0x800;
    .bss : { _sbss = .; *(.bss*) *(.sbss*) *(COMMON) . = ALIGN(4); _ebss = .; }
    . = ALIGN(16);
    . = . + 0x10000;
    _stack_top = .;
    /DISCARD/ : { *(.riscv.attributes) *(.comment) }
}
