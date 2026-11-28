/* heap.c on QEMU virt: tests/firmware/riscv/src/link.ld with the data a
 * page away from the code. The heap is written on every packet, and a
 * write to a page holding translated code drops that code (ladybug
 * notices self-modifying code by the page): sharing one, every exec would
 * retranslate the parser. */
ENTRY(_start)
SECTIONS
{
    .text 0x80000000 : { KEEP(*(.text.start)) *(.text*) }
    .rodata : { *(.rodata*) *(.srodata*) }
    . = ALIGN(4096);
    .data : { *(.data*) *(.sdata*) }
    __global_pointer$ = . + 0x800;
    .bss : { _sbss = .; *(.bss*) *(.sbss*) *(COMMON) . = ALIGN(4); _ebss = .; }
    . = ALIGN(16);
    . = . + 0x10000;
    _stack_top = .;
    /DISCARD/ : { *(.riscv.attributes) *(.comment) }
}
