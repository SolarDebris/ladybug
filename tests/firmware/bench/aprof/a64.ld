/* arch/a64/src/link.ld with the data a page away from the code: a store to
 * a code page throws its translations away, which is not what a bench of
 * the instruction set should measure. */
ENTRY(_start)
SECTIONS {
  . = 0x40080000;
  .text : { KEEP(*(.text.boot)) *(.text*) *(.rodata*) }
  . = ALIGN(4096);
  .data : { *(.data*) }
  .bss : { . = ALIGN(8); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(8); _ebss = .; }
  . = ALIGN(16); . = . + 0x10000; _stack_top = .;
}
