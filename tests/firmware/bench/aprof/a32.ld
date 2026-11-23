/* arch/v7a/src/link.ld with the data a page away from the code (a64.ld). */
ENTRY(_start)
SECTIONS {
  . = 0x40010000;
  .text : { KEEP(*(.text.boot)) *(.text*) *(.rodata*) }
  . = ALIGN(4096);
  .data : { *(.data*) }
  .bss : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; }
  . = ALIGN(8);
  . = . + 0x1000; _stack_und = .;
  . = . + 0x1000; _stack_abt = .;
  . = . + 0x1000; _stack_irq = .;
  . = . + 0x4000; _stack_svc = .;
}
