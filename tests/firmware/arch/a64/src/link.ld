ENTRY(_start)
SECTIONS {
  . = 0x40080000;
  .text : { KEEP(*(.text.boot)) *(.text*) *(.rodata*) }
  .data : { *(.data*) }
  .bss : { . = ALIGN(8); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(8); _ebss = .; }
  . = ALIGN(16); . = . + 0x10000; _stack_top = .;
}
