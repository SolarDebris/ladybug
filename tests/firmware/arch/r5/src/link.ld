ENTRY(_start)
SECTIONS {
  . = 0x00100000;
  .text : { KEEP(*(.text.boot)) *(.text*) *(.rodata*) }
  .data : { *(.data*) }
  .bss : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; }
  . = ALIGN(8);
  . = . + 0x1000; _stack_und = .;
  . = . + 0x1000; _stack_abt = .;
  . = . + 0x1000; _stack_irq = .;
  . = . + 0x4000; _stack_sys = .;
  . = . + 0x4000; _stack_svc = .;
}
