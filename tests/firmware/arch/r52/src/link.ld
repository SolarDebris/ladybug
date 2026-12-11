ENTRY(_start)
SECTIONS {
  . = 0x20000000;
  .text : { KEEP(*(.text.boot)) *(.text*) *(.rodata*) }
  . = ALIGN(64); _etext = .;   /* an MPU region's granule: text below, data above */
  .data : { *(.data*) }
  .bss : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; }
  . = ALIGN(8);
  . = . + 0x1000; _stack_und = .;
  . = . + 0x1000; _stack_abt = .;
  . = . + 0x1000; _stack_irq = .;
  . = . + 0x1000; _stack_fiq = .;
  . = . + 0x4000; _stack_usr = .;
  . = . + 0x4000; _stack_svc = .;
  . = . + 0x4000; _stack_hyp = .;
  _end = .;
}
