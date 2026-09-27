/* versatilepb -kernel loads at 0x10000. */
ENTRY(reset)
SECTIONS {
  . = 0x10000;
  .vectors : { KEEP(*(.vectors)) }
  .text : { *(.text*) *(.rodata*) }
  .data : { *(.data*) }
  .bss : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; }
  . = ALIGN(8);
  . = . + 0x1000; _stack_und = .;
  . = . + 0x1000; _stack_abt = .;
  . = . + 0x1000; _stack_irq = .;
  . = . + 0x1000; _stack_fiq = .;
  . = . + 0x4000; _stack_svc = .;
}
