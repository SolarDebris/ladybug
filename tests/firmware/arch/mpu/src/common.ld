ENTRY(Reset_Handler)
SECTIONS {
  .isr_vector : { KEEP(*(.isr_vector)) } > CODE
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > CODE
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > SRAM AT > CODE
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > SRAM
  _code_base = ORIGIN(CODE);
  _code_size = LENGTH(CODE);
  _ram_base = ORIGIN(SRAM);
  _ram_size = LENGTH(SRAM);
  _estack = ORIGIN(SRAM) + LENGTH(SRAM);
}
