/* mps2-an505 secure world: code SRAM at 0x10000000, data SRAM at 0x38000000.
 * (A non-secure/NSC layout for BLXNS round-trip tests is a future addition;
 * these tests run entirely in the secure state.) */
MEMORY {
  SFLASH (rx) : ORIGIN = 0x10000000, LENGTH = 0x80000
  SRAM (rwx)  : ORIGIN = 0x38000000, LENGTH = 0x40000
}
ENTRY(Reset_Handler)
SECTIONS {
  .isr_vector : { KEEP(*(.isr_vector)) } > SFLASH
  .text : { *(.text*) *(.rodata*) *(.gnu.sgstubs*) . = ALIGN(4); } > SFLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > SRAM AT > SFLASH
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > SRAM
  _estack = ORIGIN(SRAM) + LENGTH(SRAM);
}
