/* mps3-an547 (Cortex-M55) secure world: ITCM at 0x10000000 (image and
 * vectors), DTCM at 0x30000000 (data, stack). QEMU boots the core Secure
 * through VTOR 0, the ITCM's Non-secure alias, so the table at the start of
 * the ITCM is the one it uses. */
MEMORY {
  ITCM (rx)  : ORIGIN = 0x10000000, LENGTH = 0x80000
  DTCM (rwx) : ORIGIN = 0x30000000, LENGTH = 0x80000
}
ENTRY(Reset_Handler)
SECTIONS {
  .isr_vector : { KEEP(*(.isr_vector)) } > ITCM
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > ITCM
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > DTCM AT > ITCM
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > DTCM
  _estack = ORIGIN(DTCM) + LENGTH(DTCM);
}
