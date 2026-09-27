/* v81m.c on mps3-an547: code in the ITCM (Secure alias), data in the DTCM. */
MEMORY { ITCM (rx) : ORIGIN = 0x10000000, LENGTH = 512K  DTCM (rw) : ORIGIN = 0x30000000, LENGTH = 64K }
ENTRY(reset)
SECTIONS {
  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) } > ITCM
  .data : { *(.data*) } > ITCM
  .bss (NOLOAD) : { *(.bss*) *(COMMON) } > DTCM
  /DISCARD/ : { *(.ARM.exidx*) }
}
