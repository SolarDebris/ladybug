/* IRAM for the code, DRAM for the data (the ESP32-S3's internal SRAM). */
ENTRY(_start)
MEMORY {
  iram (rx) : ORIGIN = 0x40378000, LENGTH = 0x20000
  dram (rw) : ORIGIN = 0x3fc98000, LENGTH = 0x20000
}
SECTIONS {
  .text : { *(.literal .text .literal.* .text.*) *(.vectors) } > iram
  .data : { *(.rodata .rodata.* .data .data.* .bss .bss.*) } > dram
}
