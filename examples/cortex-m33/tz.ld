/* tz.c on mps2-an505 (QEMU) or machines/mps2-an505-tz.json (ladybug).
 * Secure code at the Secure alias of SSRAM1, the Non-secure-callable
 * veneers 1 MiB in, the Non-secure code 2 MiB in -- run from its
 * Non-secure alias (0x00200000), loaded through the Secure one. Secure data
 * in SSRAM2 (0x38000000), Non-secure data in SSRAM3 (0x28200000). */
MEMORY {
  S_CODE  (rx)  : ORIGIN = 0x10000000, LENGTH = 1M
  NSC     (rx)  : ORIGIN = 0x10100000, LENGTH = 4K
  NS_CODE (rx)  : ORIGIN = 0x00200000, LENGTH = 1M
  S_DATA  (rwx) : ORIGIN = 0x38000000, LENGTH = 64K
}
ENTRY(s_reset)
SECTIONS {
  .s_text : { KEEP(*(.s_vectors)) *(.text*) *(.rodata*) } > S_CODE
  .nsc : { KEEP(*(.nsc)) } > NSC
  /* Loaded at the same memory's Secure alias: 0x10200000 is 0x00200000. */
  .ns_text : AT(0x10200000) { KEEP(*(.ns_vectors)) *(.ns_text) } > NS_CODE
  .bss (NOLOAD) : { *(.bss*) *(COMMON) } > S_DATA
  /DISCARD/ : { *(.ARM.exidx*) }
}
