/* mps2-an505, Secure: the code SRAM alias at 0x10000000, data at
 * 0x38000000. */
MEMORY {
  CODE (rx)  : ORIGIN = 0x10000000, LENGTH = 0x80000
  SRAM (rwx) : ORIGIN = 0x38000000, LENGTH = 0x40000
}
INCLUDE common.ld
