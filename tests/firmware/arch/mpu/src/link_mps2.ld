/* mps2-an385/an386/an500: SSRAM1 at 0 (code, vectors), SSRAM2/3 at
 * 0x20000000 (data, stack). */
MEMORY {
  CODE (rx)  : ORIGIN = 0x00000000, LENGTH = 0x400000
  SRAM (rwx) : ORIGIN = 0x20000000, LENGTH = 0x400000
}
INCLUDE common.ld
