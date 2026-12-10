/* mps3-an547, Secure: the ITCM at 0x10000000 (image, vectors), the DTCM at
 * 0x30000000. */
MEMORY {
  CODE (rx)  : ORIGIN = 0x10000000, LENGTH = 0x80000
  SRAM (rwx) : ORIGIN = 0x30000000, LENGTH = 0x80000
}
INCLUDE common.ld
