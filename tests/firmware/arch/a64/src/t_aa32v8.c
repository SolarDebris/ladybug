/* t_aa32v8 (AArch64, QEMU virt; PLAN.md M29 CV-1): t_aa32's harness running
 * aa32_v8.S -- ARMv8-A's AArch32 additions at EL0, A32 and T32. */
#define AA32_PROG aa32_v8
#define AA32_RESULTS 19
#include "t_aa32.c"
