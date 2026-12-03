/* t_aa32v82 (AArch64, QEMU virt -cpu max; PLAN.md M30 CV-3): t_aa32's harness
 * running aa32_v82.S -- what QEMU's max adds to AArch32, at EL0, A32 and T32. */
#define AA32_PROG aa32_v82
#define AA32_RESULTS 18
#include "t_aa32.c"
