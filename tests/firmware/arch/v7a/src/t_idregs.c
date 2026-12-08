/* t_idregs (ARMv7-A, QEMU virt -cpu cortex-a15): the identification
 * registers a guest decides from, as QEMU's Cortex-A15 on virt (no EL2, no
 * EL3) reads them -- Linux's tlb_ops_need_broadcast and
 * cache_ops_need_broadcast read ID_MMFR3, its cpu_architecture ID_MMFR0
 * (PLAN.md M30 EX-4: ladybug's own values made the two-CPU kernel take
 * another path). */
#include "rt.h"
#define MRC(op1, crn, crm, op2) ({ u32 v_; __asm__ volatile("mrc p15, " #op1 ", %0, " #crn ", " #crm ", " #op2 : "=r"(v_)); v_; })
int main(void) {
    report("id", "midr", MRC(0, c0, c0, 0));
    report("id", "ctr", MRC(0, c0, c0, 1));
    report("id", "tcmtr", MRC(0, c0, c0, 2));
    report("id", "tlbtr", MRC(0, c0, c0, 3));
    report("id", "mpidr", MRC(0, c0, c0, 5));
    report("id", "revidr", MRC(0, c0, c0, 6));
    report("id", "pfr0", MRC(0, c0, c1, 0));
    report("id", "pfr1", MRC(0, c0, c1, 1));
    report("id", "dfr0", MRC(0, c0, c1, 2));
    report("id", "afr0", MRC(0, c0, c1, 3));
    report("id", "mmfr0", MRC(0, c0, c1, 4));
    report("id", "mmfr1", MRC(0, c0, c1, 5));
    report("id", "mmfr2", MRC(0, c0, c1, 6));
    report("id", "mmfr3", MRC(0, c0, c1, 7));
    report("id", "isar0", MRC(0, c0, c2, 0));
    report("id", "isar1", MRC(0, c0, c2, 1));
    report("id", "isar2", MRC(0, c0, c2, 2));
    report("id", "isar3", MRC(0, c0, c2, 3));
    report("id", "isar4", MRC(0, c0, c2, 4));
    report("id", "isar5", MRC(0, c0, c2, 5));
    report("id", "clidr", MRC(1, c0, c0, 1));
    report("id", "aidr", MRC(1, c0, c0, 7));
    __asm__ volatile("mcr p15, 2, %0, c0, c0, 0" :: "r"(0u));   /* CSSELR: L1 data */
    __asm__ volatile("isb");
    report("id", "ccsidr_l1d", MRC(1, c0, c0, 0));
    __asm__ volatile("mcr p15, 2, %0, c0, c0, 0" :: "r"(1u));   /* L1 instruction */
    __asm__ volatile("isb");
    report("id", "ccsidr_l1i", MRC(1, c0, c0, 0));
    __asm__ volatile("mcr p15, 2, %0, c0, c0, 0" :: "r"(2u));   /* L2 */
    __asm__ volatile("isb");
    report("id", "ccsidr_l2", MRC(1, c0, c0, 0));
    report("id", "csselr", MRC(2, c0, c0, 0));
    return 0;
}
