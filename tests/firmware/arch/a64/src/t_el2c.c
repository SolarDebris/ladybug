/* t_el2c (AArch64, QEMU virt,virtualization=on; PLAN.md M25 EL-1): the
 * HCR_EL2 traps a hypervisor (KVM) sets on the EL1 under it -- TID1,
 * TID2, TID3 (the ID registers), TVM and TRVM (the stage 1 controls),
 * TACR (ACTLR_EL1), TIDCP (CRn 11 and 15), TSW, TPCP and TPU (the cache
 * maintenance by set/way, to the PoC, to the PoU) -- each an EC 0x18 trap
 * to EL2 with the access in its syndrome, which el3rt logs and skips; and
 * the accesses beside them that do not trap. */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

#define HCR_TID1 (1ULL << 16)
#define HCR_TID2 (1ULL << 17)
#define HCR_TID3 (1ULL << 18)
#define HCR_TIDCP (1ULL << 20)
#define HCR_TACR (1ULL << 21)
#define HCR_TSW (1ULL << 22)
#define HCR_TPCP (1ULL << 23)
#define HCR_TPU (1ULL << 24)
#define HCR_TVM (1ULL << 26)
#define HCR_TRVM (1ULL << 30)
#define HCR_RW (1ULL << 31)

static volatile u64 got[16];
static u64 line[8] __attribute__((aligned(64)));

static void el1_traps(void) {
    u64 v;
    /* TID1: REVIDR, AIDR; MIDR and MPIDR do not trap. */
    __asm__ volatile("mrs %0, REVIDR_EL1" : "=r"(v));
    __asm__ volatile("mrs %0, AIDR_EL1" : "=r"(v));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(v));
    got[0] = v;
    __asm__ volatile("mrs %0, MPIDR_EL1" : "=r"(v));
    got[1] = v;
    /* TID2: CTR_EL0, CCSIDR, CLIDR, CSSELR (read and write). */
    __asm__ volatile("mrs x3, CTR_EL0" ::: "x3");
    __asm__ volatile("mrs x4, CCSIDR_EL1" ::: "x4");
    __asm__ volatile("mrs x5, CLIDR_EL1" ::: "x5");
    __asm__ volatile("msr CSSELR_EL1, xzr");
    __asm__ volatile("mrs x6, CSSELR_EL1" ::: "x6");
    /* TID3: the ID registers in op0 3, op1 0, CRn 0, CRm 1-7. */
    __asm__ volatile("mrs x7, ID_AA64PFR0_EL1" ::: "x7");
    __asm__ volatile("mrs x8, ID_AA64ISAR0_EL1" ::: "x8");
    __asm__ volatile("mrs x9, ID_AA64MMFR0_EL1" ::: "x9");
    __asm__ volatile("mrs x10, ID_PFR0_EL1" ::: "x10");
    __asm__ volatile("mrs x11, MVFR0_EL1" ::: "x11");
    __asm__ volatile("mrs x12, s3_0_c0_c3_7" ::: "x12");        /* a reserved one */
    /* TVM (writes) and TRVM (reads): SCTLR, TTBR0/1, TCR, ESR, FAR, AFSR0/1,
     * MAIR, AMAIR, CONTEXTIDR; PAR_EL1 does not trap. */
    __asm__ volatile("mrs x13, SCTLR_EL1" ::: "x13");
    __asm__ volatile("msr SCTLR_EL1, x13" :: : "x13");
    __asm__ volatile("mrs x14, TTBR0_EL1\n\tmsr TTBR0_EL1, x14" ::: "x14");
    __asm__ volatile("mrs x15, TTBR1_EL1\n\tmsr TTBR1_EL1, x15" ::: "x15");
    __asm__ volatile("mrs x16, TCR_EL1\n\tmsr TCR_EL1, x16" ::: "x16");
    __asm__ volatile("mrs x17, ESR_EL1\n\tmsr ESR_EL1, x17" ::: "x17");
    __asm__ volatile("mrs x19, FAR_EL1\n\tmsr FAR_EL1, x19" ::: "x19");
    __asm__ volatile("mrs x20, AFSR0_EL1\n\tmsr AFSR0_EL1, x20" ::: "x20");
    __asm__ volatile("mrs x21, AFSR1_EL1\n\tmsr AFSR1_EL1, x21" ::: "x21");
    __asm__ volatile("mrs x22, MAIR_EL1\n\tmsr MAIR_EL1, x22" ::: "x22");
    __asm__ volatile("mrs x23, AMAIR_EL1\n\tmsr AMAIR_EL1, x23" ::: "x23");
    __asm__ volatile("mrs x24, CONTEXTIDR_EL1\n\tmsr CONTEXTIDR_EL1, x24" ::: "x24");
    __asm__ volatile("mrs %0, PAR_EL1" : "=r"(v));
    got[2] = v;
    /* TACR: ACTLR_EL1. */
    __asm__ volatile("mrs x25, ACTLR_EL1\n\tmsr ACTLR_EL1, x25" ::: "x25");
    /* TIDCP: CRn 11 and 15, defined or not. */
    __asm__ volatile("mrs x26, s3_1_c11_c0_2" ::: "x26");       /* L2CTLR_EL1 */
    __asm__ volatile("mrs x27, s3_1_c15_c2_0" ::: "x27");       /* CPUACTLR_EL1 */
    __asm__ volatile("msr s3_0_c15_c0_0, xzr");
    /* TSW, TPCP, TPU. */
    __asm__ volatile("dc isw, xzr\n\tdc csw, xzr\n\tdc cisw, xzr");
    __asm__ volatile("dc ivac, %0\n\tdc cvac, %0\n\tdc civac, %0" :: "r"(line) : "memory");
    __asm__ volatile("ic ivau, %0\n\tdc cvau, %0\n\tic iallu\n\tic ialluis" :: "r"(line) : "memory");
    /* Not trapped: DC ZVA, IC IALLU with TPU clear is above; TLBI. */
    __asm__ volatile("dc zva, %0" :: "r"(line) : "memory");
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb");
    back_hvc();
}

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    MSR(VBAR_EL1, vec_el1);
    MSR(HCR_EL2, HCR_RW | HCR_TID1 | HCR_TID2 | HCR_TID3 | HCR_TIDCP | HCR_TACR | HCR_TSW | HCR_TPCP |
                 HCR_TPU | HCR_TVM | HCR_TRVM);
    u64 from = nlog;
    run_at(el1_traps, SPSR_EL1H, TOP(stk_el1));
    report("el2c", "midr", got[0]);
    report("el2c", "mpidr", got[1]);
    report("el2c", "par", got[2]);
    report_log("el2c", from);
    /* The same accesses with HCR_EL2 clear: nothing traps. */
    MSR(HCR_EL2, HCR_RW);
    from = nlog;
    run_at(el1_traps, SPSR_EL1H, TOP(stk_el1));
    report_log("el2c-off", from);
    return 0;
}
