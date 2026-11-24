/* t_el3b (AArch64, QEMU virt,secure=on,virtualization=on): from reset at
 * EL3h (PLAN.md M22 D3's findings),
 *  - CNTPS_* at Secure EL1 with SCR_EL3.ST clear: trapped to EL3 (EC
 *    0x18), and with ST set: allowed;
 *  - CNTHCTL_EL2 clear does not trap Secure EL1's physical timer (no EL2
 *    there), and it traps Non-secure EL1's to EL2;
 *  - no PSCI: QEMU has none for a bare ELF it boots at EL3, so an SMC
 *    with PSCI_VERSION's ID goes to EL3, from EL3 or from EL2.
 * Only values and syndromes are printed (no code addresses). */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
static u64 stk_el2[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))
static volatile u64 r[8];

static void log_from(const char *n, u64 from) {
    report(n, "exceptions", nlog - from);
    for (u64 i = from; i < nlog && i < NLOG; i++) {
        report(n, "to_el", lg_el[i]);
        report(n, "esr", lg_esr[i]);
    }
}

static void s_el1(void) {
    u64 v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTPS_CTL_EL1" : "+r"(v));
    r[0] = v;
    __asm__ volatile("msr CNTPS_CVAL_EL1, %0" :: "r"(0x4321ULL));
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTPS_CVAL_EL1" : "+r"(v));
    r[1] = v;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTP_CTL_EL0" : "+r"(v));
    r[2] = v;
    back_smc();
}

static void el2_psci(void) {
    register u64 x0 __asm__("x0") = 0x84000000;
    __asm__ volatile("smc #0x6" : "+r"(x0) :: "memory");
    r[4] = x0;
    back_smc();
}

int main(void) {
    MSR(VBAR_EL3, vec_el3);
    MSR(VBAR_EL1, vec_el1);
    report("el3", "el", cur_el());
    report("el3", "cnthctl", MRS(CNTHCTL_EL2));
    MSR(CNTHCTL_EL2, 0);
    for (int st = 0; st < 2; st++) {
        /* Secure EL1: SCR_EL3.NS clear, RW set, ST as the pass has it. */
        MSR(SCR_EL3, (MRS(SCR_EL3) & ~(1ULL | (1ULL << 11))) | (1 << 10) | ((u64)st << 11));
        u64 before = nlog;
        run_at(s_el1, SPSR_EL1H, TOP(stk_el1));
        report("s_el1", "scr_st", st);
        for (int i = 0; i < 3; i++) report("s_el1", "r", r[i]);
        log_from("s_el1", before);
    }
    /* Non-secure EL1 (straight from EL3, HCR_EL2.RW), CNTHCTL_EL2 clear:
     * EL2 is there to trap to. */
    MSR(HCR_EL2, 1ULL << 31);
    MSR(VBAR_EL2, vec_el2);
    MSR(SP_EL2, TOP(stk_el2));
    MSR(SCR_EL3, MRS(SCR_EL3) | 1 | (1 << 8) | (1 << 10));
    u64 before = nlog;
    run_at(s_el1, SPSR_EL1H, TOP(stk_el1));
    report("ns_el1", "cntp_ctl", r[2]);
    log_from("ns_el1", before);
    /* PSCI_VERSION by SMC from EL3 and from Non-secure EL2. */
    before = nlog;
    register u64 x0 __asm__("x0") = 0x84000000;
    __asm__ volatile("smc #0x5" : "+r"(x0) :: "memory");
    report("psci", "el3_x0", x0);
    run_at(el2_psci, SPSR_EL2H, TOP(stk_el2));
    report("psci", "el2_x0", r[4]);
    log_from("psci", before);
    /* HCR_EL2's write mask with EL3 and no PSCI conduit: HCD, TSC. */
    MSR(HCR_EL2, (1ULL << 31) | (1ULL << 29) | (1ULL << 19));
    report("hcr", "rw_hcd_tsc", MRS(HCR_EL2));
    MSR(HCR_EL2, 1ULL << 31);
    MSR(SCR_EL3, MRS(SCR_EL3) & ~1ULL);
    MSR(CNTHCTL_EL2, 3);
    return 0;
}
