/* t_cnthctl (AArch64, QEMU virt,virtualization=on): what EL2 and EL1 let
 * the levels below them do with the generic timer (PLAN.md M22 D3's
 * findings), from reset at EL2h.
 *  - CNTHCTL_EL2: its reset value; EL1PCTEN (bit 0) trapping CNTPCT_EL0
 *    and EL1PCEN (bit 1) the physical timer's registers from EL1 and EL0
 *    to EL2 (EC 0x18, the access in the syndrome);
 *  - CNTKCTL_EL1 closing the counters, CNTFRQ and the timers to EL0:
 *    trapped to EL1 (EC 0x18), before CNTHCTL_EL2 is looked at.
 * The counters' values are QEMU's real time, so the trace is not compared
 * (run_arch.py's TIMING_DEPENDENT); what is printed is whether each read
 * happened, and the syndromes. */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
static u64 stk_el0[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))
static volatile u64 r[8];

static void log_from(const char *n, u64 from) {
    report(n, "exceptions", nlog - from);
    for (u64 i = from; i < nlog && i < NLOG; i++) {
        report(n, "to_el", lg_el[i]);
        report(n, "esr", lg_esr[i]);
    }
}

/* -- EL1: the counter and the physical timer ------------------------------ */
static void el1_timer(void) {
    u64 v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTPCT_EL0" : "+r"(v));
    r[0] = v != 0x5a5a;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTVCT_EL0" : "+r"(v));
    r[1] = v != 0x5a5a;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTP_CTL_EL0" : "+r"(v));
    r[2] = v;
    __asm__ volatile("msr CNTP_CVAL_EL0, %0" :: "r"(0x1234ULL));
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTP_TVAL_EL0" : "+r"(v));
    r[3] = v == 0x5a5a;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTV_CTL_EL0" : "+r"(v));
    r[4] = v;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "+r"(v));
    r[5] = v;
    back_hvc();
}

/* -- EL0: CNTKCTL_EL1 first, CNTHCTL_EL2 after ---------------------------- */
static void el0_timer(void) {
    u64 v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTVCT_EL0" : "+r"(v));
    r[0] = v != 0x5a5a;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTPCT_EL0" : "+r"(v));
    r[1] = v != 0x5a5a;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "+r"(v));
    r[2] = v;
    v = 0x5a5a;
    __asm__ volatile("mrs %0, CNTP_CTL_EL0" : "+r"(v));
    r[3] = v;
    back_svc();
}

static volatile u64 kctl;
static void el1_el0(void) {
    MSR(CNTKCTL_EL1, kctl);
    run_at(el0_timer, SPSR_EL0T, TOP(stk_el0));
    back_hvc();
}

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    MSR(VBAR_EL1, vec_el1);
    report("el2", "el", cur_el());
    report("el2", "cnthctl", MRS(CNTHCTL_EL2));
    MSR(HCR_EL2, 1ULL << 31);

    /* CNTHCTL_EL2: 0, then EL1PCTEN alone, then both. */
    static const u64 cth[3] = { 0, 1, 3 };
    for (int k = 0; k < 3; k++) {
        MSR(CNTHCTL_EL2, cth[k]);
        u64 before = nlog;
        run_at(el1_timer, SPSR_EL1H, TOP(stk_el1));
        report("cnthctl", "value", MRS(CNTHCTL_EL2));
        for (int i = 0; i < 6; i++) report("cnthctl", "r", r[i]);
        log_from("cnthctl", before);
    }
    /* EL0: CNTKCTL_EL1 clear (CNTHCTL_EL2 3), then CNTKCTL_EL1 opening
     * everything (CNTHCTL_EL2 clear). */
    for (int k = 0; k < 2; k++) {
        kctl = k ? 0x303 : 0;
        MSR(CNTHCTL_EL2, k ? 0 : 3);
        u64 before = nlog;
        run_at(el1_el0, SPSR_EL1H, TOP(stk_el1));
        for (int i = 0; i < 4; i++) report("el0tmr", "r", r[i]);
        log_from("el0tmr", before);
    }
    MSR(CNTHCTL_EL2, 3);
    MSR(CNTKCTL_EL1, 0);
    MSR(CNTP_CTL_EL0, 0);
    return 0;
}
