/* t_vabt: the Cortex-R52's virtual abort, HCR.VA, against QEMU's
 * (PLAN.md M33 FT-2's proofreading; arm_cpu_exec_interrupt's EXCP_VSERR,
 * arm_excp_unmasked, isr_read). Below Hyp mode with HCR.AMO and not TGE,
 * CPSR.A clear, a set HCR.VA is taken as EL1's data abort (an
 * asynchronous external abort in DFSR) and cleared by being taken; ISR.A
 * shows it at EL1 under AMO; it wakes WFI. Never Hyp mode's. */
#include "rt.h"

#define N "t_vabt"
#define HCR_AMO (1u << 5)
#define HCR_VA  (1u << 8)
#define HCR_TGE (1u << 27)
#define ISR()   MRC(0, 12, 1, 0)

static volatile u32 ab_n, ab_dfsr, ab_spsr, ab_pc_delta, ab_expect;

void dabt_c(u32 *f) {
    ab_n++;
    ab_dfsr = MRC(0, 5, 0, 0);
    ab_spsr = f[F_SPSR];
    ab_pc_delta = f[F_PC] - ab_expect;
    /* Asynchronous: resume where it was taken. */
}

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    if (off == 0x14 && hsr >> 26 == 0x12) {
        /* HVC #1: HCR = r0; HVC #2: r0 = HCR. */
        if ((hsr & 0xffff) == 1) MCR(4, 1, 1, 0, h[H_R0]);
        if ((hsr & 0xffff) == 2) h[H_R0] = MRC(4, 1, 1, 0);
        return;
    }
    h[H_ELR] += 4;
}

static void hcr(u32 v) {
    register u32 r0 __asm__("r0") = v;
    __asm__ volatile("hvc #1" : "+r"(r0) :: "memory");
}
static u32 hcr_rd(void) {
    register u32 r0 __asm__("r0") = 0;
    __asm__ volatile("hvc #2" : "+r"(r0) :: "memory");
    return r0;
}

static void show(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "aborts", ab_n);
    report(N, "dfsr", ab_dfsr);
    report(N, "spsr", ab_spsr);
    report(N, "isr", ISR());
    report(N, "hcr", hcr_rd());
    ab_dfsr = ab_spsr = 0xeeu;
}

void hyp_boot(void) {
    /* Hyp mode with A open: not taken, ISR (not EL1's) 0, VA stays. */
    MCR(4, 1, 1, 0, HCR_AMO | HCR_VA);
    __asm__ volatile("cpsie a\n\tisb\n\tnop\n\tcpsid a" ::: "memory");
    report(N, "hyp isr", ISR());
    report(N, "hyp hcr", MRC(4, 1, 1, 0));
    report(N, "hyp events", n_hyp + n_dabt);
    MCR(4, 1, 1, 0, 0);
}

int main(void) {
    report(N, "cpsr", rd_cpsr() & 0x1df);
    /* Masked by CPSR.A: pending in ISR; then taken. */
    hcr(HCR_AMO | HCR_VA);
    show("masked");
    __asm__ volatile("cpsie a\n\tisb\n\tnop\n\tcpsid a" ::: "memory");
    show("taken");
    /* Open already: taken as the HVC returns. */
    __asm__ volatile("cpsie a" ::: "memory");
    hcr(HCR_AMO | HCR_VA);
    __asm__ volatile("cpsid a" ::: "memory");
    show("taken at once");
    /* Without AMO: never, and not in ISR. */
    hcr(HCR_VA);
    __asm__ volatile("cpsie a\n\tisb\n\tnop\n\tcpsid a" ::: "memory");
    show("no amo");
    /* Under TGE: never. */
    hcr(HCR_TGE | HCR_AMO | HCR_VA);
    __asm__ volatile("cpsie a\n\tisb\n\tnop\n\tcpsid a" ::: "memory");
    show("tge");
    /* It wakes WFI, masked; then is taken. */
    hcr(HCR_AMO | HCR_VA);
    __asm__ volatile("wfi" ::: "memory");
    show("wfi");
    __asm__ volatile("cpsie a\n\tisb\n\tnop\n\tcpsid a" ::: "memory");
    show("after wfi");
    hcr(0);
    finish();
}
