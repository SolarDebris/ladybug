/* t_hyp: the Cortex-R52's Hyp mode against QEMU's (PLAN.md M33 FT-2 stage
 * 3). In Hyp mode: the state at entry, its own SVC, HVC and UNDEFINED
 * instruction (HVBAR + 8, + 8, + 4: HSR, ELR_hyp, SPSR_hyp); the banked
 * registers through MRS/MSR. Then from SVC mode, after start.S's ERET:
 * HVC (the Hyp trap, HVBAR + 0x14), HCR.HCD making it UNDEFINED, HVC from
 * User mode; WFI and WFE trapped by HCR.TWI/TWE; banked MRS/MSR of other
 * modes' registers and the ones SVC mode may not reach; ERET outside Hyp
 * mode (SUBS PC, LR, #0); SVC mode's own exceptions untouched by Hyp. */
#include "rt.h"

#define N "t_hyp"

static volatile u32 seen_elr, seen_spsr, seen_lr;

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    seen_elr = h[H_ELR];
    seen_spsr = h[H_SPSR];
    seen_lr = h[H_LR];
    /* Step over what does not return past itself: UNDEFINED, WFx traps. */
    if (off == 0x04 || (off == 0x14 && ec == 0x01)) {
        u16 hw = *(volatile u16 *)h[H_ELR];
        h[H_ELR] += (h[H_SPSR] & 0x20u) && (hw >> 11) < 0x1d ? 2 : 4;
    }
    /* HVC #2 from below: HCR = r0. */
    if (off == 0x14 && ec == 0x12 && (hsr & 0xffff) == 2) MCR(4, 1, 1, 0, h[H_R0]);
}

static void set_hcr(u32 v) {
    __asm__ volatile("mov r0, %0\n\t.inst 0xe1400072" :: "r"(v) : "r0", "memory"); /* hvc #2 */
}

static void hyp_report(const char *l) {
    report(N, l, last_hoff);
    report(N, "hsr", last_hsr);
}

/* WFI.W and WFI in Thumb: the trap's IL set, then clear. */
__attribute__((target("thumb"), noinline)) static void wfi_t(void) {
    __asm__ volatile("wfi.w" ::: "memory");
    hyp_report("wfi.w");
    __asm__ volatile("wfi.n" ::: "memory");
    hyp_report("wfi.n");
}

static u32 svc_imm;
void svc_c(u32 *f) {
    /* SVC #imm: the immediate from the instruction before LR. */
    svc_imm = *(volatile u32 *)(f[F_PC] - 4) & 0xffffff;
    if (svc_imm == 2) f[F_SPSR] = (f[F_SPSR] & ~0x1fu) | 0x13u; /* back to SVC mode */
}


void hyp_boot(void) {
    report(N, "cpsr", rd_cpsr() & 0x1ff);
    report(N, "hsctlr", MRC(4, 1, 0, 0));
    report(N, "hcr", MRC(4, 1, 1, 0));
    report(N, "sctlr", MRC(0, 1, 0, 0));
    report(N, "vpidr", MRC(4, 0, 0, 0));
    report(N, "vmpidr", MRC(4, 0, 0, 5));
    /* Hyp mode's own SVC and HVC: HVBAR + 8, ELR_hyp the next instruction,
     * SPSR_hyp the Hyp mode CPSR. */
    __asm__ volatile("svc #0x7" ::: "memory");
    hyp_report("svc@hyp");
    report(N, "spsr", seen_spsr & 0x1ff);
    __asm__ volatile("hvc #0xabc" ::: "memory");
    hyp_report("hvc@hyp");
    __asm__ volatile("udf #3" ::: "memory");
    hyp_report("udf@hyp");
    /* The banked registers from Hyp mode: SP_svc (start.S's), LR_irq,
     * SPSR_fiq written and read back, r8_usr. */
    u32 v;
    __asm__ volatile("mrs %0, sp_svc" : "=r"(v));
    report(N, "sp_svc", v);
    __asm__ volatile("msr lr_irq, %0\n\tmrs %0, lr_irq" : "+r"(v) : : "memory");
    report(N, "lr_irq", v);
    v = 0xf00000d1u;
    __asm__ volatile("msr spsr_fiq, %0\n\tmrs %0, spsr_fiq" : "+r"(v) : : "memory");
    report(N, "spsr_fiq", v);
    v = 0x12345678u;
    __asm__ volatile("msr r8_usr, %0\n\tmrs %0, r8_usr" : "+r"(v) : : "memory");
    report(N, "r8_usr", v);
    __asm__ volatile("msr elr_hyp, %0\n\tmrs %0, elr_hyp" : "+r"(v) : : "memory");
    report(N, "elr_hyp", v);
    /* Hyp mode may not reach SP_hyp: UNDEFINED. */
    u32 before = n_hyp;
    __asm__ volatile("mrs %0, sp_hyp" : "=r"(v) : : "memory");
    report(N, "sp_hyp", n_hyp - before);
}

/* Drop to User mode and come back through SVC #1 (svc_c below leaves
 * the frame as it is, so it returns into User mode: main's helper goes
 * back up by SVC #2, which sets SVC mode in the frame). */
static void to_user(void) {
    __asm__ volatile(
        "mrs r0, cpsr\n\t"
        "bic r0, r0, #0x1f\n\t"
        "orr r0, r0, #0x10\n\t"
        "msr spsr_cxsf, r0\n\t"
        "adr lr, 1f\n\t"
        "movs pc, lr\n\t"
        "1:" ::: "r0", "lr", "memory", "cc");
}

int main(void) {
    report(N, "cpsr", rd_cpsr() & 0x1ff);
    /* HVC from SVC mode: the Hyp trap, EC 0x12, ELR_hyp the next one. */
    HVC(0x1234);
    hyp_report("hvc@svc");
    report(N, "spsr", seen_spsr & 0x1ff);
    report(N, "back", rd_cpsr() & 0x1f);
    /* SVC mode's own SVC is not Hyp's. */
    u32 h0 = n_hyp;
    __asm__ volatile("svc #0x42" ::: "memory");
    report(N, "svc@svc", svc_imm);
    report(N, "hyp?", n_hyp - h0);
    /* HCR.TWI and TWE: WFI and WFE from SVC mode trap to Hyp mode (a
     * WFE with the event register set does not: it clears it). */
    set_hcr((1u << 13) | (1u << 14));
    h0 = n_hyp;
    __asm__ volatile("wfi" ::: "memory");
    hyp_report("wfi");
    __asm__ volatile("sev\n\twfe\n\twfe" ::: "memory");
    hyp_report("wfe");
    wfi_t();
    report(N, "traps", n_hyp - h0);
    set_hcr(0);
    /* Banked registers from SVC mode: other modes' are there, SVC mode's
     * own and ELR_hyp/SPSR_hyp are UNDEFINED, as is r8_usr outside FIQ. */
    u32 v, und;
    __asm__ volatile("mrs %0, sp_und" : "=r"(und));
    v = und - 0x40;
    __asm__ volatile("msr sp_und, %0\n\tmrs %0, sp_und" : "+r"(v) : : "memory");
    report(N, "sp_und", v);
    __asm__ volatile("msr sp_und, %0" :: "r"(und) : "memory");
    __asm__ volatile("mrs %0, spsr_irq" : "=r"(v));
    report(N, "spsr_irq", v);
    __asm__ volatile("mrs %0, lr_usr" : "=r"(v));
    report(N, "lr_usr", v);
    u32 u0 = n_undef;
    __asm__ volatile("mrs %0, sp_svc" : "=r"(v) : : "memory");
    __asm__ volatile("mrs %0, elr_hyp" : "=r"(v) : : "memory");
    __asm__ volatile("mrs %0, spsr_hyp" : "=r"(v) : : "memory");
    __asm__ volatile("mrs %0, r9_usr" : "=r"(v) : : "memory");
    __asm__ volatile("msr r10_usr, %0" :: "r"(v) : "memory");
    report(N, "undef", n_undef - u0);
    /* ERET outside Hyp mode: SUBS PC, LR, #0 -- to LR, CPSR from SPSR. */
    __asm__ volatile(
        "mrs r0, cpsr\n\t"
        "bic r0, r0, #0xf0000000\n\t"
        "orr r0, r0, #0x40000000\n\t"
        "msr spsr_cxsf, r0\n\t"
        "adr lr, 1f\n\t"
        "eret\n\t"
        "mov r1, #1\n\t"
        "1: mrs %0, cpsr" : "=r"(v) : : "r0", "r1", "lr", "memory", "cc");
    report(N, "eret", v & 0xf00001ff);
    /* From User mode: HVC and ERET are UNDEFINED. */
    to_user();
    report(N, "user", rd_cpsr() & 0x1f);
    u0 = n_undef;
    __asm__ volatile(".inst 0xe1400073" ::: "memory"); /* hvc #3 */
    __asm__ volatile("eret" ::: "memory");
    report(N, "user undef", n_undef - u0);
    __asm__ volatile("svc #2" ::: "memory");
    report(N, "svc", rd_cpsr() & 0x1f);
    /* HCR.HCD, last (nothing but a trap could clear it): HVC is
     * UNDEFINED at EL1. */
    set_hcr(1u << 29);
    u0 = n_undef;
    h0 = n_hyp;
    HVC(3);
    report(N, "hcd undef", n_undef - u0);
    report(N, "hcd hyp", n_hyp - h0);
    return 0;
}
