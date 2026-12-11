/* t_pcalign: a PC that is not a multiple of four in ARM state on the
 * Cortex-R52 (PLAN.md M33 FT-2's proofreading; the v7a suite's t_pcalign
 * has EL1's case on the A-profile cores). QEMU's translator raises the PC
 * alignment fault (helper_exception_pc_alignment) before any fetch: in
 * Hyp mode a prefetch abort at HVBAR + 0x0c with HSR 0x8a000000 (EC 0x22)
 * and HIFAR and ELR_hyp the PC; in SVC mode EL1's prefetch abort with
 * IFSR an alignment fault (long format) and IFAR the PC; in SVC mode
 * under HCR.TGE Hyp mode's trap vector with EC 0x22. QEMU's icount has
 * the block that only faults as one instruction: CNTPCT across each case
 * ("cnt") holds that. */
#include "rt.h"

#define N "t_pcalign"
#define CNT() ({ u32 l_, h_; __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(l_), "=r"(h_)); l_; })
#define AREA 0x28000000u
#define HCR_TGE (1u << 27)

static u32 base;
static volatile u32 ev_n, ev_off, ev_hsr, ev_elr, ev_far, ev_mode;
static volatile u32 p_n, p_pc, p_ifsr, p_ifar, p_spsr;

void pabt_c(u32 *f) {
    p_n++;
    p_pc = f[F_PC];
    p_ifsr = MRC(0, 5, 0, 1);
    p_ifar = MRC(0, 6, 0, 2);
    p_spsr = f[F_SPSR];
    f[F_PC] = pabt_resume;
}

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x14 && ec == 0x12) {
        if ((hsr & 0xffff) == 1) MCR(4, 1, 1, 0, h[H_R0]);
        return;
    }
    ev_n++;
    ev_off = off;
    ev_hsr = hsr;
    ev_elr = h[H_ELR];
    ev_far = MRC(4, 6, 0, 2);
    ev_mode = h[H_SPSR] & 0x1f;
    h[H_ELR] = pabt_resume;
}

static void hcr(u32 v) {
    register u32 r0 __asm__("r0") = v;
    __asm__ volatile("hvc #1" : "+r"(r0) :: "memory");
}

/* BX to `a`: 1 if the routine there ran, 0 if a handler resumed after. */
static u32 go(u32 a) {
    u32 r;
    __asm__ volatile(
        "adr r1, 1f\n\t"
        "movw r2, #:lower16:pabt_resume\n\t"
        "movt r2, #:upper16:pabt_resume\n\t"
        "str r1, [r2]\n\t"
        "mov r0, #0\n\t"
        "mov lr, r1\n\t"
        "bx %1\n\t"
        "1:\n\t"
        "mov %0, r0"
        : "=&r"(r) : "r"(a) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
    return r;
}

static void show(const char *what, u32 r) {
    u32 c_ = CNT();
    report(N, "cnt", c_ - base);
    base = CNT();
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "ran", r);
    report(N, "hyp events", ev_n);
    report(N, "off", ev_off);
    report(N, "hsr", ev_hsr);
    report(N, "elr", ev_elr);
    report(N, "hifar", ev_far);
    report(N, "from", ev_mode);
    report(N, "el1 aborts", p_n);
    report(N, "pc", p_pc);
    report(N, "ifsr", p_ifsr);
    report(N, "ifar", p_ifar);
    report(N, "spsr", p_spsr & 0x3ff);
    ev_off = ev_hsr = ev_elr = ev_far = ev_mode = 0xeeu;
    p_pc = p_ifsr = p_ifar = p_spsr = 0xeeu;
}

void hyp_boot(void) {
    REG32(AREA) = 0xe3a00001u;       /* mov r0, #1 */
    REG32(AREA + 4) = 0xe12fff1eu;   /* bx lr */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    show("hyp aligned", go(AREA));
    show("hyp +2", go(AREA + 2));
}

int main(void) {
    show("svc aligned", go(AREA));
    show("svc +2", go(AREA + 2));
    hcr(HCR_TGE);
    show("svc tge +2", go(AREA + 2));
    hcr(0);
    show("svc +6", go(AREA + 6));
    finish();
}
