/* t_timer: the Cortex-R52's generic timer through CP15 against QEMU's
 * mps3-an536 (PLAN.md M33 FT-2 stage 3 C), run under -icount so a count
 * is the instruction count it is read at. In Hyp mode: CNTFRQ, CNTHCTL's
 * reset, CNTVOFF by MCRR, the Hyp timer (CNTHP_*) by TVAL and by CVAL,
 * polled through ISTATUS, ISR and ICC_IAR1 (PPI 26), IMASK holding its
 * line low, then taken as Hyp mode's IRQ. In SVC mode: the physical timer
 * (PPI 30) waking WFI and taken as EL1's IRQ, the virtual timer (PPI 27)
 * against CNTVCT = CNTPCT - CNTVOFF; CNTHCTL 0 trapping CNTPCT and the
 * physical timer to Hyp mode (EC 0x03 and 0x04) and not the virtual ones;
 * HCR.IMO routing the virtual timer's interrupt to Hyp mode. */
#include "rt.h"

#define N "t_timer"
#define GICD 0xf0000000u
#define GICR 0xf0100000u
#define SGI  0xf0110000u
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define S(o) REG32(SGI + (o))
#define SB(o) (*(volatile u8 *)(SGI + (o)))

#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define ISR()       MRC(0, 12, 1, 0)

#define MRRC(op1, crm) ({ u32 l_, h_; __asm__ volatile("mrrc p15, " #op1 ", %0, %1, c" #crm : "=r"(l_), "=r"(h_)); ((u64)h_ << 32) | l_; })
#define MCRR(op1, crm, v) do { u64 v_ = (v); __asm__ volatile("mcrr p15, " #op1 ", %0, %1, c" #crm "\n\tisb" :: "r"((u32)v_), "r"((u32)(v_ >> 32)) : "memory"); } while (0)

#define CNTPCT()      MRRC(0, 14)
#define CNTVCT()      MRRC(1, 14)
#define CNTP_CTL()    MRC(0, 14, 2, 1)
#define CNTV_CTL()    MRC(0, 14, 3, 1)
#define CNTHP_CTL()   MRC(4, 14, 2, 1)

static void report64(const char *l, u64 v) {
    report(N, l, (u32)(v >> 32));
    report(N, l, (u32)v);
}

static volatile u32 seen[8], n_seen;
static void note(u32 v) { if (n_seen < 8) seen[n_seen++] = v; }

/* EL1's IRQ: the timer's PPI, its timer turned off. */
void irq_c(u32 *f) {
    (void)f;
    u32 id = IAR1();
    note(0x100 | id);
    if (id == 30) { note(0x500 | CNTP_CTL()); MCR(0, 14, 2, 1, 0u); }
    if (id == 27) { note(0x500 | CNTV_CTL()); MCR(0, 14, 3, 1, 0u); }
    EOIR1(id);
    n_irq++;
}

static volatile u32 hyp_irqs, hyp_traps;
void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x18) {
        u32 id = IAR1();
        note(0x200 | id);
        if (id == 26) { note(0x600 | CNTHP_CTL()); MCR(4, 14, 2, 1, 0u); }
        if (id == 27) { note(0x500 | CNTV_CTL()); MCR(0, 14, 3, 1, 0u); }
        EOIR1(id);
        hyp_irqs++;
    } else if (off == 0x14 && ec == 0x12) {
        /* HVC #1: HCR = r0; HVC #2: CNTHCTL = r0. */
        if ((hsr & 0xffff) == 1) MCR(4, 1, 1, 0, h[H_R0]);
        if ((hsr & 0xffff) == 2) MCR(4, 14, 1, 0, h[H_R0]);
    } else if (off == 0x14) {
        hyp_traps++;
        h[H_ELR] += (h[H_SPSR] & 0x20u) && ((*(volatile u16 *)h[H_ELR]) >> 11) < 0x1d ? 2 : 4;
    }
}

static void hvc1(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #1" :: "r"(v) : "r0", "memory"); }
static void hvc2(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #2" :: "r"(v) : "r0", "memory"); }

static void gic_setup(void) {
    R(0x14) = 0;
    D(0x000) = 2;
    S(0x080) = 0xffffffffu;
    SB(0x400 + 26) = 0x40;
    SB(0x400 + 27) = 0x50;
    SB(0x400 + 30) = 0x60;
    S(0x100) = (1u << 26) | (1u << 27) | (1u << 30);
    MCR(0, 4, 6, 0, 0xffu);
    MCR(0, 12, 12, 7, 1u);
}

void hyp_boot(void) {
    gic_setup();
    report(N, "cntfrq", MRC(0, 14, 0, 0));
    report(N, "cnthctl", MRC(4, 14, 1, 0));
    report(N, "cntkctl", MRC(0, 14, 1, 0));
    report64("cntvoff", MRRC(4, 14));
    MCRR(4, 14, 0x100000000ull + 1000u);
    report64("cntvoff w", MRRC(4, 14));
    /* Kept below the counter: with CNTVCT wrapped below zero QEMU's
     * gt_recalc_timer finds CVAL + CNTVOFF overflowing and never fires the
     * virtual timer (PLAN.md M33 FT-2's notes). */
    MCRR(4, 14, 1000u);
    /* The Hyp timer by TVAL, polled. */
    MCR(4, 14, 2, 0, 300u);
    MCR(4, 14, 2, 1, 1u);
    u32 c0 = CNTHP_CTL(), i0 = ISR(), spins = 0;
    while (!(CNTHP_CTL() & 4)) spins++;
    report(N, "cnthp_ctl", c0);
    report(N, "isr before", i0);
    report(N, "spins", spins);
    report(N, "cnthp_ctl fired", CNTHP_CTL());
    report(N, "cnthp_tval", MRC(4, 14, 2, 0));
    report(N, "isr fired", ISR());
    report(N, "ispendr0", S(0x200));
    /* IMASK: the line falls. */
    MCR(4, 14, 2, 1, 3u);
    report(N, "isr imask", ISR());
    report(N, "ispendr0 imask", S(0x200));
    MCR(4, 14, 2, 1, 1u);
    u32 id = IAR1();
    report(N, "iar1", id);
    EOIR1(id);
    MCR(4, 14, 2, 1, 0u);
    /* By CVAL, taken in Hyp mode. */
    n_seen = 0;
    u64 now = CNTPCT();
    MCRR(6, 14, now + 400);
    report64("cnthp_cval", MRRC(6, 14) - now);
    MCR(4, 14, 2, 1, 1u);
    __asm__ volatile("cpsie i" ::: "memory");
    while (!hyp_irqs) __asm__ volatile("wfi" ::: "memory");
    __asm__ volatile("cpsid i" ::: "memory");
    report(N, "hyp_irqs", hyp_irqs);
    for (u32 i = 0; i < n_seen; i++) report(N, "seen", seen[i]);
    report(N, "late", (u32)(CNTPCT() - now));
}

static void physical(void) {
    n_seen = 0;
    report(N, "cntp_ctl", CNTP_CTL());
    MCR(0, 14, 2, 0, 500u);
    MCR(0, 14, 2, 1, 1u);
    u64 t0 = CNTPCT();
    __asm__ volatile("cpsie i" ::: "memory");
    while (!n_irq) __asm__ volatile("wfi" ::: "memory");
    __asm__ volatile("cpsid i" ::: "memory");
    report(N, "n_irq", n_irq);
    report(N, "woke", (u32)(CNTPCT() - t0));
    for (u32 i = 0; i < n_seen; i++) report(N, "seen", seen[i]);
    /* CVAL in the past: ISTATUS at once, the interrupt pending. */
    MCRR(2, 14, 5);
    MCR(0, 14, 2, 1, 3u);
    report(N, "cntp_ctl past", CNTP_CTL());
    report(N, "cntp_tval past", MRC(0, 14, 2, 0));
    report(N, "isr past", ISR());
    MCR(0, 14, 2, 1, 0u);
}

static void virtual(void) {
    n_seen = 0;
    u64 p = CNTPCT();
    u64 v = CNTVCT();
    MCRR(3, 14, v + 2000);
    MCR(0, 14, 3, 1, 1u);
    u32 tv = MRC(0, 14, 3, 0);
    report64("pct-vct", p - v);
    report64("cntv_cval", MRRC(3, 14) - v);
    report(N, "cntv_tval", tv);
    u32 before = n_irq;
    __asm__ volatile("cpsie i" ::: "memory");
    while (n_irq == before) __asm__ volatile("nop" ::: "memory");
    __asm__ volatile("cpsid i" ::: "memory");
    report(N, "late v", (u32)(CNTVCT() - v));
    for (u32 i = 0; i < n_seen; i++) report(N, "seen v", seen[i]);
}

static void traps(void) {
    /* CNTHCTL 0: CNTPCT (MRRC, EC 0x04) and the physical timer (MRC, EC
     * 0x03) go to Hyp mode; CNTVCT and the virtual timer do not. */
    hvc2(0);
    hyp_traps = 0;
    (void)CNTPCT();
    report(N, "pct trap", hyp_traps);
    report(N, "pct hsr", last_hsr);
    (void)CNTP_CTL();
    report(N, "ptimer trap", hyp_traps);
    report(N, "ptimer hsr", last_hsr);
    MCRR(2, 14, 0);
    report(N, "pcval trap", hyp_traps);
    report(N, "pcval hsr", last_hsr);
    (void)CNTVCT();
    (void)CNTV_CTL();
    report(N, "virt traps", hyp_traps);
    /* PL1PCTEN alone: the counter back, the timer still trapped. */
    hvc2(1);
    (void)CNTPCT();
    MCR(0, 14, 2, 0, 5u);
    report(N, "pl1pcten traps", hyp_traps);
    report(N, "pl1pcten hsr", last_hsr);
    hvc2(3);
    /* CNTFRQ from SVC mode: writable at EL2 only (UNDEFINED here). */
    MCR(0, 14, 0, 0, 1234u);
    report(N, "cntfrq svc", MRC(0, 14, 0, 0));
    report(N, "undefs", n_undef);
}

static void routed(void) {
    /* HCR.IMO: the virtual timer's interrupt to Hyp mode, SVC mode's I set. */
    n_seen = 0;
    hyp_irqs = 0;
    hvc1(0x10);
    u64 v = CNTVCT();
    MCRR(3, 14, v + 150);
    MCR(0, 14, 3, 1, 1u);
    for (u32 i = 0; i < 20000 && !hyp_irqs; i++) __asm__ volatile("nop" ::: "memory");
    report(N, "cntv_ctl r", CNTV_CTL());
    report(N, "ispendr0 r", S(0x200));
    report(N, "hppir1 r", MRC(0, 12, 12, 2));
    hvc1(0);
    report(N, "routed", hyp_irqs);
    report(N, "late r", (u32)(CNTVCT() - v));
    for (u32 i = 0; i < n_seen; i++) report(N, "seen r", seen[i]);
}

int main(void) {
    physical();
    virtual();
    traps();
    routed();
    return 0;
}
