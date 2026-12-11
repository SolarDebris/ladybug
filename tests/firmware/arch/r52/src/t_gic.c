/* t_gic: the Cortex-R52's GICv3 against QEMU's mps3-an536 (PLAN.md M33
 * FT-2 stage 3 C): the distributor (128 interrupts) and the core's
 * redistributor by MMIO, the CPU interface through CP15's AArch32 ICC
 * registers. In SVC mode, IRQ and FIQ masked, by polling: SGIs from
 * ICC_SGI1R and ICC_SGI0R, an SPI pended by GICD_ISPENDR, the priority mask,
 * HPPIR, acknowledge by priority, preemption by the running priority and
 * the binary point, RPR and the active priorities, EOImode 1 with ICC_DIR,
 * ISR. Then taken: an SPI as IRQ, and in its handler an SGI of group 0 as
 * FIQ preempting it. In Hyp mode an interrupt is Hyp mode's whatever
 * HCR.IMO/FMO say (QEMU's target_el_table), masked by CPSR; from SVC mode
 * with IMO/FMO set it goes to Hyp mode despite SVC mode's CPSR masks;
 * under IMO the SGI registers are trapped to Hyp mode and, with
 * ICH_HCR.TALL1, group 1's are trapped to Hyp mode, and PMR and IAR1 are
 * the virtual interface's. */
#include "rt.h"

#define N "t_gic"
#define GICD 0xf0000000u
#define GICR 0xf0100000u
#define SGI  0xf0110000u
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define S(o) REG32(SGI + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))
#define SB(o) (*(volatile u8 *)(SGI + (o)))

#define PMR(v)      MCR(0, 4, 6, 0, v)
#define IAR0()      MRC(0, 12, 8, 0)
#define EOIR0(v)    MCR(0, 12, 8, 1, v)
#define HPPIR0()    MRC(0, 12, 8, 2)
#define BPR0(v)     MCR(0, 12, 8, 3, v)
#define AP0R0()     MRC(0, 12, 8, 4)
#define AP1R0()     MRC(0, 12, 9, 0)
#define DIR(v)      MCR(0, 12, 11, 1, v)
#define RPR()       MRC(0, 12, 11, 3)
#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define HPPIR1()    MRC(0, 12, 12, 2)
#define BPR1(v)     MCR(0, 12, 12, 3, v)
#define CTLR(v)     MCR(0, 12, 12, 4, v)
#define IGRPEN0(v)  MCR(0, 12, 12, 6, v)
#define IGRPEN1(v)  MCR(0, 12, 12, 7, v)
#define ISR()       MRC(0, 12, 1, 0)

/* ICC_SGI1R (op1 0) and ICC_SGI0R (op1 2): INTID `id` to this core. */
static void sgi1(u32 id) {
    __asm__ volatile("mcrr p15, 0, %0, %1, c12\n\tisb" :: "r"((id << 24) | 1u), "r"(0u) : "memory");
}
static void sgi0(u32 id) {
    __asm__ volatile("mcrr p15, 2, %0, %1, c12\n\tisb" :: "r"((id << 24) | 1u), "r"(0u) : "memory");
}

static void spi_pend(u32 id) { D(0x200 + (id / 32) * 4) = 1u << (id % 32); }

static volatile u32 order[8], n_order;
static void note(u32 v) { if (n_order < 8) order[n_order++] = v; }

/* EL1's IRQ: acknowledge group 1; for SPI 40, send SGI 9 (group 0, a
 * higher priority) and let its FIQ preempt this handler. */
void irq_c(u32 *f) {
    (void)f;
    u32 id = IAR1();
    note(0x100 | id);
    if (id == 40) {
        sgi0(9);
        __asm__ volatile("nop\n\tnop" ::: "memory");
        note(0x300 | (ISR() & 0xc0));
    }
    EOIR1(id);
    n_irq++;
}
void fiq_c(u32 *f) {
    (void)f;
    u32 id = IAR0();
    note(0x200 | id);
    note(0x400 | RPR());
    EOIR0(id);
    n_fiq++;
}

static volatile u32 hyp_irqs, hyp_fiqs, hyp_traps, hyp_last;
void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x18) {
        u32 id = IAR1();
        hyp_last = id;
        EOIR1(id);
        hyp_irqs++;
    } else if (off == 0x1c) {
        u32 id = IAR0();
        hyp_last = id;
        EOIR0(id);
        hyp_fiqs++;
    } else if (off == 0x14 && ec == 0x12) {
        /* HVC #1: HCR = r0; HVC #2: ICH_HCR = r0. */
        if ((hsr & 0xffff) == 1) MCR(4, 1, 1, 0, h[H_R0]);
        if ((hsr & 0xffff) == 2) MCR(4, 12, 11, 0, h[H_R0]);
    } else if (off == 0x14) {
        /* A trapped access: note it, step over it. */
        hyp_traps++;
        h[H_ELR] += (h[H_SPSR] & 0x20u) && ((*(volatile u16 *)h[H_ELR]) >> 11) < 0x1d ? 2 : 4;
    }
}

static void set_hcr(u32 v) {
    __asm__ volatile("mov r0, %0\n\thvc #1" :: "r"(v) : "r0", "memory");
}
static void set_ich_hcr(u32 v) {
    __asm__ volatile("mov r0, %0\n\thvc #2" :: "r"(v) : "r0", "memory");
}

static void setup(void) {
    /* Wake the redistributor. */
    R(0x14) = 0;
    report(N, "waker", R(0x14));
    report(N, "typer", D(0x004));
    report(N, "iidr", D(0x008));
    report(N, "gicr_typer", R(0x008));
    report(N, "gicr_typer_hi", R(0x00c));
    D(0x000) = 3;
    report(N, "gicd_ctlr", D(0x000));
    /* SGIs 0-7 and the PPIs group 1, SGIs 8-15 group 0; SPIs 32-63 group
     * 1 but 44, 64-127 group 1. */
    S(0x080) = 0xffff00ffu;
    D(0x084) = ~(1u << 12);
    D(0x088) = 0xffffffffu;
    D(0x08c) = 0xffffffffu;
    report(N, "igroupr0", S(0x080));
    report(N, "igroupr1", D(0x084));
    /* Priorities: SGI n 0x10 * (n & 7) + 0x08 for group 0, 0x40 + 0x08*n. */
    for (u32 n = 0; n < 16; n++) SB(0x400 + n) = n < 8 ? 0x40 + 8 * n : 0x10 * (n & 7) + 0x08;
    DB(0x400 + 40) = 0x80;
    DB(0x400 + 41) = 0x60;
    DB(0x400 + 44) = 0x30;
    DB(0x400 + 127) = 0xa0;
    report(N, "ipriority 3", SB(0x403));
    report(N, "ipriority 40", DB(0x400 + 40));
    report(N, "ipriority 127", DB(0x400 + 127));
    report(N, "ipriority 128", DB(0x400 + 128));
    S(0x100) = 0xffffu;
    D(0x104) = 0xffffffffu;
    D(0x10c) = 0xffffffffu;
    D(0x110) = 0xffffffffu; /* past the last: RAZ/WI */
    report(N, "isenabler0", S(0x100));
    report(N, "isenabler3", D(0x10c));
    report(N, "isenabler4", D(0x110));
    PMR(0xff);
    report(N, "pmr", MRC(0, 4, 6, 0));
    IGRPEN0(1);
    IGRPEN1(1);
    report(N, "ctlr", MRC(0, 12, 12, 4));
    report(N, "sre", MRC(0, 12, 12, 5));
    report(N, "bpr0", MRC(0, 12, 8, 3));
    report(N, "bpr1", MRC(0, 12, 12, 3));
}

static void polled(void) {
    /* SGI 3 (0x58) and SPI 40 (0x80) pending: HPPIR names SGI 3. */
    sgi1(3);
    spi_pend(40);
    report(N, "ispendr0", S(0x200));
    report(N, "ispendr1", D(0x204));
    report(N, "isr", ISR());
    report(N, "hppir1", HPPIR1());
    report(N, "hppir0", HPPIR0());
    report(N, "iar0 g1", IAR0());
    u32 a = IAR1();
    report(N, "iar1 a", a);
    report(N, "rpr a", RPR());
    report(N, "ap1r0 a", AP1R0());
    report(N, "isactiver0", S(0x300));
    /* SGI 4 (0x60) does not preempt SGI 3 (0x58); SGI 1 (0x48) does. */
    sgi1(4);
    report(N, "iar1 4", IAR1());
    sgi1(1);
    report(N, "hppir1 1", HPPIR1());
    u32 b = IAR1();
    report(N, "iar1 b", b);
    report(N, "rpr b", RPR());
    report(N, "ap1r0 b", AP1R0());
    /* Group 0's SGI 10 (0x28) preempts both. */
    sgi0(10);
    report(N, "isr g0", ISR());
    u32 c = IAR0();
    report(N, "iar0 c", c);
    report(N, "rpr c", RPR());
    report(N, "ap0r0 c", AP0R0());
    EOIR0(c);
    EOIR1(b);
    report(N, "rpr ab", RPR());
    EOIR1(a);
    report(N, "rpr idle", RPR());
    /* The rest by priority: SGI 4, SPI 40. */
    for (int i = 0; i < 3; i++) {
        u32 x = IAR1();
        report(N, "iar1 rest", x);
        if (x < 1020) EOIR1(x);
    }
    /* The priority mask: SPI 41 (0x60) under PMR 0x60 is not signalled. */
    PMR(0x60);
    spi_pend(41);
    report(N, "hppir1 pmr", HPPIR1());
    report(N, "iar1 pmr", IAR1());
    report(N, "isr pmr", ISR());
    PMR(0xf8);
    report(N, "iar1 41", IAR1());
    /* The binary point: with BPR1 4, 0x60 and SGI 1's 0x48 are... */
    BPR1(4);
    report(N, "bpr1 4", MRC(0, 12, 12, 3));
    sgi1(1);
    report(N, "iar1 bpr", IAR1());
    BPR1(6);
    report(N, "iar1 bpr6", IAR1());
    EOIR1(1);
    EOIR1(41);
    BPR1(0);
    report(N, "bpr1 0", MRC(0, 12, 12, 3));
    BPR0(0);
    report(N, "bpr0 0", MRC(0, 12, 8, 3));
    /* EOImode 1: EOIR drops the priority, DIR deactivates. */
    CTLR(2);
    report(N, "ctlr eoimode", MRC(0, 12, 12, 4));
    spi_pend(40);
    u32 d = IAR1();
    report(N, "iar1 d", d);
    EOIR1(d);
    report(N, "rpr d", RPR());
    report(N, "isactiver1 d", D(0x304));
    spi_pend(40);
    report(N, "hppir1 d", HPPIR1());
    report(N, "iar1 d2", IAR1());
    DIR(d);
    report(N, "isactiver1 dir", D(0x304));
    u32 e = IAR1();
    report(N, "iar1 e", e);
    EOIR1(e);
    DIR(e);
    CTLR(0);
    /* SPI 127, the last; ICPENDR clears a pending one. */
    spi_pend(127);
    report(N, "iar1 127", IAR1());
    EOIR1(127);
    spi_pend(41);
    D(0x284) = 1u << 9;
    report(N, "ispendr1 cleared", D(0x204));
    report(N, "iar1 none", IAR1());
}

static void taken(void) {
    n_order = 0;
    __asm__ volatile("cpsie if" ::: "memory");
    spi_pend(40);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    __asm__ volatile("cpsid if" ::: "memory");
    report(N, "n_irq", n_irq);
    report(N, "n_fiq", n_fiq);
    for (u32 i = 0; i < n_order; i++) report(N, "order", order[i]);
    /* A group-0 SPI (44) as FIQ, WFI waking for it with F masked. */
    n_order = 0;
    spi_pend(44);
    __asm__ volatile("wfi" ::: "memory");
    report(N, "isr wfi", ISR());
    __asm__ volatile("cpsie f" ::: "memory");
    __asm__ volatile("nop" ::: "memory");
    __asm__ volatile("cpsid f" ::: "memory");
    report(N, "n_fiq 44", n_fiq);
    for (u32 i = 0; i < n_order; i++) report(N, "order 44", order[i]);
}

/* Hyp mode: an IRQ is taken here with I clear, HCR.IMO clear or set. */
void hyp_boot(void) {
    setup();
    sgi1(2);
    __asm__ volatile("cpsie if\n\tnop\n\tnop\n\tcpsid if" ::: "memory");
    report(N, "hyp imo0", hyp_irqs);
    report(N, "hyp isr", ISR());
    MCR(4, 1, 1, 0, 0x18u); /* HCR.IMO, FMO */
    __asm__ volatile("cpsie if\n\tnop\n\tnop\n\tcpsid if" ::: "memory");
    report(N, "hyp imo1", hyp_irqs);
    report(N, "hyp last", hyp_last);
    /* Masked in Hyp mode, the same one stays pending. */
    sgi0(11);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    report(N, "hyp masked", hyp_fiqs);
    __asm__ volatile("cpsie f\n\tnop\n\tcpsid f" ::: "memory");
    report(N, "hyp fiq", hyp_fiqs);
    report(N, "hyp last f", hyp_last);
    MCR(4, 1, 1, 0, 0u);
    /* ICH_VTR, ICH_VMCR, ICC_HSRE. */
    report(N, "ich_vtr", MRC(4, 12, 11, 1));
    report(N, "ich_vmcr", MRC(4, 12, 11, 7));
    report(N, "icc_hsre", MRC(4, 12, 9, 5));
}

static void routed(void) {
    /* HCR.IMO and FMO from SVC mode: an IRQ and a FIQ go to Hyp mode with
     * SVC mode's I and F set. */
    hyp_irqs = hyp_fiqs = 0;
    set_hcr(0x18u);
    spi_pend(41);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    report(N, "routed irq", hyp_irqs);
    report(N, "routed last", hyp_last);
    spi_pend(44);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    report(N, "routed fiq", hyp_fiqs);
    report(N, "routed last f", hyp_last);
    /* Under IMO/FMO EL1's PMR and IAR1 are the virtual interface's, ISR its
     * lines; an SGI write is trapped (EC 0x04). */
    report(N, "icv pmr", MRC(0, 4, 6, 0));
    report(N, "icv iar1", IAR1());
    report(N, "icv isr", ISR());
    hyp_traps = 0;
    sgi1(5);
    report(N, "sgi trap", hyp_traps);
    report(N, "sgi hsr", last_hsr);
    set_hcr(0);
    report(N, "sgi pending", S(0x200));
    /* ICH_HCR.TALL1: group 1's registers trapped (EC 0x03), group 0's not. */
    set_ich_hcr(1u << 12);
    hyp_traps = 0;
    (void)IAR1();
    report(N, "tall1 trap", hyp_traps);
    report(N, "tall1 hsr", last_hsr);
    report(N, "tall1 hppir0", HPPIR0());
    report(N, "tall1 traps", hyp_traps);
    /* TC: PMR, CTLR and RPR. */
    set_ich_hcr(1u << 10);
    PMR(0xf0);
    report(N, "tc hsr", last_hsr);
    report(N, "tc traps", hyp_traps);
    set_ich_hcr(0);
    report(N, "pmr after", MRC(0, 4, 6, 0));
    u32 x = IAR1();
    report(N, "iar1 after", x);
    EOIR1(x);
}

int main(void) {
    polled();
    taken();
    routed();
    return 0;
}
