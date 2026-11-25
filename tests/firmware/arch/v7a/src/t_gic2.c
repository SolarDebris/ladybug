/* t_gic2 (ARMv7-A on QEMU virt): the GICv2's programming model, polled
 * with IRQs masked so nothing depends on when an interrupt is taken. The
 * identification registers; SGIs through GICD_SGIR and their filters;
 * priority order, the priority mask, the running priority and preemption
 * through GICC_IAR/RPR/HPPIR; pending, active and the clear registers;
 * ICFGR; EOImode splitting deactivation off to GICC_DIR; and the virtual
 * timer's PPI 27 with CNTKCTL, ISTATUS and IMASK. */
#include "rt.h"
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 iar(void) { return C(0x0c) & 0x3ff; }
static void eoi(u32 id) { C(0x10) = id; }

int main(void) {
    __asm__ volatile("cpsid if");
    /* Identification. */
    report("gic2", "typer", D(0x004));
    report("gic2", "pidr2", D(0xfe8));
    report("gic2", "icfgr0", D(0xc00));
    D(0x000) = 1;
    C(0x000) = 1;
    C(0x004) = 0xf8;
    report("gic2", "pmr", C(0x004));
    report("gic2", "rpr_idle", C(0x014));
    report("gic2", "iar_none", iar());

    /* SGIs: to self, to a list naming CPU 0, and to everyone else. */
    h = 0;
    D(0xf00) = (2u << 24) | 3; m(iar()); m(C(0x014)); eoi(3);
    D(0xf00) = (0u << 24) | (1u << 16) | 4; m(iar()); eoi(4);
    D(0xf00) = (1u << 24) | 5; m(iar());
    D(0xf00) = (0u << 24) | (2u << 16) | 6; m(iar());
    m(D(0xf20)); /* SPENDSGIR0 */
    report("gic2", "sgi", h);

    /* Two SPIs by priority; preemption needs a higher one. */
    h = 0;
    DB(0x400 + 40) = 0xa0;
    DB(0x400 + 41) = 0x20;
    DB(0x400 + 42) = 0x60;
    m(DB(0x400 + 41));
    D(0x104) = (1u << 8) | (1u << 9) | (1u << 10);
    D(0x204) = (1u << 8) | (1u << 9);  /* pend 40 and 41 */
    m(D(0x204));
    m(C(0x018));                       /* HPPIR: 41 */
    u32 a = iar(); m(a);               /* 41 */
    m(C(0x014));                       /* running 0x20 */
    m(iar());                          /* 40 cannot preempt: spurious */
    m(D(0x304));                       /* active: 41 */
    D(0x204) = 1u << 10;               /* 42 at 0x60: still not higher */
    m(iar());
    eoi(a);
    m(C(0x014));
    u32 b = iar(); m(b);               /* 42 */
    u32 c = iar(); m(c);               /* 40 cannot preempt 0x60 either */
    eoi(b);
    c = iar(); m(c);                   /* 40 */
    m(C(0x014));
    eoi(c);
    m(C(0x014));
    /* A priority at or above the mask is never signalled. */
    DB(0x400 + 40) = 0xf8;
    D(0x204) = 1u << 8;
    m(iar());
    D(0x284) = 1u << 8;                /* clear-pending */
    m(D(0x204));
    report("gic2", "prio", h);

    /* Configuration, enable and active registers read back. */
    h = 0;
    D(0xc08) = 0xaaaa0000u;
    m(D(0xc08));
    D(0x184) = 1u << 9;
    m(D(0x104));
    D(0x304) = 1u << 12;
    m(D(0x304));
    D(0x384) = 1u << 12;
    m(D(0x304));
    report("gic2", "regs", h);

    /* EOImode: EOIR drops priority, DIR deactivates. */
    h = 0;
    C(0x000) = 1 | (1u << 9);
    D(0xf00) = (2u << 24) | 7;
    a = iar(); m(a);
    eoi(a);
    m(C(0x014));
    m(D(0x300));
    D(0xf00) = (2u << 24) | 7;
    m(iar());                          /* still active: nothing */
    C(0x1000) = 7;
    a = iar(); m(a);
    eoi(a);
    C(0x1000) = 7;
    m(D(0x300));
    C(0x000) = 1;
    report("gic2", "eoimode", h);

    /* The virtual timer. */
    h = 0;
    u32 kctl;
    __asm__ volatile("mcr p15,0,%0,c14,c1,0" :: "r"(0x303u));
    __asm__ volatile("mrc p15,0,%0,c14,c1,0" : "=r"(kctl));
    m(kctl);
    D(0x100) = 1u << 27;
    __asm__ volatile("mcr p15,0,%0,c14,c3,0" :: "r"(1000u));      /* CNTV_TVAL */
    __asm__ volatile("mcr p15,0,%0,c14,c3,1" :: "r"(3u));          /* enabled, masked */
    u32 ctl, spins = 0;
    do {
        __asm__ volatile("mrc p15,0,%0,c14,c3,1" : "=r"(ctl));
    } while (!(ctl & 4) && ++spins < 10000000);
    m(ctl);
    m(iar());                                                       /* masked: nothing */
    __asm__ volatile("mcr p15,0,%0,c14,c3,1" :: "r"(1u));           /* unmask */
    a = iar(); m(a);                                                /* 27 */
    u32 tv;
    __asm__ volatile("mrc p15,0,%0,c14,c3,0" : "=r"(tv));
    m(tv >> 31);                                                    /* negative now */
    __asm__ volatile("mcr p15,0,%0,c14,c3,1" :: "r"(0u));
    eoi(a);
    m(iar());
    u32 lo, hi, lo2, hi2;
    __asm__ volatile("mrrc p15,1,%0,%1,c14" : "=r"(lo), "=r"(hi));
    __asm__ volatile("mrrc p15,1,%0,%1,c14" : "=r"(lo2), "=r"(hi2));
    m(hi2 > hi || (hi2 == hi && lo2 >= lo));
    report("gic2", "vtimer", h);
    return 0;
}
