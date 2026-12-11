/* t_apr: the Cortex-R52's GICv3 active priorities, against QEMU's
 * mps3-an536 (PLAN.md M33 FT-2, the R52's leftovers (3)+(4)). QEMU keeps
 * the running priority in ICC_AP0R0/AP1R0 (icc_activate_irq, icc_drop_prio,
 * icc_highest_active_prio): a bit per group priority set at the
 * acknowledge, the lowest set bit of the EOI register's group cleared at
 * the EOI whatever INTID is written, the registers the guest's to write.
 * So: an EOI out of order, an EOI by the other group's register, a
 * priority rewritten while active, a binary point moved while active, a
 * written APR, an EOI with nothing active, DIR without EOImode -- polled
 * in Hyp mode; then taken at EL1, the registers read in an IRQ handler, in
 * the FIQ that preempts it and under a third acknowledge inside that. */
#include "rt.h"

#define N "t_apr"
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
#define AP0R()      MRC(0, 12, 8, 4)
#define AP0R_W(v)   MCR(0, 12, 8, 4, v)
#define AP1R()      MRC(0, 12, 9, 0)
#define AP1R_W(v)   MCR(0, 12, 9, 0, v)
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

static void sgi0(u32 id) {
    __asm__ volatile("mcrr p15, 2, %0, %1, c12\n\tisb" :: "r"((id << 24) | 1u), "r"(0u) : "memory");
}
static void spi_pend(u32 id) { D(0x200 + (id / 32) * 4) = 1u << (id % 32); }

static void state(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "ap0r", AP0R());
    report(N, "ap1r", AP1R());
    report(N, "rpr", RPR());
    report(N, "isr", ISR());
    report(N, "hppir1", HPPIR1());
    report(N, "hppir0", HPPIR0());
    report(N, "isactiver1", D(0x304));
    report(N, "isactiver0", S(0x300));
}

static void clear(void) {
    D(0x284) = 0xffffffffu;
    S(0x280) = 0xffffffffu;
    D(0x384) = 0xffffffffu;
    S(0x380) = 0xffffffffu;
    AP0R_W(0);
    AP1R_W(0);
}

void hyp_boot(void) {
    R(0x14) = 0;
    D(0x000) = 3;
    /* SPIs 32-43 and 48-63 group 1, 44-47 group 0; SGIs 8-15 group 0. */
    D(0x084) = 0xffff0fffu;
    S(0x080) = 0xffff00ffu;
    PMR(0xff);
    IGRPEN0(1);
    IGRPEN1(1);
    D(0x104) = 0xffffu << 8;         /* SPIs 40-55 enabled */
    S(0x100) = 0xffffu;              /* the SGIs enabled */
    report(N, "bpr0", MRC(0, 12, 8, 3));
    report(N, "bpr1", MRC(0, 12, 12, 3));
    state("idle");

    /* Two of group 1, the second preempting; the EOIs out of order: the
     * first EOI (of 40) clears 41's bit and deactivates 40. */
    DB(0x400 + 40) = 0x80;
    DB(0x400 + 41) = 0x40;
    spi_pend(40);
    report(N, "iar1 40", IAR1());
    state("40 active");
    spi_pend(41);
    report(N, "iar1 41", IAR1());
    state("40, 41 active");
    EOIR1(40);
    state("eoi 40");
    /* 42 at 0x60: under the running priority QEMU now has (0x80). */
    DB(0x400 + 42) = 0x60;
    spi_pend(42);
    state("42 pending");
    report(N, "iar1 42", IAR1());
    EOIR1(41);
    state("eoi 41");
    EOIR1(42);
    state("eoi 42");
    clear();

    /* Group 1 active (40) and EOIR0 written: ignored. Group 0 active
     * above it (44) and EOIR1 written: ignored. */
    DB(0x400 + 44) = 0x20;
    spi_pend(40);
    report(N, "iar1 40", IAR1());
    EOIR0(40);
    state("eoir0 of g1");
    spi_pend(44);
    report(N, "iar0 44", IAR0());
    state("40, 44 active");
    EOIR1(40);
    state("eoir1 under g0");
    /* EOIR0 naming 40: group 0's bit goes, 40 is deactivated. */
    EOIR0(40);
    state("eoir0 40");
    EOIR1(44);
    state("eoir1 44");
    clear();

    /* A priority rewritten while active: the running priority stays. */
    spi_pend(40);
    report(N, "iar1 40", IAR1());
    DB(0x400 + 40) = 0x20;
    state("40 now 0x20");
    spi_pend(42);                    /* 0x60: preempts 0x80 */
    report(N, "iar1 42", IAR1());
    state("42 too");
    EOIR1(42);
    EOIR1(40);
    state("done");
    DB(0x400 + 40) = 0x80;
    clear();

    /* The binary point moved while active: 43 at 0x48 is bit 9; with
     * BPR1 5 the group priority of 0x48 and of 0x44 is 0x40. */
    DB(0x400 + 43) = 0x48;
    DB(0x400 + 45) = 0x44;           /* group 0 */
    spi_pend(43);
    report(N, "iar1 43", IAR1());
    state("43 active");
    BPR1(5);
    report(N, "bpr1 5", MRC(0, 12, 12, 3));
    DB(0x400 + 42) = 0x44;
    spi_pend(42);
    state("42 at 0x44, bpr1 5");
    report(N, "iar1", IAR1());
    BPR1(0);
    report(N, "bpr1 min", MRC(0, 12, 12, 3));
    state("bpr1 min");
    u32 a = IAR1();
    report(N, "iar1", a);
    state("42 active");
    if (a < 1020) EOIR1(a);
    EOIR1(43);
    /* Group 0's own binary point: 45 (0x44) active, BPR0 4, 46 at 0x40. */
    spi_pend(45);
    report(N, "iar0 45", IAR0());
    BPR0(4);
    report(N, "bpr0 4", MRC(0, 12, 8, 3));
    DB(0x400 + 46) = 0x40;
    spi_pend(46);
    state("46 at 0x40, bpr0 4");
    BPR0(0);
    report(N, "bpr0 min", MRC(0, 12, 8, 3));
    state("bpr0 min");
    a = IAR0();
    report(N, "iar0", a);
    if (a < 1020) EOIR0(a);
    EOIR0(45);
    state("done");
    clear();

    /* Written registers: the guest's. AP1R0 bit 4 is priority 0x20. */
    AP1R_W(0xffffffffu);
    AP0R_W(0xffffffffu);
    report(N, "ap1r ones", AP1R());
    report(N, "ap0r ones", AP0R());
    report(N, "rpr ones", RPR());
    AP0R_W(0);
    AP1R_W(1u << 4);
    DB(0x400 + 40) = 0x40;
    spi_pend(40);
    state("ap1r bit 4, 40 at 0x40");
    report(N, "iar1", IAR1());
    DB(0x400 + 41) = 0x10;
    spi_pend(41);
    state("41 at 0x10");
    report(N, "iar1", IAR1());
    state("41 active");
    EOIR1(41);
    state("eoi 41");
    /* The written bit goes with an EOI of an interrupt never acknowledged
     * (50), which is deactivated. */
    D(0x304) = 1u << 18;
    EOIR1(50);
    state("eoi 50");
    report(N, "iar1", IAR1());
    EOIR1(40);
    /* A group 0 bit written: EOIR1 is ignored, EOIR0 takes it. */
    AP0R_W(1u << 12);
    state("ap0r bit 12");
    EOIR1(41);
    state("eoir1");
    EOIR0(41);
    state("eoir0");
    clear();

    /* An EOI with nothing active: ignored, the interrupt stays active. */
    D(0x304) = 1u << 19;
    EOIR1(51);
    state("eoi, idle");
    /* DIR without EOImode: ignored; with it: deactivated. */
    DIR(51);
    report(N, "isactiver1 dir", D(0x304));
    CTLR(2);
    DIR(51);
    report(N, "isactiver1 dir, eoimode", D(0x304));
    /* EOImode: the EOI drops the priority only. */
    spi_pend(40);
    report(N, "iar1 40", IAR1());
    EOIR1(40);
    state("eoimode, eoi 40");
    DIR(40);
    state("dir 40");
    CTLR(0);
    clear();
    DB(0x400 + 40) = 0xa0;
    DB(0x400 + 44) = 0x20;
    SB(0x400 + 9) = 0x40;
}

static volatile u32 notes[40], n_notes;
static void note(u32 k, u32 v) { if (n_notes < 40) notes[n_notes++] = (k << 24) | (v & 0xffffff); }
static void aprs(u32 k) {
    note(k, AP1R());
    note(k + 1, AP0R());
    note(k + 2, RPR());
}

/* EL1's IRQ: SPI 40 (group 1, 0xa0). SGI 9 (group 0, 0x40) preempts it as
 * FIQ. */
void irq_c(u32 *f) {
    (void)f;
    u32 id = IAR1();
    note(0x10, id);
    aprs(0x11);
    sgi0(9);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    aprs(0x14);
    EOIR1(id);
    aprs(0x17);
    n_irq++;
}
/* EL1's FIQ: SGI 9; inside it SPI 44 (group 0, 0x20) acknowledged too. */
void fiq_c(u32 *f) {
    (void)f;
    u32 id = IAR0();
    note(0x20, id);
    aprs(0x21);
    spi_pend(44);
    u32 id2 = IAR0();
    note(0x30, id2);
    aprs(0x31);
    EOIR0(id2);
    aprs(0x34);
    EOIR0(id);
    aprs(0x37);
    n_fiq++;
}

int main(void) {
    __asm__ volatile("cpsie if" ::: "memory");
    spi_pend(40);
    __asm__ volatile("nop\n\tnop" ::: "memory");
    __asm__ volatile("cpsid if" ::: "memory");
    report(N, "n_irq", n_irq);
    report(N, "n_fiq", n_fiq);
    for (u32 i = 0; i < n_notes; i++) report(N, "note", notes[i]);
    report(N, "ap1r el1", AP1R());
    report(N, "ap0r el1", AP0R());
    report(N, "rpr el1", RPR());
    report(N, "isactiver1 el1", D(0x304));
    finish();
}
