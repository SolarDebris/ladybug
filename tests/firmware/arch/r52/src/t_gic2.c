/* t_gic2: how the Cortex-R52's GICv3 chooses its highest-priority pending
 * interrupt, against QEMU's mps3-an536 (PLAN.md M33 FT-2 stage 3 C's
 * proofreading). QEMU's hppi is chosen by the distributor's group enables
 * only; a priority of 0xff is no interrupt (icc_no_enabled_hppi), and
 * neither is one whose group ICC_IGRPENn disables -- then HPPIR and IAR
 * read 1023 and nothing is signalled, even with an interrupt of the other
 * group, enabled, pending at a lower priority. In Hyp mode, polled, IRQ
 * and FIQ masked. */
#include "rt.h"

#define N "t_gic2"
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
#define RPR()       MRC(0, 12, 11, 3)
#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define HPPIR1()    MRC(0, 12, 12, 2)
#define IGRPEN0(v)  MCR(0, 12, 12, 6, v)
#define IGRPEN1(v)  MCR(0, 12, 12, 7, v)
#define ISR()       MRC(0, 12, 1, 0)

static void state(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "hppir1", HPPIR1());
    report(N, "hppir0", HPPIR0());
    report(N, "isr", ISR());
    report(N, "rpr", RPR());
}

/* Acknowledge by IAR1 then IAR0, reporting each, and EOI what was taken. */
static void take(void) {
    u32 a = IAR1();
    report(N, "iar1", a);
    u32 b = IAR0();
    report(N, "iar0", b);
    if (b < 1020) EOIR0(b);
    if (a < 1020) EOIR1(a);
}

static void clear(void) {
    D(0x284) = 0xffffffffu;
    S(0x280) = 0xffffffffu;
}

void hyp_boot(void) {
    R(0x14) = 0;
    D(0x000) = 3;
    report(N, "iidr", D(0x008));
    report(N, "gicr_iidr", R(0x004));
    /* SPIs 32-63 group 1; SGIs 8-15 group 0, the rest group 1. */
    D(0x084) = 0xffffffffu;
    S(0x080) = 0xffff00ffu;
    PMR(0xff);
    report(N, "pmr", MRC(0, 4, 6, 0));
    IGRPEN1(1);
    D(0x104) = 1u << 9;              /* SPI 41 enabled */
    S(0x100) = 0xffffu;              /* the SGIs enabled */

    /* SPI 41 pending at priority 0xff: no interrupt. */
    DB(0x400 + 41) = 0xff;
    report(N, "ipriority 41", DB(0x400 + 41));
    D(0x204) = 1u << 9;
    state("prio ff");
    take();
    /* ... at 0xfe and 0xf8: named, but PMR (0xf8) masks it. */
    DB(0x400 + 41) = 0xfe;
    state("prio fe");
    take();
    DB(0x400 + 41) = 0xf8;
    state("prio f8");
    take();
    /* ... at 0x60 under PMR 0x60: named, masked. */
    DB(0x400 + 41) = 0x60;
    PMR(0x60);
    state("pmr 60");
    take();
    PMR(0xff);
    state("pmr ff");
    take();
    clear();

    /* SGI 9 (group 0, 0x10) pending with IGRPEN0 0, SPI 41 (group 1,
     * 0x60) pending with IGRPEN1 1: nothing. */
    SB(0x400 + 9) = 0x10;
    S(0x200) = 1u << 9;
    D(0x204) = 1u << 9;
    state("g0 off");
    take();
    /* IGRPEN0 on: SGI 9, as FIQ; acknowledged, SPI 41 cannot preempt it. */
    IGRPEN0(1);
    state("g0 on");
    u32 a = IAR0();
    report(N, "iar0 9", a);
    state("9 active");
    EOIR0(a);
    state("9 done");
    take();
    clear();

    /* SPI 41 (group 1, 0x20) with IGRPEN1 0, SGI 9 (group 0, 0x40) with
     * IGRPEN0 1: nothing; IGRPEN1 on: SPI 41. */
    DB(0x400 + 41) = 0x20;
    SB(0x400 + 9) = 0x40;
    IGRPEN1(0);
    S(0x200) = 1u << 9;
    D(0x204) = 1u << 9;
    state("g1 off");
    take();
    IGRPEN1(1);
    state("g1 on");
    take();
    take();
    clear();

    /* Group 0 disabled at the distributor: SGI 9 (0x10) is passed over,
     * SPI 41 (0x60) chosen. */
    D(0x000) = 2;
    SB(0x400 + 9) = 0x10;
    DB(0x400 + 41) = 0x60;
    S(0x200) = 1u << 9;
    D(0x204) = 1u << 9;
    state("dist g0 off");
    take();
    D(0x000) = 3;
    state("dist g0 on");
    take();
    clear();
}

int main(void) { return 0; }
