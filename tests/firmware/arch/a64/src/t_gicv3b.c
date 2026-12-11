/* t_gicv3b: how a GICv3 chooses its highest-priority pending interrupt,
 * at EL1 through the ICC system registers, against QEMU's
 * virt,gic-version=3 (PLAN.md M33 FT-2 stage 3 C's proofreading; the
 * R52's t_gic2 has the same cases in AArch32). QEMU's hppi is chosen by
 * the distributor's group enables only; a priority of 0xff is no
 * interrupt (icc_no_enabled_hppi), and neither is one whose group
 * ICC_IGRPENn_EL1 disables -- then HPPIR and IAR read 1023 and nothing is
 * signalled (ISR_EL1), even with an interrupt of the other group pending
 * at a lower priority. Polled, IRQ and FIQ masked. */
#include "rt.h"

#define N "t_gicv3b"
#define GICD 0x08000000ULL
#define GICR 0x080a0000ULL
#define SGI  (GICR + 0x10000ULL)
#define REG32(a) (*(volatile u32 *)(a))
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define S(o) REG32(SGI + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))
#define SB(o) (*(volatile u8 *)(SGI + (o)))
#define RD(r) ({ u64 v_; __asm__ volatile("mrs %0, " r : "=r"(v_)); v_; })
#define WR(r, v) __asm__ volatile("msr " r ", %0\n\tisb" :: "r"((u64)(v)) : "memory")

#define PMR(v)      WR("S3_0_C4_C6_0", v)
#define IAR0()      RD("S3_0_C12_C8_0")
#define EOIR0(v)    WR("S3_0_C12_C8_1", v)
#define HPPIR0()    RD("S3_0_C12_C8_2")
#define RPR()       RD("S3_0_C12_C11_3")
#define IAR1()      RD("S3_0_C12_C12_0")
#define EOIR1(v)    WR("S3_0_C12_C12_1", v)
#define HPPIR1()    RD("S3_0_C12_C12_2")
#define IGRPEN0(v)  WR("S3_0_C12_C12_6", v)
#define IGRPEN1(v)  WR("S3_0_C12_C12_7", v)
#define ISR()       RD("ISR_EL1")

#define ARE (1u << 4)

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
    u64 a = IAR1();
    report(N, "iar1", a);
    u64 b = IAR0();
    report(N, "iar0", b);
    if (b < 1020) EOIR0(b);
    if (a < 1020) EOIR1(a);
}

static void clear(void) {
    D(0x284) = 0xffffffffu;
    S(0x280) = 0xffffffffu;
}

int main(void) {
    u64 sre = RD("S3_0_C12_C12_5");
    WR("S3_0_C12_C12_5", sre | 1);
    D(0x000) = ARE | 3;
    R(0x14) = R(0x14) & ~2u;
    for (int i = 0; i < 100000 && (R(0x14) & 4u); i++) { }
    report(N, "iidr", D(0x008));
    report(N, "gicr_iidr", R(0x004));
    /* SPIs 32-63 group 1; SGIs 8-15 group 0, the rest group 1. */
    D(0x084) = 0xffffffffu;
    S(0x080) = 0xffff00ffu;
    PMR(0xff);
    report(N, "pmr", RD("S3_0_C4_C6_0"));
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
    u64 a = IAR0();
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
    D(0x000) = ARE | 2;
    SB(0x400 + 9) = 0x10;
    DB(0x400 + 41) = 0x60;
    S(0x200) = 1u << 9;
    D(0x204) = 1u << 9;
    state("dist g0 off");
    take();
    D(0x000) = ARE | 3;
    state("dist g0 on");
    take();
    clear();
    return 0;
}
