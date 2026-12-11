/* t_gic2b (ARMv7-A on QEMU virt): which interrupt the GICv2 chooses and
 * what its running priority is, against QEMU's gic_update and its active
 * priority registers (PLAN.md M33 FT-2, the R52's leftovers (3)+(4)).
 * QEMU's best pending interrupt is the best by priority alone, ties to
 * the lower INTID, whatever its group; none while the distributor or the
 * CPU interface enables neither group; under GICC_PMR it is HPPIR's and
 * IAR's even with its own group disabled, and only the IRQ or FIQ line
 * needs that group's two enables. The running priority is the lowest bit
 * of GICC_APRn/NSAPRn: set at the acknowledge, the group's lowest cleared
 * at the EOI whatever INTID is written, the guest's to write. Polled,
 * IRQ and FIQ masked; ISR shows the lines. */
#include "rt.h"
#define N "gic2b"
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))

static u32 isr(void) { u32 v; __asm__ volatile("mrc p15, 0, %0, c12, c1, 0" : "=r"(v)); return v; }
static void pend(u32 id) { D(0x200 + (id / 32) * 4) = 1u << (id % 32); }
static void prio(u32 id, u32 p) { DB(0x400 + id) = (u8)p; }

static void state(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "hppir", C(0x018));
    report(N, "rpr", C(0x014));
    report(N, "isr", isr());
    report(N, "apr0", C(0x0d0));
    report(N, "apr1", C(0x0d4));
    report(N, "apr2", C(0x0d8));
    report(N, "nsapr0", C(0x0e0));
    report(N, "nsapr1", C(0x0e4));
    report(N, "nsapr2", C(0x0e8));
    report(N, "isactiver1", D(0x304));
}

static u32 ack(const char *what) {
    u32 v = C(0x00c);
    report(N, what, v);
    return v;
}
static void eoi(u32 id) { C(0x010) = id; }

static void clear(void) {
    D(0x284) = 0xffffffffu;
    D(0x384) = 0xffffffffu;
    for (u32 i = 0; i < 4; i++) {
        C(0x0d0 + 4 * i) = 0;
        C(0x0e0 + 4 * i) = 0;
    }
}

int main(void) {
    __asm__ volatile("cpsid if");
    D(0x000) = 3;
    report(N, "gicd_ctlr", D(0x000));
    C(0x000) = 0x3ff;
    report(N, "gicc_ctlr ones", C(0x000));
    C(0x000) = 3;
    C(0x004) = 0xff;
    report(N, "pmr ones", C(0x004));
    report(N, "bpr", C(0x008));
    report(N, "abpr", C(0x01c));
    /* SPIs 40, 41, 44, 45 group 0; 42, 43, 46, 47 group 1. */
    D(0x084) = (1u << 10) | (1u << 11) | (1u << 14) | (1u << 15);
    report(N, "igroupr1", D(0x084));
    D(0x104) = 0xffu << 8;
    state("idle");

    /* Equal priorities: the lower INTID; the other cannot preempt. */
    prio(40, 0x80);
    prio(41, 0x80);
    pend(41);
    pend(40);
    state("40, 41 at 0x80");
    u32 a = ack("iar");
    state("one active");
    ack("iar again");
    eoi(a);
    a = ack("iar");
    eoi(a);
    state("done");
    /* Different priorities: the higher, whatever its number. */
    prio(41, 0x40);
    pend(40);
    pend(41);
    state("41 at 0x40");
    a = ack("iar");
    eoi(a);
    a = ack("iar");
    eoi(a);
    clear();

    /* The two groups. 42 (group 1, 0x40) is the best; 40 (group 0, 0x80)
     * behind it. With GICC_CTLR.EnableGrp1 clear there is no line, HPPIR
     * and IAR read 1022 (AckCtl clear) -- and 40 waits. */
    prio(42, 0x40);
    prio(40, 0x80);
    C(0x000) = 1;
    pend(40);
    pend(42);
    state("g1 best, cpu g1 off");
    ack("iar");
    /* AckCtl: IAR takes 42 though its group is disabled. */
    C(0x000) = 1 | 4;
    state("ackctl");
    a = ack("iar");
    state("42 active");
    eoi(a);
    state("42 done");
    a = ack("iar");
    eoi(a);
    clear();
    /* The distributor enables group 0 only, the CPU interface group 1
     * only: signalling is on (each enables one), 40 is named and
     * acknowledged, no line. */
    D(0x000) = 1;
    C(0x000) = 2;
    pend(40);
    pend(42);
    state("dist g0, cpu g1");
    a = ack("iar");
    state("acked");
    eoi(a);
    a = ack("iar");
    state("acked 2");
    eoi(a);
    clear();
    /* Neither at the distributor; neither at the CPU interface. */
    D(0x000) = 0;
    C(0x000) = 3;
    pend(40);
    state("dist off");
    ack("iar");
    D(0x000) = 3;
    C(0x000) = 0;
    state("cpu off");
    ack("iar");
    C(0x000) = 3;
    state("on");
    /* The priority mask. */
    C(0x004) = 0x80;
    state("pmr 0x80");
    ack("iar");
    C(0x004) = 0x81;
    report(N, "pmr 0x81", C(0x004));
    state("pmr 0x81");
    C(0x004) = 0xff;
    /* FIQEn: group 0 to FIQ, group 1 to IRQ. */
    C(0x000) = 3 | 8;
    state("fiqen, 40");
    a = ack("iar");
    eoi(a);
    pend(42);
    state("fiqen, 42");
    a = ack("iar");
    eoi(a);
    C(0x000) = 3 | 4;
    clear();

    /* The running priority and the binary points. 40 at 0x48 under BPR 3
     * runs at 0x40; 41 at 0x44 does not preempt (its priority is not
     * below the running one), 41 at 0x3c does. */
    C(0x008) = 3;
    report(N, "bpr 3", C(0x008));
    prio(40, 0x48);
    pend(40);
    a = ack("iar 40");
    state("40 at 0x48, bpr 3");
    prio(41, 0x44);
    pend(41);
    state("41 at 0x44");
    ack("iar");
    prio(41, 0x3c);
    state("41 at 0x3c");
    u32 b = ack("iar");
    state("both");
    eoi(b);
    eoi(a);
    state("done");
    clear();
    /* Group 1's is ABPR: 42 at 0x58 under ABPR 5 runs at 0x40. */
    C(0x01c) = 5;
    report(N, "abpr 5", C(0x01c));
    prio(42, 0x58);
    pend(42);
    a = ack("iar 42");
    state("42 at 0x58, abpr 5");
    eoi(a);
    /* CBPR: group 1 by BPR (3): 0x50. */
    C(0x000) = 3 | 4 | 0x10;
    report(N, "abpr cbpr", C(0x01c));
    pend(42);
    a = ack("iar 42");
    state("cbpr");
    eoi(a);
    C(0x000) = 3 | 4;
    C(0x008) = 0;
    C(0x01c) = 0;
    report(N, "bpr 0", C(0x008));
    report(N, "abpr 0", C(0x01c));
    clear();

    /* Nested, one of each group, and the EOIs out of order: the EOI of
     * 40 (group 0) clears group 0's bit and deactivates 40 while 42
     * (group 1, the higher) stays. */
    prio(40, 0xa0);
    prio(42, 0x60);
    prio(44, 0x20);
    pend(40);
    ack("iar 40");
    pend(42);
    ack("iar 42");
    state("40, 42");
    pend(44);
    ack("iar 44");
    state("40, 42, 44");
    eoi(40);
    state("eoi 40");
    eoi(44);
    state("eoi 44");
    eoi(42);
    state("eoi 42");
    clear();
    /* A priority rewritten while active: the running priority stays. */
    pend(40);
    ack("iar 40");
    prio(40, 0x10);
    prio(41, 0x80);
    pend(41);
    state("40 now 0x10");
    b = ack("iar");
    state("41 too");
    eoi(b);
    eoi(40);
    state("done");
    clear();

    /* Written registers. APR0 bit 8 is priority 0x10. */
    C(0x0d0) = 1u << 8;
    prio(40, 0x20);
    prio(41, 0x08);
    pend(40);
    state("apr0 bit 8, 40 at 0x20");
    ack("iar");
    pend(41);
    state("41 at 0x08");
    a = ack("iar");
    eoi(a);
    state("eoi 41");
    /* An EOI of 45 (group 0, never acknowledged, made active) takes the
     * written bit and deactivates 45. */
    D(0x304) = 1u << 13;
    eoi(45);
    state("eoi 45");
    a = ack("iar");
    eoi(a);
    /* NSAPR3 written: the lowest priorities; an EOI of a group 0
     * interrupt leaves it, of a group 1 one takes it. */
    C(0x0ec) = 1u << 31;
    report(N, "nsapr3", C(0x0ec));
    report(N, "rpr nsapr3", C(0x014));
    eoi(40);
    report(N, "nsapr3 eoi g0", C(0x0ec));
    eoi(42);
    report(N, "nsapr3 eoi g1", C(0x0ec));
    C(0x0dc) = 0xffffffffu;
    report(N, "apr3", C(0x0dc));
    clear();
    /* An EOI with nothing active: ignored, the interrupt stays active.
     * DIR without EOImode: ignored; with it: deactivated. */
    D(0x304) = 1u << 13;
    eoi(45);
    report(N, "isactiver1 eoi idle", D(0x304));
    C(0x1000) = 45;
    report(N, "isactiver1 dir", D(0x304));
    C(0x000) = 3 | 4 | 0x200;
    C(0x1000) = 45;
    report(N, "isactiver1 dir eoimode", D(0x304));
    pend(40);
    a = ack("iar 40");
    eoi(a);
    state("eoimode eoi");
    C(0x1000) = a;
    state("eoimode dir");
    C(0x000) = 0;
    D(0x000) = 0;
    finish();
}
