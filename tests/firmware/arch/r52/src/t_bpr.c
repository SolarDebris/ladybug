/* t_bpr: ICC_BPR1 under ICC_CTLR.CBPR on the Cortex-R52's GICv3, against
 * QEMU's icc_bpr_read and icc_bpr_write (PLAN.md M33 FT-2's
 * proofreading): with CBPR set a read of BPR1 is BPR0 + 1 saturated at 7
 * and a write is ignored; BPR1's own value is kept underneath. The
 * minimum values, and what preempts under CBPR. In Hyp mode, polled. */
#include "rt.h"

#define N "t_bpr"
#define GICD 0xf0000000u
#define GICR 0xf0100000u
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))

#define BPR0()      MRC(0, 12, 8, 3)
#define BPR0_W(v)   MCR(0, 12, 8, 3, v)
#define BPR1()      MRC(0, 12, 12, 3)
#define BPR1_W(v)   MCR(0, 12, 12, 3, v)
#define CTLR()      MRC(0, 12, 12, 4)
#define CTLR_W(v)   MCR(0, 12, 12, 4, v)
#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define RPR()       MRC(0, 12, 11, 3)
#define AP1R()      MRC(0, 12, 9, 0)

static void both(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "bpr0", BPR0());
    report(N, "bpr1", BPR1());
    report(N, "ctlr", CTLR());
}

void hyp_boot(void) {
    R(0x14) = 0;
    D(0x000) = 3;
    D(0x084) = 0xffffffffu;
    MCR(0, 4, 6, 0, 0xff);
    MCR(0, 12, 12, 7, 1);
    D(0x104) = 3u << 8;
    both("reset");
    BPR0_W(3);
    BPR1_W(5);
    CTLR_W(1);
    both("bpr0 3, bpr1 5, cbpr");
    BPR1_W(6);
    both("bpr1 6 written");
    BPR0_W(7);
    both("bpr0 7");
    BPR0_W(6);
    both("bpr0 6");
    CTLR_W(0);
    both("cbpr off");
    /* The minimums. */
    BPR0_W(0);
    BPR1_W(0);
    both("zeros");
    BPR0_W(0xff);
    BPR1_W(0xff);
    both("ones");
    /* Under CBPR group 1 preempts by BPR0: 40 at 0x58 active, BPR0 4
     * (group priority bits 7:5), 41 at 0x48 does not preempt; with CBPR
     * off and BPR1 3 it does. */
    BPR0_W(4);
    BPR1_W(3);
    CTLR_W(1);
    DB(0x400 + 40) = 0x58;
    DB(0x400 + 41) = 0x48;
    D(0x204) = 1u << 8;
    report(N, "iar1 40", IAR1());
    report(N, "ap1r", AP1R());
    report(N, "rpr", RPR());
    D(0x204) = 1u << 9;
    report(N, "iar1 cbpr", IAR1());
    CTLR_W(0);
    u32 a = IAR1();
    report(N, "iar1 no cbpr", a);
    report(N, "ap1r", AP1R());
    if (a < 1020) EOIR1(a);
    EOIR1(40);
    report(N, "rpr end", RPR());
}

int main(void) {
    /* EL1's view is the same. */
    BPR0_W(2);
    BPR1_W(4);
    CTLR_W(1);
    both("el1 cbpr");
    BPR1_W(7);
    both("el1 bpr1 7 written");
    CTLR_W(0);
    both("el1 cbpr off");
    finish();
}
