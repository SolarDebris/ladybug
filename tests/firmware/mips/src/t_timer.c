/* t_timer: the CP0 timer. Count counts; when it reaches Compare, Cause.TI
 * and IP7 are set until Compare is written. Taken as an interrupt (IM7,
 * IE) out of WAIT, then polled with interrupts off. What it prints does
 * not depend on how fast Count runs. Compare is set well ahead: QEMU's
 * Count runs in real time, and a Compare it has already passed would not
 * match until Count wraps. */
#include "common.h"

#define CLOBBERS "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at"
#define MFC0(r, sel) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #sel : "=r"(v_)); v_; })
#define MTC0(r, sel, v) __asm__ volatile("mtc0 %0, $" #r ", " #sel "\n\tehb" :: "r"(v) : CLOBBERS)

static volatile u32 n_irq, irq_cause, irq_status;

u32 exc_c(u32 cause, u32 epc) {
    u32 code = (cause >> 2) & 0x1f;
    if (code != 0) {
        puts_("EXCEPTION cause="); puthex(cause); puts_(" epc="); puthex(epc); putc_('\n');
        g_sum = 0xfa17fa17u;
        finish();
    }
    n_irq++;
    irq_cause = cause;
    irq_status = MFC0(12, 0);
    /* Acknowledge: writing Compare clears TI; mask IM7 so it stays quiet. */
    MTC0(11, 0, MFC0(11, 0));
    MTC0(12, 0, MFC0(12, 0) & ~0x8000u);
    return epc;
}

int main(void) {
    pic_mask();
    u32 st = MFC0(12, 0);

    /* Count runs. */
    u32 c1 = MFC0(9, 0);
    for (volatile int i = 0; i < 200; i++) { }
    report("timer", "count-runs", MFC0(9, 0) != c1);

    /* Interrupt-driven, out of WAIT. */
    MTC0(11, 0, MFC0(9, 0) + 0x80000);
    MTC0(12, 0, st | 0x8000u | 1u);
    while (n_irq == 0) {
        __asm__ volatile("wait" ::: CLOBBERS);
    }
    MTC0(12, 0, st);
    report("timer", "irqs", n_irq);
    report("timer", "cause", irq_cause & 0xc000ff7cu);
    report("timer", "exl-in-handler", (irq_status >> 1) & 1);
    report("timer", "ti-after-ack", (MFC0(13, 0) >> 30) & 1);

    /* Polled, with interrupts off. */
    MTC0(11, 0, MFC0(9, 0) + 0x80000);
    report("timer", "ti-before", (MFC0(13, 0) >> 30) & 1);
    u32 spins = 0;
    while (!(MFC0(13, 0) & 0x40000000u)) spins++;
    report("timer", "ti-polled", (MFC0(13, 0) >> 30) & 1);
    report("timer", "ip7-polled", (MFC0(13, 0) >> 15) & 1);
    report("timer", "spun", spins != 0);
    MTC0(11, 0, MFC0(11, 0));
    report("timer", "ti-cleared", (MFC0(13, 0) >> 30) & 1);
    report("timer", "irqs-after", n_irq);
    return 0;
}
