/* t_timer (AArch64 on QEMU virt, GICv2): the generic timer as system
 * registers and its interrupts through the GIC and the vector table.
 *  - CNTFRQ_EL0, a counter that moves, CNTKCTL_EL1;
 *  - the physical timer (PPI 30): CNTP_TVAL/CTL; ISTATUS and ISR_EL1.I
 *    while the IRQ is masked; WFI waking for it though PSTATE.I masks it;
 *    then DAIFClr taking it at VBAR_EL1 + 0x280, the handler acknowledging
 *    and disabling it;
 *  - the virtual timer (PPI 27): CNTV_CVAL from CNTVCT, IMASK hiding the
 *    output but not ISTATUS, then taken.
 * Only what does not depend on how fast time runs is reported: counts,
 * INTIDs, ISTATUS and ISR bits. */
#include "rt.h"
#define REG32(a) (*(volatile u32 *)(u64)(a))
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
extern char vectors[];
static volatile u32 irqs, last_id;

void el1_irq(void) {
    u32 iar = C(0x0c);
    u32 id = iar & 0x3ff;
    last_id = id;
    if (id == 30) __asm__ volatile("msr CNTP_CTL_EL0, xzr\n\tisb");
    if (id == 27) __asm__ volatile("msr CNTV_CTL_EL0, xzr\n\tisb");
    irqs++;
    C(0x10) = iar;
}

static u64 sysr(int which) {
    u64 v = 0;
    switch (which) {
    case 0: __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(v)); break;
    case 1: __asm__ volatile("isb\n\tmrs %0, CNTPCT_EL0" : "=r"(v)); break;
    case 2: __asm__ volatile("isb\n\tmrs %0, CNTVCT_EL0" : "=r"(v)); break;
    case 3: __asm__ volatile("mrs %0, CNTP_CTL_EL0" : "=r"(v)); break;
    case 4: __asm__ volatile("mrs %0, CNTV_CTL_EL0" : "=r"(v)); break;
    case 5: __asm__ volatile("mrs %0, ISR_EL1" : "=r"(v)); break;
    case 6: __asm__ volatile("mrs %0, CNTKCTL_EL1" : "=r"(v)); break;
    }
    return v;
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(vectors));
    __asm__ volatile("msr DAIFSet, #2");
    report("timer", "cntfrq", sysr(0));
    u64 a = sysr(1), b = sysr(1);
    report("timer", "counter_moves", b > a);
    report("timer", "vct_moves", sysr(2) >= a);
    __asm__ volatile("msr CNTKCTL_EL1, %0" :: "r"(0x3ULL));
    report("timer", "cntkctl", sysr(6));

    D(0x000) = 1;
    C(0x000) = 1;
    C(0x004) = 0xf0;
    D(0x100) = (1u << 30) | (1u << 27);       /* enable PPIs 30 and 27 */

    /* Physical: a short TVAL, IRQs masked. Spin until ISTATUS says met. */
    __asm__ volatile("msr CNTP_TVAL_EL0, %0\n\tmsr CNTP_CTL_EL0, %1\n\tisb" :: "r"(1000ULL), "r"(1ULL));
    while (!(sysr(3) & 4)) { }
    report("timer", "p_ctl_met", sysr(3));
    report("timer", "isr_i", (sysr(5) >> 7) & 1);
    report("timer", "irqs_masked", irqs);
    __asm__ volatile("wfi");                  /* pending: returns at once */
    report("timer", "after_wfi", irqs);
    __asm__ volatile("msr DAIFClr, #2\n\tisb\n\tnop\n\tnop\n\tmsr DAIFSet, #2");
    report("timer", "irqs", irqs);
    report("timer", "id", last_id);
    report("timer", "p_ctl_off", sysr(3));
    report("timer", "isr_after", (sysr(5) >> 7) & 1);

    /* Virtual: CVAL a little ahead; IMASK holds the line down, not ISTATUS. */
    u64 now = sysr(2);
    __asm__ volatile("msr CNTV_CVAL_EL0, %0\n\tmsr CNTV_CTL_EL0, %1\n\tisb" :: "r"(now + 2000), "r"(3ULL));
    while (!(sysr(4) & 4)) { }
    report("timer", "v_ctl_masked", sysr(4));
    report("timer", "isr_masked_out", (sysr(5) >> 7) & 1);
    __asm__ volatile("msr CNTV_CTL_EL0, %0\n\tisb" :: "r"(1ULL));
    __asm__ volatile("msr DAIFClr, #2");
    for (u32 spin = 0; spin < 1000000 && irqs < 2; spin++) __asm__ volatile("wfi");
    __asm__ volatile("msr DAIFSet, #2");
    report("timer", "irqs_v", irqs);
    report("timer", "id_v", last_id);
    return 0;
}
