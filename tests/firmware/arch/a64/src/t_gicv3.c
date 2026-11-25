/* t_gicv3 (AArch64, QEMU virt,gic-version=3): GICv3 + the EL1 physical timer.
 * virt GICv3: distributor 0x08000000, redistributor 0x080a0000 (RD frame +
 * SGI frame at +0x10000). The EL1 physical timer is PPI INTID 30, configured
 * in the redistributor SGI frame. The CPU interface is the ICC_* system
 * registers: SRE, PMR, IGRPEN1, IAR1, EOIR1. The IRQ vector (EL1h IRQ,
 * VBAR_EL1+0x280) acknowledges via ICC_IAR1_EL1, stops the timer, EOIs.
 * main() waits in WFI with IRQs unmasked. */
#include "rt.h"
#define GICD 0x08000000ULL
#define GICR 0x080a0000ULL
#define SGI  (GICR + 0x10000ULL)
#define W32(a) (*(volatile u32 *)(a))
extern char vectors[];
volatile u64 timer_irqs, last_intid;
void el1_irq(void) {
    u64 iar; __asm__ volatile("mrs %0, S3_0_C12_C12_0":"=r"(iar));  /* ICC_IAR1_EL1 */
    last_intid = iar & 0xffffff;
    if (last_intid == 30) {
        __asm__ volatile("msr CNTP_CTL_EL0, %0"::"r"(0ULL));
        timer_irqs++;
    }
    __asm__ volatile("msr S3_0_C12_C12_1, %0"::"r"(iar));           /* ICC_EOIR1_EL1 */
}
int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb"::"r"(vectors));
    u64 frq; __asm__ volatile("mrs %0, CNTFRQ_EL0":"=r"(frq));
    report("gicv3", "cntfrq", frq);
    /* distributor: enable affinity routing + group 1 NS */
    W32(GICD + 0x0000) = (1u << 4) | (1u << 1);         /* GICD_CTLR: ARE_NS | EnableGrp1NS */
    /* redistributor: wake it */
    u32 waker = W32(GICR + 0x0014);                     /* GICR_WAKER */
    W32(GICR + 0x0014) = waker & ~(1u << 1);            /* clear ProcessorSleep */
    for (int i = 0; i < 100000 && (W32(GICR + 0x0014) & (1u << 2)); i++) { } /* ChildrenAsleep */
    /* PPI 30: group 1, priority, enable (SGI frame) */
    W32(SGI + 0x0080) |= (1u << 30);                    /* GICR_IGROUPR0 */
    ((volatile u8 *)(SGI + 0x0400))[30] = 0x80;         /* GICR_IPRIORITYR */
    W32(SGI + 0x0100) = (1u << 30);                     /* GICR_ISENABLER0 */
    /* CPU interface via system registers */
    u64 sre; __asm__ volatile("mrs %0, S3_0_C12_C12_5":"=r"(sre));  /* ICC_SRE_EL1 */
    __asm__ volatile("msr S3_0_C12_C12_5, %0\n\tisb"::"r"(sre | 1)); /* SRE=1 */
    __asm__ volatile("msr S3_0_C4_C6_0, %0"::"r"(0xffULL));        /* ICC_PMR_EL1 */
    __asm__ volatile("msr S3_0_C12_C12_7, %0\n\tisb"::"r"(1ULL));   /* ICC_IGRPEN1_EL1 */
    report("gicv3", "sre", sre | 1);
    /* arm timer and unmask IRQ */
    __asm__ volatile("msr CNTP_TVAL_EL0, %0"::"r"(frq / 100));
    __asm__ volatile("msr CNTP_CTL_EL0, %0"::"r"(1ULL));
    __asm__ volatile("msr DAIFClr, #2");
    for (u64 spin = 0; spin < 2000000 && !timer_irqs; spin++) __asm__ volatile("wfi");
    __asm__ volatile("msr DAIFSet, #2");
    report("gicv3", "timer_irqs", timer_irqs);
    report("gicv3", "intid", last_intid);
    return 0;
}
