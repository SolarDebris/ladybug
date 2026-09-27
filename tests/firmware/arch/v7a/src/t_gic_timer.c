/* t_gic_timer (ARMv7-A on QEMU virt): GICv2 + the ARM generic timer.
 * virt GICv2: distributor 0x08000000, CPU interface 0x08010000. The EL1
 * physical timer fires PPI INTID 30. Setup: enable the distributor and CPU
 * interface, set priority mask, enable INTID 30, arm CNTP_TVAL, unmask IRQ.
 * The IRQ handler (irq_c) reads GICC_IAR, disables the timer, EOIs, and
 * counts. main() does WFI until the interrupt arrives. */
#include "rt.h"
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
static volatile u32 timer_irqs, last_iar;
void irq_c(void) {
    u32 iar = C(0x0c);            /* GICC_IAR: acknowledge */
    last_iar = iar & 0x3ff;
    if ((iar & 0x3ff) == 30) {
        __asm__ volatile("mcr p15,0,%0,c14,c2,1"::"r"(0u)); /* CNTP_CTL = 0: disable */
        timer_irqs++;
    }
    C(0x10) = iar;               /* GICC_EOIR */
}
static u32 cntfrq(void){ u32 f; __asm__ volatile("mrc p15,0,%0,c14,c0,0":"=r"(f)); return f; }
int main(void) {
    report("gic", "cntfrq", cntfrq());
    D(0x000) = 1;                 /* GICD_CTLR enable */
    C(0x000) = 1;                 /* GICC_CTLR enable */
    C(0x004) = 0xf0;              /* GICC_PMR: allow all priorities */
    D(0x100 + (30 / 32) * 4) = 1u << (30 % 32);  /* GICD_ISENABLER for INTID 30 */
    /* arm the timer: fire in cntfrq/100 ticks */
    __asm__ volatile("mcr p15,0,%0,c14,c2,0"::"r"(cntfrq() / 100)); /* CNTP_TVAL */
    __asm__ volatile("mcr p15,0,%0,c14,c2,1"::"r"(1u));            /* CNTP_CTL enable */
    __asm__ volatile("cpsie i");  /* unmask IRQ */
    for (u32 spin = 0; spin < 2000000 && !timer_irqs; spin++) __asm__ volatile("wfi");
    __asm__ volatile("cpsid i");
    report("gic", "timer_irqs", timer_irqs);
    report("gic", "iar_intid", last_iar);
    return 0;
}
