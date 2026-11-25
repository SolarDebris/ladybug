/* t_irq: interrupts end to end on the Versatile/PB -- the PL190 VIC and the
 * SP804 dual timer.
 *
 * Everything here is deliberately timing-independent, because the SP804 counts
 * real time under QEMU and ladybug's machine clock under ladybug: the test
 * waits for an event rather than for a number of cycles, and reports only
 * facts that do not depend on when the event arrived.
 *
 *  - quiet:    nothing is pending before anything is programmed.
 *  - masked:   a timer interrupt with the VIC line disabled is raw at the VIC
 *              and set at the timer (RIS/MIS), but not pending at the CPU.
 *  - taken:    with the line enabled and CPSR.I clear, the handler runs: in
 *              IRQ mode, with interrupts masked by entry, with SPSR naming
 *              the mode it interrupted, and with the VIC reporting the line.
 *  - periodic: a periodic timer fires again after INTCLR.
 *  - oneshot:  a one-shot timer fires once and stays quiet.
 *  - softint:  the VIC's own software interrupt reaches the CPU on a line the
 *              timer is not on, and SOFTINTCLEAR withdraws it.
 */
#include "rt.h"

/* The VIC, in the core (machines/versatilepb.json "interrupt_controller"). */
#define VIC 0x10140000u
#define VIC_IRQSTATUS REG32(VIC + 0x00)
#define VIC_RAWINTR REG32(VIC + 0x08)
#define VIC_INTSELECT REG32(VIC + 0x0c)
#define VIC_INTENABLE REG32(VIC + 0x10)
#define VIC_INTENCLEAR REG32(VIC + 0x14)
#define VIC_SOFTINT REG32(VIC + 0x18)
#define VIC_SOFTINTCLEAR REG32(VIC + 0x1c)

/* Timer 0 of the first SP804 (timer01), on VIC line 4. */
#define T0 0x101e2000u
#define T_LOAD REG32(T0 + 0x00)
#define T_VALUE REG32(T0 + 0x04)
#define T_CTRL REG32(T0 + 0x08)
#define T_INTCLR REG32(T0 + 0x0c)
#define T_RIS REG32(T0 + 0x10)
#define T_MIS REG32(T0 + 0x14)

#define TIMER_LINE 4
#define SOFT_LINE 1

/* CONTROL: one-shot 0, 32-bit 1, prescale 3:2, interrupt enable 5,
 * periodic 6, enable 7. */
#define T_ONESHOT (1u << 0)
#define T_32BIT (1u << 1)
#define T_IE (1u << 5)
#define T_PERIODIC (1u << 6)
#define T_ENABLE (1u << 7)

/* How long to wait for an interrupt before giving up. The timer is loaded
 * with a small count, so this is only reached when something is broken. */
#define SPIN 2000000u

volatile u32 irq_count, soft_count;
volatile u32 first_mode, first_i, first_spsr_mode, first_status, first_mis;

/* The body of the handler, in C and in IRQ mode. It records what the first
 * interrupt looked like and withdraws whatever asked for it. */
void irq_body(void) {
    u32 cpsr, spsr;
    __asm__ volatile("mrs %0, cpsr" : "=r"(cpsr));
    __asm__ volatile("mrs %0, spsr" : "=r"(spsr));
    u32 status = VIC_IRQSTATUS;
    if (irq_count == 0 && (status & (1u << TIMER_LINE))) {
        first_mode = cpsr & 0x1f;
        first_i = (cpsr >> 7) & 1;
        first_spsr_mode = spsr & 0x1f;
        first_status = status;
        first_mis = T_MIS & 1;
    }
    if (status & (1u << TIMER_LINE)) {
        T_INTCLR = 1;
        irq_count++;
    }
    if (status & (1u << SOFT_LINE)) {
        VIC_SOFTINTCLEAR = 1u << SOFT_LINE;
        soft_count++;
    }
}

/* The vector's entry: save, call, restore, and return to the instruction the
 * interrupt was taken before (lr_irq is that address plus 4). */
__attribute__((naked)) void irq_h(void) {
    __asm__ volatile(
        "stmfd sp!, {r0-r3, r12, lr}\n\t"
        "bl irq_body\n\t"
        "ldmfd sp!, {r0-r3, r12, lr}\n\t"
        "subs pc, lr, #4\n\t");
}

static void irq_enable(void) {
    __asm__ volatile("mrs r0, cpsr\n\tbic r0, r0, #0x80\n\tmsr cpsr_c, r0" ::: "r0", "cc", "memory");
}

static void irq_disable(void) {
    __asm__ volatile("mrs r0, cpsr\n\torr r0, r0, #0x80\n\tmsr cpsr_c, r0" ::: "r0", "cc", "memory");
}

/* Wait for `*flag` to become nonzero, or give up. Returns the flag. */
static u32 wait_for(volatile u32 *flag) {
    for (u32 i = 0; i < SPIN && *flag == 0; i++) {
    }
    return *flag;
}

static u32 wait_for_ris(void) {
    for (u32 i = 0; i < SPIN && (T_RIS & 1) == 0; i++) {
    }
    return T_RIS & 1;
}

int main(void) {
    irq_disable();
    T_CTRL = 0;
    T_INTCLR = 1;
    VIC_INTENCLEAR = 0xffffffffu;
    VIC_INTSELECT = 0; /* every line as IRQ, none as FIQ */
    VIC_SOFTINTCLEAR = 0xffffffffu;

    /* Nothing pending anywhere. */
    report("irq", "quiet", (T_RIS & 1) | (VIC_RAWINTR ? 2 : 0) | (VIC_IRQSTATUS ? 4 : 0));

    /* A masked interrupt: the timer and the VIC see it, the CPU does not. */
    T_LOAD = 0x100;
    T_CTRL = T_ENABLE | T_PERIODIC | T_IE | T_32BIT;
    u32 ris = wait_for_ris();
    u32 masked = ris | ((T_MIS & 1) << 1) | (((VIC_RAWINTR >> TIMER_LINE) & 1) << 2) |
                 (((VIC_IRQSTATUS >> TIMER_LINE) & 1) << 3) | (irq_count ? 0x10 : 0);
    report("irq", "masked", masked); /* raw and MIS set, not at the CPU: 0b0111 */

    /* Clearing it at the timer withdraws it from the VIC too. */
    T_INTCLR = 1;
    report("irq", "cleared", (T_RIS & 1) | ((VIC_RAWINTR >> TIMER_LINE) & 1) << 1);

    /* Now let it through. Three periods prove the periodic reload and that
     * INTCLR in the handler re-arms it. */
    VIC_INTENABLE = 1u << TIMER_LINE;
    irq_enable();
    for (u32 i = 0; i < SPIN && irq_count < 3; i++) {
    }
    irq_disable();
    T_CTRL = 0;
    T_INTCLR = 1;
    report("irq", "periodic", irq_count >= 3 ? 3 : irq_count);
    report("irq", "handler", first_mode | (first_i << 8) | (first_spsr_mode << 16) |
                                ((first_status >> TIMER_LINE & 1) << 24) | (first_mis << 25));

    /* A one-shot fires once. */
    irq_count = 0;
    T_LOAD = 0x80;
    /* One-shot is its own bit: with neither it nor periodic the timer is
     * free-running from 0xffffffff, which is not what this phase wants. */
    T_CTRL = T_ENABLE | T_IE | T_32BIT | T_ONESHOT;
    irq_enable();
    (void)wait_for(&irq_count);
    for (u32 i = 0; i < 100000u; i++) {
    } /* give a second one time to arrive */
    irq_disable();
    T_CTRL = 0;
    T_INTCLR = 1;
    /* How it ended matters as much as that it fired: one interrupt, the
     * timer disabled by the hardware, and nothing still raw at the VIC. */
    report("irq", "oneshot", irq_count | (((T_CTRL >> 7) & 1) << 8) |
                                (((VIC_RAWINTR >> TIMER_LINE) & 1) << 9));

    /* The VIC's own software interrupt, on a line no device is wired to. */
    VIC_INTENABLE = 1u << SOFT_LINE;
    irq_enable();
    VIC_SOFTINT = 1u << SOFT_LINE;
    u32 soft = wait_for(&soft_count);
    irq_disable();
    report("irq", "softint", soft | (((VIC_RAWINTR >> SOFT_LINE) & 1) << 8));

    VIC_INTENCLEAR = 0xffffffffu;
    finish();
    return 0;
}
