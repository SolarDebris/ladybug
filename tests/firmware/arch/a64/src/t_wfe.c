/* t_wfe (AArch64 on QEMU virt, GICv2, one core): WFE on one core as QEMU
 * 11's helper_wfe has it (PLAN.md M31 EX-6) -- it halts unless an event is
 * pending, the exclusive monitor is set, or something wakes it: the event
 * stream, or an interrupt the GIC signals though PSTATE.I masks it
 * (arm_cpu_has_work). Each WFE below goes on only for its reason; without
 * it the core would halt for good (QEMU's and ladybug's alike). SEVL
 * (trans_SEVL) sets this core's event register, SEV (helper_sev) every
 * core's. */
#include "rt.h"
#define REG32(a) (*(volatile u32 *)(u64)(a))
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
extern char vectors[];
static volatile u64 xword;
static volatile u32 irqs, last_id;

void el1_irq(void) {
    u32 iar = C(0x0c);
    u32 id = iar & 0x3ff;
    last_id = id;
    if (id == 30) __asm__ volatile("msr CNTP_CTL_EL0, xzr\n\tisb");
    irqs++;
    C(0x10) = iar;
}

int main(void) {
    u64 v;
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(vectors));
    __asm__ volatile("msr DAIFSet, #2");

    __asm__ volatile("sevl\n\twfe" ::: "memory");
    report("wfe", "after_sevl", 1);
    __asm__ volatile("sev\n\twfe" ::: "memory");
    report("wfe", "after_sev", 1);
    /* One event, one WFE: SEV twice still leaves one. */
    __asm__ volatile("sev\n\tsev\n\twfe" ::: "memory");
    report("wfe", "after_two_sev", 1);
    /* The event a WFE took is gone: a second SEVL is needed for the next. */
    __asm__ volatile("sevl\n\twfe\n\tsevl\n\twfe" ::: "memory");
    report("wfe", "sevl_twice", 1);
    /* The exclusive monitor set: WFE goes on (QEMU does not model the
     * global monitor's event). */
    __asm__ volatile("ldxr %0, [%1]\n\twfe\n\tclrex" : "=&r"(v) : "r"(&xword) : "memory");
    report("wfe", "exclusive", 1);

    /* The event stream (CNTKCTL_EL1.EVNTEN, EVNTI 4): its next event wakes
     * WFE, as often as it is asked. (Whether a wake leaves the event
     * register set is a race on QEMU without -icount -- arm_wfxt_timer_cb
     * sets it only if the core has halted by then -- so the next part
     * starts from a known register: SEVL, WFE clears it.) */
    __asm__ volatile("mrs %0, CNTKCTL_EL1" : "=r"(v));
    __asm__ volatile("msr CNTKCTL_EL1, %0\n\tisb" :: "r"(v | (1u << 2) | (4u << 4)));
    __asm__ volatile("wfe\n\twfe\n\twfe" ::: "memory");
    __asm__ volatile("msr CNTKCTL_EL1, %0\n\tisb" :: "r"(v));
    __asm__ volatile("sevl\n\twfe" ::: "memory");
    report("wfe", "event_stream", 1);

    /* An interrupt pending wakes WFE though PSTATE.I masks it: the
     * physical timer (PPI 30) through the GICv2, taken once unmasked. */
    D(0x000) = 1;
    C(0x000) = 1;
    C(0x004) = 0xf0;
    D(0x100) = 1u << 30;
    __asm__ volatile("msr CNTP_TVAL_EL0, %0\n\tmsr CNTP_CTL_EL0, %1\n\tisb" :: "r"(2000ULL), "r"(1ULL));
    __asm__ volatile("wfe" ::: "memory");
    __asm__ volatile("mrs %0, CNTP_CTL_EL0" : "=r"(v));
    report("wfe", "timer_istatus", (v >> 2) & 1);
    report("wfe", "irqs_masked", irqs);
    __asm__ volatile("msr DAIFClr, #2\n\tisb\n\tnop\n\tnop\n\tmsr DAIFSet, #2");
    report("wfe", "irqs", irqs);
    report("wfe", "id", last_id);
    return 0;
}
