/* t_wfe (ARMv8-A AArch32, QEMU virt -cpu max, one core): WFE on one core
 * as QEMU 11's helper_wfe has it (PLAN.md M30 EX-4) -- it halts unless an
 * event is pending, the exclusive monitor is set, or the event stream
 * wakes it. Each WFE below goes on only for its reason; without it the
 * core would halt for good (QEMU's and ladybug's alike). SEVL is ARMv8's
 * (trans_SEVL): it sets this core's event register. Built as A32 and as
 * Thumb (t_wfe_t). */
#include "rt.h"
static volatile u32 xword;

int main(void) {
    u32 v;
    __asm__ volatile("sevl\n\twfe" ::: "memory");
    report("wfe", "after_sevl", 1);
    __asm__ volatile("sev\n\twfe" ::: "memory");
    report("wfe", "after_sev", 1);
    /* One event, one WFE: SEV twice still leaves one. */
    __asm__ volatile("sev\n\tsev\n\twfe" ::: "memory");
    report("wfe", "after_two_sev", 1);
    __asm__ volatile("ldrex %0, [%1]\n\twfe\n\tclrex" : "=&r"(v) : "r"(&xword) : "memory");
    report("wfe", "exclusive", 1);
    /* The event stream (CNTKCTL.EVNTEN, EVNTI 4): its next event wakes WFE. */
    __asm__ volatile("mcr p15, 0, %0, c14, c1, 0" :: "r"((1u << 2) | (4u << 4)));
    __asm__ volatile("isb\n\twfe\n\twfe" ::: "memory");
    __asm__ volatile("mcr p15, 0, %0, c14, c1, 0" :: "r"(0u));
    report("wfe", "event_stream", 1);
    return 0;
}
