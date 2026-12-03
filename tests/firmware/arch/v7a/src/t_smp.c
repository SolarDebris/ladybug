/* t_smp (ARMv7-A, QEMU virt -cpu cortex-a15 -smp 2): WFE, SEV and the
 * event register as QEMU 11's helper_wfe and helper_sev have them (PLAN.md
 * M30 EX-4). Core 1 starts powered off and is started by PSCI's CPU_ON
 * over HVC, as QEMU's virt does for a bare -kernel ELF.
 *  - on core 0 alone: SEV then WFE goes on (the event is taken); WFE with
 *    the exclusive monitor set goes on; WFE with the event stream on
 *    (CNTKCTL.EVNTEN) wakes at its next event;
 *  - across the cores: each waits in a WFE loop for the other's flag and
 *    SEV (helper_sev sets every core's event register);
 *  - a pending interrupt wakes WFE with IRQs masked: core 1 waits in WFE
 *    with CPSR.I set until core 0's SGI 5 is pending, then acknowledges it
 *    by GICC_IAR.
 * Only values the schedule cannot change are printed. */
#include "rt.h"
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
#define WFE() __asm__ volatile("wfe" ::: "memory")
#define SEV() __asm__ volatile("dsb\n\tsev" ::: "memory")

static volatile u32 step, flag1, iar1 = 9, c1_mpidr = 9, c1_cpsr = 9, c1_mask = 9, xword;
/* How often each WFE loop went round: a WFE that halts until the event
 * comes goes round once per event, one that does not, many times. */
static volatile u32 spin0a, spin0b, spin0c, spin1a, spin1b;
u32 stk1[1024] __attribute__((aligned(8)));
void sec_main(void);
__asm__(".global sec_entry\nsec_entry:\n"
        "\tldr sp, =stk1 + 4096\n\tbl sec_main\n"
        "1:\twfi\n\tb 1b\n");
extern void sec_entry(void);

void sec_main(void) {
    u32 v;
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 5" : "=r"(v));
    c1_mpidr = v;
    __asm__ volatile("mrs %0, cpsr" : "=r"(v));
    c1_cpsr = v;
    C(0x004) = 0xf0;               /* GICC_PMR (banked) */
    C(0x000) = 1;                  /* GICC_CTLR */
    step = 1;
    SEV();
    while (!flag1) { spin1a++; WFE(); }
    /* SGI 5 next: with IRQs masked, WFE waits until it is pending. Our own
     * SEV sets our own event register too: the first WFE takes it. */
    __asm__ volatile("cpsid i" ::: "memory");
    __asm__ volatile("mrs %0, cpsr" : "=r"(v));
    c1_mask = (v >> 7) & 1;
    step = 2;
    SEV();
    WFE();
    while ((C(0x018) & 0x3ff) != 5) { spin1b++; WFE(); }   /* GICC_HPPIR */
    iar1 = C(0x00c);                          /* GICC_IAR */
    C(0x010) = iar1;                          /* GICC_EOIR */
    step = 3;
    SEV();
}

static u32 psci(u32 fn, u32 a1, u32 a2, u32 a3) {
    register u32 r0 __asm__("r0") = fn;
    register u32 r1 __asm__("r1") = a1;
    register u32 r2 __asm__("r2") = a2;
    register u32 r3 __asm__("r3") = a3;
    __asm__ volatile(".arch_extension virt\n\thvc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3) : "memory");
    return r0;
}

int main(void) {
    u32 v;
    /* SEV then WFE: the event register is set, so WFE takes it and goes on. */
    __asm__ volatile("sev\n\twfe" ::: "memory");
    report("wfe", "after_sev", 1);
    /* WFE with the exclusive monitor set goes on (QEMU's helper_wfe). */
    __asm__ volatile("ldrex %0, [%1]\n\twfe\n\tclrex" : "=&r"(v) : "r"(&xword) : "memory");
    report("wfe", "exclusive", 1);
    /* The event stream: EVNTEN, EVNTI 4 -- WFE wakes at its next event. */
    __asm__ volatile("mcr p15, 0, %0, c14, c1, 0" :: "r"((1u << 2) | (4u << 4)));
    __asm__ volatile("isb\n\twfe" ::: "memory");
    __asm__ volatile("mcr p15, 0, %0, c14, c1, 0" :: "r"(0u));
    report("wfe", "event_stream", 1);

    D(0x000) = 1;                  /* GICD_CTLR */
    C(0x004) = 0xf0;
    C(0x000) = 1;
    report("psci", "cpu_on", psci(0x84000003, 1, (u32)sec_entry, 0));
    while (step != 1) { spin0a++; WFE(); }
    report("smp", "c1_mpidr", c1_mpidr);
    report("smp", "c1_mode", c1_cpsr & 0x1df);
    flag1 = 1;
    SEV();
    while (step != 2) { spin0b++; WFE(); }
    D(0xf00) = (2u << 16) | 5;     /* GICD_SGIR: SGI 5 to core 1 (target list bit 1) */
    while (step != 3) { spin0c++; WFE(); }
    report("smp", "c1_masked", c1_mask);
    report("smp", "c1_iar", iar1);
    report("psci", "affinity1", psci(0x84000004, 1, 0, 0));
    report("spins", "c0_wait_start", spin0a);
    report("spins", "c0_wait_flag", spin0b);
    report("spins", "c0_wait_sgi", spin0c);
    report("spins", "c1_wait_flag", spin1a);
    report("spins", "c1_wait_sgi", spin1b);
    return 0;
}
