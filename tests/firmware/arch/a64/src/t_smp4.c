/* t_smp4 (AArch64, QEMU virt,secure=on,virtualization=on -smp 2): a GICv2
 * SPI's pending state is each CPU's (PLAN.md M29 EX-2). QEMU's arm_gic.c
 * keeps irq_state.pending as a CPU mask: GICD_ISPENDR sets it for the
 * CPUs GICD_ITARGETSR names at the time, an acknowledge clears the
 * acknowledging CPU's bit, GICD_ICPENDR every CPU's, and a GICD_ISPENDR
 * read is the OR. So an SPI targeted at both CPUs and set pending is taken
 * by both, and one set pending while it targets CPU 1 stays CPU 1's when
 * the targets move. Both cores start at EL3 (no PSCI for a bare ELF with
 * secure=on, t_smp3), interrupts masked: only the GIC registers are read,
 * and printed at the end. */
#include "el3rt.h"

#define GICD_B(o) (*(volatile u8 *)(0x08000000ULL + (o)))
#define GICD_W(o) (*(volatile u32 *)(0x08000000ULL + (o)))
#define GICC_W(o) (*(volatile u32 *)(0x08010000ULL + (o)))
#define SPI 33
#define BIT (1u << (SPI - 32))

/* Core 1 runs before core 0 has cleared .bss: what they share is .data. */
#define SHARED __attribute__((section(".data")))
u64 stk_sec[512] __attribute__((aligned(16)));
static volatile u64 step SHARED = 0, hppir1 SHARED = 9, iar1 SHARED = 9, hppir1b SHARED = 9;
void sec_main(void);
void smp_done(void);

__asm__(".section .text.boot, \"ax\"\n.global _start\n_start:\n"
        "\tmrs x0, MPIDR_EL1\n\tand x0, x0, #0xff\n\tcbnz x0, 9f\n"
        "\tldr x0, =_stack_top\n\tmov sp, x0\n"
        "\tldr x1, =_sbss\n\tldr x2, =_ebss\n"
        "1:\tcmp x1, x2\n\tb.hs 2f\n\tstr xzr, [x1], #8\n\tb 1b\n"
        "2:\tbl main\n\tbl smp_done\n"
        "9:\tldr x1, =stk_sec + 4096\n\tmov sp, x1\n\tbl sec_main\n"
        "8:\twfi\n\tb 8b\n");

/* rt.c's finish(), but ending in WFI as core 1 does: with both cores
 * asleep and nothing to wake them, ladybug's run ends. */
void smp_done(void) {
    static const char h[] = "0123456789abcdef";
    puts_("DONE ");
    for (int i = 60; i >= 0; i -= 4) putc_(h[(g_sum >> i) & 15]);
    putc_('\n');
    for (;;) __asm__ volatile("wfi");
}

static void signal(u64 s) {
    __asm__ volatile("dsb sy" ::: "memory");
    step = s;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
}

static void await(u64 s) {
    for (u64 i = 0; i < 5000000 && step != s; i++) __asm__ volatile("wfe" ::: "memory");
}

void sec_main(void) {
    while (step != 1) __asm__ volatile("wfe" ::: "memory");
    GICC_W(0x004) = 0xff;                        /* PMR */
    GICC_W(0x000) = 1;                           /* group 0 */
    signal(2);
    while (step != 3) __asm__ volatile("wfe" ::: "memory");
    hppir1 = GICC_W(0x018);
    iar1 = GICC_W(0x00c);
    if ((iar1 & 0x3ff) < 1020) GICC_W(0x010) = iar1;
    signal(4);
    while (step != 5) __asm__ volatile("wfe" ::: "memory");
    hppir1b = GICC_W(0x018);
    signal(6);
}

int main(void) {
    MSR(VBAR_EL3, vec_el3);
    GICD_W(0x000) = 3;                           /* GICD_CTLR */
    GICD_W(0x104) = BIT;                         /* ISENABLER1 */
    GICD_B(0x400 + SPI) = 0x80;                  /* IPRIORITYR */
    GICD_B(0x800 + SPI) = 3;                     /* ITARGETSR: both */
    GICC_W(0x004) = 0xff;
    GICC_W(0x000) = 1;
    signal(1);
    await(2);
    /* Pending on both: core 0 takes and completes it. */
    GICD_W(0x204) = BIT;                         /* ISPENDR1 */
    u32 iar0 = GICC_W(0x00c);
    if ((iar0 & 0x3ff) < 1020) GICC_W(0x010) = iar0;
    u32 pend_after0 = GICD_W(0x204);
    u32 hppir0 = GICC_W(0x018);
    /* ... and core 1 still has it. */
    signal(3);
    await(4);
    u32 pend_after1 = GICD_W(0x204);
    /* Pending while it targets core 1, then the targets move to core 0. */
    GICD_B(0x800 + SPI) = 2;
    GICD_W(0x204) = BIT;
    GICD_B(0x800 + SPI) = 1;
    u32 hppir0b = GICC_W(0x018);
    u32 pend_moved = GICD_W(0x204);
    signal(5);
    await(6);
    GICD_W(0x284) = BIT;                         /* ICPENDR1 */
    u32 pend_cleared = GICD_W(0x204);
    u32 hppir0c = GICC_W(0x018);
    report("gic", "iar0", iar0);
    report("gic", "ispendr_after0", pend_after0);
    report("gic", "hppir0", hppir0);
    report("gic", "hppir1", hppir1);
    report("gic", "iar1", iar1);
    report("gic", "ispendr_after1", pend_after1);
    report("gic", "hppir0_moved", hppir0b);
    report("gic", "ispendr_moved", pend_moved);
    report("gic", "hppir1_moved", hppir1b);
    report("gic", "ispendr_cleared", pend_cleared);
    report("gic", "hppir0_cleared", hppir0c);
    return 0;
}
