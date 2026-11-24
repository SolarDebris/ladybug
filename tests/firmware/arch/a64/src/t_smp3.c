/* t_smp3 (AArch64, QEMU virt,secure=on,virtualization=on -smp 2): two
 * cores with EL3 (PLAN.md M22 D3's findings). A bare -kernel ELF booted at
 * EL3 has no PSCI on QEMU's virt (its SMC goes to EL3, t_el3b): every core
 * starts at the entry, at EL3h Secure -- this test's own _start sends core
 * 1 to sec_main on a stack of its own.
 *  - core 1's reset state as it starts (EL, DAIF, SPSel, MPIDR);
 *  - core 1 dropped to Non-secure EL2: the GIC sees it Non-secure --
 *    GICD_CTLR's Non-secure view, a Group 0 register (GICD_IGROUPR1, which
 *    core 0 set from Secure) reading zero -- and HVC taken at EL2.
 * Only values and syndromes are printed (no code addresses). */
#include "el3rt.h"

#define GICD 0x08000000ULL
#define GICD_CTLR (*(volatile u32 *)(GICD + 0x000))
#define GICD_IGROUPR1 (*(volatile u32 *)(GICD + 0x084))

/* Core 1 runs before core 0 has cleared .bss: what they share is .data. */
#define SHARED __attribute__((section(".data")))
u64 stk_sec[512] __attribute__((aligned(16)));
static u64 stk_sec2[512] __attribute__((aligned(16)));
static volatile u64 v_el SHARED = 9, v_daif SHARED = 9, v_spsel SHARED = 9, v_mpidr SHARED = 9,
                    v_hcr SHARED = 9, v_ctlr SHARED = 9, v_igr1 SHARED = 9, v_nlog SHARED = 9,
                    v_esr SHARED = 9, go SHARED = 0, flag SHARED = 0;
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

static void sec_ns(void) {
    v_hcr = MRS(HCR_EL2);
    v_ctlr = GICD_CTLR;
    v_igr1 = GICD_IGROUPR1;
    MSR(VBAR_EL2, vec_el2);
    u64 before = nlog;
    register u64 x0 __asm__("x0") = 0;
    __asm__ volatile("hvc #0x33" : "+r"(x0) :: "memory");
    v_nlog = nlog - before;
    v_esr = lg_esr[before];
    back_smc();
}

void sec_main(void) {
    v_el = cur_el();
    v_daif = MRS(DAIF);
    v_spsel = MRS(SPSel);
    v_mpidr = MRS(MPIDR_EL1);
    while (!go) __asm__ volatile("wfe" ::: "memory");
    MSR(VBAR_EL3, vec_el3);
    MSR(SCR_EL3, MRS(SCR_EL3) | 1 | (1 << 8) | (1 << 10));     /* NS, HCE, RW */
    run_at(sec_ns, SPSR_EL2H, (void *)(stk_sec2 + 512));
    __asm__ volatile("dsb sy" ::: "memory");
    flag = 1;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
}

int main(void) {
    MSR(VBAR_EL3, vec_el3);
    report("el3", "el", cur_el());
    report("el3", "mpidr", MRS(MPIDR_EL1));
    GICD_CTLR = 3;
    GICD_IGROUPR1 = 0xff00;
    report("gic", "ctlr_s", GICD_CTLR);
    report("gic", "igroupr1_s", GICD_IGROUPR1);
    __asm__ volatile("dsb sy" ::: "memory");
    go = 1;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
    for (u64 i = 0; i < 5000000 && !flag; i++) __asm__ volatile("wfe" ::: "memory");
    report("sec", "flag", flag);
    report("sec", "el", v_el);
    report("sec", "daif", v_daif);
    report("sec", "spsel", v_spsel);
    report("sec", "mpidr", v_mpidr);
    report("sec", "hcr", v_hcr);
    report("sec", "gicd_ctlr", v_ctlr);
    report("sec", "igroupr1", v_igr1);
    report("sec", "exceptions", v_nlog);
    report("sec", "esr", v_esr);
    return 0;
}
