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
/* The exclusives across cores: core 1's LDXR, core 0's store between it
 * and core 1's STXR -- beside the word (the same granule), then to it. */
static volatile u32 xbuf[4] SHARED __attribute__((aligned(16))) = { 1, 2, 3, 4 };
static volatile u64 x_step SHARED = 0, x_done SHARED = 0, x_st[2] SHARED = { 9, 9 };
/* An SPI active on core 0, pending again, targeting both: core 1 takes
 * it (QEMU's GICv2 keeps an active bit per CPU). */
#define GICD_B(o) (*(volatile u8 *)(GICD + (o)))
#define GICD_W(o) (*(volatile u32 *)(GICD + (o)))
#define GICC_W(o) (*(volatile u32 *)(0x08010000ULL + (o)))
#define SPI 33
static volatile u64 g_step SHARED = 0, g_iar1 SHARED = 9, g_hppir1 SHARED = 9;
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
    for (u64 k = 0; k < 2; k++) {
        u32 v, st;
        __asm__ volatile("ldxr %w0, [%1]" : "=r"(v) : "r"(xbuf) : "memory");
        x_step = 2 * k + 1;                      /* core 0: store now */
        __asm__ volatile("dsb sy\n\tsev" ::: "memory");
        while (x_done != k + 1) __asm__ volatile("wfe" ::: "memory");
        __asm__ volatile("stxr %w0, %w2, [%1]" : "=&r"(st) : "r"(xbuf), "r"(v + 0x100) : "memory");
        x_st[k] = st;
    }
    GICC_W(0x004) = 0xff;                        /* PMR */
    GICC_W(0x000) = 1;                           /* group 0 */
    while (g_step != 1) __asm__ volatile("wfe" ::: "memory");
    g_hppir1 = GICC_W(0x018);
    g_iar1 = GICC_W(0x00c);
    if ((g_iar1 & 0x3ff) < 1020) GICC_W(0x010) = g_iar1;
    g_step = 2;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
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
    for (u64 k = 0; k < 2; k++) {
        for (u64 i = 0; i < 5000000 && x_step != 2 * k + 1; i++) __asm__ volatile("wfe" ::: "memory");
        if (k == 0) xbuf[1] = 0x77; else xbuf[0] = 0x55;
        __asm__ volatile("dsb sy" ::: "memory");
        x_done = k + 1;
        __asm__ volatile("dsb sy\n\tsev" ::: "memory");
    }
    /* The SPI: group 0, enabled, priority 0x80, both CPUs. */
    GICD_W(0x104) = 1u << (SPI - 32);            /* ISENABLER1 */
    GICD_B(0x400 + SPI) = 0x80;                  /* IPRIORITYR */
    GICD_B(0x800 + SPI) = 3;                     /* ITARGETSR */
    GICC_W(0x004) = 0xff;
    GICC_W(0x000) = 1;
    GICD_W(0x204) = 1u << (SPI - 32);            /* ISPENDR1 */
    u32 iar0 = GICC_W(0x00c);
    GICD_W(0x204) = 1u << (SPI - 32);            /* pending again */
    u32 act = GICD_W(0x304);                     /* ISACTIVER1 */
    __asm__ volatile("dsb sy" ::: "memory");
    g_step = 1;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
    for (u64 i = 0; i < 5000000 && g_step != 2; i++) __asm__ volatile("wfe" ::: "memory");
    if ((iar0 & 0x3ff) < 1020) GICC_W(0x010) = iar0;
    /* (Not looked at: QEMU's GICv2 keeps an SPI's pending bit per CPU
     * too, so core 0 would take the SPI once more here; ladybug's is
     * shared -- PLAN.md M22 D3.) */
    GICD_W(0x284) = 1u << (SPI - 32);            /* ICPENDR1 */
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
    report("excl", "beside_st", x_st[0]);
    report("excl", "same_st", x_st[1]);
    report("excl", "buf", ((u64)xbuf[0] << 32) | xbuf[1]);
    report("gic", "iar0", iar0);
    report("gic", "isactiver1", act);
    report("gic", "hppir1", g_hppir1);
    report("gic", "iar1", g_iar1);
    return 0;
}
