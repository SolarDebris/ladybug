/* t_el2 (AArch64, QEMU virt,virtualization=on): EL2 from reset (EL2h,
 * Non-secure, no EL3) and what a hypervisor does to the EL1 under it.
 *  - the reset state (SCTLR_EL2, HCR_EL2, ID_AA64PFR0);
 *  - stage 2 (HCR_EL2.VM, VTCR_EL2, VTTBR_EL2) under an EL1 with its MMU
 *    off: an identity map, a read-only alias, a hole -- the permission and
 *    translation faults taken to EL2, with HPFAR_EL2, FAR_EL2 and the data
 *    abort's instruction syndrome (LDR, STR, LDRSW, LDAR, STP);
 *  - stage 2 under an EL1 with its MMU on: a stage 1 table in the hole
 *    (S1PTW), the alias written through stage 1, AT S12E1R and S1E1R;
 *  - HCR_EL2.TWI (WFI) and TSC (SMC) trapped to EL2;
 *  - HCR_EL2.VI and VF: virtual IRQ and FIQ taken at EL1;
 *  - EL2's own timer registers (CNTHP_CVAL/CTL), CNTVOFF_EL2. */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

static u64 s2_l1[512] __attribute__((aligned(4096)));
static u64 s1_l1[512] __attribute__((aligned(4096)));
static volatile u64 probe[2] = { 0x1122334455667788ULL, 0xfffffff0aabbccddULL };
static volatile u64 r_alias, r_ldrsw, r_par1, r_par2, r_s1alias, n_virq, n_vfiq;

#define ALIAS(p) ((volatile u64 *)((u64)(p) + 0x40000000))

/* -- EL1, stage 1 off ----------------------------------------------------- */
static void el1_flat(void) {
    r_alias = *ALIAS(&probe[0]);
    *ALIAS(&probe[0]) = 0x99;                          /* stage 2 permission */
    (void)*(volatile u64 *)0xc0001008ULL;              /* stage 2 translation */
    s32 v;
    __asm__ volatile("ldrsw %x0, [%1]" : "=r"(v) : "r"((u64)ALIAS(&probe[1]) + 4));
    r_ldrsw = (u64)(s64)v;
    __asm__ volatile("str w1, [%0, #4]" :: "r"(ALIAS(&probe[1])) : "memory");
    u64 x;
    __asm__ volatile("ldar %0, [%1]" : "=r"(x) : "r"(0xc0000010ULL));
    __asm__ volatile("stlrh wzr, [%0]" :: "r"(ALIAS(&probe[0])) : "memory");
    __asm__ volatile("stp xzr, xzr, [%0]" :: "r"(ALIAS(&probe[0])) : "memory");
    volatile u64 *pa = ALIAS(&probe[0]);
    __asm__ volatile("str xzr, [%0], #8" : "+r"(pa) :: "memory");   /* post-index: no ISS */
    __asm__ volatile("strb wzr, [%0, %1]" :: "r"(ALIAS(&probe[0])), "r"(1ULL) : "memory");
    __asm__ volatile("wfi");                             /* TWI */
    register u64 x0 __asm__("x0") = 0xc3000011;
    __asm__ volatile("smc #0x13" : "+r"(x0) :: "memory");  /* TSC */
    back_hvc();
}

/* -- EL1, stage 1 on ------------------------------------------------------ */
static void el1_mmu(void) {
    MSR(MAIR_EL1, 0xff00);
    MSR(TCR_EL1, 25 | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 23));  /* EPD1 */
    MSR(TTBR0_EL1, s1_l1);
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) | 1);
    /* VA 0x80000000+: stage 1 maps it to IPA 0x80000000 (stage 2's alias). */
    r_s1alias = *ALIAS(&probe[1]);
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(ALIAS(&probe[1])));
    r_par1 = MRS(PAR_EL1);
    /* VA 0xc0000000+: stage 1's table for it is at IPA 0xc0000000, a hole
     * in stage 2 -- the walk faults (S1PTW). */
    (void)*(volatile u64 *)0xc0002000ULL;
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) & ~1ULL);
    back_hvc();
}

/* -- EL1, virtual interrupts ----------------------------------------------- */
void irq_handler(u64 el, u64 kind) {
    if (el == 1) {
        if (kind == 1) n_virq++; else n_vfiq++;
        register u64 x0 __asm__("x0") = 0;
        __asm__ volatile("hvc #0x60" : "+r"(x0) :: "memory");   /* EL2 clears VI/VF */
    }
}

static void el1_virq(void) {
    __asm__ volatile("msr DAIFClr, #0x3\n\tisb\n\tnop\n\tnop" ::: "memory");
    __asm__ volatile("msr DAIFSet, #0x3" ::: "memory");
    back_hvc();
}

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    report("el2", "el", cur_el());
    report("el2", "sctlr", MRS(SCTLR_EL2));
    report("el2", "hcr", MRS(HCR_EL2));
    report("el2", "pfr0", MRS(ID_AA64PFR0_EL1));
    report("el2", "vpidr", MRS(VPIDR_EL2));
    report("el2", "vmpidr", MRS(VMPIDR_EL2));

    /* Stage 2: 32-bit IPAs from level 1 (SL0 1), 4K granule. */
    s2_l1[0] = 0x00000000ULL | (1 << 10) | (3 << 6) | (1 << 2) | 1;        /* device, RW */
    s2_l1[1] = 0x40000000ULL | (1 << 10) | (3 << 6) | (0xf << 2) | (3 << 8) | 1;
    s2_l1[2] = 0x40000000ULL | (1 << 10) | (1 << 6) | (0xf << 2) | (3 << 8) | 1;  /* read-only */
    s2_l1[3] = 0;
    MSR(VTCR_EL2, 32 | (1 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 31));
    MSR(VTTBR_EL2, s2_l1);
    __asm__ volatile("tlbi vmalls12e1\n\tdsb sy\n\tisb");
    MSR(HCR_EL2, (1ULL << 31) | 1 | (1 << 13) | (1 << 19));   /* RW, VM, TWI, TSC */
    MSR(VBAR_EL1, vec_el1);
    u64 before = nlog;
    run_at(el1_flat, SPSR_EL1H, TOP(stk_el1));
    report("s2", "alias", r_alias);
    report("s2", "ldrsw", r_ldrsw);
    report("s2", "probe0", probe[0]);
    report_log("s2", before);
    for (u64 i = before; i < nlog; i++) report("s2", "far", lg_far[i]);
    report("s2", "hpfar", MRS(HPFAR_EL2));

    /* Stage 1 on in EL1: VA 1G-2G identity, 2G-3G -> IPA 2G (the alias),
     * 3G-4G a table at IPA 0xc0000000 (nothing there in stage 2). */
    s1_l1[0] = 0x00000000ULL | (1 << 10) | (0 << 2) | 1;
    s1_l1[1] = 0x40000000ULL | (1 << 10) | (1 << 2) | (3 << 8) | 1;
    s1_l1[2] = 0x80000000ULL | (1 << 10) | (1 << 2) | (3 << 8) | 1;
    s1_l1[3] = 0xc0000000ULL | 3;
    before = nlog;
    run_at(el1_mmu, SPSR_EL1H, TOP(stk_el1));
    report("s1s2", "alias", r_s1alias);
    report("s1s2", "par_s1e1r", r_par1);
    report_log("s1s2", before);
    for (u64 i = before; i < nlog; i++) report("s1s2", "far", lg_far[i]);
    report("s1s2", "hpfar", MRS(HPFAR_EL2));
    /* AT S12E1R from EL2 of the same VA, EL1's MMU on again. */
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) | 1);
    __asm__ volatile("at s12e1r, %0\n\tisb" :: "r"(ALIAS(&probe[1])));
    r_par2 = MRS(PAR_EL1);
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(ALIAS(&probe[1])));
    report("s1s2", "par_s12e1r", r_par2);
    report("s1s2", "par_s1e1r_el2", MRS(PAR_EL1));
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) & ~1ULL);
    __asm__ volatile("tlbi ipas2e1, %0\n\ttlbi alle1\n\ttlbi alle2\n\tdsb sy\n\tisb" :: "r"(0x80000ULL));

    /* Virtual interrupts. */
    MSR(HCR_EL2, (1ULL << 31) | (1 << 4) | (1 << 3) | (1 << 7) | (1 << 6));  /* RW, IMO, FMO, VI, VF */
    before = nlog;
    run_at(el1_virq, SPSR_EL1H, TOP(stk_el1));
    report("virq", "irqs", n_virq);
    report("virq", "fiqs", n_vfiq);
    report("virq", "hcr", MRS(HCR_EL2));
    report_log("virq", before);

    /* EL2's timer and the virtual offset. */
    MSR(CNTHP_CVAL_EL2, 0x123456789aULL);
    MSR(CNTHP_CTL_EL2, 2);
    report("tmr", "hp_cval", MRS(CNTHP_CVAL_EL2));
    report("tmr", "hp_ctl", MRS(CNTHP_CTL_EL2) & 3);
    MSR(CNTVOFF_EL2, 0x1000);
    report("tmr", "cntvoff", MRS(CNTVOFF_EL2));
    MSR(CNTVOFF_EL2, 0);
    MSR(HCR_EL2, 1ULL << 31);
    return 0;
}
