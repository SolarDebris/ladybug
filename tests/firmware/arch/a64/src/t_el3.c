/* t_el3 (AArch64, QEMU virt,secure=on,virtualization=on): EL3 and EL2 from
 * reset, where a bare -kernel ELF starts there (EL3h, Secure).
 *  - EL3: the reset state (SCR_EL3, SCTLR_EL3, HCR_EL2, ID_AA64PFR0),
 *    UNDEFINED, BRK, SMC and (with SCR_EL3.HCE) HVC taken at EL3;
 *  - Secure EL1 (ERET with SCR_EL3.NS clear): SVC to S-EL1, SMC to EL3, an
 *    EL2 register UNDEFINED;
 *  - Non-secure EL2 (SCR_EL3.NS, HCE, RW): HVC to EL2, SMC to EL3, an EL3
 *    register UNDEFINED; then NS EL1 under it (HCR_EL2.RW): HVC to EL2,
 *    SMC to EL3, MIDR/MPIDR as VPIDR/VMPIDR give them; EL0 under that
 *    with SVC to EL1, and with HCR_EL2.TGE to EL2;
 *  - SMC with SCR_EL3.SMD UNDEFINED, HVC without HCE UNDEFINED;
 *  - the banked stack pointers, SPSR and ELR of each EL from above;
 *  - illegal exception returns: to EL3 from EL2, to EL2 with NS clear, to
 *    EL1 under TGE -- PSTATE.IL and the Illegal State exception after;
 *  - the EL3 and EL2 MMUs: identity maps, a read-only alias, translation
 *    and permission faults with FAR, regimes that do not see each other. */
#include "el3rt.h"

static u64 stk_el2[256] __attribute__((aligned(16)));
static u64 stk_el1[256] __attribute__((aligned(16)));
static u64 stk_el0[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

static volatile u64 v_el, v_midr, v_mpidr, v_sp1, v_x;

/* -- Secure EL1 ---------------------------------------------------------- */
static void s_el1(void) {
    v_el = cur_el();
    __asm__ volatile("svc #0x11" ::: "memory");
    register u64 x0 __asm__("x0") = 0xc3000001;      /* not a PSCI function */
    __asm__ volatile("smc #0x12" : "+r"(x0) :: "memory");
    v_x = MRS(SCTLR_EL1);
    __asm__ volatile("mrs %0, HCR_EL2" : "=r"(x0));  /* UNDEFINED at EL1 */
    back_smc();
}

/* -- Non-secure EL0, EL1 and EL2 -------------------------------------------- */
static volatile u64 v_el0;
static void ns_el0(void) {
    v_el0 = 1;
    __asm__ volatile("svc #0x31" ::: "memory");
    back_svc();
}

static void ns_el0_tge(void) {
    __asm__ volatile("svc #0x32" ::: "memory");
    back_svc();
}

static void ns_el1(void) {
    v_el = cur_el();
    v_midr = MRS(MIDR_EL1);
    v_mpidr = MRS(MPIDR_EL1);
    register u64 x0 __asm__("x0") = 0xc3000002;
    __asm__ volatile("hvc #0x21" : "+r"(x0) :: "memory");
    __asm__ volatile("smc #0x22" : "+r"(x0) :: "memory");
    MSR(VBAR_EL1, vec_el1);
    run_at(ns_el0, SPSR_EL0T, TOP(stk_el0));
    back_hvc();
}

static void ns_el2(void) {
    v_el = cur_el();
    MSR(VBAR_EL2, vec_el2);
    register u64 x0 __asm__("x0") = 0xc3000003;
    __asm__ volatile("hvc #0x41" : "+r"(x0) :: "memory");
    __asm__ volatile("smc #0x42" : "+r"(x0) :: "memory");
    __asm__ volatile("svc #0x43" ::: "memory");
    __asm__ volatile("mrs %0, SCR_EL3" : "=r"(x0));  /* UNDEFINED at EL2 */
    report("el2", "el", v_el);
    report("el2", "hcr_reset", MRS(HCR_EL2));

    /* EL1 under EL2, as VPIDR/VMPIDR tell it what it runs on. */
    MSR(VPIDR_EL2, 0x410fd0aaULL);
    MSR(VMPIDR_EL2, 0x80000123ULL);
    MSR(HCR_EL2, 1ULL << 31);                         /* RW */
    run_at(ns_el1, SPSR_EL1H, TOP(stk_el1));
    report("el1", "el", v_el);
    report("el0", "ran", v_el0);
    report("el1", "midr", v_midr);
    report("el1", "mpidr", v_mpidr);
    report("el2", "midr", MRS(MIDR_EL1));
    report("el2", "mpidr", MRS(MPIDR_EL1));

    /* EL0 straight from EL2 with TGE: its SVC is EL2's. */
    MSR(HCR_EL2, (1ULL << 31) | (1ULL << 27));
    run_at(ns_el0_tge, SPSR_EL0T, TOP(stk_el0));
    /* ... and EL1 with TGE is an illegal return: IL, still at EL2. */
    u64 il_el;
    __asm__ volatile(
        "adr x9, 1f\n\tmsr ELR_EL2, x9\n\tmov x9, #0x3c5\n\tmsr SPSR_EL2, x9\n\t"
        "eret\n"
        "1:\tmrs %0, CurrentEL" : "=r"(il_el) :: "x9", "memory");
    report("el2", "il_tge_el", il_el >> 2);
    MSR(HCR_EL2, 1ULL << 31);
    /* An ERET to EL3: illegal too. */
    __asm__ volatile(
        "adr x9, 1f\n\tmsr ELR_EL2, x9\n\tmov x9, #0x3cd\n\tmsr SPSR_EL2, x9\n\t"
        "eret\n"
        "1:\tmrs %0, CurrentEL" : "=r"(il_el) :: "x9", "memory");
    report("el2", "il_el3_el", il_el >> 2);
    /* SPSR's flags and masks come back even so. */
    u64 nzcv;
    __asm__ volatile(
        "adr x9, 1f\n\tmsr ELR_EL2, x9\n\tmov x9, #0x3cd\n\tmovk x9, #0x6000, lsl #16\n\tmsr SPSR_EL2, x9\n\t"
        "eret\n"
        "1:\tmrs %0, NZCV" : "=r"(nzcv) :: "x9", "memory");
    report("el2", "il_nzcv", nzcv);
    back_smc();
}

static void el2_hvc(void) {
    register u64 x0 __asm__("x0") = 0xc3000005;
    __asm__ volatile("hvc #0x62" : "+r"(x0) :: "memory");
    back_smc();
}

/* -- EL3's MMU ---------------------------------------------------------------- */
static u64 l1_el3[512] __attribute__((aligned(4096)));
static u64 l1_el2[512] __attribute__((aligned(4096)));
static volatile u64 probe_word = 0x5a5a1234;

/* 39-bit VAs from level 1: 0-1G device (the UART), 1G-2G normal (RAM),
 * 2G-3G the RAM again, read-only; 3G-4G nothing. */
static void map(u64 *l1, u64 ro_ap) {
    l1[0] = 0x00000000ULL | (1 << 10) | (0 << 2) | 1;
    l1[1] = 0x40000000ULL | (1 << 10) | (1 << 2) | (3 << 8) | 1;
    l1[2] = 0x40000000ULL | (1 << 10) | (1 << 2) | (3 << 8) | (ro_ap << 6) | 1;
    l1[3] = 0;
}

static void mmu_tests(const char *n) {
    volatile u64 *alias = (volatile u64 *)((u64)&probe_word + 0x40000000);
    report(n, "alias_read", *alias);
    u64 before = nlog;
    *alias = 0x77;                                   /* permission fault */
    (void)*(volatile u64 *)0xc0001000ULL;            /* translation fault */
    report(n, "after_write", probe_word);
    report_log(n, before);
    report(n, "far0", lg_far[before]);
    report(n, "far1", lg_far[before + 1]);
}

static void el2_mmu(void) {
    MSR(MAIR_EL2, 0xff00);
    MSR(TCR_EL2, 25 | (1 << 8) | (1 << 10) | (3 << 12));
    MSR(TTBR0_EL2, l1_el2);
    MSR(SCTLR_EL2, MRS(SCTLR_EL2) | 1);
    report("el2mmu", "sctlr", MRS(SCTLR_EL2));
    mmu_tests("el2mmu");
    MSR(SCTLR_EL2, MRS(SCTLR_EL2) & ~1ULL);
    back_smc();
}

int main(void) {
    MSR(VBAR_EL3, vec_el3);
    report("el3", "el", cur_el());
    report("el3", "scr", MRS(SCR_EL3));
    report("el3", "sctlr", MRS(SCTLR_EL3));
    report("el3", "pfr0", MRS(ID_AA64PFR0_EL1));
    report("el3", "hcr", MRS(HCR_EL2));
    report("el3", "spsel", MRS(SPSel));

    /* Taken at EL3 itself. */
    u64 before = nlog;
    __asm__ volatile(".inst 0x00000000");
    __asm__ volatile("brk #3");
    register u64 x0 __asm__("x0") = 0xc3000004;
    __asm__ volatile("smc #0x51" : "+r"(x0) :: "memory");
    __asm__ volatile("hvc #0x52" : "+r"(x0) :: "memory");   /* HCE clear: UNDEFINED */
    MSR(SCR_EL3, MRS(SCR_EL3) | (1 << 8));
    __asm__ volatile("hvc #0x53" : "+r"(x0) :: "memory");   /* EL3's own */
    report_log("el3", before);

    /* The banked registers, from EL3. */
    MSR(SP_EL1, 0x1111);
    MSR(SP_EL2, 0x2222);
    MSR(SPSR_EL1, 0x3c5);
    MSR(ELR_EL1, 0x4444);
    MSR(SPSR_EL2, 0x3c9);
    MSR(ELR_EL2, 0x5555);
    report("el3", "sp_el1", MRS(SP_EL1));
    report("el3", "sp_el2", MRS(SP_EL2));
    report("el3", "spsr_el1", MRS(SPSR_EL1));
    report("el3", "elr_el1", MRS(ELR_EL1));
    report("el3", "spsr_el2", MRS(SPSR_EL2));
    report("el3", "elr_el2", MRS(ELR_EL2));
    u64 sp0, spx;
    __asm__ volatile("msr SPSel, #0\n\tmov %0, sp\n\tmsr SPSel, #1\n\tmov %1, sp" : "=&r"(sp0), "=&r"(spx));
    report("el3", "spsel0_sp", sp0);

    /* Secure EL1: SCR_EL3.NS clear, RW set. */
    MSR(SCR_EL3, (MRS(SCR_EL3) & ~1ULL) | (1 << 10));
    MSR(VBAR_EL1, vec_el1);
    before = nlog;
    run_at(s_el1, SPSR_EL1H, TOP(stk_el1));
    report("sel1", "el", v_el);
    report("sel1", "sctlr", v_x);
    report_log("sel1", before);

    /* An ERET to EL2 while NS is clear: illegal. */
    u64 il_el;
    __asm__ volatile(
        "adr x9, 1f\n\tmsr ELR_EL3, x9\n\tmov x9, #0x3c9\n\tmsr SPSR_EL3, x9\n\t"
        "eret\n"
        "1:\tmrs %0, CurrentEL" : "=r"(il_el) :: "x9", "memory");
    report("el3", "il_sec_el2", il_el >> 2);
    report_log("il", before + 4);

    /* Non-secure EL2 (and EL1 and EL0 under it). */
    MSR(SCR_EL3, MRS(SCR_EL3) | 1 | (1 << 8) | (1 << 10));
    before = nlog;
    run_at(ns_el2, SPSR_EL2H, TOP(stk_el2));
    report_log("ns", before);

    /* HVC with HCE clear, from NS EL2: UNDEFINED there. */
    MSR(SCR_EL3, MRS(SCR_EL3) & ~(1ULL << 8));
    before = nlog;
    run_at(el2_hvc, SPSR_EL2H, TOP(stk_el2));
    report_log("hce", before);
    /* SMC with SMD set: UNDEFINED, at EL3 too. */
    MSR(SCR_EL3, MRS(SCR_EL3) | (1 << 7) | (1 << 8));
    before = nlog;
    __asm__ volatile("smc #0x61" : "+r"(x0) :: "memory");
    report_log("smd", before);
    MSR(SCR_EL3, MRS(SCR_EL3) & ~(1ULL << 7));

    /* EL3's MMU, and EL2's under it. */
    map(l1_el3, 2);
    MSR(MAIR_EL3, 0xff00);
    MSR(TCR_EL3, 25 | (1 << 8) | (1 << 10) | (3 << 12));
    MSR(TTBR0_EL3, l1_el3);
    __asm__ volatile("tlbi alle3\n\tdsb sy\n\tisb");
    MSR(SCTLR_EL3, MRS(SCTLR_EL3) | 1);
    report("el3mmu", "sctlr", MRS(SCTLR_EL3));
    mmu_tests("el3mmu");
    /* EL2's tables: the alias writable (AP 00). */
    map(l1_el2, 0);
    probe_word = 0x5a5a1234;
    run_at(el2_mmu, SPSR_EL2H, TOP(stk_el2));
    report("el3mmu", "after_el2", probe_word);
    MSR(SCTLR_EL3, MRS(SCTLR_EL3) & ~1ULL);
    return 0;
}
