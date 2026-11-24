/* t_el2b (AArch64, QEMU virt,virtualization=on): more of what an EL2 does
 * to the EL1 under it (PLAN.md M22 D3's findings), from reset at EL2h.
 *  - HCR_EL2's write mask (HCD and TSC with no EL3, the SMC conduit);
 *  - HCR_EL2.DC: stage 2 on although HCR_EL2.VM is clear;
 *  - AT S1E1R/S1E0R from EL1 under stage 2: stage 1's tables read
 *    through stage 2, a stage 2 fault on that walk taken to EL2; AT
 *    S12E1R and S1E1R from EL2 with PAR_EL1.S and PTW;
 *  - VTCR_EL2 start levels the granule cannot have: a stage 2 fault.
 * Only values and syndromes are printed (no code addresses). */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

static u64 s2_l1[512] __attribute__((aligned(4096)));
static u64 s1_l1[512] __attribute__((aligned(4096)));
static u64 s1_l2[512] __attribute__((aligned(4096)));
static volatile u64 probe[2] = { 0x1122334455667788ULL, 0xfffffff0aabbccddULL };
static volatile u64 r[16];

#define ALIAS(p) ((u64)(p) + 0x40000000)

static void log_from(const char *n, u64 from) {
    report(n, "exceptions", nlog - from);
    for (u64 i = from; i < nlog && i < NLOG; i++) {
        report(n, "to_el", lg_el[i]);
        report(n, "esr", lg_esr[i]);
    }
}

/* -- EL1, stage 1 off: what HCR_EL2.DC makes of it ------------------------- */
static void el1_flat(void) {
    r[0] = *(volatile u64 *)ALIAS(&probe[0]);
    *(volatile u64 *)ALIAS(&probe[0]) = 0x99;           /* read-only in stage 2 */
    u64 v = 0x5a5a;
    __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(0xc0001008ULL));  /* nothing in stage 2 */
    r[1] = v;
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(ALIAS(&probe[1])));
    r[2] = MRS(PAR_EL1);
    /* Unaligned: Normal memory under DC, not Device. */
    v = 0x5a5a;
    __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"((u64)&probe[0] + 3));
    r[3] = v;
    back_hvc();
}

/* -- EL1, stage 1 on: AT walks through stage 2 ----------------------------- */
#define VA_VIA (0x80000000ULL)    /* s1_l1[2]: its table read at an alias IPA */
#define VA_HOLE (0xc0000000ULL)   /* s1_l1[3]: its table in a stage 2 hole */
static void el1_at(void) {
    MSR(MAIR_EL1, 0xff00);
    MSR(TCR_EL1, 25 | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 23));  /* EPD1 */
    MSR(TTBR0_EL1, s1_l1);
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) | 1);
    u64 va = VA_VIA + ((u64)&probe[1] - 0x40000000ULL);
    r[0] = *(volatile u64 *)va;
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(va));
    r[1] = MRS(PAR_EL1);
    __asm__ volatile("at s1e0r, %0\n\tisb" :: "r"(va));
    r[2] = MRS(PAR_EL1);
    MSR(PAR_EL1, 0x5a5a000);
    __asm__ volatile("at s1e1w, %0\n\tisb" :: "r"(VA_HOLE + 0x2000));
    r[3] = MRS(PAR_EL1);
    /* The IPA stage 1 gives in the hole: stage 1 alone succeeds. */
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(VA_VIA + 0x200000ULL * 511));
    r[4] = MRS(PAR_EL1);
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) & ~1ULL);
    back_hvc();
}

static void stage2(u64 hcr) {
    __asm__ volatile("tlbi vmalls12e1\n\tdsb sy\n\tisb");
    MSR(HCR_EL2, hcr);
}

#define VTCR_32 (32 | (1 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 31))

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    MSR(VBAR_EL1, vec_el1);
    report("el2", "el", cur_el());

    /* HCR_EL2's write mask. */
    MSR(HCR_EL2, (1ULL << 31) | (1ULL << 29) | (1ULL << 19));
    report("hcr", "rw_hcd_tsc", MRS(HCR_EL2));
    MSR(HCR_EL2, 1ULL << 31);

    /* Stage 2: 32-bit IPAs from level 1, 4K granule; IPA 1G-2G identity,
     * 2G-3G an alias of it read-only, 3G-4G nothing. */
    s2_l1[0] = 0x00000000ULL | (1 << 10) | (3 << 6) | (1 << 2) | 1;        /* device, RW */
    s2_l1[1] = 0x40000000ULL | (1 << 10) | (3 << 6) | (0xf << 2) | (3 << 8) | 1;
    s2_l1[2] = 0x40000000ULL | (1 << 10) | (1 << 6) | (0xf << 2) | (3 << 8) | 1;  /* read-only */
    s2_l1[3] = 0;
    MSR(VTCR_EL2, VTCR_32);
    MSR(VTTBR_EL2, s2_l1);

    /* HCR_EL2.DC with VM clear: stage 2 on. */
    stage2((1ULL << 31) | (1ULL << 12));
    u64 before = nlog;
    run_at(el1_flat, SPSR_EL1H, TOP(stk_el1));
    report("dc", "alias", r[0]);
    report("dc", "probe0", probe[0]);
    report("dc", "hole", r[1]);
    report("dc", "par", r[2]);
    report("dc", "unaligned", r[3]);
    log_from("dc", before);
    for (u64 i = before; i < nlog; i++) report("dc", "far", lg_far[i]);
    report("dc", "hpfar", MRS(HPFAR_EL2));
    probe[0] = 0x1122334455667788ULL;

    /* Stage 1 tables for EL1: VA 0-1G device, 1G-2G identity; VA 2G-3G
     * through a level 2 table whose IPA is its alias (stage 2 maps it
     * back), 2M blocks onto IPA 1G+ and the last onto IPA 3G (the hole);
     * VA 3G-4G through a table at IPA 3G (the hole). */
    s1_l1[0] = 0x00000000ULL | (1 << 10) | (0 << 2) | 1;
    s1_l1[1] = 0x40000000ULL | (1 << 10) | (1 << 2) | (3 << 8) | 1;
    s1_l1[2] = ALIAS(s1_l2) | 3;
    s1_l1[3] = 0xc0000000ULL | 3;
    for (int i = 0; i < 512; i++)
        s1_l2[i] = (0x40000000ULL + 0x200000ULL * i) | (1 << 10) | (1 << 6) | (1 << 2) | (3 << 8) | 1;
    s1_l2[511] = 0xc0000000ULL | (1 << 10) | (1 << 6) | (1 << 2) | (3 << 8) | 1;

    stage2((1ULL << 31) | 1);
    before = nlog;
    run_at(el1_at, SPSR_EL1H, TOP(stk_el1));
    report("at", "via", r[0]);
    report("at", "par_s1e1r", r[1]);
    report("at", "par_s1e0r", r[2]);
    report("at", "par_hole_tbl", r[3]);
    report("at", "par_hole_out", r[4]);
    log_from("at", before);
    for (u64 i = before; i < nlog; i++) report("at", "far", lg_far[i]);
    report("at", "hpfar", MRS(HPFAR_EL2));

    /* The same from EL2, EL1's MMU on. */
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) | 1);
    u64 va = VA_VIA + ((u64)&probe[1] - 0x40000000ULL);
    __asm__ volatile("at s12e1r, %0\n\tisb" :: "r"(va));
    report("at2", "s12_via", MRS(PAR_EL1));
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(va));
    report("at2", "s1_via", MRS(PAR_EL1));
    __asm__ volatile("at s12e1r, %0\n\tisb" :: "r"(VA_HOLE + 0x2000));
    report("at2", "s12_hole_tbl", MRS(PAR_EL1));
    __asm__ volatile("at s1e1r, %0\n\tisb" :: "r"(VA_HOLE + 0x2000));
    report("at2", "s1_hole_tbl", MRS(PAR_EL1));
    __asm__ volatile("at s12e1w, %0\n\tisb" :: "r"(VA_VIA + 0x200000ULL * 511));
    report("at2", "s12_hole_out", MRS(PAR_EL1));
    __asm__ volatile("at s12e0r, %0\n\tisb" :: "r"(VA_VIA + 0x200000ULL * 511));
    report("at2", "s12e0_hole_out", MRS(PAR_EL1));
    MSR(SCTLR_EL1, MRS(SCTLR_EL1) & ~1ULL);

    /* VTCR_EL2 start levels: 39-bit IPAs from level 2 (512 tables
     * concatenated: too many), SL0 3 with the 4K granule (reserved), and
     * 32-bit IPAs from level 2 (four tables: allowed). */
    static const u64 vtcrs[3] = {
        25 | (0 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 31),
        32 | (3 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 31),
        32 | (0 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (1ULL << 31),
    };
    /* The last's four concatenated level 2 tables: IPA 0-1G device,
     * 1G-2G identity, 2G-3G the alias, 3G-4G nothing (2M blocks). */
    static u64 s2cat[2048] __attribute__((aligned(16384)));
    for (int i = 0; i < 2048; i++) {
        u64 pa = 0x200000ULL * (i < 1024 ? i : i - 512);
        u64 attr = i < 512 ? (1 << 2) : ((0xf << 2) | (3 << 8));
        s2cat[i] = i < 1536 ? pa | (1 << 10) | (3 << 6) | attr | 1 : 0;
    }
    /* AT S12E1R from EL2, EL1's MMU off: EL1 itself could not run under
     * a stage 2 that faults its every fetch. */
    for (int k = 0; k < 3; k++) {
        MSR(VTCR_EL2, vtcrs[k]);
        MSR(VTTBR_EL2, k == 2 ? (u64)s2cat : (u64)s2_l1);
        stage2((1ULL << 31) | 1);
        __asm__ volatile("at s12e1r, %0\n\tisb" :: "r"(ALIAS(&probe[0])));
        report("vtcr", "par", MRS(PAR_EL1));
    }
    MSR(VTCR_EL2, VTCR_32);
    MSR(VTTBR_EL2, s2_l1);
    MSR(HCR_EL2, 1ULL << 31);
    __asm__ volatile("tlbi alle1\n\tdsb sy\n\tisb");
    return 0;
}
