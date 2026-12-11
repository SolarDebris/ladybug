/* t_s2fault: which level a fault goes to under EL2's MPU (PLAN.md M33
 * FT-2 stage 3, the proofreading's findings 1 and 3).
 *
 * At EL1 with SCTLR.A set and HCR.VM: an unaligned LDR, LDREX, LDRD, LDM
 * and STR, each the first instruction of a block whose fifth instruction
 * lies past the end of a stage-2 window (so lifting the block asks stage
 * 2 for a fetch it refuses). The alignment fault is checked before any
 * MPU lookup and is EL1's (DFSR 0x221); then the block runs on to the
 * refused fetch, a prefetch abort to Hyp. In Hyp mode: LDRT/STRT refused
 * by EL1's MPU and by stage 2 (Hyp's own aborts, EC 0x25: QEMU's "same
 * EL" is the current level), and an unaligned load under HSCTLR.A. */
#include "rt.h"

#define N "t_s2fault"
#define PROG  0x20000000u
#define AREA  0x28000000u
#define UART  0xe7c00000u
extern char _etext[];

static void hregion(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 en) {
    MCR(4, 6, 2, 1, n);
    MCR(4, 6, 3, 1, 0);
    MCR(4, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(4, 6, 3, 1, (limit & ~0x3fu) | en);
}
static void region(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 en) {
    MCR(0, 6, 2, 1, n);
    MCR(0, 6, 3, 1, 0);
    MCR(0, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(0, 6, 3, 1, (limit & ~0x3fu) | en);
}
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static u32 rdt(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldrt %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }

/* Call the A32 code at `a` with r1 = `arg`; a prefetch abort resumes
 * after the call, r0 as the code left it. */
static u32 call(u32 a, u32 arg) {
    u32 r;
    __asm__ volatile(
        "adr r3, 1f\n\t"
#ifdef __thumb__
        "orr r3, r3, #1\n\t"
#endif
        "movw r2, #:lower16:pabt_resume\n\t"
        "movt r2, #:upper16:pabt_resume\n\t"
        "str r3, [r2]\n\t"
        "mov r0, #0\n\t"
        "mov r1, %2\n\t"
        "blx %1\n\t"
        "1:\n\t"
        "mov %0, r0"
        : "=r"(r) : "r"(a), "r"(arg) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
    return r;
}

static void counts(const char *l) {
    report(N, l, (n_hyp << 16) | (n_dabt << 8) | n_pabt);
    report(N, "hsr", last_hsr);
    report(N, "fsr", last_fsr);
    report(N, "far", last_far);
}

static void hvc_hcr(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #2" :: "r"(v) : "r0", "memory"); }
static void hvc_sctlr(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #3" :: "r"(v) : "r0", "memory"); }

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x14 && ec == 0x12) {
        if ((hsr & 0xffff) == 2) MCR(4, 1, 1, 0, h[H_R0]);
        if ((hsr & 0xffff) == 3) MCR(0, 1, 0, 0, h[H_R0]);
        n_hyp--;
        return;
    }
    if (off == 0x0c || (off == 0x14 && ec == 0x20)) {
        h[H_ELR] = pabt_resume & ~1u;
        h[H_SPSR] = (h[H_SPSR] & ~0x20u) | ((pabt_resume & 1u) << 5);
        return;
    }
    h[H_ELR] += 4;
}

/* The loads and stores, each at the start of a block: a window of stage
 * 2 (hregion 4 + k) is AREA + 0x2000 + k * 0x100 .. + 0x3f, and the
 * instruction is at its + 0x30, followed by mov r0, #5; #6; #7 -- the
 * next fetch, at + 0x40, is outside every region. */
static const u32 insns[] = {
    0xe5910000u, /* ldr r0, [r1] */
    0xe1910f9fu, /* ldrex r0, [r1] */
    0xe1c120d0u, /* ldrd r2, r3, [r1] */
    0xe891000cu, /* ldm r1, {r2, r3} */
    0xe5810000u, /* str r0, [r1] */
};
static const char *const names[] = {"ldr", "ldrex", "ldrd", "ldm", "str"};
#define NI (sizeof insns / sizeof insns[0])
static u32 at(u32 k) { return AREA + 0x2000u + k * 0x100u + 0x30u; }

void hyp_boot(void) {
    for (u32 k = 0; k < NI; k++) {
        wr(at(k), insns[k]);
        wr(at(k) + 4, 0xe3a00005u);
        wr(at(k) + 8, 0xe3a00006u);
        wr(at(k) + 12, 0xe3a00007u);
    }
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    hregion(0, PROG, (u32)_etext - 1, 3, 0, 1);
    hregion(1, (u32)_etext, PROG + 0x00ffffffu, 1, 1, 1);
    hregion(2, UART, UART + 0xfffu, 1, 1, 1);
    hregion(3, AREA, AREA + 0x1fffu, 1, 1, 1);
    for (u32 k = 0; k < NI; k++) hregion(4 + k, at(k) - 0x30u, at(k) + 0xfu, 1, 0, 1);
    /* LDRT/STRT with EL1's MPU on, a region for EL1 only: EL0's refusal,
     * taken in Hyp mode. */
    region(0, AREA, AREA + 0x0fffu, 0, 1, 1);
    MCR(0, 1, 0, 0, MRC(0, 1, 0, 0) | 1u);
    report(N, "hyp rd", rd(AREA + 0x10));
    report(N, "hyp ldrt", rdt(AREA));
    wr(AREA + 0x20, 5);
    __asm__ volatile("strt %0, [%1]" :: "r"(6), "r"(AREA + 0x24) : "memory");
    counts("s1 t");
    MCR(0, 1, 0, 0, MRC(0, 1, 0, 0) & ~1u);
    /* LDRT/STRT under HCR.VM, stage 2 refusing them: Hyp mode's own
     * aborts (EC 0x25), HPFAR set. */
    MCR(4, 1, 1, 0, 1u);
    report(N, "hyp ldrt s2", rdt(AREA + 0x8000));
    counts("s2 ldrt");
    report(N, "hpfar", MRC(4, 6, 0, 4));
    report(N, "hdfar", MRC(4, 6, 0, 0));
    __asm__ volatile("strt %0, [%1]" :: "r"(6), "r"(AREA + 0x9004) : "memory");
    counts("s2 strt");
    report(N, "hpfar", MRC(4, 6, 0, 4));
    report(N, "hdfar", MRC(4, 6, 0, 0));
    MCR(4, 1, 1, 0, 0u);
    /* An unaligned load under HSCTLR.A. */
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) | 2u);
    report(N, "hyp unal", rd(AREA + 1));
    counts("hyp unal");
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) & ~2u);
}

int main(void) {
    /* EL1: SCTLR.A on, its MPU off; HCR.VM. */
    hvc_sctlr((MRC(0, 1, 0, 0) | 2u) & ~1u);
    hvc_hcr(1u);
    for (u32 k = 0; k < NI; k++) {
        /* Unaligned, in a block lifted fresh: EL1's alignment fault. */
        report(N, names[k], call(at(k), AREA + 1));
        counts("unal");
        /* Aligned, the block again: the load done, the fetch refused. */
        report(N, names[k], call(at(k), AREA + 0x40));
        counts("aligned");
        /* Unaligned again, the block cached. */
        report(N, names[k], call(at(k), AREA + 2));
        counts("unal again");
    }
    hvc_hcr(0u);
    return 0;
}
