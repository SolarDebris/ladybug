/* t_mpu2: the Cortex-R52's EL2 MPU against QEMU's (PLAN.md M33 FT-2 stage
 * 3). In Hyp mode, as EL2's own MPU under HSCTLR: Hyp mode's data and
 * prefetch aborts (HVBAR + 0x10, + 0x0c; HSR EC 0x25/0x21, HDFAR/HIFAR),
 * the background (HSCTLR.BR), HPRENR, the numbered HPRBARn/HPRLARn. Then
 * from SVC mode, as stage 2 under HCR.VM and HCR.DC: the aborts taken to
 * Hyp mode through its trap (EC 0x24/0x20) with HPFAR, and for a single
 * load or store without writeback the instruction syndrome (ISV, SAS,
 * SSE, SRT; IL clear for a 16-bit Thumb one); stage 2 deciding AP as
 * EL0's; stage 1's refusal first. Built as ARM (t_mpu2) and as Thumb
 * (t_mpu2_t). */
#include "rt.h"

#define N "t_mpu2"
#define PROG  0x20000000u
#define AREA  0x28000000u
#define UART  0xe7c00000u
extern char _etext[];

/* EL2 region n through HPRSELR (disabled while it changes). */
static void hregion(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 en) {
    MCR(4, 6, 2, 1, n);
    MCR(4, 6, 3, 1, 0);
    MCR(4, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(4, 6, 3, 1, (limit & ~0x3fu) | en);
}
/* EL1 region n through PRSELR. */
static void region(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 en) {
    MCR(0, 6, 2, 1, n);
    MCR(0, 6, 3, 1, 0);
    MCR(0, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(0, 6, 3, 1, (limit & ~0x3fu) | en);
}

static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rdt(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldrt %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static u32 rdsh(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldrsh %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wrb(u32 a, u32 v) { __asm__ volatile("strb %0, [%1, #1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rdwb(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1], #4" : "+r"(v), "+r"(a) : : "memory"); return v; }
/* A 16-bit load in Thumb (IL clear in its syndrome), a 32-bit one in ARM. */
static u32 rd16(u32 a) {
    u32 v = 0xdeadbeefu;
#ifdef __thumb__
    __asm__ volatile("ldr.n %0, [%1, #4]" : "+l"(v) : "l"(a) : "memory");
#else
    __asm__ volatile("ldr %0, [%1, #4]" : "+r"(v) : "r"(a) : "memory");
#endif
    return v;
}
static u32 rd_r9(u32 a) {
    u32 v;
    __asm__ volatile("mov r9, #0\n\tldr r9, [%1, #8]\n\tmov %0, r9" : "=r"(v) : "r"(a) : "r9", "memory");
    return v;
}

static u32 ex(u32 a) {
    u32 r;
    __asm__ volatile(
        "adr r1, 1f\n\t"
#ifdef __thumb__
        "orr r1, r1, #1\n\t"
#endif
        "movw r2, #:lower16:pabt_resume\n\t"
        "movt r2, #:upper16:pabt_resume\n\t"
        "str r1, [r2]\n\t"
        "mov r0, #0\n\t"
        "blx %1\n\t"
        "1:\n\t"
        "mov %0, r0"
        : "=r"(r) : "r"(a) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
    return r;
}

static void code_at(u32 a) {
    wr(a, 0xe3a00001u);         /* mov r0, #1 */
    wr(a + 4, 0xe12fff1eu);     /* bx lr */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

/* A probe's result: the value, or what was taken -- to Hyp mode (the
 * vector's offset, HSR, HDFAR or HIFAR, HPFAR) or to EL1 (FSR, FAR). */
static u32 last_h, last_d, last_p;
static void probe(const char *l, u32 v) {
    if (n_hyp != last_h) {
        report(N, l, 0xfb000000u | last_hoff);
        report(N, "hsr", last_hsr);
        report(N, "hfar", last_hfar);
        report(N, "hpfar", last_hpfar);
    } else if (n_dabt != last_d || n_pabt != last_p) {
        report(N, l, 0xfa000000u | (n_dabt != last_d ? 0xd00000u : 0xe00000u));
        report(N, "fsr", last_fsr);
        report(N, "far", last_far);
    } else {
        report(N, l, v);
    }
    last_h = n_hyp;
    last_d = n_dabt;
    last_p = n_pabt;
}

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    /* HVC #2: HCR = r0; HVC #3: SCTLR = r0 (EL1's, for main). */
    if (off == 0x14 && ec == 0x12) {
        if ((hsr & 0xffff) == 2) MCR(4, 1, 1, 0, h[H_R0]);
        if ((hsr & 0xffff) == 3) MCR(0, 1, 0, 0, h[H_R0]);
        return;
    }
    if (off == 0x0c || (off == 0x14 && ec == 0x20)) {
        h[H_ELR] = pabt_resume & ~1u;
        h[H_SPSR] = (h[H_SPSR] & ~0x20u) | ((pabt_resume & 1u) << 5);
        return;
    }
    u32 t = h[H_SPSR] & 0x20u;
    u16 hw = *(volatile u16 *)h[H_ELR];
    h[H_ELR] += t && (hw >> 11) < 0x1d ? 2 : 4;
}

/* HVC #2/#3 (HCR, SCTLR from r0): not a probe's result. */
static void hvc2(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #2" :: "r"(v) : "r0", "memory"); last_h = n_hyp; }
static void hvc3(u32 v) { __asm__ volatile("mov r0, %0\n\thvc #3" :: "r"(v) : "r0", "memory"); last_h = n_hyp; }

void hyp_boot(void) {
    report(N, "hmpuir", MRC(4, 0, 0, 4));
    wr(AREA, 0x11111111u);
    wr(AREA + 0x1000, 0x22222222u);
    code_at(AREA + 0x2000);
    /* EL2's regions, which stage 2 uses too: the text read-only for all
     * (AP 3), the data and stacks read/write for all (AP 1), the UART. */
    hregion(0, PROG, (u32)_etext - 1, 3, 0, 1);
    hregion(1, (u32)_etext, PROG + 0x00ffffffu, 1, 1, 1);
    hregion(2, UART, UART + 0xfffu, 1, 1, 1);
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) | 1u);    /* HSCTLR.M */
    report(N, "hsctlr", MRC(4, 1, 0, 0));
    last_h = n_hyp;
    probe("nobg rd", rd(AREA));
    probe("nobg wr", (wr(AREA, 1), 0));
    probe("nobg ex", ex(AREA + 0x2000));
    /* AP 3: read-only, for Hyp mode too; XN. */
    hregion(3, AREA, AREA + 0x1fffu, 3, 1, 1);
    probe("ro rd", rd(AREA));
    probe("ro wr", (wr(AREA, 2), 0));
    probe("xn ex", ex(AREA));
    /* AP 0: Hyp mode's read/write (EL2's own regime is never EL0's). */
    hregion(4, AREA + 0x2000, AREA + 0x2fffu, 0, 0, 1);
    probe("ap0 ex", ex(AREA + 0x2000));
    probe("ap0 wr", (wr(AREA + 0x2008, 7), 0));
    /* The background with HSCTLR.BR. */
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) | (1u << 17));
    probe("bg rd", rd(AREA + 0x8000));
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) & ~(1u << 17));
    /* HPRENR: the enables; region 4 off through it. */
    report(N, "hprenr", MRC(4, 6, 1, 1));
    MCR(4, 6, 1, 1, MRC(4, 6, 1, 1) & ~(1u << 4));
    report(N, "hprenr2", MRC(4, 6, 1, 1));
    MCR(4, 6, 2, 1, 4);
    report(N, "hprlar4", MRC(4, 6, 3, 1));
    probe("off rd", rd(AREA + 0x2000));
    /* HPRBAR5/HPRLAR5 by number: opc1 4, c6, c10, 4/5. */
    MCR(4, 6, 10, 4, (AREA + 0x5000) | (1u << 1) | 1u);
    MCR(4, 6, 10, 5, (AREA + 0x5fc0) | 1u);
    MCR(4, 6, 2, 1, 5);
    report(N, "hprbar5", MRC(4, 6, 3, 0));
    report(N, "hprlar5n", MRC(4, 6, 10, 5));
    probe("r5 rd", rd(AREA + 0x5000));
    /* HPRSELR past the last region: ignored. */
    MCR(4, 6, 2, 1, 16);
    report(N, "hprselr", MRC(4, 6, 2, 1));
    /* Back to what stage 2 starts with: region 3 read/write for all. */
    hregion(3, AREA, AREA + 0x1fffu, 1, 1, 1);
    last_h = n_hyp;
}

int main(void) {
    last_h = n_hyp;
    last_d = n_dabt;
    last_p = n_pabt;
    /* Stage 2 (HCR.VM): EL1's accesses through EL2's MPU, its AP read as
     * EL0's; EL1's MPU off. */
    hvc2(1u);
    last_h = n_hyp;
    probe("s2 rd", rd(AREA));
    probe("s2 ldrt", rdt(AREA + 0x1000));
    probe("s2 none", rd(AREA + 0x8000));
    probe("s2 none r9", rd_r9(AREA + 0x8000));
    probe("s2 ldrsh", rdsh(AREA + 0x8002));
    probe("s2 ldr16", rd16(AREA + 0x8000));
    probe("s2 strb", (wrb(AREA + 0x8000, 9), 0));
    probe("s2 wb", rdwb(AREA + 0x8000));
    probe("s2 ex", ex(AREA + 0x2000));
    /* Region 4: AP 0, Hyp mode's alone -- nothing for stage 2. */
    hvc2(0);
    MCR(4, 6, 2, 1, 4);
    hvc2(1u);
    probe("s2 ap0", rd(AREA + 0x2000));
    /* EL1's MPU on: its refusal comes first, to EL1. */
    region(0, PROG, (u32)_etext - 1, 2, 0, 1);
    region(1, (u32)_etext, PROG + 0x00ffffffu, 0, 1, 1);
    region(2, UART, UART + 0xfffu, 0, 1, 1);
    region(3, AREA, AREA + 0x0fffu, 2, 1, 1);
    hvc3(MRC(0, 1, 0, 0) | 1u);
    probe("s1 ro wr", (wr(AREA, 3), 0));
    probe("s1 none", rd(AREA + 0x8000));
    region(3, AREA, AREA + 0xffffu, 0, 1, 1);
    probe("s1 ok s2 no", rd(AREA + 0x8000));
    /* HCR.DC: stage 1 as if off, stage 2 on. */
    hvc2(1u << 12);
    probe("dc s1off", rd(AREA + 0x8000));
    probe("dc rd", rd(AREA + 0x1000));
    hvc2(0);
    probe("no s2", rd(AREA + 0x8000));
    report(N, "counts", (n_hyp << 16) | (n_dabt << 8) | n_pabt);
    return 0;
}
