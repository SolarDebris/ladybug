/* t_mpu: the Cortex-R52's EL1 MPU (PMSAv8-32) against QEMU's (PLAN.md M33
 * FT-2 stage 3), from SVC mode. Each probe is a read, a write or a call
 * into a two-instruction routine, reported as the value or the abort's
 * DFSR/DFAR (IFSR/IFAR): always the long format, a level-0 permission
 * fault. Regions through PRSELR/PRBAR/PRLAR and the numbered PRBARn/
 * PRLARn; AP at EL1 and for LDRT/STRT (EL0); XN; overlapping regions;
 * the background (SCTLR.BR) and no region without it; WXN and UWXN;
 * alignment (SCTLR.A); the address translation operations into PAR with
 * MAIR's attributes; PRSELR past the last region. Built as ARM (t_mpu)
 * and as Thumb (t_mpu_t). */
#include "rt.h"

#define N "t_mpu"
#define PROG  0x20000000u   /* the program, its data and stacks */
#define AREA  0x28000000u   /* the test regions' DDR, unused otherwise */
#define UART  0xe7c00000u
extern char _etext[];

/* Region n: base..limit (64-byte granules), AP, XN, AttrIndx, enabled --
 * disabled while it changes, or its old limit and new base could overlap
 * the program's region (a fault). */
static void region(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 attr, u32 en) {
    MCR(0, 6, 2, 1, n);
    MCR(0, 6, 3, 1, 0);
    MCR(0, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(0, 6, 3, 1, (limit & ~0x3fu) | (attr << 1) | en);
}

static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rdt(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldrt %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wrt(u32 a, u32 v) { __asm__ volatile("strt %0, [%1]" :: "r"(v), "r"(a) : "memory"); }

/* Call the routine at `a` (ARM: mov r0, #1; bx lr): 1 if it ran, 0 if its
 * fetch aborted (the hook resumes at the label, r0 still 0). */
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

static u32 last_d, last_p;
/* A probe's result: the value, or the fault registers (and a count). */
static void probe(const char *l, u32 v) {
    if (n_dabt != last_d || n_pabt != last_p) {
        report(N, l, 0xfa000000u | (n_dabt != last_d ? 0xd00000u : 0xe00000u));
        report(N, "fsr", last_fsr);
        report(N, "far", last_far);
        last_d = n_dabt;
        last_p = n_pabt;
    } else {
        report(N, l, v);
    }
}

static void sctlr(u32 set, u32 clr) {
    u32 v = MRC(0, 1, 0, 0);
    MCR(0, 1, 0, 0, (v | set) & ~clr);
}

static u32 ats(u32 op2, u32 a) {
    switch (op2) {
    case 0: MCR(0, 7, 8, 0, a); break;
    case 1: MCR(0, 7, 8, 1, a); break;
    case 2: MCR(0, 7, 8, 2, a); break;
    default: MCR(0, 7, 8, 3, a); break;
    }
    return MRC(0, 7, 4, 0);
}

int main(void) {
    report(N, "mpuir", MRC(0, 0, 0, 4));
    /* The program: its text read-only (region 0, so WXN leaves it
     * executable), its data and stacks read/write and XN (14); the UART
     * (15). */
    region(0, PROG, (u32)_etext - 1, 2, 0, 0, 1);
    region(14, (u32)_etext, PROG + 0x00ffffffu, 0, 1, 0, 1);
    region(15, UART, UART + 0xfffu, 0, 1, 0, 1);
    wr(AREA, 0x11111111u);
    wr(AREA + 0x1000, 0x22222222u);
    code_at(AREA + 0x2000);
    sctlr(1u << 0, 0);                         /* M, no BR */
    report(N, "sctlr", MRC(0, 1, 0, 0));
    /* No region, no background: every access refused. */
    probe("nobg rd", rd(AREA));
    probe("nobg wr", (wr(AREA, 5), 0));
    probe("nobg ex", ex(AREA + 0x2000));
    /* A read-only region (AP 2) with XN; then read/write (AP 0). */
    region(1, AREA, AREA + 0x1fffu, 2, 1, 0, 1);
    probe("ro rd", rd(AREA));
    probe("ro wr", (wr(AREA, 6), 0));
    probe("ro rdt", rdt(AREA));
    region(2, AREA + 0x2000, AREA + 0x2fffu, 0, 0, 0, 1);
    probe("x ex", ex(AREA + 0x2000));
    probe("x rdt", rdt(AREA + 0x2000));
    probe("x wrt", (wrt(AREA + 0x2004, 0xe12fff1eu), 0));
    probe("xn ex", ex(AREA));
    /* AP 1 and 3: EL0 too. */
    region(1, AREA, AREA + 0x1fffu, 1, 1, 0, 1);
    probe("ap1 rdt", rdt(AREA + 0x1000));
    probe("ap1 wrt", (wrt(AREA + 0x1000, 0x33333333u), 0));
    region(1, AREA, AREA + 0x1fffu, 3, 1, 0, 1);
    probe("ap3 rdt", rdt(AREA + 0x1000));
    probe("ap3 wrt", (wrt(AREA + 0x1000, 0x44444444u), 0));
    probe("ap3 wr", (wr(AREA + 0x1000, 0x44444444u), 0));
    /* Overlap: two regions match -- a fault whatever both allow. */
    region(3, AREA + 0x1000, AREA + 0x10ffu, 1, 0, 0, 1);
    probe("ovl rd", rd(AREA + 0x1004));
    probe("ovl near", rd(AREA + 0x1100));
    region(3, 0, 0, 0, 0, 0, 0);
    /* 64-byte granules: a region of one granule. */
    region(4, AREA + 0x3000, AREA + 0x3000, 0, 1, 0, 1);
    probe("g in", rd(AREA + 0x303c));
    probe("g out", rd(AREA + 0x3040));
    region(4, 0, 0, 0, 0, 0, 0);
    /* The background: privileged only, the default map's XN above 2 GiB. */
    sctlr(1u << 17, 0);
    probe("bg rd", rd(AREA + 0x8000));
    probe("bg rdt", rdt(AREA + 0x8000));
    sctlr(0, 1u << 17);
    /* WXN: a writable region is never executable; UWXN: AP 1 not at EL1. */
    region(2, AREA + 0x2000, AREA + 0x2fffu, 0, 0, 0, 1);
    sctlr(1u << 19, 0);
    probe("wxn ex", ex(AREA + 0x2000));
    sctlr(0, 1u << 19);
    region(2, AREA + 0x2000, AREA + 0x2fffu, 1, 0, 0, 1);
    sctlr(1u << 20, 0);
    probe("uwxn ex", ex(AREA + 0x2000));
    sctlr(0, 1u << 20);
    probe("ex", ex(AREA + 0x2000));
    /* Alignment: SCTLR.A. */
    sctlr(1u << 1, 0);
    probe("align", rd(AREA + 0x2002));
    sctlr(0, 1u << 1);
    probe("unal", rd(AREA + 0x1002) & 0);
    /* PRBAR7/PRLAR7 by number (c6, c11, 4/5) and through PRSELR. */
    MCR(0, 6, 11, 4, AREA + 0x4000);
    MCR(0, 6, 11, 5, (AREA + 0x4fc0) | 1);
    MCR(0, 6, 2, 1, 7);
    report(N, "prbar7", MRC(0, 6, 3, 0));
    report(N, "prlar7", MRC(0, 6, 3, 1));
    report(N, "prlar7n", MRC(0, 6, 11, 5));
    probe("r7 rd", rd(AREA + 0x4ffc));
    /* PRSELR past the last region: ignored. */
    MCR(0, 6, 2, 1, 20);
    report(N, "prselr", MRC(0, 6, 2, 1));
    /* The address translation operations: PAR (long format), MAIR's
     * attributes of the region's AttrIndx, SH from PRLAR bits 4:3. */
    MCR(0, 10, 2, 0, 0x04ff44aau);           /* MAIR0 */
    MCR(0, 10, 2, 1, 0x0000ffbbu);           /* MAIR1: AttrIndx 5 Normal write-back */
    region(5, AREA + 0x5000, AREA + 0x5fffu, 2, 0, 5, 1);
    region(6, AREA + 0x6000, AREA + 0x6fffu, 0, 0, 1, 1);
    report(N, "par cpr", ats(0, AREA + 0x5010));
    report(N, "par cpw", ats(1, AREA + 0x5010));
    report(N, "par cur", ats(2, AREA + 0x5010));
    report(N, "par 6", ats(0, AREA + 0x6010));
    report(N, "par none", ats(0, AREA + 0x9010));
    /* The MPU off: the default map again. */
    sctlr(0, 1u << 0);
    probe("off rd", rd(AREA + 0x9000) & 0);
    report(N, "par off", ats(0, AREA + 0x9010));
    report(N, "faults", (n_dabt << 16) | n_pabt);
    return 0;
}
