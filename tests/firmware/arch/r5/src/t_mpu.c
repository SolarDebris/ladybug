/* t_mpu: the Cortex-R5's PMSAv7 MPU against QEMU's (PLAN.md M33 FT-2).
 * Every probe is a read, a write or a call into a two-instruction routine;
 * what it reports is the value, or the abort's status and address
 * (DFSR/DFAR, IFSR/IFAR). The default map with the MPU off (its
 * execute-never above 0x80000000, the high vectors' exception), regions
 * and their priority, subregions, AP and XN, the background region with
 * SCTLR.BR, the disabled, misaligned and empty regions, User mode and
 * LDRT/STRT, alignment faults, and ATS1Cxx into PAR. Built as ARM
 * (t_mpu) and as Thumb (t_mpu_t). */
#include "rt.h"

#define AREA 0x00800000u    /* the test regions' DDR, unused otherwise */
#define OCM  0xfffc0000u
#define HIGH 0x80000000u    /* no memory: only the fetch's permission */

static void region(u32 n, u32 base, u32 sizef, u32 srd, u32 ap, u32 xn, u32 en) {
    __asm__ volatile("mcr p15, 0, %0, c6, c2, 0" :: "r"(n));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 0" :: "r"(base));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 4" :: "r"((xn << 12) | (ap << 8) | 0x0bu));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 2\n\tisb" :: "r"((srd << 8) | (sizef << 1) | en) : "memory");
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
}

/* One probe, and what came of it. */
static void P(const char *l, char kind, u32 a) {
    u32 d0 = n_dabt, p0 = n_pabt, v = 0;
    switch (kind) {
    case 'r': v = rd(a); break;
    case 'w': wr(a, 0x5a5a0000u | (a & 0xffffu)); break;
    case 'R': v = rdt(a); break;
    case 'W': wrt(a, 0xa5a50000u | (a & 0xffffu)); break;
    default: v = ex(a); break;
    }
    if (n_dabt != d0) {
        report(l, "dabt fsr", last_fsr);
        report(l, "dabt far", last_far);
    } else if (n_pabt != p0) {
        report(l, "pabt fsr", last_fsr);
        report(l, "pabt far", last_far);
    } else report(l, "ok", v);
}

static void ats(const char *l, u32 op2, u32 a) {
    u32 par;
    switch (op2) {
    case 0: __asm__ volatile("mcr p15, 0, %0, c7, c8, 0\n\tisb" :: "r"(a)); break;
    case 1: __asm__ volatile("mcr p15, 0, %0, c7, c8, 1\n\tisb" :: "r"(a)); break;
    case 2: __asm__ volatile("mcr p15, 0, %0, c7, c8, 2\n\tisb" :: "r"(a)); break;
    default: __asm__ volatile("mcr p15, 0, %0, c7, c8, 3\n\tisb" :: "r"(a)); break;
    }
    __asm__ volatile("mrc p15, 0, %0, c7, c4, 0" : "=r"(par));
    report(l, "par", par);
}

/* User mode, on the System stack: the function runs, then SVC brings the
 * core back to SVC mode after it. */
static void (*volatile user_fn)(void);
void svc_c(u32 *f) { f[F_SPSR] = (f[F_SPSR] & ~0x1fu) | 0x13u; }
static void run_user(void (*fn)(void)) {
    user_fn = fn;
    __asm__ volatile(
        "cps #0x1f\n\t"
        "cps #0x10\n\t"
        "movw r0, #:lower16:user_fn\n\t"
        "movt r0, #:upper16:user_fn\n\t"
        "ldr r0, [r0]\n\t"
        "blx r0\n\t"
        "svc #1"
        ::: "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
}

static void user_probes(void) {
    P("usr ro4", 'r', AREA);              /* privileged read-only: none */
    P("usr ovl", 'w', AREA + 0x800);      /* region 6 inside 4: full */
    P("usr sub", 'r', AREA + 0x4000);     /* RO for all */
    P("usr sub", 'w', AREA + 0x4000);
    P("usr srd", 'w', AREA + 0x4400);     /* disabled subregion: region 0 */
    P("usr bg", 'r', 0x08000000u);        /* no background for User */
    P("usr xn", 'x', AREA + 0x5000);
    P("usr x", 'x', AREA + 0x3000);
}

int main(void) {
    u32 s = rd_sctlr();
    /* Code to call: in DDR, in the OCM, and in regions to come. */
    code_at(AREA + 0x3000);
    code_at(AREA + 0x5000);
    code_at(0x08000000u);
    code_at(OCM);

    /* The MPU off: the default map. */
    P("off ddr", 'x', AREA + 0x3000);
    P("off high", 'x', HIGH);
    P("off ocm", 'x', OCM);
    wr_sctlr(s | 0x2000u);                /* V: 0xf0000000 up executable */
    P("off ocmv", 'x', OCM);
    wr_sctlr(s);
    P("off rd", 'r', OCM);

    /* Regions: 0 the DDR's first 128 MiB, full access; 1 the UART;
     * 4 a privileged read-only, execute-never page; 6 a full 256 bytes
     * over it; 3 8 KiB read-only with two subregions disabled; 7 no
     * access; 8 the reserved AP 7; 9 disabled; 10 misaligned; 11 no size. */
    region(0, 0x00000000u, 26, 0, 3, 0, 1);
    region(1, 0xff000000u, 23, 0, 3, 1, 1);
    region(3, AREA + 0x4000, 12, 0x06, 6, 0, 1);
    region(4, AREA, 11, 0, 5, 1, 1);
    region(5, AREA + 0x5000, 11, 0, 3, 1, 1);
    region(6, AREA + 0x800, 7, 0, 3, 0, 1);
    region(7, AREA + 0x6000, 9, 0, 0, 0, 1);
    region(8, AREA + 0x7000, 9, 0, 7, 0, 1);
    region(9, AREA + 0x8000, 9, 0, 0, 0, 0);
    region(10, AREA + 0x9400, 11, 0, 0, 0, 1);
    region(11, AREA + 0xa000, 0, 0, 0, 0, 1);
    wr_sctlr(s | 1u);
    report("mpu", "sctlr", rd_sctlr());

    P("ro4", 'r', AREA + 0x10);
    P("ro4", 'w', AREA + 0x10);
    P("ro4", 'x', AREA);
    P("ovl", 'w', AREA + 0x800);
    P("ovl", 'r', AREA + 0x8fc);
    P("ovl end", 'w', AREA + 0x900);
    P("sub0", 'w', AREA + 0x4000);
    P("sub1", 'w', AREA + 0x4400);
    P("sub2", 'w', AREA + 0x4800);
    P("sub3", 'w', AREA + 0x4c00);
    P("sub3", 'r', AREA + 0x4c00);
    P("xn", 'x', AREA + 0x5000);
    P("x", 'x', AREA + 0x3000);
    P("none", 'r', AREA + 0x6000);
    P("none", 'w', AREA + 0x6004);
    P("ap7", 'r', AREA + 0x7000);
    P("off", 'w', AREA + 0x8000);
    P("misal", 'w', AREA + 0x9400);
    P("size0", 'w', AREA + 0xa000);
    P("bg", 'r', 0x08000000u);            /* outside every region */
    P("bg", 'w', 0x08000008u);
    P("bg", 'x', 0x08000000u);
    P("bg high", 'x', HIGH);
    wr_sctlr(s | 1u | (1u << 17));        /* BR: the background map */
    P("br", 'r', 0x08000000u);
    P("br", 'w', 0x08000008u);
    P("br", 'x', 0x08000000u);
    P("br high", 'x', HIGH);
    P("br ocm", 'x', OCM);
    P("ldrt ro4", 'R', AREA + 0x10);      /* unprivileged from PL1 */
    P("strt ovl", 'W', AREA + 0x800);
    P("ldrt br", 'R', 0x08000000u);
    ats("ats cpr", 0, AREA + 0x10);
    ats("ats cpw", 1, AREA + 0x10);
    ats("ats cur", 2, AREA + 0x10);
    ats("ats cuw", 3, AREA + 0x800);
    ats("ats bg", 2, 0x08000000u);
    run_user(user_probes);

    /* Alignment: faults only with SCTLR.A, MPU on or off. */
    P("unal", 'r', AREA + 0x802);
    wr_sctlr(rd_sctlr() | 2u);
    P("align", 'r', AREA + 0x802);
    P("align", 'w', AREA + 0x4001);       /* alignment before permission */
    wr_sctlr(s | 2u);
    P("align off", 'r', AREA + 0x802);
    wr_sctlr(s);

    /* A region changed under a page the fast path has. */
    P("again", 'w', AREA + 0x800);
    wr_sctlr(s | 1u);
    region(6, AREA + 0x800, 7, 0, 6, 0, 1);
    P("again", 'w', AREA + 0x800);
    region(6, AREA + 0x800, 7, 0, 6, 0, 0);
    P("again", 'w', AREA + 0x800);
    wr_sctlr(s);
    report("mpu", "dabts", n_dabt);
    report("mpu", "pabts", n_pabt);
    return 0;
}
