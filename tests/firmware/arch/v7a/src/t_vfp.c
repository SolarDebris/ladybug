/* t_vfp (ARMv7-A, VFPv4-D32 on QEMU virt's Cortex-A15): turning the FPU on
 * the way a kernel does (CPACR, then FPEXC.EN), the ID registers, and
 * single- and double-precision arithmetic, fused multiply-add, compares,
 * conversions (including half precision), D16-D31, and VLDM/VSTM -- with
 * FPSCR's cumulative exception flags folded in after each group. Results
 * are compared as bit patterns, so pass/fail is exact. Built with
 * -mfpu=vfpv4 -mfloat-abi=softfp, so it links with the integer runtime. */
#include "rt.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 fpscr(void) { u32 v; __asm__ volatile("vmrs %0, fpscr" : "=r"(v)); return v; }
static void set_fpscr(u32 v) { __asm__ volatile("vmsr fpscr, %0" :: "r"(v)); }
static u32 fb(float f) { u32 u; __asm__ volatile("vmov %0, %1" : "=r"(u) : "t"(f)); return u; }
static float fo(u32 u) { float f; __asm__ volatile("vmov %0, %1" : "=t"(f) : "r"(u)); return f; }
static void db(double d, u32 *lo, u32 *hi) { __asm__ volatile("vmov %0, %1, %2" : "=r"(*lo), "=r"(*hi) : "w"(d)); }
static double dof(u32 lo, u32 hi) { double d; __asm__ volatile("vmov %0, %1, %2" : "=w"(d) : "r"(lo), "r"(hi)); return d; }
static void md(double d) { u32 lo, hi; db(d, &lo, &hi); m(lo); m(hi); }

static const u32 fv[] = {0x00000000, 0x80000000, 0x3f800000, 0x40000000, 0xbf800000, 0x41200000,
                         0x7f7fffff, 0x00800000, 0x00000001, 0x7f800000, 0xff800000, 0x7fc00000,
                         0x40490fdb, 0xc2f60000, 0x3dcccccd};
static const u32 dv[][2] = {{0, 0}, {0, 0x3ff00000}, {0, 0xc0000000}, {0x54442d18, 0x400921fb},
                            {0xffffffff, 0x7fefffff}, {1, 0}, {0, 0x7ff00000}, {0, 0x7ff80000},
                            {0x9999999a, 0x3fb99999}, {0, 0x80000000}};
#define NF (sizeof fv / sizeof fv[0])
#define ND (sizeof dv / sizeof dv[0])

int main(void) {
    /* CPACR: full access to cp10 and cp11; then FPEXC.EN. */
    u32 cpacr;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(cpacr));
    __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(cpacr | (0xfu << 20)));
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    u32 id;
    __asm__ volatile("vmrs %0, fpsid" : "=r"(id)); report("vfp", "fpsid", id);
    __asm__ volatile("vmrs %0, mvfr0" : "=r"(id)); report("vfp", "mvfr0", id);
    __asm__ volatile("vmrs %0, mvfr1" : "=r"(id)); report("vfp", "mvfr1", id);
    __asm__ volatile("vmrs %0, fpexc" : "=r"(id)); report("vfp", "fpexc", id);

    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < NF; i++) for (u32 j = 0; j < NF; j++) {
        float a = fo(fv[i]), b = fo(fv[j]), r;
        __asm__ volatile("vadd.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vsub.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vmul.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vdiv.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vnmul.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        r = fo(0x3f000000);
        __asm__ volatile("vmla.f32 %0, %1, %2" : "+t"(r) : "t"(a), "t"(b)); m(fb(r));
        r = fo(0x3f000000);
        __asm__ volatile("vfma.f32 %0, %1, %2" : "+t"(r) : "t"(a), "t"(b)); m(fb(r));
        r = fo(0xbf000000);
        __asm__ volatile("vfnms.f32 %0, %1, %2" : "+t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vcmpe.f32 %0, %1" :: "t"(a), "t"(b)); m(fpscr() & 0xf0000000u);
    }
    m(fpscr());
    report("vfp", "single", h);

    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < ND; i++) for (u32 j = 0; j < ND; j++) {
        double a = dof(dv[i][0], dv[i][1]), b = dof(dv[j][0], dv[j][1]), r;
        __asm__ volatile("vadd.f64 %P0, %P1, %P2" : "=w"(r) : "w"(a), "w"(b)); md(r);
        __asm__ volatile("vmul.f64 %P0, %P1, %P2" : "=w"(r) : "w"(a), "w"(b)); md(r);
        __asm__ volatile("vdiv.f64 %P0, %P1, %P2" : "=w"(r) : "w"(a), "w"(b)); md(r);
        r = dof(0, 0x3fe00000);
        __asm__ volatile("vfms.f64 %P0, %P1, %P2" : "+w"(r) : "w"(a), "w"(b)); md(r);
        __asm__ volatile("vcmp.f64 %P0, %P1" :: "w"(a), "w"(b)); m(fpscr() & 0xf0000000u);
    }
    for (u32 i = 0; i < ND; i++) {
        double a = dof(dv[i][0], dv[i][1]), r;
        __asm__ volatile("vsqrt.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
        __asm__ volatile("vabs.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
    }
    m(fpscr());
    report("vfp", "double", h);

    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), r;
        double d;
        __asm__ volatile("vcvt.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvt.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtr.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvt.f64.f32 %P0, %1" : "=w"(d) : "t"(a)); md(d);
        __asm__ volatile("vcvt.f32.f64 %0, %P1" : "=t"(r) : "w"(d)); m(fb(r));
        __asm__ volatile("vcvtb.f16.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtt.f32.f16 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvt.f32.s32 %0, %1" : "=t"(r) : "t"(fo(fv[i]))); m(fb(r));
        __asm__ volatile("vcvt.s32.f32 %0, %1, #8" : "=t"(r) : "t"(a)); m(fb(r));
    }
    /* Round towards zero and flush-to-zero, then default NaN. */
    set_fpscr(3u << 22 | 1u << 24);
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), r;
        __asm__ volatile("vmul.f32 %0, %1, %1" : "=t"(r) : "t"(a)); m(fb(r));
    }
    set_fpscr(1u << 25);
    __asm__ volatile("vadd.f32 %0, %1, %1" : "=t"(id) : "t"(fo(0x7f800001))); m(id);
    m(fpscr());
    report("vfp", "convert", h);

    /* D16-D31, VMOV immediates, and VLDM/VSTM of D registers. */
    h = 0;
    static u32 buf[24] __attribute__((aligned(8)));
    for (u32 i = 0; i < 24; i++) buf[i] = 0x01010101u * (i + 1);
    __asm__ volatile(
        "vldmia %0, {d16-d23}\n\t"
        "vmov.f64 d24, #1.5\n\t"
        "vadd.f64 d16, d16, d24\n\t"
        "vmov.f64 d31, d17\n\t"
        "vmov.f32 s0, #-2.0\n\t"
        "vmov r1, s0\n\t"
        "str r1, [%0, #60]\n\t"
        "mov r2, %0\n\t"
        "vstmdb r2!, {d29-d31}\n\t"
        "vstmia %0, {d16-d23}\n\t"
        :: "r"(buf + 6) : "r1", "r2", "memory", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24",
           "d29", "d30", "d31", "s0");
    for (u32 i = 0; i < 24; i++) m(buf[i]);
    report("vfp", "regs", h);
    return 0;
}
