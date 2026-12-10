/* t_vfp: the Cortex-R5F's VFPv3-D16 against QEMU's (PLAN.md M33 FT-2).
 * CPACR as reset and as written (ASEDIS and D32DIS read as one), VFP
 * disabled until FPEXC.EN, the ID registers, single- and double-precision
 * arithmetic, compares and conversions with FPSCR's flags folded in, and
 * what the R5F has not got: D16-D31, fused multiply-add and the half-
 * precision conversions (MVFR1's fields zero), Advanced SIMD -- each an
 * UNDEFINED instruction. Results are bit patterns, so exact. */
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

static u32 cpacr(void) { u32 v; __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(v)); return v; }
static void set_cpacr(u32 v) { __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(v)); }

/* One instruction that may be UNDEFINED: whether it was. */
#define PROBE(name, enc) do { \
    u32 u0 = n_undef; \
    __asm__ volatile(".inst " #enc ::: "memory"); \
    report("undef", name, n_undef - u0); \
} while (0)

int main(void) {
    report("vfp", "cpacr", cpacr());
    PROBE("vfp off", 0xeeb70a00);          /* vmov.f32 s0, #1.0 */
    set_cpacr(0xffffffffu);
    report("vfp", "cpacr all", cpacr());
    set_cpacr(0);
    report("vfp", "cpacr none", cpacr());
    set_cpacr(0xfu << 20);
    report("vfp", "cpacr cp10", cpacr());
    PROBE("fpexc off", 0xeeb70a00);
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    u32 id;
    __asm__ volatile("vmrs %0, fpsid" : "=r"(id)); report("vfp", "fpsid", id);
    __asm__ volatile("vmrs %0, mvfr0" : "=r"(id)); report("vfp", "mvfr0", id);
    __asm__ volatile("vmrs %0, mvfr1" : "=r"(id)); report("vfp", "mvfr1", id);
    __asm__ volatile("vmrs %0, fpexc" : "=r"(id)); report("vfp", "fpexc", id);
    PROBE("vmov imm", 0xeeb70a00);
    PROBE("vldr d16", 0xeddd0b00);         /* vldr d16, [sp] */
    PROBE("vmov d16", 0xec410b30);         /* vmov d16, r0, r1 */
    PROBE("vfma", 0xeea00a81);             /* vfma.f32 s0, s1, s2 */
    PROBE("vfma.f64", 0xeea00b01);         /* vfma.f64 d0, d0, d1 */
    PROBE("vcvtb f16", 0xeeb20a60);        /* vcvtb.f32.f16 s0, s1 */
    PROBE("vcvtb to16", 0xeeb30a60);       /* vcvtb.f16.f32 s0, s1 */
    PROBE("vadd.i32", 0xf2200840);         /* vadd.i32 d0, d0, d0 */
    PROBE("vdup", 0xee800b10);             /* vdup.32 d0, r0 */
    PROBE("vmov scalar", 0xee000b10);      /* vmov.32 d0[0], r0 */
    PROBE("vld1", 0xf42d070f);             /* vld1.8 {d0}, [sp] */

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
        r = fo(0xbf000000);
        __asm__ volatile("vnmls.f32 %0, %1, %2" : "+t"(r) : "t"(a), "t"(b)); m(fb(r));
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
        __asm__ volatile("vmls.f64 %P0, %P1, %P2" : "+w"(r) : "w"(a), "w"(b)); md(r);
        __asm__ volatile("vcmp.f64 %P0, %P1" :: "w"(a), "w"(b)); m(fpscr() & 0xf0000000u);
    }
    m(fpscr());
    report("vfp", "double", h);

    h = 0;
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), r;
        double d;
        set_fpscr(0);
        __asm__ volatile("vsqrt.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvt.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtr.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvt.f64.f32 %P0, %1" : "=w"(d) : "t"(a)); md(d);
        r = a;
        __asm__ volatile("vcvt.s32.f32 %0, %0, #16" : "+t"(r)); m(fb(r));
        __asm__ volatile("vcvt.f32.u16 %0, %0, #4" : "+t"(r)); m(fb(r));
        m(fpscr());
    }
    for (u32 i = 0; i < ND; i++) {
        double a = dof(dv[i][0], dv[i][1]), r;
        float f;
        set_fpscr(0x00c00000u);             /* round toward zero */
        __asm__ volatile("vsqrt.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
        __asm__ volatile("vcvt.f32.f64 %0, %P1" : "=t"(f) : "w"(a)); m(fb(f));
        __asm__ volatile("vcvtr.s32.f64 %0, %P1" : "=t"(f) : "w"(a)); m(fb(f));
        m(fpscr());
    }
    /* Flush-to-zero and default NaN. */
    set_fpscr(0x03000000u);
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), b = fo(0x00400000), r;
        __asm__ volatile("vadd.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
    }
    m(fpscr());
    report("vfp", "convert", h);

    /* VLDM/VSTM over d0-d15. */
    static u32 buf[32];
    for (u32 i = 0; i < 32; i++) buf[i] = i * 0x01010101u;
    __asm__ volatile("vldmia %0, {d0-d15}\n\tvstmdb %1!, {d8-d15}" :: "r"(buf), "r"(&buf[32]) : "memory");
    h = 0;
    for (u32 i = 0; i < 32; i++) m(buf[i]);
    report("vfp", "vldm", h);
    report("undef", "count", n_undef);
    return 0;
}
