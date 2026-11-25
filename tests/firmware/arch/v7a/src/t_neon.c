/* t_neon (ARMv7-A, Advanced SIMD on QEMU virt's Cortex-A15): every class of
 * NEON data-processing instruction -- three registers of the same and of
 * different lengths, two registers and a scalar, shifts by immediate, the
 * two-register miscellaneous group, VEXT/VTBL/VTBX/VDUP, the modified
 * immediates and the core-register transfers, VLDR from a literal -- then
 * the element and structure loads and stores with each writeback form.
 *
 * Each data-processing instruction runs on every pair from a pool of edge
 * vectors (integer extremes, float specials, small table indices) and is
 * reported as one hash of q0-q1 and q8-q11 after it, with FPSCR folded in
 * (QC, and the float flags Advanced SIMD accumulates). The harness moves
 * the registers with VLDM/VSTM, which t_vfp already checks, so a wrong
 * NEON load cannot hide a wrong operation. FPSCR is set to round towards
 * +inf without flush-to-zero first, which Advanced SIMD must ignore.
 *
 * Built twice: -marm (t_neon) and -mthumb (t_neon_t, the T32 encodings). */
#include "rt.h"

static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 fpscr(void) { u32 v; __asm__ volatile("vmrs %0, fpscr" : "=r"(v)); return v; }
static void set_fpscr(u32 v) { __asm__ volatile("vmsr fpscr, %0" :: "r"(v)); }

#ifdef __thumb__
#define NAME "neon_t"
#else
#define NAME "neon"
#endif

/* Lanes chosen to hit every size's extremes and the float specials. */
static const u32 pool[][4] __attribute__((aligned(16))) = {
    {0x00000000, 0x00000000, 0x00000000, 0x00000000},
    {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
    {0x7f7f7f7f, 0x80808080, 0x7fff8000, 0x80007fff},
    {0x7fffffff, 0x80000000, 0x00000001, 0xfffffffe},
    {0x3f800000, 0xbf800000, 0x40490fdb, 0xc2f60000},       /* 1, -1, pi, -123 */
    {0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001},       /* inf, -inf, qNaN, sNaN */
    {0x00000001, 0x807fffff, 0x7f7fffff, 0x00800000},       /* denormals, max, min normal */
    {0x03020100, 0x07060504, 0x1f1a0d08, 0x2a19ff10},       /* table indices */
    {0x12345678, 0x9abcdef0, 0x0fedcba9, 0x87654321},
    {0x00010002, 0xfffe8001, 0x00400003, 0x4b000001},
};
#define NP (sizeof pool / sizeof pool[0])

static u32 out[24] __attribute__((aligned(16)));

/* q8 = A, q9 = B, q10 = C, q11 = D, q0 = B, q1 = A (for the scalar forms,
 * whose Dm is d0-d7 at 16 bits); `ins` may use and write any of them. */
#define T(ins) do {                                                              \
    h = 0;                                                                       \
    for (u32 i = 0; i < NP; i++) for (u32 j = 0; j < NP; j++) {                  \
        set_fpscr(0x00400000u);                                                  \
        __asm__ volatile(                                                        \
            "vldmia %0, {d16-d17}\n\t"                                           \
            "vldmia %1, {d18-d19}\n\t"                                           \
            "vldmia %2, {d20-d21}\n\t"                                           \
            "vldmia %3, {d22-d23}\n\t"                                           \
            "vldmia %1, {d0-d1}\n\t"                                             \
            "vldmia %0, {d2-d3}\n\t"                                             \
            ins "\n\t"                                                           \
            "vstmia %4, {d16-d23}\n\t"                                           \
            "vstmia %5, {d0-d3}\n\t"                                             \
            :: "r"(pool[i]), "r"(pool[j]), "r"(pool[(i + j + 1) % NP]),          \
               "r"(pool[(3 * i + j) % NP]), "r"(out), "r"(out + 16)              \
            : "memory", "d0", "d1", "d2", "d3", "d16", "d17", "d18", "d19",      \
              "d20", "d21", "d22", "d23");                                       \
        for (u32 k = 0; k < 24; k++) m(out[k]);                                  \
        m(fpscr());                                                              \
    }                                                                            \
    report(NAME, ins, h);                                                        \
} while (0)

static void three_same(void) {
    T("vadd.i8 q10, q8, q9");      T("vadd.i16 q10, q8, q9");    T("vadd.i32 d20, d16, d18");
    T("vadd.i64 q10, q8, q9");     T("vsub.i8 d20, d16, d19");   T("vsub.i64 q10, q8, q9");
    T("vqadd.s8 q10, q8, q9");     T("vqadd.u16 q10, q8, q9");   T("vqadd.s32 q10, q8, q9");
    T("vqadd.u64 q10, q8, q9");    T("vqsub.u8 q10, q8, q9");    T("vqsub.s64 q10, q8, q9");
    T("vhadd.s8 q10, q8, q9");     T("vhadd.u32 q10, q8, q9");   T("vhsub.u16 q10, q8, q9");
    T("vrhadd.u8 q10, q8, q9");    T("vrhadd.s32 q10, q8, q9");
    T("vand q10, q8, q9");         T("vbic q10, q8, q9");        T("vorr q10, q8, q9");
    T("vorn q10, q8, q9");         T("veor q10, q8, q9");        T("vmov q10, q9");
    T("vbsl q10, q8, q9");         T("vbit q10, q8, q9");        T("vbif d20, d16, d18");
    T("vcgt.s8 q10, q8, q9");      T("vcgt.u16 q10, q8, q9");    T("vcge.s32 q10, q8, q9");
    T("vcge.u8 q10, q8, q9");      T("vceq.i16 q10, q8, q9");    T("vtst.32 q10, q8, q9");
    T("vshl.s8 q10, q8, q9");      T("vshl.u32 q10, q8, q9");    T("vshl.s64 q10, q8, q9");
    T("vqshl.s16 q10, q8, q9");    T("vqshl.u8 q10, q8, q9");    T("vqshl.u64 q10, q8, q9");
    T("vrshl.s32 q10, q8, q9");    T("vrshl.u64 q10, q8, q9");   T("vrshl.u8 q10, q8, q9");
    T("vqrshl.s8 q10, q8, q9");    T("vqrshl.u16 q10, q8, q9");  T("vqrshl.s64 q10, q8, q9");
    T("vmax.s8 q10, q8, q9");      T("vmax.u32 q10, q8, q9");    T("vmin.u16 q10, q8, q9");
    T("vmin.s32 q10, q8, q9");     T("vabd.s8 q10, q8, q9");     T("vabd.u16 q10, q8, q9");
    T("vaba.u32 q10, q8, q9");     T("vaba.s8 q10, q8, q9");
    T("vmul.i8 q10, q8, q9");      T("vmul.i16 q10, q8, q9");    T("vmul.i32 q10, q8, q9");
    T("vmul.p8 q10, q8, q9");      T("vmla.i16 q10, q8, q9");    T("vmls.i32 q10, q8, q9");
    T("vqdmulh.s16 q10, q8, q9");  T("vqdmulh.s32 q10, q8, q9");
    T("vqrdmulh.s16 q10, q8, q9"); T("vqrdmulh.s32 q10, q8, q9");
    T("vpadd.i8 d20, d16, d18");   T("vpadd.i16 d20, d16, d19"); T("vpadd.i32 d20, d17, d18");
    T("vpmax.s16 d20, d16, d18");  T("vpmax.u8 d20, d16, d18");  T("vpmin.u8 d20, d16, d18");
    T("vpmin.s32 d20, d16, d18");
}

static void three_same_f(void) {
    T("vadd.f32 q10, q8, q9");     T("vsub.f32 q10, q8, q9");    T("vmul.f32 q10, q8, q9");
    T("vmla.f32 q10, q8, q9");     T("vmls.f32 q10, q8, q9");    T("vfma.f32 q10, q8, q9");
    T("vfms.f32 q10, q8, q9");     T("vabd.f32 q10, q8, q9");    T("vpadd.f32 d20, d16, d18");
    T("vmax.f32 q10, q8, q9");     T("vmin.f32 q10, q8, q9");    T("vpmax.f32 d20, d16, d18");
    T("vpmin.f32 d20, d16, d18");  T("vceq.f32 q10, q8, q9");    T("vcge.f32 q10, q8, q9");
    T("vcgt.f32 q10, q8, q9");     T("vacge.f32 q10, q8, q9");   T("vacgt.f32 q10, q8, q9");
    T("vrecps.f32 q10, q8, q9");   T("vrsqrts.f32 q10, q8, q9");
}

static void three_diff(void) {
    T("vaddl.s8 q10, d16, d18");   T("vaddl.u32 q10, d16, d19"); T("vaddw.u16 q10, q8, d18");
    T("vaddw.s32 q10, q8, d19");   T("vsubl.u8 q10, d16, d18");  T("vsubl.s16 q10, d17, d18");
    T("vsubw.s8 q10, q8, d18");    T("vsubw.u32 q10, q8, d18");
    T("vaddhn.i16 d20, q8, q9");   T("vraddhn.i32 d20, q8, q9"); T("vsubhn.i64 d20, q8, q9");
    T("vrsubhn.i16 d21, q8, q9");
    T("vabal.u8 q10, d16, d18");   T("vabal.s32 q10, d16, d18"); T("vabdl.s16 q10, d16, d18");
    T("vabdl.u8 q10, d17, d19");
    T("vmlal.s8 q10, d16, d18");   T("vmlal.u32 q10, d16, d18"); T("vmlsl.u16 q10, d16, d18");
    T("vmlsl.s32 q10, d17, d19");
    T("vqdmlal.s16 q10, d16, d18"); T("vqdmlal.s32 q10, d16, d18");
    T("vqdmlsl.s16 q10, d16, d18"); T("vqdmlsl.s32 q10, d17, d19");
    T("vmull.u8 q10, d16, d18");   T("vmull.s16 q10, d16, d18"); T("vmull.s32 q10, d16, d19");
    T("vmull.u32 q10, d17, d18");  T("vmull.p8 q10, d16, d18");
    T("vqdmull.s16 q10, d16, d18"); T("vqdmull.s32 q10, d17, d19");
}

static void scalar(void) {
    T("vmul.i16 q10, q8, d1[2]");  T("vmul.i32 d20, d16, d1[1]");
    T("vmul.f32 q10, q8, d0[1]");  T("vmla.i16 q10, q8, d0[3]");  T("vmla.f32 q10, q8, d1[0]");
    T("vmls.i32 q10, q8, d1[1]");  T("vmls.f32 d20, d16, d0[0]");
    T("vmull.s16 q10, d16, d1[3]"); T("vmull.u32 q10, d17, d0[1]");
    T("vmlal.u16 q10, d16, d0[1]"); T("vmlal.s32 q10, d16, d1[0]");
    T("vmlsl.s16 q10, d16, d1[1]"); T("vmlsl.u32 q10, d17, d0[0]");
    T("vqdmulh.s16 q10, q8, d1[1]"); T("vqdmulh.s32 q10, q8, d0[1]");
    T("vqrdmulh.s16 q10, q8, d0[2]"); T("vqrdmulh.s32 q10, q8, d1[0]");
    T("vqdmull.s16 q10, d16, d0[0]"); T("vqdmull.s32 q10, d16, d1[1]");
    T("vqdmlal.s16 q10, d16, d1[3]"); T("vqdmlal.s32 q10, d16, d0[0]");
    T("vqdmlsl.s16 q10, d17, d0[1]"); T("vqdmlsl.s32 q10, d17, d1[1]");
}

static void shift_imm(void) {
    T("vshr.s8 q10, q8, #3");      T("vshr.u16 q10, q8, #16");   T("vshr.s32 q10, q8, #31");
    T("vshr.u64 q10, q8, #63");    T("vshr.s64 q10, q8, #1");
    T("vsra.u16 q10, q8, #5");     T("vsra.s64 q10, q8, #40");
    T("vrshr.s32 q10, q8, #7");    T("vrshr.u8 q10, q8, #8");    T("vrshr.u64 q10, q8, #64");
    T("vrsra.u8 q10, q8, #1");     T("vrsra.s16 q10, q8, #9");
    T("vsri.32 q10, q8, #9");      T("vsri.8 q10, q8, #8");      T("vsri.64 q10, q8, #33");
    T("vshl.i16 q10, q8, #4");     T("vshl.i64 q10, q8, #63");   T("vsli.8 q10, q8, #2");
    T("vsli.32 q10, q8, #0");      T("vsli.64 q10, q8, #17");
    T("vqshl.s32 q10, q8, #5");    T("vqshl.u16 q10, q8, #15");  T("vqshl.s64 q10, q8, #3");
    T("vqshlu.s8 q10, q8, #3");    T("vqshlu.s64 q10, q8, #2");
    T("vshrn.i32 d20, q8, #7");    T("vshrn.i16 d20, q8, #8");   T("vrshrn.i64 d20, q8, #13");
    T("vqshrn.s16 d20, q8, #3");   T("vqshrn.u64 d20, q8, #32"); T("vqrshrn.u32 d20, q8, #9");
    T("vqrshrn.s16 d20, q8, #1");  T("vqshrun.s64 d20, q8, #17"); T("vqshrun.s32 d20, q8, #4");
    T("vqrshrun.s16 d20, q8, #2");
    T("vshll.s16 q10, d16, #3");   T("vshll.u8 q10, d17, #7");   T("vmovl.s8 q10, d16");
    T("vmovl.u32 q10, d17");       T("vshll.i8 q10, d16, #8");   T("vshll.i32 q10, d16, #32");
    T("vcvt.s32.f32 q10, q8, #16"); T("vcvt.u32.f32 q10, q8, #1");
    T("vcvt.f32.u32 q10, q8, #8"); T("vcvt.f32.s32 q10, q8, #32");
}

static void two_misc(void) {
    T("vrev16.8 q10, q8");         T("vrev32.8 q10, q8");        T("vrev32.16 q10, q8");
    T("vrev64.8 q10, q8");         T("vrev64.16 d20, d16");      T("vrev64.32 q10, q8");
    T("vpaddl.s8 q10, q8");        T("vpaddl.u16 q10, q8");      T("vpaddl.s32 d20, d16");
    T("vpadal.u8 q10, q8");        T("vpadal.s32 q10, q8");      T("vpadal.s16 d20, d17");
    T("vcls.s8 q10, q8");          T("vcls.s16 q10, q8");        T("vcls.s32 q10, q8");
    T("vclz.i8 q10, q8");          T("vclz.i16 q10, q8");        T("vclz.i32 q10, q8");
    T("vcnt.8 q10, q8");           T("vmvn q10, q8");
    T("vqabs.s8 q10, q8");         T("vqabs.s32 q10, q8");       T("vqneg.s16 q10, q8");
    T("vqneg.s8 q10, q8");         T("vabs.s32 q10, q8");        T("vabs.s8 q10, q8");
    T("vneg.s8 q10, q8");          T("vneg.s16 q10, q8");        T("vabs.f32 q10, q8");
    T("vneg.f32 q10, q8");
    T("vcgt.s8 q10, q8, #0");      T("vcge.s16 q10, q8, #0");    T("vceq.i32 q10, q8, #0");
    T("vcle.s8 q10, q8, #0");      T("vclt.s32 q10, q8, #0");    T("vcgt.f32 q10, q8, #0");
    T("vcge.f32 q10, q8, #0");     T("vceq.f32 q10, q8, #0");    T("vcle.f32 q10, q8, #0");
    T("vclt.f32 q10, q8, #0");
    T("vswp q8, q9");              T("vswp d16, d19");
    T("vtrn.8 q8, q9");            T("vtrn.16 d16, d18");        T("vtrn.32 q8, q9");
    T("vuzp.8 q8, q9");            T("vuzp.16 q8, q9");          T("vuzp.32 q8, q9");
    T("vuzp.8 d16, d18");          T("vuzp.16 d16, d18");
    T("vzip.8 q8, q9");            T("vzip.16 q8, q9");          T("vzip.32 q8, q9");
    T("vzip.8 d16, d18");          T("vzip.16 d16, d18");
    T("vmovn.i16 d20, q8");        T("vmovn.i64 d20, q8");
    T("vqmovn.s32 d20, q8");       T("vqmovn.u16 d20, q8");      T("vqmovn.s64 d20, q8");
    T("vqmovun.s16 d20, q8");      T("vqmovun.s32 d20, q8");
    T("vcvt.f16.f32 d20, q8");     T("vcvt.f32.f16 q10, d16");
    T("vrecpe.u32 q10, q8");       T("vrecpe.f32 q10, q8");
    T("vrsqrte.u32 q10, q8");      T("vrsqrte.f32 q10, q8");
    T("vcvt.s32.f32 q10, q8");     T("vcvt.u32.f32 q10, q8");
    T("vcvt.f32.s32 q10, q8");     T("vcvt.f32.u32 q10, q8");
}

static void misc(void) {
    T("vext.8 q10, q8, q9, #3");   T("vext.8 d20, d16, d18, #7"); T("vext.16 q10, q8, q9, #5");
    T("vext.32 q10, q8, q9, #1");  T("vext.64 q10, q8, q9, #1");
    T("vtbl.8 d20, {d16}, d18");   T("vtbl.8 d20, {d16-d17}, d18");
    T("vtbl.8 d20, {d16-d18}, d19"); T("vtbl.8 d20, {d16-d19}, d0");
    T("vtbx.8 d20, {d16}, d18");   T("vtbx.8 d20, {d16-d17}, d19");
    T("vtbx.8 d20, {d16-d19}, d1");
    T("vdup.8 q10, d16[3]");       T("vdup.16 d20, d17[2]");     T("vdup.32 q10, d16[1]");
    T("vmov.i8 q10, #0xa5");       T("vmov.i16 q10, #0xab00");   T("vmov.i32 q10, #0x5c0000");
    T("vmov.i32 d20, #0x12ffff");  T("vmov.i32 q10, #0x34ff");   T("vmov.i64 q10, #0xff00ff0000ff00ff");
    T("vmov.f32 q10, #-2.5");      T("vmvn.i16 q10, #0x7f");     T("vmvn.i32 q10, #0x3fff");
    T("vorr.i32 q10, #0x8000");    T("vorr.i16 q10, #0x11");     T("vbic.i16 q10, #0x9900");
    T("vbic.i32 q10, #0xff");
}

/* VMOV between core registers and scalars, and VDUP from a core register. */
static void core(void) {
    h = 0;
    for (u32 i = 0; i < NP; i++) {
        u32 a, b, c, d, e, f;
        __asm__ volatile(
            "vldmia %6, {d16-d17}\n\t"
            "vmov.s8 %0, d16[5]\n\t"
            "vmov.u8 %1, d17[7]\n\t"
            "vmov.s16 %2, d16[1]\n\t"
            "vmov.u16 %3, d17[3]\n\t"
            "vmov.32 %4, d17[0]\n\t"
            "vmov %5, s3\n\t"
            : "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d), "=&r"(e), "=&r"(f) : "r"(pool[i])
            : "d16", "d17", "s3");
        m(a); m(b); m(c); m(d); m(e); m(f);
        u32 x = pool[i][1], y = pool[i][3];
        __asm__ volatile(
            "vldmia %3, {d16-d19}\n\t"
            "vmov.8 d16[3], %0\n\t"
            "vmov.8 d17[6], %1\n\t"
            "vmov.16 d18[1], %0\n\t"
            "vmov.32 d19[1], %1\n\t"
            "vdup.8 d20, %0\n\t"
            "vdup.16 q11, %1\n\t"
            "vdup.32 d21, %0\n\t"
            "vstmia %2, {d16-d23}\n\t"
            :: "r"(x), "r"(y), "r"(out), "r"(pool[(i + 3) % NP])
            : "memory", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23");
        for (u32 k = 0; k < 16; k++) m(out[k]);
    }
    report(NAME, "core", h);
}

/* VLDR from a literal: the base is Align(PC, 4), and PC reads 8 ahead in
 * A32 but 4 in T32 -- forwards and backwards, single and double, and (the
 * 16-bit NOP, in T32) from a halfword-aligned instruction. */
static void literal(void) {
    u32 v[8];
    __asm__ volatile(
        "b 3f\n\t"
        ".balign 8\n"
        "1: .word 0x01020304, 0x05060708\n"
        "3:\n\t"
        "vldr d16, 1b\n\t"
        "nop\n\t"
        "vldr s0, 1b\n\t"
        "vldr d17, 2f\n\t"
        "nop\n\t"
        "vldr s1, 2f\n\t"
        "b 4f\n\t"
        ".balign 8\n"
        "2: .word 0x11223344, 0x55667788\n"
        "4:\n\t"
        "vmov %0, %1, d16\n\t"
        "vmov %2, %3, d17\n\t"
        "vmov %4, s0\n\t"
        "vmov %5, s1\n\t"
        : "=r"(v[0]), "=r"(v[1]), "=r"(v[2]), "=r"(v[3]), "=r"(v[4]), "=r"(v[5])
        :: "d16", "d17", "s0", "s1");
    h = 0;
    for (u32 k = 0; k < 6; k++) m(v[k]);
    report(NAME, "vldr literal", h);
}

/* The element and structure loads and stores. Each starts from a known
 * register file and buffer; the hash takes the registers, the buffer and
 * the address register after its writeback. */
static u8 mem[256] __attribute__((aligned(32)));
static void fill(void) { for (u32 k = 0; k < 256; k++) mem[k] = (u8)(k * 37 + 11); }

#define L(ins) do {                                                              \
    h = 0;                                                                       \
    for (u32 o = 0; o < 64; o += 8) {                                            \
        fill();                                                                  \
        u8 *p = mem + 32 + o;                                                    \
        u32 r = 24;                                                              \
        __asm__ volatile(                                                        \
            "vldmia %2, {d16-d17}\n\t"                                           \
            "vldmia %3, {d18-d19}\n\t"                                           \
            "vldmia %2, {d20-d21}\n\t"                                           \
            "vldmia %3, {d22-d23}\n\t"                                           \
            ins "\n\t"                                                           \
            "vstmia %4, {d16-d23}\n\t"                                           \
            : "+r"(p) : "r"(r), "r"(pool[o / 8]), "r"(pool[o / 8 + 1]), "r"(out) \
            : "memory", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23"); \
        for (u32 k = 0; k < 16; k++) m(out[k]);                                  \
        for (u32 k = 0; k < 256; k += 4) m(*(u32 *)(mem + k));                   \
        m((u32)(p - mem));                                                       \
    }                                                                            \
    report(NAME, ins, h);                                                        \
} while (0)

static void loadstore(void) {
    L("vld1.8 {d16}, [%0]");               L("vld1.16 {d16-d17}, [%0]!");
    L("vld1.32 {d16-d18}, [%0], %1");      L("vld1.64 {d16-d19}, [%0:128]!");
    L("vld1.8 {q8-q9}, [%0:256]");
    L("vld2.8 {d16-d17}, [%0]");           L("vld2.16 {d16, d18}, [%0]!");
    L("vld2.32 {d16-d19}, [%0], %1");
    L("vld3.8 {d16-d18}, [%0]");           L("vld3.16 {d16, d18, d20}, [%0]!");
    L("vld3.32 {d17-d19}, [%0], %1");
    L("vld4.8 {d16-d19}, [%0]");           L("vld4.16 {d16, d18, d20, d22}, [%0]!");
    L("vld4.32 {d17-d20}, [%0:64], %1");
    L("vld1.8 {d16[5]}, [%0]");            L("vld1.16 {d17[2]}, [%0:16]!");
    L("vld1.32 {d18[1]}, [%0], %1");
    L("vld2.8 {d16[1], d17[1]}, [%0]");    L("vld2.16 {d16[3], d18[3]}, [%0]!");
    L("vld2.32 {d17[0], d18[0]}, [%0]");
    L("vld3.8 {d16[7], d17[7], d18[7]}, [%0]"); L("vld3.16 {d16[1], d18[1], d20[1]}, [%0]!");
    L("vld3.32 {d16[1], d17[1], d18[1]}, [%0], %1");
    L("vld4.8 {d16[2], d17[2], d18[2], d19[2]}, [%0]");
    L("vld4.16 {d16[0], d18[0], d20[0], d22[0]}, [%0]!");
    L("vld4.32 {d16[1], d17[1], d18[1], d19[1]}, [%0:64]");
    L("vld1.8 {d16[]}, [%0]");             L("vld1.16 {d16[], d17[]}, [%0]!");
    L("vld1.32 {d18[]}, [%0], %1");
    L("vld2.8 {d16[], d17[]}, [%0]");      L("vld2.32 {d16[], d18[]}, [%0]!");
    L("vld3.16 {d16[], d17[], d18[]}, [%0]"); L("vld3.8 {d16[], d18[], d20[]}, [%0]!");
    L("vld4.8 {d16[], d17[], d18[], d19[]}, [%0]");
    L("vld4.32 {d16[], d18[], d20[], d22[]}, [%0], %1");
    L("vst1.8 {d16}, [%0]");               L("vst1.16 {d16-d17}, [%0]!");
    L("vst1.32 {d16-d18}, [%0], %1");      L("vst1.64 {d16-d19}, [%0:64]!");
    L("vst2.8 {d16-d17}, [%0]");           L("vst2.16 {d16, d18}, [%0]!");
    L("vst2.32 {d16-d19}, [%0], %1");
    L("vst3.8 {d16-d18}, [%0]");           L("vst3.16 {d16, d18, d20}, [%0]!");
    L("vst4.8 {d16-d19}, [%0]");           L("vst4.32 {d16, d18, d20, d22}, [%0], %1");
    L("vst1.8 {d16[5]}, [%0]");            L("vst1.16 {d17[2]}, [%0]!");
    L("vst1.32 {d18[1]}, [%0], %1");
    L("vst2.8 {d16[1], d17[1]}, [%0]");    L("vst2.32 {d17[0], d18[0]}, [%0]!");
    L("vst3.16 {d16[1], d18[1], d20[1]}, [%0]");
    L("vst4.8 {d16[2], d17[2], d18[2], d19[2]}, [%0], %1");
    L("vst4.32 {d16[1], d17[1], d18[1], d19[1]}, [%0]!");
}

int main(void) {
    /* CPACR: full access to cp10 and cp11; then FPEXC.EN. */
    u32 cpacr;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(cpacr));
    __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(cpacr | (0xfu << 20)));
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    three_same();
    three_same_f();
    three_diff();
    scalar();
    shift_imm();
    two_misc();
    misc();
    core();
    literal();
    loadstore();
    return 0;
}
