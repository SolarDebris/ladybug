/* t_v82 (QEMU virt's 32-bit `max`, PLAN.md M30 CV-3): what QEMU's max adds
 * to ARMv8's AArch32 -- FEAT_FP16's VFP forms (the half-precision
 * arithmetic, compares, conversions and roundings, VMOV/VLDR/VSTR of a
 * half, VMOVX, VINS, the unconditional VSEL/VMAXNM/VRINT/VCVT) and its
 * Advanced SIMD .f16 forms, RDM (VQRDMLAH/VQRDMLSH), DotProd, FHM
 * (VFMAL/VFMSL), FCMA (VCADD, VCMLA), BF16 (VCVT, VDOT, VMMLA, VFMAB/T),
 * I8MM (VSMMLA/VUMMLA/VUSMMLA, VUSDOT/VSUDOT), JSCVT (VJCVT) and SB. Each
 * instruction runs on D0-D15 loaded from tables of special and ordinary
 * values under several FPSCR settings (FZ16, FZ, DN, the rounding modes),
 * and the registers and FPSCR after it are hashed. Built once as A32
 * (t_v82) and once as T32 (t_v82_t). */
#include "rt.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 fpscr(void) { u32 v; __asm__ volatile("vmrs %0, fpscr" : "=r"(v)); return v; }
static void set_fpscr(u32 v) { __asm__ volatile("vmsr fpscr, %0" :: "r"(v)); }
static void set_flags(u32 nzcv) { __asm__ volatile("msr APSR_nzcvq, %0" :: "r"(nzcv << 28)); }

/* Halves: zeros, ordinary values, the largest, denormals, the smallest
 * normal, infinities, quiet and signalling NaNs, values that round. */
static const u16 hv[] = {0x0000, 0x8000, 0x3c00, 0x3e00, 0xc100, 0x7bff, 0x0001, 0x03ff,
                         0x0400, 0x7c00, 0xfc00, 0x7e00, 0x7c01, 0x5640, 0x3555, 0xc8b0,
                         0x3800, 0xb800, 0x4248, 0x7a00, 0x0200, 0x8155, 0x6400, 0xfbff};
/* Singles, likewise. */
static const u32 fv[] = {0x00000000, 0x80000000, 0x3f800000, 0x3fc00000, 0xc0200000, 0x40100000,
                         0x3f000000, 0xbf000000, 0x7f7fffff, 0x00000001, 0x7f800000, 0xff800000,
                         0x7fc00000, 0x7f800001, 0x4f000001, 0xcf000000, 0x3f8ccccd, 0x3effffff,
                         0x477fe000, 0x387fc000, 0x33800000, 0x00800000};
#define NH (sizeof hv / sizeof hv[0])
#define NF (sizeof fv / sizeof fv[0])

static u32 rin[32], rout[32];
static u32 seed = 0x2545f491;
static u32 rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed; }

/* D0-D15 from the tables: kind 0 halves, 1 singles, 2 random words. */
static void fill(u32 k, int kind) {
    for (u32 i = 0; i < 32; i++) {
        if (kind == 0)
            rin[i] = hv[(k + 3 * i) % NH] | ((u32)hv[(k * 5 + 7 * i + 1) % NH] << 16);
        else if (kind == 1)
            rin[i] = fv[(k + 5 * i) % NF];
        else
            rin[i] = rnd();
    }
}

static void hash_out(void) {
    for (u32 i = 0; i < 32; i++) m(rout[i]);
    m(fpscr());
}

#define CLOB "memory", "r0", "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"
#define RUN(insn) __asm__ volatile("vldm %0, {d0-d15}\n\t" insn "\n\tvstm %1, {d0-d15}" :: "r"(rin), "r"(rout) : CLOB)

/* FPSCR settings: none, FZ16, FZ, DN, round toward +inf, toward zero. */
static const u32 modes[] = {0, 1u << 19, 1u << 24, 1u << 25, 1u << 22, 3u << 22, (1u << 19) | (2u << 22)};
#define NM (sizeof modes / sizeof modes[0])

/* Each instruction over `n` fills of `kind`, under every FPSCR setting. */
#define T(kind, n, insn) do { \
    for (u32 k = 0; k < (n); k++) { \
        for (u32 s = 0; s < NM; s++) { \
            fill(k, kind); set_fpscr(modes[s]); RUN(insn); hash_out(); \
        } \
    } \
} while (0)

static void vfp_hp(void) {
    h = 0;
    T(0, 4, "vadd.f16 s0, s1, s2");
    T(0, 4, "vsub.f16 s3, s4, s5");
    T(0, 4, "vmul.f16 s6, s7, s8");
    T(0, 4, "vnmul.f16 s9, s10, s11");
    T(0, 4, "vdiv.f16 s12, s13, s14");
    T(0, 3, "vmla.f16 s0, s1, s2");
    T(0, 3, "vmls.f16 s3, s4, s5");
    T(0, 3, "vnmla.f16 s6, s7, s8");
    T(0, 3, "vnmls.f16 s9, s10, s11");
    T(0, 3, "vfma.f16 s12, s13, s14");
    T(0, 3, "vfms.f16 s15, s16, s17");
    T(0, 3, "vfnma.f16 s18, s19, s20");
    T(0, 3, "vfnms.f16 s21, s22, s23");
    report("v82", "vfp_arith", h);
    h = 0;
    T(0, 2, "vmov.f16 s0, #1.5\n\tvmov.f16 s1, #-31.0\n\tvmov.f16 s2, #0.125");
    T(0, 3, "vabs.f16 s0, s3\n\tvneg.f16 s1, s4");
    T(0, 4, "vsqrt.f16 s5, s6");
    T(0, 4, "vcmp.f16 s0, s1\n\tvmrs r0, fpscr\n\tvmov s30, r0");
    T(0, 4, "vcmpe.f16 s2, s3\n\tvmrs r0, fpscr\n\tvmov s30, r0");
    T(0, 3, "vcmp.f16 s4, #0\n\tvmrs r0, fpscr\n\tvmov s30, r0");
    T(0, 3, "vcmpe.f16 s5, #0\n\tvmrs r0, fpscr\n\tvmov s30, r0");
    T(0, 4, "vrintr.f16 s0, s1\n\tvrintz.f16 s2, s3\n\tvrintx.f16 s4, s5");
    T(0, 4, "vrinta.f16 s0, s1\n\tvrintn.f16 s2, s3\n\tvrintp.f16 s4, s5\n\tvrintm.f16 s6, s7");
    T(0, 3, "vmaxnm.f16 s0, s1, s2\n\tvminnm.f16 s3, s4, s5");
    report("v82", "vfp_misc", h);
    h = 0;
    T(2, 3, "vcvt.f16.s32 s0, s1\n\tvcvt.f16.u32 s2, s3");
    T(0, 4, "vcvt.s32.f16 s0, s1\n\tvcvt.u32.f16 s2, s3\n\tvcvtr.s32.f16 s4, s5\n\tvcvtr.u32.f16 s6, s7");
    T(0, 4, "vcvta.s32.f16 s0, s1\n\tvcvtn.u32.f16 s2, s3\n\tvcvtp.s32.f16 s4, s5\n\tvcvtm.u32.f16 s6, s7");
    T(2, 3, "vcvt.f16.s16 s0, s0, #3\n\tvcvt.f16.u16 s1, s1, #16\n\tvcvt.f16.s32 s2, s2, #20\n\tvcvt.f16.u32 s3, s3, #1");
    T(0, 4, "vcvt.s16.f16 s0, s0, #3\n\tvcvt.u16.f16 s1, s1, #1\n\tvcvt.s32.f16 s2, s2, #30\n\tvcvt.u32.f16 s3, s3, #4");
    report("v82", "vfp_cvt", h);
    h = 0;
    for (u32 c = 0; c < 16; c += 5) {
        fill(c, 0);
        set_fpscr(0);
        set_flags(c);
        RUN("vseleq.f16 s0, s1, s2\n\tvselvs.f16 s3, s4, s5\n\tvselge.f16 s6, s7, s8\n\tvselgt.f16 s9, s10, s11");
        hash_out();
    }
    T(0, 2, "vmovx.f16 s0, s1\n\tvins.f16 s2, s3\n\tvmovx.f16 s4, s4\n\tvins.f16 s5, s5");
    T(0, 2, "vmov.f16 r0, s1\n\tvmov.f16 s2, r0\n\tmvn r1, r0\n\tvmov.f16 s3, r1");
    {
        static u16 mem[8] = {0x1234, 0x5678, 0x9abc, 0xdef0, 0x3c00, 0x7c01, 0x8001, 0xffff};
        fill(1, 0);
        set_fpscr(0);
        __asm__ volatile("vldm %0, {d0-d15}\n\t"
                         "vldr.16 s0, [%2]\n\tvldr.16 s1, [%2, #6]\n\tvldr.16 s2, [%2, #14]\n\t"
                         "vstr.16 s5, [%2, #2]\n\tvstr.16 s6, [%2, #10]\n\t"
                         "vstm %1, {d0-d15}" :: "r"(rin), "r"(rout), "r"(mem) : CLOB);
        hash_out();
        for (u32 i = 0; i < 8; i++) m(mem[i]);
    }
    report("v82", "vfp_move", h);
}

static void jscvt_bf16_sb(void) {
    h = 0;
    static const u32 dv[][2] = {{0, 0}, {0, 0x80000000}, {0, 0x3ff80000}, {0, 0xc0040000}, {0x9999999a, 0x400c9999},
                                {0, 0x41e00000}, {0xffc00000, 0xc1dfffff}, {0, 0x42000000}, {0x12345678, 0x43e12345},
                                {0, 0x7ff00000}, {1, 0x7ff00000}, {0, 0x7ff80000}, {1, 0}, {0, 0x3fe00000},
                                {0, 0xc1e00000}, {1, 0xc1e00000}, {0, 0x41f00000}, {0x55555555, 0xc2455555}};
    for (u32 i = 0; i < sizeof dv / sizeof dv[0]; i++) {
        for (u32 s = 0; s < NM; s++) {
            fill(i, 1);
            rin[2] = dv[i][0];
            rin[3] = dv[i][1];
            set_fpscr(modes[s]);
            RUN("vjcvt.s32.f64 s0, d1\n\tvmrs r0, fpscr\n\tvmov s31, r0");
            hash_out();
        }
    }
    T(1, 6, "vcvtb.bf16.f32 s0, s1\n\tvcvtt.bf16.f32 s2, s3\n\tvcvtt.bf16.f32 s4, s4");
    T(1, 4, "sb\n\tvadd.f32 s0, s1, s2");
    report("v82", "jscvt_bf16_sb", h);
}

static void neon_hp(void) {
    h = 0;
    T(0, 3, "vadd.f16 d0, d1, d2\n\tvsub.f16 q2, q3, q4\n\tvpadd.f16 d10, d11, d12\n\tvabd.f16 q7, q5, q6");
    T(0, 3, "vmul.f16 d0, d1, d2\n\tvmla.f16 q2, q3, q4\n\tvmls.f16 d10, d11, d12\n\tvfma.f16 q6, q7, q4\n\tvfms.f16 d1, d3, d5");
    T(0, 3, "vceq.f16 d0, d1, d2\n\tvcge.f16 q2, q3, q4\n\tvcgt.f16 d10, d11, d12\n\tvacge.f16 q6, q7, q5\n\tvacgt.f16 d1, d3, d5");
    T(0, 3, "vmax.f16 d0, d1, d2\n\tvmin.f16 q2, q3, q4\n\tvpmax.f16 d10, d11, d12\n\tvpmin.f16 d13, d14, d15");
    T(0, 3, "vmaxnm.f16 d0, d1, d2\n\tvminnm.f16 q2, q3, q4\n\tvrecps.f16 d10, d11, d12\n\tvrsqrts.f16 q7, q5, q6");
    report("v82", "neon_hp_3s", h);
    h = 0;
    T(0, 3, "vmla.f16 d0, d1, d2[3]\n\tvmls.f16 q2, q3, d4[1]\n\tvmul.f16 d10, d11, d7[2]");
    T(0, 3, "vceq.f16 d0, d1, #0\n\tvcge.f16 q2, q3, #0\n\tvcgt.f16 d10, d11, #0\n\tvcle.f16 q6, q7, #0\n\tvclt.f16 d1, d3, #0");
    T(0, 3, "vabs.f16 d0, d1\n\tvneg.f16 q2, q3\n\tvrecpe.f16 d10, d11\n\tvrsqrte.f16 q6, q7");
    T(0, 3, "vrintn.f16 d0, d1\n\tvrintx.f16 q2, q3\n\tvrinta.f16 d10, d11\n\tvrintz.f16 q6, q7\n\tvrintm.f16 d1, d3\n\tvrintp.f16 d5, d9");
    T(0, 3, "vcvta.s16.f16 d0, d1\n\tvcvtn.u16.f16 q2, q3\n\tvcvtp.s16.f16 d10, d11\n\tvcvtm.u16.f16 q6, q7");
    T(0, 3, "vcvt.s16.f16 d0, d1\n\tvcvt.u16.f16 q2, q3\n\tvcvt.f16.s16 d10, d11\n\tvcvt.f16.u16 q6, q7");
    T(0, 3, "vcvt.s16.f16 d0, d1, #3\n\tvcvt.u16.f16 q2, q3, #16\n\tvcvt.f16.s16 d10, d11, #1\n\tvcvt.f16.u16 q6, q7, #9");
    T(1, 4, "vcvt.bf16.f32 d0, q1\n\tvcvt.bf16.f32 d9, q6");
    report("v82", "neon_hp_misc", h);
}

static void neon_int(void) {
    h = 0;
    T(2, 6, "vqrdmlah.s16 d0, d1, d2\n\tvqrdmlah.s32 q2, q3, q4\n\tvqrdmlsh.s16 q5, q6, q7\n\tvqrdmlsh.s32 d1, d3, d5\n\tvmrs r0, fpscr\n\tvmov s31, r0");
    T(2, 6, "vqrdmlah.s16 d0, d1, d2[3]\n\tvqrdmlah.s32 q2, q3, d4[1]\n\tvqrdmlsh.s16 q5, q6, d7[2]\n\tvqrdmlsh.s32 d1, d3, d15[0]");
    {
        /* Saturation: the products and accumulators at the edges. */
        for (u32 k = 0; k < 4; k++) {
            for (u32 i = 0; i < 32; i++) rin[i] = (k & 1) ? 0x80008000u : 0x7fff8001u;
            set_fpscr(0);
            RUN("vqrdmlah.s16 q0, q1, q2\n\tvqrdmlsh.s32 q3, q4, q5\n\tvmrs r0, fpscr\n\tvmov s31, r0");
            hash_out();
        }
    }
    T(2, 6, "vsdot.s8 d0, d1, d2\n\tvudot.u8 q2, q3, q4\n\tvsdot.s8 d10, d11, d12[1]\n\tvudot.u8 q6, q7, d15[0]");
    T(2, 6, "vusdot.s8 d0, d1, d2\n\tvusdot.s8 q2, q3, d8[1]\n\tvsudot.u8 d10, d11, d12[0]\n\tvsudot.u8 q6, q7, d3[1]");
    T(2, 6, "vsmmla.s8 q0, q1, q2\n\tvummla.u8 q3, q4, q5\n\tvusmmla.s8 q6, q7, q1");
    report("v82", "neon_int", h);
}

static void neon_fp_ext(void) {
    h = 0;
    T(0, 3, "vcadd.f16 d0, d1, d2, #90\n\tvcadd.f16 q2, q3, q4, #270");
    T(1, 3, "vcadd.f32 d0, d1, d2, #270\n\tvcadd.f32 q2, q3, q4, #90");
    T(0, 3, "vcmla.f16 d0, d1, d2, #0\n\tvcmla.f16 q2, q3, q4, #90\n\tvcmla.f16 d10, d11, d12, #180\n\tvcmla.f16 q6, q7, q5, #270");
    T(1, 3, "vcmla.f32 d0, d1, d2, #0\n\tvcmla.f32 q2, q3, q4, #90\n\tvcmla.f32 d10, d11, d12, #180\n\tvcmla.f32 q6, q7, q5, #270");
    T(0, 3, "vcmla.f16 d0, d1, d2[1], #90\n\tvcmla.f16 q2, q3, d9[0], #180\n\tvcmla.f32 d10, d11, d12[0], #270\n\tvcmla.f32 q6, q7, d1[0], #0");
    report("v82", "fcma", h);
    h = 0;
    T(0, 4, "vfmal.f16 d0, s2, s3\n\tvfmsl.f16 d1, s5, s7\n\tvfmal.f16 q2, d6, d7\n\tvfmsl.f16 q4, d10, d11");
    T(0, 4, "vfmal.f16 d0, s2, s3[1]\n\tvfmsl.f16 d1, s5, s7[0]\n\tvfmal.f16 q2, d6, d7[3]\n\tvfmsl.f16 q4, d10, d1[2]");
    report("v82", "fhm", h);
    h = 0;
    T(1, 4, "vdot.bf16 d0, d1, d2\n\tvdot.bf16 q2, q3, q4\n\tvdot.bf16 d10, d11, d12[1]\n\tvdot.bf16 q6, q7, d3[0]");
    T(1, 4, "vmmla.bf16 q0, q1, q2\n\tvmmla.bf16 q3, q3, q7");
    T(1, 4, "vfmab.bf16 q0, q1, q2\n\tvfmat.bf16 q3, q4, q5\n\tvfmab.bf16 q6, q7, d3[3]\n\tvfmat.bf16 q1, q2, d7[0]");
    T(0, 3, "vdot.bf16 d0, d1, d2\n\tvmmla.bf16 q2, q3, q4\n\tvfmat.bf16 q5, q6, q7");
    report("v82", "bf16", h);
}

/* The tests clobber D8-D15, so the function running them saves them: the
 * FPU must be on before it is entered. */
static __attribute__((noinline)) void tests(void) {
    u32 id;
    /* The ID registers that say what max has (QEMU's aa32_max_features). */
    __asm__ volatile("vmrs %0, mvfr1" : "=r"(id)); report("v82", "mvfr1", id);
    __asm__ volatile("vmrs %0, mvfr2" : "=r"(id)); report("v82", "mvfr2", id);
    __asm__ volatile("mrc p15, 0, %0, c0, c2, 5" : "=r"(id)); report("v82", "isar5", id);
    __asm__ volatile("mrc p15, 0, %0, c0, c2, 7" : "=r"(id)); report("v82", "isar6", id);
    vfp_hp();
    jscvt_bf16_sb();
    neon_hp();
    neon_int();
    neon_fp_ext();
}

int main(void) {
    u32 cpacr;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(cpacr));
    __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(cpacr | (0xfu << 20)));
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    tests();
    return 0;
}
