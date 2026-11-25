/* t_simd (AArch64 on QEMU virt's Cortex-A53): SIMD&FP.
 *  - CPACR_EL1.FPEN clear: a SIMD&FP instruction traps (EC 0x07); set, it
 *    runs;
 *  - some 140 Advanced SIMD and scalar floating-point instructions, each
 *    over every pair of a pool of edge vectors (integer extremes, float
 *    specials, table indices) under a non-default FPCR (round towards +inf,
 *    default NaN off), each reported as one hash of v16-v19 and v0-v1 after
 *    it with FPSR folded in;
 *  - the moves to and from the general registers, and LD1-LD4/ST1-ST4,
 *    LD1R, the lane forms, LDP/STP of Q.
 * Built without -mgeneral-regs-only (Makefile). */
#include "rt.h"

static u64 h;
static void m(u64 v) { h = ((h << 7) | (h >> 57)) ^ v; h += 0x9e3779b97f4a7c15ULL; }
static u64 fpsr(void) { u64 v; __asm__ volatile("mrs %0, FPSR" : "=r"(v)); return v; }
static volatile u64 trap_esr;

static const u64 pool[][2] __attribute__((aligned(16))) = {
    {0, 0},
    {~0ULL, ~0ULL},
    {0x7f7f7f7f80808080ULL, 0x7fff80007fff8000ULL},
    {0x7fffffff80000000ULL, 0x00000001fffffffeULL},
    {0xbf8000003f800000ULL, 0xc2f6000040490fdbULL},   /* floats: 1, -1, pi, -123 */
    {0xff8000007f800000ULL, 0x7f8000017fc00000ULL},   /* inf, -inf, qNaN, sNaN */
    {0x807fffff00000001ULL, 0x008000007f7fffffULL},   /* denormals, max, min normal */
    {0x0706050403020100ULL, 0x2a19ff101f1a0d08ULL},   /* table indices */
    {0x3ff0000000000000ULL, 0x7ff0000000000001ULL},   /* doubles: 1.0, sNaN */
    {0x0000000000000001ULL, 0xc00921fb54442d18ULL},   /* double denormal, -pi */
};
#define NP (sizeof pool / sizeof pool[0])
/* The results (96 bytes), then scratch for the memory tests (from +128). */
static u64 out[40] __attribute__((aligned(16)));

/* v16 = A, v17 = B, v18 = C, v19 = D, v0 = B, v1 = A. */
#define T(ins) do {                                                            \
    h = 0;                                                                     \
    for (u32 i = 0; i < NP; i++) for (u32 j = 0; j < NP; j++) {                \
        __asm__ volatile("msr FPSR, xzr");                                     \
        __asm__ volatile(                                                      \
            "ldr q16, [%0]\n\tldr q17, [%1]\n\tldr q18, [%2]\n\tldr q19, [%3]\n\t" \
            "ldr q0, [%1]\n\tldr q1, [%0]\n\t"                                 \
            ins "\n\t"                                                         \
            "stp q16, q17, [%4]\n\tstp q18, q19, [%4, #32]\n\tstp q0, q1, [%4, #64]\n\t" \
            :: "r"(pool[i]), "r"(pool[j]), "r"(pool[(i + j + 1) % NP]),        \
               "r"(pool[(3 * i + j) % NP]), "r"(out)                           \
            : "memory", "x9", "x10", "v0", "v1", "v16", "v17", "v18", "v19", "v20", "v21"); \
        for (u32 k = 0; k < 12; k++) m(out[k]);                                \
        m(fpsr());                                                             \
    }                                                                          \
    report("simd", ins, h);                                                    \
} while (0)

void el1_sync(u64 *frame, u64 esr, u64 far) {
    (void)far;
    trap_esr = esr;
    frame[31] += 4;
}
extern char vectors[];

static void integer(void) {
    T("add v18.16b, v16.16b, v17.16b");   T("sub v18.2d, v16.2d, v17.2d");
    T("sqadd v18.8h, v16.8h, v17.8h");    T("uqsub v18.4s, v16.4s, v17.4s");
    T("shadd v18.16b, v16.16b, v17.16b"); T("urhadd v18.8h, v16.8h, v17.8h");
    T("cmgt v18.4s, v16.4s, v17.4s");     T("cmhs v18.16b, v16.16b, v17.16b");
    T("cmeq v18.2d, v16.2d, v17.2d");     T("cmtst v18.8h, v16.8h, v17.8h");
    T("sshl v18.4s, v16.4s, v17.4s");     T("uqrshl v18.16b, v16.16b, v17.16b");
    T("smax v18.8h, v16.8h, v17.8h");     T("uminp v18.4s, v16.4s, v17.4s");
    T("sabd v18.16b, v16.16b, v17.16b");  T("uaba v18.4s, v16.4s, v17.4s");
    T("mul v18.8h, v16.8h, v17.8h");      T("mla v18.4s, v16.4s, v17.4s");
    T("pmul v18.16b, v16.16b, v17.16b");  T("sqdmulh v18.8h, v16.8h, v17.8h");
    T("sqrdmulh v18.4s, v16.4s, v17.4s"); T("addp v18.2d, v16.2d, v17.2d");
    T("and v18.16b, v16.16b, v17.16b");   T("bic v18.8b, v16.8b, v17.8b");
    T("orn v18.16b, v16.16b, v17.16b");   T("bsl v18.16b, v16.16b, v17.16b");
    T("bit v18.16b, v16.16b, v17.16b");   T("bif v18.8b, v16.8b, v17.8b");
    T("saddl2 v18.8h, v16.16b, v17.16b"); T("uaddw v18.4s, v16.4s, v17.4h");
    T("ssubl v18.2d, v16.2s, v17.2s");    T("raddhn2 v18.16b, v16.8h, v17.8h");
    T("uabal v18.8h, v16.8b, v17.8b");    T("smlsl2 v18.4s, v16.8h, v17.8h");
    T("umull v18.2d, v16.2s, v17.2s");    T("sqdmlal v18.4s, v16.4h, v17.4h");
    T("sqdmull2 v18.2d, v16.4s, v17.4s"); T("pmull v18.8h, v16.8b, v17.8b");
    T("rev64 v18.16b, v16.16b");          T("rev32 v18.8h, v16.8h");
    T("rev16 v18.16b, v16.16b");          T("saddlp v18.4s, v16.8h");
    T("uadalp v18.2d, v16.4s");           T("cls v18.8h, v16.8h");
    T("clz v18.4s, v16.4s");              T("cnt v18.16b, v16.16b");
    T("not v18.16b, v16.16b");            T("rbit v18.8b, v16.8b");
    T("sqabs v18.4s, v16.4s");            T("sqneg v18.16b, v16.16b");
    T("cmge v18.8h, v16.8h, #0");         T("cmlt v18.2d, v16.2d, #0");
    T("abs v18.4s, v16.4s");              T("neg v18.2d, v16.2d");
    T("xtn2 v18.16b, v16.8h");            T("sqxtun v18.4h, v16.4s");
    T("uqxtn v18.2s, v16.2d");            T("shll2 v18.4s, v16.8h, #16");
    T("suqadd v18.8h, v16.8h");           T("usqadd v18.4s, v16.4s");
    T("addv b18, v16.16b");               T("uaddlv s18, v16.8h");
    T("smaxv h18, v16.8h");               T("uminv s18, v16.4s");
    T("addp d18, v16.2d");
}

static void permute_imm(void) {
    T("zip1 v18.16b, v16.16b, v17.16b");  T("zip2 v18.4s, v16.4s, v17.4s");
    T("uzp1 v18.8h, v16.8h, v17.8h");     T("uzp2 v18.2d, v16.2d, v17.2d");
    T("trn1 v18.16b, v16.16b, v17.16b");  T("trn2 v18.4h, v16.4h, v17.4h");
    T("ext v18.16b, v16.16b, v17.16b, #5"); T("ext v18.8b, v16.8b, v17.8b, #3");
    T("tbl v18.16b, {v16.16b}, v17.16b"); T("tbl v18.8b, {v16.16b, v17.16b}, v0.8b");
    T("tbx v18.16b, {v16.16b, v17.16b, v18.16b}, v1.16b");
    T("dup v18.8h, v16.h[5]");            T("dup v18.2d, v16.d[1]");
    T("mov v18.s[3], v16.s[1]");          T("dup s18, v16.s[2]");
    T("movi v18.16b, #0xa5");             T("movi v18.4s, #0x5c, lsl #16");
    T("movi v18.2d, #0xff00ff0000ff00ff"); T("mvni v18.8h, #0x7f");
    T("orr v18.4s, #0x80, lsl #8");       T("bic v18.8h, #0x99");
    T("fmov v18.4s, #-2.5");              T("fmov v18.2d, #0.125");
    T("sshr v18.8h, v16.8h, #3");         T("ushr v18.2d, v16.2d, #64");
    T("ssra v18.4s, v16.4s, #31");        T("urshr v18.16b, v16.16b, #8");
    T("srsra v18.2d, v16.2d, #40");       T("sri v18.4s, v16.4s, #9");
    T("shl v18.8h, v16.8h, #15");         T("sli v18.16b, v16.16b, #2");
    T("sqshlu v18.4s, v16.4s, #5");       T("uqshl v18.2d, v16.2d, #3");
    T("shrn2 v18.16b, v16.8h, #7");       T("rshrn v18.4h, v16.4s, #13");
    T("sqshrun v18.2s, v16.2d, #17");     T("uqrshrn2 v18.8h, v16.4s, #9");
    T("sshll2 v18.2d, v16.4s, #3");       T("uxtl v18.8h, v16.8b");
    T("scvtf v18.4s, v16.4s, #16");       T("fcvtzu v18.2d, v16.2d, #8");
    T("sqshl d18, d16, #7");              T("srshr d18, d16, #3");
    T("sqrshrn s18, d16, #9");
}

static void floating(void) {
    T("fadd v18.4s, v16.4s, v17.4s");     T("fsub v18.2d, v16.2d, v17.2d");
    T("fmul v18.4s, v16.4s, v17.4s");     T("fdiv v18.2d, v16.2d, v17.2d");
    T("fmla v18.4s, v16.4s, v17.4s");     T("fmls v18.2d, v16.2d, v17.2d");
    T("fmax v18.4s, v16.4s, v17.4s");     T("fminnm v18.2d, v16.2d, v17.2d");
    T("fmaxp v18.4s, v16.4s, v17.4s");    T("faddp v18.2d, v16.2d, v17.2d");
    T("fabd v18.4s, v16.4s, v17.4s");     T("fmulx v18.2d, v16.2d, v17.2d");
    T("fcmeq v18.4s, v16.4s, v17.4s");    T("fcmge v18.2d, v16.2d, v17.2d");
    T("facgt v18.4s, v16.4s, v17.4s");    T("frecps v18.4s, v16.4s, v17.4s");
    T("frsqrts v18.2d, v16.2d, v17.2d");  T("fabs v18.4s, v16.4s");
    T("fneg v18.2d, v16.2d");             T("fsqrt v18.4s, v16.4s");
    T("frintn v18.4s, v16.4s");           T("frinta v18.2d, v16.2d");
    T("frintx v18.4s, v16.4s");           T("frinti v18.2d, v16.2d");
    T("fcvtns v18.4s, v16.4s");           T("fcvtzu v18.2d, v16.2d");
    T("fcvtas v18.4s, v16.4s");           T("ucvtf v18.2d, v16.2d");
    T("frecpe v18.4s, v16.4s");           T("frsqrte v18.2d, v16.2d");
    T("urecpe v18.4s, v16.4s");           T("ursqrte v18.4s, v16.4s");
    T("fcvtn2 v18.8h, v16.4s");           T("fcvtl v18.2d, v16.2s");
    T("fcvtxn v18.2s, v16.2d");           T("fcmlt v18.4s, v16.4s, #0.0");
    T("fmaxnmv s18, v16.4s");             T("fminv s18, v16.4s");
    T("fmla v18.4s, v16.4s, v17.s[3]");   T("fmul v18.2d, v16.2d, v17.d[1]");
    T("mul v18.8h, v16.8h, v0.h[7]");     T("sqdmull2 v18.4s, v16.8h, v0.h[2]");
    T("umlsl v18.2d, v16.2s, v17.s[1]");  T("sqrdmulh s18, s16, v17.s[2]");
    T("frecpx s18, s16");                 T("fmaxnmp d18, v16.2d");
    T("fadd s18, s16, s17");              T("fmadd d18, d16, d17, d19");
    T("fnmsub s18, s16, s17, s19");       T("fcvt h18, d16");
    T("fcvtzs w9, d16\n\tfmov s18, w9");  T("scvtf d18, x9");
    T("fcmp s16, s17\n\tcset x9, ge\n\tfmov d18, x9");
    T("fccmpe d16, d17, #5, ne\n\tcset x9, hi\n\tfmov d18, x9");
    T("fcsel s18, s16, s17, mi");         T("frintm d18, d16");
}

static void moves_and_memory(void) {
    T("umov w9, v16.b[13]\n\tdup v18.4s, w9");
    T("smov x9, v16.h[6]\n\tmov v18.d[1], x9");
    T("umov x9, v16.d[1]\n\tins v18.b[3], w9");
    T("fmov x9, v16.d[1]\n\tfmov v18.d[1], x9");
    T("add x9, %4, #128\n\tst2 {v16.4s, v17.4s}, [x9]\n\tld1 {v18.16b}, [x9]");
    T("add x9, %4, #128\n\tst1 {v16.16b, v17.16b}, [x9]\n\tld4 {v18.8b, v19.8b, v20.8b, v21.8b}, [x9]\n\tmov v16.16b, v20.16b\n\tmov v17.16b, v21.16b");
    T("add x9, %4, #128\n\tst1 {v16.2d}, [x9]\n\tld1r {v18.8h}, [x9]\n\tld3 {v19.b, v20.b, v21.b}[5], [x9]\n\tmov v17.16b, v21.16b");
    T("add x9, %4, #128\n\tstp q16, q17, [x9, #-32]!\n\tldp q19, q18, [x9], #32\n\tsub x10, x9, %4\n\tfmov d0, x10");
    T("add x9, %4, #128\n\tst4 {v16.h, v17.h, v18.h, v19.h}[2], [x9]\n\tldr q18, [x9]");
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(vectors));
    /* FPEN clear (QEMU's reset): the first SIMD&FP instruction traps. */
    trap_esr = 0;
    __asm__ volatile("msr CPACR_EL1, xzr\n\tisb\n\tfmov d0, xzr");
    report("simd", "trap_esr", trap_esr);
    __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(3ULL << 20));
    __asm__ volatile("msr FPCR, %0" :: "r"(1ULL << 22));   /* RMode: towards +inf */
    integer();
    permute_imm();
    floating();
    moves_and_memory();
    return 0;
}
