/* t_media: the ARMv6/v7 instructions in A32 state that compiled Cortex-A
 * code uses constantly -- extends, reversal, bitfields, saturation, the SIMD
 * adds with GE and SEL, packing, the dual and most-significant-word
 * multiplies, USAD8, UMAAL, the divides (ARMv7VE), the exclusives and the
 * hints. Each runs over the edge-value pairs; GE (CPSR 19:16) and Q (bit 27)
 * are folded in after each op that can set them. */
#include "rt.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 psr(void) { u32 f; __asm__ volatile("mrs %0, cpsr" : "=r"(f)); return f; }
static void clearq(void) { __asm__ volatile("msr cpsr_fs, #0" ::: "cc"); }

/* Rd = op(Rn, Rm), with GE and Q folded in. */
#define RR(insn)                                                              \
    do {                                                                      \
        clearq();                                                             \
        __asm__ volatile(insn " %0, %1, %2" : "=r"(r) : "r"(a), "r"(b));      \
        m(r); m(psr() & 0x080f0000u);                                         \
    } while (0)
#define R(insn)                                                               \
    do {                                                                      \
        clearq();                                                             \
        __asm__ volatile(insn : "=r"(r) : "r"(a), "r"(b));                    \
        m(r); m(psr() & 0x080f0000u);                                         \
    } while (0)

static void unary(u32 a, u32 b) {
    u32 r;
    R("uxtb %0, %1");
    R("uxth %0, %1, ror #8");
    R("sxtb %0, %1, ror #16");
    R("sxth %0, %1");
    R("uxtab %0, %2, %1, ror #24");
    R("uxtah %0, %2, %1");
    R("sxtab %0, %2, %1, ror #8");
    R("sxtah %0, %2, %1, ror #16");
    R("uxtb16 %0, %1, ror #8");
    R("sxtb16 %0, %1");
    R("uxtab16 %0, %2, %1");
    R("sxtab16 %0, %2, %1, ror #24");
    R("rev %0, %1");
    R("rev16 %0, %1");
    R("revsh %0, %1");
    R("rbit %0, %1");
    R("ubfx %0, %1, #3, #9");
    R("sbfx %0, %1, #20, #12");
    R("ubfx %0, %1, #0, #32");
    R("sbfx %0, %1, #31, #1");
    r = b; __asm__ volatile("bfi %0, %1, #4, #12" : "+r"(r) : "r"(a)); m(r);
    r = b; __asm__ volatile("bfi %0, %1, #0, #32" : "+r"(r) : "r"(a)); m(r);
    r = b; __asm__ volatile("bfc %0, #7, #17" : "+r"(r)); m(r);
    R("usat %0, #8, %1");
    R("usat %0, #31, %1, lsl #3");
    R("ssat %0, #16, %1, asr #4");
    R("ssat %0, #1, %1");
    R("ssat %0, #32, %1, asr #32");
    R("usat16 %0, #7, %1");
    R("ssat16 %0, #9, %1");
    R("pkhbt %0, %1, %2, lsl #12");
    R("pkhtb %0, %1, %2, asr #7");
    R("pkhtb %0, %1, %2, asr #32");
}

static void simd(u32 a, u32 b) {
    u32 r;
    RR("sadd16"); RR("sasx"); RR("ssax"); RR("ssub16"); RR("sadd8"); RR("ssub8");
    RR("qadd16"); RR("qasx"); RR("qsax"); RR("qsub16"); RR("qadd8"); RR("qsub8");
    RR("shadd16"); RR("shasx"); RR("shsax"); RR("shsub16"); RR("shadd8"); RR("shsub8");
    RR("uadd16"); RR("uasx"); RR("usax"); RR("usub16"); RR("uadd8"); RR("usub8");
    RR("uqadd16"); RR("uqasx"); RR("uqsax"); RR("uqsub16"); RR("uqadd8"); RR("uqsub8");
    RR("uhadd16"); RR("uhasx"); RR("uhsax"); RR("uhsub16"); RR("uhadd8"); RR("uhsub8");
    /* SEL after the op that set GE. */
    __asm__ volatile("uadd8 %0, %1, %2\n\tsel %0, %1, %2" : "=&r"(r) : "r"(a), "r"(b)); m(r);
    __asm__ volatile("ssub16 %0, %1, %2\n\tsel %0, %2, %1" : "=&r"(r) : "r"(a), "r"(b)); m(r);
}

static void mul(u32 a, u32 b) {
    u32 r, lo, hi;
    RR("smuad"); RR("smuadx"); RR("smusd"); RR("smusdx");
    RR("smmul"); RR("smmulr"); RR("usad8");
    const u32 c = 0x80000001u;
    clearq();
    __asm__ volatile("smlad %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r); m(psr() & 0x08000000u);
    clearq();
    __asm__ volatile("smlsdx %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r); m(psr() & 0x08000000u);
    __asm__ volatile("smmla %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r);
    __asm__ volatile("smmlsr %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r);
    __asm__ volatile("usada8 %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r);
    lo = 0xfffffff0u; hi = 0x7fffffffu;
    __asm__ volatile("smlald %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
    lo = 3; hi = 0x80000000u;
    __asm__ volatile("smlsldx %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
    lo = a ^ 0x5a5a5a5au; hi = b + 7;
    __asm__ volatile("umaal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
    __asm__ volatile("mls %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(c)); m(r);
    /* Divide by zero gives zero on the A profile; INT_MIN / -1 is INT_MIN. */
    __asm__ volatile("udiv %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
    __asm__ volatile("sdiv %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
}

static u32 word = 0x11223344u;
static u64 dword __attribute__((aligned(8))) = 0x8877665544332211ull;
static u8 byte_ = 0x5a;
static u16 half = 0xa55a;

static void exclusives(void) {
    u32 v, w, st;
    /* A pair that succeeds, then one the monitor was cleared under. */
    __asm__ volatile("ldrex %0, [%2]\n\tadd %0, %0, #1\n\tstrex %1, %0, [%2]"
                     : "=&r"(v), "=&r"(st) : "r"(&word) : "memory");
    m(v); m(st); m(word);
    __asm__ volatile("ldrex %0, [%2]\n\tclrex\n\tstrex %1, %0, [%2]"
                     : "=&r"(v), "=&r"(st) : "r"(&word) : "memory");
    m(st); m(word);
    /* STREX with no LDREX before it fails. */
    __asm__ volatile("strex %0, %1, [%2]" : "=&r"(st) : "r"(0xdeadu), "r"(&word) : "memory");
    m(st); m(word);
    __asm__ volatile("ldrexb %0, [%2]\n\tadd %0, %0, #3\n\tstrexb %1, %0, [%2]"
                     : "=&r"(v), "=&r"(st) : "r"(&byte_) : "memory");
    m(v); m(st); m(byte_);
    __asm__ volatile("ldrexh %0, [%2]\n\tadd %0, %0, #0x100\n\tstrexh %1, %0, [%2]"
                     : "=&r"(v), "=&r"(st) : "r"(&half) : "memory");
    m(v); m(st); m(half);
    /* LDREXD/STREXD on an explicit even/odd pair. */
    register u32 lo __asm__("r4");
    register u32 hi __asm__("r5");
    __asm__ volatile("ldrexd r4, r5, [%3]\n\tadds r4, r4, #0xf0\n\tadc r5, r5, #1\n\t"
                     "strexd %2, r4, r5, [%3]"
                     : "=&r"(lo), "=&r"(hi), "=&r"(st) : "r"(&dword) : "memory", "cc");
    m(lo); m(hi); m(st); m((u32)dword); m((u32)(dword >> 32));
    w = 0;
    __asm__ volatile("ldrexd r4, r5, [%3]\n\tclrex\n\tstrexd %2, r4, r5, [%3]"
                     : "=&r"(lo), "=&r"(hi), "=&r"(st) : "r"(&dword) : "memory");
    m(st); m(w);
}

int main(void) {
    u32 N = n_edge_vals;
    h = 0;
    for (u32 i = 0; i < N; i++) for (u32 j = 0; j < N; j++) unary(edge_vals[i], edge_vals[j]);
    report("media", "unary", h);
    h = 0;
    for (u32 i = 0; i < N; i++) for (u32 j = 0; j < N; j++) simd(edge_vals[i], edge_vals[j]);
    report("media", "simd", h);
    h = 0;
    for (u32 i = 0; i < N; i++) for (u32 j = 0; j < N; j++) mul(edge_vals[i], edge_vals[j]);
    report("media", "mul", h);
    h = 0;
    exclusives();
    report("media", "excl", h);
    h = 0;
    __asm__ volatile("nop\n\tyield\n\tsev");
    m(psr() & 0xf80f0000u);
    report("media", "hint", h);
    return 0;
}
