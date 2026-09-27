/* t_mul: A32 multiply family. v4T: mul, mla, umull, umlal, smull, smlal.
 * v5TE adds: clz, qadd/qsub/qdadd/qdsub, smulbb/smlabb (built only for
 * ARCH!=v4t via __ARM_FEATURE_DSP). */
#include "rt.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
int main(void) {
    u32 N = n_edge_vals;
    h = 0;
    for (u32 i = 0; i < N; i++) for (u32 j = 0; j < N; j++) {
        u32 a = edge_vals[i], b = edge_vals[j], r, lo, hi;
        __asm__("mul %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("mla %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(0x1234u)); m(r);
        __asm__("umull %0, %1, %2, %3" : "=&r"(lo), "=&r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
        __asm__("smull %0, %1, %2, %3" : "=&r"(lo), "=&r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
        lo = 0xffffffffu; hi = 0x7fffffffu;
        __asm__("umlal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
        lo = 1; hi = 0x80000000u;
        __asm__("smlal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b)); m(lo); m(hi);
    }
    report("mul", "long", h);
#if defined(__ARM_FEATURE_DSP) || defined(__ARM_ARCH_5TE__)
    h = 0;
    for (u32 i = 0; i < N; i++) for (u32 j = 0; j < N; j++) {
        u32 a = edge_vals[i], b = edge_vals[j], r;
        __asm__("clz %0, %1" : "=r"(r) : "r"(a)); m(r);
        __asm__("qadd %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("qsub %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("qdadd %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("smulbb %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("smlabb %0, %1, %2, %3" : "=r"(r) : "r"(a), "r"(b), "r"(7u)); m(r);
        __asm__("smultt %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
        __asm__("smulwb %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); m(r);
    }
    report("mul", "dsp_v5te", h);
#endif
    return 0;
}
