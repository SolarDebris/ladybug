/*
 * t_muldiv: MUL/MULS, MLA, MLS, UMULL, SMULL, UMLAL, SMLAL, SDIV, UDIV.
 * Includes divide-by-zero (result 0 with CCR.DIV_0_TRP clear) and
 * INT_MIN / -1 (result INT_MIN, no trap).
 */
#include "common.h"

static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

int main(void) {
    u32 N = n_edge_vals;

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 r, f;
            __asm__ volatile("msr apsr_nzcvq, %[fin]\n\t"
                             "muls %[r], %[b], %[r]\n\t"
                             "mrs %[f], apsr"
                             : [r] "=l"(r), [f] "=&r"(f)
                             : "0"(edge_vals[i]), [b] "l"(edge_vals[j]),
                               [fin] "r"(0x30000000u) /* C,V set: must survive */
                             : "cc");
            m(r); m(f);
        }
    report("muldiv", "muls", h);

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], r1, r2;
            __asm__("mla %0, %2, %3, %4" : "=r"(r1) : "0"(0), "r"(a), "r"(b), "r"(0x11111111u));
            __asm__("mls %0, %1, %2, %3" : "=r"(r2) : "r"(a), "r"(b), "r"(0x11111111u));
            m(r1); m(r2);
        }
    report("muldiv", "mla_mls", h);

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], lo, hi;
            __asm__("umull %0, %1, %2, %3" : "=&r"(lo), "=&r"(hi) : "r"(a), "r"(b));
            m(lo); m(hi);
            __asm__("smull %0, %1, %2, %3" : "=&r"(lo), "=&r"(hi) : "r"(a), "r"(b));
            m(lo); m(hi);
            lo = 0xffffffffu; hi = 0x7fffffffu;
            __asm__("umlal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b));
            m(lo); m(hi);
            lo = 0x80000000u; hi = 0xffffffffu;
            __asm__("smlal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(a), "r"(b));
            m(lo); m(hi);
        }
    report("muldiv", "long", h);

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], q, s;
            __asm__ volatile("udiv %0, %1, %2" : "=r"(q) : "r"(a), "r"(b));
            __asm__ volatile("sdiv %0, %1, %2" : "=r"(s) : "r"(a), "r"(b));
            m(q); m(s);
        }
    report("muldiv", "div", h);

    /* the two corner cases, reported on their own so a failure is obvious */
    u32 q;
    __asm__ volatile("udiv %0, %1, %2" : "=r"(q) : "r"(1234u), "r"(0u));
    report("muldiv", "udiv_by_0", q);
    __asm__ volatile("sdiv %0, %1, %2" : "=r"(q) : "r"(0x80000000u), "r"(0xffffffffu));
    report("muldiv", "sdiv_min_m1", q);
    return 0;
}
