/* t_muldiv: mult/multu/div/divu through HI/LO, mul, madd/maddu/msub/msubu,
 * mthi/mtlo. Division by zero is avoided (its result is UNPREDICTABLE). */
#include "common.h"

static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

int main(void) {
    u32 N = n_edge_vals;
    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], hi, lo, r;
            __asm__ volatile("mult %2, %3\n\tmfhi %0\n\tmflo %1" : "=r"(hi), "=r"(lo) : "r"(a), "r"(b) : "hi", "lo");
            m(hi); m(lo);
            __asm__ volatile("multu %2, %3\n\tmfhi %0\n\tmflo %1" : "=r"(hi), "=r"(lo) : "r"(a), "r"(b) : "hi", "lo");
            m(hi); m(lo);
            __asm__ volatile("mul %0, %1, %2" : "=r"(r) : "r"(a), "r"(b) : "hi", "lo");
            m(r);
        }
    report("muldiv", "mult", h);

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], hi, lo;
            if (b == 0) continue;
            __asm__ volatile("divu $zero, %2, %3\n\tmfhi %0\n\tmflo %1" : "=r"(hi), "=r"(lo) : "r"(a), "r"(b) : "hi", "lo");
            m(hi); m(lo);
            if (!(a == 0x80000000u && b == 0xffffffffu)) {
                __asm__ volatile("div $zero, %2, %3\n\tmfhi %0\n\tmflo %1" : "=r"(hi), "=r"(lo) : "r"(a), "r"(b) : "hi", "lo");
                m(hi); m(lo);
            }
        }
    report("muldiv", "div", h);

    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) {
            u32 a = edge_vals[i], b = edge_vals[j], hi, lo;
            __asm__ volatile("mthi %4\n\tmtlo %5\n\tmadd %2, %3\n\tmaddu %3, %2\n\tmsub %2, %2\n\tmsubu %3, %3\n\tmfhi %0\n\tmflo %1"
                             : "=r"(hi), "=r"(lo) : "r"(a), "r"(b), "r"(0x7fffffffu), "r"(0xfffffff0u) : "hi", "lo");
            m(hi); m(lo);
        }
    report("muldiv", "madd", h);
    return 0;
}
