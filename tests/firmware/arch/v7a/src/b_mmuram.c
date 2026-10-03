/*
 * arch/v7a/src/b_mmuram.c: RAM traffic with the ARMv7-A MMU on, for
 * tests/firmware/bench.py's "a-mmu" workload and M12.P's S2 (the fast memory
 * path under an MMU, A-profile half).
 *
 * It identity-maps RAM and the UART with short-descriptor 1 MB sections, as
 * t_mmu does (and t_mmu is the trace-identical test that says this mapping
 * is walked right), enables the MMU, then runs a load/store loop over four
 * tables placed in four *different* sections. So a translation cache has
 * real work: consecutive accesses cross sections every few instructions,
 * rather than living in one page a single TLB entry would cover.
 *
 * No faults are taken: the point is the cost of translating on the hot path,
 * not exception entry. ITERS is set by the build (bench.py's build_v7a), and
 * the folded sum is reported so a wrong result is caught.
 *
 * bench.py compiles this one file for ARMv5TE, so the loop is made of
 * instructions every A32 decoder has: built for the A15, clang uses the
 * ARMv6/v7 media instructions (uxtb, bfc, ubfx, rev...) for the masks, and
 * this workload is meant to measure the MMU, not the decoder. The barriers are
 * therefore the CP15 forms (c7,c10,4 for DSB; c7,c5,4 for ISB), which ARMv7-A
 * still executes.
 */
#include "rt.h"
#ifndef ITERS
#define ITERS 100
#endif
#define N 256
static u32 __attribute__((aligned(16384))) ttb[4096];

/* Four tables, a megabyte apart: four sections, four translations. */
#define T(k) ((volatile u32 *)(0x40400000u + (k) * 0x100000u))
#define DSB() __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(0u):"memory")
#define ISB() __asm__ volatile("mcr p15,0,%0,c7,c5,4"::"r"(0u):"memory")

static void map_section(u32 va, u32 pa, u32 ap, u32 xn) {
    ttb[va >> 20] = (pa & 0xFFF00000u) | (ap << 10) | (xn << 4) | (1u << 1);
}

int main(void) {
    for (u32 i = 0; i < 4096; i++) ttb[i] = 0;
    for (u32 va = 0x40000000u; va < 0x48000000u; va += 0x100000u) map_section(va, va, 3, 0);
    map_section(0x09000000u, 0x09000000u, 3, 1);                /* UART, XN */
    __asm__ volatile("mcr p15,0,%0,c2,c0,0"::"r"((u32)ttb));     /* TTBR0 */
    __asm__ volatile("mcr p15,0,%0,c2,c0,2"::"r"(0u));           /* TTBCR = 0 */
    __asm__ volatile("mcr p15,0,%0,c3,c0,0"::"r"(0x55555555u));  /* DACR: client */
    __asm__ volatile("mcr p15,0,%0,c8,c7,0"::"r"(0u));           /* TLBIALL */
    DSB(); ISB();
    u32 sctlr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(sctlr));
    __asm__ volatile("mcr p15,0,%0,c1,c0,0"::"r"(sctlr | 1u));
    DSB(); ISB();

    for (u32 k = 0; k < 4; k++)
        for (u32 i = 0; i < N; i++) T(k)[i] = i * 2654435761u + k;
    u32 acc = 0x0badf00du;
    for (u32 n = 0; n < ITERS; n++) {
        for (u32 i = 0; i < N; i++) {
            /* One access in each of the four sections per step. */
            u32 a = T(0)[i], b = T(1)[i], c = T(2)[N - 1 - i], d = T(3)[i ^ 7];
            acc = (acc << 3 | acc >> 29) ^ a ^ (b + c) ^ d;
            T(i & 3)[(i * 5) & (N - 1)] = acc;
        }
    }
    report("ammu", "acc", acc);
    return 0;
}
