/*
 * bench/smc.c: self-modifying code in a hot loop, for soak_check.py's "smc"
 * workload.
 *
 * A two-instruction Thumb function lives in RAM (`movs r0, #imm; bx lr`) and
 * is called from a hot loop -- hot enough that the call, the function and the
 * return are translated, optimised and joined into a trace. Every PATCH
 * iterations the loop rewrites the function's immediate (followed by DSB and
 * ISB, as the architecture asks), so from then on the function must return
 * the new value. A translation or a trace that still holds the old code
 * returns the old value, and the sum -- and the CPU state hash soak_check
 * compares -- comes out different.
 *
 * Two phases. In the first, the patch is a rarely taken branch, so the hot
 * chain is call-and-return and goes stale from outside. In the second, the
 * loop rewrites the function on *every* iteration before calling it, so the
 * store and the instruction it overwrites are in the same hot chain: a trace
 * built from that chain runs code it has just overwritten, which is the case
 * an invalidation applied only at block boundaries misses.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 200000
#endif
#define PATCH 997            /* not a power of two: patches land mid-chain */

/* Two halfwords: movs r0, #imm (0x2000 | imm) and bx lr (0x4770). Aligned so
 * the function is one word, and in .data so it is in RAM. */
static volatile u16 code[2] __attribute__((aligned(4))) = {0x2000 | 1, 0x4770};

typedef u32 (*fn_t)(void);

int main(void) {
    fn_t f = (fn_t)((u32)code | 1);     /* Thumb */
    u32 sum = 0, imm = 1;
    for (u32 n = 0; n < ITERS; n++) {
        if (n % PATCH == PATCH - 1) {
            imm = (imm * 7 + 3) & 0xff;
            code[0] = (u16)(0x2000 | imm);
            __asm__ volatile("dsb\n\tisb" ::: "memory");
        }
        sum = (sum << 1 | sum >> 31) + f();
    }
    /* Phase two: write, then run what was written, every time. */
    for (u32 n = 0; n < ITERS; n++) {
        code[0] = (u16)(0x2000 | (n & 0xff));
        __asm__ volatile("dsb\n\tisb" ::: "memory");
        sum = (sum << 1 | sum >> 31) + f();
    }
    report("smc", "sum", sum);
    report("smc", "imm", imm);
    return 0;
}
