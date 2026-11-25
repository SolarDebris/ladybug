/*
 * bench/branchy.c: short basic blocks and tight loops, for bench.py's
 * "branchy" workload and M12.P's S1 (superblock traces).
 *
 * Everything else in the bench set has long straight-line blocks, where
 * block dispatch is a rounding error. This is the opposite: a data-dependent
 * switch whose arms are two or three instructions, a tight inner loop with an
 * early exit, and a short call, so the run spends its time *between* blocks.
 * If stitching blocks into traces pays anywhere, it pays here, and if it
 * costs correctness anywhere, it is the workload most likely to show it.
 *
 * The values are folded into a checksum, so a wrong result is caught like any
 * other bench workload's.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 200
#endif

/* A real call, so the trace has to cross a call boundary too. */
__attribute__((noinline)) static u32 step(u32 x) { return (x >> 3) ^ (x << 1); }

int main(void) {
    u32 acc = 0x1234567u, hits = 0;
    for (u32 n = 0; n < ITERS; n++) {
        for (u32 i = 0; i < 256; i++) {
            /* Four short arms, chosen by data: the block ends after a few
             * instructions and the next one is not statically known. */
            switch (acc & 3) {
            case 0: acc += i; break;
            case 1: acc ^= i << 2; break;
            case 2: acc -= step(i); break;
            default: acc = (acc >> 1) | (acc << 31); break;
            }
            /* A tight loop with an early exit: two blocks, few instructions. */
            for (u32 k = 0; k < 8; k++) {
                acc = acc * 5u + 1u;
                if ((acc & 0x30) == 0x30) { hits++; break; }
            }
        }
    }
    report("branchy", "acc", acc);
    report("branchy", "hits", hits);
    return 0;
}
