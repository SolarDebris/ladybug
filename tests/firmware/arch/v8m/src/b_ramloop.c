/*
 * arch/v8m/src/b_ramloop.c: a RAM-traffic loop in the secure world, for
 * tests/firmware/bench.py's "tz-ram" workload.
 *
 * Why it exists: the fast memory path is off whenever the address space has
 * an MMU, and the ARMv8-M Security Extension installs one (a check-only
 * translate -- see the trace format's MMU rule), so every TrustZone machine
 * runs every access through the address space today. M12.P's S2 is meant to
 * put that back; this is the workload that would show it. It is deliberately
 * load/store-heavy, over a table too big for a word or two of cache, with
 * the arithmetic kept cheap so the memory path dominates.
 *
 * ITERS is set by the build (bench.py's build_v8m); the sum is reported so a
 * run that computed the wrong thing is caught like any other bench workload.
 */
#include "rt.h"
#ifndef ITERS
#define ITERS 200
#endif
#define N 1024
static u32 table[N];

int main(void) {
    for (u32 i = 0; i < N; i++) table[i] = i * 2654435761u;
    u32 acc = 0x0badf00du;
    for (u32 n = 0; n < ITERS; n++) {
        /* Walk forwards reading, backwards writing, so no pair of accesses
         * in an iteration shares a word and a block has several of each. */
        for (u32 i = 0; i < N; i += 4) {
            u32 a = table[i], b = table[i + 1], c = table[i + 2], d = table[i + 3];
            acc = (acc << 5 | acc >> 27) ^ a ^ (b + c) ^ (d << 1);
            table[N - 1 - i] = acc + a;
            table[N - 2 - i] = acc ^ b;
            table[N - 3 - i] = acc + c;
            table[N - 4 - i] = acc ^ d;
        }
    }
    report("tzram", "acc", acc);
    g_sum = acc;
    finish();
}
