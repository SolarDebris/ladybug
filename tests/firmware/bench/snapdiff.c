/*
 * bench/snapdiff.c: a known function for the `ladybug snapshot diff` check
 * (tests/firmware/snapshot_check.py). scribble() is a leaf that writes a
 * fixed pattern to target[32..96) and nothing else (no stack frame: it is
 * noinline, takes its arguments in registers and calls nothing).
 * snapshot_check.py snapshots at its entry and at after_scribble()'s entry
 * (called right after it) and checks that the diff shows exactly those 64
 * bytes of memory, plus the registers, and nothing else outside the stack.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 1
#endif
u8 target[256] __attribute__((aligned(256)));
u32 sink;

__attribute__((noinline)) void scribble(u8 *p, u32 n, u32 seed) {
    for (u32 i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        p[i] = (u8)(seed >> 16) | 1;   /* never 0, so every byte differs from .bss */
    }
}

__attribute__((noinline)) void after_scribble(void) { __asm__ volatile("" ::: "memory"); }

int main(void) {
    for (u32 i = 0; i < 256; i++) sink += target[i];   /* touch target before the call */
    scribble(target + 32, 64, ITERS);
    after_scribble();
    u32 h = 0;
    for (u32 i = 0; i < 256; i++) h = (h << 5 | h >> 27) ^ target[i];
    report("snapdiff", "hash", h);
    return 0;
}
