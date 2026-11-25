/*
 * bench/loop.c: a tight Thumb-2 ALU + load/store loop for tests/firmware/bench.py.
 * ITERS (from the compiler command line) passes over a 256-word table: each
 * pass loads a word, mixes it with shifts, adds and eors, stores it back and
 * branches. Prints the checksum, "DONE <sum>", then WFI (common.c's finish).
 * Built for mps2-an385 (CMSDK UART0), so QEMU -M mps2-an385 runs it too.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 1000
#endif
static u32 table[256];
int main(void) {
    for (u32 i = 0; i < 256; i++) table[i] = i * 0x01010101u;
    u32 acc = 0x12345678u;
    for (u32 n = 0; n < ITERS; n++) {
        u32 *p = table;
        for (u32 i = 0; i < 256; i += 4) {
            u32 a = p[i], b = p[i + 1], c = p[i + 2], d = p[i + 3];
            acc = (acc << 3 | acc >> 29) ^ a;
            acc += b ^ (c >> 7);
            acc ^= d + n;
            p[i] = a + (acc & 0xff);
            p[i + 1] = b ^ acc;
        }
    }
    report("bench", "loop", acc);
    return 0;
}
