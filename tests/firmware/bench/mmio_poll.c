/*
 * bench/mmio_poll.c: MMIO polling interleaved with RAM traffic, for
 * tests/firmware/bench.py ("mmio-poll") and the IR 3 fast-memory-path check
 * (tests/firmware/fastmem_check.py). Every iteration of the inner loop:
 *   - reads a plugin register (CMSDK UART0 STATE, 0x40004004) and one core
 *     device register (SysTick CVR, 0xe000e018),
 *   - loads and stores a RAM table word right next to those reads, so a fast
 *     RAM path that misclassifies an MMIO word, or an MMIO fast path that
 *     stops calling the plugin, changes the --mmio-stats counts,
 *   - every 64th iteration writes a byte to the UART (BAUDDIV, no output) so
 *     the write side is exercised too.
 * The final sum folds in every value read, so a wrong MMIO value shows in
 * the checksum as well as in --mmio-stats. mps2-an385 layout (common.h).
 */
#include "common.h"
#ifndef ITERS
#define ITERS 200
#endif
static u32 table[256];
int main(void) {
    for (u32 i = 0; i < 256; i++) table[i] = i ^ 0xa5a5a5a5u;
    u32 acc = 0x0badf00du, busy = 0;
    for (u32 n = 0; n < ITERS; n++) {
        for (u32 i = 0; i < 256; i++) {
            u32 st = UART_STATE;                 /* plugin MMIO read */
            u32 cv = SYST_CVR;                   /* core device MMIO read */
            u32 t = table[i];                    /* RAM load */
            busy += st & 1;
            acc = (acc << 7 | acc >> 25) ^ t ^ st ^ cv;
            table[(i + 1) & 255] = t + acc;      /* RAM store */
            if ((i & 63) == 0) UART_BAUDDIV = 16 + (acc & 0xf);   /* plugin MMIO write */
        }
    }
    report("mmio", "acc", acc);
    report("mmio", "busy", busy);
    return 0;
}
