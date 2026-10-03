/*
 * bench/aliaswrite.c: writes that land somewhere other than where the
 * instruction aimed, for tests/firmware/memwatch_check.py.
 *
 * On mps2-an385 the Cortex-M SRAM bit-band window at 0x22000000 aliases
 * SRAM: bit b of the byte at 0x20000000+off is the word at
 * 0x22000000 + off*32 + b*4. Every iteration sets and clears one bit of
 * `target` through that window, so the write the guest issues names a
 * bit-band address while the byte that changes is `target`'s. A trace, a
 * watchpoint and an on_write hook must all report the byte, not the window
 * (docs/trace-format.md flag 6, docs/debugger.md, docs/instrumentation.md).
 *
 * `plain` is written normally in between, as a control: the same checks must
 * see those writes unchanged.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 4
#endif
#define BITBAND(addr, bit) (*(volatile u32 *)(0x22000000u + (((u32)(addr) - 0x20000000u) * 32u) + ((bit) * 4u)))

volatile u8 target;      /* written only through the bit-band window */
volatile u32 plain;      /* written normally */

int main(void) {
    u32 acc = 0;
    for (u32 n = 0; n < ITERS; n++) {
        for (u32 b = 0; b < 8; b++) {
            BITBAND(&target, b) = 1;      /* an aliased write: one byte changes */
            acc += target;
            plain = acc;                  /* a plain write, as a control */
        }
        for (u32 b = 0; b < 8; b++) {
            BITBAND(&target, b) = 0;
            acc += target;
        }
    }
    report("alias", "target", target);
    report("alias", "acc", acc);
    report("alias", "plain", plain);
    return 0;
}
