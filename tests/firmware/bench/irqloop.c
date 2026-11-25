/*
 * bench/irqloop.c: a hot loop of short blocks under a periodic SysTick, for
 * soak_check.py's "irq-loop" workload (and bench.py).
 *
 * The case superblock traces got wrong (found by the proofreader's
 * tools/xfz/gen3.py): when an interrupt keeps arriving at the same block
 * boundary of a hot loop, the engine sees that boundary followed by the
 * handler often enough to join them into one trace, and then runs the handler
 * inline -- no exception entry, so its return goes to the EXC_RETURN value as
 * an address and the core locks up. Real firmware does exactly this: a busy
 * loop with a timer tick.
 *
 * So the loop here is a few short blocks, and SysTick is reprogrammed to a
 * new period every PHASE iterations from a small table of co-prime-ish
 * reloads. Each period makes the interrupt land at a different set of block
 * boundaries, so one run covers several of the alignments a fixed-period
 * generator seed would cover one at a time. The handler counts and folds the
 * ticks; soak_check compares the whole CPU state hash, so an interrupt
 * delivered at a different instruction -- not only a lockup -- shows.
 */
#include "common.h"
#ifndef ITERS
#define ITERS 400000
#endif
#define PHASE 5000

static const u32 periods[] = {37, 61, 97, 131, 211, 47, 89, 173};
static volatile u32 ticks, fold;

void SysTick_Handler(void) {
    ticks++;
    fold = (fold << 7 | fold >> 25) ^ ticks;
}

int main(void) {
    u32 acc = 0x2468aceu, k = 0;
    SYST_RVR = periods[0];
    SYST_CVR = 0;
    SYST_CSR = 7;                     /* enable, interrupt, core clock */
    for (u32 n = 0; n < ITERS; n++) {
        if (n % PHASE == 0) {
            SYST_RVR = periods[(n / PHASE) & 7];
            SYST_CVR = 0;
        }
        /* Short blocks: a data-dependent branch every few instructions. */
        if (acc & 1) acc = acc * 3 + 1;
        else acc >>= 1;
        if ((acc & 0x0f) == 0x05) k++;
        acc ^= n;
    }
    SYST_CSR = 0;
    report("irqloop", "acc", acc);
    report("irqloop", "k", k);
    report("irqloop", "ticks", ticks);
    report("irqloop", "fold", fold);
    return 0;
}
