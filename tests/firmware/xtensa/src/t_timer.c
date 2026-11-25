/* t_timer: CCOUNT and the CCOMPAREn timers, on QEMU's -icount time --
 * CCOUNT across a known stretch of instructions, WSR CCOUNT, CCOMPARE0's
 * interrupt (6, level 1) polled in INTERRUPT and taken, WAITI until it,
 * a CCOMPARE write clearing it; on dc233c CCOMPARE1 (10, level 3) and
 * CCOMPARE2 (13, level 5) through their vectors. */
#include "common.h"

static volatile u32 n_int, last_pend;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)vaddr;
    (void)regs;
    if (cause != 4) {
        mix(cause);
        return epc + 3;
    }
    u32 pend = RSR(interrupt) & RSR(intenable);
    n_int++;
    last_pend = pend;
    mix(pend);
    if (pend & (1u << 6)) {
        WSR(intenable, RSR(intenable) & ~(1u << 6));
        WSR(ccompare0, RSR(ccompare0));
    }
    return epc;
}

static u32 count(void) {
    u32 a, b, c;
    __asm__ volatile("rsr.ccount %0\n\t"
                     "movi a8, 100\n1:\taddi a8, a8, -1\n\tbnez a8, 1b\n\t"
                     "rsr.ccount %1\n\trsr.ccount %2"
                     : "=&a"(a), "=&a"(b), "=&a"(c) : : "a8");
    u32 w1, w2;
    __asm__ volatile("movi a8, 0x12340000\n\twsr.ccount a8\n\trsr.ccount %0\n\tnop\n\tnop\n\trsr.ccount %1"
                     : "=&a"(w1), "=&a"(w2) : : "a8");
    return (b - a) ^ ((c - b) << 8) ^ (w1 << 4) ^ (w2 - w1) << 24;
}

static u32 polled(void) {
    u32 now = RSR(ccount);
    WSR(ccompare0, now + 20);
    u32 n = 0;
    while (!(RSR(interrupt) & (1u << 6)) && n < 100000) n++;
    u32 set = RSR(interrupt);
    WSR(ccompare0, now);           /* any write clears it */
    return (n << 8) ^ set ^ (RSR(interrupt) << 16);
}

static u32 taken(void) {
    n_int = 0;
    u32 now = RSR(ccount);
    WSR(ccompare0, now + 30);
    WSR(intenable, 1u << 6);
    u32 n = 0;
    __asm__ volatile("rsil a8, 0" ::: "a8");
    while (n_int == 0 && n < 100000) n++;
    __asm__ volatile("rsil a8, 15" ::: "a8");
    return (n << 8) ^ n_int ^ (last_pend << 20);
}

static u32 waiti_timer(void) {
    n_int = 0;
    u32 now = RSR(ccount);
    WSR(ccompare0, now + 500);
    WSR(intenable, 1u << 6);
    __asm__ volatile("waiti 0\n\trsil a8, 15" ::: "a8", "memory");
    u32 then = RSR(ccount);
    return n_int ^ ((then - now) << 4);
}

#ifdef CORE_DC233C
static u32 high(void) {
    u32 c3 = level_count[3], c5 = level_count[5];
    u32 now = RSR(ccount);
    WSR(ccompare1, now + 40);
    WSR(ccompare2, now + 80);
    WSR(intenable, (1u << 10) | (1u << 13));
    __asm__ volatile("rsil a8, 0" ::: "a8");
    u32 n = 0;
    while (level_count[5] == c5 && n < 100000) n++;
    __asm__ volatile("rsil a8, 15" ::: "a8");
    WSR(intenable, 0);
    WSR(ccompare1, 0);
    WSR(ccompare2, 0);
    return ((level_count[3] - c3) << 28) ^ ((level_count[5] - c5) << 24) ^ level_intset[3] ^ (level_intset[5] << 1) ^ (n << 4);
}
#endif

int main(void) {
    report("t_timer", "count", count());
    report("t_timer", "polled", polled());
    report("t_timer", "taken", taken());
    report("t_timer", "waiti", waiti_timer());
#ifdef CORE_DC233C
    report("t_timer", "high", high());
#endif
    return 0;
}
