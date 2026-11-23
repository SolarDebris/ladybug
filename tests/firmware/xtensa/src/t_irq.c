/* t_irq: interrupts by level -- the level-1 software interrupt (7) set by
 * WSR INTSET, held off by PS.INTLEVEL and INTENABLE and taken through the
 * user vector (EXCCAUSE 4) when RSIL lowers the level; INTCLEAR; WAITI
 * with one pending; the 16550's THRE interrupt on external line 0 (a
 * level-type interrupt, low again once IIR is read); and on dc233c the
 * level-3 software interrupt (11) through its own vector (RFI 3), which
 * INTLEVEL 3 masks. */
#include "common.h"

#define UART_IER REG8(UART_BASE + 1 * 4)
#define UART_IIR REG8(UART_BASE + 2 * 4)

static volatile u32 n_int, int_bits, n_exc;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)vaddr;
    (void)regs;
    if (cause != 4) {
        n_exc++;
        mix(cause);
        return epc + 3;
    }
    u32 pend = RSR(interrupt) & RSR(intenable);
    n_int++;
    int_bits = (int_bits << 4) ^ pend;
    mix(pend);
    if (pend & (1u << 7)) WSR(intclear, 1u << 7);
    if (pend & 1u) {
        mix(UART_IIR);
        UART_IER = 0;
        WSR(intenable, RSR(intenable) & ~1u);
    }
    return epc;
}

static u32 software(void) {
    n_int = 0;
    int_bits = 0;
    u32 seen[4];
    WSR(intenable, 1u << 7);
    WSR(intset, 1u << 7);
    seen[0] = n_int;               /* masked by INTLEVEL 15 */
    seen[1] = RSR(interrupt);
    __asm__ volatile("rsil a8, 0\n\tnop\n\trsil a8, 15" ::: "a8", "memory");
    seen[2] = n_int;
    /* Pending but disabled, then INTCLEAR. */
    WSR(intenable, 0);
    WSR(intset, 1u << 7);
    __asm__ volatile("rsil a8, 0\n\tnop\n\trsil a8, 15" ::: "a8", "memory");
    seen[3] = n_int;
    u32 before = RSR(interrupt);
    WSR(intclear, 1u << 7);
    u32 after = RSR(interrupt);
    /* INTSET of a non-software interrupt does nothing. */
    WSR(intset, 1u);
    u32 hw = RSR(interrupt);
    return seen[0] ^ (seen[1] << 4) ^ (seen[2] << 12) ^ (seen[3] << 16) ^ (before << 20) ^ after ^ (hw << 8);
}

static u32 waiti_pending(void) {
    n_int = 0;
    WSR(intenable, 1u << 7);
    WSR(intset, 1u << 7);
    __asm__ volatile("waiti 0\n\tnop\n\trsil a8, 15" ::: "a8", "memory");
    WSR(intenable, 0);
    return n_int;
}

static u32 uart_irq(void) {
    n_int = 0;
    int_bits = 0;
    WSR(intenable, 1u);
    UART_IER = 0x02;               /* THRE: at once, the transmitter is idle */
    u32 set = RSR(interrupt) & 1u;
    __asm__ volatile("rsil a8, 0\n\tnop\n\tnop\n\trsil a8, 15" ::: "a8", "memory");
    return (n_int << 8) ^ int_bits ^ (set << 16) ^ (RSR(interrupt) << 20);
}

#ifdef CORE_DC233C
static u32 level3(void) {
    u32 c0 = level_count[3];
    WSR(intenable, 1u << 11);
    WSR(intset, 1u << 11);
    __asm__ volatile("rsil a8, 3\n\tnop\n\trsil a8, 2\n\tnop\n\trsil a8, 15" ::: "a8", "memory");
    u32 c1 = level_count[3];
    u32 seen = level_intset[3];
    WSR(intenable, 0);
    return ((c1 - c0) << 24) ^ seen ^ (RSR(intenable) << 4);
}
#endif

int main(void) {
    report("t_irq", "software", software());
    report("t_irq", "waiti", waiti_pending());
    report("t_irq", "uart", uart_irq());
#ifdef CORE_DC233C
    report("t_irq", "level3", level3());
#endif
    report("t_irq", "exc", n_exc);
    return 0;
}
