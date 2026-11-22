/* echo: the console as replay_check.py's fast check types into it (M18).
 * Not a ground-truth test (no QEMU oracle; it never finishes): it waits
 * for input in WFI, woken by the UART's receive interrupt through the
 * PLIC (taken as a wakeup only: mstatus.MIE stays clear), and echoes each
 * byte, upper-cased; each line ends with its length and a running hash,
 * so a byte that arrives at another instant shows in the output. */
#include "common.h"

#define PLIC 0x0c000000u
#define PRIO(n) REG32(PLIC + 4 * (n))
#define ENABLE(ctx) REG32(PLIC + 0x2000 + 0x80 * (ctx))
#define THRESHOLD(ctx) REG32(PLIC + 0x200000 + 0x1000 * (ctx))
#define CLAIM(ctx) REG32(PLIC + 0x200004 + 0x1000 * (ctx))
#define UART_RBR REG8(0x10000000u)
#define UART_IER REG8(0x10000001u)
#define UART_IRQ 10

static u32 rdtime(void) {
    u32 t;
    __asm__ volatile("csrr %0, time" : "=r"(t));
    return t;
}

int main(void) {
    PRIO(UART_IRQ) = 1;
    ENABLE(0) = 1u << UART_IRQ;
    THRESHOLD(0) = 0;
    UART_IER = 1; /* received data available */
    __asm__ volatile("csrs mie, %0" ::"r"(1u << 11)); /* MEIE */
    puts_("echo ready\n");
    u32 n = 0, h = 0;
    for (;;) {
        while (!(UART_LSR & 1)) {
            /* Claim and complete the wakeup already served, or the PLIC
             * keeps MEIP up and WFI never sleeps again. A byte that comes
             * in between pends it afresh. */
            u32 id = CLAIM(0);
            if (id) CLAIM(0) = id;
            if (UART_LSR & 1) break;
            __asm__ volatile("wfi");
        }
        char c = (char)UART_RBR;
        /* When it was read, as well as what: the replay must match both. */
        h = (h * 31) ^ (u8)c ^ (rdtime() >> 4);
        if (c == '\r' || c == '\n') {
            puts_(" ["); puthex(n); putc_(' '); puthex(h); puts_("]\n");
            n = 0;
            continue;
        }
        putc_(c >= 'a' && c <= 'z' ? c - 32 : c);
        n++;
    }
}
