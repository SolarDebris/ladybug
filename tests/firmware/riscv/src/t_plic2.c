/* t_plic2: a claimed source whose line stays high (PLAN.md M29 EX-2). QEMU's
 * sifive_plic.c pends a source only when its device raises the line
 * (sifive_plic_irq_request); a claim clears the pending bit, and nothing
 * sets it again while the line just stays high -- completion leaves the
 * source idle until the device raises the line once more. Driven by the
 * UART's THRE interrupt (source 10); every value is read with no UART
 * output in between (printing moves the THRE line) and printed after. */
#include "common.h"

#define PLIC 0x0c000000u
#define PRIO(n) REG32(PLIC + 4 * (n))
#define PENDING REG32(PLIC + 0x1000)
#define ENABLE(ctx) REG32(PLIC + 0x2000 + 0x80 * (ctx))
#define THRESHOLD(ctx) REG32(PLIC + 0x200000 + 0x1000 * (ctx))
#define CLAIM(ctx) REG32(PLIC + 0x200004 + 0x1000 * (ctx))
#define UART_IER REG8(0x10000001u)

static u32 mip(void) { u32 v; __asm__ volatile("csrr %0, mip" : "=r"(v)); return v; }

int main(void) {
    __asm__ volatile("csrw mie, zero");
    PRIO(10) = 1;
    ENABLE(0) = 1u << 10;
    THRESHOLD(0) = 0;
    /* The transmitter idle: THRE stays up once raised. */
    while (!(UART_LSR & 0x40)) {}
    UART_IER = 0x02;
    u32 p_raised = PENDING;
    u32 m_raised = mip() & (1u << 11);
    u32 c1 = CLAIM(0);
    u32 p_claimed = PENDING;
    u32 m_claimed = mip() & (1u << 11);
    CLAIM(0) = c1;
    u32 p_done = PENDING;
    u32 m_done = mip() & (1u << 11);
    u32 c2 = CLAIM(0);
    if (c2) CLAIM(0) = c2;
    /* The device raises its line again: pending again. */
    UART_IER = 0;
    UART_IER = 0x02;
    u32 p_again = PENDING;
    u32 c3 = CLAIM(0);
    if (c3) CLAIM(0) = c3;
    UART_IER = 0;
    report("t_plic2", "pending raised", p_raised);
    report("t_plic2", "mip raised", m_raised);
    report("t_plic2", "claim", c1);
    report("t_plic2", "pending claimed", p_claimed);
    report("t_plic2", "mip claimed", m_claimed);
    report("t_plic2", "pending completed", p_done);
    report("t_plic2", "mip completed", m_done);
    report("t_plic2", "claim after", c2);
    report("t_plic2", "pending raised again", p_again);
    report("t_plic2", "claim again", c3);
    return 0;
}
