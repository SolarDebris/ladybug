/* t_seip: mip.SEIP written while the PLIC's S-mode context drives it
 * (PLAN.md M22 D3's findings). SEIP reads as the line or'ed with a bit of
 * software's own, which QEMU's rmw_mip64 sets from any write whose mask
 * has SEIP -- CSRRW, or CSRRS/CSRRC naming it -- even when the line
 * already makes it read as one. The UART's THRE interrupt (source 10)
 * is the line; mie stays zero (nothing is taken). */
#include "common.h"

#define PLIC 0x0c000000u
#define PRIO(n) REG32(PLIC + 4 * (n))
#define ENABLE(ctx) REG32(PLIC + 0x2000 + 0x80 * (ctx))
#define THRESHOLD(ctx) REG32(PLIC + 0x200000 + 0x1000 * (ctx))
#define CLAIM(ctx) REG32(PLIC + 0x200004 + 0x1000 * (ctx))
#define UART_IER REG8(0x10000001u)
#define SEIP (1u << 9)

static u32 mip(void) { u32 v; __asm__ volatile("csrr %0, mip" : "=r"(v)); return v; }

static void line_up(void) { UART_IER = 0x02; }

static void line_down(void) {
    UART_IER = 0;
    u32 irq = CLAIM(1);
    CLAIM(1) = irq;
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    PRIO(10) = 1;
    ENABLE(0) = 0;
    ENABLE(1) = 1u << 10;
    THRESHOLD(1) = 0;

    /* CSRRW of what mip reads, the line high: SEIP written as one. */
    line_up();
    report("t_seip", "line mip", mip() & SEIP);
    __asm__ volatile("csrw mip, %0" :: "r"(mip()));
    line_down();
    report("t_seip", "csrw kept", mip() & SEIP);
    __asm__ volatile("csrc mip, %0" :: "r"(SEIP));
    report("t_seip", "csrc", mip() & SEIP);

    /* CSRRS naming SEIP, the line high. */
    line_up();
    __asm__ volatile("csrs mip, %0" :: "r"(SEIP));
    line_down();
    report("t_seip", "csrs kept", mip() & SEIP);
    __asm__ volatile("csrc mip, %0" :: "r"(SEIP));

    /* CSRRS not naming it (SSIP), the line high: no software bit. */
    line_up();
    __asm__ volatile("csrs mip, %0" :: "r"(2u));
    line_down();
    report("t_seip", "csrs other", mip() & (SEIP | 2u));
    __asm__ volatile("csrc mip, %0" :: "r"(2u));

    /* CSRRC naming it, the line high and the software bit set: cleared. */
    __asm__ volatile("csrs mip, %0" :: "r"(SEIP));
    line_up();
    __asm__ volatile("csrc mip, %0" :: "r"(SEIP));
    report("t_seip", "csrc line", mip() & SEIP);
    line_down();
    report("t_seip", "csrc after", mip() & SEIP);
    return 0;
}
