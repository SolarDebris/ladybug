/* t_plic: virt's PLIC as QEMU's sifive_plic.c, driven by the UART's THRE
 * interrupt (source 10): what priority, enable and threshold keep of a
 * write; pending following the line; MEIP only for a source above the
 * threshold; claim (the source, pending cleared, the output dropped) and
 * completion; an external interrupt taken in M-mode and handled; and the
 * S-mode context driving SEIP. */
#include "common.h"

#define PLIC 0x0c000000u
#define PRIO(n) REG32(PLIC + 4 * (n))
#define PENDING REG32(PLIC + 0x1000)
#define ENABLE(ctx) REG32(PLIC + 0x2000 + 0x80 * (ctx))
#define THRESHOLD(ctx) REG32(PLIC + 0x200000 + 0x1000 * (ctx))
#define CLAIM(ctx) REG32(PLIC + 0x200004 + 0x1000 * (ctx))
#define UART_IER REG8(0x10000001u)
#define UART_IIR REG8(0x10000002u)

static volatile u32 taken, claimed_in_handler;

static u32 mip(void) { u32 v; __asm__ volatile("csrr %0, mip" : "=r"(v)); return v; }

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    if (cause == INTR(11)) {
        taken++;
        u32 irq = CLAIM(0);
        claimed_in_handler = irq;
        report("t_plic", "iir in handler", UART_IIR);
        UART_IER = 0;
        CLAIM(0) = irq;
        return epc;
    }
    puts_("EXCEPTION cause="); puthexr(cause); puts_(" epc="); puthexr(epc); puts_(" tval="); puthexr(tval); putc_('\n');
    finish();
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    report("t_plic", "prio10", PRIO(10));
    PRIO(10) = 0xffffffffu;
    report("t_plic", "prio10 ones", PRIO(10));
    PRIO(10) = 0;
    ENABLE(0) = 0xffffffffu;
    report("t_plic", "enable ones", ENABLE(0));
    ENABLE(0) = 0;
    THRESHOLD(0) = 0xffffffffu;
    report("t_plic", "threshold ones", THRESHOLD(0));
    THRESHOLD(0) = 0;
    report("t_plic", "pending idle", PENDING);
    /* THRE: the UART raises its line at once (the transmitter is empty). */
    UART_IER = 0x02;
    report("t_plic", "pending thre", PENDING);
    report("t_plic", "mip prio 0", mip());
    ENABLE(0) = 1u << 10;
    report("t_plic", "mip enabled prio 0", mip());
    PRIO(10) = 3;
    report("t_plic", "mip prio 3", mip());
    THRESHOLD(0) = 3;
    report("t_plic", "mip threshold 3", mip());
    THRESHOLD(0) = 2;
    report("t_plic", "mip threshold 2", mip());
    report("t_plic", "claim", CLAIM(0));
    report("t_plic", "pending claimed", PENDING);
    report("t_plic", "mip claimed", mip());
    report("t_plic", "claim again", CLAIM(0));
    CLAIM(0) = 10;
    report("t_plic", "mip completed", mip());
    /* The device drives the line again: pending again. */
    UART_IER = 0;
    UART_IER = 0x02;
    report("t_plic", "pending redriven", PENDING);
    report("t_plic", "mip redriven", mip());
    /* Reading IIR acknowledges THRE: the line drops. */
    report("t_plic", "iir", UART_IIR);
    report("t_plic", "pending acked", PENDING);
    report("t_plic", "mip acked", mip());
    /* Taken in M-mode. */
    __asm__ volatile("csrw mie, %0\n\tcsrsi mstatus, 8" :: "r"(1 << 11));
    UART_IER = 0;
    UART_IER = 0x02;
    __asm__ volatile("nop\n\tnop");
    __asm__ volatile("csrci mstatus, 8\n\tcsrw mie, zero");
    report("t_plic", "taken", taken);
    report("t_plic", "claimed", claimed_in_handler);
    /* The S context: SEIP. */
    ENABLE(0) = 0;
    ENABLE(1) = 1u << 10;
    THRESHOLD(1) = 0;
    UART_IER = 0x02;
    report("t_plic", "mip s context", mip());
    report("t_plic", "claim s", CLAIM(1));
    CLAIM(1) = 10;
    UART_IER = 0;
    report("t_plic", "mip done", mip());
    return 0;
}
