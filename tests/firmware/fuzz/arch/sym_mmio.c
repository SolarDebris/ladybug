/*
 * sym_mmio.c -- FT-13 S4's MMIO waits (PLAN.md M33): peripheral reads
 * whose use M24's in-block inference cannot see, each register read in a
 * function of its own and tested by its caller (or its caller's caller),
 * so `--sym-mmio` models them from what the code after the read tests:
 *
 *   wait_ready  a status-bit wait: SR's bit 5 (TXE), polled until set
 *               -> a set whose first value leaves the wait (0x20, then 0)
 *   handshake   a multi-register handshake: a command written, the wait,
 *               the error bits (3 and 0) of SR read again and tested
 *               together (-> masked 0x9), then the data register's reply
 *               compared with two constants (-> set 0xa5, 0x3c): 0xa5
 *               reaches win_hs, 0x3c win_alt
 *
 * The device is unmodelled (the machine has "unmapped": "fuzz"), so each
 * read takes input. By -D from the Makefile, as sym.c:
 *   SYM_CM        a Cortex-M3 with its own vectors: the device at 0x40004000
 *   FZ_MMIO=ADDR  the device at ADDR (RV32 and MIPS fz-* boards)
 */
#include <stdint.h>

#if defined(SYM_CM)
#define FZ_MMIO 0x40004000u
#endif
#define REG(off) (*(volatile uint32_t *)(FZ_MMIO + (off)))
#define SR REG(0x10)
#define DR REG(0x14)
#define CMD REG(0x18)

volatile uint32_t wins;

__attribute__((noinline)) void win_wait(void) { wins |= 1; }
__attribute__((noinline)) void win_hs(void) { wins |= 2; }
__attribute__((noinline)) void win_alt(void) { wins |= 4; }

/* One read site each: the value leaves the function before it is tested. */
__attribute__((noinline)) uint32_t sr_poll(void) { return SR; }
__attribute__((noinline)) uint32_t sr_check(void) { return SR; }
__attribute__((noinline)) uint32_t dr_read(void) { return DR; }

__attribute__((noinline)) int ready(void) { return (sr_poll() >> 5) & 1; }

__attribute__((noinline)) void wait_ready(void) {
    while (!ready()) {
    }
}

__attribute__((noinline)) int handshake(void) {
    CMD = 0x5a;
    wait_ready();
    if (sr_check() & 0x9) return -1;
    uint32_t r = dr_read();
    if (r == 0xa5) {
        win_hs();
        return 0;
    }
    if (r == 0x3c) {
        win_alt();
        return 1;
    }
    return -2;
}

__attribute__((noinline)) int main(void) {
    wait_ready();
    win_wait();
    for (;;) handshake();
}

#if defined(SYM_CM)
void Reset_Handler(void) { main(); }
__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }
extern uint32_t _estack;
__attribute__((section(".isr_vector"), used)) void (*const vt[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
#endif
