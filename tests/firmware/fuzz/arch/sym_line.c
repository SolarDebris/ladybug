/*
 * sym_line.c -- FT-13 S4's proofreading (PLAN.md M33): a line reader. The
 * data register's byte is compared with '\n' by the loop's own exit, and
 * with '0' and '9' by a range test inside the loop. A model of the read
 * must keep every value any branch on it tests: S4 took the range test
 * (its outcome repeats across three reads) for a wait's "stay", solved the
 * exit for it alone and modelled DR as `set [0x30, 0x0]`, 0x0a gone --
 * win_line out of reach under --sym-mmio.
 *
 *   win_digit  a byte in '0'..'9'
 *   win_line   a '\n'
 *
 * By -D from the Makefile, as sym_mmio.c: SYM_CM a Cortex-M3 with the
 * device at 0x40004000, FZ_MMIO=ADDR the device at ADDR (RV32 and MIPS).
 */
#include <stdint.h>

#if defined(SYM_CM)
#define FZ_MMIO 0x40004000u
#endif
#define REG(off) (*(volatile uint32_t *)(FZ_MMIO + (off)))
#define DR REG(0x14)

volatile uint32_t wins;

__attribute__((noinline)) void win_digit(void) { wins |= 1; }
__attribute__((noinline)) void win_line(void) { wins |= 2; }
__attribute__((noinline)) uint32_t dr_read(void) { return DR; }

__attribute__((noinline)) int main(void) {
    for (;;) {
        uint32_t c;
        while ((c = dr_read() & 0xff) != '\n') {
            if (c >= '0' && c <= '9') win_digit();
        }
        win_line();
    }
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
