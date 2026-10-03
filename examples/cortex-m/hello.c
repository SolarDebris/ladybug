/*
 * hello.c -- the smallest useful Cortex-M firmware: print "hello" on UART0
 * and stop.
 *
 * Freestanding: no libc, no CMSIS. The UART is a PL011 at 0x4000c000, where
 * both machines/lm3s6965evb.json and machines/cortex-m-generic.json put it
 * (and where qemu-system-arm -M lm3s6965evb has it too), driven by the
 * example plugin in plugins/uart.c.
 *
 * Build: make -C examples/cortex-m
 * Run:   zig-out/bin/ladybug emu --machine machines/lm3s6965evb.json \
 *            examples/cortex-m/hello.elf
 */
#include <stdint.h>

#define UART0_BASE 0x4000c000u
#define UART_DR (*(volatile uint32_t *)(UART0_BASE + 0x000))
#define UART_FR (*(volatile uint32_t *)(UART0_BASE + 0x018))
#define FR_TXFF (1u << 5)

/* Symbols from link.ld. */
extern uint32_t _estack, _sidata, _sdata, _edata, _sbss, _ebss;

/* In .data, so the startup copy is exercised: without it this reads as
 * erased flash. */
static const char *volatile greeting = "hello\n";

/* Not inlined, so there is a function to look up, hook and skip --
 * docs/python.md and tests/capi/test_capi.c do just that. */
__attribute__((noinline)) static void uart_putc(char c) {
    while (UART_FR & FR_TXFF) {
    }
    UART_DR = (uint32_t)c;
}

__attribute__((noinline)) static void uart_puts(const char *s) {
    while (*s) uart_putc(*s++);
}

int main(void) {
    uart_puts(greeting);
    return 0;
}

void reset_handler(void) {
    uint32_t *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss;) *dst++ = 0;
    main();
    /* A branch to itself with no interrupts enabled: ladybug reports it as
     * `stop: halt`. */
    for (;;) {
    }
}

void default_handler(void) {
    for (;;) {
    }
}

/* The vector table: initial SP, then the reset handler (the linker sets the
 * Thumb bit on function addresses). The rest are caught by one loop. */
__attribute__((section(".isr_vector"), used)) void (*const vectors[16])(void) = {
    (void (*)(void))&_estack,
    reset_handler,
    default_handler, /* NMI */
    default_handler, /* HardFault */
    default_handler, default_handler, default_handler, 0, 0, 0, 0,
    default_handler, /* SVCall */
    default_handler, 0,
    default_handler, /* PendSV */
    default_handler, /* SysTick */
};
