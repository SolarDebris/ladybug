/*
 * app.c -- two versions of one firmware for `ladybug bdiff` (PLAN.md M28
 * PK-3, tests/firmware/bdiff_check.py).
 *
 * A motor controller with eight PWM channels: commands on UART0 (a PL011),
 * one per line --
 *   S i v   set channel i to v (writes the PWM block's CH[i])
 *   G i     print channel i
 *   Q       stop
 * The PWM block is at 0x40020000, which no model owns ("unmapped": "log"):
 * its accesses are the device accesses the diff compares. CH[0..7] are at
 * +0x00..+0x1c and CTRL, the block's enable, at +0x20.
 *
 * Version 1 (the default) has an off-by-one in the range check: `S 8 v`
 * writes CTRL. Version 2 (-DV2, the fix) rejects it, and logs the rejection
 * through a new function placed first in the file -- so every function of
 * version 2 lies at a different address from version 1's, and only names
 * can align them.
 *
 * Build: zig cc -target thumb-freestanding-eabi -mcpu=cortex_m3 -Os
 *        -ffreestanding -nostdlib -T ../../../examples/cortex-m/link.ld
 *        [-DV2] app.c -o app.elf      (bdiff_check.py does)
 */
#include <stdint.h>

#define UART0_BASE 0x4000c000u
#define UART_DR (*(volatile uint32_t *)(UART0_BASE + 0x000))
#define UART_FR (*(volatile uint32_t *)(UART0_BASE + 0x018))
#define FR_RXFE (1u << 4)
#define FR_TXFF (1u << 5)

#define PWM_BASE 0x40020000u
#define PWM_CH(i) (*(volatile uint32_t *)(PWM_BASE + 4u * (i)))
#define CHANNELS 8u

extern uint32_t _estack, _sidata, _sdata, _edata, _sbss, _ebss;

static uint32_t shadow[CHANNELS + 1];

#define NOINLINE __attribute__((noinline))

NOINLINE static void uart_putc(char c);
NOINLINE static void uart_puts(const char *s);

#ifdef V2
static uint32_t rejected;

/* The fix's own function: first in the file, so it moves everything. */
NOINLINE static void log_reject(uint32_t i) {
    rejected++;
    uart_puts("ERR range ");
    uart_putc((char)('0' + (i % 10u)));
    uart_putc('\n');
}
#endif

NOINLINE static void uart_putc(char c) {
    while (UART_FR & FR_TXFF) {
    }
    UART_DR = (uint32_t)c;
}

NOINLINE static void uart_puts(const char *s) {
    while (*s) uart_putc(*s++);
}

NOINLINE static int uart_getc(void) {
    while (UART_FR & FR_RXFE) {
    }
    return (int)(UART_DR & 0xffu);
}

NOINLINE static uint32_t read_line(char *buf, uint32_t cap) {
    uint32_t n = 0;
    for (;;) {
        int c = uart_getc();
        if (c == '\n' || c == '\r') break;
        if (n + 1 < cap) buf[n++] = (char)c;
    }
    buf[n] = 0;
    return n;
}

NOINLINE static uint32_t parse_uint(const char **p) {
    uint32_t v = 0;
    while (**p == ' ') (*p)++;
    while (**p >= '0' && **p <= '9') v = v * 10u + (uint32_t)(*(*p)++ - '0');
    return v;
}

NOINLINE static void pwm_write(uint32_t i, uint32_t v) {
    shadow[i] = v;
    PWM_CH(i) = v;
}

NOINLINE static void print_uint(uint32_t v) {
    char buf[12];
    int n = 0;
    do {
        buf[n++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v);
    while (n) uart_putc(buf[--n]);
    uart_putc('\n');
}

NOINLINE static void cmd_set(const char *args) {
    uint32_t i = parse_uint(&args);
    uint32_t v = parse_uint(&args);
#ifdef V2
    if (i >= CHANNELS) {
        log_reject(i);
        return;
    }
#else
    if (i > CHANNELS) { /* the bug: channel 8 is CTRL */
        uart_puts("ERR range\n");
        return;
    }
#endif
    pwm_write(i, v);
    uart_puts("OK\n");
}

NOINLINE static void cmd_get(const char *args) {
    uint32_t i = parse_uint(&args);
    if (i >= CHANNELS) {
        uart_puts("ERR range\n");
        return;
    }
    (void)PWM_CH(i); /* a read the device sees (unmapped: it reads 0) */
    print_uint(shadow[i]);
}

int main(void) {
    char line[32];
    uart_puts("pwm ready\n");
    for (;;) {
        if (read_line(line, sizeof line) == 0) continue;
        if (line[0] == 'S') cmd_set(line + 1);
        else if (line[0] == 'G') cmd_get(line + 1);
        else if (line[0] == 'Q') break;
        else uart_puts("?\n");
    }
    uart_puts("bye\n");
    return 0;
}

void reset_handler(void) {
    uint32_t *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss;) *dst++ = 0;
    main();
    for (;;) {
    }
}

void default_handler(void) {
    for (;;) {
    }
}

__attribute__((section(".isr_vector"), used)) void (*const vectors[16])(void) = {
    (void (*)(void))&_estack,
    reset_handler,
    default_handler, default_handler, default_handler, default_handler, default_handler, 0, 0, 0, 0,
    default_handler, default_handler, 0, default_handler, default_handler,
};
