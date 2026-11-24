/*
 * fuzz_main.c -- FZ-2's ESP-IDF fuzz target (PLAN.md M23): FZ-1's packet
 * parser (tests/firmware/fuzz/arch/target.c) as an app, its input from
 * UART0 through ESP-IDF's UART driver.
 *
 * app_main installs the driver on UART0 (the console's UART), then loops:
 * the prompt "fuzz: ready", a 48-byte packet read with uart_read_bytes,
 * parse(). parse() wants the magic "FZ" -- two separate tests -- and a
 * length byte, which it checks against the packet (45 bytes after the
 * header) instead of the 16-byte buffer it copies into. A length over 16
 * runs over `sess.buf` into `sess.done`, the function pointer after it,
 * which parse() then calls: an instruction fetch from wherever the packet
 * pointed it, the crash the fuzzer is hunting.
 *
 * A campaign boots once to the first prompt, snapshots there (emu
 * --snapshot-at "output=fuzz: ready"), and ends each exec at the next
 * prompt (fuzz --end-output "fuzz: ready"); see tests/firmware/fuzz_boot_check.py.
 */
#include <stdint.h>
#include <stdio.h>

#include "driver/uart.h"

#define PACKET 48

typedef void (*handler_t)(uint32_t);

__attribute__((noinline)) void on_done(uint32_t sum);

/* The buffer and, right after it, the handler the overflow reaches. */
struct session {
    uint8_t buf[16];
    handler_t done;
    uint32_t total;
};
struct session sess = {.done = on_done};

/* How far the last packet got, so the two magic tests stay two branches. */
volatile uint32_t stage;

__attribute__((noinline)) void on_done(uint32_t sum) { sess.total += sum; }

__attribute__((noinline)) void parse(const uint8_t *p, unsigned n) {
    stage = 0;
    if (p[0] != 'F') return;
    stage = 1;
    if (p[1] != 'Z') return;
    stage = 2;
    unsigned len = p[2];
    if (len > n - 3) return; /* the bug: the packet's bound, not sess.buf's */
    stage = 3;
    uint32_t sum = 0;
    for (unsigned i = 0; i < len; i++) {
        sess.buf[i] = p[3 + i];
        sum += p[3 + i];
    }
    sess.done(sum);
}

void app_main(void) {
    static uint8_t packet[PACKET];
    uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0);
    for (;;) {
        printf("fuzz: ready\n");
        fflush(stdout);
        int got = 0;
        while (got < PACKET) {
            int n = uart_read_bytes(UART_NUM_0, packet + got, PACKET - got, portMAX_DELAY);
            if (n > 0) got += n;
        }
        parse(packet, PACKET);
    }
}
