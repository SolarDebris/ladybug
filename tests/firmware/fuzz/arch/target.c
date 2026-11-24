/*
 * target.c -- FZ-1's fuzz target, one source for every family (PLAN.md M23
 * FZ-1): a packet parser with a planted global-buffer overflow.
 *
 * A packet is 48 bytes, read one at a time from a receive data register
 * after the device says it is ready. parse() wants the magic "FZ" -- two
 * separate tests, so a coverage-guided fuzzer finds one byte, then the
 * next -- and then a length byte, which it checks against the packet (45
 * bytes after the header) instead of the 16-byte buffer it copies into.
 * A length over 16 runs over `sess.buf` into `sess.done`, the function
 * pointer after it, and parse() then calls whatever the packet put there:
 * on every architecture an instruction fetch from where nothing is, the
 * crash the fuzzer is hunting.
 *
 * Input delivery, by -D from the Makefile:
 *   FZ_MMIO=ADDR   an unmodelled device at ADDR (the machine has
 *                  "unmapped": "fuzz"): STATUS (ADDR+4, bit 0 ready) is
 *                  polled once per packet, DATA (ADDR, a byte) read 48
 *                  times. Under the plain policy STATUS takes 4 input
 *                  bytes and DATA one; with MMIO models the poll's site
 *                  is inferred as a one-bit `bitextract`.
 *   FZ_ESP32C3     the ESP32-C3's UART0 (plugins/esp32c3.lua with
 *                  "rx": "fuzz"): wait for STATUS.RXFIFO_CNT, read FIFO.
 */
#include <stdint.h>

#if defined(FZ_ESP32C3)
#define UART_FIFO   (*(volatile uint32_t *)0x60000000u)
#define UART_STATUS (*(volatile uint32_t *)0x6000001cu)
static void wait_ready(void) {}
static uint8_t get_byte(void) {
    while ((UART_STATUS & 0x3ff) == 0) {
    }
    return (uint8_t)UART_FIFO;
}
#elif defined(FZ_MMIO)
#define FZ_DATA   (*(volatile uint8_t *)(FZ_MMIO))
#define FZ_STATUS (*(volatile uint32_t *)(FZ_MMIO + 4))
static void wait_ready(void) {
    while ((FZ_STATUS & 1) == 0) {
    }
}
static uint8_t get_byte(void) { return FZ_DATA; }
#else
#error "FZ_MMIO=ADDR or FZ_ESP32C3"
#endif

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

/* How far the last packet got, so the two magic tests stay two branches
 * (a compiler would otherwise merge them into one 16-bit compare, which
 * coverage cannot split). */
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

int main(void) {
    uint8_t packet[PACKET];
    for (;;) {
        wait_ready();
        for (int i = 0; i < PACKET; i++) packet[i] = get_byte();
        parse(packet, PACKET);
    }
}
