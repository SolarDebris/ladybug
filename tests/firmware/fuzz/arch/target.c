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
 *   FZ_LINUX       a static RV32 Linux user program (PLAN.md M23 FZ-2), no
 *                  libc: the console (fd 0 and 1) in raw mode, the prompt
 *                  "fuzz: ready" before each packet, the packet read from
 *                  stdin. The overflow's call is then a fetch from an
 *                  unmapped user address: SIGSEGV, and the kernel's
 *                  "unhandled signal" on the console.
 */
#include <stdint.h>

#if defined(FZ_LINUX)
static long sys(long n, long a, long b, long c) {
    register long a0 __asm__("a0") = a;
    register long a1 __asm__("a1") = b;
    register long a2 __asm__("a2") = c;
    register long a7 __asm__("a7") = n;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    return a0;
}
enum { SYS_ioctl = 29, SYS_read = 63, SYS_write = 64, SYS_exit = 93 };
/* asm-generic's struct termios and its bits. */
struct termios {
    uint32_t iflag, oflag, cflag, lflag;
    uint8_t line, cc[19];
};
static int raw_done;
static uint8_t rx[64];
static long rx_pos, rx_len;
static void wait_ready(void) {
    if (!raw_done) {
        struct termios t;
        if (sys(SYS_ioctl, 0, 0x5401 /* TCGETS */, (long)&t) == 0) {
            /* ~(IGNBRK BRKINT PARMRK ISTRIP INLCR IGNCR ICRNL IXON) */
            t.iflag &= ~0x5ebu;
            /* ~(ISIG ICANON ECHO ECHONL IEXTEN) */
            t.lflag &= ~0x804bu;
            t.cc[6] = 1; /* VMIN */
            t.cc[5] = 0; /* VTIME */
            sys(SYS_ioctl, 0, 0x5402 /* TCSETS */, (long)&t);
        }
        raw_done = 1;
    }
    static const char prompt[] = "fuzz: ready\n";
    sys(SYS_write, 1, (long)prompt, sizeof prompt - 1);
}
int main(void);
__attribute__((naked, noreturn)) void _start(void) {
    __asm__ volatile("call main\n\tli a7, 93\n\tecall");
}
static uint8_t get_byte(void) {
    while (rx_pos == rx_len) {
        rx_len = sys(SYS_read, 0, (long)rx, sizeof rx);
        rx_pos = 0;
        if (rx_len <= 0) sys(SYS_exit, 0, 0, 0);
    }
    return rx[rx_pos++];
}
#elif defined(FZ_ESP32C3)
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
#error "FZ_MMIO=ADDR, FZ_ESP32C3 or FZ_LINUX"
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
