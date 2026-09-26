/*
 * uart.c -- an example ladybug peripheral plugin: a PL011-style UART.
 *
 * Enough of an ARM PL011 (the UART in the Stellaris LM3S6965 and many other
 * Cortex-M parts) for firmware that polls the flag register and writes the
 * data register: every byte written to DR comes out on ladybug's stdout.
 * Receive is empty unless the machine file says `"rx": "fuzz"`, in which case
 * the fuzz input stream is the other end of the wire.
 *
 * Machine file args (all optional):
 *   { "rx": "none" | "fuzz" }
 *
 * Built by `zig build` into zig-out/lib/liblb_uart.so.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ladybug_plugin.h"

/* PL011 register offsets. */
#define UART_DR    0x000
#define UART_RSR   0x004
#define UART_FR    0x018
#define UART_IBRD  0x024
#define UART_FBRD  0x028
#define UART_LCRH  0x02c
#define UART_CR    0x030
#define UART_IFLS  0x034
#define UART_IMSC  0x038
#define UART_RIS   0x03c
#define UART_MIS   0x040
#define UART_ICR   0x044
#define UART_ID    0xfe0 /* 0xfe0..0xffc: peripheral and cell IDs */

/* Flag register bits. */
#define FR_RXFE (1u << 4)
#define FR_TXFF (1u << 5)
#define FR_TXFE (1u << 7)

/* The IDs QEMU's pl011_luminary returns, so firmware that checks them is
 * satisfied. */
static const uint8_t luminary_id[8] = {0x11, 0x00, 0x18, 0x01, 0x0d, 0xf0, 0x05, 0xb1};

typedef struct uart {
    const lb_host_api *host;
    int rx_fuzz;
    uint32_t ibrd, fbrd, lcrh, cr, ifls, imsc, ris;
} uart;

static int has_value(const char *json, const char *key, const char *value) {
    /* The args are tiny and flat; a substring match on "key": "value" (with
     * or without a space) keeps the example free of a JSON parser. */
    char a[64], b[64];
    snprintf(a, sizeof a, "\"%s\":\"%s\"", key, value);
    snprintf(b, sizeof b, "\"%s\": \"%s\"", key, value);
    return strstr(json, a) != NULL || strstr(json, b) != NULL;
}

static void uart_reset(void *dev) {
    uart *u = dev;
    u->ibrd = u->fbrd = u->lcrh = u->ifls = u->imsc = u->ris = 0;
    u->cr = 0x300; /* TXE | RXE, as the PL011 resets */
}

static void *uart_create(const lb_host_api *host, const char *args_json) {
    uart *u = calloc(1, sizeof *u);
    if (!u) return NULL;
    u->host = host;
    u->rx_fuzz = has_value(args_json, "rx", "fuzz");
    uart_reset(u);
    return u;
}

static void uart_destroy(void *dev) { free(dev); }

static uint64_t uart_read(void *dev, uint64_t offset, uint32_t size) {
    uart *u = dev;
    (void)size;
    if (offset >= UART_ID && offset < UART_ID + 0x20) return luminary_id[(offset - UART_ID) / 4];
    switch (offset) {
    case UART_DR:
        if (u->rx_fuzz) {
            uint64_t v = 0;
            if (u->host->fuzz_input(u->host->host, 1, &v) == 0) return v & 0xff;
        }
        return 0;
    case UART_FR: {
        /* Transmit is instant, so the FIFO is always empty and never full.
         * Receive has data only when the fuzzer is feeding it. */
        uint32_t fr = FR_TXFE;
        if (!u->rx_fuzz) fr |= FR_RXFE;
        return fr;
    }
    case UART_IBRD: return u->ibrd;
    case UART_FBRD: return u->fbrd;
    case UART_LCRH: return u->lcrh;
    case UART_CR:   return u->cr;
    case UART_IFLS: return u->ifls;
    case UART_IMSC: return u->imsc;
    case UART_RIS:  return u->ris;
    case UART_MIS:  return u->ris & u->imsc;
    default:        return 0;
    }
}

static void uart_write(void *dev, uint64_t offset, uint32_t size, uint64_t value) {
    uart *u = dev;
    (void)size;
    switch (offset) {
    case UART_DR: {
        uint8_t c = (uint8_t)value;
        u->host->console_write(u->host->host, &c, 1);
        break;
    }
    case UART_IBRD: u->ibrd = (uint32_t)value; break;
    case UART_FBRD: u->fbrd = (uint32_t)value; break;
    case UART_LCRH: u->lcrh = (uint32_t)value; break;
    case UART_CR:   u->cr = (uint32_t)value; break;
    case UART_IFLS: u->ifls = (uint32_t)value; break;
    case UART_IMSC: u->imsc = (uint32_t)value; break;
    case UART_ICR:  u->ris &= ~(uint32_t)value; break;
    default: break;
    }
}

static const lb_peripheral peripherals[] = {
    {
        .struct_size = sizeof(lb_peripheral),
        .name = "pl011",
        .create = uart_create,
        .destroy = uart_destroy,
        .reset = uart_reset,
        .read = uart_read,
        .write = uart_write,
    },
};

static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "uart",
    .num_peripherals = sizeof peripherals / sizeof peripherals[0],
    .peripherals = peripherals,
    .hooks = NULL,
};

const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
