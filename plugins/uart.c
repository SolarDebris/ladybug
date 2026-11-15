/*
 * uart.c -- an example ladybug peripheral plugin: a PL011-style UART.
 *
 * Enough of an ARM PL011 (the UART in the Stellaris LM3S6965 and many other
 * Cortex-M parts) for firmware that polls the flag register and writes the
 * data register: every byte written to DR comes out on ladybug's stdout.
 * Receive is empty unless the machine file says `"rx": "fuzz"`, in which case
 * the fuzz input stream is the other end of the wire, or `"rx": "console"`
 * (--console-in). On an ABI 6 host, console receive is interrupt-driven as an
 * OS's driver wants: RXFE is clear and the receive and receive-timeout
 * interrupts are raised exactly while input is waiting (`console_pending`),
 * checked when DR is read and every RX_POLL clock ticks.
 *
 * Machine file args (all optional):
 *   { "rx": "none" | "fuzz" | "console", "id": "luminary" | "arm", "verbose": true }
 * "id" picks the peripheral ID: the Luminary variant's (default) or Arm's own
 * PL011's, which Linux's amba-pl011 driver binds to.
 *
 * This is also the reference for the ABI 4 create-time services: on a host
 * that has them it reads its args through `arg_str`/`arg_u64` (no JSON parsing
 * in the plugin) and learns its own base address, size and instance name
 * (used in the `verbose` log line). On an older host it falls back to a
 * substring match on args_json. The `struct_size` guard is how any plugin
 * uses a field added after the ABI it must still run on.
 *
 * Interrupt line 0 is the PL011's combined interrupt: raised while any
 * enabled (IMSC) raw interrupt (RIS) is pending. Transmit is instant, so the
 * TX interrupt is pending whenever it is enabled -- which is what makes
 * interrupt-driven transmit loops in firmware make progress.
 *
 * Built by `zig build` into zig-out/lib/liblb_uart.so.
 */
#include <stddef.h>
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

/* Interrupt bits, in RIS/MIS/IMSC/ICR. */
#define INT_RX (1u << 4)
#define INT_TX (1u << 5)
#define INT_RT (1u << 6)

/* How often a console receiver looks for input, in clock ticks. */
#define RX_POLL 100000u

/* Flag register bits. */
#define FR_RXFE (1u << 4)
#define FR_TXFF (1u << 5)
#define FR_TXFE (1u << 7)

/* The IDs QEMU's pl011_luminary returns, so firmware that checks them is
 * satisfied. */
static const uint8_t luminary_id[8] = {0x11, 0x00, 0x18, 0x01, 0x0d, 0xf0, 0x05, 0xb1};
static const uint8_t arm_id[8] = {0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1};

/* Everything a snapshot has to capture: the registers. Kept apart from the
 * host pointer so save/restore can copy it whole. */
typedef struct uart_regs {
    uint32_t ibrd, fbrd, lcrh, cr, ifls, imsc, ris;
} uart_regs;

#define UART_STATE_MAGIC 0x4c313130u /* "L110": a PL011 blob, this layout */

typedef struct uart {
    const lb_host_api *host;
    int rx_fuzz;
    int rx_console;
    int rx_live;        /* rx_console on a host with console_pending (ABI 6) */
    int rx_ready;       /* rx_live: input was waiting when last looked at */
    const uint8_t *id;  /* the peripheral and cell IDs it reports */
    uint64_t base;      /* where the machine file mapped us (ABI 4), for logs */
    char name[32];      /* our machine-file instance name (ABI 4) */
    uart_regs r;
} uart;

/* Does the host provide the ABI 4 create-time services? */
#define HOST_HAS(h, field) \
    ((h)->struct_size >= offsetof(lb_host_api, field) + sizeof((h)->field))

static void update_irq(uart *u) {
    u->host->irq_set(u->host->host, 0, (u->r.ris & u->r.imsc) != 0);
}

/* Console receive: the receive interrupts follow whether input is waiting. */
static void rx_update(uart *u) {
    if (!u->rx_live) return;
    u->rx_ready = u->host->console_pending(u->host->host) != 0;
    if (u->rx_ready) u->r.ris |= INT_RX | INT_RT;
    else u->r.ris &= ~(INT_RX | INT_RT);
    update_irq(u);
}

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
    memset(&u->r, 0, sizeof u->r);
    u->r.cr = 0x300;     /* TXE | RXE, as the PL011 resets */
    u->r.ris = INT_TX;   /* the transmit FIFO is empty */
    rx_update(u);
    /* A reset clears a device's timers, so the poll is armed here. */
    if (u->rx_live) u->host->schedule(u->host->host, u->host->icount(u->host->host) + RX_POLL);
}

static void *uart_create(const lb_host_api *host, const char *args_json) {
    uart *u = calloc(1, sizeof *u);
    if (!u) return NULL;
    u->host = host;
    if (HOST_HAS(host, arg_str)) {
        /* ABI 4: the host has parsed the args already. */
        char rx[16] = "none";
        host->arg_str(host->host, "rx", rx, sizeof rx);
        u->rx_fuzz = strcmp(rx, "fuzz") == 0;
        u->rx_console = strcmp(rx, "console") == 0;
        char id[16] = "luminary";
        host->arg_str(host->host, "id", id, sizeof id);
        u->id = strcmp(id, "arm") == 0 ? arm_id : luminary_id;
        u->base = host->dev_base;
        snprintf(u->name, sizeof u->name, "%s", host->instance_name);
        if (host->arg_u64(host->host, "verbose", 0)) {
            char line[96];
            snprintf(line, sizeof line, "pl011 '%s' at 0x%08llx, %llu bytes, rx=%s", u->name,
                     (unsigned long long)host->dev_base, (unsigned long long)host->dev_size, rx);
            host->log(host->host, line);
        }
    } else {
        u->rx_fuzz = has_value(args_json, "rx", "fuzz");
        u->rx_console = has_value(args_json, "rx", "console");
        u->id = has_value(args_json, "id", "arm") ? arm_id : luminary_id;
    }
    u->rx_live = u->rx_console && HOST_HAS(host, console_pending);
    uart_reset(u);
    return u;
}

static void uart_tick(void *dev, uint64_t now) {
    uart *u = dev;
    rx_update(u);
    u->host->schedule(u->host->host, now + RX_POLL);
}

static size_t uart_save(void *dev, void *buf, size_t cap) {
    uart *u = dev;
    size_t need = sizeof(uint32_t) + sizeof u->r;
    if (cap >= need) {
        uint32_t magic = UART_STATE_MAGIC;
        memcpy(buf, &magic, sizeof magic);
        memcpy((char *)buf + sizeof magic, &u->r, sizeof u->r);
    }
    return need;
}

static int uart_restore(void *dev, const void *buf, size_t len) {
    uart *u = dev;
    uint32_t magic;
    if (len != sizeof magic + sizeof u->r) return 1;
    memcpy(&magic, buf, sizeof magic);
    if (magic != UART_STATE_MAGIC) return 1;
    memcpy(&u->r, (const char *)buf + sizeof magic, sizeof u->r);
    update_irq(u);
    return 0;
}

static void uart_destroy(void *dev) { free(dev); }

static uint64_t uart_read(void *dev, uint64_t offset, uint32_t size) {
    uart *u = dev;
    (void)size;
    if (offset >= UART_ID && offset < UART_ID + 0x20) return u->id[(offset - UART_ID) / 4];
    switch (offset) {
    case UART_DR:
        if (u->rx_fuzz) {
            uint64_t v = 0;
            if (u->host->fuzz_input(u->host->host, 1, &v) == 0) return v & 0xff;
        } else if (u->rx_console) {
            uint8_t c = 0;
            if (u->host->console_read(u->host->host, &c) != 0) c = 0;
            rx_update(u);
            return c;
        }
        return 0;
    case UART_FR: {
        /* Transmit is instant, so the FIFO is always empty and never full.
         * Receive is empty unless a source is feeding it. */
        uint32_t fr = FR_TXFE;
        if (u->rx_live ? !u->rx_ready : !u->rx_fuzz && !u->rx_console) fr |= FR_RXFE;
        return fr;
    }
    case UART_IBRD: return u->r.ibrd;
    case UART_FBRD: return u->r.fbrd;
    case UART_LCRH: return u->r.lcrh;
    case UART_CR:   return u->r.cr;
    case UART_IFLS: return u->r.ifls;
    case UART_IMSC: return u->r.imsc;
    case UART_RIS:  return u->r.ris;
    case UART_MIS:  return u->r.ris & u->r.imsc;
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
    case UART_IBRD: u->r.ibrd = (uint32_t)value; break;
    case UART_FBRD: u->r.fbrd = (uint32_t)value; break;
    case UART_LCRH: u->r.lcrh = (uint32_t)value; break;
    case UART_CR:   u->r.cr = (uint32_t)value; break;
    case UART_IFLS: u->r.ifls = (uint32_t)value; break;
    case UART_IMSC: u->r.imsc = (uint32_t)value & 0x7ff; update_irq(u); break;
    case UART_ICR:
        /* TX is re-asserted at once: the FIFO is still empty; so is
         * receive while input is waiting. */
        u->r.ris = (u->r.ris & ~(uint32_t)value) | INT_TX;
        update_irq(u);
        rx_update(u);
        break;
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
        .save = uart_save,
        .restore = uart_restore,
        .tick = uart_tick,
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

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
