/*
 * cmsdk_uart.c -- ARM CMSDK APB UART (the UARTs on MPS2 FPGA images).
 *
 * Model name: "cmsdk-uart". Registers (ARM DDI0479 "Cortex-M System Design
 * Kit", APB UART):
 *
 *   0x000 DATA      write: transmit a byte; read: last received byte
 *   0x004 STATE     bit0 TX full, bit1 RX full, bit2 TX overrun, bit3 RX overrun
 *   0x008 CTRL      bit0 TX en, bit1 RX en, bit2 TX int en, bit3 RX int en,
 *                   bit4 TX overrun int en, bit5 RX overrun int en
 *   0x00c INTSTATUS read: bit0 TX, bit1 RX, bit2 TX ovr, bit3 RX ovr
 *         INTCLEAR  write 1 to clear
 *   0x010 BAUDDIV   20 bits
 *   0xfd0..0xffc    PID4-7, PID0-3, CID0-3
 *
 * As in QEMU's model: a byte written while CTRL.TXEN is clear is dropped.
 * Transmit is instant; the TX interrupt fires once per byte sent.
 *
 * Interrupt lines (map them with "irqs" in the machine file):
 *   0 = RX, 1 = TX, 2 = overrun (combined). On MPS2-AN385 UART0 is
 *   "irqs": [0, 1] (RX 0, TX 1) and the overrun lines are ORed into IRQ 12.
 *
 * Args: { "rx": "fuzz" } makes the fuzz input the far end of the RX wire.
 */
#include "lbt_util.h"

typedef struct cmsdk_regs {
    uint32_t ctrl, intstatus, bauddiv, state, rxdata;
} cmsdk_regs;

typedef struct cmsdk {
    const lb_host_api *host;
    int rx_fuzz;
    cmsdk_regs r;
} cmsdk;

#define MAGIC 0x434d5344u /* "CMSD" */

static const uint8_t ids[12] = {0x04, 0x00, 0x00, 0x00, 0x21, 0xb8, 0x1b, 0x00,
                                0x0d, 0xf0, 0x05, 0xb1};

static void update_irq(cmsdk *u) {
    uint32_t en = u->r.ctrl;
    uint32_t is = u->r.intstatus;
    u->host->irq_set(u->host->host, 0, (is & 2) && (en & 8));
    u->host->irq_set(u->host->host, 1, (is & 1) && (en & 4));
    u->host->irq_set(u->host->host, 2, ((is & 4) && (en & 16)) || ((is & 8) && (en & 32)));
}

static void c_reset(void *dev) {
    cmsdk *u = dev;
    memset(&u->r, 0, sizeof u->r);
}

static void *c_create(const lb_host_api *host, const char *args) {
    cmsdk *u = calloc(1, sizeof *u);
    if (!u) return NULL;
    u->host = host;
    char rx[16];
    u->rx_fuzz = lbt_str(args, "rx", rx, sizeof rx) && strcmp(rx, "fuzz") == 0;
    c_reset(u);
    return u;
}

static void c_destroy(void *dev) { free(dev); }

static uint64_t c_read(void *dev, uint64_t off, uint32_t size) {
    cmsdk *u = dev;
    uint64_t w = off & ~3ull;
    if (w >= 0xfd0) return ids[(w - 0xfd0) / 4];
    uint32_t v;
    switch (w) {
    case 0x00:
        if (u->rx_fuzz && (u->r.ctrl & 2)) {
            uint64_t b = 0;
            if (u->host->fuzz_input(u->host->host, 1, &b) == 0) {
                u->r.rxdata = (uint32_t)b & 0xff;
            }
        }
        v = u->r.rxdata;
        u->r.state &= ~2u;
        break;
    case 0x04:
        /* RX full whenever the fuzzer can supply a byte and RX is enabled */
        v = (u->r.state & 0xc) | ((u->rx_fuzz && (u->r.ctrl & 2)) ? 2 : 0);
        break;
    case 0x08: v = u->r.ctrl; break;
    case 0x0c: v = u->r.intstatus; break;
    case 0x10: v = u->r.bauddiv; break;
    default: v = 0; break;
    }
    return lbt_extract(v, off, size);
}

static void c_write(void *dev, uint64_t off, uint32_t size, uint64_t value) {
    cmsdk *u = dev;
    uint64_t w = off & ~3ull;
    switch (w) {
    case 0x00:
        if (u->r.ctrl & 1) {
            uint8_t c = (uint8_t)value;
            u->host->console_write(u->host->host, &c, 1);
            u->r.intstatus |= 1; /* the byte has gone: TX interrupt */
        }
        break;
    case 0x04: /* write 1 to clear overrun bits */
        u->r.state &= ~((uint32_t)value & 0xc);
        break;
    case 0x08: u->r.ctrl = lbt_merge(u->r.ctrl, off, size, value) & 0x7f; break;
    case 0x0c: u->r.intstatus &= ~((uint32_t)value & 0xf); break;
    case 0x10: u->r.bauddiv = lbt_merge(u->r.bauddiv, off, size, value) & 0xfffff; break;
    default: break;
    }
    update_irq(u);
}

static size_t c_save(void *dev, void *buf, size_t cap) {
    cmsdk *u = dev;
    size_t need = 4 + sizeof u->r;
    if (cap >= need) {
        uint32_t m = MAGIC;
        memcpy(buf, &m, 4);
        memcpy((char *)buf + 4, &u->r, sizeof u->r);
    }
    return need;
}

static int c_restore(void *dev, const void *buf, size_t len) {
    cmsdk *u = dev;
    uint32_t m;
    if (len != 4 + sizeof u->r) return 1;
    memcpy(&m, buf, 4);
    if (m != MAGIC) return 1;
    memcpy(&u->r, (const char *)buf + 4, sizeof u->r);
    update_irq(u);
    return 0;
}

static const lb_peripheral periphs[] = {{
    .struct_size = sizeof(lb_peripheral),
    .name = "cmsdk-uart",
    .create = c_create,
    .destroy = c_destroy,
    .reset = c_reset,
    .read = c_read,
    .write = c_write,
    .save = c_save,
    .restore = c_restore,
}};

static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "lbt-cmsdk",
    .num_peripherals = 1,
    .peripherals = periphs,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
