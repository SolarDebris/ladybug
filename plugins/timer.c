/*
 * timer.c -- an example timer peripheral plugin, to exercise the scheduling
 * part of the ABI.
 *
 * A minimal periodic timer:
 *   offset 0x0  CTRL   write 1 to start, 0 to stop
 *   offset 0x4  PERIOD instructions between ticks
 *   offset 0x8  COUNT  read: number of ticks so far (also clears the IRQ)
 *
 * On start it schedules a callback `period` instructions ahead; each tick
 * raises interrupt line 0, counts, and schedules the next -- so it fires even
 * while the CPU is in WFI, which is the point of `schedule`.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ladybug_plugin.h"

typedef struct timer {
    const lb_host_api *host;
    uint32_t period;
    uint32_t count;
    int running;
} timer;

static void arm(timer *t) {
    /* schedule was added in ABI 3; only call it if the host provides it. */
    if (t->running && t->period &&
        t->host->struct_size >= offsetof(lb_host_api, schedule) + sizeof(void *))
        t->host->schedule(t->host->host, t->host->icount(t->host->host) + t->period);
}

static void *timer_create(const lb_host_api *host, const char *args_json) {
    (void)args_json;
    timer *t = calloc(1, sizeof *t);
    if (t) t->host = host;
    return t;
}

static void timer_destroy(void *dev) { free(dev); }

static void timer_reset(void *dev) {
    timer *t = dev;
    t->period = 0;
    t->count = 0;
    t->running = 0;
}

static uint64_t timer_read(void *dev, uint64_t off, uint32_t size) {
    timer *t = dev;
    (void)size;
    switch (off) {
    case 0x0: return t->running;
    case 0x4: return t->period;
    case 0x8:
        t->host->irq_set(t->host->host, 0, 0); /* reading acknowledges */
        return t->count;
    default: return 0;
    }
}

static void timer_write(void *dev, uint64_t off, uint32_t size, uint64_t value) {
    timer *t = dev;
    (void)size;
    switch (off) {
    case 0x0:
        t->running = value & 1;
        arm(t);
        break;
    case 0x4: t->period = (uint32_t)value; break;
    default: break;
    }
}

static void timer_tick(void *dev, uint64_t now) {
    (void)now;
    timer *t = dev;
    t->count++;
    t->host->irq_set(t->host->host, 0, 1);
    arm(t);
}

static size_t timer_save(void *dev, void *buf, size_t cap) {
    if (cap >= sizeof(timer)) memcpy(buf, dev, sizeof(timer));
    return sizeof(timer);
}

static int timer_restore(void *dev, const void *buf, size_t len) {
    if (len != sizeof(timer)) return 1;
    const lb_host_api *host = ((timer *)dev)->host;
    memcpy(dev, buf, sizeof(timer));
    ((timer *)dev)->host = host; /* keep our live host pointer */
    return 0;
}

static const lb_peripheral peripherals[] = {{
    .struct_size = sizeof(lb_peripheral),
    .name = "systimer",
    .create = timer_create,
    .destroy = timer_destroy,
    .reset = timer_reset,
    .read = timer_read,
    .write = timer_write,
    .save = timer_save,
    .restore = timer_restore,
    .tick = timer_tick,
}};

static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "timer",
    .num_peripherals = 1,
    .peripherals = peripherals,
    .hooks = NULL,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
