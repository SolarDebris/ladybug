/* A plugin frozen at ABI version 3: the lb_peripheral ends at `tick` and it
 * only uses host fields that ABI 3 had. It must still load on a newer host and
 * behave identically -- reads, writes, schedule and tick. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "ladybug_plugin.h"

/* The v3 peripheral shape. */
struct v3_peripheral {
    uint32_t struct_size;
    const char *name;
    void *(*create)(const lb_host_api *, const char *);
    void (*destroy)(void *);
    void (*reset)(void *);
    uint64_t (*read)(void *, uint64_t, uint32_t);
    void (*write)(void *, uint64_t, uint32_t, uint64_t);
    size_t (*save)(void *, void *, size_t);
    int (*restore)(void *, const void *, size_t);
    void (*tick)(void *, uint64_t);
};

typedef struct dev {
    const lb_host_api *host;
    uint32_t reg;
    uint32_t ticks;
} dev;

static void *mk(const lb_host_api *h, const char *a) {
    (void)a;
    dev *d = calloc(1, sizeof *d);
    if (d) d->host = h;
    return d;
}
static void rm(void *d) { free(d); }
static uint64_t rd(void *p, uint64_t o, uint32_t s) {
    dev *d = p;
    (void)s;
    return o == 4 ? d->ticks : d->reg;
}
static void wr(void *p, uint64_t o, uint32_t s, uint64_t v) {
    dev *d = p;
    (void)s;
    if (o == 0) d->reg = (uint32_t)v;
    /* offset 8: schedule a tick `v` instructions from now */
    if (o == 8) d->host->schedule(d->host->host, d->host->icount(d->host->host) + v);
}
static void tk(void *p, uint64_t now) {
    dev *d = p;
    (void)now;
    d->ticks++;
}

static const struct v3_peripheral peripherals[] = {{
    .struct_size = sizeof(struct v3_peripheral),
    .name = "old3",
    .create = mk,
    .destroy = rm,
    .read = rd,
    .write = wr,
    .tick = tk,
}};

static const lb_plugin plugin = {
    .abi_version = 3,
    .struct_size = sizeof(lb_plugin),
    .name = "v3demo",
    .num_peripherals = 1,
    .peripherals = (const lb_peripheral *)peripherals,
    .hooks = 0,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
