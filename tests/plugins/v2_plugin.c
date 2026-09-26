/* A plugin declaring ABI version 2 (no tick field). It must still load on a
 * newer host: the versions only appended fields. */
#include "ladybug_plugin.h"

static uint64_t rd(void *d, uint64_t o, uint32_t s) { (void)d; (void)o; (void)s; return 0x2222; }
static void wr(void *d, uint64_t o, uint32_t s, uint64_t v) { (void)d; (void)o; (void)s; (void)v; }
static void *mk(const lb_host_api *h, const char *a) { (void)h; (void)a; return (void *)1; }

/* A v2-shaped peripheral: fields only through restore (no tick). */
struct v2_peripheral {
    uint32_t struct_size;
    const char *name;
    void *(*create)(const lb_host_api *, const char *);
    void (*destroy)(void *);
    void (*reset)(void *);
    uint64_t (*read)(void *, uint64_t, uint32_t);
    void (*write)(void *, uint64_t, uint32_t, uint64_t);
    size_t (*save)(void *, void *, size_t);
    int (*restore)(void *, const void *, size_t);
};

static const struct v2_peripheral peripherals[] = {{
    .struct_size = sizeof(struct v2_peripheral),
    .name = "old",
    .create = mk,
    .read = rd,
    .write = wr,
}};

static const lb_plugin plugin = {
    .abi_version = 2,
    .struct_size = sizeof(lb_plugin),
    .name = "v2demo",
    .num_peripherals = 1,
    .peripherals = (const lb_peripheral *)peripherals,
    .hooks = 0,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
