/* Exercises every ABI 4 and 5 addition, for the host's tests:
 *
 *   "regs"     aligned-only register file (LB_PERIPH_ALIGNED32), 16 words,
 *              seeded from args "reset" via arg_map; offset 0x3c is reserved
 *              and a bus error (read2/write2). Keyed timers: a write of N to
 *              0x30 schedules key 3 N instructions ahead, 0x34 key 7; each
 *              tick_keyed adds (key+1) to word 0x38. create() records
 *              dev_base/dev_size/instance_name and the arg helpers' results.
 *              reset2 (ABI 5): a cold reset clears every word; a warm one
 *              keeps word 0x4, the "non-volatile" register.
 *   "flashctl" a flash controller: CONFIG at 0x0 (1 = write enable, 2 =
 *              erase enable), ERASEPAGE at 0x4 (page address, 1 KiB pages
 *              erased to 0xff via mem_fill). rom_write programs a word when
 *              write-enabled (NOR semantics: bits only go 1 -> 0) and is a
 *              bus error otherwise.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ladybug_plugin.h"

typedef struct regs {
    const lb_host_api *host;
    uint32_t w[16];
    uint64_t base, size;
    char name[32];
    char mode[16];
    uint64_t num;
    int str_len;
} regs;

static void seed(void *ctx, uint64_t k, uint64_t v) {
    regs *r = ctx;
    if (k < 64 && k % 4 == 0) r->w[k / 4] = (uint32_t)v;
}

static void *regs_create(const lb_host_api *h, const char *a) {
    (void)a;
    regs *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->host = h;
    r->base = h->dev_base;
    r->size = h->dev_size;
    strncpy(r->name, h->instance_name, sizeof r->name - 1);
    r->str_len = (int)h->arg_str(h->host, "mode", r->mode, sizeof r->mode);
    r->num = h->arg_u64(h->host, "num", 99);
    if (h->arg_map(h->host, "reset", seed, r) < 0) { free(r); return NULL; }
    return r;
}
static void regs_destroy(void *d) { free(d); }
static void regs_reset2(void *d, uint32_t kind) {
    regs *r = d;
    uint32_t keep = r->w[1];
    memset(r->w, 0, sizeof r->w);
    if (kind == LB_RESET_WARM) r->w[1] = keep;
}

static uint64_t regs_read(void *d, uint64_t o, uint32_t s) {
    (void)s;
    regs *r = d;
    return o < 64 ? r->w[o / 4] : 0;
}
static void regs_write(void *d, uint64_t o, uint32_t s, uint64_t v) {
    (void)s;
    regs *r = d;
    if (o < 64) r->w[o / 4] = (uint32_t)v;
}
static int regs_read2(void *d, uint64_t o, uint32_t s, uint64_t *out) {
    regs *r = d;
    if (o % 4 != 0 || s != 4) return 2; /* aligned delivery was promised */
    if (o == 0x3c || o >= 64) return 1;  /* reserved: bus error */
    /* 0x20..0x2c report what create() saw. */
    switch (o) {
    case 0x20: *out = (uint32_t)r->base; return 0;
    case 0x24: *out = (uint32_t)r->size; return 0;
    case 0x28: *out = (uint32_t)r->num; return 0;
    case 0x2c: *out = (uint32_t)r->str_len; return 0;
    }
    *out = r->w[o / 4];
    return 0;
}
static int regs_write2(void *d, uint64_t o, uint32_t s, uint64_t v) {
    regs *r = d;
    if (o % 4 != 0 || s != 4) return 2;
    if (o == 0x3c || o >= 64) return 1;
    if (o == 0x30) r->host->schedule_keyed(r->host->host, 3, r->host->icount(r->host->host) + v);
    else if (o == 0x34) r->host->schedule_keyed(r->host->host, 7, r->host->icount(r->host->host) + v);
    else r->w[o / 4] = (uint32_t)v;
    return 0;
}
static void regs_tick_keyed(void *d, uint32_t key, uint64_t now) {
    (void)now;
    regs *r = d;
    r->w[0x38 / 4] += key + 1;
}

typedef struct flashctl {
    const lb_host_api *host;
    uint32_t config;
} flashctl;

static void *fc_create(const lb_host_api *h, const char *a) {
    (void)a;
    flashctl *f = calloc(1, sizeof *f);
    if (f) f->host = h;
    return f;
}
static void fc_destroy(void *d) { free(d); }
static uint64_t fc_read(void *d, uint64_t o, uint32_t s) {
    (void)s;
    flashctl *f = d;
    return o == 0 ? f->config : 0;
}
static void fc_write(void *d, uint64_t o, uint32_t s, uint64_t v) {
    (void)s;
    flashctl *f = d;
    if (o == 0) f->config = (uint32_t)v;
    if (o == 4 && (f->config & 2)) f->host->mem_fill(f->host->host, v & ~(uint64_t)0x3ff, 0xff, 0x400);
}
static int fc_rom_write(void *d, uint64_t addr, uint32_t size, uint64_t value) {
    flashctl *f = d;
    if (!(f->config & 1)) return 1;
    uint64_t old = 0;
    if (f->host->mem_read(f->host->host, addr, &old, size)) return 1;
    uint64_t nv = old & value; /* NOR flash: programming only clears bits */
    return f->host->mem_write(f->host->host, addr, &nv, size);
}

static const lb_peripheral peripherals[] = {
    {
        .struct_size = sizeof(lb_peripheral),
        .name = "regs",
        .create = regs_create,
        .destroy = regs_destroy,
        .read = regs_read,
        .write = regs_write,
        .read2 = regs_read2,
        .write2 = regs_write2,
        .tick_keyed = regs_tick_keyed,
        .flags = LB_PERIPH_ALIGNED32,
        .reset2 = regs_reset2,
    },
    {
        .struct_size = sizeof(lb_peripheral),
        .name = "flashctl",
        .create = fc_create,
        .destroy = fc_destroy,
        .read = fc_read,
        .write = fc_write,
        .rom_write = fc_rom_write,
    },
};

static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "abi4",
    .num_peripherals = 2,
    .peripherals = peripherals,
    .hooks = NULL,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
