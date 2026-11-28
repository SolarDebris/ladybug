/*
 * stm32.c -- STM32 peripherals for the test machines.
 *
 * Models:
 *
 * "usart"   STM32 USART/UART. Args: { "layout": "v1" | "v2",
 *                                   "rx": "fuzz" | "console",
 *                                   "rx_gap": instructions }
 *           v1 = F1/F2/F4 (SR 0x00, DR 0x04, BRR 0x08, CR1 0x0c, CR2 0x10,
 *                CR3 0x14, GTPR 0x18; CR1.UE is bit 13)
 *           v2 = F0/F3/F7/L4/G4/H7 (CR1 0x00 with UE bit 0, CR2 0x04, CR3 0x08,
 *                BRR 0x0c, GTPR 0x10, RTOR 0x14, RQR 0x18, ISR 0x1c, ICR 0x20,
 *                RDR 0x24, TDR 0x28; ISR.TEACK/REACK mirror CR1.TE/RE)
 *           Transmit is instant, so TXE and TC always read 1. A byte is sent
 *           when UE and TE are both set, as on hardware. Interrupt line 0 is
 *           the USART's global interrupt: (TXE&TXEIE)|(TC&TCIE)|(RXNE&RXNEIE).
 *           Receive: "fuzz" takes each byte from the fuzz input stream when
 *           the guest reads a register, as it always has. "console" takes
 *           them from --console-in and, once the guest has enabled the
 *           receiver, delivers them on a schedule (`rx_gap` instructions
 *           apart, default 2000) so that a firmware which enables RXNEIE and
 *           sleeps is woken by the interrupt instead of waiting for a poll
 *           that never comes. Nothing is scheduled until the receiver is
 *           enabled and a byte is actually waiting, so a run with no
 *           --console-in behaves exactly as before.
 *
 * "rcc"     Reset and clock control, as a register file in which every
 *           oscillator is ready the moment it is enabled and the clock switch
 *           status follows the switch request. Args: { "family": "f1" |
 *           "f4" | "l4" }, plus anything "regfile" accepts to extend it.
 *
 * "regfile" A generic read/write register file for peripherals that only
 *           need to hold what was written (flash interface ACR, PWR, GPIO...).
 *           Args (all optional):
 *             "size": bytes of registers (default 0x400)
 *             "fill": value every register resets to (default 0)
 *             "init": { "off": value }   reset values
 *             "set":  { "off": mask }    bits that always read as 1
 *             "clear":{ "off": mask }    bits that always read as 0
 *             "mirror": [[off, from_bit, to_bit], ...]
 *                       bit `to_bit` of the register at `off` reads as bit
 *                       `from_bit` of the same register (enable -> ready)
 *             "mirror_field": [[off, from_lsb, to_lsb], ...]
 *                       2-bit field copy, for SW -> SWS
 *             "w1c": { "off": mask }     write-1-to-clear bits
 */
#include "lbt_util.h"

/* ------------------------------------------------------------ regfile */

#define MAX_RULES 32

typedef struct rule { uint32_t off, a, b; } rule;

typedef struct regfile {
    const lb_host_api *host;
    uint32_t size, fill;
    uint32_t *regs;           /* size/4 words: the whole snapshot state */
    uint32_t *init;           /* reset image */
    rule set[MAX_RULES], clr[MAX_RULES], mir[MAX_RULES], fld[MAX_RULES], w1c[MAX_RULES];
    int nset, nclr, nmir, nfld, nw1c;
} regfile;

static void add_init(void *c, uint64_t off, uint64_t v) {
    regfile *r = c;
    if (off + 4 <= r->size) r->init[off / 4] = (uint32_t)v;
}
#define ADDER(name, arr, n)                                             \
    static void name(void *c, uint64_t off, uint64_t v) {              \
        regfile *r = c;                                                 \
        if (r->n < MAX_RULES) r->arr[r->n++] = (rule){(uint32_t)off, (uint32_t)v, 0}; \
    }
ADDER(add_set, set, nset)
ADDER(add_clr, clr, nclr)
ADDER(add_w1c, w1c, nw1c)
static void add_mir(void *c, uint64_t off, uint64_t a, uint64_t b) {
    regfile *r = c;
    if (r->nmir < MAX_RULES) r->mir[r->nmir++] = (rule){(uint32_t)off, (uint32_t)a, (uint32_t)b};
}
static void add_fld(void *c, uint64_t off, uint64_t a, uint64_t b) {
    regfile *r = c;
    if (r->nfld < MAX_RULES) r->fld[r->nfld++] = (rule){(uint32_t)off, (uint32_t)a, (uint32_t)b};
}

static void rf_reset(void *dev) {
    regfile *r = dev;
    memcpy(r->regs, r->init, r->size);
}

static regfile *rf_new(const lb_host_api *host, const char *args, uint32_t dflt_size) {
    regfile *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->host = host;
    r->size = (uint32_t)lbt_num(args, "size", dflt_size) & ~3u;
    r->fill = (uint32_t)lbt_num(args, "fill", 0);
    r->regs = calloc(r->size / 4, 4);
    r->init = calloc(r->size / 4, 4);
    if (!r->regs || !r->init) return NULL;
    for (uint32_t i = 0; i < r->size / 4; i++) r->init[i] = r->fill;
    if (lbt_map(args, "init", add_init, r) < 0 || lbt_map(args, "set", add_set, r) < 0 ||
        lbt_map(args, "clear", add_clr, r) < 0 || lbt_map(args, "w1c", add_w1c, r) < 0 ||
        lbt_triples(args, "mirror", add_mir, r) < 0 ||
        lbt_triples(args, "mirror_field", add_fld, r) < 0) {
        lbt_logf(host, "regfile: cannot parse args %s", args);
        return NULL;
    }
    return r;
}

static void *rf_create(const lb_host_api *host, const char *args) {
    regfile *r = rf_new(host, args, 0x400);
    if (r) rf_reset(r);
    return r;
}

static void rf_destroy(void *dev) {
    regfile *r = dev;
    free(r->regs);
    free(r->init);
    free(r);
}

static uint32_t rf_value(regfile *r, uint32_t w) {
    uint32_t v = r->regs[w / 4];
    for (int i = 0; i < r->nmir; i++)
        if (r->mir[i].off == w) {
            uint32_t bit = (v >> r->mir[i].a) & 1;
            v = (v & ~(1u << r->mir[i].b)) | (bit << r->mir[i].b);
        }
    for (int i = 0; i < r->nfld; i++)
        if (r->fld[i].off == w) {
            uint32_t f = (v >> r->fld[i].a) & 3;
            v = (v & ~(3u << r->fld[i].b)) | (f << r->fld[i].b);
        }
    for (int i = 0; i < r->nset; i++)
        if (r->set[i].off == w) v |= r->set[i].a;
    for (int i = 0; i < r->nclr; i++)
        if (r->clr[i].off == w) v &= ~r->clr[i].a;
    return v;
}

static uint64_t rf_read(void *dev, uint64_t off, uint32_t size) {
    regfile *r = dev;
    if (getenv("LBT_TRACE"))
        lbt_logf(r->host, "regfile read  0x%03x (%u bytes) icount %llu", (unsigned)off, size, (unsigned long long)r->host->icount(r->host->host));
    uint32_t w = (uint32_t)off & ~3u;
    if (w + 4 > r->size) return 0;
    return lbt_extract(rf_value(r, w), off, size);
}

static void rf_write(void *dev, uint64_t off, uint32_t size, uint64_t value) {
    regfile *r = dev;
    if (getenv("LBT_TRACE"))
        lbt_logf(r->host, "regfile write 0x%03x <- 0x%x (%u bytes)", (unsigned)off, (unsigned)value, size);
    uint32_t w = (uint32_t)off & ~3u;
    if (w + 4 > r->size) return;
    uint32_t nv = lbt_merge(r->regs[w / 4], off, size, value);
    for (int i = 0; i < r->nw1c; i++)
        if (r->w1c[i].off == w) {
            uint32_t m = r->w1c[i].a;
            uint32_t written = lbt_merge(0, off, size, value);
            nv = (nv & ~m) | (r->regs[w / 4] & m & ~written);
        }
    r->regs[w / 4] = nv;
}

static size_t rf_save(void *dev, void *buf, size_t cap) {
    regfile *r = dev;
    if (cap >= r->size) memcpy(buf, r->regs, r->size);
    return r->size;
}

static int rf_restore(void *dev, const void *buf, size_t len) {
    regfile *r = dev;
    if (len != r->size) return 1;
    memcpy(r->regs, buf, len);
    return 0;
}

/* ---------------------------------------------------------------- rcc */

static void *rcc_create(const lb_host_api *host, const char *args) {
    char fam[8] = "f1";
    lbt_str(args, "family", fam, sizeof fam);
    regfile *r = rf_new(host, args, 0x400);
    if (!r) return NULL;
    uint32_t cfgr, bdcr, csr;
    if (strcmp(fam, "f1") == 0) {
        cfgr = 0x04; bdcr = 0x20; csr = 0x24;
        add_init(r, 0x00, 0x00000083);           /* HSION | HSIRDY | HSITRIM=16 */
        add_init(r, 0x24, 0x0c000000);           /* CSR: PORRSTF | PINRSTF */
        add_mir(r, 0x00, 0, 1);                  /* HSION -> HSIRDY */
    } else if (strcmp(fam, "f4") == 0) {
        cfgr = 0x08; bdcr = 0x70; csr = 0x74;
        add_init(r, 0x00, 0x00000083);
        add_init(r, 0x04, 0x24003010);           /* PLLCFGR reset value */
        add_init(r, 0x74, 0x0e000000);
        add_init(r, 0x84, 0x24003000);           /* PLLI2SCFGR */
        add_mir(r, 0x00, 0, 1);
    } else if (strcmp(fam, "l4") == 0) {
        cfgr = 0x08; bdcr = 0x90; csr = 0x94;
        add_init(r, 0x00, 0x00000063);           /* MSION | MSIRDY | MSIRANGE=6 */
        add_init(r, 0x0c, 0x00001000);           /* PLLCFGR */
        add_init(r, 0x94, 0x0c000600);
        add_mir(r, 0x00, 0, 1);                  /* MSION -> MSIRDY */
        add_mir(r, 0x00, 8, 10);                 /* HSION -> HSIRDY */
        add_mir(r, 0x98, 0, 1);                  /* CRRCR: HSI48ON -> HSI48RDY */
    } else {
        lbt_logf(host, "rcc: unknown family '%s' (f1, f4, l4)", fam);
        rf_destroy(r);
        return NULL;
    }
    add_mir(r, 0x00, 16, 17);                    /* HSEON -> HSERDY */
    add_mir(r, 0x00, 24, 25);                    /* PLLON -> PLLRDY */
    add_mir(r, 0x00, 26, 27);                    /* PLL2/I2S/SAI1 */
    add_mir(r, 0x00, 28, 29);                    /* PLL3/SAI/SAI2 */
    add_fld(r, cfgr, 0, 2);                      /* SW -> SWS */
    add_mir(r, bdcr, 0, 1);                      /* LSEON -> LSERDY */
    add_mir(r, csr, 0, 1);                       /* LSION -> LSIRDY */
    rf_reset(r);
    return r;
}

/* -------------------------------------------------------------- usart */

typedef struct usart_regs {
    uint32_t cr1, cr2, cr3, brr, gtpr, rtor, rxdata, rxne;
} usart_regs;

enum { RX_NONE = 0, RX_FUZZ = 1, RX_CONSOLE = 2 };

typedef struct usart {
    const lb_host_api *host;
    int v2, rx_mode;
    /* Console receive: how far apart the bytes arrive, when the next one
     * may, and whether the stream has run out (stop scheduling then). */
    uint32_t rx_gap;
    uint64_t rx_next;
    int rx_drained;
    usart_regs r;
} usart;

#define TXE (1u << 7)
#define TC (1u << 6)
#define RXNE (1u << 5)

static int usart_ue(usart *u) { return u->v2 ? (u->r.cr1 & 1) : (u->r.cr1 >> 13) & 1; }
static int usart_te(usart *u) { return (u->r.cr1 >> 3) & 1; }
static int usart_re(usart *u) { return (u->r.cr1 >> 2) & 1; }

static void usart_irq(usart *u);

static int usart_has_console_read(usart *u) {
    return u->host->struct_size >= offsetof(lb_host_api, console_read) + sizeof(void *) &&
           u->host->console_read != NULL;
}

/* Take the next byte if one is due. For "console" this also arranges the
 * next visit: the wire has a speed (`rx_gap`), and the guest may not read
 * a register again before its interrupt fires. */
static void usart_poll_rx(usart *u) {
    if (u->rx_mode == RX_NONE || !usart_ue(u) || !usart_re(u)) return;
    if (u->rx_mode == RX_FUZZ) {
        if (u->r.rxne) return;
        uint64_t b;
        if (u->host->fuzz_input(u->host->host, 1, &b) == 0) {
            u->r.rxdata = (uint32_t)b & 0x1ff;
            u->r.rxne = 1;
        }
        return;
    }
    if (u->rx_drained || !usart_has_console_read(u)) return;
    uint64_t now = u->host->icount(u->host->host);
    /* The byte in the data register has not been read yet: come back when
     * the guest has had time to take it, rather than overwriting it. */
    if (u->r.rxne || now < u->rx_next) {
        uint64_t when = u->r.rxne ? now + u->rx_gap : u->rx_next;
        u->host->schedule(u->host->host, when);
        return;
    }
    uint8_t c;
    if (u->host->console_read(u->host->host, &c) != 0) {
        /* Nothing on the wire, now or ever: stop asking, and leave the
         * clock alone, so a run without --console-in is untouched. */
        u->rx_drained = 1;
        u->host->schedule(u->host->host, 0);
        return;
    }
    u->r.rxdata = (uint32_t)c & 0x1ff;
    u->r.rxne = 1;
    u->rx_next = now + u->rx_gap;
    u->host->schedule(u->host->host, u->rx_next);
}

static void usart_tick(void *dev, uint64_t now) {
    usart *u = dev;
    (void)now;
    usart_poll_rx(u);
    usart_irq(u);
}

static uint32_t usart_status(usart *u) {
    uint32_t s = TXE | TC | (u->r.rxne ? RXNE : 0);
    if (u->v2) {
        if (usart_te(u)) s |= 1u << 21; /* TEACK */
        if (usart_re(u)) s |= 1u << 22; /* REACK */
    }
    return s;
}

static void usart_irq(usart *u) {
    uint32_t s = usart_status(u), c = u->r.cr1;
    int lvl = ((s & TXE) && (c & (1u << 7))) || ((s & TC) && (c & (1u << 6))) ||
              ((s & RXNE) && (c & (1u << 5)));
    u->host->irq_set(u->host->host, 0, lvl && usart_ue(u));
}

static void usart_reset(void *dev) {
    usart *u = dev;
    memset(&u->r, 0, sizeof u->r);
    u->rx_next = 0;
    u->rx_drained = 0;
    usart_irq(u);
}

static void *usart_create(const lb_host_api *host, const char *args) {
    usart *u = calloc(1, sizeof *u);
    if (!u) return NULL;
    u->host = host;
    char s[16] = "v1";
    lbt_str(args, "layout", s, sizeof s);
    if (strcmp(s, "v1") != 0 && strcmp(s, "v2") != 0) {
        lbt_logf(host, "usart: layout must be v1 or v2, not '%s'", s);
        free(u);
        return NULL;
    }
    u->v2 = strcmp(s, "v2") == 0;
    u->rx_mode = RX_NONE;
    if (lbt_str(args, "rx", s, sizeof s)) {
        if (strcmp(s, "fuzz") == 0) {
            u->rx_mode = RX_FUZZ;
        } else if (strcmp(s, "console") == 0) {
            u->rx_mode = RX_CONSOLE;
        } else if (strcmp(s, "none") != 0) {
            lbt_logf(host, "usart: rx must be none, fuzz or console, not '%s'", s);
            free(u);
            return NULL;
        }
    }
    u->rx_gap = (uint32_t)lbt_num(args, "rx_gap", 2000);
    return u;
}

static void usart_tx(usart *u, uint64_t value) {
    if (!usart_ue(u) || !usart_te(u)) return;
    uint8_t c = (uint8_t)value;
    u->host->console_write(u->host->host, &c, 1);
}

static uint64_t usart_read(void *dev, uint64_t off, uint32_t size) {
    usart *u = dev;
    uint32_t w = (uint32_t)off & ~3u, v = 0;
    usart_poll_rx(u);
    if (!u->v2) {
        switch (w) {
        case 0x00: v = usart_status(u); break;
        case 0x04: v = u->r.rxdata; u->r.rxne = 0; break;
        case 0x08: v = u->r.brr; break;
        case 0x0c: v = u->r.cr1; break;
        case 0x10: v = u->r.cr2; break;
        case 0x14: v = u->r.cr3; break;
        case 0x18: v = u->r.gtpr; break;
        }
    } else {
        switch (w) {
        case 0x00: v = u->r.cr1; break;
        case 0x04: v = u->r.cr2; break;
        case 0x08: v = u->r.cr3; break;
        case 0x0c: v = u->r.brr; break;
        case 0x10: v = u->r.gtpr; break;
        case 0x14: v = u->r.rtor; break;
        case 0x1c: v = usart_status(u); break;
        case 0x24: v = u->r.rxdata; u->r.rxne = 0; break;
        }
    }
    usart_irq(u);
    return lbt_extract(v, off, size);
}

static void usart_write(void *dev, uint64_t off, uint32_t size, uint64_t value) {
    usart *u = dev;
    if (getenv("LBT_TRACE"))
        lbt_logf(u->host, "usart write 0x%02x <- 0x%x (%u bytes)", (unsigned)off, (unsigned)value, size);
    uint32_t w = (uint32_t)off & ~3u;
    if (!u->v2) {
        switch (w) {
        case 0x04: usart_tx(u, value); break;
        case 0x08: u->r.brr = lbt_merge(u->r.brr, off, size, value); break;
        case 0x0c: u->r.cr1 = lbt_merge(u->r.cr1, off, size, value); break;
        case 0x10: u->r.cr2 = lbt_merge(u->r.cr2, off, size, value); break;
        case 0x14: u->r.cr3 = lbt_merge(u->r.cr3, off, size, value); break;
        case 0x18: u->r.gtpr = lbt_merge(u->r.gtpr, off, size, value); break;
        }
    } else {
        switch (w) {
        case 0x00: u->r.cr1 = lbt_merge(u->r.cr1, off, size, value); break;
        case 0x04: u->r.cr2 = lbt_merge(u->r.cr2, off, size, value); break;
        case 0x08: u->r.cr3 = lbt_merge(u->r.cr3, off, size, value); break;
        case 0x0c: u->r.brr = lbt_merge(u->r.brr, off, size, value); break;
        case 0x10: u->r.gtpr = lbt_merge(u->r.gtpr, off, size, value); break;
        case 0x14: u->r.rtor = lbt_merge(u->r.rtor, off, size, value); break;
        case 0x18: if (value & 8) u->r.rxne = 0; break; /* RQR.RXFRQ */
        case 0x28: usart_tx(u, value); break;
        }
    }
    /* Enabling the receiver is what starts the wire: a console byte may be
     * waiting, and the guest may now go to sleep expecting an interrupt.
     * Only for "console" -- the fuzz stream is still read on a guest read,
     * so a replay consumes its input in exactly the same order as before. */
    if (u->rx_mode == RX_CONSOLE) usart_poll_rx(u);
    usart_irq(u);
}

#define USART_MAGIC 0x55535254u
/* The registers, then the receive side's wire state: when the next
 * console byte may come, and whether the input ran dry. Without those a
 * restore to before the input was read never read it again (M28 AN-2's
 * finding); a blob of the registers alone still restores. */
static size_t usart_save(void *dev, void *buf, size_t cap) {
    usart *u = dev;
    size_t need = 4 + sizeof u->r + sizeof u->rx_next + sizeof u->rx_drained;
    if (cap >= need) {
        uint32_t m = USART_MAGIC;
        char *p = buf;
        memcpy(p, &m, 4);
        memcpy(p + 4, &u->r, sizeof u->r);
        memcpy(p + 4 + sizeof u->r, &u->rx_next, sizeof u->rx_next);
        memcpy(p + 4 + sizeof u->r + sizeof u->rx_next, &u->rx_drained, sizeof u->rx_drained);
    }
    return need;
}
static int usart_restore(void *dev, const void *buf, size_t len) {
    usart *u = dev;
    uint32_t m;
    size_t regs = 4 + sizeof u->r, full = regs + sizeof u->rx_next + sizeof u->rx_drained;
    if (len != regs && len != full) return 1;
    memcpy(&m, buf, 4);
    if (m != USART_MAGIC) return 1;
    memcpy(&u->r, (const char *)buf + 4, sizeof u->r);
    if (len == full) {
        memcpy(&u->rx_next, (const char *)buf + regs, sizeof u->rx_next);
        memcpy(&u->rx_drained, (const char *)buf + regs + sizeof u->rx_next, sizeof u->rx_drained);
    }
    usart_irq(u);
    return 0;
}

static const lb_peripheral periphs[] = {
    {.struct_size = sizeof(lb_peripheral), .name = "usart", .create = usart_create,
     .destroy = free, .reset = usart_reset, .read = usart_read, .write = usart_write,
     .save = usart_save, .restore = usart_restore, .tick = usart_tick},
    {.struct_size = sizeof(lb_peripheral), .name = "rcc", .create = rcc_create,
     .destroy = rf_destroy, .reset = rf_reset, .read = rf_read, .write = rf_write,
     .save = rf_save, .restore = rf_restore},
    {.struct_size = sizeof(lb_peripheral), .name = "regfile", .create = rf_create,
     .destroy = rf_destroy, .reset = rf_reset, .read = rf_read, .write = rf_write,
     .save = rf_save, .restore = rf_restore},
};

static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "lbt-stm32",
    .num_peripherals = sizeof periphs / sizeof periphs[0],
    .peripherals = periphs,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
