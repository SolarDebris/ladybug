/*
 * nrf.c -- Nordic nRF51/nRF52 peripherals for the test machines.
 *
 * Every nRF peripheral shares one register convention, implemented once here:
 *   0x000-0x0fc  TASKS_*   write 1 to trigger
 *   0x100-0x1fc  EVENTS_*  set by hardware, cleared by writing 0
 *   0x200        SHORTS
 *   0x300/304/308 INTEN / INTENSET / INTENCLR: bit n enables EVENTS at 0x100+4n
 *   everything else: a plain register file
 * Interrupt line 0 is the peripheral's interrupt: any enabled event set.
 *
 * Models:
 *   "clock"  CLOCK/POWER (0x40000000). HFCLKSTART/LFCLKSTART/CAL complete at
 *            once: EVENTS_HFCLKSTARTED etc. are set and the *STAT registers
 *            report the clock running.
 *   "uart"   UART (nRF51, legacy, ENABLE=4) and UARTE (nRF52, EasyDMA,
 *            ENABLE=8) in one model, switched by the ENABLE register. UART:
 *            a write to TXD is sent and sets EVENTS_TXDRDY. UARTE:
 *            TASKS_STARTTX reads TXD.MAXCNT bytes from TXD.PTR by DMA, sends
 *            them, and sets TXSTARTED, ENDTX and TXD.AMOUNT.
 *            Args: { "rx": "fuzz" | "console" }: after STARTRX (legacy UART),
 *            bytes arrive in RXD one at a time with RXDRDY, from the fuzz
 *            input (whose end ends the run) or from `--console-in` (whose end
 *            does not).
 *   "rng"    RNG: while started (TASKS_START), EVENTS_VALRDY reads 1 again
 *            as soon as it is cleared, and VALUE gives a new byte (xorshift)
 *            on every read.
 *   "instant" any task/event peripheral whose job finishes at once: a
 *            write to TASKS at 0x000+4k sets EVENTS at 0x100+4k (TEMP
 *            START->DATARDY, ECB, ADC START->END, ...). Registers hold what
 *            was written.
 *   "twi"    TWI (I2C) master with a table of fake slave registers, the way
 *            QEMU's microbit board answers the accelerometer/magnetometer
 *            probe. A TXD write selects the register (and sets TXDSENT); an
 *            RXD read returns table[ADDRESS][reg] (0 if absent) and sets
 *            RXDREADY; STOP sets STOPPED. Args: { "regs": [[addr, reg, value],
 *            ...] } (default: MMA8653 at 0x1d WHO_AM_I 0x0d = 0x5a, MAG3110
 *            at 0x0e WHO_AM_I 0x07 = 0xc4).
 *   "timer"  TIMER0/1/2 in timer mode: the counter advances one tick per
 *            2^PRESCALER instructions (the CPU and the timer both run at
 *            16 MHz on nRF51; args "insns_per_tick" scales it), wraps at
 *            BITMODE width, raises COMPARE[n] when it reaches CC[n], and
 *            honours the COMPARE_CLEAR / COMPARE_STOP shortcuts. CAPTURE[n]
 *            copies the counter into CC[n].
 *   "nvmc"   Non-volatile memory controller (ABI 4 flash controller): READY
 *            always 1; CONFIG (0x504) WEN gates programming; a store to a rom
 *            region naming this nvmc in "writes" goes to rom_write, which AND-
 *            programs the word (flash clears bits). ERASEPAGE
 *            (0x508) / ERASEPCR1 (0x514) fill the page at the written address
 *            with 0xff by DMA, ERASEALL (0x50c) erases "flash_size" bytes
 *            from 0. Args: { "page_size": 1024, "flash_size": "256K" }. The
 *            flash must be a RAM-kind region: stores to ROM never reach a
 *            plugin, so the firmware's own word writes need it writable.
 *   "rtc"    RTC0/1/2: COUNTER advances with the instruction count
 *            (args "insns_per_tick", default 488 = 16 MHz / 32768 Hz) divided
 *            by PRESCALER+1. TICK, OVRFLW and COMPARE[0..3] events are raised
 *            when due through the ABI v3 schedule/tick callback, so they
 *            also wake a core sleeping in WFI.
 */
#include "lbt_util.h"

#define NREGS 0x400 /* words: 4 KiB of registers */

typedef struct nrf_common {
    uint32_t regs[NREGS];
} nrf_common;

enum kind { K_CLOCK, K_UART, K_RNG, K_RTC, K_INSTANT, K_TWI, K_TIMER, K_NVMC };

typedef struct nrf {
    const lb_host_api *host;
    enum kind kind;
    int rx_fuzz;              /* RX source: 0 none, 1 fuzz stream, 2 console */
    uint32_t insns_per_tick;
    uint32_t twi_tab[16][3];
    int twi_n;
    /* ---- everything below is snapshot state ---- */
    nrf_common c;
    uint32_t rng;
    uint64_t rtc_base_icount; /* icount at which COUNTER was last 0 */
    uint32_t rtc_running, rtc_last;
    uint64_t rtc_prev_ticks;
    uint32_t rx_started, rx_taken;
    uint64_t rx_next_icount;
    uint32_t rx_gap;
    uint32_t page_size, flash_size;
} nrf;

#define R(n, off) ((n)->c.regs[(off) / 4])

/* The device's clock is ladybug's virtual clock, icount(): instructions
 * retired plus time skipped while asleep in WFI (one virtual clock since
 * 8c10d2d; earlier hosts needed max(icount, tick's now) here). */
#define CLK(n) ((n)->host->icount((n)->host->host))
#define EVENT(n, off) R(n, off)
#define INTEN(n) R(n, 0x300)

/* UART receive from the fuzz input: one byte in RXD at a time. The next byte
 * arrives only once firmware has read RXD *and* cleared EVENTS_RXDRDY, so no
 * byte is overwritten before it is read, and no sooner than 2000
 * instructions after STARTRX or the previous byte -- firmware typically
 * clears RXDRDY right after STARTRX, which would otherwise discard the first
 * byte. Arrival is scheduled with the ABI v3 schedule/tick callback.
 * Args "rx_gap" sets the spacing in instructions (default 2000). */
static void uart_rx_refill(nrf *n) {
    if (n->kind != K_UART || !n->rx_fuzz || !n->rx_started) return;
    if (!n->rx_taken || n->c.regs[0x108 / 4]) return;
    uint64_t now = CLK(n);
    if (now < n->rx_next_icount) return;       /* the wire is slow */
    n->rx_next_icount = now + n->rx_gap;
    uint64_t b;
    if (n->rx_fuzz == 2) {
        uint8_t c;
        if (n->host->struct_size < offsetof(lb_host_api, console_read) + sizeof(void *) ||
            n->host->console_read(n->host->host, &c) != 0) {
            n->rx_started = 0;               /* console drained: stop polling */
            return;
        }
        b = c;
    } else if (n->host->fuzz_input(n->host->host, 1, &b) != 0) {
        return;
    }
    n->c.regs[0x518 / 4] = (uint32_t)b & 0xff;
    n->c.regs[0x108 / 4] = 1;
    if (getenv("LBT_TRACE")) lbt_logf(n->host, "rx byte 0x%02x at icount %llu", (unsigned)(b & 0xff),
                                      (unsigned long long)now);
    n->rx_taken = 0;
}

static void nrf_irq(nrf *n) {
    uart_rx_refill(n);
    uint32_t pend = 0;
    for (int i = 0; i < 32; i++)
        if (R(n, 0x100 + 4 * i) && (INTEN(n) >> i & 1)) pend = 1;
    n->host->irq_set(n->host->host, 0, pend);
}

static void fire(nrf *n, uint32_t event_off) {
    EVENT(n, event_off) = 1;
    /* TWI shortcut BB_STOP (SHORTS bit 1): the byte boundary stops the bus */
    if (n->kind == K_TWI && (R(n, 0x200) & 2) && (event_off == 0x108 || event_off == 0x11c))
        EVENT(n, 0x104) = 1;
}

/* ---------------------------------------------------------------- rtc */


static uint32_t rtc_counter(nrf *n) {
    if (!n->rtc_running) return R(n, 0x504);
    uint64_t el = CLK(n) - n->rtc_base_icount;
    uint32_t presc = (R(n, 0x508) & 0xfff) + 1;
    return (uint32_t)((el / n->insns_per_tick / presc) & 0xffffff);
}

static void rtc_update(nrf *n) {
    if (!n->rtc_running) return;
    uint32_t now = rtc_counter(n);
    uint32_t last = n->rtc_last;
    if (now == last) return;
    uint32_t evten = R(n, 0x340) | INTEN(n);
    if (evten & 1) fire(n, 0x100);                      /* TICK */
    if (now < last && (evten & 2)) fire(n, 0x104);      /* OVRFLW */
    for (int i = 0; i < 4; i++) {
        uint32_t cc = R(n, 0x540 + 4 * i) & 0xffffff;
        int crossed = (last < now) ? (cc > last && cc <= now) : (cc > last || cc <= now);
        if (crossed && (evten >> (16 + i) & 1)) fire(n, 0x140 + 4 * i);
    }
    n->rtc_last = now;
    R(n, 0x504) = now;
    nrf_irq(n);
}

/* -------------------------------------------------------------- timer */

static uint32_t timer_mask(nrf *n) {
    static const uint32_t m[4] = {0xffff, 0xff, 0xffffff, 0xffffffff};
    return m[R(n, 0x508) & 3];
}

static uint64_t timer_ticks(nrf *n) {
    uint64_t el = CLK(n) - n->rtc_base_icount;
    return el / n->insns_per_tick >> (R(n, 0x510) & 0xf);
}

static uint32_t timer_counter(nrf *n) {
    if (!n->rtc_running) return n->rtc_last;
    return (uint32_t)timer_ticks(n) & timer_mask(n);
}

static void timer_restart_at(nrf *n, uint32_t value) {
    /* make the counter read `value` now */
    uint64_t per = (uint64_t)n->insns_per_tick << (R(n, 0x510) & 0xf);
    n->rtc_base_icount = CLK(n) - (uint64_t)value * per;
    n->rtc_last = value;
}

static void timer_update(nrf *n) {
    if (!n->rtc_running) return;
    uint64_t ticks = timer_ticks(n);
    uint64_t prev = n->rtc_prev_ticks;
    if (ticks == prev) return;
    uint32_t mask = timer_mask(n);
    int hit = 0;
    for (int i = 0; i < 4 && !hit; i++) {
        uint64_t cc = R(n, 0x540 + 4 * i) & mask;
        /* did the counter pass through cc in (prev, ticks]? */
        uint64_t span = (uint64_t)mask + 1;
        uint64_t base = prev - (prev % span);
        for (uint64_t t = base + cc; t <= ticks; t += span) {
            if (t > prev) {
                fire(n, 0x140 + 4 * i);
                uint32_t sh = R(n, 0x200);
                if (sh >> i & 1) {                 /* COMPARE[i]_CLEAR */
                    timer_restart_at(n, 0);
                    ticks = 0;
                    hit = 1;
                } else if (sh >> (8 + i) & 1) {    /* COMPARE[i]_STOP */
                    n->rtc_last = (uint32_t)cc;
                    n->rtc_running = 0;
                    hit = 1;
                }
                break;
            }
        }
    }
    n->rtc_prev_ticks = n->rtc_running ? timer_ticks(n) : 0;
    nrf_irq(n);
}

/* ------------------------------------------------------ scheduling */

/* The soonest instruction count at which this device has something to do:
 * a TIMER/RTC compare or tick, or the next UART RX byte. 0 = nothing. */
static uint64_t next_deadline(nrf *n) {
    uint64_t best = 0;
#define TAKE(d) do { uint64_t _d = (d); if (_d && (!best || _d < best)) best = _d; } while (0)
    if (n->kind == K_TIMER && n->rtc_running) {
        uint64_t per = (uint64_t)n->insns_per_tick << (R(n, 0x510) & 0xf);
        uint64_t span = (uint64_t)timer_mask(n) + 1, t = timer_ticks(n), c = t % span;
        for (int i = 0; i < 4; i++) {
            uint64_t cc = R(n, 0x540 + 4 * i) & timer_mask(n);
            uint64_t d = (cc + span - c) % span;
            if (d == 0) d = span;
            TAKE(n->rtc_base_icount + (t + d) * per);
        }
    }
    if (n->kind == K_RTC && n->rtc_running) {
        uint64_t per = (uint64_t)n->insns_per_tick * ((R(n, 0x508) & 0xfff) + 1);
        uint64_t t = (CLK(n) - n->rtc_base_icount) / per;
        uint32_t evten = R(n, 0x340) | INTEN(n);
        if (evten & 1) TAKE(n->rtc_base_icount + (t + 1) * per);           /* TICK */
        uint64_t c = t & 0xffffff;
        for (int i = 0; i < 4; i++) {
            if (!(evten >> (16 + i) & 1)) continue;
            uint64_t cc = R(n, 0x540 + 4 * i) & 0xffffff;
            uint64_t d = (cc + 0x1000000 - c) & 0xffffff;
            if (d == 0) d = 0x1000000;
            TAKE(n->rtc_base_icount + (t + d) * per);
        }
        if (evten & 2) TAKE(n->rtc_base_icount + ((t | 0xffffff) + 1) * per); /* OVRFLW */
    }
    if (n->kind == K_UART && n->rx_fuzz && n->rx_started && n->rx_taken)
        TAKE(n->rx_next_icount);
#undef TAKE
    return best;
}

static void reschedule(nrf *n) {
    uint64_t d = next_deadline(n);
    uint64_t now = CLK(n);
    if (d && d <= now) d = now + 1;
    if (getenv("LBT_TRACE_SCHED"))
        lbt_logf(n->host, "schedule kind %d now %llu deadline %llu", n->kind,
                 (unsigned long long)now, (unsigned long long)d);
    n->host->schedule(n->host->host, d);
}

static void nrf_tick(void *dev, uint64_t now) {
    nrf *n = dev;
    (void)now;
    if (n->kind == K_TIMER) timer_update(n);
    else if (n->kind == K_RTC) rtc_update(n);
    nrf_irq(n);
    reschedule(n);
}

/* ------------------------------------------------------------- common */

static void nrf_reset(void *dev) {
    nrf *n = dev;
    memset(&n->c, 0, sizeof n->c);
    n->rng = 0x2545f491u;
    n->rtc_running = 0;
    n->rtc_last = 0;
    if (n->kind == K_UART) R(n, 0x524) = 0x04000000; /* BAUDRATE 9600 */
    if (n->kind == K_CLOCK) {
        R(n, 0x518) = 0; /* LFCLKSRC RC */
    }
}

static void *mk(const lb_host_api *host, const char *args, enum kind k) {
    nrf *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->host = host;
    n->kind = k;
    char s[16];
    if (lbt_str(args, "rx", s, sizeof s))
        n->rx_fuzz = strcmp(s, "fuzz") == 0 ? 1 : strcmp(s, "console") == 0 ? 2 : 0;
    n->insns_per_tick = (uint32_t)lbt_num(args, "insns_per_tick", 488);
    n->rx_gap = (uint32_t)lbt_num(args, "rx_gap", 2000);
    n->page_size = (uint32_t)lbt_num(args, "page_size", 1024);
    n->flash_size = (uint32_t)lbt_num(args, "flash_size", 256 * 1024);
    if (!n->insns_per_tick) n->insns_per_tick = 1;
    if (k == K_TIMER && !lbt_find(args, "insns_per_tick")) n->insns_per_tick = 1;
    nrf_reset(n);
    return n;
}
static void *clock_create(const lb_host_api *h, const char *a) { return mk(h, a, K_CLOCK); }
static void *uart_create(const lb_host_api *h, const char *a) { return mk(h, a, K_UART); }
static void *rng_create(const lb_host_api *h, const char *a) { return mk(h, a, K_RNG); }
static void *rtc_create(const lb_host_api *h, const char *a) { return mk(h, a, K_RTC); }
static void twi_add(void *c, uint64_t a, uint64_t r, uint64_t v) {
    nrf *n = c;
    if (n->twi_n < 16) {
        n->twi_tab[n->twi_n][0] = (uint32_t)a;
        n->twi_tab[n->twi_n][1] = (uint32_t)r;
        n->twi_tab[n->twi_n][2] = (uint32_t)v;
        n->twi_n++;
    }
}
static void *twi_create(const lb_host_api *h, const char *a) {
    nrf *n = mk(h, a, K_TWI);
    if (n && lbt_triples(a, "regs", twi_add, n) <= 0) {
        twi_add(n, 0x1d, 0x0d, 0x5a);
        twi_add(n, 0x0e, 0x07, 0xc4);
    }
    return n;
}
static void *instant_create(const lb_host_api *h, const char *a) { return mk(h, a, K_INSTANT); }
static void *timer_create(const lb_host_api *h, const char *a) { return mk(h, a, K_TIMER); }
static void *nvmc_create(const lb_host_api *h, const char *a) { return mk(h, a, K_NVMC); }

static void nvmc_erase(nrf *n, uint32_t addr, uint32_t len) {
    /* ABI 4: a single mem_fill erases a page/region to 0xff (was a loop of
     * mem_write from a local 0xff buffer before mem_fill existed). */
    if (n->host->struct_size >= offsetof(lb_host_api, mem_fill) + sizeof(void *) &&
        n->host->mem_fill) {
        if (n->host->mem_fill(n->host->host, addr, 0xff, len) != 0)
            lbt_logf(n->host, "nvmc: erase of 0x%08x+%u is not memory", addr, len);
        return;
    }
    static uint8_t ff[1024];
    memset(ff, 0xff, sizeof ff);
    for (uint32_t done = 0; done < len; done += sizeof ff) {
        uint32_t k = len - done < sizeof ff ? len - done : (uint32_t)sizeof ff;
        if (n->host->mem_write(n->host->host, addr + done, ff, k) != 0) return;
    }
}

/* ABI 4 flash controller: a guest store to a rom region whose machine file
 * names this nvmc in "writes". nRF flash programs by clearing bits (AND), and
 * only when CONFIG.WEN selects write. Returns 0 (accept) or nonzero (bus
 * error). */
static int nvmc_rom_write(void *dev, uint64_t addr, uint32_t size, uint64_t value) {
    nrf *n = dev;
    uint32_t cfg = R(n, 0x504) & 3;            /* CONFIG: 0 ro, 1 wen, 2 een */
    if (cfg != 1) {
        lbt_logf(n->host, "nvmc: write to flash 0x%08x with WEN clear", (unsigned)addr);
        return 1;                               /* programming disabled -> bus error */
    }
    uint64_t cur = 0;
    if (n->host->mem_read(n->host->host, addr, &cur, size) != 0) return 1;
    cur &= value;                               /* flash can only clear bits */
    return n->host->mem_write(n->host->host, addr, &cur, size) != 0;
}

static void nrf_destroy(void *dev) { free(dev); }

static void task(nrf *n, uint32_t off) {
    switch (n->kind) {
    case K_INSTANT:
        fire(n, 0x100 + off);
        break;
    case K_TIMER:
        if (off == 0x000 && !n->rtc_running) {                  /* START */
            timer_restart_at(n, n->rtc_last);
            n->rtc_running = 1;
            n->rtc_prev_ticks = timer_ticks(n);
        } else if (off == 0x004 || off == 0x010) {              /* STOP, SHUTDOWN */
            n->rtc_last = timer_counter(n);
            n->rtc_running = 0;
        } else if (off == 0x00c) {                              /* CLEAR */
            if (n->rtc_running) {
                timer_restart_at(n, 0);
                n->rtc_prev_ticks = timer_ticks(n);
            } else {
                n->rtc_last = 0;
            }
        } else if (off >= 0x040 && off < 0x050) {               /* CAPTURE[n] */
            R(n, 0x540 + (off - 0x040)) = timer_counter(n);
        }
        break;
    case K_TWI:
        if (off == 0x000) fire(n, 0x108);           /* STARTRX -> RXDREADY */
        if (off == 0x014) fire(n, 0x104);           /* STOP -> STOPPED */
        break;
    case K_NVMC:
        break;
    case K_CLOCK:
        if (off == 0x000) { fire(n, 0x100); R(n, 0x408) = 1; R(n, 0x40c) = 0x10001; }
        if (off == 0x004) { R(n, 0x408) = 0; R(n, 0x40c) = 0; }
        if (off == 0x008) {
            fire(n, 0x104);
            R(n, 0x414) = 1;
            R(n, 0x418) = 0x10000 | (R(n, 0x518) & 3);
        }
        if (off == 0x00c) { R(n, 0x414) = 0; R(n, 0x418) = 0; }
        if (off == 0x010) fire(n, 0x10c);   /* CAL -> DONE */
        if (off == 0x014) fire(n, 0x110);   /* CTSTART -> CTTO at once */
        break;
    case K_UART:
        if (R(n, 0x500) == 8 && off == 0x008) {     /* UARTE STARTTX */
            uint32_t ptr = R(n, 0x544), cnt = R(n, 0x548) & 0xffff;
            uint8_t buf[256];
            uint32_t done = 0;
            fire(n, 0x150);                         /* TXSTARTED */
            while (done < cnt) {
                uint32_t k = cnt - done > sizeof buf ? (uint32_t)sizeof buf : cnt - done;
                if (n->host->mem_read(n->host->host, ptr + done, buf, k) != 0) {
                    lbt_logf(n->host, "uarte: TXD.PTR 0x%08x+%u is not memory", ptr + done, k);
                    fire(n, 0x124);                 /* ERROR */
                    break;
                }
                n->host->console_write(n->host->host, buf, k);
                done += k;
            }
            R(n, 0x54c) = done;
            fire(n, 0x120);                         /* ENDTX */
        } else if (off == 0x000) {                  /* STARTRX */
            n->rx_started = 1;
            n->rx_taken = 1;
            n->rx_next_icount = CLK(n) + n->rx_gap;
        } else if (off == 0x00c) {
            fire(n, 0x158);                         /* TXSTOPPED */
        } else if (off == 0x004) {
            n->rx_started = 0;
            fire(n, 0x144);                         /* RXTO */
        }
        break;
    case K_RNG:
        /* rtc_running doubles as "generator running" for the RNG */
        if (off == 0x000) { n->rtc_running = 1; fire(n, 0x100); }
        if (off == 0x004) n->rtc_running = 0;
        break;
    case K_RTC:
        if (off == 0x000 && !n->rtc_running) {      /* START */
            uint32_t presc = (R(n, 0x508) & 0xfff) + 1;
            n->rtc_base_icount = CLK(n) -
                                 (uint64_t)R(n, 0x504) * n->insns_per_tick * presc;
            n->rtc_running = 1;
            n->rtc_last = R(n, 0x504);
        }
        if (off == 0x004 && n->rtc_running) {       /* STOP */
            R(n, 0x504) = rtc_counter(n);
            n->rtc_running = 0;
        }
        if (off == 0x008) {                          /* CLEAR */
            R(n, 0x504) = 0;
            n->rtc_last = 0;
            n->rtc_base_icount = CLK(n);
        }
        break;
    }
}

static uint64_t nrf_read(void *dev, uint64_t off, uint32_t size) {
    nrf *n = dev;
    uart_rx_refill(n);
    uint32_t w = (uint32_t)off & ~3u;
    if (w >= NREGS * 4) return 0;
    if (n->kind == K_RTC) rtc_update(n);
    /* a running RNG produces a new value continuously: VALRDY re-asserts */
    if (n->kind == K_RNG && w == 0x100 && n->rtc_running) fire(n, 0x100);
    uint32_t v = n->c.regs[w / 4];
    if (w == 0x304 || w == 0x308) v = INTEN(n);
    if (n->kind == K_RNG && w == 0x508) {
        n->rng ^= n->rng << 13; n->rng ^= n->rng >> 17; n->rng ^= n->rng << 5;
        v = n->rng & 0xff;
        fire(n, 0x100);
    }
    if (n->kind == K_RTC && w == 0x504) v = rtc_counter(n);
    if (n->kind == K_TWI && w == 0x518) {
        uint32_t addr = R(n, 0x588) & 0x7f, reg = R(n, 0x51c) & 0xff;
        v = 0;
        for (int i = 0; i < n->twi_n; i++)
            if (n->twi_tab[i][0] == addr && n->twi_tab[i][1] == reg) v = n->twi_tab[i][2];
        R(n, 0x51c) = reg + 1;                      /* auto-increment */
        fire(n, 0x108);
    }
    if (n->kind == K_NVMC && w == 0x400) v = 1;             /* READY */
    if (n->kind == K_UART && w == 0x518) {                  /* RXD popped */
        n->rx_taken = 1;
        reschedule(n);
    }
    return lbt_extract(v, off, size);
}

static void nrf_write(void *dev, uint64_t off, uint32_t size, uint64_t value) {
    nrf *n = dev;
    if (getenv("LBT_TRACE"))
        lbt_logf(n->host, "nrf kind %d write 0x%03x <- 0x%x", n->kind, (unsigned)off, (unsigned)value);
    uint32_t w = (uint32_t)off & ~3u;
    if (w >= NREGS * 4) return;
    uint32_t v = lbt_merge(n->c.regs[w / 4], off, size, value);
    if (w < 0x100) {
        if (v & 1) task(n, w);
    } else if (w == 0x304) {
        INTEN(n) |= v;
    } else if (w == 0x308) {
        INTEN(n) &= ~v;
    } else {
        n->c.regs[w / 4] = v;
        if (n->kind == K_UART && w == 0x51c && R(n, 0x500) != 0 && R(n, 0x500) != 8) {
            uint8_t c = (uint8_t)v;
            n->host->console_write(n->host->host, &c, 1);
            fire(n, 0x11c);                                /* TXDRDY */
        }
        if (n->kind == K_RTC && w == 0x504) n->rtc_last = v;
        if (n->kind == K_TWI && w == 0x51c) fire(n, 0x11c);   /* TXDSENT */
        if (n->kind == K_NVMC && (w == 0x508 || w == 0x514))
            nvmc_erase(n, v & ~(n->page_size - 1), n->page_size);
        if (n->kind == K_NVMC && w == 0x50c && (v & 1)) nvmc_erase(n, 0, n->flash_size);
    }
    if (n->kind == K_RTC) rtc_update(n);
    if (n->kind == K_TIMER) {
        if (w == 0x510 || w == 0x508) {           /* rate or width changed */
            uint32_t now = timer_counter(n);
            timer_restart_at(n, now);
            n->rtc_prev_ticks = timer_ticks(n);
        }
        timer_update(n);
    }
    nrf_irq(n);
    reschedule(n);
}

#define NRF_MAGIC 0x4e524630u
static size_t nrf_save(void *dev, void *buf, size_t cap) {
    nrf *n = dev;
    size_t body = sizeof(nrf) - offsetof(nrf, c);
    if (cap >= 4 + body) {
        uint32_t m = NRF_MAGIC;
        memcpy(buf, &m, 4);
        memcpy((char *)buf + 4, &n->c, body);
    }
    return 4 + body;
}
static int nrf_restore(void *dev, const void *buf, size_t len) {
    nrf *n = dev;
    size_t body = sizeof(nrf) - offsetof(nrf, c);
    uint32_t m;
    if (len != 4 + body) return 1;
    memcpy(&m, buf, 4);
    if (m != NRF_MAGIC) return 1;
    memcpy(&n->c, (const char *)buf + 4, body);
    nrf_irq(n);
    reschedule(n);
    return 0;
}

#define P(nm, cr)                                                                   \
    {.struct_size = sizeof(lb_peripheral), .name = nm, .create = cr,                \
     .destroy = nrf_destroy, .reset = nrf_reset, .read = nrf_read, .write = nrf_write, \
     .save = nrf_save, .restore = nrf_restore, .tick = nrf_tick}

static const lb_peripheral periphs[] = {
    P("clock", clock_create), P("uart", uart_create), P("rng", rng_create), P("rtc", rtc_create), P("instant", instant_create), P("twi", twi_create), P("timer", timer_create),
    {.struct_size = sizeof(lb_peripheral), .name = "nvmc", .create = nvmc_create,
     .destroy = nrf_destroy, .reset = nrf_reset, .read = nrf_read, .write = nrf_write,
     .save = nrf_save, .restore = nrf_restore, .tick = nrf_tick, .rom_write = nvmc_rom_write},
};


static const lb_plugin plugin = {
    .abi_version = LB_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(lb_plugin),
    .name = "lbt-nrf",
    .num_peripherals = sizeof periphs / sizeof periphs[0],
    .peripherals = periphs,
    .hooks = NULL,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
