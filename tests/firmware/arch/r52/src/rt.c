#include "rt.h"
u32 g_sum = 0x1badb002u;
volatile u32 n_undef, n_pabt, n_dabt, n_irq, n_fiq, n_hyp;
volatile u32 last_fsr, last_far, last_hsr, last_hoff, last_hfar, last_hpfar;
volatile u32 pabt_resume;
static void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void putc_(char c) { REG32(UART_BASE) = (u8)c; }
void puts_(const char *s) { while (*s) putc_(*s++); }
static void puthex(u32 v) {
    static const char h[] = "0123456789abcdef";
    for (int i = 28; i >= 0; i -= 4) putc_(h[(v >> i) & 15]);
}
void report(const char *n, const char *l, u32 v) {
    mix(v); puts_(n); puts_(": "); puts_(l); putc_(' '); puthex(v); putc_('\n');
}
void finish(void) { puts_("DONE "); puthex(g_sum); putc_('\n'); for (;;) __asm__ volatile("nop"); }
void *memcpy(void *d, const void *s, unsigned n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, unsigned n) { u8 *a = d; while (n--) *a++ = (u8)c; return d; }

void __attribute__((weak)) hyp_boot(void) {}

/* A Thumb instruction's length from its first halfword. */
static u32 tlen(u32 a) { u16 hw = *(volatile u16 *)a; return (hw >> 11) >= 0x1d ? 4 : 2; }

void __attribute__((weak)) undef_c(u32 *f) {
    (void)f;
    n_undef++;
}
void __attribute__((weak)) svc_c(u32 *f) { (void)f; }
void __attribute__((weak)) irq_c(u32 *f) { (void)f; n_irq++; }
void __attribute__((weak)) fiq_c(u32 *f) { (void)f; n_fiq++; }
void __attribute__((weak)) pabt_c(u32 *f) {
    last_fsr = MRC(0, 5, 0, 1);
    last_far = MRC(0, 6, 0, 2);
    n_pabt++;
    f[F_PC] = pabt_resume & ~1u;
    f[F_SPSR] = (f[F_SPSR] & ~0x20u) | ((pabt_resume & 1u) << 5);
}
void __attribute__((weak)) dabt_c(u32 *f) {
    last_fsr = MRC(0, 5, 0, 0);
    last_far = MRC(0, 6, 0, 0);
    n_dabt++;
    f[F_PC] += (f[F_SPSR] & 0x20u) ? tlen(f[F_PC]) : 4;
}
void exc_c(u32 *f, u32 n) {
    switch (n) {
    case 1: undef_c(f); break;
    case 2: svc_c(f); break;
    case 3: pabt_c(f); break;
    case 4: dabt_c(f); break;
    case 5: irq_c(f); break;
    default: fiq_c(f); break;
    }
}

void __attribute__((weak)) hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x0c || (off == 0x14 && ec == 0x20)) {
        /* A prefetch abort: nowhere to go on but where the test said. */
        h[H_ELR] = pabt_resume & ~1u;
        h[H_SPSR] = (h[H_SPSR] & ~0x20u) | ((pabt_resume & 1u) << 5);
    } else if (off == 0x04 || off == 0x10 || (off == 0x14 && ec != 0x12 && ec != 0x11)) {
        /* An UNDEFINED, aborted or trapped instruction: step over it. */
        h[H_ELR] += (h[H_SPSR] & 0x20u) ? tlen(h[H_ELR]) : 4;
    }
}
void hyp_c(u32 *h, u32 off) {
    u32 hsr = 0;
    n_hyp++;
    last_hoff = off;
    if (off < 0x18) {
        hsr = MRC(4, 5, 2, 0);
        last_hsr = hsr;
        if (off == 0x0c || (off == 0x14 && hsr >> 26 == 0x20)) last_hfar = MRC(4, 6, 0, 2);
        else last_hfar = MRC(4, 6, 0, 0);
        last_hpfar = MRC(4, 6, 0, 4);
    }
    hyp_hook(h, off, hsr);
}
