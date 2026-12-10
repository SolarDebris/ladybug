#include "rt.h"
u32 g_sum = 0x1badb002u;
const u32 edge_vals[] = {0, 1, 2, 0x1f, 0x20, 0x7f, 0x80, 0xff, 0x8000, 0xffff,
                         0x12345678u, 0x7fffffffu, 0x80000000u, 0x80000001u,
                         0xdeadbeefu, 0xfffffffeu, 0xffffffffu, 0xa5a5a5a5u};
const u32 n_edge_vals = sizeof edge_vals / sizeof edge_vals[0];
volatile u32 n_undef, n_pabt, n_dabt;
volatile u32 last_fsr, last_far;
volatile u32 pabt_resume;
static void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
/* The FIFO takes a byte at a time; QEMU's file chardev never fills it. */
void putc_(char c) { UART_FIFO = (u8)c; }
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

/* The default hooks: count, note the fault registers, and go on after the
 * instruction (an ARM one; a Thumb data abort steps over a 16-bit one). */
void __attribute__((weak)) undef_c(u32 *f) { (void)f; n_undef++; }
void __attribute__((weak)) svc_c(u32 *f) { (void)f; }
void __attribute__((weak)) pabt_c(u32 *f) {
    u32 v;
    __asm__ volatile("mrc p15, 0, %0, c5, c0, 1" : "=r"(v)); last_fsr = v;
    __asm__ volatile("mrc p15, 0, %0, c6, c0, 2" : "=r"(v)); last_far = v;
    n_pabt++;
    /* Nowhere to go on: where the test said (bit 0 Thumb). */
    f[F_PC] = pabt_resume & ~1u;
    f[F_SPSR] = (f[F_SPSR] & ~0x20u) | ((pabt_resume & 1u) << 5);
}
void __attribute__((weak)) dabt_c(u32 *f) {
    u32 v;
    __asm__ volatile("mrc p15, 0, %0, c5, c0, 0" : "=r"(v)); last_fsr = v;
    __asm__ volatile("mrc p15, 0, %0, c6, c0, 0" : "=r"(v)); last_far = v;
    n_dabt++;
    if (f[F_SPSR] & 0x20u) {
        /* Thumb: a 32-bit instruction's first halfword is 0b11101 and up. */
        u16 hw = *(volatile u16 *)f[F_PC];
        f[F_PC] += (hw >> 11) >= 0x1d ? 4 : 2;
    } else f[F_PC] += 4;
}

void exc_c(u32 *f, u32 n) {
    switch (n) {
    case 1: undef_c(f); break;
    case 2: svc_c(f); break;
    case 3: pabt_c(f); break;
    default: dabt_c(f); break;
    }
}
