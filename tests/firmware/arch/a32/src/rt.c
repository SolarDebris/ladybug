#include "rt.h"
u32 g_sum = 0x1badb002u;
const u32 edge_vals[] = {0, 1, 2, 0x1f, 0x20, 0x7f, 0x80, 0xff, 0x8000, 0xffff,
                         0x12345678u, 0x7fffffffu, 0x80000000u, 0x80000001u,
                         0xdeadbeefu, 0xfffffffeu, 0xffffffffu, 0xa5a5a5a5u};
const u32 n_edge_vals = sizeof edge_vals / sizeof edge_vals[0];
static void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void putc_(char c) { while (UART_FR & (1u << 5)) { } UART_DR = (u8)c; }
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

/* Weak data-abort C hook so tests without their own handler still link. */
void __attribute__((weak)) dabt_c(u32 far, u32 fsr, u32 *pc) { (void)far; (void)fsr; *pc += 4; }

/* Weak IRQ hook so tests without their own handler still link. */
void __attribute__((weak)) irq_c(void) { }
