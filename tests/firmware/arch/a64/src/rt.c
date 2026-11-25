#include "rt.h"
u64 g_sum = 0x1badb002cafef00dULL;
const u64 edge_vals[] = {0, 1, 2, 0x7f, 0x80, 0xffff, 0x7fffffff, 0x80000000ULL,
    0xffffffffULL, 0x100000000ULL, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
    0xdeadbeefcafef00dULL, 0xffffffffffffffffULL, 0xa5a5a5a5a5a5a5a5ULL};
const u32 n_edge_vals = sizeof edge_vals / sizeof edge_vals[0];
static void mix(u64 v) { g_sum = ((g_sum << 7) | (g_sum >> 57)) ^ v; g_sum += 0x9e3779b97f4a7c15ULL; }
void putc_(char c) { while (UART_FR & (1u << 5)) { } UART_DR = (u8)c; }
void puts_(const char *s) { while (*s) putc_(*s++); }
static void puthex(u64 v) { static const char h[]="0123456789abcdef"; for (int i=60;i>=0;i-=4) putc_(h[(v>>i)&15]); }
void report(const char *n, const char *l, u64 v) { mix(v); puts_(n); puts_(": "); puts_(l); putc_(' '); puthex(v); putc_('\n'); }
void finish(void) { puts_("DONE "); puthex(g_sum); putc_('\n'); for (;;) __asm__ volatile("wfe"); }
void *memcpy(void *d, const void *s, unsigned long n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;return d;}
void *memset(void *d,int c,unsigned long n){u8*a=d;while(n--)*a++=(u8)c;return d;}

void __attribute__((weak)) el1_sync(u64 *frame, u64 esr, u64 far) { (void)frame; (void)esr; (void)far; }

/* Weak default so tests that don't handle SVC still link the vector table. */


void __attribute__((weak)) el1_irq(void) { }
