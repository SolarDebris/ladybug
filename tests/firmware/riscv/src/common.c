#include "common.h"

u32 g_sum = 0x1badb002u;
volatile u32 result;

const u32 edge_vals[] = {
    0x00000000u, 0x00000001u, 0x00000002u, 0x0000001fu, 0x00000020u, 0x0000007fu,
    0x00000080u, 0x000000ffu, 0x00000800u, 0x00000fffu, 0x00008000u, 0x0000ffffu,
    0x12345678u, 0x7ffffffeu, 0x7fffffffu, 0x80000000u, 0x80000001u, 0xdeadbeefu,
    0xfffff800u, 0xfffffffeu, 0xffffffffu,
};
const u32 n_edge_vals = sizeof(edge_vals) / sizeof(edge_vals[0]);

void putc_(char c) {
    while (!(UART_LSR & 0x20)) { }
    UART_THR = (u8)c;
}
void puts_(const char *s) { while (*s) putc_(*s++); }
void puthex(u32 v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 28; i >= 0; i -= 4) putc_(hex[(v >> i) & 0xf]);
}
void report(const char *name, const char *label, u32 v) {
    mix(v);
    puts_(name); puts_(": "); puts_(label); putc_(' '); puthex(v); putc_('\n');
}
#if __riscv_xlen == 64
void puthexr(ureg v) { puthex((u32)(v >> 32)); puthex((u32)v); }
void reportr(const char *name, const char *label, ureg v) {
    mix((u32)(v >> 32));
    mix((u32)v);
    puts_(name); puts_(": "); puts_(label); putc_(' '); puthexr(v); putc_('\n');
}
#endif
void finish(void) {
    puts_("DONE "); puthex(g_sum); putc_('\n');
    result = g_sum;
    for (;;) { __asm__ volatile("wfi"); }
}
__attribute__((weak)) ureg trap_c(ureg cause, ureg epc, ureg tval) {
    puts_("EXCEPTION cause="); puthexr(cause); puts_(" epc="); puthexr(epc);
    puts_(" tval="); puthexr(tval); putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}
void *memcpy(void *d, const void *s, unsigned n) { u8 *dd = d; const u8 *ss = s; while (n--) *dd++ = *ss++; return d; }
void *memset(void *d, int c, unsigned n) { u8 *dd = d; while (n--) *dd++ = (u8)c; return d; }

extern char run_in_ecall[], run_in_resume[];
int lower_return(ureg cause, ureg epc, ureg *resume) {
    if ((cause != 8 && cause != 9) || epc != (ureg)run_in_ecall) return 0;
    __asm__ volatile("li t0, 3 << 11\n\tcsrs mstatus, t0" ::: "t0");
    *resume = (ureg)run_in_resume;
    return 1;
}
void pmp_open(void) {
#if __riscv_xlen == 64
    /* RV64: entry 15 is pmpcfg2's top byte. */
    __asm__ volatile("li t0, 0x1fffffff\n\tcsrw pmpaddr15, t0\n\t"
                     "li t0, 0x1f << 56\n\tcsrs pmpcfg2, t0" ::: "t0");
#else
    __asm__ volatile("li t0, 0x1fffffff\n\tcsrw pmpaddr15, t0\n\t"
                     "li t0, 0x1f << 24\n\tcsrs pmpcfg3, t0" ::: "t0");
#endif
}
