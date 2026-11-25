/* t_ldst: loads and stores of each size and sign at the ends of their
 * offset ranges, the density forms, L32R, the alignment exception (cause
 * 9, EXCVADDR) for 16- and 32-bit accesses, a PIF address error for an
 * address nothing answers; on dc233c also L32AI/S32RI and S32C1I against
 * SCOMPARE1. */
#include "common.h"

static u8 buf[1100] __attribute__((aligned(16)));
static volatile u32 n_exc, last_cause, last_vaddr;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)regs;
    n_exc++;
    last_cause = cause;
    last_vaddr = vaddr;
    mix(cause);
    mix(vaddr - (u32)buf);
    u8 op0 = *(volatile u8 *)epc & 0xf;
    return epc + (op0 >= 8 ? 2 : 3);
}

static u32 loads(void) {
    u32 h = 0;
    for (u32 i = 0; i < sizeof buf; i++) buf[i] = (u8)(i * 37 + 0x81);
    for (u32 off = 0; off < 64; off += 4) {
        u8 *p = buf + off;
        u32 a, b, c, d, e, f, g;
        __asm__ volatile("l8ui %0, %7, 0\n\tl8ui %1, %7, 255\n\tl16ui %2, %7, 2\n\t"
                         "l16si %3, %7, 510\n\tl32i %4, %7, 1020\n\tl32i.n %5, %7, 60\n\t"
                         "l16si %6, %7, 0"
                         : "=&a"(a), "=&a"(b), "=&a"(c), "=&a"(d), "=&a"(e), "=&a"(f), "=&a"(g)
                         : "a"(p) : "memory");
        h = (h << 5 | h >> 27) ^ a ^ (b << 3) ^ (c << 7) ^ d ^ (e >> 1) ^ (f << 2) ^ g;
    }
    return h;
}

static u32 stores(void) {
    u32 h = 0;
    for (u32 i = 0; i < sizeof buf; i++) buf[i] = 0;
    for (u32 k = 0; k < n_edge_vals; k++) {
        u32 v = edge_vals[k];
        u8 *p = buf + 4 * k;
        __asm__ volatile("s8i %0, %1, 255\n\ts16i %0, %1, 510\n\ts32i %0, %1, 1020\n\t"
                         "s32i.n %0, %1, 60\n\ts8i %0, %1, 1"
                         : : "a"(v), "a"(p) : "memory");
    }
    for (u32 i = 0; i < sizeof buf; i += 4) h = (h << 3 | h >> 29) ^ *(u32 *)(buf + i);
    return h;
}

static u32 literal(void) {
    u32 a, b;
    __asm__ volatile("j 2f\n\t.balign 4\n1:\t.word 0xcafef00d\n2:\tl32r %0, 1b\n\t"
                     "movi %1, 0x7654321"
                     : "=&a"(a), "=&a"(b));
    return a ^ b;
}

static u32 misaligned(void) {
    n_exc = 0;
    u32 a = 0x1111, b = 0x2222;
    u8 *p = buf + 1;
    __asm__ volatile("l16ui %0, %2, 0\n\tl32i %1, %2, 2\n\ts16i %0, %2, 0\n\t"
                     "s32i %1, %2, 4\n\tl32i.n %1, %2, 8\n\ts32i.n %0, %2, 12\n\tl16si %0, %2, 0"
                     : "+a"(a), "+a"(b) : "a"(p) : "memory");
    return n_exc << 24 ^ a ^ b;
}

static u32 nothing_there(void) {
    n_exc = 0;
    u32 v = 0x55;
#ifdef CORE_DC233C
    u32 *p = (u32 *)0x08000000; /* past 64 MiB of RAM, below the I/O */
#else
    u32 *p = (u32 *)0x80000000;
#endif
    __asm__ volatile("l32i %0, %1, 0\n\ts32i %0, %1, 4" : "+a"(v) : "a"(p) : "memory");
    return (n_exc << 16) ^ last_cause ^ v;
}

#ifdef CORE_DC233C
static u32 sync_ops(void) {
    u32 h = 0;
    u32 *w = (u32 *)buf;
    w[0] = 0x1234;
    for (u32 k = 0; k < n_edge_vals; k++) {
        u32 v = edge_vals[k], old, r;
        __asm__ volatile("s32ri %2, %3, 0\n\tl32ai %0, %3, 0\n\twsr.scompare1 %4\n\t"
                         "mov %1, %2\n\ts32c1i %1, %3, 4"
                         : "=&a"(r), "=&a"(old) : "a"(v), "a"(w), "a"(w[1]) : "memory");
        h = (h << 7 | h >> 25) ^ r ^ old ^ w[1];
        w[1] = v ^ 0x80000000u;
    }
    /* A compare that fails: no store. */
    u32 o = 9;
    w[1] = 5;
    __asm__ volatile("movi a8, 6\n\twsr.scompare1 a8\n\ts32c1i %0, %1, 4" : "+a"(o) : "a"(w) : "a8", "memory");
    return h ^ o ^ w[1] ^ RSR(atomctl);
}
#endif

int main(void) {
    report("t_ldst", "loads", loads());
    report("t_ldst", "stores", stores());
    report("t_ldst", "literal", literal());
    report("t_ldst", "misaligned", misaligned());
    report("t_ldst", "nothing", nothing_there());
#ifdef CORE_DC233C
    report("t_ldst", "sync", sync_ops());
#endif
    return 0;
}
