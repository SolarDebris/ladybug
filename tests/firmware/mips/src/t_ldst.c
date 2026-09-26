/* t_ldst: lb/lbu/lh/lhu/lw/sb/sh/sw with positive and negative offsets,
 * big-endian byte order, and the unaligned pairs lwl/lwr and swl/swr. */
#include "common.h"

static u8 buf[64] __attribute__((aligned(4)));
static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

int main(void) {
    for (u32 i = 0; i < 64; i++) buf[i] = (u8)(i * 37 + 5);
    h = 0;
    for (u32 i = 0; i < 16; i++) {
        s32 sb; u32 ub, uh, w; s32 sh;
        __asm__ volatile("lb %0, 0(%1)" : "=r"(sb) : "r"(buf + i));
        __asm__ volatile("lbu %0, 0(%1)" : "=r"(ub) : "r"(buf + i));
        __asm__ volatile("lh %0, 0(%1)" : "=r"(sh) : "r"(buf + 2 * i));
        __asm__ volatile("lhu %0, 0(%1)" : "=r"(uh) : "r"(buf + 2 * i));
        __asm__ volatile("lw %0, -4(%1)" : "=r"(w) : "r"(buf + 4 + 4 * (i & 7)));
        m((u32)sb); m(ub); m((u32)sh); m(uh); m(w);
    }
    report("ldst", "loads", h);

    h = 0;
    __asm__ volatile("sb %0, 1(%1)\n\tsh %0, 6(%1)\n\tsw %0, 8(%1)" :: "r"(0xa1b2c3d4u), "r"(buf + 32) : "memory");
    for (u32 i = 32; i < 48; i += 4) m(*(u32 *)(buf + i));
    report("ldst", "stores", h);

    h = 0;
    for (u32 off = 0; off < 4; off++) {
        u32 v = 0;
        __asm__ volatile("lwl %0, 0(%1)\n\tlwr %0, 3(%1)" : "+r"(v) : "r"(buf + off));
        m(v);
        v = 0x11111111u;
        __asm__ volatile("lwl %0, 0(%1)" : "+r"(v) : "r"(buf + 8 + off));
        m(v);
        v = 0x22222222u;
        __asm__ volatile("lwr %0, 0(%1)" : "+r"(v) : "r"(buf + 16 + off));
        m(v);
    }
    for (u32 off = 0; off < 4; off++)
        __asm__ volatile("swl %0, 0(%1)\n\tswr %0, 3(%1)" :: "r"(0xcafef00du + off), "r"(buf + 48 + 4 * off + off / 2) : "memory");
    for (u32 i = 48; i < 64; i += 4) m(*(u32 *)(buf + i));
    report("ldst", "unaligned_lr", h);

    *(volatile u32 *)buf = 0x01020304u;
    report("ldst", "endian", buf[0] | buf[1] << 8 | buf[2] << 16 | (u32)buf[3] << 24);
    return 0;
}
