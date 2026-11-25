/*
 * t_unaligned: unaligned LDR/STR/LDRH/STRH (permitted on ARMv7-M with
 * CCR.UNALIGN_TRP clear), little-endian byte order, and accesses that
 * straddle a word boundary.
 */
#include "common.h"

static u8 area[64] __attribute__((aligned(4)));
static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

int main(void) {
    for (u32 i = 0; i < 64; i++) area[i] = (u8)(i * 7 + 3);

    h = 0;
    for (u32 off = 0; off < 8; off++) {
        u32 w, hw;
        __asm__ volatile("ldr %0, [%1]" : "=r"(w) : "r"(area + off) : "memory");
        __asm__ volatile("ldrh %0, [%1]" : "=r"(hw) : "r"(area + off) : "memory");
        m(w); m(hw);
        s32 shw;
        __asm__ volatile("ldrsh %0, [%1]" : "=r"(shw) : "r"(area + 32 + off) : "memory");
        m((u32)shw);
    }
    report("unaligned", "loads", h);

    h = 0;
    for (u32 off = 1; off < 4; off++) {
        __asm__ volatile("str %0, [%1]" :: "r"(0xa1b2c3d4u + off), "r"(area + 8 * off + off) : "memory");
        __asm__ volatile("strh %0, [%1]" :: "r"(0xe5f6u), "r"(area + 40 + off * 3) : "memory");
    }
    for (u32 i = 0; i < 64; i += 4) m(*(u32 *)(area + i));
    report("unaligned", "stores", h);

    /* byte order: a word store read back as bytes */
    h = 0;
    *(volatile u32 *)area = 0x04030201u;
    for (u32 i = 0; i < 4; i++) m(area[i]);
    report("unaligned", "endian", h);

    /* check CCR.UNALIGN_TRP reads as 0 at reset (it must be, or the above
       would have faulted) */
    report("unaligned", "ccr_unalign_trp", (SCB_CCR >> 3) & 1);
    return 0;
}
