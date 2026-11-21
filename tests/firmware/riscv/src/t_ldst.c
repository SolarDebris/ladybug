/* t_ldst: every load and store width, sign and zero extension, offsets at
 * their range's ends, a load into x0, and misaligned loads and stores
 * (which QEMU's virt performs, recorded here). */
#include "common.h"

static u8 buf[64] __attribute__((aligned(16)));

int main(void) {
    for (u32 i = 0; i < sizeof(buf); i++) buf[i] = (u8)(0x81 + 0x3b * i);
    u32 h = 0;
    for (u32 off = 0; off < 8; off++) {
        u8 *p = buf + 16 + off;
        u32 r;
        __asm__ volatile("lb %0, 0(%1)" : "=r"(r) : "r"(p)); h = (h * 33) ^ r;
        __asm__ volatile("lbu %0, 0(%1)" : "=r"(r) : "r"(p)); h = (h * 33) ^ r;
        __asm__ volatile("lh %0, 0(%1)" : "=r"(r) : "r"(p)); h = (h * 33) ^ r;
        __asm__ volatile("lhu %0, 0(%1)" : "=r"(r) : "r"(p)); h = (h * 33) ^ r;
        __asm__ volatile("lw %0, 0(%1)" : "=r"(r) : "r"(p)); h = (h * 33) ^ r;
    }
    report("t_ldst", "loads", h);
    for (u32 off = 0; off < 8; off++) {
        u8 *p = buf + 32 + off;
        u32 v = 0xa1b2c3d4u ^ (off * 0x01010101u);
        __asm__ volatile("sw %0, 0(%1)" :: "r"(v), "r"(p) : "memory");
        __asm__ volatile("sh %0, 4(%1)" :: "r"(v >> 3), "r"(p) : "memory");
        __asm__ volatile("sb %0, 7(%1)" :: "r"(v >> 5), "r"(p) : "memory");
    }
    h = 0;
    for (u32 i = 0; i < sizeof(buf); i++) h = (h * 31) ^ buf[i];
    report("t_ldst", "stores", h);
    /* Offsets at the ends of the 12-bit range. */
    u8 *mid = buf + 32;
    u32 a, b;
    __asm__ volatile("addi t0, %2, 2047\n\t"
                     "lbu %0, -2047(t0)\n\t"
                     "addi t0, %2, -2048\n\t"
                     "lbu %1, 2047(t0)"
                     : "=&r"(a), "=&r"(b) : "r"(mid) : "t0");
    report("t_ldst", "offsets", a << 8 | b);
    /* A load into x0 still loads. */
    __asm__ volatile("lw x0, 0(%0)" :: "r"(buf));
    report("t_ldst", "x0", 0);
    return 0;
}
