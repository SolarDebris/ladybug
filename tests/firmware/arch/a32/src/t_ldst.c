/* t_ldst: A32 loads/stores. LDM/STM in all four modes (IA/IB/DA/DB) with and
 * without writeback, LDRD/STRD (v5TE), addressing modes (pre/post index,
 * register offset with shift, negative), byte/halfword sign/zero extension,
 * and PC-relative literal loads. */
#include "rt.h"
static u32 buf[32];
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static void fill(void) { for (u32 i = 0; i < 32; i++) buf[i] = 0x01010101u * i ^ 0xa5000000u; }
static u32 sum(void) { u32 s = 0; for (u32 i = 0; i < 32; i++) s = ((s<<3)|(s>>29)) ^ buf[i]; return s; }
int main(void) {
    fill();
    u32 *p; u32 a, b, c, d;
    p = &buf[4];
    __asm__ volatile("ldmia %0!, {%1, %2, %3, %4}" : "+r"(p), "=r"(a), "=r"(b), "=r"(c), "=r"(d) :: "memory");
    m(a); m(b); m(c); m(d); m((u32)(p - buf));
    p = &buf[20];
    __asm__ volatile("ldmdb %0!, {%1, %2, %3}" : "+r"(p), "=r"(a), "=r"(b), "=r"(c) :: "memory");
    m(a); m(b); m(c); m((u32)(p - buf));
    p = &buf[10];
    __asm__ volatile("ldmib %0, {%1, %2}" : "+r"(p) , "=r"(a), "=r"(b) :: "memory"); m(a); m(b);
    __asm__ volatile("ldmda %0, {%1, %2}" : "+r"(p), "=r"(a), "=r"(b) :: "memory"); m(a); m(b);
    /* STM variants into a scratch area, then checksum */
    {
        register u32 r4 __asm__("r4")=0x44, r5 __asm__("r5")=0x55, r6 __asm__("r6")=0x66, r7 __asm__("r7")=0x77;
        u32 *q = &buf[16];
        __asm__ volatile("stmia %0!, {r4,r5,r6,r7}\n\tstmdb %0!, {r4,r7}" : "+r"(q) : "r"(r4),"r"(r5),"r"(r6),"r"(r7) : "memory");
        m((u32)(q - buf));
    }
    m(sum());
    report("ldst", "ldm_stm", h);
    h = 0; fill();
    /* addressing modes */
    p = &buf[10]; u32 v;
    __asm__ volatile("ldr %0, [%1, #8]!" : "=r"(v), "+r"(p) :: "memory"); m(v); m((u32)(p-buf));
    __asm__ volatile("ldr %0, [%1], #-12" : "=r"(v), "+r"(p) :: "memory"); m(v); m((u32)(p-buf));
    for (u32 i = 0; i < 8; i++) { __asm__ volatile("ldr %0, [%1, %2, lsl #2]" : "=r"(v) : "r"(buf), "r"(i) : "memory"); m(v); }
    /* LDRD/STRD (v5TE): even/odd register pair */
#if defined(__ARM_ARCH_5TE__) || defined(__ARM_FEATURE_DSP)
    {
        register u32 lo __asm__("r2"), hi __asm__("r3");
        __asm__ volatile("ldrd r2, r3, [%2, #8]" : "=r"(lo), "=r"(hi) : "r"(&buf[0]) : "memory"); m(lo); m(hi);
        lo = 0x11111111u; hi = 0x22222222u;
        __asm__ volatile("strd r2, r3, [%0, #16]" : : "r"(&buf[0]), "r"(lo), "r"(hi) : "memory");
        m(buf[4]); m(buf[5]);
    }
#endif
    report("ldst", "addr_ldrd", h);
    h = 0;
    static const u8 bytes[16] __attribute__((aligned(4))) = {0,0x7f,0x80,0xff,1,0xfe,0x55,0xaa,0x34,0x12,0x78,0x56,0,0x80,0xff,0x7f};
    for (u32 i = 0; i < 16; i++) { u32 u; s32 s; __asm__("ldrb %0,[%2,%3]\n\tldrsb %1,[%2,%3]":"=&r"(u),"=&r"(s):"r"(bytes),"r"(i)); m(u); m((u32)s); }
    for (u32 i = 0; i < 16; i += 2) { u32 u; s32 s; __asm__("ldrh %0,[%2,%3]\n\tldrsh %1,[%2,%3]":"=&r"(u),"=&r"(s):"r"(bytes),"r"(i)); m(u); m((u32)s); }
    u32 lit; __asm__ volatile("ldr %0, =0xcafef00d" : "=r"(lit)); m(lit);
    report("ldst", "extend_lit", h);
    return 0;
}
