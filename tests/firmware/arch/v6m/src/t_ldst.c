/* t_ldst: v6-M loads/stores: ldm/stm with writeback, push/pop incl. pc,
 * register-offset and immediate forms, sign-extending loads. */
#include "rt.h"
static u32 buf[16];
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
/* Self-contained push/pop-with-pc: a routine reached by bl and returned from
 * with pop {..., pc}, all inside one asm block so it cannot disturb the C
 * frame. Exercises the v6-M call return and push/pop with the PC. */
static u32 push_pop(u32 x) {
    u32 r;
    __asm__ volatile(
        "bl 1f\n\t"
        "b 2f\n\t"
        "1: push {r4, r5, r6, lr}\n\t"
        "adds r4, %1, #3\n\t"
        "movs r5, #7\n\t"
        "eors r4, r5\n\t"
        "mov %0, r4\n\t"
        "pop {r4, r5, r6, pc}\n\t"
        "2:\n\t"
        : "=&l"(r) : "l"(x) : "r4", "r5", "r6", "lr", "cc", "memory");
    return r;
}
int main(void) {
    for (u32 i = 0; i < 16; i++) buf[i] = 0x01010101u * i;
    u32 *p = buf, a, b, c;
    {
        register u32 *rp __asm__("r0") = p;
        register u32 ra __asm__("r1"), rb __asm__("r2"), rc __asm__("r3");
        __asm__ volatile("ldmia r0!, {r1, r2, r3}" : "+r"(rp), "=r"(ra), "=r"(rb), "=r"(rc) :: "memory");
        p = rp; a = ra; b = rb; c = rc;
    }
    m(a); m(b); m(c); m((u32)(p - buf));
    p = &buf[8];
    {
        register u32 *rp __asm__("r0") = p;
        register u32 ra __asm__("r1") = 0x11u, rb __asm__("r2") = 0x22u;
        __asm__ volatile("stmia r0!, {r1, r2}" : "+r"(rp) : "r"(ra), "r"(rb) : "memory");
        p = rp;
    }
    m((u32)(p - buf)); m(buf[8]); m(buf[9]);
    report("ldst", "ldm_stm", h);
    h = 0;
    for (u32 i = 0; i < 4; i++) m(push_pop(i));
    report("ldst", "push_pop_pc", h);
    h = 0;
    static const u8 bytes[8] = {0x00, 0x7f, 0x80, 0xff, 0x34, 0x12, 0x00, 0x80};
    for (u32 i = 0; i < 8; i++) {
        u32 u; s32 s;
        __asm__ volatile("ldrb %0, [%2, %3]\n\tldrsb %1, [%2, %3]" : "=&l"(u), "=&l"(s) : "l"(bytes), "l"(i));
        m(u); m((u32)s);
    }
    for (u32 i = 0; i < 8; i += 2) {
        u32 u; s32 s;
        __asm__ volatile("ldrh %0, [%2, %3]\n\tldrsh %1, [%2, %3]" : "=&l"(u), "=&l"(s) : "l"(bytes), "l"(i));
        m(u); m((u32)s);
    }
    report("ldst", "extend", h);
    return 0;
}
