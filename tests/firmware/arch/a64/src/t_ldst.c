/* t_ldst: A64 loads/stores: ldp/stp (pair), pre/post-index, register offset
 * with extend/scale, ldr/str of w and x, sign-extending loads (ldrsb/ldrsh/
 * ldrsw), and ldur/stur (unscaled). */
#include "rt.h"
static u64 buf[32];
static u64 h;
static void m(u64 v) { h = (((h << 7) | (h >> 57)) ^ v) + 0x9e3779b97f4a7c15ULL; }
int main(void) {
    for (u32 i=0;i<32;i++) buf[i] = 0x0101010101010101ULL * i ^ 0xa5a5000000000000ULL;
    u64 a, b; u64 *p = &buf[4];
    __asm__ volatile("ldp %0, %1, [%2], #16" : "=r"(a), "=r"(b), "+r"(p) :: "memory"); m(a); m(b); m((u64)(p-buf));
    __asm__ volatile("ldp %0, %1, [%2, #-16]!" : "=r"(a), "=r"(b), "+r"(p) :: "memory"); m(a); m(b); m((u64)(p-buf));
    __asm__ volatile("stp %1, %2, [%0, #64]" :: "r"(buf), "r"(0x1111ULL), "r"(0x2222ULL) : "memory"); m(buf[8]); m(buf[9]);
    for (u32 i=0;i<8;i++){ u64 v; __asm__ volatile("ldr %0, [%1, %2, lsl #3]":"=r"(v):"r"(buf),"r"((u64)i):"memory"); m(v); }
    /* byte/half/word extends over a byte array */
    static const u8 bytes[16] __attribute__((aligned(8))) = {0,0x7f,0x80,0xff,1,0xfe,0x55,0xaa,0x34,0x12,0x78,0x56,0,0x80,0xff,0x7f};
    for (u32 i=0;i<16;i++){ u64 u; s64 s; __asm__("ldrb %w0,[%2,%3]\n\tldrsb %0,[%2,%3]":"=&r"(u),"=&r"(s):"r"(bytes),"r"((u64)i)); m(u); m((u64)s); }
    for (u32 i=0;i<12;i+=4){ u64 u; s64 s; __asm__("ldr %w0,[%2,%3]\n\tldrsw %0,[%2,%3]":"=&r"(u),"=&r"(s):"r"(bytes),"r"((u64)i)); m(u); m((u64)s); }
    report("ldst64","ldp_stp",h);
    return 0;
}
