/* t_rvc: every compressed form RV32 and RV64 share (Zca) as its own
 * mnemonic, over edge values, and a 32-bit instruction that straddles a page
 * boundary (t_rv64 has RV64's own). */
#include "common.h"

static u32 mem[8] __attribute__((aligned(16)));

/* One compressed op on s0 (and s1): s0 = a, s1 = b on entry, s0 out. */
#define C2(name, body)                                                     \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j += 3) {                     \
                u32 r;                                                     \
                __asm__ volatile(".option push\n\t.option rvc\n\t"         \
                                 "mv s0, %1\n\tmv s1, %2\n\t" body         \
                                 "\n\tmv %0, s0\n\t.option pop"            \
                                 : "=&r"(r) : "r"(edge_vals[i]), "r"(edge_vals[j]) \
                                 : "s0", "s1");                            \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }

C2(c_alu, "c.addi s0, -32\n\tc.slli s0, 3\n\tc.srli s0, 1\n\tc.srai s0, 2\n\t"
          "c.andi s0, -7\n\tc.add s0, s1\n\tc.sub s0, s1\n\tc.xor s0, s1\n\t"
          "c.or s0, s1\n\tc.and s0, s1\n\tc.mv s1, s0\n\tc.add s0, s1")
C2(c_li, "c.li s0, -1\n\tc.add s0, s1\n\tc.li s1, 31\n\tc.add s0, s1\n\t"
         "c.lui s1, 0xfffe1\n\tc.add s0, s1\n\tc.lui s1, 1\n\tc.add s0, s1\n\tc.nop")

static u32 c_mem(void) {
    u32 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u32 r1, r2, r3;
        __asm__ volatile(".option push\n\t.option rvc\n\t"
                         "mv s0, %3\n\tmv s1, %4\n\t"
                         "c.sw s1, 4(s0)\n\t"
                         "c.sw s1, 124(s0)\n\t"
                         "c.lw a5, 4(s0)\n\t"
                         "mv %0, a5\n\t"
                         "c.addi16sp sp, -64\n\t"
                         "c.swsp s1, 60(sp)\n\t"
                         "c.swsp s0, 0(sp)\n\t"
                         "c.lwsp a5, 60(sp)\n\t"
                         "mv %1, a5\n\t"
                         "c.addi4spn a5, sp, 1020\n\t"
                         "sub %2, a5, sp\n\t"
                         "c.addi16sp sp, 64\n\t"
                         ".option pop"
                         : "=&r"(r1), "=&r"(r2), "=&r"(r3)
                         : "r"(mem), "r"(edge_vals[i]) : "s0", "s1", "a5", "memory");
        h = (((h << 3) | (h >> 29)) ^ r1 ^ (r2 << 1) ^ (r3 << 2) ^ mem[1]) + 0x9e3779b9u;
    }
    return h;
}

/* A 4-byte ADDI whose second half is on the next page. */
__asm__(".section .text.straddle, \"ax\"\n"
        ".balign 4096\n"
        ".space 4094\n"
        ".globl straddle\n"
        "straddle:\n"
        ".option push\n.option norvc\n"
        "addi a0, a0, 0x123\n"
        ".option pop\n"
        "ret\n"
        ".text\n");
u32 straddle(u32);

int main(void) {
    report("t_rvc", "alu", c_alu());
    report("t_rvc", "li/lui", c_li());
    report("t_rvc", "mem", c_mem());
    report("t_rvc", "straddle", straddle(0x1000) ^ (u32)((ureg)straddle & 0xfff));
    return 0;
}
