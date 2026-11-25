/* t_muldiv: MUL and IMUL (one operand, all widths, AH/DX/EDX/RDX high
 * halves), IMUL r,r/m (16/32/64), IMUL r,r/m,imm8 and imm32, from registers
 * and memory; DIV and IDIV of every width on operands that neither divide
 * by zero nor overflow (X86-3's t_trap takes the #DE). CF and OF are
 * hashed for the multiplies; the SDM leaves the rest of the flags (and all
 * of them after a divide) undefined, so the trace alone holds QEMU's. */
#include "common.h"

static const u64 mv[] = {
    0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x12345678, 0x7fffffff, 0x80000000ul,
    0xffffffff, 0x100000001ul, 0x7ffffffffffffffful, 0x8000000000000000ul,
    0xfffffffffffffffful, 0xdeadbeefcafebabeul,
};
#define NM (sizeof(mv) / sizeof(mv[0]))
#define FL_IN(k) (((k) & 1) ? 0x8d7ul : 0x002ul)
#define PRE "push %2\n\tpopfq\n\t"
#define POST "\n\tpushfq\n\tpop %2"

/* One operand: rax (and rdx) <- rax * %3. */
#define MUL1(name, ins)                                                          \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NM; i++)                                             \
            for (u32 j = 0; j < NM; j += 2) {                                    \
                u64 a = mv[i], d = 0x5555555555555555ul, f = FL_IN(i + j), s = mv[j]; \
                __asm__ volatile(PRE ins POST : "+a"(a), "+d"(d), "+r"(f) : "r"(s), "m"(s) : "cc"); \
                h = hstep(hstep(hstep(h, a), d), f & 0x801);                     \
            }                                                                    \
        return h;                                                                \
    }
MUL1(mul_b, "mulb %b3")
MUL1(mul_w, "mulw %w3")
MUL1(mul_l, "mull %k3")
MUL1(mul_q, "mulq %q3")
MUL1(imul1_b, "imulb %b3")
MUL1(imul1_w, "imulw %w3")
MUL1(imul1_l, "imull %k3")
MUL1(imul1_q, "imulq %q3")

/* Two and three operands: %0 <- %0 * %3 (or %3 * imm). */
#define MUL2(name, ins)                                                          \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NM; i++)                                             \
            for (u32 j = 1; j < NM; j += 2) {                                    \
                u64 a = mv[i], d = 0, f = FL_IN(i + j), s = mv[j];               \
                __asm__ volatile(PRE ins POST : "+r"(a), "+r"(d), "+r"(f) : "r"(s), "m"(s) : "cc"); \
                h = hstep(hstep(h, a), f & 0x801);                               \
            }                                                                    \
        return h;                                                                \
    }
MUL2(imul2_w, "imulw %w3, %w0")
MUL2(imul2_l, "imull %k3, %k0")
MUL2(imul2_q, "imulq %q3, %q0")
MUL2(imul2_m, "imulq %4, %q0")
MUL2(imul3_b8, "imulq $-7, %q3, %q0")
MUL2(imul3_l8, "imull $0x7f, %k3, %k0")
MUL2(imul3_w16, "imulw $0x7fff, %w3, %w0")
MUL2(imul3_l32, "imull $0x12345678, %k3, %k0")
MUL2(imul3_q32, "imulq $-0x76543210, %q3, %q0")
MUL2(imul3_m, "imulq $3, %4, %q0")
MUL1(mul_m, "mulq %4")

/* Divides: the dividend in rdx:rax (or ah:al, dx:ax, edx:eax), quotient in
 * rax, remainder in rdx. Operands are chosen so the quotient fits. */
#define DIV(name, ins, width, sgn)                                               \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NM; i++)                                             \
            for (u32 j = 0; j < NM; j++) {                                       \
                u64 lo = mv[i], s = mv[j], hi;                                   \
                u64 m = width == 64 ? ~0ul : (1ul << width) - 1;                 \
                if ((s & m) == 0) continue;                                      \
                if (sgn) {                                                       \
                    /* sign-extend the low half into the high half: the      \
                     * quotient fits unless it is MIN / -1. */                  \
                    s64 sl = width == 64 ? (s64)lo : width == 32 ? (s64)(s32)lo : \
                             width == 16 ? (s64)(s16)lo : (s64)(s8)lo;           \
                    s64 ss = width == 64 ? (s64)s : width == 32 ? (s64)(s32)s :  \
                             width == 16 ? (s64)(s16)s : (s64)(s8)s;             \
                    if (ss == -1 && sl == (width == 64 ? (s64)0x8000000000000000ul : \
                                           -(1l << (width - 1)))) continue;      \
                    hi = sl < 0 ? ~0ul : 0;                                      \
                } else {                                                         \
                    /* the high half below the divisor */                    \
                    hi = (s & m) > 1 ? ((s & m) - 1) & (lo * 0x9e3779b9ul) : 0;  \
                }                                                                \
                u64 a, d;                                                        \
                if (width == 8) { a = (lo & 0xff) | (hi & 0xff) << 8 | 0x1234000000000000ul; d = 0x77; } \
                else { a = lo; d = hi; }                                         \
                __asm__ volatile(ins : "+a"(a), "+d"(d) : "r"(s) : "cc");        \
                h = hstep(hstep(h, a), d);                                       \
            }                                                                    \
        return h;                                                                \
    }
DIV(div_b, "divb %b2", 8, 0)
DIV(div_w, "divw %w2", 16, 0)
DIV(div_l, "divl %k2", 32, 0)
DIV(div_q, "divq %q2", 64, 0)
DIV(idiv_b, "idivb %b2", 8, 1)
DIV(idiv_w, "idivw %w2", 16, 1)
DIV(idiv_l, "idivl %k2", 32, 1)
DIV(idiv_q, "idivq %q2", 64, 1)

/* Compiled 128-bit arithmetic: gcc's MUL/ADC/SBB sequences. */
static u64 wide(void) {
    u128 acc = 1;
    u64 h = 0;
    for (u32 i = 0; i < NM; i++) {
        acc = acc * (mv[i] | 1) + mv[NM - 1 - i];
        h = hstep(hstep(h, (u64)acc), (u64)(acc >> 64));
    }
    return h;
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(mul_b), E(mul_w), E(mul_l), E(mul_q), E(imul1_b), E(imul1_w), E(imul1_l), E(imul1_q),
    E(imul2_w), E(imul2_l), E(imul2_q), E(imul2_m), E(imul3_b8), E(imul3_l8), E(imul3_w16),
    E(imul3_l32), E(imul3_q32), E(imul3_m), E(mul_m),
    E(div_b), E(div_w), E(div_l), E(div_q), E(idiv_b), E(idiv_w), E(idiv_l), E(idiv_q), E(wide),
};

int main(void) {
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_muldiv", tests[i].n, tests[i].f());
    return 0;
}
