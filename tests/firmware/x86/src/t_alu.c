/* t_alu: the integer ALU in 8/16/32/64-bit forms, with RFLAGS captured by
 * PUSHFQ after each instruction and loaded by POPFQ before it (two
 * patterns: none set, and CF PF AF ZF SF OF set, so ADC/SBB/RCL/RCR see
 * both carries and INC/DEC/rotates show the flags they keep).
 *
 * add adc sub sbb and or xor cmp test, register and immediate forms (imm8
 * sign-extended, imm32, the accumulator's short forms, the high-byte
 * registers); neg not inc dec; shl shr sar rol ror rcl rcr by 1, by an
 * immediate and by CL over counts 0..65; shld shrd; bt bts btr btc on
 * registers, immediates and bit strings in memory; bsf bsr; bswap;
 * movsx movzx movsxd; lea with every addressing form and the 16/32-bit
 * operand and address sizes; cmovcc and setcc under every flag
 * combination; lahf sahf cmc clc stc; cbw cwde cdqe cwd cdq cqo.
 *
 * The UART hashes mask the flags the SDM leaves undefined (the logic ops'
 * AF; a shift's OF beyond a count of 1 and AF; BT's OF SF AF PF; BSF/BSR's
 * all but ZF). The trace shows every flag after every instruction, so
 * there QEMU's values are the expected ones (PLAN.md M14). BSF/BSR of zero
 * leave the destination unchanged (AMD's definition), except that QEMU's
 * 32-bit forms still zero-extend it into bits 63:32, where an AMD Zen 3
 * under KVM keeps all 64 bits; the hash includes QEMU's. Every other line
 * here is the same under KVM on that host.
 */
#include "common.h"

static const u64 pa[] = {
    0, 1, 0x7f, 0x80, 0x7fff, 0x8000, 0x7fffffff, 0x80000000ul,
    0x8000000000000000ul, 0xfffffffffffffffful, 0xdeadbeefcafebabeul,
};
static const u64 pb[] = { 0, 1, 0x80, 0xffff, 0x80000000ul, 0xfffffffffffffffful };
#define NA (sizeof(pa) / sizeof(pa[0]))
#define NB (sizeof(pb) / sizeof(pb[0]))
#define FL_IN(k) (((k) & 1) ? 0x8d7ul : 0x002ul)
#define M_ARITH 0x8d5ul
#define M_LOGIC 0x8c5ul         /* AF undefined */
#define PRE "push %1\n\tpopfq\n\t"
#define POST "\n\tpushfq\n\tpop %1"

/* r = pa[i] op pb[j]: %0 the destination, %2 the source. */
#define BIN(name, ins, mask)                                                     \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 j = 0; j < NB; j++) {                                       \
                u64 r = pa[i], f = FL_IN(i + j);                                 \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "r"(pb[j]) : "cc"); \
                h = hstep(hstep(h, r), f & (mask));                              \
            }                                                                    \
        return h;                                                                \
    }
/* The high-byte registers: AH BH CH DH. */
#define BINH(name, ins, mask)                                                    \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 j = 0; j < NB; j++) {                                       \
                u64 r = pa[i] * 0x0101010101010101ul + j, f = FL_IN(i + j), s = pb[j] << 8 | i; \
                __asm__ volatile(PRE ins POST : "+Q"(r), "+r"(f) : "Q"(s) : "cc"); \
                h = hstep(hstep(h, r), f & (mask));                              \
            }                                                                    \
        return h;                                                                \
    }
/* r = op pa[i] (or op with an immediate): %0 only. */
#define UN(name, ins, mask)                                                      \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 k = 0; k < 2; k++) {                                        \
                u64 r = pa[i], f = FL_IN(k);                                     \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) :: "cc");       \
                h = hstep(hstep(h, r), f & (mask));                              \
            }                                                                    \
        return h;                                                                \
    }
/* The accumulator's short forms (04 05 0c 0d ... a8 a9): %0 is rax. */
#define UNA(name, ins, mask)                                                     \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 k = 0; k < 2; k++) {                                        \
                u64 r = pa[i], f = FL_IN(k);                                     \
                __asm__ volatile(PRE ins POST : "+a"(r), "+r"(f) :: "cc");       \
                h = hstep(hstep(h, r), f & (mask));                              \
            }                                                                    \
        return h;                                                                \
    }

#define BIN4(op, mask)                                          \
    BIN(op##_b, #op "b %b2, %b0", mask)                         \
    BIN(op##_w, #op "w %w2, %w0", mask)                         \
    BIN(op##_l, #op "l %k2, %k0", mask)                         \
    BIN(op##_q, #op "q %q2, %q0", mask)                         \
    UN(op##_i8, #op "q $-3, %q0", mask)                         \
    UN(op##_i32, #op "l $0x12345678, %k0", mask)                \
    UN(op##_iq, #op "q $-0x7fffff01, %q0", mask)                \
    UN(op##_ib, #op "b $0x81, %b0", mask)                       \
    UN(op##_iw, #op "w $0x8001, %w0", mask)                     \
    UNA(op##_al, #op "b $0x7f, %%al", mask)                     \
    UNA(op##_ax, #op "w $0x7ffe, %%ax", mask)                   \
    UNA(op##_eax, #op "l $0x80000001, %%eax", mask)             \
    UNA(op##_rax, #op "q $-2, %%rax", mask)
BIN4(add, M_ARITH)
BIN4(adc, M_ARITH)
BIN4(sub, M_ARITH)
BIN4(sbb, M_ARITH)
BIN4(and, M_LOGIC)
BIN4(or, M_LOGIC)
BIN4(xor, M_LOGIC)
BIN4(cmp, M_ARITH)
BIN(test_b, "testb %b2, %b0", M_LOGIC)
BIN(test_w, "testw %w2, %w0", M_LOGIC)
BIN(test_l, "testl %k2, %k0", M_LOGIC)
BIN(test_q, "testq %q2, %q0", M_LOGIC)
UN(test_ib, "testb $0x81, %b0", M_LOGIC)
UN(test_iq, "testq $-0x10, %q0", M_LOGIC)
UNA(test_al, "testb $0x80, %%al", M_LOGIC)
UNA(test_eax, "testl $0x80000001, %%eax", M_LOGIC)
BINH(high_add, "addb %h2, %h0", M_ARITH)
BINH(high_sub, "subb %b2, %h0", M_ARITH)
BINH(high_xor, "xorb %h2, %b0", M_LOGIC)
BINH(high_cmp, "cmpb %h2, %h0", M_ARITH)

#define UN4(op, mask)                                           \
    UN(op##_b, #op "b %b0", mask)                               \
    UN(op##_w, #op "w %w0", mask)                               \
    UN(op##_l, #op "l %k0", mask)                               \
    UN(op##_q, #op "q %q0", mask)
UN4(neg, M_ARITH)
UN4(not, M_ARITH)
UN4(inc, M_ARITH)
UN4(dec, M_ARITH)

/* Memory destinations and sources. */
#define BINM(name, ins, mask)                                                    \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 j = 0; j < NB; j++) {                                       \
                u64 m = pa[i], f = FL_IN(i + j), r = pb[j];                      \
                __asm__ volatile(PRE ins POST : "+m"(m), "+r"(f), "+r"(r) :: "cc"); \
                h = hstep(hstep(hstep(h, m), r), f & (mask));                    \
            }                                                                    \
        return h;                                                                \
    }
BINM(mem_add, "addl %k2, %0", M_ARITH)
BINM(mem_sub, "subq %0, %q2", M_ARITH)
BINM(mem_adc, "adcb %b2, %0", M_ARITH)
BINM(mem_and, "andw $0x0ff0, %0", M_LOGIC)
BINM(mem_xor, "xorq $-1, %0", M_LOGIC)
BINM(mem_neg, "negl %0", M_ARITH)
BINM(mem_inc, "incw %0", M_ARITH)
BINM(mem_dec, "decq %0", M_ARITH)
BINM(mem_not, "notb %0", M_ARITH)
BINM(mem_cmp, "cmpq %q2, %0", M_ARITH)

/* Shifts and rotates. kind: 0 shl/sal, 1 shr, 2 sar, 3 rol/ror, 4 rcl/rcr. */
static u64 sh_mask(u64 c, u32 w, int kind) {
    u64 n = c & (w == 64 ? 63 : 31);
    if (n == 0) return 0xfff;                   /* nothing changes */
    u64 m = kind >= 3 ? 0x8d5ul : 0x8c5ul;      /* a shift's AF is undefined */
    if (n != 1) m &= ~0x800ul;                  /* OF beyond 1 */
    if (kind <= 1 && n >= w) m &= ~0x1ul;       /* SHL/SHR's CF past the width */
    return m;
}
static const u64 sv[] = { 0, 1, 0x81, 0x8001, 0x80000001ul, 0xc000000000000001ul, 0xdeadbeefcafebabeul };
static const u8 counts[] = { 0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65 };
#define NS (sizeof(sv) / sizeof(sv[0]))
#define NC (sizeof(counts) / sizeof(counts[0]))
#define SHCL(name, ins, w, kind)                                                 \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NS; i++)                                             \
            for (u32 k = 0; k < NC; k++) {                                       \
                u64 r = sv[i], f = FL_IN(i + k), c = counts[k];                  \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "c"(c) : "cc"); \
                h = hstep(hstep(h, r), f & sh_mask(c, w, kind));                 \
            }                                                                    \
        return h;                                                                \
    }
#define SHI(name, ins, n, w, kind)                                               \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NA; i++)                                             \
            for (u32 k = 0; k < 2; k++) {                                        \
                u64 r = pa[i], f = FL_IN(k);                                     \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) :: "cc");       \
                h = hstep(hstep(h, r), f & sh_mask(n, w, kind));                 \
            }                                                                    \
        return h;                                                                \
    }
#define SH4(op, kind)                                           \
    SHCL(op##_b_cl, #op "b %%cl, %b0", 8, kind)                 \
    SHCL(op##_w_cl, #op "w %%cl, %w0", 16, kind)                \
    SHCL(op##_l_cl, #op "l %%cl, %k0", 32, kind)                \
    SHCL(op##_q_cl, #op "q %%cl, %q0", 64, kind)                \
    SHI(op##_b_1, #op "b %b0", 1, 8, kind)                      \
    SHI(op##_l_1, #op "l %k0", 1, 32, kind)                     \
    SHI(op##_q_1, #op "q %q0", 1, 64, kind)                     \
    SHI(op##_w_i, #op "w $5, %w0", 5, 16, kind)                 \
    SHI(op##_l_i, #op "l $31, %k0", 31, 32, kind)               \
    SHI(op##_q_i, #op "q $33, %q0", 33, 64, kind)
SH4(shl, 0)
SH4(shr, 1)
SH4(sar, 2)
SH4(rol, 3)
SH4(ror, 3)
SH4(rcl, 4)
SH4(rcr, 4)

/* SHLD/SHRD: %0 the destination, %2 the source shifted in, count in CL.
 * 16-bit counts stay at or below 16 (beyond, the result is undefined). */
static u64 shd_mask(u64 c, u32 w) {
    u64 n = c & (w == 64 ? 63 : 31);
    if (n == 0) return 0xfff;
    u64 m = 0x8c5ul;
    if (n != 1) m &= ~0x800ul;
    return m;
}
#define SHD(name, ins, w)                                                        \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NS; i++)                                             \
            for (u32 k = 0; k < NC; k++) {                                       \
                u64 c = counts[k];                                               \
                if (w == 16 && (c & 31) > 16) continue;                          \
                u64 r = sv[i], f = FL_IN(i + k), s = sv[NS - 1 - i] ^ 0x5555;    \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "r"(s), "c"(c) : "cc"); \
                h = hstep(hstep(h, r), f & shd_mask(c, w));                      \
            }                                                                    \
        return h;                                                                \
    }
SHD(shld_w, "shldw %%cl, %w2, %w0", 16)
SHD(shld_l, "shldl %%cl, %k2, %k0", 32)
SHD(shld_q, "shldq %%cl, %q2, %q0", 64)
SHD(shrd_w, "shrdw %%cl, %w2, %w0", 16)
SHD(shrd_l, "shrdl %%cl, %k2, %k0", 32)
SHD(shrd_q, "shrdq %%cl, %q2, %q0", 64)
SHI(shdi_l, "shldq $13, %q0, %q0", 13, 64, 0)
SHI(shdi_r, "shrdl $7, %k0, %k0", 7, 32, 1)

/* BT BTS BTR BTC: CF is defined, ZF kept; OF SF AF PF undefined. */
static const u64 bits[] = { 0, 1, 7, 15, 16, 31, 32, 63, 64, 100 };
#define NBITS (sizeof(bits) / sizeof(bits[0]))
#define BTR_(name, ins)                                                          \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NS; i++)                                             \
            for (u32 k = 0; k < NBITS; k++) {                                    \
                u64 r = sv[i], f = FL_IN(i + k);                                 \
                __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "r"(bits[k]) : "cc"); \
                h = hstep(hstep(h, r), f & 0x41);                                \
            }                                                                    \
        return h;                                                                \
    }
#define BT3(op)                                                 \
    BTR_(op##_w, #op "w %w2, %w0")                              \
    BTR_(op##_l, #op "l %k2, %k0")                              \
    BTR_(op##_q, #op "q %q2, %q0")                              \
    UN(op##_wi, #op "w $17, %w0", 0x41)                         \
    UN(op##_li, #op "l $31, %k0", 0x41)                         \
    UN(op##_qi, #op "q $63, %q0", 0x41)
BT3(bt)
BT3(bts)
BT3(btr)
BT3(btc)

/* Bit strings: a register bit offset addresses memory beyond the operand,
 * signed (Intel's "bit base"), in operand-size units. */
static u64 bitstring(void) {
    static u64 buf[32];
    static const s64 offs[] = { 0, 5, 64, 129, 255, 300, -1, -64, -100, -300 };
    u64 h = 0;
    for (u32 i = 0; i < 32; i++) buf[i] = 0x0123456789abcdeful * (i + 1);
    for (u32 k = 0; k < sizeof(offs) / sizeof(offs[0]); k++) {
        u64 f = FL_IN(k), *base = &buf[16];
        s64 o = offs[k];
        __asm__ volatile(PRE "btsq %0, (%2)\n\tbtcl %k0, 4(%2)\n\tbtrw %w0, 2(%2)\n\t"
                         "adc $0, %0\n\tbtq %0, (%2)" POST
                         : "+r"(o), "+r"(f) : "r"(base) : "cc", "memory");
        h = hstep(hstep(h, (u64)o), f & 1);
    }
    for (u32 i = 0; i < 32; i++) h = hstep(h, buf[i]);
    __asm__ volatile("btsw $15, %0\n\tbtrl $33, %0\n\tbtcq $70, %1" : "+m"(buf[0]), "+m"(buf[1]) :: "cc");
    return hstep(hstep(h, buf[0]), buf[1]);
}

/* BSF BSR: only ZF is defined. */
#define BSX(name, ins)                                                           \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < n_edge_vals; i++) {                                  \
            u64 r = 0x5a5a5a5a5a5a5a5aul, f = FL_IN(i);                          \
            __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "r"(edge_vals[i]) : "cc"); \
            h = hstep(hstep(h, r), f & 0x40);                                    \
        }                                                                        \
        return h;                                                                \
    }
BSX(bsf_w, "bsfw %w2, %w0")
BSX(bsf_l, "bsfl %k2, %k0")
BSX(bsf_q, "bsfq %q2, %q0")
BSX(bsr_w, "bsrw %w2, %w0")
BSX(bsr_l, "bsrl %k2, %k0")
BSX(bsr_q, "bsrq %q2, %q0")

/* Moves and extensions, flags untouched (checked). */
#define MV(name, ins)                                                            \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < n_edge_vals; i++) {                                  \
            u64 r = 0xa5a5a5a5a5a5a5a5ul, f = FL_IN(i), s = edge_vals[i];        \
            __asm__ volatile(PRE ins POST : "+r"(r), "+r"(f) : "r"(s), "m"(s) : "cc"); \
            h = hstep(hstep(h, r), f);                                           \
        }                                                                        \
        return h;                                                                \
    }
MV(bswap_l, "mov %2, %0\n\tbswapl %k0")
MV(bswap_q, "mov %2, %0\n\tbswapq %q0")
MV(movsbw, "movsbw %b2, %w0")
MV(movsbl, "movsbl %b2, %k0")
MV(movsbq, "movsbq %b2, %q0")
MV(movswl, "movswl %w2, %k0")
MV(movswq, "movswq %w2, %q0")
MV(movslq, "movslq %k2, %q0")
MV(movzbw, "movzbw %b2, %w0")
MV(movzbl, "movzbl %b2, %k0")
MV(movzwl, "movzwl %w2, %k0")
MV(movm_zbq, "movzbq %3, %q0")
MV(movm_swq, "movswq %3, %q0")
MV(movm_slq, "movslq %3, %q0")
MV(movm_sbw, "movsbw %3, %w0")
MV(mov_8, "movb %b2, %b0")
MV(mov_16, "movw %w2, %w0")
MV(mov_32, "movl %k2, %k0")
MV(mov_abs, "movabsq $0x123456789abcdef0, %q0\n\txorq %2, %q0")
MV(mov_i32s, "movq $-0x12345678, %q0\n\taddq %2, %q0")
MV(mov_i32z, "movl $0x87654321, %k0\n\taddq %2, %q0")

/* LEA: every form of ModRM/SIB, the 32-bit address size (67) and the
 * 16-bit operand size. */
static u64 lea_forms(void) {
    u64 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u64 a = edge_vals[i], b = edge_vals[n_edge_vals - 1 - i], r[11];
        __asm__ volatile(
            "lea (%6), %0\n\t"
            "lea 0x7f(%6), %1\n\t"
            "lea -0x80000000(%6), %2\n\t"
            "lea (%6,%7), %3\n\t"
            "lea 8(%6,%7,2), %4\n\t"
            "lea -1(%6,%7,4), %5"
            : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "=&r"(r[3]), "=&r"(r[4]), "=&r"(r[5])
            : "r"(a), "r"(b));
        r[6] = r[7] = r[8] = r[9] = r[10] = 0x3333333333333333ul;
        __asm__ volatile(
            "lea 0x12345678(%5,%6,8), %0\n\t"
            "lea 0x1000(,%6,8), %1\n\t"
            "leal 5(%k5,%k6,4), %k2\n\t"
            "leaw -3(%5,%6,2), %w3\n\t"
            "leal 0x7fffffff(%5), %k4"
            : "=&r"(r[6]), "=&r"(r[7]), "=&r"(r[8]), "+&r"(r[9]), "=&r"(r[10])
            : "r"(a), "r"(b));
        for (u32 k = 0; k < 11; k++) h = hstep(h, r[k]);
    }
    return h;
}
/* rbp and r13 as a base need a displacement; rsp and r12 need a SIB. */
static u64 lea_special(void) {
    u64 r[6];
    __asm__ volatile(
        "push %%rbp\n\tmov $0x1000, %%ebp\n\tmov $0x2000, %%r12d\n\tmov $0x3000, %%r13d\n\t"
        "lea (%%rbp), %0\n\tlea (%%r13), %1\n\tlea 8(%%r12), %2\n\tlea (%%r12,%%rbp,2), %3\n\t"
        "lea (%%rsp), %4\n\tsub %%rsp, %4\n\tlea 0x10(%%r13,%%r12), %5\n\tpop %%rbp"
        : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "=&r"(r[3]), "=&r"(r[4]), "=&r"(r[5])
        :: "r12", "r13");
    u64 h = 0;
    for (u32 k = 0; k < 6; k++) h = hstep(h, r[k]);
    return h;
}

/* CMOVcc and SETcc, every condition, under all 32 combinations of CF PF
 * ZF SF OF. */
#define CC(c)                                                                    \
    static u64 cc_##c(void) {                                                    \
        u64 h = 0;                                                               \
        for (u32 k = 0; k < 32; k++) {                                           \
            u64 f = ((k & 1) ? 0x1 : 0) | ((k & 2) ? 0x4 : 0) | ((k & 4) ? 0x40 : 0) | \
                    ((k & 8) ? 0x80 : 0) | ((k & 16) ? 0x800 : 0) | 2;            \
            u64 a = 0x1111111111111111ul, b = 0x2222222222222222ul * (k + 1),    \
                s = 0xffffffffffffffful, c64 = a, c32 = a, c16 = a, cm = a;      \
            __asm__ volatile("push %5\n\tpopfq\n\tset" #c " %b0\n\tcmov" #c "q %6, %1\n\t" \
                             "cmov" #c "l %k6, %k2\n\tcmov" #c "w %w6, %w3\n\t"    \
                             "cmov" #c "q %7, %4"                                 \
                             : "+r"(s), "+r"(c64), "+r"(c32), "+r"(c16), "+r"(cm) \
                             : "r"(f), "r"(b), "m"(b) : "cc");                   \
            h = hstep(hstep(hstep(hstep(hstep(h, s), c64), c32), c16), cm);      \
        }                                                                        \
        return h;                                                                \
    }
CC(o) CC(no) CC(b) CC(ae) CC(e) CC(ne) CC(be) CC(a)
CC(s) CC(ns) CC(p) CC(np) CC(l) CC(ge) CC(le) CC(g)
static u64 cc_mem(void) {
    u8 m[4] = { 0x55, 0x55, 0x55, 0x55 };
    __asm__ volatile("stc\n\tsetc %0\n\tsetnc %1\n\txor %%eax, %%eax\n\tsetz %2\n\tsetnz %3"
                     : "=m"(m[0]), "=m"(m[1]), "=m"(m[2]), "=m"(m[3]) :: "eax", "cc");
    return m[0] | m[1] << 8 | m[2] << 16 | (u64)m[3] << 24;
}

/* LAHF SAHF CMC CLC STC; the sign extensions of the accumulator. */
static u64 flagops(void) {
    u64 h = 0;
    for (u32 k = 0; k < 2; k++) {
        u64 r = 0, f = FL_IN(k), g;
        __asm__ volatile(PRE "lahf\n\tcmc\n\tpushfq\n\tpop %2\n\tmov $0xd5, %%ah\n\tsahf\n\tclc\n\tcmc" POST
                         : "+a"(r), "+r"(f), "=&r"(g) :: "cc");
        h = hstep(hstep(hstep(h, r), f), g);
        __asm__ volatile(PRE "mov $0x00, %%ah\n\tsahf\n\tstc" POST : "+a"(r), "+r"(f) :: "cc");
        h = hstep(hstep(h, r), f);
    }
    return h;
}
static u64 extend(void) {
    u64 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u64 a, d, v = edge_vals[i];
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcbw" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(h, a);
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcwde" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(h, a);
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcdqe" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(h, a);
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcwd" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(hstep(h, a), d);
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcdq" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(hstep(h, a), d);
        __asm__ volatile("mov %2, %0\n\tmov %2, %1\n\tcqo" : "=&a"(a), "=&d"(d) : "r"(v));
        h = hstep(hstep(h, a), d);
    }
    return h;
}

#define E(f) { #f, f }
#define E13(op) E(op##_b), E(op##_w), E(op##_l), E(op##_q), E(op##_i8), E(op##_i32), E(op##_iq), \
                E(op##_ib), E(op##_iw), E(op##_al), E(op##_ax), E(op##_eax), E(op##_rax)
#define ESH(op) E(op##_b_cl), E(op##_w_cl), E(op##_l_cl), E(op##_q_cl), E(op##_b_1), E(op##_l_1), \
                E(op##_q_1), E(op##_w_i), E(op##_l_i), E(op##_q_i)
#define EBT(op) E(op##_w), E(op##_l), E(op##_q), E(op##_wi), E(op##_li), E(op##_qi)
#define E4(op) E(op##_b), E(op##_w), E(op##_l), E(op##_q)
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E13(add), E13(adc), E13(sub), E13(sbb), E13(and), E13(or), E13(xor), E13(cmp),
    E(test_b), E(test_w), E(test_l), E(test_q), E(test_ib), E(test_iq), E(test_al), E(test_eax),
    E(high_add), E(high_sub), E(high_xor), E(high_cmp),
    E4(neg), E4(not), E4(inc), E4(dec),
    E(mem_add), E(mem_sub), E(mem_adc), E(mem_and), E(mem_xor), E(mem_neg), E(mem_inc), E(mem_dec),
    E(mem_not), E(mem_cmp),
    ESH(shl), ESH(shr), ESH(sar), ESH(rol), ESH(ror), ESH(rcl), ESH(rcr),
    E(shld_w), E(shld_l), E(shld_q), E(shrd_w), E(shrd_l), E(shrd_q), E(shdi_l), E(shdi_r),
    EBT(bt), EBT(bts), EBT(btr), EBT(btc), E(bitstring),
    E(bsf_w), E(bsf_l), E(bsf_q), E(bsr_w), E(bsr_l), E(bsr_q),
    E(bswap_l), E(bswap_q), E(movsbw), E(movsbl), E(movsbq), E(movswl), E(movswq), E(movslq),
    E(movzbw), E(movzbl), E(movzwl), E(movm_zbq), E(movm_swq), E(movm_slq), E(movm_sbw),
    E(mov_8), E(mov_16), E(mov_32), E(mov_abs), E(mov_i32s), E(mov_i32z),
    E(lea_forms), E(lea_special),
    E(cc_o), E(cc_no), E(cc_b), E(cc_ae), E(cc_e), E(cc_ne), E(cc_be), E(cc_a),
    E(cc_s), E(cc_ns), E(cc_p), E(cc_np), E(cc_l), E(cc_ge), E(cc_le), E(cc_g), E(cc_mem),
    E(flagops), E(extend),
};

/* One line per family: the consecutive entries whose names share the part
 * before the first '_' ("add_b" .. "add_rax" are "add"). */
static int same_family(const char *a, const char *b) {
    while (*a && *a != '_' && *a == *b) a++, b++;
    return (*a == '_' || !*a) && (*b == '_' || !*b);
}
int main(void) {
    const u32 n = sizeof(tests) / sizeof(tests[0]);
    for (u32 i = 0; i < n;) {
        u64 h = 0;
        u32 k = i;
        while (k < n && same_family(tests[i].n, tests[k].n)) h = hstep(h, tests[k++].f());
        char name[16];
        u32 c = 0;
        for (const char *p = tests[i].n; *p && *p != '_' && c < 15; p++) name[c++] = *p;
        name[c] = 0;
        report("t_alu", name, h);
        i = k;
    }
    return 0;
}
