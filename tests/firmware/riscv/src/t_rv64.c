/* t_rv64: what only RV64 has, over 64-bit edge values: the 64-bit ALU
 * (shifts by 32-63, the compares, LUI/AUIPC sign-extending), the W
 * instructions (ADDIW, SLLIW, SRLIW, SRAIW, ADDW, SUBW, SLLW, SRLW, SRAW,
 * MULW, DIVW, DIVUW, REMW, REMUW: a word result sign-extended), the 64-bit
 * M extension (MULH*, division by zero and the overflow), LD, SD and LWU
 * (misaligned too), LR.D/SC.D and the .D AMOs (with a .W one's sign
 * extension), and RV64's compressed forms: C.LD, C.SD, C.LDSP, C.SDSP,
 * C.ADDIW, C.ADDW, C.SUBW, six-bit C.SLLI/C.SRLI/C.SRAI. */
#include "common.h"

static const u64 edge64[] = {
    0x0000000000000000ull, 0x0000000000000001ull, 0x000000000000003full, 0x0000000000000040ull,
    0x000000007fffffffull, 0x0000000080000000ull, 0x00000000ffffffffull, 0x0000000100000000ull,
    0x123456789abcdef0ull, 0x7fffffffffffffffull, 0x8000000000000000ull, 0x8000000000000001ull,
    0xffffffff00000000ull, 0xffffffff7fffffffull, 0xffffffff80000000ull, 0xfffffffffffffffeull,
    0xffffffffffffffffull, 0xdeadbeefcafef00dull,
};
#define N64 (sizeof(edge64) / sizeof(edge64[0]))

static u64 hash(u64 h, u64 r) { return (((h << 7) | (h >> 57)) ^ r) + 0x9e3779b97f4a7c15ull; }

#define BIN(name, insn)                                                    \
    static u64 name(void) {                                                \
        u64 h = 0;                                                         \
        for (u32 i = 0; i < N64; i++)                                      \
            for (u32 j = 0; j < N64; j++) {                                \
                u64 a = edge64[i], b = edge64[j], r;                       \
                __asm__ volatile(insn : "=&r"(r) : "r"(a), "r"(b));        \
                h = hash(h, r);                                            \
            }                                                              \
        return h;                                                          \
    }
#define UN(name, insn)                                                     \
    static u64 name(void) {                                                \
        u64 h = 0;                                                         \
        for (u32 i = 0; i < N64; i++) {                                    \
            u64 a = edge64[i], r;                                          \
            __asm__ volatile(insn : "=&r"(r) : "r"(a));                    \
            h = hash(h, r);                                                \
        }                                                                  \
        return h;                                                          \
    }

BIN(op_add, "add %0, %1, %2")
BIN(op_sub, "sub %0, %1, %2")
BIN(op_slt, "slt %0, %1, %2")
BIN(op_sltu, "sltu %0, %1, %2")
BIN(op_sll, "sll %0, %1, %2")
BIN(op_srl, "srl %0, %1, %2")
BIN(op_sra, "sra %0, %1, %2")
BIN(op_addw, "addw %0, %1, %2")
BIN(op_subw, "subw %0, %1, %2")
BIN(op_sllw, "sllw %0, %1, %2")
BIN(op_srlw, "srlw %0, %1, %2")
BIN(op_sraw, "sraw %0, %1, %2")
BIN(op_mul, "mul %0, %1, %2")
BIN(op_mulh, "mulh %0, %1, %2")
BIN(op_mulhsu, "mulhsu %0, %1, %2")
BIN(op_mulhu, "mulhu %0, %1, %2")
BIN(op_div, "div %0, %1, %2")
BIN(op_divu, "divu %0, %1, %2")
BIN(op_rem, "rem %0, %1, %2")
BIN(op_remu, "remu %0, %1, %2")
BIN(op_mulw, "mulw %0, %1, %2")
BIN(op_divw, "divw %0, %1, %2")
BIN(op_divuw, "divuw %0, %1, %2")
BIN(op_remw, "remw %0, %1, %2")
BIN(op_remuw, "remuw %0, %1, %2")
UN(op_slli, "slli %0, %1, 63")
UN(op_slli32, "slli %0, %1, 32")
UN(op_srli, "srli %0, %1, 33")
UN(op_srai, "srai %0, %1, 47")
UN(op_srai63, "srai %0, %1, 63")
UN(op_addiw, "addiw %0, %1, -2048")
UN(op_addiw0, "addiw %0, %1, 0")      /* sext.w */
UN(op_slliw, "slliw %0, %1, 31")
UN(op_srliw, "srliw %0, %1, 1")
UN(op_srliw0, "srliw %0, %1, 0")
UN(op_sraiw, "sraiw %0, %1, 31")
UN(op_sltiu, "sltiu %0, %1, -1")
UN(op_slti, "slti %0, %1, -1")
UN(op_xori, "xori %0, %1, -1")

static u64 consts(void) {
    u64 a, b, c, d;
    __asm__ volatile("lui %0, 0x80000\n\tlui %1, 0x7ffff\n\t"
                     "auipc %2, 0x80000\n\tauipc %3, 0\n\tsub %2, %2, %3"
                     : "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d));
    return a ^ (b << 1) ^ (c << 2);
}

static u8 buf[64] __attribute__((aligned(16)));

static u64 ldst(void) {
    for (u32 i = 0; i < sizeof(buf); i++) buf[i] = (u8)(0x81 + 0x3b * i);
    u64 h = 0;
    for (u32 off = 0; off < 8; off++) {
        u8 *p = buf + 8 + off;
        u64 r;
        __asm__ volatile("ld %0, 0(%1)" : "=r"(r) : "r"(p)); h = hash(h, r);
        __asm__ volatile("lw %0, 0(%1)" : "=r"(r) : "r"(p)); h = hash(h, r);
        __asm__ volatile("lwu %0, 0(%1)" : "=r"(r) : "r"(p)); h = hash(h, r);
        __asm__ volatile("sd %0, 24(%1)" :: "r"(edge64[off * 2] ^ (u64)off << 40), "r"(p) : "memory");
    }
    for (u32 i = 0; i < sizeof(buf); i++) h = hash(h, buf[i]);
    return h;
}

static volatile u64 dw[4] __attribute__((aligned(16)));
static volatile u32 w32[4] __attribute__((aligned(16)));

#define AMO(name, insn, mem, vals, nvals)                                  \
    static u64 name(void) {                                                \
        u64 h = 0;                                                         \
        for (u32 i = 0; i < nvals; i++)                                    \
            for (u32 j = 0; j < nvals; j++) {                              \
                u64 old;                                                   \
                mem[0] = vals[i];                                          \
                __asm__ volatile(insn " %0, %1, (%2)"                      \
                                 : "=&r"(old) : "r"(vals[j]), "r"(mem) : "memory"); \
                h = hash(hash(h, old), mem[0]);                            \
            }                                                              \
        return h;                                                          \
    }

AMO(amo_swap, "amoswap.d", dw, edge64, N64)
AMO(amo_add, "amoadd.d", dw, edge64, N64)
AMO(amo_xor, "amoxor.d", dw, edge64, N64)
AMO(amo_and, "amoand.d", dw, edge64, N64)
AMO(amo_or, "amoor.d", dw, edge64, N64)
AMO(amo_min, "amomin.d", dw, edge64, N64)
AMO(amo_max, "amomax.d", dw, edge64, N64)
AMO(amo_minu, "amominu.d", dw, edge64, N64)
AMO(amo_maxu, "amomaxu.d", dw, edge64, N64)
/* The .W forms on RV64: the old word sign-extended; min/max on words. */
AMO(amo_addw, "amoadd.w", w32, edge_vals, n_edge_vals)
AMO(amo_minw, "amomin.w", w32, edge_vals, n_edge_vals)
AMO(amo_minuw, "amominu.w", w32, edge_vals, n_edge_vals)
AMO(amo_maxuw, "amomaxu.w", w32, edge_vals, n_edge_vals)

static u64 lrsc(void) {
    u64 v, ok1, ok2, ok3, w;
    dw[0] = 0xffffffff00000005ull;
    __asm__ volatile("lr.d %0, (%4)\n\t"
                     "addi %0, %0, 1\n\t"
                     "sc.d %1, %0, (%4)\n\t"
                     "sc.d %2, %0, (%4)\n\t"
                     "lr.d %0, (%4)\n\t"
                     "sw zero, 0(%4)\n\t"   /* changes the doubleword: fails */
                     "sc.d %3, %0, (%4)"
                     : "=&r"(v), "=&r"(ok1), "=&r"(ok2), "=&r"(ok3) : "r"(dw) : "memory");
    /* LR.W of a negative word, SC.W back: sign-extended, and it succeeds. */
    w32[0] = 0x80000001u;
    __asm__ volatile("lr.w %0, (%2)\n\t"
                     "addi %0, %0, 2\n\t"
                     "sc.w %1, %0, (%2)"
                     : "=&r"(w), "=&r"(v) : "r"(w32) : "memory");
    return (ok1 | ok2 << 4 | ok3 << 8 | v << 12 | w << 16 | (u64)w32[0] << 20) ^ dw[0];
}

/* The compressed forms only RV64 has, on s0 and s1. */
static u64 rvc(void) {
    u64 h = 0;
    for (u32 i = 0; i < N64; i++)
        for (u32 j = 0; j < N64; j += 5) {
            u64 r;
            __asm__ volatile(".option push\n\t.option rvc\n\t"
                             "mv s0, %1\n\tmv s1, %2\n\t"
                             "c.addiw s0, -32\n\tc.addw s0, s1\n\tc.subw s0, s1\n\t"
                             "c.slli s0, 37\n\tc.srli s0, 33\n\tc.srai s0, 61\n\t"
                             "c.add s0, s1\n\tc.addiw s0, 0\n\tc.slli s1, 63\n\tc.add s0, s1\n\t"
                             "mv %0, s0\n\t.option pop"
                             : "=&r"(r) : "r"(edge64[i]), "r"(edge64[j]) : "s0", "s1");
            h = hash(h, r);
        }
    return h;
}

static u64 cbuf[40] __attribute__((aligned(16)));

static u64 rvc_mem(void) {
    u64 h = 0;
    for (u32 i = 0; i < N64; i++) {
        u64 r1, r2;
        __asm__ volatile(".option push\n\t.option rvc\n\t"
                         "mv s0, %2\n\tmv s1, %3\n\t"
                         "c.sd s1, 8(s0)\n\t"
                         "c.sd s1, 248(s0)\n\t"
                         "c.ld a5, 8(s0)\n\t"
                         "mv %0, a5\n\t"
                         "c.addi16sp sp, -496\n\t"
                         "c.sdsp s1, 488(sp)\n\t"
                         "c.sdsp s0, 0(sp)\n\t"
                         "c.ldsp a5, 488(sp)\n\t"
                         "c.ldsp a4, 0(sp)\n\t"
                         "sub a5, a5, a4\n\t"
                         "mv %1, a5\n\t"
                         "c.addi16sp sp, 496\n\t"
                         ".option pop"
                         : "=&r"(r1), "=&r"(r2)
                         : "r"(cbuf), "r"(edge64[i]) : "s0", "s1", "a4", "a5", "memory");
        h = hash(hash(hash(h, r1), r2), cbuf[31]);
    }
    return h;
}

static void rep(const char *what, u64 v) { reportr("t_rv64", what, v); }

int main(void) {
    rep("add", op_add());
    rep("sub", op_sub());
    rep("slt", op_slt());
    rep("sltu", op_sltu());
    rep("sll", op_sll());
    rep("srl", op_srl());
    rep("sra", op_sra());
    rep("addw", op_addw());
    rep("subw", op_subw());
    rep("sllw", op_sllw());
    rep("srlw", op_srlw());
    rep("sraw", op_sraw());
    rep("mul", op_mul());
    rep("mulh", op_mulh());
    rep("mulhsu", op_mulhsu());
    rep("mulhu", op_mulhu());
    rep("div", op_div());
    rep("divu", op_divu());
    rep("rem", op_rem());
    rep("remu", op_remu());
    rep("mulw", op_mulw());
    rep("divw", op_divw());
    rep("divuw", op_divuw());
    rep("remw", op_remw());
    rep("remuw", op_remuw());
    rep("slli", op_slli());
    rep("slli32", op_slli32());
    rep("srli", op_srli());
    rep("srai", op_srai());
    rep("srai63", op_srai63());
    rep("addiw", op_addiw());
    rep("sext.w", op_addiw0());
    rep("slliw", op_slliw());
    rep("srliw", op_srliw());
    rep("srliw0", op_srliw0());
    rep("sraiw", op_sraiw());
    rep("sltiu", op_sltiu());
    rep("slti", op_slti());
    rep("xori", op_xori());
    rep("consts", consts());
    rep("ld/sd/lwu", ldst());
    rep("amoswap.d", amo_swap());
    rep("amoadd.d", amo_add());
    rep("amoxor.d", amo_xor());
    rep("amoand.d", amo_and());
    rep("amoor.d", amo_or());
    rep("amomin.d", amo_min());
    rep("amomax.d", amo_max());
    rep("amominu.d", amo_minu());
    rep("amomaxu.d", amo_maxu());
    rep("amoadd.w", amo_addw());
    rep("amomin.w", amo_minw());
    rep("amominu.w", amo_minuw());
    rep("amomaxu.w", amo_maxuw());
    rep("lr/sc", lrsc());
    rep("rvc", rvc());
    rep("rvc mem", rvc_mem());
    return 0;
}
