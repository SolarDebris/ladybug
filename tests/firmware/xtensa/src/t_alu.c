/* t_alu: the core ALU over all pairs of edge values -- add/sub and the
 * scaled forms, the logic ops, neg/abs, the shifts through SAR (SSR, SSL,
 * SSA8L/B, SSAI) and by immediates, EXTUI, NSA/NSAU, the conditional
 * moves; on dc233c also MIN/MAX, SEXT and CLAMPS; MOVI/ADDI/ADDMI and the
 * density forms at their ranges' ends. */
#include "common.h"

#define BIN(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r;                 \
                __asm__ volatile(insn : "=&a"(r) : "a"(a), "a"(b));        \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }
#define UN(name, insn)                                                     \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++) {                            \
            u32 a = edge_vals[i], r;                                       \
            __asm__ volatile(insn : "=&a"(r) : "a"(a));                    \
            h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;                \
        }                                                                  \
        return h;                                                          \
    }
/* A conditional move: r starts as b, takes a if the condition holds. */
#define MOVC(name, insn)                                                   \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r = b ^ 0x5a5a5a5au; \
                __asm__ volatile(insn : "+a"(r) : "a"(a), "a"(b));         \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }

BIN(op_add, "add %0, %1, %2")
BIN(op_sub, "sub %0, %1, %2")
BIN(op_addx2, "addx2 %0, %1, %2")
BIN(op_addx4, "addx4 %0, %1, %2")
BIN(op_addx8, "addx8 %0, %1, %2")
BIN(op_subx2, "subx2 %0, %1, %2")
BIN(op_subx4, "subx4 %0, %1, %2")
BIN(op_subx8, "subx8 %0, %1, %2")
BIN(op_and, "and %0, %1, %2")
BIN(op_or, "or %0, %1, %2")
BIN(op_xor, "xor %0, %1, %2")
BIN(op_addn, "add.n %0, %1, %2")
/* Shifts by SAR: SSR (right, mod 32), SSL (left), SSA8L/SSA8B (byte
 * shifts), and SRC's funnel. */
BIN(op_srl, "ssr %2\n\tsrl %0, %1")
BIN(op_sra, "ssr %2\n\tsra %0, %1")
BIN(op_sll, "ssl %2\n\tsll %0, %1")
BIN(op_src, "ssr %2\n\tsrc %0, %1, %2")
BIN(op_srcl, "ssl %2\n\tsrc %0, %1, %2")
BIN(op_ssa8l, "ssa8l %2\n\tsrc %0, %1, %2")
BIN(op_ssa8b, "ssa8b %2\n\tsrc %0, %1, %2")
BIN(op_movnez, "movi %0, 7\n\tmovnez %0, %1, %2")
MOVC(op_moveqz, "moveqz %0, %1, %2")
MOVC(op_movltz, "movltz %0, %1, %2")
MOVC(op_movgez, "movgez %0, %1, %2")
UN(op_neg, "neg %0, %1")
UN(op_abs, "abs %0, %1")
UN(op_slli1, "slli %0, %1, 1")
UN(op_slli31, "slli %0, %1, 31")
UN(op_srli, "srli %0, %1, 15")
UN(op_srai, "srai %0, %1, 31")
UN(op_srai0, "srai %0, %1, 0")
UN(op_extui, "extui %0, %1, 7, 9")
UN(op_extui16, "extui %0, %1, 16, 16")
UN(op_extui31, "extui %0, %1, 31, 1")
UN(op_ssai, "ssai 13\n\tsrc %0, %1, %1")
UN(op_ssai0, "ssai 0\n\tsrl %0, %1")
UN(op_ssai31, "ssai 31\n\tsra %0, %1")
UN(op_nsa, "nsa %0, %1")
UN(op_nsau, "nsau %0, %1")
UN(op_addi, "addi %0, %1, -128")
UN(op_addi127, "addi %0, %1, 127")
UN(op_addmi, "addmi %0, %1, -32768")
UN(op_addmi2, "addmi %0, %1, 32512")
UN(op_addin, "addi.n %0, %1, -1")
UN(op_addin15, "addi.n %0, %1, 15")
#ifdef CORE_DC233C
BIN(op_min, "min %0, %1, %2")
BIN(op_max, "max %0, %1, %2")
BIN(op_minu, "minu %0, %1, %2")
BIN(op_maxu, "maxu %0, %1, %2")
UN(op_sext7, "sext %0, %1, 7")
UN(op_sext15, "sext %0, %1, 15")
UN(op_sext22, "sext %0, %1, 22")
UN(op_clamps7, "clamps %0, %1, 7")
UN(op_clamps15, "clamps %0, %1, 15")
UN(op_clamps22, "clamps %0, %1, 22")
#endif

/* SAR itself: what each setter leaves, read back. */
static u32 sar_values(void) {
    u32 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u32 a = edge_vals[i], r1, r2, r3, r4;
        __asm__ volatile("ssr %4\n\trsr.sar %0\n\tssl %4\n\trsr.sar %1\n\t"
                         "ssa8l %4\n\trsr.sar %2\n\tssa8b %4\n\trsr.sar %3"
                         : "=&a"(r1), "=&a"(r2), "=&a"(r3), "=&a"(r4) : "a"(a));
        h = (((h << 3) | (h >> 29)) ^ r1 ^ (r2 << 8) ^ (r3 << 16) ^ (r4 << 24)) + 0x9e3779b9u;
    }
    /* WSR.SAR keeps 6 bits, and SRL by 32..63 gives 0. */
    u32 r5, r6, r7;
    __asm__ volatile("movi %0, 0xff\n\twsr.sar %0\n\trsr.sar %0\n\t"
                     "movi %1, 40\n\twsr.sar %1\n\tmovi %1, -1\n\tsrl %1, %1\n\t"
                     "movi %2, 33\n\twsr.sar %2\n\tmovi %2, -2\n\tsra %2, %2"
                     : "=&a"(r5), "=&a"(r6), "=&a"(r7));
    return h ^ r5 ^ (r6 << 4) ^ (r7 << 12);
}

static u32 consts(void) {
    u32 a, b, c, d, e;
    __asm__ volatile("movi %0, -2048\n\tmovi %1, 2047\n\tmovi.n %2, -32\n\tmovi.n %3, 95\n\t"
                     "movi %4, 0x12345678"
                     : "=&a"(a), "=&a"(b), "=&a"(c), "=&a"(d), "=&a"(e));
    return a ^ (b << 1) ^ (c << 2) ^ (d << 3) ^ e;
}

int main(void) {
    report("t_alu", "add", op_add());
    report("t_alu", "sub", op_sub());
    report("t_alu", "addx2", op_addx2());
    report("t_alu", "addx4", op_addx4());
    report("t_alu", "addx8", op_addx8());
    report("t_alu", "subx2", op_subx2());
    report("t_alu", "subx4", op_subx4());
    report("t_alu", "subx8", op_subx8());
    report("t_alu", "and", op_and());
    report("t_alu", "or", op_or());
    report("t_alu", "xor", op_xor());
    report("t_alu", "add.n", op_addn());
    report("t_alu", "srl", op_srl());
    report("t_alu", "sra", op_sra());
    report("t_alu", "sll", op_sll());
    report("t_alu", "src", op_src());
    report("t_alu", "src-l", op_srcl());
    report("t_alu", "ssa8l", op_ssa8l());
    report("t_alu", "ssa8b", op_ssa8b());
    report("t_alu", "movnez", op_movnez());
    report("t_alu", "moveqz", op_moveqz());
    report("t_alu", "movltz", op_movltz());
    report("t_alu", "movgez", op_movgez());
    report("t_alu", "neg", op_neg());
    report("t_alu", "abs", op_abs());
    report("t_alu", "slli1", op_slli1());
    report("t_alu", "slli31", op_slli31());
    report("t_alu", "srli", op_srli());
    report("t_alu", "srai", op_srai());
    report("t_alu", "srai0", op_srai0());
    report("t_alu", "extui", op_extui());
    report("t_alu", "extui16", op_extui16());
    report("t_alu", "extui31", op_extui31());
    report("t_alu", "ssai", op_ssai());
    report("t_alu", "ssai0", op_ssai0());
    report("t_alu", "ssai31", op_ssai31());
    report("t_alu", "nsa", op_nsa());
    report("t_alu", "nsau", op_nsau());
    report("t_alu", "addi", op_addi());
    report("t_alu", "addi127", op_addi127());
    report("t_alu", "addmi", op_addmi());
    report("t_alu", "addmi2", op_addmi2());
    report("t_alu", "addi.n", op_addin());
    report("t_alu", "addi.n15", op_addin15());
#ifdef CORE_DC233C
    report("t_alu", "min", op_min());
    report("t_alu", "max", op_max());
    report("t_alu", "minu", op_minu());
    report("t_alu", "maxu", op_maxu());
    report("t_alu", "sext7", op_sext7());
    report("t_alu", "sext15", op_sext15());
    report("t_alu", "sext22", op_sext22());
    report("t_alu", "clamps7", op_clamps7());
    report("t_alu", "clamps15", op_clamps15());
    report("t_alu", "clamps22", op_clamps22());
#endif
    report("t_alu", "sar", sar_values());
    report("t_alu", "consts", consts());
    return 0;
}
