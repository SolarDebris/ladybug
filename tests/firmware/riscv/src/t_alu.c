/* t_alu: RV32I integer ALU over all pairs of edge values: add/sub, the
 * compares, and/or/xor, the shifts (register amounts taken mod 32), and the
 * immediate forms at their range's ends; lui/auipc constants. */
#include "common.h"

#define BIN(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r;                 \
                __asm__ volatile(insn : "=&r"(r) : "r"(a), "r"(b));        \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }
#define UN(name, insn)                                                     \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++) {                            \
            u32 a = edge_vals[i], r;                                       \
            __asm__ volatile(insn : "=&r"(r) : "r"(a));                    \
            h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;                \
        }                                                                  \
        return h;                                                          \
    }

BIN(op_add, "add %0, %1, %2")
BIN(op_sub, "sub %0, %1, %2")
BIN(op_slt, "slt %0, %1, %2")
BIN(op_sltu, "sltu %0, %1, %2")
BIN(op_and, "and %0, %1, %2")
BIN(op_or, "or %0, %1, %2")
BIN(op_xor, "xor %0, %1, %2")
BIN(op_sll, "sll %0, %1, %2")
BIN(op_srl, "srl %0, %1, %2")
BIN(op_sra, "sra %0, %1, %2")
UN(op_addi_lo, "addi %0, %1, -2048")
UN(op_addi_hi, "addi %0, %1, 2047")
UN(op_slti, "slti %0, %1, -5")
UN(op_sltiu, "sltiu %0, %1, -5")
UN(op_sltiu1, "sltiu %0, %1, 1")
UN(op_xori, "xori %0, %1, -1")
UN(op_ori, "ori %0, %1, 0x7f1")
UN(op_andi, "andi %0, %1, -16")
UN(op_slli, "slli %0, %1, 31")
UN(op_srli, "srli %0, %1, 7")
UN(op_srai, "srai %0, %1, 13")
UN(op_srai31, "srai %0, %1, 31")

static u32 consts(void) {
    u32 a, b, c, d;
    __asm__ volatile("lui %0, 0xfffff\n\tlui %1, 0x80000\n\t"
                     "1: auipc %2, 0\n\tauipc %3, 0x7ffff\n\tsub %3, %3, %2"
                     : "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d));
    return a ^ (b >> 1) ^ d;
}

/* Writes to x0 are discarded; reads of it are zero. */
static u32 zero_reg(void) {
    u32 r;
    __asm__ volatile("addi x0, x0, 5\n\tlui x0, 7\n\tadd %0, x0, x0\n\taddi %0, %0, 3" : "=r"(r));
    return r;
}

int main(void) {
    static const struct { const char *n; u32 (*f)(void); } t[] = {
        {"add", op_add}, {"sub", op_sub}, {"slt", op_slt}, {"sltu", op_sltu},
        {"and", op_and}, {"or", op_or}, {"xor", op_xor}, {"sll", op_sll},
        {"srl", op_srl}, {"sra", op_sra}, {"addi_lo", op_addi_lo}, {"addi_hi", op_addi_hi},
        {"slti", op_slti}, {"sltiu", op_sltiu}, {"sltiu1", op_sltiu1}, {"xori", op_xori},
        {"ori", op_ori}, {"andi", op_andi}, {"slli", op_slli}, {"srli", op_srli},
        {"srai", op_srai}, {"srai31", op_srai31}, {"consts", consts}, {"zero", zero_reg},
    };
    for (u32 i = 0; i < sizeof(t) / sizeof(t[0]); i++) report("t_alu", t[i].n, t[i].f());
    return 0;
}
