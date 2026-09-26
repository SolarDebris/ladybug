/* t_alu: MIPS32 integer ALU over all pairs of edge values: addu/subu,
 * slt/sltu/slti/sltiu, and/or/xor/nor, the shifts (immediate and variable,
 * including amounts >= 32 taken mod 32), lui/ori constants, movn/movz. */
#include "common.h"

#define BIN(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r;                 \
                __asm__ volatile(insn : "=&r"(r) : "r"(a), "r"(b));        \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;                          \
            }                                                              \
        return h;                                                          \
    }
#define UN(name, insn)                                                     \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++) {                            \
            u32 a = edge_vals[i], r;                                       \
            __asm__ volatile(insn : "=&r"(r) : "r"(a));                    \
            h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;                              \
        }                                                                  \
        return h;                                                          \
    }

BIN(op_addu, "addu %0, %1, %2")
BIN(op_subu, "subu %0, %1, %2")
BIN(op_slt, "slt %0, %1, %2")
BIN(op_sltu, "sltu %0, %1, %2")
BIN(op_and, "and %0, %1, %2")
BIN(op_or, "or %0, %1, %2")
BIN(op_xor, "xor %0, %1, %2")
BIN(op_nor, "nor %0, %1, %2")
BIN(op_sllv, "sllv %0, %1, %2")
BIN(op_srlv, "srlv %0, %1, %2")
BIN(op_srav, "srav %0, %1, %2")
BIN(op_rotrv, "rotrv %0, %1, %2")
BIN(op_movn, "move %0, $zero\n\tmovn %0, %1, %2")
BIN(op_movz, "li %0, 0x5a5a\n\tmovz %0, %1, %2")
UN(op_sll, "sll %0, %1, 7")
UN(op_srl, "srl %0, %1, 31")
UN(op_sra, "sra %0, %1, 13")
UN(op_rotr, "rotr %0, %1, 9")
UN(op_slti, "slti %0, %1, -5")
UN(op_sltiu, "sltiu %0, %1, -5")
UN(op_addiu, "addiu %0, %1, -32768")
UN(op_andi, "andi %0, %1, 0xf0f0")
UN(op_ori, "ori %0, %1, 0x8001")
UN(op_xori, "xori %0, %1, 0xffff")
UN(op_lui, "lui %0, 0xdead\n\taddu %0, %0, %1")

struct op { const char *name; u32 (*fn)(void); };
static const struct op ops[] = {
    {"addu", op_addu}, {"subu", op_subu}, {"slt", op_slt}, {"sltu", op_sltu},
    {"and", op_and}, {"or", op_or}, {"xor", op_xor}, {"nor", op_nor},
    {"sllv", op_sllv}, {"srlv", op_srlv}, {"srav", op_srav}, {"rotrv", op_rotrv},
    {"movn", op_movn}, {"movz", op_movz}, {"sll", op_sll}, {"srl", op_srl},
    {"sra", op_sra}, {"rotr", op_rotr}, {"slti", op_slti}, {"sltiu", op_sltiu},
    {"addiu", op_addiu}, {"andi", op_andi}, {"ori", op_ori}, {"xori", op_xori},
    {"lui", op_lui},
};

int main(void) {
    for (u32 k = 0; k < sizeof ops / sizeof ops[0]; k++) report("alu", ops[k].name, ops[k].fn());
    return 0;
}
