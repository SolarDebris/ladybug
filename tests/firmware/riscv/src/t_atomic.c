/* t_atomic: LR/SC (success, a second SC failing, SC with no reservation, SC
 * to another address, a store in between that changes the word or not) and every AMO over edge values; a misaligned AMO and
 * LR fault (store/AMO and load misaligned, mtval the address). */
#include "common.h"

static volatile u32 word[4] __attribute__((aligned(16)));
static volatile u32 trapped;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    report("t_atomic", "trap cause", cause);
    report("t_atomic", "trap tval", tval - (ureg)word);
    trapped++;
    return epc + 4;
}

#define AMO(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 old;                                                   \
                word[0] = edge_vals[i];                                    \
                __asm__ volatile(insn " %0, %1, (%2)"                      \
                                 : "=&r"(old) : "r"(edge_vals[j]), "r"(word) : "memory"); \
                h = (((h << 3) | (h >> 29)) ^ old ^ (word[0] * 7)) + 0x9e3779b9u; \
            }                                                              \
        return h;                                                          \
    }

AMO(op_swap, "amoswap.w")
AMO(op_add, "amoadd.w")
AMO(op_xor, "amoxor.w")
AMO(op_and, "amoand.w")
AMO(op_or, "amoor.w")
AMO(op_min, "amomin.w")
AMO(op_max, "amomax.w")
AMO(op_minu, "amominu.w")
AMO(op_maxu, "amomaxu.w")

int main(void) {
    u32 v, ok1, ok2, ok3, ok4;
    word[0] = 5;
    word[1] = 9;
    __asm__ volatile("lr.w %0, (%5)\n\t"
                     "addi %0, %0, 1\n\t"
                     "sc.w %1, %0, (%5)\n\t"
                     "sc.w %2, %0, (%5)\n\t"
                     "lr.w.aq %0, (%5)\n\t"
                     "sc.w.rl %3, %0, (%6)\n\t"
                     "lr.w %0, (%5)\n\t"
                     "addi %0, %0, 10\n\t"
                     "sc.w.aqrl %4, %0, (%5)\n\t"
                     : "=&r"(v), "=&r"(ok1), "=&r"(ok2), "=&r"(ok3), "=&r"(ok4)
                     : "r"(&word[0]), "r"(&word[1]) : "memory");
    report("t_atomic", "lr/sc", ok1 | ok2 << 4 | ok3 << 8 | ok4 << 12);
    report("t_atomic", "words", word[0] << 16 | word[1]);
    /* QEMU's SC is a compare-and-swap against what LR read: a store that
     * changes the word in between fails it, one that leaves it alone does
     * not. */
    __asm__ volatile("lr.w %0, (%3)\n\t"
                     "sw %0, 0(%3)\n\t"
                     "sc.w %1, %0, (%3)\n\t"
                     "lr.w %0, (%3)\n\t"
                     "addi t0, %0, 1\n\t"
                     "sw t0, 0(%3)\n\t"
                     "sc.w %2, %0, (%3)"
                     : "=&r"(v), "=&r"(ok1), "=&r"(ok2) : "r"(&word[0]) : "t0", "memory");
    report("t_atomic", "sc after store", ok1 | ok2 << 4);
    report("t_atomic", "amoswap", op_swap());
    report("t_atomic", "amoadd", op_add());
    report("t_atomic", "amoxor", op_xor());
    report("t_atomic", "amoand", op_and());
    report("t_atomic", "amoor", op_or());
    report("t_atomic", "amomin", op_min());
    report("t_atomic", "amomax", op_max());
    report("t_atomic", "amominu", op_minu());
    report("t_atomic", "amomaxu", op_maxu());
    /* rd = x0 still performs the AMO. */
    word[0] = 40;
    __asm__ volatile("amoadd.w x0, %0, (%1)" :: "r"(2), "r"(word) : "memory");
    report("t_atomic", "amo x0", word[0]);
    /* Misaligned: AMO and LR fault (4-byte instructions: the handler skips 4). */
    u32 junk;
    __asm__ volatile(".option push\n\t.option norvc\n\t"
                     "amoadd.w %0, %1, (%2)\n\t.option pop"
                     : "=&r"(junk) : "r"(1), "r"((ureg)word + 2) : "memory");
    __asm__ volatile(".option push\n\t.option norvc\n\t"
                     "lr.w %0, (%1)\n\t.option pop"
                     : "=&r"(junk) : "r"((ureg)word + 1) : "memory");
    report("t_atomic", "trapped", trapped);
    return 0;
}
