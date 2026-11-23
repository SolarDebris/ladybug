/* t_branch: every conditional branch over the edge values (taken or not
 * folds into the hash), the B4CONST and B4CONSTU immediates, the bit
 * tests at both ends, the density forms, J/JX and CALL0/CALLX0/RET. */
#include "common.h"

/* r = 1 if the branch is taken. */
#define BR2(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r;                 \
                __asm__ volatile("movi %0, 1\n\t" insn " %1, %2, 1f\n\t"   \
                                 "movi %0, 0\n1:"                          \
                                 : "=&a"(r) : "a"(a), "a"(b));             \
                h = (h << 1 | h >> 31) ^ r ^ (i * 32 + j);                 \
            }                                                              \
        return h;                                                          \
    }
#define BR1(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++) {                            \
            u32 a = edge_vals[i], r;                                       \
            __asm__ volatile("movi %0, 1\n\t" insn "\n\t"                  \
                             "movi %0, 0\n1:"                              \
                             : "=&a"(r) : "a"(a));                         \
            h = (h << 1 | h >> 31) ^ r ^ i;                                \
        }                                                                  \
        return h;                                                          \
    }

BR2(b_beq, "beq")
BR2(b_bne, "bne")
BR2(b_blt, "blt")
BR2(b_bge, "bge")
BR2(b_bltu, "bltu")
BR2(b_bgeu, "bgeu")
BR2(b_bany, "bany")
BR2(b_bnone, "bnone")
BR2(b_ball, "ball")
BR2(b_bnall, "bnall")
BR2(b_bbc, "bbc")
BR2(b_bbs, "bbs")
BR1(b_beqz, "beqz %1, 1f")
BR1(b_bnez, "bnez %1, 1f")
BR1(b_bltz, "bltz %1, 1f")
BR1(b_bgez, "bgez %1, 1f")
BR1(b_beqi, "beqi %1, -1, 1f")
BR1(b_bnei, "bnei %1, 256, 1f")
BR1(b_blti, "blti %1, 12, 1f")
BR1(b_bgei, "bgei %1, 1, 1f")
BR1(b_bltui, "bltui %1, 32768, 1f")
BR1(b_bgeui, "bgeui %1, 65536, 1f")
BR1(b_bltui2, "bltui %1, 2, 1f")
BR1(b_bbci0, "bbci %1, 0, 1f")
BR1(b_bbsi0, "bbsi %1, 0, 1f")
BR1(b_bbci31, "bbci %1, 31, 1f")
BR1(b_bbsi16, "bbsi %1, 16, 1f")
BR1(b_bbsi15, "bbsi %1, 15, 1f")

/* The density forms: the branch range is 0..63 forward. */
static u32 b_narrow(void) {
    u32 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u32 a = edge_vals[i], r, s;
        __asm__ volatile("movi %0, 1\n\tbeqz.n %2, 1f\n\tmovi %0, 0\n1:\n\t"
                         "movi %1, 1\n\tbnez.n %2, 2f\n\tmovi %1, 0\n\tnop.n\n\tnop.n\n2:"
                         : "=&a"(r), "=&a"(s) : "a"(a));
        h = (h << 2 | h >> 30) ^ r ^ (s << 1);
    }
    return h;
}

/* JX to a computed target; CALL0, CALLX0 and RET (a0 saved around them:
 * the windowed ABI keeps its return address there). */
static u32 jumps(void) {
    u32 r = 0, t;
    __asm__ volatile("movi %0, 0\n\t"
                     "movi %1, 1f\n\tjx %1\n\taddi %0, %0, 100\n"
                     "1:\taddi %0, %0, 1\n\t"
                     "j 2f\n\taddi %0, %0, 100\n"
                     "2:\taddi %0, %0, 2\n\t"
                     "mov %1, a0\n\t"
                     "call0 3f\n\taddi %0, %0, 4\n\t"
                     "movi a0, 4f\n\tcallx0 a0\n\taddi %0, %0, 8\n\t"
                     "mov a0, %1\n\tj 5f\n"
                     "\t.balign 4\n"
                     "3:\taddi %0, %0, 16\n\tret\n"
                     "\t.balign 4\n"
                     "4:\taddi %0, %0, 32\n\tret.n\n"
                     "5:"
                     : "+a"(r), "=&a"(t) : : "a0");
    return r;
}

int main(void) {
    report("t_branch", "beq", b_beq());
    report("t_branch", "bne", b_bne());
    report("t_branch", "blt", b_blt());
    report("t_branch", "bge", b_bge());
    report("t_branch", "bltu", b_bltu());
    report("t_branch", "bgeu", b_bgeu());
    report("t_branch", "bany", b_bany());
    report("t_branch", "bnone", b_bnone());
    report("t_branch", "ball", b_ball());
    report("t_branch", "bnall", b_bnall());
    report("t_branch", "bbc", b_bbc());
    report("t_branch", "bbs", b_bbs());
    report("t_branch", "beqz", b_beqz());
    report("t_branch", "bnez", b_bnez());
    report("t_branch", "bltz", b_bltz());
    report("t_branch", "bgez", b_bgez());
    report("t_branch", "beqi", b_beqi());
    report("t_branch", "bnei", b_bnei());
    report("t_branch", "blti", b_blti());
    report("t_branch", "bgei", b_bgei());
    report("t_branch", "bltui", b_bltui());
    report("t_branch", "bgeui", b_bgeui());
    report("t_branch", "bltui2", b_bltui2());
    report("t_branch", "bbci0", b_bbci0());
    report("t_branch", "bbsi0", b_bbsi0());
    report("t_branch", "bbci31", b_bbci31());
    report("t_branch", "bbsi16", b_bbsi16());
    report("t_branch", "bbsi15", b_bbsi15());
    report("t_branch", "narrow", b_narrow());
    report("t_branch", "jumps", jumps());
    return 0;
}
