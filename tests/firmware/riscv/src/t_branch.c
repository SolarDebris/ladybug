/* t_branch: the conditional branches over all pairs of edge values, taken
 * and not; JAL and JALR (the link, the target's bit 0 cleared, rd = rs1);
 * the compressed branches and jumps. */
#include "common.h"

#define BR(name, insn)                                                     \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r;                 \
                __asm__ volatile("li %0, 1\n\t" insn " %1, %2, 1f\n\t"     \
                                 "li %0, 2\n1:"                            \
                                 : "=&r"(r) : "r"(a), "r"(b));             \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }

BR(op_beq, "beq")
BR(op_bne, "bne")
BR(op_blt, "blt")
BR(op_bge, "bge")
BR(op_bltu, "bltu")
BR(op_bgeu, "bgeu")

/* A backward branch: a counted loop. */
static u32 loop(void) {
    u32 n = 0, i = 37;
    __asm__ volatile("1: addi %0, %0, 3\n\taddi %1, %1, -1\n\tbnez %1, 1b" : "+r"(n), "+r"(i));
    return n;
}

static u32 jumps(void) {
    u32 link, back, odd, same;
    __asm__ volatile(
        "jal %0, 1f\n"
        "1: auipc %1, 0\n\t"        /* link == the address of 1: */
        "sub %0, %1, %0\n\t"
        "la %2, 2f\n\t"
        "addi %2, %2, 1\n\t"        /* bit 0 set: JALR clears it */
        "jalr %1, 0(%2)\n"
        ".balign 4\n"
        "2: la %3, 3f\n\t"
        "jalr %3, 0(%3)\n"          /* rd = rs1: the old value is the target */
        "3: sub %3, %3, %1\n\t"
        : "=&r"(link), "=&r"(back), "=&r"(odd), "=&r"(same));
    return link ^ (same << 8);
}

/* Compressed: c.beqz, c.bnez, c.j, c.jal (RV32; RV64 has none, a JAL
 * instead), c.jr, c.jalr. */
#if __riscv_xlen == 64
#define CJAL "jal"
#else
#define CJAL "c.jal"
#endif
static u32 compressed(void) {
    u32 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) {
        u32 a = edge_vals[i], r = 0;
        __asm__ volatile(
            ".option push\n\t.option rvc\n\t"
            "mv s0, %1\n\t"
            "li %0, 0\n\t"
            "c.beqz s0, 1f\n\t"
            "addi %0, %0, 1\n"
            "1: c.bnez s0, 2f\n\t"
            "addi %0, %0, 2\n"
            "2: c.j 3f\n\t"
            "addi %0, %0, 4\n"
            "3: " CJAL " 4f\n\t"
            "addi %0, %0, 8\n\t"
            "c.j 5f\n"
            "4: addi %0, %0, 16\n\t"
            "c.jr ra\n"
            "5: la a5, 6f\n\t"
            "c.jalr a5\n\t"
            "c.j 7f\n"
            "6: addi %0, %0, 32\n\t"
            "c.jr ra\n"
            "7:\n\t.option pop"
            : "=&r"(r) : "r"(a) : "s0", "a5", "ra");
        h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;
    }
    return h;
}

int main(void) {
    report("t_branch", "beq", op_beq());
    report("t_branch", "bne", op_bne());
    report("t_branch", "blt", op_blt());
    report("t_branch", "bge", op_bge());
    report("t_branch", "bltu", op_bltu());
    report("t_branch", "bgeu", op_bgeu());
    report("t_branch", "loop", loop());
    report("t_branch", "jumps", jumps());
    report("t_branch", "compressed", compressed());
    return 0;
}
