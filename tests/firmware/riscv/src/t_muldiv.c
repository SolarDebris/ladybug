/* t_muldiv: the M extension over all pairs of edge values, including
 * division by zero and the signed overflow (no traps; fixed results). */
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

BIN(op_mul, "mul %0, %1, %2")
BIN(op_mulh, "mulh %0, %1, %2")
BIN(op_mulhsu, "mulhsu %0, %1, %2")
BIN(op_mulhu, "mulhu %0, %1, %2")
BIN(op_div, "div %0, %1, %2")
BIN(op_divu, "divu %0, %1, %2")
BIN(op_rem, "rem %0, %1, %2")
BIN(op_remu, "remu %0, %1, %2")

static u32 one(const char *insn_name, u32 r) { report("t_muldiv", insn_name, r); return r; }

int main(void) {
    report("t_muldiv", "mul", op_mul());
    report("t_muldiv", "mulh", op_mulh());
    report("t_muldiv", "mulhsu", op_mulhsu());
    report("t_muldiv", "mulhu", op_mulhu());
    report("t_muldiv", "div", op_div());
    report("t_muldiv", "divu", op_divu());
    report("t_muldiv", "rem", op_rem());
    report("t_muldiv", "remu", op_remu());
    u32 r, a = 0x80000000u, m1 = 0xffffffffu, z = 0;
    __asm__ volatile("div %0, %1, %2" : "=r"(r) : "r"(a), "r"(m1)); one("div_ov", r);
    __asm__ volatile("rem %0, %1, %2" : "=r"(r) : "r"(a), "r"(m1)); one("rem_ov", r);
    __asm__ volatile("div %0, %1, %2" : "=r"(r) : "r"(a), "r"(z)); one("div_0", r);
    __asm__ volatile("divu %0, %1, %2" : "=r"(r) : "r"(a), "r"(z)); one("divu_0", r);
    __asm__ volatile("rem %0, %1, %2" : "=r"(r) : "r"(a), "r"(z)); one("rem_0", r);
    __asm__ volatile("remu %0, %1, %2" : "=r"(r) : "r"(a), "r"(z)); one("remu_0", r);
    return 0;
}
