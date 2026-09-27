/* t_alu: the v6-M 16-bit data-processing set and its flags (all these
 * encodings set NZCV outside an IT block, which v6-M does not have). */
#include "rt.h"
#define BIN(fn, insn)                                                        \
    static u32 fn(void) {                                                    \
        u32 h = 0;                                                           \
        for (u32 i = 0; i < n_edge_vals; i++)                                \
            for (u32 j = 0; j < n_edge_vals; j++) {                          \
                u32 r = edge_vals[i], b = edge_vals[j], f;                   \
                __asm__ volatile(insn "\n\tmrs %1, apsr"                     \
                                 : "+l"(r), "=&l"(f) : "l"(b) : "cc");       \
                h = (((h << 3) | (h >> 29)) ^ r ^ (f >> 28)) + 0x9e3779b9u;  \
            }                                                                \
        return h;                                                            \
    }
BIN(op_adds, "adds %0, %0, %2")
BIN(op_subs, "subs %0, %0, %2")
BIN(op_adcs, "adcs %0, %2")
BIN(op_sbcs, "sbcs %0, %2")
BIN(op_ands, "ands %0, %2")
BIN(op_orrs, "orrs %0, %2")
BIN(op_eors, "eors %0, %2")
BIN(op_bics, "bics %0, %2")
BIN(op_muls, "muls %0, %2, %0")
BIN(op_lsls, "lsls %0, %2")
BIN(op_lsrs, "lsrs %0, %2")
BIN(op_asrs, "asrs %0, %2")
BIN(op_rors, "rors %0, %2")
BIN(op_cmp, "cmp %0, %2")
BIN(op_cmn, "cmn %0, %2")
BIN(op_tst, "tst %0, %2")
BIN(op_mvns, "mvns %0, %2")
BIN(op_rsbs, "rsbs %0, %2, #0")
BIN(op_rev, "rev %0, %2")
BIN(op_rev16, "rev16 %0, %2")
BIN(op_revsh, "revsh %0, %2")
BIN(op_sxtb, "sxtb %0, %2")
BIN(op_uxth, "uxth %0, %2")
struct op { const char *n; u32 (*f)(void); };
static const struct op ops[] = {
    {"adds", op_adds}, {"subs", op_subs}, {"adcs", op_adcs}, {"sbcs", op_sbcs},
    {"ands", op_ands}, {"orrs", op_orrs}, {"eors", op_eors}, {"bics", op_bics},
    {"muls", op_muls}, {"lsls", op_lsls}, {"lsrs", op_lsrs}, {"asrs", op_asrs},
    {"rors", op_rors}, {"cmp", op_cmp}, {"cmn", op_cmn}, {"tst", op_tst},
    {"mvns", op_mvns}, {"rsbs", op_rsbs}, {"rev", op_rev}, {"rev16", op_rev16},
    {"revsh", op_revsh}, {"sxtb", op_sxtb}, {"uxth", op_uxth},
};
int main(void) {
    for (u32 k = 0; k < sizeof ops / sizeof ops[0]; k++) report("alu", ops[k].n, ops[k].f());
    return 0;
}
