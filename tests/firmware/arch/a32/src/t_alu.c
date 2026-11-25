/* t_alu: A32 data processing over edge-value pairs, with the S bit and the
 * barrel shifter. Each op runs with carry-in clear and set (via the shifter
 * or MSR) and the NZCV flags are folded in. Covers add/adc/sub/sbc/rsb/rsc,
 * and/orr/eor/bic, mov/mvn, cmp/cmn/tst/teq, and shifted-register operands. */
#include "rt.h"
static u32 apsr(void) { u32 f; __asm__ volatile("mrs %0, cpsr" : "=r"(f)); return f >> 28; }
#define BIN(fn, insn)                                                          \
    static u32 fn(void) {                                                      \
        u32 h = 0;                                                             \
        for (u32 i = 0; i < n_edge_vals; i++)                                  \
            for (u32 j = 0; j < n_edge_vals; j++) {                            \
                u32 a = edge_vals[i], b = edge_vals[j], r, f;                  \
                __asm__ volatile("msr cpsr_f, #0\n\t" insn "\n\tmrs %1, cpsr"  \
                                 : "=&r"(r), "=&r"(f) : "r"(a), "r"(b) : "cc");\
                h = (((h << 3) | (h >> 29)) ^ r ^ (f >> 28)) + 0x9e3779b9u;    \
                __asm__ volatile("msr cpsr_f, #0x20000000\n\t" insn "\n\tmrs %1, cpsr" \
                                 : "=&r"(r), "=&r"(f) : "r"(a), "r"(b) : "cc");\
                h = (((h << 3) | (h >> 29)) ^ r ^ (f >> 28)) + 0x9e3779b9u;    \
            }                                                                  \
        return h;                                                             \
    }
BIN(op_adds, "adds %0, %2, %3")
BIN(op_adcs, "adcs %0, %2, %3")
BIN(op_subs, "subs %0, %2, %3")
BIN(op_sbcs, "sbcs %0, %2, %3")
BIN(op_rsbs, "rsbs %0, %2, %3")
BIN(op_rscs, "rscs %0, %2, %3")
BIN(op_ands, "ands %0, %2, %3")
BIN(op_orrs, "orrs %0, %2, %3")
BIN(op_eors, "eors %0, %2, %3")
BIN(op_bics, "bics %0, %2, %3")
BIN(op_movs, "movs %0, %3")
BIN(op_mvns, "mvns %0, %3")
BIN(op_lsl_r, "movs %0, %2, lsl %3")
BIN(op_lsr_r, "movs %0, %2, lsr %3")
BIN(op_asr_r, "movs %0, %2, asr %3")
BIN(op_ror_r, "movs %0, %2, ror %3")
BIN(op_add_lsl, "adds %0, %2, %3, lsl #3")
BIN(op_add_asr, "adds %0, %2, %3, asr #5")
BIN(op_eor_ror, "eors %0, %2, %3, ror #7")
BIN(op_add_rrx, "movs %0, %3, rrx\n\tadds %0, %0, %2")
BIN(op_cmp, "cmp %2, %3\n\tmov %0, #0")
BIN(op_cmn, "cmn %2, %3\n\tmov %0, #0")
BIN(op_tst, "tst %2, %3\n\tmov %0, #0")
BIN(op_teq, "teq %2, %3\n\tmov %0, #0")
struct op { const char *n; u32 (*f)(void); };
static const struct op ops[] = {
    {"adds",op_adds},{"adcs",op_adcs},{"subs",op_subs},{"sbcs",op_sbcs},
    {"rsbs",op_rsbs},{"rscs",op_rscs},{"ands",op_ands},{"orrs",op_orrs},
    {"eors",op_eors},{"bics",op_bics},{"movs",op_movs},{"mvns",op_mvns},
    {"lsl_r",op_lsl_r},{"lsr_r",op_lsr_r},{"asr_r",op_asr_r},{"ror_r",op_ror_r},
    {"add_lsl",op_add_lsl},{"add_asr",op_add_asr},{"eor_ror",op_eor_ror},
    {"rrx",op_add_rrx},{"cmp",op_cmp},{"cmn",op_cmn},{"tst",op_tst},{"teq",op_teq},
};
int main(void) {
    (void)apsr;
    for (u32 k = 0; k < sizeof ops / sizeof ops[0]; k++) report("alu", ops[k].n, ops[k].f());
    return 0;
}
