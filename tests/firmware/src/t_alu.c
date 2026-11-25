/*
 * t_alu: data-processing instructions and the NZCVQ flags they produce.
 *
 * Every op runs over all pairs of edge values, twice: once with the incoming
 * flags all clear and once with them all set, so carry-in and "flags left
 * alone" are both visible. The result and APSR after each op are mixed into a
 * per-op checksum.
 */
#include "common.h"

#define FLAGS_IN(f) __asm__ volatile("msr apsr_nzcvq, %0" ::"r"(f) : "cc")

/* rd = a OP b, then capture APSR */
#define BIN(name, insn)                                                     \
    static u32 name(u32 fin) {                                              \
        u32 h = 0;                                                          \
        for (u32 i = 0; i < n_edge_vals; i++)                               \
            for (u32 j = 0; j < n_edge_vals; j++) {                         \
                u32 a = edge_vals[i], b = edge_vals[j], r, f;               \
                __asm__ volatile("msr apsr_nzcvq, %[fin]\n\t" insn          \
                                 "\n\tmrs %[f], apsr"                       \
                                 : [r] "=&r"(r), [f] "=&r"(f)               \
                                 : [a] "r"(a), [b] "r"(b), [fin] "r"(fin)   \
                                 : "cc");                                   \
                h = ((h << 3) | (h >> 29)) ^ r;                             \
                h = ((h << 7) | (h >> 25)) ^ f;                             \
            }                                                               \
        return h;                                                           \
    }

/* flags-only compare ops: r is unused */
#define CMP(name, insn)                                                     \
    static u32 name(u32 fin) {                                              \
        u32 h = 0;                                                          \
        for (u32 i = 0; i < n_edge_vals; i++)                               \
            for (u32 j = 0; j < n_edge_vals; j++) {                         \
                u32 a = edge_vals[i], b = edge_vals[j], f;                  \
                __asm__ volatile("msr apsr_nzcvq, %[fin]\n\t" insn          \
                                 "\n\tmrs %[f], apsr"                       \
                                 : [f] "=&r"(f)                             \
                                 : [a] "r"(a), [b] "r"(b), [fin] "r"(fin)   \
                                 : "cc");                                   \
                h = ((h << 7) | (h >> 25)) ^ f;                             \
            }                                                               \
        return h;                                                           \
    }

/* unary: rd = OP a */
#define UN(name, insn)                                                      \
    static u32 name(u32 fin) {                                              \
        u32 h = 0;                                                          \
        for (u32 i = 0; i < n_edge_vals; i++) {                             \
            u32 a = edge_vals[i], r, f;                                     \
            __asm__ volatile("msr apsr_nzcvq, %[fin]\n\t" insn              \
                             "\n\tmrs %[f], apsr"                           \
                             : [r] "=&r"(r), [f] "=&r"(f)                   \
                             : [a] "r"(a), [fin] "r"(fin)                   \
                             : "cc");                                       \
            h = ((h << 3) | (h >> 29)) ^ r;                                 \
            h = ((h << 7) | (h >> 25)) ^ f;                                 \
        }                                                                   \
        return h;                                                           \
    }

BIN(op_adds, "adds %[r], %[a], %[b]")
BIN(op_adcs, "adcs %[r], %[a], %[b]")
BIN(op_subs, "subs %[r], %[a], %[b]")
BIN(op_sbcs, "sbcs %[r], %[a], %[b]")
BIN(op_rsbs, "rsbs %[r], %[a], %[b]")
BIN(op_ands, "ands %[r], %[a], %[b]")
BIN(op_orrs, "orrs %[r], %[a], %[b]")
BIN(op_eors, "eors %[r], %[a], %[b]")
BIN(op_bics, "bics %[r], %[a], %[b]")
BIN(op_orns, "orns %[r], %[a], %[b]")
BIN(op_add_nf, "add %[r], %[a], %[b]")
BIN(op_adc_nf, "adc %[r], %[a], %[b]")
BIN(op_sbc_nf, "sbc %[r], %[a], %[b]")
/* register-specified shifts: only the bottom byte of b counts */
BIN(op_lsls_r, "lsls %[r], %[a], %[b]")
BIN(op_lsrs_r, "lsrs %[r], %[a], %[b]")
BIN(op_asrs_r, "asrs %[r], %[a], %[b]")
BIN(op_rors_r, "rors %[r], %[a], %[b]")
/* shifted-register operands: shifter carry-out feeds C for logical ops */
BIN(op_ands_lsl, "ands.w %[r], %[a], %[b], lsl #7")
BIN(op_ands_lsr32, "ands.w %[r], %[a], %[b], lsr #32")
BIN(op_orrs_asr, "orrs.w %[r], %[a], %[b], asr #31")
BIN(op_eors_ror, "eors.w %[r], %[a], %[b], ror #13")
BIN(op_adds_lsl, "adds.w %[r], %[a], %[b], lsl #1")
BIN(op_subs_asr, "subs.w %[r], %[a], %[b], asr #3")
BIN(op_movs_rrx, "movs.w %[r], %[b], rrx\n\tadd %[r], %[r], %[a]")
/* saturating */
BIN(op_usat, "usat %[r], #8, %[a]\n\teor %[r], %[r], %[b]")
BIN(op_ssat, "ssat %[r], #16, %[a], asr #3\n\teor %[r], %[r], %[b]")
/* parallel-free misc */
BIN(op_sel_like, "subs %[r], %[a], %[b]\n\tit hi\n\tmovhi %[r], %[a]")

CMP(op_cmp, "cmp %[a], %[b]")
CMP(op_cmn, "cmn %[a], %[b]")
CMP(op_tst, "tst %[a], %[b]")
CMP(op_teq, "teq %[a], %[b]")

UN(op_mvns, "mvns %[r], %[a]")
UN(op_negs, "negs %[r], %[a]")
UN(op_clz, "clz %[r], %[a]")
UN(op_rbit, "rbit %[r], %[a]")
UN(op_rev, "rev %[r], %[a]")
UN(op_rev16, "rev16 %[r], %[a]")
UN(op_revsh, "revsh %[r], %[a]")
UN(op_sxtb, "sxtb %[r], %[a]")
UN(op_sxth, "sxth %[r], %[a]")
UN(op_uxtb, "uxtb %[r], %[a]")
UN(op_uxth, "uxth %[r], %[a]")
UN(op_lsls_i, "lsls %[r], %[a], #1")
UN(op_lsrs_i32, "lsrs.w %[r], %[a], #32")
UN(op_asrs_i32, "asrs.w %[r], %[a], #32")
UN(op_rors_i, "rors.w %[r], %[a], #1")
UN(op_rrxs, "rrxs %[r], %[a]")
UN(op_movs_imm, "movs %[r], #0\n\tadds %[r], %[a], #0x80")
UN(op_modimm, "adds.w %[r], %[a], #0xff00ff00")
UN(op_modimm2, "ands.w %[r], %[a], #0x80000000")
UN(op_modimm3, "eors.w %[r], %[a], #0x00ab00ab")
UN(op_addw, "addw %[r], %[a], #0xfff")
UN(op_subw, "subw %[r], %[a], #0xabc")

struct op { const char *name; u32 (*fn)(u32); };
static const struct op ops[] = {
    {"adds", op_adds}, {"adcs", op_adcs}, {"subs", op_subs},
    {"sbcs", op_sbcs}, {"rsbs", op_rsbs}, {"ands", op_ands},
    {"orrs", op_orrs}, {"eors", op_eors}, {"bics", op_bics},
    {"orns", op_orns}, {"add", op_add_nf}, {"adc", op_adc_nf},
    {"sbc", op_sbc_nf}, {"lsls_r", op_lsls_r}, {"lsrs_r", op_lsrs_r},
    {"asrs_r", op_asrs_r}, {"rors_r", op_rors_r}, {"ands_lsl", op_ands_lsl},
    {"ands_lsr32", op_ands_lsr32}, {"orrs_asr", op_orrs_asr},
    {"eors_ror", op_eors_ror}, {"adds_lsl", op_adds_lsl},
    {"subs_asr", op_subs_asr}, {"rrx", op_movs_rrx}, 
    {"usat", op_usat}, {"ssat", op_ssat},
    {"sel", op_sel_like}, {"cmp", op_cmp}, {"cmn", op_cmn},
    {"tst", op_tst}, {"teq", op_teq}, {"mvns", op_mvns},
    {"negs", op_negs}, {"clz", op_clz}, {"rbit", op_rbit},
    {"rev", op_rev}, {"rev16", op_rev16}, {"revsh", op_revsh},
    {"sxtb", op_sxtb}, {"sxth", op_sxth}, {"uxtb", op_uxtb},
    {"uxth", op_uxth}, {"lsls_i", op_lsls_i}, {"lsrs_i32", op_lsrs_i32},
    {"asrs_i32", op_asrs_i32}, {"rors_i", op_rors_i}, {"rrxs", op_rrxs},
    {"movs_imm", op_movs_imm}, {"modimm", op_modimm},
    {"modimm2", op_modimm2}, {"modimm3", op_modimm3}, {"addw", op_addw},
    {"subw", op_subw},
};

int main(void) {
    for (u32 k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        u32 h = ops[k].fn(0x00000000u) ^ (ops[k].fn(0xf8000000u) << 1);
        report("alu", ops[k].name, h);
    }
    return 0;
}
