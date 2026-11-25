/* t_muldiv: MUL16U/MUL16S and MULL over the edge values; on dc233c the
 * DIV32 option -- QUOU, QUOS, REMU, REMS, with 0x80000000 / -1 and the
 * integer divide by zero exception (cause 6) -- and MAC16: the
 * multiplies into ACCLO/ACCHI from the AR and MR registers in every
 * half, the accumulating and subtracting forms (ACCHI kept to 8 bits),
 * and the loads with increment and decrement. */
#include "common.h"

static volatile u32 n_exc, last_cause;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)regs;
    (void)vaddr;
    n_exc++;
    last_cause = cause;
    mix(cause);
    return epc + 3;
}

#define BIN(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j++) {                        \
                u32 a = edge_vals[i], b = edge_vals[j], r = 0x77;          \
                __asm__ volatile(insn : "+a"(r) : "a"(a), "a"(b));         \
                h = (((h << 3) | (h >> 29)) ^ r) + 0x9e3779b9u;            \
            }                                                              \
        return h;                                                          \
    }

BIN(op_mul16u, "mul16u %0, %1, %2")
BIN(op_mul16s, "mul16s %0, %1, %2")
BIN(op_mull, "mull %0, %1, %2")
#ifdef CORE_DC233C
BIN(op_quou, "quou %0, %1, %2")
BIN(op_quos, "quos %0, %1, %2")
BIN(op_remu, "remu %0, %1, %2")
BIN(op_rems, "rems %0, %1, %2")

/* MAC16: acc after each form, from a pair of edge values. */
#define MAC(name, insn)                                                    \
    static u32 name(void) {                                                \
        u32 h = 0;                                                         \
        for (u32 i = 0; i < n_edge_vals; i++)                              \
            for (u32 j = 0; j < n_edge_vals; j += 3) {                     \
                u32 a = edge_vals[i], b = edge_vals[j], lo, hi;            \
                __asm__ volatile("wsr.m0 %2\n\twsr.m1 %3\n\twsr.m2 %3\n\twsr.m3 %2\n\t" \
                                 "movi %0, 0x7f\n\twsr.acchi %0\n\tmovi %0, -3\n\twsr.acclo %0\n\t" \
                                 insn "\n\trsr.acclo %0\n\trsr.acchi %1"   \
                                 : "=&a"(lo), "=&a"(hi) : "a"(a), "a"(b)); \
                h = (((h << 3) | (h >> 29)) ^ lo ^ (hi << 13)) + 0x9e3779b9u; \
            }                                                              \
        return h;                                                          \
    }
MAC(m_umul_ll, "umul.aa.ll %2, %3")
MAC(m_umul_hh, "umul.aa.hh %2, %3")
MAC(m_mul_aa_hl, "mul.aa.hl %2, %3")
MAC(m_mul_aa_lh, "mul.aa.lh %2, %3")
MAC(m_mula_aa_ll, "mula.aa.ll %2, %3")
MAC(m_muls_aa_hh, "muls.aa.hh %2, %3")
MAC(m_mul_ad, "mul.ad.hl %2, m2")
MAC(m_mula_ad, "mula.ad.lh %2, m3")
MAC(m_muls_ad, "muls.ad.ll %2, m2")
MAC(m_mul_da, "mul.da.hh m0, %3")
MAC(m_mula_da, "mula.da.hl m1, %3")
MAC(m_muls_da, "muls.da.lh m0, %3")
MAC(m_mul_dd, "mul.dd.ll m1, m2")
MAC(m_mula_dd, "mula.dd.hh m0, m3")
MAC(m_muls_dd, "muls.dd.hl m1, m3")

/* Accumulating past 40 bits: ACCHI keeps 8. */
static u32 m_overflow(void) {
    u32 lo, hi, a = 0x7fff;
    __asm__ volatile("movi %0, 0\n\twsr.acclo %0\n\twsr.acchi %0\n\t"
                     "movi %1, 600\n1:\tmula.aa.ll %2, %2\n\taddi %1, %1, -1\n\tbnez %1, 1b\n\t"
                     "rsr.acclo %0\n\trsr.acchi %1"
                     : "=&a"(lo), "=&a"(hi) : "a"(a));
    u32 lo2, hi2;
    __asm__ volatile("movi %0, 0\n\twsr.acclo %0\n\twsr.acchi %0\n\t"
                     "movi %1, 300\n1:\tmuls.aa.hh %2, %2\n\taddi %1, %1, -1\n\tbnez %1, 1b\n\t"
                     "rsr.acclo %0\n\trsr.acchi %1"
                     : "=&a"(lo2), "=&a"(hi2) : "a"(0x80000000u));
    return lo ^ (hi << 8) ^ lo2 ^ (hi2 << 16);
}

static u32 tbl[8] = { 0x11111111, 0x22222222, 0x33333333, 0x44444444,
                      0x55555555, 0x66666666, 0x77777777, 0x88888888 };

static u32 m_loads(void) {
    u32 *p = tbl;
    u32 m0, m1, m2, m3, acc, q;
    __asm__ volatile("movi %5, 0\n\twsr.acclo %5\n\twsr.acchi %5\n\t"
                     "ldinc m0, %4\n\tldinc m1, %4\n\tmula.da.ll.ldinc m2, %4, m0, %4\n\t"
                     "mula.dd.hh.lddec m3, %4, m1, m2\n\tlddec m0, %4\n\t"
                     "rsr.m0 %0\n\trsr.m1 %1\n\trsr.m2 %2\n\trsr.m3 %3\n\trsr.acclo %5"
                     : "=&a"(m0), "=&a"(m1), "=&a"(m2), "=&a"(m3), "+a"(p), "=&a"(acc));
    q = (u32)(p - tbl);
    return m0 ^ (m1 << 1) ^ (m2 << 2) ^ (m3 << 3) ^ acc ^ (q << 28);
}
#endif

static u32 div_zero(void) {
    n_exc = 0;
#ifdef CORE_DC233C
    u32 r = 5, z = 0;
    __asm__ volatile("quou %0, %0, %1\n\tremu %0, %0, %1\n\tquos %0, %0, %1\n\trems %0, %0, %1" : "+a"(r) : "a"(z));
    return (n_exc << 8) ^ last_cause ^ r;
#else
    return 0;
#endif
}

int main(void) {
    report("t_muldiv", "mul16u", op_mul16u());
    report("t_muldiv", "mul16s", op_mul16s());
    report("t_muldiv", "mull", op_mull());
#ifdef CORE_DC233C
    report("t_muldiv", "quou", op_quou());
    report("t_muldiv", "quos", op_quos());
    report("t_muldiv", "remu", op_remu());
    report("t_muldiv", "rems", op_rems());
    report("t_muldiv", "divzero", div_zero());
    report("t_muldiv", "umul.ll", m_umul_ll());
    report("t_muldiv", "umul.hh", m_umul_hh());
    report("t_muldiv", "mul.aa.hl", m_mul_aa_hl());
    report("t_muldiv", "mul.aa.lh", m_mul_aa_lh());
    report("t_muldiv", "mula.aa", m_mula_aa_ll());
    report("t_muldiv", "muls.aa", m_muls_aa_hh());
    report("t_muldiv", "mul.ad", m_mul_ad());
    report("t_muldiv", "mula.ad", m_mula_ad());
    report("t_muldiv", "muls.ad", m_muls_ad());
    report("t_muldiv", "mul.da", m_mul_da());
    report("t_muldiv", "mula.da", m_mula_da());
    report("t_muldiv", "muls.da", m_muls_da());
    report("t_muldiv", "mul.dd", m_mul_dd());
    report("t_muldiv", "mula.dd", m_mula_dd());
    report("t_muldiv", "muls.dd", m_muls_dd());
    report("t_muldiv", "acc40", m_overflow());
    report("t_muldiv", "mac-ld", m_loads());
#else
    (void)div_zero;
#endif
    return 0;
}
