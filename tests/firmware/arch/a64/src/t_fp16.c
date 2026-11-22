/* t_fp16: half-precision arithmetic (FEAT_FP16, ARMv8.2) is not there. The
 * Cortex-A53 and A57 are ARMv8.0: ID_AA64PFR0_EL1.FP and .AdvSIMD are 0
 * (FP and AdvSIMD without half precision), and every FP16 data-processing
 * encoding -- scalar and vector, arithmetic, compares, conversions, FMOV
 * of an immediate or a general register -- is unallocated, so UNDEFINED
 * (EC 0), with SIMD&FP enabled or not (QEMU decides an encoding is
 * unallocated before it checks CPACR). What ARMv8.0 does have with half
 * precision, FCVT to and from it, works. M21: what ladybug's A64 frontend
 * advertises and does, held to QEMU's cortex-a53. */
#include "rt.h"
extern char vectors[];
static volatile u64 last_ec, traps;
void el1_sync(u64 *frame, u64 esr, u64 far) {
    (void)far;
    last_ec = esr >> 26;
    traps++;
    frame[31] += 4;   /* skip the instruction */
}
#define TRY(name, word) do { \
    last_ec = 0xff; \
    __asm__ volatile(".inst " #word ::: "memory", "v0", "x0"); \
    report("fp16", name, last_ec); \
} while (0)
int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(vectors));
    u64 pfr0;
    __asm__ volatile("mrs %0, ID_AA64PFR0_EL1" : "=r"(pfr0));
    report("fp16", "pfr0", pfr0);
    for (int on = 1; on >= 0; on--) {
        __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(on ? 3ULL << 20 : 0ULL));
        report("fp16", "fpen", on);
        TRY("fadd_h", 0x1ee22820);       /* fadd h0, h1, h2 */
        TRY("fmul_h", 0x1ee20820);       /* fmul h0, h1, h2 */
        TRY("fsqrt_h", 0x1ee1c020);      /* fsqrt h0, h1 */
        TRY("fabs_h", 0x1ee0c020);       /* fabs h0, h1 */
        TRY("fcmp_h", 0x1ee12000);       /* fcmp h0, h1 */
        TRY("fcsel_h", 0x1ee20c20);      /* fcsel h0, h1, h2, eq */
        TRY("fmadd_h", 0x1fc20c20);      /* fmadd h0, h1, h2, h3 */
        TRY("fmov_h_imm", 0x1eee1000);   /* fmov h0, #1.0 */
        TRY("fmov_w_h", 0x1ee60020);     /* fmov w0, h1 */
        TRY("fmov_h_w", 0x1ee70020);     /* fmov h0, w1 */
        TRY("fcvtzs_w_h", 0x1ef80020);   /* fcvtzs w0, h1 */
        TRY("scvtf_h_w", 0x1ee20020);    /* scvtf h0, w1 */
        TRY("frintn_h", 0x1ee44020);     /* frintn h0, h1 */
        TRY("fmulx_h", 0x5e421c20);      /* fmulx h0, h1, h2 */
        TRY("fcmeq_h_0", 0x5ef8d820);    /* fcmeq h0, h1, #0.0 */
        TRY("fadd_8h", 0x4e421420);      /* fadd v0.8h, v1.8h, v2.8h */
        TRY("fcmeq_8h", 0x4e422420);     /* fcmeq v0.8h, v1.8h, v2.8h */
        TRY("fabs_8h", 0x4ef8f820);      /* fabs v0.8h, v1.8h */
        TRY("fmul_8h_elem", 0x4f029020); /* fmul v0.8h, v1.8h, v2.h[0] */
        TRY("fmaxnmv_8h", 0x4e30c820);   /* fmaxnmv h0, v1.8h */
        TRY("fcvtzs_8h", 0x4ef9b820);    /* fcvtzs v0.8h, v1.8h */
    }
    /* ARMv8.0's own half precision: FCVT both ways. */
    __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(3ULL << 20));
    u64 h, s;
    __asm__ volatile("mov w0, #0x3e00\n\tfmov s1, w0\n\t"
                     ".inst 0x1ee24020\n\t"   /* fcvt s0, h1: 1.5 */
                     "fmov %w0, s0\n\t"
                     "movz w0, #0x0fdb\n\tmovk w0, #0x4049, lsl #16\n\tfmov s1, w0\n\t"
                     ".inst 0x1e23c020\n\t"   /* fcvt h0, s1: pi, rounded */
                     "fmov %w1, s0"
                     : "=r"(s), "=r"(h) :: "x0", "v0", "v1");
    report("fp16", "fcvt_s_h", s);
    report("fp16", "fcvt_h_s", h);
    report("fp16", "traps", traps);
    return 0;
}
