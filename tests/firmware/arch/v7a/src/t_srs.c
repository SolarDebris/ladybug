/* t_srs (ARMv7-A on QEMU virt's Cortex-A15): SRS stores LR and SPSR on
 * another mode's stack, in each addressing mode the instruction set has
 * (A32: DA, IA, DB, IB; T32: DB, IA), with and without writeback; the
 * other mode's SP is read back through CPS. RFE loads PC and CPSR from
 * memory, with and without writeback, and lands with the flags it loaded.
 *
 * Built twice: -marm (t_srs) and -mthumb (t_srs_t). */
#include "rt.h"

static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }

#ifdef __thumb__
#define NAME "srs_t"
#else
#define NAME "srs"
#endif

static u32 stk[32] __attribute__((aligned(8)));

/* The SP of IRQ mode (0x12) and of Abort mode (0x17), read through CPS. */
static u32 sp_of_irq(void) {
    u32 v;
    __asm__ volatile("cps #0x12\n\tmov %0, sp\n\tcps #0x13" : "=r"(v));
    return v;
}
static u32 sp_of_abt(void) {
    u32 v;
    __asm__ volatile("cps #0x17\n\tmov %0, sp\n\tcps #0x13" : "=r"(v));
    return v;
}
static void set_sp_irq(u32 v) { __asm__ volatile("cps #0x12\n\tmov sp, %0\n\tcps #0x13" :: "r"(v)); }
static void set_sp_abt(u32 v) { __asm__ volatile("cps #0x17\n\tmov sp, %0\n\tcps #0x13" :: "r"(v)); }

#define SRS(insn) do {                                                          \
    for (u32 k = 0; k < 32; k++) stk[k] = 0x11111111u * (k & 15);             \
    u32 irq_sp = sp_of_irq(), abt_sp = sp_of_abt();                            \
    set_sp_irq((u32)&stk[8]);                                                  \
    set_sp_abt((u32)&stk[24]);                                                 \
    __asm__ volatile(                                                          \
        "msr spsr_fsxc, %0\n\t"                                                \
        "mov r2, lr\n\t"                                                       \
        "mov lr, %1\n\t"                                                       \
        insn "\n\t"                                                            \
        "mov lr, r2\n\t"                                                       \
        :: "r"(0x800001d3u), "r"(0xcafef00du) : "memory", "r2", "lr");       \
    h = 0;                                                                     \
    for (u32 k = 0; k < 32; k++) m(stk[k]);                                    \
    m(sp_of_irq() - (u32)stk);                                                 \
    m(sp_of_abt() - (u32)stk);                                                 \
    set_sp_irq(irq_sp);                                                        \
    set_sp_abt(abt_sp);                                                        \
    report(NAME, insn, h);                                                     \
} while (0)

/* RFE to the label `1:` with a CPSR of SVC mode, I and F masked, the
 * given flags and this instruction set. The two words go at `at` in the
 * frame and Rn starts at `rnoff`, so each addressing mode finds them. */
#ifdef __thumb__
#define TBIT 0x20u
#else
#define TBIT 0u
#endif
#define RFE(insn, at, rnoff, flags) do {                                        \
    u32 frame[6], rn, psr;                                                     \
    __asm__ volatile(                                                          \
        "adr %1, 1f\n\t"                                                       \
        "str %1, [%2, #" at "]\n\t"                                           \
        "str %3, [%2, #" at " + 4]\n\t"                                       \
        "add %0, %2, #" rnoff "\n\t"                                          \
        insn "\n\t"                                                            \
        "mov %0, #0xbad\n"                                                     \
        "1:\n\t"                                                               \
        "mrs %1, cpsr\n\t"                                                     \
        : "=&r"(rn), "=&r"(psr)                                                \
        : "r"(frame), "r"((flags) | 0x1d3u | TBIT)                             \
        : "memory", "cc");                                                     \
    h = 0;                                                                     \
    m(rn - (u32)frame);                                                        \
    m(psr & 0xf00001ffu);                                                      \
    report(NAME, insn, h);                                                     \
} while (0)

int main(void) {
    SRS("srsdb sp!, #0x12");
    SRS("srsdb sp, #0x17");
    SRS("srsia sp!, #0x17");
    SRS("srsia sp, #0x12");
#ifndef __thumb__
    SRS("srsda sp!, #0x12");
    SRS("srsib sp!, #0x17");
    SRS("srsib sp, #0x12");
    SRS("srsda sp, #0x17");
#endif
    RFE("rfeia %0", "0", "0", 0x60000000u);
    RFE("rfeia %0!", "0", "0", 0x90000000u);
    RFE("rfedb %0!", "0", "8", 0x50000000u);
#ifndef __thumb__
    RFE("rfeib %0!", "4", "0", 0x30000000u);
    RFE("rfeda %0", "4", "8", 0xa0000000u);
#endif
    return 0;
}
