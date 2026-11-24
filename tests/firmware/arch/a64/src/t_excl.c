/* t_excl (AArch64): what fails a store-exclusive (PLAN.md M22 D3's
 * findings). QEMU's STXR is a compare-and-swap against the value LDXR
 * read, at the address LDXR armed: a store in between that changes the
 * bytes fails it, one that leaves them (or puts them back) does not, and
 * a store beside them in the same granule does not either.
 * Status per case: 0 stored, 1 failed. */
#include "rt.h"

static volatile u64 buf[4] __attribute__((aligned(64)));

#define CASE(name, between)                                                  \
    static u64 name(void) {                                                  \
        u64 st, v;                                                           \
        buf[0] = 0x1111111122222222ULL;                                      \
        buf[1] = 0x3333333344444444ULL;                                      \
        __asm__ volatile("ldxr %w1, [%2]\n\t" between "\n\t"                 \
                         "stxr %w0, %w3, [%2]"                               \
                         : "=&r"(st), "=&r"(v)                               \
                         : "r"(buf), "r"(0x5555ULL), "r"(0x9999ULL),         \
                           "r"(0x22222222ULL)                                \
                         : "memory");                                        \
        return st | (buf[0] << 8);                                           \
    }

CASE(c_plain, "nop")
CASE(c_same, "str %w5, [%2]")                 /* the same value back */
CASE(c_diff, "str %w4, [%2]")                 /* a different value */
CASE(c_aba, "str %w4, [%2]\n\tstr %w5, [%2]") /* changed, then put back */
CASE(c_beside, "str %w4, [%2, #4]")           /* the other half of the doubleword */
CASE(c_next, "str %w4, [%2, #8]")             /* the next doubleword, same granule */
CASE(c_clrex, "clrex")

/* LDXP/STXP: the pair compared whole. */
static u64 c_pair(u64 change) {
    u64 st, a, b;
    buf[0] = 0x1111111122222222ULL;
    buf[1] = 0x3333333344444444ULL;
    __asm__ volatile("ldxp %1, %2, [%3]\n\t"
                     "cbz %4, 1f\n\tstr wzr, [%3, #12]\n"
                     "1:\tstxp %w0, %2, %1, [%3]"
                     : "=&r"(st), "=&r"(a), "=&r"(b) : "r"(buf), "r"(change) : "memory");
    return st | (buf[0] << 8);
}

int main(void) {
    report("excl", "plain", c_plain());
    report("excl", "same", c_same());
    report("excl", "diff", c_diff());
    report("excl", "aba", c_aba());
    report("excl", "beside", c_beside());
    report("excl", "next", c_next());
    report("excl", "clrex", c_clrex());
    report("excl", "pair", c_pair(0));
    report("excl", "pair_changed", c_pair(1));
    return 0;
}
