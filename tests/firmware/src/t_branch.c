/*
 * t_branch: TBB/TBH jump tables, BX/BLX interworking via registers, long
 * conditional branches, and a recursive call chain.
 */
#include "common.h"

static u32 tbb(u32 i) __attribute__((noinline));
static u32 tbb(u32 i) {
    u32 r;
    __asm__ volatile(
        "tbb [pc, %[i]]\n\t"
        "1:\n\t"
        ".byte (10f-1b)/2, (11f-1b)/2, (12f-1b)/2, (13f-1b)/2\n\t"
        ".byte (14f-1b)/2, (15f-1b)/2\n\t"
        ".align 1\n\t"
        "10: movs %[r], #0x10\n\t b 99f\n\t"
        "11: movs %[r], #0x21\n\t b 99f\n\t"
        "12: movs %[r], #0x32\n\t b 99f\n\t"
        "13: movs %[r], #0x43\n\t b 99f\n\t"
        "14: movs %[r], #0x54\n\t b 99f\n\t"
        "15: movs %[r], #0x65\n\t"
        "99:\n\t"
        : [r] "=l"(r)
        : [i] "r"(i)
        : "cc");
    return r;
}

static u32 tbh(u32 i) __attribute__((noinline));
static u32 tbh(u32 i) {
    u32 r;
    __asm__ volatile(
        "tbh [pc, %[i], lsl #1]\n\t"
        "1:\n\t"
        ".hword (10f-1b)/2, (11f-1b)/2, (12f-1b)/2, (13f-1b)/2\n\t"
        "10: movw %[r], #0x1000\n\t b 99f\n\t"
        "11: movw %[r], #0x2001\n\t b 99f\n\t"
        /* push the last targets far enough away to need a >255 offset */
        "12: movw %[r], #0x3002\n\t b 99f\n\t"
        ".space 600\n\t"
        "13: movw %[r], #0x4003\n\t"
        "99:\n\t"
        : [r] "=r"(r)
        : [i] "r"(i)
        : "cc");
    return r;
}

/* TBB with a table in memory (Rn != pc) */
static const u8 tbl_mem[4] = {0, 2, 4, 6};
static u32 tbb_reg(u32 i) __attribute__((noinline));
static u32 tbb_reg(u32 i) {
    u32 r;
    __asm__ volatile(
        "adr r12, 1f\n\t"
        /* TBB offsets are relative to the TBB's pc (tbb addr + 4); the table
           entries are equal-sized stubs so we compute them relative to 1f
           and place 1f exactly at pc+4 of the tbb. */
        "tbb [%[t], %[i]]\n\t"
        "1:\n\t"
        "movs %[r], #1\n\t b 9f\n\t"
        "movs %[r], #2\n\t b 9f\n\t"
        "movs %[r], #3\n\t b 9f\n\t"
        "movs %[r], #4\n\t"
        "9:\n\t"
        : [r] "=l"(r)
        : [i] "r"(i), [t] "r"(tbl_mem)
        : "r12", "cc");
    return r;
}

static u32 fib(u32 n) __attribute__((noinline));
static u32 fib(u32 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static u32 thumb_fn(u32 x) __attribute__((noinline));
static u32 thumb_fn(u32 x) { return x ^ 0x5a5a5a5au; }

static u32 t_interwork(void) {
    u32 h = 0;
    u32 (*volatile fp)(u32) = thumb_fn;
    h ^= fp(1);          /* blx rN */
    u32 r;
    __asm__ volatile(
        "adr r0, 1f\n\t"
        "adds r0, #1\n\t"   /* set Thumb bit */
        "movs %[r], #0\n\t"
        "bx r0\n\t"
        ".align 2\n\t"
        "1: adds %[r], #7\n\t"
        : [r] "=l"(r) :: "r0", "cc");
    h = (h << 3 | h >> 29) ^ r;
    /* mov pc, rN (ALUWritePC: no interworking needed in Thumb) */
    __asm__ volatile(
        "adr r0, 2f\n\t"
        "adds r0, #1\n\t"
        "movs %[r], #0\n\t"
        "mov pc, r0\n\t"
        "movs %[r], #99\n\t"
        ".align 2\n\t"
        "2: adds %[r], #9\n\t"
        : [r] "=l"(r) :: "r0", "cc");
    h = (h << 3 | h >> 29) ^ r;
    return h;
}

static u32 t_long_cond(u32 x) __attribute__((noinline));
static u32 t_long_cond(u32 x) {
    u32 r = 0;
    __asm__ volatile(
        "cmp %[x], #3\n\t"
        "bhi.w 1f\n\t"
        "movs %[r], #1\n\t"
        ".space 4000\n\t"   /* > 16-bit conditional range */
        "1: adds %[r], #2\n\t"
        : [r] "+l"(r) : [x] "r"(x) : "cc");
    return r;
}

int main(void) {
    u32 h = 0;
    for (u32 i = 0; i < 6; i++) h = (h << 4 | h >> 28) ^ tbb(i);
    report("branch", "tbb", h);
    h = 0;
    for (u32 i = 0; i < 4; i++) h = (h << 4 | h >> 28) ^ tbh(i);
    report("branch", "tbh", h);
    h = 0;
    for (u32 i = 0; i < 4; i++) h = (h << 4 | h >> 28) ^ tbb_reg(i);
    report("branch", "tbb_reg", h);
    report("branch", "fib", fib(15));
    report("branch", "interwork", t_interwork());
    h = 0;
    for (u32 i = 0; i < 8; i++) h = (h << 4 | h >> 28) ^ t_long_cond(i);
    report("branch", "long_cond", h);
    return 0;
}
