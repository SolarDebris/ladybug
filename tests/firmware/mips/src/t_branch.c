/* t_branch: delay slots. The instruction after every branch/jump executes
 * whether or not the branch is taken; the "likely" branches (beql/bnel/...)
 * annul the delay slot when NOT taken; jal/jalr/bal link to the address
 * after the delay slot. */
#include "common.h"

static u32 branch_cond(u32 a, u32 b) {
    u32 r = 0;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "beq %1, %2, 1f\n\t"
        " ori %0, %0, 1\n\t"         /* delay slot: always */
        "ori %0, %0, 2\n\t"
        "1: bne %1, %2, 2f\n\t"
        " ori %0, %0, 4\n\t"
        "ori %0, %0, 8\n\t"
        "2: bgez %1, 3f\n\t"
        " ori %0, %0, 0x10\n\t"
        "ori %0, %0, 0x20\n\t"
        "3: bltz %2, 4f\n\t"
        " ori %0, %0, 0x40\n\t"
        "ori %0, %0, 0x80\n\t"
        "4: blez %1, 5f\n\t"
        " nop\n\t"
        "ori %0, %0, 0x100\n\t"
        "5: bgtz %2, 6f\n\t"
        " nop\n\t"
        "ori %0, %0, 0x200\n\t"
        "6: beql %1, %2, 7f\n\t"
        " ori %0, %0, 0x400\n\t"     /* annulled unless taken */
        "ori %0, %0, 0x800\n\t"
        "7: bnel %1, %2, 8f\n\t"
        " ori %0, %0, 0x1000\n\t"
        "ori %0, %0, 0x2000\n\t"
        "8: bgezl %2, 9f\n\t"
        " ori %0, %0, 0x4000\n\t"
        "ori %0, %0, 0x8000\n\t"
        "9:\n\t.set pop"
        : "+r"(r) : "r"(a), "r"(b));
    return r;
}

static u32 link_test(void) {
    u32 ra1, ra2, ra3, here;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "move $t9, $ra\n\t"
        "bal 1f\n\t"
        " nop\n\t"
        "1: move %0, $ra\n\t"
        "la $t8, 2f\n\t"
        "jalr $t8\n\t"
        " nop\n\t"
        "2: move %1, $ra\n\t"
        "jal 3f\n\t"
        " nop\n\t"
        "3: move %2, $ra\n\t"
        "la %3, 1b\n\t"
        "move $ra, $t9\n\t"
        ".set pop"
        : "=&r"(ra1), "=&r"(ra2), "=&r"(ra3), "=&r"(here) :: "t8", "t9", "ra");
    return (ra1 - here) ^ ((ra2 - here) << 8) ^ ((ra3 - here) << 16);
}

static u32 fib(u32 n) __attribute__((noinline));
static u32 fib(u32 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static u32 sw(u32 x) __attribute__((noinline));
static u32 sw(u32 x) {
    switch (x) { /* a jump table: jr through a loaded address */
    case 0: return 11; case 1: return 22; case 2: return 33; case 3: return 44;
    case 4: return 55; case 5: return 66; case 6: return 77; default: return 99;
    }
}

int main(void) {
    u32 h = 0;
    for (u32 i = 0; i < n_edge_vals; i++)
        for (u32 j = 0; j < n_edge_vals; j += 3) h = (h << 5 | h >> 27) ^ branch_cond(edge_vals[i], edge_vals[j]);
    report("branch", "cond", h);
    report("branch", "link", link_test());
    report("branch", "fib", fib(15));
    h = 0;
    for (u32 i = 0; i < 9; i++) h = (h << 4 | h >> 28) ^ sw(i);
    report("branch", "jumptable", h);
    return 0;
}
