/* t_loop (dc233c): the zero-overhead loops -- LOOP, LOOPNEZ and LOOPGTZ
 * over counts from 0 up (LOOPNEZ and LOOPGTZ skip the body), a body of one
 * narrow instruction, a body ending in a branch (not taken: the back edge;
 * taken: out), an exception in the body (RFE back into the loop), LCOUNT,
 * LBEG and LEND by RSR/WSR (the back edge follows a WSR'd LEND), and a
 * loop whose LEND is the first byte of a page. */
#include "common.h"

static volatile u32 n_exc;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)regs;
    (void)vaddr;
    n_exc++;
    mix(cause ^ (epc << 4));
    return epc + 3;
}

static u32 counts(void) {
    u32 h = 0;
    static const u32 ns[] = { 1, 2, 3, 7, 100, 0, 0xffffffffu };
    for (u32 k = 0; k < 7; k++) {
        u32 n = ns[k], a = 0, b = 0, c = 0;
        if (n != 0 && n < 1000) {
            __asm__ volatile("loop %1, 1f\n\taddi %0, %0, 3\n\taddi %0, %0, 1\n1:" : "+a"(a) : "a"(n));
        }
        __asm__ volatile("loopnez %1, 1f\n\taddi.n %0, %0, 1\n1:" : "+a"(b) : "a"(n < 1000 ? n : 0));
        __asm__ volatile("loopgtz %1, 1f\n\taddi %0, %0, 2\n\tnop\n1:" : "+a"(c) : "a"(n));
        h = (h << 5 | h >> 27) ^ a ^ (b << 10) ^ (c << 20);
    }
    return h;
}

/* A body that ends in a branch: not taken goes round, taken leaves. */
static u32 branch_end(void) {
    u32 i = 0, n = 50, lim = 17;
    __asm__ volatile("loop %1, 1f\n\taddi %0, %0, 1\n\tbeq %0, %2, 2f\n1:\n"
                     "\tmovi %0, 999\n2:"
                     : "+a"(i) : "a"(n), "a"(lim));
    u32 j = 0, m = 9, big = 100;
    __asm__ volatile("loop %1, 1f\n\taddi %0, %0, 1\n\tbeq %0, %2, 1f\n1:"
                     : "+a"(j) : "a"(m), "a"(big));
    return i ^ (j << 16) ^ RSR(lcount);
}

/* An illegal instruction in the body: the handler skips it, RFE returns
 * into the loop, which goes on. */
static u32 exc_in_body(void) {
    n_exc = 0;
    u32 a = 0, n = 4;
    __asm__ volatile("loop %1, 1f\n\taddi %0, %0, 1\n\till\n1:" : "+a"(a) : "a"(n));
    return a ^ (n_exc << 8);
}

/* The registers: LCOUNT mid-loop, and a loop made by hand -- LBEG, LEND
 * and LCOUNT written, then run into. */
static u32 regs(void) {
    u32 a = 0, lc = 0, n = 6;
    __asm__ volatile("loop %2, 1f\n\taddi %0, %0, 1\n\trsr.lcount a8\n\tadd %1, %1, a8\n1:"
                     : "+a"(a), "+a"(lc) : "a"(n) : "a8");
    u32 b = 0;
    __asm__ volatile("movi a8, 2f\n\twsr.lbeg a8\n\tmovi a8, 3f\n\twsr.lend a8\n\t"
                     "movi a8, 4\n\twsr.lcount a8\n\tisync\n\t"
                     "j 2f\n\t.balign 4\n2:\taddi %0, %0, 5\n\taddi %0, %0, 1\n3:\t"
                     "movi a8, 0\n\twsr.lend a8\n\tisync"
                     : "+a"(b) : : "a8");
    return a ^ (lc << 8) ^ (b << 16) ^ RSR(lbeg) ^ RSR(lend);
}

/* LEND at a page boundary: the body's last instruction ends at the
 * next page's first byte. */
__asm__(".text\n"
        ".balign 4096\n"
        ".skip 4096 - 32\n"
        ".type page_loop, @function\n"
        "page_loop:\tentry a1, 32\n"
        "\tmovi a3, 0\n"
        "\tloop a2, 1f\n"
        "\taddi a3, a3, 2\n"
        "\tnop\n\tnop\n\tnop\n\tnop\n\tnop\n\tnop\n"
        "\taddi a3, a3, 3\n"
        "1:\tmov a2, a3\n"
        "\tretw\n");
u32 page_loop(u32 n);

int main(void) {
    report("t_loop", "counts", counts());
    report("t_loop", "branch", branch_end());
    report("t_loop", "exception", exc_in_body());
    report("t_loop", "regs", regs());
    report("t_loop", "page", page_loop(5));
    return 0;
}
