/* t_window (dc233c): the register window -- recursion deep enough to
 * spill and fill every frame through the window overflow and underflow
 * handlers (start.S), by CALL4, CALL8 (GCC's) and CALL12 and their CALLX
 * forms; MOVSP's alloca exception (cause 5); ROTW and WINDOWBASE as
 * registers; RETW of a frame whose caller's bit is gone (an underflow);
 * an ENTRY that overflows into a CALL12 frame. */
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

/* rec4(n) = n + rec4(n - 1) by CALL4, rec12 by CALL12, recx by CALLX8. */
__asm__(".text\n"
        ".literal_position\n"
        ".balign 4\n"
        ".type rec4, @function\n"
        "rec4:\tentry a1, 32\n"
        "\tbeqz a2, 1f\n"
        "\taddi a6, a2, -1\n"
        "\tcall4 rec4\n"
        "\tadd a2, a2, a6\n"
        "\tretw\n"
        "1:\tmovi a2, 1\n"
        "\tretw.n\n"
        ".balign 4\n"
        ".type rec12, @function\n"
        "rec12:\tentry a1, 48\n"
        "\tbeqz a2, 1f\n"
        "\taddi a14, a2, -1\n"
        "\tmov a3, a2\n"
        "\tcall12 rec12\n"
        "\taddx2 a2, a3, a14\n"
        "\tretw\n"
        "1:\tmovi a2, 3\n"
        "\tretw\n"
        ".balign 4\n"
        ".type recx, @function\n"
        "recx:\tentry a1, 32\n"
        "\tbeqz a2, 1f\n"
        "\taddi a10, a2, -1\n"
        "\tmovi a8, recx\n"
        "\tcallx8 a8\n"
        "\txor a2, a2, a10\n"
        "\tslli a10, a10, 1\n"
        "\tadd a2, a2, a10\n"
        "\tretw\n"
        "1:\tmovi a2, 7\n"
        "\tretw\n"
        ".balign 4\n"
        ".type mixed, @function\n"
        /* mixed(n): alternate the three call sizes down the chain. */
        "mixed:\tentry a1, 48\n"
        "\tbeqz a2, 3f\n"
        "\taddi a3, a2, -1\n"
        "\textui a4, a2, 0, 2\n"
        "\tbeqz a4, 1f\n"
        "\tbeqi a4, 1, 2f\n"
        "\tmov a14, a3\n"
        "\tcall12 mixed\n"
        "\tadd a2, a2, a14\n"
        "\tretw\n"
        "1:\tmov a6, a3\n"
        "\tcall4 mixed\n"
        "\tsub a2, a6, a2\n"
        "\tretw\n"
        "2:\tmov a10, a3\n"
        "\tcall8 mixed\n"
        "\taddx4 a2, a10, a2\n"
        "\tretw\n"
        "3:\tmovi a2, 5\n"
        "\tretw\n");
u32 rec4(u32 n);
u32 rec12(u32 n);
u32 recx(u32 n);
u32 mixed(u32 n);

static u32 fib(u32 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

/* MOVSP with no caller frame live (every older frame spilled first by
 * spill_all): the alloca exception; the handler skips it. */
void spill_all(void);
static u32 movsp_test(void) {
    n_exc = 0;
    u32 out = 0x99;
    spill_all();
    __asm__ volatile("movsp %0, a1" : "+a"(out));
    return (n_exc << 16) ^ last_cause ^ out;
}

/* ROTW: a value in a8 is a0 one frame on... read back with the window
 * where it was. WINDOWBASE moves with it. */
static u32 rotw_test(void) {
    u32 r1, r2, wb0, wb1;
    __asm__ volatile("rsr.windowbase %2\n\t"
                     "movi a12, 0x1234\n\t"
                     "rotw 2\n\t"
                     "addi a4, a4, 1\n\t"
                     "rsr.windowbase a5\n\t"
                     "rotw -2\n\t"
                     "mov %0, a12\n\tmov %3, a13\n\t"
                     "rsr.windowbase %1\n\t"
                     : "=&a"(r1), "=&a"(r2), "=&a"(wb0), "=&a"(wb1) : : "a12", "a13");
    return r1 ^ (r2 << 4) ^ ((wb1 - wb0) << 12) ^ (wb0 << 20);
}

/* RETW whose caller's frame has been spilled to the stack by force: the
 * underflow handler brings it back. */
__asm__(".text\n"
        ".balign 4\n"
        ".type spill_all, @function\n"
        /* Spill every live frame but ours, by calling down by 12 until the
         * window wraps. */
        "spill_all:\tentry a1, 48\n"
        "\tmovi a12, 0\n\tmovi a13, 0\n\tmovi a14, 0\n\tmovi a15, 0\n"
        "\tcall12 1f\n"
        "\tretw\n"
        ".balign 4\n"
        "1:\tentry a1, 48\n"
        "\tcall12 2f\n"
        "\tretw\n"
        ".balign 4\n"
        "2:\tentry a1, 48\n"
        "\tmovi a2, 0x77\n"
        "\tretw\n");
void spill_all(void);

static u32 underflow_test(u32 v) {
    u32 a = v * 3, b = v ^ 0x55;
    spill_all();
    return a + b + RSR(windowstart);
}

int main(void) {
    report("t_window", "rec4", rec4(40));
    report("t_window", "rec12", rec12(30));
    report("t_window", "recx", recx(35));
    report("t_window", "mixed", mixed(50));
    report("t_window", "fib", fib(16));
    report("t_window", "movsp", movsp_test());
    report("t_window", "rotw", rotw_test());
    report("t_window", "underflow", underflow_test(9));
    report("t_window", "ws", RSR(windowstart) ^ (RSR(windowbase) << 16));
    return 0;
}
