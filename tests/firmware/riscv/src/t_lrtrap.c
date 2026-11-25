/* t_lrtrap: what takes an LR's reservation away besides a store (PLAN.md
 * M22 D3's findings). QEMU's riscv_cpu_set_mode, which every trap, MRET
 * and SRET goes through, clears it: an SC after any of them fails.
 *  - LR, ECALL (the handler returning past it), SC;
 *  - LR, MRET to the next instruction (M to M), SC;
 *  - in S-mode (an MRET there): LR, SRET to the next instruction (S to
 *    S), SC -- then an ECALL back to M;
 *  - LR, SC with nothing between: succeeds (the control). */
#include "common.h"

static volatile u32 word __attribute__((aligned(16)));
static volatile u32 ecalls;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    (void)tval;
    if (cause == 11 || cause == 9) {
        ecalls++;
        __asm__ volatile("li t0, 0x1800\n\tcsrs mstatus, t0" ::: "t0");   /* back in M */
        return epc + 4;
    }
    report("t_lrtrap", "unexpected cause", cause);
    return epc + 4;
}

int main(void) {
    u32 v, fail;
    pmp_open();
    word = 7;
    /* The control: LR, SC. */
    __asm__ volatile("lr.w %0, (%2)\n\tsc.w %1, %0, (%2)"
                     : "=&r"(v), "=&r"(fail) : "r"(&word) : "memory");
    report("t_lrtrap", "plain sc", fail);
    /* LR, ECALL, SC. */
    __asm__ volatile("lr.w %0, (%2)\n\tecall\n\tsc.w %1, %0, (%2)"
                     : "=&r"(v), "=&r"(fail) : "r"(&word) : "memory");
    report("t_lrtrap", "ecall sc", fail);
    report("t_lrtrap", "ecalls", ecalls);
    /* LR, MRET to the next instruction in M-mode (MPP = M), SC. */
    __asm__ volatile("li t0, 0x1800\n\tcsrs mstatus, t0\n\t"
                     "lr.w %0, (%2)\n\t"
                     "la t0, 1f\n\tcsrw mepc, t0\n\tmret\n"
                     "1:\tsc.w %1, %0, (%2)"
                     : "=&r"(v), "=&r"(fail) : "r"(&word) : "t0", "memory");
    report("t_lrtrap", "mret sc", fail);
    /* MRET to S-mode at the next instruction; there, LR, SRET to the
     * next instruction (SPP = S), SC; an ECALL back to M. */
    __asm__ volatile("li t0, 0x1800\n\tcsrc mstatus, t0\n\t"
                     "li t0, 0x0800\n\tcsrs mstatus, t0\n\t"   /* MPP = S */
                     "la t0, 1f\n\tcsrw mepc, t0\n\tmret\n"
                     "1:\tli t0, 0x100\n\tcsrs sstatus, t0\n\t"  /* SPP = S */
                     "lr.w %0, (%2)\n\t"
                     "la t0, 2f\n\tcsrw sepc, t0\n\tsret\n"
                     "2:\tsc.w %1, %0, (%2)\n\t"
                     "ecall"                                   /* back to M */
                     : "=&r"(v), "=&r"(fail) : "r"(&word) : "t0", "memory");
    report("t_lrtrap", "sret sc", fail);
    report("t_lrtrap", "ecalls", ecalls);
    report("t_lrtrap", "word", word);
    return 0;
}
