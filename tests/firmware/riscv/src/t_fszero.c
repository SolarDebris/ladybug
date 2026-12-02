/* t_fszero: a CSRRS/CSRRC whose rs1 is not x0 but holds 0 writes nothing
 * on QEMU 11 (riscv_csrrw: no write without a write mask), so the F CSRs
 * read that way leave mstatus.FS as it was -- where a write would make it
 * Dirty (PLAN.md M24 RVF-4's findings, M29 EX-3). On the gc hart. */
#include "common.h"

#define FS_MASK (3ul << 13)

static ureg fs_after(int which) {
    __asm__ volatile("li t0, 3 << 13\n\tcsrc mstatus, t0\n\tli t0, 2 << 13\n\tcsrs mstatus, t0" ::: "t0");
    switch (which) {
    case 0: __asm__ volatile("li t0, 0\n\tcsrrs x0, fcsr, t0" ::: "t0"); break;
    case 1: __asm__ volatile("li t0, 0\n\tcsrrc x0, fflags, t0" ::: "t0"); break;
    case 2: __asm__ volatile("li t0, 0\n\tcsrrs x0, frm, t0" ::: "t0"); break;
    case 3: __asm__ volatile("csrrsi x0, fcsr, 0"); break;
    default: __asm__ volatile("li t0, 1\n\tcsrrc x0, fflags, t0" ::: "t0"); break;
    }
    ureg st;
    __asm__ volatile("csrr %0, mstatus" : "=r"(st));
    return (st & FS_MASK) >> 13;
}

int main(void) {
    for (int k = 0; k < 5; k++) report("t_fszero", "fs", (u32)fs_after(k));
    return 0;
}
