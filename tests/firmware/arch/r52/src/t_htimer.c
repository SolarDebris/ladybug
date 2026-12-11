/* t_htimer: the Hyp timer (CNTHP, PPI 26) firing into a busy loop in Hyp
 * mode, against QEMU's mps3-an536 under -icount (PLAN.md M33 FT-2 stage 3
 * C's proofreading): how many iterations ran before the IRQ, what IAR1
 * and CNTHP_CTL read in the handler, and the counter's advance. */
#include "rt.h"

#define N "t_htimer"
#define D(o) REG32(0xf0000000u + (o))
#define R(o) REG32(0xf0100000u + (o))
#define S(o) REG32(0xf0110000u + (o))
#define SB(o) (*(volatile u8 *)(0xf0110000u + (o)))
#define MRRC(op1, crm) ({ u32 l_, h_; __asm__ volatile("mrrc p15, " #op1 ", %0, %1, c" #crm : "=r"(l_), "=r"(h_)); ((u64)h_ << 32) | l_; })

static volatile u32 hits, got, ctl;
void hyp_hook(u32 *h, u32 off, u32 hsr) {
    (void)h;
    (void)hsr;
    if (off == 0x18) {
        got = MRC(0, 12, 12, 0);
        ctl = MRC(4, 14, 2, 1);
        MCR(4, 14, 2, 1, 0u);
        MCR(0, 12, 12, 1, got);
        hits++;
    }
}

void hyp_boot(void) {
    R(0x14) = 0;
    D(0x000) = 2;
    S(0x080) = 0xffffffffu;
    SB(0x400 + 26) = 0x40;
    S(0x100) = 1u << 26;
    MCR(0, 4, 6, 0, 0xffu);
    MCR(0, 12, 12, 7, 1u);
    u64 t0 = MRRC(0, 14);
    MCR(4, 14, 2, 0, 777u);
    MCR(4, 14, 2, 1, 1u);
    __asm__ volatile("cpsie i" ::: "memory");
    u32 n = 0;
    while (!hits) {
        n++;
        __asm__ volatile("add r1, r1, #1\n\tadd r2, r2, #1" ::: "r1", "r2");
    }
    __asm__ volatile("cpsid i" ::: "memory");
    report(N, "n", n);
    report(N, "got", got);
    report(N, "ctl", ctl);
    report(N, "dt", (u32)(MRRC(0, 14) - t0));
}

int main(void) { return 0; }
