/* t_gran (AArch64 on QEMU virt): the 64K translation granule, as t_mmu does
 * the 4K one (a Cortex-A53 has no 16K granule: asking for one gets 4K).
 * Each regime maps the UART and the RAM the test runs from with blocks (so
 * the code keeps running with the MMU on), one page of its granule
 * somewhere else, and nothing next to it:
 *  - 64K, 42-bit VA (T0SZ 22): levels 2-3, 512 MiB blocks at level 2;
 *  - TTBR0 with 4K and TTBR1 with 64K at once.
 * Reported: what the page reads as, and ESR/FAR for the empty neighbour
 * and for a VA past the input size (the fault's level). */
#include "rt.h"

#define AF (1ULL << 10)
#define TABLE 3ULL
#define PAGE 3ULL
#define BLOCK 1ULL
#define MEM (1ULL << 2)        /* AttrIndx 1: Normal */
#define DEV (0ULL << 2)        /* AttrIndx 0: Device-nGnRnE */
#define SH (3ULL << 8)

static u64 t64[2][8192] __attribute__((aligned(65536)));    /* L2, L3 */
static u64 t4[2][512] __attribute__((aligned(4096)));       /* L1 (39-bit), L2 */
static u8 page[65536] __attribute__((aligned(65536)));

static volatile u64 esr_seen, far_seen;
extern char gran_vectors[];

void gran_sync(void) {
    u64 esr, far, elr;
    __asm__ volatile("mrs %0, ESR_EL1\n\tmrs %1, FAR_EL1\n\tmrs %2, ELR_EL1" : "=r"(esr), "=r"(far), "=r"(elr));
    esr_seen = esr;
    far_seen = far;
    __asm__ volatile("msr ELR_EL1, %0" :: "r"(elr + 4));
}

__asm__(
    "    .section .text\n"
    "    .balign 2048\n"
    "gran_vectors:\n"
    "    .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n"
    "    .balign 0x80\n b gran_take\n"
    "    .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n"
    "gran_take:\n"
    "    sub sp, sp, #(20*8)\n"
    "    stp x0, x1, [sp, #0]\n stp x2, x3, [sp, #16]\n stp x4, x5, [sp, #32]\n stp x6, x7, [sp, #48]\n"
    "    stp x8, x9, [sp, #64]\n stp x10, x11, [sp, #80]\n stp x12, x13, [sp, #96]\n stp x14, x15, [sp, #112]\n"
    "    stp x16, x17, [sp, #128]\n stp x18, x30, [sp, #144]\n"
    "    bl gran_sync\n"
    "    ldp x0, x1, [sp, #0]\n ldp x2, x3, [sp, #16]\n ldp x4, x5, [sp, #32]\n ldp x6, x7, [sp, #48]\n"
    "    ldp x8, x9, [sp, #64]\n ldp x10, x11, [sp, #80]\n ldp x12, x13, [sp, #96]\n ldp x14, x15, [sp, #112]\n"
    "    ldp x16, x17, [sp, #128]\n ldp x18, x30, [sp, #144]\n"
    "    add sp, sp, #(20*8)\n"
    "    eret\n");

static u64 rd64(u64 va) { return *(volatile u64 *)va; }

static void mmu(u64 tcr, u64 ttbr0, u64 ttbr1) {
    u64 s;
    __asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(s));
    __asm__ volatile("msr SCTLR_EL1, %0\n\tisb" :: "r"(s & ~1ULL));
    __asm__ volatile("msr TCR_EL1, %0\n\tmsr TTBR0_EL1, %1\n\tmsr TTBR1_EL1, %2\n\tisb\n\ttlbi vmalle1\n\tdsb ish\n\tisb"
                     :: "r"(tcr), "r"(ttbr0), "r"(ttbr1));
    __asm__ volatile("msr SCTLR_EL1, %0\n\tisb" :: "r"(s | 1));
}

static void probe(const char *what, u64 va) {
    esr_seen = 0;
    far_seen = 0;
    u64 v = rd64(va);
    report("gran", what, esr_seen ? ((esr_seen >> 26) << 8 | (esr_seen & 0x3f)) : v);
    if (esr_seen) report("gran", "far", far_seen);
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(gran_vectors));
    __asm__ volatile("msr MAIR_EL1, %0" :: "r"(0xff00ULL));
    for (u64 i = 0; i < 65536 / 8; i++) ((u64 *)page)[i] = 0xa000000000000000ULL + i;
    const u64 ram = 0x40000000ULL;
    const u64 pg = (u64)page;
    const u64 ips = 2ULL << 32;

    /* 64K granule, T0SZ 22: L2 index VA[41:29], L3 [28:16]. L2[ram >> 29]
     * a 512 MiB block of RAM; L2[0x1ff] -> L3, whose entry 2 maps `page`
     * at VA 0x3fe0020000. */
    t64[0][0] = 0 | AF | DEV | BLOCK;
    t64[0][ram >> 29] = ram | AF | MEM | SH | BLOCK;
    t64[0][0x1ff] = (u64)t64[1] | TABLE;
    t64[1][2] = pg | AF | MEM | SH | PAGE;
    mmu(22 | (1ULL << 14) | ips | (1ULL << 23), (u64)t64[0], 0);
    probe("g64_page", 0x3fe0020000ULL + 0x8008);
    probe("g64_empty", 0x3fe0030000ULL);
    probe("g64_l2", 0x2000000000ULL);
    probe("g64_range", 0x40000000000ULL);

    /* TTBR0 4K (T0SZ 25: L1, a 1 GiB block of RAM) and TTBR1 64K (T1SZ 22:
     * the same L2/L3 tables, so the page is at 0xfffffc3fe0020000). */
    t4[0][0] = 0 | AF | DEV | BLOCK;
    t4[0][1] = ram | AF | MEM | SH | BLOCK;
    mmu(25 | (0ULL << 14) | (22ULL << 16) | (3ULL << 30) | ips, (u64)t4[0], (u64)t64[0]);
    probe("mixed_low", pg + 0x18);
    probe("mixed_high", 0xfffffc3fe0020028ULL);
    probe("mixed_hole", 0xfffffc00a0000000ULL);
    return 0;
}
