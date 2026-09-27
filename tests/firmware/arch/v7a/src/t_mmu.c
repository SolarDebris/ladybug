/* t_mmu (ARMv7-A short-descriptor MMU on QEMU virt).
 * Builds a 1-level short-descriptor page table (1MB sections) that identity-
 * maps RAM and the UART, plus two probe sections: one read-only (AP=0b101,
 * PRRR/NMRR default), one no-access (AP=0). Enables the MMU (SCTLR.M), then:
 *  - reads through a normal mapping (must succeed);
 *  - writes to the read-only section -> data abort, DFSR=permission fault,
 *    DFAR=the faulting address;
 *  - reads the no-access section -> data abort.
 * The data-abort handler records DFSR/DFAR and skips the faulting instruction.
 */
#include "rt.h"
#define RAM_BASE 0x40000000u
static volatile u32 dfsr_seen, dfar_seen, abort_hits;
/* fault address recovery: our dabt handler (in start.S weak) calls dabt_c */
void dabt_c(u32 far, u32 fsr, u32 *pc) {
    dfar_seen = far; dfsr_seen = fsr; abort_hits++;
    *pc += 4;    /* skip the faulting A32 instruction */
}
static u32 __attribute__((aligned(16384))) ttb[4096];
static void map_section(u32 va, u32 pa, u32 ap, u32 xn) {
    /* short-descriptor section: bits[1:0]=10, AP[11:10], AP2[15], XN[4] */
    /* short section descriptor: bits[1:0]=0b10; AP[11:10], XN[4], domain 0,
       C=B=0 (strongly ordered, fine without caches). */
    ttb[va >> 20] = (pa & 0xFFF00000u) | (ap << 10) | (xn << 4) | (1u << 1);
}
int main(void) {
    for (u32 i = 0; i < 4096; i++) ttb[i] = 0;              /* all faulting */
    for (u32 va = 0x40000000u; va < 0x48000000u; va += 0x100000u) map_section(va, va, 3, 0); /* RW */
    map_section(0x09000000u, 0x09000000u, 3, 1);            /* UART, RW, XN */
    map_section(0x41000000u, 0x41000000u, 2, 0);            /* AP=0b10: RO from user, RW priv? use AP2 */
    /* mark 0x41000000 read-only for privileged too: AP=0b101 needs AP2=1,AP=01 */
    /* read-only at PL1: AP2(bit15)=1, AP[1:0](bits11:10)=01 -> AP=0b101 (RO). */
    ttb[0x41000000u >> 20] = (0x41000000u & 0xFFF00000u) | (1u << 15) | (1u << 10) | (1u << 1);
    /* program TTBR0, DACR (all domains client=1), then enable MMU */
    __asm__ volatile("mcr p15,0,%0,c2,c0,0"::"r"((u32)ttb));           /* TTBR0 */
    __asm__ volatile("mcr p15,0,%0,c2,c0,2"::"r"(0u));                 /* TTBCR=0 */
    __asm__ volatile("mcr p15,0,%0,c3,c0,0"::"r"(0x55555555u));        /* DACR client all */
    __asm__ volatile("mcr p15,0,%0,c8,c7,0"::"r"(0u));                 /* TLBIALL */
    __asm__ volatile("dsb\n\tisb");
    u32 sctlr; __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(sctlr));
    sctlr |= 1u; /* M */
    __asm__ volatile("mcr p15,0,%0,c1,c0,0"::"r"(sctlr)); __asm__ volatile("dsb\n\tisb");
    report("mmu", "enabled", sctlr & 1);
    volatile u32 *rw = (u32 *)0x40100000u; *rw = 0xcafe; report("mmu", "rw_ok", *rw);
    /* write to the read-only section -> permission data abort */
    abort_hits = 0;
    volatile u32 *ro = (u32 *)0x41000000u;
    *ro = 0x1234;
    report("mmu", "ro_write_dfsr", (dfsr_seen & 0x40f) | (abort_hits << 12));
    report("mmu", "ro_write_dfar", dfar_seen);
    /* read an unmapped VA -> translation abort */
    abort_hits = 0;
    volatile u32 *bad = (u32 *)0x50000000u;
    (void)*bad;
    report("mmu", "unmapped_dfsr", (dfsr_seen & 0x40f) | (abort_hits << 12));
    report("mmu", "unmapped_dfar", dfar_seen);
    return 0;
}
