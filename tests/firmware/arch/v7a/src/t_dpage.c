/* t_dpage (the proofreader's round-18 probe): demand paging. One LDR walks 600 pages that start out
 * unmapped; the data-abort handler maps the faulting page and returns to
 * RETRY the same instruction (as a real pager does). 600 faults at one pc,
 * with the handler running in between: not a lockup. Diffed against QEMU. */
#include "rt.h"
volatile u32 und_hits, pabt_hits, ifsr_seen, ifar_seen;
static volatile u32 dabt_hits;
static u32 __attribute__((aligned(16384))) ttb[4096];
static u32 __attribute__((aligned(1024))) l2[4][256];
void dabt_c(u32 far, u32 fsr, u32 *pc) {
    (void)fsr; (void)pc;               /* no skip: retry the faulting load */
    dabt_hits++;
    u32 page = (far - 0x48000000u) >> 12;           /* 0..1023 */
    l2[page >> 8][page & 0xff] = (far & 0xFFFFF000u) | (3u << 4) | (1u << 1);
    __asm__ volatile("mcr p15,0,%0,c8,c7,1\n\tmcr p15,0,%0,c7,c10,4\n\tmcr p15,0,%0,c7,c5,4"::"r"(far & 0xFFFFF000u));
}
int main(void) {
    for (u32 i = 0; i < 4096; i++) ttb[i] = 0;
    for (u32 va = 0x40000000u; va < 0x48000000u; va += 0x100000u) ttb[va >> 20] = va | (3u << 10) | 2u;
    ttb[0x09000000u >> 20] = 0x09000000u | (3u << 10) | 2u;
    for (u32 t = 0; t < 4; t++) {
        for (u32 i = 0; i < 256; i++) l2[t][i] = 0;
        ttb[(0x48000000u >> 20) + t] = ((u32)l2[t] & ~0x3ffu) | 1u;   /* 4 MiB of page tables, all invalid */
    }
    __asm__ volatile("mcr p15,0,%0,c2,c0,0"::"r"((u32)ttb));
    __asm__ volatile("mcr p15,0,%0,c2,c0,2"::"r"(0u));
    __asm__ volatile("mcr p15,0,%0,c3,c0,0"::"r"(0x55555555u));
    __asm__ volatile("mcr p15,0,%0,c8,c7,0\n\tmcr p15,0,%0,c7,c10,4\n\tmcr p15,0,%0,c7,c5,4"::"r"(0u));
    u32 sctlr; __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(sctlr));
    __asm__ volatile("mcr p15,0,%0,c1,c0,0"::"r"(sctlr | 1u)); __asm__ volatile("mcr p15,0,%0,c7,c10,4\n\tmcr p15,0,%0,c7,c5,4"::"r"(0u));
    u32 sum = 0;
    for (u32 p = 0; p < 600; p++) {
        u32 a = 0x48000000u + p * 0x1000u;
        u32 v;
        __asm__ volatile("ldr %0, [%1]" : "=r"(v) : "r"(a) : "memory");   /* one pc for every fault */
        sum += v;
    }
    report("dpage", "faults", dabt_hits);
    report("dpage", "sum", sum);
    return 0;
}
