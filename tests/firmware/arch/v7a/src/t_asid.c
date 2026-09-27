/* t_asid (ARMv7-A, QEMU virt): ASID-tagged TLB entries and high vectors.
 * Two page tables map the same probe VA (0x42000000, a non-global 1MB
 * section, nG=1) to different physical sections holding different marker
 * words. Switching TTBR0 together with CONTEXTIDR.ASID must make the same VA
 * read the other table's physical memory; a stale-TLB bug shows the old one.
 * Then SCTLR.V=1 selects the high vectors (0xffff0000): a copy of the vector
 * table is mapped there and an SVC is taken through it. */
#include "rt.h"
static u32 __attribute__((aligned(16384))) tt_a[4096];
static u32 __attribute__((aligned(16384))) tt_b[4096];
#define SEC(pa, ng) (((pa) & 0xFFF00000u) | (3u << 10) | ((ng) << 17) | (1u << 1))
extern volatile u32 svc_imm;
volatile u32 hv_hits;
/* SVC handler reached only through the high-vector table. */
__attribute__((naked)) void hv_svc(void) {
    __asm__ volatile(
        "stmfd sp!, {r0-r2, lr}\n\t"
        "ldr r0, [lr, #-4]\n\t"
        "bic r0, r0, #0xff000000\n\t"
        "ldr r1, =svc_imm\n\tstr r0, [r1]\n\t"
        "ldr r1, =hv_hits\n\tldr r2, [r1]\n\tadd r2, r2, #1\n\tstr r2, [r1]\n\t"
        "ldmfd sp!, {r0-r2, pc}^\n\t.ltorg");
}
__attribute__((naked)) void hv_spin(void) { __asm__ volatile("b ."); }

static void build(u32 *tt, u32 probe_pa) {
    for (u32 i = 0; i < 4096; i++) tt[i] = 0;
    for (u32 va = 0x40000000u; va < 0x48000000u; va += 0x100000u) tt[va >> 20] = SEC(va, 0);
    tt[0x09000000u >> 20] = SEC(0x09000000u, 0) | (1u << 4);   /* UART, XN */
    tt[0x42000000u >> 20] = SEC(probe_pa, 1);                  /* the probe, nG */
    /* high vectors: VA 0xfff00000 section -> phys 0x45000000; the vector
       page 0xffff0000 is then phys 0x450f0000 */
    tt[0xfff00000u >> 20] = SEC(0x45000000u, 0);
}
static void set_ctx(u32 *tt, u32 asid) {
    __asm__ volatile("mcr p15,0,%0,c13,c0,1"::"r"(asid));      /* CONTEXTIDR (ASID in [7:0]) */
    __asm__ volatile("isb");
    __asm__ volatile("mcr p15,0,%0,c2,c0,0"::"r"((u32)tt));    /* TTBR0 */
    __asm__ volatile("isb");
}
int main(void) {
    /* physical markers in two different sections */
    volatile u32 *pa1 = (u32 *)0x43000000u, *pa2 = (u32 *)0x44000000u;
    *pa1 = 0x11111111u; *pa2 = 0x22222222u;
    build(tt_a, 0x43000000u); build(tt_b, 0x44000000u);
    __asm__ volatile("mcr p15,0,%0,c2,c0,2"::"r"(0u));          /* TTBCR */
    __asm__ volatile("mcr p15,0,%0,c3,c0,0"::"r"(0x55555555u)); /* DACR client */
    __asm__ volatile("mcr p15,0,%0,c8,c7,0"::"r"(0u));          /* TLBIALL */
    set_ctx(tt_a, 1);
    u32 s; __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(s));
    __asm__ volatile("mcr p15,0,%0,c1,c0,0\n\tisb"::"r"(s | 1u)); /* MMU on */
    volatile u32 *probe = (u32 *)0x42000000u;
    u32 a1 = *probe;                     /* ASID 1 -> tt_a -> 0x11111111 */
    set_ctx(tt_b, 2);
    u32 b = *probe;                      /* ASID 2 -> tt_b -> 0x22222222 */
    set_ctx(tt_a, 1);
    u32 a2 = *probe;                     /* back to ASID 1 */
    report("asid", "asid1", a1);
    report("asid", "asid2", b);
    report("asid", "asid1_again", a2);
    /* TLBIASID for ASID 2 then re-read under ASID 2 (still correct) */
    set_ctx(tt_b, 2);
    __asm__ volatile("mcr p15,0,%0,c8,c7,2\n\tdsb\n\tisb"::"r"(2u)); /* TLBIASID */
    report("asid", "after_tlbiasid", *probe);
    set_ctx(tt_a, 1);
    /* high vectors: build a position-independent table at phys 0x450f0000
       (VA 0xffff0000): 8 x "ldr pc, [pc, #24]" + 8 handler addresses. */
    volatile u32 *hv = (u32 *)0x450f0000u;   /* identity-mapped RAM too */
    for (int i = 0; i < 8; i++) { hv[i] = 0xe59ff018u; hv[8 + i] = (u32)hv_spin; }
    hv[8 + 2] = (u32)hv_svc;                  /* SVC slot */
    __asm__ volatile("dsb\n\tmcr p15,0,%0,c7,c5,0\n\tisb"::"r"(0u)); /* ICIALLU */
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(s));
    __asm__ volatile("mcr p15,0,%0,c1,c0,0\n\tisb"::"r"(s | (1u << 13))); /* SCTLR.V */
    __asm__ volatile("svc #0x77":::"memory","lr");
    report("hivec", "svc_imm", svc_imm);
    report("hivec", "hits", hv_hits);
    __asm__ volatile("mcr p15,0,%0,c1,c0,0\n\tisb"::"r"(s & ~(1u << 13)));
    return 0;
}
