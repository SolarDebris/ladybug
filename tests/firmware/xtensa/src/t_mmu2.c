/* t_mmu2 (dc233c): special registers and the MMU, as PLAN.md M22 D3's
 * findings have them -- each checked against QEMU:
 *  - XSR aT, WINDOWBASE: aT is written in the window it named (before
 *    the rotation), not the new one;
 *  - XSR aT, PTEVADDR: aT gets the register as it is, not RSR's view
 *    (PTEVADDR | EXCVADDR >> 10);
 *  - WSR IBREAKENABLE: only the core's two breakpoints' bits;
 *  - a data page of ring 0 loaded from ring 0, then from ring 1 after a
 *    WSR PS (code on a ring-1 page): LoadStorePrivilege (cause 26) --
 *    whatever the first load left cached;
 *  - S32C1I under ATOMCTL by the page's cache attribute (write-back,
 *    write-through, bypass, isolate) -- the core has a data cache;
 *  - IHI and IPFL: QEMU's itlb_hit_test refills the ITLB, or raises the
 *    fetch's exception (no-execute: cause 20).
 * Only values and causes are printed (no code addresses). */
#include "common.h"

static volatile u32 n_exc, last_cause, last_vaddr;
static volatile u32 causes;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)regs;
    n_exc++;
    last_cause = cause;
    last_vaddr = vaddr;
    causes = (causes << 6) | cause;
    u8 op0 = *(volatile u8 *)epc & 0xf;
    return epc + (op0 >= 8 ? 2 : 3);
}

#define V 0x20000000u          /* the mapped region (way 6's second entry) */
#define PT 0x00400000u         /* PTEVADDR: identity-mapped RAM */
#define PA 0x00300000u         /* the pages V maps */

static u32 *pte_of(u32 va) { return (u32 *)(PT | ((va >> 10) & ~3u)); }

/* -- XSR WINDOWBASE ---------------------------------------------------------
 * Rotate by one (four registers) with XSR a8: QEMU writes the old
 * WINDOWBASE into a8 of this window, which the new one calls a4; that is
 * copied to its a6 (this window's a10), and XSR a5 (this window's a9, the
 * old WINDOWBASE) rotates back. Returns a10 less WINDOWBASE. */
__asm__(".text\n.balign 4\n.type xsr_wb, @function\nxsr_wb:\n"
        "\tentry a1, 32\n"
        "\tmovi a10, 0x5a5a\n"
        "\trsr a9, windowbase\n"
        "\taddi a8, a9, 1\n"
        "\textui a8, a8, 0, 3\n"
        "\txsr a8, windowbase\n"
        "\trsync\n"
        "\tmov a6, a4\n"
        "\txsr a5, windowbase\n"
        "\trsync\n"
        "\trsr a9, windowbase\n"
        "\tsub a2, a10, a9\n"
        "\tretw\n");
u32 xsr_wb(void);

/* -- code for a ring-1 page ---------------------------------------------------
 * ring_fn(addr, ps): a load from addr in ring 0, WSR PS (ring 1), the same
 * load again, SYSCALL (whose handler leaves PS at ring 0 again); the value
 * the second load got back. */
__asm__(".text\n.balign 4\n.type ring_fn, @function\nring_fn:\n"
        "\tentry a1, 32\n"
        "\tmovi a4, 0x5a5a\n"
        "\tl32i a5, a2, 0\n"
        "\twsr a3, ps\n"
        "\trsync\n"
        "\tl32i a4, a2, 0\n"
        "\tsyscall\n"
        "\tmov a2, a4\n"
        "\tretw\n"
        ".globl ring_end\nring_end:\n");
extern char ring_fn[], ring_end[];

static volatile u32 ring0_word = 0x600dcafe;

static u32 s32c1i(u32 va, u32 cmp, u32 nv) {
    __asm__ volatile("wsr %2, scompare1\n\ts32c1i %0, %1, 0" : "+a"(nv) : "a"(va), "a"(cmp) : "memory");
    return nv;
}

static u32 ritlb0(u32 v) { u32 r; __asm__ volatile("ritlb0 %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 ritlb1(u32 v) { u32 r; __asm__ volatile("ritlb1 %0, %1" : "=a"(r) : "a"(v)); return r; }

int main(void) {
    /* XSR WINDOWBASE. */
    report("t_mmu2", "xsr wb", xsr_wb());

    /* XSR PTEVADDR: the raw register; RSR's composed view beside it. */
    WSR(ptevaddr, PT);
    WSR(excvaddr, 0x12345678u);
    u32 x = 0xffffffffu;
    __asm__ volatile("xsr %0, ptevaddr\n\trsync" : "+a"(x));
    report("t_mmu2", "xsr ptevaddr", x);
    report("t_mmu2", "rsr ptevaddr", RSR(ptevaddr));
    WSR(ptevaddr, PT);
    report("t_mmu2", "rsr ptevaddr2", RSR(ptevaddr));

    /* IBREAKENABLE: two breakpoints' bits (their addresses not reached). */
    WSR(ibreaka0, 0xfffffff0u);
    WSR(ibreaka1, 0xfffffff0u);
    WSR(ibreakenable, 0xffffffffu);
    report("t_mmu2", "ibreakenable", RSR(ibreakenable));
    WSR(ibreakenable, 0);

    /* The page table: V -> PA ring 0 RWX write-back; V+1 ring 1 RWX
     * write-back; V+2 RW bypass; V+3 RWX write-through; V+4 isolate. */
    u32 *pt = pte_of(V);
    for (u32 i = 0; i < 16; i++) pt[i] = 0;
    pt[0] = PA | 0x7;
    pt[1] = (PA + 0x1000) | 0x10 | 0x7;
    pt[2] = (PA + 0x2000) | 0x2;
    pt[3] = (PA + 0x3000) | 0xb;
    pt[4] = (PA + 0x4000) | 0xd;
    for (u32 i = 0; i < 5 * 1024; i++) ((u32 *)PA)[i] = i;
    WSR(ptevaddr, PT);
    __asm__ volatile("idtlb %0\n\tiitlb %0\n\tisync" : : "a"(V | 6));

    /* Ring 1, after a ring-0 load of the same word. */
    memcpy((void *)(PA + 0x1100), ring_fn, ring_end - ring_fn);
    __asm__ volatile("isync");
    n_exc = 0;
    causes = 0;
    u32 (*rf)(u32, u32) = (u32 (*)(u32, u32))(V + 0x1100);
    /* Many times: blocks run often enough to be compiled. */
    u32 got = 0, total = 0;
    for (u32 k = 0; k < 400; k++) {
        n_exc = 0;
        causes = 0;
        got = rf((u32)&ring0_word, (RSR(ps) & ~0xd0u) | 0x40u);   /* RING 1, EXCM 0 */
        total += n_exc;
    }
    report("t_mmu2", "ring1 load", got);
    report("t_mmu2", "ring1 causes", causes);
    report("t_mmu2", "ring1 excs", total);
    report("t_mmu2", "ps", RSR(ps));

    /* S32C1I by cache attribute, under each ATOMCTL field alone. */
    static const u32 pages[4] = { V, V + 0x2000, V + 0x3000, V + 0x4000 };
    static const u32 atoms[4] = { 0x01, 0x04, 0x10, 0x15 };
    for (u32 a = 0; a < 4; a++) {
        WSR(atomctl, atoms[a]);
        u32 h = 0;
        for (u32 p = 0; p < 4; p++) {
            n_exc = 0;
            last_cause = 0;
            u32 r = s32c1i(pages[p] + 16, 0x99999999u, 0x77u + p);
            h = (h << 8) | (n_exc << 7) | (last_cause & 0x3f) | (r == 0x77u + p ? 0x40 : 0);
        }
        report("t_mmu2", "s32c1i", h);
    }
    WSR(atomctl, 0x28);

    /* IHI, IPFL: the ITLB hit test. */
    n_exc = 0;
    causes = 0;
    __asm__ volatile("iitlb %0\n\tisync" : : "a"(V + 0x3000));
    __asm__ volatile("ihi %0, 0" : : "a"(V + 0x3040) : "memory");   /* refills */
    u32 h = 0;
    for (u32 w = 0; w < 4; w++) h ^= (ritlb0(V + 0x3000 + w) << w) ^ (ritlb1(V + 0x3000 + w) << (w + 4));
    report("t_mmu2", "ihi itlb", h);
    __asm__ volatile("ihi %0, 0" : : "a"(V + 0x2040) : "memory");   /* no execute */
    report("t_mmu2", "ihi nx vaddr", last_vaddr);
    __asm__ volatile("ipfl %0, 0" : : "a"(V + 0x2080) : "memory");
    __asm__ volatile("ihi %0, 0" : : "a"(V + 0x5040) : "memory");   /* PTE 0: attr 0 */
    report("t_mmu2", "ihi causes", causes);
    report("t_mmu2", "ihi excs", n_exc);
    __asm__ volatile("idtlb %0\n\tiitlb %0\n\tisync" : : "a"(V | 6));
    return 0;
}
