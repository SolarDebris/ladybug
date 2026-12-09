/* t_lookup (dc233c): a call to a page that faults, at the end of a block,
 * against CCOMPARE0's interrupt due at that same boundary (PLAN.md M32
 * EX-7). QEMU's Xtensa leaves a block with a computed or cross-page jump
 * by exit_tb (gen_jump_slot's slot -1), never lookup_and_goto_ptr: the
 * fetch fault waits for cpu_exec's next translation, after the interrupt
 * is looked at. So where the deadline falls right after the CALLX8, the
 * interrupt is taken first (EPC1 the page that faults), and the fault
 * after its RFE -- ladybug's Xtensa has no `lookup_probes_fetch`, and this
 * shows it need not. A sled of NOPs ending in the CALLX8 is entered k NOPs
 * from its end, k = 0..NK-1, the timer armed the same number of cycles
 * ahead each time: one k puts the interrupt on the CALLX8. The target is
 * a page of t_mmu's region whose PTE allows no access (fetch prohibited,
 * cause 20); the handler goes back to the CALLX8's return address. */
#include "common.h"

#define V 0x20000000u          /* t_mmu's region, way 6's identity taken away */
#define PT 0x00400000u         /* PTEVADDR: identity-mapped RAM */
#define PA 0x00300000u
#define NK 32

static volatile u32 n_irq, n_fault;

static u32 *pte_of(u32 va) { return (u32 *)(PT | ((va >> 10) & ~3u)); }

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    if (cause == 4) {
        n_irq++;
        WSR(intenable, 0);
        WSR(ccompare0, RSR(ccompare0));
        report("t_lookup", "irq epc", epc);
        return epc;
    }
    if (cause == 20) {
        n_fault++;
        report("t_lookup", "fault epc", epc);
        report("t_lookup", "fault vaddr", vaddr);
        return regs[8] & 0x3fffffffu;
    }
    puts_("EXCEPTION cause="); puthex(cause); puts_(" epc="); puthex(epc); putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}

extern char sled[], sled_end[];

static void run(u32 entry, u32 cycles) {
    __asm__ volatile("movi a9, %2\n\t"
                     "rsr.ccount a10\n\tadd a10, a10, %1\n\twsr.ccompare0 a10\n\t"
                     "movi a10, 0x40\n\twsr.intenable a10\n\t"
                     "rsil a10, 0\n\t"
                     "jx %0\n\t"
                     ".balign 256\n"
                     "sled:\n\t.rept 64\n\t.byte 0xf0, 0x20, 0x00\n\t.endr\n"
                     "sled_end:\n\t"
                     "callx8 a9\n\t"
                     "rsil a10, 15"
                     :: "a"(entry), "a"(cycles), "i"(V + 0x2000)
                     : "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15", "memory");
}

int main(void) {
    u32 *pt = pte_of(V);
    for (u32 i = 0; i < 16; i++) pt[i] = 0;
    pt[0] = PA | 0x7;
    pt[2] = (PA + 0x2000) | 0xe;   /* no access */
    WSR(ptevaddr, PT);
    __asm__ volatile("idtlb %0\n\tiitlb %0\n\tisync" : : "a"(V | 6));
    for (u32 k = 0; k < NK; k++) run((u32)sled_end - 3 * k, 12);
    report("t_lookup", "irqs", n_irq);
    report("t_lookup", "faults", n_fault);
    return 0;
}
