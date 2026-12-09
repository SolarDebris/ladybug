/* t_lookup: a jump to a page that faults, at the end of a block, against
 * the local APIC timer's interrupt due at that same boundary (PLAN.md M32
 * EX-7). QEMU's indirect JMP leaves its TB by lookup_and_goto_ptr
 * (gen_eob's DISAS_JUMP), whose helper translates the next pc for a fetch
 * with a fault: the #PF is taken at the end of the JMP's block, before the
 * interrupt the budget's end brings is looked at. So where the timer falls
 * right after the JMP the #PF comes first (its RIP the page not present,
 * 1 GiB, outside the boot's page tables) and the interrupt is taken where
 * the handler resumes; a core that looked at the interrupt first would
 * take it with that RIP. A sled of NOPs ending in the JMP is entered k
 * NOPs from its end, k = 0..NK-1, the timer (one-shot, divide by 1: one
 * count a nanosecond, an instruction under -icount shift=0) armed the
 * same number of counts ahead each time: one k puts it on the JMP. The
 * APIC delivers vector 31, whose stub trap_init installs. Machine:
 * machines/x86-bare-apic.json (the microvm's interrupt controllers). */
#include "common.h"

#define APIC 0xfee00000ul
#define APIC_REG(off) (*(volatile u32 *)(APIC + (off)))
#define VEC 31
#define NK 24

volatile u64 resume_at;
static volatile u32 n_irq, n_fault;

void trap_c(struct frame *f) {
    if (f->vec == VEC) {
        n_irq++;
        APIC_REG(0xb0) = 0;                     /* EOI */
        report("t_lookup", "irq rip", f->rip);
        return;
    }
    if (f->vec == 14) {
        n_fault++;
        report("t_lookup", "fault rip", f->rip);
        report("t_lookup", "fault cr2", read_cr2());
        report("t_lookup", "fault err", f->err);
        f->rip = resume_at;
        return;
    }
    puts_("EXCEPTION vec="); puthex(f->vec); puts_(" rip="); puthex(f->rip); putc_('\n');
    g_sum = 0xfa17fa17fa17fa17ul;
    finish();
}

extern char sled[], sled_end[];

static void run(u64 entry, u32 count) {
    __asm__ volatile("lea 1f(%%rip), %%r11\n\tmov %%r11, resume_at(%%rip)\n\t"
                     "mov $0x40000000, %%rax\n\t"
                     "movl $0xfee00380, %%r10d\n\t"
                     "movl %1, (%%r10)\n\t"              /* the initial count: armed */
                     "jmp *%0\n\t"
                     ".balign 256\n"
                     "sled:\n\t.fill 64, 1, 0x90\n"
                     "sled_end:\n\t"
                     "jmp *%%rax\n"
                     "1:"
                     :: "r"(entry), "r"(count) : "rax", "r10", "r11", "memory");
}

int main(void) {
    trap_init();
    APIC_REG(0xf0) = 0x1ff;                     /* software enabled, spurious 0xff */
    APIC_REG(0x3e0) = 0xb;                      /* divide by 1 */
    APIC_REG(0x320) = VEC;                      /* one-shot, unmasked */
    __asm__ volatile("sti");
    for (u32 k = 0; k < NK; k++) run((u64)sled_end - k, 12);
    __asm__ volatile("cli");
    report("t_lookup", "irqs", n_irq);
    report("t_lookup", "faults", n_fault);
    return 0;
}
