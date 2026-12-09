/* t_lookup: a jump to a page that faults, at the end of a block, against
 * a timer interrupt due at that same boundary (PLAN.md M32 EX-7). QEMU's
 * JALR leaves its TB by lookup_and_goto_ptr, whose helper translates the
 * next pc for a fetch with a fault: the instruction page fault is taken at
 * the end of the JALR's block -- before the interrupt the budget's end
 * brings is looked at. So where the deadline falls right after the JALR
 * the fault comes first (mepc the unmapped page) and the interrupt is
 * taken where the handler resumes; a core that looked at the interrupt
 * first would take it at the unmapped pc. S-mode runs a sled of NOPs
 * ending in the JALR, entered k NOPs from its end, k = 0..NK-1, each time
 * with the timer armed the same distance from a tick's edge: one k puts
 * the deadline on the JALR. Traps are taken in M-mode, which prints. */
#include "common.h"

#define MTIMECMP_LO REG32(0x02004000u)
#define MTIMECMP_HI REG32(0x02004004u)
#define NK 48

#define PTE_V 0x01u
#define PTE_R 0x02u
#define PTE_W 0x04u
#define PTE_X 0x08u
#define PTE_A 0x40u
#define PTE_D 0x80u
#define LEAF(pa, f) ((((u32)(pa) >> 12) << 10) | (f) | PTE_V)

static u32 root_s[1024] __attribute__((aligned(4096)));
volatile u32 fetch_ret;
static volatile u32 n_irq, n_fault;

static u32 rd_time(void) { u32 v; __asm__ volatile("csrr %0, time" : "=r"(v)); return v; }
static void set_cmp(u32 v) { MTIMECMP_HI = 0xffffffffu; MTIMECMP_LO = v; MTIMECMP_HI = 0; }
static void cmp_off(void) { MTIMECMP_HI = 0xffffffffu; MTIMECMP_LO = 0xffffffffu; }

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    if (cause == INTR(7)) {
        n_irq++;
        cmp_off();
        report("t_lookup", "irq epc", epc);
        return epc;
    }
    if (cause == 12) {
        n_fault++;
        report("t_lookup", "fault epc", epc);
        report("t_lookup", "fault tval", tval);
        return fetch_ret;
    }
    puts_("EXCEPTION cause="); puthexr(cause); puts_(" epc="); puthexr(epc); puts_(" tval="); puthexr(tval); putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}

/* In S-mode: into the sled at `entry`; the sled's JALR goes to the
 * unmapped 0x40000000; the fault resumes at 1:, which returns. */
extern char sled[], sled_end[];
static volatile u32 entry;
static void s_run(void) {
    __asm__ volatile(".option push\n\t.option norvc\n\t"
                     "la t0, 1f\n\tla t1, fetch_ret\n\tsw t0, 0(t1)\n\t"
                     "lw t0, %0\n\tlui t2, 0x40000\n\t"
                     "jr t0\n\t"
                     ".balign 256\n"
                     "sled:\n\t.rept " "64" "\n\tnop\n\t.endr\n"
                     "sled_end:\n\t"
                     "jalr ra, 0(t2)\n"
                     "1:\n\t.option pop"
                     :: "m"(entry) : "t0", "t1", "t2", "ra", "memory");
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    pmp_open();
    /* S's view: RAM's first 8M identity, nothing at 0x40000000. */
    root_s[0x200] = LEAF(0x80000000u, PTE_R | PTE_W | PTE_X | PTE_A | PTE_D);
    root_s[0x201] = LEAF(0x80400000u, PTE_R | PTE_W | PTE_X | PTE_A | PTE_D);
    u32 satp = 0x80000000u | ((u32)root_s >> 12);
    __asm__ volatile("csrw satp, %0\n\tsfence.vma" :: "r"(satp));
    cmp_off();
    __asm__ volatile("csrw mie, %0" :: "r"(1 << 7));
    for (u32 k = 0; k < NK; k++) {
        entry = (u32)sled_end - 4 * k;
        /* The same distance from a tick's edge each time. */
        u32 t = rd_time();
        while (rd_time() == t) { }
        set_cmp(t + 6);
        run_in(1, s_run);
    }
    __asm__ volatile("csrw mie, zero\n\tcsrw satp, zero\n\tsfence.vma");
    report("t_lookup", "irqs", n_irq);
    report("t_lookup", "faults", n_fault);
    return 0;
}
