/* t_lookup: a jump to a page that faults, at the end of a block, against
 * the CP0 timer's interrupt due at that same boundary (PLAN.md M32 EX-7).
 * QEMU's JR (after its delay slot) leaves its TB by lookup_and_goto_ptr,
 * whose helper translates the next pc for a fetch with a fault: the TLB
 * refill is taken at the end of the JR's block, before the interrupt the
 * budget's end brings is looked at. So where Compare falls right after
 * the delay slot the refill comes first (EPC the unmapped KUSEG page) and
 * the interrupt is taken where the handler resumes; a core that looked at
 * the interrupt first would take it at the unmapped pc. A sled of NOPs
 * ending in the JR is entered k NOPs from its end, the timer armed the
 * same number of Count ticks ahead each time: some k puts the interrupt
 * on the JR. ERET leaves by exit_tb (DISAS_EXIT): its return
 * address is not looked up. Run on -icount time (machines/
 * malta-bare-icount.json: Count's rate and the boot stub QEMU's). */
#include "common.h"

#define CLOBBERS "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at"
#define MFC0(r, sel) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #sel : "=r"(v_)); v_; })
#define MTC0(r, sel, v) __asm__ volatile("mtc0 %0, $" #r ", " #sel "\n\tehb" :: "r"(v) : CLOBBERS)

volatile u32 fetch_ret;
static volatile u32 n_irq, n_fault;

u32 exc_c(u32 cause, u32 epc) {
    u32 code = (cause >> 2) & 0x1f;
    if (code == 0 && (cause & 0x100u)) {
        /* The software interrupt: clear IP0. */
        n_irq++;
        MTC0(13, 0, MFC0(13, 0) & ~0x100u);
        report("t_lookup", "sw irq epc", epc);
        report("t_lookup", "sw irq bd", cause >> 31);
        return epc;
    }
    if (code == 0) {
        n_irq++;
        /* Acknowledge (writing Compare clears TI) and mask IM7. */
        MTC0(11, 0, MFC0(11, 0));
        MTC0(12, 0, MFC0(12, 0) & ~0x8000u);
        report("t_lookup", "irq epc", epc);
        return epc;
    }
    if (code == 2) {
        n_fault++;
        report("t_lookup", "fault epc", epc);
        report("t_lookup", "fault badvaddr", MFC0(8, 0));
        return fetch_ret;
    }
    puts_("EXCEPTION cause="); puthex(cause); puts_(" epc="); puthex(epc); putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}

extern char sled[], sled_end[];

static void run(u32 entry) {
    __asm__ volatile(".set push\n\t.set noreorder\n\t"
                     "la $t0, 1f\n\tla $t1, fetch_ret\n\tsw $t0, 0($t1)\n\t"
                     "lui $t2, 0x40\n\t"
                     "jr %0\n\tnop\n\t"
                     ".balign 256\n"
                     "sled:\n\t.rept 64\n\tnop\n\t.endr\n"
                     "sled_end:\n\t"
                     "jr $t2\n\tnop\n"
                     "1:\n\t.set pop"
                     :: "r"(entry) : CLOBBERS);
}

/* The JR's delay slot raises the software interrupt (Cause.IP0): pending
 * at the end of the JR's block, which QEMU's lookup ends with the refill
 * first. */
static void run_sw(void) {
    __asm__ volatile(".set push\n\t.set noreorder\n\t"
                     "la $t0, 1f\n\tla $t1, fetch_ret\n\tsw $t0, 0($t1)\n\t"
                     "mfc0 $t3, $13\n\tori $t3, $t3, 0x100\n\t"
                     "lui $t2, 0x40\n\t"
                     "jr $t2\n\tmtc0 $t3, $13\n"
                     "1:\n\t.set pop"
                     ::: CLOBBERS);
}

int main(void) {
    pic_mask();
    u32 st = MFC0(12, 0);
    /* Count runs 1.28 a tick: Compare c ticks on puts the interrupt about
     * 0.78c instructions on, so some (c, k) falls on the JR's end. */
    for (u32 c = 48; c < 54; c++) {
        for (u32 k = 19; k < 26; k++) {
            MTC0(11, 0, MFC0(9, 0) + c);
            MTC0(12, 0, st | 0x8000u | 1u);
            run((u32)sled_end - 4 * k);
            MTC0(12, 0, st);
        }
    }
    MTC0(12, 0, st | 0x100u | 1u);
    run_sw();
    MTC0(12, 0, st);
    report("t_lookup", "irqs", n_irq);
    report("t_lookup", "faults", n_fault);
    report("t_lookup", "refills", refill_count);
    return 0;
}
