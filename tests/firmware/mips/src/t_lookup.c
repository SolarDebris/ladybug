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
 * malta-bare-icount.json: Count's rate and the boot stub QEMU's).
 *
 * Then the cases where the interrupt comes first (PLAN.md M32, EX-7's
 * proofreading): a jump to a misaligned pc -- the lookup translates only
 * the page, the address error comes when the instruction is decoded, so
 * the interrupt pending at the jump's end is taken at that pc first; a
 * block QEMU ends by exit_tb (DISAS_EXIT: an MTC0 under -icount, EI) that
 * makes an interrupt pending or enables one, its next pc on a page that
 * needs a refill -- the loop looks at the interrupt before it looks the
 * next block up; and a fetch from physical memory with nothing there (a
 * bus error, IBE), which QEMU raises translating the instruction. */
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
    if (code == 2 || code == 4 || code == 6) {
        /* TLBL (refill or invalid), AdEL (a misaligned pc), IBE. */
        if (code != 2) report("t_lookup", "fault code", code);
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

/* The same with a misaligned target: the JR's lookup translates the page,
 * which is mapped, so the interrupt is taken at 1f+2, then AdEL there. */
static void run_mis(void) {
    __asm__ volatile(".set push\n\t.set noreorder\n\t"
                     "la $t0, 1f\n\tla $t1, fetch_ret\n\tsw $t0, 0($t1)\n\t"
                     "mfc0 $t3, $13\n\tori $t3, $t3, 0x100\n\t"
                     "la $t2, 1f+2\n\t"
                     "jr $t2\n\tmtc0 $t3, $13\n"
                     "1:\n\t.set pop"
                     ::: CLOBBERS);
}

/* A jump to `at` with $t3 = `t3`: the instruction placed there runs as a
 * block of its own. */
static void run_at(u32 at, u32 t3) {
    __asm__ volatile(".set push\n\t.set noreorder\n\t"
                     "la $t0, 1f\n\tla $t1, fetch_ret\n\tsw $t0, 0($t1)\n\t"
                     "move $t2, %0\n\tmove $t3, %1\n\t"
                     "jr $t2\n\tnop\n"
                     "1:\n\t.set pop"
                     :: "r"(at), "r"(t3) : CLOBBERS);
}

static void run_ibe_sw(void) {
    __asm__ volatile(".set push\n\t.set noreorder\n\t"
                     "la $t0, 1f\n\tla $t1, fetch_ret\n\tsw $t0, 0($t1)\n\t"
                     "mfc0 $t3, $13\n\tori $t3, $t3, 0x100\n\t"
                     "lui $t2, 0x60\n\t"
                     "jr $t2\n\tmtc0 $t3, $13\n"
                     "1:\n\t.set pop"
                     ::: CLOBBERS);
}

#define LO(pa, v) ((((pa) >> 12) << 6) | (2 << 3) | (1 << 2) | ((v) << 1) | 1)
/* KUSEG 0x00400000-0x00401fff mapped to physical 0x300000 (one TLB pair),
 * 0x00402000 not: its fetch needs a refill. The tested instruction is the
 * mapped pair's last word. */
#define XPAGE_PA 0x300000u
#define XLAST 0x00401ffcu
static void map_xpage(void) {
    MTC0(0, 0, 1);
    MTC0(10, 0, 0x00400000u);
    MTC0(2, 0, LO(XPAGE_PA, 1));
    MTC0(3, 0, LO(XPAGE_PA + 0x1000u, 1));
    MTC0(5, 0, 0);
    __asm__ volatile("tlbwi\n\tehb" ::: CLOBBERS);
}

/* `word` (an instruction reading $t3) at XLAST, Status `status` and
 * Cause.IP0 `ip0` before it runs. */
static void run_exit(u32 word, u32 status, u32 ip0, u32 t3) {
    *(volatile u32 *)(0x80000000u | (XPAGE_PA + 0x1ffcu)) = word;
    MTC0(13, 0, (MFC0(13, 0) & ~0x100u) | ip0);
    MTC0(12, 0, status);
    run_at(XLAST, t3);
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
    MTC0(12, 0, st | 0x100u | 1u);
    run_mis();
    MTC0(12, 0, st);
    map_xpage();
    /* mtc0 $t3, Cause: IP0 raised, IE and IM0 on. */
    run_exit(0x408b6800u, st | 0x100u | 1u, 0, MFC0(13, 0) | 0x100u);
    MTC0(12, 0, st);
    /* mtc0 $t3, Status: IE on with IP0 pending. */
    run_exit(0x408b6000u, st | 0x100u, 0x100u, st | 0x100u | 1u);
    MTC0(12, 0, st);
    /* ei: IE on with IP0 pending. */
    run_exit(0x41606020u, st | 0x100u, 0x100u, 0);
    MTC0(12, 0, st);
    /* A fetch from physical 0x20000000, where QEMU's Malta has nothing
     * (not even an empty slot): IBE. KUSEG 0x00600000 is mapped there. */
    MTC0(0, 0, 2);
    MTC0(10, 0, 0x00600000u);
    MTC0(2, 0, LO(0x20000000u, 1));
    MTC0(3, 0, LO(0x20001000u, 1));
    __asm__ volatile("tlbwi\n\tehb" ::: CLOBBERS);
    run_at(0x00600000u, 0);
    /* ... and with IP0 raised in the JR's delay slot: QEMU's lookup finds
     * no RAM there and returns to the loop, which takes the interrupt; the
     * IBE comes translating the instruction after the ERET. */
    MTC0(12, 0, st | 0x100u | 1u);
    run_ibe_sw();
    MTC0(12, 0, st);
    report("t_lookup", "irqs", n_irq);
    report("t_lookup", "faults", n_fault);
    report("t_lookup", "refills", refill_count);
    return 0;
}
