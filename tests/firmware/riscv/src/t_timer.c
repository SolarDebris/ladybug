/* t_timer: the ACLINT timer under -icount (QEMU's time, which ladybug
 * keeps): time, mcycle and minstret against each other; mtime by MMIO and
 * the time CSR; mtimecmp interrupts taken while spinning, waking WFI with
 * MIE clear (not taken) and set (taken), and in U-mode; a write that moves
 * mtimecmp back below mtime (MTIP at once); STIP set by M-mode, delegated
 * to S; what an exception costs mcycle and minstret (QEMU's clock counts
 * ECALL, EBREAK and a decoded illegal instruction, not a CSR's; minstret
 * none); and WFI woken off the 8 ns grid, where the clock goes on from the
 * deadline itself. */
#include "common.h"

#define MTIMECMP_LO REG32(0x02004000u)
#define MTIMECMP_HI REG32(0x02004004u)
#define MTIME_LO REG32(0x0200bff8u)
#define MTIME_HI REG32(0x0200bffcu)

static volatile u32 ticks, spins;

static u32 rd_time(void) { u32 v; __asm__ volatile("csrr %0, time" : "=r"(v)); return v; }
static void set_cmp(u32 v) { MTIMECMP_HI = 0xffffffffu; MTIMECMP_LO = v; MTIMECMP_HI = 0; }
static void cmp_off(void) { MTIMECMP_HI = 0xffffffffu; MTIMECMP_LO = 0xffffffffu; }

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    if (cause == INTR(7)) {
        ticks++;
        report("t_timer", "tick at", rd_time());
        cmp_off();
        return epc;
    }
    if (cause == 2 || cause == 3 || cause == 5 || cause == 11) return epc + insn_len(epc);
    puts_("EXCEPTION cause="); puthexr(cause); puts_(" epc="); puthexr(epc); puts_(" tval="); puthexr(tval); putc_('\n');
    finish();
}

#define COST(name, insn)                                                   \
    do {                                                                   \
        u32 c0, c1, i0, i1;                                                \
        __asm__ volatile(".option push\n\t.option norvc\n\t"              \
                         "csrr %0, mcycle\n\tcsrr %1, minstret\n\t"         \
                         insn "\n\t"                                        \
                         "csrr %2, mcycle\n\tcsrr %3, minstret\n\t.option pop" \
                         : "=&r"(c0), "=&r"(i0), "=&r"(c1), "=&r"(i1) :: "memory"); \
        report("t_timer", name " cycles", c1 - c0);                        \
        report("t_timer", name " instret", i1 - i0);                       \
    } while (0)

static void spin_u(void) {
    while (ticks < 1) spins++;
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    pmp_open();
    u32 t0, c0, i0, t1, c1, i1, m0;
    __asm__ volatile("csrr %0, time\n\tcsrr %1, mcycle\n\tcsrr %2, minstret\n\t"
                     "nop\n\tnop\n\tnop\n\t"
                     "csrr %3, time\n\tcsrr %4, mcycle\n\tcsrr %5, minstret"
                     : "=&r"(t0), "=&r"(c0), "=&r"(i0), "=&r"(t1), "=&r"(c1), "=&r"(i1));
    report("t_timer", "time", t0);
    report("t_timer", "mcycle", c0);
    report("t_timer", "minstret", i0);
    report("t_timer", "dcycle", c1 - c0);
    report("t_timer", "dinstret", i1 - i0);
    report("t_timer", "dtime", t1 - t0);
    m0 = MTIME_LO;
    report("t_timer", "mtime-time", m0 - rd_time());
    report("t_timer", "mtime hi", MTIME_HI);
    /* MTIP is pending from reset (mtimecmp 0). */
    u32 ip; __asm__ volatile("csrr %0, mip" : "=r"(ip));
    report("t_timer", "mip at start", ip);
    cmp_off();
    __asm__ volatile("csrr %0, mip" : "=r"(ip));
    report("t_timer", "mip off", ip);
    /* Spinning. */
    __asm__ volatile("csrw mie, %0\n\tcsrsi mstatus, 8" :: "r"(1 << 7));
    set_cmp(rd_time() + 37);
    u32 n = 0;
    while (ticks < 1) n++;
    report("t_timer", "spun", n);
    /* WFI with MIE clear: wakes, not taken. */
    __asm__ volatile("csrci mstatus, 8");
    set_cmp(rd_time() + 500);
    __asm__ volatile("wfi");
    report("t_timer", "woke at", rd_time());
    __asm__ volatile("csrr %0, mip" : "=r"(ip));
    report("t_timer", "mip woken", ip);
    /* ... and taken once MIE is set. */
    __asm__ volatile("csrsi mstatus, 8\n\tnop\n\tcsrci mstatus, 8");
    report("t_timer", "ticks", ticks);
    /* WFI with MIE set. */
    set_cmp(rd_time() + 1234);
    __asm__ volatile("csrsi mstatus, 8\n\twfi\n\tcsrci mstatus, 8");
    report("t_timer", "ticks", ticks);
    /* Moved back below mtime: MTIP at once. */
    set_cmp(rd_time() + 100000);
    __asm__ volatile("csrr %0, mip" : "=r"(ip));
    report("t_timer", "mip far", ip);
    set_cmp(rd_time() - 5);
    __asm__ volatile("csrr %0, mip" : "=r"(ip));
    report("t_timer", "mip past", ip);
    cmp_off();
    /* U-mode, interrupted (M-mode interrupts are on below M whatever MIE). */
    ticks = 0;
    set_cmp(rd_time() + 300);
    run_in(0, spin_u);
    report("t_timer", "spins", spins);
    report("t_timer", "ticks", ticks);
    /* STIP delegated to S, taken in U. */
    __asm__ volatile("csrw stvec, %0" :: "r"(s_vector));
    __asm__ volatile("csrw mideleg, %0\n\tcsrw sie, %0\n\tcsrs mip, %0" :: "r"(1 << 5));
    s_rec[0] = 0;
    run_in(0, spin_u);
    reportr("t_timer", "stip scause", s_rec[0]);
    __asm__ volatile("csrc mip, %0" :: "r"(1 << 5));
    /* What an exception costs (the handler is the same each time). */
    __asm__ volatile("csrw mideleg, zero\n\tcsrw mie, zero");
    COST("nop", "nop");
    COST("ebreak", "ebreak");
    COST("ecall", "ecall");
    COST("illegal", ".word 0xffffffff");
    COST("csr illegal", "csrw mvendorid, zero");
    COST("load fault", "lw zero, 0(zero)");
    /* WFI woken off the 8 ns grid: the time after it, in ns (mcycle). */
    __asm__ volatile("csrw mie, %0" :: "r"(1 << 7));
    for (u32 k = 1; k <= 4; k++) {
        set_cmp(rd_time() + 3 * k + 1);
        u32 c;
        __asm__ volatile("wfi\n\tcsrr %0, mcycle" : "=r"(c));
        report("t_timer", "woke mcycle", c);
        report("t_timer", "woke time", rd_time());
        cmp_off();
    }
    __asm__ volatile("csrw mie, zero");
    return 0;
}
