/* t_pmp: physical memory protection as QEMU's virt hart has it (16
 * entries, granularity 4): what pmpcfg keeps of a write (reserved bits,
 * RW = 01); U-mode and S-mode loads, stores and fetches against NAPOT, TOR
 * and NA4 regions (access faults, mtval the address); the lowest-numbered
 * match wins; an access straddling a region's end; M-mode bound only by
 * locked entries, and through MPRV by MPP's; and a lock, which also keeps
 * the entry's address and a TOR entry's lower bound. */
#include "common.h"

static u32 pg_r[1024] __attribute__((aligned(4096)));    /* R only, NAPOT */
static u32 pg_rw[1024] __attribute__((aligned(4096)));   /* RW, TOR over the first 256 bytes */
static volatile u32 word_x[4] __attribute__((aligned(16)));
volatile ureg fetch_ret;
static volatile u32 n_faults;

/* A page of code U may read but not run. */
__asm__(".section .text.nox, \"ax\"\n"
        ".balign 4096\n"
        ".globl nox_fn\n"
        "nox_fn:\n"
        "addi a0, a0, 1\n"
        "ret\n"
        ".balign 4096\n"
        ".text\n");
extern char nox_fn[];

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    n_faults++;
    reportr("t_pmp", "mcause", cause);
    reportr("t_pmp", "mepc", epc);
    reportr("t_pmp", "mtval", tval);
    if (cause == 1) return fetch_ret;
    return epc + insn_len(epc);
}

#define NAPOT(base, size) (((ureg)(base) >> 2) | (((size) >> 3) - 1))
#define CFG(r, w, x, a, l) ((r) | (w) << 1 | (x) << 2 | (a) << 3 | (l) << 7)

#if __riscv_xlen == 64
/* RV64: pmpcfg0 holds entries 0-7, pmpcfg2 8-15. */
static void set_cfg(int i, ureg v) {
    ureg sh = 8 * (i % 8);
    ureg mask = 0xfful << sh;
    if (i < 8) __asm__ volatile("csrc pmpcfg0, %0\n\tcsrs pmpcfg0, %1" :: "r"(mask), "r"(v << sh));
    else __asm__ volatile("csrc pmpcfg2, %0\n\tcsrs pmpcfg2, %1" :: "r"(mask), "r"(v << sh));
}
#else
static void set_cfg(int i, u32 v) {
    u32 sh = 8 * (i % 4);
    u32 mask = 0xffu << sh;
    switch (i / 4) {
    case 0: __asm__ volatile("csrc pmpcfg0, %0\n\tcsrs pmpcfg0, %1" :: "r"(mask), "r"(v << sh)); break;
    case 1: __asm__ volatile("csrc pmpcfg1, %0\n\tcsrs pmpcfg1, %1" :: "r"(mask), "r"(v << sh)); break;
    case 2: __asm__ volatile("csrc pmpcfg2, %0\n\tcsrs pmpcfg2, %1" :: "r"(mask), "r"(v << sh)); break;
    case 3: __asm__ volatile("csrc pmpcfg3, %0\n\tcsrs pmpcfg3, %1" :: "r"(mask), "r"(v << sh)); break;
    }
}
#endif
static u32 get_cfg0(void) { u32 v; __asm__ volatile("csrr %0, pmpcfg0" : "=r"(v)); return v; }

static void u_access(void) {
    ureg v;
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(pg_r));             /* ok */
    __asm__ volatile("sw zero, 4(%0)" :: "r"(pg_r) : "memory");          /* store fault */
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(pg_rw));            /* ok */
    __asm__ volatile("sw zero, 8(%0)" :: "r"(pg_rw) : "memory");         /* ok */
    __asm__ volatile("lw %0, 256(%1)" : "=r"(v) : "r"(pg_rw));          /* past TOR: entry 15 */
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(word_x));           /* NA4 X only: fault */
    __asm__ volatile("lw %0, 4(%1)" : "=r"(v) : "r"(word_x));           /* next word: entry 15 */
    __asm__ volatile("lw %0, 254(%1)" : "=r"(v) : "r"(pg_rw));          /* straddles TOR's end */
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(nox_fn));           /* readable */
    __asm__ volatile("la t0, 1f\n\tla t1, fetch_ret\n\t" SREG " t0, 0(t1)\n\t"
                     "mv t1, %0\n\tjalr ra, 0(t1)\n1:" :: "r"(nox_fn) : "t0", "t1", "ra", "a0", "memory");
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    /* What a cfg byte keeps (entry 0, unlocked). */
    static const u8 tries[] = {0x00, 0x01, 0x02, 0x03, 0x07, 0x1f, 0x60, 0x7f, 0x0a, 0x12, 0x1b, 0x0c};
    u32 h = 0;
    for (u32 k = 0; k < sizeof(tries); k++) {
        set_cfg(0, 0x00);
        set_cfg(0, tries[k]);
        u32 got = get_cfg0() & 0xff;
        puts_("t_pmp: cfg "); puthex(tries[k]); putc_(' '); puthex(got); putc_('\n');
        h = h * 31 + got;
    }
    set_cfg(0, 0);
    report("t_pmp", "cfg bytes", h);
    {
        ureg a;
        __asm__ volatile("li t0, 0x12345678\n\tcsrw pmpaddr3, t0\n\tcsrr t0, pmpaddr3\n\tmv %0, t0" : "=r"(a) :: "t0");
        reportr("t_pmp", "pmpaddr3", a);
#if __riscv_xlen == 64
        /* RV64's pmpaddr holds 54 bits. */
        __asm__ volatile("li t0, -1\n\tcsrw pmpaddr3, t0\n\tcsrr %0, pmpaddr3\n\tcsrw pmpaddr3, zero" : "=r"(a) :: "t0");
        reportr("t_pmp", "pmpaddr3 ones", a);
#endif
    }
    /* The regions. */
    pmp_open();
    __asm__ volatile("csrw pmpaddr0, %0" :: "r"(NAPOT(pg_r, 4096)));
    set_cfg(0, CFG(1, 0, 0, 3, 0));
    __asm__ volatile("csrw pmpaddr1, %0" :: "r"((ureg)pg_rw >> 2));
    __asm__ volatile("csrw pmpaddr2, %0" :: "r"(((ureg)pg_rw + 256) >> 2));
    set_cfg(1, 0);
    set_cfg(2, CFG(1, 1, 0, 1, 0));
    __asm__ volatile("csrw pmpaddr3, %0" :: "r"((ureg)word_x >> 2));
    set_cfg(3, CFG(0, 0, 1, 2, 0));
    __asm__ volatile("csrw pmpaddr4, %0" :: "r"(NAPOT(nox_fn, 4096)));
    set_cfg(4, CFG(1, 0, 0, 3, 0));
    report("t_pmp", "cfg0", get_cfg0());
    run_in(0, u_access);
    run_in(1, u_access);
    /* M-mode: unlocked entries do not bind it... */
    ureg v;
    __asm__ volatile("sw zero, 4(%0)" :: "r"(pg_r) : "memory");
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(word_x));
    /* ...MPRV with MPP = U does. */
    __asm__ volatile("li t0, 3 << 11\n\tcsrc mstatus, t0\n\tli t0, 1 << 17\n\tcsrs mstatus, t0\n\t"
                     "sw zero, 4(%1)\n\t"
                     "lw %0, 0(%2)\n\t"
                     "li t0, 1 << 17\n\tcsrc mstatus, t0\n\tli t0, 3 << 11\n\tcsrs mstatus, t0"
                     : "=&r"(v) : "r"(pg_r), "r"(word_x) : "t0", "memory");
    /* Lock entry 3 (NA4, X only) and entry 2 (the TOR's top). */
    set_cfg(3, CFG(0, 0, 1, 2, 1));
    set_cfg(2, CFG(1, 1, 0, 1, 1));
    __asm__ volatile("lw %0, 0(%1)" : "=r"(v) : "r"(word_x));           /* M now faults */
    set_cfg(3, CFG(1, 1, 1, 2, 0));                                     /* ignored */
    __asm__ volatile("csrw pmpaddr3, zero");                            /* ignored */
    __asm__ volatile("csrw pmpaddr1, zero");                            /* ignored: 2 is a locked TOR */
    __asm__ volatile("csrr %0, pmpaddr1" : "=r"(v));
    reportr("t_pmp", "pmpaddr1", v - ((ureg)pg_rw >> 2));
    __asm__ volatile("csrr %0, pmpaddr3" : "=r"(v));
    reportr("t_pmp", "pmpaddr3", v - ((ureg)word_x >> 2));
    report("t_pmp", "cfg0", get_cfg0());
    report("t_pmp", "faults", n_faults);
    return 0;
}
