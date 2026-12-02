/* t_qemu11: QEMU 11's ways the RV32/RV64 harts without H had otherwise
 * (PLAN.md M24 RVF-4's findings, M29 EX-3).
 *  - MRET below M-mode with no PMP rule set: an instruction access fault
 *    at the MRET (check_ret_from_m_mode), before any PMP entry exists.
 *  - CSRRS/CSRRC whose rs1 is not x0 but holds 0 write nothing: no write
 *    of a read-only CSR (mhartid, cycle), so no illegal instruction.
 *  - The interrupts of one level taken lowest-numbered first
 *    (riscv_cpu_pending_to_irq's ctz without AIA): MSIP, MTIP, MEIP in
 *    M-mode; SSIP, STIP, SEIP in S-mode.
 *  - sie and sip masked with S|LOCAL whatever mideleg (and mip) hold.
 *  - RV64: mstatus.SXL and UXL take any nonzero value written (3 as 2).
 * The handlers record what they took and mask it in mie/sie; values are
 * printed at the end. */
#include "common.h"

#define CLINT_MSIP REG32(0x02000000u)
#define MTIMECMP_LO REG32(0x02004000u)
#define MTIMECMP_HI REG32(0x02004004u)
#define PLIC 0x0c000000u
#define PRIO(n) REG32(PLIC + 4 * (n))
#define ENABLE(ctx) REG32(PLIC + 0x2000 + 0x80 * (ctx))
#define THRESHOLD(ctx) REG32(PLIC + 0x200000 + 0x1000 * (ctx))
#define CLAIM(ctx) REG32(PLIC + 0x200004 + 0x1000 * (ctx))
#define UART_IER REG8(0x10000001u)

static volatile ureg m_seen[8];
static volatile u32 m_n;
static volatile ureg s_seen[8];
static volatile u32 s_n;
static volatile ureg exc_cause, exc_epc, exc_mpp;
static volatile ureg resume_at;
extern char mret_at[], mret_after[], ro_at[], ro2_at[];

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    if ((long)cause < 0) {
        ureg bit = (ureg)1 << (cause & 0x3f);
        if (m_n < 8) m_seen[m_n++] = cause;
        __asm__ volatile("csrc mie, %0" :: "r"(bit));
        return epc;
    }
    ureg st;
    __asm__ volatile("csrr %0, mstatus" : "=r"(st));
    exc_cause = cause;
    exc_epc = epc;
    exc_mpp = (st >> 11) & 3;
    (void)tval;
    /* Back in M-mode, whatever mode the fault came from. */
    __asm__ volatile("li t0, 3 << 11\n\tcsrs mstatus, t0" ::: "t0");
    return resume_at;
}

__attribute__((interrupt("supervisor"), aligned(4))) void s_handler(void) {
    ureg c;
    __asm__ volatile("csrr %0, scause" : "=r"(c));
    if (s_n < 8) s_seen[s_n++] = c;
    ureg bit = (ureg)1 << (c & 0x3f);
    __asm__ volatile("csrc sie, %0" :: "r"(bit));
}

static void s_take(void) {
    __asm__ volatile("csrsi sstatus, 2\n\tnop\n\tnop\n\tnop\n\tcsrci sstatus, 2" ::: "memory");
}

static u32 code(ureg c) { return (u32)(c & 0xff) | ((long)c < 0 ? 0x100u : 0); }

int main(void) {
    /* MRET to S-mode, no PMP entry set yet. */
    resume_at = (ureg)mret_after;
    __asm__ volatile("la t0, mret_after\n\tcsrw mepc, t0\n\t"
                     "li t0, 3 << 11\n\tcsrc mstatus, t0\n\tli t0, 1 << 11\n\tcsrs mstatus, t0\n\t"
                     ".globl mret_at\nmret_at:\n\tmret\n\t"
                     ".globl mret_after\nmret_after:\n\tnop" ::: "t0", "memory");
    u32 mret_cause = (u32)exc_cause;
    u32 mret_where = exc_epc == (ureg)mret_at ? 1 : exc_epc == (ureg)mret_after ? 2 : 3;
    u32 mret_mpp = (u32)exc_mpp;
    pmp_open();

    /* CSRRS/CSRRC with rs1 holding zero, to read-only CSRs. */
    exc_cause = 0xff;
    resume_at = (ureg)ro_at + 4;
    ureg hart = 9;
    __asm__ volatile("li t0, 0\n\t.globl ro_at\nro_at:\n\tcsrrs %0, mhartid, t0\n\tnop" : "+r"(hart) :: "t0", "memory");
    u32 ro_cause = (u32)exc_cause;
    exc_cause = 0xff;
    resume_at = (ureg)ro2_at + 4;
    __asm__ volatile("li t0, 0\n\t.globl ro2_at\nro2_at:\n\tcsrrc x0, mvendorid, t0\n\tnop" ::: "t0", "memory");
    u32 ro_cause2 = (u32)exc_cause;

    /* M-level: MEIP (the UART's THRE through the PLIC), MSIP, MTIP all
     * pending, then MIE. */
    PRIO(10) = 1;
    ENABLE(0) = 1u << 10;
    THRESHOLD(0) = 0;
    while (!(UART_LSR & 0x40)) {}
    UART_IER = 0x02;
    CLINT_MSIP = 1;
    MTIMECMP_HI = 0;
    MTIMECMP_LO = 0;
    __asm__ volatile("csrw mie, %0" :: "r"((1u << 3) | (1u << 7) | (1u << 11)));
    __asm__ volatile("csrsi mstatus, 8\n\tnop\n\tnop\n\tnop\n\tnop\n\tcsrci mstatus, 8" ::: "memory");
    CLINT_MSIP = 0;
    MTIMECMP_HI = 0xffffffffu;
    MTIMECMP_LO = 0xffffffffu;
    UART_IER = 0;
    u32 irq = CLAIM(0);
    if (irq) CLAIM(0) = irq;
    ENABLE(0) = 0;
    u32 m_count = m_n;

    /* S-level: SSIP, STIP and SEIP set by M (software bits), delegated. */
    __asm__ volatile("csrw stvec, %0" :: "r"((ureg)s_handler));
    __asm__ volatile("csrw mideleg, %0" :: "r"((ureg)0x222));
    __asm__ volatile("csrw mie, %0" :: "r"((ureg)0x222));
    __asm__ volatile("csrs mip, %0" :: "r"((ureg)0x222));
    run_in(1, s_take);
    __asm__ volatile("csrc mip, %0" :: "r"((ureg)0x222));
    __asm__ volatile("csrw mie, zero");
    u32 s_count = s_n;

    /* sie/sip with everything delegated and enabled. */
    __asm__ volatile("csrw mideleg, %0" :: "r"(~(ureg)0));
    ureg mideleg, sie, sip;
    __asm__ volatile("csrr %0, mideleg" : "=r"(mideleg));
    __asm__ volatile("csrw mie, %0" :: "r"(~(ureg)0));
    /* The S bits, the VS ones and LCOFIP: what mip keeps of them. */
    __asm__ volatile("csrs mip, %0" :: "r"((ureg)0x2666));
    ureg mip_all;
    __asm__ volatile("csrr %0, mip" : "=r"(mip_all));
    __asm__ volatile("csrr %0, sie" : "=r"(sie));
    __asm__ volatile("csrr %0, sip" : "=r"(sip));
    __asm__ volatile("csrc mip, %0" :: "r"((ureg)0x2666));
    __asm__ volatile("csrw mie, zero");
    __asm__ volatile("csrw mideleg, zero");

#if __riscv_xlen == 64
    /* mstatus.UXL (33:32) and SXL (35:34). */
    ureg st0, st, f[5];
    __asm__ volatile("csrr %0, mstatus" : "=r"(st0));
    const ureg fields = (ureg)0xf << 32;
    const ureg vals[5] = { (ureg)1 << 32, (ureg)1 << 34, (ureg)3 << 32, (ureg)3 << 34, 0 };
    for (int k = 0; k < 5; k++) {
        __asm__ volatile("csrw mstatus, %0" :: "r"((st0 & ~fields) | ((ureg)0xa << 32)));
        __asm__ volatile("csrw mstatus, %0" :: "r"((st0 & ~fields) | vals[k]));
        __asm__ volatile("csrr %0, mstatus" : "=r"(st));
        f[k] = (st >> 32) & 0xf;
    }
    __asm__ volatile("csrw mstatus, %0" :: "r"(st0));
#endif

    report("t_qemu11", "mret cause", mret_cause);
    report("t_qemu11", "mret where", mret_where);
    report("t_qemu11", "mret mpp", mret_mpp);
    report("t_qemu11", "csrrs zero ro", ro_cause);
    report("t_qemu11", "csrrs zero hart", (u32)hart);
    report("t_qemu11", "csrrc zero ro", ro_cause2);
    report("t_qemu11", "m taken", m_count);
    for (u32 k = 0; k < m_count && k < 8; k++) report("t_qemu11", "m order", code(m_seen[k]));
    report("t_qemu11", "s taken", s_count);
    for (u32 k = 0; k < s_count && k < 8; k++) report("t_qemu11", "s order", code(s_seen[k]));
    report("t_qemu11", "mideleg", (u32)mideleg);
    report("t_qemu11", "sie", (u32)sie);
    report("t_qemu11", "sip", (u32)sip);
    report("t_qemu11", "mip", (u32)mip_all);
#if __riscv_xlen == 64
    report("t_qemu11", "mideleg hi", (u32)(mideleg >> 32));
    report("t_qemu11", "sie hi", (u32)(sie >> 32));
    report("t_qemu11", "sip hi", (u32)(sip >> 32));
    for (int k = 0; k < 5; k++) report("t_qemu11", "xl", (u32)f[k]);
#endif
    return 0;
}
