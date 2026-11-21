/* t_trap: the synchronous causes and what the trap leaves (mcause, mepc,
 * mtval): EBREAK and C.EBREAK; ECALL from M, S and U; illegal instructions
 * (the zero halfword, all ones, a reserved opcode, RV32's shamt[5], F/D's
 * compressed forms) with mtval the bits; CSRs the privilege may not touch
 * (M's from S, a read-only one written, counters past mcounteren and
 * scounteren); MRET/SRET/WFI/SFENCE.VMA by privilege and TSR/TW/TVM;
 * access faults (load, store, fetch) at an address nothing decodes;
 * delegation of EBREAK and an illegal instruction from U to S (medeleg,
 * the S vector -- not ECALL, which run_in returns by); and the software interrupt (MSIP through the ACLINT),
 * direct and vectored, and SSIP set in mip, delegated to S. */
#include "common.h"

#define HOLE 0x18000000u   /* nothing on virt decodes it */
#define CLINT_MSIP REG32(0x02000000u)

static volatile u32 n_traps;
volatile u32 fetch_ret;

u32 trap_c(u32 cause, u32 epc, u32 tval) {
    u32 resume;
    if (lower_return(cause, epc, &resume)) return resume;
    n_traps++;
    report("t_trap", "mcause", cause);
    report("t_trap", "mepc", epc);
    report("t_trap", "mtval", tval);
    if (cause == 0x80000003u) {          /* MSIP: acknowledge */
        CLINT_MSIP = 0;
        return epc;
    }
    if (cause == 1) return fetch_ret;    /* a fetch fault: back to the caller */
    return epc + insn_len(epc);
}

#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")
#define XC(insn) __asm__ volatile(".option push\n\t.option rvc\n\t" insn "\n\t.option pop" ::: "memory")

static void in_u(void) {
    X("ecall");
    X("csrr t0, mstatus");        /* M's CSR */
    X("csrr t0, sstatus");        /* S's CSR */
    X("csrr t0, cycle");          /* no mcounteren.CY */
    X("mret");
    X("sret");
    X("wfi");
    X("sfence.vma");
}

static void in_u_counters(void) {
    X("csrr t0, cycle");          /* mcounteren but not scounteren: illegal */
    X("csrr t0, instret");        /* both: allowed */
}

static void in_s(void) {
    X("ecall");
    X("csrr t0, mstatus");
    X("csrr t0, sstatus");        /* fine */
    X("mret");
    X("csrw cycle, zero");        /* read-only */
}

static void in_s_traps(void) {
    /* mstatus.TSR, TW, TVM are set: each of these is illegal now. */
    X("sret");
    X("wfi");
    X("sfence.vma");
    X("csrr t0, satp");
}

static void in_u_deleg(void) {
    X("ebreak");                  /* to S */
    report("t_trap", "scause", s_rec[0]);
    report("t_trap", "sepc", s_rec[1]);
    report("t_trap", "stval", s_rec[2]);
    X(".word 0x0000000b");        /* illegal, to S */
}

static void fetch_hole(void) {
    __asm__ volatile("la t0, 1f\n\tla t1, fetch_ret\n\tsw t0, 0(t1)\n\t"
                     "li t1, %0\n\tjalr ra, 0(t1)\n1:" :: "i"(HOLE) : "t0", "t1", "ra", "memory");
}

/* The vectored table: interrupt 3 lands at base + 12. */
__asm__(".balign 64\n"
        "vec_table:\n"
        ".rept 16\n"
        "j trap_vector\n"
        ".endr\n");
extern char vec_table[], trap_vector[];

int main(void) {
    __asm__ volatile("csrw mie, zero");
    pmp_open();
    /* M-mode. */
    X("ebreak");
    XC("c.ebreak");
    X("ecall");
    X(".word 0xffffffff");
    XC(".2byte 0x0000");
    X(".word 0x0000000b");        /* custom-0 */
    XC(".2byte 0x1006");          /* c.slli with shamt[5] */
    XC(".2byte 0x2502");          /* c.fldsp */
    XC(".2byte 0x6000");          /* c.flw */
    X(".word 0x00002007");        /* flw: no F */
    X("csrw mvendorid, zero");    /* read-only */
    X(".word 0x7c002073");        /* csrrs zero, 0x7c0: none */
    X(".word 0x7e005013");        /* srli with funct7 0x3f */
    X(".word 0x02001013");        /* slli shamt[5] */
    X(".word 0x0000700f");        /* MISC-MEM funct3 7 */
    X(".word 0x0000c073");        /* SYSTEM funct3 4 */
    X(".word 0x00003003");        /* ld: RV64 */
    X(".word 0x10200073 | 0x00100000");  /* sret with a stray bit */
    /* Access faults. */
    {
        u32 v;
        __asm__ volatile("li t0, %1\n\tlw %0, 0(t0)" : "=r"(v) : "i"(HOLE) : "t0");
        __asm__ volatile("li t0, %0\n\tsw zero, 4(t0)" :: "i"(HOLE) : "t0", "memory");
        __asm__ volatile("li t0, %0\n\tamoadd.w zero, zero, (t0)" :: "i"(HOLE + 8) : "t0", "memory");
    }
    fetch_hole();
    /* U and S. */
    run_in(0, in_u);
    __asm__ volatile("csrsi mcounteren, 5");          /* CY, IR */
    __asm__ volatile("csrwi scounteren, 4");          /* IR */
    run_in(0, in_u_counters);
    run_in(1, in_s);
    __asm__ volatile("li t0, (1 << 20) | (1 << 21) | (1 << 22)\n\tcsrs mstatus, t0" ::: "t0");
    run_in(1, in_s_traps);
    __asm__ volatile("li t0, (1 << 20) | (1 << 21) | (1 << 22)\n\tcsrc mstatus, t0" ::: "t0");
    /* Delegation to S. */
    __asm__ volatile("csrw stvec, %0" :: "r"(s_vector));
    __asm__ volatile("li t0, (1 << 3) | (1 << 2)\n\tcsrw medeleg, t0" ::: "t0");
    run_in(0, in_u_deleg);
    report("t_trap", "scause", s_rec[0]);
    report("t_trap", "sepc", s_rec[1]);
    report("t_trap", "stval", s_rec[2]);
    __asm__ volatile("csrw medeleg, zero");
    /* MSIP, direct then vectored. */
    __asm__ volatile("csrsi mie, 8\n\tcsrsi mstatus, 8");
    CLINT_MSIP = 1;
    __asm__ volatile("nop\n\tnop");
    __asm__ volatile("csrw mtvec, %0" :: "r"((u32)vec_table | 1));
    CLINT_MSIP = 1;
    __asm__ volatile("nop\n\tnop");
    __asm__ volatile("csrci mstatus, 8\n\tcsrw mtvec, %0" :: "r"(trap_vector));
    /* SSIP delegated to S, taken in U. */
    __asm__ volatile("csrsi mideleg, 2\n\tcsrsi sie, 2\n\tcsrsi mip, 2");
    s_rec[0] = 0;
    run_in(0, in_u_counters);
    report("t_trap", "ssip scause", s_rec[0]);
    __asm__ volatile("csrci mip, 2");
    report("t_trap", "traps", n_traps);
    return 0;
}
