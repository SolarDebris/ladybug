/* t_cp15: the Cortex-R5F's CP15 as QEMU has it (PLAN.md M33 FT-2): what
 * each register reads, and which are not there at all (UNDEFINED, reported
 * as "undef"). Then the writable ones written and read back, and what User
 * mode may reach. */
#include "rt.h"

static u32 probe_undef(void) { u32 n = n_undef; return n; }

#define RD(op1, crn, crm, op2) do {                                              \
        u32 v = 0xcafef00du, before = probe_undef();                             \
        __asm__ volatile("mrc p15, " #op1 ", %0, c" #crn ", c" #crm ", " #op2    \
                         : "+r"(v) :: "memory");                                 \
        if (n_undef != before) report("rd", #op1 " c" #crn " c" #crm " " #op2 " undef", 0); \
        else report("rd", #op1 " c" #crn " c" #crm " " #op2, v);                 \
    } while (0)

#define WR(op1, crn, crm, op2, val) do {                                         \
        u32 before = probe_undef();                                              \
        __asm__ volatile("mcr p15, " #op1 ", %0, c" #crn ", c" #crm ", " #op2    \
                         "\n\tisb" :: "r"(val) : "memory");                      \
        report("wr", #op1 " c" #crn " c" #crm " " #op2 " undef", n_undef != before); \
    } while (0)

static void user_probe(void);

int main(void) {
    /* c0: identification. */
    RD(0, 0, 0, 0); RD(0, 0, 0, 1); RD(0, 0, 0, 2); RD(0, 0, 0, 3);
    RD(0, 0, 0, 4); RD(0, 0, 0, 5); RD(0, 0, 0, 6); RD(0, 0, 0, 7);
    RD(0, 0, 1, 0); RD(0, 0, 1, 1); RD(0, 0, 1, 2); RD(0, 0, 1, 3);
    RD(0, 0, 1, 4); RD(0, 0, 1, 5); RD(0, 0, 1, 6); RD(0, 0, 1, 7);
    RD(0, 0, 2, 0); RD(0, 0, 2, 1); RD(0, 0, 2, 2); RD(0, 0, 2, 3);
    RD(0, 0, 2, 4); RD(0, 0, 2, 5); RD(0, 0, 2, 6); RD(0, 0, 2, 7);
    RD(0, 0, 3, 0); RD(0, 0, 7, 7);
    RD(1, 0, 0, 0); RD(1, 0, 0, 1); RD(1, 0, 0, 7); RD(2, 0, 0, 0);
    /* c1: control. */
    RD(0, 1, 0, 0); RD(0, 1, 0, 1); RD(0, 1, 0, 2);
    RD(0, 1, 1, 0); RD(0, 1, 1, 1); RD(0, 1, 1, 2);
    /* c2, c3: no translation tables. */
    RD(0, 2, 0, 0); RD(0, 2, 0, 1); RD(0, 2, 0, 2); RD(0, 3, 0, 0);
    /* c5, c6: the fault registers and the MPU. */
    RD(0, 5, 0, 0); RD(0, 5, 0, 1); RD(0, 5, 1, 0); RD(0, 5, 1, 1);
    RD(0, 6, 0, 0); RD(0, 6, 0, 1); RD(0, 6, 0, 2);
    RD(0, 6, 1, 0); RD(0, 6, 1, 1); RD(0, 6, 1, 2); RD(0, 6, 1, 3);
    RD(0, 6, 1, 4); RD(0, 6, 1, 5); RD(0, 6, 2, 0); RD(0, 6, 2, 1);
    /* c7: no PAR; c9: the TCM regions and the PMU's control. */
    RD(0, 7, 4, 0);
    RD(0, 9, 1, 0); RD(0, 9, 1, 1); RD(0, 9, 1, 2);
    RD(0, 9, 12, 0); RD(0, 9, 12, 1); RD(0, 9, 12, 3); RD(0, 9, 12, 5);
    /* c10, c11, c12, c13, c14, c15. */
    RD(0, 10, 2, 0); RD(0, 10, 2, 1); RD(0, 11, 0, 0);
    RD(0, 12, 0, 0); RD(0, 12, 0, 1);
    RD(0, 13, 0, 0); RD(0, 13, 0, 1); RD(0, 13, 0, 2); RD(0, 13, 0, 3); RD(0, 13, 0, 4);
    RD(0, 14, 0, 0); RD(0, 15, 0, 0);

    /* Writes, read back. */
    WR(0, 1, 0, 1, 0x00000020u); RD(0, 1, 0, 1);               /* ACTLR */
    WR(0, 1, 0, 2, 0xffffffffu); RD(0, 1, 0, 2);               /* CPACR */
    WR(0, 1, 0, 2, 0u);
    WR(0, 5, 0, 0, 0xffffffffu); RD(0, 5, 0, 0);               /* DFSR */
    WR(0, 5, 0, 1, 0xffffffffu); RD(0, 5, 0, 1);               /* IFSR */
    WR(0, 5, 1, 0, 0x12345678u); RD(0, 5, 1, 0);               /* ADFSR */
    WR(0, 6, 0, 0, 0x89abcdefu); RD(0, 6, 0, 0);               /* DFAR */
    WR(0, 6, 0, 1, 0x89abcdefu); RD(0, 6, 0, 1);               /* WFAR */
    WR(0, 6, 0, 2, 0x13572468u); RD(0, 6, 0, 2);               /* IFAR */
    WR(0, 6, 2, 0, 5u); RD(0, 6, 2, 0);                        /* RGNR */
    WR(0, 6, 1, 0, 0xffffffffu); RD(0, 6, 1, 0);               /* DRBAR[5] */
    WR(0, 6, 1, 2, 0xfffffffeu); RD(0, 6, 1, 2);               /* DRSR[5], off */
    WR(0, 6, 1, 4, 0xffffffffu); RD(0, 6, 1, 4);               /* DRACR[5] */
    WR(0, 6, 2, 0, 16u); RD(0, 6, 2, 0);                       /* RGNR: ignored */
    WR(0, 6, 2, 0, 0u); RD(0, 6, 1, 0);
    WR(0, 9, 1, 0, 0x00000003u); RD(0, 9, 1, 0);               /* BTCM */
    WR(0, 9, 1, 1, 0x00000003u); RD(0, 9, 1, 1);               /* ATCM */
    {   /* VBAR: its low five bits dropped; then back to the vectors. */
        u32 vbar;
        __asm__ volatile("mrc p15, 0, %0, c12, c0, 0" : "=r"(vbar));
        WR(0, 12, 0, 0, vbar | 0x13u); RD(0, 12, 0, 0);
        __asm__ volatile("mcr p15, 0, %0, c12, c0, 0\n\tisb" :: "r"(vbar) : "memory");
    }
    WR(0, 13, 0, 1, 0xfedcba98u); RD(0, 13, 0, 1);             /* CONTEXTIDR */
    WR(0, 13, 0, 2, 0x11111111u); RD(0, 13, 0, 2);             /* TPIDRURW */
    WR(0, 13, 0, 3, 0x22222222u); RD(0, 13, 0, 3);             /* TPIDRURO */
    WR(0, 13, 0, 4, 0x33333333u); RD(0, 13, 0, 4);             /* TPIDRPRW */
    WR(2, 0, 0, 0, 0xffffffffu); RD(2, 0, 0, 0);               /* CSSELR */
    WR(0, 15, 5, 0, 0u);                                        /* DCACHE_INVAL */
    WR(0, 7, 5, 0, 0u); WR(0, 7, 5, 4, 0u); WR(0, 7, 10, 4, 0u); /* ICIALLU ISB DSB */
    WR(0, 7, 10, 5, 0u); WR(0, 7, 14, 1, 0x00100000u);          /* DMB DCCIMVAC */
    WR(0, 8, 7, 0, 0u); WR(0, 8, 3, 0, 0u);                     /* TLBIALL(IS) */
    WR(0, 7, 0, 4, 0u); WR(0, 7, 8, 0, 0x00100000u);            /* v6 WFI, ATS1CPR */
    WR(0, 7, 4, 0, 0xffffffffu); RD(0, 7, 4, 0);                /* PAR */
    WR(0, 10, 2, 0, 0x12345678u); RD(0, 10, 2, 0);              /* PRRR */
    WR(0, 10, 2, 1, 0x9abcdef0u); RD(0, 10, 2, 1);              /* NMRR */
    WR(0, 3, 0, 0, 0x55555555u); RD(0, 3, 0, 0);                /* DACR */
    WR(0, 0, 0, 4, 0u); WR(0, 9, 1, 2, 0u); WR(0, 6, 1, 1, 0u); /* MPUIR, others */
    WR(0, 2, 0, 0, 0u); WR(0, 3, 0, 0, 0u); WR(0, 0, 0, 0, 0u); /* TTBR0 DACR MIDR */
    {   /* SCTLR as written: the bits QEMU keeps. */
        u32 s = rd_sctlr();
        wr_sctlr(s | 0x00004000u);          /* RR */
        report("sctlr", "rr", rd_sctlr());
        wr_sctlr(s);
        report("sctlr", "back", rd_sctlr());
    }
    /* SDIV/UDIV, and their divide by zero. */
    {
        u32 q, r;
        __asm__ volatile("sdiv %0, %1, %2" : "=r"(q) : "r"(-100), "r"(7));
        report("div", "sdiv", q);
        __asm__ volatile("udiv %0, %1, %2" : "=r"(q) : "r"(0xfffffff0u), "r"(3));
        report("div", "udiv", q);
        __asm__ volatile("udiv %0, %1, %2" : "=r"(r) : "r"(5), "r"(0));
        report("div", "by0", r);
    }
    user_probe();
    report("undef", "count", n_undef);
    return 0;
}

/* From User mode (SYS's stack, CPS to User, SVC back): what PL0 may read
 * and write. */
static volatile u32 u_vals[6];
void svc_c(u32 *f) {
    /* Back to System mode, at the instruction after the SVC. */
    f[F_SPSR] = (f[F_SPSR] & ~0x1fu) | 0x1f;
}
static void user_probe(void) {
    u32 v, before;
    __asm__ volatile("cps #0x1f" ::: "memory");
    __asm__ volatile("cps #0x10" ::: "memory");
    before = n_undef;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(v)); u_vals[0] = v;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 2" : "=r"(v)); u_vals[1] = v;
    __asm__ volatile("mcr p15, 0, %0, c13, c0, 2" :: "r"(0x44444444u));
    __asm__ volatile("mcr p15, 0, %0, c13, c0, 3" :: "r"(0x55555555u));
    v = 0xcafef00du;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "+r"(v)); u_vals[2] = v;
    v = 0xcafef00du;
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 0" : "+r"(v)); u_vals[3] = v;
    u_vals[4] = n_undef - before;
    __asm__ volatile("svc #0" ::: "memory", "lr");
    __asm__ volatile("cps #0x13" ::: "memory");
    report("user", "tpidruro", u_vals[0]);
    report("user", "tpidrurw", u_vals[1]);
    report("user", "sctlr", u_vals[2]);
    report("user", "midr", u_vals[3]);
    report("user", "undefs", u_vals[4]);
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 2" : "=r"(v)); report("user", "tpidrurw after", v);
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(v)); report("user", "tpidruro after", v);
}
