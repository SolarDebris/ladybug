/* t_hyp3 (PLAN.md M24 RVF-4): more of the H hart against QEMU's rv64 with
 * h=on. The F state in V: an F instruction runs only while both the
 * guest's FS (vsstatus) and the hypervisor's are on, and dirties both; the
 * F CSRs likewise. WFI in VS woken by M's timer (an M-level interrupt, which
 * V never masks; mepc past the WFI, MPV set). An ECALL from VS delegated
 * to HS (cause 10; hstatus.SPV, SPVP). SRET in VS down to VU, VU's ECALL to
 * VS through hedeleg. A guest's own software interrupt: SSIP set in sip from
 * VS (VSSIP) taken in VS through hideleg. The G stage at Sv48x4 (four
 * levels, the root's index two bits wider, a GPA past 2^39) under HLV, and
 * a fault past 2^50. Traps not delegated print in M-mode. */
#include "common.h"

#define NAME "t_hyp3"
#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")
#define CSRR(c) ({ ureg v_; __asm__ volatile("csrr %0, " #c : "=r"(v_) :: "memory"); v_; })
#define CSRW(c, v) __asm__ volatile("csrw " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRS(c, v) __asm__ volatile("csrs " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRC(c, v) __asm__ volatile("csrc " #c ", %0" :: "r"((ureg)(v)) : "memory")

#define CLINT_MTIMECMP (*(volatile u64 *)0x02004000ul)
#define CLINT_MTIME (*(volatile u64 *)0x0200bff8ul)
#define FS_INITIAL (1ul << 13)
#define FS_MASK (3ul << 13)

extern char run_in_ecall[], run_in_resume[];
static volatile u32 n_traps;
volatile ureg got[16];

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg st = CSRR(mstatus);
    if ((cause == 8 || cause == 9 || cause == 10) && epc == (ureg)run_in_ecall) {
        CSRS(mstatus, 3ul << 11);
        return (ureg)run_in_resume;
    }
    n_traps++;
    reportr(NAME, "mcause", cause);
    reportr(NAME, "mepc", epc);
    reportr(NAME, "mtval", tval);
    report(NAME, "mpv.gva.mpp", (u32)((st >> 38) & 3) << 4 | (u32)((st >> 11) & 3));
    if (cause == 2 && tval == 0) {
        /* `.word 0` from a guest: the delegation goes (so its way back,
         * run_in's ECALL, comes here). */
        CSRW(medeleg, 0);
        CSRW(hedeleg, 0);
    }
    if (cause == INTR(7)) {
        CLINT_MTIMECMP = ~0ull;
        CSRC(mie, 1ul << 7);
        return epc;
    }
    return epc + 4;
}

volatile ureg v_target, v_level;
__asm__(
    ".globl hs_to_v\n"
    "hs_to_v:\n"
    "  la t0, v_target\n  ld t0, 0(t0)\n  csrw sepc, t0\n"
    "  li t0, 0x80\n  csrs hstatus, t0\n"
    "  li t0, 0x100\n  csrc sstatus, t0\n"
    "  la t0, v_level\n  ld t0, 0(t0)\n  slli t0, t0, 8\n  csrs sstatus, t0\n"
    "  sret\n"
    /* HS's vector: scause, stval, hstatus into hs_rec, past the instruction. */
    ".balign 4\n"
    ".globl hs_vec\n"
    "hs_vec:\n"
    "  csrw sscratch, t0\n  la t0, hs_rec\n  sd t1, 48(t0)\n"
    "  csrr t1, scause\n  sd t1, 0(t0)\n  csrr t1, stval\n  sd t1, 8(t0)\n"
    "  csrr t1, hstatus\n  sd t1, 16(t0)\n"
    "  csrr t1, sepc\n  addi t1, t1, 4\n  csrw sepc, t1\n"
    "  ld t1, 48(t0)\n  csrr t0, sscratch\n  sret\n"
    /* The guest's vector: scause, sepc into vs_rec; an interrupt (SSIP)
     * cleared, else past the instruction. */
    ".balign 4\n"
    ".globl vs_vec\n"
    "vs_vec:\n"
    "  csrw sscratch, t0\n  la t0, vs_rec\n  sd t1, 48(t0)\n"
    "  csrr t1, scause\n  sd t1, 0(t0)\n  csrr t1, sepc\n  sd t1, 8(t0)\n"
    "  csrr t1, sstatus\n  sd t1, 16(t0)\n"
    "  csrr t1, scause\n  bltz t1, 1f\n"
    "  csrr t1, sepc\n  addi t1, t1, 4\n  csrw sepc, t1\n  j 2f\n"
    "1:  csrci sip, 2\n"
    "2:  ld t1, 48(t0)\n  csrr t0, sscratch\n  sret\n");
extern char hs_to_v[], hs_vec[], vs_vec[];
volatile ureg hs_rec[8], vs_rec[8];

static void run_v(int level, void (*f)(void)) {
    v_target = (ureg)f;
    v_level = (ureg)level;
    run_in(1, (void (*)(void))hs_to_v);
}

/* -- the F state in V ------------------------------------------------------ */

static void in_vs_fp(void) {
    X(".word 0xf0000053");         /* fmv.w.x f0, zero */
    X(".word 0x00302573");         /* csrr a0, fcsr */
    got[0] = CSRR(sstatus);
}

static void fp(void) {
    /* The guest's FS off, HS's on: illegal. */
    CSRS(mstatus, FS_INITIAL);
    CSRC(vsstatus, FS_MASK);
    run_v(1, in_vs_fp);
    reportr(NAME, "fs: vs off, sstatus", got[0]);
    /* Both on: it runs, and both are Dirty. */
    CSRS(vsstatus, FS_INITIAL);
    run_v(1, in_vs_fp);
    reportr(NAME, "fs: both, sstatus", got[0]);
    reportr(NAME, "fs: vsstatus", CSRR(vsstatus));
    reportr(NAME, "fs: mstatus", CSRR(mstatus));
    /* HS's off, the guest's on: illegal again. */
    CSRC(mstatus, FS_MASK);
    CSRC(vsstatus, FS_MASK);
    CSRS(vsstatus, FS_INITIAL);
    run_v(1, in_vs_fp);
    reportr(NAME, "fs: hs off, sstatus", got[0]);
    reportr(NAME, "fs: mstatus", CSRR(mstatus));
    CSRC(vsstatus, FS_MASK);
}

/* -- WFI in VS, M's timer ---------------------------------------------------- */

static void in_vs_wfi(void) {
    X("wfi");
    got[1] = CSRR(time);
}

static void wfi(void) {
    CSRW(mcounteren, ~0ul);
    CSRW(hcounteren, ~0ul);
    u64 due = CLINT_MTIME + 2000;
    CLINT_MTIMECMP = due;
    CSRS(mie, 1ul << 7);
    run_v(1, in_vs_wfi);
    reportr(NAME, "woken at mtimecmp", got[1] >= due);
    reportr(NAME, "mie", CSRR(mie));
}

/* -- delegation: VS's ECALL to HS, VU's to VS ------------------------------ */

__attribute__((used)) void in_vu(void) {
    X("ecall");                    /* to VS (hedeleg 8) */
    got[2] = 0x77;
    X(".word 0");                  /* M-mode ends the delegation */
}

/* In VS: down to VU at in_vu, by SRET with SPP = 0 -- the guest's own. */
__asm__(
    ".globl vs_to_vu\n"
    "vs_to_vu:\n"
    "  la t0, in_vu\n  csrw sepc, t0\n"
    "  li t0, 0x100\n  csrc sstatus, t0\n"
    "  sret\n");
extern char vs_to_vu[];

static void in_vs_ecall(void) {
    X("ecall");                    /* cause 10: to HS (medeleg 10) */
    got[3] = 0x55;
    X(".word 0");
}

static void deleg(void) {
    CSRW(stvec, (ureg)hs_vec);
    CSRW(vstvec, (ureg)vs_vec);
    CSRW(medeleg, 1ul << 10);
    run_v(1, in_vs_ecall);
    reportr(NAME, "hs: scause", hs_rec[0]);
    reportr(NAME, "hs: hstatus", hs_rec[2]);
    reportr(NAME, "vs went on", got[3]);
    /* VS to VU by its SRET; VU's ECALL to VS (it returns past it, in VU). */
    CSRW(medeleg, 1ul << 8);
    CSRW(hedeleg, 1ul << 8);
    run_v(1, (void (*)(void))vs_to_vu);
    reportr(NAME, "vs: scause", vs_rec[0]);
    reportr(NAME, "vs: sstatus", vs_rec[2]);
    reportr(NAME, "vu went on", got[2]);
}

/* -- the guest's own software interrupt ------------------------------------- */

static void in_vs_ssi(void) {
    CSRS(sie, 2);
    CSRS(sstatus, 2);
    CSRS(sip, 2);                  /* VSSIP */
    for (volatile int i = 0; i < 4; i++) { }
    got[4] = CSRR(sip);
}

static void ssi(void) {
    CSRW(vstvec, (ureg)vs_vec);
    CSRW(hideleg, 0x4);
    CSRW(mideleg, 0x222);
    vs_rec[0] = 0;
    run_v(1, in_vs_ssi);
    reportr(NAME, "ssi: vs cause", vs_rec[0]);
    reportr(NAME, "ssi: sip after", got[4]);
    reportr(NAME, "ssi: mip", CSRR(mip));
    CSRW(hideleg, 0);
    CSRW(mideleg, 0);
    CSRC(mie, 0x4);
}

/* -- Sv48x4 ------------------------------------------------------------------ */

#define PTE_V 0x01ull
#define RW (0x02ull | 0x04ull)
#define PTE_U 0x10ull
#define AD 0xc0ull
#define LEAF(pa, f) ((((u64)(pa) >> 12) << 10) | (f) | PTE_V)
#define PTR(pa) ((((u64)(pa) >> 12) << 10) | PTE_V)
static u64 g4_root[2048] __attribute__((aligned(16384)));
static u64 g4_l2[512] __attribute__((aligned(4096)));
static u8 page[4096] __attribute__((aligned(4096)));

static u64 hlvd(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nhlv.d %0, (%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }

static void in_hs_sv48(void) {
    got[5] = hlvd((ureg)page + 8);                    /* GPA = PA: root index 0 */
    got[6] = hlvd(0x3000000000000ul + (ureg)page + 16);  /* root index 1536 */
    got[7] = hlvd(0x4000000000000ul);                 /* past 2^50: 21 */
}

static void sv48(void) {
    for (int j = 0; j < 4096; j += 8) *(volatile u64 *)&page[j] = 0xa5a5000000000000ull | j;
    /* GPA 0: a 512 GiB entry -> l2, whose gigabyte 2 is 0x80000000's. */
    g4_root[0] = PTR(g4_l2);
    g4_l2[2] = LEAF(0x80000000ul, PTE_U | RW | AD);
    g4_l2[0] = LEAF(0, PTE_U | RW | AD);
    /* GPA 0x3000000000000 (index 1536): the same l2. */
    g4_root[1536] = PTR(g4_l2);
    CSRW(hgatp, 9ul << 60 | (ureg)g4_root >> 12);
    CSRW(vsatp, 0);
    __asm__ volatile("hfence.gvma" ::: "memory");
    reportr(NAME, "hgatp", CSRR(hgatp));
    CSRS(hstatus, 1ul << 8);
    run_in(1, in_hs_sv48);
    for (int i = 5; i < 8; i++) reportr(NAME, "sv48x4 hlv", got[i]);
    CSRW(hgatp, 0);
}

int main(void) {
    pmp_open();
    fp();
    wfi();
    deleg();
    ssi();
    sv48();
    report(NAME, "traps", n_traps);
    return 0;
}
