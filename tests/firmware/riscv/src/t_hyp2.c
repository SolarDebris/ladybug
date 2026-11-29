/* t_hyp2 (PLAN.md M24 RVF-4): two-stage translation on QEMU's rv64 hart
 * with h=on. The G stage is Sv39x4 (hgatp; a 16 KiB root whose index is two
 * bits wider), the guest's VS stage Sv39 (vsatp) with its tables in guest-
 * physical memory, read through the G stage. HLV/HLVX/HSV from HS and M at
 * hstatus.SPVP: a guest page reached through an aliasing GPA; the guest-
 * page faults (21 load, 23 store) with mtval the VA, mtval2 the GPA >> 2
 * and mtinst the transformed instruction; the VS-stage page faults; SPVP
 * and vsstatus.SUM, vsstatus.MXR and HS's MXR on X-only pages, HLVX on
 * one; a G-stage page without U; the walk setting A in a VS PTE (outside
 * V) and in G PTEs; a VS table the G stage does not map (mtinst 0x3000,
 * mtval2 the PTE's GPA); a GPA past the G stage's 41 bits; the widened root
 * index; an HLV straddling into a page that faults. Then the guest running:
 * VS loads, stores and fetches through both stages, the guest-page faults
 * (20 fetch, 21, 23), a clear A or D in a VS PTE a page fault in V (no
 * ADUE), a compressed load's transformed instruction, SFENCE.VMA in VS,
 * MPRV with MPV in M-mode after a trap from VS, VU on a U page; and a guest-
 * page fault delegated to HS (scause, stval, htval, htinst, hstatus's GVA,
 * SPV, SPVP). Traps not delegated print in M-mode. */
#include "common.h"

#define NAME "t_hyp2"
#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")
#define CSRR(c) ({ ureg v_; __asm__ volatile("csrr %0, " #c : "=r"(v_) :: "memory"); v_; })
#define CSRW(c, v) __asm__ volatile("csrw " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRS(c, v) __asm__ volatile("csrs " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRC(c, v) __asm__ volatile("csrc " #c ", %0" :: "r"((ureg)(v)) : "memory")

#define PTE_V 0x01ull
#define PTE_R 0x02ull
#define PTE_W 0x04ull
#define PTE_X 0x08ull
#define PTE_U 0x10ull
#define PTE_A 0x40ull
#define PTE_D 0x80ull
#define AD (PTE_A | PTE_D)
#define RWX (PTE_R | PTE_W | PTE_X)
#define LEAF(pa, f) ((((u64)(pa) >> 12) << 10) | (f) | PTE_V)
#define PTR(pa) ((((u64)(pa) >> 12) << 10) | PTE_V)

#define HS_SPV (1ul << 7)
#define HS_SPVP (1ul << 8)

/* The G stage: GPA 0x0-0x3fffffff (the UART) and 0x80000000's gigabyte
 * through 2M pages (the first through 4K ones), identity, U RWX; GPA
 * 0x1_0000_0000 + k*4K -> the test pages, with their own permissions;
 * GPA 0x80_0000_0000 (root index 512) a gigapage onto RAM. */
static u64 g_root[2048] __attribute__((aligned(16384)));
static u64 g_l1[512] __attribute__((aligned(4096)));
static u64 g_l0[512] __attribute__((aligned(4096)));
static u64 g_l1b[512] __attribute__((aligned(4096)));
static u64 g_l0b[512] __attribute__((aligned(4096)));
/* The guest's: VA 0x80000000's gigabyte identity (S, RWX); VA 0x40000000 +
 * k*4K -> GPA 0x1_0000_0000 + k*4K and others. vs_root_u has the gigabyte
 * as U pages, for VU. */
static u64 vs_root[512] __attribute__((aligned(4096)));
static u64 vs_root_u[512] __attribute__((aligned(4096)));
static u64 vs_l1[512] __attribute__((aligned(4096)));
static u64 vs_l0[512] __attribute__((aligned(4096)));
static u8 pg[8][4096] __attribute__((aligned(4096)));
/* A page whose code the guest runs from VA 0x40007000. */
static u32 code_pg[1024] __attribute__((aligned(4096)));

#define GALIAS 0x100000000ul
#define VA 0x40000000ul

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
    reportr(NAME, "mtval2", CSRR(mtval2));
    reportr(NAME, "mtinst", CSRR(mtinst));
    report(NAME, "mpv.gva.mpp", (u32)((st >> 38) & 3) << 4 | (u32)((st >> 11) & 3));
    if (cause == 10) {
        /* The guest's ECALL: an M-mode load as it would make one (MPRV with
         * MPV and MPP = S), and the same through the alias. */
        u64 v, w;
        __asm__ volatile("li t0, 1 << 17\n\tcsrs mstatus, t0\n\t"
                         "ld %0, 0(%2)\n\tld %1, 0(%3)\n\t"
                         "csrc mstatus, t0" : "=&r"(v), "=&r"(w) : "r"(VA), "r"(VA + 0x1000) : "t0", "memory");
        reportr(NAME, "mprv+mpv", v);
        reportr(NAME, "mprv+mpv 2", w);
    }
    if (cause == 20 || cause == 12) return got[15];     /* a fetch: back to where it was called */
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
    /* An HS vector for a delegated guest fault: records scause, stval,
     * htval, htinst and hstatus in hs_rec, resumes past it. */
    ".balign 4\n"
    ".globl hs_vec\n"
    "hs_vec:\n"
    "  csrw sscratch, t0\n  la t0, hs_rec\n  sd t1, 48(t0)\n"
    "  csrr t1, scause\n  sd t1, 0(t0)\n  csrr t1, stval\n  sd t1, 8(t0)\n"
    "  csrr t1, htval\n  sd t1, 16(t0)\n  csrr t1, htinst\n  sd t1, 24(t0)\n"
    "  csrr t1, hstatus\n  sd t1, 32(t0)\n"
    "  csrr t1, sepc\n  addi t1, t1, 4\n  csrw sepc, t1\n"
    "  ld t1, 48(t0)\n  csrr t0, sscratch\n  sret\n");
extern char hs_to_v[], hs_vec[];
volatile ureg hs_rec[8];

static void run_v(int level, void (*f)(void)) {
    v_target = (ureg)f;
    v_level = (ureg)level;
    run_in(1, (void (*)(void))hs_to_v);
}

static void fence(void) { __asm__ volatile("sfence.vma\n\thfence.gvma\n\thfence.vvma" ::: "memory"); }

static void tables(void) {
    for (int i = 0; i < 512; i++) {
        g_l0[i] = LEAF(0x80000000ul + i * 0x1000ul, PTE_U | RWX | AD);
        g_l1[i] = LEAF(0x80000000ul + i * 0x200000ul, PTE_U | RWX | AD);
    }
    g_l1[0] = PTR(g_l0);
    g_root[0] = LEAF(0, PTE_U | PTE_R | PTE_W | AD);
    g_root[2] = PTR(g_l1);
    g_root[4] = PTR(g_l1b);
    g_root[512] = LEAF(0x80000000ul, PTE_U | RWX | AD);
    g_l1b[0] = PTR(g_l0b);
    /* GPA 0x1_0000_0000 + k*4K: */
    g_l0b[0] = LEAF(pg[0], PTE_U | PTE_R | PTE_W | AD);      /* fine */
    g_l0b[1] = LEAF(pg[1], PTE_U | PTE_R | PTE_W | AD);
    g_l0b[2] = LEAF(pg[2], PTE_U | PTE_R | PTE_A);           /* read-only */
    g_l0b[3] = 0;                                            /* nothing */
    g_l0b[4] = LEAF(pg[4], PTE_R | PTE_W | AD);              /* no U */
    g_l0b[5] = LEAF(pg[5], PTE_U | PTE_X | AD);              /* X only */
    g_l0b[6] = LEAF(pg[6], PTE_U | PTE_R | PTE_W);           /* A, D clear */
    g_l0b[7] = LEAF(code_pg, PTE_U | PTE_R | PTE_X | AD);    /* code */
    g_l0b[8] = LEAF(pg[7], PTE_U | PTE_R | PTE_W | AD);
    /* The guest: */
    vs_root[2] = LEAF(0x80000000ul, RWX | AD);
    vs_root[1] = PTR(vs_l1);
    vs_root_u[2] = LEAF(0x80000000ul, PTE_U | RWX | AD);
    vs_root_u[1] = PTR(vs_l1);
    vs_l1[0] = PTR(vs_l0);
    for (int k = 0; k < 9; k++) vs_l0[k] = LEAF(GALIAS + k * 0x1000ul, PTE_R | PTE_W | AD);
    vs_l0[5] = LEAF(GALIAS + 5 * 0x1000ul, PTE_X | PTE_A);  /* VS: X only */
    vs_l0[7] = LEAF(GALIAS + 7 * 0x1000ul, PTE_R | PTE_X | PTE_A);
    vs_l0[9] = 0;                                            /* VS: nothing */
    vs_l0[10] = LEAF(GALIAS, PTE_U | PTE_R | PTE_W | AD);    /* a U page */
    vs_l0[11] = LEAF(pg[3], PTE_R | PTE_W);                  /* A, D clear (GPA = PA) */
    vs_l0[12] = LEAF(0x8000000000ul + ((ureg)pg[1] - 0x80000000ul), PTE_R | PTE_W | AD); /* root index 512 */
    vs_l0[13] = LEAF(0x20000000000ul, PTE_R | PTE_W | AD);   /* past 41 bits */
    vs_l0[14] = LEAF(GALIAS + 3 * 0x1000ul, RWX | AD);       /* code at a GPA G lacks */
    vs_l0[15] = LEAF(GALIAS + 1 * 0x1000ul, PTE_R | PTE_W | AD);
    vs_l0[17] = LEAF(pg[3], PTE_R | PTE_W);                  /* A, D clear: for V */
    vs_l0[18] = LEAF(pg[3], PTE_R | PTE_W | PTE_A);          /* D clear: for V */
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4096; j += 8) *(volatile u64 *)&pg[i][j] = 0x1000000000000000ull * (i + 1) + j;
    CSRW(hgatp, 8ul << 60 | 5ul << 44 | (ureg)g_root >> 12);
    CSRW(vsatp, 8ul << 60 | 7ul << 44 | (ureg)vs_root >> 12);
    fence();
}

/* -- HLV/HSV from HS ------------------------------------------------------- */

static u64 hlvd(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nhlv.d %0, (%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }
static u64 hlvwu(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nhlv.wu %0, (%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }
static u64 hlvb(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nhlv.b %0, (%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }
static u64 hlvxwu(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nhlvx.wu %0, (%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }
static inline u64 ldx(ureg a) { u64 v = 0x5a5a; __asm__ volatile(".option push\n.option norvc\nld %0, 0(%1)\n.option pop" : "+r"(v) : "r"(a) : "memory"); return v; }
static inline void sdx(ureg a, u64 v) { __asm__ volatile(".option push\n.option norvc\nsd %0, 0(%1)\n.option pop" :: "r"(v), "r"(a) : "memory"); }
static void hsvd(ureg a, u64 v) { __asm__ volatile(".option push\n.option norvc\nhsv.d %0, (%1)\n.option pop" :: "r"(v), "r"(a) : "memory"); }

static void in_hs_hlv(void) {
    got[0] = hlvd(VA + 8);                 /* pg[0] through the alias */
    hsvd(VA + 0x1000 + 16, 0xfeedface);    /* pg[1] */
    got[1] = hlvd(VA + 0x2000);            /* G read-only: a load is fine */
    hsvd(VA + 0x2000, 1);                  /* ... a store: 23 */
    got[2] = hlvd(VA + 0x3000);            /* G nothing: 21 */
    got[3] = hlvd(VA + 0x4000);            /* G without U: 21 */
    got[4] = hlvd(VA + 0x9000);            /* VS nothing: 13 */
    got[5] = hlvd(VA + 0x5000);            /* VS X only, no MXR: 13 */
    got[6] = hlvxwu(VA + 0x5000);          /* HLVX: fine */
    CSRS(vsstatus, 1ul << 19);             /* the guest's MXR: VS fine, G X-only: 21 */
    got[7] = hlvd(VA + 0x5000);
    CSRS(sstatus, 1ul << 19);              /* HS's MXR: the G stage too */
    got[8] = hlvd(VA + 0x5000);
    CSRC(sstatus, 1ul << 19);
    CSRC(vsstatus, 1ul << 19);
    got[9] = hlvb(VA + 0xa000 + 1);        /* a U page at SPVP = S, no SUM: 13 */
    CSRS(vsstatus, 1ul << 18);
    got[10] = hlvb(VA + 0xa000 + 2);       /* ... with SUM */
    CSRC(vsstatus, 1ul << 18);
    CSRC(hstatus, HS_SPVP);                /* SPVP = U: an S page faults (13) */
    got[11] = hlvd(VA);
    got[12] = hlvd(VA + 0xa000);           /* the U page: fine */
    CSRS(hstatus, HS_SPVP);
    got[13] = hlvwu(VA + 0xb000 + 4);      /* VS A clear: set by the walk (not V) */
    got[14] = hlvd(VA + 0xc000 + 24);      /* root index 512 */
    got[15] = hlvd(VA + 0xd000);           /* GPA past 41 bits: 21 */
    /* A straddle into a page whose GPA the G stage lacks: 21 at the page. */
    got[0] ^= hlvd(VA + 0xf000 - 4 + 0x1000 * 0);
}

static void hlv_hs(void) {
    CSRS(hstatus, HS_SPVP);
    run_in(1, in_hs_hlv);
    for (int i = 0; i < 16; i++) reportr(NAME, "hlv", got[i]);
    reportr(NAME, "pg1 after hsv", *(volatile u64 *)&pg[1][16]);
    reportr(NAME, "vs pte A", vs_l0[11]);
}

static void in_hs_straddle(void) {
    got[0] = hlvd(VA + 0xf000 - 4);        /* the next page: VS 0xf000 -> GPA 1+3 = nothing */
    vs_l0[16] = LEAF(GALIAS + 3 * 0x1000ul, PTE_R | AD);
    got[1] = hlvd(VA + 0x10000 - 2);       /* page 16 maps the missing GPA too */
}

static void hlv_more(void) {
    /* The guest's root at a GPA the G stage does not map: indirect. */
    CSRW(vsatp, 8ul << 60 | (GALIAS + 0x3000) >> 12);
    run_in(1, in_hs_straddle);
    CSRW(vsatp, 8ul << 60 | 7ul << 44 | (ureg)vs_root >> 12);
    vs_l0[16] = 0;
    fence();
    run_in(1, in_hs_straddle);
    reportr(NAME, "straddle", got[0]);
    reportr(NAME, "straddle 2", got[1]);
    vs_l0[16] = 0;
    fence();
    /* From M-mode too (HLV is always M's). */
    got[2] = hlvd(VA + 0x1000 + 16);
    reportr(NAME, "m hlv", got[2]);
}

/* -- the guest running ------------------------------------------------------- */

static void in_vs(void) {
    got[0] = *(volatile u64 *)(VA + 0x20);                 /* pg[0] */
    *(volatile u64 *)(VA + 0x1000 + 0x28) = 0xabcdef;      /* pg[1] */
    sdx(VA + 0x2000 + 8, 0);                               /* 23 */
    got[1] = ldx(VA + 0x3000);                             /* 21 */
    got[2] = ldx(VA + 0x9000);                             /* 13 */
    got[3] = ldx(VA + 0x11000);                            /* A clear in V: 13 */
    sdx(VA + 0x12000, 3);                                  /* D clear in V: 15 */
    got[4] = *(volatile u64 *)(VA + 0x6000);               /* G A clear: the walk sets it */
    *(volatile u64 *)(VA + 0x6000 + 8) = 7;                /* ... and D */
    got[5] = *(volatile u64 *)(VA + 0xc000 + 0x30);
    /* A compressed load that faults: its transformed instruction. */
    __asm__ volatile(".option push\n.option rvc\nmv a5, %1\nc.ld a4, 8(a5)\nmv %0, a4\n.option pop"
                     : "=r"(got[6]) : "r"(VA + 0x3000) : "a4", "a5", "memory");
    /* A misaligned store into the G read-only page (QEMU's virt does it). */
    __asm__ volatile(".option push\n.option norvc\nsw zero, 3(%0)\n.option pop" :: "r"(VA + 0x2000) : "memory");
    /* Code at VA 0x40007000: it runs; then 0x40003000 (G: nothing) faults. */
    __asm__ volatile("la t0, 1f\n\tla t1, got\n\tsd t0, 120(t1)\n\tli t0, 0x40007000\n\tjalr ra, 0(t0)\n1:\n\t"
                     "la t1, got\n\tsd a0, 56(t1)" ::: "t0", "t1", "ra", "a0", "memory");
    __asm__ volatile("la t0, 1f\n\tla t1, got\n\tsd t0, 120(t1)\n\tli t0, 0x4000e000\n\tjalr ra, 0(t0)\n1:" ::: "t0", "t1", "ra", "a0", "memory");
    /* SFENCE.VMA after the guest remaps a page. */
    got[8] = *(volatile u64 *)(VA + 0x8000);
    vs_l0[8] = LEAF(GALIAS, PTE_R | PTE_W | AD);
    __asm__ volatile("sfence.vma" ::: "memory");
    got[9] = *(volatile u64 *)(VA + 0x8000);
    vs_l0[8] = LEAF(GALIAS + 8 * 0x1000ul, PTE_R | PTE_W | AD);
    __asm__ volatile("sfence.vma" ::: "memory");
    X("ecall");                                            /* MPRV + MPV in M */
}

static void in_vu(void) {
    got[10] = *(volatile u64 *)(VA + 0xa000 + 0x40);       /* the U page */
    got[11] = ldx(VA + 0x40);                              /* an S page: 13 */
}

static void in_vs_deleg(void) {
    got[12] = ldx(VA + 0x3000 + 0x48);                     /* 21, to HS */
}

static void guest(void) {
    /* The code page: li a0, 0x77; ret. */
    code_pg[0] = 0x07700513;
    code_pg[1] = 0x00008067;
    fence();
    run_v(1, in_vs);
    for (int i = 0; i < 10; i++) reportr(NAME, "vs", got[i]);
    reportr(NAME, "g pte A/D", g_l0b[6]);
    reportr(NAME, "pg1 after vs", *(volatile u64 *)&pg[1][0x28]);
    CSRW(vsatp, 8ul << 60 | 7ul << 44 | (ureg)vs_root_u >> 12);
    fence();
    run_v(0, in_vu);
    reportr(NAME, "vu", got[10]);
    reportr(NAME, "vu 2", got[11]);
    CSRW(vsatp, 8ul << 60 | 7ul << 44 | (ureg)vs_root >> 12);
    fence();
    /* A guest-page fault for HS. */
    CSRW(stvec, (ureg)hs_vec);
    CSRW(medeleg, 1ul << 21);
    run_v(1, in_vs_deleg);
    CSRW(medeleg, 0);
    for (int i = 0; i < 5; i++) reportr(NAME, "hs saw", hs_rec[i]);
    reportr(NAME, "vs got", got[12]);
}

int main(void) {
    pmp_open();
    tables();
    hlv_hs();
    hlv_more();
    guest();
    report(NAME, "traps", n_traps);
    return 0;
}
