/* t_sv39 (and, built with SV48, t_sv48): RV64's translation as QEMU's virt
 * hart does it -- t_sv32's cases at Sv39, three levels of 512 8-byte PTEs:
 * gigapages and 4K pages through 2M tables; loads, stores and fetches in S-
 * and U-mode; the page faults (V clear, W without R, a U page from S
 * without SUM or fetched, a supervisor page from U, R without MXR on an
 * X-only page, misaligned giga- and megapages, a pointer at level 0,
 * nothing mapped) with mtval the address; a PTE PMP keeps S from reading
 * (an access fault); the A/D updates; SFENCE.VMA after a data and a code
 * page are retargeted; two ASIDs and roots; MPRV through MPP = S; a 32-bit
 * instruction straddling into an unmapped page. And what is RV64's own:
 * the canonical-address check (a VA whose high bits are not copies of bit
 * 38 faults; a high canonical one translates), the reserved PTE bits (N,
 * PBMT and bits 60-54: this hart has neither Svnapot nor Svpbmt), A or U in
 * a pointer PTE, satp's MODE (a mode the hart lacks leaves satp as it was)
 * and its 16-bit ASID. Sv48 adds a level above (the same tables under its
 * entry 0), a terapage, a misaligned one, and its own canonical check.
 * Faults are taken in M-mode, which prints; S and U only touch memory. */
#include "common.h"

#ifdef SV48
#define NAME "t_sv48"
#define MODE 9ull
#else
#define NAME "t_sv39"
#define MODE 8ull
#endif

#define PTE_V 0x01ull
#define PTE_R 0x02ull
#define PTE_W 0x04ull
#define PTE_X 0x08ull
#define PTE_U 0x10ull
#define PTE_A 0x40ull
#define PTE_D 0x80ull
#define RWX (PTE_R | PTE_W | PTE_X)
#define LEAF(pa, f) ((((u64)(pa) >> 12) << 10) | (f) | PTE_V)
#define PTR(pa) ((((u64)(pa) >> 12) << 10) | PTE_V)

static u64 root_s[512] __attribute__((aligned(4096)));   /* S's view (Sv39's root) */
static u64 root_u[512] __attribute__((aligned(4096)));   /* U's: code U */
static u64 l1[512] __attribute__((aligned(4096)));       /* 0x40000000-0x7fffffff */
static u64 l0[512] __attribute__((aligned(4096)));       /* 0x40000000-0x401fffff */
static u64 l0_denied[512] __attribute__((aligned(4096)));/* PMP keeps S from it */
#ifdef SV48
static u64 top_s[512] __attribute__((aligned(4096)));    /* Sv48's roots */
static u64 top_u[512] __attribute__((aligned(4096)));
#endif
static u8 pages[8][4096] __attribute__((aligned(4096)));
static u8 xpage[2][4096] __attribute__((aligned(4096)));
static u8 cpage[4096] __attribute__((aligned(4096)));

#define VA 0x40000000ul
volatile ureg fetch_ret;
static volatile ureg target;
static volatile u32 n_faults;
volatile u64 got;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    n_faults++;
    reportr(NAME, "mcause", cause);
    reportr(NAME, "mepc", epc);
    reportr(NAME, "mtval", tval);
    if (cause == 1 || cause == 12) return fetch_ret;
    return epc + insn_len(epc);
}

static void do_load(void) { got = *(volatile u32 *)target; }
static void do_load64(void) { got = *(volatile u64 *)target; }
static void do_store(void) { *(volatile u32 *)target = 0x5a5a0000u | (target & 0xffff); }
static void do_fetch(void) {
    __asm__ volatile("la t0, 1f\n\tla t1, fetch_ret\n\tsd t0, 0(t1)\n\t"
                     "li a0, 0x100\n\tld t1, %0\n\tjalr ra, 0(t1)\n1:\n\t"
                     "la t1, got\n\tsd a0, 0(t1)" :: "m"(target) : "t0", "t1", "ra", "a0", "memory");
}

static void satp_root(u64 *root, u64 asid) {
    u64 v = MODE << 60 | asid << 44 | (u64)root >> 12;
    __asm__ volatile("csrw satp, %0\n\tsfence.vma" :: "r"(v));
}

static void s_case(const char *what, void (*f)(void), ureg va) {
    target = va;
    got = 0xdeadbeefu;
    run_in(1, f);
    reportr(NAME, what, got);
}
static void u_case(const char *what, void (*f)(void), ureg va) {
    target = va;
    got = 0xdeadbeefu;
    run_in(0, f);
    reportr(NAME, what, got);
}

static u64 rd_satp(void) { u64 v; __asm__ volatile("csrr %0, satp" : "=r"(v)); return v; }

int main(void) {
    __asm__ volatile("csrw mie, zero");
    pmp_open();
    for (int p = 0; p < 8; p++)
        for (int i = 0; i < 4096; i += 4) *(u32 *)&pages[p][i] = 0x10000000u * p + i;
    /* An identity gigapage over RAM (code, data, stack): S's. */
    root_s[2] = LEAF(0x80000000ul, RWX | PTE_A | PTE_D);
    root_s[VA >> 30] = PTR(l1);
    root_s[3] = LEAF(0xc0200000ul, PTE_R | PTE_A);        /* misaligned gigapage */
    root_s[0x100] = PTR(l1);                              /* the top of the VA space */
    l1[0] = PTR(l0);
    l1[1] = PTR(l0_denied);                               /* 0x40200000 */
    l1[2] = LEAF(0x80001000ul, RWX | PTE_A | PTE_D);      /* misaligned megapage */
    l1[3] = PTR(l0);                                      /* 0x40600000: see l0[0x1ff] */
    l1[4] = PTR(l0) | PTE_A;                              /* 0x40800000: A in a pointer */
    l1[5] = PTR(l0) | PTE_U;                              /* 0x40a00000: U in a pointer */
    l1[6] = LEAF(0x80200000ul, PTE_R | PTE_A);            /* 0x40c00000: a megapage */
    /* U's: the same, but U pages (so run_in's code runs in U). */
    for (int i = 0; i < 512; i++) root_u[i] = root_s[i];
    root_u[2] = LEAF(0x80000000ul, RWX | PTE_U | PTE_A | PTE_D);
    l0[0] = LEAF(pages[0], PTE_R | PTE_W | PTE_A | PTE_D);
    l0[1] = LEAF(pages[1], PTE_R | PTE_A);
    l0[2] = LEAF(pages[2], PTE_R | PTE_W) & ~PTE_V;       /* not valid */
    l0[3] = LEAF(pages[3], PTE_W | PTE_A | PTE_D);        /* W without R */
    l0[4] = LEAF(pages[4], PTE_R | PTE_W | PTE_D);        /* A clear */
    l0[5] = LEAF(pages[5], PTE_R | PTE_W | PTE_A);        /* D clear */
    l0[6] = LEAF(pages[6], PTE_R | PTE_W | PTE_U | PTE_A | PTE_D);
    l0[7] = LEAF(xpage[0], PTE_X | PTE_A);                /* X only */
    l0[8] = LEAF(xpage[0], PTE_X | PTE_A | PTE_U);        /* X only, U */
    l0[9] = LEAF(xpage[0], RWX | PTE_A | PTE_D);          /* then 10 unmapped */
    l0[11] = LEAF(pages[1], PTE_R | PTE_A) | 1ull << 54;  /* reserved bit 54 */
    l0[12] = LEAF(pages[1], PTE_R | PTE_A) | 1ull << 60;  /* reserved bit 60 */
    l0[13] = LEAF(pages[1], PTE_R | PTE_A) | 1ull << 61;  /* PBMT */
    l0[14] = LEAF(pages[1], PTE_R | PTE_A) | 1ull << 63;  /* N */
    l0[15] = LEAF(pages[1], PTE_R | PTE_A) | 1ull << 53;  /* the PPN's top bit */
    l0[0x1ff] = PTR(l0);                                  /* a pointer at level 0 */
    l0_denied[0] = LEAF(pages[7], PTE_R | PTE_A);
    /* The code at the end of xpage[0]: a 32-bit ADDI straddling into the
     * next (unmapped) page; at the start, ADDI a0, a0, 1; RET. */
    *(u32 *)&xpage[0][0] = 0x00150513u;
    *(u16 *)&xpage[0][4] = 0x8082u;
    *(u16 *)&xpage[0][4094] = 0x0513u;
    *(u16 *)&xpage[1][0] = 0x0015u;
    *(u32 *)&cpage[0] = 0x00250513u;                      /* ADDI a0, a0, 2; RET */
    *(u16 *)&cpage[4] = 0x8082u;
    l0[0x10] = LEAF(xpage[0], PTE_R | PTE_X | PTE_A);
#ifdef SV48
    top_s[0] = PTR(root_s);
    top_s[1] = LEAF(0, RWX | PTE_A | PTE_D);              /* a terapage: VA 2^39 is PA 0 */
    top_s[2] = LEAF(0x80000000ul, PTE_R | PTE_A);         /* misaligned terapage */
    top_s[0x100] = PTR(root_s);                           /* the top of the VA space */
    for (int i = 0; i < 512; i++) top_u[i] = top_s[i];
    top_u[0] = PTR(root_u);
#define ROOT_S top_s
#define ROOT_U top_u
#else
#define ROOT_S root_s
#define ROOT_U root_u
#endif
    __asm__ volatile("fence.i");
    /* PMP: S may not read l0_denied. */
    __asm__ volatile("csrw pmpaddr0, %0\n\tcsrw pmpcfg0, %1" :: "r"(((ureg)l0_denied >> 2) | 0x1ff), "r"(0x18));
    /* satp: what MODE and ASID keep. */
    __asm__ volatile("csrw satp, %0" :: "r"(1ull << 60 | 0xffffull << 44 | 5));   /* MODE 1: kept out */
    reportr(NAME, "satp mode 1", rd_satp());
    __asm__ volatile("csrw satp, %0" :: "r"(10ull << 60 | 5));                    /* Sv57: absent */
    reportr(NAME, "satp sv57", rd_satp());
    __asm__ volatile("csrw satp, %0" :: "r"(MODE << 60 | 0xffffull << 44 | 0xfffffffffffull));
    reportr(NAME, "satp ones", rd_satp());
    __asm__ volatile("csrw satp, zero\n\tsfence.vma");
    satp_root(ROOT_S, 5);
    reportr(NAME, "satp", rd_satp() - ((ureg)ROOT_S >> 12));

    s_case("rw load", do_load, VA + 0x10);
    s_case("rw store", do_store, VA + 0x14);
    report(NAME, "stored", *(u32 *)&pages[0][0x14]);
    s_case("ro load", do_load, VA + 0x1004);
    s_case("ro store", do_store, VA + 0x1008);
    s_case("invalid", do_load, VA + 0x2000);
    s_case("w only", do_load, VA + 0x3000);
    s_case("a clear", do_load, VA + 0x4000);
    s_case("d clear load", do_load, VA + 0x5000);
    s_case("d clear store", do_store, VA + 0x5004);
    reportr(NAME, "pte a", l0[4]);
    reportr(NAME, "pte d", l0[5]);
    s_case("u page, no sum", do_load, VA + 0x6000);
    __asm__ volatile("li t0, 1 << 18\n\tcsrs mstatus, t0" ::: "t0");
    s_case("u page, sum", do_load, VA + 0x6004);
    s_case("u page fetch", do_fetch, VA + 0x8000);
    __asm__ volatile("li t0, 1 << 18\n\tcsrc mstatus, t0" ::: "t0");
    s_case("x only load", do_load, VA + 0x7000);
    __asm__ volatile("li t0, 1 << 19\n\tcsrs mstatus, t0" ::: "t0");
    s_case("x only, mxr", do_load, VA + 0x7000);
    __asm__ volatile("li t0, 1 << 19\n\tcsrc mstatus, t0" ::: "t0");
    s_case("x only fetch", do_fetch, VA + 0x7000);
    s_case("misaligned megapage", do_load, 0x40400000ul);
    s_case("misaligned gigapage", do_load, 0xc0000000ul);
    s_case("megapage", do_load, 0x40c00008ul);
    s_case("level 0 pointer", do_load, 0x40600000ul + 0x1ff000ul);
    s_case("a in a pointer", do_load, 0x40800010ul);
    s_case("u in a pointer", do_load, 0x40a00010ul);
    s_case("reserved 54", do_load, VA + 0xb000);
    s_case("reserved 60", do_load, VA + 0xc000);
    s_case("pbmt", do_load, VA + 0xd000);
    s_case("napot", do_load, VA + 0xe000);
    s_case("ppn top bit", do_load, VA + 0xf000);
    s_case("unmapped", do_load, 0x50000000ul);
    s_case("unmapped fetch", do_fetch, 0x50000000ul);
    s_case("straddle fetch", do_fetch, VA + 0x9ffe);
    s_case("pte pmp", do_load, 0x40200000ul);
    /* The canonical check, and the top of the space. */
#ifdef SV48
    s_case("sv39-high, canonical in sv48", do_load, 0x0000004040000010ul);
    s_case("non-canonical", do_load, 0x0000800000000000ul);
    s_case("non-canonical high", do_load, 0xff00000040000010ul);
    s_case("high canonical", do_load64, 0xffff800040000010ul);
    s_case("terapage", do_load64, 0x0000008080000000ul + 0x40);
    s_case("misaligned terapage", do_load, 0x0000010000000000ul);
#else
    s_case("non-canonical", do_load, 0x0000004000000000ul);
    s_case("non-canonical high", do_load, 0xffff000040000010ul);
    s_case("high canonical", do_load64, 0xffffffc040000010ul);
    s_case("high canonical fetch", do_fetch, 0xffffffc040000000ul + 0x10000);
#endif
    /* Retarget a page; after SFENCE.VMA the new one shows. */
    l0[0] = LEAF(pages[1], PTE_R | PTE_W | PTE_A | PTE_D);
    __asm__ volatile("sfence.vma");
    s_case("retargeted", do_load, VA + 0x10);
    l0[0] = LEAF(pages[0], PTE_R | PTE_W | PTE_A | PTE_D);
    __asm__ volatile("sfence.vma");
    /* Code: the same address, other code once remapped. */
    s_case("code", do_fetch, VA + 0x10000);
    l0[0x10] = LEAF(cpage, PTE_R | PTE_X | PTE_A);
    __asm__ volatile("sfence.vma");
    s_case("code remapped", do_fetch, VA + 0x10000);
    /* Another ASID, another root: U's. */
    satp_root(ROOT_U, 9);
    u_case("u: u page", do_load, VA + 0x6008);
    u_case("u: s page", do_load, VA + 0x10);
    u_case("u: x only u fetch", do_fetch, VA + 0x8000);
    satp_root(ROOT_S, 5);
    /* MPRV: M-mode loads and stores as S. */
    {
        ureg v1, v2;
        __asm__ volatile("li t0, 3 << 11\n\tcsrc mstatus, t0\n\tli t0, (1 << 11) | (1 << 17)\n\tcsrs mstatus, t0\n\t"
                         "lw %0, 0x20(%2)\n\t"
                         "lw %1, 0(%3)\n\t"
                         "li t0, 1 << 17\n\tcsrc mstatus, t0\n\tli t0, 3 << 11\n\tcsrs mstatus, t0"
                         : "=&r"(v1), "=&r"(v2) : "r"(VA), "r"(VA + 0x2000) : "t0", "memory");
        reportr(NAME, "mprv load", v1);
    }
    __asm__ volatile("csrw satp, zero\n\tsfence.vma");
    report(NAME, "faults", n_faults);
    return 0;
}
