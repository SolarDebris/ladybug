/* t_sv32: Sv32 translation as QEMU's virt hart does it (neither Svade nor
 * Svadu: the walk sets A, and D for a store, in the PTE): 4M superpages
 * and 4K pages through a level-0 table; loads, stores and fetches in S-
 * and U-mode; the page faults (V clear, W without R, a U page from S
 * without SUM or fetched, a
 * supervisor page from U, R without MXR on an X-only page, a misaligned
 * superpage, a pointer at level 0, nothing mapped) with mtval the address;
 * a PTE that PMP keeps S from reading (an access fault); SFENCE.VMA after
 * a PTE changes, for data and for code at the same address; ASIDs in satp; MPRV from M-mode through MPP = S; and a
 * 32-bit instruction whose second half is on an unmapped page. Faults are
 * taken in M-mode, which prints; S and U only touch memory. */
#include "common.h"

#define PTE_V 0x01u
#define PTE_R 0x02u
#define PTE_W 0x04u
#define PTE_X 0x08u
#define PTE_U 0x10u
#define PTE_A 0x40u
#define PTE_D 0x80u
#define RWX (PTE_R | PTE_W | PTE_X)
#define LEAF(pa, f) ((((u32)(pa) >> 12) << 10) | (f) | PTE_V)
#define PTR(pa) ((((u32)(pa) >> 12) << 10) | PTE_V)

static u32 root_s[1024] __attribute__((aligned(4096)));   /* S's view */
static u32 root_u[1024] __attribute__((aligned(4096)));   /* U's: code U */
static u32 l0[1024] __attribute__((aligned(4096)));       /* 0x40000000-0x403fffff */
static u32 l0_denied[1024] __attribute__((aligned(4096)));/* PMP keeps S from it */
static u8 pages[8][4096] __attribute__((aligned(4096)));
static u8 xpage[2][4096] __attribute__((aligned(4096)));
static u8 cpage[4096] __attribute__((aligned(4096)));

#define VA 0x40000000u
volatile u32 fetch_ret;
static volatile u32 target, n_faults;
volatile u32 got;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg resume;
    if (lower_return(cause, epc, &resume)) return resume;
    n_faults++;
    report("t_sv32", "mcause", cause);
    report("t_sv32", "mepc", epc);
    report("t_sv32", "mtval", tval);
    if (cause == 1 || cause == 12) return fetch_ret;
    return epc + insn_len(epc);
}

static void do_load(void) { got = *(volatile u32 *)target; }
static void do_store(void) { *(volatile u32 *)target = 0x5a5a0000u | (target & 0xffff); }
static void do_fetch(void) {
    __asm__ volatile("la t0, 1f\n\tla t1, fetch_ret\n\tsw t0, 0(t1)\n\t"
                     "li a0, 0x100\n\tlw t1, %0\n\tjalr ra, 0(t1)\n1:\n\t"
                     "la t1, got\n\tsw a0, 0(t1)" :: "m"(target) : "t0", "t1", "ra", "a0", "memory");
}

static void satp_root(u32 *root, u32 asid) {
    u32 v = 0x80000000u | (asid << 22) | ((u32)root >> 12);
    __asm__ volatile("csrw satp, %0\n\tsfence.vma" :: "r"(v));
}

static void s_case(const char *what, void (*f)(void), u32 va) {
    target = va;
    got = 0xdeadbeefu;
    run_in(1, f);
    report("t_sv32", what, got);
}
static void u_case(const char *what, void (*f)(void), u32 va) {
    target = va;
    got = 0xdeadbeefu;
    run_in(0, f);
    report("t_sv32", what, got);
}

int main(void) {
    __asm__ volatile("csrw mie, zero");
    pmp_open();
    for (int p = 0; p < 8; p++)
        for (int i = 0; i < 4096; i += 4) *(u32 *)&pages[p][i] = 0x10000000u * p + i;
    /* Identity superpages over RAM's first 8M (code, data, stack): S's. */
    root_s[0x200] = LEAF(0x80000000u, RWX | PTE_A | PTE_D);
    root_s[0x201] = LEAF(0x80400000u, RWX | PTE_A | PTE_D);
    root_s[VA >> 22] = PTR(l0);
    root_s[0x101] = PTR(l0_denied);                      /* 0x40400000 */
    root_s[0x102] = LEAF(0x80001000u, RWX | PTE_A | PTE_D); /* misaligned superpage */
    root_s[0x103] = PTR(l0);                             /* 0x40c00000: see l0[0x3ff] */
    /* U's: the same, but U pages (so run_in's code runs in U). */
    for (int i = 0; i < 1024; i++) root_u[i] = root_s[i];
    root_u[0x200] = LEAF(0x80000000u, RWX | PTE_U | PTE_A | PTE_D);
    root_u[0x201] = LEAF(0x80400000u, RWX | PTE_U | PTE_A | PTE_D);
    l0[0] = LEAF(pages[0], PTE_R | PTE_W | PTE_A | PTE_D);
    l0[1] = LEAF(pages[1], PTE_R | PTE_A);
    l0[2] = LEAF(pages[2], PTE_R | PTE_W) & ~PTE_V;     /* not valid */
    l0[3] = LEAF(pages[3], PTE_W | PTE_A | PTE_D);       /* W without R */
    l0[4] = LEAF(pages[4], PTE_R | PTE_W | PTE_D);       /* A clear */
    l0[5] = LEAF(pages[5], PTE_R | PTE_W | PTE_A);       /* D clear */
    l0[6] = LEAF(pages[6], PTE_R | PTE_W | PTE_U | PTE_A | PTE_D);
    l0[7] = LEAF(xpage[0], PTE_X | PTE_A);               /* X only */
    l0[8] = LEAF(xpage[0], PTE_X | PTE_A | PTE_U);       /* X only, U */
    l0[9] = LEAF(xpage[0], RWX | PTE_A | PTE_D);         /* then 10 unmapped */
    l0[0x3ff] = PTR(l0);                                 /* a pointer at level 0 */
    l0_denied[0] = LEAF(pages[7], PTE_R | PTE_A);
    /* The code at the end of xpage[0]: a 32-bit ADDI straddling into the
     * next (unmapped) page; at the start, ADDI a0, a0, 1; RET. */
    *(u32 *)&xpage[0][0] = 0x00150513u;
    *(u16 *)&xpage[0][4] = 0x8082u;
    *(u16 *)&xpage[0][4094] = 0x0513u;
    *(u16 *)&xpage[1][0] = 0x0015u;
    *(u32 *)&cpage[0] = 0x00250513u;                     /* ADDI a0, a0, 2; RET */
    *(u16 *)&cpage[4] = 0x8082u;
    l0[0x10] = LEAF(xpage[0], PTE_R | PTE_X | PTE_A);
    __asm__ volatile("fence.i");
    /* PMP: S may not read l0_denied. */
    __asm__ volatile("csrw pmpaddr0, %0\n\tcsrw pmpcfg0, %1" :: "r"(((u32)l0_denied >> 2) | 0x1ff), "r"(0x18));
    satp_root(root_s, 5);
    u32 satp; __asm__ volatile("csrr %0, satp" : "=r"(satp));
    report("t_sv32", "satp", satp - ((u32)root_s >> 12));

    s_case("rw load", do_load, VA + 0x10);
    s_case("rw store", do_store, VA + 0x14);
    report("t_sv32", "stored", *(u32 *)&pages[0][0x14]);
    s_case("ro load", do_load, VA + 0x1004);
    s_case("ro store", do_store, VA + 0x1008);
    s_case("invalid", do_load, VA + 0x2000);
    s_case("w only", do_load, VA + 0x3000);
    s_case("a clear", do_load, VA + 0x4000);
    s_case("d clear load", do_load, VA + 0x5000);
    s_case("d clear store", do_store, VA + 0x5004);
    report("t_sv32", "pte a", l0[4] & 0xff);
    report("t_sv32", "pte d", l0[5] & 0xff);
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
    report("t_sv32", "a0 after", 0);
    s_case("misaligned superpage", do_load, 0x40800000u);
    s_case("level 0 pointer", do_load, 0x40c00000u + 0x3ff000u);
    s_case("unmapped", do_load, 0x50000000u);
    s_case("unmapped fetch", do_fetch, 0x50000000u);
    s_case("straddle fetch", do_fetch, VA + 0x9ffe);
    s_case("pte pmp", do_load, 0x40400000u);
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
    satp_root(root_u, 9);
    u_case("u: u page", do_load, VA + 0x6008);
    u_case("u: s page", do_load, VA + 0x10);
    u_case("u: x only u fetch", do_fetch, VA + 0x8000);
    satp_root(root_s, 5);
    /* MPRV: M-mode loads and stores as S. */
    {
        u32 v1, v2;
        __asm__ volatile("li t0, 3 << 11\n\tcsrc mstatus, t0\n\tli t0, (1 << 11) | (1 << 17)\n\tcsrs mstatus, t0\n\t"
                         "lw %0, 0x20(%2)\n\t"
                         "lw %1, 0(%3)\n\t"
                         "li t0, 1 << 17\n\tcsrc mstatus, t0\n\tli t0, 3 << 11\n\tcsrs mstatus, t0"
                         : "=&r"(v1), "=&r"(v2) : "r"(VA), "r"(VA + 0x2000) : "t0", "memory");
        report("t_sv32", "mprv load", v1);
    }
    __asm__ volatile("csrw satp, zero\n\tsfence.vma");
    report("t_sv32", "faults", n_faults);
    return 0;
}
