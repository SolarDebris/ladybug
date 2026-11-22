/* t_pf (X86-3): 4-level paging on tables of the test's own, in RAM. The
 * first 2 MiB (the payload, the stacks' neighbours) through a page table
 * of 4 KiB pages, the rest of the first GiB and the top GiB as 2 MiB pages,
 * all identity-mapped with A and D clear, so the CPU sets them; a test
 * window at 1 GiB of 4 KiB pages over frames in .bss, and a 2 MiB page.
 *
 * Checked: the A and D bits the walk sets at every level (PML4E, PDPTE,
 * PDE, PTE; D on leaves only, on a write); #PF's error code (P, W, U,
 * I/D) and CR2 for a read and a write of a page not present, a write to a
 * read-only page with CR0.WP set (and none with WP clear), a fetch from an
 * NX page, a user access to a supervisor page and
 * a user fetch from one, an access that straddles into a page not present;
 * INVLPG and a CR3 reload picking up a changed PTE; a 2 MiB page's A/D;
 * global pages under CR4.PGE.
 *
 * A fetch that faults (the NX page, the user fetch) has no trace line: the
 * line of the CALL before it shows the #PF delivered.
 *
 * Left out: a reserved PTE bit. QEMU 11.1 reports it with error code 8
 * (RSVD alone), where hardware sets P too (9). And the A bits differ from
 * KVM on an AMD Zen 3 host in three places (a 2 MiB page read, a global
 * page re-read after CR4.PGE toggles, one page of the payload's): there,
 * hardware leaves A clear where QEMU's walk sets it. QEMU's are expected. */
#include "common.h"

#define P 0x1ul
#define W 0x2ul
#define U 0x4ul
#define A 0x20ul
#define D 0x40ul
#define PS 0x80ul
#define G 0x100ul
#define NX (1ul << 63)
#define WIN 0x40000000ul                /* the test window's base */

static u64 pml4[512] __attribute__((aligned(4096)));
static u64 pdpt[512] __attribute__((aligned(4096)));
static u64 pd0[512] __attribute__((aligned(4096)));
static u64 pd3[512] __attribute__((aligned(4096)));
static u64 pt0[512] __attribute__((aligned(4096)));
static u64 pdw[512] __attribute__((aligned(4096)));    /* the window's PD */
static u64 ptw[512] __attribute__((aligned(4096)));    /* its first 2 MiB, 4 KiB pages */
static u8 frames[8][4096] __attribute__((aligned(4096)));

volatile u64 resume_at, fault_at;
static volatile u64 rec[24];
static volatile u32 nrec;
static volatile u64 fix_rsp;            /* a CALL into a fetch fault left a return address */

void trap_c(struct frame *f) {
    if (user_return(f)) return;
    if (f->vec != 14) {
        puts_("EXCEPTION vec="); puthex(f->vec); puts_(" rip="); puthex(f->rip); putc_('\n');
        finish();
    }
    u64 h = hstep(0, f->err);
    h = hstep(h, read_cr2());
    h = hstep(h, f->rip - fault_at);
    h = hstep(h, f->cs);
    if (nrec < 24) rec[nrec++] = h;
    f->rsp += fix_rsp;
    fix_rsp = 0;
    f->rip = resume_at;
}

#define AT(ins)                                                                  \
    "lea 1f(%%rip), %%r11\n\tmov %%r11, resume_at(%%rip)\n\t"                    \
    "lea 2f(%%rip), %%r11\n\tmov %%r11, fault_at(%%rip)\n"                       \
    "2:\t" ins "\n1:"

static u64 take(void) {
    u64 h = 0;
    for (u32 i = 0; i < nrec; i++) h = hstep(h, rec[i]);
    nrec = 0;
    return h;
}
static u64 rd(u64 va) {
    u64 v = 0x5555;
    __asm__ volatile(AT("movq (%1), %0") : "+r"(v) : "r"(va) : "r11", "memory");
    return v;
}
static void wr(u64 va, u64 v) {
    __asm__ volatile(AT("movq %1, (%0)") :: "r"(va), "r"(v) : "r11", "memory");
}
static void invlpg(u64 va) { __asm__ volatile("invlpg (%0)" :: "r"(va) : "memory"); }
static void reload_cr3(void) { __asm__ volatile("mov %%cr3, %%rax\n\tmov %%rax, %%cr3" ::: "rax", "memory"); }
static u64 frame(int i) { return (u64)frames[i]; }
static u64 win(int page) { return WIN + 4096ul * page; }

static void build(void) {
    for (int i = 0; i < 512; i++) {
        pml4[i] = pdpt[i] = pdw[i] = ptw[i] = 0;
        pd0[i] = ((u64)i << 21) | P | W | U | PS;
        pd3[i] = (0xc0000000ul + ((u64)i << 21)) | P | W | U | PS;
        pt0[i] = ((u64)i << 12) | P | W | U;
    }
    pd0[0] = (u64)pt0 | P | W | U;
    pml4[0] = (u64)pdpt | P | W | U;
    pdpt[0] = (u64)pd0 | P | W | U;
    pdpt[1] = (u64)pdw | P | W | U;
    pdpt[3] = (u64)pd3 | P | W | U;
    pdw[0] = (u64)ptw | P | W | U;
    for (int i = 0; i < 8; i++)
        for (int k = 0; k < 4096; k += 8) *(u64 *)&frames[i][k] = 0x1000000000000000ul * (i + 1) + k;
    ptw[0] = frame(0) | P | W;                  /* supervisor RW */
    ptw[1] = frame(1) | P;                      /* supervisor RO */
    ptw[2] = frame(2) | P | W | U;              /* user RW */
    ptw[3] = frame(3) | P | W | NX;             /* no execute */
    ptw[4] = 0;                                 /* not present */
    ptw[5] = frame(5) | P | W;
    ptw[6] = frame(6) | P | W | G;              /* global */
    ptw[7] = 0;
    pdw[1] = 0x00600000ul | P | W | PS;         /* a 2 MiB page: physical 6 MiB */
}

static u64 ad_bits(void) {
    u64 h = 0;
    h = hstep(h, rd(win(0)));
    h = hstep(hstep(hstep(hstep(h, pml4[0]), pdpt[1]), pdw[0]), ptw[0]);    /* A, no D */
    wr(win(0) + 8, 0x77);
    h = hstep(hstep(h, ptw[0]), pdw[0]);                                    /* D on the PTE only */
    h = hstep(h, rd(WIN + 0x200000 + 0x10));                                /* the 2 MiB page */
    h = hstep(h, pdw[1]);
    wr(WIN + 0x200000 + 0x18, 0x99);
    h = hstep(h, pdw[1]);
    h = hstep(hstep(h, pt0[0x100]), pd0[1]);   /* the payload's own pages */
    return h;
}

static u64 faults(void) {
    rd(win(4));                                 /* not present, read: 0 */
    wr(win(4) + 0x10, 1);                       /* not present, write: 2 */
    wr(win(1), 1);                              /* read-only, WP clear: no fault */
    __asm__ volatile("mov %%cr0, %%rax\n\tbts $16, %%rax\n\tmov %%rax, %%cr0" ::: "rax", "memory");
    wr(win(1) + 8, 2);                          /* read-only, WP set: 3 */
    wr(win(4) - 4, 3);                          /* straddles into the page not present: 2 */
    rd(win(7) + 0x123);
    /* NX: the CALL pushes, then the fetch at the target faults (0x11). */
    fix_rsp = 8;
    __asm__ volatile(AT("call *%0") :: "r"(win(3)) : "r11", "memory");
    u64 h = take();
    return hstep(hstep(h, rd(win(1))), ptw[1]);
}

/* Change a PTE, then INVLPG or reload CR3, and read the new frame. */
static u64 tlb(void) {
    u64 h = hstep(0, rd(win(2)));
    ptw[2] = frame(7) | P | W | U;
    invlpg(win(2));
    h = hstep(h, rd(win(2)));
    ptw[2] = frame(2) | P | W | U;
    reload_cr3();
    h = hstep(h, rd(win(2)));
    /* Global: CR4.PGE; toggling PGE flushes the global entries too. */
    __asm__ volatile("mov %%cr4, %%rax\n\tbts $7, %%rax\n\tmov %%rax, %%cr4" ::: "rax", "memory");
    h = hstep(h, rd(win(6)));
    ptw[6] = frame(4) | P | W | G;
    __asm__ volatile("mov %%cr4, %%rax\n\tbtr $7, %%rax\n\tmov %%rax, %%cr4\n\t"
                     "bts $7, %%rax\n\tmov %%rax, %%cr4" ::: "rax", "memory");
    h = hstep(h, rd(win(6)));
    return hstep(h, ptw[6]);
}

/* CPL 3: the window's supervisor pages fault with U set in the code. */
static u64 user_side(void) {
    u64 h = 0;
    h = hstep(h, rd(win(2)));                   /* user page: fine */
    wr(win(2) + 8, 0x1234);
    h = hstep(h, rd(win(0)));                   /* supervisor read: 5 */
    wr(win(0), 1);                              /* supervisor write: 7 */
    wr(win(1), 1);                              /* supervisor RO write: 7 */
    rd(win(4));                                 /* not present: 4 */
    fix_rsp = 8;
    __asm__ volatile(AT("call *%0") :: "r"(win(0)) : "r11", "memory");     /* fetch: 0x15 */
    return h;
}
static u64 user(void) {
    *(u32 *)frame(0) = 0x90c3c3c3;              /* something to (not) run */
    u64 r = run_user(user_side, USTACK, 0x202);
    return hstep(hstep(take(), r), ptw[2]);
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(ad_bits), E(faults), E(tlb), E(user),
};

int main(void) {
    trap_init();
    user_init();
    build();
    __asm__ volatile("mov %0, %%cr3" :: "r"((u64)pml4) : "memory");
    report("t_pf", "cr3", read_cr3());
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_pf", tests[i].n, tests[i].f());
    /* The tables' A/D bits after it all, in one hash. */
    u64 h = 0;
    for (int i = 0; i < 512; i++) h = hstep(hstep(hstep(h, pt0[i]), pd0[i]), ptw[i]);
    report("t_pf", "tables", h);
    return 0;
}
