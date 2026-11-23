/* t_mmu (dc233c): the MMU -- the reset TLB read back (RxTLB0/1 of the
 * spanning way), an entry of it invalidated (IDTLB/IITLB) and the region
 * then refilled from a page table at PTEVADDR (autorefill: EXCVADDR, the
 * way the refill takes), loads, stores and fetches through it, the
 * load/store/fetch-prohibited faults (EXCVADDR in each), PDTLB/PITLB probes, a way-4 entry
 * written by WDTLB/WITLB over a page with other code behind it, and an
 * ASID change (RASID) that leaves a ring-1 entry unmatched until it is
 * refilled with the new ASID. */
#include "common.h"

static volatile u32 n_exc, last_cause, last_vaddr;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)regs;
    n_exc++;
    last_cause = cause;
    last_vaddr = vaddr;
    mix(cause);
    mix(vaddr);
    /* A fetch fault: back to the caller (a0 of the faulting window). */
    /* A fetch fault at a CALLX8 target: back to the caller, whose a8 holds
     * the return address (the window has not moved). */
    if (cause == 20 || cause == 18 || cause == 16) return regs[8] & 0x3fffffffu;
    u8 op0 = *(volatile u8 *)epc & 0xf;
    return epc + (op0 >= 8 ? 2 : 3);
}

#define V 0x20000000u          /* the mapped region (way 6's second entry; in the
                                  * code's gigabyte, so RETW comes back) */
#define PT 0x00400000u         /* PTEVADDR: identity-mapped RAM */
#define PA 0x00300000u         /* the pages V maps */

static u32 *pte_of(u32 va) { return (u32 *)(PT | ((va >> 10) & ~3u)); }

static u32 rdtlb0(u32 v) { u32 r; __asm__ volatile("rdtlb0 %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 rdtlb1(u32 v) { u32 r; __asm__ volatile("rdtlb1 %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 ritlb0(u32 v) { u32 r; __asm__ volatile("ritlb0 %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 ritlb1(u32 v) { u32 r; __asm__ volatile("ritlb1 %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 pdtlb(u32 v) { u32 r; __asm__ volatile("pdtlb %0, %1" : "=a"(r) : "a"(v)); return r; }
static u32 pitlb(u32 v) { u32 r; __asm__ volatile("pitlb %0, %1" : "=a"(r) : "a"(v)); return r; }

static u32 reset_tlb(void) {
    u32 h = 0;
    for (u32 e = 0; e < 8; e++) {
        u32 v = (e << 29) | 6;
        h = (h << 5 | h >> 27) ^ rdtlb0(v) ^ (rdtlb1(v) << 1) ^ (ritlb0(v) << 2) ^ (ritlb1(v) << 3);
    }
    return h ^ RSR(rasid) ^ RSR(itlbcfg) ^ RSR(dtlbcfg);
}

static void ld32(u32 va, u32 *out) {
    u32 v = 0x5a5a;
    __asm__ volatile("l32i %0, %1, 0" : "+a"(v) : "a"(va) : "memory");
    *out = v;
}

static void st32(u32 va, u32 val) { __asm__ volatile("s32i %0, %1, 0" : : "a"(val), "a"(va) : "memory"); }

/* A function copied into the mapped page and called through V. */
__asm__(".text\n.balign 4\n.type remote_fn, @function\n"
        "remote_fn:\tentry a1, 32\n\taddi a2, a2, 77\n\tretw\n"
        ".globl remote_end\nremote_end:\n");
extern char remote_fn[], remote_end[];

static u32 refill(void) {
    u32 h = 0;
    n_exc = 0;
    /* Page table: V -> PA (RWX, ring 0), V+1 page read-only, V+2 no access,
     * V+3 ring 1, V+4 nothing (a zero PTE: attr 0, read-only bypass). */
    u32 *pt = pte_of(V);
    for (u32 i = 0; i < 16; i++) pt[i] = 0;
    pt[0] = PA | 0x7;
    pt[1] = (PA + 0x1000) | 0x1;
    pt[2] = (PA + 0x2000) | 0xe;
    pt[3] = (PA + 0x3000) | 0x10 | 0x3;
    for (u32 i = 0; i < 4 * 1024; i++) ((u32 *)PA)[i] = i * 0x01010101u;
    WSR(ptevaddr, PT);
    /* Take way 6's identity entry for the region away. */
    __asm__ volatile("idtlb %0\n\tiitlb %0\n\tisync" : : "a"(V | 6));
    u32 a, b, c;
    ld32(V + 8, &a);
    h ^= a ^ RSR(excvaddr) ^ (rdtlb0(V) << 3) ^ rdtlb1(V);
    st32(V + 16, 0xfeedface);
    ld32(PA + 16, &b);
    h ^= b;
    ld32(V + 0x1004, &c);
    h ^= c;
    st32(V + 0x1008, 1);           /* store prohibited */
    h ^= (last_cause << 8) ^ last_vaddr;
    ld32(V + 0x200c, &c);          /* load prohibited */
    h ^= (last_cause << 12) ^ last_vaddr ^ c;
    ld32(V + 0x3000, &c);          /* ring 1 page from ring 0: fine */
    h ^= c;
    ld32(V + 0x5000, &c);          /* a zero PTE: attr 0, physical 0 */
    h ^= c;
    h ^= pdtlb(V) ^ (pdtlb(V + 0x1000) << 1) ^ (pdtlb(V + 0x5000) << 2) ^ pitlb(V);
    /* Code through V: the ITLB refills too. */
    memcpy((void *)(PA + 0x100), remote_fn, remote_end - remote_fn);
    __asm__ volatile("isync");
    u32 (*f)(u32) = (u32 (*)(u32))(V + 0x100);
    h ^= f(5) << 4;
    h ^= ritlb0(V) ^ (ritlb1(V) << 2) ^ pitlb(V);
    /* Fetch from a no-exec page (V+1: attr 1 is executable; V+2 is not). */
    memcpy((void *)(PA + 0x2100), remote_fn, remote_end - remote_fn);
    u32 (*g)(u32) = (u32 (*)(u32))(V + 0x2100);
    h ^= g(1) ^ (last_cause << 20);
    return h ^ (n_exc << 24);
}

/* Way 4 (1 MiB pages): WDTLB/WITLB put V + 1 MiB over physical PA's
 * megabyte, then over another with other code behind it. */
static u32 way4(void) {
    u32 h = 0;
    u32 v = V + 0x00100000u;
    __asm__ volatile("wdtlb %0, %1\n\twitlb %0, %1\n\tisync" : : "a"(PA | 0x7), "a"(v | 4));
    u32 a;
    ld32(v + 8, &a);
    h ^= a ^ rdtlb0(v | 4) ^ (rdtlb1(v | 4) << 1);
    u32 (*f)(u32) = (u32 (*)(u32))(v + 0x100);
    h ^= f(9);
    memcpy((void *)(0x00600100u), remote_fn, remote_end - remote_fn);
    *(volatile u8 *)(0x00600100u + 5) = 33; /* addi a2, a2, 33 */
    __asm__ volatile("wdtlb %0, %1\n\twitlb %0, %1\n\tisync" : : "a"(0x00600000u | 0x7), "a"(v | 4));
    h ^= f(9) << 8;
    __asm__ volatile("idtlb %0\n\tiitlb %0\n\tisync" : : "a"(v | 4));
    return h;
}

/* RASID: a ring-1 entry's ASID (2) stops matching when ring 1's ASID
 * becomes 6; the next access refills it with the new one. */
static u32 asids(void) {
    u32 h = 0, c;
    ld32(V + 0x3004, &c);
    h ^= rdtlb0(V + 0x3000) ^ c;
    u32 r = RSR(rasid);
    WSR(rasid, (r & ~0xff00u) | 0x0600);
    ld32(V + 0x3008, &c);
    h ^= (rdtlb0(V + 0x3000) << 4) ^ c ^ RSR(rasid);
    WSR(rasid, r);
    return h;
}

int main(void) {
    report("t_mmu", "reset", reset_tlb());
    report("t_mmu", "refill", refill());
    report("t_mmu", "way4", way4());
    report("t_mmu", "asids", asids());
    return 0;
}
