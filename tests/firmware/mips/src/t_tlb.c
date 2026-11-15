/* t_tlb: the 24Kc's 16-entry joint TLB as QEMU's Malta has it. What CP0's
 * TLB registers hold and which bits are writable; Random and TLBWR; TLBWI,
 * TLBP and TLBR; translation of KUSEG and KSEG2 by ASID or global entries,
 * with 4K and 16K pages; the refill exception (its own vector, counted by
 * start.S), TLB invalid and TLB modified, with BadVAddr, Context and
 * EntryHi as the handler sees them; KUSEG unmapped while ERL is set; and
 * user mode: CP0 is unusable, kernel addresses are address errors, and a
 * SYSCALL brings it back; then the same user page remapped to other code,
 * which is what must run. */
#include "common.h"

#define CLOBBERS "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at"
#define MFC0(r, sel) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #sel : "=r"(v_)); v_; })
#define MTC0(r, sel, v) __asm__ volatile("mtc0 %0, $" #r ", " #sel "\n\tehb" :: "r"(v) : CLOBBERS)
#define LO(pa, c, d, v, g) ((((pa) >> 12) << 6) | ((c) << 3) | ((d) << 2) | ((v) << 1) | (g))
#define KSEG0(pa) ((volatile u32 *)(0x80000000u | (pa)))
#define AT(va) ((volatile u32 *)(va))

static volatile u32 last_cause, last_epc, last_badv, last_ctx, last_hi, n_exc, resume;
/* What the handler does about a TLB miss: 0 skip the instruction, 1 map
 * the page to fix_pa and retry. */
static volatile u32 fix_mode, fix_pa;
static volatile u32 codes[8], n_codes, user_status;

static void tlbwi(u32 index, u32 hi, u32 lo0, u32 lo1, u32 mask) {
    MTC0(0, 0, index);
    MTC0(10, 0, hi);
    MTC0(2, 0, lo0);
    MTC0(3, 0, lo1);
    MTC0(5, 0, mask);
    __asm__ volatile("tlbwi\n\tehb" ::: CLOBBERS);
}

static u32 tlbp(u32 hi) {
    MTC0(10, 0, hi);
    __asm__ volatile("tlbp\n\tehb" ::: CLOBBERS);
    return MFC0(0, 0);
}

u32 exc_c(u32 cause, u32 epc) {
    last_cause = cause;
    last_epc = epc;
    last_badv = MFC0(8, 0);
    last_ctx = MFC0(4, 0);
    last_hi = MFC0(10, 0);
    n_exc++;
    u32 code = (cause >> 2) & 0x1f;
    codes[n_codes++ & 7] = code | (((cause >> 28) & 3) << 8);
    if ((code == 2 || code == 3) && fix_mode == 1) {
        MTC0(10, 0, (last_badv & ~0x1fffu) | (last_hi & 0xff));
        MTC0(2, 0, LO(fix_pa, 2, 1, 1, 0));
        MTC0(3, 0, LO(fix_pa + 0x1000, 2, 1, 1, 0));
        MTC0(5, 0, 0);
        __asm__ volatile("tlbwr\n\tehb" ::: CLOBBERS);
        return epc;
    }
    if (code == 8 && resume) {
        /* Back from user mode: kernel mode again on ERET. */
        user_status = MFC0(12, 0);
        MTC0(12, 0, MFC0(12, 0) & ~0x18u);
    }
    if (resume && code == 8) {
        u32 r = resume;
        resume = 0;
        return r;
    }
    return epc + 4;
}

int main(void) {
    pic_mask();
    u32 st = MFC0(12, 0);
    report("tlb", "index", MFC0(0, 0));
    report("tlb", "wired", MFC0(6, 0));
    report("tlb", "entryhi", MFC0(10, 0));
    report("tlb", "context", MFC0(4, 0));

    /* Random counts within [Wired, 15]; QEMU's sequence is a fixed LCG. */
    for (int i = 0; i < 4; i++) report("tlb", "random", MFC0(1, 0));
    MTC0(6, 0, 12);
    for (int i = 0; i < 4; i++) report("tlb", "random-w12", MFC0(1, 0));

    /* Writable bits. */
    MTC0(10, 0, 0xffffffffu);
    report("tlb", "entryhi-w", MFC0(10, 0));
    MTC0(2, 0, 0xffffffffu);
    report("tlb", "entrylo0-w", MFC0(2, 0));
    MTC0(3, 0, 0xffffffffu);
    report("tlb", "entrylo1-w", MFC0(3, 0));
    MTC0(5, 0, 0xffffffffu);
    report("tlb", "pagemask-w", MFC0(5, 0));
    MTC0(0, 0, 0xffffffffu);
    report("tlb", "index-w", MFC0(0, 0));
    MTC0(6, 0, 0xffffffffu);
    report("tlb", "wired-w", MFC0(6, 0));
    MTC0(4, 0, 0xffffffffu);
    report("tlb", "context-w", MFC0(4, 0));
    MTC0(6, 0, 0);
    MTC0(4, 0, 0);
    MTC0(5, 0, 0);

    /* Physical pages to map, through KSEG0. */
    *KSEG0(0x200000) = 0xa0a0a0a0u;
    *KSEG0(0x201000) = 0xa1a1a1a1u;
    *KSEG0(0x300000) = 0xb0b0b0b0u;
    *KSEG0(0x210010) = 0xc2c2c2c2u;
    *KSEG0(0x405000) = 0xd5d5d5d5u;

    /* A 4K pair in KUSEG for ASID 5: even page dirty, odd page clean. */
    tlbwi(3, 0x00400000u | 5, LO(0x200000, 2, 1, 1, 0), LO(0x201000, 2, 0, 1, 0), 0);
    MTC0(10, 0, 5);
    report("tlb", "kuseg-even", *AT(0x00400000u));
    report("tlb", "kuseg-odd", *AT(0x00401000u));
    *AT(0x00400004u) = 0x12345678u;
    report("tlb", "kuseg-store", *KSEG0(0x200004));

    report("tlb", "tlbp-hit", tlbp(0x00400000u | 5));
    report("tlb", "tlbp-miss", tlbp(0x00402000u | 5));
    MTC0(0, 0, 3);
    __asm__ volatile("tlbr\n\tehb" ::: CLOBBERS);
    report("tlb", "tlbr-hi", MFC0(10, 0));
    report("tlb", "tlbr-lo0", MFC0(2, 0));
    report("tlb", "tlbr-lo1", MFC0(3, 0));
    report("tlb", "tlbr-mask", MFC0(5, 0));

    /* Another ASID misses: a refill, which maps the page for ASID 6. */
    MTC0(10, 0, 6);
    fix_mode = 1;
    fix_pa = 0x300000;
    u32 r0 = refill_count;
    /* (Accesses that fault and retry are in asm with the handler's
     * clobbers: the handler saves only ra, a0, a1 and v0.) */
    u32 got;
    __asm__ volatile("lw %0, 0(%1)" : "=r"(got) : "r"(0x00400000u) : CLOBBERS);
    report("tlb", "asid6-load", got);
    report("tlb", "asid6-refills", refill_count - r0);
    report("tlb", "asid6-code", (last_cause >> 2) & 0x1f);
    report("tlb", "asid6-badv", last_badv);
    report("tlb", "asid6-context", last_ctx);
    report("tlb", "asid6-entryhi", last_hi);

    /* A global entry matches any ASID. */
    tlbwi(4, 0x00600000u | 9, LO(0x200000, 2, 1, 1, 1), LO(0x201000, 2, 1, 1, 1), 0);
    MTC0(10, 0, 6);
    report("tlb", "global", *AT(0x00600000u));

    /* TLB invalid (V clear): the general vector, not the refill one. */
    fix_mode = 0;
    tlbwi(5, 0x00800000u | 6, LO(0x200000, 2, 1, 0, 0), LO(0x201000, 2, 1, 0, 0), 0);
    r0 = refill_count;
    u32 v = 0x99;
    __asm__ volatile("lw %0, 0(%1)" : "+r"(v) : "r"(0x00800000u) : CLOBBERS);
    report("tlb", "invalid-code", (last_cause >> 2) & 0x1f);
    report("tlb", "invalid-refills", refill_count - r0);
    report("tlb", "invalid-rt", v);

    /* TLB modified: a store to the clean odd page. */
    MTC0(10, 0, 5);
    __asm__ volatile("sw $0, 0(%0)" :: "r"(0x00401000u) : CLOBBERS);
    report("tlb", "mod-code", (last_cause >> 2) & 0x1f);
    report("tlb", "mod-badv", last_badv);
    report("tlb", "mod-kept", *KSEG0(0x201000));

    /* A store miss: TLBS refill, mapped, retried. */
    fix_mode = 1;
    fix_pa = 0x300000;
    r0 = refill_count;
    __asm__ volatile("sw %0, 8(%1)" :: "r"(0x5a5a5a5au), "r"(0x00a00000u) : CLOBBERS);
    report("tlb", "tlbs-code", (last_cause >> 2) & 0x1f);
    report("tlb", "tlbs-refills", refill_count - r0);
    report("tlb", "tlbs-stored", *KSEG0(0x300008));
    fix_mode = 0;

    /* 16K pages: the odd page of a 32K pair. */
    tlbwi(6, 0x01000000u | 5, LO(0x400000, 2, 1, 1, 0), LO(0x404000, 2, 1, 1, 0), 0x6000);
    report("tlb", "16k-odd", *AT(0x01005000u));

    /* KSEG2 is mapped too. */
    tlbwi(7, 0xc0000000u | 5, LO(0x210000, 2, 1, 1, 1), LO(0x211000, 2, 1, 1, 1), 0);
    report("tlb", "kseg2", *AT(0xc0000010u));

    /* ERL set: KUSEG is unmapped. */
    u32 erl_v;
    __asm__ volatile(
        "mfc0 $t0, $12\n\t"
        "ori $t1, $t0, 4\n\t"
        "mtc0 $t1, $12\n\t"
        "ehb\n\t"
        "lw %0, 0(%1)\n\t"
        "mtc0 $t0, $12\n\t"
        "ehb"
        : "=&r"(erl_v) : "r"(0x00300000u) : CLOBBERS);
    report("tlb", "erl-kuseg", erl_v);

    /* TLBWR with Wired = 8: TLBP finds where it went. */
    MTC0(6, 0, 8);
    MTC0(10, 0, 0x02000000u | 5);
    MTC0(2, 0, LO(0x200000, 2, 1, 1, 0));
    MTC0(3, 0, LO(0x201000, 2, 1, 1, 0));
    MTC0(5, 0, 0);
    __asm__ volatile("tlbwr\n\tehb" ::: CLOBBERS);
    report("tlb", "tlbwr-index", tlbp(0x02000000u | 5));
    MTC0(6, 0, 0);

    /* User mode: code in a KUSEG page. MFC0 is Coprocessor Unusable, a
     * load from KSEG0 an Address Error, SYSCALL comes back. */
    volatile u32 *uc = KSEG0(0x220000);
    uc[0] = 0x40086000u; /* mfc0 $t0, $12 */
    uc[1] = 0x3c098000u; /* lui $t1, 0x8000 */
    uc[2] = 0x8d2a0000u; /* lw $t2, 0($t1) */
    uc[3] = 0x0000000cu; /* syscall */
    uc[4] = 0;
    tlbwi(8, 0x00010000u | 5, LO(0x220000, 2, 1, 1, 0), LO(0x221000, 2, 1, 1, 0), 0);
    MTC0(10, 0, 5);
    n_codes = 0;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la $t0, 1f\n\t"
        "sw $t0, 0(%0)\n\t"
        "li $t0, 0x00010000\n\t"
        "mtc0 $t0, $14\n\t"
        "mfc0 $t0, $12\n\t"
        "ori $t0, $t0, 0x12\n\t"   /* KSU = user, EXL */
        "mtc0 $t0, $12\n\t"
        "ehb\n\t"
        "eret\n\t"
        "nop\n"
        "1:\n\t.set pop"
        :: "r"(&resume) : CLOBBERS);
    report("tlb", "user-n", n_codes);
    for (u32 i = 0; i < n_codes && i < 3; i++) report("tlb", "user-code", codes[i]);
    report("tlb", "user-ksu", (user_status >> 3) & 3);
    report("tlb", "user-badv", last_badv);
    report("tlb", "status-back", MFC0(12, 0) & 0x1f);

    /* The same user address remapped to other code: BREAK, then SYSCALL.
     * What runs must be the new page's. */
    volatile u32 *uc2 = KSEG0(0x230000);
    uc2[0] = 0x0000000du; /* break */
    uc2[1] = 0x0000000cu; /* syscall */
    tlbwi(8, 0x00010000u | 5, LO(0x230000, 2, 1, 1, 0), LO(0x231000, 2, 1, 1, 0), 0);
    n_codes = 0;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la $t0, 1f\n\t"
        "sw $t0, 0(%0)\n\t"
        "li $t0, 0x00010000\n\t"
        "mtc0 $t0, $14\n\t"
        "mfc0 $t0, $12\n\t"
        "ori $t0, $t0, 0x12\n\t"
        "mtc0 $t0, $12\n\t"
        "ehb\n\t"
        "eret\n\t"
        "nop\n"
        "1:\n\t.set pop"
        :: "r"(&resume) : CLOBBERS);
    report("tlb", "remap-n", n_codes);
    for (u32 i = 0; i < n_codes && i < 3; i++) report("tlb", "remap-code", codes[i]);
    MTC0(12, 0, st);
    report("tlb", "exceptions", n_exc);
    return 0;
}
