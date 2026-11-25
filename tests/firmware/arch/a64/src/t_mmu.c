/* t_mmu (AArch64 VMSAv8-64 on QEMU virt): stage 1 translation for EL1&0
 * with the 4K granule and 48-bit VAs (four levels), MAIR's Device and
 * Normal memory. Checks, each with what ESR/FAR/PAR say:
 *  - an identity map for RAM and the UART, then a page table built at run
 *    time for a user region: an EL0-readable page, an EL1-only one, a page
 *    with the access flag clear, an execute-never one;
 *  - permission faults (EL1 write to read-only; EL0 write; EL0 fetch from
 *    UXN), the access-flag fault, translation faults at levels 1-3;
 *  - TTBR1_EL1: a high VA for the same RAM;
 *  - TCR_EL1.TBI0: a tagged pointer reads the untagged address;
 *  - two ASIDs mapping one VA to two pages, switched with no TLBI between;
 *  - a demand pager filling in level-3 entries on translation faults;
 *  - AT S1E1R / S1E0W and PAR_EL1. */
#include "rt.h"

static u64 l0[512] __attribute__((aligned(4096)));
static u64 l1[512] __attribute__((aligned(4096)));
static u64 l1u[512] __attribute__((aligned(4096)));     /* user region */
static u64 l2u[512] __attribute__((aligned(4096)));
static u64 l3u[512] __attribute__((aligned(4096)));
static u64 l0b[512] __attribute__((aligned(4096)));     /* ASID 2's tables */
static u64 l1b[512] __attribute__((aligned(4096)));
static u64 l2b[512] __attribute__((aligned(4096)));
static u64 l3b[512] __attribute__((aligned(4096)));
static u64 l0h[512] __attribute__((aligned(4096)));     /* TTBR1 */
static u64 l1h[512] __attribute__((aligned(4096)));
static u8 pages[8][4096] __attribute__((aligned(4096)));

#define USER_VA 0x0000008000000000ULL   /* L0 index 1 */
#define HIGH_VA 0xffffff8000000000ULL   /* TTBR1: L0 index 511 */
#define AF (1ULL << 10)
#define TABLE 3ULL
#define PAGE 3ULL
#define BLOCK 1ULL
#define ATTR_DEV (0ULL << 2)
#define ATTR_MEM (1ULL << 2)
#define SH_INNER (3ULL << 8)
#define AP_EL0RW (1ULL << 6)
#define AP_RO (2ULL << 6)
#define AP_EL0RO (3ULL << 6)
#define nG (1ULL << 11)
#define PXN (1ULL << 53)
#define UXN (1ULL << 54)

static volatile u64 esr_seen, far_seen, nfault, pager_on, pager_fills;
extern char mmu_vectors[];
volatile u64 el1_back;

/* The synchronous handler: a translation fault in the user region with the
 * pager on fills the L3 entry and retries; SVC #0x77 returns to EL1 at
 * el1_back; anything else is logged and skipped. */
void mmu_sync(u64 *frame) {
    u64 esr, far, elr;
    __asm__ volatile("mrs %0, ESR_EL1\n\tmrs %1, FAR_EL1\n\tmrs %2, ELR_EL1" : "=r"(esr), "=r"(far), "=r"(elr));
    u64 ec = esr >> 26, fsc = esr & 0x3f;
    if (ec == 0x15 && (esr & 0xffff) == 0x77) {
        __asm__ volatile("msr ELR_EL1, %0\n\tmsr SPSR_EL1, %1" :: "r"(el1_back), "r"(0x3c5ULL));
        return;
    }
    if (pager_on && (ec == 0x24 || ec == 0x25) && fsc == 0x07 && far >= USER_VA && far < USER_VA + 0x200000) {
        u64 i = (far - USER_VA) >> 12;
        l3u[i] = (u64)pages[4 + (i & 3)] | AF | ATTR_MEM | SH_INNER | AP_EL0RW | nG | PAGE;
        __asm__ volatile("dsb ishst\n\ttlbi vaae1is, %0\n\tdsb ish\n\tisb" :: "r"(far >> 12));
        pager_fills++;
        return;
    }
    esr_seen = esr;
    far_seen = far;
    nfault++;
    (void)frame;
    /* Skip the faulting instruction -- or, for an instruction abort, return
     * to where the branch came from (x30). */
    if (ec == 0x20 || ec == 0x21) __asm__ volatile("msr ELR_EL1, %0" :: "r"(frame[30]));
    else __asm__ volatile("msr ELR_EL1, %0" :: "r"(elr + 4));
}

__asm__(
    "    .section .text\n"
    "    .balign 2048\n"
    "mmu_vectors:\n"
    "    .balign 0x80\n b mmu_take\n"   /* EL1t */
    "    .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n"
    "    .balign 0x80\n b mmu_take\n"   /* EL1h */
    "    .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n"
    "    .balign 0x80\n b mmu_take\n"   /* lower EL */
    "    .balign 0x80\n b .\n .balign 0x80\n b .\n .balign 0x80\n b .\n"
    "mmu_take:\n"
    "    sub sp, sp, #(32*8)\n"
    "    stp x0, x1, [sp, #0]\n stp x2, x3, [sp, #16]\n stp x4, x5, [sp, #32]\n stp x6, x7, [sp, #48]\n"
    "    stp x8, x9, [sp, #64]\n stp x10, x11, [sp, #80]\n stp x12, x13, [sp, #96]\n stp x14, x15, [sp, #112]\n"
    "    stp x16, x17, [sp, #128]\n stp x18, x19, [sp, #144]\n stp x29, x30, [sp, #232]\n"
    "    mov x0, sp\n"
    "    mrs x1, ELR_EL1\n ldr x2, [sp, #240]\n"
    "    bl mmu_sync\n"
    "    ldp x0, x1, [sp, #0]\n ldp x2, x3, [sp, #16]\n ldp x4, x5, [sp, #32]\n ldp x6, x7, [sp, #48]\n"
    "    ldp x8, x9, [sp, #64]\n ldp x10, x11, [sp, #80]\n ldp x12, x13, [sp, #96]\n ldp x14, x15, [sp, #112]\n"
    "    ldp x16, x17, [sp, #128]\n ldp x18, x19, [sp, #144]\n ldp x29, x30, [sp, #232]\n"
    "    add sp, sp, #(32*8)\n"
    "    eret\n");

static void fault_report(const char *what) {
    report("mmu", what, (esr_seen >> 26) << 8 | (esr_seen & 0x7f));
    report("mmu", "far", far_seen);
    esr_seen = 0;
    far_seen = 0;
}

static u64 rd64(u64 va) { return *(volatile u64 *)va; }
static void wr64(u64 va, u64 v) { *(volatile u64 *)va = v; }

/* The EL0 code, copied into a user page at USER_VA + 0x8000: x0 = [x1]
 * (EL0-readable), [x3] = x2 (EL1-only: faults), blr x4 (UXN: faults), and
 * SVC #0x77 back to EL1. */
static const u32 user_code[] = {
    0xf9400020, /* ldr x0, [x1] */
    0xf9000062, /* str x2, [x3] */
    0xd63f0080, /* blr x4 */
    0xd4000ee1, /* svc #0x77 */
    0x14000000, /* b . */
};

static u64 at(const char *op, u64 va) {
    u64 par;
    if (op[0] == 'r') __asm__ volatile("at s1e1r, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(va));
    else __asm__ volatile("at s1e0w, %1\n\tisb\n\tmrs %0, PAR_EL1" : "=r"(par) : "r"(va));
    return par;
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(mmu_vectors));
    for (int i = 0; i < 8; i++) for (int j = 0; j < 4096; j += 8) *(u64 *)&pages[i][j] = 0x1111111111111111ULL * (i + 1) + j;

    /* Identity: L0[0] -> L1; L1[0] a 1 GiB Device block (the UART),
     * L1[1] a 1 GiB Normal block (RAM). */
    l0[0] = (u64)l1 | TABLE;
    l1[0] = 0x00000000ULL | AF | ATTR_DEV | BLOCK;
    l1[1] = 0x40000000ULL | AF | ATTR_MEM | SH_INNER | BLOCK;
    /* The user region: L0[1] -> L1u[0] -> L2u[0] -> L3u. */
    l0[1] = (u64)l1u | TABLE;
    l1u[0] = (u64)l2u | TABLE;
    l2u[0] = (u64)l3u | TABLE;
    l3u[0] = (u64)pages[0] | AF | ATTR_MEM | SH_INNER | AP_EL0RO | nG | PAGE;       /* EL0 RO */
    l3u[1] = (u64)pages[1] | AF | ATTR_MEM | SH_INNER | AP_RO | nG | PAGE;          /* EL1 RO, no EL0 */
    l3u[2] = (u64)pages[2] | ATTR_MEM | SH_INNER | nG | PAGE;                       /* AF clear */
    l3u[3] = (u64)pages[3] | AF | ATTR_MEM | SH_INNER | AP_EL0RO | UXN | nG | PAGE; /* UXN */
    for (u32 i = 0; i < sizeof user_code / 4; i++) ((u32 *)pages[5])[i] = user_code[i];
    l3u[8] = (u64)pages[5] | AF | ATTR_MEM | SH_INNER | AP_EL0RO | nG | PAGE;       /* EL0 code */
    /* TTBR1: L0h[511] -> L1h; L1h[0] a block for the first GiB of RAM. */
    l0h[511] = (u64)l1h | TABLE;
    l1h[0] = 0x40000000ULL | AF | ATTR_MEM | SH_INNER | BLOCK;
    /* ASID 2: the identity map shared, the user region's first page
     * pointing elsewhere. */
    l0b[0] = (u64)l1 | TABLE;
    l0b[1] = (u64)l1b | TABLE;
    l1b[0] = (u64)l2b | TABLE;
    l2b[0] = (u64)l3b | TABLE;
    l3b[0] = (u64)pages[7] | AF | ATTR_MEM | SH_INNER | AP_EL0RO | nG | PAGE;

    __asm__ volatile("msr MAIR_EL1, %0" :: "r"(0xff00ULL)); /* Attr0 Device-nGnRnE, Attr1 Normal WB */
    /* T0SZ = T1SZ = 16 (48-bit), 4K granules, IPS 40-bit, ASIDs 16-bit,
     * TBI0 set. */
    u64 tcr = 16 | (16ULL << 16) | (0ULL << 14) | (2ULL << 30) | (2ULL << 32) | (1ULL << 36) | (1ULL << 37)
              | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) | (1ULL << 24) | (1ULL << 26) | (3ULL << 28);
    __asm__ volatile("msr TCR_EL1, %0" :: "r"(tcr));
    __asm__ volatile("msr TTBR0_EL1, %0" :: "r"((u64)l0 | (1ULL << 48)));
    __asm__ volatile("msr TTBR1_EL1, %0" :: "r"((u64)l0h));
    __asm__ volatile("dsb ish\n\ttlbi vmalle1\n\tdsb ish\n\tisb");
    u64 sctlr;
    __asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(sctlr));
    __asm__ volatile("msr SCTLR_EL1, %0\n\tisb" :: "r"(sctlr | 1));
    report("mmu", "on", 1);

    report("mmu", "user_el1_read", rd64(USER_VA + 8));
    report("mmu", "high_read", rd64(HIGH_VA + ((u64)pages[2] - 0x40000000ULL)));
    report("mmu", "tagged_read", rd64(((u64)pages[3]) | (0x5aULL << 56)));

    wr64(USER_VA + 0x1000, 5);                  /* EL1 write to read-only */
    fault_report("ro_write");
    (void)rd64(USER_VA + 0x2000);               /* access flag */
    fault_report("af");
    (void)rd64(USER_VA + 0x5000);               /* level-3 translation */
    fault_report("l3");
    (void)rd64(USER_VA + 0x40000000ULL);        /* level-1 translation */
    fault_report("l1");
    (void)rd64(0x0000100000000000ULL);          /* level-0 translation */
    fault_report("l0");

    report("mmu", "at_ok", at("r", USER_VA + 8));
    report("mmu", "at_fault", at("r", USER_VA + 0x5000));
    report("mmu", "at_el0w", at("w", USER_VA));

    /* EL0: an EL0-readable read, an EL1-only write, a UXN fetch. */
    u64 user_seen;
    __asm__ volatile(
        "adr x0, 1f\n\t"
        "adrp x1, el1_back\n\tadd x1, x1, :lo12:el1_back\n\tstr x0, [x1]\n\t"
        "msr ELR_EL1, %1\n\tmsr SPSR_EL1, xzr\n\tmsr SP_EL0, %2\n\t"
        "mov x1, %3\n\tmov x2, #1\n\tmov x3, %4\n\tmov x4, %5\n\t"
        "eret\n"
        "1:\n\t"
        "mov %0, x0\n\t"
        : "=r"(user_seen)
        : "r"(USER_VA + 0x8000), "r"((u64)pages[6] + 4096), "r"(USER_VA), "r"(USER_VA + 0x1000), "r"(USER_VA + 0x3000)
        : "x0", "x1", "x2", "x3", "x4", "x30", "memory");
    report("mmu", "user_seen", user_seen);
    report("mmu", "faults", nfault);
    fault_report("last_el0");

    /* ASID 2, no TLBI: the same VA, another page. Then back to ASID 1. */
    u64 before = rd64(USER_VA);
    __asm__ volatile("msr TTBR0_EL1, %0\n\tisb" :: "r"((u64)l0b | (2ULL << 48)));
    u64 other = rd64(USER_VA);
    __asm__ volatile("msr TTBR0_EL1, %0\n\tisb" :: "r"((u64)l0 | (1ULL << 48)));
    report("mmu", "asid1", before);
    report("mmu", "asid2", other);
    report("mmu", "asid1_again", rd64(USER_VA));

    /* The demand pager: L3 entries 16-23 start empty. */
    pager_on = 1;
    u64 sum = 0;
    for (u64 i = 16; i < 24; i++) sum += rd64(USER_VA + (i << 12) + 0x18);
    pager_on = 0;
    report("mmu", "pager_sum", sum);
    report("mmu", "pager_fills", pager_fills);
    return 0;
}
