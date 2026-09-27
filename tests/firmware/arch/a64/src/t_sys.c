/* t_sys (AArch64 system, QEMU virt).
 * QEMU boots -kernel at EL1 by default, but with -M virt,virtualization=on it
 * can start at EL2; this test reads CurrentEL and, if at EL2, drops to EL1
 * via ERET, then continues. It also:
 *  - reads CNTFRQ / MIDR / ID_AA64MMFR0 (system-register reads);
 *  - sets up a 4K-granule identity MMU for the low 1GB (one L1 block entry
 *    covering 0-1GB as a 1GB block), enables it, and reads back;
 *  - takes a data abort from an unmapped VA and checks ESR_EL1.EC = 0x24/0x25
 *    (data abort) with the faulting address in FAR_EL1;
 *  - makes a PSCI call (PSCI_VERSION via HVC/SMC) and reports the version.
 */
#include "rt.h"
extern char vectors[];
static volatile u64 esr_seen, far_seen, abort_hits;
void el1_sync(u64 *frame, u64 esr, u64 far) {
    esr_seen = esr; far_seen = far; abort_hits++;
    frame[31] += 4;  /* skip faulting instruction (elr saved at slot 31) */
}
static u64 rd(const char *nm) { (void)nm; return 0; }
static u64 __attribute__((aligned(4096))) l1[512];
int main(void) {
    u64 el; __asm__ volatile("mrs %0, CurrentEL":"=r"(el)); el >>= 2;
    report("sys", "boot_el", el);
    if (el == 2) {
        /* configure EL1 to be AArch64 and drop to it via ERET */
        __asm__ volatile(
            "mov x0, #(1<<31)\n\tmsr HCR_EL2, x0\n\t"      /* RW=1: EL1 is AArch64 */
            "mov x0, #0x3c5\n\tmsr SPSR_EL2, x0\n\t"       /* EL1h, DAIF masked */
            "adr x0, 1f\n\tmsr ELR_EL2, x0\n\t"
            "mov x0, sp\n\tmsr SP_EL1, x0\n\t"
            "eret\n\t1:" ::: "x0", "memory");
        __asm__ volatile("mrs %0, CurrentEL":"=r"(el)); el >>= 2;
    }
    report("sys", "current_el", el);
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb"::"r"(vectors));
    u64 v;
    __asm__ volatile("mrs %0, CNTFRQ_EL0":"=r"(v)); report("sys", "cntfrq", v);
    __asm__ volatile("mrs %0, MIDR_EL1":"=r"(v)); report("sys", "midr", v);
    __asm__ volatile("mrs %0, ID_AA64MMFR0_EL1":"=r"(v)); report("sys", "mmfr0", v & 0xf);
    /* 4K-granule identity map: one 1GB block at L1[1] covers 0x40000000.. */
    for (int i = 0; i < 512; i++) l1[i] = 0;
    l1[0] = (0ULL) | (1ULL<<0) /*valid*/ | (0ULL<<1) /*block*/ | (1ULL<<10)/*AF*/ | (0ULL<<2)/*AttrIdx0*/;
    l1[1] = (0x40000000ULL) | 1 | (1ULL<<10);   /* 0x40000000-0x7fffffff block, dev */
    __asm__ volatile("msr MAIR_EL1, %0"::"r"(0x00000000000000ffULL));  /* Attr0 = Normal WB */
    /* TCR: 4K granule, 39-bit VA (T0SZ=25), inner/outer WB, inner shareable */
    __asm__ volatile("msr TCR_EL1, %0"::"r"((25ULL) | (1ULL<<8) | (1ULL<<10) | (3ULL<<12) | (1ULL<<23)));
    __asm__ volatile("msr TTBR0_EL1, %0"::"r"((u64)l1));
    __asm__ volatile("dsb ish\n\tisb\n\ttlbi vmalle1\n\tdsb ish\n\tisb");
    u64 sctlr; __asm__ volatile("mrs %0, SCTLR_EL1":"=r"(sctlr));
    __asm__ volatile("msr SCTLR_EL1, %0\n\tisb"::"r"(sctlr | 1));  /* M=1 */
    report("sys", "mmu_on", 1);
    volatile u32 *p = (u32 *)0x40100000ULL; *p = 0xbeef; report("sys", "mmu_rw", *p);
    /* unmapped VA above the mapped 1GB -> data abort */
    abort_hits = 0;
    volatile u64 *bad = (u64 *)0x100000000ULL;   /* 4GB, beyond our two blocks */
    (void)*bad;
    report("sys", "dabt_ec", ((esr_seen >> 26) & 0x3f) | (abort_hits << 8));
    report("sys", "dabt_far", (u32)far_seen ^ (u32)(far_seen >> 32));
    /* PSCI: version via SMC (QEMU virt PSCI conduit is SMC at EL1) */
    register u64 x0 __asm__("x0") = 0x84000000;   /* PSCI_VERSION */
    __asm__ volatile("hvc #0":"+r"(x0)::"memory");  /* virt PSCI conduit at EL1 = HVC */
    report("sys", "psci_version", x0);
    (void)rd;
    return 0;
}
