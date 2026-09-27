/* t_lpae (ARMv7-A LPAE long-descriptor, QEMU virt cortex-a15).
 * TTBCR.EAE=1 selects the 64-bit long-descriptor format. A 4-entry level-1
 * table of 1GB blocks identity-maps 0x00000000-0xffffffff except that the
 * 0x40000000 GB is RAM (normal) and one extra probe is made read-only via a
 * level-2 table of 2MB blocks. MAIR0 gives Attr0 = device, Attr1 = normal.
 * Checks: MMU on under LPAE, RAM read/write, a write to the RO 2MB block
 * faults with the long-descriptor DFSR (LPAE bit 9 set, FS=permission L2),
 * and DFAR. */
#include "rt.h"
typedef unsigned long long u64;
static u64 __attribute__((aligned(32))) l1[4];
static u64 __attribute__((aligned(4096))) l2[512];   /* for the 0x40000000 GB */
static volatile u32 dfsr_seen, dfar_seen, hits;
void dabt_c(u32 far, u32 fsr, u32 *pc) { dfar_seen = far; dfsr_seen = fsr; hits++; *pc += 4; }
#define AF (1ULL << 10)
#define BLOCK(pa, attr, ap) (((u64)(pa)) | ((u64)(attr) << 2) | ((u64)(ap) << 6) | AF | 1ULL)
int main(void) {
    /* L1: 0-1GB device block (UART at 0x09000000), 1-2GB via L2, rest invalid */
    l1[0] = BLOCK(0x00000000u, 0, 0);            /* device, RW */
    l1[1] = ((u64)(u32)l2) | 3ULL;               /* table descriptor */
    l1[2] = 0; l1[3] = 0;
    for (u32 i = 0; i < 512; i++)
        l2[i] = BLOCK(0x40000000u + i * 0x200000u, 1, 0);   /* normal RW 2MB */
    l2[(0x41000000u - 0x40000000u) >> 21] = BLOCK(0x41000000u, 1, 2); /* AP[2:1]=10: RO */
    __asm__ volatile("mcr p15,0,%0,c10,c2,0"::"r"(0x0000ff00u));       /* MAIR0: A0=dev, A1=normal WB */
    __asm__ volatile("mcrr p15,0,%0,%1,c2"::"r"((u32)l1),"r"(0u));     /* TTBR0 (64-bit) */
    __asm__ volatile("mcr p15,0,%0,c2,c0,2"::"r"(0x80000000u));        /* TTBCR.EAE=1, T0SZ=0 */
    __asm__ volatile("mcr p15,0,%0,c8,c7,0\n\tdsb\n\tisb"::"r"(0u));
    u32 s; __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(s));
    __asm__ volatile("mcr p15,0,%0,c1,c0,0\n\tisb"::"r"(s | 1u));
    report("lpae", "mmu_on", 1);
    volatile u32 *rw = (u32 *)0x40200000u; *rw = 0xabcd; report("lpae", "rw", *rw);
    hits = 0;
    volatile u32 *ro = (u32 *)0x41000000u; *ro = 1;
    report("lpae", "ro_dfsr", (dfsr_seen & 0x23f) | (hits << 12));   /* LPAE bit9 + FS[5:0] */
    report("lpae", "ro_dfar", dfar_seen);
    return 0;
}
