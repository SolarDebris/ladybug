/* t_unal: unaligned accesses that cross into a region with other
 * permissions (PLAN.md M33 FT-2). QEMU's M-profile cores have 1 KiB pages
 * and look each page of an access up on its own: an access across a 1 KiB
 * (or 4 KiB) boundary into a read-only region faults on its second part,
 * MMFAR naming that part's first byte, and writes nothing; across a
 * boundary of a smaller region inside one page only its first byte is
 * looked up. Privileged, the background map under PRIVDEFENA for the rest.
 *
 *   arena+0x400..0x7ff    read-only
 *   arena+0x820..0x83f    read-only (32 bytes, inside a 1 KiB page)
 *   arena+0x1000..0x13ff  read-only
 *   (PMSAv7 has a read-write region over the whole arena under these.)
 */
#include "rt.h"
static u8 arena[8192] __attribute__((aligned(8192)));
#define T "unal"

static inline u32 rdh(u32 a) {
    u32 v = 0xdeaddeadu;
    __asm__ volatile("ldrh %0, [%1]" : "+l"(v) : "l"(a) : "memory");
    return v;
}
static inline void wrh(u32 a, u32 v) {
    __asm__ volatile("strh %1, [%0]" :: "l"(a), "l"(v) : "memory");
}

static void probe(const char *label, char kind, u32 a) {
    u32 v = 0;
    switch (kind) {
    case 'w': wr(a, 0x5a5a0000u | (a & 0xffffu)); break;
    case 'h': wrh(a, 0xa5a5u); break;
    case 'r': v = rd(a); break;
    default: v = rdh(a); break;
    }
    if (kind == 'r' || kind == 'g') report(T, label, v);
    faults(T, label);
}

int main(void) {
    const u32 A = (u32)arena;
#ifdef PMSA7
    /* Normal memory (TEX 0, C, B): unaligned accesses allowed. */
    MPU_RBAR = A | 0x10 | 0;
    MPU_RASR = RASR(1, 3, 0, 12) | (3u << 16);
    MPU_RBAR = (A + 0x400) | 0x10 | 1;
    MPU_RASR = RASR(1, 6, 0, 9) | (3u << 16);
    MPU_RBAR = (A + 0x820) | 0x10 | 2;
    MPU_RASR = RASR(1, 6, 0, 4) | (3u << 16);
    MPU_RBAR = (A + 0x1000) | 0x10 | 3;
    MPU_RASR = RASR(1, 6, 0, 9) | (3u << 16);
#else
    MPU_MAIR0 = 0xffu; /* attribute 0: Normal, write-back */
    MPU_RNR = 0;
    MPU_RBAR = RBAR8(A + 0x400, 3, 1);
    MPU_RLAR = RLAR8(A + 0x7ff, 0);
    MPU_RNR = 1;
    MPU_RBAR = RBAR8(A + 0x820, 3, 1);
    MPU_RLAR = RLAR8(A + 0x83f, 0);
    MPU_RNR = 2;
    MPU_RBAR = RBAR8(A + 0x1000, 3, 1);
    MPU_RLAR = RLAR8(A + 0x13ff, 0);
#endif
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    faults(T, "none_yet");

    probe("w 1k", 'w', A + 0x3fe);      /* into the 1 KiB region */
    probe("r 3fc", 'r', A + 0x3fc);     /* nothing of it written */
    probe("r 400", 'r', A + 0x400);
    probe("r 1k", 'r', A + 0x3fe);      /* a read may cross */
    probe("h 1k", 'h', A + 0x3ff);
    probe("g 3fe", 'g', A + 0x3fe);
    probe("w 1k out", 'w', A + 0x7fe);  /* starts in the read-only part */
    probe("w 32", 'w', A + 0x81e);      /* into the 32 bytes: one page */
    probe("r 81c", 'r', A + 0x81c);
    probe("r 820", 'r', A + 0x820);
    probe("w 32 out", 'w', A + 0x83e);  /* starts in them */
    probe("w 4k", 'w', A + 0xffe);      /* into the region at 4 KiB */
    probe("r ffc", 'r', A + 0xffc);
    probe("w 4k b", 'w', A + 0xfff);
    probe("r 1000", 'r', A + 0x1000);
    return 0;
}
