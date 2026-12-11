/* t_gic2c (ARMv7-A on QEMU virt): the GICv2 CPU interface's registers
 * QEMU does not have, and its offsets taken exactly (PLAN.md M33 FT-2's
 * proofreading). QEMU's gic_cpu_read and gic_cpu_write know no GICC_AIAR,
 * GICC_AEOIR or GICC_AHPPIR (0x20, 0x24, 0x28): they read zero and
 * ignore writes, so nothing is acknowledged through them. A register is
 * its exact offset: a byte or halfword access inside one, off its first
 * byte, reads zero and writes nothing. Polled, IRQ and FIQ masked. */
#include "rt.h"
#define N "gic2c"
#define GICD 0x08000000u
#define GICC 0x08010000u
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
#define C8(o) (*(volatile u8 *)(GICC + (o)))
#define C16(o) (*(volatile u16 *)(GICC + (o)))
#define DB(o) (*(volatile u8 *)(GICD + (o)))

int main(void) {
    __asm__ volatile("cpsid if");
    D(0x000) = 3;
    C(0x000) = 3 | 4;
    C(0x004) = 0xff;
    D(0x104) = 3u << 8;
    DB(0x400 + 40) = 0x80;
    DB(0x400 + 41) = 0x40;
    /* 40 (group 0) pending. */
    D(0x204) = 1u << 8;
    report(N, "ahppir", C(0x028));
    report(N, "aiar", C(0x020));
    report(N, "ispendr1", D(0x204));
    report(N, "isactiver1", D(0x304));
    report(N, "hppir", C(0x018));
    u32 a = C(0x00c);
    report(N, "iar", a);
    C(0x024) = a;
    report(N, "rpr after aeoir", C(0x014));
    report(N, "isactiver1 after aeoir", D(0x304));
    C(0x010) = a;
    report(N, "rpr after eoir", C(0x014));
    /* 41 made group 1 and pending: the same. */
    D(0x084) = 1u << 9;
    D(0x204) = 1u << 9;
    report(N, "ahppir g1", C(0x028));
    report(N, "aiar g1", C(0x020));
    report(N, "hppir g1", C(0x018));
    a = C(0x00c);
    report(N, "iar g1", a);
    C(0x024) = a;
    report(N, "rpr after aeoir g1", C(0x014));
    C(0x010) = a;
    report(N, "rpr after eoir g1", C(0x014));
    /* Bytes and halfwords. */
    C(0x004) = 0xa5;
    C(0x008) = 3;
    report(N, "ctlr b0", C8(0x000));
    report(N, "ctlr b1", C8(0x001));
    report(N, "ctlr h0", C16(0x000));
    report(N, "ctlr h2", C16(0x002));
    report(N, "pmr b0", C8(0x004));
    report(N, "pmr b1", C8(0x005));
    report(N, "pmr b3", C8(0x007));
    report(N, "bpr b0", C8(0x008));
    report(N, "bpr b2", C8(0x00a));
    report(N, "iidr b0", C8(0x0fc));
    report(N, "iidr b1", C8(0x0fd));
    report(N, "iidr h2", C16(0x0fe));
    C8(0x005) = 0x11;
    report(N, "pmr after b1 write", C(0x004));
    C8(0x004) = 0x33;
    report(N, "pmr after b0 write", C(0x004));
    C16(0x006) = 0x77;
    report(N, "pmr after h2 write", C(0x004));
    C8(0x001) = 0xff;
    report(N, "ctlr after b1 write", C(0x000));
    /* An acknowledge by a byte read off the register's first byte: none. */
    D(0x204) = 1u << 8;
    report(N, "iar b1", C8(0x00d));
    report(N, "hppir b1", C8(0x019));
    report(N, "iar b0", C8(0x00c));
    report(N, "isactiver1", D(0x304));
    C8(0x011) = 40;
    report(N, "rpr after eoir b1", C(0x014));
    C8(0x010) = 40;
    report(N, "rpr after eoir b0", C(0x014));
    report(N, "apr2 b0", C8(0x0d8));
    report(N, "dir b1", 0);
    C(0x000) = 0;
    D(0x000) = 0;
    finish();
}
