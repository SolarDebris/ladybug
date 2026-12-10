/* More MPU probes (PLAN.md M33 FT-2, the stage 2 proofreading): regions
 * smaller than 1 KiB, unaligned accesses across a 32-byte, a 1 KiB and a
 * 4 KiB boundary into a read-only region (QEMU checks each 1 KiB page of
 * an access on its own: the second part faults, DFAR names it), XN under
 * a run of code and a T32 instruction, and User mode against a
 * privileged-only region. */
#include "rt.h"
#define AREA 0x00800000u

static void region(u32 n, u32 base, u32 sizef, u32 srd, u32 ap, u32 xn, u32 en) {
    __asm__ volatile("mcr p15, 0, %0, c6, c2, 0" :: "r"(n));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 0" :: "r"(base));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 4" :: "r"((xn << 12) | (ap << 8) | 0x0bu));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 2\n\tisb" :: "r"((srd << 8) | (sizef << 1) | en) : "memory");
}
static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rdh(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldrh %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }

static u32 ex(u32 a) {
    u32 r;
    __asm__ volatile(
        "adr r1, 1f\n\t"
        "movw r2, #:lower16:pabt_resume\n\t"
        "movt r2, #:upper16:pabt_resume\n\t"
        "str r1, [r2]\n\t"
        "mov r0, #0\n\t"
        "blx %1\n\t"
        "1:\n\t"
        "mov %0, r0"
        : "=r"(r) : "r"(a) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
    return r;
}
static void P(const char *l, char kind, u32 a) {
    u32 d0 = n_dabt, p0 = n_pabt, v = 0;
    switch (kind) {
    case 'r': v = rd(a); break;
    case 'h': v = rdh(a); break;
    case 'w': wr(a, 0x5a5a0000u | (a & 0xffffu)); break;
    default: v = ex(a); break;
    }
    if (n_dabt != d0) { report(l, "dabt fsr", last_fsr); report(l, "dabt far", last_far); }
    else if (n_pabt != p0) { report(l, "pabt fsr", last_fsr); report(l, "pabt far", last_far); }
    else report(l, "ok", v);
}

static void (*volatile user_fn)(void);
void svc_c(u32 *f) { f[F_SPSR] = (f[F_SPSR] & ~0x1fu) | 0x13u; }
static void run_user(void (*fn)(void)) {
    user_fn = fn;
    __asm__ volatile(
        "cps #0x1f\n\t"
        "cps #0x10\n\t"
        "movw r0, #:lower16:user_fn\n\t"
        "movt r0, #:upper16:user_fn\n\t"
        "ldr r0, [r0]\n\t"
        "blx r0\n\t"
        "svc #1"
        ::: "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
}
static void user_probes(void) {
    P("usr b priv", 'x', AREA + 0x6000);
    P("usr r priv", 'r', AREA + 0x6024);
    P("usr b priv2", 'x', AREA + 0x6000);
}
int main(void) {
    u32 s = rd_sctlr();
    /* A run of "add r0, r0, #1" x 16 then bx lr, at AREA+0x2000 (crosses
     * into a 32-byte XN region at AREA+0x2020). */
    for (u32 i = 0; i < 16; i++) wr(AREA + 0x2000 + 4 * i, 0xe2800001u);
    wr(AREA + 0x2040, 0xe12fff1eu);
    /* mov r0,#1; bx lr at 0x3000 */
    wr(AREA + 0x3000, 0xe3a00001u); wr(AREA + 0x3004, 0xe12fff1eu);
    /* Thumb movw r0,#1 straddling a 32-byte XN region at 0x5020, and a 1K XN region at 0x5400 */
    *(volatile u16 *)(AREA + 0x501e) = 0xf240; *(volatile u16 *)(AREA + 0x5020) = 0x0001; *(volatile u16 *)(AREA + 0x5022) = 0x4770;
    *(volatile u16 *)(AREA + 0x53fe) = 0xf240; *(volatile u16 *)(AREA + 0x5400) = 0x0001; *(volatile u16 *)(AREA + 0x5402) = 0x4770;
    wr(AREA + 0x6000, 0xe3a00001u); wr(AREA + 0x6004, 0xea000005u);
    wr(AREA + 0x6020, 0xe2800001u); wr(AREA + 0x6024, 0xe12fff1eu);
    region(0, 0x00000000u, 26, 0, 3, 0, 1);
    region(8, AREA + 0x6020, 4, 0, 1, 0, 1);
    region(6, AREA + 0x5020, 4, 0, 3, 1, 1);
    region(7, AREA + 0x5400, 9, 0, 3, 1, 1);
    region(1, 0xff000000u, 23, 0, 3, 1, 1);
    /* 32 bytes read-only at AREA+0x20 */
    region(2, AREA + 0x20, 4, 0, 6, 0, 1);
    /* 1 KiB read-only at AREA+0x400 */
    region(3, AREA + 0x400, 9, 0, 6, 0, 1);
    /* 32 bytes XN at AREA+0x2020 */
    region(4, AREA + 0x2020, 4, 0, 3, 1, 1);
    /* 64 bytes no access at AREA+0x1000 (size < 256: no subregions even with SRD bits) */
    region(5, AREA + 0x1000, 5, 0xff, 0, 0, 1);
    wr_sctlr(s | 1u);
    P("r32 below", 'w', AREA + 0x1c);
    P("r32 in", 'w', AREA + 0x20);
    P("r32 end", 'w', AREA + 0x3c);
    P("r32 after", 'w', AREA + 0x40);
    P("r32 rd", 'r', AREA + 0x20);
    P("r32 again", 'w', AREA + 0x24);
    P("unal 1k", 'w', AREA + 0x3fe);
    P("unal 1k", 'r', AREA + 0x3fe);
    P("unal 32", 'w', AREA + 0x1e);
    P("unal 32h", 'h', AREA + 0x1f);
    P("unal 32w", 'w', AREA + 0x3e);
    P("unal 4k", 'w', AREA + 0xffe);
    P("srd64", 'r', AREA + 0x1000);
    P("srd64", 'r', AREA + 0x103c);
    P("x run", 'x', AREA + 0x2000);
    P("x run2", 'x', AREA + 0x2000);
    P("x 3000", 'x', AREA + 0x3000);
    P("t32 32", 'x', AREA + 0x501f);
    P("t32 1k", 'x', AREA + 0x53ff);
    P("priv b priv", 'x', AREA + 0x6000);
    P("priv r priv", 'r', AREA + 0x6024);
    run_user(user_probes);
    P("priv b priv2", 'x', AREA + 0x6000);
    /* remove the XN region, run again */
    region(4, AREA + 0x2020, 4, 0, 3, 1, 0);
    P("x run3", 'x', AREA + 0x2000);
    wr_sctlr(s);
    report("x", "dabts", n_dabt);
    report("x", "pabts", n_pabt);
    return 0;
}
