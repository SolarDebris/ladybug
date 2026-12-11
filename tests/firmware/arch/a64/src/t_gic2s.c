/* t_gic2s: the Non-secure view of a GICv2 with the Security Extensions
 * (QEMU's virt,secure=on, from Non-secure EL2), against QEMU's
 * gic_cpu_read and gic_cpu_write (PLAN.md M33 FT-2's proofreading).
 * GICC_RPR idle is 0xff in either view (gic_get_running_priority tests
 * idle before it shifts); the Non-secure GICC_BPR is ABPR, but under
 * GICC_CTLR.CBPR it reads as BPR + 1, at most 7, and ignores a write;
 * GICC_ABPR is RAZ/WI to it. Polled, IRQ and FIQ masked. */
#include "el3rt.h"

#define N "t_gic2s"
#define GICD 0x08000000ULL
#define GICC 0x08010000ULL
#define REG32(a) (*(volatile u32 *)(a))
#define D(o) REG32(GICD + (o))
#define C(o) REG32(GICC + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))

static u64 stk_el2[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))
static const char *tag;

static void view(const char *who) {
    puts_(N ": -- ");
    puts_(who);
    putc_(' ');
    puts_(tag);
    putc_('\n');
    report(N, "ctlr", C(0x000));
    report(N, "pmr", C(0x004));
    report(N, "bpr", C(0x008));
    report(N, "abpr", C(0x01c));
    report(N, "rpr", C(0x014));
    report(N, "hppir", C(0x018));
}

static void ns_el2(void) {
    view("ns");
    C(0x008) = 6;
    report(N, "ns bpr after 6", C(0x008));
    C(0x01c) = 2;
    report(N, "ns abpr after 2", C(0x01c));
    u32 a = C(0x00c);
    report(N, "ns iar", a);
    report(N, "ns rpr active", C(0x014));
    if ((a & 0x3ff) < 1020) C(0x010) = a;
    report(N, "ns rpr done", C(0x014));
    back_smc();
}

static void round(const char *t) {
    tag = t;
    view("s");
    run_at(ns_el2, SPSR_EL2H, TOP(stk_el2));
    view("s after");
}

int main(void) {
    MSR(VBAR_EL3, vec_el3);
    MSR(SCR_EL3, MRS(SCR_EL3) | 1 | (1 << 8) | (1 << 10));
    D(0x000) = 3;
    D(0x084) = 1u << 9;              /* 41 group 1, 40 group 0 */
    D(0x104) = 3u << 8;
    DB(0x400 + 40) = 0x40;
    DB(0x400 + 41) = 0xc0;
    C(0x004) = 0xff;
    C(0x008) = 2;
    C(0x01c) = 4;
    C(0x000) = 3;
    round("idle");
    C(0x000) = 3 | 0x10;
    round("cbpr");
    C(0x008) = 7;
    round("cbpr, bpr 7");
    C(0x008) = 2;
    C(0x000) = 3;
    /* Group 1's 41 pending: the Non-secure world acknowledges it. */
    D(0x204) = 1u << 9;
    round("41 pending");
    /* Group 0's 40 active in the Secure world: the Non-secure RPR. */
    D(0x204) = 1u << 8;
    u32 a = C(0x00c);
    report(N, "s iar", a);
    round("40 active");
    C(0x010) = a;
    round("end");
    finish();
}
