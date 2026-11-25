/* t_be (ARMv7-A, BE8 on QEMU virt's Cortex-A15): SETEND BE makes every
 * data access big-endian, byte-swapped per access, while instructions stay
 * little-endian. Loads and stores of each size (and signed), LDRD/STRD,
 * LDM/STM, the exclusives (LDREXD: Rt is the word at the address), VFP
 * singles and doubles (a double's high word is the one at the address),
 * VLDM, and NEON element loads and stores of 16, 32 and 64 bits; MRS
 * showing E; and an SVC taken big-endian -- the handler runs in the
 * endianness SCTLR.EE names (little), and the return restores E. Each
 * group is hashed with the buffer it wrote.
 *
 * Built twice: -marm (t_be) and -mthumb (t_be_t). */
#include "rt.h"

static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }

#ifdef __thumb__
#define NAME "be_t"
#else
#define NAME "be"
#endif

static u8 src[64] __attribute__((aligned(16)));
static u8 dst[64] __attribute__((aligned(16)));

static void fill(void) {
    for (u32 k = 0; k < 64; k++) { src[k] = (u8)(k * 29 + 0x81); dst[k] = 0; }
}

static void mdst(void) { for (u32 k = 0; k < 64; k += 4) m(*(u32 *)(dst + k)); }

static void scalar(void) {
    fill();
    h = 0;
    /* The results go after what the stores wrote, little-endian (stored
     * once SETEND LE is back): dst[24..63]. */
    __asm__ volatile(
        "setend be\n\t"
        "ldr r2, [%0]\n\t"
        "ldrh r3, [%0, #6]\n\t"
        "ldrsh r6, [%0, #10]\n\t"
        "ldrb r8, [%0, #3]\n\t"
        "ldrsb r9, [%0, #13]\n\t"
        "ldr r10, [%0, #1]\n\t"          /* unaligned word */
        "ldrd r4, r5, [%0, #16]\n\t"
        "str r2, [%1]\n\t"
        "strh r6, [%1, #4]\n\t"
        "strb r2, [%1, #7]\n\t"
        "strd r4, r5, [%1, #8]\n\t"
        "str r10, [%1, #17]\n\t"         /* unaligned word */
        "mrs r12, cpsr\n\t"
        "setend le\n\t"
        "mrs lr, cpsr\n\t"
        "add %1, %1, #24\n\t"
        "stmia %1, {r2, r3, r4, r5, r6, r8, r9, r10, r12, lr}\n\t"
        :
        : "r"(src), "r"(dst)
        : "memory", "r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10", "r12", "lr");
    mdst();
    report(NAME, "scalar", h);
}

static void multiple(void) {
    fill();
    h = 0;
    /* Four words in big-endian, out again big-endian (so dst equals src's
     * bytes), then the registers themselves stored little-endian. */
    __asm__ volatile(
        "setend be\n\t"
        "ldm %0, {r2, r3, r4, r5}\n\t"
        "stmia %1, {r2, r3, r4, r5}\n\t"
        "setend le\n\t"
        "add %1, %1, #32\n\t"
        "stmia %1, {r2, r3, r4, r5}\n\t"
        :
        : "r"(src + 20), "r"(dst + 4)
        : "memory", "r2", "r3", "r4", "r5");
    mdst();
    report(NAME, "ldm/stm", h);
}

static void exclusive(void) {
    u32 v[6];
    fill();
    h = 0;
    __asm__ volatile(
        "setend be\n\t"
        "ldrex %0, [%6]\n\t"
        "strex %1, %0, [%7]\n\t"
        "ldrexd r2, r3, [%8]\n\t"
        "mov %2, r2\n\t"
        "mov %3, r3\n\t"
        "strexd %4, r2, r3, [%9]\n\t"
        "ldrexh %5, [%6]\n\t"
        "clrex\n\t"
        "setend le\n\t"
        : "=&r"(v[0]), "=&r"(v[1]), "=&r"(v[2]), "=&r"(v[3]), "=&r"(v[4]), "=&r"(v[5])
        : "r"(src + 4), "r"(dst), "r"(src + 24), "r"(dst + 16)
        : "memory", "r2", "r3");
    for (u32 k = 0; k < 6; k++) m(v[k]);
    mdst();
    report(NAME, "exclusive", h);
}

static void fp(void) {
    u32 v[6];
    fill();
    h = 0;
    __asm__ volatile(
        "setend be\n\t"
        "vldr s0, [%6]\n\t"
        "vldr d17, [%6, #8]\n\t"
        "vldmia %7, {d18-d19}\n\t"
        "vstr d17, [%8]\n\t"
        "vstr s0, [%8, #12]\n\t"
        "vstmia %9, {d18-d19}\n\t"
        "setend le\n\t"
        "vmov %0, s0\n\t"
        "vmov %1, %2, d17\n\t"
        "vmov %3, %4, d18\n\t"
        "vmov %5, s1\n\t"
        : "=&r"(v[0]), "=&r"(v[1]), "=&r"(v[2]), "=&r"(v[3]), "=&r"(v[4]), "=&r"(v[5])
        : "r"(src), "r"(src + 32), "r"(dst), "r"(dst + 24)
        : "memory", "s0", "s1", "d17", "d18", "d19");
    for (u32 k = 0; k < 5; k++) m(v[k]);
    mdst();
    report(NAME, "vfp", h);
}

static void neon(void) {
    u32 v[8];
    fill();
    h = 0;
    __asm__ volatile(
        "setend be\n\t"
        "vld1.16 {d16}, [%8]\n\t"
        "vld1.32 {d17}, [%8]\n\t"
        "vld1.64 {d18}, [%8]\n\t"
        "vld1.8 {d19}, [%8]\n\t"
        "vst1.16 {d16}, [%9]\n\t"
        "vst1.32 {d16}, [%10]\n\t"
        "vst1.64 {d17}, [%11]\n\t"
        "setend le\n\t"
        "vmov %0, %1, d16\n\t"
        "vmov %2, %3, d17\n\t"
        "vmov %4, %5, d18\n\t"
        "vmov %6, %7, d19\n\t"
        : "=&r"(v[0]), "=&r"(v[1]), "=&r"(v[2]), "=&r"(v[3]), "=&r"(v[4]), "=&r"(v[5]), "=&r"(v[6]), "=&r"(v[7])
        : "r"(src + 40), "r"(dst), "r"(dst + 8), "r"(dst + 16)
        : "memory", "d16", "d17", "d18", "d19");
    for (u32 k = 0; k < 8; k++) m(v[k]);
    mdst();
    report(NAME, "neon", h);
}

/* An SVC taken while big-endian: the handler (start.S, little-endian code
 * that loads the SVC instruction to decode its immediate) runs with E =
 * SCTLR.EE = 0, and the exception return brings E back. */
extern volatile u32 svc_imm;
static void exception(void) {
    u32 before, after, w;
    fill();
    h = 0;
    __asm__ volatile(
        "setend be\n\t"
        "mrs %0, cpsr\n\t"
        "svc #0x42\n\t"
        "mrs %1, cpsr\n\t"
        "ldr %2, [%3]\n\t"
        "setend le\n\t"
        : "=&r"(before), "=&r"(after), "=&r"(w)
        : "r"(src)
        : "memory", "lr");
    m(before & (1 << 9));
    m(after & (1 << 9));
    m(w);
    m(svc_imm);
    report(NAME, "exception", h);
}

int main(void) {
    u32 cpacr;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(cpacr));
    __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(cpacr | (0xfu << 20)));
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    scalar();
    multiple();
    exclusive();
    fp();
    neon();
    exception();
    return 0;
}
