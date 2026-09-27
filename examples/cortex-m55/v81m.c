/*
 * ARMv8.1-M on a Cortex-M55 without MVE, for ladybug vs QEMU -M mps3-an547:
 * the code clang generates for scalar C at -O2 -- low-overhead loops
 * (WLS/DLS/LE), CSEL/CSINC/CSINV/CSNEG and their aliases -- plus hand-written
 * CLRM, DLS/LE, a WLS that skips its loop, and BF. Output and instruction trace
 * match QEMU:
 *
 *   clang --target=thumbv8.1m.main-none-eabi -march=armv8.1-m.main+dsp+fp.dp \
 *     -mfloat-abi=soft -mcmse -O2 -ffreestanding -nostdlib -fno-builtin -c v81m.c
 *   ld.lld -T v81m.ld v81m.o -o v81m.elf
 *   ladybug emu --machine machines/mps3-an547.json v81m.elf
 */
typedef unsigned int u32;
typedef int s32;
#define REG(a) (*(volatile u32 *)(a))
#define UART 0x59303000u

static void putc_(char c) { while (REG(UART + 4) & 1) {} REG(UART) = (u32)c; }
static void report(const char *l, u32 v) {
    while (*l) putc_(*l++);
    putc_(' ');
    for (int i = 28; i >= 0; i -= 4) putc_("0123456789abcdef"[(v >> i) & 15]);
    putc_('\n');
}

static u32 edge[] = { 0, 1, 2, 7, 0x80, 0xff, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0x12345678, 0xdeadbeef };
#define N (sizeof edge / sizeof edge[0])

__attribute__((noinline)) static u32 sum_loop(const u32 *p, u32 n) {
    u32 s = 0;
    for (u32 i = 0; i < n; i++) s += p[i] ^ (i * 0x9e3779b9u);
    return s;
}
__attribute__((noinline)) static u32 select_mix(s32 a, s32 b) {
    u32 x = a < b ? (u32)a : (u32)b + 1;       /* csinc */
    u32 y = a == b ? 0 : ~(u32)a;               /* csinv */
    u32 z = a > 0 ? (u32)a : -(u32)b;           /* csneg */
    return x ^ (y << 1) ^ (z << 2) ^ (a >= b);  /* cset */
}

void reset(void);
__attribute__((section(".vectors"), used))
void (*const vectors[2])(void) = { (void (*)(void))0x30010000, reset };

void reset(void) {
    REG(UART + 8) = 1;
    u32 h = 0;
    for (u32 n = 0; n <= N; n++) h = h * 31 + sum_loop(edge, n);
    report("loops", h);
    h = 0;
    for (u32 i = 0; i < N; i++)
        for (u32 j = 0; j < N; j++) h = h * 33 + select_mix((s32)edge[i], (s32)edge[j]);
    report("select", h);

    u32 r0, r1, r12, psr;
    __asm__ volatile(
        "mov r0, #1\n mov r1, #2\n mov r12, #3\n"
        "cmp r0, r0\n"                          /* Z set */
        "clrm {r0, r1, r12, apsr}\n"
        "mrs r3, apsr\n"
        "mov %0, r0\n mov %1, r1\n mov %2, r12\n mov %3, r3\n"
        : "=r"(r0), "=r"(r1), "=r"(r12), "=r"(psr) : : "r0", "r1", "r3", "r12", "cc");
    report("clrm", r0 | r1 | r12 | psr);

    u32 count;
    __asm__ volatile(
        "mov r2, #0\n mov r3, #5\n"
        "dls lr, r3\n"
        "1: add r2, r2, #3\n"
        "le lr, 1b\n"
        "mov %0, r2\n"
        : "=r"(count) : : "r2", "r3", "lr");
    report("dls_le", count);

    __asm__ volatile(
        "mov r2, #0\n mov r3, #0\n"
        "wls lr, r3, 2f\n"                      /* zero iterations: skipped */
        "1: add r2, r2, #1\n le lr, 1b\n"
        "2: mov %0, r2\n"
        : "=r"(count) : : "r2", "r3", "lr");
    report("wls_zero", count);

    __asm__ volatile(
        "mov r2, #0\n"
        "bf 3f, 4f\n"                           /* a hint: runs as a NOP */
        "add r2, r2, #7\n"
        "3: b 4f\n"
        "add r2, r2, #1\n"
        "4: mov %0, r2\n"
        : "=r"(count) : : "r2");
    report("bf", count);

    report("done", 0);
    for (;;) __asm__ volatile("wfi");
}
