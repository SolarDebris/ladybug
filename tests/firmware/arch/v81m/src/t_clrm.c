/* t_clrm: ARMv8.1-M CLRM (clear a list of core registers and/or APSR),
 * and VSCCLRM (clear FP registers, secure state) with the FPU enabled.
 * Each case loads known values into r0-r12 and LR, sets NZCVQ and GE,
 * runs one CLRM, then records all fourteen registers and APSR. */
#include "rt.h"

/* case(out): r0 = u32 out[15]: r0..r12, lr, apsr (after the CLRM). */
#define CLRM_CASE(name, list) __asm__( \
    ".text\n .thumb\n .p2align 2\n .global " #name "\n .thumb_func\n" #name ":\n" \
    "  push {r4-r11, lr}\n" \
    "  push {r0}\n" \
    "  ldr r0, =0xf80f0000\n  msr apsr_nzcvqg, r0\n" \
    "  ldr r0, =0x10101010\n ldr r1, =0x11111111\n ldr r2, =0x12121212\n ldr r3, =0x13131313\n" \
    "  ldr r4, =0x14141414\n ldr r5, =0x15151515\n ldr r6, =0x16161616\n ldr r7, =0x17171717\n" \
    "  ldr r8, =0x18181818\n ldr r9, =0x19191919\n ldr r10, =0x1a1a1a1a\n ldr r11, =0x1b1b1b1b\n" \
    "  ldr r12, =0x1c1c1c1c\n ldr lr, =0x1e1e1e1e\n" \
    "  clrm " list "\n" \
    "  push {r0-r12, lr}\n" \
    "  mrs r0, apsr\n  push {r0}\n" \
    "  ldr r1, [sp, #60]\n" \
    "  ldr r0, [sp], #4\n  str r0, [r1, #56]\n" \
    "  movs r2, #0\n" \
    "1: ldr r0, [sp], #4\n  str r0, [r1, r2]\n  adds r2, #4\n  cmp r2, #56\n  bne 1b\n" \
    "  add sp, #4\n" \
    "  pop {r4-r11, pc}\n" \
    "  .ltorg\n"); \
    void name(u32 *out);

CLRM_CASE(clrm_all, "{r0-r12, lr, apsr}")
CLRM_CASE(clrm_low, "{r0-r3}")
CLRM_CASE(clrm_mixed, "{r1, r3, r5, r7, r9, r11, apsr}")
CLRM_CASE(clrm_apsr, "{apsr}")
CLRM_CASE(clrm_lr, "{r12, lr}")
CLRM_CASE(clrm_one, "{r8}")

static void run(const char *label, void (*fn)(u32 *)){
    u32 out[15];
    for (u32 i = 0; i < 15; i++) out[i] = 0xcccccccc;
    fn(out);
    u32 regs = 0, mask = 0;
    for (u32 i = 0; i < 14; i++) {
        regs = ((regs << 3) | (regs >> 29)) ^ out[i];
        if (out[i] == 0) mask |= 1u << i;
    }
    report("clrm", label, mask);
    report("clrm", "apsr", out[14]);
    report("clrm", "regs", regs);
}

/* VSCCLRM: needs the FPU on (CPACR CP10/CP11) and secure state. */
static u32 vscclrm_case(u32 which){
    u32 s[8];
    __asm__ volatile(
        ".fpu fpv5-d16\n"
        "vmov.f32 s0, #1.0\n vmov.f32 s1, #2.0\n vmov.f32 s2, #3.0\n vmov.f32 s3, #4.0\n"
        "vmov.f32 s4, #5.0\n vmov.f32 s5, #6.0\n vmov.f32 s30, #7.0\n vmov.f32 s31, #8.0\n"
        ::: "memory");
    if (which == 0) __asm__ volatile(".fpu fpv5-d16\n vscclrm {s0-s31, vpr}" ::: "memory");
    else if (which == 1) __asm__ volatile(".fpu fpv5-d16\n vscclrm {s1-s4, vpr}" ::: "memory");
    else __asm__ volatile(".fpu fpv5-d16\n vscclrm {d15, vpr}" ::: "memory");
    __asm__ volatile(
        ".fpu fpv5-d16\n"
        "vmov %0, s0\n vmov %1, s1\n vmov %2, s2\n vmov %3, s3\n"
        "vmov %4, s4\n vmov %5, s5\n vmov %6, s30\n vmov %7, s31\n"
        : "=r"(s[0]),"=r"(s[1]),"=r"(s[2]),"=r"(s[3]),"=r"(s[4]),"=r"(s[5]),"=r"(s[6]),"=r"(s[7]));
    u32 h = 0;
    for (u32 i = 0; i < 8; i++) h = ((h << 4) | (h >> 28)) ^ s[i];
    return h;
}

int main(void){
    run("all", clrm_all);
    run("low", clrm_low);
    run("mixed", clrm_mixed);
    run("apsr_only", clrm_apsr);
    run("r12_lr", clrm_lr);
    run("one", clrm_one);
    SCB_CPACR |= 0xfu << 20;
    __asm__ volatile("dsb\n isb");
    report("vscclrm", "all", vscclrm_case(0));
    report("vscclrm", "s1_s4", vscclrm_case(1));
    report("vscclrm", "d15", vscclrm_case(2));
    return 0;
}
