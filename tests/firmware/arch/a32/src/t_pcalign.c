/* t_pcalign (ARMv5TE, the ARM926 on versatilepb): the PC alignment fault
 * below ARMv7 (PLAN.md M33 FT-2's second proofreading; from its
 * reproduction). BX and POP {pc} to code + 2 are a prefetch abort whose
 * IFSR reads 1 (alignment) on QEMU; MOV pc clears bits 1:0 and runs. */
#include "rt.h"
#define N "t_pcalign"
volatile u32 n, ifsr, lr_, resume;
__attribute__((naked)) void pabt_h(void) {
    __asm__("sub sp, sp, #0\n push {r0-r3}\n"
            "mrc p15, 0, r0, c5, c0, 1\n ldr r1, =ifsr\n str r0, [r1]\n"
            "ldr r1, =lr_\n str lr, [r1]\n ldr r1, =n\n ldr r0, [r1]\n add r0, r0, #1\n str r0, [r1]\n"
            "ldr r1, =resume\n ldr lr, [r1]\n pop {r0-r3}\n movs pc, lr\n");
}
static u32 go(u32 a, int how) {
    u32 r;
    __asm__ volatile("adr r1, 1f\n ldr r2, =resume\n str r1, [r2]\n mov r0, #0\n mov lr, r1\n"
        "cmp %2, #0\n bxeq %1\n push {%1}\n cmp %2, #1\n popeq {pc}\n pop {r3}\n mov pc, r3\n 1:\n mov %0, r0\n"
        : "=&r"(r) : "r"(a), "r"(how) : "r0","r1","r2","r3","r12","lr","memory","cc");
    return r;
}
static u32 code[2] = { 0xe3a00001u, 0xe12fff1eu };
int main(void) {
    __asm__ volatile("mov r0, #0\n mcr p15, 0, r0, c5, c0, 1");
    u32 a = (u32)code;
    for (int h = 0; h < 3; h++) {
        report(N, "aligned ran", go(a, h));
        report(N, "+2 ran", go(a + 2, h));
        report(N, "n", n); report(N, "ifsr", ifsr); report(N, "lr-a", lr_ - a);
        __asm__ volatile("mov r0, #0\n mcr p15, 0, r0, c5, c0, 1");
    }
    return 0;
}
