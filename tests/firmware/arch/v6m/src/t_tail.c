/* proofreader: tail-chaining SVC -> PendSV on v6-M. PendSV records the
 * r0-r3, r12, xPSR flags and LR it was entered with. */
#include "rt.h"
volatile u32 seen[8];
__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "ldr r0, =0xe000ed04\n\t"
        "ldr r1, =0x10000000\n\t"
        "str r1, [r0]\n\t"
        "movs r0, #0x11\n\tmovs r1, #0x22\n\tmovs r2, #0x33\n\tmovs r3, #0x44\n\t"
        "mov r12, r3\n\t"
        "movs r3, #0\n\tsubs r3, r3, #1\n\t" /* N set, r3=-1 */
        "bx lr\n\t.ltorg");
}
__attribute__((naked)) void PendSV_Handler(void) {
    __asm__ volatile(
        "push {r0-r3}\n\t"
        "ldr r0, =seen\n\t"
        "pop {r1}\n\tstr r1, [r0, #0]\n\t"
        "pop {r1}\n\tstr r1, [r0, #4]\n\t"
        "pop {r1}\n\tstr r1, [r0, #8]\n\t"
        "pop {r1}\n\tstr r1, [r0, #12]\n\t"
        "mov r1, r12\n\tstr r1, [r0, #16]\n\t"
        "mrs r1, apsr\n\tstr r1, [r0, #20]\n\t"
        "mov r1, lr\n\tstr r1, [r0, #24]\n\t"
        "bx lr\n\t.ltorg");
}
int main(void) {
    register u32 a0 __asm__("r0") = 0xa0;
    register u32 a1 __asm__("r1") = 0xa1;
    register u32 a2 __asm__("r2") = 0xa2;
    register u32 a3 __asm__("r3") = 0xa3;
    __asm__ volatile("svc #1" : "+r"(a0), "+r"(a1), "+r"(a2), "+r"(a3) :: "r12", "memory");
    for (int i = 0; i < 7; i++) report("tail", "seen", seen[i]);
    report("tail", "after", a0 ^ (a1 << 8) ^ (a2 << 16) ^ (a3 << 24));
    return 0;
}
