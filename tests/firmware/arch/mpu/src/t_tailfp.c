/* proofreader: tail-chaining SVC -> PendSV with an FP context (lazy and
 * immediate stacking). */
#include "rt.h"
#define T "tailfp"
volatile u32 seen[8];
__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "ldr r0, =0xe000ed04\n\t"
        "ldr r1, =0x10000000\n\t"
        "str r1, [r0]\n\t"
        "movs r0, #0x11\n\tmovs r1, #0x22\n\tmovs r2, #0x33\n\tmovs r3, #0x44\n\t"
        "mov r12, r3\n\t"
        "movs r3, #0\n\tsubs r3, r3, #1\n\t"
        "bx lr\n\t.ltorg");
}
__attribute__((naked)) void PendSV_Handler(void) {
    __asm__ volatile(
        "ldr r12, =seen\n\t"
        "str r0, [r12, #0]\n\t"
        "str r1, [r12, #4]\n\t"
        "str r3, [r12, #8]\n\t"
        "mrs r1, apsr\n\tstr r1, [r12, #12]\n\t"
        "str lr, [r12, #16]\n\t"
        "mrs r1, control\n\tstr r1, [r12, #20]\n\t"
        "ldr r2, =0xe000ef34\n\tldr r1, [r2]\n\tstr r1, [r12, #24]\n\t"
        "ldr r1, =0x40000000\n\tvmov s0, r1\n\tvmov s1, r1\n\t"
        "ldr r1, [r2]\n\tstr r1, [r12, #28]\n\t"
        "bx lr\n\t.ltorg");
}
static void run(const char *label) {
    u32 s0, s1, ctl;
    register u32 a0 __asm__("r0") = 0xa0;
    register u32 a1 __asm__("r1") = 0xa1;
    __asm__ volatile("ldr r2, =0x3f800000\n\tvmov s0, r2\n\tvmov s1, r2\n\t"
                     "svc #1\n\t" : "+r"(a0), "+r"(a1) :: "r2", "r3", "r12", "memory");
    __asm__ volatile("vmov %0, s0\n\tvmov %1, s1" : "=r"(s0), "=r"(s1));
    __asm__ volatile("mrs %0, control" : "=r"(ctl));
    for (int i = 0; i < 8; i++) report(T, label, seen[i]);
    report(T, "s0", s0);
    report(T, "s1", s1);
    report(T, "ctl", ctl);
    report(T, "fpccr", REG32(0xe000ef34u));
}
int main(void) {
    REG32(0xe000ed88u) |= 0xfu << 20;
    barrier();
    run("lazy");
    REG32(0xe000ef34u) &= ~(1u << 30); /* LSPEN off */
    barrier();
    run("eager");
    return 0;
}
