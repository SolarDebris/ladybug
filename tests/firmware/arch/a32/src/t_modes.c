/* t_modes: A32 processor modes, interworking and banked registers.
 * - SWI/SVC into supervisor mode: the handler reads the SWI comment field
 *   from the instruction and returns a value.
 * - BX/BLX interworking to Thumb code and back.
 * - MRS/MSR of CPSR flags.
 * - LDM with the ^ suffix restoring CPSR (exception return shape) is exercised
 *   through the SVC path.
 */
#include "rt.h"
volatile u32 svc_arg, svc_ret;
/* SVC handler installed by overriding the weak svc_h from start.S */
__attribute__((naked)) void svc_h(void) {
    __asm__ volatile(
        "stmfd sp!, {r0-r3, r12, lr}\n\t"
        "ldr r0, [lr, #-4]\n\t"        /* the SVC instruction */
        "bic r0, r0, #0xff000000\n\t"  /* comment field */
        "ldr r1, =svc_arg\n\t"
        "str r0, [r1]\n\t"
        "add r0, r0, #0x100\n\t"
        "ldr r1, =svc_ret\n\t"
        "str r0, [r1]\n\t"
        "ldmfd sp!, {r0-r3, r12, pc}^\n\t"  /* return, restoring CPSR */
        ".ltorg\n\t");
}
static u32 do_svc(void) { __asm__ volatile("svc #0x42" ::: "r0","r1","r2","r3","r12","lr","memory"); return svc_ret; }

/* A tiny Thumb function reached by interworking. */
__attribute__((target("thumb"))) static u32 thumb_add(u32 x) { return x + 0x5a5a; }

int main(void) {
    u32 r = do_svc();
    report("modes", "svc", r ^ svc_arg);
    /* interworking: call a Thumb function and come back to ARM */
    u32 (*volatile fp)(u32) = thumb_add;
    report("modes", "interwork", fp(0x1000));
    /* MRS/MSR round trip of the flags */
    u32 f, out = 0;
    for (u32 n = 0; n < 16; n++) {
        __asm__ volatile("msr cpsr_f, %1\n\tmrs %0, cpsr" : "=r"(f) : "r"(n << 28) : "cc");
        out ^= (f >> 28) << (n & 3);
    }
    report("modes", "cpsr_flags", out);
    /* read current mode (should be SVC = 0x13) */
    __asm__ volatile("mrs %0, cpsr" : "=r"(f));
    report("modes", "mode", f & 0x1f);
    return 0;
}
