/* t_el0 (AArch64, QEMU virt): the exception model beyond one SVC. With a
 * vector table of its own that logs every exception it takes -- ESR, ELR,
 * SPSR and the stack pointer it arrived on -- and skips the instruction
 * that raised it:
 *  - at EL1: an UNDEFINED encoding, BRK, HVC with a function ID that is not
 *    PSCI (UNDEFINED with no EL2), SMC (UNDEFINED with no EL3), and SP_EL0
 *    written while SPSel selects SP_EL1;
 *  - ERET to EL0 (SPSR M = EL0t), where TPIDR_EL0 is read and written, an
 *    EL1 register (CurrentEL) is UNDEFINED, SP is SP_EL0, and SVC returns
 *    to EL1 through the lower-EL vector group;
 *  - SPSel switching which stack pointer SP names at EL1. */
#include "rt.h"

#define NLOG 16
static volatile u64 log_esr[NLOG], log_elr[NLOG], log_spsr[NLOG], log_sp[NLOG];
static volatile u64 nlog;
/* Where an SVC #0x99 from EL0 returns to (at EL1). */
volatile u64 el1_back;
static u64 user_stack[64] __attribute__((aligned(16)));

/* The vector table: every synchronous entry goes to `take`, which logs and
 * then either returns to EL1 (SVC #0x99) or skips the instruction. */
__asm__(
    "    .section .text\n"
    "    .balign 2048\n"
    "el0_vectors:\n"
    "    .balign 0x80\n b take\n"        /* EL1t sync */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b take\n"        /* EL1h sync */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b take\n"        /* lower EL (AArch64) sync */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "take:\n"
    "    stp x0, x1, [sp, #-16]!\n"
    "    stp x2, x3, [sp, #-16]!\n"
    "    adrp x0, nlog\n add x0, x0, :lo12:nlog\n ldr x1, [x0]\n add x2, x1, #1\n str x2, [x0]\n"
    "    lsl x1, x1, #3\n"
    "    adrp x0, log_esr\n add x0, x0, :lo12:log_esr\n mrs x2, ESR_EL1\n str x2, [x0, x1]\n"
    "    adrp x0, log_elr\n add x0, x0, :lo12:log_elr\n mrs x3, ELR_EL1\n str x3, [x0, x1]\n"
    "    adrp x0, log_spsr\n add x0, x0, :lo12:log_spsr\n mrs x3, SPSR_EL1\n str x3, [x0, x1]\n"
    "    adrp x0, log_sp\n add x0, x0, :lo12:log_sp\n mrs x3, SP_EL0\n str x3, [x0, x1]\n"
    /* SVC #0x99: back to EL1 at el1_back. */
    "    mov x3, #0x99\n movk x3, #0x5600, lsl #16\n"   /* ESR: EC 0x15, IL, ISS 0x99 */
    "    cmp x2, x3\n b.ne 1f\n"
    "    adrp x0, el1_back\n add x0, x0, :lo12:el1_back\n ldr x0, [x0]\n msr ELR_EL1, x0\n"
    "    mov x0, #0x3c5\n msr SPSR_EL1, x0\n"           /* EL1h, DAIF masked */
    "    b 2f\n"
    /* Anything else: skip the instruction (SVC already returns past it). */
    "1:  ubfx x2, x2, #26, #6\n cmp x2, #0x15\n b.eq 2f\n"
    "    mrs x0, ELR_EL1\n add x0, x0, #4\n msr ELR_EL1, x0\n"
    "2:  ldp x2, x3, [sp], #16\n"
    "    ldp x0, x1, [sp], #16\n"
    "    eret\n");

extern char el0_vectors[];

/* Runs at EL0. */
static u64 user_tpidr, user_sp;
void __attribute__((noinline)) user_fn(void) {
    u64 v;
    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(0x1234abcdULL));
    __asm__ volatile("mrs %0, TPIDR_EL0" : "=r"(v));
    user_tpidr = v;
    __asm__ volatile("mov %0, sp" : "=r"(v));
    user_sp = v;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(v));   /* UNDEFINED at EL0 */
    __asm__ volatile("svc #0x99");                      /* back to EL1 */
    for (;;) { }
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(el0_vectors));
    __asm__ volatile("msr SP_EL0, %0" :: "r"(user_stack + 64));

    __asm__ volatile(".inst 0x00000000");              /* UDF #0 */
    __asm__ volatile("brk #5");
    register u64 x0 __asm__("x0") = 0x12345;            /* not a PSCI function */
    __asm__ volatile("hvc #0" : "+r"(x0) :: "memory");
    __asm__ volatile("smc #0" ::: "memory");

    /* SPSel: SP names SP_EL0 with SPSel 0, SP_EL1 again with 1. */
    u64 sp0, sp1;
    __asm__ volatile("msr SPSel, #0\n\tmov %0, sp\n\tmsr SPSel, #1\n\tmov %1, sp" : "=&r"(sp0), "=&r"(sp1));
    report("el0", "spsel0_sp", sp0 - (u64)user_stack);
    report("el0", "spsel1_is_el1", sp1 != sp0);

    /* Down to EL0 at user_fn; SVC #0x99 comes back to 1: */
    __asm__ volatile(
        "adr x0, 1f\n\t"
        "adrp x1, el1_back\n\tadd x1, x1, :lo12:el1_back\n\tstr x0, [x1]\n\t"
        "msr ELR_EL1, %0\n\t"
        "msr SPSR_EL1, xzr\n\t"                          /* EL0t, DAIF clear */
        "eret\n"
        "1:\n\t"
        :: "r"(user_fn) : "x0", "x1", "memory");

    report("el0", "user_tpidr", user_tpidr);
    report("el0", "user_sp", user_sp - (u64)user_stack);
    u64 el;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    report("el0", "back_el", el >> 2);
    report("el0", "exceptions", nlog);
    for (u64 i = 0; i < nlog && i < NLOG; i++) {
        report("el0", "esr", log_esr[i]);
        report("el0", "elr", log_elr[i]);
        report("el0", "spsr", log_spsr[i]);
        report("el0", "sp_el0", log_sp[i] - (u64)user_stack);
    }
    return 0;
}
