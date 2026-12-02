/* t_aa32 (AArch64, QEMU virt; PLAN.md M25 EL-2): AArch32 at EL0 under an
 * AArch64 EL1. EL1 ERETs to aa32_user.S's A32 program (SPSR M = 0x10) with
 * x15-x30 holding 64-bit patterns, SIMD&FP enabled and WFI trapped; every
 * exception from it arrives at the lower-EL AArch32 group (VBAR + 0x600),
 * where the registers are saved, ESR/ELR/SPSR/FAR and the first frame's
 * x15 and x30 (truncated by the trip through AArch32) logged, and then:
 *  - SVC #0xff: back to EL1 for good;
 *  - another SVC: r0 = 0x5a5a0000 | the immediate, returning past it;
 *  - anything else (UNDEFINED, BKPT, a trapped WFI, a Data Abort): the
 *    instruction skipped -- by 2 or 4 as ESR.IL says, and ITSTATE in SPSR
 *    advanced as the instruction would have.
 * Then the program's results and the log are reported. */
#include "rt.h"

#define NLOG 16
static volatile u64 log_esr[NLOG], log_elr[NLOG], log_spsr[NLOG], log_far[NLOG];
static volatile u64 nlog, first_x15, first_x30, first_x14;
volatile u64 el1_back;
static u32 results[32] __attribute__((aligned(16)));
static u64 user_stack[64] __attribute__((aligned(16)));
/* x0-x30 as the exception found them. */
u64 aa32_frame[32];

/* t_aa32v8.c runs another program (AA32_PROG) through the same harness. */
#ifndef AA32_PROG
#define AA32_PROG aa32_user
#define AA32_RESULTS 26
#endif
extern char AA32_PROG[];

__asm__(
    "    .section .text\n"
    "    .balign 2048\n"
    "aa32_vectors:\n"
    "    .balign 0x80\n b .\n"          /* EL1t */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"          /* EL1h */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"          /* lower EL, AArch64 */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b aa32_take\n"  /* lower EL, AArch32: sync */
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "    .balign 0x80\n b .\n"
    "aa32_take:\n"
    "    stp x0, x1, [sp, #-16]!\n"
    "    adrp x0, aa32_frame\n add x0, x0, :lo12:aa32_frame\n"
    "    stp x2, x3, [x0, #16]\n stp x4, x5, [x0, #32]\n stp x6, x7, [x0, #48]\n"
    "    stp x8, x9, [x0, #64]\n stp x10, x11, [x0, #80]\n stp x12, x13, [x0, #96]\n"
    "    stp x14, x15, [x0, #112]\n stp x16, x17, [x0, #128]\n stp x18, x19, [x0, #144]\n"
    "    stp x20, x21, [x0, #160]\n stp x22, x23, [x0, #176]\n stp x24, x25, [x0, #192]\n"
    "    stp x26, x27, [x0, #208]\n stp x28, x29, [x0, #224]\n str x30, [x0, #240]\n"
    "    ldp x2, x3, [sp], #16\n stp x2, x3, [x0]\n"
    "    bl aa32_sync\n"
    "    cbnz x0, 1f\n"
    /* Back to the AArch32 program, with the frame's registers. */
    "    adrp x0, aa32_frame\n add x0, x0, :lo12:aa32_frame\n"
    "    ldp x2, x3, [x0, #16]\n ldp x4, x5, [x0, #32]\n ldp x6, x7, [x0, #48]\n"
    "    ldp x8, x9, [x0, #64]\n ldp x10, x11, [x0, #80]\n ldp x12, x13, [x0, #96]\n"
    "    ldp x14, x15, [x0, #112]\n ldp x16, x17, [x0, #128]\n ldp x18, x19, [x0, #144]\n"
    "    ldp x20, x21, [x0, #160]\n ldp x22, x23, [x0, #176]\n ldp x24, x25, [x0, #192]\n"
    "    ldp x26, x27, [x0, #208]\n ldp x28, x29, [x0, #224]\n ldr x30, [x0, #240]\n"
    "    ldp x0, x1, [x0]\n"
    "    eret\n"
    /* SVC #0xff: EL1 again, at el1_back. */
    "1:  adrp x0, el1_back\n add x0, x0, :lo12:el1_back\n ldr x0, [x0]\n msr ELR_EL1, x0\n"
    "    mov x0, #0x3c5\n msr SPSR_EL1, x0\n"
    "    eret\n");

extern char aa32_vectors[];

/* ITSTATE after one instruction of an IT block. */
static u64 it_advance(u64 it) {
    if ((it & 7) == 0) return 0;
    return (it & 0xe0) | ((it << 1) & 0x1f);
}

/* Returns 1 for SVC #0xff (back to EL1), else 0 (ERET to the program). */
u64 aa32_sync(void) {
    u64 esr, elr, spsr, far;
    __asm__ volatile("mrs %0, ESR_EL1" : "=r"(esr));
    __asm__ volatile("mrs %0, ELR_EL1" : "=r"(elr));
    __asm__ volatile("mrs %0, SPSR_EL1" : "=r"(spsr));
    __asm__ volatile("mrs %0, FAR_EL1" : "=r"(far));
    u64 n = nlog;
    if (n == 0) {
        first_x14 = aa32_frame[14];
        first_x15 = aa32_frame[15];
        first_x30 = aa32_frame[30];
    }
    if (n < NLOG) {
        log_esr[n] = esr;
        log_elr[n] = elr;
        log_spsr[n] = spsr;
        log_far[n] = (esr >> 26) == 0x24 ? far : 0;
    }
    nlog = n + 1;
    u64 ec = esr >> 26;
    if (ec == 0x11) {
        if ((esr & 0xffff) == 0xff) return 1;
        aa32_frame[0] = 0x5a5a0000 | (esr & 0xffff);
        return 0;
    }
    elr += (esr & (1 << 25)) ? 4 : 2;
    u64 it = ((spsr >> 25) & 3) | ((spsr >> 8) & 0xfc);
    it = it_advance(it);
    spsr = (spsr & ~((3ULL << 25) | (0x3fULL << 10))) | ((it & 3) << 25) | ((it & 0xfc) << 8);
    __asm__ volatile("msr ELR_EL1, %0" :: "r"(elr));
    __asm__ volatile("msr SPSR_EL1, %0" :: "r"(spsr));
    return 0;
}

int main(void) {
    u64 v;
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(aa32_vectors));
    /* SIMD&FP at EL0 and EL1 (CPACR_EL1.FPEN 3); WFI at EL0 trapped. */
    __asm__ volatile("mrs %0, CPACR_EL1" : "=r"(v));
    __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(v | (3ULL << 20)));
    __asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(v));
    __asm__ volatile("msr SCTLR_EL1, %0\n\tisb" :: "r"(v & ~(1ULL << 16)));
    __asm__ volatile("msr TPIDRRO_EL0, %0" :: "r"(0x1122334455667788ULL));
    __asm__ volatile("msr TPIDR_EL0, %0" :: "r"(0xdeadbeef00000000ULL));

    /* Down to AArch32 EL0 (User, A32, A/I/F masked); SVC #0xff returns to 1: */
    __asm__ volatile(
        "adr x9, 1f\n\t"
        "adrp x10, el1_back\n\tadd x10, x10, :lo12:el1_back\n\tstr x9, [x10]\n\t"
        "msr ELR_EL1, %0\n\t"
        "mov x9, #0x1d0\n\tmsr SPSR_EL1, x9\n\t"
        "mov x0, %1\n\t"
        "mov x13, %2\n\t"
        "mov x14, #0xffff0000ffff0000\n\t"
        "movz x15, #0xaaaa, lsl #48\n\tadd x15, x15, #15\n\t"
        "movz x16, #0xaaaa, lsl #48\n\tadd x16, x16, #16\n\t"
        "movz x20, #0xaaaa, lsl #48\n\tadd x20, x20, #20\n\t"
        "movz x28, #0xaaaa, lsl #48\n\tadd x28, x28, #28\n\t"
        "movz x30, #0xaaaa, lsl #48\n\tadd x30, x30, #30\n\t"
        "eret\n"
        "1:\n\t"
        :: "r"(AA32_PROG), "r"(results), "r"(user_stack + 64)
        : "x0", "x9", "x10", "x13", "x14", "x15", "x16", "x20", "x28", "x30", "memory");

    __asm__ volatile("mrs %0, CurrentEL" : "=r"(v));
    report("aa32", "back_el", v >> 2);
    for (u64 i = 0; i < AA32_RESULTS; i++) report("aa32", "result", results[i]);
    report("aa32", "x14", first_x14);
    report("aa32", "x15", first_x15);
    report("aa32", "x30", first_x30);
    __asm__ volatile("mrs %0, TPIDR_EL0" : "=r"(v));
    report("aa32", "tpidr_el0", v);
    report("aa32", "exceptions", nlog);
    for (u64 i = 0; i < nlog && i < NLOG; i++) {
        report("aa32", "esr", log_esr[i]);
        report("aa32", "elr", log_elr[i] - (u64)AA32_PROG);
        report("aa32", "spsr", log_spsr[i]);
        report("aa32", "far", log_far[i] ? log_far[i] - (u64)results : 0);
    }
    return 0;
}
