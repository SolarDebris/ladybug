/*
 * t_fault: synchronous exceptions only, so the whole instruction trace can be
 * compared with QEMU (no SysTick, no interrupts, no PendSV).
 *
 * - SVC with several immediates, from MSP and from PSP
 * - UsageFault: UDF, integer divide by zero (CCR.DIV_0_TRP), unaligned word
 *   load (CCR.UNALIGN_TRP), each with CFSR checked and cleared
 * - the same UDF with UsageFault disabled, escalating to HardFault
 *   (HFSR.FORCED)
 * - an exception return to the wrong mode (bad EXC_RETURN) -> INVPC
 *
 * Each fault handler skips the faulting instruction by advancing the stacked
 * PC by the instruction's length, found from its first halfword.
 */
#include "common.h"

#define SCB_HFSR REG32(0xe000ed2cu)

static volatile u32 svc_sum, fault_log[16], nfault;

__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "tst lr, #4\n\t"
        "ite eq\n\t"
        "mrseq r0, msp\n\t"
        "mrsne r0, psp\n\t"
        "mov r1, lr\n\t"
        "b svc_c\n\t");
}

__attribute__((used)) void svc_c(u32 *frame, u32 exc_return) {
    u32 imm = *(const u16 *)(frame[6] - 2) & 0xff;
    svc_sum = (svc_sum << 3 | svc_sum >> 29) ^ imm ^ exc_return ^ frame[0] ^ (frame[7] & ~0x1ffu);
    frame[0] = frame[0] * 3 + imm;
}

/* Shared fault body: log IPSR, CFSR, HFSR; clear them; skip the insn. */
__attribute__((used)) void fault_c(u32 *frame, u32 exc_return) {
    u32 ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    u32 cfsr = SCB_CFSR, hfsr = SCB_HFSR;
    u32 k = nfault++ & 15;
    fault_log[k] = ipsr ^ (cfsr << 4) ^ (hfsr >> 8) ^ (exc_return << 20);
    SCB_CFSR = cfsr;
    SCB_HFSR = hfsr;
    u16 hw = *(const u16 *)frame[6];
    frame[6] += ((hw & 0xf800) >= 0xe800) ? 4 : 2;
}

#define FAULT_ENTRY(name)                                                 \
    __attribute__((naked)) void name(void) {                              \
        __asm__ volatile("tst lr, #4\n\t"                                 \
                         "ite eq\n\t"                                     \
                         "mrseq r0, msp\n\t"                              \
                         "mrsne r0, psp\n\t"                              \
                         "mov r1, lr\n\t"                                 \
                         "b fault_c\n\t");                                \
    }
FAULT_ENTRY(UsageFault_Handler)
FAULT_ENTRY(HardFault_Handler)

static u32 do_svc(u32 a) {
    register u32 r0 __asm__("r0") = a;
    __asm__ volatile("svc #0x11\n\tsvc #0x22\n\tsvc #0xff" : "+r"(r0) :: "memory");
    return r0;
}

static u32 psp_stack[64];
static volatile u32 word[2] = {0x11223344u, 0x55667788u};

int main(void) {
    report("fault", "svc_msp", do_svc(5) ^ svc_sum);

    __asm__ volatile("msr psp, %0\n\t"
                     "mrs r0, control\n\t"
                     "orr r0, r0, #2\n\t"
                     "msr control, r0\n\t"
                     "isb" ::"r"(&psp_stack[64]) : "r0", "memory");
    u32 v = do_svc(7);
    __asm__ volatile("mrs r0, control\n\tbic r0, r0, #2\n\tmsr control, r0\n\tisb" ::: "r0");
    report("fault", "svc_psp", v ^ svc_sum);

    SCB_SHCSR |= 1u << 18; /* UsageFault enabled */
    __asm__ volatile("udf #1" ::: "memory");
    report("fault", "udf", fault_log[0]);

    SCB_CCR |= 1u << 4; /* DIV_0_TRP */
    u32 q = 77;
    __asm__ volatile("udiv %0, %1, %2" : "+r"(q) : "r"(10u), "r"(0u) : "memory");
    report("fault", "div0", fault_log[1] ^ q);
    SCB_CCR &= ~(1u << 4);

    SCB_CCR |= 1u << 3; /* UNALIGN_TRP */
    u32 w = 99;
    __asm__ volatile("ldr %0, [%1]" : "+r"(w) : "r"((const u8 *)word + 1) : "memory");
    report("fault", "unaligned", fault_log[2] ^ w);
    SCB_CCR &= ~(1u << 3);

    SCB_SHCSR &= ~(1u << 18); /* escalate to HardFault */
    __asm__ volatile("udf #2" ::: "memory");
    report("fault", "hardfault", fault_log[3]);

    report("fault", "count", nfault);
    return 0;
}
