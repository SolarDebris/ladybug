/*
 * t_except: the ARMv7-M exception model.
 *
 * - SVC: handler reads the stacked frame (r0-r3, r12, lr, pc, xpsr), checks
 *   the SVC immediate from the instruction at stacked pc-2, and returns a
 *   value by writing stacked r0.
 * - EXC_RETURN value in lr on entry, IPSR in handler mode.
 * - PendSV raised via ICSR, taken as soon as it is set.
 * - SysTick: counts N interrupts, then disables itself.
 * - Thread mode on PSP (CONTROL.SPSEL=1), SVC from there; the frame must land
 *   on PSP and EXC_RETURN must be 0xfffffffd.
 * - UsageFault on UDF, with the handler skipping the faulting instruction.
 */
#include "common.h"

static volatile u32 svc_log[8];
static volatile u32 svc_n;
static volatile u32 pendsv_hits, pendsv_ipsr;
static volatile u32 systick_hits;
static volatile u32 fault_cfsr, fault_hits;

/* Naked SVC entry: pass the active stack pointer and EXC_RETURN to C. */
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
    u32 ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    u32 pc = frame[6];
    u32 imm = *(const u16 *)(pc - 2) & 0xff;
    u32 k = svc_n++ & 7;
    svc_log[k] = imm ^ (ipsr << 8) ^ (exc_return << 12) ^ frame[0] ^ (frame[1] << 1) ^
                 (frame[2] << 2) ^ (frame[3] << 3) ^ (frame[4] << 4) ^
                 ((frame[7] >> 24) << 20); /* xpsr T bit and friends */
    frame[0] = frame[0] + frame[1] + imm; /* return value */
}

void PendSV_Handler(void) {
    u32 ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    pendsv_ipsr = ipsr;
    pendsv_hits++;
}

void SysTick_Handler(void) {
    if (++systick_hits >= 5) {
        /* Stop the counter, then drop a tick that may already be pending, so
           the count is exactly 5 however fast the emulator's clock runs. */
        SYST_CSR = 0;
        SCB_ICSR = 1u << 25; /* PENDSTCLR */
    }
}

void UsageFault_Handler(void) {
    /* Skip the 16-bit UDF: bump stacked pc. */
    __asm__ volatile(
        "tst lr, #4\n\t"
        "ite eq\n\t"
        "mrseq r0, msp\n\t"
        "mrsne r0, psp\n\t"
        "ldr r1, [r0, #24]\n\t"
        "adds r1, #2\n\t"
        "str r1, [r0, #24]\n\t"
        ::: "r0", "r1", "memory");
    fault_cfsr = SCB_CFSR;
    SCB_CFSR = fault_cfsr; /* write-1-to-clear */
    fault_hits++;
}

static u32 do_svc(u32 a, u32 b) {
    register u32 r0 __asm__("r0") = a;
    register u32 r1 __asm__("r1") = b;
    register u32 r2 __asm__("r2") = 0x2222;
    register u32 r3 __asm__("r3") = 0x3333;
    __asm__ volatile("svc #0x42" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3) : "memory");
    return r0;
}

static u32 psp_stack[64];

int main(void) {
    u32 h = 0;

    /* SVC from thread mode on MSP */
    h ^= do_svc(0x1000, 0x0200);
    h = (h << 3 | h >> 29) ^ svc_log[0];
    report("except", "svc_msp", h);

    /* PendSV */
    SCB_ICSR = 1u << 28;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    report("except", "pendsv", pendsv_hits ^ (pendsv_ipsr << 8));

    /* SysTick: reload small, use core clock, enable interrupt */
    SYST_RVR = 199;
    SYST_CVR = 0;
    SYST_CSR = 7;
    u32 spins = 0;
    while (systick_hits < 5 && spins < 2000000) spins++;
    report("except", "systick", systick_hits | ((spins < 2000000) << 8));

    /* Switch thread mode to PSP and do an SVC from there */
    __asm__ volatile(
        "msr psp, %0\n\t"
        "mrs r0, control\n\t"
        "orr r0, r0, #2\n\t"
        "msr control, r0\n\t"
        "isb\n\t"
        :: "r"(&psp_stack[64]) : "r0", "memory");
    h = do_svc(0x7, 0x8);
    u32 ctrl, sp;
    __asm__ volatile("mrs %0, control\n\tmov %1, sp" : "=r"(ctrl), "=r"(sp));
    h = (h << 3 | h >> 29) ^ svc_log[1] ^ ctrl ^ (sp - (u32)psp_stack);
    report("except", "svc_psp", h);
    /* back to MSP */
    __asm__ volatile("mrs r0, control\n\tbic r0, r0, #2\n\tmsr control, r0\n\tisb" ::: "r0");

    /* UsageFault: enable it (else it escalates to HardFault), then UDF */
    SCB_SHCSR |= 1u << 18;
    __asm__ volatile("udf #0x5\n\t" ::: "memory");
    report("except", "udf", fault_hits ^ (fault_cfsr << 4));
    return 0;
}
