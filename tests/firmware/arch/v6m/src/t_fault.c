/* t_fault: v6-M fault behaviour. v6-M has no configurable faults: every
 * fault is a HardFault. Checks: SVC, UDF -> HardFault, an unaligned word
 * load -> HardFault (v6-M has no unaligned access support), and the stacked
 * frame. The handler skips the faulting 16-bit instruction. */
#include "rt.h"
static volatile u32 log_[8], n;
__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile("mrs r0, msp\n\tmov r1, lr\n\tldr r2, =svc_c\n\tbx r2\n\t.ltorg");
}
__attribute__((used)) void svc_c(u32 *frame, u32 exc_return) {
    u32 imm = *(const u16 *)(frame[6] - 2) & 0xff;
    log_[n++ & 7] = imm ^ (exc_return << 8);
    frame[0] = frame[0] * 3 + imm;
}
__attribute__((naked)) void HardFault_Handler(void) {
    __asm__ volatile("mrs r0, msp\n\tmov r1, lr\n\tldr r2, =hf_c\n\tbx r2\n\t.ltorg");
}
__attribute__((used)) void hf_c(u32 *frame, u32 exc_return) {
    u32 ipsr; __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    log_[n++ & 7] = ipsr ^ (exc_return << 8) ^ 0x100000;
    frame[6] += 2; /* all our faulting instructions are 16-bit */
}
static u32 do_svc(u32 a) {
    register u32 r0 __asm__("r0") = a;
    __asm__ volatile("svc #0x21" : "+r"(r0) :: "memory");
    return r0;
}
static volatile u32 words[2] = {0x11223344u, 0x55667788u};
int main(void) {
    report("fault", "svc", do_svc(7) ^ log_[0]);
    __asm__ volatile("udf #3" ::: "memory");
    report("fault", "udf_hardfault", log_[1]);
    u32 w = 0x99;
    __asm__ volatile("ldr %0, [%1]" : "+l"(w) : "l"((const u8 *)words + 1) : "memory");
    report("fault", "unaligned_hardfault", log_[2] ^ w);
    report("fault", "count", n);
    return 0;
}
