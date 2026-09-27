/* t_stacklimit: ARMv8-M stack-limit checking (MSPLIM). Set MSPLIM a little
 * below SP, then push until SP crosses it: the CPU takes a UsageFault with
 * CFSR.STKOF set. The handler records CFSR and recovers. Also checks MSPLIM
 * read/write and that a push staying above the limit does not fault. */
#include "rt.h"
#define CFSR REG32(0xE000ED28u)
static volatile u32 fault_cfsr, fault_hits;
void UsageFault_Handler(void){
    fault_cfsr = CFSR; CFSR = fault_cfsr; fault_hits++;
    __asm__ volatile("mov r0, #0\n\tmsr msplim, r0" ::: "r0");
    /* CFSR.STKOF is bit 20 (UsageFault byte bit 4). Report it, then stop. */
    report("stacklim", "stkof", (fault_cfsr >> 20) & 1);
    report("stacklim", "hits", fault_hits);
    finish();
}
int main(void){
    /* enable UsageFault */
    REG32(0xE000ED24u) |= (1u<<18);
    u32 sp; __asm__ volatile("mrs %0, msp":"=r"(sp));
    u32 lim = (sp - 0x40) & ~7u;
    __asm__ volatile("msr msplim, %0"::"r"(lim));
    u32 rb; __asm__ volatile("mrs %0, msplim":"=r"(rb));
    report("stacklim","msplim_rw", rb ^ lim);
    /* a small allocation staying above the limit: no fault */
    __asm__ volatile("sub sp, #0x20\n\tadd sp, #0x20" ::: "memory");
    report("stacklim","no_fault", fault_hits);
    /* now blow past it */
    __asm__ volatile("sub sp, #0x200" ::: "memory");
    puts_("unreached\n");
    return 0;
}
