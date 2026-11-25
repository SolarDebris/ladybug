/* t_modes (v7-A on virt): SVC via VBAR handler, mode read, flag round-trip. */
#include "rt.h"
extern int test_svc(void);
int main(void) {
    report("modes", "svc_imm", test_svc());
    u32 f, out = 0;
    for (u32 n = 0; n < 16; n++) { __asm__ volatile("msr cpsr_f,%1\n\tmrs %0,cpsr":"=r"(f):"r"(n<<28):"cc"); out ^= (f>>28)<<(n&3); }
    report("modes", "cpsr_flags", out);
    __asm__ volatile("mrs %0, cpsr":"=r"(f));
    report("modes", "mode", f & 0x1f);
    return 0;
}
