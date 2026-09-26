/* t_except: synchronous exceptions through the general exception vector at
 * 0x80000180 (Status.BEV = 0): SYSCALL, BREAK, integer overflow (ADD), trap
 * (TEQ), and an address error on an unaligned LW. The handler records Cause
 * (ExcCode) and EPC and resumes after the faulting instruction. */
#include "common.h"

static volatile u32 log_[8], n;

u32 exc_c(u32 cause, u32 epc) {
    u32 badv;
    __asm__ volatile("mfc0 %0, $8" : "=r"(badv));
    u32 code = (cause >> 2) & 0x1f;
    log_[n++ & 7] = code | ((epc & 0xfff) << 8) | ((code == 4 || code == 5) ? (badv & 0xff) << 20 : 0);
    return epc + 4;
}

int main(void) {
    __asm__ volatile("syscall 0x42" ::: "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at");
    report("except", "syscall", log_[0] & 0xff);
    __asm__ volatile("break 7" ::: "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at");
    report("except", "break", log_[1] & 0xff);
    u32 r = 0x1234;
    __asm__ volatile("add %0, %1, %2" : "+r"(r) : "r"(0x7fffffffu), "r"(1u) : "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at");
    report("except", "overflow", (log_[2] & 0xff) ^ (r << 8)); /* rd unchanged */
    __asm__ volatile("teq %0, %0" :: "r"(5u) : "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at");
    report("except", "trap", log_[3] & 0xff);
    static u32 words[2] = {0x11223344u, 0x55667788u};
    u32 w = 0x99;
    __asm__ volatile("lw %0, 1(%1)" : "+r"(w) : "r"(words) : "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at");
    report("except", "adel", (log_[4] & 0xf000ff) ^ (w << 8));
    report("except", "count", n);
    return 0;
}
