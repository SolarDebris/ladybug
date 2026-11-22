/* t_hello: the boot reached main() in long mode; print a greeting, CPUID's
 * leaves (qemu64 less SVM: the values ladybug's CPUID must return), RDTSC
 * (instructions, under the oracle's -icount) and the control registers the
 * boot set. */
#include "common.h"

static void cpuid(u32 leaf, u32 sub, u32 r[4]) {
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

int main(void) {
    puts_("hello from x86-64\n");
    static const u32 leaves[] = { 0, 1, 2, 4, 7, 0xd, 0x80000000, 0x80000001, 0x80000002,
                                  0x80000003, 0x80000004, 0x80000005, 0x80000006,
                                  0x80000007, 0x80000008, 0x8000000a };
    for (u32 i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
        u32 r[4];
        cpuid(leaves[i], 0, r);
        puts_("t_hello: cpuid "); puthex32(leaves[i]); putc_(' ');
        for (int k = 0; k < 4; k++) { puthex32(r[k]); putc_(k < 3 ? ' ' : '\n'); }
        mix(((u64)r[0] << 32 | r[1]) ^ ((u64)r[2] << 32 | r[3]));
    }
    /* RDTSC counts instructions under -icount shift=0: the differences are
     * the instructions between the reads. */
    u32 a0, d0, a1, d1, a2, d2;
    __asm__ volatile("rdtsc\n\tmov %%eax, %0\n\tmov %%edx, %1\n\tnop\n\tnop\n\tnop\n\t"
                     "rdtsc\n\tmov %%eax, %2\n\tmov %%edx, %3\n\tmov $50, %%ecx\n1:\tloop 1b\n\trdtsc"
                     : "=&r"(a0), "=&r"(d0), "=&r"(a1), "=&r"(d1), "=a"(a2), "=d"(d2) :: "rcx");
    report("t_hello", "tsc_d1", ((u64)d1 << 32 | a1) - ((u64)d0 << 32 | a0));
    report("t_hello", "tsc_d2", ((u64)d2 << 32 | a2) - ((u64)d1 << 32 | a1));
    report("t_hello", "cr0", read_cr0());
    report("t_hello", "cr4", read_cr4());
    report("t_hello", "efer", rdmsr(0xc0000080));
    return 0;
}
