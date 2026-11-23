/* t_except: XEA2's exceptions and the special registers -- ILL and
 * ILL.N, SYSCALL, an RSR of a special register the core does not have,
 * the debug exception of BREAK and BREAK.N (DEBUGCAUSE, RFI to the debug
 * level), EPC1/EXCCAUSE/EXCVADDR/EXCSAVE1 as the handler sees them; the
 * writable bits of PS and the others, read back; RSIL; LITBASE moving
 * L32R; on dc233c the privileged-instruction exception from ring 1 and a
 * user-mode SYSCALL (PS.UM). */
#include "common.h"

static volatile u32 n_exc, last_cause, last_epc;

u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs) {
    (void)vaddr;
    n_exc++;
    last_cause = cause;
    last_epc = epc;
    mix(cause);
    mix(regs[2]);
    mix(RSR(excsave1) ^ RSR(ps));
    u8 op0 = *(volatile u8 *)epc & 0xf;
    return epc + (op0 >= 8 ? 2 : 3);
}

static u32 basic(void) {
    n_exc = 0;
    u32 r = 0;
    __asm__ volatile("ill\n\taddi %0, %0, 1\n\till.n\n\taddi %0, %0, 2\n\t"
                     "syscall\n\taddi %0, %0, 4\n\t"
                     /* rsr a8, sr 0x40 (none on either core): illegal */
                     ".byte 0x80, 0x40, 0x03\n\taddi %0, %0, 8"
                     : "+a"(r) : : "a8");
    return (n_exc << 16) ^ r ^ last_cause;
}

static u32 breaks(void) {
    u32 before = n_debug;
    /* Taken only below the debug level: INTLEVEL 0 around them. */
    __asm__ volatile("rsil a8, 0\n\tbreak 1, 2\n\tbreak.n 3\n\tnop\n\trsil a8, 15" ::: "a8");
    return ((n_debug - before) << 16) ^ debug_cause;
}

/* SR write masks: all ones and zeros through each writable register. */
#define PROBE(sr)                                                          \
    do {                                                                   \
        u32 _o = RSR(sr), _a, _b;                                          \
        WSR(sr, 0xffffffffu); _a = RSR(sr);                                \
        WSR(sr, 0); _b = RSR(sr);                                          \
        WSR(sr, _o);                                                       \
        mix(_a); mix(_b);                                                  \
        h = (h << 3 | h >> 29) ^ _a ^ (_b << 1);                           \
    } while (0)

static u32 sr_probe(void) {
    u32 h = 0;
    PROBE(epc1);
    PROBE(epc2);
    PROBE(eps2);
    PROBE(excsave1);
    PROBE(excsave2);
    PROBE(exccause);
    PROBE(excvaddr);
    PROBE(depc);
    PROBE(sar);
    PROBE(litbase);
    PROBE(icountlevel);
    PROBE(dbreaka0);
    PROBE(ibreaka0);
    PROBE(ddr);
    PROBE(icount);
    h ^= RSR(prid) ^ RSR(176) ^ RSR(208) ^ RSR(vecbase);
#ifdef CORE_DC233C
    PROBE(epc7);
    PROBE(eps7);
    PROBE(excsave7);
    PROBE(misc0);
    PROBE(misc1);
    PROBE(atomctl);
    PROBE(cpenable);
    PROBE(scompare1);
    PROBE(acclo);
    PROBE(acchi);
    PROBE(m0);
    PROBE(m3);
    PROBE(itlbcfg);
    PROBE(dtlbcfg);
    PROBE(ptevaddr);
    PROBE(dbreaka1);
    h ^= RSR(rasid);
    u32 t = 0x12345678, t2;
    __asm__ volatile("wur.threadptr %1\n\trur.threadptr %0" : "=a"(t2) : "a"(t));
    h ^= t2;
#endif
    return h;
}

/* PS: what a write keeps (interrupts stay masked: INTLEVEL 15 written
 * back at once). RSIL returns the old PS. */
static u32 ps_probe(void) {
    u32 o = RSR(ps), a, r1, r2;
    __asm__ volatile("movi %0, 0xffffffef\n\twsr.ps %0\n\trsync\n\trsr.ps %0\n\twsr.ps %3\n\trsync\n\t"
                     "rsil %1, 5\n\trsil %2, 15"
                     : "=&a"(a), "=&a"(r1), "=&a"(r2) : "a"(o));
    WSR(ps, o);
    return a ^ (r1 << 8) ^ (r2 << 16);
}

/* LITBASE: L32R relative to it once enabled. */
static u32 litbase_test(void) {
    static u32 pool[1024] __attribute__((aligned(4096)));
    for (u32 i = 0; i < 1024; i++) pool[i] = 0xa5000000u + i;
    u32 v1, v2;
    u32 lb = (u32)pool + 4096;
    /* l32r a8, -4 * 1 and -4 * 3 from LITBASE (encoded offsets). */
    __asm__ volatile("wsr.litbase %2\n\tisync\n\t"
                     ".byte 0x81, 0xff, 0xff\n\tmov %0, a8\n\t"
                     ".byte 0x81, 0xfd, 0xff\n\tmov %1, a8\n\t"
                     "movi a8, 0\n\twsr.litbase a8\n\tisync"
                     : "=&a"(v1), "=&a"(v2) : "a"(lb | 1) : "a8");
    return v1 ^ (v2 << 1) ^ RSR(litbase);
}

#ifdef CORE_DC233C
/* Ring 1 (PS.RING, EXCM clear): a privileged instruction raises cause 8;
 * back in ring 0 by the exception (EXCM). PS.UM clear: the kernel vector,
 * which start.S treats as fatal -- so UM stays set. */
static u32 rings(void) {
    n_exc = 0;
    u32 r = 0, ps = RSR(ps);
    __asm__ volatile("movi a8, 0x4006f\n\twsr.ps a8\n\trsync\n\t"
                     "rsr.ps %0\n\twsr.excsave1 %0\n\taddi %0, %0, 1\n\t"
                     "syscall\n\t"
                     : "+a"(r) : : "a8");
    WSR(ps, ps);
    return (n_exc << 16) ^ r ^ (last_cause << 8);
}
#endif

int main(void) {
    report("t_except", "basic", basic());
    report("t_except", "break", breaks());
    report("t_except", "sr", sr_probe());
    report("t_except", "ps", ps_probe());
    report("t_except", "litbase", litbase_test());
#ifdef CORE_DC233C
    report("t_except", "rings", rings());
#endif
    return 0;
}
