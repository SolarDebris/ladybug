/* t_cp15: every 32-bit CP15 register the Cortex-R52 has, as QEMU's
 * mps3-an536 has it (PLAN.md M33 FT-2 stage 3). Each MRC encoding --
 * op1, CRn, CRm, op2, all 16384 -- is written into RAM and run, in Hyp
 * mode ("h") and in SVC mode ("s"); one that is not UNDEFINED prints its
 * encoding (op1 CRn CRm op2 as hex digits), its value, and whether an MCR
 * writing that value back is ("w") or is not ("-") UNDEFINED. Then each
 * other encoding in CRn 7, 8 and 12 (the operations: caches, TLBs,
 * address translation, the GIC's write-only registers) is written with 0
 * and prints "o" if that is not UNDEFINED. Last, in Hyp mode ("m"), each
 * writable register but HSCTLR and HVBAR (Hyp mode's own, which the scan
 * needs) is written with all ones and with 0, each read back, and
 * restored: what it keeps, where it keeps any (the performance monitors'
 * set registers stay set, so SVC mode's scan reads PMOVSSET's bit 31).
 * The 64-bit space the same way: each MRRC encoding (op1, CRm) in Hyp
 * mode ("H") and SVC mode ("S"), its value and whether MCRR writes it
 * back, and in Hyp mode ("M") what each writable one keeps of all ones
 * ("1") and of zero ("0"). Last, the performance monitors from User
 * mode, with PMUSERENR 0 ("u"), 0xe ("v": all but EN) and 0xf ("U"),
 * then the cycle counter, PMCR.C and PMXEVTYPER's PMCCFILTR. SVC mode's
 * scan runs with HDCR.HPMN 5: PMCR.N below Hyp mode.
 * The GIC's registers (CRn 12, CRm 8 and up; ICC_PMR) are t_gic's, the
 * generic timer's (CRn 14) t_timer's. */
#include "rt.h"

static u32 code[4] __attribute__((aligned(16)));
static volatile u32 undefs;

void undef_c(u32 *f) { (void)f; undefs++; }
/* SVC #2 goes back to SVC mode from User mode. */
void svc_c(u32 *f) {
    if ((*(volatile u32 *)(f[F_PC] - 4) & 0xffffff) == 2) f[F_SPSR] = (f[F_SPSR] & ~0x1fu) | 0x13u;
}
void hyp_hook(u32 *h, u32 off, u32 hsr) {
    (void)hsr;
    if (off == 0x04) undefs++;
    h[H_ELR] += 4;
}

static void puthex(u32 v, int digits) {
    static const char x[] = "0123456789abcdef";
    for (int i = (digits - 1) * 4; i >= 0; i -= 4) putc_(x[(v >> i) & 15]);
}

static int elsewhere(u32 op1, u32 crn, u32 crm, u32 op2) {
    (void)op1; (void)op2;
    return (crn == 12 && crm >= 8) || (crn == 4 && crm == 6) || crn == 14;
}

/* MRRC/MCRR p15, op1, r0, r1, CRm: CRm 12 is the GIC's SGI registers,
 * CRm 14 the generic timer's (its counters count time). */
static int elsewhere64(u32 op1, u32 crm) {
    (void)op1;
    return crm == 12 || crm == 14;
}

static int run(u32 insn, u32 *v) {
    u32 (*fn)(u32) = (u32 (*)(u32))(void *)code;
    code[0] = insn;
    code[1] = 0xe12fff1eu; /* bx lr */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    u32 before = undefs;
    *v = fn(*v);
    return undefs == before;
}

static int run64(u32 insn, u32 *lo, u32 *hi) {
    code[0] = insn;
    code[1] = 0xe12fff1eu; /* bx lr */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    u32 before = undefs;
    register u32 r0 __asm__("r0") = *lo;
    register u32 r1 __asm__("r1") = *hi;
    __asm__ volatile("blx %2" : "+r"(r0), "+r"(r1) : "r"(code) : "r2", "r3", "r12", "lr", "memory", "cc");
    *lo = r0;
    *hi = r1;
    return undefs == before;
}

static void line(const char *who, u32 key, u32 v, char w) {
    puts_("t_cp15: ");
    puts_(who);
    putc_(' ');
    puthex(key, 4);
    putc_(' ');
    puthex(v, 8);
    putc_(' ');
    putc_(w);
    putc_('\n');
}

static void scan(const char *who) {
    u32 n = 0;
    for (u32 op1 = 0; op1 < 8; op1++)
        for (u32 crn = 0; crn < 16; crn++)
            for (u32 crm = 0; crm < 16; crm++)
                for (u32 op2 = 0; op2 < 8; op2++) {
                    if (elsewhere(op1, crn, crm, op2)) continue;
                    u32 enc = (op1 << 21) | (crn << 16) | (op2 << 5) | crm;
                    u32 key = (op1 << 12) | (crn << 8) | (crm << 4) | op2;
                    u32 v = 0;
                    if (run(0xee100f10u | enc, &v)) {
                        u32 w = v;
                        int ok = run(0xee000f10u | enc, &w);
                        line(who, key, v, ok ? 'w' : '-');
                        n++;
                    } else if (crn == 7 || crn == 8 || crn == 12) {
                        u32 w = 0;
                        if (run(0xee000f10u | enc, &w)) {
                            line(who, key, 0, 'o');
                            n++;
                        }
                    }
                }
    report("t_cp15", who, n);
}

static void masks(void) {
    for (u32 op1 = 0; op1 < 8; op1++)
        for (u32 crn = 0; crn < 16; crn++)
            for (u32 crm = 0; crm < 16; crm++)
                for (u32 op2 = 0; op2 < 8; op2++) {
                    if (elsewhere(op1, crn, crm, op2)) continue;
                    if ((op1 == 4 && crn == 1 && crm == 0 && op2 == 0) || (op1 == 4 && crn == 12)) continue;
                    u32 enc = (op1 << 21) | (crn << 16) | (op2 << 5) | crm;
                    u32 v = 0;
                    if (!run(0xee100f10u | enc, &v)) continue;
                    u32 w = 0xffffffffu, ones = 0, zero = 0;
                    if (!run(0xee000f10u | enc, &w)) continue;
                    run(0xee100f10u | enc, &ones);
                    w = 0;
                    run(0xee000f10u | enc, &w);
                    run(0xee100f10u | enc, &zero);
                    w = v;
                    run(0xee000f10u | enc, &w);
                    if (ones == v && zero == v) continue; /* keeps nothing */
                    puts_("t_cp15: m ");
                    puthex((op1 << 12) | (crn << 8) | (crm << 4) | op2, 4);
                    putc_(' ');
                    puthex(ones, 8);
                    putc_(' ');
                    puthex(zero, 8);
                    putc_('\n');
                }
}

static void line64(const char *who, u32 key, u32 hi, u32 lo, char w) {
    puts_("t_cp15: ");
    puts_(who);
    putc_(' ');
    puthex(key, 2);
    putc_(' ');
    puthex(hi, 8);
    puthex(lo, 8);
    putc_(' ');
    putc_(w);
    putc_('\n');
}

static void scan64(const char *who) {
    u32 n = 0;
    for (u32 op1 = 0; op1 < 16; op1++)
        for (u32 crm = 0; crm < 16; crm++) {
            if (elsewhere64(op1, crm)) continue;
            u32 enc = (op1 << 4) | crm, lo = 0, hi = 0;
            if (!run64(0xec510f00u | enc, &lo, &hi)) continue; /* mrrc p15, op1, r0, r1, crm */
            u32 wl = lo, wh = hi;
            int ok = run64(0xec410f00u | enc, &wl, &wh); /* mcrr */
            line64(who, enc, hi, lo, ok ? 'w' : '-');
            n++;
        }
    report("t_cp15", who, n);
}

static void masks64(void) {
    for (u32 op1 = 0; op1 < 16; op1++)
        for (u32 crm = 0; crm < 16; crm++) {
            if (elsewhere64(op1, crm)) continue;
            u32 enc = (op1 << 4) | crm, lo = 0, hi = 0;
            if (!run64(0xec510f00u | enc, &lo, &hi)) continue;
            u32 wl = ~0u, wh = ~0u, ol = 0, oh = 0, zl = 0, zh = 0;
            if (!run64(0xec410f00u | enc, &wl, &wh)) continue;
            run64(0xec510f00u | enc, &ol, &oh);
            wl = wh = 0;
            run64(0xec410f00u | enc, &wl, &wh);
            run64(0xec510f00u | enc, &zl, &zh);
            wl = lo;
            wh = hi;
            run64(0xec410f00u | enc, &wl, &wh);
            line64("M", enc, oh, ol, '1');
            line64("M", enc, zh, zl, '0');
        }
}

/* The performance monitors from User mode: each c9 c12-c14 encoding and
 * PMCCFILTR read ("w"/"-" as the scan) or, where reading is UNDEFINED,
 * written with 0 ("o"); and PMCCNTR's 64-bit view. */
static void pmu_user(const char *who) {
    /* User mode on this function's stack: SP_usr is SP_svc (an SVC
     * exception's frame goes below it, where nothing is live then). */
    __asm__ volatile(
        "mov r0, sp\n\t"
        "msr sp_usr, r0\n\t"
        "mrs r0, cpsr\n\t"
        "bic r0, r0, #0x1f\n\t"
        "orr r0, r0, #0x10\n\t"
        "msr spsr_cxsf, r0\n\t"
        "adr lr, 1f\n\t"
        "movs pc, lr\n\t"
        "1:" ::: "r0", "lr", "memory", "cc");
    u32 n = 0;
    for (u32 k = 0; k < 25; k++) {
        u32 crn = k < 24 ? 9 : 14, crm = k < 24 ? 12 + k / 8 : 15, op2 = k < 24 ? k % 8 : 7;
        u32 enc = (crn << 16) | (op2 << 5) | crm, key = (crn << 8) | (crm << 4) | op2, v = 0;
        if (run(0xee100f10u | enc, &v)) {
            u32 w = v;
            line(who, key, v, run(0xee000f10u | enc, &w) ? 'w' : '-');
            n++;
        } else {
            u32 w = 0;
            if (run(0xee000f10u | enc, &w)) {
                line(who, key, 0, 'o');
                n++;
            }
        }
    }
    u32 lo = 0, hi = 0;
    if (run64(0xec510f09u, &lo, &hi)) {
        u32 wl = lo, wh = hi;
        line64(who, 0x09, hi, lo, run64(0xec410f09u, &wl, &wh) ? 'w' : '-');
        n++;
    }
    __asm__ volatile("svc #2" ::: "memory");
    report("t_cp15", who, n);
}

void hyp_boot(void) {
    scan("h");
    masks();
    scan64("H");
    masks64();
    MCR(4, 1, 1, 1, 5u); /* HDCR.HPMN */
}

int main(void) {
    scan("s");
    scan64("S");
    MCR(0, 9, 14, 0, 0u);
    pmu_user("u");
    MCR(0, 9, 14, 0, 0xeu);
    pmu_user("v");
    MCR(0, 9, 14, 0, 0xfu);
    pmu_user("U");
    MCR(0, 9, 14, 0, 0u);
    /* The cycle counter: its low word, PMCR.C zeroing it, its 64 bits. */
    MCR(0, 9, 13, 0, 0x1234u);
    report("t_cp15", "pmccntr", MRC(0, 9, 13, 0));
    MCR(0, 9, 12, 0, 4u);
    report("t_cp15", "pmccntr c", MRC(0, 9, 13, 0));
    report("t_cp15", "pmcr", MRC(0, 9, 12, 0));
    u32 lo = 0x89abcdefu, hi = 0x01234567u;
    run64(0xec410f09u, &lo, &hi);
    lo = hi = 0;
    run64(0xec510f09u, &lo, &hi);
    report("t_cp15", "pmccntr hi", hi);
    report("t_cp15", "pmccntr lo", lo);
    MCR(0, 9, 13, 0, 0x55u);
    lo = hi = 0;
    run64(0xec510f09u, &lo, &hi);
    report("t_cp15", "pmccntr hi2", hi);
    report("t_cp15", "pmccntr lo2", lo);
    /* PMXEVTYPER: PMCCFILTR_EL0 whole with PMSELR.SEL 31, else nothing. */
    MCR(0, 9, 12, 5, 31u);
    MCR(0, 9, 13, 1, 0xffffffffu);
    report("t_cp15", "pmxevtyper 31", MRC(0, 9, 13, 1));
    report("t_cp15", "pmccfiltr", MRC(0, 14, 15, 7));
    MCR(0, 14, 15, 7, 0x0u);
    report("t_cp15", "pmxevtyper 31'", MRC(0, 9, 13, 1));
    MCR(0, 9, 12, 5, 0u);
    MCR(0, 9, 13, 1, 0xffffffffu);
    report("t_cp15", "pmxevtyper 0", MRC(0, 9, 13, 1));
    return 0;
}
