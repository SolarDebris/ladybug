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
 * needs) and the performance monitors is written with all ones and with
 * 0, each read back, and restored: what it keeps, where it keeps any.
 * The GIC's registers (CRn 12, CRm 8 and up; ICC_PMR) are t_gic's, the
 * generic timer's (CRn 14) t_timer's. */
#include "rt.h"

static u32 code[4] __attribute__((aligned(16)));
static volatile u32 undefs;

void undef_c(u32 *f) { (void)f; undefs++; }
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

static int run(u32 insn, u32 *v) {
    u32 (*fn)(u32) = (u32 (*)(u32))(void *)code;
    code[0] = insn;
    code[1] = 0xe12fff1eu; /* bx lr */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    u32 before = undefs;
    *v = fn(*v);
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
                    if ((op1 == 4 && crn == 1 && crm == 0 && op2 == 0) || (op1 == 4 && crn == 12) ||
                        (crn == 9 && crm >= 12)) continue;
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

void hyp_boot(void) {
    scan("h");
    masks();
}

int main(void) {
    scan("s");
    return 0;
}
