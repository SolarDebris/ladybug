/* t_cp0: coprocessor 0 as QEMU's Malta 24Kc has it -- the identification
 * and configuration registers, which bits of Status, Cause and EBase are
 * writable, a software interrupt, DI/EI, and the exception rules a handler
 * depends on: an exception in a delay slot (EPC = the branch, Cause.BD),
 * one taken with EXL already set (EPC kept), ERET through ErrorEPC when
 * ERL is set, and the address errors (AdES on a store, AdEL on a fetch,
 * with BadVAddr). The handler records Cause and EPC and resumes where the
 * test says. Nothing here reads Count (t_timer does), so the trace is
 * QEMU's exactly. */
#include "common.h"

#define CLOBBERS "memory", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v1", "a2", "a3", "at"
#define MFC0(r, sel) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #sel : "=r"(v_)); v_; })
#define MTC0(r, sel, v) __asm__ volatile("mtc0 %0, $" #r ", " #sel "\n\tehb" :: "r"(v) : CLOBBERS)

static volatile u32 last_cause, last_epc, last_badv, n_exc, resume;

u32 exc_c(u32 cause, u32 epc) {
    last_cause = cause;
    last_epc = epc;
    last_badv = MFC0(8, 0);
    n_exc++;
    u32 code = (cause >> 2) & 0x1f;
    if (code == 0) {
        /* The software interrupt: clear its pending bit; back to EPC. */
        MTC0(13, 0, cause & ~0x300u);
        return epc;
    }
    if (resume) {
        u32 r = resume;
        resume = 0;
        return r;
    }
    return epc + 4;
}

int main(void) {
    pic_mask();
    report("cp0", "prid", MFC0(15, 0));
    report("cp0", "config0", MFC0(16, 0));
    report("cp0", "config1", MFC0(16, 1));
    report("cp0", "config2", MFC0(16, 2));
    report("cp0", "config3", MFC0(16, 3));
    report("cp0", "ebase", MFC0(15, 1));
    report("cp0", "intctl", MFC0(12, 1));
    report("cp0", "srsctl", MFC0(12, 2));
    report("cp0", "wired", MFC0(6, 0));
    report("cp0", "pagemask", MFC0(5, 0));
    u32 st = MFC0(12, 0);
    report("cp0", "status", st);

    /* Status: the interrupt masks are writable. */
    MTC0(12, 0, st | 0xff00u);
    report("cp0", "status-im", MFC0(12, 0));
    MTC0(12, 0, st);

    /* Cause: only IV, WP, IP1:0 (and DC) are writable; IE is off. */
    MTC0(13, 0, 0xffffffffu);
    report("cp0", "cause-w", MFC0(13, 0) & ~0x40000000u); /* TI follows the timer */
    MTC0(13, 0, 0);
    report("cp0", "cause-0", MFC0(13, 0) & ~0x4000fc00u);

    /* EBase: bits 29:12 writable; put it back before anything traps. */
    u32 eb = MFC0(15, 1);
    MTC0(15, 1, 0xffffffffu);
    u32 eb2 = MFC0(15, 1);
    MTC0(15, 1, eb);
    report("cp0", "ebase-w", eb2);

    /* Compare reads back. */
    MTC0(11, 0, 0x12345678u);
    report("cp0", "compare", MFC0(11, 0));

    /* A software interrupt: IM0 and IE, then raise IP0. */
    n_exc = 0;
    MTC0(12, 0, st | 0x100u | 1u);
    MTC0(13, 0, 0x100u);
    MTC0(12, 0, st);
    report("cp0", "swint-n", n_exc);
    report("cp0", "swint-cause", last_cause & 0x0000037cu);

    /* DI and EI return the old Status. */
    MTC0(12, 0, st | 1u);
    u32 d0, d1;
    __asm__ volatile("di %0\n\tehb" : "=r"(d0) :: CLOBBERS);
    __asm__ volatile("ei %0\n\tehb" : "=r"(d1) :: CLOBBERS);
    u32 d2 = MFC0(12, 0);
    MTC0(12, 0, st);
    report("cp0", "di", d0 & 1);
    report("cp0", "ei", d1 & 1);
    report("cp0", "ei-after", d2 & 1);

    /* A trap in a delay slot: EPC is the branch, Cause.BD is set. */
    u32 br, after;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la %0, 1f\n\t"
        "la %1, 2f\n\t"
        "sw %1, 0(%2)\n"
        "1:\tb 2f\n\t"
        "teq $0, $0\n\t"
        "nop\n"
        "2:\n\t.set pop"
        : "=&r"(br), "=&r"(after) : "r"(&resume) : CLOBBERS);
    report("cp0", "ds-bd", last_cause >> 31);
    report("cp0", "ds-code", (last_cause >> 2) & 0x1f);
    report("cp0", "ds-epc", last_epc - br);

    /* An exception with EXL already set keeps EPC: the handler sees the
     * EPC the test wrote. */
    u32 back;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la %0, 3f\n\t"
        "sw %0, 0(%1)\n\t"
        "mtc0 %0, $14\n\t"
        "mfc0 $t0, $12\n\t"
        "ori $t0, $t0, 2\n\t"
        "mtc0 $t0, $12\n\t"
        "ehb\n\t"
        "syscall\n\t"
        "nop\n"
        "3:\n\t.set pop"
        : "=&r"(back) : "r"(&resume) : CLOBBERS);
    report("cp0", "exl-epc", last_epc - back);
    report("cp0", "exl-after", (MFC0(12, 0) >> 1) & 1);

    /* ERL: ERET goes to ErrorEPC and clears ERL, leaving EXL alone. */
    u32 erl_to, st_after;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la %0, 4f\n\t"
        "mtc0 %0, $30\n\t"
        "mfc0 $t0, $12\n\t"
        "ori $t0, $t0, 4\n\t"
        "mtc0 $t0, $12\n\t"
        "ehb\n\t"
        "eret\n\t"
        "nop\n"
        "4:\tmfc0 %1, $12\n\t"
        ".set pop"
        : "=&r"(erl_to), "=&r"(st_after) :: CLOBBERS);
    report("cp0", "erl-status", st_after & 7);
    report("cp0", "errorepc", MFC0(30, 0) - erl_to);

    /* AdES: an unaligned store; BadVAddr is the address. */
    static u32 words[2];
    __asm__ volatile("sw $0, 2(%0)" :: "r"(words) : CLOBBERS);
    report("cp0", "ades-code", (last_cause >> 2) & 0x1f);
    report("cp0", "ades-badv", last_badv - (u32)words);

    /* AdEL on a fetch: a jump to an unaligned address. EPC and BadVAddr
     * are the address. */
    u32 target;
    __asm__ volatile(
        ".set push\n\t.set noreorder\n\t"
        "la $t0, 5f\n\t"
        "sw $t0, 0(%1)\n\t"
        "la %0, 6f\n\t"
        "addiu $t1, %0, 2\n\t"
        "jr $t1\n\t"
        "nop\n"
        "6:\tnop\n"
        "5:\n\t.set pop"
        : "=&r"(target) : "r"(&resume) : CLOBBERS);
    report("cp0", "fetch-code", (last_cause >> 2) & 0x1f);
    report("cp0", "fetch-epc", last_epc - target);
    report("cp0", "fetch-badv", last_badv - target);
    report("cp0", "fetch-bd", last_cause >> 31);
    report("cp0", "count", n_exc);
    return 0;
}
