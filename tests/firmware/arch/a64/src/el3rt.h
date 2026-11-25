/* The EL2/EL3 tests' runtime (t_el3, t_el2): a vector table for each of
 * EL1, EL2 and EL3 that logs every synchronous exception it takes -- the EL
 * it was taken to, ESR, ELR, SPSR and FAR of that EL -- and then:
 *  - an SVC, HVC or SMC with immediate 0xff is a "return": back to where
 *    run_at() at that EL dropped to the lower EL, with run_at() returning;
 *  - another SVC, HVC or SMC returns past itself (ELR is already there);
 *  - an Illegal State exception (EC 0x0e) clears SPSR.IL and returns to the
 *    instruction (which then runs);
 *  - anything else skips the instruction that raised it.
 * IRQs and FIQs go to irq_handler(el, kind) (kind 1 IRQ, 2 FIQ), weak.
 *
 * run_at(fn, spsr, stack) erets from the current EL into fn with the given
 * SPSR (its EL and SP select), the target EL's stack pointer set to stack;
 * fn ends with back_svc()/back_hvc()/back_smc(), whichever reaches the EL
 * run_at() was called at. */
#ifndef EL3RT_H
#define EL3RT_H
#include "rt.h"

#define NLOG 96
extern volatile u64 lg_el[NLOG], lg_esr[NLOG], lg_elr[NLOG], lg_spsr[NLOG], lg_far[NLOG];
extern volatile u64 nlog;
extern char vec_el1[], vec_el2[], vec_el3[];
void run_at(void (*fn)(void), u64 spsr, void *stack);
void back_svc(void) __attribute__((noreturn));
void back_hvc(void) __attribute__((noreturn));
void back_smc(void) __attribute__((noreturn));
void irq_handler(u64 el, u64 kind);

#define SPSR_EL0T 0x3c0ULL
#define SPSR_EL1H 0x3c5ULL
#define SPSR_EL2H 0x3c9ULL
#define SPSR_EL3H 0x3cdULL

#define MRS(r) ({ u64 _v; __asm__ volatile("mrs %0, " #r : "=r"(_v)); _v; })
#define MSR(r, v) __asm__ volatile("msr " #r ", %0\n\tisb" :: "r"((u64)(v)) : "memory")

static inline u64 cur_el(void) { return MRS(CurrentEL) >> 2; }

/* Report the log from entry `from` on, and how many there were. */
static inline void report_log(const char *n, u64 from) {
    report(n, "exceptions", nlog - from);
    for (u64 i = from; i < nlog && i < NLOG; i++) {
        report(n, "to_el", lg_el[i]);
        report(n, "esr", lg_esr[i]);
        report(n, "elr", lg_elr[i]);
        report(n, "spsr", lg_spsr[i]);
    }
}
#endif
