/* t_lob: ARMv8.1-M low-overhead loops (the LOB extension): DLS/WLS/LE.
 * - DLS + LE over several trip counts; LR after the loop.
 * - WLS with a zero count (skips the body) and with non-zero counts.
 * - LE without LR (no decrement), left by an ordinary branch.
 * - a call inside the body (LR saved and restored around it).
 * - leaving a loop early by a branch, then starting another.
 * - an inner low-overhead loop inside an ordinary outer loop.
 * - interrupts taken mid-loop, pended from inside the body (PendSV via
 *   ICSR, and external IRQ 0 via NVIC ISPR): the loop resumes with its
 *   count intact; a handler that rewrites the stacked LR changes the
 *   remaining trip count.
 * Integer only (no FP context), secure thread mode on MSP. */
#include "rt.h"

static u32 dls_loop(u32 n, u32 *lr_after){
    u32 acc = 0, lr;
    __asm__ volatile(
        "dls lr, %[n]\n"
        "1: add %[acc], %[acc], lr\n"
        "   add %[acc], %[acc], #1\n"
        "le lr, 1b\n"
        "mov %[lr], lr\n"
        : [acc]"+r"(acc), [lr]"=r"(lr) : [n]"r"(n) : "lr", "cc");
    *lr_after = lr;
    return acc;
}

static u32 wls_loop(u32 n, u32 *lr_after){
    u32 acc = 0x100, lr;
    __asm__ volatile(
        "wls lr, %[n], 2f\n"
        "1: eor %[acc], %[acc], lr, lsl #3\n"
        "   add %[acc], %[acc], #7\n"
        "le lr, 1b\n"
        "2: mov %[lr], lr\n"
        : [acc]"+r"(acc), [lr]"=r"(lr) : [n]"r"(n) : "lr", "cc");
    *lr_after = lr;
    return acc;
}

/* LE with no LR: an unconditional loop end; the body leaves by a branch. */
static u32 le_nolr(u32 n){
    u32 acc = 0;
    __asm__ volatile(
        "mov lr, #0x55\n"
        "1: add %[acc], %[acc], %[n]\n"
        "   subs %[n], %[n], #1\n"
        "   beq 2f\n"
        "le 1b\n"
        "2: add %[acc], %[acc], lr\n"
        : [acc]"+r"(acc), [n]"+r"(n) : : "lr", "cc");
    return acc;
}

u32 __attribute__((noinline)) callee(u32 x){ return x * 3 + 1; }
static u32 call_in_body(u32 n){
    u32 acc = 5;
    __asm__ volatile(
        "dls lr, %[n]\n"
        "1: push {lr}\n"
        "   mov r0, %[acc]\n"
        "   bl callee\n"
        "   mov %[acc], r0\n"
        "   pop {lr}\n"
        "le lr, 1b\n"
        : [acc]"+r"(acc) : [n]"r"(n) : "r0","r1","r2","r3","r12","lr","cc","memory");
    return acc;
}

/* Break out when the running sum passes a limit, then a fresh loop. */
static u32 break_then_again(u32 n, u32 limit){
    u32 acc = 0, lr1, acc2 = 0;
    __asm__ volatile(
        "dls lr, %[n]\n"
        "1: add %[acc], %[acc], lr\n"
        "   cmp %[acc], %[lim]\n"
        "   bhi 2f\n"
        "le lr, 1b\n"
        "2: mov %[lr1], lr\n"
        "dls lr, %[n]\n"
        "3: add %[acc2], %[acc2], #2\n"
        "le lr, 3b\n"
        : [acc]"+r"(acc), [acc2]"+r"(acc2), [lr1]"=r"(lr1)
        : [n]"r"(n), [lim]"r"(limit) : "lr", "cc");
    return acc ^ (lr1 << 16) ^ (acc2 << 8);
}

static u32 nested(u32 outer, u32 inner){
    u32 acc = 0;
    for (u32 i = 0; i < outer; i++) {
        __asm__ volatile(
            "dls lr, %[n]\n"
            "1: add %[acc], %[acc], %[i]\n"
            "   add %[acc], %[acc], lr\n"
            "le lr, 1b\n"
            : [acc]"+r"(acc) : [n]"r"(inner), [i]"r"(i) : "lr", "cc");
    }
    return acc;
}

/* --- interrupts mid-loop ------------------------------------------------ */
static volatile u32 hits, seen_lr, new_lr, seen_pc_off;
extern char pend_loop_start[];
void exc_common(u32 *frame){
    hits++;
    seen_lr = frame[5];                 /* stacked LR: the loop count */
    seen_pc_off = frame[6] - (u32)pend_loop_start;
    if (new_lr) { frame[5] = new_lr; new_lr = 0; }
}
__attribute__((naked)) void PendSV_Handler(void){
    __asm__ volatile("tst lr, #4\n ite eq\n mrseq r0, msp\n mrsne r0, psp\n b exc_common\n");
}
__attribute__((naked)) void IRQ0_Handler(void){
    __asm__ volatile("tst lr, #4\n ite eq\n mrseq r0, msp\n mrsne r0, psp\n b exc_common\n");
}

/* Pend an exception (by writing `val` to `reg`) from inside the body on the
 * iteration where LR == at. */
static __attribute__((noinline)) u32 pend_in_loop(u32 n, u32 at, volatile u32 *reg, u32 val){
    u32 acc = 0, iters = 0;
    __asm__ volatile(
        "dls lr, %[n]\n"
        ".global pend_loop_start\n"
        "pend_loop_start:\n"
        "1: add %[acc], %[acc], lr\n"
        "   add %[it], %[it], #1\n"
        "   cmp lr, %[at]\n"
        "   bne 3f\n"
        "   str %[val], [%[reg]]\n"
        "   dsb\n"
        "   isb\n"
        "3: add %[acc], %[acc], #1\n"
        "le lr, 1b\n"
        : [acc]"+r"(acc), [it]"+r"(iters)
        : [n]"r"(n), [at]"r"(at), [reg]"r"(reg), [val]"r"(val) : "lr", "cc", "memory");
    return (acc << 8) ^ iters;
}

int main(void){
    static const u32 counts[] = {1, 2, 3, 7, 64, 1000};
    for (u32 i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        u32 lr, v = dls_loop(counts[i], &lr);
        report("lob", "dls_acc", v);
        report("lob", "dls_lr", lr);
    }
    static const u32 wcounts[] = {0, 1, 5, 33};
    for (u32 i = 0; i < sizeof wcounts / sizeof wcounts[0]; i++) {
        u32 lr = 0xdead, v = wls_loop(wcounts[i], &lr);
        report("lob", "wls_acc", v);
        report("lob", "wls_lr", lr);
    }
    report("lob", "le_nolr", le_nolr(9));
    report("lob", "call_body", call_in_body(6));
    report("lob", "break", break_then_again(50, 300));
    report("lob", "nested", nested(4, 5));

    /* PendSV mid-loop, loop resumes */
    hits = 0; new_lr = 0;
    report("lob", "pendsv_res", pend_in_loop(10, 4, &SCB_ICSR, 1u << 28));
    report("lob", "pendsv_hits", hits);
    report("lob", "pendsv_lr", seen_lr);
    report("lob", "pendsv_pcoff", seen_pc_off);
    /* PendSV mid-loop, handler sets stacked LR to 2: two more trips */
    hits = 0; new_lr = 2;
    report("lob", "pendsv_cut", pend_in_loop(20, 15, &SCB_ICSR, 1u << 28));
    report("lob", "pendsv_hits2", hits);
    report("lob", "pendsv_lr2", seen_lr);
    /* external IRQ 0 mid-loop */
    NVIC_IPR0 = 0x40;
    NVIC_ISER0 = 1;
    hits = 0; new_lr = 0;
    report("lob", "irq_res", pend_in_loop(12, 7, &NVIC_ISPR0, 1));
    report("lob", "irq_hits", hits);
    report("lob", "irq_lr", seen_lr);
    report("lob", "irq_pcoff", seen_pc_off);
    return 0;
}
