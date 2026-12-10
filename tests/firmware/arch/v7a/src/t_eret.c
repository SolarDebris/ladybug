/* t_eret: the exception return from Thumb handlers -- T32's SUBS PC, LR,
 * #imm8 (MOVS PC, LR is its imm8 = 0; ERET on a v7VE core) -- against QEMU
 * (PLAN.md M33 FT-2). VBAR goes to a table of this test's own whose
 * handlers are Thumb: reached from ARM vectors through LDR PC (an
 * interworking load), or, built with -DTE (the R5's t_te), from a Thumb
 * vector table under SCTLR.TE. Each case:
 *   svc        an ARM caller's SVC; the handler returns with #0
 *   svc_t      the same from a Thumb caller (SPSR.T set)
 *   dabt       an ARM caller's alignment fault; the handler returns with
 *              #4 to the next instruction
 *   usr/usr_t  SUBS PC, LR in User mode, ARM and Thumb: QEMU UNDEFs it
 *   sys        ... in System mode: CPSR from the SPSR QEMU reads there
 * Built for the v7a suite (Cortex-A15 on virt) and the r5 suite (t_eret
 * and t_te). */
#include "rt.h"

#ifdef TE
#define NAME "te"
#else
#define NAME "eret"
#endif

__asm__(
    "  .section .text.eret, \"ax\"\n"
    "  .syntax unified\n"
#ifdef TE
    /* Thumb vectors: each slot a 32-bit branch. */
    "  .thumb\n"
    "  .balign 32\n"
    "  .global eret_vec\n"
    "eret_vec:\n"
    "  b.w eret_hang\n"
    "  b.w eret_undef\n"
    "  b.w eret_svc\n"
    "  b.w eret_hang\n"
    "  b.w eret_dabt\n"
    "  b.w eret_hang\n"
    "  b.w eret_hang\n"
    "  b.w eret_hang\n"
#else
    /* ARM vectors: each loads its Thumb handler's address (bit 0 set). */
    "  .arm\n"
    "  .balign 32\n"
    "  .global eret_vec\n"
    "eret_vec:\n"
    "  .rept 8\n"
    "  ldr pc, [pc, #24]\n"
    "  .endr\n"
    "  .word eret_hang, eret_undef, eret_svc, eret_hang\n"
    "  .word eret_dabt, eret_hang, eret_hang, eret_hang\n"
#endif
    "  .thumb\n"
    /* UNDEFINED: count it in r4, go on at r5. */
    "  .thumb_func\n"
    "eret_undef:\n"
    "  adds r4, #1\n"
    "  mov lr, r5\n"
    "  subs pc, lr, #0\n"
    /* SVC: r0 = 42, r1 = CPSR, r2 = SPSR; with r7 = 1, return in SVC mode. */
    "  .thumb_func\n"
    "eret_svc:\n"
    "  mrs r1, cpsr\n"
    "  mrs r2, spsr\n"
    "  movs r0, #42\n"
    "  cmp r7, #1\n"
    "  bne 1f\n"
    "  mrs r12, spsr\n"
    "  bic r12, r12, #0x1f\n"
    "  orr r12, r12, #0x13\n"
    "  msr spsr_fsxc, r12\n"
    "1:\n"
    "  movs pc, lr\n"
    /* Data abort: count it in r3, return to the next ARM instruction. */
    "  .thumb_func\n"
    "eret_dabt:\n"
    "  adds r3, #1\n"
    "  subs pc, lr, #4\n"
    "  .thumb_func\n"
    "eret_hang:\n"
    "  b eret_hang\n"
    /* A Thumb caller's SVC: returns the SPSR the handler saw. */
    "  .thumb_func\n"
    "  .global eret_svc_t\n"
    "eret_svc_t:\n"
    "  push {r4-r7, lr}\n"
    "  movs r7, #0\n"
    "  movs r2, #0\n"
    "  svc #1\n"
    "  mov r0, r2\n"
    "  pop {r4-r7, pc}\n"
    /* SUBS PC, LR in User mode, from Thumb: r4 counts the UNDEF (1), or
     * 0x80 if it was a branch; back to SVC mode through an SVC. */
    "  .thumb_func\n"
    "  .global eret_usr_t\n"
    "eret_usr_t:\n"
    "  push {r4-r7, lr}\n"
    "  movs r4, #0\n"
    "  adr r5, 2f\n"
    "  adr r0, 3f\n"
    "  movs r7, #1\n"
    "  mov r6, lr\n"
    "  cps #0x10\n"
    "  orr r0, r0, #1\n"
    "  mov lr, r0\n"
    "  subs pc, lr, #0\n"
    "  .balign 4\n"
    "3:\n"
    "  adds r4, #0x80\n"
    "  .balign 4\n"
    "2:\n"
    "  svc #2\n"
    "  mov r0, r4\n"
    "  pop {r4-r7, pc}\n"
    "  .arm\n"
    "  .text\n");

extern char eret_vec[];
u32 eret_svc_t(void);
u32 eret_usr_t(void);

static u32 rd_sctlr_(void) { u32 v; __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(v)); return v; }
static void wr_sctlr_(u32 v) { __asm__ volatile("mcr p15, 0, %0, c1, c0, 0\n\tisb" :: "r"(v) : "memory"); }

static u32 buf[2] = {0x11223344u, 0x55667788u};

int main(void) {
    u32 s = rd_sctlr_(), vb, r0, r1, r2, r3, r4;
    __asm__ volatile("mrc p15, 0, %0, c12, c0, 0" : "=r"(vb));
    __asm__ volatile("mcr p15, 0, %0, c12, c0, 0\n\tisb" :: "r"(eret_vec));
#ifdef TE
    wr_sctlr_(s | (1u << 30));
#endif

    /* An ARM caller's SVC. */
    __asm__ volatile(
        "mov r7, #0\n\t"
        "mov r0, #0\n\t"
        "mov r1, #0\n\t"
        "mov r2, #0\n\t"
        "svc #0\n\t"
        "mov %0, r0\n\t"
        "mov %1, r1\n\t"
        "mov %2, r2"
        : "=r"(r0), "=r"(r1), "=r"(r2) :: "r0", "r1", "r2", "r7", "r12", "lr", "memory", "cc");
    report(NAME, "svc r0", r0);
    report(NAME, "svc cpsr", r1);
    report(NAME, "svc spsr", r2);

    /* A Thumb caller's SVC. */
    report(NAME, "svc_t spsr", eret_svc_t());

    /* An alignment fault (SCTLR.A), returned from with #4. */
    wr_sctlr_(rd_sctlr_() | 2u);
    __asm__ volatile(
        "mov r3, #0\n\t"
        "mov r0, #0\n\t"
        "ldr r0, [%2]\n\t"
        "add r3, r3, #0x10\n\t"
        "mov %0, r3\n\t"
        "mov %1, r0"
        : "=r"(r3), "=r"(r0) : "r"((u32)buf + 1) : "r0", "r3", "lr", "memory", "cc");
    wr_sctlr_(rd_sctlr_() & ~2u);
    report(NAME, "dabt r3", r3);
    report(NAME, "dabt r0", r0);

    /* SUBS PC, LR in User mode, ARM. */
    __asm__ volatile(
        "mov r4, #0\n\t"
        "adr r5, 2f\n\t"
        "mov r7, #1\n\t"
        "cps #0x10\n\t"
        "adr lr, 3f\n\t"
        "subs pc, lr, #0\n\t"
        "3: add r4, r4, #0x100\n\t"
        "2: svc #3\n\t"
        "mov %0, r4"
        : "=r"(r4) :: "r0", "r1", "r2", "r4", "r5", "r7", "r12", "lr", "memory", "cc");
    report(NAME, "usr", r4);

    /* ... and from Thumb. */
    report(NAME, "usr_t", eret_usr_t());

    /* SUBS PC, LR in System mode. */
    __asm__ volatile(
        "cps #0x1f\n\t"
        "adr lr, 4f\n\t"
        "msr cpsr_f, #0xf0000000\n\t"
        "subs pc, lr, #0\n\t"
        "4: mrs %0, cpsr\n\t"
        "cps #0x13\n\t"
        "cpsid aif"
        : "=r"(r0) :: "lr", "memory", "cc");
    report(NAME, "sys cpsr", r0);
    __asm__ volatile("mrs %0, cpsr" : "=r"(r0));
    report(NAME, "after cpsr", r0);

#ifdef TE
    wr_sctlr_(s);
#endif
    __asm__ volatile("mcr p15, 0, %0, c12, c0, 0\n\tisb" :: "r"(vb));
    (void)s;
    return 0;
}
