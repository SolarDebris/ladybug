/* t_pcalign (ARMv7-A on QEMU virt; the v8a32 suite builds it for the
 * 32-bit max too): a PC that is not a multiple of four in ARM state
 * (PLAN.md M33 FT-2's proofreading). QEMU's interworking branch (gen_bx)
 * clears bit 0 only, and its translator (arm_tr_translate_insn) raises a
 * PC alignment fault for the instruction at such an address, before any
 * fetch: a prefetch abort whose IFSR says alignment and whose IFAR and
 * return address are the PC as it was. BX, BLX, MOV pc, LDR pc and POP
 * {pc} get there. */
#include "rt.h"
#define N "pcalign"

volatile u32 pa_save[6];   /* pc, ifsr, ifar, spsr, resume, count */
u32 tgt(void);
extern char pa_vectors[];

__asm__(
    "    .text\n"
    "    .arm\n"
    "    .balign 32\n"
    "    .global pa_vectors\n"
    "pa_vectors:\n"
    "    b .\n"
    "    b .\n"
    "    b .\n"
    "    b pa_pabt\n"
    "    b .\n"
    "    b .\n"
    "    b .\n"
    "    b .\n"
    "pa_pabt:\n"
    "    sub lr, lr, #4\n"
    "    movw sp, #:lower16:pa_save\n"
    "    movt sp, #:upper16:pa_save\n"
    "    str lr, [sp]\n"
    "    mrc p15, 0, lr, c5, c0, 1\n"
    "    str lr, [sp, #4]\n"
    "    mrc p15, 0, lr, c6, c0, 2\n"
    "    str lr, [sp, #8]\n"
    "    mrs lr, spsr\n"
    "    str lr, [sp, #12]\n"
    "    ldr lr, [sp, #20]\n"
    "    add lr, lr, #1\n"
    "    str lr, [sp, #20]\n"
    "    ldr lr, [sp, #16]\n"
    "    movs pc, lr\n"
    "    .balign 4\n"
    "    .global tgt\n"
    "tgt:\n"
    "    mov r0, #1\n"
    "    bx lr\n");

/* Go to `a` by way `how`; 1 if the code there ran, 0 if the abort's
 * handler resumed after it. */
static u32 go(u32 how, u32 a) {
    u32 r;
    volatile u32 slot = a;
    __asm__ volatile(
        "adr r3, 9f\n\t"
        "movw r2, #:lower16:pa_save\n\t"
        "movt r2, #:upper16:pa_save\n\t"
        "str r3, [r2, #16]\n\t"
        "mov r0, #0\n\t"
        "mov lr, r3\n\t"
        "cmp %1, #1\n\t"
        "beq 1f\n\t"
        "cmp %1, #2\n\t"
        "beq 2f\n\t"
        "cmp %1, #3\n\t"
        "beq 3f\n\t"
        "cmp %1, #4\n\t"
        "beq 4f\n\t"
        "bx %2\n\t"                 /* 0: BX */
        "1:\tblx %2\n\t"            /* 1: BLX */
        "b 9f\n\t"
        "2:\tmov pc, %2\n\t"        /* 2: MOV pc */
        "3:\tldr pc, [%3]\n\t"      /* 3: LDR pc */
        "4:\tpush {%2}\n\t"         /* 4: POP {pc} */
        "pop {pc}\n\t"
        "9:\tmov %0, r0"
        : "=&r"(r) : "r"(how), "r"(a), "r"(&slot) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
    return r;
}

static void one(const char *what, u32 how, u32 a) {
    pa_save[0] = pa_save[1] = pa_save[2] = pa_save[3] = 0xeeu;
    u32 r = go(how, a);
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "ran", r);
    report(N, "aborts", pa_save[5]);
    report(N, "pc off", pa_save[0] == 0xeeu ? 0xeeu : pa_save[0] - (u32)tgt);
    report(N, "ifsr", pa_save[1]);
    report(N, "ifar off", pa_save[2] == 0xeeu ? 0xeeu : pa_save[2] - (u32)tgt);
    report(N, "spsr", pa_save[3] == 0xeeu ? 0xeeu : pa_save[3] & 0x3ff);
}

int main(void) {
    __asm__ volatile("mcr p15, 0, %0, c12, c0, 0\n\tisb" :: "r"(pa_vectors));
    u32 t = (u32)tgt;
    one("bx aligned", 0, t);
    one("bx +2", 0, t + 2);
    one("blx +2", 1, t + 2);
    one("mov pc +2", 2, t + 2);
    one("ldr pc +2", 3, t + 2);
    one("pop pc +2", 4, t + 2);
    one("bx +6", 0, t + 6);
    finish();
}
