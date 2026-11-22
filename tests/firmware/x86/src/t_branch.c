/* t_branch: control flow. Jcc on every condition under all 32 combinations
 * of CF PF ZF SF OF, in the rel8 and rel32 forms; JMP rel8/rel32; LOOP,
 * LOOPE, LOOPNE and JRCXZ/JECXZ (with the 32-bit address size's ECX);
 * CALL rel32, CALL/JMP through a register and through memory (absolute,
 * based, indexed, RIP-relative); RET and RET imm16; a switch the compiler
 * turns into a jump table; recursion; a computed-goto dispatch loop. */
#include "common.h"

#define JCC(c)                                                                  \
    static u64 j_##c(void) {                                                    \
        u64 m = 0;                                                              \
        for (u32 k = 0; k < 32; k++) {                                          \
            u64 f = ((k & 1) ? 0x1 : 0) | ((k & 2) ? 0x4 : 0) | ((k & 4) ? 0x40 : 0) | \
                    ((k & 8) ? 0x80 : 0) | ((k & 16) ? 0x800 : 0) | 2;           \
            u64 s, n;                                                           \
            __asm__ volatile("push %2\n\tpopfq\n\t"                             \
                             "j" #c " 1f\n\txor %k0, %k0\n\tjmp 2f\n"            \
                             "1:\tmov $1, %k0\n"                                \
                             "2:\t%{disp32%} j" #c " 3f\n\txor %k1, %k1\n\t%{disp32%} jmp 4f\n" \
                             "3:\tmov $2, %k1\n"                                \
                             "4:"                                               \
                             : "=&r"(s), "=&r"(n) : "r"(f) : "cc");             \
            m |= (s | n) << (2 * k);                                            \
        }                                                                       \
        return m;                                                               \
    }
JCC(o) JCC(no) JCC(b) JCC(ae) JCC(e) JCC(ne) JCC(be) JCC(a)
JCC(s) JCC(ns) JCC(p) JCC(np) JCC(l) JCC(ge) JCC(le) JCC(g)

/* A backward Jcc, counting down. */
static u64 j_back(void) {
    u64 n = 1000, acc = 0;
    __asm__ volatile("1:\tadd %0, %1\n\tdec %0\n\tjnz 1b" : "+r"(n), "+r"(acc) :: "cc");
    return acc;
}

static u64 loops(void) {
    u64 h = 0, c, a;
    /* LOOP: RCX iterations. */
    c = 7; a = 0;
    __asm__ volatile("1:\tadd $3, %1\n\tloop 1b" : "+c"(c), "+r"(a) :: "cc");
    h = hstep(hstep(h, c), a);
    /* LOOPE: stops when RCX hits 0 or ZF is clear. */
    c = 10; a = 0;
    __asm__ volatile("1:\tinc %1\n\tcmp $4, %1\n\tloope 1b" : "+c"(c), "+r"(a) :: "cc");
    h = hstep(hstep(h, c), a);
    c = 10; a = 4;
    __asm__ volatile("1:\tinc %1\n\tcmp $9, %1\n\tloopne 1b" : "+c"(c), "+r"(a) :: "cc");
    h = hstep(hstep(h, c), a);
    /* LOOP with the 32-bit address size: ECX counts, RCX's upper half kept. */
    c = 0x1234567800000005ul; a = 0;
    __asm__ volatile("1:\tinc %1\n\taddr32 loop 1b" : "+c"(c), "+r"(a) :: "cc");
    h = hstep(hstep(h, c), a);
    /* JRCXZ and JECXZ. */
    for (u32 k = 0; k < 4; k++) {
        static const u64 cv[] = { 0, 1, 0x100000000ul, 0xffffffff00000000ul };
        u64 r1, r2;
        c = cv[k];
        __asm__ volatile("mov $1, %k0\n\tjrcxz 1f\n\tmov $2, %k0\n1:\t"
                         "mov $1, %k1\n\tjecxz 2f\n\tmov $2, %k1\n2:"
                         : "=&r"(r1), "=&r"(r2) : "c"(c));
        h = hstep(hstep(h, r1), r2);
    }
    /* LOOP from RCX = 0: 2^64 iterations, cut short by the body. */
    c = 0; a = 0;
    __asm__ volatile("1:\tinc %1\n\tcmp $5, %1\n\tje 2f\n\tloop 1b\n2:" : "+c"(c), "+r"(a) :: "cc");
    return hstep(hstep(h, c), a);
}

/* Callees for the indirect forms. */
__attribute__((noinline)) static u64 f_a(u64 x) { return x * 3 + 1; }
__attribute__((noinline)) static u64 f_b(u64 x) { return x ^ 0x5555; }
__attribute__((noinline)) static u64 f_c(u64 x) { return (x << 7) | (x >> 57); }
__attribute__((noinline)) static u64 f_d(u64 x) { return ~x; }
static u64 (*const ftab[4])(u64) = { f_a, f_b, f_c, f_d };
static u64 (*volatile fptr)(u64) = f_c;

static u64 indirect(void) {
    u64 h = 0;
    for (u64 i = 0; i < 16; i++) {
        u64 r, a;
        /* call *reg */
        __asm__ volatile("call *%3" : "=a"(r), "=D"(a) : "1"(i), "r"(ftab[i & 3])
                         : "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "memory", "cc");
        h = hstep(h, r);
        /* call *disp(base,index,8) */
        __asm__ volatile("call *(%3,%4,8)" : "=a"(r), "=D"(a) : "1"(i), "r"(ftab), "r"(i & 3)
                         : "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "memory", "cc");
        h = hstep(h, r);
        /* call *rip-relative */
        __asm__ volatile("call *fptr(%%rip)" : "=a"(r), "=D"(a) : "1"(i)
                         : "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "memory", "cc");
        h = hstep(h, r);
        /* call *absolute (a 32-bit sign-extended displacement, no base) */
        __asm__ volatile("call *ftab+8" : "=a"(r), "=D"(a) : "1"(i)
                         : "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "memory", "cc");
        h = hstep(h, r);
    }
    return h;
}

/* jmp *reg and jmp *mem: a hand-made table of labels. */
static u64 jumps(void) {
    u64 h = 0;
    for (u64 i = 0; i < 12; i++) {
        u64 r, t;
        __asm__ volatile(
            "lea 10f(%%rip), %1\n\t"
            "mov %2, %0\n\tand $3, %0\n\t"
            "jmp *(%1,%0,8)\n"
            "1:\tmov $0x11, %0\n\tjmp 9f\n"
            "2:\tmov $0x22, %0\n\tlea 9f(%%rip), %1\n\tjmp *%1\n"
            "3:\tmov $0x33, %0\n\t%{disp32%} jmp 9f\n"
            "4:\tmov $0x44, %0\n\tjmp 9f\n"
            "\t.section .rodata\n\t.balign 8\n10:\t.quad 1b, 2b, 3b, 4b\n\t.text\n"
            "9:"
            : "=&r"(r), "=&r"(t) : "r"(i) : "cc");
        h = hstep(h, r + i);
    }
    return h;
}

/* RET imm16: the callee pops its two stack arguments. */
extern u64 ret_imm(void);
__asm__(".text\n\t.globl ret_imm\nret_imm:\n\t"
        "mov 8(%rsp), %rax\n\tsub 16(%rsp), %rax\n\tret $16\n");
static u64 retimm(void) {
    u64 h = 0;
    for (u64 i = 0; i < 4; i++) {
        u64 r, sp0, sp1;
        __asm__ volatile("mov %%rsp, %1\n\tpush %3\n\tpush %4\n\tcall ret_imm\n\tmov %%rsp, %2"
                         : "=a"(r), "=&r"(sp0), "=&r"(sp1) : "r"(i * 100), "r"(i + 7) : "memory");
        h = hstep(hstep(h, r), sp0 - sp1);
    }
    return h;
}

/* A dense switch: gcc -O1 makes it a jump table (an indirect jmp through
 * .rodata). */
__attribute__((noinline)) static u64 sw(u64 x) {
    switch (x) {
    case 0: return 0x1001;
    case 1: return x * 7;
    case 2: return 0x2002;
    case 3: return x << 9;
    case 4: return 0x4004;
    case 5: return x ^ 0xff;
    case 6: return 0x6006;
    case 7: return x - 100;
    case 8: return 0x8008;
    case 9: return 0x9009;
    default: return 0xdead;
    }
}
static u64 switches(void) {
    u64 h = 0;
    for (u64 i = 0; i < 14; i++) h = hstep(h, sw(i));
    return h;
}

__attribute__((noinline)) static u64 fib(u64 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
__attribute__((noinline)) static u64 ack(u64 m, u64 n) {
    return m == 0 ? n + 1 : n == 0 ? ack(m - 1, 1) : ack(m - 1, ack(m, n - 1));
}
static u64 recursion(void) { return hstep(fib(15), ack(2, 3)); }

/* A computed-goto interpreter: indirect jumps through a table of labels. */
static u64 dispatch(void) {
    static const u8 prog[] = { 0, 1, 2, 1, 3, 0, 2, 2, 1, 3, 0, 1, 4 };
    static void *const ops[] = { &&op_inc, &&op_dbl, &&op_xor, &&op_rot, &&op_end };
    u64 acc = 1;
    const u8 *pc = prog;
    goto *ops[*pc++];
op_inc: acc += 1; goto *ops[*pc++];
op_dbl: acc *= 2; goto *ops[*pc++];
op_xor: acc ^= 0x5a; goto *ops[*pc++];
op_rot: acc = (acc << 13) | (acc >> 51); goto *ops[*pc++];
op_end: return acc;
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(j_o), E(j_no), E(j_b), E(j_ae), E(j_e), E(j_ne), E(j_be), E(j_a),
    E(j_s), E(j_ns), E(j_p), E(j_np), E(j_l), E(j_ge), E(j_le), E(j_g), E(j_back),
    E(loops), E(indirect), E(jumps), E(retimm), E(switches), E(recursion), E(dispatch),
};

int main(void) {
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_branch", tests[i].n, tests[i].f());
    return 0;
}
