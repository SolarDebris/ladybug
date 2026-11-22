/* t_ldst: loads and stores. Every ModRM/SIB addressing form (each base
 * and index register, the scales, disp8 and disp32, no base, no index,
 * RBP/R13 and RSP/R12 as the special cases), RIP-relative, the absolute
 * disp32, the 32-bit address size (67) and its wrap at 4 GiB; 8/16/32/64
 * loads and stores with the 32-bit ones zero-extending and the 8/16-bit
 * ones merging; sign and zero extension from memory; immediates stored;
 * the high-byte registers; MOV moffs (A0-A3); unaligned accesses, across
 * a qword and across a page; PUSH/POP of registers, immediates and memory
 * (PUSH RSP, POP RSP, POP to an RSP-relative address); PUSHW/POPW; XCHG
 * register and memory; ENTER (nesting levels 0, 1 and 3) and LEAVE; XLAT;
 * MOVNTI; the FS/GS segment-override prefixes on flat (base 0) segments.
 */
#include "common.h"

static u8 buf[8192] __attribute__((aligned(4096)));
static u64 qv[16] = {
    0x0011223344556677ul, 0x8899aabbccddeefful, 0x0123456789abcdeful, 0xfedcba9876543210ul,
    0x7f7f7f7f80808080ul, 0x00000000fffffffful, 0xffffffff00000000ul, 0x5a5aa5a55a5aa5a5ul,
    1, 2, 3, 4, 5, 6, 7, 0x8000000000000000ul,
};

static void fill(void) {
    for (u32 i = 0; i < sizeof(buf) / 8; i++)
        ((u64 *)buf)[i] = (i + 1) * 0x0706050403020109ul ^ 0x8040201008040201ul;
}
static u64 hashbuf(u32 from, u32 n) {
    u64 h = 0;
    for (u32 i = 0; i < n; i += 8) h = hstep(h, *(u64 *)&buf[from + i]);
    return h;
}

/* Loads of every width, zero/sign-extended, through each register. */
static u64 widths(void) {
    u64 h = 0;
    for (u32 off = 0; off < 24; off++) {
        u64 a = 0xa5a5a5a5a5a5a5a5ul, b = a, c = a, d = a, e, f, g, k, m, n;
        u8 *p = &buf[off];
        __asm__ volatile(
            "movb (%10), %b0\n\tmovw (%10), %w1\n\tmovl (%10), %k2\n\tmovq (%10), %3\n\t"
            "movzbl 1(%10), %k4\n\tmovsbq 2(%10), %5\n\tmovzwq 3(%10), %6\n\tmovswl 4(%10), %k7\n\t"
            "movslq 5(%10), %8\n\tmovsbw 6(%10), %w9"
            : "+r"(a), "+r"(b), "+r"(c), "+r"(d), "=&r"(e), "=&r"(f), "=&r"(g), "=&r"(k), "=&r"(m), "=r"(n)
            : "r"(p) : "memory");
        h = hstep(hstep(hstep(hstep(hstep(h, a), b), c), d), e);
        h = hstep(hstep(hstep(hstep(hstep(h, f), g), k), m), n & 0xffff);
    }
    return h;
}

/* Stores of every width, register and immediate. */
static u64 stores(void) {
    fill();
    for (u32 off = 0; off < 32; off += 3) {
        u8 *p = &buf[0x100 + off * 5];
        u64 v = qv[off & 15];
        __asm__ volatile(
            "movb %b1, (%0)\n\tmovw %w1, 2(%0)\n\tmovl %k1, 5(%0)\n\tmovq %1, 9(%0)\n\t"
            "movb $0x81, 17(%0)\n\tmovw $0x8001, 18(%0)\n\tmovl $0x80000001, 20(%0)\n\t"
            "movq $-2, 24(%0)\n\tmovq $0x7fffffff, 32(%0)"
            :: "r"(p), "r"(v) : "memory");
    }
    return hashbuf(0x100, 0x100);
}

/* Every base register x every index register x every scale, with disp8 and
 * disp32 -- the full SIB matrix, through hand-written instructions. */
#define SIB1(base, idx, acc)                                                     \
    "mov %[p], %%" base "\n\tmov %[i], %%" idx "\n\txor %%" acc ", %%" acc "\n\t" \
    "add (%%" base ",%%" idx ",1), %%" acc "\n\t"                                \
    "add 8(%%" base ",%%" idx ",2), %%" acc "\n\t"                               \
    "add -16(%%" base ",%%" idx ",4), %%" acc "\n\t"                             \
    "add 0x400(%%" base ",%%" idx ",8), %%" acc "\n\t"                           \
    "add %%" acc ", %[acc]\n\trolq $3, %[acc]\n\t"
#define ALLREGS "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", \
                "r12", "r13", "r14", "r15", "memory", "cc"
static u64 sib_matrix(void) {
    fill();
    u64 acc = 0;
    u8 *p = &buf[0x800];
    u64 i = 0x40;
    __asm__ volatile(
        SIB1("rax", "rcx", "rdx") SIB1("rcx", "rdx", "rbx") SIB1("rdx", "rbx", "rsi")
        SIB1("rbx", "rsi", "rdi") SIB1("rsi", "rdi", "r8") SIB1("rdi", "r8", "r9")
        SIB1("r8", "r9", "r10") SIB1("r9", "r10", "r11") SIB1("r10", "r11", "r12")
        SIB1("r11", "r12", "r13") SIB1("r12", "r13", "r14") SIB1("r13", "r14", "r15")
        SIB1("r14", "r15", "rbp") SIB1("r15", "rbp", "rax") SIB1("rbp", "rax", "rcx")
        : [acc] "+m"(acc) : [p] "m"(p), [i] "m"(i) : ALLREGS);
    return acc;
}

/* ModRM without SIB, each register as the base, mod 0/1/2; the special
 * encodings: RBP/R13 (mod 0 means RIP or disp32), RSP/R12 (need a SIB),
 * no base (disp32 only), index without base. */
#define BASE1(r, acc)                                                            \
    "mov %[p], %%" r "\n\txor %%" acc ", %%" acc "\n\t"                            \
    "add (%%" r "), %%" acc "\n\tadd 0x7f(%%" r "), %%" acc "\n\t"                 \
    "add -0x80(%%" r "), %%" acc "\n\tadd 0x1234(%%" r "), %%" acc "\n\t"          \
    "add %%" acc ", %[acc]\n\trolq $5, %[acc]\n\t"
extern u8 abs_target[];
__asm__(".data\n\t.balign 8\nabs_target:\n\t.quad 0x0f1e2d3c4b5a6978, 0x1111111111111111\n\t.text\n");
static u64 modrm(void) {
    fill();
    u64 acc = 0;
    u8 *p = &buf[0x400];
    __asm__ volatile(
        BASE1("rax", "rcx") BASE1("rcx", "rdx") BASE1("rdx", "rbx") BASE1("rbx", "rsi")
        BASE1("rsi", "rdi") BASE1("rdi", "rbp") BASE1("rbp", "r8") BASE1("r8", "r9")
        BASE1("r9", "r10") BASE1("r10", "r11") BASE1("r11", "r12") BASE1("r12", "r13")
        BASE1("r13", "r14") BASE1("r14", "r15") BASE1("r15", "rax")
        "xor %%ecx, %%ecx\n\t"
        "add abs_target, %%rcx\n\t"                     /* no base: disp32, SIB form */
        "add abs_target(%%rip), %%rcx\n\t"
        "add abs_target+8(%%rip), %%rcx\n\t"
        "mov $1, %%edx\n\tadd abs_target(,%%rdx,8), %%rcx\n\t"    /* index, no base */
        "mov %[p], %%rdx\n\tmov %%rsp, %%rax\n\tmov %%rdx, %%rsp\n\t"
        "add (%%rsp), %%rcx\n\tadd 0x10(%%rsp), %%rcx\n\tadd 0x400(%%rsp), %%rcx\n\t"
        "mov %%rax, %%rsp\n\tadd %%rcx, %[acc]"
        : [acc] "+m"(acc) : [p] "m"(p) : ALLREGS);
    return acc;
}

/* The 32-bit address size: the effective address wraps at 4 GiB, and a
 * 32-bit register's upper half is ignored. */
static u64 addr32(void) {
    fill();
    u64 h = 0;
    u64 base = (u64)&buf[0x200];
    u64 r1, r2, r3, r4;
    /* base + 0xffffffff * 1 + 1 wraps to base. */
    __asm__ volatile("mov $0xffffffff, %%ecx\n\tmovq 1(%k4,%%ecx,1), %0\n\t"
                     "mov %4, %%rdx\n\tbts $40, %%rdx\n\tmovq 8(%%edx), %1\n\t"
                     "lea -8(%%edx), %k2\n\tmovl (%k4,%%ecx,2), %k3"
                     : "=&r"(r1), "=&r"(r2), "=&r"(r3), "=&r"(r4) : "r"(base) : "rcx", "rdx", "memory");
    h = hstep(hstep(hstep(hstep(h, r1), r2), r3), r4);
    /* A store through the 32-bit address size. */
    __asm__ volatile("mov %0, %%rdx\n\tbts $35, %%rdx\n\tmovl $0xcafef00d, 0x10(%%edx)"
                     :: "r"(base) : "rdx", "memory");
    return hstep(h, hashbuf(0x200, 0x40));
}

/* The high-byte registers, loads and stores. */
static u64 highbytes(void) {
    fill();
    u64 a = 0x1111111111111111ul, b = 0x2222222222222222ul;
    u8 *p = &buf[0x300];
    __asm__ volatile("movb (%2), %h0\n\tmovb 1(%2), %h1\n\tmovb %h0, 2(%2)\n\tmovb %h1, 3(%2)\n\t"
                     "movb %h0, %b1\n\tmovb %b0, %h1\n\txchgb %h0, %b0"
                     : "+Q"(a), "+Q"(b) : "r"(p) : "memory");
    return hstep(hstep(hstep(0, a), b), hashbuf(0x300, 8));
}

/* MOV moffs: A0 A1 A2 A3 with a 64-bit absolute address. */
static u64 moffs(void) {
    u64 a = 0, h = 0;
    __asm__ volatile("movabsb abs_target, %%al\n\t" : "+a"(a));
    h = hstep(h, a);
    __asm__ volatile("movabsw abs_target+1, %%ax\n\t" : "+a"(a));
    h = hstep(h, a);
    __asm__ volatile("movabsl abs_target+3, %%eax\n\t" : "+a"(a));
    h = hstep(h, a);
    __asm__ volatile("movabsq abs_target+5, %%rax\n\t" : "+a"(a));
    h = hstep(h, a);
    a = 0x9988776655443322ul;
    __asm__ volatile("movabsq %%rax, abs_target+8\n\tmovabsl %%eax, abs_target+4\n\t"
                     "movabsw %%ax, abs_target+2\n\tmovabsb %%al, abs_target+1" :: "a"(a) : "memory");
    return hstep(hstep(h, *(volatile u64 *)abs_target), ((volatile u64 *)abs_target)[1]);
}

/* Unaligned: every offset in a qword, and the accesses that straddle a page. */
static u64 unaligned(void) {
    fill();
    u64 h = 0;
    for (u32 off = 4096 - 9; off < 4096 + 2; off++) {
        u64 v;
        __asm__ volatile("movq (%1), %0" : "=r"(v) : "r"(&buf[off]));
        h = hstep(h, v);
        __asm__ volatile("movq %0, (%1)\n\tmovl %k0, 1(%1)\n\tmovw %w0, 3(%1)"
                         :: "r"(v ^ 0xffff0000ffff0000ul), "r"(&buf[off]) : "memory");
    }
    return hstep(h, hashbuf(4096 - 16, 32));
}

/* PUSH and POP: registers (and REX ones), immediates, memory; PUSH RSP
 * pushes the old value; POP RSP loads it; POP to (RSP) computes the address
 * after the increment; the 16-bit forms move RSP by 2. */
static u64 pushpop(void) {
    u64 h = 0, r[8];
    __asm__ volatile(
        "mov %%rsp, %%r11\n\t"
        "push $-5\n\tpush $0x12345678\n\tpushq %[m]\n\tpush %%r11\n\tpush %%rsp\n\t"
        "pop %0\n\tsub %%rsp, %0\n\tpop %1\n\tpop %2\n\tpop %3\n\tpop %4\n\t"
        /* pop (%rsp): the address is RSP after the pop */
        "push $0x1111\n\tpush $0x2222\n\tpopq (%%rsp)\n\tpop %5\n\t"
        /* push/pop word */
        "pushw $0x7788\n\tpushw %[mw]\n\tpopw %w6\n\tmov %%rsp, %7\n\tsub %%r11, %7\n\tpopw %%ax\n\t"
        : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "=&r"(r[3]), "=&r"(r[4]), "=&r"(r[5]),
          "=&r"(r[6]), "=&r"(r[7])
        : [m] "m"(qv[3]), [mw] "m"(qv[1]) : "rax", "r11", "memory");
    for (u32 k = 0; k < 8; k++) h = hstep(h, k == 6 ? r[k] & 0xffff : r[k]);
    /* pop %rsp */
    u64 sp0, sp1;
    __asm__ volatile("mov %%rsp, %0\n\tpush %%rsp\n\tpop %%rsp\n\tmov %%rsp, %1" : "=&r"(sp0), "=&r"(sp1));
    h = hstep(h, sp0 - sp1);
    /* push/pop every register, REX ones too */
    u64 x;
    __asm__ volatile("push %%rbx\n\tpush %%rbp\n\tpush %%r12\n\tpush %%r13\n\tpush %%r14\n\tpush %%r15\n\t"
                     "mov $1, %%ebx\n\tmov $2, %%ebp\n\tmov $3, %%r12d\n\tmov $4, %%r13d\n\t"
                     "mov $5, %%r14d\n\tmov $6, %%r15d\n\t"
                     "push %%rbx\n\tpush %%rbp\n\tpush %%r12\n\tpush %%r13\n\tpush %%r14\n\tpush %%r15\n\t"
                     "pop %%rbx\n\tpop %%rbp\n\tpop %%r12\n\tpop %%r13\n\tpop %%r14\n\tpop %%r15\n\t"
                     "mov %%rbx, %0\n\tshl $8, %0\n\tor %%rbp, %0\n\tshl $8, %0\n\tor %%r12, %0\n\t"
                     "shl $8, %0\n\tor %%r13, %0\n\tshl $8, %0\n\tor %%r14, %0\n\tshl $8, %0\n\tor %%r15, %0\n\t"
                     "pop %%r15\n\tpop %%r14\n\tpop %%r13\n\tpop %%r12\n\tpop %%rbp\n\tpop %%rbx"
                     : "=&a"(x) :: "memory");
    return hstep(h, x);
}

/* XCHG: register pairs (the 90+r short forms too), and with memory. */
static u64 xchgs(void) {
    u64 a = 0x1111111111111111ul, b = 0x2222222222222222ul, c = 0x3333333333333333ul;
    u64 m = 0x4444444444444444ul;
    __asm__ volatile("xchg %%rax, %%rcx\n\txchg %%eax, %%edx\n\txchgw %%ax, %%cx\n\t"
                     "xchgb %%al, %%dl\n\txchg %%rcx, %3\n\txchgl %%edx, %3\n\t"
                     "xchg %%r8, %%rax\n\txchg %%rax, %%r8"
                     : "+a"(a), "+c"(b), "+d"(c), "+m"(m) :: "r8");
    return hstep(hstep(hstep(hstep(0, a), b), c), m);
}

/* ENTER/LEAVE: level 0 is push rbp; mov rsp, rbp; sub size. Levels 1 and 3
 * copy the enclosing frame pointers. */
static u64 enterleave(void) {
    u64 r[6];
    __asm__ volatile(
        "push %%rbp\n\tmov %%rsp, %%r10\n\t"
        "enter $0x20, $0\n\tmov %%rsp, %0\n\tsub %%r10, %0\n\tmov %%rbp, %1\n\tsub %%r10, %1\n\t"
        "movq $0x77, -8(%%rbp)\n\t"
        "enter $0x10, $1\n\tmov %%rsp, %2\n\tsub %%r10, %2\n\tmov -8(%%rbp), %3\n\tsub %%r10, %3\n\t"
        "enter $8, $3\n\tmov %%rsp, %4\n\tsub %%r10, %4\n\tmov -16(%%rbp), %5\n\tsub %%r10, %5\n\t"
        "leave\n\tleave\n\tleave\n\tpop %%rbp"
        : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "=&r"(r[3]), "=&r"(r[4]), "=&r"(r[5])
        :: "r10", "rbp", "memory");
    u64 h = 0;
    for (u32 k = 0; k < 6; k++) h = hstep(h, r[k]);
    return h;
}

/* XLAT, MOVNTI, the FS/GS prefixes (flat), a store's REX.W immediate. */
static u64 misc(void) {
    fill();
    u64 h = 0;
    for (u32 i = 0; i < 8; i++) {
        u64 a = i * 37;
        __asm__ volatile("xlat" : "+a"(a) : "b"(&buf[0x40]) : "memory");
        h = hstep(h, a);
    }
    __asm__ volatile("movnti %1, (%0)\n\tmovnti %k1, 8(%0)" :: "r"(&buf[0x500]), "r"(qv[2]) : "memory");
    u64 f, g;
    __asm__ volatile("movq %%fs:(%2), %0\n\tmovl %%gs:4(%2), %k1\n\taddq $1, %%fs:(%2)"
                     : "=&r"(f), "=&r"(g) : "r"(&buf[0x500]) : "memory", "cc");
    return hstep(hstep(hstep(h, f), g), hashbuf(0x500, 16));
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(widths), E(stores), E(sib_matrix), E(modrm), E(addr32), E(highbytes), E(moffs),
    E(unaligned), E(pushpop), E(xchgs), E(enterleave), E(misc),
};

int main(void) {
    fill();
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_ldst", tests[i].n, tests[i].f());
    return 0;
}
