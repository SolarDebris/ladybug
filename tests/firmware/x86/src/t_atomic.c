/* t_atomic: the locked read-modify-writes on one CPU. LOCK ADD ADC SUB SBB
 * AND OR XOR INC DEC NEG NOT BTS BTR BTC on memory in every width; XADD
 * (register and locked memory); CMPXCHG in every width, succeeding and
 * failing, register and memory destinations; CMPXCHG8B and CMPXCHG16B
 * (CPUID's CX8 and CX16), succeeding and failing; XCHG with memory (locked
 * without the prefix). The memory, the registers and the flags (all
 * defined: CMPXCHG's are CMP's, CMPXCHG8B/16B set only ZF) are hashed. */
#include "common.h"

static const u64 av[] = {
    0, 1, 0x7f, 0x80, 0xffff, 0x7fffffff, 0x80000000ul, 0x7ffffffffffffffful,
    0x8000000000000000ul, 0xfffffffffffffffful, 0xdeadbeefcafebabeul,
};
#define NV (sizeof(av) / sizeof(av[0]))
#define FL_IN(k) (((k) & 1) ? 0x8d7ul : 0x002ul)

#define LOCKOP(name, ins, mask)                                                  \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NV; i++)                                             \
            for (u32 j = 0; j < NV; j += 3) {                                    \
                u64 m = av[i], s = av[j], f = FL_IN(i + j);                      \
                __asm__ volatile("push %1\n\tpopfq\n\t" ins "\n\tpushfq\n\tpop %1" \
                                 : "+m"(m), "+r"(f), "+r"(s) :: "cc", "memory");  \
                h = hstep(hstep(hstep(h, m), s), f & (mask));                    \
            }                                                                    \
        return h;                                                                \
    }
LOCKOP(l_add, "lock addq %2, %0\n\tlock addl %k2, 4+%0\n\tlock addb $1, %0", 0x8d5)
LOCKOP(l_adc, "lock adcw %w2, %0\n\tlock adcq $-1, %0", 0x8d5)
LOCKOP(l_sub, "lock subl %k2, %0\n\tlock subq $0x1000, %0", 0x8d5)
LOCKOP(l_sbb, "lock sbbb %b2, %0\n\tlock sbbq %2, %0", 0x8d5)
LOCKOP(l_and, "lock andq %2, %0\n\tlock andw $0x0f0f, %0", 0x8c5)
LOCKOP(l_or, "lock orl %k2, %0\n\tlock orb $0x80, %0", 0x8c5)
LOCKOP(l_xor, "lock xorq %2, %0\n\tlock xorl $-1, %0", 0x8c5)
LOCKOP(l_incdec, "lock incq %0\n\tlock decl %0\n\tlock incw %0\n\tlock decb %0", 0x8d5)
LOCKOP(l_negnot, "lock negq %0\n\tlock notl %0\n\tlock negw %0", 0x8d5)
LOCKOP(l_bt, "lock btsq %2, %0\n\tlock btrl $3, %0\n\tlock btcw $9, %0\n\tlock btsq $63, %0", 0x1)
/* XADD: dest <- dest + src, src <- old dest. */
LOCKOP(l_xaddq, "lock xaddq %2, %0", 0x8d5)
LOCKOP(l_xaddl, "lock xaddl %k2, %0", 0x8d5)
LOCKOP(l_xaddw, "xaddw %w2, %0", 0x8d5)
LOCKOP(l_xaddb, "lock xaddb %b2, %0", 0x8d5)
LOCKOP(l_xchg, "xchgq %2, %0\n\txchgb %b2, %0\n\tlock xchgl %k2, %0", 0)

static u64 xadd_reg(void) {
    u64 h = 0;
    for (u32 i = 0; i < NV; i++) {
        u64 a = av[i], b = av[NV - 1 - i], f;
        __asm__ volatile("xaddq %1, %0\n\txaddl %k0, %k1\n\txaddb %b1, %b0\n\tpushfq\n\tpop %2"
                         : "+r"(a), "+r"(b), "=r"(f) :: "cc");
        h = hstep(hstep(hstep(h, a), b), f & 0x8d5);
    }
    return h;
}

/* CMPXCHG: if rAX == dest then dest <- src (ZF=1) else rAX <- dest (ZF=0);
 * the flags are CMP rAX, dest's. The 32-bit form writes EAX (zero-extending)
 * only when it fails, and the destination register only when it succeeds. */
#define CX(name, ins)                                                            \
    static u64 name(void) {                                                      \
        u64 h = 0;                                                               \
        for (u32 i = 0; i < NV; i++)                                             \
            for (u32 j = 0; j < NV; j += 2) {                                    \
                u64 m = av[i], a = (j & 2) ? av[i] : av[j], s = av[NV - 1 - j], r = av[j] ^ 0x1111, f; \
                __asm__ volatile(ins "\n\tpushfq\n\tpop %3"                      \
                                 : "+m"(m), "+a"(a), "+r"(r), "=r"(f) : "r"(s) : "cc", "memory"); \
                h = hstep(hstep(hstep(hstep(h, m), a), r), f & 0x8d5);           \
            }                                                                    \
        return h;                                                                \
    }
CX(cx_q, "lock cmpxchgq %4, %0")
CX(cx_l, "lock cmpxchgl %k4, %0")
CX(cx_w, "cmpxchgw %w4, %0")
CX(cx_b, "lock cmpxchgb %b4, %0")
CX(cx_rq, "mov %0, %2\n\tcmpxchgq %4, %2")
CX(cx_rl, "mov %0, %2\n\tcmpxchgl %k4, %k2")
CX(cx_rb, "cmpxchgb %b4, %b2")

/* CMPXCHG8B: if edx:eax == m64 then m64 <- ecx:ebx (ZF=1) else edx:eax <- m64. */
static u64 cx8b(void) {
    static u64 m __attribute__((aligned(8)));
    u64 h = 0;
    for (u32 i = 0; i < NV; i++) {
        m = av[i];
        u64 a = (i & 1) ? (av[i] & 0xffffffff) : 0x1234, d = (i & 1) ? (av[i] >> 32) : 0x5678;
        u64 b = 0xb0b0b0b0b0b0b0b0ul, c = 0xc0c0c0c0c0c0c0c0ul ^ i, f;
        __asm__ volatile("lock cmpxchg8b %0\n\tpushfq\n\tpop %5"
                         : "+m"(m), "+a"(a), "+d"(d), "+b"(b), "+c"(c), "=r"(f) :: "cc", "memory");
        h = hstep(hstep(hstep(hstep(hstep(hstep(h, m), a), d), b), c), f & 0x40);
    }
    return h;
}
/* CMPXCHG16B: the same on rdx:rax / rcx:rbx and a 16-byte-aligned m128. */
static u64 cx16b(void) {
    static u64 m[2] __attribute__((aligned(16)));
    u64 h = 0;
    for (u32 i = 0; i < NV; i++) {
        m[0] = av[i];
        m[1] = av[NV - 1 - i];
        u64 a = (i & 1) ? m[0] : 1, d = (i & 1) ? m[1] : 2;
        u64 b = 0xb0b0b0b0b0b0b0b0ul ^ i, c = 0xc0c0c0c0c0c0c0c0ul, f;
        __asm__ volatile("lock cmpxchg16b %0\n\tpushfq\n\tpop %5"
                         : "+m"(*(u128 *)m), "+a"(a), "+d"(d), "+b"(b), "+c"(c), "=r"(f) :: "cc", "memory");
        h = hstep(hstep(hstep(hstep(hstep(hstep(hstep(h, m[0]), m[1]), a), d), b), c), f & 0x40);
    }
    return h;
}

/* A spinlock and a counter, the way C11 atomics compile. */
static u64 builtins(void) {
    static volatile u64 lock, ctr;
    static volatile u32 c32;
    u64 h = 0;
    for (u32 i = 0; i < 20; i++) {
        while (__atomic_exchange_n(&lock, 1, __ATOMIC_ACQUIRE)) { }
        ctr += i * i;
        __atomic_store_n(&lock, 0, __ATOMIC_RELEASE);
        h = hstep(h, __atomic_fetch_add(&c32, 3, __ATOMIC_SEQ_CST));
        u64 exp = ctr, des = ctr * 3;
        h = hstep(h, __atomic_compare_exchange_n(&ctr, &exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
        h = hstep(h, __atomic_or_fetch(&ctr, 1ul << (i & 63), __ATOMIC_SEQ_CST));
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);      /* MFENCE or a locked op */
    return hstep(hstep(h, ctr), c32);
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(l_add), E(l_adc), E(l_sub), E(l_sbb), E(l_and), E(l_or), E(l_xor), E(l_incdec),
    E(l_negnot), E(l_bt), E(l_xaddq), E(l_xaddl), E(l_xaddw), E(l_xaddb), E(l_xchg),
    E(xadd_reg), E(cx_q), E(cx_l), E(cx_w), E(cx_b), E(cx_rq), E(cx_rl), E(cx_rb),
    E(cx8b), E(cx16b), E(builtins),
};

int main(void) {
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_atomic", tests[i].n, tests[i].f());
    return 0;
}
