/*
 * t_ldst: loads and stores.
 *
 * LDM/STM (IA and DB, with and without writeback), PUSH/POP including
 * POP {pc}, LDRD/STRD, every addressing mode (offset, pre-index, post-index,
 * register offset with shift), sign/zero-extending loads, literal loads,
 * LDREX/STREX, and the Thumb-16 SP-relative forms.
 */
#include "common.h"

static u32 buf[32];
static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }
static void fill(void) {
    for (u32 i = 0; i < 32; i++) buf[i] = 0x01010101u * i ^ 0xa5000000u;
}
static u32 sumbuf(void) {
    u32 s = 0;
    for (u32 i = 0; i < 32; i++) s = (s << 3 | s >> 29) ^ buf[i];
    return s;
}

static u32 t_ldm_stm(void) {
    h = 0;
    fill();
    u32 *p = &buf[4], a, b, c, d;
    /* LDMIA with writeback */
    __asm__ volatile("ldmia %[p]!, {%[a], %[b], %[c], %[d]}"
                     : [p] "+r"(p), [a] "=r"(a), [b] "=r"(b), [c] "=r"(c), [d] "=r"(d)
                     :: "memory");
    m(a); m(b); m(c); m(d); m((u32)(p - buf));
    /* LDMDB with writeback */
    __asm__ volatile("ldmdb %[p]!, {%[a], %[b], %[c]}"
                     : [p] "+r"(p), [a] "=r"(a), [b] "=r"(b), [c] "=r"(c)
                     :: "memory");
    m(a); m(b); m(c); m((u32)(p - buf));
    /* STMIA and STMDB with explicit registers so order is architectural */
    p = &buf[16];
    __asm__ volatile(
        "mov r4, #0x44\n\tmov r5, #0x55\n\tmov r6, #0x66\n\tmov r7, #0x77\n\t"
        "mov r8, #0x88\n\tmov r9, #0x99\n\t"
        "stmia %[p]!, {r4-r6, r8}\n\t"
        "stmdb %[p]!, {r7, r9}\n\t"
        "stmia.w %[p], {r4, r9}\n\t"   /* no writeback */
        : [p] "+r"(p) :: "r4", "r5", "r6", "r7", "r8", "r9", "memory");
    m((u32)(p - buf));
    m(sumbuf());
    /* Thumb-16 LDMIA without writeback when base is in the list */
    u32 *q = &buf[8];
    __asm__ volatile("ldmia %[q], {r0, %[q]}" : [q] "+l"(q) :: "r0", "memory");
    m((u32)q);
    return h;
}

static u32 pop_pc_target(u32 x) __attribute__((noinline));
static u32 pop_pc_target(u32 x) {
    u32 r;
    /* push lr and restore it straight into pc: interworking return */
    __asm__ volatile(
        "push {r4, r5, lr}\n\t"
        "mov r4, %[x]\n\t"
        "add r5, r4, #3\n\t"
        "bl 1f\n\t"
        "b 2f\n\t"
        "1: push {r4, r5, lr}\n\t"
        "eor r4, r4, r5\n\t"
        "pop {r4, r5, pc}\n\t"   /* returns to the b 2f, restores r4/r5 */
        "2: add %[r], r4, r5\n\t"
        "pop {r4, r5, lr}\n\t"
        : [r] "=r"(r)
        : [x] "r"(x)
        : "r4", "r5", "lr", "memory");
    return r;
}

static u32 t_push_pop(void) {
    h = 0;
    for (u32 i = 0; i < n_edge_vals; i++) m(pop_pc_target(edge_vals[i]));
    /* push/pop.w with high regs, and SP arithmetic */
    u32 sp0, sp1, x, y;
    __asm__ volatile(
        "mov %[s0], sp\n\t"
        "mov r8, #0x1234\n\tmov r10, #0x5678\n\t"
        "push.w {r8, r10}\n\t"
        "mov %[s1], sp\n\t"
        "ldr %[x], [sp, #4]\n\t"
        "pop.w {r10}\n\t"
        "pop {%[y]}\n\t"
        "mov r8, r10\n\t"
        : [s0] "=&r"(sp0), [s1] "=&r"(sp1), [x] "=&r"(x), [y] "=&r"(y)
        :: "r8", "r10", "memory");
    m(sp0 - sp1); m(x); m(y);
    return h;
}

static u32 t_addr_modes(void) {
    h = 0;
    fill();
    u32 *p = &buf[10], v, w;
    /* pre-index with writeback, post-index, negative offsets */
    __asm__ volatile("ldr %[v], [%[p], #8]!" : [v] "=r"(v), [p] "+r"(p) :: "memory");
    m(v); m((u32)(p - buf));
    __asm__ volatile("ldr %[v], [%[p]], #-12" : [v] "=r"(v), [p] "+r"(p) :: "memory");
    m(v); m((u32)(p - buf));
    __asm__ volatile("ldr %[v], [%[p], #-4]" : [v] "=r"(v) : [p] "r"(p) : "memory");
    m(v);
    /* register offset with LSL */
    for (u32 i = 0; i < 8; i++) {
        __asm__ volatile("ldr.w %[v], [%[b], %[i], lsl #2]"
                         : [v] "=r"(v) : [b] "r"(buf), [i] "r"(i) : "memory");
        m(v);
    }
    /* strb/strh post-index, pre-index */
    u8 *bp = (u8 *)&buf[20];
    __asm__ volatile("strb %[v], [%[p]], #1\n\t"
                     "strb %[v], [%[p]], #1\n\t"
                     "strh %[w], [%[p], #2]!\n\t"
                     : [p] "+r"(bp) : [v] "r"(0x1ab), [w] "r"(0xfedcba98u) : "memory");
    m((u32)(bp - (u8 *)buf)); m(buf[20]); m(buf[21]);
    /* LDRD/STRD */
    u32 lo, hi;
    __asm__ volatile("ldrd %[lo], %[hi], [%[p], #-8]"
                     : [lo] "=&r"(lo), [hi] "=&r"(hi) : [p] "r"(&buf[6]) : "memory");
    m(lo); m(hi);
    __asm__ volatile("strd %[lo], %[hi], [%[p], #8]!"
                     : [p] "+r"(p) : [lo] "r"(0x11111111u), [hi] "r"(0x22222222u) : "memory");
    m((u32)(p - buf));
    __asm__ volatile("ldrd %[lo], %[hi], [%[p]], #-16"
                     : [lo] "=&r"(lo), [hi] "=&r"(hi), [p] "+r"(p) :: "memory");
    m(lo); m(hi); m((u32)(p - buf));
    m(sumbuf());
    (void)w;
    return h;
}

static const u8 bytes[16] = {0x00, 0x7f, 0x80, 0xff, 0x01, 0xfe, 0x55, 0xaa,
                             0x34, 0x12, 0x78, 0x56, 0x00, 0x80, 0xff, 0x7f};
static u32 t_extend(void) {
    h = 0;
    for (u32 i = 0; i < 16; i++) {
        u32 a, b, c, d;
        __asm__ volatile("ldrb %0, [%4, %5]\n\t"
                         "ldrsb %1, [%4, %5]\n\t"
                         : "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d)
                         : "r"(bytes), "r"(i) : "memory");
        m(a); m(b);
    }
    for (u32 i = 0; i < 16; i += 2) {
        u32 a, b;
        __asm__ volatile("ldrh %0, [%2, %3]\n\t"
                         "ldrsh %1, [%2, %3]\n\t"
                         : "=&r"(a), "=&r"(b) : "r"(bytes), "r"(i) : "memory");
        m(a); m(b);
    }
    /* sign-extending loads with immediate offsets (32-bit encodings) */
    u32 a, b;
    __asm__ volatile("ldrsb.w %0, [%2, #2]\n\tldrsh.w %1, [%2, #12]"
                     : "=&r"(a), "=&r"(b) : "r"(bytes) : "memory");
    m(a); m(b);
    /* literal pool load */
    __asm__ volatile("ldr %0, =0xcafef00d" : "=r"(a));
    m(a);
    __asm__ volatile("ldr.w %0, 1f\n\tb 2f\n\t.align 2\n\t1: .word 0x0badf00d\n\t2:"
                     : "=r"(a));
    m(a);
    return h;
}

static u32 t_exclusive(void) {
    h = 0;
    fill();
    u32 v, st;
    __asm__ volatile("ldrex %[v], [%[p]]\n\t"
                     "add %[v], %[v], #1\n\t"
                     "strex %[st], %[v], [%[p]]\n\t"
                     : [v] "=&r"(v), [st] "=&r"(st) : [p] "r"(&buf[3]) : "memory");
    m(v); m(st); m(buf[3]);
    /* STREX without a prior LDREX must fail (clrex first to be sure) */
    __asm__ volatile("clrex\n\tstrex %[st], %[v], [%[p]]"
                     : [st] "=&r"(st) : [v] "r"(0x5a5a5a5au), [p] "r"(&buf[4]) : "memory");
    m(st); m(buf[4]);
    /* byte/half exclusives */
    __asm__ volatile("ldrexb %[v], [%[p]]\n\tstrexb %[st], %[v], [%[p]]"
                     : [v] "=&r"(v), [st] "=&r"(st) : [p] "r"((u8 *)&buf[5] + 1) : "memory");
    m(v); m(st);
    __asm__ volatile("ldrexh %[v], [%[p]]\n\tadd %[v], #9\n\tstrexh %[st], %[v], [%[p]]"
                     : [v] "=&r"(v), [st] "=&r"(st) : [p] "r"((u16 *)&buf[6] + 1) : "memory");
    m(v); m(st); m(buf[6]);
    return h;
}

static u32 t_sp_rel(void) {
    h = 0;
    u32 a, b;
    __asm__ volatile(
        "sub sp, #16\n\t"
        "movs r0, #0x21\n\tstr r0, [sp, #0]\n\t"
        "movs r0, #0x43\n\tstr r0, [sp, #12]\n\t"
        "add r1, sp, #12\n\t"
        "ldr %[a], [r1]\n\t"
        "ldr %[b], [sp, #0]\n\t"
        "add sp, #16\n\t"
        : [a] "=&r"(a), [b] "=&r"(b) :: "r0", "r1", "memory");
    m(a); m(b);
    return h;
}

int main(void) {
    report("ldst", "ldm_stm", t_ldm_stm());
    report("ldst", "push_pop", t_push_pop());
    report("ldst", "addr_modes", t_addr_modes());
    report("ldst", "extend", t_extend());
    report("ldst", "exclusive", t_exclusive());
    report("ldst", "sp_rel", t_sp_rel());
    return 0;
}
