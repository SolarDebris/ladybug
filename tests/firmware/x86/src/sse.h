/*
 * x86 test firmware: what t_sse, t_sse_int and t_fp share (X86-4).
 *
 * The C is built with -mgeneral-regs-only, so gcc itself never touches an
 * XMM or x87 register (and will not take them as asm clobbers): every SSE
 * and x87 instruction is in an asm statement here, its registers named in
 * the text. sse_on() sets CR4.OSFXSR|OSXMMEXCPT and CR0.MP|NE (EM clear)
 * before any of them runs -- the boot leaves OSFXSR clear.
 *
 * Traps: trap_c records the first trap of an AT() and resumes after the
 * instruction; take() reports it as one word -- the count of traps in bits
 * 63:56, the first one's error code in bits 31:16, the RIP it pushed less
 * the instruction's address in bits 15:8 (0 for a fault), its vector in
 * bits 7:0; 0 when nothing trapped. With nm_retry set, #NM clears CR0.TS
 * and returns to the instruction, which runs again (lazy FPU switching).
 *
 * The runner: run_n(f, in, nv, mx, ...) applies op f to (destination
 * in[i], source in[i + off]) for every vector i under MXCSR mx, and
 * hashes the result and MXCSR after it. Built with EXTRA_CFLAGS=-DDUMP,
 * it also prints every operand pair and result (the hashes then stay the
 * same): a mismatching line's op, run with DUMP on QEMU and on ladybug,
 * shows the element that differs.
 */
#ifndef LBX_SSE_H
#define LBX_SSE_H
#include "common.h"

#define FN static __attribute__((unused))
#define N(a) (sizeof(a) / sizeof(a[0]))
typedef struct { u64 lo, hi; } __attribute__((aligned(16))) v128;

/* ---- traps ---- */
volatile u64 resume_at, fault_at;
static volatile u64 trap_first;
static volatile u32 ntrap;
static volatile int nm_retry;
/* The x87 status word at the trap (#MF): fnstsw in the handler. */
static volatile u16 trap_fsw;

void trap_c(struct frame *f) {
    if (ntrap++ == 0) {
        trap_first = (f->vec & 0xff) | ((f->rip - fault_at) & 0xff) << 8 | (f->err & 0xffff) << 16;
        if (f->vec == 16) {
            u16 sw;
            __asm__ volatile("fnstsw %0\n\tfnclex" : "=m"(sw));
            trap_fsw = sw;
        }
    }
    if (f->vec == 7 && nm_retry) {
        __asm__ volatile("clts");
        return;
    }
    f->rip = resume_at;
}
FN u64 take(void) {
    u64 r = ntrap ? ((u64)ntrap << 56 | trap_first) : 0;
    ntrap = 0;
    trap_first = 0;
    return r;
}
/* Run `ins` with resume_at after it and fault_at at it (clobbers r11). */
#define AT(ins)                                                                  \
    "lea 1f(%%rip), %%r11\n\tmov %%r11, resume_at(%%rip)\n\t"                    \
    "lea 2f(%%rip), %%r11\n\tmov %%r11, fault_at(%%rip)\n"                       \
    "2:\t" ins "\n1:"

FN void write_cr0(u64 v) { __asm__ volatile("mov %0, %%cr0" :: "r"(v) : "memory"); }
FN void write_cr4(u64 v) { __asm__ volatile("mov %0, %%cr4" :: "r"(v) : "memory"); }
#define CR0_MP 0x2ul
#define CR0_EM 0x4ul
#define CR0_TS 0x8ul
#define CR0_NE 0x20ul
#define CR4_OSFXSR 0x200ul
#define CR4_OSXMMEXCPT 0x400ul
FN void sse_on(void) {
    write_cr0((read_cr0() & ~(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE);
    write_cr4(read_cr4() | CR4_OSFXSR | CR4_OSXMMEXCPT);
}

FN void ldmxcsr(u32 v) { __asm__ volatile("ldmxcsr %0" :: "m"(v)); }
FN u32 stmxcsr(void) { u32 v; __asm__ volatile("stmxcsr %0" : "=m"(v)); return v; }
#define MX_RN 0x1f80u
#define MX_RD 0x3f80u
#define MX_RU 0x5f80u
#define MX_RZ 0x7f80u
#define MX_DAZ 0x0040u
#define MX_FTZ 0x8000u

/* ---- the runner ---- */
typedef void (*opfn)(v128 *d, const v128 *s);
/* The source sits between two fixed vectors, so an unaligned load past it
 * reads known bytes. */
static struct { v128 pre, s, post; } sb = {
    { 0x0706050403020100ul, 0x0f0e0d0c0b0a0908ul }, { 0, 0 },
    { 0x8786858483828180ul, 0x8f8e8d8c8b8a8988ul } };

/* Pairs (i, i + o) for o in offs[0..noffs). */
FN u64 run_o(opfn f, const v128 *in, u32 nv, u32 mx, const u32 *offs, u32 noffs) {
    u64 h = 0;
    for (u32 i = 0; i < nv; i++)
        for (u32 k = 0; k < noffs; k++) {
            v128 d = in[i];
            u32 j = i + offs[k];
            sb.s = in[j >= nv ? j - nv : j];
            ldmxcsr(mx);
            f(&d, &sb.s);
            u32 m = stmxcsr();
            h = hstep(h, d.lo);
            h = hstep(h, d.hi ^ (u64)m << 32);
#ifdef DUMP
            puts_("  "); puthex(in[i].hi); putc_(':'); puthex(in[i].lo); putc_(' ');
            puthex(sb.s.hi); putc_(':'); puthex(sb.s.lo); puts_(" -> ");
            puthex(d.hi); putc_(':'); puthex(d.lo); putc_(' '); puthex32(m); putc_('\n');
#endif
        }
    return h;
}
static const u32 offs2[] = { 0, 3 }, offs1[] = { 1 };
/* Every vector with itself and with the one three on; or (one) with the
 * next only. */
FN u64 run_n(opfn f, const v128 *in, u32 nv, u32 mx, int one) {
    return one ? run_o(f, in, nv, mx, offs1, 1) : run_o(f, in, nv, mx, offs2, 2);
}

/* xmm0 = *d, xmm1 = *s; `ins`; *d = xmm0. %0 is d, %1 is s (registers). */
#define OP(name, ins)                                                            \
    static void name(v128 *d, const v128 *s) {                                   \
        __asm__ volatile("movdqa (%0), %%xmm0\n\tmovdqa (%1), %%xmm1\n\t" ins    \
                         "\n\tmovdqa %%xmm0, (%0)"                               \
                         :: "r"(d), "r"(s) : "rax", "cc", "memory");             \
    }
/* ... and d->hi = RFLAGS after `ins` (CF PF AF ZF SF OF set before it). */
#define OPF(name, ins)                                                           \
    static void name(v128 *d, const v128 *s) {                                   \
        __asm__ volatile("movdqa (%0), %%xmm0\n\tmovdqa (%1), %%xmm1\n\t"        \
                         "push $0x8d7\n\tpopfq\n\t" ins "\n\tpushfq\n\tpop %%rax\n\t" \
                         "movdqa %%xmm0, (%0)\n\tmov %%rax, 8(%0)"               \
                         :: "r"(d), "r"(s) : "rax", "cc", "memory");             \
    }
/* ... with the source in memory: `ins` addresses it through %1. */
#define OPM(name, ins)                                                           \
    static void name(v128 *d, const v128 *s) {                                   \
        __asm__ volatile("movdqa (%0), %%xmm0\n\t" ins "\n\tmovdqa %%xmm0, (%0)" \
                         :: "r"(d), "r"(s) : "rax", "cc", "memory");             \
    }
/* ... the result in RAX (preset 5a5a...): *d = { rax, 0 }. */
#define OPG(name, ins)                                                           \
    static void name(v128 *d, const v128 *s) {                                   \
        u64 r;                                                                   \
        __asm__ volatile("movdqa (%1), %%xmm0\n\tmovdqa (%2), %%xmm1\n\t"        \
                         "mov $0x5a5a5a5a5a5a5a5a, %%rax\n\t" ins                \
                         : "=&a"(r) : "r"(d), "r"(s) : "cc", "memory");          \
        d->lo = r;                                                               \
        d->hi = 0;                                                               \
    }

/* EXTRA_CFLAGS=-DCOUNT: print RDTSC (QEMU's -icount: instructions) at
 * this point -- the oracle's trace must stay short enough to log. */
#ifdef COUNT
#define COUNT_AT(w) do { u32 lo_, hi_; __asm__ volatile("rdtsc" : "=a"(lo_), "=d"(hi_)); \
        puts_(w " insns "); puthex((u64)hi_ << 32 | lo_); putc_('\n'); } while (0)
#else
#define COUNT_AT(w) do { } while (0)
#endif

/* A table entry: its line's label (0: folded into the hash of the line
 * above) and whether it runs once over the vectors (run_n's `one`). */
struct ent { const char *n; opfn f; u8 one; };
#define E(f) { #f, f, 0 }
#define E1(f) { #f, f, 1 }
#define F(f) { 0, f, 0 }
#define F1(f) { 0, f, 1 }

FN void table(const char *t, const struct ent *e, u32 n, const v128 *in, u32 nv) {
    for (u32 i = 0; i < n;) {
        u64 h = run_n(e[i].f, in, nv, MX_RN, e[i].one);
        u32 j = i + 1;
        for (; j < n && !e[j].n; j++) h = hstep(h, run_n(e[j].f, in, nv, MX_RN, e[j].one));
        report(t, e[i].n, h);
        i = j;
    }
}
#endif
