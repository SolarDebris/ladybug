/* t_fp (X86-4): the x87, to the extent a Linux kernel and a musl userland
 * use it, on qemu64.
 *
 * Each operation runs from FNINIT with a control word, the source pushed
 * first and the destination on top (ST0 = d, ST1 = s); the line hashes
 * ST0 after it (stored as 80 bits), the status word, RFLAGS' arithmetic
 * flags (FCOMI and friends) and the memory operand a store wrote. The
 * operands pair 33 80-bit edge values -- zeros, ones, values that round,
 * pi, the int16/32/64 limits and past them, the extremes, an extended
 * denormal, a pseudo-denormal, an unnormal, a pseudo-infinity, the
 * infinities, quiet and signalling NaNs -- as (i, i + 7), and (i, i) too
 * for the core arithmetic. sse.h's DUMP build prints the elements.
 *
 *   arithmetic     fadd fsub fsubr fmul fdiv fdivr (st0,st1 / st1,st0 and
 *                  the popping forms), fadds faddl fmull fdivrs fsubl, the
 *                  integer forms fiadds fisubl fimuls fidivrl, fprem
 *                  fprem1 fscale fxtract fsqrt frndint fabs fchs
 *   compare        fcom fcomp fcompp fucom fucomp fucompp fcoms fcoml
 *                  ficoms ficoml ftst fxam (and of an empty register),
 *                  fcomi fcomip fucomi fucomip, fcmovcc after FUCOMI
 *   loads/stores   fld m32 m64 m80 (SNaN, denormals), fild m16 m32 m64,
 *                  fst m32 m64, fstp m80, fist m16 m32, fistp m64 (the
 *                  integer indefinite), fisttp m16 m32 m64 (SSE3), the
 *                  constants fld1 fldz fldpi fldl2e fldl2t fldlg2 fldln2
 *   control        RC (all four) and PC (24, 53, 64 bits) over the ops they
 *                  change ("t_fp rz: fadd ..."); fnstcw fldcw fnstsw (ax
 *                  and m16) fnclex fninit; fnstenv/fldenv, fnsave/frstor
 *                  (hashed, header words printed), FXSAVE of x87 state;
 *                  ffree fincstp fdecstp fxch fnop; stack overflow and
 *                  underflow (masked)
 *   transcendental f2xm1 fyl2x fyl2xp1 fpatan over the edge values, and
 *                  fsin fcos fptan fsincos over special operands only (0,
 *                  infinities, NaNs, out of range): QEMU computes those
 *                  through the host's libm in double precision
 *   traps          an unmasked exception (#MF at the next FWAIT, or the
 *                  next waiting x87 instruction; none at FNSTSW; FNINIT
 *                  and FNCLEX discard it), #NM from x87 under CR0.TS and
 *                  EM, and FWAIT's (MP and TS)
 *
 * QEMU's x87 is not hardware's (an AMD Zen 3 under KVM, the same image,
 * differs on most lines here; oracle_x86.py lists the quirks). The big
 * ones: C1 is never set for a result rounded up; there is no stack fault
 * (a push onto a full stack or a read of an empty register uses the stale
 * value, no IE/SF); FSQRT of any negative operand, -0 included, sets C2;
 * FOP is never saved and FDS is 0; FLDCW keeps the reserved bits; PC
 * applies to FRNDINT; only FWAIT raises #MF, and FLDCW unmasking a pending
 * flag does not arm it; F2XM1 and FYL2XP1 outside their domain are
 * invalid; FSIN and friends of an infinity set C2 instead of IE, and lose
 * a NaN's low payload (they go through the host's double).
 */
#define T "t_fp"
#include "sse.h"

struct f80 { u64 m; u64 se; };     /* fldt/fstpt use the low 16 bits of se */
/* The operand block every op addresses through %0: d at 0, s at 16, the
 * result at 32, the control word at 48, the status word at 50, RFLAGS at
 * 56, the store area at 64. */
struct xio {
    struct f80 d, s, r;
    u16 cw, sw;
    u32 pad;
    u64 fl;
    u64 mem[2];
} __attribute__((aligned(16)));
typedef void (*xfn)(struct xio *io);

/* fninit; fldcw; push s; push d; ins; fnstsw; RFLAGS; fstpt ST0; fninit */
#define XOP(name, ins)                                                           \
    static void name(struct xio *io) {                                           \
        __asm__ volatile("fninit\n\tfldcw 48(%0)\n\tfldt 16(%0)\n\tfldt 0(%0)\n\t" \
                         "push $0x8d7\n\tpopfq\n\t" ins "\n\tfnstsw 50(%0)\n\t"  \
                         "pushfq\n\tpop %%rax\n\tmov %%rax, 56(%0)\n\t"          \
                         "fstpt 32(%0)\n\tfninit"                                \
                         :: "r"(io) : "rax", "cc", "memory");                    \
    }

static const struct f80 xe[] = {
    { 0, 0x0000 }, { 0, 0x8000 },
    { 0x8000000000000000ul, 0x3fff }, { 0x8000000000000000ul, 0xbfff },        /* 1, -1 */
    { 0xc000000000000000ul, 0x3fff }, { 0xaaaaaaaaaaaaaaabul, 0x3ffd },        /* 1.5, 1/3 */
    { 0xc90fdaa22168c235ul, 0x4000 }, { 0x8000000000000000ul, 0x403e },        /* pi, 2^63 */
    { 0x8000000000000000ul, 0xc03e }, { 0xfffffffffffffffeul, 0x403d },        /* -2^63, 2^63-1 */
    { 0xa000000000000000ul, 0x4000 }, { 0xa000000000000000ul, 0xc000 },        /* 2.5, -2.5 */
    { 0x8000000000000000ul, 0x3ffe }, { 0x8000000000000001ul, 0x7ffe },        /* 0.5, huge */
    { 0xfffffffffffffffful, 0x7ffe }, { 0x8000000000000000ul, 0x0001 },        /* max, min normal */
    { 0x0000000000000001ul, 0x0000 }, { 0x8000000000000001ul, 0x0000 },        /* denormal, pseudo-denormal */
    { 0x4000000000000000ul, 0x3fff }, { 0x8000000000000000ul, 0x7fff },        /* unnormal, +inf */
    { 0x8000000000000000ul, 0xffff }, { 0xc000000000000000ul, 0x7fff },        /* -inf, QNaN */
    { 0xa000000000000001ul, 0x7fff }, { 0xc000000000000123ul, 0xffff },        /* SNaN, -QNaN */
    { 0x0000000000000000ul, 0x7fff }, { 0xb2d05e0000000000ul, 0x401e },        /* pseudo-inf, 3e9 */
    { 0x8ac7230489e80000ul, 0x403e }, { 0x8001000000000000ul, 0xc00e },        /* 1e19, -32768.5 */
    { 0xffffc00000000000ul, 0x400e }, { 0x8000000000000000ul, 0x0400 },        /* 65535.75, tiny */
    { 0x8000000000000001ul, 0x3fff }, { 0x8000000000000400ul, 0x3fff },        /* 1+ulp, 1+2^-53 */
    { 0xffffff8000000000ul, 0x3fff },                                          /* 2-2^-24: PC24 halfway */
};
#define NX N(xe)
static const u32 f32e[] = {
    0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x3eaaaaab, 0x00000001, 0x807fffff,
    0x7f7fffff, 0x7f800000, 0xff800000, 0x7fc00000, 0x7fa00001, 0xffc00123, 0x4f000000,
};
static const u64 f64e[] = {
    0x0000000000000000, 0x8000000000000000, 0x3ff0000000000000, 0x3fd5555555555555,
    0x0000000000000001, 0x800fffffffffffff, 0x7fefffffffffffff, 0x7ff0000000000000,
    0xfff0000000000000, 0x7ff8000000000000, 0x7ff4000000000001, 0xfff8000000000123,
    0x43e0000000000000, 0xc004000000000000,
};

enum { K_X, K_M32, K_M64, K_INT };     /* what s holds */
static struct xio io;

/* both: pair (i, i) as well as (i, i + 7); step: every step-th i. */
static u64 run_x(xfn f, int kind, u16 cw, int both, u32 step) {
    u64 h = 0;
    for (u32 i = 0; i < NX; i += step)
        for (u32 k = both ? 0 : 1; k < 2; k++) {
            u32 j = i + (k ? 7 : 0);
            if (j >= NX) j -= NX;
            io.d = xe[i];
            switch (kind) {
            case K_X: io.s = xe[j]; break;
            case K_M32: io.s.m = f32e[j % N(f32e)]; io.s.se = 0; break;
            case K_M64: io.s.m = f64e[j % N(f64e)]; io.s.se = 0; break;
            default: io.s.m = edge_vals[j % n_edge_vals]; io.s.se = 0; break;
            }
            io.cw = cw;
            io.mem[0] = io.mem[1] = 0xa5a5a5a5a5a5a5a5ul;
            f(&io);
            h = hstep(h, io.r.m);
            h = hstep(h, (io.r.se & 0xffff) | (u64)io.sw << 16 | (io.fl & FL_ARITH) << 32);
            h = hstep(h, io.mem[0] ^ io.mem[1] << 13);
#ifdef DUMP
            puts_("  "); puthex(io.d.se); putc_(':'); puthex(io.d.m); putc_(' ');
            puthex(io.s.se); putc_(':'); puthex(io.s.m); puts_(" -> ");
            puthex(io.r.se); putc_(':'); puthex(io.r.m); putc_(' '); puthex32(io.sw);
            putc_(' '); puthex32(io.fl & FL_ARITH); putc_(' '); puthex(io.mem[0]); putc_('\n');
#endif
        }
    return h;
}

/* arithmetic */
XOP(fadd, "fadd %%st(1), %%st") XOP(fsub, "fsub %%st(1), %%st") XOP(fsubr, "fsubr %%st(1), %%st")
XOP(fmul, "fmul %%st(1), %%st") XOP(fdiv, "fdiv %%st(1), %%st") XOP(fdivr, "fdivr %%st(1), %%st")
XOP(fdiv_to, "fdiv %%st, %%st(1)\n\tfxch")
XOP(faddp, "faddp") XOP(fsubrp, "fsubrp")
XOP(fdivp, "fdivp") XOP(fdivrp, "fdivrp")
XOP(fadds, "fadds 16(%0)") XOP(faddl, "faddl 16(%0)") XOP(fmull, "fmull 16(%0)")
XOP(fdivrs, "fdivrs 16(%0)")
XOP(fiadds, "fiadds 16(%0)")
XOP(fidivrl, "fidivrl 16(%0)")
XOP(fprem, "fprem") XOP(fprem1, "fprem1") XOP(fscale, "fscale")
XOP(fxtract, "fxtract") XOP(fxtract_exp, "fxtract\n\tfstp %%st(0)")
XOP(fsqrt, "fsqrt") XOP(frndint, "frndint") XOP(fabs, "fabs") XOP(fchs, "fchs")
/* compare */
XOP(fcom, "fcom %%st(1)") XOP(fcompp, "fcompp")
XOP(fucom, "fucom %%st(1)") XOP(fucompp, "fucompp")
XOP(fcoms, "fcoms 16(%0)") XOP(fcoml, "fcoml 16(%0)") XOP(ficoms, "ficoms 16(%0)")
XOP(ficoml, "ficoml 16(%0)") XOP(ftst, "ftst") XOP(fxam, "fxam")
XOP(fcomi, "fcomi %%st(1), %%st") XOP(fcomip, "fcomip %%st(1), %%st")
XOP(fucomi, "fucomi %%st(1), %%st") XOP(fucomip, "fucomip %%st(1), %%st")
#define FCMOV(c) XOP(fcmov##c, "fucomi %%st(1), %%st\n\tfcmov" #c " %%st(1), %%st")
FCMOV(b) FCMOV(e) FCMOV(be) FCMOV(u)
/* loads and stores */
XOP(flds, "flds 16(%0)") XOP(fldl, "fldl 16(%0)") XOP(fldt_st, "fldt 16(%0)\n\tfld %%st(1)")
XOP(filds, "filds 16(%0)") XOP(fildl, "fildl 16(%0)") XOP(fildq, "fildq 16(%0)")
XOP(fsts, "fsts 64(%0)") XOP(fstl, "fstl 64(%0)") XOP(fstpt_m, "fld %%st(0)\n\tfstpt 64(%0)")
XOP(fists, "fists 64(%0)") XOP(fistl, "fistl 64(%0)") XOP(fistpq, "fld %%st(0)\n\tfistpq 64(%0)")
XOP(fisttps, "fld %%st(0)\n\tfisttps 64(%0)") XOP(fisttpl, "fld %%st(0)\n\tfisttpl 64(%0)")
XOP(fisttpq, "fld %%st(0)\n\tfisttpq 64(%0)")
XOP(fld1, "fld1") XOP(fldz, "fldz") XOP(fldpi, "fldpi") XOP(fldl2e, "fldl2e")
XOP(fldl2t, "fldl2t") XOP(fldlg2, "fldlg2") XOP(fldln2, "fldln2")
XOP(fxch, "fxch\n\tfsubr %%st(1), %%st")
/* transcendental */
XOP(f2xm1, "f2xm1") XOP(fyl2x, "fyl2x") XOP(fyl2xp1, "fyl2xp1") XOP(fpatan, "fpatan")
XOP(fsin, "fsin") XOP(fcos, "fcos") XOP(fptan, "fptan") XOP(fptan_y, "fptan\n\tfstp %%st(0)")
XOP(fsincos, "fsincos") XOP(fsincos_s, "fsincos\n\tfstp %%st(0)")

struct xent { const char *n; xfn f; u8 kind, both; };
#define X(f, k, b) { #f, f, k, b }
static const struct xent ops[] = {
    X(fadd, K_X, 1), X(fsub, K_X, 0), X(fsubr, K_X, 0), X(fmul, K_X, 0), X(fdiv, K_X, 1),
    X(fdivr, K_X, 0), X(fdiv_to, K_X, 0), X(faddp, K_X, 0), X(fsubrp, K_X, 0), X(fdivp, K_X, 0),
    X(fdivrp, K_X, 0), X(fadds, K_M32, 0), X(faddl, K_M64, 0), X(fmull, K_M64, 0),
    X(fdivrs, K_M32, 0), X(fiadds, K_INT, 0), X(fidivrl, K_INT, 0),
    X(fprem, K_X, 1), X(fprem1, K_X, 0), X(fscale, K_X, 0), X(fxtract, K_X, 0),
    X(fxtract_exp, K_X, 0), X(fsqrt, K_X, 0), X(frndint, K_X, 0), X(fabs, K_X, 0),
    X(fchs, K_X, 0),
    X(fcom, K_X, 1), X(fcompp, K_X, 0), X(fucom, K_X, 0), X(fucompp, K_X, 0), X(fcoms, K_M32, 0),
    X(fcoml, K_M64, 0), X(ficoms, K_INT, 0), X(ficoml, K_INT, 0), X(ftst, K_X, 0), X(fxam, K_X, 0),
    X(fcomi, K_X, 0), X(fcomip, K_X, 0), X(fucomi, K_X, 1), X(fucomip, K_X, 0),
    X(fcmovb, K_X, 0), X(fcmove, K_X, 0), X(fcmovbe, K_X, 0), X(fcmovu, K_X, 0),
    X(flds, K_M32, 0), X(fldl, K_M64, 0), X(fldt_st, K_X, 0), X(filds, K_INT, 0),
    X(fildl, K_INT, 0), X(fildq, K_INT, 0), X(fsts, K_X, 0), X(fstl, K_X, 0), X(fstpt_m, K_X, 0),
    X(fists, K_X, 0), X(fistl, K_X, 0), X(fistpq, K_X, 0), X(fisttps, K_X, 0),
    X(fisttpl, K_X, 0), X(fisttpq, K_X, 0), X(fxch, K_X, 0),
    X(f2xm1, K_X, 0), X(fyl2x, K_X, 0), X(fyl2xp1, K_X, 0), X(fpatan, K_X, 0),
};
/* The constants once per rounding mode; the ops RC and PC change. */
static const struct xent consts[] = {
    X(fld1, K_X, 0), X(fldz, K_X, 0), X(fldpi, K_X, 0), X(fldl2e, K_X, 0), X(fldl2t, K_X, 0),
    X(fldlg2, K_X, 0), X(fldln2, K_X, 0),
};
static const struct xent mode_ops[] = {
    X(fadd, K_X, 0), X(fdiv, K_X, 0), X(fsqrt, K_X, 0), X(frndint, K_X, 0), X(fsts, K_X, 0),
    X(fistpq, K_X, 0), X(faddl, K_M64, 0),
};
static const struct { const char *n; u16 cw; } modes[] = {
    { T " rd", 0x077f }, { T " ru", 0x0b7f }, { T " rz", 0x0f7f },
    { T " pc24", 0x007f }, { T " pc53", 0x027f },
};
#define CW 0x037f

/* fsin fcos fptan fsincos: special operands only (see above) -- none that
 * QEMU hands to the host's sin()/cos()/tan() other than 0: not 2^63
 * itself (QEMU's range check is > 2^63), not an unnormal (it converts). */
static const struct f80 trig_in[] = {
    { 0, 0x0000 }, { 0, 0x8000 }, { 0x8000000000000000ul, 0x7fff }, { 0x8000000000000000ul, 0xffff },
    { 0xc000000000000000ul, 0x7fff }, { 0xa000000000000001ul, 0x7fff },
    { 0x8000000000000000ul, 0x403f }, { 0x8000000000000000ul, 0xc040 }, /* 2^64, -2^65: C2 */
};
static void trig(void) {
    static const struct xent t[] = {
        X(fsin, K_X, 0), X(fcos, K_X, 0), X(fptan, K_X, 0), X(fptan_y, K_X, 0),
        X(fsincos, K_X, 0), X(fsincos_s, K_X, 0),
    };
    u64 all = 0;
    for (u32 k = 0; k < N(t); k++)
        for (u32 i = 0; i < N(trig_in); i++) {
            io.d = trig_in[i];
            io.s = xe[2];
            io.cw = CW;
            t[k].f(&io);
            u64 v = hstep(io.r.m, (io.r.se & 0xffff) | (u64)io.sw << 16);
            if (i == 0) report(T " trig", t[k].n, v);
            all = hstep(all, v);
#ifdef DUMP
            puts_("  "); puthex(io.d.se); putc_(':'); puthex(io.d.m); puts_(" -> ");
            puthex(io.r.se); putc_(':'); puthex(io.r.m); putc_(' '); puthex32(io.sw); putc_('\n');
#endif
        }
    report(T " trig", "all", all);      /* every operand of every one */
}

/* ---- state ---- */
static u64 hash_bytes(const u8 *p, u32 n) {
    u64 h = 0;
    for (u32 i = 0; i < n; i++) h = hstep(h, p[i]);
    return h;
}
static void state_tests(void) {
    u16 sw, cw;
    u64 ax;
    __asm__ volatile("fninit\n\tfnstsw %0\n\tfnstcw %1" : "=m"(sw), "=m"(cw));
    report(T, "fninit_sw_cw", (u64)sw << 16 | cw);
    cw = 0x0e72;
    __asm__ volatile("fldcw %1\n\tfnstcw %0" : "=m"(cw) : "m"(cw));
    report(T, "fldcw", cw);
    /* reserved CW bits */
    cw = 0xffff;
    __asm__ volatile("fldcw %1\n\tfnstcw %0" : "=m"(cw) : "m"(cw));
    report(T, "fldcw_ffff", cw);
    /* FNSTSW AX with TOP moved and C bits set */
    __asm__ volatile("fninit\n\tfld1\n\tfldz\n\tfcom %%st(1)\n\tfnstsw %%ax\n\tfninit"
                     : "=a"(ax) :: "cc");
    report(T, "fnstsw_ax", ax & 0xffff);
    /* stack overflow (9 pushes) and underflow, masked */
    static struct f80 r[2];
    __asm__ volatile("fninit\n\tfld1\n\tfld1\n\tfld1\n\tfld1\n\tfld1\n\tfld1\n\tfld1\n\tfld1\n\t"
                     "fldpi\n\tfnstsw %1\n\tfstpt %0\n\tfninit" : "=m"(r[0]), "=m"(sw));
    report(T, "overflow", hstep(r[0].m, (r[0].se & 0xffff) | (u64)sw << 16));
    __asm__ volatile("fninit\n\tfld1\n\tfadd %%st(1), %%st\n\tfnstsw %1\n\tfstpt %0\n\tfninit"
                     : "=m"(r[0]), "=m"(sw));
    report(T, "underflow", hstep(r[0].m, (r[0].se & 0xffff) | (u64)sw << 16));
    __asm__ volatile("fninit\n\tfxam\n\tfnstsw %0" : "=m"(sw));
    report(T, "fxam_empty", sw);
    /* ffree, fincstp, fdecstp, fnop, fnclex */
    u16 env[14];
    __asm__ volatile("fninit\n\tfld1\n\tfldpi\n\tfldz\n\tffree %%st(1)\n\tfincstp\n\tfnop\n\t"
                     "fdecstp\n\tfdecstp\n\tfsqrt\n\tfnstenv %0\n\tfninit" : "=m"(env) :: "memory");
    report(T, "tags_env", hash_bytes((u8 *)env, 28));
    report(T, "tags_cw_sw", (u64)env[0] | (u64)env[2] << 16 | (u64)env[4] << 32);
    report(T, "tags_fip", *(u32 *)&env[6] | (u64)*(u32 *)&env[8] << 32);  /* FIP, FCS|FOP */
    report(T, "tags_fdp", *(u32 *)&env[10] | (u64)*(u32 *)&env[12] << 32);
    __asm__ volatile("fninit\n\tfld1\n\tfldz\n\tfdivr %%st(0), %%st\n\tfnclex\n\tfnstsw %0\n\tfninit"
                     : "=m"(sw));
    report(T, "fnclex", sw);
    /* fnstenv / fldenv round trip: state from one environment into another */
    static u16 env2[14];
    __asm__ volatile("fninit\n\tfldcw %2\n\tfld1\n\tfldl2t\n\tfsqrt\n\tfnstenv %0\n\tfninit\n\t"
                     "fldenv %0\n\tfnstenv %1\n\tfninit" : "+m"(env), "=m"(env2) : "m"(cw) : "memory");
    report(T, "fldenv", hash_bytes((u8 *)env2, 28) ^ hash_bytes((u8 *)env, 28));
    /* fnsave / frstor (108 bytes; FNSAVE reinitialises) */
    static u8 sv[108], sv2[108];
    static const double vals[3] = { 3.25, -0.0, 1e300 };
    for (u32 i = 0; i < 108; i++) sv[i] = sv2[i] = (u8)(0x5a + i);
    __asm__ volatile("fninit\n\tfldl %2\n\tfldl %3\n\tfldl %4\n\tfmul %%st(0), %%st\n\tfnsave %0\n\t"
                     "frstor %0\n\tfnsave %1\n\tfninit"
                     : "+m"(sv), "+m"(sv2) : "m"(vals[0]), "m"(vals[1]), "m"(vals[2]) : "memory");
    report(T, "fnsave", hash_bytes(sv, 108));
    report(T, "fnsave.cw_sw_tw", *(u16 *)sv | (u64)*(u16 *)(sv + 4) << 16 | (u64)*(u16 *)(sv + 8) << 32);
    report(T, "fnsave.fip_fop", *(u64 *)(sv + 12));
    report(T, "fnsave.fdp", *(u64 *)(sv + 20));
    report(T, "fnsave.st0", *(u64 *)(sv + 28));
    report(T, "frstor_fnsave", hash_bytes(sv2, 108) ^ hash_bytes(sv, 108));
    /* FXSAVE of the x87 state after a memory operand op */
    static u8 fx[512] __attribute__((aligned(16)));
    for (u32 i = 0; i < 512; i++) fx[i] = (u8)i;
    __asm__ volatile("fninit\n\tfldl %1\n\tfaddl %2\n\tfldz\n\tfldz\n\tfdivrp\n\tfxsave %0\n\tfninit"
                     : "=m"(fx) : "m"(vals[0]), "m"(vals[2]) : "memory");
    report(T, "fxsave.hdr", *(u64 *)fx);
    report(T, "fxsave.fip", *(u64 *)(fx + 8));
    report(T, "fxsave.fdp", *(u64 *)(fx + 16));
    report(T, "fxsave.st", hash_bytes(fx + 32, 128));
}

/* ---- traps ---- */
static void trap_tests(void) {
    static const u16 cw_im = 0x037e;    /* IM unmasked */
    u16 sw;
    /* fsqrt(-1): IE pending (ES, B), the #MF at the next FWAIT */
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile("fnstsw %0" : "=m"(sw));
    report(T, "pending_sw", sw);
    __asm__ volatile(AT("fwait") ::: "r11", "memory");
    report(T, "mf_fwait", take());
    report(T, "mf_fsw", trap_fsw);
    /* ... at the next waiting x87 instruction */
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile(AT("fld1") ::: "r11", "memory");
    report(T, "mf_fld1", take());
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile(AT("fnop") ::: "r11", "memory");
    report(T, "mf_fnop", take());
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile(AT("fnstsw %%ax\n\tfnstcw %0") : "=m"(sw) :: "rax", "r11", "memory");
    report(T, "mf_nowait", take());
    __asm__ volatile(AT("fninit\n\tfwait") ::: "r11", "memory");
    report(T, "mf_fninit", take());
    __asm__ volatile("fldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile(AT("fnclex\n\tfwait") ::: "r11", "memory");
    report(T, "mf_fnclex", take());
    /* a pending exception left by FLDCW unmasking a flag already set */
    static const u16 cw_all = 0x0340;   /* all unmasked */
    __asm__ volatile("fninit\n\tfld1\n\tfchs\n\tfsqrt\n\tfldcw %0" :: "m"(cw_all));
    __asm__ volatile(AT("fwait") ::: "r11", "memory");
    report(T, "mf_fldcw", take());
    /* SSE is not x87: the pending x87 exception does not stop an SSE op */
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfchs\n\tfsqrt" :: "m"(cw_im));
    __asm__ volatile(AT("addps %%xmm0, %%xmm0") ::: "r11", "memory");
    report(T, "mf_sse", take());
    /* (CR0.NE clear: QEMU's FWAIT goes on without #MF; hardware stops at it
     * for FERR#'s interrupt, which never comes here -- left out.) */
    __asm__ volatile("fninit");
    u64 cr0 = read_cr0();
    /* #NM: TS with an x87 op; the handler clears TS and it runs again */
    nm_retry = 1;
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("fld1\n\tfstp %%st(0)") ::: "r11", "memory");
    report(T, "nm_fld1", take());
    report(T, "nm_cr0", read_cr0());
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("fnstsw %%ax") ::: "rax", "r11", "memory");
    report(T, "nm_fnstsw", take());
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("fninit") ::: "r11", "memory");
    report(T, "nm_fninit", take());
    write_cr0(cr0 | CR0_TS);            /* MP and TS: FWAIT is #NM */
    __asm__ volatile(AT("fwait") ::: "r11", "memory");
    report(T, "nm_fwait_mp", take());
    write_cr0((cr0 | CR0_TS) & ~CR0_MP); /* TS without MP: FWAIT runs */
    __asm__ volatile(AT("fwait") ::: "r11", "memory");
    report(T, "nm_fwait_nomp", take());
    nm_retry = 0;
    write_cr0(cr0 | CR0_EM);            /* EM: x87 is #NM, FWAIT runs */
    __asm__ volatile(AT("fld1") ::: "r11", "memory");
    report(T, "em_fld1", take());
    __asm__ volatile(AT("fwait") ::: "r11", "memory");
    report(T, "em_fwait", take());
    write_cr0(cr0);
    __asm__ volatile("fninit");
}

int main(void) {
    trap_init();
    sse_on();
    __asm__ volatile("fninit");
    state_tests();
    COUNT_AT("ops");
    for (u32 i = 0; i < N(ops); i++)
        report(T, ops[i].n, run_x(ops[i].f, ops[i].kind, CW, ops[i].both, 1));
    COUNT_AT("modes");
    for (u32 m = 0; m < N(modes); m++) {
        u64 h = 0;
        io.cw = modes[m].cw;
        for (u32 i = 0; i < N(consts); i++) {
            consts[i].f(&io);           /* d and s from the last run: unused */
            h = hstep(h, io.r.m);
            h = hstep(h, (io.r.se & 0xffff) | (u64)io.sw << 16);
        }
        report(modes[m].n, "constants", h);
        for (u32 i = 0; i < N(mode_ops); i++)
            report(modes[m].n, mode_ops[i].n, run_x(mode_ops[i].f, mode_ops[i].kind, modes[m].cw, 0, 2));
    }
    COUNT_AT("trig");
    trig();
    trap_tests();
    COUNT_AT("end");
    return 0;
}
