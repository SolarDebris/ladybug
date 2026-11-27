/* t_fp: the F and D extensions (PLAN.md M24, RVF-1) on QEMU's softfloat as
 * target/riscv sets it up -- every arithmetic op in every rounding mode
 * (static and dynamic) over edge values, the flags each raises (tininess
 * after rounding, fcvt's saturation and NaN results, FMIN/FMAX's
 * minimumNumber NaN rules, FCLASS), NaN boxing, the fused ops' negations,
 * the compressed loads and stores, fflags/frm/fcsr, mstatus.FS (Off traps,
 * Initial/Clean go Dirty when the F state is written or a new flag is
 * raised, SD) and the rounding modes QEMU refuses. Built -march=..gc.., run
 * on the rv32gc/rv64gc hart. The first part runs each op once (the trace
 * has the F state); the loops after hash every pair. */
#include "common.h"

#define T "t_fp"

/* Singles: zeros, ones, the extremes, subnormals, around the smallest
 * normal (tininess before/after rounding differ on these products), the
 * integer boundaries, infinities and NaNs. */
static const u32 sv[] = {
    0x00000000u, 0x80000000u, 0x3f800000u, 0xbf800000u, 0x3fc00000u, 0x7f7fffffu,
    0x00800000u, 0x007fffffu, 0x00000001u, 0x807fffffu, 0x3f7fffffu, 0x3f800001u,
    0x3eaaaaabu, 0x4b000000u, 0xcf000000u, 0x4f000000u, 0x3f000000u, 0xbfc00000u,
    0x7f800000u, 0xff800000u, 0x7fc00000u, 0x7f800001u, 0xffc12345u, 0x5f000000u,
};
#define NS (sizeof sv / sizeof sv[0])
static const u64 dv[] = {
    0x0000000000000000ull, 0x8000000000000000ull, 0x3ff0000000000000ull, 0xbff0000000000000ull,
    0x3ff8000000000000ull, 0x7fefffffffffffffull, 0x0010000000000000ull, 0x000fffffffffffffull,
    0x0000000000000001ull, 0x800fffffffffffffull, 0x3fefffffffffffffull, 0x3ff0000000000001ull,
    0x3fd5555555555555ull, 0x4330000000000000ull, 0xc1e0000000000000ull, 0x41e0000000000000ull,
    0x3fe0000000000000ull, 0xc3e0000000000000ull, 0x7ff0000000000000ull, 0xfff0000000000000ull,
    0x7ff8000000000000ull, 0x7ff0000000000001ull, 0xfff8123456789abcull, 0x43e0000000000000ull,
    0x41dfffffffc00000ull, 0x47efffffe0000000ull, 0x36a0000000000000ull, 0xc1f0000000000001ull,
};
#define ND (sizeof dv / sizeof dv[0])
/* Addends for the fused ops. */
static const u32 sc[] = { 0x00000000u, 0x80000000u, 0xbf800000u, 0x7fc00000u, 0x00800000u };
static const u64 dc[] = { 0x0000000000000000ull, 0x8000000000000000ull, 0xbff0000000000000ull,
                          0x7ff8000000000000ull, 0x0010000000000000ull };
#define NC 5
/* Integers to convert. */
static const ureg iv[] = {
    0, 1, (ureg)-1, 3, 0x7fffffff, 0x80000000u, 0xffffffffu, 0x01000001u, 0x7fffff80u,
#if __riscv_xlen == 64
    0x7fffffffffffffffull, 0x8000000000000000ull, 0x0020000000000001ull, 0xfffffffffffffc00ull,
    0x123456789abcdefull,
#endif
};
#define NI (sizeof iv / sizeof iv[0])

static u32 h;
static void mixh(u32 v) { h = ((h << 5) | (h >> 27)) ^ v; h += 0x9e3779b9u; }
static void mix64(u64 v) { mixh((u32)v); mixh((u32)(v >> 32)); }

typedef void (*op_t)(const void *, const void *, const void *);

/* ft2 = insn(ft0, ft1, ft3), the operands loaded with `ld`; ft2's 64 bits
 * (a single's box included) and the flags it raised are mixed in. */
#define FOP(name, ld, insn)                                                          \
    static void name(const void *a, const void *b, const void *c) {                  \
        u64 r;                                                                       \
        ureg fl;                                                                     \
        __asm__ volatile(ld " ft0, 0(%1)\n\t" ld " ft1, 0(%2)\n\t" ld " ft3, 0(%3)\n\t" \
                         "fsflags zero\n\t" insn "\n\tfsd ft2, 0(%4)\n\tfrflags %0"   \
                         : "=&r"(fl)                                                 \
                         : "r"(a), "r"(b), "r"(c), "r"(&r)                           \
                         : "memory", "ft0", "ft1", "ft2", "ft3");                    \
        mix64(r);                                                                    \
        mixh(fl);                                                                    \
    }
/* An integer result: %0 = insn(ft0, ft1). */
#define IOP(name, ld, insn)                                                          \
    static void name(const void *a, const void *b, const void *c) {                  \
        ureg r, fl;                                                                  \
        (void)c;                                                                     \
        __asm__ volatile(ld " ft0, 0(%2)\n\t" ld " ft1, 0(%3)\n\tfsflags zero\n\t" insn \
                         "\n\tfrflags %1"                                            \
                         : "=&r"(r), "=&r"(fl)                                       \
                         : "r"(a), "r"(b)                                            \
                         : "memory", "ft0", "ft1");                                  \
        mix64(r);                                                                    \
        mixh(fl);                                                                    \
    }
/* From an integer: ft2 = insn(*a). */
#define XOP(name, ld_, insn)                                                             \
    static void name(const void *a, const void *b, const void *c) {                  \
        u64 r;                                                                       \
        ureg fl, x = *(const ureg *)a;                                               \
        (void)b;                                                                     \
        (void)c;                                                                     \
        __asm__ volatile("fsflags zero\n\t" insn "\n\tfsd ft2, 0(%2)\n\tfrflags %0"  \
                         : "=&r"(fl)                                                 \
                         : "r"(x), "r"(&r)                                           \
                         : "memory", "ft2");                                         \
        mix64(r);                                                                    \
        mixh(fl);                                                                    \
    }

/* Each rounding mode: static RNE RTZ RDN RUP RMM, and DYN (frm). */
#define RMS(X, n, ld, insn) \
    X(n##_rne, ld, insn ", rne") X(n##_rtz, ld, insn ", rtz") X(n##_rdn, ld, insn ", rdn") \
    X(n##_rup, ld, insn ", rup") X(n##_rmm, ld, insn ", rmm") X(n##_dyn, ld, insn)
#define RMLIST(n) { n##_rne, n##_rtz, n##_rdn, n##_rup, n##_rmm, n##_dyn }

RMS(FOP, fadd_s, "flw", "fadd.s ft2, ft0, ft1")
RMS(FOP, fsub_s, "flw", "fsub.s ft2, ft0, ft1")
RMS(FOP, fmul_s, "flw", "fmul.s ft2, ft0, ft1")
RMS(FOP, fdiv_s, "flw", "fdiv.s ft2, ft0, ft1")
RMS(FOP, fsqrt_s, "flw", "fsqrt.s ft2, ft0")
RMS(FOP, fmadd_s, "flw", "fmadd.s ft2, ft0, ft1, ft3")
RMS(FOP, fmsub_s, "flw", "fmsub.s ft2, ft0, ft1, ft3")
RMS(FOP, fnmsub_s, "flw", "fnmsub.s ft2, ft0, ft1, ft3")
RMS(FOP, fnmadd_s, "flw", "fnmadd.s ft2, ft0, ft1, ft3")
RMS(FOP, fadd_d, "fld", "fadd.d ft2, ft0, ft1")
RMS(FOP, fsub_d, "fld", "fsub.d ft2, ft0, ft1")
RMS(FOP, fmul_d, "fld", "fmul.d ft2, ft0, ft1")
RMS(FOP, fdiv_d, "fld", "fdiv.d ft2, ft0, ft1")
RMS(FOP, fsqrt_d, "fld", "fsqrt.d ft2, ft0")
RMS(FOP, fmadd_d, "fld", "fmadd.d ft2, ft0, ft1, ft3")
RMS(FOP, fmsub_d, "fld", "fmsub.d ft2, ft0, ft1, ft3")
RMS(FOP, fnmsub_d, "fld", "fnmsub.d ft2, ft0, ft1, ft3")
RMS(FOP, fnmadd_d, "fld", "fnmadd.d ft2, ft0, ft1, ft3")
RMS(FOP, fcvt_s_d, "fld", "fcvt.s.d ft2, ft0")
RMS(FOP, fcvt_d_s, "flw", "fcvt.d.s ft2, ft0")
RMS(IOP, fcvt_w_s, "flw", "fcvt.w.s %0, ft0")
RMS(IOP, fcvt_wu_s, "flw", "fcvt.wu.s %0, ft0")
RMS(IOP, fcvt_w_d, "fld", "fcvt.w.d %0, ft0")
RMS(IOP, fcvt_wu_d, "fld", "fcvt.wu.d %0, ft0")
RMS(XOP, fcvt_s_w, , "fcvt.s.w ft2, %1")
RMS(XOP, fcvt_s_wu, , "fcvt.s.wu ft2, %1")
RMS(XOP, fcvt_d_w, , "fcvt.d.w ft2, %1")
RMS(XOP, fcvt_d_wu, , "fcvt.d.wu ft2, %1")
#if __riscv_xlen == 64
RMS(IOP, fcvt_l_s, "flw", "fcvt.l.s %0, ft0")
RMS(IOP, fcvt_lu_s, "flw", "fcvt.lu.s %0, ft0")
RMS(IOP, fcvt_l_d, "fld", "fcvt.l.d %0, ft0")
RMS(IOP, fcvt_lu_d, "fld", "fcvt.lu.d %0, ft0")
RMS(XOP, fcvt_s_l, , "fcvt.s.l ft2, %1")
RMS(XOP, fcvt_s_lu, , "fcvt.s.lu ft2, %1")
RMS(XOP, fcvt_d_l, , "fcvt.d.l ft2, %1")
RMS(XOP, fcvt_d_lu, , "fcvt.d.lu ft2, %1")
#endif
FOP(fmin_s, "flw", "fmin.s ft2, ft0, ft1")
FOP(fmax_s, "flw", "fmax.s ft2, ft0, ft1")
FOP(fsgnj_s, "flw", "fsgnj.s ft2, ft0, ft1")
FOP(fsgnjn_s, "flw", "fsgnjn.s ft2, ft0, ft1")
FOP(fsgnjx_s, "flw", "fsgnjx.s ft2, ft0, ft1")
FOP(fmin_d, "fld", "fmin.d ft2, ft0, ft1")
FOP(fmax_d, "fld", "fmax.d ft2, ft0, ft1")
FOP(fsgnj_d, "fld", "fsgnj.d ft2, ft0, ft1")
FOP(fsgnjn_d, "fld", "fsgnjn.d ft2, ft0, ft1")
FOP(fsgnjx_d, "fld", "fsgnjx.d ft2, ft0, ft1")
IOP(feq_s, "flw", "feq.s %0, ft0, ft1")
IOP(flt_s, "flw", "flt.s %0, ft0, ft1")
IOP(fle_s, "flw", "fle.s %0, ft0, ft1")
IOP(fclass_s, "flw", "fclass.s %0, ft0")
IOP(fmv_x_w, "flw", "fmv.x.w %0, ft0")
IOP(feq_d, "fld", "feq.d %0, ft0, ft1")
IOP(flt_d, "fld", "flt.d %0, ft0, ft1")
IOP(fle_d, "fld", "fle.d %0, ft0, ft1")
IOP(fclass_d, "fld", "fclass.d %0, ft0")
XOP(fmv_w_x, , "fmv.w.x ft2, %1")
#if __riscv_xlen == 64
IOP(fmv_x_d, "fld", "fmv.x.d %0, ft0")
XOP(fmv_d_x, , "fmv.d.x ft2, %1")
#endif

static void set_frm(u32 m) { __asm__ volatile("fsrm %0" ::"r"(m)); }

/* Over every pair (an addend from the short list for the fused ops). */
static u32 all_s(op_t f, int nargs) {
    h = 0;
    for (u32 i = 0; i < NS; i++)
        for (u32 j = 0; j < (nargs > 1 ? NS : 1); j++)
            for (u32 k = 0; k < (nargs > 2 ? NC : 1); k++) f(&sv[i], &sv[j], &sc[k]);
    return h;
}
static u32 all_d(op_t f, int nargs) {
    h = 0;
    for (u32 i = 0; i < ND; i++)
        for (u32 j = 0; j < (nargs > 1 ? ND : 1); j++)
            for (u32 k = 0; k < (nargs > 2 ? NC : 1); k++) f(&dv[i], &dv[j], &dc[k]);
    return h;
}
static u32 all_i(op_t f) {
    h = 0;
    for (u32 i = 0; i < NI; i++) f(&iv[i], 0, 0);
    return h;
}

static const char *const rm_names[] = { "rne", "rtz", "rdn", "rup", "rmm", "dyn" };

/* Each rounding mode of an op; DYN under each valid frm. */
static void rounding(const char *label, const op_t ops[6], u32 (*all)(op_t, int), int nargs) {
    u32 acc = 0;
    for (int m = 0; m < 6; m++) {
        u32 r;
        if (m < 5) {
            r = all(ops[m], nargs);
        } else {
            r = 0;
            for (u32 frm = 0; frm < 5; frm++) {
                set_frm(frm);
                r ^= all(ops[5], nargs) + frm;
            }
            set_frm(0);
        }
        acc = ((acc << 7) | (acc >> 25)) ^ r;
    }
    (void)rm_names;
    report(T, label, acc);
}
static void rounding_i(const char *label, const op_t ops[6]) {
    u32 acc = 0;
    for (int m = 0; m < 6; m++) {
        u32 r;
        if (m < 5) {
            r = all_i(ops[m]);
        } else {
            r = 0;
            for (u32 frm = 0; frm < 5; frm++) {
                set_frm(frm);
                r ^= all_i(ops[5]) + frm;
            }
            set_frm(0);
        }
        acc = ((acc << 7) | (acc >> 25)) ^ r;
    }
    report(T, label, acc);
}

/* -- traps ------------------------------------------------------------------- */

static volatile u32 n_traps;
ureg trap_c(ureg cause, ureg epc, ureg tval) {
    n_traps++;
    reportr(T, "mcause", cause);
    reportr(T, "mtval", tval);
    return epc + insn_len(epc);
}

static ureg mstatus(void) {
    ureg v;
    __asm__ volatile("csrr %0, mstatus" : "=r"(v));
    return v;
}
static ureg sstatus(void) {
    ureg v;
    __asm__ volatile("csrr %0, sstatus" : "=r"(v));
    return v;
}
#define FS_MASK (3u << 13)
static void set_fs(u32 fs) {
    __asm__ volatile("li t0, 3 << 13\n\tcsrc mstatus, t0\n\tcsrs mstatus, %0" ::"r"((ureg)fs << 13) : "t0");
}
static void show_status(const char *label) {
    ureg m = mstatus();
    /* FS and SD (the top bit). */
    report(T, label, (u32)((m & FS_MASK) >> 13) | (u32)((m >> (__riscv_xlen - 1)) << 4));
}

#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")


static void fs_states(void) {
    /* Out of reset: FS Off. Every F instruction and the F CSRs trap. */
    show_status("reset");
    X("fadd.s ft0, ft1, ft2");
    X("fld ft0, 0(sp)");
    X("fmv.x.w t0, ft0");
    X("csrr t0, fflags");
    X("csrw frm, zero");
    X("csrr t0, fcsr");
    /* Initial: FEQ raising no flag leaves it (the operands loaded first:
     * a load dirties); FEQ on a signalling NaN raises NV: Dirty, and SD. */
    u32 vals[3] = { 0x3f800000u, 0x7f800001u, 0x3fc00000u }, st = 0, r;
    __asm__ volatile("flw ft0, 0(%0)\n\tflw ft1, 4(%0)\n\tflw ft3, 8(%0)\n\tcsrw fflags, zero"
                     ::"r"(vals) : "memory", "ft0", "ft1", "ft3");
    set_fs(1);
    show_status("initial");
    __asm__ volatile("feq.s %0, ft0, ft0" : "=r"(r));
    show_status("feq");
    __asm__ volatile("feq.s %0, ft0, ft1" : "=r"(r));
    show_status("feq snan");
    /* Clean: a store, FMV.X.W, FCLASS leave it; a load dirties it. */
    set_fs(2);
    __asm__ volatile("fsw ft0, 0(%1)\n\tfmv.x.w %0, ft1\n\tfclass.s %0, ft1" : "=&r"(r) : "r"(&st) : "memory");
    show_status("fsw fmv fclass");
    __asm__ volatile("flw ft0, 0(%0)" ::"r"(&st) : "memory", "ft0");
    show_status("flw");
    /* Clean with NX already set: an inexact FCVT raises nothing new and
     * leaves it; FLT on a signalling NaN raises NV, new: Dirty. */
    __asm__ volatile("csrwi fflags, 1");
    set_fs(2);
    __asm__ volatile("fcvt.w.s %0, ft3, rtz" : "=r"(r));
    show_status("fcvt nx again");
    __asm__ volatile("flt.s %0, ft3, ft1" : "=r"(r));
    show_status("flt nv");
    /* ... and an FCVT raising NV once NV is set: Clean stays. */
    set_fs(2);
    __asm__ volatile("fcvt.wu.s %0, ft1" : "=r"(r));
    show_status("fcvt nv again");
    set_fs(2);
    __asm__ volatile("csrwi fflags, 1");
    show_status("fflags write");
    set_fs(2);
    __asm__ volatile("csrr %0, fcsr" : "=r"(r));
    show_status("fcsr read");
    set_fs(2);
    __asm__ volatile("fsgnj.s ft4, ft0, ft0" ::: "ft4");
    show_status("fmv.s");
    set_fs(2);
    reportr(T, "sstatus", sstatus() & (((ureg)1 << (__riscv_xlen - 1)) | FS_MASK));
    /* fflags, frm, fcsr. */
    ureg v;
    __asm__ volatile("csrw fcsr, %1\n\tcsrr %0, fcsr" : "=r"(v) : "r"((ureg)0xfff));
    reportr(T, "fcsr", v);
    __asm__ volatile("csrr %0, frm" : "=r"(v));
    reportr(T, "frm", v);
    __asm__ volatile("csrr %0, fflags" : "=r"(v));
    reportr(T, "fflags", v);
    __asm__ volatile("fsrmi %0, 2" : "=r"(v));
    reportr(T, "fsrmi", v);
    __asm__ volatile("fsflagsi %0, 5" : "=r"(v));
    reportr(T, "fsflagsi", v);
    __asm__ volatile("frcsr %0" : "=r"(v));
    reportr(T, "frcsr", v);
    __asm__ volatile("csrw fcsr, zero");
    /* The rounding modes QEMU refuses: static 5 and 6; DYN with frm 5-7.
     * Instructions without a rounding mode run whatever frm says. */
    X(".insn r 0x53, 5, 0, ft2, ft0, ft1");
    X(".insn r 0x53, 6, 1, ft2, ft0, ft1");
    X(".insn r 0x43, 5, 0, ft2, ft0, ft1, ft3");
    for (u32 m = 5; m < 8; m++) {
        set_frm(m);
        X("fadd.d ft2, ft0, ft1");
        X("fcvt.w.s t0, ft0");
        X("fsgnj.s ft2, ft0, ft1");
        X("fmin.d ft2, ft0, ft1");
        X("feq.s t0, ft0, ft1");
    }
    set_frm(0);
    /* Reserved encodings: FADD.H/Q formats, FSQRT with rs2, FCVT.S.D's rs2. */
    X(".insn r 0x53, 0, 2, ft2, ft0, ft1");
    X(".insn r 0x53, 0, 0x2c, ft2, ft0, ft1");
    X(".insn r 0x53, 7, 0x20, ft2, ft0, f2");
    X(".insn r 0x53, 0, 0x70, t0, ft0, f1");
#if __riscv_xlen == 32
    X(".insn r 0x53, 0, 0x71, t0, ft0, f0"); /* FMV.X.D: RV64 only */
    X(".insn r 0x53, 7, 0x60, t0, ft0, f2"); /* FCVT.L.S */
#endif
    report(T, "traps", n_traps);
}

/* Singles loaded whole (FLD), boxed or not. */
FOP(fadd_s_rne_d, "fld", "fadd.s ft2, ft0, ft1, rne")
FOP(fsgnj_s_d, "fld", "fsgnj.s ft2, ft0, ft1")
FOP(fsgnjn_s_d, "fld", "fsgnjn.s ft2, ft0, ft1")
FOP(fsgnjx_s_d, "fld", "fsgnjx.s ft2, ft0, ft1")
FOP(fmv_s_d, "fld", "fmv.s ft2, ft0")
FOP(fmin_s_d, "fld", "fmin.s ft2, ft0, ft1")
FOP(fcvt_d_s_d, "fld", "fcvt.d.s ft2, ft0")
IOP(feq_s_d, "fld", "feq.s %0, ft0, ft1")
IOP(fclass_s_d, "fld", "fclass.s %0, ft0")
IOP(fmv_x_w_d, "fld", "fmv.x.w %0, ft0")
IOP(fcvt_w_s_d, "fld", "fcvt.w.s %0, ft0")

/* NaN boxing: a single in a register whose top word is not all ones reads
 * as the canonical NaN, except to FMV.X.W and FSW. */
static void boxing(void) {
    static const u64 un[] = { 0x000000003f800000ull, 0xfffffffe3f800000ull, 0xffffffff3f800000ull,
                              0x7fffffffbf800000ull };
    for (u32 i = 0; i < 4; i++) {
        u64 a = un[i], one = 0xffffffff3f800000ull;
        h = 0;
        fadd_s_rne_d(&a, &one, &one);
        fsgnj_s_d(&a, &one, &one);
        fsgnj_s_d(&one, &a, &one);
        fsgnjn_s_d(&a, &a, &one);
        fsgnjx_s_d(&a, &one, &one);
        fmv_s_d(&a, &a, &one);
        fmin_s_d(&a, &one, &one);
        feq_s_d(&a, &a, &one);
        fclass_s_d(&a, &a, &one);
        fmv_x_w_d(&a, &a, &one);
        fcvt_d_s_d(&a, &a, &one);
        fcvt_w_s_d(&a, &a, &one);
        u32 st = 0;
        __asm__ volatile("fld ft0, 0(%1)\n\tfsw ft0, 0(%0)" ::"r"(&st), "r"(&a) : "memory", "ft0");
        mixh(st);
        report(T, "box", h);
    }
}

/* The compressed loads and stores (C.FLD, C.FSD, C.FLDSP, C.FSDSP; RV32's
 * C.FLW, C.FSW, C.FLWSP, C.FSWSP). */
static void compressed(void) {
    u64 buf[4] = { 0x400921fb54442d18ull, 0x3ff0000000000000ull, 0, 0 };
    u64 out[4] = { 0, 0, 0, 0 };
    __asm__ volatile(".option push\n\t.option rvc\n\t"
                     "mv a4, %0\n\tmv a5, %1\n\t"
                     "c.fld fa0, 0(a4)\n\tc.fld fa1, 8(a4)\n\t"
                     "c.fsd fa1, 0(a5)\n\tc.fsd fa0, 8(a5)\n\t"
                     "addi sp, sp, -32\n\t"
                     "c.fsdsp fa0, 16(sp)\n\tc.fldsp ft5, 16(sp)\n\tfsd ft5, 16(a5)\n\t"
#if __riscv_xlen == 32
                     "c.flw fa2, 4(a4)\n\tc.fsw fa2, 24(a5)\n\t"
                     "c.fswsp fa2, 8(sp)\n\tc.flwsp ft6, 8(sp)\n\tfsw ft6, 28(a5)\n\t"
#endif
                     "addi sp, sp, 32\n\t"
                     ".option pop"
                     :
                     : "r"(buf), "r"(out)
                     : "memory", "a4", "a5", "fa0", "fa1", "fa2", "ft5", "ft6");
    h = 0;
    for (int i = 0; i < 4; i++) mix64(out[i]);
    report(T, "compressed", h);
}

/* Each op once, on a few values: the trace's part. */
static void smoke(void) {
    static const op_t s2[] = { fadd_s_rne, fsub_s_rtz, fmul_s_rdn, fdiv_s_rup, fsqrt_s_rmm, fadd_s_dyn,
                               fmadd_s_rne, fmsub_s_rtz, fnmsub_s_rdn, fnmadd_s_rmm, fmin_s, fmax_s,
                               fsgnj_s, fsgnjn_s, fsgnjx_s, feq_s, flt_s, fle_s, fclass_s, fmv_x_w,
                               fcvt_w_s_rne, fcvt_wu_s_rtz, fcvt_d_s_rne };
    static const op_t d2[] = { fadd_d_rne, fsub_d_rtz, fmul_d_rdn, fdiv_d_rup, fsqrt_d_rmm, fadd_d_dyn,
                               fmadd_d_rne, fmsub_d_rtz, fnmsub_d_rdn, fnmadd_d_rmm, fmin_d, fmax_d,
                               fsgnj_d, fsgnjn_d, fsgnjx_d, feq_d, flt_d, fle_d, fclass_d,
                               fcvt_w_d_rne, fcvt_wu_d_rtz, fcvt_s_d_rup };
    static const op_t i2[] = { fcvt_s_w_rne, fcvt_s_wu_rtz, fcvt_d_w_rne, fcvt_d_wu_rmm, fmv_w_x };
    static const u32 pick[] = { 2, 7, 11, 20, 21, 13 };
    u32 acc = 0;
    for (u32 o = 0; o < sizeof s2 / sizeof s2[0]; o++) {
        h = 0;
        for (u32 p = 0; p < 6; p++) s2[o](&sv[pick[p]], &sv[pick[(p + 1) % 6]], &sc[p % NC]);
        acc ^= h + o;
    }
    report(T, "smoke s", acc);
    acc = 0;
    for (u32 o = 0; o < sizeof d2 / sizeof d2[0]; o++) {
        h = 0;
        for (u32 p = 0; p < 6; p++) d2[o](&dv[pick[p]], &dv[pick[(p + 1) % 6]], &dc[p % NC]);
        acc ^= h + o;
    }
    report(T, "smoke d", acc);
    acc = 0;
    for (u32 o = 0; o < sizeof i2 / sizeof i2[0]; o++) {
        h = 0;
        for (u32 p = 0; p < 6; p++) i2[o](&iv[p], 0, 0);
        acc ^= h + o;
    }
    report(T, "smoke i", acc);
}

int main(void) {
    fs_states();
    set_fs(3);
    __asm__ volatile("csrw fcsr, zero");
    compressed();
    boxing();
    smoke();
    /* Everything, every pair. */
    { static const op_t o[] = RMLIST(fadd_s); rounding("fadd.s", o, all_s, 2); }
    { static const op_t o[] = RMLIST(fsub_s); rounding("fsub.s", o, all_s, 2); }
    { static const op_t o[] = RMLIST(fmul_s); rounding("fmul.s", o, all_s, 2); }
    { static const op_t o[] = RMLIST(fdiv_s); rounding("fdiv.s", o, all_s, 2); }
    { static const op_t o[] = RMLIST(fsqrt_s); rounding("fsqrt.s", o, all_s, 1); }
    { static const op_t o[] = RMLIST(fmadd_s); rounding("fmadd.s", o, all_s, 3); }
    { static const op_t o[] = RMLIST(fmsub_s); rounding("fmsub.s", o, all_s, 3); }
    { static const op_t o[] = RMLIST(fnmsub_s); rounding("fnmsub.s", o, all_s, 3); }
    { static const op_t o[] = RMLIST(fnmadd_s); rounding("fnmadd.s", o, all_s, 3); }
    { static const op_t o[] = RMLIST(fcvt_w_s); rounding("fcvt.w.s", o, all_s, 1); }
    { static const op_t o[] = RMLIST(fcvt_wu_s); rounding("fcvt.wu.s", o, all_s, 1); }
    { static const op_t o[] = RMLIST(fcvt_d_s); rounding("fcvt.d.s", o, all_s, 1); }
    report(T, "fmin.s", all_s(fmin_s, 2));
    report(T, "fmax.s", all_s(fmax_s, 2));
    report(T, "fsgnj.s", all_s(fsgnj_s, 2));
    report(T, "fsgnjn.s", all_s(fsgnjn_s, 2));
    report(T, "fsgnjx.s", all_s(fsgnjx_s, 2));
    report(T, "feq.s", all_s(feq_s, 2));
    report(T, "flt.s", all_s(flt_s, 2));
    report(T, "fle.s", all_s(fle_s, 2));
    report(T, "fclass.s", all_s(fclass_s, 1));
    report(T, "fmv.x.w", all_s(fmv_x_w, 1));
    { static const op_t o[] = RMLIST(fadd_d); rounding("fadd.d", o, all_d, 2); }
    { static const op_t o[] = RMLIST(fsub_d); rounding("fsub.d", o, all_d, 2); }
    { static const op_t o[] = RMLIST(fmul_d); rounding("fmul.d", o, all_d, 2); }
    { static const op_t o[] = RMLIST(fdiv_d); rounding("fdiv.d", o, all_d, 2); }
    { static const op_t o[] = RMLIST(fsqrt_d); rounding("fsqrt.d", o, all_d, 1); }
    { static const op_t o[] = RMLIST(fmadd_d); rounding("fmadd.d", o, all_d, 3); }
    { static const op_t o[] = RMLIST(fmsub_d); rounding("fmsub.d", o, all_d, 3); }
    { static const op_t o[] = RMLIST(fnmsub_d); rounding("fnmsub.d", o, all_d, 3); }
    { static const op_t o[] = RMLIST(fnmadd_d); rounding("fnmadd.d", o, all_d, 3); }
    { static const op_t o[] = RMLIST(fcvt_w_d); rounding("fcvt.w.d", o, all_d, 1); }
    { static const op_t o[] = RMLIST(fcvt_wu_d); rounding("fcvt.wu.d", o, all_d, 1); }
    { static const op_t o[] = RMLIST(fcvt_s_d); rounding("fcvt.s.d", o, all_d, 1); }
    report(T, "fmin.d", all_d(fmin_d, 2));
    report(T, "fmax.d", all_d(fmax_d, 2));
    report(T, "fsgnj.d", all_d(fsgnj_d, 2));
    report(T, "fsgnjn.d", all_d(fsgnjn_d, 2));
    report(T, "fsgnjx.d", all_d(fsgnjx_d, 2));
    report(T, "feq.d", all_d(feq_d, 2));
    report(T, "flt.d", all_d(flt_d, 2));
    report(T, "fle.d", all_d(fle_d, 2));
    report(T, "fclass.d", all_d(fclass_d, 1));
    { static const op_t o[] = RMLIST(fcvt_s_w); rounding_i("fcvt.s.w", o); }
    { static const op_t o[] = RMLIST(fcvt_s_wu); rounding_i("fcvt.s.wu", o); }
    { static const op_t o[] = RMLIST(fcvt_d_w); rounding_i("fcvt.d.w", o); }
    { static const op_t o[] = RMLIST(fcvt_d_wu); rounding_i("fcvt.d.wu", o); }
    report(T, "fmv.w.x", all_i(fmv_w_x));
#if __riscv_xlen == 64
    { static const op_t o[] = RMLIST(fcvt_l_s); rounding("fcvt.l.s", o, all_s, 1); }
    { static const op_t o[] = RMLIST(fcvt_lu_s); rounding("fcvt.lu.s", o, all_s, 1); }
    { static const op_t o[] = RMLIST(fcvt_l_d); rounding("fcvt.l.d", o, all_d, 1); }
    { static const op_t o[] = RMLIST(fcvt_lu_d); rounding("fcvt.lu.d", o, all_d, 1); }
    { static const op_t o[] = RMLIST(fcvt_s_l); rounding_i("fcvt.s.l", o); }
    { static const op_t o[] = RMLIST(fcvt_s_lu); rounding_i("fcvt.s.lu", o); }
    { static const op_t o[] = RMLIST(fcvt_d_l); rounding_i("fcvt.d.l", o); }
    { static const op_t o[] = RMLIST(fcvt_d_lu); rounding_i("fcvt.d.lu", o); }
    report(T, "fmv.x.d", all_d(fmv_x_d, 1));
    report(T, "fmv.d.x", all_i(fmv_d_x));
#endif
    show_status("end");
    return 0;
}
