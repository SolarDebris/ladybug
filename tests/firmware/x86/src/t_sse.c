/* t_sse (X86-4): SSE, SSE2 and SSE3 floating point on qemu64, and MXCSR.
 * (t_sse_int has the integer side, the moves and shuffles, the SSE state
 * and its traps; t_fp the x87.)
 *
 * Each instruction runs over vectors built from edge values -- zeros,
 * ones, denormals, the extremes, infinities, quiet and signalling NaNs with
 * payloads, values that round, the integer limits -- as (destination i,
 * source i) and (i, i + 3), under MXCSR = 0x1f80 (round to nearest, all
 * masked, flags clear). A line per instruction, "t_sse: <insn> <hash>", is
 * the hash of every result and of MXCSR after it (so the exception flags);
 * sse.h's DUMP build prints the elements.
 *
 *   arithmetic     add sub mul div min max sqrt (ps pd ss sd), rcp/rsqrt
 *                  (ps ss), a memory source; cmp{ps,pd,ss,sd} with the 8
 *                  predicates (one line each), comis/ucomis (RFLAGS)
 *   SSE3           addsub, hadd, hsub (ps pd), movsldup movshdup movddup
 *   conversions    cvt{ps2pd,pd2ps,ss2sd,sd2ss,dq2ps,ps2dq,tps2dq,dq2pd,
 *                  pd2dq,tpd2dq}, cvt{si2ss,si2sd} from 32 and 64 bits,
 *                  cvt{,t}{ss,sd}2si to 32 and 64 bits (integer indefinite
 *                  on overflow and NaN)
 *   MXCSR modes    RD RU RZ, DAZ, FTZ, DAZ+FTZ+RZ over the ops they change
 *                  ("t_sse rd: addps ...")
 *   NaNs           every pair of QNaN, SNaN (either sign, payloads) and a
 *                  number through ADDPS (both operand orders), ADDSD/MULSD;
 *                  NaNs through the conversions and SQRTSS
 *   MXCSR          LDMXCSR/STMXCSR, reserved bits, sticky flags, DE vs UE,
 *                  an exact denormal result with UE unmasked
 *   exceptions     unmasked ZE, IE (SNaN), PE (arithmetic and CVT), with
 *                  CR4.OSXMMEXCPT (#XM) and without (#UD), a flag already
 *                  set when its mask is cleared; #GP(0) from an unaligned
 *                  16-byte operand (ADDPS m128, MOVAPS, MOVDQA, MOVNTPS),
 *                  none from scalar and MOVUPS/LDDQU ones
 *
 * qemu64 is not hardware here (an AMD Zen 3 under KVM, the same image,
 * differs on these lines; oracle_x86.py lists the quirks): two NaN
 * operands give the x87's choice, not the first operand; RCPPS/RSQRTPS
 * are exact; MINPS/MAXPS under DAZ return a denormal source unflushed;
 * LDMXCSR (and FXRSTOR) never raise #GP and keep the reserved bits; no
 * unmasked SSE exception traps (#XM or #UD), and the result is written.
 */
#define T "t_sse"
#include "sse.h"

/* ---- inputs ---- */
static const u32 f32e[] = {
    0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x3fc00000, 0x40490fdb, 0x3eaaaaab,
    0x00000001, 0x807fffff, 0x00800000, 0x7f7fffff, 0xff7fffff, 0x7f800000, 0xff800000,
    0x7fc00000, 0x7fa00001, 0xffc00123, 0x4b000001, 0x4f000000, 0xcf000000, 0x4effffff,
    0x5f000000, 0x3f000001, 0x0c800000, 0xdf000000, 0x40200000, 0xc0200000, 0x00400000,
};
static const u64 f64e[] = {
    0x0000000000000000, 0x8000000000000000, 0x3ff0000000000000, 0x3fd5555555555555,
    0x0000000000000001, 0x800fffffffffffff, 0x0010000000000000, 0x7fefffffffffffff,
    0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0x7ff4000000000001,
    0xfff8000000000123, 0x41e0000000000000, 0xc1e0000000100000, 0x43e0000000000000,
    0xc3e0000000000000, 0x4004000000000000, 0xc004000000000000, 0x3ff0000000000001,
    0x7e37e43c8800759c, 0x01a56e1fc2f8f359, 0x47efffffe0000000, 0x3810000000000000,
};
#define NF N(f32e)
#define NV 12           /* vectors of each kind */
static v128 fv[NV], dv[NV], iv[NV];

static void build(void) {
    for (u32 i = 0; i < NV; i++) {
        u32 l[4];
        for (u32 k = 0; k < 4; k++) l[k] = f32e[(i * 2 + k * 7 + (k & 1)) % NF];
        fv[i].lo = l[0] | (u64)l[1] << 32;
        fv[i].hi = l[2] | (u64)l[3] << 32;
        dv[i].lo = f64e[i];
        dv[i].hi = f64e[i + NV];
        iv[i].lo = edge_vals[i * 2 % n_edge_vals];
        iv[i].hi = edge_vals[(i * 2 + 1) % n_edge_vals] ^ (i & 4 ? 0x8000000080000000ul : 0);
    }
}

#define OPS1(x)                                                                  \
    OP(x##ps, #x "ps %%xmm1, %%xmm0") OP(x##pd, #x "pd %%xmm1, %%xmm0")          \
    OP(x##ss, #x "ss %%xmm1, %%xmm0") OP(x##sd, #x "sd %%xmm1, %%xmm0")
OPS1(add) OPS1(sub) OPS1(mul) OPS1(div) OPS1(min) OPS1(max) OPS1(sqrt)
OP(rcpps, "rcpps %%xmm1, %%xmm0") OP(rsqrtps, "rsqrtps %%xmm1, %%xmm0")
OP(rcpss, "rcpss %%xmm1, %%xmm0") OP(rsqrtss, "rsqrtss %%xmm1, %%xmm0")
OPM(addps_m, "addps (%1), %%xmm0") OPM(mulsd_m, "mulsd (%1), %%xmm0")
OPM(sqrtss_m, "sqrtss (%1), %%xmm0") OPM(divpd_m, "divpd (%1), %%xmm0")
#define CMP(x)                                                                   \
    OP(cmp##x##0, "cmp" #x " $0, %%xmm1, %%xmm0") OP(cmp##x##1, "cmp" #x " $1, %%xmm1, %%xmm0") \
    OP(cmp##x##2, "cmp" #x " $2, %%xmm1, %%xmm0") OP(cmp##x##3, "cmp" #x " $3, %%xmm1, %%xmm0") \
    OP(cmp##x##4, "cmp" #x " $4, %%xmm1, %%xmm0") OP(cmp##x##5, "cmp" #x " $5, %%xmm1, %%xmm0") \
    OP(cmp##x##6, "cmp" #x " $6, %%xmm1, %%xmm0") OP(cmp##x##7, "cmp" #x " $7, %%xmm1, %%xmm0")
CMP(ps) CMP(pd) CMP(ss) CMP(sd)
OPF(comiss, "comiss %%xmm1, %%xmm0") OPF(ucomiss, "ucomiss %%xmm1, %%xmm0")
OPF(comisd, "comisd %%xmm1, %%xmm0") OPF(ucomisd, "ucomisd %%xmm1, %%xmm0")
OPF(comisd_hi, "movhlps %%xmm1, %%xmm1\n\tcomisd %%xmm1, %%xmm0")
/* SSE3 */
OP(addsubps, "addsubps %%xmm1, %%xmm0") OP(addsubpd, "addsubpd %%xmm1, %%xmm0")
OP(haddps, "haddps %%xmm1, %%xmm0") OP(haddpd, "haddpd %%xmm1, %%xmm0")
OP(hsubps, "hsubps %%xmm1, %%xmm0") OP(hsubpd, "hsubpd %%xmm1, %%xmm0")
OP(movsldup, "movsldup %%xmm1, %%xmm0") OP(movshdup, "movshdup %%xmm1, %%xmm0")
OP(movddup, "movddup %%xmm1, %%xmm0") OPM(movddup_m, "movddup 8(%1), %%xmm0")
OPM(haddps_m, "haddps (%1), %%xmm0")
/* conversions */
OP(cvtps2pd, "cvtps2pd %%xmm1, %%xmm0") OP(cvtpd2ps, "cvtpd2ps %%xmm1, %%xmm0")
OP(cvtss2sd, "cvtss2sd %%xmm1, %%xmm0") OP(cvtsd2ss, "cvtsd2ss %%xmm1, %%xmm0")
OP(cvtdq2ps, "cvtdq2ps %%xmm1, %%xmm0") OP(cvtps2dq, "cvtps2dq %%xmm1, %%xmm0")
OP(cvttps2dq, "cvttps2dq %%xmm1, %%xmm0") OP(cvtdq2pd, "cvtdq2pd %%xmm1, %%xmm0")
OP(cvtpd2dq, "cvtpd2dq %%xmm1, %%xmm0") OP(cvttpd2dq, "cvttpd2dq %%xmm1, %%xmm0")
OP(cvtsi2ss32, "movd %%xmm1, %%eax\n\tcvtsi2ssl %%eax, %%xmm0")
OP(cvtsi2ss64, "movq %%xmm1, %%rax\n\tcvtsi2ssq %%rax, %%xmm0")
OP(cvtsi2sd32, "movd %%xmm1, %%eax\n\tcvtsi2sdl %%eax, %%xmm0")
OP(cvtsi2sd64, "movq %%xmm1, %%rax\n\tcvtsi2sdq %%rax, %%xmm0")
OPM(cvtsi2sd64_m, "cvtsi2sdq 8(%1), %%xmm0")
OPG(cvtss2si32, "cvtss2si %%xmm1, %%eax") OPG(cvtss2si64, "cvtss2si %%xmm1, %%rax")
OPG(cvttss2si32, "cvttss2si %%xmm1, %%eax") OPG(cvttss2si64, "cvttss2si %%xmm1, %%rax")
OPG(cvtsd2si32, "cvtsd2si %%xmm1, %%eax") OPG(cvtsd2si64, "cvtsd2si %%xmm1, %%rax")
OPG(cvttsd2si32, "cvttsd2si %%xmm1, %%eax") OPG(cvttsd2si64, "cvttsd2si %%xmm1, %%rax")
OPG(cvttsd2si64_hi, "movhlps %%xmm1, %%xmm1\n\tcvttsd2si %%xmm1, %%rax")

#define CMPE(x) { #x "0", x##0, 0 }, { #x "1", x##1, 1 }, { #x "2", x##2, 1 }, { #x "3", x##3, 1 }, \
                { #x "4", x##4, 1 }, { #x "5", x##5, 1 }, { #x "6", x##6, 1 }, { #x "7", x##7, 1 }
static const struct ent fp_ops[] = {
    E(addps), E(addpd), E(addss), E(addsd), E(subps), E(subpd), E(subss), E(subsd),
    E(mulps), E(mulpd), E(mulss), E(mulsd), E(divps), E(divpd), E(divss), E(divsd),
    E(minps), E(minpd), E(minss), E(minsd), E(maxps), E(maxpd), E(maxss), E(maxsd),
    E(sqrtps), E(sqrtpd), E(sqrtss), E(sqrtsd), E(rcpps), E(rsqrtps), E(rcpss), E(rsqrtss),
    E(addps_m), E(sqrtss_m), CMPE(cmpps), CMPE(cmpss), E(comiss), E(ucomiss),
    E(addsubps), E(haddps), E(hsubps), E1(movsldup), E1(movshdup), E(haddps_m),
    E1(cvtps2pd), E1(cvtss2sd), E1(cvtps2dq), E1(cvttps2dq),
    E1(cvtss2si32), E1(cvtss2si64), E1(cvttss2si32), E1(cvttss2si64),
};
static const struct ent dp_ops[] = {
    E(mulsd_m), E(divpd_m), CMPE(cmppd), CMPE(cmpsd), E(comisd), E(ucomisd), E(comisd_hi),
    E(addsubpd), E(haddpd), E(hsubpd), E1(movddup), E1(movddup_m), E1(cvtpd2ps),
    E1(cvtsd2ss), E1(cvtpd2dq), E1(cvttpd2dq), E1(cvtsd2si32), E1(cvtsd2si64),
    E1(cvttsd2si32), E1(cvttsd2si64), E1(cvttsd2si64_hi),
};
static const struct ent int_ops[] = {
    E1(cvtdq2ps), E1(cvtdq2pd), E1(cvtsi2ss32), E1(cvtsi2ss64), E1(cvtsi2sd32), E1(cvtsi2sd64),
    E1(cvtsi2sd64_m),
};
/* Under the other rounding modes, DAZ and FTZ: the ops whose results they
 * change, (i, i + 1) only. */
static const struct { opfn f; const char *n; const v128 *in; } mode_ops[] = {
    { addps, "addps", fv }, { mulsd, "mulsd", dv }, { divps, "divps", fv }, { sqrtsd, "sqrtsd", dv },
    { cvtps2dq, "cvtps2dq", fv }, { cvtpd2dq, "cvtpd2dq", dv }, { cvtpd2ps, "cvtpd2ps", dv },
    { cvtsd2si64, "cvtsd2si64", dv }, { cvtsi2ss64, "cvtsi2ss64", iv }, { minps, "minps", fv },
    { cmpsd1, "cmpsd1", dv },
};
static const struct { const char *n; u32 mx; } modes[] = {
    { T " rd", MX_RD }, { T " ru", MX_RU }, { T " rz", MX_RZ }, { T " daz", MX_RN | MX_DAZ },
    { T " ftz", MX_RN | MX_FTZ }, { T " dazftzrz", MX_RZ | MX_DAZ | MX_FTZ },
};

/* NaN operands, every pair, one line each: which NaN comes back. */
static const u32 nan32[] = { 0x7fc00000, 0xffc00123, 0x7fa00001, 0xff800abc, 0x3f800000 };
static const u64 nan64[] = { 0x7ff8000000000000, 0xfff8000000000123, 0x7ff4000000000001,
                             0xfff0000000000abc, 0x3ff0000000000000 };
static void nan_tests(void) {
    u64 hd = 0;
    for (u32 i = 0; i < N(nan32); i++)
        for (u32 j = 0; j < N(nan32); j++) {
            v128 d = { nan32[i] | (u64)nan32[j] << 32, nan64[i] }, s = { nan32[j] | (u64)nan32[i] << 32, nan64[j] };
            v128 e = d;
            ldmxcsr(MX_RN);
            addps(&d, &s);              /* lanes 0 and 1: (i, j) and (j, i) */
            addsd(&e, &s);
            v128 f = { nan64[i], 0 }, g = { nan64[j], 0 };
            mulsd(&f, &g);
            report(T " nan", "addps", d.lo);
            hd = hstep(hstep(hd, e.lo), f.lo ^ (u64)stmxcsr() << 48);
        }
    report(T " nan", "addsd/mulsd", hd);
    for (u32 i = 0; i < N(nan32); i++) {        /* conversions and sqrt of NaNs */
        v128 d = { 0, 0 }, s = { nan32[i] | (u64)nan32[(i + 1) % N(nan32)] << 32, nan64[i] };
        ldmxcsr(MX_RN);
        cvtps2pd(&d, &s);
        report(T " nan", "cvtps2pd", d.lo);
        d.lo = d.hi = 0;
        s.lo = nan64[i];
        cvtsd2ss(&d, &s);
        report(T " nan", "cvtsd2ss", d.lo);
        d.lo = d.hi = 0;
        s.lo = nan32[i];
        sqrtss(&d, &s);
        report(T " nan", "sqrtss", d.lo | (u64)stmxcsr() << 32);
    }
}

/* ---- MXCSR ---- */
static void mxcsr_tests(void) {
    report(T, "mxcsr_reset", stmxcsr());
    ldmxcsr(0xffff);
    report(T, "mxcsr_ffff", stmxcsr());
    ldmxcsr(0x1f80 | 0x3f);
    report(T, "mxcsr_flags", stmxcsr());
    u32 bad = 0x11f80;
    __asm__ volatile(AT("ldmxcsr %0") :: "m"(bad) : "r11", "memory");
    report(T, "ldmxcsr_rsvd", take());
    report(T, "mxcsr_after_gp", stmxcsr());
    bad = 0x80001f80u;
    __asm__ volatile(AT("ldmxcsr %0") :: "m"(bad) : "r11", "memory");
    report(T, "ldmxcsr_rsvd31", take());
    /* flags are sticky: two ops, the second inexact only */
    v128 a = { 0x3f800000, 0 }, z = { 0, 0 }, th = { 0x40400000, 0 };
    ldmxcsr(MX_RN);
    __asm__ volatile("movdqa %0, %%xmm0\n\tdivss %1, %%xmm0\n\tmovdqa %0, %%xmm0\n\tdivss %2, %%xmm0"
                     :: "m"(a), "m"(z), "m"(th));
    report(T, "sticky", stmxcsr());
    /* the flags of a denormal operand (DE) vs. a denormal result (UE|PE) */
    v128 dn = { 0x00000001, 0 }, sm = { 0x00800000, 0 };
    ldmxcsr(MX_RN);
    __asm__ volatile("movdqa %0, %%xmm0\n\taddss %0, %%xmm0" :: "m"(dn));
    report(T, "flags_de", stmxcsr());
    ldmxcsr(MX_RN);
    __asm__ volatile("movdqa %0, %%xmm0\n\tdivss %1, %%xmm0" :: "m"(sm), "m"(th));
    report(T, "flags_ue", stmxcsr());
    v128 half = { 0x3f000000, 0 };
    ldmxcsr(MX_RN);
    __asm__ volatile("movdqa %0, %%xmm0\n\tmulss %1, %%xmm0\n\tmovd %%xmm0, %%eax\n\tmov %%rax, %2"
                     :: "m"(sm), "m"(half), "m"(a) : "rax", "memory");
    report(T, "exact_denorm", ((u64)stmxcsr() << 32) | a.lo);
    ldmxcsr(MX_RN & ~0x800u);  /* UM unmasked: an exact denormal result raises UE */
    __asm__ volatile(AT("movdqa %0, %%xmm0\n\tmulss %1, %%xmm0") :: "m"(sm), "m"(half) : "r11", "memory");
    report(T, "exact_denorm_um", ((u64)stmxcsr() << 32) | take());
    ldmxcsr(MX_RN);
}

/* ---- traps ---- */
static void xm_tests(void) {
    v128 one = { 0x3f8000003f800000ul, 0x3f8000003f800000ul }, z = { 0, 0 };
    static u8 buf[64] __attribute__((aligned(16)));
    /* unaligned 16-byte operands: #GP(0) */
    __asm__ volatile(AT("addps 4(%0), %%xmm0") :: "r"(buf) : "r11", "memory");
    report(T, "addps_unaligned", take());
    __asm__ volatile(AT("movaps 8(%0), %%xmm0") :: "r"(buf) : "r11", "memory");
    report(T, "movaps_unaligned", take());
    __asm__ volatile(AT("movdqa %%xmm0, 1(%0)") :: "r"(buf) : "r11", "memory");
    report(T, "movdqa_st_unaligned", take());
    __asm__ volatile(AT("movntps %%xmm0, 8(%0)") :: "r"(buf) : "r11", "memory");
    report(T, "movntps_unaligned", take());
    __asm__ volatile(AT("addss 1(%0), %%xmm0\n\taddsd 3(%0), %%xmm0\n\tmovups 5(%0), %%xmm1\n\tlddqu 9(%0), %%xmm1")
                     :: "r"(buf) : "r11", "memory");
    report(T, "scalar_unaligned_ok", take());

    /* unmasked exceptions: ZE unmasked, 1/0 -- #XM with OSXMMEXCPT, #UD without */
    ldmxcsr(MX_RN & ~0x200u);
    __asm__ volatile("movdqa %0, %%xmm0\n\t" AT("divps %1, %%xmm0") "\n\tmovdqa %%xmm0, %0"
                     : "+m"(one) : "m"(z) : "r11", "memory");
    report(T, "xm_zero", take());
    report(T, "xm_zero_mxcsr", stmxcsr());
    report(T, "xm_zero_dst", one.lo);
    one.lo = one.hi = 0x3f8000003f800000ul;
    ldmxcsr(MX_RN & ~0x200u);
    write_cr4(read_cr4() & ~CR4_OSXMMEXCPT);
    __asm__ volatile("movdqa %0, %%xmm0\n\t" AT("divss %1, %%xmm0") :: "m"(one), "m"(z) : "r11", "memory");
    write_cr4(read_cr4() | CR4_OSXMMEXCPT);
    report(T, "xm_noosxmm", take());
    report(T, "xm_noosxmm_mxcsr", stmxcsr());
    /* a flag already set with its mask then cleared: LDMXCSR does not trap,
     * the next SSE op that raises nothing new does not either */
    ldmxcsr((MX_RN & ~0x80u) | 0x01);
    __asm__ volatile(AT("addps %%xmm1, %%xmm1") ::: "r11", "memory");
    report(T, "xm_pending", take());
    v128 sn = { 0x7fa000007fa00000ul, 0 };
    ldmxcsr(MX_RN & ~0x80u);       /* IM unmasked: an SNaN operand */
    __asm__ volatile("movdqa %0, %%xmm0\n\t" AT("addss %%xmm0, %%xmm0") :: "m"(sn) : "r11", "memory");
    report(T, "xm_snan", take());
    ldmxcsr(MX_RN & ~0x1000u);     /* PE unmasked: 1/3 */
    v128 o = { 0x3f800000, 0 }, th = { 0x40400000, 0 };
    __asm__ volatile("movdqa %0, %%xmm0\n\t" AT("divss %1, %%xmm0") :: "m"(o), "m"(th) : "r11", "memory");
    report(T, "xm_pe", take());
    ldmxcsr(MX_RN & ~0x1000u);
    __asm__ volatile("movdqa %0, %%xmm0\n\t" AT("cvtsd2si %%xmm0, %%eax") :: "m"(th) : "rax", "r11", "memory");
    report(T, "xm_cvt_pe", take());
    ldmxcsr(MX_RN);
}

int main(void) {
    trap_init();
    sse_on();
    build();
    mxcsr_tests();
    COUNT_AT("fp");
    table(T, fp_ops, N(fp_ops), fv, NV);
    COUNT_AT("dp");
    table(T, dp_ops, N(dp_ops), dv, NV);
    COUNT_AT("int");
    table(T, int_ops, N(int_ops), iv, NV);
    COUNT_AT("modes");
    for (u32 m = 0; m < N(modes); m++)
        for (u32 i = 0; i < N(mode_ops); i++)
            report(modes[m].n, mode_ops[i].n, run_n(mode_ops[i].f, mode_ops[i].in, NV, modes[m].mx, 1));
    COUNT_AT("nan");
    nan_tests();
    COUNT_AT("xm");
    xm_tests();
    COUNT_AT("end");
    ldmxcsr(MX_RN);
    return 0;
}
