/* t_sse_int (X86-4): SSE2's integer instructions, the moves, shuffles and
 * logic ops, the SSE state (FXSAVE/FXRSTOR) and SSE's traps on qemu64,
 * which has SSE SSE2 SSE3 and nothing later. (t_sse has the floating
 * point and MXCSR.) The runner and the line format are t_sse's (sse.h):
 * a line per instruction hashing its results over vectors of the integer
 * edge values (or t_sse's floats, for the FP moves).
 *
 *   integer        padd/psub b w d q and the saturating forms, pmullw
 *                  pmulhw pmulhuw pmuludq pmaddwd, pavg, pmin/pmax, psadbw,
 *                  pcmpeq/pcmpgt, pand pandn por pxor, packsswb packssdw
 *                  packuswb, punpck*, pshufd pshuflw pshufhw, a memory
 *                  source; shifts (one line per op: by a register count
 *                  masked to 0..63, by the raw register, mostly huge, by
 *                  immediates 1 7 15 31 33 64 255), by memory, pslldq/psrldq
 *   moves          movss movsd (the register merge, the zeroing load, the
 *                  store), movhlps movlhps movhps movlps movhpd movlpd,
 *                  movd/movq both ways, movq xmm (zeroes the top), movups
 *                  movdqu lddqu unaligned, maskmovdqu, the movnt* stores,
 *                  fences, prefetches, clflush, pause, pextrw pinsrw
 *   shuffles       unpck{l,h}{ps,pd}, shufps shufpd, movmsk{ps,pd}, pmovmskb
 *   logic          and andn or xor (ps pd)
 *   state          FXSAVE over a prefilled area (hashed whole, its header
 *                  words printed), FXSAVE64, FXRSTOR's round trip of the
 *                  XMM registers, MXCSR and the x87 state, the abridged tag
 *                  word, FXRSTOR with a reserved MXCSR bit, an unaligned
 *                  area (#GP(0)), and both with CR4.OSFXSR clear
 *   traps          #NM from SSE, FXSAVE and LDMXCSR under CR0.TS (the
 *                  handler clears TS and the instruction runs again), with
 *                  MP clear too; CR0.EM (#UD, or #NM when TS is set too:
 *                  QEMU's order); CR4.OSFXSR clear (#UD; fences and
 *                  prefetches still run); and #UD for what qemu64 lacks --
 *                  SSSE3, SSE4.1, SSE4.2, POPCNT, AVX, SSE4a, MONITOR,
 *                  MOVBE, XGETBV -- LOCK on an SSE op, an F3 that makes no
 *                  instruction, and the MMX CVTPI2PS
 *
 * qemu64 is not hardware here (oracle_x86.py lists the quirks): FXSAVE
 * leaves FOP, the bytes past each 80-bit register and the reserved area
 * unwritten and writes MXCSR_MASK 0000ffff; with CR4.OSFXSR clear it
 * neither saves nor loads MXCSR (nor the XMM registers); FXRSTOR never
 * raises #GP for MXCSR; CR0.EM with TS is #NM; and under KVM the image's
 * SSSE3-and-later instructions run (the CPUID only hides them).
 */
#define T "t_sse_int"
#include "sse.h"

static const u32 f32e[] = {
    0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x00000001, 0x807fffff, 0x7f800000,
    0xff800000, 0x7fc00000, 0x7fa00001, 0xffc00123, 0x4b000001, 0x40490fdb, 0xdf000000,
};
#define NV 11
static v128 fv[NV], iv[NV];

static void build(void) {
    for (u32 i = 0; i < NV; i++) {
        iv[i].lo = edge_vals[i];
        iv[i].hi = edge_vals[i + NV] ^ (i & 4 ? 0x8000800080008000ul : 0);
        fv[i].lo = f32e[i] | (u64)f32e[(i + 5) % N(f32e)] << 32;
        fv[i].hi = f32e[(i + 9) % N(f32e)] | (u64)f32e[(i + 3) % N(f32e)] << 32;
    }
}

/* logic */
OP(andps, "andps %%xmm1, %%xmm0") OP(andnps, "andnps %%xmm1, %%xmm0")
OP(orps, "orps %%xmm1, %%xmm0") OP(xorps, "xorps %%xmm1, %%xmm0")
OP(andpd, "andpd %%xmm1, %%xmm0") OP(andnpd, "andnpd %%xmm1, %%xmm0")
OP(orpd, "orpd %%xmm1, %%xmm0") OP(xorpd, "xorpd %%xmm1, %%xmm0")
/* moves and shuffles */
OP(movss, "movss %%xmm1, %%xmm0") OP(movsd, "movsd %%xmm1, %%xmm0")
OPM(movss_m, "movss 4(%1), %%xmm0") OPM(movsd_m, "movsd 8(%1), %%xmm0")
OPM(movss_st, "movss %%xmm0, 4(%1)\n\tmovups (%1), %%xmm0")
OP(movhlps, "movhlps %%xmm1, %%xmm0") OP(movlhps, "movlhps %%xmm1, %%xmm0")
OPM(movhps, "movhps (%1), %%xmm0") OPM(movlps, "movlps 8(%1), %%xmm0")
OPM(movhpd, "movhpd (%1), %%xmm0") OPM(movlpd, "movlpd 8(%1), %%xmm0")
OPM(movhps_st, "movhps %%xmm0, 4(%1)\n\tmovupd (%1), %%xmm0")
OP(unpcklps, "unpcklps %%xmm1, %%xmm0") OP(unpckhps, "unpckhps %%xmm1, %%xmm0")
OP(unpcklpd, "unpcklpd %%xmm1, %%xmm0") OP(unpckhpd, "unpckhpd %%xmm1, %%xmm0")
OP(shufps_1b, "shufps $0x1b, %%xmm1, %%xmm0") OP(shufps_e4, "shufps $0xe4, %%xmm1, %%xmm0")
OP(shufps_93, "shufps $0x93, %%xmm1, %%xmm0") OP(shufpd_1, "shufpd $1, %%xmm1, %%xmm0")
OP(shufpd_2, "shufpd $2, %%xmm1, %%xmm0") OPM(shufps_m, "shufps $0x4e, (%1), %%xmm0")
OPG(movmskps, "movmskps %%xmm1, %%eax") OPG(movmskpd, "movmskpd %%xmm1, %%rax")
OPG(pmovmskb, "pmovmskb %%xmm1, %%eax")
OPG(movd_to, "movd %%xmm1, %%eax") OPG(movq_to, "movq %%xmm1, %%rax")
OP(movd_from, "movq %%xmm1, %%rax\n\tmovd %%eax, %%xmm0")
OP(movq_from, "movq %%xmm1, %%rax\n\tmovq %%rax, %%xmm0")
OP(movq_xx, "movq %%xmm1, %%xmm0")
OPM(movq_m, "movq 8(%1), %%xmm0") OPM(movd_m, "movd 4(%1), %%xmm0")
OPM(movups_u, "movups 4(%1), %%xmm0") OPM(movdqu_u, "movdqu 3(%1), %%xmm0")
OPM(lddqu_u, "lddqu 7(%1), %%xmm0")
OPG(pextrw0, "pextrw $0, %%xmm1, %%eax") OPG(pextrw5, "pextrw $5, %%xmm1, %%eax")
OPG(pextrw_15, "pextrw $15, %%xmm1, %%eax")
OP(pinsrw2, "movq %%xmm1, %%rax\n\tpinsrw $2, %%eax, %%xmm0")
OP(pinsrw7, "movq %%xmm1, %%rax\n\tpinsrw $15, %%eax, %%xmm0")
OPM(pinsrw_m, "pinsrw $6, 2(%1), %%xmm0")
/* integer */
#define IOP(x) OP(x, #x " %%xmm1, %%xmm0")
IOP(paddb) IOP(paddw) IOP(paddd) IOP(paddq) IOP(psubb) IOP(psubw) IOP(psubd) IOP(psubq)
IOP(paddsb) IOP(paddsw) IOP(paddusb) IOP(paddusw) IOP(psubsb) IOP(psubsw) IOP(psubusb) IOP(psubusw)
IOP(pmullw) IOP(pmulhw) IOP(pmulhuw) IOP(pmuludq) IOP(pmaddwd) IOP(pavgb) IOP(pavgw)
IOP(pminub) IOP(pmaxub) IOP(pminsw) IOP(pmaxsw) IOP(psadbw)
IOP(pcmpeqb) IOP(pcmpeqw) IOP(pcmpeqd) IOP(pcmpgtb) IOP(pcmpgtw) IOP(pcmpgtd)
IOP(pand) IOP(pandn) IOP(por) IOP(pxor)
IOP(packsswb) IOP(packssdw) IOP(packuswb)
IOP(punpcklbw) IOP(punpcklwd) IOP(punpckldq) IOP(punpcklqdq)
IOP(punpckhbw) IOP(punpckhwd) IOP(punpckhdq) IOP(punpckhqdq)
OP(pshufd_1b, "pshufd $0x1b, %%xmm1, %%xmm0") OP(pshufd_c3, "pshufd $0xc3, %%xmm1, %%xmm0")
OP(pshuflw_72, "pshuflw $0x72, %%xmm1, %%xmm0") OP(pshufhw_8d, "pshufhw $0x8d, %%xmm1, %%xmm0")
OPM(pshufd_m, "pshufd $0x39, (%1), %%xmm0") OPM(paddw_m, "paddw (%1), %%xmm0")
/* shifts: by xmm1's low quadword masked to a small count (and by the raw
 * value, mostly huge), and by immediates on and past the width */
#define SH(x)                                                                    \
    OP(x, "pand cnt_mask(%%rip), %%xmm1\n\t" #x " %%xmm1, %%xmm0")             \
    OP(x##_raw, #x " %%xmm1, %%xmm0")                                            \
    OP(x##_i1, #x " $1, %%xmm0") OP(x##_i7, #x " $7, %%xmm0")                    \
    OP(x##_i15, #x " $15, %%xmm0") OP(x##_i31, #x " $31, %%xmm0")                \
    OP(x##_i33, #x " $33, %%xmm0") OP(x##_i64, #x " $64, %%xmm0")                \
    OP(x##_i255, #x " $255, %%xmm0")
static const v128 cnt_mask __attribute__((used)) = { 0x3f, 0 };
SH(psllw) SH(pslld) SH(psllq) SH(psrlw) SH(psrld) SH(psrlq) SH(psraw) SH(psrad)
OPM(psllq_m, "psllq (%1), %%xmm0")
OP(pslldq_3, "pslldq $3, %%xmm0") OP(pslldq_15, "pslldq $15, %%xmm0") OP(pslldq_16, "pslldq $16, %%xmm0")
OP(psrldq_5, "psrldq $5, %%xmm0") OP(psrldq_8, "psrldq $8, %%xmm0") OP(psrldq_200, "psrldq $200, %%xmm0")
/* maskmovdqu: bytes of xmm0 to [rdi] where xmm1's byte has its top bit */
static void maskmov(v128 *d, const v128 *s) {
    static v128 buf;
    buf.lo = 0x1111111111111111ul;
    buf.hi = 0x2222222222222222ul;
    __asm__ volatile("movdqa %1, %%xmm0\n\tmovdqa %2, %%xmm1\n\tmaskmovdqu %%xmm1, %%xmm0\n\tsfence"
                     :: "D"(&buf), "m"(*d), "m"(*s) : "memory");
    *d = buf;
}
/* the non-temporal stores, fences, prefetches, clflush, pause */
static void nt(v128 *d, const v128 *s) {
    static v128 buf[3];
    __asm__ volatile("movdqa (%1), %%xmm0\n\tmovntdq %%xmm0, (%0)\n\tmovntps %%xmm0, 16(%0)\n\t"
                     "movntpd %%xmm0, 32(%0)\n\tmov 8(%2), %%rax\n\tmovnti %%rax, (%0)\n\tmovnti %%eax, 28(%0)\n\t"
                     "mfence\n\tlfence\n\tsfence\n\tprefetchnta (%0)\n\tprefetcht0 16(%0)\n\t"
                     "prefetcht1 32(%0)\n\tprefetcht2 (%1)\n\tclflush (%0)\n\tpause"
                     :: "r"(buf), "r"(d), "r"(s) : "rax", "memory");
    d->lo = buf[0].lo ^ buf[1].hi;
    d->hi = buf[0].hi + buf[2].lo + buf[2].hi * 3 + buf[1].lo * 5;
}

static const struct ent fp_ops[] = {
    E(andps), E(andnps), E(orps), E(xorps), E(andpd), E(andnpd), E(orpd), E(xorpd),
    E(movss), E(movss_m), E(movss_st), E(movsd), E(movsd_m), E(movhlps), E(movlhps),
    E(movhps), E(movlps), E(movhpd), E(movlpd), E(movhps_st), E(unpcklps), E(unpckhps),
    E(unpcklpd), E(unpckhpd), E(shufps_1b), E(shufps_e4), E(shufps_93), E(shufps_m),
    E(shufpd_1), E(shufpd_2), E1(movmskps), E1(movmskpd), E(movups_u),
};
static const struct ent int_ops[] = {
    E1(pmovmskb), E1(movd_to), E1(movq_to), E(movd_from), E(movq_from), E(movq_xx), E(movq_m),
    E(movd_m), E(movdqu_u), E(lddqu_u), E1(pextrw0), E1(pextrw5), E1(pextrw_15), E(pinsrw2),
    E(pinsrw7), E(pinsrw_m),
    E(paddb), E(paddw), E(paddd), E(paddq), E(psubb), E(psubw), E(psubd), E(psubq),
    E(paddsb), E(paddsw), E(paddusb), E(paddusw), E(psubsb), E(psubsw), E(psubusb), E(psubusw),
    E(pmullw), E(pmulhw), E(pmulhuw), E(pmuludq), E(pmaddwd), E(pavgb), E(pavgw),
    E(pminub), E(pmaxub), E(pminsw), E(pmaxsw), E(psadbw),
    E(pcmpeqb), E(pcmpeqw), E(pcmpeqd), E(pcmpgtb), E(pcmpgtw), E(pcmpgtd),
    E(pand), E(pandn), E(por), E(pxor), E(packsswb), E(packssdw), E(packuswb),
    E(punpcklbw), E(punpcklwd), E(punpckldq), E(punpcklqdq),
    E(punpckhbw), E(punpckhwd), E(punpckhdq), E(punpckhqdq),
    E1(pshufd_1b), E1(pshufd_c3), E1(pshuflw_72), E1(pshufhw_8d), E1(pshufd_m), E(paddw_m),
#define SHE(x) E(x), F1(x##_raw), F1(x##_i1), F1(x##_i7), F1(x##_i15), F1(x##_i31), F1(x##_i33), \
               F1(x##_i64), F1(x##_i255)
    SHE(psllw), SHE(pslld), SHE(psllq), SHE(psrlw), SHE(psrld), SHE(psrlq), SHE(psraw), SHE(psrad),
    E(psllq_m), E1(pslldq_3), F1(pslldq_15), F1(pslldq_16), E1(psrldq_5), F1(psrldq_8), F1(psrldq_200),
    E(maskmov), E1(nt),
};

/* ---- traps ---- */
static void trap_tests(void) {
    /* #NM: CR0.TS; the handler clears TS and the instruction runs again */
    u64 cr0 = read_cr0();
    nm_retry = 1;
    v128 r = { 0x4000000040000000ul, 0 };
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("movdqa %0, %%xmm2\n\taddps %%xmm2, %%xmm2") "\n\tmovdqa %%xmm2, %0"
                     : "+m"(r) :: "r11", "memory");
    report(T, "nm_addps", take());
    report(T, "nm_addps_res", r.lo);
    report(T, "nm_cr0", read_cr0());
    static u8 fx[512] __attribute__((aligned(16)));
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("fxsave %0") : "=m"(fx) :: "r11", "memory");
    report(T, "nm_fxsave", take());
    write_cr0(cr0 | CR0_TS);
    u32 m = MX_RN;
    __asm__ volatile(AT("ldmxcsr %0") :: "m"(m) : "r11", "memory");
    report(T, "nm_ldmxcsr", take());
    write_cr0(cr0 | CR0_TS);
    __asm__ volatile(AT("movd %%eax, %%xmm3") ::: "r11", "memory");
    report(T, "nm_movd", take());
    /* TS with MP clear: SSE still #NM */
    write_cr0((cr0 | CR0_TS) & ~CR0_MP);
    __asm__ volatile(AT("pxor %%xmm3, %%xmm3") ::: "r11", "memory");
    report(T, "nm_nomp", take());
    write_cr0(cr0);
    nm_retry = 0;
    /* CR0.EM: SSE is #UD (EM before TS: both set is #UD) */
    write_cr0(cr0 | CR0_EM | CR0_TS);
    __asm__ volatile(AT("addps %%xmm2, %%xmm2") ::: "r11", "memory");
    report(T, "em_addps", take());
    __asm__ volatile(AT("fxsave %0") : "=m"(fx) :: "r11", "memory");
    report(T, "em_fxsave", take());
    __asm__ volatile(AT("ldmxcsr %0") :: "m"(m) : "r11", "memory");
    report(T, "em_ldmxcsr", take());
    write_cr0(cr0 | CR0_EM);
    __asm__ volatile(AT("addps %%xmm2, %%xmm2") ::: "r11", "memory");
    report(T, "em_only_addps", take());
    __asm__ volatile(AT("sfence\n\tprefetcht0 (%%rsp)") ::: "r11", "memory");
    report(T, "em_only_fences", take());
    write_cr0(cr0);
    /* CR4.OSFXSR clear: SSE is #UD; FXSAVE/FXRSTOR still run */
    u64 cr4 = read_cr4();
    write_cr4(cr4 & ~CR4_OSFXSR);
    __asm__ volatile(AT("addps %%xmm2, %%xmm2") ::: "r11", "memory");
    report(T, "noosfxsr_addps", take());
    __asm__ volatile(AT("paddb %%xmm2, %%xmm2") ::: "r11", "memory");
    report(T, "noosfxsr_paddb", take());
    __asm__ volatile(AT("ldmxcsr %0") :: "m"(m) : "r11", "memory");
    report(T, "noosfxsr_ldmxcsr", take());
    __asm__ volatile(AT("stmxcsr %0") : "=m"(m) :: "r11", "memory");
    report(T, "noosfxsr_stmxcsr", take());
    __asm__ volatile(AT("movd %%xmm2, %%eax") ::: "rax", "r11", "memory");
    report(T, "noosfxsr_movd", take());
    __asm__ volatile(AT("sfence\n\tlfence\n\tmfence\n\tprefetcht0 (%%rsp)\n\tpause") ::: "r11", "memory");
    report(T, "noosfxsr_fences", take());
    write_cr4(cr4);

    /* what qemu64 lacks: #UD */
    __asm__ volatile(AT("pshufb %%xmm1, %%xmm0") ::: "r11", "memory");          /* SSSE3 */
    report(T, "ud_ssse3_pshufb", take());
    __asm__ volatile(AT("pabsd %%xmm1, %%xmm0") ::: "r11", "memory");           /* SSSE3 */
    report(T, "ud_ssse3_pabsd", take());
    __asm__ volatile(AT("pblendw $3, %%xmm1, %%xmm0") ::: "r11", "memory");     /* SSE4.1 */
    report(T, "ud_sse41_pblendw", take());
    __asm__ volatile(AT("pmulld %%xmm1, %%xmm0") ::: "r11", "memory");          /* SSE4.1 */
    report(T, "ud_sse41_pmulld", take());
    __asm__ volatile(AT("roundsd $1, %%xmm1, %%xmm0") ::: "r11", "memory");     /* SSE4.1 */
    report(T, "ud_sse41_roundsd", take());
    __asm__ volatile(AT("pcmpgtq %%xmm1, %%xmm0") ::: "r11", "memory");         /* SSE4.2 */
    report(T, "ud_sse42_pcmpgtq", take());
    __asm__ volatile(AT("crc32b %%al, %%eax") ::: "rax", "r11", "memory");              /* SSE4.2 */
    report(T, "ud_sse42_crc32", take());
    u64 pc = 0x1234;
    __asm__ volatile(AT("popcnt %0, %0") : "+r"(pc) :: "r11", "memory", "cc");          /* POPCNT */
    report(T, "ud_popcnt", take());
    report(T, "ud_popcnt_dst", pc);
    __asm__ volatile(AT("vaddps %%xmm1, %%xmm0, %%xmm0") ::: "r11", "memory");  /* AVX */
    report(T, "ud_avx", take());
    __asm__ volatile(AT("extrq $4, $8, %%xmm0") ::: "r11", "memory");          /* SSE4a */
    report(T, "ud_sse4a_extrq", take());
    __asm__ volatile("xor %%ecx, %%ecx\n\txor %%edx, %%edx\n\tlea (%%rsp), %%rax\n\t" AT("monitor")
                     ::: "rax", "rcx", "rdx", "r11", "memory");                         /* MONITOR */
    report(T, "ud_monitor", take());
    __asm__ volatile(AT("movbe (%%rsp), %%eax") ::: "rax", "r11", "memory");          /* MOVBE */
    report(T, "ud_movbe", take());
    __asm__ volatile(AT("xgetbv") ::: "rax", "rdx", "r11", "memory");                 /* no XSAVE */
    report(T, "ud_xgetbv", take());
    __asm__ volatile(AT(".byte 0xf0, 0x0f, 0x58, 0xc1") ::: "r11", "memory");          /* LOCK addps */
    report(T, "ud_lock_addps", take());
    /* a 66/F2/F3 that makes no instruction: F3 0F 14 (unpcklps has no F3 form) */
    __asm__ volatile(AT(".byte 0xf3, 0x0f, 0x14, 0xc1") ::: "r11", "memory");
    report(T, "f3_unpcklps", take());
    /* CVTPI2PS and friends are MMX: they run (and switch the x87 to MMX mode) */
    __asm__ volatile(AT("cvtpi2ps %%mm0, %%xmm0\n\temms") ::: "r11", "memory");
    report(T, "cvtpi2ps", take());
}

/* ---- FXSAVE / FXRSTOR ---- */
static u8 fxa[512 + 64] __attribute__((aligned(64)));
static u64 hash_area(const u8 *p, u32 n) {
    u64 h = 0;
    for (u32 i = 0; i < n; i += 8) h = hstep(h, *(const u64 *)(p + i));
    return h;
}
static void load_xmms(u64 seed) {
    static v128 v[16];
    for (int i = 0; i < 16; i++) {
        v[i].lo = seed * (i + 1) ^ 0x0123456789abcdeful;
        v[i].hi = ~v[i].lo + i;
    }
    __asm__ volatile("movdqa 0(%0), %%xmm0\n\tmovdqa 16(%0), %%xmm1\n\tmovdqa 32(%0), %%xmm2\n\t"
                     "movdqa 48(%0), %%xmm3\n\tmovdqa 64(%0), %%xmm4\n\tmovdqa 80(%0), %%xmm5\n\t"
                     "movdqa 96(%0), %%xmm6\n\tmovdqa 112(%0), %%xmm7\n\tmovdqa 128(%0), %%xmm8\n\t"
                     "movdqa 144(%0), %%xmm9\n\tmovdqa 160(%0), %%xmm10\n\tmovdqa 176(%0), %%xmm11\n\t"
                     "movdqa 192(%0), %%xmm12\n\tmovdqa 208(%0), %%xmm13\n\tmovdqa 224(%0), %%xmm14\n\t"
                     "movdqa 240(%0), %%xmm15"
                     :: "r"(v) : 
                       "memory");
}
static u64 hash_xmms(void) {
    static v128 v[16];
    __asm__ volatile("movdqa %%xmm0, 0(%0)\n\tmovdqa %%xmm1, 16(%0)\n\tmovdqa %%xmm2, 32(%0)\n\t"
                     "movdqa %%xmm3, 48(%0)\n\tmovdqa %%xmm4, 64(%0)\n\tmovdqa %%xmm5, 80(%0)\n\t"
                     "movdqa %%xmm6, 96(%0)\n\tmovdqa %%xmm7, 112(%0)\n\tmovdqa %%xmm8, 128(%0)\n\t"
                     "movdqa %%xmm9, 144(%0)\n\tmovdqa %%xmm10, 160(%0)\n\tmovdqa %%xmm11, 176(%0)\n\t"
                     "movdqa %%xmm12, 192(%0)\n\tmovdqa %%xmm13, 208(%0)\n\tmovdqa %%xmm14, 224(%0)\n\t"
                     "movdqa %%xmm15, 240(%0)" :: "r"(v) : "memory");
    return hash_area((const u8 *)v, sizeof(v));
}
static void fx_header(const char *label, const u8 *p) {
    report(T, label, *(const u64 *)p);              /* FCW FSW FTW(abridged) FOP */
    report(T, "fx.fip", *(const u64 *)(p + 8));
    report(T, "fx.fdp", *(const u64 *)(p + 16));
    report(T, "fx.mxcsr", *(const u64 *)(p + 24));  /* MXCSR, MXCSR_MASK */
    report(T, "fx.st0", *(const u64 *)(p + 32));
    report(T, "fx.st0hi", *(const u64 *)(p + 40));
    report(T, "fx.rest", hash_area(p + 48, 512 - 48));
}
static void fx_tests(void) {
    u8 *p = fxa;
    /* x87 state too: FNINIT, two pushes, a masked invalid, FCW with RC */
    static const u16 cw = 0x0b7f;
    static const double two = 2.0;
    __asm__ volatile("fninit\n\tfldcw %0\n\tfld1\n\tfldl %1\n\tfldz\n\tfdiv %%st(0), %%st(0)\n\t"
                     "ffree %%st(1)" :: "m"(cw), "m"(two));
    ldmxcsr(0x3fa5);
    load_xmms(0x9e3779b97f4a7c15ul);
    for (u32 i = 0; i < sizeof(fxa); i++) fxa[i] = (u8)(0xa5 ^ i);
    __asm__ volatile("fxsave %0" : "=m"(*(u8(*)[512])p) :: "memory");
    fx_header("fx.hdr", p);
    report(T, "fx.all", hash_area(p, 512));
    for (u32 i = 0; i < sizeof(fxa); i++) fxa[i] = (u8)(0x5a ^ i);
    __asm__ volatile("fxsaveq %0" : "=m"(*(u8(*)[512])p) :: "memory");
    report(T, "fx64.all", hash_area(p, 512));
    report(T, "fx64.fip", *(const u64 *)(p + 8));
    u64 hx = hash_xmms();
    report(T, "xmms", hx);
    /* clobber everything, restore, compare */
    load_xmms(0x1111);
    ldmxcsr(MX_RN);
    __asm__ volatile("fninit\n\tfldpi\n\tfldpi");
    __asm__ volatile("fxrstor %0" :: "m"(*(u8(*)[512])p) : "memory");
    report(T, "fxrstor_xmms", hash_xmms() ^ hx);
    report(T, "fxrstor_mxcsr", stmxcsr());
    u16 sw, cw2;
    __asm__ volatile("fnstsw %0\n\tfnstcw %1" : "=m"(sw), "=m"(cw2));
    report(T, "fxrstor_x87", (u64)sw << 16 | cw2);
    u8 *q = fxa + 0;
    for (u32 i = 0; i < 512; i++) q[i] = 0;
    __asm__ volatile("fxsave %0" : "=m"(*(u8(*)[512])q) :: "memory");
    report(T, "fx_again.all", hash_area(q, 512));
    /* FXRSTOR of a modified area: the abridged tag word, an MXCSR, xmm5 */
    q[4] = 0x81;                        /* ST7 and ST0 valid */
    *(u32 *)(q + 24) = 0x7f80 | 0x3f;
    *(u64 *)(q + 160 + 5 * 16) = 0x4142434445464748ul;
    __asm__ volatile("fxrstor %0" :: "m"(*(u8(*)[512])q) : "memory");
    u16 tw[14];
    __asm__ volatile("fnstenv %0\n\tfldenv %0" : "=m"(tw) :: "memory");
    report(T, "fxrstor_tags", (u64)tw[4] << 32 | tw[2] << 16 | tw[0]);
    report(T, "fxrstor_mxcsr2", stmxcsr());
    u64 x5;
    __asm__ volatile("movq %%xmm5, %0" : "=r"(x5));
    report(T, "fxrstor_xmm5", x5);
    /* reserved MXCSR bits in the area: #GP(0), nothing loaded */
    *(u32 *)(q + 24) = 0x10000 | 0x1f80;
    ldmxcsr(MX_RD);
    __asm__ volatile(AT("fxrstor %0") :: "m"(*(u8(*)[512])q) : "r11", "memory");
    report(T, "fxrstor_rsvd", take());
    report(T, "fxrstor_rsvd_mxcsr", stmxcsr());
    /* an unaligned area: #GP(0) */
    __asm__ volatile(AT("fxsave 8(%0)") :: "r"(fxa) : "r11", "memory");
    report(T, "fxsave_unaligned", take());
    __asm__ volatile(AT("fxrstor 8(%0)") :: "r"(fxa) : "r11", "memory");
    report(T, "fxrstor_unaligned", take());
    /* CR4.OSFXSR clear: FXSAVE still runs */
    ldmxcsr(0x1f80 | 0x21);
    load_xmms(0x7777);
    for (u32 i = 0; i < 512; i++) fxa[i] = 0xcc;
    write_cr4(read_cr4() & ~CR4_OSFXSR);
    __asm__ volatile(AT("fxsave %0") : "=m"(*(u8(*)[512])p) :: "r11", "memory");
    write_cr4(read_cr4() | CR4_OSFXSR);
    report(T, "fx_noosfxsr_trap", take());
    report(T, "fx_noosfxsr.mxcsr", *(const u64 *)(p + 24));
    report(T, "fx_noosfxsr.xmm0", *(const u64 *)(p + 160));
    report(T, "fx_noosfxsr.all", hash_area(p, 512));
    /* ... and FXRSTOR: does it load MXCSR and the XMM registers? */
    *(u32 *)(p + 24) = 0x1f80;
    *(u64 *)(p + 160) = 0x0102030405060708ul;
    *(u64 *)(p + 168) = 0;
    write_cr4(read_cr4() & ~CR4_OSFXSR);
    __asm__ volatile(AT("fxrstor %0") :: "m"(*(u8(*)[512])p) : "r11", "memory");
    write_cr4(read_cr4() | CR4_OSFXSR);
    report(T, "fxr_noosfxsr_trap", take());
    report(T, "fxr_noosfxsr.mxcsr", stmxcsr());
    u64 x0;
    __asm__ volatile("movq %%xmm0, %0" : "=r"(x0));
    report(T, "fxr_noosfxsr.xmm0", x0);
    __asm__ volatile("fninit");
    ldmxcsr(MX_RN);
}


/* What the boot left: SSE off (CR4.OSFXSR clear). */
static void boot_tests(void) {
    __asm__ volatile(AT("addps %%xmm0, %%xmm0") ::: "r11", "memory");
    report(T, "boot_ud", take());
    report(T, "boot_cr0", read_cr0());
    report(T, "boot_cr4", read_cr4());
}

int main(void) {
    trap_init();
    boot_tests();
    sse_on();
    __asm__ volatile("fninit");
    build();
    COUNT_AT("fp");
    table(T, fp_ops, N(fp_ops), fv, NV);
    COUNT_AT("int");
    table(T, int_ops, N(int_ops), iv, NV);
    COUNT_AT("traps");
    trap_tests();
    COUNT_AT("fx");
    fx_tests();
    COUNT_AT("end");
    return 0;
}
