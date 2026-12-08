/* t_v8 (ARMv8-A's AArch32 on QEMU virt's 32-bit `max`, PLAN.md M29 CV-1):
 * the instructions ARMv8 added to A32 and T32 -- load-acquire/store-release
 * and the acquire/release exclusives (LDAEXD/STLEXD too), CRC32 and CRC32C,
 * VSEL, VMAXNM/VMINNM, VRINTA/N/P/M/R/Z/X, VCVTA/N/P/M, VCVTB/T to and from
 * double, and the Advanced SIMD Cryptographic Extension (AES, SHA-1,
 * SHA-256, VMULL.P64), VMAXNM, VRINT and VCVT forms -- each group hashed with
 * FPSCR's flags where it has any. Built once as A32 (t_v8) and once as T32
 * (t_v8_t). */
#include "rt.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 fpscr(void) { u32 v; __asm__ volatile("vmrs %0, fpscr" : "=r"(v)); return v; }
static void set_fpscr(u32 v) { __asm__ volatile("vmsr fpscr, %0" :: "r"(v)); }
static u32 fb(float f) { u32 u; __asm__ volatile("vmov %0, %1" : "=r"(u) : "t"(f)); return u; }
static float fo(u32 u) { float f; __asm__ volatile("vmov %0, %1" : "=t"(f) : "r"(u)); return f; }
static void db(double d, u32 *lo, u32 *hi) { __asm__ volatile("vmov %0, %1, %2" : "=r"(*lo), "=r"(*hi) : "w"(d)); }
static double dof(u32 lo, u32 hi) { double d; __asm__ volatile("vmov %0, %1, %2" : "=w"(d) : "r"(lo), "r"(hi)); return d; }
static void md(double d) { u32 lo, hi; db(d, &lo, &hi); m(lo); m(hi); }
static void set_flags(u32 nzcv) { __asm__ volatile("msr APSR_nzcvq, %0" :: "r"(nzcv << 28)); }

static const u32 fv[] = {0x00000000, 0x80000000, 0x3f800000, 0x3fc00000, 0xc0200000, 0x40100000,
                         0x3f000000, 0xbf000000, 0x7f7fffff, 0x00000001, 0x7f800000, 0xff800000,
                         0x7fc00000, 0x7f800001, 0x4f000001, 0xcf000000, 0x4b7fffff, 0x3effffff};
static const u32 dv[][2] = {{0, 0}, {0, 0x80000000}, {0, 0x3ff80000}, {0, 0xc0040000}, {0, 0x3fe00000},
                            {0, 0xbfe00000}, {0xffffffff, 0x7fefffff}, {1, 0}, {0, 0x7ff00000},
                            {0, 0x7ff80000}, {1, 0x7ff00000}, {0, 0x41e00000}, {0x1, 0xc1e00000},
                            {0x9999999a, 0x400c9999}};
#define NF (sizeof fv / sizeof fv[0])
#define ND (sizeof dv / sizeof dv[0])

static u32 word = 0x11223344, word2 = 0x55667788;
static u64 dword = 0x0123456789abcdefull;

static void acqrel(void) {
    h = 0;
    u32 v, s, lo, hi;
    __asm__ volatile("lda %0, [%1]" : "=r"(v) : "r"(&word) : "memory"); m(v);
    __asm__ volatile("ldab %0, [%1]" : "=r"(v) : "r"((u8 *)&word + 1) : "memory"); m(v);
    __asm__ volatile("ldah %0, [%1]" : "=r"(v) : "r"((u16 *)&word + 1) : "memory"); m(v);
    __asm__ volatile("stl %0, [%1]" :: "r"(0xcafef00du), "r"(&word2) : "memory"); m(word2);
    __asm__ volatile("stlb %0, [%1]" :: "r"(0x1a5u), "r"((u8 *)&word2 + 2) : "memory"); m(word2);
    __asm__ volatile("stlh %0, [%1]" :: "r"(0xbeefu), "r"(&word2) : "memory"); m(word2);
    /* The acquire/release exclusives: a pair that succeeds, and a store
     * after CLREX that fails. */
    __asm__ volatile("ldaex %0, [%2]\n\tadd %0, %0, #1\n\tstlex %1, %0, [%2]" : "=&r"(v), "=&r"(s) : "r"(&word) : "memory");
    m(v); m(s); m(word);
    __asm__ volatile("ldaex %0, [%2]\n\tclrex\n\tstlex %1, %0, [%2]" : "=&r"(v), "=&r"(s) : "r"(&word) : "memory");
    m(s);
    __asm__ volatile("ldaexb %0, [%2]\n\tadd %0, %0, #3\n\tstlexb %1, %0, [%2]" : "=&r"(v), "=&r"(s) : "r"(&word) : "memory");
    m(v); m(s); m(word);
    __asm__ volatile("ldaexh %0, [%2]\n\tadd %0, %0, #5\n\tstlexh %1, %0, [%2]" : "=&r"(v), "=&r"(s) : "r"((u16 *)&word + 1) : "memory");
    m(v); m(s); m(word);
    __asm__ volatile("ldaexd r4, r5, [%3]\n\tmov %0, r4\n\tmov %1, r5\n\tadds r4, r4, #7\n\tadc r5, r5, #0\n\t"
                     "stlexd %2, r4, r5, [%3]"
                     : "=&r"(lo), "=&r"(hi), "=&r"(s) : "r"(&dword) : "r4", "r5", "memory");
    __asm__ volatile("" ::: "memory");
    m(lo); m(hi); m((u32)dword); m((u32)(dword >> 32));
    report("v8", "acqrel", h);
}

static const u32 crcdata[] = {0x00000000, 0xffffffff, 0x12345678, 0x80000001, 0xdeadbeef, 0x0000ff00};

static void crc(void) {
    h = 0;
    u32 acc = 0xffffffff, accc = 0xffffffff;
    for (u32 i = 0; i < sizeof crcdata / sizeof crcdata[0]; i++) {
        u32 d = crcdata[i];
        __asm__ volatile("crc32b %0, %0, %1" : "+r"(acc) : "r"(d)); m(acc);
        __asm__ volatile("crc32h %0, %0, %1" : "+r"(acc) : "r"(d)); m(acc);
        __asm__ volatile("crc32w %0, %0, %1" : "+r"(acc) : "r"(d)); m(acc);
        __asm__ volatile("crc32cb %0, %0, %1" : "+r"(accc) : "r"(d)); m(accc);
        __asm__ volatile("crc32ch %0, %0, %1" : "+r"(accc) : "r"(d)); m(accc);
        __asm__ volatile("crc32cw %0, %0, %1" : "+r"(accc) : "r"(d)); m(accc);
    }
    report("v8", "crc32", h);
}

static void vsel(void) {
    h = 0;
    float a = fo(0x3f800000), b = fo(0x40000000), r;
    double da = dof(1, 2), dbb = dof(3, 4), dr;
    for (u32 f = 0; f < 16; f++) {
        set_flags(f);
        __asm__ volatile("vseleq.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        set_flags(f);
        __asm__ volatile("vselvs.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        set_flags(f);
        __asm__ volatile("vselge.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        set_flags(f);
        __asm__ volatile("vselgt.f64 %P0, %P1, %P2" : "=w"(dr) : "w"(da), "w"(dbb)); md(dr);
    }
    report("v8", "vsel", h);
}

static void maxmin(void) {
    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < NF; i++) for (u32 j = 0; j < NF; j++) {
        float a = fo(fv[i]), b = fo(fv[j]), r;
        __asm__ volatile("vmaxnm.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
        __asm__ volatile("vminnm.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
    }
    m(fpscr());
    set_fpscr(0);
    for (u32 i = 0; i < ND; i++) for (u32 j = 0; j < ND; j++) {
        double a = dof(dv[i][0], dv[i][1]), b = dof(dv[j][0], dv[j][1]), r;
        __asm__ volatile("vmaxnm.f64 %P0, %P1, %P2" : "=w"(r) : "w"(a), "w"(b)); md(r);
        __asm__ volatile("vminnm.f64 %P0, %P1, %P2" : "=w"(r) : "w"(a), "w"(b)); md(r);
    }
    m(fpscr());
    /* Default NaN and flush-to-zero in FPSCR. */
    set_fpscr(0x03000000);
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), b = fo(fv[(i + 9) % NF]), r;
        __asm__ volatile("vmaxnm.f32 %0, %1, %2" : "=t"(r) : "t"(a), "t"(b)); m(fb(r));
    }
    m(fpscr());
    report("v8", "maxnm", h);
}

static void rint(void) {
    static const u32 modes[] = {0x00000000, 0x00400000, 0x00800000, 0x00c00000};
    h = 0;
    for (u32 k = 0; k < 4; k++) {
        set_fpscr(modes[k]);
        for (u32 i = 0; i < NF; i++) {
            float a = fo(fv[i]), r;
            __asm__ volatile("vrinta.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintn.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintp.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintm.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintr.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintz.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            __asm__ volatile("vrintx.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
            m(fpscr());
        }
        for (u32 i = 0; i < ND; i++) {
            double a = dof(dv[i][0], dv[i][1]), r;
            __asm__ volatile("vrinta.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintn.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintp.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintm.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintr.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintz.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            __asm__ volatile("vrintx.f64 %P0, %P1" : "=w"(r) : "w"(a)); md(r);
            m(fpscr());
        }
    }
    report("v8", "vrint", h);
}

static void cvt(void) {
    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < NF; i++) {
        float a = fo(fv[i]), r;
        __asm__ volatile("vcvta.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvta.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtn.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtn.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtp.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtp.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtm.s32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        __asm__ volatile("vcvtm.u32.f32 %0, %1" : "=t"(r) : "t"(a)); m(fb(r));
        m(fpscr());
    }
    for (u32 i = 0; i < ND; i++) {
        double a = dof(dv[i][0], dv[i][1]);
        float r;
        __asm__ volatile("vcvta.s32.f64 %0, %P1" : "=t"(r) : "w"(a)); m(fb(r));
        __asm__ volatile("vcvtn.u32.f64 %0, %P1" : "=t"(r) : "w"(a)); m(fb(r));
        __asm__ volatile("vcvtp.s32.f64 %0, %P1" : "=t"(r) : "w"(a)); m(fb(r));
        __asm__ volatile("vcvtm.u32.f64 %0, %P1" : "=t"(r) : "w"(a)); m(fb(r));
        m(fpscr());
    }
    /* Half precision to and from double (VCVTB/VCVTT), IEEE and AHP. */
    for (u32 k = 0; k < 2; k++) {
        set_fpscr(k ? 0x04000000 : 0);
        for (u32 i = 0; i < ND; i++) {
            double a = dof(dv[i][0], dv[i][1]), r;
            float s = fo(0x12345678);
            __asm__ volatile("vcvtb.f16.f64 %0, %P1" : "+t"(s) : "w"(a)); m(fb(s));
            __asm__ volatile("vcvtt.f16.f64 %0, %P1" : "+t"(s) : "w"(a)); m(fb(s));
            __asm__ volatile("vcvtb.f64.f16 %P0, %1" : "=w"(r) : "t"(s)); md(r);
            __asm__ volatile("vcvtt.f64.f16 %P0, %1" : "=w"(r) : "t"(s)); md(r);
            m(fpscr());
        }
    }
    report("v8", "vcvt", h);
}

/* Advanced SIMD: Q0 = op(Q0, Q1, Q2), loaded from and stored to memory. */
static u32 qd[4], qn[4], qm[4];
#define Q3(insn) __asm__ volatile("vld1.32 {d0-d1}, [%0]\n\tvld1.32 {d2-d3}, [%1]\n\tvld1.32 {d4-d5}, [%2]\n\t" \
                                  insn "\n\tvst1.32 {d0-d1}, [%0]" \
                                  :: "r"(qd), "r"(qn), "r"(qm) : "d0", "d1", "d2", "d3", "d4", "d5", "memory")
static void mq(void) { m(qd[0]); m(qd[1]); m(qd[2]); m(qd[3]); }
static void fill(u32 seed) {
    for (u32 i = 0; i < 4; i++) {
        qd[i] = seed * 0x9e3779b9u + i * 0x7f4a7c15u;
        qn[i] = (seed + 7) * 0x85ebca6bu ^ (i * 0xc2b2ae35u);
        qm[i] = (seed + 13) * 0x27d4eb2fu + (i << 8);
    }
}

static void crypto(void) {
    h = 0;
    for (u32 s = 0; s < 4; s++) {
        fill(s); Q3("aese.8 q0, q1"); mq();
        fill(s); Q3("aesd.8 q0, q1"); mq();
        fill(s); Q3("aesmc.8 q0, q1"); mq();
        fill(s); Q3("aesimc.8 q0, q1"); mq();
        fill(s); Q3("sha1c.32 q0, q1, q2"); mq();
        fill(s); Q3("sha1p.32 q0, q1, q2"); mq();
        fill(s); Q3("sha1m.32 q0, q1, q2"); mq();
        fill(s); Q3("sha1su0.32 q0, q1, q2"); mq();
        fill(s); Q3("sha1h.32 q0, q1"); mq();
        fill(s); Q3("sha1su1.32 q0, q1"); mq();
        fill(s); Q3("sha256h.32 q0, q1, q2"); mq();
        fill(s); Q3("sha256h2.32 q0, q1, q2"); mq();
        fill(s); Q3("sha256su0.32 q0, q1"); mq();
        fill(s); Q3("sha256su1.32 q0, q1, q2"); mq();
        fill(s); Q3("vmull.p64 q0, d2, d5"); mq();
        fill(s); Q3("vmull.p64 q0, d3, d4"); mq();
    }
    report("v8", "crypto", h);
}

static void simdfp(void) {
    h = 0;
    set_fpscr(0);
    for (u32 i = 0; i < NF; i += 2) {
        for (u32 k = 0; k < 4; k++) {
            qd[k] = 0;
            qn[k] = fv[(i + k) % NF];
            qm[k] = fv[(i + 3 * k + 5) % NF];
        }
        Q3("vmaxnm.f32 q0, q1, q2"); mq();
        Q3("vminnm.f32 q0, q1, q2"); mq();
        Q3("vmaxnm.f32 d0, d2, d5"); mq();
        Q3("vrinta.f32 q0, q1"); mq();
        Q3("vrintn.f32 q0, q1"); mq();
        Q3("vrintp.f32 q0, q1"); mq();
        Q3("vrintm.f32 q0, q1"); mq();
        Q3("vrintz.f32 q0, q1"); mq();
        Q3("vrintx.f32 q0, q1"); mq();
        Q3("vrintx.f32 d0, d3"); mq();
        Q3("vcvta.s32.f32 q0, q1"); mq();
        Q3("vcvta.u32.f32 q0, q1"); mq();
        Q3("vcvtn.s32.f32 q0, q1"); mq();
        Q3("vcvtn.u32.f32 q0, q1"); mq();
        Q3("vcvtp.s32.f32 q0, q1"); mq();
        Q3("vcvtp.u32.f32 q0, q1"); mq();
        Q3("vcvtm.s32.f32 q0, q1"); mq();
        Q3("vcvtm.u32.f32 d0, d2"); mq();
        m(fpscr());
    }
    report("v8", "simdfp", h);
}

int main(void) {
    u32 cpacr, id;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 2" : "=r"(cpacr));
    __asm__ volatile("mcr p15, 0, %0, c1, c0, 2\n\tisb" :: "r"(cpacr | (0xfu << 20)));
    __asm__ volatile("vmsr fpexc, %0" :: "r"(0x40000000u));
    __asm__ volatile("vmrs %0, mvfr2" : "=r"(id)); report("v8", "mvfr2", id);
    /* (Not ID_ISAR5: QEMU's max sets RDM and VCMA there, which ladybug's
     * core does not have -- its value is the A57's.) */
    acqrel();
    crc();
    vsel();
    maxmin();
    rint();
    cvt();
    crypto();
    simdfp();
    return 0;
}
