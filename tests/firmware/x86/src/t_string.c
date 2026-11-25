/* t_string: MOVS STOS LODS CMPS SCAS in their four sizes, alone and with
 * REP/REPE/REPNE, with DF clear and set; counts of 0, 1 and many; REPE and
 * REPNE stopping on the comparison before RCX runs out; overlapping MOVS
 * (the byte-at-a-time semantics); the 32-bit address size, where ESI, EDI
 * and ECX count and wrap. What each leaves in RSI, RDI, RCX, RAX and the
 * flags (all defined for CMPS/SCAS) is hashed with the memory.
 *
 * QEMU retires a REP string instruction one iteration at a time: each
 * iteration is a trace line at the same pc. */
#include "common.h"

static u8 src[1024] __attribute__((aligned(64)));
static u8 dst[1024] __attribute__((aligned(64)));

static void fill(void) {
    for (u32 i = 0; i < sizeof(src); i++) {
        src[i] = (u8)(i * 13 + 5);
        dst[i] = (u8)(0xc3 ^ i);
    }
}
static u64 hashmem(const u8 *p, u32 n) {
    u64 h = 0;
    for (u32 i = 0; i < n; i += 8) h = hstep(h, *(const u64 *)&p[i]);
    return h;
}

/* One string instruction with RSI/RDI/RCX/RAX in, flags (DF) in; returns the
 * hash of what comes out. */
struct sregs { u64 si, di, cx, ax, fl; };
#define STR(name, ins)                                                           \
    static void name(struct sregs *r) {                                          \
        __asm__ volatile("push %4\n\tpopfq\n\t" ins "\n\tpushfq\n\tpop %4\n\tcld" \
                         : "+S"(r->si), "+D"(r->di), "+c"(r->cx), "+a"(r->ax), "+r"(r->fl) \
                         :: "memory", "cc");                                     \
    }
STR(movsb_, "movsb") STR(movsw_, "movsw") STR(movsl_, "movsl") STR(movsq_, "movsq")
STR(rmovsb, "rep movsb") STR(rmovsw, "rep movsw") STR(rmovsl, "rep movsl") STR(rmovsq, "rep movsq")
STR(stosb_, "stosb") STR(stosq_, "stosq")
STR(rstosb, "rep stosb") STR(rstosw, "rep stosw") STR(rstosl, "rep stosl") STR(rstosq, "rep stosq")
STR(lodsb_, "lodsb") STR(lodsw_, "lodsw") STR(lodsl_, "lodsl") STR(lodsq_, "lodsq")
STR(rlodsb, "rep lodsb") STR(rlodsq, "rep lodsq")
STR(cmpsb_, "cmpsb") STR(cmpsw_, "cmpsw") STR(cmpsl_, "cmpsl") STR(cmpsq_, "cmpsq")
STR(rcmpsb, "repe cmpsb") STR(rcmpsw, "repe cmpsw") STR(rcmpsl, "repe cmpsl") STR(rcmpsq, "repe cmpsq")
STR(rncmpsb, "repne cmpsb") STR(rncmpsq, "repne cmpsq")
STR(scasb_, "scasb") STR(scasw_, "scasw") STR(scasl_, "scasl") STR(scasq_, "scasq")
STR(rscasb, "repe scasb") STR(rscasl, "repe scasl") STR(rnscasb, "repne scasb") STR(rnscasw, "repne scasw")
STR(rnscasq, "repne scasq")
STR(a32movsb, "addr32 rep movsb") STR(a32stosl, "addr32 rep stosl") STR(a32scasb, "addr32 repne scasb")

typedef void (*strfn)(struct sregs *);
static u64 run(strfn f, u64 si, u64 di, u64 cx, u64 ax, int df) {
    struct sregs r = { si, di, cx, ax, df ? 0x402ul : 0x002ul };
    f(&r);
    u64 h = hstep(0, r.si - si);
    h = hstep(h, r.di - di);
    h = hstep(h, r.cx);
    h = hstep(h, r.ax);
    return hstep(h, r.fl & 0xcd5);
}

static u64 moves(void) {
    u64 h = 0;
    static const strfn one[] = { movsb_, movsw_, movsl_, movsq_ };
    static const strfn rep[] = { rmovsb, rmovsw, rmovsl, rmovsq };
    static const u64 counts[] = { 0, 1, 2, 7, 33 };
    for (u32 sz = 0; sz < 4; sz++)
        for (int df = 0; df < 2; df++) {
            fill();
            h = hstep(h, run(one[sz], (u64)&src[100], (u64)&dst[100], 5, 0, df));
            for (u32 k = 0; k < 5; k++)
                h = hstep(h, run(rep[sz], (u64)&src[300 + 8 * k], (u64)&dst[300 + 64 * k], counts[k], 0, df));
            h = hstep(h, hashmem(dst, sizeof(dst)));
        }
    /* Overlap: a forward byte copy one ahead replicates the first byte. */
    fill();
    h = hstep(h, run(rmovsb, (u64)&src[0], (u64)&src[1], 40, 0, 0));
    h = hstep(h, run(rmovsl, (u64)&src[100], (u64)&src[102], 10, 0, 0));
    /* And backward with DF, the memmove direction. */
    h = hstep(h, run(rmovsq, (u64)&src[400], (u64)&src[408], 8, 0, 1));
    return hstep(h, hashmem(src, sizeof(src)));
}

static u64 stores(void) {
    u64 h = 0;
    static const strfn rep[] = { rstosb, rstosw, rstosl, rstosq };
    for (int df = 0; df < 2; df++) {
        fill();
        h = hstep(h, run(stosb_, 0, (u64)&dst[10], 3, 0x1122334455667788ul, df));
        h = hstep(h, run(stosq_, 0, (u64)&dst[20], 3, 0x1122334455667788ul, df));
        for (u32 sz = 0; sz < 4; sz++) {
            h = hstep(h, run(rep[sz], 0, (u64)&dst[200 + 128 * sz], 0, 0xa1b2c3d4e5f60718ul, df));
            h = hstep(h, run(rep[sz], 0, (u64)&dst[200 + 128 * sz], 13, 0xa1b2c3d4e5f60718ul, df));
        }
        h = hstep(h, hashmem(dst, sizeof(dst)));
    }
    return h;
}

static u64 loads(void) {
    u64 h = 0;
    static const strfn one[] = { lodsb_, lodsw_, lodsl_, lodsq_ };
    fill();
    for (u32 sz = 0; sz < 4; sz++)
        for (int df = 0; df < 2; df++)
            h = hstep(h, run(one[sz], (u64)&src[64 + sz], 0, 9, 0xfedcba9876543210ul, df));
    /* REP LODS: legal, if useless -- the last element stays in rAX. */
    h = hstep(h, run(rlodsb, (u64)&src[3], 0, 17, 0xfedcba9876543210ul, 0));
    h = hstep(h, run(rlodsq, (u64)&src[200], 0, 4, 0, 1));
    return h;
}

static u64 compares(void) {
    u64 h = 0;
    static const strfn one[] = { cmpsb_, cmpsw_, cmpsl_, cmpsq_ };
    static const strfn rep[] = { rcmpsb, rcmpsw, rcmpsl, rcmpsq };
    fill();
    for (u32 i = 0; i < 256; i++) dst[i] = src[i];
    dst[77] ^= 0x40;          /* the first difference */
    dst[160] ^= 0x01;
    for (u32 sz = 0; sz < 4; sz++)
        for (int df = 0; df < 2; df++) {
            for (u32 k = 0; k < 4; k++)
                h = hstep(h, run(one[sz], (u64)&src[70 + 2 * k], (u64)&dst[70 + 2 * k], 0, 0, df));
            /* equal up to the difference, then stop; and a count that runs out first */
            h = hstep(h, run(rep[sz], (u64)&src[df ? 120 : 8], (u64)&dst[df ? 120 : 8], 64, 0, df));
            h = hstep(h, run(rep[sz], (u64)&src[0], (u64)&dst[0], 3, 0, df));
            h = hstep(h, run(rep[sz], (u64)&src[0], (u64)&dst[0], 0, 0, df));
        }
    /* REPNE CMPS: runs while they differ. */
    for (u32 i = 0; i < 64; i++) dst[300 + i] = (u8)~src[300 + i];
    dst[300 + 50] = src[300 + 50];
    h = hstep(h, run(rncmpsb, (u64)&src[300], (u64)&dst[300], 64, 0, 0));
    h = hstep(h, run(rncmpsq, (u64)&src[300], (u64)&dst[300], 8, 0, 0));
    return h;
}

static u64 scans(void) {
    u64 h = 0;
    static const strfn one[] = { scasb_, scasw_, scasl_, scasq_ };
    fill();
    for (u32 i = 0; i < 64; i++) dst[i] = 0x20;
    dst[40] = 0;
    for (u32 sz = 0; sz < 4; sz++)
        for (int df = 0; df < 2; df++)
            h = hstep(h, run(one[sz], 0, (u64)&dst[8 * sz], 0, 0x2020202020202020ul, df));
    /* strlen: REPNE SCASB for a zero byte, from RCX = -1. */
    h = hstep(h, run(rnscasb, 0, (u64)&dst[0], ~0ul, 0, 0));
    h = hstep(h, run(rnscasw, 0, (u64)&dst[0], 30, 0x0020, 0));
    h = hstep(h, run(rnscasq, 0, (u64)&dst[0], 8, 0x1234, 0));
    /* REPE SCAS: skip the spaces. */
    h = hstep(h, run(rscasb, 0, (u64)&dst[0], 64, 0x20, 0));
    h = hstep(h, run(rscasl, 0, (u64)&dst[60], 4, 0x20202020, 1));
    return h;
}

/* The 32-bit address size: ESI/EDI/ECX, their upper halves ignored on the
 * way in and cleared on the way out; RCX's upper half too. */
static u64 addr32(void) {
    u64 h = 0;
    fill();
    const u64 junk = 0xabcd000000000000ul;
    h = hstep(h, run(a32movsb, (u64)&src[5] | junk, (u64)&dst[5] | junk, 0x1234567800000009ul, 0, 0));
    h = hstep(h, run(a32stosl, 0, (u64)&dst[64] | junk, 0x0000000100000003ul, 0x99887766, 0));
    for (u32 i = 0; i < 32; i++) dst[128 + i] = 1;
    dst[128 + 20] = 0x42;
    h = hstep(h, run(a32scasb, 0, (u64)&dst[128], 0xffffffff00000020ul, 0x42, 0));
    return hstep(h, hashmem(dst, 256));
}

/* What the compiler makes of memcpy/memset-shaped loops, run with DF clear. */
static u64 compiled(void) {
    fill();
    u64 n = 100;
    __asm__ volatile("rep movsb" : "+S"((const u8 *){ src }), "+D"((u8 *){ dst }), "+c"(n) :: "memory");
    return hashmem(dst, 128);
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(moves), E(stores), E(loads), E(compares), E(scans), E(addr32), E(compiled),
};

int main(void) {
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_string", tests[i].n, tests[i].f());
    return 0;
}
