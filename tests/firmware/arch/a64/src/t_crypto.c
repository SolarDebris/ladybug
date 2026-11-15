/* t_crypto (AArch64 on QEMU virt's Cortex-A53): the Cryptographic
 * Extension and CRC32, which ID_AA64ISAR0 advertises.
 *  - every AES, SHA1, SHA256 and 64-bit PMULL instruction over every pair
 *    of a pool of vectors, each reported as one hash of v16-v19 and v0-v1;
 *  - CRC32 and CRC32C of each width over the pool's doublewords;
 *  - three known answers: AES-128 (FIPS-197 Appendix B) through AESE and
 *    AESMC, and the CRC-32 and CRC-32C check values of "123456789".
 * Built for armv8-a+crypto+crc, without -mgeneral-regs-only (Makefile). */
#include "rt.h"

static u64 h;
static void m(u64 v) { h = ((h << 7) | (h >> 57)) ^ v; h += 0x9e3779b97f4a7c15ULL; }
static u64 fpsr(void) { u64 v; __asm__ volatile("mrs %0, FPSR" : "=r"(v)); return v; }

static const u64 pool[][2] __attribute__((aligned(16))) = {
    {0, 0},
    {~0ULL, ~0ULL},
    {0x7f7f7f7f80808080ULL, 0x7fff80007fff8000ULL},
    {0x7fffffff80000000ULL, 0x00000001fffffffeULL},
    {0xbf8000003f800000ULL, 0xc2f6000040490fdbULL},   /* floats: 1, -1, pi, -123 */
    {0xff8000007f800000ULL, 0x7f8000017fc00000ULL},   /* inf, -inf, qNaN, sNaN */
    {0x807fffff00000001ULL, 0x008000007f7fffffULL},   /* denormals, max, min normal */
    {0x0706050403020100ULL, 0x2a19ff101f1a0d08ULL},   /* table indices */
    {0x3ff0000000000000ULL, 0x7ff0000000000001ULL},   /* doubles: 1.0, sNaN */
    {0x0000000000000001ULL, 0xc00921fb54442d18ULL},   /* double denormal, -pi */
};
#define NP (sizeof pool / sizeof pool[0])
/* The results (96 bytes), then scratch for the memory tests (from +128). */
static u64 out[40] __attribute__((aligned(16)));

/* v16 = A, v17 = B, v18 = C, v19 = D, v0 = B, v1 = A. */
#define T(ins) do {                                                            \
    h = 0;                                                                     \
    for (u32 i = 0; i < NP; i++) for (u32 j = 0; j < NP; j++) {                \
        __asm__ volatile("msr FPSR, xzr");                                     \
        __asm__ volatile(                                                      \
            "ldr q16, [%0]\n\tldr q17, [%1]\n\tldr q18, [%2]\n\tldr q19, [%3]\n\t" \
            "ldr q0, [%1]\n\tldr q1, [%0]\n\t"                                 \
            ins "\n\t"                                                         \
            "stp q16, q17, [%4]\n\tstp q18, q19, [%4, #32]\n\tstp q0, q1, [%4, #64]\n\t" \
            :: "r"(pool[i]), "r"(pool[j]), "r"(pool[(i + j + 1) % NP]),        \
               "r"(pool[(3 * i + j) % NP]), "r"(out)                           \
            : "memory", "x9", "x10", "v0", "v1", "v16", "v17", "v18", "v19", "v20", "v21"); \
        for (u32 k = 0; k < 12; k++) m(out[k]);                                \
        m(fpsr());                                                             \
    }                                                                          \
    report("crypto", ins, h);                                                    \
} while (0)

void el1_sync(u64 *frame, u64 esr, u64 far) {
    (void)far;
    report("crypto", "unexpected_esr", esr);
    frame[31] += 4;
}
extern char vectors[];

static u32 crc_of(const char *s, int castagnoli) {
    u32 c = 0xffffffff;
    for (; *s; s++) {
        if (castagnoli) __asm__("crc32cb %w0, %w0, %w1" : "+r"(c) : "r"((u32)*s));
        else __asm__("crc32b %w0, %w0, %w1" : "+r"(c) : "r"((u32)*s));
    }
    return ~c;
}

static void crc_widths(void) {
    h = 0;
    for (u32 i = 0; i < NP; i++) for (u32 j = 0; j < 2; j++) {
        u64 d = pool[i][j], c = pool[(i + 3) % NP][0];
        u64 r[8];
        __asm__("crc32b %w0, %w1, %w2" : "=r"(r[0]) : "r"(c), "r"(d));
        __asm__("crc32h %w0, %w1, %w2" : "=r"(r[1]) : "r"(c), "r"(d));
        __asm__("crc32w %w0, %w1, %w2" : "=r"(r[2]) : "r"(c), "r"(d));
        __asm__("crc32x %w0, %w1, %x2" : "=r"(r[3]) : "r"(c), "r"(d));
        __asm__("crc32cb %w0, %w1, %w2" : "=r"(r[4]) : "r"(c), "r"(d));
        __asm__("crc32ch %w0, %w1, %w2" : "=r"(r[5]) : "r"(c), "r"(d));
        __asm__("crc32cw %w0, %w1, %w2" : "=r"(r[6]) : "r"(c), "r"(d));
        __asm__("crc32cx %w0, %w1, %x2" : "=r"(r[7]) : "r"(c), "r"(d));
        for (u32 k = 0; k < 8; k++) m(r[k]);
    }
    report("crypto", "crc32 widths", h);
}

static const u8 aes_key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
static const u8 aes_pt[16] = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
static u8 rk[11][16] __attribute__((aligned(16)));

/* The FIPS-197 key expansion, with the S-box looked up through AESE: a
 * zero state and the word in every column, then one byte of the result. */
static u32 subword(u32 w) {
    u32 r;
    __asm__ volatile("dup v0.4s, %w1\n\tmovi v1.16b, #0\n\taese v1.16b, v0.16b\n\tumov %w0, v1.s[0]"
                     : "=r"(r) : "r"(w) : "v0", "v1");
    return r;
}

static void aes_known(void) {
    u32 w[44];
    for (int i = 0; i < 4; i++) w[i] = aes_key[4*i] | aes_key[4*i+1] << 8 | aes_key[4*i+2] << 16 | (u32)aes_key[4*i+3] << 24;
    u32 rcon = 1;
    for (int i = 4; i < 44; i++) {
        u32 t = w[i - 1];
        if (i % 4 == 0) {
            t = subword((t >> 8) | (t << 24)) ^ rcon;
            rcon = (rcon << 1) ^ ((rcon & 0x80) ? 0x11b : 0);
        }
        w[i] = w[i - 4] ^ t;
    }
    for (int r = 0; r < 11; r++) for (int k = 0; k < 4; k++) for (int b = 0; b < 4; b++) rk[r][4*k+b] = w[4*r+k] >> (8*b);
    u64 lo, hi;
    __asm__ volatile(
        "ldr q0, [%2]\n\t"
        "ldr q1, [%3, #0]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #16]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #32]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #48]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #64]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #80]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #96]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #112]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #128]\n\taese v0.16b, v1.16b\n\taesmc v0.16b, v0.16b\n\t"
        "ldr q1, [%3, #144]\n\taese v0.16b, v1.16b\n\t"
        "ldr q1, [%3, #160]\n\teor v0.16b, v0.16b, v1.16b\n\t"
        "umov %0, v0.d[0]\n\tumov %1, v0.d[1]"
        : "=r"(lo), "=r"(hi) : "r"(aes_pt), "r"(rk) : "v0", "v1", "memory");
    report("crypto", "aes128 lo", lo);   /* 3925841d02dc09fb, byte-reversed */
    report("crypto", "aes128 hi", hi);
}

int main(void) {
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb" :: "r"(vectors));
    __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(3ULL << 20));
    u64 isar0; __asm__ volatile("mrs %0, ID_AA64ISAR0_EL1" : "=r"(isar0));
    report("crypto", "id_aa64isar0", isar0);
    report("crypto", "crc32 123456789", crc_of("123456789", 0));
    report("crypto", "crc32c 123456789", crc_of("123456789", 1));
    aes_known();
    T("aese v16.16b, v17.16b");     T("aesd v16.16b, v17.16b");
    T("aesmc v18.16b, v16.16b");    T("aesimc v18.16b, v16.16b");
    T("sha1c q16, s17, v18.4s");    T("sha1p q16, s17, v18.4s");
    T("sha1m q16, s17, v18.4s");    T("sha1su0 v16.4s, v17.4s, v18.4s");
    T("sha1h s18, s16");            T("sha1su1 v16.4s, v17.4s");
    T("sha256h q16, q17, v18.4s");  T("sha256h2 q16, q17, v18.4s");
    T("sha256su0 v16.4s, v17.4s");  T("sha256su1 v16.4s, v17.4s, v18.4s");
    T("pmull v18.1q, v16.1d, v17.1d"); T("pmull2 v18.1q, v16.2d, v17.2d");
    crc_widths();
    return 0;
}
