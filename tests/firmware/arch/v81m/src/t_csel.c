/* t_csel: ARMv8.1-M conditional select: CSEL, CSINC, CSINV, CSNEG over all
 * fourteen conditions and all sixteen NZCV settings, plus the aliases
 * (CSET, CSETM, CINC, CINV, CNEG) and the zero register as an operand. */
#include "rt.h"

#define FOR_CONDS(X) X(eq) X(ne) X(cs) X(cc) X(mi) X(pl) X(vs) X(vc) \
                     X(hi) X(ls) X(ge) X(lt) X(gt) X(le)

#define SEL4(c) \
static u32 sel_##c(u32 nzcv, u32 a, u32 b){ \
    u32 r0, r1, r2, r3; \
    __asm__ volatile("msr apsr_nzcvq, %[f]\n" \
        "csel  %[r0], %[a], %[b], " #c "\n" \
        "csinc %[r1], %[a], %[b], " #c "\n" \
        "csinv %[r2], %[a], %[b], " #c "\n" \
        "csneg %[r3], %[a], %[b], " #c "\n" \
        : [r0]"=&r"(r0), [r1]"=&r"(r1), [r2]"=&r"(r2), [r3]"=&r"(r3) \
        : [f]"r"(nzcv), [a]"r"(a), [b]"r"(b) : "cc"); \
    return r0 ^ (r1 * 3) ^ (r2 * 5) ^ (r3 * 7); \
}
FOR_CONDS(SEL4)

#define ALIAS(c) \
static u32 alias_##c(u32 nzcv, u32 a){ \
    u32 r0, r1, r2, r3, r4, r5, r6; \
    __asm__ volatile("msr apsr_nzcvq, %[f]\n" \
        "cset  %[r0], " #c "\n" \
        "csetm %[r1], " #c "\n" \
        "cinc  %[r2], %[a], " #c "\n" \
        "cinv  %[r3], %[a], " #c "\n" \
        "cneg  %[r4], %[a], " #c "\n" \
        "csel  %[r5], %[a], zr, " #c "\n" \
        "csinc %[r6], zr, %[a], " #c "\n" \
        : [r0]"=&r"(r0), [r1]"=&r"(r1), [r2]"=&r"(r2), [r3]"=&r"(r3), \
          [r4]"=&r"(r4), [r5]"=&r"(r5), [r6]"=&r"(r6) \
        : [f]"r"(nzcv), [a]"r"(a) : "cc"); \
    return r0 ^ (r1 << 1) ^ (r2 * 3) ^ (r3 * 5) ^ (r4 * 7) ^ (r5 * 11) ^ (r6 * 13); \
}
FOR_CONDS(ALIAS)

typedef u32 (*selfn)(u32, u32, u32);
typedef u32 (*aliasfn)(u32, u32);
#define SELPTR(c) sel_##c,
#define ALIASPTR(c) alias_##c,
#define NAME(c) #c,
static const selfn sels[] = { FOR_CONDS(SELPTR) };
static const aliasfn aliases[] = { FOR_CONDS(ALIASPTR) };
static const char *const names[] = { FOR_CONDS(NAME) };

/* Same register as source and destination, and the flags left intact. */
static u32 same_reg(u32 a){
    u32 x = a, fl;
    __asm__ volatile("cmp %[x], #0x80\n"
        "csinc %[x], %[x], %[x], lo\n"
        "csneg %[x], %[x], %[x], hs\n"
        "mrs %[fl], apsr\n"
        : [x]"+r"(x), [fl]"=r"(fl) : : "cc");
    return x ^ (fl & 0xf0000000u);
}

int main(void){
    for (u32 c = 0; c < 14; c++) {
        u32 acc = 0, acc2 = 0;
        for (u32 f = 0; f < 16; f++) {
            u32 nzcv = f << 28;
            for (u32 i = 0; i < n_edge_vals; i += 3) {
                u32 a = edge_vals[i], b = edge_vals[(i * 7 + 5) % n_edge_vals];
                acc = (((acc << 5) | (acc >> 27)) ^ sels[c](nzcv, a, b)) + 0x9e3779b9u;
                acc2 = (((acc2 << 7) | (acc2 >> 25)) ^ aliases[c](nzcv, a)) + 0x7f4a7c15u;
            }
        }
        report("csel", names[c], acc);
        report("calias", names[c], acc2);
    }
    u32 s = 0;
    for (u32 i = 0; i < n_edge_vals; i++) s = s * 17 + same_reg(edge_vals[i]);
    report("csel", "same_reg", s);
    return 0;
}
