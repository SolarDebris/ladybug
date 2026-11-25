/* t_alu: A64 integer ALU (64- and 32-bit forms), flags, shifts, and a few
 * 64-bit-specific ops (madd/msub, sdiv/udiv, rev/clz/rbit, csel, bfm). */
#include "rt.h"
static u64 h;
static void m(u64 v) { h = (((h << 7) | (h >> 57)) ^ v) + 0x9e3779b97f4a7c15ULL; }
int main(void) {
    u32 N = n_edge_vals;
    h = 0;
    for (u32 i=0;i<N;i++) for (u32 j=0;j<N;j++){
        u64 a=edge_vals[i], b=edge_vals[j], r; u32 f;
        __asm__("adds %0, %2, %3\n\tmrs %1, nzcv":"=&r"(r),"=&r"(f):"r"(a),"r"(b):"cc"); m(r); m(f);
        __asm__("subs %0, %2, %3\n\tmrs %1, nzcv":"=&r"(r),"=&r"(f):"r"(a),"r"(b):"cc"); m(r); m(f);
        __asm__("and %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("orr %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("eor %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("lslv %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("asrv %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("rorv %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
        __asm__("madd %0, %1, %2, %1":"=r"(r):"r"(a),"r"(b)); m(r);
        if (b) { __asm__("udiv %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r);
                 __asm__("sdiv %0, %1, %2":"=r"(r):"r"(a),"r"(b)); m(r); }
        __asm__("cmp %1, %2\n\tcsel %0, %1, %2, hi":"=r"(r):"r"(a),"r"(b):"cc"); m(r);
        u32 wa=(u32)a, wb=(u32)b, wr; __asm__("add %w0, %w1, %w2":"=r"(wr):"r"(wa),"r"(wb)); m(wr);
    }
    report("alu64","ops",h);
    h=0;
    for (u32 i=0;i<N;i++){ u64 a=edge_vals[i], r;
        __asm__("clz %0, %1":"=r"(r):"r"(a)); m(r);
        __asm__("rbit %0, %1":"=r"(r):"r"(a)); m(r);
        __asm__("rev %0, %1":"=r"(r):"r"(a)); m(r);
        __asm__("rev16 %0, %1":"=r"(r):"r"(a)); m(r);
        __asm__("sxtw %0, %w1":"=r"(r):"r"((u32)a)); m(r);
        __asm__("ubfx %0, %1, #4, #20":"=r"(r):"r"(a)); m(r);
        __asm__("sbfx %0, %1, #8, #16":"=r"(r):"r"(a)); m(r);
    }
    report("alu64","bits",h);
    return 0;
}
