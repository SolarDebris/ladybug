/* t_baseline: instructions on the ARMv8-M *baseline* (Cortex-M23) profile that
 * go beyond ARMv6-M: MOVW/MOVT (32-bit immediates), CBZ/CBNZ, SDIV/UDIV,
 * and the T2 LDR (literal) / branch range. Built for both m23 and m33 so the
 * checksum can be compared across the two profiles. */
#include "rt.h"
static u32 h;
static void m(u32 v){ h=(((h<<5)|(h>>27))^v)+0x9e3779b9u; }
static u32 sw(u32 x){ u32 r; __asm__("cbz %1,1f\n\tmovs %0,#0xaa\n\tb 2f\n\t1: movs %0,#0x55\n\t2:":"=&l"(r):"l"(x):"cc"); return r; }
int main(void){
    h=0; u32 r;
    __asm__("movw %0,#0xbeef\n\tmovt %0,#0xdead":"=r"(r)); m(r);
    __asm__("movw %0,#0x1234":"=r"(r)); m(r);
    report("base","movw_movt",h);
    h=0; for(u32 i=0;i<n_edge_vals;i++) m(sw(edge_vals[i]));
    report("base","cbz",h);
    h=0;
    for(u32 i=0;i<n_edge_vals;i++) for(u32 j=0;j<n_edge_vals;j++){
        u32 a=edge_vals[i],b=edge_vals[j],q,s;
        __asm__("udiv %0,%1,%2":"=r"(q):"r"(a),"r"(b)); m(q);
        __asm__("sdiv %0,%1,%2":"=r"(s):"r"(a),"r"(b)); m(s);
    }
    report("base","divide",h);
    return 0;
}
