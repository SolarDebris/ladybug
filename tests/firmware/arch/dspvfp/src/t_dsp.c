/* t_dsp: ARMv7E-M DSP (SIMD) instructions -- currently UNDEFINSTR on ladybug,
 * so this is the acceptance target for the v7E-M DSP milestone.
 * Signed multiplies (SMULxy/SMLAxy/SMLAD/SMUAD/SMLSD/SMMUL/SMMLA), saturating
 * (QADD/QSUB/QDADD/SSAT/USAT), packing (PKHBT/PKHTB), byte/halfword SIMD
 * add/sub (SADD8/UADD16/UQADD8/UHADD16/...), SEL, and USAD8/USADA8. */
#include "common.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
#define B2(insn) for (u32 i=0;i<n_edge_vals;i++) for (u32 j=0;j<n_edge_vals;j++){ \
    u32 a=edge_vals[i],b=edge_vals[j],r; __asm__ volatile("msr apsr_nzcvq,%3\n\t" insn "\n\tmrs %1,apsr":"=&r"(r),"=&r"(a):"r"(a),"r"(b):"cc"); m(r); m(a);} 
int main(void) {
    h=0; B2("smulbb %0,%2,%3") B2("smultt %0,%2,%3") B2("smlabb %0,%2,%3,%0") B2("smulwb %0,%2,%3")
    report("dsp","mul16",h);
    h=0; B2("smuad %0,%2,%3") B2("smusd %0,%2,%3") B2("smlad %0,%2,%3,%0") B2("smlsd %0,%2,%3,%0")
    B2("smmul %0,%2,%3") B2("smmla %0,%2,%3,%0") B2("smmls %0,%2,%3,%0")
    report("dsp","muldual",h);
    h=0; B2("qadd %0,%2,%3") B2("qsub %0,%2,%3") B2("qdadd %0,%2,%3") B2("qdsub %0,%2,%3")
    B2("ssat %0,#12,%2") B2("usat %0,#9,%2") B2("ssat16 %0,#7,%2") B2("usat16 %0,#5,%2")
    report("dsp","sat",h);
    h=0; B2("sadd8 %0,%2,%3") B2("sadd16 %0,%2,%3") B2("uadd8 %0,%2,%3") B2("uadd16 %0,%2,%3")
    B2("ssub8 %0,%2,%3") B2("usub16 %0,%2,%3") B2("qadd8 %0,%2,%3") B2("uqadd8 %0,%2,%3")
    B2("uhadd16 %0,%2,%3") B2("shsub8 %0,%2,%3") B2("sasx %0,%2,%3") B2("uxtab16 %0,%2,%3")
    report("dsp","simd",h);
    h=0; B2("pkhbt %0,%2,%3") B2("pkhtb %0,%2,%3,asr #4") B2("usad8 %0,%2,%3") B2("usada8 %0,%2,%3,%0")
    B2("sel %0,%2,%3") B2("smmulr %0,%2,%3") B2("smlald %0,%1,%2,%3") B2("smlsld %0,%1,%2,%3")
    report("dsp","pack_misc",h);
    return 0;
}
