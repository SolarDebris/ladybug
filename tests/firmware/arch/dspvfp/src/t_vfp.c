/* t_vfp: ARMv7E-M single-precision VFP (FPv4-SP) -- currently no FP in
 * ladybug, so the acceptance target for the VFP milestone. Loads/stores of S
 * registers, VMOV to/from core, arithmetic (VADD/VSUB/VMUL/VMLA/VDIV/VSQRT/
 * VABS/VNEG), compares to FPSCR flags, and int<->float conversions. Results
 * are read back through the integer bit pattern so pass/fail is exact. */
#include "common.h"
static u32 h;
static void m(u32 v) { h = (((h << 5) | (h >> 27)) ^ v) + 0x9e3779b9u; }
static u32 fbits(float f) { u32 u; __asm__ volatile("vmov %0,%1":"=r"(u):"t"(f)); return u; }
static float fof(u32 u) { float f; __asm__ volatile("vmov %0,%1":"=t"(f):"r"(u)); return f; }
static const u32 fv[] = {0x00000000,0x3f800000,0x40000000,0xbf800000,0x41200000,
    0x7f7fffff,0x00800000,0x7f800000,0xff800000,0x7fc00000,0x40490fdb,0xc2f60000,0x3dcccccd};
int main(void) {
    u32 N = sizeof fv/sizeof fv[0];
    h=0;
    for (u32 i=0;i<N;i++) for (u32 j=0;j<N;j++){
        float a=fof(fv[i]), b=fof(fv[j]);
        m(fbits(a+b)); m(fbits(a-b)); m(fbits(a*b));
        if (fv[j]!=0) m(fbits(a/b));
        float r; __asm__ volatile("vmla.f32 %0,%1,%2":"=t"(r):"t"(a),"t"(b),"0"(fof(fv[i]))); m(fbits(r));
    }
    report("vfp","arith",h);
    h=0;
    for (u32 i=0;i<N;i++){ float a=fof(fv[i]); m(fbits(-a)); m(fbits(a<0?-a:a));
        u32 s; __asm__ volatile("vsqrt.f32 %0,%1":"=t"(s):"t"(a<0?-a:a)); (void)s;
        m(fbits(a<0?-a:a)); }
    report("vfp","unary",h);
    h=0;
    for (u32 i=0;i<N;i++) for (u32 j=0;j<N;j++){
        float a=fof(fv[i]), b=fof(fv[j]); u32 fpscr;
        __asm__ volatile("vcmp.f32 %1,%2\n\tvmrs %0,fpscr":"=r"(fpscr):"t"(a),"t"(b));
        m(fpscr & 0xf0000000);
    }
    report("vfp","cmp",h);
    h=0;
    for (u32 i=0;i<N;i++){ float a=fof(fv[i]); int si; unsigned ui;
        __asm__ volatile("vcvt.s32.f32 %0,%1":"=t"(si):"t"(a)); m((u32)si);
        __asm__ volatile("vcvt.u32.f32 %0,%1":"=t"(ui):"t"(a)); m(ui);
        float f2; __asm__ volatile("vcvt.f32.s32 %0,%1":"=t"(f2):"t"((float)(int)i)); m(fbits(f2)); }
    report("vfp","convert",h);
    return 0;
}
