/* t_sau_tt: SAU configuration and the TT (Test Target) instruction family.
 * Set up SAU regions (one NS, one NSC), enable SAU, then use TT/TTT/TTA/TTAT
 * to query the security attributes of addresses in each region and confirm
 * the S/NS/NSC bits the SAU reports. */
#include "rt.h"
static u32 tt(u32 addr){ u32 r; __asm__ volatile("tt %0, %1":"=r"(r):"r"(addr)); return r; }
static u32 tta(u32 addr){ u32 r; __asm__ volatile("tta %0, %1":"=r"(r):"r"(addr)); return r; }
int main(void){
    /* SAU region 0: non-secure 0x00070000..0x0008ffff (the NS code+data window) */
    SAU_RNR = 0; SAU_RBAR = 0x00070000u; SAU_RLAR = (0x0008ffe0u & 0xffffffe0u) | 1u; /* ENABLE, NS */
    /* SAU region 1: non-secure-callable 0x10060000..0x1006ffff */
    SAU_RNR = 1; SAU_RBAR = 0x10060000u; SAU_RLAR = (0x1006ffe0u & 0xffffffe0u) | 3u; /* ENABLE | NSC */
    SAU_CTRL = 1; /* enable SAU; unconfigured space is Secure */
    __asm__ volatile("dsb\n\tisb");
    /* TT results: bits[22] IREGION valid, [23] S(ecure) region? actually
       TT returns: [16] NSRW, [17] NSR, [18] S, [19] NSRW..; we fold the whole
       result so a decoder difference is visible. */
    report("sautt","tt_secure", tt(0x10000000u));   /* secure code */
    report("sautt","tt_ns",     tt(0x00070000u));   /* NS region */
    report("sautt","tt_nsc",    tt(0x10060000u));   /* NSC region */
    report("sautt","tta_secure",tta(0x38000000u));  /* secure RAM, alt-domain */
    report("sautt","tta_ns",    tta(0x00070000u));
    report("sautt","sau_ctrl",  SAU_CTRL);
    /* read back the region we programmed */
    SAU_RNR = 1; report("sautt","rlar1", SAU_RLAR);
    return 0;
}
