/* t_bitfield: MIPS32r2 ext/ins, seb/seh, wsbh, clz/clo. */
#include "common.h"

static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

#define EXT(p, s) for (u32 i = 0; i < n_edge_vals; i++) { u32 r; __asm__("ext %0, %1, " #p ", " #s : "=r"(r) : "r"(edge_vals[i])); m(r); }
#define INS(p, s) for (u32 i = 0; i < n_edge_vals; i++) { u32 r = 0x5aa5c33cu; __asm__("ins %0, %1, " #p ", " #s : "+r"(r) : "r"(edge_vals[i])); m(r); }
#define UN(op) for (u32 i = 0; i < n_edge_vals; i++) { u32 r; __asm__(#op " %0, %1" : "=r"(r) : "r"(edge_vals[i])); m(r); }

int main(void) {
    h = 0; EXT(0, 1) EXT(0, 32) EXT(4, 8) EXT(31, 1) EXT(16, 16) EXT(3, 17) report("bitfield", "ext", h);
    h = 0; INS(0, 1) INS(0, 32) INS(4, 8) INS(31, 1) INS(16, 16) INS(3, 17) report("bitfield", "ins", h);
    h = 0; UN(seb) UN(seh) UN(wsbh) report("bitfield", "seb_seh_wsbh", h);
    h = 0; UN(clz) UN(clo) report("bitfield", "clz_clo", h);
    return 0;
}
