/*
 * t_bitfield: BFI, BFC, UBFX, SBFX, MOVW/MOVT, and a few field widths at the
 * extremes (lsb 0, width 32, lsb 31 width 1).
 */
#include "common.h"

static u32 h;
static void m(u32 v) { h = (h << 5 | h >> 27) ^ v; }

#define BFI(lsb, w)                                                        \
    for (u32 i = 0; i < n_edge_vals; i++) {                                \
        u32 d = 0x5aa5c33cu, s = edge_vals[i];                             \
        __asm__("bfi %0, %1, #" #lsb ", #" #w : "+r"(d) : "r"(s));         \
        m(d);                                                              \
    }
#define BFC(lsb, w)                                                        \
    for (u32 i = 0; i < n_edge_vals; i++) {                                \
        u32 d = edge_vals[i];                                              \
        __asm__("bfc %0, #" #lsb ", #" #w : "+r"(d));                      \
        m(d);                                                              \
    }
#define XBFX(op, lsb, w)                                                   \
    for (u32 i = 0; i < n_edge_vals; i++) {                                \
        u32 d, s = edge_vals[i];                                           \
        __asm__(#op " %0, %1, #" #lsb ", #" #w : "=r"(d) : "r"(s));        \
        m(d);                                                              \
    }

int main(void) {
    h = 0;
    BFI(0, 1) BFI(0, 32) BFI(4, 8) BFI(31, 1) BFI(16, 16) BFI(3, 17)
    report("bitfield", "bfi", h);
    h = 0;
    BFC(0, 1) BFC(0, 32) BFC(4, 8) BFC(31, 1) BFC(7, 13)
    report("bitfield", "bfc", h);
    h = 0;
    XBFX(ubfx, 0, 1) XBFX(ubfx, 0, 32) XBFX(ubfx, 4, 8) XBFX(ubfx, 31, 1)
    XBFX(ubfx, 20, 12) XBFX(ubfx, 5, 3)
    report("bitfield", "ubfx", h);
    h = 0;
    XBFX(sbfx, 0, 1) XBFX(sbfx, 0, 32) XBFX(sbfx, 4, 8) XBFX(sbfx, 31, 1)
    XBFX(sbfx, 20, 12) XBFX(sbfx, 5, 3)
    report("bitfield", "sbfx", h);
    h = 0;
    u32 r;
    __asm__("movw %0, #0xbeef\n\tmovt %0, #0xdead" : "=r"(r));
    m(r);
    __asm__("mov %0, #0xffffffff\n\tmovw %0, #0x1234" : "=r"(r)); /* movw zeroes top */
    m(r);
    __asm__("mov %0, #0x5678\n\tmovt %0, #0" : "=r"(r));
    m(r);
    report("bitfield", "movw_movt", h);
    return 0;
}
