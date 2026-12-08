/* t_its (AArch64, QEMU virt,gic-version=3 with its ITS; PLAN.md M29 CV-1):
 * LPIs and the ITS as a driver sets them up. The redistributor gets an LPI
 * configuration table (four LPIs at two priorities, one disabled) and a
 * pending table, and LPIs enabled; the ITS gets a flat device table, a
 * collection table and a command queue in memory, and is enabled. Commands
 * then map collection 0 to the redistributor, device 0 with eight events,
 * events to LPIs (MAPTI, a MAPI naming no LPI), raise some (INT), clear one
 * (CLEAR), drop a mapping (DISCARD), move one between collections (MOVI),
 * re-read a configuration (INV, INVALL), and SYNC. With IRQs masked the
 * CPU interface is polled: HPPIR1, IAR1 in priority order, EOIR1; a write
 * of an EventID to GITS_TRANSLATER raises device 0's. The tables are
 * reported as the ITS wrote them (QEMU's layouts), and GITS_CREADR as each
 * batch left it -- the last batch stalling on an ITT in unmapped memory. */
#include "rt.h"

#define GICD 0x08000000ULL
#define GICR 0x080a0000ULL
#define ITS 0x08080000ULL
#define R32(a) (*(volatile u32 *)(a))
#define R64(a) (*(volatile u64 *)(a))

static u8 prop[0x10000] __attribute__((aligned(0x10000)));
static u8 pend[0x10000] __attribute__((aligned(0x10000)));
static u64 devt[0x2000] __attribute__((aligned(0x10000)));
static u64 colt[0x2000] __attribute__((aligned(0x10000)));
static u64 cmdq[512] __attribute__((aligned(0x1000)));
static u8 itt[256] __attribute__((aligned(256)));
static u32 cw;

static void cmd(u64 a, u64 b, u64 c, u64 d) {
    u64 *p = &cmdq[cw * 4];
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
    cw++;
}
static void kick(const char *what) {
    __asm__ volatile("dsb sy" ::: "memory");
    R64(ITS + 0x88) = (u64)cw << 5;               /* GITS_CWRITER */
    report("its", what, R64(ITS + 0x90));          /* GITS_CREADR */
}
#define MAPD(dev, size, ittaddr) cmd(0x08 | ((u64)(dev) << 32), (size), (u64)(ittaddr) | (1ull << 63), 0)
#define MAPC(icid, rd) cmd(0x09, 0, (icid) | ((u64)(rd) << 16) | (1ull << 63), 0)
#define MAPTI(dev, ev, lpi, icid) cmd(0x0a | ((u64)(dev) << 32), (ev) | ((u64)(lpi) << 32), (icid), 0)
#define MAPI(dev, ev, icid) cmd(0x0b | ((u64)(dev) << 32), (ev), (icid), 0)
#define INT(dev, ev) cmd(0x03 | ((u64)(dev) << 32), (ev), 0, 0)
#define CLEAR(dev, ev) cmd(0x04 | ((u64)(dev) << 32), (ev), 0, 0)
#define DISCARD(dev, ev) cmd(0x0f | ((u64)(dev) << 32), (ev), 0, 0)
#define INV(dev, ev) cmd(0x0c | ((u64)(dev) << 32), (ev), 0, 0)
#define MOVI(dev, ev, icid) cmd(0x01 | ((u64)(dev) << 32), (ev), (icid), 0)
#define INVALL(icid) cmd(0x0d, 0, (icid), 0)
#define SYNC(rd) cmd(0x05, 0, (u64)(rd) << 16, 0)

static u64 iar1(void) { u64 v; __asm__ volatile("mrs %0, S3_0_C12_C12_0" : "=r"(v) :: "memory"); return v; }
static u64 hppir1(void) { u64 v; __asm__ volatile("mrs %0, S3_0_C12_C12_2" : "=r"(v) :: "memory"); return v; }
static void eoi1(u64 v) { __asm__ volatile("msr S3_0_C12_C12_1, %0" :: "r"(v) : "memory"); }
static u64 rpr(void) { u64 v; __asm__ volatile("mrs %0, S3_0_C12_C11_3" : "=r"(v)); return v; }

/* Take every LPI the CPU interface offers, reporting each. */
static void drain(const char *what) {
    for (int i = 0; i < 8; i++) {
        u64 id = iar1();
        if (id == 1023) break;
        report(what, "iar", id | (rpr() << 32));
        eoi1(id);
    }
}

int main(void) {
    report("its", "gicd_typer", R32(GICD + 0x4));
    report("its", "gicr_typer", R64(GICR + 0x8));
    report("its", "gits_typer", R64(ITS + 0x8));
    report("its", "gits_iidr", R32(ITS + 0x4));
    report("its", "gits_ctlr", R32(ITS + 0x0));
    report("its", "pidr2", R32(ITS + 0xffe8));
    for (int i = 0; i < 8; i++) report("its", "baser", R64(ITS + 0x100 + 8 * i));
    /* The distributor and redistributor as t_gicv3 has them. */
    R32(GICD + 0x0000) = (1u << 4) | (1u << 1);
    R32(GICR + 0x0014) = R32(GICR + 0x0014) & ~(1u << 1);
    __asm__ volatile("msr S3_0_C4_C6_0, %0" :: "r"(0xf0ULL));
    __asm__ volatile("msr S3_0_C12_C12_7, %0\n\tisb" :: "r"(1ULL));
    /* LPI configuration: 8192 and 8195 at 0xa0, 8193 at 0x80, 8194
     * disabled; 14 bits of INTID. */
    prop[0] = 0xa1; prop[1] = 0x81; prop[2] = 0xa0; prop[3] = 0xa1; prop[4] = 0x61;
    R64(GICR + 0x70) = (u64)prop | 13;
    R64(GICR + 0x78) = (u64)pend;
    report("its", "propbaser", R64(GICR + 0x70) - (u64)prop);
    report("its", "pendbaser", R64(GICR + 0x78) - (u64)pend);
    R32(GICR + 0x0000) = 1;
    report("its", "gicr_ctlr", R32(GICR + 0x0000));
    /* The ITS: a flat device table and collection table, 64K pages; the
     * command queue one 4K page. */
    R64(ITS + 0x100) = (u64)devt | (2ull << 8) | (1ull << 63) | (1ull << 10) | (0x1full << 48) | (7ull << 59);
    R64(ITS + 0x108) = (u64)colt | (2ull << 8) | (1ull << 63);
    R64(ITS + 0x110) = 0x1234;
    report("its", "baser0", R64(ITS + 0x100) - (u64)devt);
    report("its", "baser1", R64(ITS + 0x108) - (u64)colt);
    report("its", "baser2", R64(ITS + 0x110));
    R64(ITS + 0x80) = (u64)cmdq | (1ull << 63);
    report("its", "cbaser", R64(ITS + 0x80) - (u64)cmdq);
    R64(ITS + 0x88) = 0;
    R32(ITS + 0x0) = 1;
    report("its", "gits_ctlr_on", R32(ITS + 0x0));
    /* Map, and raise three (one of them disabled). */
    MAPC(0, 0);
    MAPC(1, 0);
    MAPD(0, 2, itt);
    MAPTI(0, 0, 8192, 0);
    MAPTI(0, 1, 8193, 0);
    MAPTI(0, 2, 8194, 0);
    MAPI(0, 3, 0);                        /* LPI 3: not an LPI, no mapping */
    MAPTI(0, 4, 8196, 1);
    MAPTI(0, 9, 8197, 0);                 /* event 9 > 8 events: ignored */
    INT(0, 0);
    INT(0, 1);
    INT(0, 2);
    INT(0, 3);
    SYNC(0);
    kick("creadr_map");
    report("its", "dte0", devt[0] - ((u64)itt << 6 >> 8));
    report("its", "cte0", colt[0]);
    report("its", "cte1", colt[1]);
    for (int i = 0; i < 6; i++) {
        volatile u32 *e = (volatile u32 *)(itt + 12 * i);
        report("its", "ite", e[0] | ((u64)e[1] << 32));
        report("its", "ite_h", e[2]);
    }
    report("its", "pend", ((volatile u32 *)pend)[8192 / 32]);
    report("its", "hppir1", hppir1());
    drain("lpi");
    report("its", "pend_after", ((volatile u32 *)pend)[8192 / 32]);
    /* 8194 enabled: INV makes the redistributor see it; INT, CLEAR. */
    prop[2] = 0x91;
    INV(0, 2);
    INT(0, 4);
    CLEAR(0, 4);
    INT(0, 0);
    MOVI(0, 0, 1);
    SYNC(0);
    kick("creadr_inv");
    report("its", "ite0", *(volatile u64 *)(itt));
    drain("inv");
    /* GITS_TRANSLATER: device 0's event 1. */
    R32(ITS + 0x10040) = 1;
    report("its", "hppir_t", hppir1());
    drain("translater");
    /* DISCARD event 1: the mapping goes; an INT of it does nothing. */
    DISCARD(0, 1);
    INT(0, 1);
    prop[4] = 0x41;
    INVALL(0);
    INT(0, 4);
    SYNC(0);
    kick("creadr_discard");
    report("its", "ite1", *(volatile u32 *)(itt + 12) | ((u64)*(volatile u32 *)(itt + 16) << 32));
    drain("discard");
    /* Device 1's table in unmapped memory: MAPTI cannot write it, and the
     * queue stalls there. */
    MAPD(1, 1, 0x70000000ull);   /* past RAM, on ladybug (128M) and the oracle (512M) */
    MAPTI(1, 0, 8195, 0);
    INT(0, 0);
    kick("creadr_stall");
    report("its", "cwriter", R64(ITS + 0x88));
    R32(GICR + 0x0000) = 0;
    report("its", "gicr_ctlr_off", R32(GICR + 0x0000));
    return 0;
}
