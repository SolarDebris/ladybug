/* t_smp: the Cortex-R52's two cores against QEMU's mps3-an536 -smp 2
 * (PLAN.md M33 FT-2, the leftovers). QEMU enters a bare ELF on both cores
 * at once, in Hyp mode (hw/arm/boot.c: no PSCI, nothing powered off);
 * start.S (built with -DSMP) sends core 1 to sec_start here, where it
 * waits (one WFE) for core 0 to finish its start-up. Core 1 stays in Hyp mode; core
 * 0 runs main() in SVC mode as every r52 test does.
 *  - each core's MPIDR, VMPIDR and mode; both redistributor frames'
 *    GICR_TYPER, read from core 0;
 *  - what each core alone sees: its UART at 0xe7c00000 (core 1's is
 *    QEMU's second serial port: its CTRL reads 0 while core 0's is 1, and
 *    what it prints goes nowhere), its RAM page at 0xe7c01000, its MPU
 *    registers;
 *  - SGIs by ICC_SGI1R: core 0 to core 1 by the target list, core 1 to
 *    core 0 by IRM (all but self) and by the list;
 *  - an SPI routed by GICD_IROUTER to core 1, taken there as Hyp mode's
 *    IRQ out of WFI, never seen by core 0; one routed to core 0;
 *  - core 1's EL2 MPU on (a read-only page: its store aborts to its Hyp
 *    mode) while core 0 writes the same page.
 * The cores hand over by a step counter, WFE and SEV; only values the
 * schedule cannot change are printed. */
#include "rt.h"

#define N "t_smp"
#define GICD 0xf0000000u
#define GICR0 0xf0100000u
#define GICR1 0xf0120000u
#define D(o) REG32(GICD + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))
#define AREA 0x28000000u
#define CPU_RAM 0xe7c01000u

#define SET_PMR(v)  MCR(0, 4, 6, 0, v)
#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define HPPIR1()    MRC(0, 12, 12, 2)
#define RPR()       MRC(0, 12, 11, 3)
#define SET_IGRPEN1(v) MCR(0, 12, 12, 7, v)
#define WFE() __asm__ volatile("wfe" ::: "memory")
#define SEV() __asm__ volatile("dsb\n\tsev" ::: "memory")

/* Core 1 waits for core 0's first SEV before it touches anything core
 * 0's start-up writes: one WFE and no loop, so that it runs the same
 * instructions whichever core QEMU's start-up race runs first -- the
 * event register holds the SEV if it came before the WFE (QEMU's
 * helper_wfe), and nothing else sets it here. */
static volatile u32 step;
static volatile u32 c1_mpidr = 9, c1_vmpidr = 9, c1_cpsr = 9, c1_uart0 = 9, c1_uart1 = 9, c1_ram0 = 9, c1_ram1 = 9;
static volatile u32 c1_prbar = 9, c1_hprbar = 9, c1_waker = 9, c1_typer = 9, c1_typer_hi = 9;
static volatile u32 c1_iar_a = 9, c1_rpr_a = 9, c1_iar_self = 9, c1_irqs, c1_irq_iar = 9, c1_irq_spsr = 9;
static volatile u32 c1_aborts, c1_hsr = 9, c1_hdfar = 9, c1_rd = 9, c1_rd2 = 9, c1_hsctlr = 9;
u32 stk1[2048] __attribute__((aligned(8)));

void sec_main(void);
__asm__(".arm\n.global sec_start\nsec_start:\n"
        "\tldr r0, =_hvectors\n"
        "\tmcr p15, 4, r0, c12, c0, 0\n"
        "\tisb\n"
        "\tldr sp, =stk1 + 8192\n"
        "\twfe\n"
        "\tbl sec_main\n"
        "3:\twfi\n"
        "\tb 3b\n"
        "\t.ltorg\n");

static u32 me(void) { return MRC(0, 0, 0, 5) & 0xff; }
static void next(u32 n) { step = n; SEV(); }
static void wait(u32 n) { while (step != n) WFE(); }
static void sgi1r(u32 lo, u32 hi) {
    __asm__ volatile("mcrr p15, 0, %0, %1, c12\n\tisb" :: "r"(lo), "r"(hi) : "memory");
}
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }
static u32 rd(u32 a) { u32 v; __asm__ volatile("ldr %0, [%1]" : "=r"(v) : "r"(a) : "memory"); return v; }
static void hregion(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 en) {
    MCR(4, 6, 2, 1, n);
    MCR(4, 6, 3, 1, 0);
    MCR(4, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(4, 6, 3, 1, (limit & ~0x3fu) | en);
}

/* A core's own redistributor frame and CPU interface: awake, SGIs and
 * PPIs group 1 and enabled, SGI n at priority 0x40 + 8n. */
static void gic_cpu(u32 gicr) {
    REG32(gicr + 0x14) = 0;
    REG32(gicr + 0x10080) = 0xffffffffu;
    for (u32 n = 0; n < 16; n++) *(volatile u8 *)(gicr + 0x10400 + n) = 0x40 + 8 * n;
    REG32(gicr + 0x10100) = 0xffffu;
    SET_PMR(0xff);
    SET_IGRPEN1(1);
}

/* Hyp mode's exceptions: core 1's IRQ and its data abort (core 0 takes
 * none in this test). */
void hyp_hook(u32 *h, u32 off, u32 hsr) {
    if (me() != 1) return;
    if (off == 0x18) {
        u32 iar = IAR1();
        c1_irq_iar = iar;
        c1_irq_spsr = h[H_SPSR];
        EOIR1(iar);
        c1_irqs++;
    } else if (off == 0x10) {
        c1_hsr = hsr;
        c1_hdfar = MRC(4, 6, 0, 0);
        c1_aborts++;
        h[H_ELR] += 4;
    }
}

void sec_main(void) {
    c1_mpidr = MRC(0, 0, 0, 5);
    c1_vmpidr = MRC(4, 0, 0, 5);
    c1_cpsr = rd_cpsr();
    /* This core's own UART and RAM page. */
    c1_uart0 = REG32(UART_BASE + 8);
    REG32(UART_BASE + 0x10) = 16;
    REG32(UART_BASE + 8) = 1;
    REG32(UART_BASE) = 'Z';
    REG32(UART_BASE) = '\n';
    c1_uart1 = REG32(UART_BASE + 8);
    c1_ram0 = REG32(CPU_RAM);
    REG32(CPU_RAM) = 0xc1c1c1c1u;
    c1_ram1 = REG32(CPU_RAM);
    /* Its own MPU registers. */
    MCR(0, 6, 2, 1, 3);
    c1_prbar = MRC(0, 6, 3, 0);
    MCR(0, 6, 3, 0, 0x31000000u);
    MCR(4, 6, 2, 1, 3);
    c1_hprbar = MRC(4, 6, 3, 0);
    c1_waker = REG32(GICR1 + 0x14);
    c1_typer = REG32(GICR1 + 0x08);
    c1_typer_hi = REG32(GICR1 + 0x0c);
    gic_cpu(GICR1);
    next(1);

    /* 2: SGI 5 from core 0, polled with IRQs masked. */
    u32 iar;
    while ((iar = IAR1()) == 1023) WFE();
    c1_iar_a = iar;
    c1_rpr_a = RPR();
    EOIR1(iar);
    next(2);

    /* 3: SGI 6 to every core but this one (IRM), SGI 7 to core 0. */
    wait(3);
    sgi1r(6u << 24, 1u << 8);
    sgi1r((7u << 24) | 1u, 0);
    c1_iar_self = IAR1();
    next(4);

    /* 5: SPI 40, routed here, taken in Hyp mode out of WFI. */
    wait(5);
    __asm__ volatile("cpsie i" ::: "memory");
    while (!c1_irqs) __asm__ volatile("wfi" ::: "memory");
    __asm__ volatile("cpsid i" ::: "memory");
    next(6);

    /* 7: this core's EL2 MPU: RAM, the read-only page, the devices. */
    wait(7);
    hregion(0, 0x20000000u, 0x27ffffc0u, 0, 0, 1);
    hregion(1, AREA, AREA + 0xfc0, 2, 1, 1);
    hregion(2, AREA + 0x1000, 0x2fffffc0u, 0, 1, 1);
    hregion(4, 0xe0000000u, 0xffffffc0u, 0, 1, 1);
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) | 1u);
    c1_hsctlr = MRC(4, 1, 0, 0);
    c1_rd = rd(AREA);
    wr(AREA, 0x11111111u);
    next(8);
    /* Core 0 writes the page while this core's MPU forbids it here. */
    wait(9);
    c1_rd2 = rd(AREA);
    wr(AREA + 4, 0x22222222u);
    MCR(4, 1, 0, 0, MRC(4, 1, 0, 0) & ~1u);
    next(10);
}

int main(void) {
    report(N, "mpidr", MRC(0, 0, 0, 5));
    report(N, "gicd_typer", D(0x004));
    report(N, "gicr0_typer", REG32(GICR0 + 0x08));
    report(N, "gicr0_typer_hi", REG32(GICR0 + 0x0c));
    report(N, "gicr1_typer", REG32(GICR1 + 0x08));
    report(N, "gicr1_typer_hi", REG32(GICR1 + 0x0c));
    report(N, "gicr1_waker", REG32(GICR1 + 0x14));
    D(0x000) = 3;
    report(N, "gicd_ctlr", D(0x000));
    gic_cpu(GICR0);
    REG32(CPU_RAM) = 0xc0c0c0c0u;
    wr(AREA, 0xa5a5a5a5u);
    MCR(0, 6, 2, 1, 3);
    MCR(0, 6, 3, 0, 0x30000000u);
    SEV();
    wait(1);
    report("c1", "mpidr", c1_mpidr);
    report("c1", "vmpidr", c1_vmpidr);
    report("c1", "cpsr", c1_cpsr);
    report("c1", "uart ctrl", c1_uart0);
    report("c1", "uart ctrl on", c1_uart1);
    report("c1", "ram", c1_ram0);
    report("c1", "ram written", c1_ram1);
    report("c1", "prbar3", c1_prbar);
    report("c1", "hprbar3", c1_hprbar);
    report("c1", "waker", c1_waker);
    report("c1", "typer", c1_typer);
    report("c1", "typer_hi", c1_typer_hi);
    report("c0", "ram", REG32(CPU_RAM));
    MCR(0, 6, 2, 1, 3);
    report("c0", "prbar3", MRC(0, 6, 3, 0));
    report("c0", "uart ctrl", REG32(UART_BASE + 8));
    report("c0", "gicr1_waker", REG32(GICR1 + 0x14));

    /* 2: SGI 5 to core 1 by the target list. */
    sgi1r((5u << 24) | 2u, 0);
    SEV();
    wait(2);
    report("c1", "sgi iar", c1_iar_a);
    report("c1", "sgi rpr", c1_rpr_a);
    report("c0", "hppir1", HPPIR1());

    /* 3: core 1's SGIs. */
    next(3);
    wait(4);
    report("c1", "iar after irm", c1_iar_self);
    report("c0", "iar a", IAR1());
    report("c0", "iar b", IAR1());       /* SGI 7 does not preempt SGI 6 */
    EOIR1(6);
    report("c0", "iar c", IAR1());
    EOIR1(7);
    report("c0", "iar none", IAR1());

    /* 5: SPI 40 to core 1, SPI 41 to core 0. */
    D(0x084) = 0xffffffffu;
    DB(0x400 + 40) = 0x80;
    DB(0x400 + 41) = 0x90;
    REG32(GICD + 0x6000 + 8 * 40) = 1;
    REG32(GICD + 0x6000 + 8 * 41) = 0;
    report("c0", "irouter40", REG32(GICD + 0x6000 + 8 * 40));
    D(0x104) = (1u << 8) | (1u << 9);
    D(0x204) = 1u << 8;
    report("c0", "hppir1 spi40", HPPIR1());
    next(5);
    wait(6);
    report("c1", "irqs", c1_irqs);
    report("c1", "irq iar", c1_irq_iar);
    report("c1", "irq spsr", c1_irq_spsr);
    D(0x204) = 1u << 9;
    report("c0", "hppir1 spi41", HPPIR1());
    u32 x = IAR1();
    report("c0", "iar spi41", x);
    EOIR1(x);

    /* 7: core 1's EL2 MPU against this core's access. */
    next(7);
    wait(8);
    report("c1", "hsctlr", c1_hsctlr);
    report("c1", "rd", c1_rd);
    report("c1", "aborts", c1_aborts);
    report("c1", "hsr", c1_hsr);
    report("c1", "hdfar", c1_hdfar);
    report("c0", "rd", rd(AREA));
    wr(AREA, 0x5a5a5a5au);
    report("c0", "rd after wr", rd(AREA));
    report("c0", "dabts", n_dabt);
    next(9);
    wait(10);
    report("c1", "rd2", c1_rd2);
    report("c1", "aborts 2", c1_aborts);
    report("c0", "rd end", rd(AREA + 4));
    return 0;
}
