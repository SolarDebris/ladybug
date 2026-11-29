/* t_vgic (AArch64, QEMU virt,virtualization=on; PLAN.md M25 EL-1): the
 * GICv2 virtualization extension as a hypervisor drives it. EL2 fills
 * GICH's list registers (two SPIs at two priorities, an SGI with a source
 * CPU, one with EOI maintenance, one already active), enables the virtual
 * CPU interface through GICH_VMCR and HCR, and drops to an EL1 with IRQs
 * unmasked under HCR_EL2.IMO. EL1 takes the virtual IRQs, acknowledging
 * them at GICV_IAR (priority order, the running priority, APR) and ending
 * them at GICV_EOIR -- one with EOImode 1 and GICV_DIR, one naming nothing
 * active (EOICount); the EOI-maintenance one raises the maintenance
 * interrupt (PPI 25), which EL2 takes as a physical IRQ and reads MISR,
 * EISR and ELRSR from. Every register is reported. */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

#define GICD 0x08000000ULL
#define GICC 0x08010000ULL
#define GICH 0x08030000ULL
#define GICV 0x08040000ULL
#define R32(a) (*(volatile u32 *)(a))

#define LR(vid, prio, state, grp1, eoi) \
    ((u32)(vid) | ((u32)(eoi) << 19) | ((u32)((prio) >> 3) << 23) | ((u32)(state) << 28) | ((u32)(grp1) << 30))

#define NV 32
static volatile u64 v_iar[NV], v_rpr[NV], v_apr[NV], nv;
static volatile u64 m_misr[8], m_eisr[8], m_elrsr[8], m_lr[8], nm;

void irq_handler(u64 el, u64 kind) {
    if (el == 1) {
        /* A virtual IRQ: acknowledge, look, end. */
        u32 iar = R32(GICV + 0x0c);
        u64 n = nv;
        if (n < NV) {
            v_iar[n] = iar | (kind << 16);
            v_rpr[n] = R32(GICV + 0x14);
            v_apr[n] = R32(GICV + 0xd0);
        }
        nv = n + 1;
        if ((iar & 0x3ff) == 41) {
            /* EOImode 1 for this one: EOIR drops, DIR deactivates. */
            R32(GICV + 0x00) = R32(GICV + 0x00) | (1 << 9);
            R32(GICV + 0x10) = iar;
            R32(GICV + 0x1000) = iar;
            R32(GICV + 0x00) = R32(GICV + 0x00) & ~(1u << 9);
        } else {
            R32(GICV + 0x10) = iar;
        }
        return;
    }
    /* EL2: the maintenance interrupt (or anything physical). */
    u32 iar = R32(GICC + 0x0c);
    u64 n = nm;
    if (n < 8) {
        m_misr[n] = R32(GICH + 0x10) | ((u64)(iar & 0x3ff) << 32);
        m_eisr[n] = R32(GICH + 0x20);
        m_elrsr[n] = R32(GICH + 0x30);
        m_lr[n] = R32(GICH + 0x100);
    }
    nm = n + 1;
    /* Retire every list register that reports its EOI. */
    u32 eisr = R32(GICH + 0x20);
    for (int i = 0; i < 4; i++)
        if (eisr & (1u << i)) R32(GICH + 0x100 + 4 * i) = 0;
    /* NP and LRENP hold for as long as their enables are set: clear them. */
    u32 misr = R32(GICH + 0x10);
    u32 hcr = R32(GICH + 0x00);
    if (misr & 8) hcr &= ~8u;
    if (misr & 4) hcr &= ~4u;
    R32(GICH + 0x00) = hcr;
    R32(GICC + 0x10) = iar;
}

static void el1_guest(void) {
    /* What the virtual interface shows before any IRQ is taken. */
    v_iar[NV - 1] = R32(GICV + 0x18);           /* HPPIR */
    v_rpr[NV - 1] = R32(GICV + 0x00);           /* CTLR, as GICH_VMCR set it */
    v_apr[NV - 1] = R32(GICV + 0x04);           /* PMR */
    __asm__ volatile("msr DAIFClr, #0x2\n\tisb" ::: "memory");
    for (int i = 0; i < 8; i++) __asm__ volatile("nop");
    __asm__ volatile("msr DAIFSet, #0x2" ::: "memory");
    /* An EOI naming nothing active: EOICount, with a priority dropped. */
    R32(GICV + 0xd0) = 1;
    R32(GICV + 0x10) = 77;
    back_hvc();
}

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    MSR(VBAR_EL1, vec_el1);
    report("vgic", "vtr", R32(GICH + 0x04));
    report("vgic", "vmcr0", R32(GICH + 0x08));
    report("vgic", "elrsr0", R32(GICH + 0x30));
    /* The physical GIC: PPI 25 enabled, group 0, to IRQ at EL2. */
    R32(GICD + 0x000) = 1;
    R32(GICD + 0x100) = 1u << 25;
    R32(GICC + 0x004) = 0xff;
    R32(GICC + 0x000) = 1;
    /* The list registers. */
    R32(GICH + 0x100) = LR(40, 0x50, 1, 0, 1);    /* SPI 40, EOI maintenance */
    R32(GICH + 0x104) = LR(41, 0x28, 1, 0, 0);    /* SPI 41, higher priority */
    R32(GICH + 0x108) = LR(3, 0x60, 1, 0, 0) | (2u << 10);   /* SGI 3 from CPU 2 */
    R32(GICH + 0x10c) = LR(50, 0x10, 2, 0, 0);    /* active already */
    R32(GICH + 0x110) = 0x12345678;               /* QEMU's spare cell */
    report("vgic", "lr4", R32(GICH + 0x110));
    report("vgic", "elrsr", R32(GICH + 0x30));
    /* VMCR: EnGrp0, PMR 0xf8, BPR 2, ABPR 3; HCR: En, NPIE, LRENPIE. */
    R32(GICH + 0x08) = 1 | (3u << 18) | (2u << 21) | (0x1fu << 27);
    R32(GICH + 0x00) = 1 | (1 << 2) | (1 << 3);
    report("vgic", "vmcr", R32(GICH + 0x08));
    report("vgic", "misr", R32(GICH + 0x10));
    MSR(HCR_EL2, (1ULL << 31) | (1 << 4) | (1 << 3));   /* RW, IMO, FMO */
    u64 from = nlog;
    run_at(el1_guest, SPSR_EL1H, TOP(stk_el1));
    report("guest", "hppir", v_iar[NV - 1]);
    report("guest", "ctlr", v_rpr[NV - 1]);
    report("guest", "pmr", v_apr[NV - 1]);
    report("guest", "virqs", nv);
    for (u64 i = 0; i < nv && i < NV - 1; i++) {
        report("guest", "iar", v_iar[i]);
        report("guest", "rpr", v_rpr[i]);
        report("guest", "apr", v_apr[i]);
    }
    report("maint", "irqs", nm);
    for (u64 i = 0; i < nm && i < 8; i++) {
        report("maint", "misr", m_misr[i]);
        report("maint", "eisr", m_eisr[i]);
        report("maint", "elrsr", m_elrsr[i]);
        report("maint", "lr0", m_lr[i]);
    }
    report_log("vgic", from);
    for (int i = 0; i < 4; i++) report("vgic", "lr", R32(GICH + 0x100 + 4 * i));
    report("vgic", "hcr_end", R32(GICH + 0x00));
    report("vgic", "misr_end", R32(GICH + 0x10));
    report("vgic", "apr_end", R32(GICH + 0xf0));
    report("vgic", "eisr_end", R32(GICH + 0x20));
    report("vgic", "elrsr_end", R32(GICH + 0x30));
    R32(GICH + 0x00) = 0;
    MSR(HCR_EL2, 1ULL << 31);
    return 0;
}
