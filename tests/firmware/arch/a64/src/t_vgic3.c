/* t_vgic3 (AArch64, QEMU virt,gic-version=3,virtualization=on; PLAN.md M29
 * CV-1): the GICv3 virtual CPU interface as a hypervisor drives it. EL2 sets
 * up the physical GICv3 (the maintenance interrupt, PPI 25, group 1),
 * reads ICH_VTR/VMCR/ELRSR, fills the list registers -- two group 1 vINTIDs
 * at two priorities (one with EOI maintenance), a group 0 one (a virtual
 * FIQ), a hardware one whose physical PPI 27 it made active -- enables the
 * interface (ICH_VMCR, ICH_HCR with UIE, LRENPIE, NPIE) and drops to EL1
 * under HCR_EL2.IMO/FMO. EL1 reads the ICV registers through their ICC
 * encodings, takes the virtual IRQs and FIQ (ICV_IAR0/1, the running
 * priority and AP0R/AP1R, EOIR -- one with EOImode 1 and DIR, one naming
 * nothing active: EOIcount), and writes ICC_SGI1R_EL1, which traps to EL2.
 * EL2 takes the maintenance interrupt and reads MISR, EISR, ELRSR and LR0
 * from it. A second run under ICH_HCR_EL2.TC, TALL0, TALL1 and TDIR traps
 * one access of each kind. Every register is reported. */
#include "el3rt.h"

static u64 stk_el1[256] __attribute__((aligned(16)));
#define TOP(s) ((void *)((s) + 256))

#define GICD 0x08000000ULL
#define GICR 0x080a0000ULL
#define SGI (GICR + 0x10000)
#define R32(a) (*(volatile u32 *)(a))

#define LR(vid, pid, prio, state, grp1, hw, eoi) \
    ((u64)(vid) | ((u64)(pid) << 32) | ((u64)(eoi) << 41) | ((u64)(prio) << 48) | \
     ((u64)(grp1) << 60) | ((u64)(hw) << 61) | ((u64)(state) << 62))

#define NV 32
static volatile u64 v_iar[NV], v_rpr[NV], v_apr[NV], nv;
static volatile u64 m_misr[8], m_eisr[8], m_elrsr[8], m_lr[8], nm;
static volatile u64 g_regs[16];

void irq_handler(u64 el, u64 kind) {
    if (el == 1) {
        /* A virtual IRQ (group 1) or FIQ (group 0). */
        u64 iar = kind == 2 ? MRS(S3_0_C12_C8_0) : MRS(S3_0_C12_C12_0);
        u64 n = nv;
        if (n < NV) {
            v_iar[n] = iar | (kind << 32);
            v_rpr[n] = MRS(S3_0_C12_C11_3);
            v_apr[n] = MRS(S3_0_C12_C8_4) | (MRS(S3_0_C12_C9_0) << 32);
        }
        nv = n + 1;
        if (kind == 2) {
            MSR(S3_0_C12_C8_1, iar);                    /* EOIR0 */
        } else if (iar == 41) {
            /* EOImode 1 for this one: EOIR drops, DIR deactivates. */
            u64 c = MRS(S3_0_C12_C12_4);
            MSR(S3_0_C12_C12_4, c | 2);
            MSR(S3_0_C12_C12_1, iar);
            MSR(S3_0_C12_C11_1, iar);
            MSR(S3_0_C12_C12_4, c);
        } else {
            MSR(S3_0_C12_C12_1, iar);                   /* EOIR1 */
        }
        return;
    }
    /* EL2: the maintenance interrupt (or anything physical). */
    u64 iar = MRS(S3_0_C12_C12_0);
    u64 n = nm;
    if (n < 8) {
        m_misr[n] = MRS(S3_4_C12_C11_2) | (iar << 32);
        m_eisr[n] = MRS(S3_4_C12_C11_3);
        m_elrsr[n] = MRS(S3_4_C12_C11_5);
        m_lr[n] = MRS(S3_4_C12_C12_0);
    }
    nm = n + 1;
    /* Retire every list register that reports its EOI. */
    u64 eisr = MRS(S3_4_C12_C11_3);
    if (eisr & 1) MSR(S3_4_C12_C12_0, 0);
    if (eisr & 2) MSR(S3_4_C12_C12_1, 0);
    if (eisr & 4) MSR(S3_4_C12_C12_2, 0);
    if (eisr & 8) MSR(S3_4_C12_C12_3, 0);
    /* U, NP and LRENP hold while their enables are set: clear them. */
    u64 misr = MRS(S3_4_C12_C11_2);
    u64 hcr = MRS(S3_4_C12_C11_0);
    if (misr & 8) hcr &= ~8ull;
    if (misr & 4) hcr &= ~4ull;
    if (misr & 2) hcr &= ~2ull;
    MSR(S3_4_C12_C11_0, hcr);
    MSR(S3_0_C12_C12_1, iar);
}

static void el1_guest(void) {
    /* What the virtual interface shows before any interrupt is taken. */
    g_regs[0] = MRS(S3_0_C12_C12_2);       /* HPPIR1 */
    g_regs[1] = MRS(S3_0_C12_C8_2);        /* HPPIR0 */
    g_regs[2] = MRS(S3_0_C12_C12_4);       /* CTLR */
    g_regs[3] = MRS(S3_0_C4_C6_0);         /* PMR */
    g_regs[4] = MRS(S3_0_C12_C8_3);        /* BPR0 */
    g_regs[5] = MRS(S3_0_C12_C12_3);       /* BPR1 */
    g_regs[6] = MRS(S3_0_C12_C12_6) | (MRS(S3_0_C12_C12_7) << 1);   /* IGRPEN0/1 */
    g_regs[7] = MRS(S3_0_C12_C11_3);       /* RPR */
    /* BPR writes: VBPR1 below its minimum, then CBPR. */
    MSR(S3_0_C12_C12_3, 0);
    g_regs[8] = MRS(S3_0_C12_C12_3);
    MSR(S3_0_C12_C12_4, 1);
    g_regs[9] = MRS(S3_0_C12_C12_3) | (MRS(S3_0_C12_C12_4) << 8);
    MSR(S3_0_C12_C12_4, 0);
    MSR(S3_0_C12_C12_3, 3);
    __asm__ volatile("msr DAIFClr, #0x3\n\tisb" ::: "memory");
    for (int i = 0; i < 8; i++) __asm__ volatile("nop");
    __asm__ volatile("msr DAIFSet, #0x3" ::: "memory");
    /* An EOI naming nothing active, with a priority to drop: EOIcount. */
    MSR(S3_0_C12_C9_0, 1);                 /* AP1R0 */
    MSR(S3_0_C12_C12_1, 77);
    g_regs[10] = MRS(S3_0_C12_C9_0);
    /* An SGI: trapped while IMO/FMO are set. */
    MSR(S3_0_C12_C11_5, (1ull << 24) | 1);
    back_hvc();
}

static void el1_traps(void) {
    g_regs[11] = MRS(S3_0_C4_C6_0);        /* PMR: TC */
    g_regs[12] = MRS(S3_0_C12_C8_0);       /* IAR0: TALL0 */
    g_regs[13] = MRS(S3_0_C12_C12_3);      /* BPR1: TALL1 */
    MSR(S3_0_C12_C11_1, 5);                /* DIR: TDIR */
    back_hvc();
}

int main(void) {
    MSR(VBAR_EL2, vec_el2);
    MSR(VBAR_EL1, vec_el1);
    report("vgic3", "sre_el2", MRS(S3_4_C12_C9_5));
    report("vgic3", "vtr", MRS(S3_4_C12_C11_1));
    report("vgic3", "vmcr0", MRS(S3_4_C12_C11_7));
    report("vgic3", "elrsr0", MRS(S3_4_C12_C11_5));
    report("vgic3", "hcr0", MRS(S3_4_C12_C11_0));
    /* The physical GIC: the redistributor awake, PPI 25 group 1 enabled,
     * PPI 27 group 1 and active (a hardware list register's). */
    R32(GICD + 0x000) = 2;
    R32(GICR + 0x014) = 0;
    R32(SGI + 0x080) = (1u << 25) | (1u << 27);
    R32(SGI + 0x100) = 1u << 25;
    R32(SGI + 0x300) = 1u << 27;
    MSR(S3_0_C4_C6_0, 0xff);              /* PMR */
    MSR(S3_0_C12_C12_7, 1);               /* IGRPEN1 */
    /* The list registers. */
    MSR(S3_4_C12_C12_0, LR(40, 0, 0x50, 1, 1, 0, 1));      /* EOI maintenance */
    MSR(S3_4_C12_C12_1, LR(41, 0, 0x28, 1, 1, 0, 0));      /* higher priority */
    MSR(S3_4_C12_C12_2, LR(60, 0, 0x30, 1, 0, 0, 0));      /* group 0: FIQ */
    MSR(S3_4_C12_C12_3, LR(27, 27, 0x5f, 1, 1, 1, 0));     /* hardware, prio low bits dropped */
    report("vgic3", "lr3", MRS(S3_4_C12_C12_3));
    report("vgic3", "elrsr", MRS(S3_4_C12_C11_5));
    /* VMCR: VENG0, VENG1, VPMR 0xf8, VBPR0 2, VBPR1 3; a VBPR1 of 0 rises
     * to its minimum. HCR: En, UIE, LRENPIE, NPIE. */
    MSR(S3_4_C12_C11_7, 3 | (0ull << 18) | (2ull << 21) | (0xf8ull << 24));
    report("vgic3", "vmcr", MRS(S3_4_C12_C11_7));
    MSR(S3_4_C12_C11_0, 1 | 2 | 4 | 8);
    report("vgic3", "misr", MRS(S3_4_C12_C11_2));
    MSR(HCR_EL2, (1ULL << 31) | (1 << 4) | (1 << 3));   /* RW, IMO, FMO */
    u64 from = nlog;
    run_at(el1_guest, SPSR_EL1H, TOP(stk_el1));
    for (int i = 0; i <= 10; i++) report("guest", "reg", g_regs[i]);
    report("guest", "virqs", nv);
    for (u64 i = 0; i < nv && i < NV; i++) {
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
    report_log("vgic3", from);
    report("vgic3", "lr0", MRS(S3_4_C12_C12_0));
    report("vgic3", "lr1", MRS(S3_4_C12_C12_1));
    report("vgic3", "lr2", MRS(S3_4_C12_C12_2));
    report("vgic3", "lr3_end", MRS(S3_4_C12_C12_3));
    report("vgic3", "hcr_end", MRS(S3_4_C12_C11_0));
    report("vgic3", "misr_end", MRS(S3_4_C12_C11_2));
    report("vgic3", "ap0r_end", MRS(S3_4_C12_C8_0));
    report("vgic3", "ap1r_end", MRS(S3_4_C12_C9_0));
    report("vgic3", "eisr_end", MRS(S3_4_C12_C11_3));
    report("vgic3", "elrsr_end", MRS(S3_4_C12_C11_5));
    report("vgic3", "vmcr_end", MRS(S3_4_C12_C11_7));
    report("vgic3", "ppi_active", R32(SGI + 0x300));
    /* The traps. */
    MSR(S3_4_C12_C11_0, 1 | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14));
    from = nlog;
    run_at(el1_traps, SPSR_EL1H, TOP(stk_el1));
    report_log("traps", from);
    MSR(S3_4_C12_C11_0, 0);
    MSR(HCR_EL2, 1ULL << 31);
    return 0;
}
