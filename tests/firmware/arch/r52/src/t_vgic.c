/* t_vgic: virtual interrupts on the Cortex-R52 against QEMU's mps3-an536
 * (PLAN.md M33 FT-2, the leftovers): a hypervisor in Hyp mode drives the
 * GICv3's virtual CPU interface through the AArch32 ICH registers and its
 * guest in SVC mode takes what it injects.
 *  1. The reset values; four list registers -- two group 1 vINTIDs at two
 *     priorities (one with EOI maintenance), a group 0 one (a virtual FIQ),
 *     a hardware one whose physical PPI 27 is active -- under ICH_VMCR and
 *     ICH_HCR (En, UIE, LRENPIE, NPIE) and HCR.IMO/FMO. The guest reads the
 *     ICV registers through the ICC encodings, takes the virtual IRQs and
 *     the FIQ (IAR, RPR, the active priorities, ISR; EOImode 1 with DIR; an
 *     EOI naming nothing: EOIcount) and Hyp mode the maintenance interrupt
 *     (PPI 25: MISR, EISR, ELRSR, the list register).
 *  2. Preemption: in the handler of a priority-0x80 vIRQ the hypervisor
 *     injects one at 0x40 and one at 0x80; with IRQs unmasked the first
 *     nests (RPR and AP1R0 inside), the second waits for the EOI. The
 *     binary point groups priorities (VBPR1 4: 0x48 does not preempt 0x40).
 *  3. HCR.VI and HCR.VF: a virtual IRQ and FIQ with no list register (IAR
 *     reads 1023), ISR's bits.
 *  4. A list register pending with HCR.IMO clear, or in Hyp mode, or under
 *     the virtual group's enable clear: nothing is taken.
 *  5. Maintenance by the group enables (VGrp0DIE/VGrp1DIE as QEMU has
 *     them, VGrp0EIE/VGrp1EIE), a
 *     pending-and-active list register, a WFI woken by a virtual IRQ
 *     behind CPSR.I. */
#include "rt.h"

#define N "t_vgic"
#define GICD 0xf0000000u
#define GICR 0xf0100000u
#define SGI  0xf0110000u
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define S(o) REG32(SGI + (o))

#define PMR()       MRC(0, 4, 6, 0)
#define SET_PMR(v)  MCR(0, 4, 6, 0, v)
#define IAR0()      MRC(0, 12, 8, 0)
#define EOIR0(v)    MCR(0, 12, 8, 1, v)
#define HPPIR0()    MRC(0, 12, 8, 2)
#define BPR0()      MRC(0, 12, 8, 3)
#define AP0R0()     MRC(0, 12, 8, 4)
#define AP1R0()     MRC(0, 12, 9, 0)
#define DIR(v)      MCR(0, 12, 11, 1, v)
#define RPR()       MRC(0, 12, 11, 3)
#define IAR1()      MRC(0, 12, 12, 0)
#define EOIR1(v)    MCR(0, 12, 12, 1, v)
#define HPPIR1()    MRC(0, 12, 12, 2)
#define BPR1()      MRC(0, 12, 12, 3)
#define SET_BPR1(v) MCR(0, 12, 12, 3, v)
#define CTLR()      MRC(0, 12, 12, 4)
#define SET_CTLR(v) MCR(0, 12, 12, 4, v)
#define IGRPEN0()   MRC(0, 12, 12, 6)
#define IGRPEN1()   MRC(0, 12, 12, 7)
#define SET_IGRPEN0(v) MCR(0, 12, 12, 6, v)
#define SET_IGRPEN1(v) MCR(0, 12, 12, 7, v)
#define ISR()       MRC(0, 12, 1, 0)

#define ICH_AP0R0() MRC(4, 12, 8, 0)
#define ICH_AP1R0() MRC(4, 12, 9, 0)
#define ICH_HCR()   MRC(4, 12, 11, 0)
#define SET_ICH_HCR(v) MCR(4, 12, 11, 0, v)
#define ICH_VTR()   MRC(4, 12, 11, 1)
#define ICH_MISR()  MRC(4, 12, 11, 2)
#define ICH_EISR()  MRC(4, 12, 11, 3)
#define ICH_ELRSR() MRC(4, 12, 11, 5)
#define ICH_VMCR()  MRC(4, 12, 11, 7)
#define SET_ICH_VMCR(v) MCR(4, 12, 11, 7, v)
#define HCR()       MRC(4, 1, 1, 0)
#define SET_HCR(v)  MCR(4, 1, 1, 0, v)

#define HCR_FMO (1u << 3)
#define HCR_IMO (1u << 4)
#define HCR_VF  (1u << 6)
#define HCR_VI  (1u << 7)

/* A list register's two words: LRC (state, HW, group, priority, the
 * physical INTID or the EOI bit) and LR (the virtual INTID). */
#define LRC(pid, prio, state, grp1, hw, eoi) \
    ((u32)(pid) | ((u32)(eoi) << 9) | ((u32)(prio) << 16) | ((u32)(grp1) << 28) | ((u32)(hw) << 29) | ((u32)(state) << 30))
static u32 lr_lo(u32 n) {
    switch (n) {
    case 0: return MRC(4, 12, 12, 0);
    case 1: return MRC(4, 12, 12, 1);
    case 2: return MRC(4, 12, 12, 2);
    default: return MRC(4, 12, 12, 3);
    }
}
static u32 lr_hi(u32 n) {
    switch (n) {
    case 0: return MRC(4, 12, 14, 0);
    case 1: return MRC(4, 12, 14, 1);
    case 2: return MRC(4, 12, 14, 2);
    default: return MRC(4, 12, 14, 3);
    }
}
static void set_lr(u32 n, u32 vid, u32 hi) {
    switch (n) {
    case 0: MCR(4, 12, 14, 0, hi); MCR(4, 12, 12, 0, vid); break;
    case 1: MCR(4, 12, 14, 1, hi); MCR(4, 12, 12, 1, vid); break;
    case 2: MCR(4, 12, 14, 2, hi); MCR(4, 12, 12, 2, vid); break;
    default: MCR(4, 12, 14, 3, hi); MCR(4, 12, 12, 3, vid); break;
    }
}

/* What the guest saw at each virtual interrupt, and Hyp mode at each
 * maintenance interrupt. */
#define NV 24
static volatile u32 v_iar[NV], v_rpr[NV], v_ap0[NV], v_ap1[NV], v_isr[NV], nv;
#define NM 12
static volatile u32 m_iar[NM], m_misr[NM], m_eisr[NM], m_elrsr[NM], m_lr0[NM], m_hcr[NM], nm;
static volatile u32 hyp_traps, trap_hsr[4], phase;

static void hyp_call(void (*fn)(void)) {
    __asm__ volatile("mov r0, %0\n\thvc #3" :: "r"(fn) : "r0", "memory");
}
static void set_hcr(u32 v) {
    __asm__ volatile("mov r0, %0\n\thvc #1" :: "r"(v) : "r0", "memory");
}
static void set_ich_hcr(u32 v) {
    __asm__ volatile("mov r0, %0\n\thvc #2" :: "r"(v) : "r0", "memory");
}

static u32 vnote(u32 iar, u32 kind) {
    u32 n = nv;
    if (n < NV) {
        v_iar[n] = iar | (kind << 16);
        v_rpr[n] = RPR();
        v_ap0[n] = AP0R0();
        v_ap1[n] = AP1R0();
        v_isr[n] = ISR();
    }
    nv = n + 1;
    return n;
}

/* Phase 2's injection, from the guest's handler of vINTID 50. */
static void inject_nested(void) {
    set_lr(1, 51, LRC(0, 0x40, 1, 1, 0, 0));
    set_lr(2, 52, LRC(0, 0x80, 1, 1, 0, 0));
    set_lr(3, 53, LRC(0, 0x48, 1, 1, 0, 0));
}
static void clear_vi(void) { SET_HCR(HCR() & ~HCR_VI); }
static void clear_vf(void) { SET_HCR(HCR() & ~HCR_VF); }

void irq_c(u32 *f) {
    (void)f;
    u32 iar = IAR1();
    vnote(iar, 1);
    n_irq++;
    if (iar == 1023) {
        /* HCR.VI's: nothing to acknowledge; the hypervisor withdraws it. */
        hyp_call(clear_vi);
        return;
    }
    if (iar == 41) {
        /* EOImode 1 for this one: EOIR drops, DIR deactivates. */
        u32 c = CTLR();
        SET_CTLR(c | 2);
        EOIR1(iar);
        vnote(0x8000 | iar, 3);
        DIR(iar);
        SET_CTLR(c);
        return;
    }
    if (iar == 50) {
        hyp_call(inject_nested);
        vnote(HPPIR1(), 4);
        __asm__ volatile("cpsie i\n\tisb\n\tnop\n\tnop\n\tnop\n\tnop\n\tcpsid i" ::: "memory");
        vnote(HPPIR1(), 5);
    }
    if (iar == 51) {
        /* Nested in 50's handler: 0x48 is in 0x40's group under VBPR1 4
         * and does not preempt, unmasked or not. */
        __asm__ volatile("cpsie i\n\tisb\n\tnop\n\tnop\n\tcpsid i" ::: "memory");
    }
    EOIR1(iar);
}
void fiq_c(u32 *f) {
    (void)f;
    u32 iar = IAR0();
    vnote(iar, 2);
    n_fiq++;
    if (iar == 1023) {
        hyp_call(clear_vf);
        return;
    }
    EOIR0(iar);
}

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    if (off == 0x18 || off == 0x1c) {
        /* The maintenance interrupt (or anything physical). */
        u32 iar = IAR1();
        u32 n = nm;
        if (n < NM) {
            m_iar[n] = iar | (off << 16) | (phase << 24);
            m_misr[n] = ICH_MISR();
            m_eisr[n] = ICH_EISR();
            m_elrsr[n] = ICH_ELRSR();
            m_lr0[n] = lr_hi(0);
            m_hcr[n] = ICH_HCR();
        }
        nm = n + 1;
        /* Retire every list register that reports its EOI. */
        u32 eisr = ICH_EISR();
        for (u32 i = 0; i < 4; i++) if (eisr & (1u << i)) set_lr(i, 0, 0);
        /* Each condition holds while its enable is set: clear them. */
        u32 misr = ICH_MISR();
        u32 hcr = ICH_HCR();
        if (misr & 2) hcr &= ~2u;       /* U */
        if (misr & 4) hcr &= ~4u;       /* LRENP */
        if (misr & 8) hcr &= ~8u;       /* NP */
        if (misr & 0x10) hcr &= ~0x10u; /* VGrp0E */
        if (misr & 0x20) hcr &= ~0x20u; /* VGrp0D */
        if (misr & 0x40) hcr &= ~0x40u; /* VGrp1E */
        if (misr & 0x80) hcr &= ~0x80u; /* VGrp1D */
        SET_ICH_HCR(hcr);
        EOIR1(iar);
    } else if (off == 0x14 && ec == 0x12) {
        u32 imm = hsr & 0xffff;
        if (imm == 1) SET_HCR(h[H_R0]);
        if (imm == 2) SET_ICH_HCR(h[H_R0]);
        if (imm == 3) ((void (*)(void))h[H_R0])();
    } else if (off == 0x14) {
        if (hyp_traps < 4) trap_hsr[hyp_traps] = hsr;
        hyp_traps++;
        h[H_ELR] += (h[H_SPSR] & 0x20u) && ((*(volatile u16 *)h[H_ELR]) >> 11) < 0x1d ? 2 : 4;
    }
}

static void irqs_on(u32 nops) {
    __asm__ volatile("cpsie if\n\tisb" ::: "memory");
    for (u32 i = 0; i < nops; i++) __asm__ volatile("nop");
    __asm__ volatile("cpsid if\n\tisb" ::: "memory");
}

static u32 shown_v, shown_m;
static void show(const char *what) {
    report(what, "virqs", nv);
    for (u32 i = shown_v; i < nv && i < NV; i++) {
        report(what, "iar", v_iar[i]);
        report(what, "rpr", v_rpr[i]);
        report(what, "ap0r", v_ap0[i]);
        report(what, "ap1r", v_ap1[i]);
        report(what, "isr", v_isr[i]);
    }
    shown_v = nv;
    report(what, "maint", nm);
    for (u32 i = shown_m; i < nm && i < NM; i++) {
        report(what, "m_iar", m_iar[i]);
        report(what, "misr", m_misr[i]);
        report(what, "eisr", m_eisr[i]);
        report(what, "elrsr", m_elrsr[i]);
        report(what, "lrc0", m_lr0[i]);
        report(what, "ich_hcr", m_hcr[i]);
    }
    shown_m = nm;
}

/* The hypervisor's view, reported from Hyp mode. */
static const char *hyp_tag;
static void hyp_state(void) {
    const char *t = hyp_tag;
    for (u32 i = 0; i < 4; i++) {
        report(t, "lr", lr_lo(i));
        report(t, "lrc", lr_hi(i));
    }
    report(t, "ich_hcr", ICH_HCR());
    report(t, "misr", ICH_MISR());
    report(t, "eisr", ICH_EISR());
    report(t, "elrsr", ICH_ELRSR());
    report(t, "vmcr", ICH_VMCR());
    report(t, "ich_ap0r", ICH_AP0R0());
    report(t, "ich_ap1r", ICH_AP1R0());
    report(t, "hcr", HCR());
    report(t, "isr", ISR());
    report(t, "hppir1", HPPIR1());
    report(t, "ppi_active", S(0x300));
    report(t, "ppi_pending", S(0x200));
}
static void hyp_show(const char *tag) {
    hyp_tag = tag;
    hyp_call(hyp_state);
}

void hyp_boot(void) {
    report(N, "vtr", ICH_VTR());
    report(N, "vmcr0", ICH_VMCR());
    report(N, "elrsr0", ICH_ELRSR());
    report(N, "hcr0", ICH_HCR());
    report(N, "misr0", ICH_MISR());
    report(N, "eisr0", ICH_EISR());
    /* The physical GIC: the redistributor awake, PPI 25 (maintenance)
     * group 1 and enabled, PPI 27 group 1 and active (a hardware list
     * register's). */
    R(0x14) = 0;
    D(0x000) = 3;
    S(0x080) = (1u << 25) | (1u << 27);
    S(0x100) = 1u << 25;
    S(0x300) = 1u << 27;
    SET_PMR(0xff);
    SET_IGRPEN1(1);
    /* The list registers. */
    set_lr(0, 40, LRC(0, 0x50, 1, 1, 0, 1));      /* EOI maintenance */
    set_lr(1, 41, LRC(0, 0x28, 1, 1, 0, 0));      /* a higher priority */
    set_lr(2, 60, LRC(0, 0x30, 1, 0, 0, 0));      /* group 0: a virtual FIQ */
    set_lr(3, 27, LRC(27, 0x5f, 1, 1, 1, 0));     /* hardware; the priority's low bits dropped */
    report(N, "lr3", lr_lo(3));
    report(N, "lrc3", lr_hi(3));
    report(N, "elrsr", ICH_ELRSR());
    /* VMCR: VENG0, VENG1, VPMR 0xf8, VBPR0 2; a VBPR1 of 0 rises to its
     * minimum. ICH_HCR: En, UIE, LRENPIE, NPIE. */
    SET_ICH_VMCR(3u | (2u << 21) | (0xf8u << 24));
    report(N, "vmcr", ICH_VMCR());
    SET_ICH_HCR(1 | 2 | 4 | 8);
    report(N, "misr", ICH_MISR());
    report(N, "isr_hyp", ISR());
    SET_HCR(HCR_IMO | HCR_FMO);
    report(N, "isr_hyp_imo", ISR());
}

static void p2_setup(void) {
    for (u32 i = 0; i < 4; i++) set_lr(i, 0, 0);
    set_lr(0, 50, LRC(0, 0x80, 1, 1, 0, 0));
    SET_ICH_VMCR(3u | (4u << 18) | (2u << 21) | (0xf8u << 24));
    SET_ICH_HCR(1);
}
static void p3_vi(void) { SET_HCR(HCR() | HCR_VI); }
static void p3_vf(void) { SET_HCR(HCR() | HCR_VF); }
static void p4_setup(void) {
    for (u32 i = 0; i < 4; i++) set_lr(i, 0, 0);
    set_lr(0, 70, LRC(0, 0x60, 1, 1, 0, 0));
    SET_HCR(HCR_FMO);
}
static volatile u32 hyp_taken;
static void p4_hyp(void) {
    /* Hyp mode itself, unmasked, with the list register pending. */
    SET_HCR(HCR_IMO | HCR_FMO);
    u32 before = nm;
    __asm__ volatile("cpsie if\n\tisb\n\tnop\n\tnop\n\tcpsid if" ::: "memory");
    hyp_taken = nm - before;
    report("hyp", "isr", ISR());
    report("hyp", "iar1", IAR1());       /* the physical one: nothing */
    report("hyp", "lrc0", lr_hi(0));
}
static void p5_setup(void) {
    for (u32 i = 0; i < 4; i++) set_lr(i, 0, 0);
    /* Pending and active, with EOI maintenance; a second one pending. */
    set_lr(0, 80, LRC(0, 0x60, 3, 1, 0, 1));
    set_lr(1, 81, LRC(0, 0x70, 1, 0, 0, 0));
    SET_ICH_VMCR(3u | (2u << 21) | (0xf8u << 24));
    /* En, VGrp0DIE, VGrp1DIE: neither group is disabled, so no interrupt. */
    SET_ICH_HCR(1 | 0x20 | 0x80);
}
static void p5_grpe(void) { SET_ICH_HCR(1 | 0x10 | 0x40); }
static void p5_wfi(void) {
    for (u32 i = 0; i < 4; i++) set_lr(i, 0, 0);
    set_lr(2, 90, LRC(0, 0x20, 1, 1, 0, 0));
    SET_ICH_HCR(1);
}

int main(void) {
    /* 1. The guest's view before anything is taken. */
    phase = 1;
    report("guest", "hppir1", HPPIR1());
    report("guest", "hppir0", HPPIR0());
    report("guest", "ctlr", CTLR());
    report("guest", "pmr", PMR());
    report("guest", "bpr0", BPR0());
    report("guest", "bpr1", BPR1());
    report("guest", "igrpen", IGRPEN0() | (IGRPEN1() << 1));
    report("guest", "rpr", RPR());
    report("guest", "isr", ISR());
    /* BPR writes: VBPR1 below its minimum, then CBPR. */
    SET_BPR1(0);
    report("guest", "bpr1 min", BPR1());
    SET_CTLR(1);
    report("guest", "bpr1 cbpr", BPR1() | (CTLR() << 8));
    SET_CTLR(0);
    SET_BPR1(3);
    irqs_on(8);
    show("p1");
    /* An EOI naming nothing active, with a priority to drop: EOIcount. */
    MCR(0, 12, 9, 0, 1u);
    EOIR1(77);
    report("guest", "ap1r after eoi", AP1R0());
    irqs_on(4);
    show("p1b");
    /* An SGI: trapped while IMO/FMO are set. */
    __asm__ volatile("mcrr p15, 0, %0, %1, c12\n\tisb" :: "r"((1u << 24) | 1u), "r"(0u) : "memory");
    report("guest", "traps", hyp_traps);
    report("guest", "trap hsr", trap_hsr[0]);
    hyp_show("h1");

    /* 2. Preemption. */
    phase = 2;
    hyp_call(p2_setup);
    report("p2", "bpr1", BPR1());
    irqs_on(8);
    show("p2");
    hyp_show("h2");

    /* 3. HCR.VI, then HCR.VF. */
    phase = 3;
    hyp_call(p3_vi);
    report("p3", "isr vi", ISR());
    report("p3", "hppir1", HPPIR1());
    irqs_on(4);
    hyp_call(p3_vf);
    report("p3", "isr vf", ISR());
    irqs_on(4);
    show("p3");

    /* 4. Pending in a list register, but HCR.IMO clear: nothing; the ICC
     * registers of group 1 are the physical interface's again. Then in
     * Hyp mode. */
    phase = 4;
    hyp_call(p4_setup);
    report("p4", "isr", ISR());
    report("p4", "hppir1", HPPIR1());
    irqs_on(4);
    show("p4");
    hyp_call(p4_hyp);
    report("p4", "hyp_taken", hyp_taken);
    report("p4", "isr imo", ISR());
    /* The virtual group 1 disabled: pending, not signalled. */
    SET_IGRPEN1(0);
    report("p4", "isr grp off", ISR());
    report("p4", "hppir1 grp off", HPPIR1());
    irqs_on(4);
    show("p4b");
    SET_IGRPEN1(1);
    irqs_on(4);
    show("p4c");

    /* 5. The group-enable maintenance interrupts, a pending-and-active
     * list register, WFI. */
    phase = 5;
    hyp_call(p5_setup);
    report("p5", "hppir0", HPPIR0());
    report("p5", "hppir1", HPPIR1());
    /* QEMU's VGrp0D looks at VENG1 (maintenance_interrupt_state): group
     * 0 disabled raises nothing, group 1 disabled raises both. */
    SET_IGRPEN0(0);
    show("p5 grp0 off");
    SET_IGRPEN0(1);
    SET_IGRPEN1(0);
    show("p5 grp1 off");
    SET_IGRPEN1(1);
    hyp_call(p5_grpe);              /* VGrp0E and VGrp1E: at once */
    show("p5 grp on");
    irqs_on(4);
    show("p5");
    hyp_show("h5");
    hyp_call(p5_wfi);
    report("p5", "isr before wfi", ISR());
    __asm__ volatile("wfi" ::: "memory");
    report("p5", "isr after wfi", ISR());
    irqs_on(2);
    show("p5 wfi");
    hyp_show("h5b");
    set_ich_hcr(0);
    set_hcr(0);
    return 0;
}
