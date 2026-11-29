/* t_hyp (PLAN.md M24 RVF-4): the hypervisor extension's registers and
 * traps on QEMU's rv64 hart with h=on, no translation (hgatp and vsatp
 * Bare) -- t_hyp2 has the two stages. What the CSRs hold: misa's H,
 * mideleg's read-one VS bits, hideleg/hedeleg/hcounteren/henvcfg/hgatp/
 * vsatp's WARL masks, hstatus (VSXL reads 2, the rest held), htinst
 * ignoring writes, mtinst/mtval2/htval held, hgeie/hgeip zero, mstatus's
 * MPV and GVA not writable, vsstatus held whole; hvip, hip, hie, vsip and
 * vsie as views of mip and mie (VS bits as S ones through hideleg). The
 * swap: HS's sscratch/stvec/sepc/scause/stval/satp kept while the guest's
 * vs* are live in VS. Entering VS and VU by SRET with hstatus.SPV, back by
 * ECALL (cause 10 from VS, 8 from VU) with MPV set; the time CSR plus
 * htimedelta in V. The virtual instruction exception (cause 22, mtval the
 * bits) from VS and VU: H and VS CSRs, HLV, HFENCE, SRET with VTSR (and
 * from VU), WFI with VTW (and from VU), SFENCE.VMA and satp with VTVM,
 * counters past hcounteren; what stays illegal (M's CSRs, a read-only one
 * written, HLV from U without HU). Delegation: medeleg to HS (hstatus.SPV,
 * SPVP), hedeleg to VS (the VS vector; HS's registers untouched); VSSIP
 * and VSTIP through hvip, to VS by hideleg (taken as SSIP and STIP) and to
 * HS without it (cause 2). Traps not delegated print in M-mode. */
#include "common.h"

#define NAME "t_hyp"
#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")
#define CSRR(c) ({ ureg v_; __asm__ volatile("csrr %0, " #c : "=r"(v_) :: "memory"); v_; })
#define CSRW(c, v) __asm__ volatile("csrw " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRS(c, v) __asm__ volatile("csrs " #c ", %0" :: "r"((ureg)(v)) : "memory")
#define CSRC(c, v) __asm__ volatile("csrc " #c ", %0" :: "r"((ureg)(v)) : "memory")

#define HS_SPV (1ul << 7)
#define HS_SPVP (1ul << 8)
#define HS_HU (1ul << 9)
#define HS_VTVM (1ul << 20)
#define HS_VTW (1ul << 21)
#define HS_VTSR (1ul << 22)

extern char run_in_ecall[], run_in_resume[];
static volatile u32 n_traps;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    ureg st = CSRR(mstatus);
    if ((cause == 8 || cause == 9 || cause == 10) && epc == (ureg)run_in_ecall) {
        CSRS(mstatus, 3ul << 11);
        return (ureg)run_in_resume;
    }
    n_traps++;
    reportr(NAME, "mcause", cause);
    reportr(NAME, "mepc", epc);
    reportr(NAME, "mtval", tval);
    reportr(NAME, "mtval2", CSRR(mtval2));
    reportr(NAME, "mtinst", CSRR(mtinst));
    report(NAME, "mpv.gva.mpp", (u32)((st >> 38) & 3) << 4 | (u32)((st >> 11) & 3));
    if (cause >> 63) {
        /* An interrupt here: drop every VS source. */
        CSRC(mip, 0x444);
        return epc;
    }
    return epc + 4;
}

/* VS and VU: hs_to_v, run from HS by run_in(1, ...), enters v_target at
 * v_level (1 VS, 0 VU) by SRET with hstatus.SPV; it comes back to M by the
 * ECALL at run_in_ecall (ra). */
volatile ureg v_target, v_level;
__asm__(
    ".globl hs_to_v\n"
    "hs_to_v:\n"
    "  la t0, v_target\n  ld t0, 0(t0)\n  csrw sepc, t0\n"
    "  li t0, 0x80\n  csrs hstatus, t0\n"
    "  li t0, 0x100\n  csrc sstatus, t0\n"
    "  la t0, v_level\n  ld t0, 0(t0)\n  slli t0, t0, 8\n  csrs sstatus, t0\n"
    "  sret\n");
extern char hs_to_v[];

/* An HS vector for an interrupt meant for the guest that HS takes: records
 * scause in s_rec[0], drops hvip, back by SRET. */
__asm__(
    ".balign 4\n"
    ".globl hs_vec\n"
    "hs_vec:\n"
    "  csrw sscratch, t0\n  csrw hvip, zero\n  la t0, s_rec\n"
    "  sd t1, 24(t0)\n  csrr t1, scause\n  sd t1, 0(t0)\n  ld t1, 24(t0)\n"
    "  csrr t0, sscratch\n  sret\n");
extern char hs_vec[];

static void run_v(int level, void (*f)(void)) {
    v_target = (ureg)f;
    v_level = (ureg)level;
    run_in(1, (void (*)(void))hs_to_v);
}

volatile ureg got[16];

/* -- what the CSRs hold ---------------------------------------------------- */

static ureg wr_hstatus(ureg v) { CSRW(hstatus, v); return CSRR(hstatus); }

static void csrs_m(void) {
    reportr(NAME, "misa", CSRR(misa));
    reportr(NAME, "mideleg", CSRR(mideleg));
    CSRW(mideleg, 0);
    reportr(NAME, "mideleg=0", CSRR(mideleg));
    CSRW(mideleg, ~0ul);
    reportr(NAME, "mideleg=~0", CSRR(mideleg));
    CSRW(mideleg, 0);
    CSRW(medeleg, ~0ul);
    reportr(NAME, "medeleg=~0", CSRR(medeleg));
    CSRW(medeleg, 0);
    CSRW(hideleg, ~0ul);
    reportr(NAME, "hideleg=~0", CSRR(hideleg));
    CSRW(hideleg, 0);
    CSRW(hedeleg, ~0ul);
    reportr(NAME, "hedeleg=~0", CSRR(hedeleg));
    CSRW(hedeleg, 0);
    reportr(NAME, "hstatus", CSRR(hstatus));
    reportr(NAME, "hstatus=~0", wr_hstatus(~0ul));
    reportr(NAME, "hstatus=0", wr_hstatus(0));
    CSRW(hcounteren, ~0ul);
    reportr(NAME, "hcounteren=~0", CSRR(hcounteren));
    CSRW(henvcfg, ~0ul);
    reportr(NAME, "henvcfg=~0", CSRR(henvcfg));
    CSRW(henvcfg, 0);
    CSRW(htval, 0x123456789abcdeful);
    reportr(NAME, "htval", CSRR(htval));
    CSRW(htinst, 0x1234);
    reportr(NAME, "htinst", CSRR(htinst));
    CSRW(mtinst, 0x5678);
    reportr(NAME, "mtinst", CSRR(mtinst));
    CSRW(mtval2, 0x9abc);
    reportr(NAME, "mtval2", CSRR(mtval2));
    CSRW(hgeie, ~0ul);
    reportr(NAME, "hgeie", CSRR(hgeie));
    reportr(NAME, "hgeip", CSRR(hgeip));
    CSRW(htimedelta, 0x1000);
    reportr(NAME, "htimedelta", CSRR(htimedelta));
    /* hgatp: Sv39x4 and Sv48x4 kept, Sv57x4 and a reserved mode not. */
    CSRW(hgatp, 8ul << 60 | 0xffffful << 44 | 0x12345);
    reportr(NAME, "hgatp=8", CSRR(hgatp));
    CSRW(hgatp, 10ul << 60 | 1);
    reportr(NAME, "hgatp=10", CSRR(hgatp));
    CSRW(hgatp, 9ul << 60 | 2);
    reportr(NAME, "hgatp=9", CSRR(hgatp));
    CSRW(hgatp, 0);
    CSRW(vsatp, 5ul << 60 | 3);
    reportr(NAME, "vsatp=5", CSRR(vsatp));
    CSRW(vsatp, 8ul << 60 | 3);
    reportr(NAME, "vsatp=8", CSRR(vsatp));
    CSRW(vsatp, 0);
    /* vsstatus holds what it is written (SDT not; UXL 0 kept, 3 as 2). */
    ureg vs0 = CSRR(vsstatus);
    reportr(NAME, "vsstatus", vs0);
    CSRW(vsstatus, 0x7fffffffffffffeful);
    reportr(NAME, "vsstatus=~", CSRR(vsstatus));
    CSRW(vsstatus, 0);
    reportr(NAME, "vsstatus=0", CSRR(vsstatus));
    CSRW(vsstatus, vs0);
    /* MPV and GVA: not writable through mstatus. */
    CSRS(mstatus, 3ul << 38);
    reportr(NAME, "mstatus mpv/gva", CSRR(mstatus) & (3ul << 38));
    /* sstatus's view. */
    reportr(NAME, "sstatus", CSRR(sstatus));
    reportr(NAME, "henvcfg", CSRR(henvcfg));
}

static void csrs_ip(void) {
    /* hvip's VS bits are mip's; hvip reads all of mip. */
    CSRW(hvip, ~0ul);
    reportr(NAME, "hvip=~0", CSRR(hvip));
    reportr(NAME, "mip", CSRR(mip));
    reportr(NAME, "hip", CSRR(hip));
    CSRC(hvip, 0x400);
    reportr(NAME, "hip-vseip", CSRR(hip));
    /* vsip: the VS bits hideleg gives, shifted down. */
    reportr(NAME, "vsip/0", CSRR(vsip));
    CSRW(hideleg, 0x444);
    reportr(NAME, "vsip/444", CSRR(vsip));
    CSRW(vsip, 0);
    reportr(NAME, "mip after vsip=0", CSRR(mip));
    CSRW(vsip, ~0ul);
    reportr(NAME, "mip after vsip=~0", CSRR(mip));
    CSRW(hip, 0);
    reportr(NAME, "mip after hip=0", CSRR(mip));
    CSRW(mip, 0x444);
    reportr(NAME, "hvip after mip", CSRR(hvip));
    CSRW(mip, 0);
    /* hie, vsie: views of mie. */
    CSRW(mie, 0);
    CSRW(hie, ~0ul);
    reportr(NAME, "hie=~0", CSRR(hie));
    reportr(NAME, "mie", CSRR(mie));
    reportr(NAME, "vsie", CSRR(vsie));
    CSRW(vsie, 0x2);
    reportr(NAME, "mie after vsie=2", CSRR(mie));
    CSRW(hideleg, 0x4);
    reportr(NAME, "vsie/4", CSRR(vsie));
    CSRW(mie, ~0ul);
    reportr(NAME, "mie=~0", CSRR(mie));
    reportr(NAME, "sie", CSRR(sie));
    CSRW(mideleg, 0x222);
    reportr(NAME, "sie/222", CSRR(sie));
    reportr(NAME, "sip/222", CSRR(sip));
    CSRW(mie, 0);
    CSRW(mideleg, 0);
    CSRW(hideleg, 0);
}

/* -- the swap -------------------------------------------------------------- */

static void in_vs_swap(void) {
    got[0] = CSRR(sscratch);
    got[1] = CSRR(stvec);
    got[2] = CSRR(sepc);
    got[3] = CSRR(scause);
    got[4] = CSRR(stval);
    got[5] = CSRR(satp);
    got[6] = CSRR(sstatus);
    got[7] = CSRR(time);
    CSRW(sscratch, 0x5c5c);
    CSRW(stval, 0x7a7a);
    CSRW(sepc, 0x80001232);
}

static void swap(void) {
    CSRW(sscratch, 0x1111);
    CSRW(stvec, 0x80000100);
    CSRW(stval, 0x3333);
    CSRW(vsscratch, 0xaaaa);
    CSRW(vstvec, 0x80000201);
    CSRW(vsepc, 0x80000302);
    CSRW(vscause, 0xcc);
    CSRW(vstval, 0xdd);
    CSRW(vsatp, 0);
    CSRW(vsstatus, 0x200000002ul | 1ul << 18);   /* UXL 2, SIE, SUM */
    CSRW(hcounteren, ~0ul);
    CSRW(mcounteren, ~0ul);
    CSRW(htimedelta, 0x100000000ul);
    ureg t0 = CSRR(time);
    run_v(1, in_vs_swap);
    for (int i = 0; i < 7; i++) reportr(NAME, "vs sees", got[i]);
    reportr(NAME, "vs time - m time > delta", got[7] - t0 >= 0x100000000ul);
    reportr(NAME, "sscratch", CSRR(sscratch));
    reportr(NAME, "stval", CSRR(stval));
    reportr(NAME, "vsscratch", CSRR(vsscratch));
    reportr(NAME, "vstval", CSRR(vstval));
    reportr(NAME, "vsepc", CSRR(vsepc));
    reportr(NAME, "vsstatus", CSRR(vsstatus));
    reportr(NAME, "hstatus", CSRR(hstatus));
    CSRW(htimedelta, 0);
}

/* -- virtual instruction exceptions ---------------------------------------- */

static void in_vs_virt(void) {
    X("csrr t0, hstatus");
    X("csrr t0, vsstatus");
    X("csrw hgatp, zero");
    X("csrr t0, mstatus");         /* M's: illegal */
    X("csrw time, zero");          /* read-only: illegal */
    X("csrr t0, sstatus");         /* fine */
    X("hfence.vvma");
    X("hfence.gvma");
    X("hlv.w t0, (sp)");
    X("hsv.w t0, (sp)");
    X("csrr t0, cycle");           /* hcounteren.CY clear */
    X("csrr t0, instret");         /* set: fine */
    X("sfence.vma");               /* VTVM clear: fine */
    X("ecall");                    /* cause 10 */
}

static void in_vs_traps(void) {
    X("sfence.vma");               /* VTVM */
    X("csrr t0, satp");            /* VTVM */
    X("wfi");                      /* VTW */
    X("sret");                     /* VTSR */
}

static void in_vu_virt(void) {
    X("csrr t0, sstatus");
    X("csrr t0, hstatus");
    X("csrr t0, mstatus");
    X("sret");
    X("wfi");
    X("sfence.vma");
    X("hlv.w t0, (sp)");
    X("csrr t0, instret");         /* scounteren clear */
    X("ecall");                    /* cause 8 */
}

static void in_u_hlv(void) {
    X("hlv.w t0, (sp)");           /* without HU: illegal */
}

static void in_u_hlv_hu(void) {
    X("hlv.d t0, (sp)");           /* with HU: fine */
    X("hsv.d t0, (sp)");
}

static void virt_insns(void) {
    pmp_open();
    CSRW(hcounteren, 1ul << 2);
    CSRW(mcounteren, ~0ul);
    CSRW(scounteren, 0);
    run_v(1, in_vs_virt);
    CSRW(hstatus, HS_VTVM | HS_VTW | HS_VTSR);
    run_v(1, in_vs_traps);
    run_v(0, in_vu_virt);
    CSRW(hstatus, 0);
    run_in(0, in_u_hlv);
    CSRW(hstatus, HS_HU);
    run_in(0, in_u_hlv_hu);
    CSRW(hstatus, 0);
}

/* -- delegation -------------------------------------------------------------- */

static void in_vs_deleg(void) {
    X("csrr t0, mstatus");         /* illegal: hedeleg gives it to VS */
    X("ebreak");                   /* medeleg only: HS */
    got[0] = s_rec[0];
}

static void in_vu_deleg(void) {
    X(".word 0");                  /* illegal: to VS */
}

static void deleg(void) {
    CSRW(stvec, (ureg)s_vector);
    CSRW(vstvec, (ureg)s_vector);
    CSRW(medeleg, (1ul << 2) | (1ul << 3));
    CSRW(hedeleg, 1ul << 2);
    run_v(1, in_vs_deleg);
    reportr(NAME, "vs saw", got[0]);
    reportr(NAME, "s_rec cause", s_rec[0]);
    reportr(NAME, "s_rec epc", s_rec[1]);
    reportr(NAME, "s_rec tval", s_rec[2]);
    reportr(NAME, "scause", CSRR(scause));
    reportr(NAME, "sepc", CSRR(sepc));
    reportr(NAME, "vscause", CSRR(vscause));
    reportr(NAME, "vsepc", CSRR(vsepc));
    reportr(NAME, "vstval", CSRR(vstval));
    reportr(NAME, "hstatus", CSRR(hstatus));
    reportr(NAME, "htval", CSRR(htval));
    reportr(NAME, "htinst", CSRR(htinst));
    run_v(0, in_vu_deleg);
    reportr(NAME, "vu: vscause", CSRR(vscause));
    reportr(NAME, "vu: vsepc", CSRR(vsepc));
    reportr(NAME, "vu: vsstatus", CSRR(vsstatus));
    CSRW(medeleg, 0);
    CSRW(hedeleg, 0);
}

/* -- VS interrupts ------------------------------------------------------------ */

static void in_vs_wait(void) {
    CSRS(sstatus, 2);              /* the guest's SIE */
    CSRS(sie, 0x222);
    for (volatile int i = 0; i < 20; i++) { }
    got[0] = s_rec[0];
    got[1] = CSRR(sip);
    got[2] = CSRR(sie);
}

static void vs_interrupts(void) {
    CSRW(stvec, (ureg)s_vector);
    CSRW(vstvec, (ureg)s_vector);
    CSRW(mideleg, 0x222);
    /* VSSIP to the guest (hideleg): taken as SSIP. */
    CSRW(hideleg, 0x4);
    CSRW(mie, 0x4);
    CSRW(hvip, 0x4);
    s_rec[0] = 0;
    run_v(1, in_vs_wait);
    reportr(NAME, "vs irq cause", got[0]);
    reportr(NAME, "vs sip", got[1]);
    reportr(NAME, "vs sie", got[2]);
    reportr(NAME, "s_rec epc>0", s_rec[1] != 0);
    reportr(NAME, "mip", CSRR(mip));
    /* ... and without hideleg: HS takes it as cause 2. */
    CSRW(stvec, (ureg)hs_vec);
    CSRW(hideleg, 0);
    CSRW(hvip, 0x4);
    s_rec[0] = 0;
    CSRW(sie, 0);
    run_v(1, in_vs_wait);
    reportr(NAME, "hs irq cause", s_rec[0]);
    reportr(NAME, "hstatus", CSRR(hstatus));
    CSRW(hvip, 0);
    CSRW(stvec, (ureg)s_vector);
    /* VSTIP via hvip, to the guest. */
    CSRW(hideleg, 0x40);
    CSRW(mie, 0x40);
    CSRW(hvip, 0x40);
    s_rec[0] = 0;
    run_v(1, in_vs_wait);
    reportr(NAME, "vstip cause", s_rec[0]);
    CSRW(hvip, 0);
    CSRW(mie, 0);
    CSRW(mideleg, 0);
    CSRW(hideleg, 0);
}

int main(void) {
    pmp_open();
    csrs_m();
    csrs_ip();
    swap();
    virt_insns();
    deleg();
    vs_interrupts();
    report(NAME, "traps", n_traps);
    return 0;
}
