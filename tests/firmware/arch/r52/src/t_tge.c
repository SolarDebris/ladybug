/* t_tge: HCR.TGE on the Cortex-R52, as far as QEMU's AArch32 EL2 has it
 * (PLAN.md M33 FT-2, the R52's leftovers (5)). Every exception that would
 * go to EL1 goes to Hyp mode's trap vector with the syndrome it had
 * (raise_exception; a trapped FP access as uncategorized); the EL1 MPU
 * stays on (its faults go to Hyp mode too); HCR's VI, VF, TVM,
 * TID3, TACR, TSW, TTLB read as clear (arm_hcr_el2_eff) while TWI stays;
 * IRQ and FIQ go to Hyp mode whatever CPSR masks. QEMU lets SVC mode run
 * with TGE set, so each case is made in SVC mode and again in User mode. */
#include "rt.h"

#define N "t_tge"
#define AREA  0x28000000u   /* DDR no EL1 MPU region covers */
#define GICD 0xf0000000u
#define GICR 0xf0100000u
#define D(o) REG32(GICD + (o))
#define R(o) REG32(GICR + (o))
#define DB(o) (*(volatile u8 *)(GICD + (o)))

#define HCR_VF  (1u << 6)
#define HCR_VI  (1u << 7)
#define HCR_TWI (1u << 13)
#define HCR_TID3 (1u << 18)
#define HCR_TACR (1u << 21)
#define HCR_TSW (1u << 22)
#define HCR_TTLB (1u << 25)
#define HCR_TVM (1u << 26)
#define HCR_TGE (1u << 27)

static volatile u32 ev_off, ev_hsr, ev_mode, ev_far, ev_n, ev_iar;
static volatile u32 n_svc1, hcr_now;
void run_user(void (*fn)(void));

__asm__(
    "    .text\n"
    "    .arm\n"
    "    .global run_user\n"
    "run_user:\n"
    "    push {r4-r11, lr}\n"
    "    svc #0x70\n"               /* under TGE: Hyp mode sends r0 to User mode */
    "    .global run_user_ret\n"
    "run_user_ret:\n"
    "    pop {r4-r11, pc}\n");
extern char run_user_ret[];

void svc_c(u32 *f) { (void)f; n_svc1++; }

void hyp_hook(u32 *h, u32 off, u32 hsr) {
    u32 ec = hsr >> 26;
    ev_n++;
    ev_off = off;
    ev_hsr = off < 0x18 ? hsr : 0;
    ev_mode = h[H_SPSR] & 0x1f;
    ev_far = last_hfar;
    if (off == 0x18 || off == 0x1c) {
        u32 id = off == 0x18 ? MRC(0, 12, 12, 0) : MRC(0, 12, 8, 0);
        ev_iar = id;
        if (off == 0x18) MCR(0, 12, 12, 1, id); else MCR(0, 12, 8, 1, id);
        return;
    }
    if (ec == 0x12) {
        /* HVC #1: HCR = r0. */
        if ((hsr & 0xffff) == 1) {
            hcr_now = h[H_R0];
            MCR(4, 1, 1, 0, hcr_now);
        }
        return;
    }
    if (ec == 0x11) {
        u32 imm = hsr & 0xffff;
        if (imm == 0x70) {
            /* To User mode at r0, on SVC mode's stack pointer less a gap. */
            u32 sp;
            __asm__ volatile("mrs %0, sp_svc" : "=r"(sp));
            sp -= 0x400;
            __asm__ volatile("msr sp_usr, %0" :: "r"(sp));
            h[H_ELR] = h[H_R0];
            h[H_SPSR] = (h[H_SPSR] & ~0x1fu) | 0x10u;
        } else if (imm == 0x71) {
            /* Back to SVC mode, in run_user. */
            h[H_ELR] = (u32)run_user_ret;
            h[H_SPSR] = (h[H_SPSR] & ~0x1fu) | 0x13u;
        }
        return;
    }
    /* Anything else: step over the instruction (all ARM here). */
    h[H_ELR] += 4;
}

static void hcr(u32 v) {
    register u32 r0 __asm__("r0") = v;
    __asm__ volatile("hvc #1" : "+r"(r0) :: "memory");
}

static void show(const char *what) {
    puts_(N ": -- ");
    puts_(what);
    putc_('\n');
    report(N, "events", ev_n);
    report(N, "off", ev_off);
    report(N, "hsr", ev_hsr);
    report(N, "from", ev_mode);
    ev_off = ev_hsr = ev_mode = 0xeeu;
}

static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }

/* The cases, in whatever mode calls them (SVC or User), TGE set. */
static void cases(void) {
    __asm__ volatile("svc #5" ::: "memory");
    show("svc");
    __asm__ volatile(".inst 0xe7f000f0" ::: "memory");
    show("udf");
    /* An unaligned LDREX: an alignment fault. */
    {
        u32 a = AREA + 0x101, v = 0;
        __asm__ volatile("ldrex %0, [%1]" : "+r"(v) : "r"(a) : "memory");
        show("ldrex unaligned");
        report(N, "hdfar", ev_far);
    }
    /* No EL1 MPU region covers AREA: QEMU keeps the EL1 MPU on under TGE
     * on this core, so both accesses are permission faults, taken to Hyp
     * mode's trap vector (the hook steps over them; the read leaves its
     * register as it was). */
    REG32(AREA) = 0x600dc0deu;
    report(N, "area", rd(AREA));
    show("area");
    /* CPACR denies the FPU: the trap is reported as uncategorized. */
    __asm__ volatile(".inst 0xee000a10" ::: "memory");     /* vmov s0, r0 */
    show("fp");
    /* HVC is the Hyp call from SVC mode and UNDEFINED in User mode; this
     * one (#2) the hook ignores. */
    __asm__ volatile("hvc #2" ::: "memory");
    show("hvc");
    /* SCTLR, ID_PFR0, ACTLR, a set/way operation, a TLB operation: from
     * SVC mode untrapped though HCR.TVM, TID3, TACR, TSW and TTLB are
     * set; UNDEFINED in User mode. */
    {
        u32 v = MRC(0, 1, 0, 0);
        MCR(0, 1, 0, 0, v);
        show("sctlr");
        v = MRC(0, 0, 1, 0);
        show("id_pfr0");
        v = MRC(0, 1, 0, 1);
        show("actlr");
        MCR(0, 7, 6, 2, 0);
        show("dcisw");
        MCR(0, 8, 7, 0, 0);
        show("tlbiall");
    }
    /* WFI with nothing pending: HCR.TWI still traps. */
    __asm__ volatile("wfi" ::: "memory");
    show("wfi");
    /* SPI 40 pending: Hyp mode's IRQ, whatever CPSR.I. */
    D(0x204) = 1u << 8;
    __asm__ volatile("nop\n\tnop" ::: "memory");
    show("irq");
    report(N, "iar", ev_iar);
}

static void user(void) {
    report(N, "user cpsr", rd_cpsr() & 0x1f);
    cases();
    __asm__ volatile("svc #0x71" ::: "memory");
}

void hyp_boot(void) {
    R(0x14) = 0;
    D(0x000) = 3;
    D(0x084) = 0xffffffffu;
    MCR(0, 4, 6, 0, 0xff);
    MCR(0, 12, 12, 7, 1);
    D(0x104) = 1u << 8;
    DB(0x400 + 40) = 0x80;
}

static void region(u32 n, u32 base, u32 limit, u32 ap, u32 xn, u32 attr, u32 en) {
    MCR(0, 6, 2, 1, n);
    MCR(0, 6, 3, 1, 0);
    MCR(0, 6, 3, 0, (base & ~0x3fu) | (ap << 1) | xn);
    MCR(0, 6, 3, 1, (limit & ~0x3fu) | (attr << 1) | en);
}

int main(void) {
    /* The EL1 MPU: the program and the devices, for both privileges;
     * nothing over AREA. The FPU denied. */
    region(0, 0x20000000u, 0x27ffffffu, 1, 0, 0, 1);
    region(1, 0xe0000000u, 0xffffffffu, 1, 1, 0, 1);
    MCR(0, 1, 0, 0, MRC(0, 1, 0, 0) | 1u);
    MCR(0, 1, 0, 2, 0);
    report(N, "area, no tge", rd(AREA));
    report(N, "dabts", n_dabt);
    __asm__ volatile("svc #5" ::: "memory");
    report(N, "svcs at el1", n_svc1);

    const u32 traps = HCR_TVM | HCR_TID3 | HCR_TACR | HCR_TSW | HCR_TTLB | HCR_TWI;
    hcr(HCR_TGE | traps);
    show("hvc: tge");
    report(N, "svc cpsr", rd_cpsr() & 0x1f);
    cases();
    /* HCR.VI and VF read as clear: nothing taken with I and F open, ISR 0. */
    hcr(HCR_TGE | traps | HCR_VI | HCR_VF);
    __asm__ volatile("cpsie if\n\tnop\n\tnop\n\tcpsid if" ::: "memory");
    show("vi, vf");
    report(N, "isr", MRC(0, 12, 1, 0));
    hcr(HCR_TGE | traps);
    run_user(user);
    show("back");
    report(N, "svc cpsr", rd_cpsr() & 0x1f);
    /* TGE clear: EL1's again. */
    hcr(0);
    report(N, "area, tge off", rd(AREA));
    report(N, "dabts", n_dabt);
    __asm__ volatile("svc #5" ::: "memory");
    report(N, "svcs at el1", n_svc1);
    report(N, "events", ev_n);
    finish();
}
