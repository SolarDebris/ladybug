/* t_pmsa8: the ARMv8-M MPU (PMSAv8), Secure state. Regions by RBAR and
 * RLAR (and the A1-A3 aliases), MAIR, overlapping regions (a fault, for
 * anyone), AP for privileged and unprivileged code, XN (and v8.1-M's
 * PXN), the background map under PRIVDEFENA, MemManage's MMFSR and
 * MMFAR, TT's MPU region and permissions, the Non-secure MPU's own bank.
 *
 *   r0  code                    read-only for all, executable
 *   r1  arena+0x000..0x3ff      privileged read-write, executable
 *   r2  arena+0x400..0x7ff      read-write for all, XN
 *   r3  arena+0x800..0xfff      read-only for all, executable
 *   r4  arena+0xc00..0xdff      overlaps r3: a fault there
 *   r5  arena+0x1000..0x13ff    read-write for all (PXN on v8.1-M)
 *   r6  SRAM below the arena    read-write for all, XN (the stack, data)
 *   r7  SRAM above the arena    read-write for all, XN
 */
#include "rt.h"
static u8 arena[8192] __attribute__((aligned(8192)));
#define T "pmsa8"

static inline u32 tt(u32 a) { u32 r; __asm__ volatile("tt %0, %1" : "=r"(r) : "r"(a)); return r; }
static inline u32 ttt(u32 a) { u32 r; __asm__ volatile("ttt %0, %1" : "=r"(r) : "r"(a)); return r; }
static inline u32 tta(u32 a) { u32 r; __asm__ volatile("tta %0, %1" : "=r"(r) : "r"(a)); return r; }

static void region(u32 n, u32 rbar, u32 rlar) {
    MPU_RNR = n;
    MPU_RBAR = rbar;
    MPU_RLAR = rlar;
}

int main(void) {
    const u32 A = (u32)arena;
    const u32 ram = (u32)_ram_base, ram_end = ram + (u32)_ram_size;
    report(T, "mpu_type", MPU_TYPE);
    *(volatile u16 *)(A + 0x000) = 0x4770; /* bx lr, for the fetches */
    *(volatile u16 *)(A + 0x400) = 0x4770;
    *(volatile u16 *)(A + 0x800) = 0x4770;
    *(volatile u16 *)(A + 0x1000) = 0x4770;
    barrier();

    MPU_MAIR0 = 0x44ff04aau;
    MPU_MAIR1 = 0x00bb0000u;
    report(T, "mair0", MPU_MAIR0);
    report(T, "mair1", MPU_MAIR1);
    region(0, RBAR8((u32)_code_base, 3, 0), RLAR8((u32)_code_base + (u32)_code_size - 1, 0));
    region(1, RBAR8(A, 0, 0), RLAR8(A + 0x3ff, 1));
    region(2, RBAR8(A + 0x400, 1, 1), RLAR8(A + 0x7ff, 2));
    region(3, RBAR8(A + 0x800, 3, 0), RLAR8(A + 0xfff, 0));
    /* r4 through r7 by the aliases: RNR=4, then A1-A3 are 5-7. */
    MPU_RNR = 4;
    MPU_RBAR = RBAR8(A + 0xc00, 1, 1);
    MPU_RLAR = RLAR8(A + 0xdff, 0);
    MPU_RBAR_A1 = RBAR8(A + 0x1000, 1, 0);
#ifdef PMSA81
    MPU_RASR_A1 = RLAR8(A + 0x13ff, 0) | (1u << 4); /* PXN */
#else
    MPU_RASR_A1 = RLAR8(A + 0x13ff, 0);
#endif
    MPU_RBAR_A2 = RBAR8(ram, 1, 1);
    MPU_RASR_A2 = RLAR8(A - 1, 0);
    REG32(0xE000EDB4u) = RBAR8(A + 0x2000, 1, 1); /* A3: r7 */
    REG32(0xE000EDB8u) = RLAR8(ram_end - 1, 0);
    report(T, "rnr", MPU_RNR);
    report(T, "rbar4", MPU_RBAR - A);
    report(T, "rlar_a1", MPU_RASR_A1 - A);
    MPU_RNR = 2;
    report(T, "rbar2", MPU_RBAR - A);
    report(T, "rlar2", MPU_RLAR - A);
    MPU_RNR = 16; /* past the last: ignored */
    report(T, "rnr_bad", MPU_RNR);

    /* The Non-secure MPU is a bank of its own. */
    MPU_RNR_NS = 3;
    MPU_RBAR_NS = 0x00200003u;
    report(T, "ns_rnr", MPU_RNR_NS);
    report(T, "ns_rbar", MPU_RBAR_NS);
    report(T, "s_rnr", MPU_RNR);

    report(T, "tt_off", tt(A + 0x10));
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    report(T, "ctrl", MPU_CTRL);
    report(T, "ctrl_ns", MPU_CTRL_NS);

    /* TT: region and permissions, privileged; TTT unprivileged; TTA for
     * the Non-secure state (its MPU off: no region). */
    report(T, "tt_r1", tt(A + 0x10));
    report(T, "tt_r3", tt(A + 0x900));
    report(T, "tt_overlap", tt(A + 0xc10));
    report(T, "tt_code", tt((u32)_code_base + 0x100));
    report(T, "tt_bg", tt(UART_BASE));
    report(T, "ttt_r1", ttt(A + 0x10));
    report(T, "ttt_r2", ttt(A + 0x410));
    report(T, "ttt_bg", ttt(UART_BASE));
    report(T, "tta_r1", tta(A + 0x10));
    faults(T, "none_yet");

    /* Privileged data. */
    wr(A + 0x10, 0x11);
    report(T, "r_r1", rd(A + 0x10));
    wr(A + 0x810, 0x22);                 /* r3: read-only */
    faults(T, "w_r3");
    report(T, "r_overlap", rd(A + 0xc04)); /* r3 and r4 */
    faults(T, "r_overlap_f");
    wr(A + 0x1010, 0x33);
    report(T, "r_r5", rd(A + 0x1010));
    faults(T, "r5_f");

    /* Privileged fetches. */
    call(A + 0x000);
    faults(T, "x_r1");
    call(A + 0x400);                     /* r2: XN */
    faults(T, "x_r2");
    call(A + 0x800);
    faults(T, "x_r3");
    call(A + 0x1000);                    /* r5: PXN on v8.1-M */
    faults(T, "x_r5");

    /* Unprivileged. */
    unpriv();
    u32 a = rd(A + 0x10);                /* r1: privileged only */
    wr(A + 0x410, 0x44);                 /* r2 */
    u32 b = rd(A + 0x410);
    u32 c = rd(A + 0x900);               /* r3 */
    u32 d = rd(UART_BASE + 4);           /* no region, no background */
    u32 n0 = g_fault.n;
    call(A + 0x800);                     /* r3: executable */
    call(A + 0x1000);                    /* r5: executable, PXN or not */
    u32 n1 = g_fault.n - n0;
    call(A + 0x000);                     /* r1: privileged only */
    priv();
    report(T, "u_r1", a);
    report(T, "u_r2", b);
    report(T, "u_r3", c);
    report(T, "u_uart", d);
    report(T, "u_x_ok", n1);
    faults(T, "u_faults");

    /* No background region. */
    MPU_CTRL = CTRL_ENABLE;
    barrier();
    u32 nb0 = g_fault.n;
    u32 nb = rd(UART_BASE + 4);          /* the UART too: report after */
    u32 nbm = g_fault.mmfar;
    u32 nb1 = g_fault.n;
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    report(T, "nobg_uart", nb);
    report(T, "nobg_uart_f", nb1 - nb0);
    report(T, "nobg_mmfar", nbm);
    faults(T, "nobg_f");

    /* Escalation, and the MPU off in HardFault (no HFNMIENA). */
    SCB_SHCSR &= ~(1u << 16);
    g_hf_probe = A + 0xc00;
    wr(A + 0x810, 0x66);
    g_hf_probe = 0;
    faults(T, "esc");
    report(T, "esc_probe", g_hf_val);
    SCB_SHCSR |= 1u << 16;
    __asm__ volatile("cpsid f" ::: "memory");
    u32 fm = rd(A + 0xc00);
    __asm__ volatile("cpsie f" ::: "memory");
    report(T, "faultmask_overlap", fm);
    faults(T, "faultmask_f");
    /* An exception return (not from NMI) clears FAULTMASK. */
    g_svc_fm = 1;
    priv();
    g_svc_fm = 0;
    __asm__ volatile("mrs %0, faultmask" : "=r"(fm));
    report(T, "faultmask_ret", fm);

    MPU_CTRL = 0;
    barrier();
    report(T, "off_overlap", rd(A + 0xc00));
    faults(T, "off_f");
    return 0;
}
