/* t_pmsa7: the ARMv7-M MPU (PMSAv7). Regions by RBAR/RASR (the VALID
 * form and MPU_RNR), the highest-numbered region winning, subregions,
 * the background map under PRIVDEFENA, AP for privileged and
 * unprivileged code, XN, LDRT, MemManage's MMFSR and MMFAR, escalation
 * to HardFault, and the MPU off at negative priority without HFNMIENA.
 *
 *   r0  SRAM, all of it      full access, XN
 *   r1  code                 read-only for all, executable
 *   r2  arena (8 KiB)        full access, executable
 *   r3  arena+4K (4 KiB)     read-only for all, XN
 *   r4  arena (8 KiB), subregions 1 and 4-7 disabled: privileged
 *                            read-only, none unprivileged, executable
 *   r5  arena2 (1 KiB)       no access
 */
#include "rt.h"
static u8 arena[8192] __attribute__((aligned(8192)));
static u8 arena2[1024] __attribute__((aligned(1024)));
#define T "pmsa7"

/* log2(size) - 1, RASR's SIZE field */
static u32 sizefield(u32 size) { u32 n = 0; while ((2u << n) < size) n++; return n; }

int main(void) {
    const u32 A = (u32)arena, A2 = (u32)arena2;
    /* bx lr in r2, r3 (XN) and r4 (privileged only), clear of the data
     * the tests write. */
    const u32 X2 = A + 0x7f0, X3 = A + 0x1ff0, X4 = A + 0xff0;
    report(T, "mpu_type", MPU_TYPE);
    report(T, "ctrl_reset", MPU_CTRL);
    /* Code for the fetch tests (bx lr), written while the MPU is off. */
    *(volatile u16 *)(X2) = 0x4770;
    *(volatile u16 *)(X3) = 0x4770;
    *(volatile u16 *)(X4) = 0x4770;
    *(volatile u32 *)(A2) = 0x5a5a1234u;
    barrier();

    /* r0 and r1 by MPU_RNR; the rest by RBAR's VALID form. */
    MPU_RNR = 0;
    MPU_RBAR = (u32)_ram_base;
    MPU_RASR = RASR(1, 3, 0, sizefield((u32)_ram_size));
    MPU_RNR = 1;
    MPU_RBAR = (u32)_code_base;
    MPU_RASR = RASR(0, 6, 0, sizefield((u32)_code_size));
    MPU_RBAR = A | 0x10 | 2;
    MPU_RASR = RASR(0, 3, 0, 12);
    MPU_RBAR = (A + 0x1000) | 0x10 | 3;
    MPU_RASR = RASR(1, 6, 0, 11);
    MPU_RBAR = A | 0x10 | 4;
    MPU_RASR = RASR(0, 5, 0xf2, 12);
    MPU_RBAR = A2 | 0x10 | 5;
    MPU_RASR = RASR(0, 0, 0, 9);
    report(T, "rnr", MPU_RNR);
    report(T, "rbar5", MPU_RBAR - A2);
    report(T, "rasr5", MPU_RASR);
    MPU_RNR = 4;
    report(T, "rbar4", MPU_RBAR - A);
    report(T, "rasr4", MPU_RASR);
    report(T, "rbar_a1", MPU_RBAR_A1 - A);
    report(T, "rasr_a2", MPU_RASR_A2);
    /* A VALID write naming a region past the last: ignored. */
    MPU_RBAR = 0x10 | 15;
    report(T, "rnr_bad", MPU_RNR);
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    report(T, "ctrl", MPU_CTRL);
    faults(T, "none_yet");

    /* Privileged data. */
    wr(A + 0x400, 0x11);                 /* r2 (r4's subregion 1 is off) */
    report(T, "w_sub1", rd(A + 0x400));
    faults(T, "w_sub1_f");
    wr(A + 0x10, 0x22);                  /* r4: privileged read-only */
    faults(T, "w_r4");
    report(T, "r_r4", rd(A + 0x10));
    faults(T, "r_r4_f");
    wr(A + 0x1800, 0x33);                /* r3: read-only (r4 off there) */
    faults(T, "w_r3");
    wr(A + 0x800, 0x44);                 /* r4's subregion 2 */
    faults(T, "w_sub2");
    report(T, "r_r5", rd(A2 + 4));       /* r5: no access */
    faults(T, "r_r5_f");
    report(T, "ldrt_r4", rdt(A + 0x20)); /* r4 unprivileged: none */
    faults(T, "ldrt_r4_f");
    report(T, "ldrt_r2", rdt(A + 0x404));
    faults(T, "ldrt_r2_f");

    /* Privileged fetches. */
    call(X2);
    faults(T, "x_r2");
    call(X3);                            /* r3: XN */
    faults(T, "x_r3");
    call(X4);
    faults(T, "x_r4");
    call(0x40004000u);                   /* peripheral space: XN by default */
    faults(T, "x_periph");

    /* Unprivileged. */
    unpriv();
    u32 a = rd(A + 0x404);               /* r2 */
    u32 b = rd(A + 0x20);                /* r4: none */
    wr(A + 0x1004, 0x55);                /* r3: read-only */
    u32 c = rd(A + 0x1004);
    call(X4);                            /* r4: none */
    u32 n1 = g_fault.n;
    call(X2);                            /* r2 */
    u32 d = rd(UART_BASE + 4);           /* no region, no background */
    priv();
    report(T, "u_r2", a);
    report(T, "u_r4", b);
    report(T, "u_r3", c);
    report(T, "u_x_r4", n1);
    report(T, "u_uart", d);
    faults(T, "u_faults");

    /* No background region. */
    MPU_CTRL = CTRL_ENABLE;
    barrier();
    u32 nb0 = g_fault.n;
    u32 nb = rd(UART_BASE + 4);          /* the UART too: report after */
    u32 nbm = g_fault.mmfar;
    u32 nb1 = g_fault.n;
    u32 nb2 = rd(A + 0x404);
    u32 nb3 = g_fault.n;
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    report(T, "nobg_uart", nb);
    report(T, "nobg_uart_f", nb1 - nb0);
    report(T, "nobg_mmfar", nbm);
    report(T, "nobg_r2", nb2);
    report(T, "nobg_r2_f", nb3 - nb1);
    faults(T, "nobg_f");

    /* MemManage off: the fault escalates to HardFault, where (no
     * HFNMIENA) the MPU is off. */
    SCB_SHCSR &= ~(1u << 16);
    g_hf_probe = A2;
    wr(A + 0x10, 0x66);
    g_hf_probe = 0;
    faults(T, "esc");
    report(T, "esc_probe", g_hf_val);
    SCB_SHCSR |= 1u << 16;

    /* FAULTMASK: negative priority, so the MPU is off too. */
    __asm__ volatile("cpsid f" ::: "memory");
    u32 fm = rd(A2);
    __asm__ volatile("cpsie f" ::: "memory");
    report(T, "faultmask_r5", fm);
    faults(T, "faultmask_f");
    /* An exception return (not from NMI) clears FAULTMASK. */
    g_svc_fm = 1;
    priv();
    g_svc_fm = 0;
    __asm__ volatile("mrs %0, faultmask" : "=r"(fm));
    report(T, "faultmask_ret", fm);
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA | CTRL_HFNMIENA;
    report(T, "ctrl_hfnmiena", MPU_CTRL);

    /* Off: everything as without one. */
    MPU_CTRL = 0;
    barrier();
    report(T, "off_r5", rd(A2));
    faults(T, "off_f");
    return 0;
}
