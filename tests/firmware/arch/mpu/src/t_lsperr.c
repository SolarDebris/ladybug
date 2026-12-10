/* proofreader: lazy FP state preservation into memory the MPU refuses
 * (QEMU: MemManage, MMFSR.MLSPERR). Thread on PSP with an FP context; the
 * SVC makes the PSP block read-only and then uses the FPU. */
#include "rt.h"
#define T "lsperr"
static u32 pstack[256] __attribute__((aligned(1024)));
volatile u32 after_s0, svc_cfsr, svc_fpccr, svc_mmfar;

void svc_lsp(void) {
#ifdef PMSA7
    MPU_RBAR = (u32)pstack | 0x10 | 2;
    MPU_RASR = RASR(1, 6, 0, 9); /* 1 KiB read-only */
#else
    MPU_RNR = 2;
    MPU_RBAR = RBAR8((u32)pstack, 3, 1);
    MPU_RLAR = RLAR8((u32)pstack + sizeof pstack - 1, 0);
#endif
    barrier();
    u32 v = 0x40400000u, s;
    __asm__ volatile("vmov s0, %1\n\tvmov %0, s0" : "=r"(s) : "r"(v) : "memory");
    after_s0 = s;
    svc_fpccr = REG32(0xe000ef34u);
    MPU_RASR = 0;
#ifdef PMSA8
    MPU_RLAR = 0;
#endif
    barrier();
}

__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile("push {r4, lr}\n\tbl svc_lsp\n\tpop {r4, pc}\n");
}

int main(void) {
    REG32(0xe000ed88u) |= 0xfu << 20;
    SCB_SHCSR |= 1u << 16; /* MemManage enabled */
    barrier();
#ifdef PMSA7
    MPU_RBAR = (u32)_code_base | 0x10 | 0;
    MPU_RASR = RASR(0, 3, 0, 21);
    MPU_RBAR = (u32)_ram_base | 0x10 | 1;
    MPU_RASR = RASR(0, 3, 0, 21);
#else
    MPU_RNR = 0;
    MPU_RBAR = RBAR8((u32)_code_base, 1, 0);
    MPU_RLAR = RLAR8((u32)_code_base + (u32)_code_size - 1, 0);
    MPU_RNR = 1;
    MPU_RBAR = RBAR8((u32)_ram_base, 1, 0);
    MPU_RLAR = RLAR8(((u32)pstack - 1), 0);
#endif
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    u32 psp = (u32)&pstack[256], s0;
    __asm__ volatile(
        "msr psp, %1\n\t"
        "mrs r1, control\n\torr r1, r1, #2\n\tmsr control, r1\n\tisb\n\t"
        "ldr r1, =0x3f800000\n\tvmov s0, r1\n\t"
        "svc #3\n\t"
        "vmov %0, s0\n\t"
        "mrs r1, control\n\tbic r1, r1, #2\n\tmsr control, r1\n\tisb\n\t"
        : "=r"(s0) : "r"(psp) : "r1", "memory");
    MPU_CTRL = 0;
    barrier();
    report(T, "after_s0", after_s0);
    report(T, "svc_fpccr", svc_fpccr);
    report(T, "thread_s0", s0);
    report(T, "n", g_fault.n);
    report(T, "cfsr", g_fault.cfsr);
    report(T, "hard", g_fault.hard);
    report(T, "sfsr", REG32(0xe000ede4u));
    return 0;
}
