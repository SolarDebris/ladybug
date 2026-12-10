/* proofreader: an exception return whose unstacking the MPU refuses (the
 * frame on PSP, returning to unprivileged thread mode, the PSP block's
 * region taken away by the handler). QEMU: MemManage, MUNSTKERR. */
#include "rt.h"
#define T "unstk"
static u32 pstack[256] __attribute__((aligned(1024)));
static u32 vtab[64] __attribute__((aligned(256)));
volatile u32 mm_cfsr, mm_n, mm_lr, mm_ipsr;

static void map_pstack(int on) {
#ifdef PMSA7
    MPU_RBAR = (u32)pstack | 0x10 | 2;
    MPU_RASR = RASR(1, on ? 3 : 1, 0, 9);
#else
    MPU_RNR = 2;
    MPU_RBAR = RBAR8((u32)pstack, 1, 1);
    MPU_RLAR = on ? RLAR8((u32)pstack + sizeof pstack - 1, 0) : 0;
#endif
    barrier();
}

void mm_unstk(u32 lr) {
    u32 ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    mm_n++;
    mm_cfsr = SCB_CFSR;
    SCB_CFSR = mm_cfsr;
    mm_lr = lr;
    mm_ipsr = ipsr;
    map_pstack(1);
}
__attribute__((naked)) void MM2(void) {
    __asm__ volatile("mov r0, lr\n\tpush {r4, lr}\n\tbl mm_unstk\n\tpop {r4, pc}\n");
}
static int nsvc;
void svc_unstk(void) {
    if (nsvc++ == 0) { map_pstack(0); return; }
    u32 c; __asm__ volatile("mrs %0, control" : "=r"(c));
    __asm__ volatile("msr control, %0\n\tisb" :: "r"(c & ~1u) : "memory");
}
__attribute__((naked)) void SVC2(void) {
    __asm__ volatile("push {r4, lr}\n\tbl svc_unstk\n\tpop {r4, pc}\n");
}

int main(void) {
    u32 *old = (u32 *)REG32(0xe000ed08u);
    for (int i = 0; i < 64; i++) vtab[i] = old[i];
    vtab[4] = (u32)MM2;
    vtab[11] = (u32)SVC2;
    REG32(0xe000ed08u) = (u32)vtab;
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
    MPU_RNR = 3;
    MPU_RBAR = RBAR8((u32)pstack + sizeof pstack, 1, 0);
    MPU_RLAR = RLAR8((u32)_ram_base + (u32)_ram_size - 1, 0);
#endif
    map_pstack(1);
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    u32 psp = (u32)&pstack[256];
    __asm__ volatile(
        "msr psp, %0\n\t"
        "mrs r1, control\n\torr r1, r1, #3\n\tmsr control, r1\n\tisb\n\t"
        "svc #4\n\t"
        "nop\n\t"
        "svc #0\n\t"
        "mrs r1, control\n\tbic r1, r1, #2\n\tmsr control, r1\n\tisb\n\t"
        : : "r"(psp) : "r1", "memory");
    MPU_CTRL = 0;
    barrier();
    report(T, "mm_n", mm_n);
    report(T, "mm_cfsr", mm_cfsr);
    report(T, "mm_lr", mm_lr);
    report(T, "mm_ipsr", mm_ipsr);
    return 0;
}
