#include "rt.h"
u32 g_sum = 0x1badb002u;
volatile u32 result;
volatile struct fault g_fault;
volatile u32 g_hf_probe, g_hf_val, g_svc_fm;
static u32 seen;

static void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void putc_(char c) { volatile u32 *u = (u32 *)UART_BASE; while (u[1] & 1) {} u[0] = (u8)c; }
void puts_(const char *s) { while (*s) putc_(*s++); }
void puthex(u32 v) { static const char h[] = "0123456789abcdef"; for (int i = 28; i >= 0; i -= 4) putc_(h[(v >> i) & 15]); }
void report(const char *n, const char *l, u32 v) { mix(v); puts_(n); puts_(": "); puts_(l); putc_(' '); puthex(v); putc_('\n'); }
void finish(void) { MPU_CTRL = 0; barrier(); puts_("DONE "); puthex(g_sum); putc_('\n'); result = g_sum; for (;;) __asm__ volatile("wfi"); }
void *memcpy(void *d, const void *s, unsigned n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, unsigned n) { u8 *a = d; while (n--) *a++ = (u8)c; return d; }

void faults(const char *name, const char *label) {
    u32 n = g_fault.n - seen;
    seen = g_fault.n;
    report(name, label, n);
    if (n) {
        report(name, "mmfsr", g_fault.cfsr & 0xff);
        if (g_fault.cfsr & 0x80) report(name, "mmfar", g_fault.mmfar);
        if (g_fault.hard) report(name, "hfsr", g_fault.hfsr);
    }
    g_fault.cfsr = 0;
    g_fault.hard = 0;
}

static void runaway(void) {
    MPU_CTRL = 0;
    barrier();
    puts_("FAULT runaway\n");
    g_sum = 0xfa17fa17u;
    finish();
}

/* Past the faulting instruction; for a fetch fault, back to the caller. */
static void skip(u32 *frame, u32 cfsr) {
    if (cfsr & 1u) { /* IACCVIOL */
        frame[6] = frame[5] & ~1u;
        return;
    }
    u16 hw = *(volatile u16 *)frame[6];
    frame[6] += (hw >> 11) >= 0x1d ? 4 : 2;
}

void mm_c(u32 *frame) {
    u32 cfsr = SCB_CFSR;
    g_fault.n++;
    g_fault.cfsr = cfsr;
    g_fault.mmfar = SCB_MMFAR;
    SCB_CFSR = cfsr;
    if (g_fault.n > 100) runaway();
    skip(frame, cfsr);
}

void hf_c(u32 *frame) {
    u32 cfsr = SCB_CFSR;
    g_fault.n++;
    g_fault.cfsr = cfsr;
    g_fault.mmfar = SCB_MMFAR;
    g_fault.hfsr = SCB_HFSR;
    g_fault.hard = 1;
    if (g_hf_probe) g_hf_val = rd(g_hf_probe);
    SCB_CFSR = cfsr;
    SCB_HFSR = SCB_HFSR;
    if (g_fault.n > 100 || !(cfsr & 0xff)) runaway();
    skip(frame, cfsr);
}

/* SVC 0: back to privileged thread mode. */
void svc_c(u32 *frame) {
    u32 c;
    __asm__ volatile("mrs %0, control" : "=r"(c));
    c &= ~1u;
    __asm__ volatile("msr control, %0\n\tisb" :: "r"(c) : "memory");
    if (g_svc_fm) __asm__ volatile("cpsid f" ::: "memory");
}

/* An exception's C half gets the frame (MSP or PSP, by EXC_RETURN). */
#define ENTRY(name, cfn) \
    __attribute__((naked)) void name(void) { \
        __asm__ volatile("tst lr, #4\n\tite eq\n\tmrseq r0, msp\n\tmrsne r0, psp\n\t" \
                         "push {r4, lr}\n\tbl " #cfn "\n\tpop {r4, pc}\n"); \
    }
ENTRY(MemManage_Handler, mm_c)
ENTRY(HardFault_Handler, hf_c)
void SVC_Handler(void) __attribute__((weak));
ENTRY(SVC_Handler, svc_c)

extern u32 _sidata, _sdata, _edata, _sbss, _ebss, _estack;
void Reset_Handler(void) __attribute__((noreturn));
void Default_Handler(void) {
    u32 ip;
    MPU_CTRL = 0;
    barrier();
    __asm__ volatile("mrs %0,ipsr" : "=r"(ip));
    puts_("FAULT ipsr=");
    puthex(ip);
    putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}
void PendSV_Handler(void) __attribute__((weak, alias("Default_Handler")));
__attribute__((section(".isr_vector"), used))
void (*const vector_table[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler, Default_Handler, HardFault_Handler,
    MemManage_Handler, Default_Handler, Default_Handler, Default_Handler,
    0, 0, 0, SVC_Handler, 0, 0, PendSV_Handler, Default_Handler,
};
void Reset_Handler(void) {
    u32 *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;
    for (d = &_sbss; d < &_ebss; d++) *d = 0;
    REG32(UART_BASE + 8) = 1; /* CMSDK UART CTRL: TX enable */
    SCB_SHCSR |= 1u << 16;    /* MEMFAULTENA */
    main();
    finish();
}
