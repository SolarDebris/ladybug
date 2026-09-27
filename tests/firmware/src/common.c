#include "common.h"

volatile u32 result __attribute__((section(".result")));
u32 g_sum = 0x1badb002u;

const u32 edge_vals[] = {
    0x00000000u, 0x00000001u, 0x00000002u, 0x0000001fu,
    0x00000020u, 0x00000021u, 0x0000007fu, 0x00000080u,
    0x000000ffu, 0x00008000u, 0x0000ffffu, 0x12345678u,
    0x7ffffffeu, 0x7fffffffu, 0x80000000u, 0x80000001u,
    0xdeadbeefu, 0xfffffffeu, 0xffffffffu, 0xa5a5a5a5u,
};
const u32 n_edge_vals = sizeof(edge_vals) / sizeof(edge_vals[0]);

void uart_init(void) {
#if defined(BOARD_MPS2_AN385)
    UART_BAUDDIV = 16;
    UART_CTRL = 1; /* TX enable */
#elif defined(BOARD_STM32_USART)
    UART_BRR = 0x45;                          /* any divisor */
    UART_CR1 = (1u << 13) | (1u << 3) | (1u << 2); /* UE | TE | RE */
#else
    UART_CR = 0x301; /* UARTEN | TXE | RXE */
#endif
}

void putc_(char c) {
    while (UART_TX_FULL()) { /* TX buffer full */ }
    UART_DATA = (u8)c;
}

void puts_(const char *s) {
    while (*s) putc_(*s++);
}

void puthex(u32 v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 28; i >= 0; i -= 4) putc_(hex[(v >> i) & 0xf]);
}

void report(const char *name, const char *label, u32 v) {
    mix(v);
    puts_(name);
    puts_(": ");
    puts_(label);
    putc_(' ');
    puthex(v);
    putc_('\n');
}

void finish(void) {
    puts_("DONE ");
    puthex(g_sum);
    putc_('\n');
    result = g_sum;
    for (;;) {
        __asm__ volatile("wfi");
    }
}

/* clang may lower struct copies / zeroing to these. */
void *memcpy(void *d, const void *s, unsigned n) {
    u8 *dd = d;
    const u8 *ss = s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, unsigned n) {
    u8 *dd = d;
    while (n--) *dd++ = (u8)c;
    return d;
}

/* ---- startup ---------------------------------------------------------- */

extern u32 _sidata, _sdata, _edata, _sbss, _ebss, _estack;

void Reset_Handler(void) __attribute__((noreturn));
void Default_Handler(void) {
    puts_("FAULT ipsr=");
    u32 ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    puthex(ipsr);
    puts_(" cfsr=");
    puthex(SCB_CFSR);
    putc_('\n');
    g_sum = 0xfa17fa17u;
    finish();
}

/* Tests override these by defining a strong symbol. */
void NMI_Handler(void) __attribute__((weak, alias("Default_Handler")));
void HardFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void MemManage_Handler(void) __attribute__((weak, alias("Default_Handler")));
void BusFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void UsageFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void SVC_Handler(void) __attribute__((weak, alias("Default_Handler")));
void DebugMon_Handler(void) __attribute__((weak, alias("Default_Handler")));
void PendSV_Handler(void) __attribute__((weak, alias("Default_Handler")));
void SysTick_Handler(void) __attribute__((weak, alias("Default_Handler")));

__attribute__((section(".isr_vector"), used))
void (*const vector_table[16 + 32])(void) = {
    (void (*)(void))&_estack,
    Reset_Handler,
    NMI_Handler,
    HardFault_Handler,
    MemManage_Handler,
    BusFault_Handler,
    UsageFault_Handler,
    0, 0, 0, 0,
    SVC_Handler,
    DebugMon_Handler,
    0,
    PendSV_Handler,
    SysTick_Handler,
    /* external IRQs 0..31 */
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
};

void Reset_Handler(void) {
    u32 *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss; dst++) *dst = 0;
#if defined(__ARM_FP) && (__ARM_FP != 0)
    REG32(0xE000ED88u) |= (0xfu << 20);   /* CPACR: full access to CP10/CP11 (FPU) */
    __asm__ volatile("dsb\n\tisb");
#endif
    uart_init();
    main();
    finish();
}
