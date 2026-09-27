/*
 * ARMv8-M (Cortex-M33) ground-truth runtime, secure world, QEMU mps2-an505.
 * Secure CMSDK UART0 at 0x50200000 (DATA 0, STATE 4, CTRL 8, BAUDDIV 0x10).
 * SAU/SCB registers in the secure SCS. Output contract as the other tests.
 */
#ifndef V8M_RT_H
#define V8M_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
#define REG32(a) (*(volatile u32 *)(a))
#define SUART 0x50200000u
/* Secure System Control Space */
#define SAU_CTRL  REG32(0xE000EDD0u)
#define SAU_RNR   REG32(0xE000EDD8u)
#define SAU_RBAR  REG32(0xE000EDDCu)
#define SAU_RLAR  REG32(0xE000EDE0u)
#define SCB_AIRCR REG32(0xE000ED0Cu)
#define SYST_CSR  REG32(0xE000E010u)   /* secure SysTick */
#define SYST_CSR_NS REG32(0xE002E010u) /* non-secure SysTick (banked) */
void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
int main(void);
#endif
