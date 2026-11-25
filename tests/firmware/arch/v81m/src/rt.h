/*
 * ARMv8.1-M (Cortex-M55) ground-truth runtime, secure world, QEMU mps3-an547.
 * Secure CMSDK UART0 at 0x59303000 (DATA 0, STATE 4, CTRL 8). Output
 * contract as the other arch suites: "<test>: <label> <hex>" lines, then
 * "DONE <checksum>".
 */
#ifndef V81M_RT_H
#define V81M_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
#define REG32(a) (*(volatile u32 *)(a))
#define SUART 0x59303000u
#define SCB_ICSR  REG32(0xE000ED04u)
#define SCB_CPACR REG32(0xE000ED88u)
#define NVIC_ISER0 REG32(0xE000E100u)
#define NVIC_ISPR0 REG32(0xE000E200u)
#define NVIC_IPR0  REG32(0xE000E400u)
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
