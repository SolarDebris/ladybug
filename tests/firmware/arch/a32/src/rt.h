/*
 * A32 (ARM, 32-bit) ground-truth runtime for QEMU versatilepb (ARM926EJ-S,
 * ARMv5TE) and vexpress-a9/virt (ARMv7-A). PL011 UART: versatilepb 0x101f1000,
 * vexpress-a9 0x10009000, virt 0x09000000 (set with -DUART_BASE).
 * Output contract as the Thumb tests: "<test>: <label> <hex>", "DONE <hex>".
 */
#ifndef A32_RT_H
#define A32_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
#ifndef UART_BASE
#define UART_BASE 0x101f1000u   /* versatilepb PL011 */
#endif
#define REG32(a) (*(volatile u32 *)(a))
#define UART_DR (*(volatile u32 *)(UART_BASE + 0x00))
#define UART_FR (*(volatile u32 *)(UART_BASE + 0x18))
void putc_(char c);
void puts_(const char *s);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
int main(void);
#endif
