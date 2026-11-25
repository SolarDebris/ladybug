/* AArch64 ground-truth runtime, QEMU virt (PL011 @ 0x09000000). */
#ifndef A64_RT_H
#define A64_RT_H
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;
typedef int s32;
typedef unsigned char u8;
#define UART 0x09000000ULL
#define UART_DR (*(volatile u32 *)(UART + 0x00))
#define UART_FR (*(volatile u32 *)(UART + 0x18))
void putc_(char c);
void puts_(const char *s);
void report(const char *name, const char *label, u64 v);
void finish(void) __attribute__((noreturn));
extern u64 g_sum;
extern const u64 edge_vals[];
extern const u32 n_edge_vals;
int main(void);
#endif
