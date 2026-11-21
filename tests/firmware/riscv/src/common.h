/*
 * RISC-V (RV32IMAC) ground-truth test firmware: shared runtime (QEMU virt).
 * Same output contract as the Thumb and MIPS tests: "<test>: <label> <8 hex>"
 * lines, then "DONE <8 hex>", then a WFI loop.
 * UART: virt's 16550 at 0x10000000.
 */
#ifndef LBR_COMMON_H
#define LBR_COMMON_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
#define REG8(a) (*(volatile u8 *)(a))
#define REG32(a) (*(volatile u32 *)(a))
#define UART_THR REG8(0x10000000u)
#define UART_LSR REG8(0x10000005u)

void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);
extern u32 g_sum;
static inline void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
/* Tests may override: called from the trap vector with mcause, mepc and
 * mtval; returns the mepc to resume at. */
u32 trap_c(u32 cause, u32 epc, u32 tval);
int main(void);
#endif
