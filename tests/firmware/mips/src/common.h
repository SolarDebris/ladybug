/*
 * MIPS32 ground-truth test firmware: shared runtime (Malta board).
 * Same output contract as the Thumb tests (tests/firmware/src/common.h):
 * "<test>: <label> <8 hex>" lines, then "DONE <8 hex>", then a wait loop.
 * UART: the Malta's ISA 16550 (ttyS0) at physical 0x180003f8, used through
 * KSEG1 (uncached) at 0xb80003f8.
 */
#ifndef LBM_COMMON_H
#define LBM_COMMON_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
#define REG8(a) (*(volatile u8 *)(a))
#define UART_THR REG8(0xb80003f8u)
#define UART_LSR REG8(0xb80003fdu)

void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);
extern u32 g_sum;
/* TLB refills taken (the vector at 0x80000000 counts them). */
extern volatile u32 refill_count;
static inline void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
/* Mask both of the PIIX4's 8259s (OCW1 = 0xff), which QEMU's Malta resets
 * unmasked: its PIT interrupt would otherwise show as IP2 in Cause, at a
 * moment that depends on QEMU's real-time clock. For tests that read Cause. */
static inline void pic_mask(void) { REG8(0xb8000021u) = 0xff; REG8(0xb80000a1u) = 0xff; }
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
/* Tests may override: called from the exception vector with Cause and EPC;
 * returns the EPC to resume at. */
u32 exc_c(u32 cause, u32 epc);
int main(void);
#endif
