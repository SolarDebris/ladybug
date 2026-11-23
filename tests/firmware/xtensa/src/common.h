/*
 * Xtensa ground-truth test firmware (PLAN.md M20, XT-1): the shared runtime,
 * for both core configurations -- dc233c on QEMU's lx60 (windowed ABI) and
 * lx106 on lx60-nommu (call0 ABI). Same output contract as the other
 * suites: "<test>: <label> <8 hex>" lines, then "DONE <8 hex>", then WAITI.
 * The UART is the board's 16550 at io + 0x0d050020, registers 4 bytes apart.
 */
#ifndef LBX_COMMON_H
#define LBX_COMMON_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef short s16;
typedef unsigned char u8;
typedef unsigned long long u64;
#define REG8(a) (*(volatile u8 *)(a))
#define REG32(a) (*(volatile u32 *)(a))
#ifdef CORE_DC233C
#define ARCH "xtensa dc233c"
#define UART_BASE 0xfd050020u
#else
#define ARCH "xtensa lx106"
#define UART_BASE 0x9d050020u
#endif
#define UART_THR REG8(UART_BASE)
#define UART_LSR REG8(UART_BASE + 5 * 4)

void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);
extern u32 g_sum;
static inline void mix(u32 v) { g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v; g_sum += 0x9e3779b9u; }
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
/* Tests may override: called from the user/kernel exception vector with
 * EXCCAUSE, EPC1 and EXCVADDR (and the saved registers at `regs`: a0-a15
 * of the faulting window); returns the EPC1 to resume at. The default
 * prints them and finishes. */
u32 exc_c(u32 cause, u32 epc, u32 vaddr, u32 *regs);
int main(void);
/* start.S's counts: BREAKs taken (and the last DEBUGCAUSE), and the
 * level-n interrupts (with INTERRUPT as each saw it). */
extern volatile u32 n_debug, debug_cause, level_count[8], level_intset[8];
void *memcpy(void *d, const void *s, unsigned n);
void *memset(void *d, int c, unsigned n);
#define RSR(sr) ({ u32 _v; __asm__ volatile("rsr %0, " #sr : "=a"(_v)); _v; })
#define WSR(sr, v) __asm__ volatile("wsr %0, " #sr "\n\trsync" :: "a"((u32)(v)) : "memory")
#endif
