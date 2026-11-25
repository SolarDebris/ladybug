/*
 * RISC-V (RV32IMAC and RV64IMAC) ground-truth test firmware: shared runtime
 * (QEMU virt). Same output contract as the Thumb and MIPS tests: "<test>:
 * <label> <8 hex>" lines (16 for an XLEN-wide value on RV64), then "DONE <8
 * hex>", then a WFI loop. UART: virt's 16550 at 0x10000000. The same sources
 * build for both (`make` and `make XLEN=64`); `ureg` is a register's width.
 */
#ifndef LBR_COMMON_H
#define LBR_COMMON_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
typedef unsigned long ureg;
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
#if __riscv_xlen == 64
#define ARCH "rv64imac"
#define SREG "sd"
/* An XLEN-wide value: printed whole, both halves mixed. */
void puthexr(ureg v);
void reportr(const char *name, const char *label, ureg v);
static inline u32 fold(ureg v) { return (u32)v ^ (u32)(v >> 32); }
/* mcause of interrupt n. */
#define INTR(n) ((1ul << 63) | (n))
#else
#define ARCH "rv32imac"
#define SREG "sw"
#define puthexr puthex
#define reportr report
static inline u32 fold(ureg v) { return v; }
#define INTR(n) (0x80000000u | (n))
#endif
void finish(void) __attribute__((noreturn));
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
/* Tests may override: called from the trap vector with mcause, mepc and
 * mtval; returns the mepc to resume at. */
ureg trap_c(ureg cause, ureg epc, ureg tval);
int main(void);
/* Run f() in U-mode (0) or S-mode (1); it returns by an ECALL the test's
 * trap_c hands to lower_return(). */
void run_in(u32 priv, void (*f)(void));
/* In trap_c: the ECALL run_in's f came back with? Then M-mode resumes
 * where run_in left off (*epc), and the result is 1. */
int lower_return(ureg cause, ureg epc, ureg *resume);
/* PMP entry 15: everything, RWX, for S and U (which otherwise may touch
 * nothing). */
void pmp_open(void);
/* The S-mode vector (stvec) and what it last recorded: scause, sepc, stval. */
extern char s_vector[];
extern volatile ureg s_rec[4];
static inline u32 insn_len(ureg epc) { return (*(volatile u16 *)epc & 3) == 3 ? 4 : 2; }
#endif
