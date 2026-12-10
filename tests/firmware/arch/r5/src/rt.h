/*
 * The Cortex-R5F ground-truth runtime (PLAN.md M33 FT-2): QEMU's xlnx-zcu102
 * booted on its first RPU core, the Cadence UART0 at 0xff000000. The same
 * output contract as the A32 suites ("<test>: <label> <hex>", "DONE <hex>"),
 * and the same interface as tests/firmware/arch/v7a's rt.h, so its tests
 * build here too.
 *
 * Every exception goes through one frame (start.S): f[0..12] r0-r12,
 * f[13] SP_usr, f[14] LR_usr, f[15] the address to return to, f[16] the
 * SPSR -- and to a C hook that may change any of it (a task switch swaps
 * the whole frame). The address is the faulting instruction's for the
 * aborts, the next instruction's for SVC and UNDEFINED (an ARM one).
 */
#ifndef R5_RT_H
#define R5_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
#define UART_BASE 0xff000000u
#define REG32(a) (*(volatile u32 *)(a))
#define UART_FIFO (*(volatile u32 *)(UART_BASE + 0x30))
void putc_(char c);
void puts_(const char *s);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
int main(void);

enum { F_SP = 13, F_LR = 14, F_PC = 15, F_SPSR = 16, F_WORDS = 17 };
/* The hooks (weak defaults in rt.c): the exception's frame. */
void undef_c(u32 *f);
void svc_c(u32 *f);
void pabt_c(u32 *f);
void dabt_c(u32 *f);
/* What the default hooks saw last: how many, and the fault registers. */
extern volatile u32 n_undef, n_pabt, n_dabt;
extern volatile u32 last_fsr, last_far;
/* Where the default prefetch-abort hook goes on (an ARM address). */
extern volatile u32 pabt_resume;

static inline u32 rd_sctlr(void) { u32 v; __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(v)); return v; }
static inline void wr_sctlr(u32 v) { __asm__ volatile("mcr p15, 0, %0, c1, c0, 0\n\tisb" :: "r"(v) : "memory"); }
#endif
