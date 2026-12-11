/*
 * The Cortex-R52 ground-truth runtime (PLAN.md M33 FT-2 stage 3): QEMU's
 * mps3-an536, its first core's CMSDK UART0 at 0xe7c00000. The output
 * contract of the A32 suites ("<test>: <label> <hex>", "DONE <hex>").
 *
 * start.S runs hyp_boot() in Hyp mode, then main() in SVC mode. EL1's
 * exceptions go through the R5 suite's frame (f[0..12] r0-r12, f[13]
 * SP_usr, f[14] LR_usr, f[15] the return address, f[16] the SPSR) to
 * exc_c's hooks; Hyp mode's through hyp_c (h[0] ELR_hyp, h[1] SPSR_hyp,
 * h[2..14] r0-r12, h[15] LR) to hyp_hook.
 */
#ifndef R52_RT_H
#define R52_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;
#define UART_BASE 0xe7c00000u
#define REG32(a) (*(volatile u32 *)(a))
void putc_(char c);
void puts_(const char *s);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
int main(void);
void hyp_boot(void);

enum { F_SP = 13, F_LR = 14, F_PC = 15, F_SPSR = 16, F_WORDS = 17 };
enum { H_ELR = 0, H_SPSR = 1, H_R0 = 2, H_LR = 15 };
/* EL1's hooks (weak defaults in rt.c). */
void undef_c(u32 *f);
void svc_c(u32 *f);
void pabt_c(u32 *f);
void dabt_c(u32 *f);
void irq_c(u32 *f);
void fiq_c(u32 *f);
/* Hyp mode's: `off` is the vector's offset; the default notes HSR and the
 * fault registers, steps over a trapped or aborted instruction and
 * resumes a prefetch abort at pabt_resume. */
void hyp_hook(u32 *h, u32 off, u32 hsr);
extern volatile u32 n_undef, n_pabt, n_dabt, n_irq, n_fiq, n_hyp;
extern volatile u32 last_fsr, last_far, last_hsr, last_hoff, last_hfar, last_hpfar;
extern volatile u32 pabt_resume;

#define MRC(op1, crn, crm, op2) ({ u32 v_; __asm__ volatile("mrc p15, " #op1 ", %0, c" #crn ", c" #crm ", " #op2 : "=r"(v_)); v_; })
#define MCR(op1, crn, crm, op2, v) __asm__ volatile("mcr p15, " #op1 ", %0, c" #crn ", c" #crm ", " #op2 "\n\tisb" :: "r"(v) : "memory")
static inline u32 rd_cpsr(void) { u32 v; __asm__ volatile("mrs %0, cpsr" : "=r"(v)); return v; }
/* HVC #imm from EL1: the Hyp hook sees it (EC 0x12). */
#define HVC(imm) __asm__ volatile("hvc #" #imm ::: "memory")
#endif
