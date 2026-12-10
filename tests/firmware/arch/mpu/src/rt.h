/*
 * The MPU suite's runtime (PLAN.md M33 FT-2): one source tree for the
 * Cortex-M3/M4/M7 (PMSAv7, mps2-an385/386/500) and the M33/M55 (PMSAv8,
 * mps2-an505 and mps3-an547, Secure state). A CMSDK UART at UART_BASE;
 * output "<test>: <label> <hex>" lines, then "DONE <checksum>", as the
 * other arch suites.
 *
 * A MemManage fault is recorded (g_fault) and the faulting instruction
 * skipped -- or, for an instruction fetch, the call that reached it
 * returns -- so a test makes an access and then reports what it did.
 */
#ifndef MPU_RT_H
#define MPU_RT_H
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
#define REG32(a) (*(volatile u32 *)(a))

#define SCB_ICSR   REG32(0xE000ED04u)
#define SCB_SHCSR  REG32(0xE000ED24u)
#define SCB_CFSR   REG32(0xE000ED28u)
#define SCB_HFSR   REG32(0xE000ED2Cu)
#define SCB_MMFAR  REG32(0xE000ED34u)
#define MPU_TYPE   REG32(0xE000ED90u)
#define MPU_CTRL   REG32(0xE000ED94u)
#define MPU_RNR    REG32(0xE000ED98u)
#define MPU_RBAR   REG32(0xE000ED9Cu)
#define MPU_RASR   REG32(0xE000EDA0u)   /* PMSAv8: MPU_RLAR */
#define MPU_RLAR   REG32(0xE000EDA0u)
#define MPU_RBAR_A1 REG32(0xE000EDA4u)
#define MPU_RASR_A1 REG32(0xE000EDA8u)
#define MPU_RBAR_A2 REG32(0xE000EDACu)
#define MPU_RASR_A2 REG32(0xE000EDB0u)
#define MPU_MAIR0  REG32(0xE000EDC0u)
#define MPU_MAIR1  REG32(0xE000EDC4u)
/* The Non-secure MPU, through the SCS's Non-secure alias. */
#define MPU_CTRL_NS REG32(0xE002ED94u)
#define MPU_RNR_NS  REG32(0xE002ED98u)
#define MPU_RBAR_NS REG32(0xE002ED9Cu)

#define CTRL_ENABLE 1u
#define CTRL_HFNMIENA 2u
#define CTRL_PRIVDEFENA 4u

/* PMSAv7 MPU_RASR: XN, AP, SRD, SIZE (2^(size+1) bytes), ENABLE. */
#define RASR(xn, ap, srd, size) (((u32)(xn) << 28) | ((u32)(ap) << 24) | ((u32)(srd) << 8) | ((u32)(size) << 1) | 1u)
/* PMSAv8 MPU_RBAR: base, SH, AP[2:1], XN; MPU_RLAR: limit, PXN, AttrIndx, EN. */
#define RBAR8(base, ap, xn) ((u32)(base) | ((u32)(ap) << 1) | (u32)(xn))
#define RLAR8(limit, attr) (((u32)(limit) & ~0x1fu) | ((u32)(attr) << 1) | 1u)

void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
int main(void);

/* The last fault: how many so far, MMFSR+BFSR+UFSR (CFSR) and MMFAR as
 * the handler found them (it clears CFSR), and HFSR for a HardFault. */
struct fault { u32 n, cfsr, mmfar, hfsr, hard; };
extern volatile struct fault g_fault;
/* A HardFault handler's probe: an address it reads (if not 0) into
 * g_hf_val, to see what the MPU lets it do. */
extern volatile u32 g_hf_probe, g_hf_val;
/* Set: the runtime's SVC also sets FAULTMASK, which the return clears. */
extern volatile u32 g_svc_fm;
/* Report the faults since the last call: how many, and the last one's
 * MMFSR and (if valid) MMFAR. */
void faults(const char *name, const char *label);

extern u32 _code_base[], _code_size[], _ram_base[], _ram_size[];

static inline u32 rd(u32 a) {
    u32 v = 0xdeaddeadu;
    __asm__ volatile("ldr %0, [%1]" : "+l"(v) : "l"(a) : "memory");
    return v;
}
static inline void wr(u32 a, u32 v) {
    __asm__ volatile("str %1, [%0]" :: "l"(a), "l"(v) : "memory");
}
/* LDRT: an unprivileged load from privileged code. */
static inline u32 rdt(u32 a) {
    u32 v = 0xdeaddeadu;
    __asm__ volatile("ldrt %0, [%1]" : "+r"(v) : "r"(a) : "memory");
    return v;
}
static inline void barrier(void) { __asm__ volatile("dsb\n\tisb" ::: "memory"); }
/* Thread mode unprivileged; svc 0 (the runtime's SVC) back. */
static inline void unpriv(void) {
    __asm__ volatile("mrs r0, control\n\torr r0, r0, #1\n\tmsr control, r0\n\tisb" ::: "r0", "memory");
}
static inline void priv(void) { __asm__ volatile("svc 0" ::: "memory"); }
/* Call the Thumb code at `a`; a fetch fault there returns from it. */
static inline void call(u32 a) { ((void (*)(void))(a | 1u))(); }
#endif
