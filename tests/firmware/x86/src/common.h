/*
 * x86 ground-truth test firmware: shared runtime (QEMU microvm, PLAN.md M14).
 * The output contract of the other arches' tests, 64-bit: lines
 * "<test>: <label> <16 hex>", then "DONE <16 hex>" (a running hash of every
 * value reported), then `cli; hlt`.
 * UART: the ISA 16550 at port 0x3f8.
 */
#ifndef LBX_COMMON_H
#define LBX_COMMON_H
typedef unsigned long u64;
typedef long s64;
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef short s16;
typedef unsigned char u8;
typedef signed char s8;
typedef __uint128_t u128;

#define UART 0x3f8
static inline void outb(u16 port, u8 v) { __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port)); }
static inline u8 inb(u16 port) { u8 v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port)); return v; }

void putc_(char c);
void puts_(const char *s);
void puthex(u64 v);             /* 16 digits */
void puthex32(u32 v);           /* 8 digits */
extern u64 g_sum;
static inline void mix(u64 v) { g_sum = ((g_sum << 7) | (g_sum >> 57)) ^ v; g_sum += 0x9e3779b97f4a7c15ul; }
/* A hash step the tests fold their results with. */
static inline u64 hstep(u64 h, u64 v) { return (((h << 5) | (h >> 59)) ^ v) * 0x100000001b3ul + 1; }
void report(const char *name, const char *label, u64 v);
void finish(void) __attribute__((noreturn));
extern const u64 edge_vals[];
extern const u32 n_edge_vals;
int main(void);
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);

/* RFLAGS' arithmetic flags: CF PF AF ZF SF OF. */
#define FL_ARITH 0x8d5ul

/* Exceptions (t_trap, t_pf, t_user): trap_init() builds a 64-bit IDT whose
 * 32 exception vectors and vectors 0x80/0x81 enter trap_c(); without it
 * there is no IDT and an exception is a triple fault (QEMU stops: the
 * oracle's run ends without DONE). */
struct frame {                  /* what the stubs push, lowest first */
    u64 r15, r14, r13, r12, r11, r10, r9, r8, rbp, rdi, rsi, rdx, rcx, rbx, rax;
    u64 vec, err, rip, cs, rflags, rsp, ss;
};
void trap_init(void);
void set_gate(int vec, void *fn, int dpl, int ist);     /* an interrupt gate */
void set_gate_type(int vec, void *fn, int dpl, int ist, int type);   /* 0xe interrupt, 0xf trap */
/* Tests override: return to resume at frame->rip (which they may change). */
void trap_c(struct frame *f);
extern char trap_stub_base[];   /* stubs: vector n at trap_stub_base + 16*n */
extern char trap_stub_80[], trap_stub_81[];
extern u64 idt[512];             /* gate n: idt[2n], idt[2n+1] */
/* CPL 3 (t_trap, t_pf, t_user): user_init() loads a GDT in RAM -- the
 * boot's 0x08 0x10 0x18, kernel data 0x20 (SYSCALL's SS), user code32
 * 0x2b, user data 0x33, user code64 0x3b (SYSRET base 0x2b in STAR) -- and
 * a 64-bit TSS at 0x40 (RSP0 = KSTACK, IST1 = ISTACK, no I/O bitmap), and
 * opens INT3 and INT 0x80/0x81 to CPL 3. run_user() runs fn at CPL 3 with
 * the given stack and RFLAGS, and returns fn's value; a test's trap_c
 * must first offer each trap to user_return(), which recognises fn's
 * return (INT 0x81 from CPL 3) and resumes run_user's caller. */
#define SEL_KCODE 0x18
#define SEL_KDATA 0x10
#define SEL_UCODE 0x3b
#define SEL_UDATA 0x33
#define KSTACK 0x780000ul
#define ISTACK 0x770000ul
#define USTACK 0x760000ul
void user_init(void);
u64 run_user(u64 (*fn)(void), u64 sp, u64 rflags);
int user_return(struct frame *f);
extern u64 tss[13];
static inline u64 read_cr2(void) { u64 v; __asm__ volatile("mov %%cr2, %0" : "=r"(v)); return v; }
static inline u64 read_cr0(void) { u64 v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v; }
static inline u64 read_cr3(void) { u64 v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v; }
static inline u64 read_cr4(void) { u64 v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v; }
static inline u64 rdmsr(u32 m) { u32 lo, hi; __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(m)); return ((u64)hi << 32) | lo; }
static inline void wrmsr(u32 m, u64 v) { __asm__ volatile("wrmsr" :: "c"(m), "a"((u32)v), "d"((u32)(v >> 32))); }
#endif
