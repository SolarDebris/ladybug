/* t_user (X86-3): CPL 3 and the fast system call. EFER.SCE, STAR, LSTAR
 * and FMASK; SYSCALL from 64-bit user code (RCX and R11 take RIP and
 * RFLAGS, FMASK clears IF, DF and TF, CS/SS from STAR) into an entry that
 * SWAPGSes to its per-CPU block, switches stacks and SYSRETs (CS 0x3b, SS
 * 0x33 from STAR's SYSRET base, RFLAGS from R11); the FS and GS base MSRs
 * and KERNEL_GS_BASE, written with WRMSR, read with RDMSR and through
 * FS:/GS: at both privileges; SWAPGS at CPL 0; RDTSC at CPL 3 (CR4.TSD
 * clear); IOPL 3 letting CPL 3 use IN, OUT, CLI and STI -- the user code
 * prints its own line on the UART. (SYSENTER/SYSEXIT are left out: QEMU
 * runs them in 64-bit mode, where the AMD CPU qemu64 claims to be raises
 * #UD.) */
#include "common.h"

#define MSR_EFER 0xc0000080
#define MSR_STAR 0xc0000081
#define MSR_LSTAR 0xc0000082
#define MSR_FMASK 0xc0000084
#define MSR_FS_BASE 0xc0000100
#define MSR_GS_BASE 0xc0000101
#define MSR_KGS_BASE 0xc0000102

/* The per-CPU block KERNEL_GS_BASE points at; and the user's GS block. */
struct percpu { u64 kstack, usp, count, last_rcx, last_r11, kflags, kgs_self; };
static struct percpu pcpu = { KSTACK - 0x1000, 0, 0, 0, 0, 0, 0 };
static u64 ublock[4] = { 0x1111222233334444ul, 0x5555666677778888ul, 0, 0 };
static u64 fblock[4] = { 0xf5f5f5f5f5f5f5f5ul, 0x0f0f0f0f0f0f0f0ful, 0, 0 };

void trap_c(struct frame *f) {
    if (user_return(f)) return;
    puts_("EXCEPTION vec="); puthex(f->vec); puts_(" err="); puthex(f->err);
    puts_(" rip="); puthex(f->rip); putc_('\n');
    g_sum = 0xfa17fa17fa17fa17ul;
    finish();
}

/* The SYSCALL entry: rax = rdi * 2 + rsi + count; records RCX, R11 and the
 * RFLAGS FMASK left. */
extern char syscall_entry[];
__asm__(".text\n"
        "syscall_entry:\n\t"
        "swapgs\n\t"
        "mov %rsp, %gs:8\n\t"
        "mov %gs:0, %rsp\n\t"
        "incq %gs:16\n\t"
        "mov %rcx, %gs:24\n\t"
        "mov %r11, %gs:32\n\t"
        "pushfq\n\tpopq %gs:40\n\t"
        "lea (%rsi,%rdi,2), %rax\n\t"
        "add %gs:16, %rax\n\t"
        "mov %gs:8, %rsp\n\t"
        "swapgs\n\t"
        "sysretq\n");

/* SYSCALL with no arithmetic flag set: QEMU 11.1's SYSCALL clears them all
 * (RFLAGS 0x3647 becomes 0x3002 with FMASK 0x700, where hardware keeps
 * CF PF ZF: 0x3047), and the trace would show it. R11 gets them right. */
static u64 sc(u64 a, u64 b) {
    u64 r;
    __asm__ volatile("pushq $0x3202\n\tpopfq\n\tsyscall" : "=a"(r) : "D"(a), "S"(b)
                     : "rcx", "r11", "memory", "cc");
    return r;
}

/* At CPL 3. */
static u64 user_main(void) {
    u64 h = 0;
    for (u64 i = 0; i < 4; i++) h = hstep(h, sc(i * 10, i));
    /* DF set across a SYSCALL: FMASK clears it in the kernel, SYSRET
     * restores it from R11. */
    u64 r, fl;
    __asm__ volatile("pushq $0x3602\n\tpopfq\n\tsyscall\n\tpushfq\n\tpop %1\n\tcld"
                     : "=a"(r), "=r"(fl) : "D"(7ul), "S"(9ul) : "rcx", "r11", "memory", "cc");
    h = hstep(hstep(h, r), fl);
    /* GS and FS are the user's here. */
    u64 g0, g1, f0;
    __asm__ volatile("mov %%gs:0, %0\n\tmov %%gs:8, %1\n\tmov %%fs:8, %2" : "=r"(g0), "=r"(g1), "=r"(f0));
    h = hstep(hstep(hstep(h, g0), g1), f0);
    /* RDTSC is allowed at CPL 3: two reads, the instructions between. */
    u32 a0, a1;
    __asm__ volatile("rdtsc\n\tmov %%eax, %0\n\tnop\n\trdtsc" : "=r"(a0), "=a"(a1) :: "rdx");
    h = hstep(h, a1 - a0);
    /* IOPL 3: the user prints, CLI and STI. */
    static const char msg[] = "t_user: hello from CPL 3\n";
    for (const char *p = msg; *p; p++) {
        while (!(inb(UART + 5) & 0x20)) { }
        outb(UART, (u8)*p);
    }
    __asm__ volatile("cli\n\tsti\n\tcli");
    u16 cs, ss;
    __asm__ volatile("mov %%cs, %0\n\tmov %%ss, %1" : "=r"(cs), "=r"(ss));
    return hstep(hstep(h, cs), ss);
}

static u64 msrs(void) {
    u64 h = 0;
    wrmsr(MSR_FS_BASE, (u64)fblock);
    wrmsr(MSR_GS_BASE, (u64)ublock);
    wrmsr(MSR_KGS_BASE, (u64)&pcpu);
    h = hstep(hstep(hstep(h, rdmsr(MSR_FS_BASE) - (u64)fblock), rdmsr(MSR_GS_BASE) - (u64)ublock),
              rdmsr(MSR_KGS_BASE) - (u64)&pcpu);
    /* SWAPGS at CPL 0, twice. */
    u64 a, b;
    __asm__ volatile("swapgs\n\tmov %%gs:0, %0\n\tswapgs\n\tmov %%gs:0, %1" : "=r"(a), "=r"(b));
    h = hstep(hstep(h, a), b);
    h = hstep(h, rdmsr(MSR_GS_BASE) - (u64)ublock);
    /* A non-zero FS base through a segment prefix at CPL 0 too. */
    u64 f;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(f));
    return hstep(h, f);
}

static u64 syscalls(void) {
    wrmsr(MSR_EFER, rdmsr(MSR_EFER) | 1);                   /* SCE */
    /* SYSRET's base with RPL 3 (0x2b), as Linux has it: Intel ORs 3 into
     * SS's selector, AMD takes STAR's as it is (0x30 at CPL 3 from 0x28). */
    wrmsr(MSR_STAR, (0x2bul << 48) | (0x18ul << 32));
    wrmsr(MSR_LSTAR, (u64)syscall_entry);
    wrmsr(MSR_FMASK, 0x700);                                /* TF IF DF */
    pcpu.kgs_self = (u64)&pcpu;
    u64 r = run_user(user_main, USTACK, 0x3202);            /* IF, IOPL 3 */
    u64 h = hstep(r, pcpu.count);
    h = hstep(h, pcpu.last_r11);
    h = hstep(h, pcpu.last_rcx - (u64)user_main);
    h = hstep(h, pcpu.kflags);
    h = hstep(h, rdmsr(MSR_STAR));
    h = hstep(h, rdmsr(MSR_EFER));
    return hstep(h, rdmsr(MSR_FMASK));
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(msrs), E(syscalls),
};

int main(void) {
    trap_init();
    user_init();
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_user", tests[i].n, tests[i].f());
    return 0;
}
