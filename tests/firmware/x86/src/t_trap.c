/* t_trap (X86-3): exceptions and interrupts through the 64-bit IDT. #DE
 * (divide by zero, the quotient overflows of IDIV and DIV), #UD (UD2, LOCK
 * on a register or a non-lockable instruction, the opcodes 64-bit mode
 * dropped: PUSH ES, INTO), #BP from INT3 and INT 3, INT n through
 * interrupt and trap gates (IF cleared or kept), #GP from an empty gate,
 * #NP from a gate that is not present, #GP with and without error codes (a non-canonical address,
 * an LDT selector with no LDT, SS with RPL != CPL, a far jump to a data
 * segment),
 * an INT3 gate on IST1, #DB from TF single-stepping (and
 * DR6), and from CPL 3: #UD, INT3 and INT 0x80 through DPL-3 gates, #GP
 * from CLI, HLT, IN, MOV from CR0 and INT through a DPL-0 gate (the error
 * code names the gate), each delivered on the TSS's RSP0 with the user
 * SS:RSP in the frame, and IRETQ back to CPL 3.
 *
 * For each, the handler records the vector, the error code, the pushed
 * RIP relative to the instruction, CS, SS, RFLAGS, the pushed RSP and the
 * handler's own RSP, and resumes past the instruction.
 *
 * The pushed RFLAGS is hashed without the arithmetic flags (what the code
 * before left, some undefined) and without RF. QEMU 11 pushes RF = 0 for
 * INT3 and INT n at every CPL (0x202 from CPL 3), as an AMD Zen 3 (KVM)
 * does, and RF = 1 for a fault (0x10202 for #UD at CPL 3). The trace shows
 * QEMU's RF after each IRETQ, and that is what ladybug matches; the UART
 * agrees with KVM.
 * Left out because QEMU's TCG differs from hardware: WRMSR to an MSR that
 * does not exist (QEMU ignores it; hardware raises #GP), a reserved CR4
 * bit (QEMU 11.1 retries the MOV to CR4 forever), and a non-canonical
 * stack reference (QEMU raises #GP; hardware #SS). */
#include "common.h"

volatile u64 resume_at, fault_at;
static volatile u64 rec[16];
static volatile u32 nrec;

void trap_c(struct frame *f) {
    if (user_return(f)) return;
    u64 fl;
    __asm__ volatile("pushfq\n\tpop %0" : "=r"(fl));
    u64 h = hstep(0, f->vec);
    h = hstep(h, f->err);
    h = hstep(h, f->rip - fault_at);
    h = hstep(h, f->cs);
    h = hstep(h, f->ss);
    h = hstep(h, f->rflags & ~(0x10000ul | FL_ARITH));   /* see below */
    h = hstep(h, f->rsp);
    h = hstep(h, (u64)f);           /* where the CPU put the frame: RSP0, IST1 or the same stack */
    h = hstep(h, fl);               /* IF after an interrupt gate vs a trap gate */
    if (f->vec == 1) {
        u64 dr6;
        __asm__ volatile("mov %%dr6, %0" : "=r"(dr6));
        h = hstep(h, dr6);
        f->rflags &= ~0x100ul;      /* stop stepping */
    }
    if (f->vec == 0x80) f->rax = f->rdi * 3 + 1;
    if (nrec < 16) rec[nrec++] = h;
    f->rip = resume_at;
}

/* Run `ins` with resume_at after it and fault_at at it. */
#define AT(ins)                                                                  \
    "lea 1f(%%rip), %%r11\n\tmov %%r11, resume_at(%%rip)\n\t"                    \
    "lea 2f(%%rip), %%r11\n\tmov %%r11, fault_at(%%rip)\n"                       \
    "2:\t" ins "\n1:"

static u64 take(void) {
    u64 h = 0;
    for (u32 i = 0; i < nrec; i++) h = hstep(h, rec[i]);
    nrec = 0;
    return h;
}

static u64 de(void) {
    __asm__ volatile("xor %%ecx, %%ecx\n\tmov $7, %%eax\n\tcdq\n\t" AT("divl %%ecx")
                     ::: "rax", "rcx", "rdx", "r11", "memory", "cc");
    __asm__ volatile("mov $0x80000000, %%eax\n\tcdq\n\tmov $-1, %%ecx\n\t" AT("idivl %%ecx")
                     ::: "rax", "rcx", "rdx", "r11", "memory", "cc");
    __asm__ volatile("mov $0x1000, %%eax\n\tmov $1, %%ecx\n\t" AT("divb %%cl")
                     ::: "rax", "rcx", "rdx", "r11", "memory", "cc");
    __asm__ volatile("mov $1, %%edx\n\txor %%eax, %%eax\n\tmov $1, %%ecx\n\t" AT("divq %%rcx")
                     ::: "rax", "rcx", "rdx", "r11", "memory", "cc");
    return take();
}

static u64 ud(void) {
    __asm__ volatile(AT("ud2") ::: "r11", "memory");
    __asm__ volatile(AT(".byte 0xf0, 0x90") ::: "r11", "memory");          /* lock nop */
    __asm__ volatile(AT(".byte 0xf0, 0x01, 0xc3") ::: "r11", "memory");    /* lock add eax, ebx */
    __asm__ volatile(AT(".byte 0x06") ::: "r11", "memory");                /* push es */
    __asm__ volatile(AT(".byte 0xce") ::: "r11", "memory");                /* into */
    __asm__ volatile(AT(".byte 0x0f, 0x0b, 0x90") ::: "r11", "memory");    /* ud2; nop */
    return take();
}

static u64 bp_int(void) {
    __asm__ volatile(AT("int3") ::: "r11", "memory");
    __asm__ volatile(AT(".byte 0xcd, 0x03") ::: "r11", "memory");          /* int $3, the long form */
    u64 r = 0;
    __asm__ volatile(AT("int $0x80") : "=a"(r) : "D"(41ul) : "r11", "memory");
    /* IF=1: an interrupt gate clears it in the handler, a trap gate keeps it. */
    __asm__ volatile("sti\n\t" AT("int $0x80") "\n\tcli" : "=a"(r) : "D"(5ul) : "r11", "memory");
    __asm__ volatile("sti\n\t" AT("int $0x83") "\n\tcli" ::: "r11", "memory");
    return hstep(take(), r);
}

static u64 np_gp(void) {
    __asm__ volatile(AT("int $0x50") ::: "r11", "memory");                 /* no gate: #GP(0x282) */
    __asm__ volatile(AT("int $0x51") ::: "r11", "memory");                 /* P=0: #NP(0x28a) */
    __asm__ volatile("movabs $0x8000000000000000, %%rax\n\t" AT("mov (%%rax), %%rbx")
                     ::: "rax", "rbx", "r11", "memory");
    __asm__ volatile("mov $0x1234, %%eax\n\t" AT("mov %%eax, %%ds") ::: "rax", "r11", "memory");
    __asm__ volatile("mov $0x13, %%eax\n\t" AT("mov %%eax, %%ss") ::: "rax", "r11", "memory");
    static const struct { u32 off; u16 sel; } __attribute__((packed)) far = { 0, 0x10 };
    __asm__ volatile(AT("ljmpl *%0") :: "m"(far) : "r11", "memory");       /* CS <- data: #GP(0x10) */
    return take();
}

/* IST1: INT3 through a gate that switches to the TSS's IST1 stack. (A
 * non-canonical RSP would make the #SS case, but QEMU raises #GP for it,
 * where hardware raises #SS; ladybug follows neither here.) */
static u64 ist(void) {
    set_gate(3, trap_stub_base + 16 * 3, 3, 1);
    __asm__ volatile(AT("int3") ::: "r11", "memory");
    set_gate(3, trap_stub_base + 16 * 3, 3, 0);
    return take();
}

/* TF: POPFQ sets it; the instruction after POPFQ runs, then #DB. */
static u64 db(void) {
    __asm__ volatile("lea 1f(%%rip), %%r11\n\tmov %%r11, resume_at(%%rip)\n\t"
                     "lea 2f(%%rip), %%r11\n\tmov %%r11, fault_at(%%rip)\n\t"
                     "pushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tnop\n2:\tnop\n1:"
                     ::: "r11", "memory", "cc");
    return take();
}

/* CPL 3. */
static u64 user_faults(void) {
    __asm__ volatile(AT("ud2") ::: "r11", "memory");
    __asm__ volatile(AT("int3") ::: "r11", "memory");
    u64 r;
    __asm__ volatile(AT("int $0x80") : "=a"(r) : "D"(100ul) : "r11", "memory");
    __asm__ volatile(AT("cli") ::: "r11", "memory");
    __asm__ volatile(AT("hlt") ::: "r11", "memory");
    __asm__ volatile(AT("inb $0x80, %%al") ::: "rax", "r11", "memory");
    __asm__ volatile(AT("mov %%cr0, %%rax") ::: "rax", "r11", "memory");
    __asm__ volatile(AT("int $0x82") ::: "r11", "memory");                 /* #GP(0x412) */
    __asm__ volatile(AT(".byte 0xcd, 0x03") ::: "r11", "memory");
    return r;
}
static u64 user(void) {
    u64 r = run_user(user_faults, USTACK, 0x202);
    return hstep(take(), r);
}

#define E(f) { #f, f }
static const struct { const char *n; u64 (*f)(void); } tests[] = {
    E(de), E(ud), E(bp_int), E(np_gp), E(ist), E(db), E(user),
};

int main(void) {
    trap_init();
    user_init();
    set_gate_type(0x83, trap_stub_80, 0, 0, 0xf);           /* a trap gate into the 0x80 stub */
    set_gate(0x51, trap_stub_80, 0, 0);
    idt[2 * 0x51] &= ~(1ul << 47);                          /* ... not present */
    for (u32 i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) report("t_trap", tests[i].n, tests[i].f());
    return 0;
}
