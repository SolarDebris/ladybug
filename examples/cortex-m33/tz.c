/*
 * TrustZone-M round trips on a Cortex-M33, for ladybug vs QEMU -M mps2-an505:
 * Secure boot sets up the SAU, the IDAU's NSC region and QEMU's memory
 * protection controllers, then
 *   1. BLXNS into Non-secure code, which calls back through an SG veneer
 *      (the Secure function returns with BXNS LR), takes a Non-secure SVC
 *      from its own vector table, and returns with FNC_RETURN;
 *   2. a Non-secure interrupt preempts Secure thread code: r4-r11 are
 *      stacked under the integrity signature and cleared, and come back;
 *   3. Non-secure code touching Secure memory takes a SecureFault
 *      (AUVIOL), whose handler reports SFSR/SFAR and ends the test.
 * The Secure side prints through UART0; the output and the instruction
 * trace are compared against QEMU:
 *
 *   clang --target=thumbv8m.main-none-eabi -mcpu=cortex-m33 -mcmse -O1 \
 *     -ffreestanding -nostdlib -c tz.c && ld.lld -T tz.ld tz.o -o tz.elf
 *   qemu-system-arm -M mps2-an505 -nographic -kernel tz.elf
 *   ladybug emu --machine machines/mps2-an505-tz.json tz.elf
 */
typedef unsigned int u32;
#define REG(a) (*(volatile u32 *)(a))
#define UART 0x50200000u

static void putc_(char c) { while (REG(UART + 4) & 1) {} REG(UART) = (u32)c; }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void puthex(u32 v) {
    for (int i = 28; i >= 0; i -= 4) putc_("0123456789abcdef"[(v >> i) & 15]);
}
static void report(const char *label, u32 v) {
    puts_("tz: "); puts_(label); putc_(' '); puthex(v); putc_('\n');
}
static void finish(void) __attribute__((noreturn));
static void finish(void) { puts_("DONE\n"); for (;;) __asm__ volatile("wfi"); }

/* -- the Non-secure side (assembly: it must not call Secure code) --------- */
__asm__(
    ".section .ns_vectors, \"ax\"\n"
    ".word 0x28210000\n"               /* MSP_NS */
    ".word 0, 0, ns_fault, ns_fault, ns_fault, ns_fault, 0, 0, 0, 0\n"
    ".word ns_svc, 0, 0, 0, 0\n"       /* 11 SVCall */
    ".rept 50\n .word 0\n .endr\n"
    ".word ns_irq50\n"                 /* IRQ 50 */
    ".section .ns_text, \"ax\"\n"
    ".thumb_func\n .global ns_main\n"
    "ns_main:\n"
    "  push {r4, lr}\n"                /* lr is FNC_RETURN */
    "  movs r0, #5\n  movs r1, #7\n"
    "  ldr r2, =nsc_add\n"             /* a Secure, NS-callable entry */
    "  blx r2\n"                       /* -> 5 + 7 + 0x1000 */
    "  mov r4, r0\n"
    "  svc #3\n"                       /* the NS handler adds 0x10 to r0 */
    "  adds r0, r0, r4\n"
    "  pop {r4, pc}\n"                 /* FNC_RETURN: back to Secure */
    ".thumb_func\n ns_svc:\n"
    "  ldr r1, [sp]\n  adds r1, #0x10\n  str r1, [sp]\n  bx lr\n"
    ".thumb_func\n ns_irq50:\n"
    "  ldr r0, =0x28200000\n  str r4, [r0]\n" /* r4 as NS sees it: cleared */
    "  movs r1, #0x5a\n  str r1, [r0, #4]\n  bx lr\n"
    ".thumb_func\n .global ns_poke\n"
    "ns_poke:\n"
    "  ldr r0, =0x38000100\n  ldr r0, [r0]\n  bx lr\n" /* Secure data: faults */
    ".thumb_func\n ns_fault:\n  b ns_fault\n"
    ".ltorg\n"
);

/* -- the Non-secure-callable veneer --------------------------------------- */
u32 s_add(u32 a, u32 b);
__asm__(
    ".section .nsc, \"ax\"\n"
    ".thumb_func\n .global nsc_add\n"
    "nsc_add:\n  sg\n  b.w s_add_entry\n"
    ".text\n .thumb_func\n s_add_entry:\n"
    "  adds r0, r0, r1\n  add r0, r0, #0x1000\n"
    "  bxns lr\n"                      /* LR[0] is 0: back to Non-secure */
);

extern char ns_main[], ns_poke[];
typedef u32 __attribute__((cmse_nonsecure_call)) ns_fn(void);

/* -- the Secure side ------------------------------------------------------- */
volatile u32 irq_r4;

void s_securefault(void) {
    report("sfsr", REG(0xE000EDE4));
    report("sfar", REG(0xE000EDE8));
    u32 ns_msp; __asm__ volatile("mrs %0, msp_ns" : "=r"(ns_msp));
    report("ns_msp", ns_msp);
    finish();
}
void s_fault(void) {
    u32 ip; __asm__ volatile("mrs %0, ipsr" : "=r"(ip));
    report("FAULT", ip);
    report("cfsr", REG(0xE000ED28));
    report("hfsr", REG(0xE000ED2C));
    report("sfsr", REG(0xE000EDE4));
    finish();
}
void s_reset(void);

__attribute__((section(".s_vectors"), used))
void (*const s_vectors[16])(void) = {
    (void (*)(void))0x38010000, s_reset, s_fault, s_fault, s_fault, s_fault, s_fault,
    s_securefault, 0, 0, 0, s_fault, 0, 0, s_fault, s_fault,
};

static void mpc_ns(u32 mpc, u32 from, u32 to) {
    u32 bs = 1u << (REG(mpc + 0x14) + 5);
    for (u32 i = from / (bs * 32); i < to / (bs * 32); i++) {
        REG(mpc + 0x18) = i;
        REG(mpc + 0x1c) = 0xffffffffu;
    }
}

static void preempted(void) {
    /* Secure thread code with values in r4-r11, interrupted by an NS IRQ. */
    u32 r4, r11;
    __asm__ volatile(
        "push {r4-r11}\n"
        "ldr r4, =0x44444444\n ldr r11, =0xbbbbbbbb\n"
        "ldr r0, =0xE000E204\n mov r1, #(1 << 18)\n str r1, [r0]\n" /* ISPR: IRQ 50 */
        "dsb\n isb\n"
        "mov %0, r4\n mov %1, r11\n"
        "pop {r4-r11}\n"
        : "=r"(r4), "=r"(r11) : : "r0", "r1", "memory");
    report("irq_r4_secure", r4);
    report("irq_r11_secure", r11);
    report("irq_r4_ns", REG(0x28200000));
    report("irq_flag", REG(0x28200004));
}

void s_reset(void) {
    REG(UART + 8) = 1;                              /* TX enable */
    /* QEMU's MPCs: SSRAM1's upper half and all of SSRAM3 Non-secure. */
    mpc_ns(0x58007000, 0x200000, 0x400000);
    mpc_ns(0x58009000, 0, 0x200000);
    REG(0x50080014) = 1;                            /* NSCCFG.CODENSC */
    /* SAU: NS code, NS data, and the NSC veneers. */
    REG(0xE000EDD8) = 0; REG(0xE000EDDC) = 0x00200000; REG(0xE000EDE0) = 0x002fffe0 | 1;
    REG(0xE000EDD8) = 1; REG(0xE000EDDC) = 0x28200000; REG(0xE000EDE0) = 0x283fffe0 | 1;
    REG(0xE000EDD8) = 2; REG(0xE000EDDC) = 0x10100000; REG(0xE000EDE0) = 0x10100fe0 | 3;
    REG(0xE000EDD0) = 1;
    REG(0xE000ED24) |= (1u << 19) | (1u << 18);    /* SecureFault, UsageFault */
    __asm__ volatile("dsb\n isb");
    report("sau_type", REG(0xE000EDD4));
    u32 tt; __asm__ volatile("tt %0, %1" : "=r"(tt) : "r"(0x10100000));
    report("tt_nsc", tt);

    /* The Non-secure world's vector table and stack. */
    REG(0xE002ED08) = 0x00200000;                   /* VTOR_NS */
    __asm__ volatile("msr msp_ns, %0" : : "r"(0x28210000));
    REG(0xE000E380 + 4) = 1u << 18;                 /* ITNS: IRQ 50 is NS */
    REG(0xE000E100 + 4) = 1u << 18;                 /* enable it */

    /* 1. the round trip */
    u32 r = ((ns_fn *)((u32)ns_main & ~1u))();
    report("roundtrip", r);
    u32 control_ns; __asm__ volatile("mrs %0, control_ns" : "=r"(control_ns));
    report("control_ns", control_ns);

    /* 2. a Non-secure interrupt over Secure code */
    preempted();

    /* 3. a Non-secure access to Secure memory */
    ((ns_fn *)((u32)ns_poke & ~1u))();
    puts_("unreached\n");
    finish();
}
