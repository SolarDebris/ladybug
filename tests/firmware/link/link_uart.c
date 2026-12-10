/*
 * Two LM3S6965EVBs over UART1 (PLAN.md M33 FT-12): built twice, as the
 * pinger (-DROLE_PING) and the ponger (-DROLE_PONG).
 *
 * UART0 (0x4000c000) is the console, UART1 (0x4000d000) the link. UART1's
 * receive interrupt (IRQ 6) gathers a line; the main loop sleeps in WFI until
 * one is in. The pinger sends "ping N", waits for "pong N" and prints it,
 * ROUNDS times; the ponger prints each ping and answers it. Each ends with
 * a semihosting exit -- so a run stops on its own, on ladybug (the machine
 * file turns semihosting on) and on QEMU (-semihosting). The consoles say
 * nothing of timing (how many receive interrupts it took differs: QEMU's
 * PL011 raises one a byte, uart.lua's console receiver at its poll), so
 * they are the same on both.
 */
typedef unsigned int u32;
#define REG(a) (*(volatile u32 *)(a))
#define U0 0x4000c000u
#define U1 0x4000d000u
#define DR 0x00u
#define FR 0x18u
#define CR 0x30u
#define IMSC 0x38u
#define FR_RXFE (1u << 4)
#define FR_TXFF (1u << 5)
#define NVIC_ISER0 REG(0xe000e100u)
#define ROUNDS 4

static volatile char line[64];
static volatile u32 len, ready;

static void putc_(u32 base, char c) {
    while (REG(base + FR) & FR_TXFF) { }
    REG(base + DR) = (u32)(unsigned char)c;
}
static void puts_(u32 base, const char *s) {
    while (*s) putc_(base, *s++);
}
static void putn(u32 base, u32 n) {
    char b[12];
    int i = 0;
    do { b[i++] = (char)('0' + n % 10); n /= 10; } while (n);
    while (i) putc_(base, b[--i]);
}

void uart1_isr(void) {
    while (!(REG(U1 + FR) & FR_RXFE)) {
        char c = (char)REG(U1 + DR);
        if (ready) continue;
        if (c == '\n') {
            line[len] = 0;
            ready = 1;
        } else if (len < sizeof line - 1) {
            line[len++] = c;
        }
    }
}

/* Sleep until a line is in: WFI wakes on the pending interrupt even with
 * PRIMASK set, so there is no window between the check and the sleep. */
static void wait_line(void) {
    __asm__ volatile("cpsid i" ::: "memory");
    while (!ready) {
        __asm__ volatile("wfi\n\tcpsie i\n\tisb\n\tcpsid i" ::: "memory");
    }
    __asm__ volatile("cpsie i" ::: "memory");
}

static void take_line(void) {
    len = 0;
    ready = 0;
}

static void semihost_exit(void) {
    register u32 r0 __asm__("r0") = 0x18;   /* SYS_EXIT */
    register u32 r1 __asm__("r1") = 0x20026; /* ADP_Stopped_ApplicationExit */
    __asm__ volatile("bkpt 0xab" : : "r"(r0), "r"(r1) : "memory");
    for (;;) { }
}

int main(void) {
    REG(U0 + CR) = 0x301;
    REG(U1 + CR) = 0x301;
    REG(U1 + IMSC) = 1u << 4; /* RX */
    NVIC_ISER0 = 1u << 6;     /* UART1 */
#if defined(ROLE_PING)
    puts_(U0, "ping: start\n");
    for (u32 i = 0; i < ROUNDS; i++) {
        puts_(U1, "ping ");
        putn(U1, i);
        putc_(U1, '\n');
        wait_line();
        puts_(U0, "ping: got '");
        puts_(U0, (const char *)line);
        puts_(U0, "'\n");
        take_line();
    }
    puts_(U0, "ping: done\n");
#elif defined(ROLE_PONG)
    puts_(U0, "pong: start\n");
    for (u32 i = 0; i < ROUNDS; i++) {
        wait_line();
        puts_(U0, "pong: got '");
        puts_(U0, (const char *)line);
        puts_(U0, "'\n");
        take_line();
        puts_(U1, "pong ");
        putn(U1, i);
        putc_(U1, '\n');
    }
    puts_(U0, "pong: done\n");
#else
#error "define ROLE_PING or ROLE_PONG"
#endif
    semihost_exit();
    return 0;
}

/* -- startup ------------------------------------------------------------ */

extern u32 _sidata, _sdata, _edata, _sbss, _ebss, _estack;

void Reset_Handler(void) {
    u32 *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss; dst++) *dst = 0;
    main();
    for (;;) { }
}

void Default_Handler(void) {
    puts_(U0, "FAULT\n");
    semihost_exit();
}

__attribute__((section(".isr_vector"), used))
void (*const vector_table[16 + 8])(void) = {
    (void (*)(void))&_estack, Reset_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    0, 0, 0, 0,
    Default_Handler, Default_Handler, 0, Default_Handler, Default_Handler,
    /* IRQ 0..7: UART1 is 6 */
    Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, uart1_isr, Default_Handler,
};

/* clang may lower struct copies to these. */
void *memcpy(void *d, const void *s, unsigned n) {
    unsigned char *dd = d;
    const unsigned char *ss = s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, unsigned n) {
    unsigned char *dd = d;
    while (n--) *dd++ = (unsigned char)c;
    return d;
}
