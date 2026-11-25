#include "common.h"

u64 g_sum = 0x1badb0021badb002ul;

const u64 edge_vals[] = {
    0x0000000000000000ul, 0x0000000000000001ul, 0x0000000000000002ul, 0x000000000000001ful,
    0x000000000000003ful, 0x000000000000007ful, 0x0000000000000080ul, 0x00000000000000fful,
    0x0000000000007ffful, 0x0000000000008000ul, 0x000000000000fffful, 0x0000000012345678ul,
    0x000000007ffffffful, 0x0000000080000000ul, 0x00000000fffffffful, 0x0000000100000000ul,
    0x7ffffffffffffffful, 0x8000000000000000ul, 0x8000000000000001ul, 0xdeadbeefcafebabeul,
    0xfffffffffffffffeul, 0xfffffffffffffffful,
};
const u32 n_edge_vals = sizeof(edge_vals) / sizeof(edge_vals[0]);

void putc_(char c) {
    while (!(inb(UART + 5) & 0x20)) { }
    outb(UART, (u8)c);
}
void puts_(const char *s) { while (*s) putc_(*s++); }
void puthex(u64 v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 60; i >= 0; i -= 4) putc_(hex[(v >> i) & 0xf]);
}
void puthex32(u32 v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 28; i >= 0; i -= 4) putc_(hex[(v >> i) & 0xf]);
}
void report(const char *name, const char *label, u64 v) {
    mix(v);
    puts_(name); puts_(": "); puts_(label); putc_(' '); puthex(v); putc_('\n');
}
void finish(void) {
    puts_("DONE "); puthex(g_sum); putc_('\n');
    for (;;) __asm__ volatile("cli; hlt");
}
void *memcpy(void *d, const void *s, unsigned long n) { u8 *dd = d; const u8 *ss = s; while (n--) *dd++ = *ss++; return d; }
void *memset(void *d, int c, unsigned long n) { u8 *dd = d; while (n--) *dd++ = (u8)c; return d; }

/* The IDT (trap_init): 256 gates, 64-bit interrupt gates on selector 0x18. */
u64 idt[512] __attribute__((aligned(16)));

void set_gate_type(int vec, void *fn, int dpl, int ist, int type) {
    u64 a = (u64)fn;
    idt[2 * vec] = (a & 0xffff) | (0x18ul << 16) | ((u64)(ist & 7) << 32) |
                   ((u64)(0x80 | (dpl << 5) | type) << 40) | ((a >> 16 & 0xffff) << 48);
    idt[2 * vec + 1] = a >> 32;
}
void set_gate(int vec, void *fn, int dpl, int ist) { set_gate_type(vec, fn, dpl, ist, 0xe); }
void trap_init(void) {
    for (int v = 0; v < 32; v++) set_gate(v, trap_stub_base + 16 * v, 0, 0);
    struct { u16 lim; u64 base; } __attribute__((packed)) d = { sizeof(idt) - 1, (u64)idt };
    __asm__ volatile("lidt %0" :: "m"(d));
}
__attribute__((weak)) void trap_c(struct frame *f) {
    puts_("EXCEPTION vec="); puthex(f->vec); puts_(" err="); puthex(f->err);
    puts_(" rip="); puthex(f->rip); putc_('\n');
    g_sum = 0xfa17fa17fa17fa17ul;
    finish();
}

/* user_init's GDT and TSS. */
static u64 gdt[10] __attribute__((aligned(16))) = {
    0,
    0x00cf9b000000fffful,       /* 0x08 kernel code32 */
    0x00cf93000000fffful,       /* 0x10 kernel data */
    0x00af9b000000fffful,       /* 0x18 kernel code64 */
    0x00cf93000000fffful,       /* 0x20 kernel data (SYSCALL SS) */
    0x00cffb000000fffful,       /* 0x28 user code32 */
    0x00cff3000000fffful,       /* 0x30 user data */
    0x00affb000000fffful,       /* 0x38 user code64 */
    0, 0,                       /* 0x40 the TSS */
};
u64 tss[13] __attribute__((aligned(16)));      /* 104 bytes */
extern char user_resume[];
extern u64 user_ksp;

void user_init(void) {
    u8 *t = (u8 *)tss;
    for (u32 i = 0; i < sizeof(tss); i++) t[i] = 0;
    *(u64 *)(t + 4) = KSTACK;                   /* RSP0 */
    *(u64 *)(t + 0x24) = ISTACK;                /* IST1 */
    *(u16 *)(t + 0x66) = sizeof(tss);           /* I/O map base: none */
    u64 b = (u64)tss, lim = sizeof(tss) - 1;
    gdt[8] = (lim & 0xffff) | (b & 0xffffff) << 16 | 0x89ul << 40 | ((lim >> 16) & 0xf) << 48 |
             ((b >> 24) & 0xff) << 56;
    gdt[9] = b >> 32;
    struct { u16 lim; u64 base; } __attribute__((packed)) d = { sizeof(gdt) - 1, (u64)gdt };
    __asm__ volatile("lgdt %0\n\tmov $0x10, %%eax\n\tmov %%eax, %%ds\n\tmov %%eax, %%es\n\t"
                     "mov %%eax, %%ss\n\tmov $0x40, %%eax\n\tltr %%ax" :: "m"(d) : "rax", "memory");
    set_gate(3, trap_stub_base + 16 * 3, 3, 0);
    set_gate(0x80, trap_stub_80, 3, 0);
    set_gate(0x81, trap_stub_81, 3, 0);
}
int user_return(struct frame *f) {
    if (f->vec != 0x81 || (f->cs & 3) != 3) return 0;
    f->rip = (u64)user_resume;
    f->cs = SEL_KCODE;
    f->ss = SEL_KDATA;
    f->rsp = user_ksp;
    f->rflags = 2;
    return 1;
}
