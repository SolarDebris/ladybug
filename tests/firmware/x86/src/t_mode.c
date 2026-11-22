/* t_mode (X86-3): the modes and the ways between them, from the reset
 * vector (its trace is --from-reset: the boot's real -> protected -> long
 * is the first half). From long mode at CPL 0, mode_tour():
 *
 *   64-bit       LGDT a GDT in low memory; JMP FAR through memory (m16:32)
 *                to a 32-bit code segment: compatibility mode
 *   compat       CR0.PG = 0 leaves long mode (EFER.LMA clears); EFER.LME = 0
 *   32-bit prot  a data segment with base 0x12340 through FS; prints a line
 *                with OUT; far CALL and RET between code segments; 32-bit
 *                paging with CR4.PSE's 4 MiB pages (an alias at 1 GiB of
 *                the first 4 MiB), on and off again
 *   16-bit prot  JMP FAR to a 16-bit code segment, 16-bit data segments
 *   real mode    CR0.PE = 0, JMP FAR to 0000:xxxx; segment loads with
 *                non-zero bases (DS 0x1234 -> 0x12340, ES, SS); LDS/LES;
 *                the 32-bit operand and address size prefixes; INT n
 *                through the IVT and IRET; far CALL/RET; prints a line
 *   32-bit prot  LGDT (with the 66 prefix's 32-bit base), CR0.PE, JMP FAR
 *   64-bit       CR4.PAE, CR3, EFER.LME, CR0.PG, JMP FAR to 0x18; back to C
 *
 * The code runs from low memory (0x7000; main copies it there), where real
 * mode can reach it. Each stage stores what it saw in `low_res`, which main
 * reports; also PAT and APIC_BASE's reset values. */
#include "common.h"

extern char low_vma[], low_lma[], low_end[];
extern u64 low_res[16];
extern void mode_tour(void);

/* Print the string at `msg` on the UART, in whatever mode: lodsb with
 * (E)SI, polls LSR. Clobbers AX DX SI. */
#define PRINT(msg)                                                               \
    "mov $" msg ", %si\n"                                                        \
    "91:\tlodsb\n\ttest %al, %al\n\tjz 93f\n\tmov %al, %ah\n"                    \
    "\tmov $0x3fd, %dx\n92:\tin %dx, %al\n\ttest $0x20, %al\n\tjz 92b\n"        \
    "\tmov $0x3f8, %dx\n\tmov %ah, %al\n\tout %al, %dx\n\tjmp 91b\n93:\n"
#define PRINT32(msg)                                                             \
    "mov $" msg ", %esi\n"                                                       \
    "91:\tlodsb\n\ttest %al, %al\n\tjz 93f\n\tmov %al, %ah\n"                    \
    "\tmov $0x3fd, %dx\n92:\tin %dx, %al\n\ttest $0x20, %al\n\tjz 92b\n"        \
    "\tmov $0x3f8, %dx\n\tmov %ah, %al\n\tout %al, %dx\n\tjmp 91b\n93:\n"

__asm__(
    ".pushsection .low, \"awx\"\n"
    ".globl mode_tour, low_res\n"
    ".code64\n"
    "mode_tour:\n\t"
    "push %rbx\n\tpush %rbp\n\tpush %r12\n\tpush %r13\n\tpush %r14\n\tpush %r15\n\t"
    "mov %rsp, lm_rsp\n\t"
    "lgdt gdt_desc64\n\t"
    "ljmpl *far_compat\n"

    ".code32\n"
    "compat:\n\t"
    "mov $0x10, %eax\n\tmov %eax, %ds\n\tmov %eax, %es\n\tmov %eax, %ss\n\t"
    "mov $0x6ff0, %esp\n\t"
    "mov %cr0, %eax\n\tand $0x7fffffff, %eax\n\tmov %eax, %cr0\n\t"     /* paging off: long mode off */
    "mov $0xc0000080, %ecx\n\trdmsr\n\tmov %eax, low_res+0\n\t"           /* EFER: LMA clear */
    "and $~0x100, %eax\n\twrmsr\n\t"
    /* a data segment based at 0x12340 */
    "mov $0x30, %eax\n\tmov %eax, %fs\n\t"
    "movl $0xabcd1234, %fs:0x10\n\t"
    "mov 0x12350, %eax\n\tmov %eax, low_res+8\n\t"
    PRINT32("msg32")
    /* far CALL to the same code segment's selector, and RET far */
    "lcall $0x08, $far32\n\t"
    "mov %eax, low_res+12\n\t"
    /* 32-bit paging, 4 MiB pages: identity, and 1 GiB -> 0 */
    "mov $0x9000, %edi\n\tmov $0x83, %eax\n\tmov $1024, %ecx\n"
    "1:\tstosl\n\tadd $0x400000, %eax\n\tloop 1b\n\t"
    "movl $0x83, 0x9000 + 0x100 * 4\n\t"
    "mov %cr4, %eax\n\tand $~0x20, %eax\n\tor $0x10, %eax\n\tmov %eax, %cr4\n\t"
    "mov $0x9000, %eax\n\tmov %eax, %cr3\n\t"
    "mov %cr0, %eax\n\tor $0x80000000, %eax\n\tmov %eax, %cr0\n\t"
    "mov 0x40012350, %eax\n\tmov %eax, low_res+16\n\t"
    "movl $0x55aa55aa, 0x40012354\n\t"
    "mov 0x9000 + 0x100 * 4, %eax\n\tmov %eax, low_res+20\n\t"          /* A and D set */
    "mov %cr0, %eax\n\tand $0x7fffffff, %eax\n\tmov %eax, %cr0\n\t"
    "mov 0x12354, %eax\n\tmov %eax, low_res+24\n\t"
    "ljmp $0x20, $pm16\n"

    ".code16\n"
    "pm16:\n\t"
    "mov $0x28, %ax\n\tmov %ax, %ds\n\tmov %ax, %es\n\tmov %ax, %ss\n\t"
    "mov %cr0, %eax\n\tand $~1, %eax\n\tmov %eax, %cr0\n\t"
    "ljmp $0x0000, $real\n"
    "real:\n\t"
    "xor %ax, %ax\n\tmov %ax, %ds\n\tmov %ax, %es\n\tmov %ax, %ss\n\tmov $0x6ff0, %sp\n\t"
    PRINT("msg16")
    /* DS based at 0x12340, ES at 0x12360 */
    "mov $0x1234, %ax\n\tmov %ax, %ds\n\tmovw $0x5678, 0x20\n\t"
    "mov $0x1236, %ax\n\tmov %ax, %es\n\tmov %es:0, %bx\n\tmov %bx, %cs:low_res+28\n\t"
    /* SS based at 0x12000: a push lands at 0x12000 + SP */
    "mov %ss, %cx\n\tmov %sp, %di\n\tmov $0x1200, %ax\n\tmov %ax, %ss\n\tmov $0x100, %sp\n\t"
    "pushw $0x4321\n\tmov %cx, %ss\n\tmov %di, %sp\n\t"
    "mov $0x1000, %ax\n\tmov %ax, %ds\n\tmov 0x20fe, %ax\n\tmov %ax, %cs:low_res+30\n\t"
    "xor %ax, %ax\n\tmov %ax, %ds\n\t"
    /* LDS/LES: a far pointer from memory */
    "lds %cs:farptr, %si\n\tmov %ds, %cs:low_res+32\n\tmov %si, %cs:low_res+34\n\t"
    "les %cs:farptr, %di\n\tmov %es, %cs:low_res+36\n\t"
    "xor %ax, %ax\n\tmov %ax, %ds\n\tmov %ax, %es\n\t"
    /* 32-bit operand and address sizes in real mode */
    "mov $0x12345678, %eax\n\tmov $0x7000, %esi\n\tmov %eax, %cs:low_res+40\n\t"
    "mov (%esi), %ebx\n\tmov %ebx, %cs:low_res+44\n\t"
    /* INT 0x40 through the IVT, IRET */
    "movw $int40, 0x100\n\tmovw $0, 0x102\n\t"
    "mov $3, %cx\n\tint $0x40\n\tmov %cx, %cs:low_res+48\n\t"
    "pushf\n\tpop %ax\n\tmov %ax, %cs:low_res+50\n\t"
    /* far CALL/RET */
    "lcall $0x0000, $far16\n\tmov %dx, %cs:low_res+52\n\t"
    /* back: LGDT with a 32-bit base, PE, JMP FAR */
    "lgdtl %cs:gdt_desc32\n\t"
    "mov %cr0, %eax\n\tor $1, %eax\n\tmov %eax, %cr0\n\t"
    "ljmpl $0x08, $pm32\n"

    "int40:\n\t"
    "add $0x100, %cx\n\tiret\n"
    "far16:\n\t"
    "mov $0xf16, %dx\n\tlret\n"

    ".code32\n"
    "far32:\n\t"
    "mov $0xf32, %eax\n\tlret\n"
    "pm32:\n\t"
    "mov $0x10, %eax\n\tmov %eax, %ds\n\tmov %eax, %es\n\tmov %eax, %ss\n\tmov %eax, %fs\n\tmov %eax, %gs\n\t"
    "mov $0x20, %eax\n\tmov %eax, %cr4\n\t"
    "mov $boot_pml4, %eax\n\tmov %eax, %cr3\n\t"
    "mov $0xc0000080, %ecx\n\trdmsr\n\tor $0x100, %eax\n\twrmsr\n\t"
    "mov %cr0, %eax\n\tor $0x80000001, %eax\n\tmov %eax, %cr0\n\t"
    "ljmp $0x18, $lm64\n"

    ".code64\n"
    "lm64:\n\t"
    "mov lm_rsp, %rsp\n\t"
    "mov $0xc0000080, %ecx\n\trdmsr\n\tmov %eax, low_res+56\n\t"           /* LMA again */
    "pop %r15\n\tpop %r14\n\tpop %r13\n\tpop %r12\n\tpop %rbp\n\tpop %rbx\n\t"
    "ret\n"

    ".balign 8\n"
    "low_res:\t.fill 16, 8, 0\n"
    "lm_rsp:\t.quad 0\n"
    "far_compat:\t.long compat\n\t.word 0x08\n"
    "farptr:\t.word 0xbeef, 0x2345\n"
    "msg32:\t.asciz \"t_mode: 32-bit protected mode\\n\"\n"
    "msg16:\t.asciz \"t_mode: real mode\\n\"\n"
    ".balign 8\n"
    "gdt_low:\n\t"
    ".quad 0\n\t"
    ".quad 0x00cf9b000000ffff\n\t"      /* 0x08 code32 */
    ".quad 0x00cf93000000ffff\n\t"      /* 0x10 data */
    ".quad 0x00af9b000000ffff\n\t"      /* 0x18 code64 */
    ".quad 0x00009b000000ffff\n\t"      /* 0x20 code16 */
    ".quad 0x000093000000ffff\n\t"      /* 0x28 data16 */
    ".quad 0x00cf93012340ffff\n"        /* 0x30 data, base 0x12340 */
    "gdt_low_end:\n"
    "gdt_desc64:\t.word gdt_low_end - gdt_low - 1\n\t.quad gdt_low\n"
    "gdt_desc32:\t.word gdt_low_end - gdt_low - 1\n\t.long gdt_low\n"
    ".popsection\n");

int main(void) {
    memcpy(low_vma, low_lma, low_end - low_vma);
    report("t_mode", "pat", rdmsr(0x277));
    report("t_mode", "apic_base", rdmsr(0x1b));
    mode_tour();
    for (int i = 0; i < 8; i++) {
        static const char *const names[] = { "efer", "fs_far32", "paging32", "pg_real",
                                             "lds_les", "opsize", "int_far", "efer_back" };
        report("t_mode", names[i], low_res[i]);
    }
    report("t_mode", "cr0", read_cr0());
    report("t_mode", "cr4", read_cr4());
    return 0;
}
