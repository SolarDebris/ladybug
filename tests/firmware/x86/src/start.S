/*
 * x86 ground-truth test firmware: the boot, from the reset vector to main()
 * in 64-bit long mode at CPL 0 (PLAN.md M14, X86-2).
 *
 * The image is a flat ROM QEMU's microvm maps at the top of 4 GiB
 * (`-bios`); the CPU starts at 0xfffffff0 in real mode with CS.base
 * 0xffff0000. The boot:
 *
 *   real mode   cli; lgdt (the GDT below, in ROM); CR0.PE; far jump
 *   32-bit      data segments 0x10; CR4.PAE; CR3 = the page tables (in
 *               ROM); EFER.LME|NXE; CR0.PG; far jump to 0x18
 *   64-bit      _start64, where oracle_x86.py's --start-pc trace starts:
 *               copy the payload (.text .rodata .data, linked in RAM at
 *               1 MiB) from ROM and zero .bss (REP MOVSQ, REP STOSQ),
 *               set the stack, call main(), then finish()
 *
 * Nothing before _start64 writes RAM, so a machine that enters at
 * _start64 with the state oracle_x86.py records there needs only the ROM.
 * The GDT's descriptors and the page tables' entries have their accessed
 * (and the leaves their dirty) bits preset: the CPU would otherwise write
 * them, and they are in ROM.
 *
 * The page tables identity-map the first GiB and the last GiB below
 * 4 GiB (the ROM, the LAPIC and IOAPIC) with 2 MiB pages, RW, and user
 * (U/S = 1: t_trap and t_user run code at CPL 3 on them; nothing has
 * SMEP or SMAP to object).
 */
#define BOOT_BASE 0xffffe000            /* .boot's address, link.ld */

    .section .pagetables, "a"
    .balign 4096
    .globl boot_pml4
boot_pml4:
    .quad boot_pdpt + 0x27              /* P RW U A */
    .fill 511, 8, 0
boot_pdpt:
    .quad boot_pd0 + 0x27
    .quad 0, 0
    .quad boot_pd3 + 0x27
    .fill 508, 8, 0
boot_pd0:                               /* 0 .. 1 GiB */
    .set i, 0
    .rept 512
    .quad (i << 21) + 0xe7              /* P RW U A D PS */
    .set i, i + 1
    .endr
boot_pd3:                               /* 3 .. 4 GiB */
    .set i, 0
    .rept 512
    .quad 0xc0000000 + (i << 21) + 0xe7
    .set i, i + 1
    .endr

    .section .boot, "ax"
boot_base:
    .code16
real_start:
    cli
    cld
    lgdtl %cs:(gdt_desc - boot_base + (BOOT_BASE - 0xffff0000))
    mov     $0x11, %eax                 /* PE | ET */
    mov     %eax, %cr0
    ljmpl   $0x08, $pm32

    .code32
pm32:
    mov     $0x10, %eax
    mov     %eax, %ds
    mov     %eax, %es
    mov     %eax, %ss
    mov     %eax, %fs
    mov     %eax, %gs
    mov     $0x20, %eax                 /* PAE */
    mov     %eax, %cr4
    mov     $boot_pml4, %eax
    mov     %eax, %cr3
    mov     $0xc0000080, %ecx           /* EFER */
    mov     $0x900, %eax                /* LME | NXE */
    xor     %edx, %edx
    wrmsr
    mov     $0x80000011, %eax           /* PG | PE | ET */
    mov     %eax, %cr0
    ljmp    $0x18, $_start64

    .code64
    .globl _start64
_start64:
    mov     $_stack_top, %esp
    mov     $_payload_lma, %esi         /* the payload, ROM to RAM */
    mov     $_payload_vma, %edi
    mov     $_payload_qwords, %ecx
    rep movsq
    mov     $_sbss, %edi                /* .bss */
    mov     $_bss_qwords, %ecx
    xor     %eax, %eax
    rep stosq
    mov     $main, %eax
    call    *%rax
    mov     $finish, %eax
    jmp     *%rax

    .balign 8
gdt:
    .quad 0
    .quad 0x00cf9b000000ffff            /* 0x08 code, 32-bit, flat */
    .quad 0x00cf93000000ffff            /* 0x10 data, flat */
    .quad 0x00af9b000000ffff            /* 0x18 code, 64-bit */
gdt_end:
gdt_desc:
    .word gdt_end - gdt - 1
    .long gdt

    .section .reset, "ax"
    .code16
reset:
    jmp     real_start
    .balign 16, 0xf4

/* Exception stubs (trap_init in common.c installs them): each pushes a zero
 * error code where the CPU pushes none, then its vector, and enters
 * trap_common, which saves the GPRs, calls trap_c(struct frame *) and
 * returns with IRETQ. Vector n's stub is at trap_stub_base + 16*n; 0x80 and
 * 0x81 have trap_stub_80/81. */
    .text
    .code64
    .macro stub v
    .balign 16
    .if (\v == 8) || (\v == 10) || (\v == 11) || (\v == 12) || (\v == 13) || (\v == 14) || (\v == 17) || (\v == 21) || (\v == 29) || (\v == 30)
    .else
    push    $0
    .endif
    push    $\v
    jmp     trap_common
    .endm
    .balign 16
    .globl trap_stub_base
trap_stub_base:
    .set v, 0
    .rept 32
    stub v
    .set v, v + 1
    .endr
    .globl trap_stub_80, trap_stub_81
trap_stub_80:
    stub 0x80
trap_stub_81:
    stub 0x81
trap_common:
    push    %rax
    push    %rbx
    push    %rcx
    push    %rdx
    push    %rsi
    push    %rdi
    push    %rbp
    push    %r8
    push    %r9
    push    %r10
    push    %r11
    push    %r12
    push    %r13
    push    %r14
    push    %r15
    mov     %rsp, %rdi
    call    trap_c
    pop     %r15
    pop     %r14
    pop     %r13
    pop     %r12
    pop     %r11
    pop     %r10
    pop     %r9
    pop     %r8
    pop     %rbp
    pop     %rdi
    pop     %rsi
    pop     %rdx
    pop     %rcx
    pop     %rbx
    pop     %rax
    add     $16, %rsp
    iretq

/* run_user(fn, sp, rflags): run fn() at CPL 3 (CS 0x3b, SS 0x33) on stack
 * sp with RFLAGS rflags; fn's return value comes back when user_tramp's
 * INT 0x81 reaches trap_c and user_return() resumes here (common.c). */
    .globl run_user, user_resume, user_tramp, user_ksp
run_user:
    push    %rbx
    push    %rbp
    push    %r12
    push    %r13
    push    %r14
    push    %r15
    mov     %rsp, user_ksp(%rip)
    pushq   $0x33
    push    %rsi
    push    %rdx
    pushq   $0x3b
    lea     user_tramp(%rip), %rax
    push    %rax
    iretq
user_tramp:
    call    *%rdi
    int     $0x81
user_resume:
    pop     %r15
    pop     %r14
    pop     %r13
    pop     %r12
    pop     %rbp
    pop     %rbx
    ret
    .bss
    .balign 8
user_ksp:
    .quad 0
