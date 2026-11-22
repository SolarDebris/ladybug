/* x86 test firmware: a 128 KiB ROM at the top of 4 GiB (QEMU microvm's
 * -bios) holding the page tables, the payload and the boot; the payload
 * (.text .rodata .data) runs from RAM at 1 MiB, copied there by start.S.
 * RAM: the payload at 1 MiB, .bss after it, the stack below 8 MiB (and
 * common.h's KSTACK/ISTACK/USTACK below that); low memory is t_mode's. */
ENTRY(_start64)

SECTIONS
{
    .pagetables 0xfffe0000 : AT(0xfffe0000) { KEEP(*(.pagetables)) }

    _payload_lma = ALIGN(0xfffe0000 + SIZEOF(.pagetables), 8);
    .text 0x100000 : AT(_payload_lma) { *(.text.startup*) *(.text*) }
    .rodata ALIGN(8) : AT(_payload_lma + ADDR(.rodata) - ADDR(.text)) { *(.rodata*) }
    .data ALIGN(8) : AT(_payload_lma + ADDR(.data) - ADDR(.text)) { *(.data*) . = ALIGN(8); }
    _payload_vma = ADDR(.text);
    _payload_end = ADDR(.data) + SIZEOF(.data);
    _payload_qwords = (_payload_end - _payload_vma) / 8;
    .bss ALIGN(8) (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(8); _ebss = .; }
    _bss_qwords = (_ebss - _sbss) / 8;
    _stack_top = 0x800000;
    /* Code and data for real mode (t_mode): run at 0x7000, copied there by
     * the test itself from its place in the ROM. */
    .low 0x7000 : AT(_payload_lma + (_payload_end - _payload_vma)) { low_vma = .; KEEP(*(.low)) low_end = .; }
    low_lma = LOADADDR(.low);

    .boot 0xffffe000 : AT(0xffffe000) { KEEP(*(.boot)) }
    .reset 0xfffffff0 : AT(0xfffffff0) { KEEP(*(.reset)) }

    ASSERT(low_lma + SIZEOF(.low) <= 0xffffe000, "payload overlaps the boot code")
    ASSERT(low_end <= 0x9000, ".low runs into t_mode's page directory")
    ASSERT(_ebss <= 0x700000, "bss runs into the stack")
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
