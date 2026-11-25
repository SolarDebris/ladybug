/* MIPS Malta (qemu-system-mips -M malta): RAM at physical 0, run from KSEG0.
 * Code at 0x80100000 like Linux; the TLB refill and general exception
 * vectors (BEV=0, EBase=0x80000000) at 0x80000000 and 0x80000180, in a
 * segment of their own so it does not cover QEMU's PROM environment block
 * at physical 0x2000. */
ENTRY(_start)
PHDRS
{
    vec  PT_LOAD;
    text PT_LOAD;
    data PT_LOAD;
}
SECTIONS
{
    .tlb_refill 0x80000000 : { KEEP(*(.tlb_refill)) } :vec
    .exc_vector 0x80000180 : { KEEP(*(.exc_vector)) } :vec
    .text 0x80100000 : { KEEP(*(.text.start)) *(.text*) } :text
    .rodata : { *(.rodata*) } :text
    /* t_mips16's hand-encoded MIPS16 code, at src/mips16.h's M16_BASE. */
    .m16 0x80180000 : { KEEP(*(.m16)) } :text
    .data : { *(.data*) *(.sdata*) } :data
    .bss : { _sbss = .; *(.bss*) *(.sbss*) *(COMMON) . = ALIGN(4); _ebss = .; } :data
    . = ALIGN(16);
    . = . + 0x10000;
    _stack_top = .;
    /DISCARD/ : { *(.MIPS.abiflags) *(.reginfo) *(.pdr) *(.comment) }
}
