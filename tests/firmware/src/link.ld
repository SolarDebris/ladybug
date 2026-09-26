/* Code at FLASH_BASE (0 for MPS2/LM3S, 0x08000000 for STM32), RAM at
 * 0x20000000 of RAM_SIZE bytes. Both are set with --defsym by the Makefile. */
MEMORY
{
    FLASH (rx)  : ORIGIN = FLASH_BASE, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = RAM_SIZE
}

ENTRY(Reset_Handler)

SECTIONS
{
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : {
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > FLASH
    .ARM.exidx : { *(.ARM.exidx*) } > FLASH

    /* First word of RAM holds the final checksum, at a fixed address. */
    .result (NOLOAD) : { KEEP(*(.result)) } > RAM

    _sidata = LOADADDR(.data);
    .data : {
        . = ALIGN(4);
        _sdata = .;
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH

    .bss (NOLOAD) : {
        . = ALIGN(4);
        _sbss = .;
        *(.bss*) *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    _estack = ORIGIN(RAM) + LENGTH(RAM);
}
