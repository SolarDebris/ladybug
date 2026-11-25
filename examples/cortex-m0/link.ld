/* Linker script for examples/cortex-m0: flash at 0, 16K SRAM at 0x20000000,
 * as on the nRF51822 (machines/microbit.json, QEMU -M microbit). */
MEMORY {
    FLASH (rx) : ORIGIN = 0x00000000, LENGTH = 256K
    SRAM (rwx) : ORIGIN = 0x20000000, LENGTH = 16K
}

SECTIONS {
    .text : { *(.text*) *(.rodata*) } > FLASH
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
