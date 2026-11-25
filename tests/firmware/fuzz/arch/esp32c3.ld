/* The ESP32-C3 target as ESP-IDF lays out its second-stage bootloader
 * (components/bootloader/subproject/main/ld/esp32c3/bootloader.ld): code
 * in IRAM below the ROM's, data and stack in DRAM at 0x3fcd5000, clear of
 * the ROM's own (from 0x3fcdc710). esp_image.py makes the flash image. */
ENTRY(_start)
SECTIONS
{
    .text 0x403cc000 : { KEEP(*(.text.start)) *(.text*) }
    . = 0x3fcd5000;
    .rodata : { *(.rodata*) *(.srodata*) }
    .data : { *(.data*) *(.sdata*) }
    __global_pointer$ = . + 0x800;
    .bss : { _sbss = .; *(.bss*) *(.sbss*) *(COMMON) . = ALIGN(4); _ebss = .; }
    . = ALIGN(16);
    . = . + 0x1000;
    _stack_top = .;
    /DISCARD/ : { *(.riscv.attributes) *(.comment) }
}
