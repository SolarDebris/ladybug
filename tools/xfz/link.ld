SECTIONS { . = 0; .vectors : { KEEP(*(.vectors)) } . = 0x40; .text : { *(.text*) } . = 0x20000000; .data : { *(.data*) } }
