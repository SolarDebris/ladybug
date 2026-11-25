SECTIONS { . = 0; .vectors : { KEEP(*(.vectors)) } . = 0x20001000; .text : { *(.text*) } . = 0x20008000; .data : { *(.data*) } }
