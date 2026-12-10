/* The link-uart check's assembly programs (link_sender.S, link_poller.S):
   the vectors at 0, the code after them. */
SECTIONS { . = 0; .vectors : { KEEP(*(.vectors)) } .text : { *(.text*) } }
