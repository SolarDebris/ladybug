@ tools/xfz/hazard/smc_chain.s: a hot two-block chain that, once, patches the
@ second block's first instruction from the first block (adds r4, #1 -> #2).
@ Runs from RAM (ram.ld), and the blocks are joined by a direct `b`, so a
@ superblock trace holds both; a trace that keeps the stale code ends with r4
@ wrong but the same retired count. (The proofreader's round-17 repro.)
.syntax unified
.thumb
.section .vectors,"a"
.word 0x20010000
.word reset
.rept 14
.word 0
.endr
.text
.thumb_func
reset:
  ldr r7, =0x20008000      @ a data word the head normally patches
  ldr r6, =tail            @ the tail's first instruction
  ldr r5, =0x3402          @ adds r4, #2
  ldr r8, =150000
  movs r4, #0
  ldr r2, =300000
head:
  mov r1, r7               @ where to store: the data word...
  cmp r2, r8
  it eq
  moveq r1, r6             @ ...or, once, the tail's code
  strh r5, [r1]
  b tail
.ltorg
.balign 4
tail:
  adds r4, #1
  subs r2, #1
  bne head
  bkpt 1
