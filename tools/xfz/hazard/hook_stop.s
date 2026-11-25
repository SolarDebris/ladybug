@ tools/xfz/hazard/hook_stop.s, with hook_stop.lua: an on_write hook calls
@ stop() on one store inside a hot three-block chain. The run must stop right
@ after that store -- the same pc and count with traces on or off -- not at the
@ end of whatever trace the store sits in. (The proofreader's round-17 repro.)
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
  ldr r7, =0x20008000
  movs r4, #0
  ldr r2, =300000
head:
  str r2, [r7]             @ the hook watches this store
  adds r4, r4, r2
  b mid
.ltorg
.balign 4
mid:
  eors r5, r5, r4
  b tail
.balign 4
tail:
  subs r2, #1
  bne head
  bkpt 1
