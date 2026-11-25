@ Secure <-> Non-secure round trips for system_tests.zig ("TrustZone-M").
@ Build both images (the second with POKE set):
@   for v in "" POKE; do printf ".syntax unified\n.thumb\n${v:+.set $v, 1\n}" | cat - tz.S > t.s
@     clang --target=thumbv8m.main-none-eabi -mcmse -c t.s -o t.o
@     ld.lld --image-base=0 -Ttext=0 -e 0 t.o -o t.elf
@     llvm-objcopy -O binary t.elf tz${v:+_poke}.bin; done
@ Secure vector table at 0: SP_S, reset, NMI, HardFault, MemManage, BusFault,
@ UsageFault, SecureFault.
.word 0x20004000
.word s_reset + 1
.word 0, s_hang, 0, 0, s_hang, s_securefault
.org 0x40
@ The Non-secure vector table (VTOR_NS = 0x1000 is set below; it lives at
@ 0x1000 with the NS code): see ns_vectors.
.org 0x100
s_reset:
  @ SAU: 0x1000-0x1fff NS code, 0x20008000-0x2000ffff NS data, 0x800-0x81f NSC.
  ldr r0, =0xE000EDD8
  movs r1, #0
  str r1, [r0]
  ldr r1, =0x1000
  str r1, [r0, #4]
  ldr r1, =0x1fe1
  str r1, [r0, #8]
  movs r1, #1
  str r1, [r0]
  ldr r1, =0x20008000
  str r1, [r0, #4]
  ldr r1, =0x2000ffe1
  str r1, [r0, #8]
  movs r1, #2
  str r1, [r0]
  ldr r1, =0x800
  str r1, [r0, #4]
  ldr r1, =0x81f | 3
  str r1, [r0, #8]
  subs r0, #8
  movs r1, #1
  str r1, [r0]            @ SAU_CTRL.ENABLE
  ldr r0, =0xE000ED24
  ldr r1, =(1 << 19)      @ SHCSR.SECUREFAULTENA
  str r1, [r0]
  ldr r0, =0xE002ED08     @ VTOR_NS through the NS alias
  ldr r1, =0x1000
  str r1, [r0]
  ldr r1, =0x20010000
  msr msp_ns, r1
  dsb
  isb
  ldr r4, =0x44444444
  ldr r11, =0xbbbbbbbb
  ldr r0, =0x1100         @ ns_main, bit 0 clear: a call into NS
  blxns r0
  mov r5, r0              @ the NS result
  mrs r6, psp_ns
  bkpt #1
.thumb_func
s_hang:
  b s_hang
.thumb_func
s_securefault:
  ldr r0, =0xE000EDE4
  ldr r1, [r0]            @ SFSR
  ldr r2, [r0, #4]        @ SFAR
  bkpt #2
.ltorg
.org 0x800
nsc_entry:
  sg
  b.w s_add
.org 0x840
s_add:
  adds r0, r0, #0x100
  bxns lr
.org 0x1000
ns_vectors:
.word 0x20010000
.word 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
.word ns_svc
.org 0x1100
ns_main:
  push {r4, lr}
  movs r0, #1
  ldr r1, =nsc_entry + 1
  blx r1                  @ into Secure through the veneer: r0 = 0x101
  svc #0                  @ the NS handler adds 0x20
  .ifdef POKE
  bl ns_poke              @ Secure data from Non-secure: SecureFault
  .endif
  pop {r4, pc}            @ FNC_RETURN
.thumb_func
ns_svc:
  ldr r1, [sp]
  adds r1, #0x20
  str r1, [sp]
  bx lr
.thumb_func
ns_poke:
  ldr r0, =0x20000100
  ldr r0, [r0]
  bx lr
.ltorg
