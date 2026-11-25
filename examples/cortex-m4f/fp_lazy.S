@ Lazy FP state preservation on a Cortex-M4F, for ladybug vs QEMU.
@
@ Thread code makes an FP context active (CONTROL.FPCA), takes an SVC --
@ an extended frame is reserved, FPCCR.LSPACT set, FPCAR pointed at it --
@ and the handler's first FP instruction preserves the thread's S0-S15 and
@ FPSCR there. The return restores them. Then VPUSH/VPOP and a conversion.
@ The core-register trace matches QEMU -M netduinoplus2 instruction for
@ instruction (tools/qemu_trace_diff.py with tests/firmware's stm32f4
@ machine), including FPCCR and FPCAR as read back.
@
@ Build: clang --target=thumbv7em-none-eabihf -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -c fp_lazy.S &&
@        ld.lld -N --image-base=0x08000000 -Ttext=0x08000000 fp_lazy.o -o fp_lazy.elf
.syntax unified
.cpu cortex-m4
.fpu fpv4-sp-d16
.thumb
.section .text
.word 0x20020000
.word reset
.rept 9
.word 0
.endr
.word svc_handler     @ 11: SVCall
.rept 4
.word 0
.endr
.thumb_func
reset:
  ldr r0, =0xe000ed88
  mov.w r1, #0xf00000
  str r1, [r0]
  dsb
  isb
  vmov.f32 s0, #1.0
  vmov.f32 s15, #-3.0
  ldr r0, =0x40490fdb
  vmov s1, r0
  vmul.f32 s2, s1, s1
  vcmp.f32 s2, s0
  vmrs APSR_nzcv, fpscr
  svc #0
  vmov r3, s0
  vmov r7, s15
  mrs r4, control
  ldr r0, =0xe000ef34
  ldr r8, [r0]         @ FPCCR
  ldr r9, [r0, #4]     @ FPCAR
  vpush {s0-s3}
  vpop {s4-s7}
  vmov r10, s6
  vcvt.s32.f32 s8, s2
  vmov r11, s8
1: b 1b
.thumb_func
svc_handler:
  mov r5, lr
  mrs r2, control
  ldr r0, =0xe000ef34
  ldr r12, [r0]        @ FPCCR with LSPACT set
  vmov.f32 s0, #2.0
  vmov.f32 s15, #0.5
  mrs r6, control
  bx lr
.ltorg
