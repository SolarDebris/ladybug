@ Double-precision and FPv5 instructions on a Cortex-M7, for ladybug vs
@ QEMU -M mps2-an500: arithmetic, sqrt, fused multiply-add, conversions
@ (f64<->f32, f64->s32, f64->f16), VRINTA, VMAXNM, VSEL, VLDR.64 and VMOV
@ between core and D registers. The core-register trace (results moved
@ out with VMOV) matches QEMU instruction for instruction:
@
@   tools/qemu_trace_diff.py --machine machines/mps2-an500.json \
@       --qemu-machine mps2-an500 fp_double.elf
@
@ Build: clang --target=thumbv7em-none-eabihf -mcpu=cortex-m7 -mfpu=fpv5-d16 -c fp_double.S &&
@        ld.lld -N --image-base=0 -Ttext=0 fp_double.o -o fp_double.elf
.syntax unified
.cpu cortex-m7
.fpu fpv5-d16
.thumb
.section .text
.word 0x20100000
.word reset
.thumb_func
reset:
  ldr r0, =0xe000ed88
  mov.w r1, #0xf00000
  str r1, [r0]
  dsb
  isb
  vmov.f64 d0, #1.0
  ldr r0, =0x54442d18
  ldr r1, =0x400921fb
  vmov d1, r0, r1
  vmul.f64 d2, d1, d1
  vmov r2, r3, d2
  vdiv.f64 d3, d2, d0
  vsqrt.f64 d4, d1
  vmov r4, r5, d4
  vcvt.f32.f64 s10, d4
  vmov r6, s10
  vcvt.f64.f32 d6, s10
  vmov r7, r8, d6
  vcvt.s32.f64 s14, d2
  vmov r9, s14
  vrinta.f64 d7, d1
  vmov r10, r11, d7
  vmaxnm.f64 d8, d1, d0
  vfma.f64 d9, d1, d2
  vmov r2, r3, d9
  vcmp.f64 d1, d0
  vmrs APSR_nzcv, fpscr
  vcvtb.f16.f64 s20, d1
  vmov r4, s20
  vselge.f64 d10, d1, d0
  vmov r5, r6, d10
  vldr d11, [pc, #8]
  vmov r7, r8, d11
1: b 1b
.align 3
.word 0x11223344, 0x55667788
.ltorg
