/* t_aa32v8's EL0 program (aa32_v8.S, A32/T32), as the bytes it assembles
 * to: build/aa32_v8.bin. */
    .section .text
    .balign 4
    .global aa32_v8
aa32_v8:
    .incbin "build/aa32_v8.bin"
