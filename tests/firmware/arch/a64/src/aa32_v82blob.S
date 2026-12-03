/* t_aa32v82's EL0 program (aa32_v82.S, A32/T32), as the bytes it assembles
 * to: build/aa32_v82.bin. */
    .section .text
    .balign 4
    .global aa32_v82
aa32_v82:
    .incbin "build/aa32_v82.bin"
