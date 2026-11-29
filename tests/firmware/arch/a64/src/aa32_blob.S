/* t_aa32's EL0 program (aa32_user.S, A32/T32), as the bytes it assembles
 * to: build/aa32_user.bin. */
    .section .text
    .balign 4
    .global aa32_user
aa32_user:
    .incbin "build/aa32_user.bin"
