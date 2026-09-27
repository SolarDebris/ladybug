/* Minimal AArch64 EL1 vector table: only the "current EL, SPx, synchronous"
 * entry is populated (SVC). Saves x0-x18 + x30, calls svc_c(frame, ESR_EL1),
 * restores, ERET. 2KB-aligned as the architecture requires. */
    .section .text
    .balign 2048
    .global vectors
vectors:
    .balign 0x200          // EL1t sync (unused)
    b .
    .balign 0x80
    b .                    // EL1t irq
    .balign 0x80
    b .
    .balign 0x80
    b .
    .balign 0x80           // 0x200: EL1h sync -> SVC lands here
sync_el1h:
    sub sp, sp, #(20*8)
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
    mov x0, sp
    mrs x1, ESR_EL1
    bl svc_c
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x30, [sp, #144]
    add sp, sp, #(20*8)
    eret
