/* AArch64 EL1 vector table (2KB-aligned). Only the "current EL, SPx,
 * synchronous" entry is used. It saves x0-x30 and ELR_EL1 into a frame on the
 * stack (33 u64: frame[0..30]=x0..x30, frame[31]=ELR, frame[32]=pad), calls
 * el1_sync(frame, ESR_EL1, FAR_EL1), then restores x0-x30 and ELR and ERETs.
 * A handler skips the faulting instruction by adding 4 to frame[31]. */
    .section .text
    .balign 2048
    .global vectors
vectors:
    .balign 0x200
    b .                    // EL1t sync
    .balign 0x80
    b .
    .balign 0x80
    b .
    .balign 0x80
    b .
    .balign 0x80           // 0x200: EL1h synchronous
el1_sync_v:
    b el1_sync_body
    .balign 0x80           // 0x280: EL1h IRQ
el1_irq_v:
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
    bl el1_irq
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
el1_sync_body:
    sub sp, sp, #(34*8)
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x9, ELR_EL1
    stp x30, x9,  [sp, #240]     // frame[30]=x30, frame[31]=ELR
    mov x0, sp
    mrs x1, ESR_EL1
    mrs x2, FAR_EL1
    bl el1_sync
    ldp x30, x9,  [sp, #240]
    msr ELR_EL1, x9
    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    add sp, sp, #(34*8)
    eret
