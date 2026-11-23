/* Entry and vectors for the Xtensa tests. The board's -kernel boot stub
 * enters _start with a0 = the entry, a2 = the boot parameter tags, PS =
 * 0x1f (EXCM, INTLEVEL 15) and, on dc233c, WINDOWBASE 0 and WINDOWSTART 0.
 * We point VECBASE at our vectors, leave EXCM with interrupts masked (and
 * PS.UM set, so exceptions take the user vector), zero .bss and run
 * main(), then finish().
 *
 * CORE_DC233C: the windowed ABI (CALL4/ENTRY/RETW) with the standard
 * window overflow and underflow handlers. Otherwise (lx106): CALL0. */

#ifdef CORE_DC233C
#define WINDOWED 1
#define PS_RUN 0x4002f          /* WOE, UM, INTLEVEL 15 */
#define VEC_L2      0x180
#define VEC_L3      0x1c0
#define VEC_L4      0x200
#define VEC_L5      0x240
#define VEC_DEBUG   0x280
#define VEC_NMI     0x2c0
#define VEC_KERNEL  0x300
#define VEC_USER    0x340
#define VEC_DOUBLE  0x3c0
#define DEBUG_LEVEL 6
#define DEBUG_EXCSAVE excsave6
#define DEBUG_EPC   epc6
#define NMI_LEVEL   7
#define NMI_EXCSAVE excsave7
#else
#define WINDOWED 0
#define PS_RUN 0x2f             /* UM, INTLEVEL 15 */
#define VEC_DEBUG   0x10
#define VEC_NMI     0x20
#define VEC_KERNEL  0x30
#define VEC_USER    0x50
#define VEC_DOUBLE  0x70
#define DEBUG_LEVEL 2
#define DEBUG_EXCSAVE excsave2
#define DEBUG_EPC   epc2
#define NMI_LEVEL   3
#define NMI_EXCSAVE excsave3
#endif

/* The reset vector: on to _start. */
    .section .reset, "ax"
    .globl _reset
_reset:
    j       1f
    .balign 4
2:  .word   _start
1:  l32r    a3, 2b
    jx      a3

    .section .vectors, "ax"
    .balign 1024
    .globl _vectors
_vectors:
#if WINDOWED
    .org _vectors + 0x000
_WindowOverflow4:
    s32e    a0, a5, -16
    s32e    a1, a5, -12
    s32e    a2, a5, -8
    s32e    a3, a5, -4
    rfwo
    .org _vectors + 0x040
_WindowUnderflow4:
    l32e    a0, a5, -16
    l32e    a1, a5, -12
    l32e    a2, a5, -8
    l32e    a3, a5, -4
    rfwu
    .org _vectors + 0x080
_WindowOverflow8:
    s32e    a0, a9, -16
    l32e    a0, a1, -12
    s32e    a1, a9, -12
    s32e    a2, a9, -8
    s32e    a3, a9, -4
    s32e    a4, a0, -32
    s32e    a5, a0, -28
    s32e    a6, a0, -24
    s32e    a7, a0, -20
    rfwo
    .org _vectors + 0x0c0
_WindowUnderflow8:
    l32e    a1, a9, -12
    l32e    a0, a9, -16
    l32e    a7, a1, -12
    l32e    a2, a9, -8
    l32e    a4, a7, -32
    l32e    a3, a9, -4
    l32e    a5, a7, -28
    l32e    a6, a7, -24
    l32e    a7, a7, -20
    rfwu
    .org _vectors + 0x100
_WindowOverflow12:
    s32e    a0, a13, -16
    l32e    a0, a1, -12
    s32e    a1, a13, -12
    s32e    a2, a13, -8
    s32e    a3, a13, -4
    s32e    a4, a0, -48
    s32e    a5, a0, -44
    s32e    a6, a0, -40
    s32e    a7, a0, -36
    s32e    a8, a0, -32
    s32e    a9, a0, -28
    s32e    a10, a0, -24
    s32e    a11, a0, -20
    rfwo
    .org _vectors + 0x140
_WindowUnderflow12:
    l32e    a1, a13, -12
    l32e    a0, a13, -16
    l32e    a11, a1, -12
    l32e    a2, a13, -8
    l32e    a4, a11, -48
    l32e    a8, a11, -32
    l32e    a3, a13, -4
    l32e    a5, a11, -44
    l32e    a6, a11, -40
    l32e    a7, a11, -36
    l32e    a9, a11, -28
    l32e    a10, a11, -24
    l32e    a11, a11, -20
    rfwu
    .org _vectors + VEC_L2
    wsr     a0, excsave2
    j       level2_handler
    .org _vectors + VEC_L3
    wsr     a0, excsave3
    j       level3_handler
    .org _vectors + VEC_L4
    wsr     a0, excsave4
    j       level4_handler
    .org _vectors + VEC_L5
    wsr     a0, excsave5
    j       level5_handler
#endif
    .org _vectors + VEC_DEBUG
    wsr     a0, DEBUG_EXCSAVE
    j       debug_handler
    .org _vectors + VEC_NMI
    wsr     a0, NMI_EXCSAVE
    j       nmi_handler
    .org _vectors + VEC_KERNEL
    j       fatal_vector
    .org _vectors + VEC_USER
    wsr     a0, excsave1
    j       user_exception
    .org _vectors + VEC_DOUBLE
    j       fatal_vector

    .text
    .literal_position
    .globl _start
    .type _start, @function
_start:
    movi    a1, _stack_top
    movi    a2, _vectors
    wsr     a2, vecbase
#if WINDOWED
    movi    a2, 1
    wsr     a2, windowstart
    rsync
#endif
    movi    a2, PS_RUN
    wsr     a2, ps
    rsync
    movi    a2, _sbss
    movi    a3, _ebss
    movi    a4, 0
1:  bgeu    a2, a3, 2f
    s32i    a4, a2, 0
    addi    a2, a2, 4
    j       1b
2:  movi    a0, 0
#if WINDOWED
    call4   main
    call4   finish
#else
    call0   main
    call0   finish
#endif
3:  j       3b

/* The user exception vector's: a0 is in EXCSAVE1. Save a0-a15 of the
 * faulting window in exc_regs, take EXCCAUSE, EPC1 and EXCVADDR, leave
 * EXCM (interrupts stay masked) and call exc_c on a stack of its own; then
 * EXCM again, EPC1 = what it returned, the registers back, RFE. */
    .literal_position
    .balign 4
user_exception:
    movi    a0, exc_regs
    s32i    a1, a0, 4
    s32i    a2, a0, 8
    s32i    a3, a0, 12
    s32i    a4, a0, 16
    s32i    a5, a0, 20
    s32i    a6, a0, 24
    s32i    a7, a0, 28
    s32i    a8, a0, 32
    s32i    a9, a0, 36
    s32i    a10, a0, 40
    s32i    a11, a0, 44
    s32i    a12, a0, 48
    s32i    a13, a0, 52
    s32i    a14, a0, 56
    s32i    a15, a0, 60
    rsr     a2, excsave1
    s32i    a2, a0, 0
    movi    a1, _exc_stack_top
#if WINDOWED
    rsr     a6, exccause
    rsr     a7, epc1
    rsr     a8, excvaddr
    mov     a9, a0
    movi    a2, PS_RUN
    wsr     a2, ps
    rsync
    call4   exc_c
    mov     a2, a6
#else
    rsr     a2, exccause
    rsr     a3, epc1
    rsr     a4, excvaddr
    mov     a5, a0
    movi    a6, PS_RUN
    wsr     a6, ps
    rsync
    call0   exc_c
#endif
    movi    a3, PS_RUN | 0x10
    wsr     a3, ps
    rsync
    wsr     a2, epc1
    movi    a0, exc_regs
    l32i    a1, a0, 4
    l32i    a2, a0, 8
    l32i    a3, a0, 12
    l32i    a4, a0, 16
    l32i    a5, a0, 20
    l32i    a6, a0, 24
    l32i    a7, a0, 28
    l32i    a8, a0, 32
    l32i    a9, a0, 36
    l32i    a10, a0, 40
    l32i    a11, a0, 44
    l32i    a12, a0, 48
    l32i    a13, a0, 52
    l32i    a14, a0, 56
    l32i    a15, a0, 60
    l32i    a0, a0, 0
    rfe

/* Anything else: report it and stop, on a clean stack and window. */
    .literal_position
    .balign 4
fatal_vector:
    movi    a1, _exc_stack_top
#if WINDOWED
    rsr     a6, exccause
    rsr     a7, epc1
    rsr     a8, excvaddr
    movi    a9, 0
    rsr     a2, windowbase
    movi    a3, 1
    ssl     a2
    sll     a3, a3
    wsr     a3, windowstart
    movi    a2, PS_RUN
    wsr     a2, ps
    rsync
    call4   fatal_c
#else
    rsr     a2, exccause
    rsr     a3, epc1
    rsr     a4, excvaddr
    movi    a5, 0
    movi    a6, PS_RUN
    wsr     a6, ps
    rsync
    call0   fatal_c
#endif
4:  j       4b

/* The debug vector's (BREAK, BREAK.N): count it in n_debug, note
 * DEBUGCAUSE, and return past the instruction. */
    .literal_position
    .balign 4
debug_handler:
    movi    a0, dbg_save
    s32i    a2, a0, 0
    s32i    a3, a0, 4
    l32i    a2, a0, 8
    addi    a2, a2, 1
    s32i    a2, a0, 8
    rsr     a2, debugcause
    s32i    a2, a0, 12
    rsr     a2, DEBUG_EPC
    l8ui    a3, a2, 0
    extui   a3, a3, 0, 4
    bgeui   a3, 8, 1f
    addi    a2, a2, 1
1:  addi    a2, a2, 2
    wsr     a2, DEBUG_EPC
    l32i    a3, a0, 4
    l32i    a2, a0, 0
    rsr     a0, DEBUG_EXCSAVE
    rfi     DEBUG_LEVEL

/* A level-n interrupt (n > 1, and the NMI): count it in level_count[n],
 * note INTERRUPT in level_intset[n], disable the level's interrupts and
 * clear its software and edge ones, return. The level's mask is in
 * level_mask[n]. */
    .macro  LEVEL_HANDLER n, excsave
    .literal_position
    .balign 4
level\n\()_handler:
    movi    a0, lvl_save
    s32i    a2, a0, 0
    s32i    a3, a0, 4
    movi    a0, level_count + 4 * \n
    l32i    a2, a0, 0
    addi    a2, a2, 1
    s32i    a2, a0, 0
    rsr     a2, interrupt
    s32i    a2, a0, 32
    l32i    a3, a0, 64
    wsr     a3, intclear
    rsr     a2, intenable
    xor     a3, a3, a2
    and     a2, a2, a3
    wsr     a2, intenable
    movi    a0, lvl_save
    l32i    a3, a0, 4
    l32i    a2, a0, 0
    rsr     a0, \excsave
    rfi     \n
    .endm
#if WINDOWED
    LEVEL_HANDLER 2, excsave2
    LEVEL_HANDLER 3, excsave3
    LEVEL_HANDLER 4, excsave4
    LEVEL_HANDLER 5, excsave5
    LEVEL_HANDLER 7, excsave7
    .set nmi_handler, level7_handler
#else
    LEVEL_HANDLER 3, excsave3
    .set nmi_handler, level3_handler
#endif

    .data
    .balign 4
dbg_save:   .space 8
    .globl n_debug, debug_cause, level_count, level_intset, level_mask
n_debug:    .space 4
debug_cause: .space 4
lvl_save:   .space 8
level_count: .space 32
level_intset: .space 32
level_mask:
#if WINDOWED
    .word 0, 0x001f80ff, 0x00000100, 0x00200e00, 0x00001000, 0x00002000, 0, 0x00004000
#else
    .word 0, 0x00003fff, 0, 0x00004000, 0, 0, 0, 0
#endif
    .globl exc_regs
exc_regs: .space 64
