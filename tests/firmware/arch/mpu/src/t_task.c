/* t_task: a FreeRTOS-MPU-style task switch. Two unprivileged tasks run on
 * PSP, each in a block of its own (stack and data); the kernel -- SVC and
 * PendSV, privileged -- reprograms the task region on every switch, so a
 * task touching the other's block faults (MemManage, the instruction
 * skipped) and goes on. SVC 0 starts the first task, SVC 1 yields (pends
 * PendSV), SVC 2 ends a task; when both have ended the kernel returns to
 * main, privileged on MSP.
 *
 *   PMSAv7: r0 code (read-only, executable), r1 all SRAM (privileged
 *           only, XN), r2 the running task's block (full access, XN).
 *   PMSAv8: r0 code, r2 the running task's block; the kernel's SRAM by
 *           the background map (PRIVDEFENA), as FreeRTOS's v8-M port.
 */
#include "rt.h"
#define T "task"
#define ROUNDS 4

struct block {
    u32 stack[224];
    u32 count;
    u32 peeked;
    u32 done;
    u32 pad[29];
} __attribute__((aligned(1024)));
static struct block blocks[2];
/* Kernel state (privileged only). */
static u32 saved_psp[2];
static u32 current, alive, switches;

static void task(u32 me) {
    struct block *mine = &blocks[me];
    struct block *other = &blocks[me ^ 1];
    for (u32 i = 0; i < ROUNDS; i++) {
        mine->count += 1 + me;
        if (i == 2) mine->peeked = rd((u32)&other->count); /* faults */
        __asm__ volatile("svc 1" ::: "memory");
    }
    mine->done = 1;
    __asm__ volatile("svc 2" ::: "memory");
    for (;;) {}
}
static void task0(void) { task(0); }
static void task1(void) { task(1); }

static void map_task(u32 t) {
    u32 b = (u32)&blocks[t];
#ifdef PMSA7
    MPU_RBAR = b | 0x10 | 2;
    MPU_RASR = RASR(1, 3, 0, 9);
#else
    MPU_RNR = 2;
    MPU_RBAR = RBAR8(b, 1, 1);
    MPU_RLAR = RLAR8(b + sizeof(struct block) - 1, 0);
#endif
    barrier();
}

/* PendSV's C half: the old task's PSP (r4-r11 already pushed) in, the new
 * one's out, its region mapped. */
u32 pendsv_c(u32 psp) {
    saved_psp[current] = psp;
    if (alive == 3) current ^= 1;
    switches++;
    map_task(current);
    return saved_psp[current];
}

__attribute__((naked)) void PendSV_Handler(void) {
    __asm__ volatile(
        "mrs r0, psp\n\t"
        "stmdb r0!, {r4-r11}\n\t"
        "bl pendsv_c\n\t"
        "ldmia r0!, {r4-r11}\n\t"
        "msr psp, r0\n\t"
        "ldr r0, =0xfffffffd\n\t"
        "bx r0\n\t"
        ".ltorg\n");
}

/* The SVCs: the EXC_RETURN to leave with in r0. */
u32 svc_task(u32 *frame, u32 lr) {
    u32 n = *(u16 *)(frame[6] - 2) & 0xff;
    u32 c;
    switch (n) {
    case 0: /* start task 0: PSP, unprivileged thread mode */
        current = 0;
        alive = 3;
        map_task(0);
        __asm__ volatile("msr psp, %0" :: "r"(saved_psp[0] + 32));
        __asm__ volatile("mrs %0, control" : "=r"(c));
        __asm__ volatile("msr control, %0\n\tisb" :: "r"(c | 1u) : "memory");
        return 0xfffffffdu;
    case 1:
        SCB_ICSR = 1u << 28; /* PENDSVSET */
        return lr;
    case 2:
        alive &= ~(1u << current);
        if (alive) {
            current ^= 1;
            map_task(current);
            u32 p = saved_psp[current];
            /* Its r4-r11 come off first, as PendSV would. */
            __asm__ volatile("ldmia %0!, {r4-r11}\n\tmsr psp, %0" : "+r"(p) :: "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "memory");
            return 0xfffffffdu;
        }
        /* Both ended: back to main, privileged, on MSP. */
        __asm__ volatile("mrs %0, control" : "=r"(c));
        __asm__ volatile("msr control, %0\n\tisb" :: "r"(c & ~1u) : "memory");
        return 0xfffffff9u;
    default:
        return lr;
    }
}

__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "tst lr, #4\n\tite eq\n\tmrseq r0, msp\n\tmrsne r0, psp\n\t"
        "mov r1, lr\n\t"
        "push {r4, lr}\n\t"
        "bl svc_task\n\t"
        "pop {r4, r12}\n\t"
        "bx r0\n");
}

static u32 initial(u32 t, void (*fn)(void)) {
    u32 *sp = &blocks[t].stack[224];
    sp -= 8;                     /* the exception frame */
    sp[0] = t;                   /* r0 */
    sp[5] = 0;                   /* lr */
    sp[6] = (u32)fn & ~1u;       /* pc */
    sp[7] = 0x01000000u;         /* xPSR: Thumb */
    sp -= 8;                     /* r4-r11 */
    for (u32 i = 0; i < 8; i++) sp[i] = 0x40 + i;
    return (u32)sp;
}

int main(void) {
    saved_psp[0] = initial(0, task0);
    saved_psp[1] = initial(1, task1);
    /* PendSV lowest, SVC above it. */
    REG32(0xE000ED20u) = 0xffu << 16;
#ifdef PMSA7
    MPU_RBAR = (u32)_code_base | 0x10 | 0;
    MPU_RASR = RASR(0, 6, 0, 21); /* the 4 MiB of SSRAM1 */
    MPU_RBAR = (u32)_ram_base | 0x10 | 1;
    MPU_RASR = RASR(1, 1, 0, 21);
#else
    MPU_RNR = 0;
    MPU_RBAR = RBAR8((u32)_code_base, 3, 0);
    MPU_RLAR = RLAR8((u32)_code_base + (u32)_code_size - 1, 0);
#endif
    MPU_CTRL = CTRL_ENABLE | CTRL_PRIVDEFENA;
    barrier();
    /* Back after it when both tasks have ended, with the last task's
     * r4-r11: main's own are the compiler's to keep. */
    __asm__ volatile("svc 0" ::: "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "memory");
    MPU_CTRL = 0;
    barrier();
    report(T, "count0", blocks[0].count);
    report(T, "count1", blocks[1].count);
    report(T, "peeked0", blocks[0].peeked);
    report(T, "peeked1", blocks[1].peeked);
    report(T, "done", blocks[0].done + blocks[1].done);
    report(T, "switches", switches);
    faults(T, "faults");
    return 0;
}
