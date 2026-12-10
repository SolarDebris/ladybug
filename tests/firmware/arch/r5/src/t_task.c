/* t_task: an RTOS-style task switch on the Cortex-R5's MPU against QEMU's
 * (PLAN.md M33 FT-2). Two User-mode tasks, each with its own 4 KiB of data
 * and stack: the kernel's SVC handler saves one's frame, reprograms the
 * task region (3) to the other's area and resumes it -- the way a
 * FreeRTOS-MPU port does. Code and the kernel's data are read-only to
 * User mode (region 2), the rest of DDR privileged only (region 0), so a
 * task reaching into the other's area or the kernel's data aborts.
 *
 * The SVCs: r0 0 start (from the kernel), 1 yield reporting r1, 2 report
 * r1 without switching, 3 exit. */
#include "rt.h"

#define TASKS 0x00900000u   /* two 4 KiB areas */
#define TASK_SZ 0x1000u

struct tcb { u32 f[17]; u32 done; };
static struct tcb tcb[2];
static u32 kframe[17];
static u32 cur;
static u32 switches;

static void region(u32 n, u32 base, u32 sizef, u32 ap, u32 xn) {
    __asm__ volatile("mcr p15, 0, %0, c6, c2, 0" :: "r"(n));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 0" :: "r"(base));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 4" :: "r"((xn << 12) | (ap << 8) | 0x0bu));
    __asm__ volatile("mcr p15, 0, %0, c6, c1, 2\n\tisb" :: "r"((sizef << 1) | 1u) : "memory");
}

static void sys(u32 n, u32 v) {
    __asm__ volatile("mov r0, %0\n\tmov r1, %1\n\tsvc #0"
                     :: "r"(n), "r"(v) : "r0", "r1", "r2", "r3", "r12", "lr", "memory", "cc");
}

static u32 rd(u32 a) { u32 v = 0xdeadbeefu; __asm__ volatile("ldr %0, [%1]" : "+r"(v) : "r"(a) : "memory"); return v; }
static void wr(u32 a, u32 v) { __asm__ volatile("str %0, [%1]" :: "r"(v), "r"(a) : "memory"); }

static void copy(u32 *d, const u32 *s) { for (int i = 0; i < 17; i++) d[i] = s[i]; }

/* The task region follows the running task. */
static void enter(u32 *f, u32 t) {
    cur = t;
    region(3, TASKS + t * TASK_SZ, 11, 3, 1);
    copy(f, tcb[t].f);
}

static void task(u32 id) {
    u32 mine = TASKS + id * TASK_SZ, other = TASKS + (id ^ 1) * TASK_SZ;
    u32 sum = 0;
    for (u32 i = 0; i < 4; i++) {
        wr(mine + 0x100 + i * 4, id * 0x100 + i);
        sum = sum * 31 + rd(mine + 0x100 + i * 4);
        sys(1, sum);                       /* yield */
    }
    sys(2, rd(other + 0x100));             /* the other's data: aborts */
    wr(other + 0x100, 0x1234);
    sys(2, rd(other + 0x100));
    sys(2, n_dabt);                        /* kernel data: readable */
    wr((u32)&switches, 0);                 /* ... not writable */
    sys(2, switches);
    sys(2, last_fsr);
    sys(3, 0);
    for (;;) {}
}

void svc_c(u32 *f) {
    u32 n = f[0], v = f[1];
    switch (n) {
    case 0:                                /* start: task 0 first */
        copy(kframe, f);
        for (u32 t = 0; t < 2; t++) {
            for (int i = 0; i < 17; i++) tcb[t].f[i] = 0;
            tcb[t].f[0] = t;
            tcb[t].f[F_SP] = TASKS + (t + 1) * TASK_SZ;
            tcb[t].f[F_PC] = (u32)task & ~1u;
            tcb[t].f[F_SPSR] = 0x10u | (((u32)task & 1u) << 5);
            tcb[t].done = 0;
        }
        enter(f, 0);
        return;
    case 1:
        report(cur ? "task1" : "task0", "yield", v);
        break;
    case 2:
        report(cur ? "task1" : "task0", "says", v);
        return;
    default:
        report(cur ? "task1" : "task0", "exit", switches);
        tcb[cur].done = 1;
        break;
    }
    /* Switch: to the other task if it still runs, else back to it, else
     * to the kernel. */
    copy(tcb[cur].f, f);
    u32 next = cur ^ 1;
    if (tcb[next].done) next = cur;
    if (tcb[next].done) {
        region(3, 0, 0, 0, 0);             /* size 0: no region */
        copy(f, kframe);
        return;
    }
    switches++;
    enter(f, next);
}

int main(void) {
    /* 0: DDR's first 128 MiB, privileged only; 1: the UART, User may
     * write (rt's putc); 2: code and kernel data, read-only to User. */
    region(0, 0x00000000u, 26, 1, 0);
    region(1, 0xff000000u, 23, 3, 1);
    region(2, 0x00100000u, 19, 2, 0);
    wr_sctlr(rd_sctlr() | 1u);
    sys(0, 0);
    wr_sctlr(rd_sctlr() & ~1u);
    report("kernel", "switches", switches);
    report("kernel", "dabts", n_dabt);
    report("kernel", "t0", rd(TASKS + 0x10c));
    report("kernel", "t1", rd(TASKS + TASK_SZ + 0x10c));
    return 0;
}
