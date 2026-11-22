/* t_csr: every CSR number, as QEMU's virt hart (the pinned rv32 or rv64)
 * has it.
 * Each is read with a CSRRS written into RAM and run after a FENCE.I (so
 * self-modifying code is tested too): which exist, and their values -- but
 * for the counters, whose values QEMU takes from real time here. Then every
 * one that exists but the PMP configuration is written with all ones and
 * with zero, each read back and the old value restored: what sticks, and
 * which writes are illegal (the read-only numbers, mtval the instruction). */
#include "common.h"

static u32 code[8] __attribute__((aligned(16)));
static volatile ureg illegal, last_tval;

ureg trap_c(ureg cause, ureg epc, ureg tval) {
    if (cause != 2) {
        puts_("EXCEPTION cause="); puthexr(cause); puts_(" epc="); puthexr(epc); putc_('\n');
        finish();
    }
    illegal++;
    last_tval = tval;
    return epc + 4;
}

#define CSRRS(rd, n, rs1) ((n) << 20 | (rs1) << 15 | 2 << 12 | (rd) << 7 | 0x73)
#define CSRRW(rd, n, rs1) ((n) << 20 | (rs1) << 15 | 1 << 12 | (rd) << 7 | 0x73)
#define RET 0x00008067u
#define A0 10
#define A1 11
#define A2 12

static void load(u32 a, u32 b, u32 c, u32 d) {
    code[0] = a; code[1] = b; code[2] = c; code[3] = d;
    __asm__ volatile("fence.i" ::: "memory");
}

/* Run code[] with a1 = v; a0 and a2 out. */
static void run(ureg v, ureg *a0, ureg *a2) {
    register ureg r0 __asm__("a0") = 0;
    register ureg r1 __asm__("a1") = v;
    register ureg r2 __asm__("a2") = 0;
    __asm__ volatile("jalr ra, 0(%3)" : "+r"(r0), "+r"(r1), "+r"(r2) : "r"(code)
                     : "ra", "t0", "t1", "t2", "a3", "a4", "a5", "a6", "a7", "t3", "t4", "t5", "t6", "memory");
    *a0 = r0;
    *a2 = r2;
}

/* Counters QEMU reads from real time without -icount: existence only. */
static int timed(u32 n) {
    switch (n) {
    case 0xc00: case 0xc01: case 0xc02: case 0xc80: case 0xc81: case 0xc82:
    case 0xb00: case 0xb02: case 0xb80: case 0xb82:
        return 1;
    }
    return 0;
}

static u8 exists[4096 / 8];

int main(void) {
    /* Nothing may interrupt: MTIP is pending from reset (mtimecmp is 0). */
    __asm__ volatile("csrw mie, zero\n\tcsrci mstatus, 8");
    u32 n_exist = 0, h_exist = 0, h_val = 0;
    for (u32 n = 0; n < 4096; n++) {
        ureg v, junk;
        ureg before = illegal;
        load(CSRRS(A0, n, 0), RET, 0, 0);
        run(0, &v, &junk);
        if (illegal != before) {
            if (last_tval != CSRRS(A0, n, 0)) report("t_csr", "bad tval", n);
            continue;
        }
        exists[n / 8] |= 1 << (n % 8);
        n_exist++;
        h_exist = (h_exist * 31) ^ n;
        if (!timed(n)) {
            h_val = (h_val * 33) ^ fold(v) ^ n;
            puts_("t_csr: "); puthex(n); putc_(' '); puthexr(v); putc_('\n');
        }
    }
    report("t_csr", "count", n_exist);
    report("t_csr", "which", h_exist);
    report("t_csr", "values", h_val);
    u32 h_w = 0, n_ro = 0;
    for (u32 n = 0; n < 4096; n++) {
        if (!(exists[n / 8] & (1 << (n % 8)))) continue;
        if (n >= 0x3a0 && n <= 0x3af) continue;   /* pmpcfg: t_pmp (a lock is forever) */
        /* The clock counters' writes: QEMU 11's read-back of a written
         * mcycleh/minstreth is the carry of value + elapsed time, not the
         * value -- nothing writes them in practice, so not probed. */
        if (n == 0xb00 || n == 0xb02 || n == 0xb80 || n == 0xb82) continue;
        ureg res[2], old, before = illegal;
        static const ureg vals[2] = {~0ul, 0};
        for (int k = 0; k < 2; k++) {
            /* csrrw a0, n, a1; csrrs a2, n, x0; csrrw x0, n, a0; ret */
            load(CSRRW(A0, n, A1), CSRRS(A2, n, 0), CSRRW(0, n, A0), RET);
            run(vals[k], &old, &res[k]);
        }
        if (illegal != before) {
            n_ro++;
            if (last_tval != CSRRW(0, n, A0)) report("t_csr", "bad tval", n);
            puts_("t_csr: ro "); puthex(n); putc_('\n');
            continue;
        }
        if (timed(n)) continue;
        h_w = (h_w * 33) ^ fold(res[0]) ^ (fold(res[1]) << 1) ^ n;
        puts_("t_csr: w "); puthex(n); putc_(' '); puthexr(res[0]); putc_(' '); puthexr(res[1]); putc_('\n');
    }
    report("t_csr", "read-only", n_ro);
    report("t_csr", "writes", h_w);
    return 0;
}
