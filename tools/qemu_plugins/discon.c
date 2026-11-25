/* A QEMU TCG plugin for finding where a ladybug run and a QEMU run part
 * (PLAN.md MIPS-5): it logs every interrupt and exception with the number
 * of instructions started before it, for an event-sequence diff, then
 * closer looks at a window.
 *
 *   gcc -shared -fPIC -O2 $(pkg-config --cflags glib-2.0) -o discon.so discon.c
 *   qemu-system-mips ... -plugin ./discon.so,out=FILE[,option...]
 *
 * One line per event: "I|E|H count from_pc to_pc". The count includes
 * instructions that faulted on a data access (QEMU calls an instruction's
 * callback before it runs), not a faulting fetch. Options:
 *   limit=N         stop logging events after N
 *   trace=FROM:TO   the instructions counted in that range, one
 *                   "pc=..." line each in oracle_mips.py's format; QEMU
 *                   gives MIPS plugins no registers, so only the pc means
 *                   anything
 *   tlbops=on       "T op count pc" for each TLBR/TLBWI/TLBWR/TLBP (op the
 *                   funct) and MFC0 Random (op 128)
 *   stores=FROM:TO  "S count vaddr value" for each store in that range
 *   pause=N         hold the vCPU once N instructions have started, so the
 *                   monitor can look at that moment */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static struct qemu_plugin_scoreboard *counts;
static qemu_plugin_u64 count;
static FILE *out;
static uint64_t events, limit = UINT64_MAX, trace_from = UINT64_MAX, trace_to, pause_at = UINT64_MAX;

/* pause=N: hold the vCPU once N instructions have started, so the monitor
 * can look (info tlb, info registers) at that moment. */
static void pause_cb(unsigned int vcpu, void *u)
{
    fflush(out);
    for (;;) g_usleep(1000000);
}
/* GPRs 0-31, then lo and hi, by their gdb names. */
static struct qemu_plugin_register *regs[34];
static uint64_t prev_pc;
static int have_prev;

static uint32_t reg32(struct qemu_plugin_register *r)
{
    GByteArray *b = g_byte_array_new();
    qemu_plugin_read_register(r, b);
    uint32_t v = 0;
    for (guint i = 0; i < b->len && i < 4; i++) v = v << 8 | b->data[i];   /* target order: big-endian */
    g_byte_array_free(b, TRUE);
    return v;
}

static void vcpu_init(unsigned int vcpu, void *u)
{
    GArray *a = qemu_plugin_get_registers();
    static const char *names[34] = {"r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12",
        "r13","r14","r15","r16","r17","r18","r19","r20","r21","r22","r23","r24","r25","r26","r27","r28",
        "r29","r30","r31","lo","hi"};
    for (guint i = 0; i < a->len; i++) {
        qemu_plugin_reg_descriptor *d = &g_array_index(a, qemu_plugin_reg_descriptor, i);
        for (int k = 0; k < 34; k++)
            if (!strcmp(d->name, names[k])) regs[k] = d->handle;
    }
    g_array_free(a, TRUE);
}

static void insn_exec(unsigned int vcpu, void *pcp)
{
    uint64_t n = qemu_plugin_u64_get(count, vcpu);
    if (n < trace_from || n > trace_to + 1) { have_prev = 0; return; }
    if (have_prev) {
        fprintf(out, "pc=%08" PRIx64, prev_pc & 0xffffffff);
        for (int k = 1; k < 32; k++) fprintf(out, " r%d=%08x", k, regs[k] ? reg32(regs[k]) : 0);
        fprintf(out, " hi=%08x lo=%08x\n", regs[33] ? reg32(regs[33]) : 0, regs[32] ? reg32(regs[32]) : 0);
    }
    prev_pc = (uint64_t)(uintptr_t)pcp;
    have_prev = 1;
}

/* tlbops: log each TLBR, TLBWI, TLBWR and TLBP with the count, as
 * "T op count pc" (op the funct: 1 2 6 8), and each MFC0 of Random. */
static int log_tlbops;
/* stores=FROM:TO: each store by an instruction counted in that range, as
 * "S count vaddr value". */
static uint64_t st_from = UINT64_MAX, st_to;

static void store_cb(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *u)
{
    uint64_t n = qemu_plugin_u64_get(count, vcpu);
    if (n < st_from || n > st_to) return;
    qemu_plugin_mem_value v = qemu_plugin_mem_get_value(info);
    uint64_t x = v.type == QEMU_PLUGIN_MEM_VALUE_U8 ? v.data.u8 : v.type == QEMU_PLUGIN_MEM_VALUE_U16 ? v.data.u16
               : v.type == QEMU_PLUGIN_MEM_VALUE_U32 ? v.data.u32 : v.data.u64;
    fprintf(out, "S %" PRIu64 " %08" PRIx64 " %" PRIx64 "\n", n, vaddr & 0xffffffff, x);
}

static void tlbop_cb(unsigned int vcpu, void *u)
{
    uintptr_t v = (uintptr_t)u;
    fprintf(out, "T %u %" PRIu64 " %08x\n", (unsigned)(v & 0xff), qemu_plugin_u64_get(count, vcpu), (unsigned)(v >> 8) << 2);
}

static void tb_trans(struct qemu_plugin_tb *tb, void *u)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(insn, QEMU_PLUGIN_INLINE_ADD_U64, count, 1);
        if (log_tlbops && qemu_plugin_insn_size(insn) == 4) {
            uint8_t b[4];
            qemu_plugin_insn_data(insn, b, 4);
            uint32_t w = (uint32_t)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3];
            uint32_t op = 0;
            if (w == 0x42000001 || w == 0x42000002 || w == 0x42000006 || w == 0x42000008) op = w & 0x3f;
            else if ((w & 0xffe007ff) == 0x40000000 && ((w >> 11) & 0x1f) == 1) op = 0x80;   /* mfc0 Random */
            if (op) qemu_plugin_register_vcpu_insn_exec_cb(insn, tlbop_cb, QEMU_PLUGIN_CB_NO_REGS,
                                                           (void *)(uintptr_t)(op | (qemu_plugin_insn_vaddr(insn) >> 2) << 8));
        }
        if (st_from != UINT64_MAX)
            qemu_plugin_register_vcpu_mem_cb(insn, store_cb, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_W, NULL);
        if (pause_at != UINT64_MAX)
            qemu_plugin_register_vcpu_insn_exec_cond_cb(insn, pause_cb, QEMU_PLUGIN_CB_NO_REGS,
                                                        QEMU_PLUGIN_COND_GE, count, pause_at, NULL);
        if (trace_from != UINT64_MAX)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, insn_exec, QEMU_PLUGIN_CB_R_REGS,
                                                   (void *)(uintptr_t)qemu_plugin_insn_vaddr(insn));
    }
}

static void discon(unsigned int vcpu, enum qemu_plugin_discon_type type, uint64_t from, uint64_t to, void *u)
{
    if (events++ >= limit) return;
    char k = type == QEMU_PLUGIN_DISCON_INTERRUPT ? 'I' : type == QEMU_PLUGIN_DISCON_EXCEPTION ? 'E' : 'H';
    fprintf(out, "%c %" PRIu64 " %08" PRIx64 " %08" PRIx64 "\n", k,
            qemu_plugin_u64_get(count, vcpu), from & 0xffffffff, to & 0xffffffff);
}

static void at_exit(void *u)
{
    fclose(out);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    const char *path = "discon.log";
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "out=", 4)) path = argv[i] + 4;
        else if (!strncmp(argv[i], "limit=", 6)) limit = strtoull(argv[i] + 6, NULL, 0);
        else if (!strcmp(argv[i], "tlbops=on")) log_tlbops = 1;
        else if (!strncmp(argv[i], "stores=", 7)) {
            char *e;
            st_from = strtoull(argv[i] + 7, &e, 0);
            st_to = strtoull(e + 1, NULL, 0);
        }
        else if (!strncmp(argv[i], "pause=", 6)) pause_at = strtoull(argv[i] + 6, NULL, 0);
        else if (!strncmp(argv[i], "trace=", 6)) {
            char *e;
            trace_from = strtoull(argv[i] + 6, &e, 0);
            trace_to = strtoull(e + 1, NULL, 0);
        }
    }
    out = fopen(path, "w");
    if (!out) return -1;
    setvbuf(out, NULL, _IOLBF, 0);
    counts = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    count = qemu_plugin_scoreboard_u64(counts);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans, NULL);
    qemu_plugin_register_vcpu_discon_cb(id, QEMU_PLUGIN_DISCON_ALL, discon, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
