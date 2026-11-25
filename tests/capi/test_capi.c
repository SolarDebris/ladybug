/*
 * tests/capi/test_capi.c -- the C API from C (M12.IR2 part 5a).
 *
 * Compiled by `zig build test` against include/ladybug.h and linked to
 * the static library, then run on a real machine file and the example
 * firmware: if this passes, the header and the library agree and the API
 * does what it says.
 *
 *   test_capi <machine.json> <firmware.elf> [plugin-dir]
 */
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ladybug.h"

/* Files this test writes. Not in the repository: a test that leaves
 * artefacts behind in a source tree is a nuisance. */
static char snap_path[256], trace_path[256], cov_path[256];

static void make_paths(void) {
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";
    snprintf(snap_path, sizeof snap_path, "%s/ladybug-capi-%d.lbs", dir, (int)getpid());
    snprintf(trace_path, sizeof trace_path, "%s/ladybug-capi-%d.trace", dir, (int)getpid());
    snprintf(cov_path, sizeof cov_path, "%s/ladybug-capi-%d.drcov", dir, (int)getpid());
}

static int failures = 0;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL %s:%d: ", __func__, __LINE__);                       \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
            failures++;                                                        \
        }                                                                      \
    } while (0)

/* What the hooks saw. */
static struct {
    uint64_t blocks, insns, writes, exceptions, translates, stops;
    uint64_t first_insn_pc, last_write_addr, last_write_value;
    int stop_kind;
} seen;

static void on_block(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    CHECK(e->kind == LB_HOOK_BLOCK, "a block hook got kind %d", (int)e->kind);
    seen.blocks++;
}

static void on_translate(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    CHECK(e->pc_end >= e->pc, "a block that ends before it starts");
    CHECK(e->insns > 0, "a block with no instructions");
    seen.translates++;
}

static void on_write(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    CHECK(e->is_write, "a write hook saw a read");
    seen.writes++;
    seen.last_write_addr = e->addr;
    seen.last_write_value = e->value;
}

static void on_exception(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    (void)e;
    seen.exceptions++;
}

static void on_stop(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    CHECK(e->stop != NULL, "a stop hook with no stop");
    if (e->stop) seen.stop_kind = (int)e->stop->kind;
    seen.stops++;
}

/* The pc of the first MMIO write the guest makes: the instruction that
 * puts a byte in the UART. */
static uint64_t uart_store_pc;

static void on_mmio(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)m;
    (void)user;
    if (e->is_write && e->is_mmio && uart_store_pc == 0) uart_store_pc = e->pc;
}

/* An instruction hook that skips the instruction it fires on, which is
 * what setting the pc from one means. */
static uint64_t skip_hits;

static void on_insn(lb_machine *m, const lb_hook_event *e, void *user) {
    (void)user;
    CHECK(e->pc == uart_store_pc, "an instruction hook fired at 0x%" PRIx64, e->pc);
    /* Thumb: a half-word of 0xe800 or more starts a 32-bit instruction. */
    unsigned char hw[2] = {0, 0};
    CHECK(lb_mem_read(m, e->pc, hw, 2) == LB_OK, "cannot read the instruction");
    unsigned v = (unsigned)hw[0] | ((unsigned)hw[1] << 8);
    uint64_t next = e->pc + ((v & 0xf800u) >= 0xe800u ? 4 : 2);
    CHECK(lb_reg_write(m, "pc", next) == LB_OK, "cannot set pc");
    skip_hits++;
}

static size_t console_bytes;
static char console_tail[256];

static void console(const char *bytes, size_t len, void *user) {
    (void)user;
    console_bytes += len;
    size_t keep = len < sizeof console_tail - 1 ? len : sizeof console_tail - 1;
    memcpy(console_tail, bytes + len - keep, keep);
    console_tail[keep] = 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: test_capi <machine.json> <firmware.elf> [plugin-dir]\n");
        return 2;
    }
    const char *machine = argv[1], *image = argv[2];
    const char *plugin_dir = argc > 3 ? argv[3] : NULL;
    make_paths();

    printf("ladybug %s, C API version %u (header %u)\n", lb_version(),
           lb_api_version(), LB_API_VERSION);
    CHECK(lb_api_version() == LB_API_VERSION, "the library and the header disagree");

    /* Open, run, and look at the machine. */
    lb_open_options o = {0};
    o.struct_size = sizeof o;
    o.machine_file = machine;
    o.image = image;
    o.semihosting = 1;
    o.console = console;
    if (plugin_dir) {
        o.plugin_dirs = &plugin_dir;
        o.plugin_dir_count = 1;
    }
    lb_machine *m = NULL;
    lb_status st = lb_open(&o, &m);
    CHECK(st == LB_OK, "lb_open: %s", lb_error(NULL));
    if (st != LB_OK) return 1;

    /* Registers by name, and the schema. */
    size_t nregs = lb_reg_count(m);
    CHECK(nregs > 16, "only %zu registers", nregs);
    int saw_r0 = 0, saw_pc = 0;
    for (size_t i = 0; i < nregs; i++) {
        const char *n = lb_reg_name(m, i);
        CHECK(n != NULL, "register %zu has no name", i);
        if (n && !strcmp(n, "r0")) saw_r0 = 1;
        if (n && !strcmp(n, "r15")) saw_pc = 1;
    }
    CHECK(saw_r0 && saw_pc, "the schema is missing r0 or r15");
    /* The aliases and the composed flags register are listed too, so a
     * caller can show a register browser without knowing the profile. */
    int saw_sp = 0, saw_flags = 0;
    for (size_t i = 0; i < nregs; i++) {
        const char *n = lb_reg_name(m, i);
        if (n && !strcmp(n, "sp")) saw_sp = 1;
        if (n && (!strcmp(n, "xpsr") || !strcmp(n, "cpsr"))) saw_flags = 1;
    }
    CHECK(saw_sp, "sp is not listed");
    CHECK(saw_flags, "the composed flags register is not listed");
    CHECK(lb_reg_name(m, nregs) == NULL, "a name past the end was returned");

    /* Symbols of the loaded ELF, with the Thumb bit already off. */
    uint64_t putc_addr = 0;
    CHECK(lb_symbol(m, "uart_putc", &putc_addr) == LB_OK, "no uart_putc symbol: %s", lb_error(m));
    CHECK((putc_addr & 1) == 0, "the Thumb bit is still set: 0x%" PRIx64, putc_addr);
    CHECK(lb_symbol(m, "no_such_symbol", &putc_addr) == LB_ERR_ARG, "a missing symbol was accepted");
    uint64_t v = 0;
    CHECK(lb_reg_read(m, "r0", &v) == LB_OK, "cannot read r0");
    CHECK(lb_reg_write(m, "r0", 0x1234) == LB_OK, "cannot write r0");
    CHECK(lb_reg_read(m, "r0", &v) == LB_OK && v == 0x1234, "r0 is 0x%" PRIx64, v);
    CHECK(lb_reg_read(m, "nosuchreg", &v) == LB_ERR_ARG, "a bad register name was accepted");
    CHECK(strstr(lb_error(m), "nosuchreg") != NULL, "the message does not name it: %s", lb_error(m));

    /* A reset starts the instruction count over. */
    lb_stop rs = {0};
    rs.struct_size = sizeof rs;
    CHECK(lb_step(m, 3, &rs) == LB_OK, "cannot step");
    CHECK(lb_retired(m) == 3, "stepped 3 but retired %" PRIu64, lb_retired(m));
    CHECK(lb_reset(m) == LB_OK, "lb_reset failed: %s", lb_error(m));
    CHECK(lb_retired(m) == 0, "after a reset, retired is %" PRIu64, lb_retired(m));

    /* The memory map. */
    size_t nregions = lb_region_count(m);
    CHECK(nregions > 0, "no regions");
    uint64_t ram_base = 0, ram_size = 0;
    for (size_t i = 0; i < nregions; i++) {
        lb_region r = {0};
        r.struct_size = sizeof r;
        CHECK(lb_region_at(m, i, &r) == LB_OK, "cannot read region %zu", i);
        if (r.kind == LB_REGION_RAM && r.size > ram_size) {
            ram_base = r.base;
            ram_size = r.size;
        }
    }
    CHECK(ram_size > 0, "no RAM region");

    /* Memory. */
    unsigned char buf[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    CHECK(lb_mem_write(m, ram_base, buf, sizeof buf) == LB_OK, "cannot write RAM");
    unsigned char back[8] = {0};
    CHECK(lb_mem_read(m, ram_base, back, sizeof back) == LB_OK, "cannot read RAM");
    CHECK(memcmp(buf, back, sizeof buf) == 0, "RAM read back wrong");
    CHECK(lb_mem_read(m, 0xdeadbeef000ull, back, 4) == LB_ERR_MEMORY, "an unmapped read was accepted");

    /* Hooks. */
    uint32_t h_block = 0, h_tr = 0, h_mem = 0, h_exc = 0, h_stop = 0;
    lb_hook_options h = {0};
    h.struct_size = sizeof h;
    h.kind = LB_HOOK_BLOCK;
    h.func = on_block;
    CHECK(lb_hook_add(m, &h, &h_block) == LB_OK, "cannot add a block hook: %s", lb_error(m));
    h.kind = LB_HOOK_TRANSLATE;
    h.func = on_translate;
    CHECK(lb_hook_add(m, &h, &h_tr) == LB_OK, "cannot add a translate hook");
    h.kind = LB_HOOK_MEM;
    h.func = on_write;
    h.lo = ram_base;
    h.hi = ram_base + 0x100;
    h.writes = 1;
    CHECK(lb_hook_add(m, &h, &h_mem) == LB_OK, "cannot add a memory hook");
    /* ...and one with no range, to catch the first MMIO write. */
    uint32_t h_mmio = 0;
    h.lo = h.hi = 0;
    h.func = on_mmio;
    CHECK(lb_hook_add(m, &h, &h_mmio) == LB_OK, "cannot add an MMIO hook");
    h.writes = 0;
    h.kind = LB_HOOK_EXCEPTION;
    h.func = on_exception;
    CHECK(lb_hook_add(m, &h, &h_exc) == LB_OK, "cannot add an exception hook");
    h.kind = LB_HOOK_STOP;
    h.func = on_stop;
    CHECK(lb_hook_add(m, &h, &h_stop) == LB_OK, "cannot add a stop hook");

    /* A snapshot of the start, so the second run starts where this one did. */
    CHECK(lb_snapshot_take(m, "start") == LB_OK, "cannot take a snapshot: %s", lb_error(m));

    lb_stop stop = {0};
    stop.struct_size = sizeof stop;
    st = lb_run(m, 2000000, &stop);
    CHECK(st == LB_OK, "lb_run: %s", lb_error(m));
    CHECK(stop.text != NULL && stop.text[0] != 0, "the stop has no description");
    printf("  ran %" PRIu64 " instructions, stop: %s\n", lb_retired(m), stop.text ? stop.text : "?");
    printf("  hooks: %" PRIu64 " blocks, %" PRIu64 " translated, %" PRIu64
           " writes, %" PRIu64 " exceptions, %" PRIu64 " stops\n",
           seen.blocks, seen.translates, seen.writes, seen.exceptions, seen.stops);
    CHECK(lb_retired(m) > 20, "only %" PRIu64 " instructions", lb_retired(m));
    CHECK(seen.blocks > 10, "only %" PRIu64 " block hooks", seen.blocks);
    CHECK(seen.translates > 2, "only %" PRIu64 " translate hooks", seen.translates);
    CHECK(seen.writes > 0, "no write hooks");
    CHECK(seen.stops == 1, "%" PRIu64 " stop hooks", seen.stops);
    CHECK(seen.stop_kind == (int)stop.kind, "the stop hook saw kind %d, the run %d",
          seen.stop_kind, (int)stop.kind);
    CHECK(console_bytes > 0, "the guest said nothing");
    printf("  console: %zu bytes, ending %s", console_bytes, console_tail);
    if (console_bytes && console_tail[strlen(console_tail) - 1] != '\n') printf("\n");

    /* A snapshot to a file, and back. */
    uint64_t retired_at_stop = lb_retired(m);
    uint64_t r1 = 0;
    CHECK(lb_reg_read(m, "r1", &r1) == LB_OK, "cannot read r1");
    CHECK(lb_snapshot_save(m, snap_path) == LB_OK, "cannot save: %s", lb_error(m));

    /* Go back to the start and run again with an instruction hook that
     * makes a function return early. The guest must say less. */
    CHECK(lb_snapshot_goto(m, "start") == LB_OK, "cannot go back: %s", lb_error(m));
    CHECK(lb_retired(m) == 0, "going back left %" PRIu64 " retired", lb_retired(m));
    CHECK(lb_hook_remove(m, h_mem) == LB_OK, "cannot remove a hook");
    CHECK(lb_hook_remove(m, 9999) == LB_ERR_ARG, "removing a hook that is not there worked");
    CHECK(uart_store_pc != 0, "no MMIO write was seen in the first run");
    if (uart_store_pc != 0) {
        /* Skip the instruction that writes the UART: the guest must then
         * say nothing, which is the point of being able to set the pc. */
        h.kind = LB_HOOK_INSN;
        h.func = on_insn;
        h.pcs = &uart_store_pc;
        h.pc_count = 1;
        h.lo = h.hi = 0;
        uint32_t id = 0;
        CHECK(lb_hook_add(m, &h, &id) == LB_OK, "cannot add an instruction hook: %s", lb_error(m));
        size_t before = console_bytes;
        console_bytes = 0;
        CHECK(lb_run(m, 2000000, &stop) == LB_OK, "the second run failed: %s", lb_error(m));
        printf("  skipping the store at 0x%" PRIx64 ": %" PRIu64 " hits, %zu console"
               " bytes (was %zu)\n", uart_store_pc, skip_hits, console_bytes, before);
        CHECK(skip_hits > 0, "the instruction hook never fired");
        CHECK(console_bytes < before, "skipping the UART store did not quieten the guest");
        CHECK(lb_hook_remove(m, id) == LB_OK, "cannot remove the instruction hook");
    }

    /* Coverage, and a trace, to files, from the start again. */
    CHECK(lb_coverage(m, cov_path) == LB_OK, "cannot ask for coverage");
    CHECK(lb_trace_text(m, trace_path) == LB_OK, "cannot ask for a trace");
    CHECK(lb_snapshot_goto(m, "start") == LB_OK, "cannot go back");
    CHECK(lb_run(m, 5000, &stop) == LB_OK, "the traced run failed");

    /* The file snapshot puts the machine back where the first run ended.
     * It also ends the in-memory tree: the machine is no longer a run of
     * what those snapshots describe. */
    CHECK(lb_snapshot_load(m, snap_path, 0) == LB_OK, "cannot load: %s", lb_error(m));
    CHECK(lb_retired(m) == retired_at_stop, "restored at %" PRIu64 ", not %" PRIu64,
          lb_retired(m), retired_at_stop);
    uint64_t r1_back = 0;
    CHECK(lb_reg_read(m, "r1", &r1_back) == LB_OK, "cannot read r1");
    CHECK(r1_back == r1, "r1 came back as 0x%" PRIx64 ", not 0x%" PRIx64, r1_back, r1);
    CHECK(lb_snapshot_goto(m, "start") == LB_ERR_ARG,
          "the in-memory snapshots survived a file restore");
    remove(snap_path);
    CHECK(lb_trace_text(m, NULL) == LB_OK, "cannot turn the trace off");
    CHECK(lb_coverage_write(m) == LB_OK, "cannot write the coverage");
    FILE *f = fopen(trace_path, "rb");
    CHECK(f != NULL, "no trace file");
    if (f) {
        char line[512] = {0};
        CHECK(fgets(line, sizeof line, f) != NULL && strncmp(line, "pc=", 3) == 0,
              "the trace's first line is %s", line);
        fclose(f);
    }
    f = fopen(cov_path, "rb");
    CHECK(f != NULL, "no coverage file");
    if (f) {
        char line[64] = {0};
        CHECK(fgets(line, sizeof line, f) != NULL && strncmp(line, "DRCOV VERSION: 2", 16) == 0,
              "the coverage file starts %s", line);
        fclose(f);
    }
    remove(trace_path);
    remove(cov_path);

    /* Bad arguments are refused, not crashed on. */
    CHECK(lb_reg_read(NULL, "r0", &v) == LB_ERR_ARG, "a NULL machine was accepted");
    CHECK(lb_hook_add(m, NULL, NULL) == LB_ERR_ARG, "NULL hook options were accepted");
    lb_open_options bad = {0};
    bad.struct_size = sizeof bad;
    lb_machine *m2 = NULL;
    CHECK(lb_open(&bad, &m2) == LB_ERR_ARG, "an empty open was accepted");
    bad.machine_file = machine;
    bad.image = "/nonexistent/firmware.elf";
    if (plugin_dir) {
        bad.plugin_dirs = &plugin_dir;
        bad.plugin_dir_count = 1;
    }
    CHECK(lb_open(&bad, &m2) == LB_ERR_SETUP, "a missing image was accepted");
    CHECK(strlen(lb_error(NULL)) > 0, "a failed open left no message");

    lb_close(m);
    /* Leave nothing behind, here or in the source tree. */
    remove(snap_path);
    remove(trace_path);
    remove(cov_path);
    printf(failures ? "  %d check(s) failed\n" : "  all checks passed\n", failures);
    return failures ? 1 : 0;
}
