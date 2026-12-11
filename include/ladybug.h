/*
 * ladybug.h -- the C API for driving ladybug's emulator from your own
 * program (M12.IR2 part 5a).
 *
 * Open a machine, run it, read and write its registers and memory, hook
 * what it does, snapshot it and put it back:
 *
 *     lb_open_options o = { .struct_size = sizeof o,
 *                           .machine_file = "board.json",
 *                           .image = "firmware.elf" };
 *     lb_machine *m;
 *     if (lb_open(&o, &m) != LB_OK) { fputs(lb_error(NULL), stderr); return 1; }
 *     lb_stop stop;
 *     lb_run(m, 1000000, &stop);
 *     uint64_t r0;
 *     lb_reg_read(m, "r0", &r0);
 *     lb_close(m);
 *
 * This is the same machinery `ladybug emu` drives: the snapshots of
 * docs/snapshot-format.md, the hooks of docs/instrumentation.md, the
 * traces of docs/trace-format.md. Anything the CLI can do that is not
 * here is an omission, not a design decision.
 *
 * Compatibility. LB_API_VERSION grows only by appending: new functions,
 * and new fields at the end of a struct that carries its `struct_size`.
 * Pass the size of the struct you compiled against and ladybug reads only
 * that much, so a program built against an older header keeps working.
 * Call `lb_api_version` to see what the library you linked provides.
 *
 * Threads. A machine is not thread-safe: use it from one thread at a time.
 * Every callback runs on the thread that called `lb_run` (or `lb_step`),
 * with the run paused. From inside a callback you may read and write
 * registers and memory, set the pc and ask for the run to stop. You may
 * not call `lb_run`, `lb_step`, `lb_reset`, `lb_hook_add`,
 * `lb_hook_remove`, or save or restore a snapshot -- those return
 * LB_ERR_REENTRANT. One exception is worth knowing: from a block hook,
 * where the machine is at an instruction boundary with every deferred
 * write settled, `lb_snapshot_save` and `lb_snapshot_take` do work; from
 * any other hook they are refused, because the state in the middle of an
 * instruction would not resume the same way. `lb_close` from a callback
 * does nothing (it returns void): close the machine once the run has
 * returned.
 *
 * Errors. Every call that can fail returns an `lb_status`; `lb_error`
 * gives the message that goes with the last failure (per machine, or the
 * last `lb_open`).
 */
#ifndef LADYBUG_H
#define LADYBUG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LB_API_VERSION 4u

/* The version of the library actually linked. */
uint32_t lb_api_version(void);
/* "0.1.0-dev", say: ladybug's own version. */
const char *lb_version(void);

typedef struct lb_machine lb_machine;

typedef enum {
    LB_OK = 0,
    /* The machine could not be built, or the image not loaded. */
    LB_ERR_SETUP = 1,
    /* An argument was missing, malformed, or named something unknown. */
    LB_ERR_ARG = 2,
    LB_ERR_NOMEM = 3,
    /* A file could not be read or written. */
    LB_ERR_IO = 4,
    /* The address is not memory, or not writable. */
    LB_ERR_MEMORY = 5,
    /* A snapshot of another machine, image or plugin set. */
    LB_ERR_REFUSED = 6,
    /* Called from inside a callback, where it is not allowed. */
    LB_ERR_REENTRANT = 7,
    /* The guest stopped in a way that ends the run (see lb_stop). */
    LB_ERR_STOPPED = 8,
    /* A peripheral script failed; the run cannot go on. */
    LB_ERR_PLUGIN = 9,
    /* Not available here: a library older than the call, or a machine
     * running "schedule": "threads" (each core on its own host thread, not
     * exact), which takes only lb_open, lb_close, lb_run, the registers and
     * memory, the console, lb_stop_on_output, lb_history_enable, the
     * symbols, the stop's JSON and the calls that take something off;
     * lb_error says "... is not available with "schedule": "threads" (not
     * exact)" (docs/machine-file.md). */
    LB_ERR_UNSUPPORTED = 10,
} lb_status;

/* The message for the last failure. `m` may be NULL for the last
 * `lb_open`. The string is owned by ladybug and is valid until the next
 * failing call on the same machine. */
const char *lb_error(lb_machine *m);

/* -- opening a machine ---------------------------------------------------- */

typedef struct {
    size_t struct_size;
    /* A JSON machine description: a path, or the JSON itself in
     * `machine_json`. Exactly one of the two. docs/machine-file.md. */
    const char *machine_file;
    const char *machine_json;
    /* The firmware: an ELF or a flat image for the machine's flash. */
    const char *image;
    /* Peripheral plugins to load up front (.so or .lua), as `--plugin`. */
    const char *const *plugins;
    size_t plugin_count;
    /* Directories to look for plugins named without a path. Empty: next
     * to the library and beside the machine file. */
    const char *const *plugin_dirs;
    size_t plugin_dir_count;
    /* -1 keep the machine file's setting, 0 off, 1 on. */
    int semihosting;
    /* Stop at the first fault instead of delivering it as an exception. */
    int stop_on_fault;
    /* Where the guest's console output goes (NULL: nowhere), and where
     * ladybug's own notes go (NULL: nowhere). */
    void (*console)(const char *bytes, size_t len, void *user);
    void (*log)(const char *bytes, size_t len, void *user);
    void *user;
    /* The fuzz input stream: what unmapped reads return under
     * "unmapped": "fuzz", and what a UART told to use it receives. */
    const void *input;
    size_t input_len;
    /* Bytes a UART's receive side delivers (`--console-in`). */
    const void *console_in;
    size_t console_in_len;
} lb_open_options;

lb_status lb_open(const lb_open_options *opts, lb_machine **out);
void lb_close(lb_machine *m);

/* Reset the machine and every peripheral, as a power-on reset does. Done
 * by `lb_open`; call it again to start over. */
lb_status lb_reset(lb_machine *m);

/* -- running -------------------------------------------------------------- */

typedef enum {
    LB_STOP_MAX_INSNS = 0,   /* the instruction budget ran out */
    LB_STOP_REQUESTED = 1,   /* lb_request_stop, a hook, or a pc reached */
    LB_STOP_WFI = 2,         /* waiting for an interrupt nothing can deliver */
    LB_STOP_HALT = 3,        /* the guest asked to stop (semihosting exit) */
    LB_STOP_BKPT = 4,
    LB_STOP_FAULT = 5,       /* a memory fault, an undefined instruction... */
    LB_STOP_LOCKUP = 6,
    LB_STOP_RESET = 7,       /* a system reset the host did not perform */
    LB_STOP_INPUT = 8,       /* the fuzz input ran out */
    LB_STOP_PLUGIN = 9,      /* a peripheral script failed */
    LB_STOP_OTHER = 10,
    /* API version 2: what lb_* of "an agent's session" below ended a run
     * with. The pc and `addr` say where; `text` says it in words. */
    LB_STOP_BREAKPOINT = 11, /* before the instruction at a breakpoint */
    LB_STOP_WATCHPOINT = 12, /* after an access a watchpoint covers */
    LB_STOP_UNMODELLED = 13, /* after an access no model owns */
    LB_STOP_OUTPUT = 14,     /* the console printed lb_stop_on_output's text */
} lb_stop_kind;

typedef struct {
    size_t struct_size;
    lb_stop_kind kind;
    /* Where the guest was. */
    uint64_t pc;
    /* A fault's address, a breakpoint's immediate; else 0. */
    uint64_t addr;
    /* Is this a fault -- something that points at a bug? */
    int is_fault;
    /* The one-line description `ladybug emu` prints after "stop: ".
     * Owned by ladybug, valid until the next run on this machine. */
    const char *text;
} lb_stop;

/* Run until something stops the guest. `max_insns` of 0 means no bound.
 * `stop` may be NULL. A run that ends in a fault is not an error: it is
 * reported in `stop`. */
lb_status lb_run(lb_machine *m, uint64_t max_insns, lb_stop *stop);
/* Run `n` instructions (`n` of 0 is one). */
lb_status lb_step(lb_machine *m, uint64_t n, lb_stop *stop);
/* Run until the pc reaches `pc` at the start of a block, or `max_insns`
 * instructions have retired. */
lb_status lb_run_to(lb_machine *m, uint64_t pc, uint64_t max_insns, lb_stop *stop);
/* Instructions retired since the machine was opened (or reset). */
uint64_t lb_retired(lb_machine *m);
/* Ask the run in progress to stop at the next block boundary. Safe from
 * a callback. */
void lb_request_stop(lb_machine *m);

/* -- registers ------------------------------------------------------------ */

/* The architecture's registers, as the state schema names them: r0..r15
 * (and sp, lr, pc for r13..r15), the flags one each, and whatever else
 * the core keeps (xpsr, control, s0..s31). */
size_t lb_reg_count(lb_machine *m);
/* The name of register `i`, or NULL. Owned by ladybug. */
const char *lb_reg_name(lb_machine *m, size_t i);
lb_status lb_reg_read(lb_machine *m, const char *name, uint64_t *out);
lb_status lb_reg_write(lb_machine *m, const char *name, uint64_t value);
/* The program counter, as `lb_reg_read(m, "pc", ...)`. */
uint64_t lb_pc(lb_machine *m);

/* -- memory --------------------------------------------------------------- */

/* Host-side access to guest memory: no hooks fire, nothing counts as a
 * guest access, and a device address is refused (reading a device would
 * change it). LB_ERR_MEMORY if the range is not memory. */
lb_status lb_mem_read(lb_machine *m, uint64_t addr, void *buf, size_t len);
lb_status lb_mem_write(lb_machine *m, uint64_t addr, const void *buf, size_t len);

typedef enum {
    LB_REGION_RAM = 0,
    LB_REGION_ROM = 1,
    LB_REGION_MMIO = 2,
    LB_REGION_ALIAS = 3,
    LB_REGION_OTHER = 4,
} lb_region_kind;

typedef struct {
    size_t struct_size;
    const char *name;
    uint64_t base;
    uint64_t size;
    lb_region_kind kind;
} lb_region;

size_t lb_region_count(lb_machine *m);
lb_status lb_region_at(lb_machine *m, size_t i, lb_region *out);

/* The address of a symbol in the loaded ELF, if it has one. */
lb_status lb_symbol(lb_machine *m, const char *name, uint64_t *out);

/* -- hooks ---------------------------------------------------------------- */

typedef enum {
    /* A block of guest code was lifted. */
    LB_HOOK_TRANSLATE = 0,
    /* A block is about to run. */
    LB_HOOK_BLOCK = 1,
    /* An instruction at one of `pcs` is about to run. Setting the pc from
     * this hook skips it and the guest goes on from where you put it. */
    LB_HOOK_INSN = 2,
    /* A guest access, after it happened. */
    LB_HOOK_MEM = 3,
    /* An exception was taken or returned from, or the machine was reset. */
    LB_HOOK_EXCEPTION = 4,
    /* The run ended. */
    LB_HOOK_STOP = 5,
} lb_hook_kind;

typedef struct {
    size_t struct_size;
    lb_hook_kind kind;
    /* The guest address: the block's, the instruction's, or the pc that
     * made an access (0 where none did). */
    uint64_t pc;
    /* LB_HOOK_TRANSLATE: how far the block reaches and how many guest
     * instructions it holds. */
    uint64_t pc_end;
    uint64_t insns;
    /* LB_HOOK_MEM: where the access landed (after an alias or a bit-band
     * window), how many bytes, the value, and whether it was a write, a
     * device access, or one ladybug made for the guest (a peripheral's
     * DMA, a flash erase, data injection). */
    uint64_t addr;
    uint64_t len;
    uint64_t value;
    int is_write;
    int is_mmio;
    int is_host;
    /* LB_HOOK_EXCEPTION: 1 entry, 2 return, 3 reset; the exception
     * number; and where it came from and goes to. */
    int exc_kind;
    uint32_t exc_number;
    uint64_t from;
    uint64_t to;
    /* LB_HOOK_STOP: why the run ended. */
    const lb_stop *stop;
} lb_hook_event;

typedef void (*lb_hook_fn)(lb_machine *m, const lb_hook_event *event, void *user);

typedef struct {
    size_t struct_size;
    lb_hook_kind kind;
    lb_hook_fn func;
    void *user;
    /* LB_HOOK_INSN: the addresses to stop at. A hook with none is never
     * called (ask for every instruction with LB_HOOK_BLOCK and a step,
     * or list the pcs you want). */
    const uint64_t *pcs;
    size_t pc_count;
    /* LB_HOOK_MEM: the address range to watch, and which accesses. An
     * empty range (hi == lo) watches everything, which costs more. */
    uint64_t lo, hi;
    int reads;  /* default (0) means writes only */
    int writes;
} lb_hook_options;

/* Add a hook; `id` receives a handle for `lb_hook_remove`. Neither may be
 * called from inside a callback (LB_ERR_REENTRANT): adding or removing
 * rewires the engine and the address space, which is not safe while one of
 * their hooks is running. Add the hooks you may want and ignore the events
 * you do not, or change them between runs. Removing a memory hook gives
 * back the fast memory path, and removing an instruction hook lets its
 * blocks be optimised again. */
lb_status lb_hook_add(lb_machine *m, const lb_hook_options *opts, uint32_t *id);
lb_status lb_hook_remove(lb_machine *m, uint32_t id);

/* -- snapshots ------------------------------------------------------------ */

/* The whole machine to a file (docs/snapshot-format.md), and back. A
 * restore on a different machine file, image or plugin set is refused
 * unless `force`. */
lb_status lb_snapshot_save(lb_machine *m, const char *path);
lb_status lb_snapshot_load(lb_machine *m, const char *path, int force);

/* Snapshots kept in memory, each holding the pages written since the one
 * it was taken from: cheap to take and to return to. */
lb_status lb_snapshot_take(lb_machine *m, const char *name);
lb_status lb_snapshot_goto(lb_machine *m, const char *name);

/* -- tracing, coverage, scripts ------------------------------------------- */

/* One line per instruction to `path` (NULL: off). */
lb_status lb_trace_text(lb_machine *m, const char *path);
/* The binary trace (docs/trace-format.md) to `path` (NULL: off). */
lb_status lb_trace_binary(lb_machine *m, const char *path);
/* Record block coverage; written when the machine is closed or
 * `lb_coverage_write` is called. */
lb_status lb_coverage(lb_machine *m, const char *path);
lb_status lb_coverage_write(lb_machine *m);
/* Run a Lua analysis script (docs/instrumentation.md). */
lb_status lb_script(lb_machine *m, const char *path);

/* -- an agent's session (API version 2) ------------------------------------
 *
 * What `ladybug mcp` drives (docs/mcp.md), for any program: breakpoints
 * and watchpoints that stop a run where they say, console text to stop
 * at, console input given as the run goes, the peripheral report, and the
 * JSON objects of docs/json.md, written by the same code as `--json`.
 *
 * A JSON string handed out by an `lb_*_json` call is owned by ladybug and
 * valid until the next `lb_*_json` call on the same machine. */

/* Keep the last blocks entered from now on, for `recent_blocks` in
 * lb_stop_json (a block hook: runs get a little slower; it stays on). */
lb_status lb_history_enable(lb_machine *m);

/* Stop before the instruction at `pc` (LB_STOP_BREAKPOINT) -- except the
 * first instruction of a run, so a run resumed there gets past it. */
lb_status lb_breakpoint_add(lb_machine *m, uint64_t pc);
lb_status lb_breakpoint_remove(lb_machine *m, uint64_t pc);

/* Stop after the instruction that reads (`reads`) or writes (`writes`)
 * any byte of [addr, addr+len), where it was issued or where it landed
 * (LB_STOP_WATCHPOINT; `addr` in the stop is the address accessed). */
lb_status lb_watchpoint_add(lb_machine *m, uint64_t addr, uint64_t len, int reads, int writes,
                            uint32_t *id);
lb_status lb_watchpoint_remove(lb_machine *m, uint32_t id);

/* End runs at the block boundary after the console printed `text` (at
 * most 128 bytes; LB_STOP_OUTPUT). NULL or "" turns it off. */
lb_status lb_stop_on_output(lb_machine *m, const char *text);

/* Append bytes to what the console's receive side has still to deliver. */
lb_status lb_console_input(lb_machine *m, const void *bytes, size_t len);

/* The peripheral report (`emu --mmio-report`): every access outside RAM
 * and ROM from now on, grouped by device and register, with the patterns
 * (polls, read-backs) of docs/json.md. `svd_path` may be NULL. */
lb_status lb_report_enable(lb_machine *m, const char *svd_path);
/* Make the next runs stop after an access no model owns
 * (LB_STOP_UNMODELLED), or not; with `new_only`, only at an address no
 * run has stopped at before. */
lb_status lb_report_stop_on_unmodelled(lb_machine *m, int on, int new_only);
/* The report so far: a `ladybug.mmio-report/1` object. */
lb_status lb_report_json(lb_machine *m, const char **json);

/* The last run as a `ladybug.emu/1` object (`console` empty: the caller
 * has it). */
lb_status lb_stop_json(lb_machine *m, const char **json);
/* `n` instructions from `addr`: `ladybug.disas/1` JSON lines. */
lb_status lb_disas_json(lb_machine *m, uint64_t addr, uint32_t n, const char **json);
/* The symbol `addr` is in, as "name" or "name+0x1c" (LB_ERR_ARG: none).
 * Valid until the next call. */
lb_status lb_symbol_at(lb_machine *m, uint64_t addr, const char **name);
/* The symbols whose names contain `filter` (any case; NULL: all), at most
 * `max` (0: all), by address: [{"name", "addr", "size"}, ...]. */
lb_status lb_symbols_json(lb_machine *m, const char *filter, size_t max, const char **json);

/* -- reverse execution (API version 3) -------------------------------------
 *
 * A timeline, as the debugger keeps one (docs/debugger.md): a keyframe
 * every `keyframe_every` instructions and a log of every store, from
 * `lb_timeline_enable` on. With it the machine can be put back at any
 * instruction it ran since, and asked who last wrote a byte or changed a
 * register. Runs past the furthest instruction reached keyframe as they
 * go; a replay is quiet (console, log, report, watchpoints, breakpoints,
 * the output watch and unmodelled stops are off while it runs; hooks added
 * with lb_hook_add and Lua scripts do see it). Registers, memory or
 * console input changed by hand drop the timeline's future and keyframe
 * there; a snapshot restore or a reset starts it again. The store log
 * hook takes the fast memory path away, so runs are slower while it is
 * on. */

/* Start (0: a keyframe every 1,000,000 instructions); again while on sets
 * a new interval. */
lb_status lb_timeline_enable(lb_machine *m, uint64_t keyframe_every);
lb_status lb_timeline_disable(lb_machine *m);
/* Put the machine at instruction count `n` (lb_retired's count) of the
 * timeline: between its start and the furthest instruction run.
 * LB_ERR_REFUSED outside that. */
lb_status lb_timeline_seek(lb_machine *m, uint64_t n);
/* `ladybug.timeline/1`: start, now, frontier, keyframes, stores. */
lb_status lb_timeline_json(lb_machine *m, const char **json);
/* The last `count` stores at or before now that touched [addr, addr+len),
 * newest first (`ladybug.last-write/1`, docs/json.md). */
lb_status lb_last_write_json(lb_machine *m, uint64_t addr, uint64_t len, uint32_t count, const char **json);
/* The last instruction, at most `max_back` (0: 10,000,000) instructions
 * back, that changed register `name` (`ladybug.last-change/1`). The
 * machine stays where it is. */
lb_status lb_reg_last_change_json(lb_machine *m, const char *name, uint64_t max_back, const char **json);

/* -- data-flow queries (API version 3) ---------------------------------------
 *
 * Where does an input reach, and what decides a branch (docs/json.md,
 * `ladybug.dataflow/1`): taint tracking with a label per source, from
 * lb_dataflow_begin until lb_dataflow_end. `spec_json`:
 *   {"sources": ["console", "fuzz", "devices", "mmio:0x40011004+4",
 *                "mem:0x20000000+64:bytes"],
 *    "branches": ["0x08000400"]}
 * NULL, or no sources: console, fuzz and every device read. Runs while a
 * query is on use the interpreter's exact form: several times slower. */
lb_status lb_dataflow_begin(lb_machine *m, const char *spec_json);
lb_status lb_dataflow_json(lb_machine *m, const char **json);
lb_status lb_dataflow_end(lb_machine *m);

/* -- concolic queries (API version 4) ----------------------------------------
 *
 * Which input takes a branch the other way, or reaches an address
 * (docs/json.md, `ladybug.solve/1`; PLAN.md M33 FT-13): from where the
 * machine is, a run with the sources symbolic, then the query (`flip`) or
 * the generational search (`target`), every answer replayed. `spec_json`:
 *   {"dir": "/tmp/q", "sources": ["fuzz"], "flip": "0x800#2",
 *    "max_insns": 1000000, "timeout_ms": 10000, "solver": "none"}
 *   {"dir": "/tmp/q", "target": "0x900", "max_queries": 1000, "loop_bound": 8}
 * `dir` (required) gets the queries, the answers and solve.json; `solver`
 * a command (z3 answers in one process) or "none" (the in-tree
 * enumeration), by default $LADYBUG_SMT, else z3, bitwuzla or cvc5 on the
 * PATH. `sources` also takes "fuzz:STREAM" (a typed input's named
 * stream; "fuzz:*" every one). `"mmio": true` (`emu --sym-mmio`): the
 * unmodelled peripheral reads are modelled first, from what the code
 * after each read tests (the report's `mmio`). The models are the
 * query's: they go when it returns, and the machine's later runs read as
 * they did before (an answer reaches its target under those models). It
 * needs a machine whose "unmapped" is "fuzz". lb_snapshot_goto brings
 * back the fuzz input its snapshot was taken with. The runs are quiet. The machine is left where the last run
 * stopped -- at the target, if reached, with the reaching input as its
 * fuzz input. Refused while a data-flow query or a timeline is on. */
lb_status lb_solve(lb_machine *m, const char *spec_json, const char **json);

#ifdef __cplusplus
}
#endif

#endif /* LADYBUG_H */
