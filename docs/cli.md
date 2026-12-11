# Command-line options

Every option `emu`, `fuzz`, `disas` and `run` accept, one line each, with
the document that says more. `ladybug --help` and `ladybug fuzz --help`
give the same options with their usage lines. Both come from one table per
command in `src/frontend/cli.zig` (the parser, the help); a unit test
there checks that every option it parses is in the help and on this page.

The other commands (`scaffold`, `inspect`, `identify`, `triage`, `diff`,
`bdiff`, `ci`, `model`, `hwtrace`, `kvmcheck`) take few options and say
them in their own `--help` and documents.

## emu

`ladybug emu -M MACHINE [options] IMAGE` runs firmware on a machine file
(docs/machine-file.md). Exit statuses and `--json`: docs/json.md.

| Option | What it does |
|---|---|
| `-M`, `--machine FILE` | the machine description (required) |
| `--plugin FILE` | load a peripheral plugin, Lua or a shared object; repeatable (docs/plugins.md) |
| `-t`, `--trace` | one line per instruction on stderr (docs/trace-format.md) |
| `--trace-out FILE` | the binary trace (docs/trace-format.md) |
| `--snapshot-at WHEN`, `--snapshot-out FILE` | write a snapshot at `insn=N`, `pc=ADDR`, `stop` or `output=TEXT` and end the run (docs/snapshot-format.md) |
| `--crash-output TEXT`, `--end-output TEXT` | stop as a crash (exit 1), or cleanly, when the console prints TEXT |
| `--restore FILE`, `--force` | continue from a snapshot; `--force` even when the machine, image or plugins differ |
| `--from-kvm FILE` | x86: start from a KVM snapshot (`run --snapshot`, `kvmcheck --snapshot-out`) |
| `-i`, `--debug` | the debugger before the first instruction (docs/debugger.md) |
| `-b`, `--break ADDR` | the debugger at ADDR; repeatable |
| `--gdb [HOST:]PORT` | serve GDB's remote protocol (docs/debugger.md) |
| `--keyframe-every N` | instructions between reverse-execution keyframes |
| `--script FILE.lua` | an analysis script; repeatable (docs/instrumentation.md) |
| `--mmio-log FILE`, `--mmio-log-range LO-HI` | device accesses as hw-trace lines, optionally only some addresses (docs/hw-trace.md) |
| `--hle LIB[:FN,...]` | replace functions with high-level handlers (docs/hle.md) |
| `--coverage FILE` | block coverage in drcov format |
| `--profile` | where the instructions went, by function |
| `--max-insns N` | stop after N instructions (0: no limit) |
| `-d op,op_opt` | each block's IR as lifted and as optimised (docs/ir.md) |
| `--no-opt`, `--opt-promote`, `--opt-after N` | the optimiser off; keeping globals in locals; the run on which a block is optimised (docs/ir.md) |
| `--no-chain`, `--no-compact` | no block chaining; optimised blocks in the IR interpreter |
| `--jit`, `--no-jit`, `--jit-after N`, `--no-jit-chain`, `--jit-cache MIB` | machine code for hot blocks: on (the default) or off, after how many runs, without chaining, the cache's size (at most 2047 MiB) (docs/ir.md) |
| `--schedule NAME` | the machine file's `"schedule"` overridden (docs/machine-file.md): `threads` runs each core on its own host thread, faster and not exact. It takes only the options listed there (docs/machine-file.md, `threads`); any other ends the run before it starts, exit 3: `ladybug: OPTION is not available with "schedule": "threads" (not exact)` |
| `--no-trace-opt`, `--trace-warmup N` | no superblock traces; block runs before the first is built |
| `--engine-stats` | blocks, translations, traces and the JIT at the stop |
| `--no-fast-mem` | every guest access through the address space |
| `--defer`, `--no-defer`, `--defer-after N`, `--no-exit-live` | deferred writes at stop points (off by default), when a block is re-optimised with them, and every exit writing every global (docs/ir.md) |
| `--state-hash`, `--state-dump` | at the stop, a hash of the CPU state and the count retired; the whole state as hex |
| `--input FILE` | bytes for the fuzz input stream |
| `--console-in FILE` | UART receive data (`-`: the terminal) |
| `--record-input FILE`, `--replay-input FILE` | log when each console byte reached the guest; replay such a log |
| `--mmio-models FILE`, `--mmio-models-out FILE` | per-site MMIO models to read, and where discovered ones go |
| `--deliver-faults` | deliver faults even when replaying an input |
| `--stop-on-reset` | stop at SYSRESETREQ instead of warm-resetting |
| `--start SPEC` | reach `entry`, `pc=ADDR` or `mmio=NAME` before feeding `--input` |
| `--semihosting` | BKPT 0xAB as semihosting |
| `--stop-on-fault` | stop at the first fault instead of delivering it |
| `--mmio-stats` | per-register MMIO statistics at the stop |
| `--triage` | on a crash, whether the input steered the fault (taint) |
| `--sanitize` | `fuzz --sanitize`'s checks on this run |
| `--vector-table ADDR` | override the machine file's vector table |
| `--base ADDR\|auto`, `--entry ADDR`, `--format F` | where a raw image goes (or found), where to start, the image's format |
| `--json` | stdout is one JSON object (docs/json.md) |
| `--mmio-report FILE`, `--svd FILE`, `--names FILE` | the peripheral report, an SVD naming its registers, identify/triage names (docs/json.md) |
| `--taint SPEC`, `--taint-branch ADDR`, `--dataflow FILE` | a data-flow query and its report (docs/json.md) |
| `--stop-on unmodelled` | stop (exit 4) at the first access nothing claims |
| `--sym SRC`, `--sym-flip ADDR[#N]`, `--solve DIR`, `--solver CMD\|none`, `--sym-timeout MS` (1 to 604800000) | a concolic run: SRC (`fuzz`, `fuzz:STREAM` or `fuzz:*` -- a typed input's named stream, as far as its device says which byte it hands over: busdev's sensor replies -- `console`, `mem:ADDR+LEN`) symbolic, the N-th run of the branch at ADDR flipped by a solver, the answer replayed; `DIR/solve.json` (docs/json.md), exit 5 when not answered, exit 6 when an answer cannot be trusted (a solver's answer that fails ladybug's check, an answer whose replay misses: named on stderr); `fuzz` needs a machine with `"unmapped": "fuzz"` (else exit 2) |
| `--sym-target ADDR[,ADDR...]`, `--sym-loop-bound K` (default 8), `--sym-max-queries N` (default 1000) | instead of `--sym-flip`: search (SAGE's generational way) for an input that reaches ADDR (a number or SYMBOL[+OFF]; a list: its addresses run in that order, the last the target), each answer run and replayed, a branch's runs past K in one visit of its loop not flipped, at most N queries; the reaching input in `DIR/target-input.bin` (a `mem` source's in `solve.json`), exit 5 when none does, exit 6 as `--sym-flip`'s, whether reached or not |
| `--sym-mmio` (with `--solve DIR`; `--sym fuzz` implied) | peripheral reads as a symbolic source: before the flip or search, the seed is run in rounds, and each read site whose model is still `fuzz` gets the model the code after its reads tests (a wait's `set` of its exit value first, the constants a value is compared with, a `bitextract` or `masked` of the bits tested), marked `"by": "sym"`; written with `--mmio-models-out FILE` (an answer replays alone with `--mmio-models FILE`); `solve.json`'s `mmio` (docs/json.md) |

## fuzz

`ladybug fuzz -M MACHINE (--corpus DIR --out DIR | --afl) [options]
IMAGE [@@]` (docs/json.md has `--json`'s object).

| Option | What it does |
|---|---|
| `--corpus DIR`, `--out DIR` | standalone: the seeds, and where finds and crashes go |
| `--afl` | an AFL++ forkserver (the testcase is `@@`) |
| `--no-trace-opt` | accepted; a campaign has no superblock traces anyway |
| `-M`, `--machine FILE`, `--plugin FILE` | as `emu` |
| `--start SPEC` | snapshot at `entry`, `pc=ADDR`, `mmio=NAME` or `snapshot:FILE` |
| `--max-insns N` | instructions per input before a hang |
| `--iters N`, `--seed N`, `--stop-on-crash` | standalone: how many execs, the mutator's seed, end at the first crash |
| `--map-size N` | the coverage map's size |
| `--mmio-models FILE`, `--mmio-models-out FILE` | per-site MMIO models, and where discoveries go |
| `--deliver-faults` | run fault handlers instead of stopping |
| `--console-input` | the input is console receive data, not the fuzz stream (replay with `emu --console-in`) |
| `--crash-output TEXT`, `--end-output TEXT` | console markers: a crash, or the end of an exec |
| `--semihosting` | BKPT 0xAB as semihosting |
| `--cmplog`, `--sanitize`, `--triage` | input-to-state mutation; heap, stack and code checks; crash deduplication and minimisation |
| `--solve-stalled N`, `--solve-queries Q` (64), `--solver CMD`, `--sym-timeout MS` | standalone: after N execs in a row without new coverage, the queue entries not yet done are taken, the newest first: each is run with the symbolic tracker (the fuzzer's own exec, from its snapshot) and the branches on its path are solved the other way, entry after entry until the hand-off has asked Q queries (the rest of a path at the entry's next turn) or none is left; each answer is the entry with the answer's bytes put in, run at once -- its replay: an answer that does not take its branch the other way is said on stderr and counted `sat_missed` -- and joins the queue if it reaches new coverage, expanded in its turn from past the branch it flipped. Every run of a hand-off is an exec of `--iters`. Sources: the input on `"unmapped": "fuzz"`, the console with `--console-input`, a typed input's streams (an answer rewrites bytes of its own record only). The solver is the in-tree enumeration (queries over at most 16 bits; wider: `no_solver`) unless `--solver CMD` names one (`z3`): the PATH and `$LADYBUG_SMT` are not looked at, so the same seed and options give the same campaign wherever it runs; with `--solver`, as far as no query times out (`flips.timeout` 0); a `--solver` command that is not there is refused before the campaign (exit 2), and its query files are `OUT/solve/query-N.smt2`, numbered through the campaign. Refused with `--afl`; the other three are refused without `--solve-stalled` |
| `--json` | the result as one JSON object |

## disas

`ladybug disas [--arch ARCH] [--base ADDR] [--stride N] [--json] [--no-labels] FILE`.

| Option | What it does |
|---|---|
| `--arch ARCH` | the instruction set (`ladybug --help` lists them; default armv7m) |
| `--base ADDR` | the address of a flat file's first byte |
| `--stride N` | x86: one instruction at the start of each N-byte slot |
| `--json` | JSON lines, one per instruction (docs/json.md) |
| `--no-labels` | leave out an ELF's symbols |

An ELF's symbols are labels, as objdump writes them: a line
`08000188 <main>:` (after a blank one) before the first instruction at or
past the symbol's address -- a Thumb symbol's low bit aside, the
assembler's `$t`/`$d`/`.L` symbols left out (PLAN.md M32 RE-4) -- so
`grep -A20 '<uart_poll_out>:'` finds a function. Instruction lines are as
before; a label line never has an instruction line's `ADDR:` form. With
`--json` each instruction's object has the symbol that starts there as
its `label`.

## run

`ladybug run [options] IMAGE` boots an x86 image under KVM.

| Option | What it does |
|---|---|
| `-m`, `--memory SIZE` | guest RAM (default 64M) |
| `--mode MODE` | real, protected or long (the default) |
| `--load ADDR`, `--entry ADDR`, `--stack ADDR` | where a flat image goes, where to start, the stack pointer |
| `--gdt-addr ADDR`, `--pt-base ADDR`, `--identity-map SZ` | where the GDT and the page tables are built, and how much is identity mapped |
| `--max-exits N` | stop after N VM exits |
| `--dump-regs` | registers when the guest stops |
| `-q`, `--quiet` | only what the guest prints |
| `-t`, `--trace`, `--trace-regs`, `--max-steps N` | a line per instruction, the registers that changed, a step limit |
| `-b`, `--break ADDR` | a software breakpoint; repeatable |
| `-w`, `--watch SPEC` | a hardware watchpoint `ADDR[:x\|w\|rw[:LEN]]`; four at most |
| `-i`, `--interactive` | the debugger before the first instruction |
| `--snapshot FILE`, `--restore FILE` | a snapshot when the guest stops; start from one |
| `--no-serial`, `--pio-trace`, `--mmio-trace` | no 16550A at 0x3f8; log port I/O; log MMIO |
| `--mmio SPEC` | an MMIO region `BASE:LEN[:zero\|ram\|fixed=VALUE[:NAME]]`; repeatable |
