# Machine-readable output

`--json` makes a ladybug command's result one JSON object (or JSON lines,
for a listing) instead of text, for a program -- an agent, a harness, a
CI script -- to read without parsing prose (PLAN.md M27 AG-1). The text
output is the default and does not change.

| Command | `--json` gives | Schema |
|---|---|---|
| `emu ... --json` | one object at the end of the run | `ladybug.emu/1` |
| `emu ... --mmio-report FILE` | the peripheral report, written to FILE | `ladybug.mmio-report/1` |
| `inspect FILE --json` | one object | `ladybug.inspect/1` |
| `disas ... --json` | one object per instruction, a line each | `ladybug.disas/1` |
| `fuzz ... --json` (standalone) | one object when the campaign ends | `ladybug.fuzz/1` |
| `info --json` | one object | `ladybug.info/1` |
| `scaffold ...` | one object describing what it wrote | `ladybug.scaffold/1` |

## Conventions

- Every top-level object has `"schema": "ladybug.<what>/<N>"`. N changes
  only when a field changes meaning or is removed; a new field is not a
  new version, so ignore fields you do not know.
- Addresses, register values, instruction words and anything else that is
  a machine word are **strings** of lower-case hex with a `0x` prefix and at
  least 8 digits (`"0x08000104"`): a JSON number is a double and cannot
  hold every 64-bit address. Counts (instructions, reads, execs) are JSON
  integers.
- `"symbol"` is the ELF symbol an address falls in, as `name` or
  `name+0x1c`, or `null` (no symbols, or none covers it). On the M profile
  the Thumb bit is ignored.
- A field that does not apply is absent, unless this document says it is
  `null`.
- Under `emu --json` stdout carries only the JSON object; the guest's
  console is inside it (`console`). stderr is unchanged (diagnostics,
  `unmapped ...` lines, the `stop:` line), and an analysis script's
  `print` goes there too.

## Exit codes

The same with and without `--json`; stable.

| Code | Meaning |
|---|---|
| 0 | The run stopped cleanly: the budget (`--max-insns`), a halt, wfi, a breakpoint, an `--end-output` marker. `fuzz`: no crash saved. |
| 1 | The guest faulted, or printed a `--crash-output` marker: to a fuzzer, a crash. `fuzz`: a crash was saved. `inspect`/`disas`: the file could not be read or parsed. |
| 2 | The command line was wrong. |
| 3 | ladybug could not set up or run the machine: a bad machine file, a plugin that would not load or raised an error (`plugin_error`), an image that does not fit, an internal error. Never the guest's doing. |
| 4 | `emu --stop-on unmodelled`: the run stopped at the first access that no device or memory region claims. |

When `emu --json` ends before it has a stop to report (exit 2 or 3 at
setup), stdout is still one object:

```json
{"schema":"ladybug.emu/1","exit_code":3,"error":"cannot load 'fw.elf': FileNotFound"}
```

`error` is the text output's last `ladybug:` line (without the prefix),
else stderr's last line; `null` when the run reached its stop.

## `ladybug.emu/1`

```json
{
  "schema": "ladybug.emu/1",
  "exit_code": 4,
  "image": "PLC.elf",
  "machine": "plc.json",
  "arch": "arm-m",
  "cpu": "cortex-m4",
  "retired": 2341,
  "stop": { "kind": "unmodelled", "fault": false, "pc": "0x0800359a",
            "symbol": "SystemInit+0x2", "access": "read",
            "address": "0x40023800", "size": 4,
            "text": "unmodelled read 4 bytes at 0x40023800 at pc=0x0800359a" },
  "console": "",
  "disassembly": ["0800359a:  681a       ldr r2, [r3]", "..."],
  "backtrace": [ {"pc": "0x0800359c", "symbol": "SystemInit+0x4"},
                 {"pc": "0x08000d47", "symbol": "LoopFillZerobss+0xa"} ],
  "recent_blocks": [ {"pc": "0x08000d40", "symbol": "LoopFillZerobss+0x3"}, "..." ],
  "registers": { "r0": "0x00000000", "...": "...", "r15": "0x0800359c" },
  "mmio_report": null,
  "snapshot": null,
  "error": null
}
```

| Field | |
|---|---|
| `exit_code` | What the process exits with (above). |
| `image`, `machine` | As given (the image as a snapshot recorded it, for `--restore`). |
| `arch`, `cpu` | The frontend (`arm-m`, `arm-a`, `arm-a64`, `mips32`, `riscv32`, `riscv64`, `xtensa_*`, `x86`) and the machine file's `cpu`. |
| `retired` | Instructions retired at the stop (all cores). |
| `stop` | Why it stopped (below). |
| `console` | What the guest printed (UART, semihosting), the first 1 MiB. |
| `console_dropped` | Bytes printed beyond that, if any. |
| `disassembly` | Up to four instructions from the stop's `pc`, in the core's current instruction set, as `disas` prints them. Empty when nothing is mapped there. |
| `backtrace` | `{pc, symbol}` frames, innermost first: the core's pc now, then the link register (`r14`, `x30`, `r31`, `ra`) -- or, on the M profile in a handler (LR holds an EXC_RETURN value), the interrupted code's pc and lr from the exception frame. x86 and Xtensa give the pc alone. One level only: there is no unwinder. |
| `recent_blocks` | The last 16 blocks entered, oldest first, as `{pc, symbol}`: how the run got to the stop. |
| `registers` | Every register of the trace schema (docs/trace-format.md's names) up to 8 bytes wide. |
| `mmio_report` | The `--mmio-report` path, or `null`. |
| `snapshot` | The `--snapshot-out` path, or `null`. |

### The stop

Every stop has `kind`, `fault` (did it end in a way that points at a bug),
`pc` and `symbol` (the instruction it names, or the core's pc for a stop
that names none) and `text` (what the text output's `stop:` line says).
The rest depends on the kind:

| `kind` | Means | Further fields |
|---|---|---|
| `budget` | `--max-insns` ran out | |
| `unmapped_fetch` | executed an address where nothing is mapped | `address`, `access: "fetch"` |
| `unmapped_read`, `unmapped_write` | a load or store hit nothing, under `"unmapped": "fault"` (or `--stop-on-fault`) | `access`, `address`, `error: "Unmapped"` |
| `mem_fault` | any other failed access: a write to ROM, a bus error, an MMU fault | `access` (`read`/`write`/`fetch`), `address`, `error` (`ReadOnly`, `BusError`, `Straddle`, `Unaligned`, `Translation`, `PluginError`, `InputExhausted`) |
| `undefined_instruction` | an encoding the core does not implement | `insn` |
| `lifter_error` | ladybug produced IR that does not verify (a ladybug bug) | |
| `wfi` | waiting for an interrupt nothing can deliver | |
| `halt` | the guest asked to stop: a semihosting exit, a branch to itself with no interrupt that could leave it | |
| `breakpoint` | a breakpoint instruction | `imm` |
| `invalid_state` | an interworking branch to an address the core cannot run (ARMv7-M to ARM state) | `target` |
| `security_fault` | ARMv8-M SecureFault | `sfsr`, `address` (SFAR, if valid) |
| `reset_request` | the guest asked for a system reset (with `--stop-on-reset`) | |
| `requested` | `--snapshot-at pc=` (or another host request) stopped it at a block boundary | |
| `fault_loop` | a fault handler spinning with nothing pending (stuck in HardFault) | |
| `lockup` | a fault while handling a fault | |
| `input_exhausted` | the fuzz input ran out (`--input`) | |
| `reset_loop` | the guest reset itself too many times | |
| `plugin_error` | a peripheral script raised an error (exit 3) | `message` |
| `unmodelled` | `--stop-on unmodelled`: the first access nothing claims. `pc` is the instruction that made it | `access`, `address`, `size`, `value` (writes) |
| `crash_output`, `end_output`, `snapshot_output` | a console marker ended the run (`--crash-output`, `--end-output`, `--snapshot-at output=`) | `marker` (the text) |

`fault` is true for `unmapped_*`, `mem_fault`, `undefined_instruction`,
`lifter_error`, `invalid_state`, `security_fault`, `fault_loop`, `lockup`
and `crash_output`.

## `ladybug.mmio-report/1`

`emu --mmio-report FILE` records every access the guest makes outside RAM
and ROM -- to a device the machine file maps, or to nothing -- and writes
this object to FILE when the run ends (a few lines summarising it go to
stderr). `--svd FILE` adds names from a CMSIS-SVD description. The report
is for deciding what to model next (the rehosting loop in
.claude/skills/rehost/SKILL.md).

```json
{
  "schema": "ladybug.mmio-report/1",
  "image": "PLC.elf", "machine": "plc.json", "svd": "STM32F429.svd",
  "retired": 2000000,
  "inference": true,
  "unmodelled_stop": null,
  "patterns": [
    { "kind": "poll", "address": "0x40007004", "register": "PWR.CSR",
      "pc": "0x08001fa2", "symbol": "HAL_PWREx_EnableOverDrive+0x2a",
      "mask": "0x00010000", "seen": "0x00000000", "stuck": true,
      "reads": 34646, "max_run": 34646,
      "summary": "waits at pc 0x08001fa2 (HAL_PWREx_EnableOverDrive+0x2a) for bit 16 of PWR.CSR [ODRDY] to be set; read 0x0 34646 times in a row, still waiting at the stop" },
    { "kind": "read_back", "address": "0x40023808", "register": "RCC.CFGR",
      "reads_after_write": 2, "matched": 2, "summary": "..." },
    { "kind": "read_once", "address": "0x50000010", "register": null,
      "pc": "0x00000300", "value": "0x00000000", "summary": "..." }
  ],
  "windows": [
    { "name": null, "modelled": false, "base": "0x40007000", "size": "0x00000400",
      "svd_peripheral": "PWR", "reads": 34648, "writes": 2,
      "registers": [
        { "address": "0x40007004", "offset": "0x00000004", "name": "CSR",
          "width": 4, "reads": 34646, "writes": 0,
          "values_read": ["0x00000000"], "values_written": [],
          "reset": "0x00000000",
          "suggest": { "model": "ro", "value": "0x00010000",
                       "set_bits": "0x00010000", "clear_bits": "0x00000000",
                       "why": "polled: hold the bits it waits for" },
          "sites": [ { "pc": "0x08001fa2", "symbol": "...", "reads": 34646, "writes": 0,
                       "inferred": { "model": "bitextract", "bits": 1, "shift": 16 } } ] }
      ] }
  ]
}
```

| Field | |
|---|---|
| `inference` | Whether M10f's IR inference ran for the report's read sites. It does under `"unmapped": "log"` and `"fault"`, and under `"fuzz"` with `--mmio-models` (sharing that registry); not under `"fuzz"` without models, where it would change what reads return. |
| `unmodelled_stop` | With `--stop-on unmodelled`, the access that stopped the run (`pc`, `symbol`, `access`, `address`, `size`), else `null`. |
| `patterns` | What the accesses say, most useful first: stuck polls, then polls the firmware left, then read-backs and read-once registers. `summary` is a sentence for a reader. |
| `windows` | By base address. A *modelled* window is a machine-file device (`name` is its name). An unmodelled one is the SVD peripheral the address falls in, or else its 4 KiB page (`name` null). |
| `registers` | By address. `address` is where the accesses land (a bit-band or alias access counts against the word it changes; `aliased` counts them, and their values are not kept). `values_read`/`values_written`: up to 8 distinct values each, `values_*_more: true` when there were more. `name` and `reset` come from the SVD. |
| `sites` | The 8 busiest `(pc, register)` pairs, with `more_sites` counting the rest; `inferred` is M10f's model for a read site (`bitextract` `bits`/`shift`, `masked` `mask`, `set` `values`, `constant` `value`, `passthrough`), when inference found one. |

Pattern kinds:

- `poll`: one pc read one register at least 8 times in a row with no other
  device access between. `mask` is the bits it tests: from the inferred
  model, or, if the loop was left, the bits that changed (`null` if
  neither). `seen` is the value it kept reading. `stuck` is true when the
  run stopped inside the loop. `left_with` is the value that ended it.
  When the loop compares the whole value with constants (an inferred
  `set`), `want` is a value that leaves it; when nothing was inferred at
  all, `want` is a guess (anything but `seen`) and `guess` is true. A
  site whose value kept changing (more than two distinct values) with
  nothing inferred is not a poll (a counter, a random number register).
- `read_back`: a register read after it was written. `matched` of
  `reads_after_write` returned the value last written: all of them means
  plain storage works; fewer means a status or read-only register.
- `read_once`: a register read exactly once and never written: an ID,
  calibration or reset-cause register read at init.

`suggest` is what `ladybug scaffold` turns into a model: `model` `rw`
(storage) or `ro` (a fixed value), `value` the value to read (the SVD's
reset value, else the first value read, with `set_bits` set and
`clear_bits` cleared -- the bits a poll waits for), and `why`. Every
suggestion is a guess from one run.

## `ladybug.inspect/1`

```json
{"schema":"ladybug.inspect/1","path":"PLC.elf","format":"ELF32","bytes":779696,"header":[],
 "exit_code":0,"segments":[{"addr":"0x08000000","size":24592,"zeroed":0,"perms":"rwx"}],
 "entry":"0x08000d19","symbols":1094,"elf_arch":"arm"}
```

A raw image has `"segments": []` and `base_finder`: `method`, `machine`
(the `--machine` path or `null`), `targets`, `pointers`, `candidates`
(`[{base, score}]`, best first), `base` (`null` without a clear winner)
and `why`. `header` is the text output's header lines (uImage, FIT,
Android). `elf_arch` is the ELF's architecture (`arm`, `aarch64`, `mips`,
`mipsel`, `riscv32`, `riscv64`, `xtensa`, `x86`) or `null`.

## `ladybug.disas/1`

One object per line, one per instruction:

```json
{"schema":"ladybug.disas/1","addr":"0x0800359c","bytes":"f042 0201","text":"orr r2, r2, #0x1"}
```

`bytes` is the encoding as the listing shows it (halfwords for Thumb,
bytes for x86).

## `ladybug.fuzz/1`

```json
{"schema":"ladybug.fuzz/1","exit_code":1,"execs":2060,"edges":32,"queue_finds":18,
 "crashes_saved":1,"crashing_execs":1,"out":"fzo","crash_dir":"fzo/crashes",
 "first_crash":{"exec":2060,"retired":479,
   "stop":{"kind":"unmapped_fetch","fault":true,"pc":"0x00000000","symbol":null,
           "address":"0x00000000","access":"fetch","text":"unmapped-fetch 0x00000000"}}}
```

The `done:` and `first crash:` lines' facts. Saved crash inputs are
`crash_dir/id-000001`, ...; `first_crash` is `null` without a crash.
`--afl` mode has no JSON (AFL++ owns the output).

## `ladybug.info/1`

`version`, `kvm_api_version`, `max_vcpus`, `max_memslots`, and
`capabilities` (booleans). Without KVM: `exit_code` 1 and `error`.

## `ladybug.scaffold/1`

What `ladybug scaffold` wrote and why; see [scaffold](#scaffold) below.

```json
{"schema":"ladybug.scaffold/1","exit_code":0,"out":"board","machine":"board/machine.json",
 "arch":"armv7m","cpu":"cortex-m4","flash":{"base":"0x08000000","size":"0x00008000"},
 "ram":{"base":"0x20000000","size":"0x00040000"},"vector_table":"0x08000000",
 "plugins":[{"file":"board/rcc.lua","peripheral":"RCC","base":"0x40023800","registers":5}],
 "notes":["..."]}
```

### scaffold

`notes` are the guesses scaffold made that a person (or agent) should
check: where a base or a size came from, a peripheral with no SVD name.
