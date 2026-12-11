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
| `unpack FILE -o DIR --json` | the tree of what was found and written | `ladybug.unpack/1` |
| `disas ... --json` | one object per instruction, a line each | `ladybug.disas/1` |
| `fuzz ... --json` (standalone) | one object when the campaign ends | `ladybug.fuzz/1` |
| `info --json` | one object | `ladybug.info/1` |
| `scaffold ...` | one object describing what it wrote | `ladybug.scaffold/1` |
| `diff ...` | the first divergence from a reference (docs/mcp.md) | `ladybug.diff/1` |
| `mcp` (MCP tools) | a run, the report, a diff: the objects here; a session's state | `ladybug.session/1` |
| `identify IMAGE --json` | the library functions named by signature | `ladybug.identify/1` |
| `triage IMAGE --json` | what the image is, and its static device map | `ladybug.triage/1` |
| `bdiff -M M OLD NEW` | where two versions' behaviour parts (docs/bdiff.md) | `ladybug.bdiff/1` |
| `ci [--base OLD]` | a firmware project's checks and bdiff against its base (docs/ci.md); written to `--out`/result.json, stdout with `--json` | `ladybug.ci/1` |
| `link FILE --json` | a linked set's run: the set time, each member's `ladybug.emu/1`, each link's counts (docs/link.md) | `ladybug.link/1` |
| `model --from-log REC --json` | a draft model drafted from a recording (docs/hw-trace.md) | `ladybug.model-draft/1` |
| C API `lb_stop_json` | the last run (`console` empty) | `ladybug.emu/1` |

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
| 1 | The guest faulted, or printed a `--crash-output` marker: to a fuzzer, a crash. `fuzz`: a crash was saved. `inspect`/`disas`: the file could not be read or parsed. `unpack`: nothing was found, or the file could not be read. |
| 2 | The command line was wrong. |
| 3 | ladybug could not set up or run the machine: a bad machine file, a plugin that would not load or raised an error (`plugin_error`), an image that does not fit, an internal error. Never the guest's doing. |
| 4 | `emu --stop-on unmodelled`: the run stopped at the first access that no device or memory region claims. |
| 5 | `emu --sym-flip`: the query was not answered `sat`, or its answer's replay did not take the branch the other way; `emu --sym-target`: no input reached the target (`ladybug.solve/1`). |
| 6 | `emu --sym-flip`/`--sym-target`: an answer cannot be trusted -- a solver's answer failed ladybug's own check (`failed`), or a `sat` answer's replay did not take the branch the other way (`sound` false in `ladybug.solve/1`). A bug, the solver's or ladybug's; over 0 and 5, whatever else was found. |

When `emu --json` ends before it has a stop to report (exit 2 or 3 at
setup), stdout is still one object:

```json
{"schema":"ladybug.emu/1","exit_code":3,"error":"cannot load 'fw.elf': FileNotFound"}
```

A guest that stops in its reset (a Cortex-M reset vector without the
Thumb bit is `invalid_state` before the first instruction) has a stop:
the run's whole object below, `retired` 0, and `--mmio-report`,
`--coverage` and `--trace-out` are written as at any other stop. The
setup after the boot still runs, so, as after any early stop, an option
that cannot be met then (a missing `--hle` script, a `--snapshot-at`
point never reached) ends the run with its own error instead.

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
| `arch`, `cpu` | The frontend (`arm-m`, `arm-a`, `arm-a64`, `mips32`, `riscv32`, `riscv64`, `xtensa_*`, `x86`) and the machine file's `cpu`, by the core's own name (`"cortex-m4f"` and `"nRF52840"` are `"cortex-m4"`: docs/machine-file.md, CPU models). |
| `retired` | Instructions retired at the stop (all cores). |
| `exact`, `schedule` | Only on a run that is not exact: `false` and `"threads"`, each core on its own host thread (docs/machine-file.md). Absent: the run is QEMU's schedule. Such a run takes few options; one it refuses is exit 3, before the run, with no object (docs/machine-file.md, `threads`). |
| `stop` | Why it stopped (below). |
| `console` | What the guest printed (UART, semihosting), the first 1 MiB. |
| `console_dropped` | Bytes printed beyond that, if any. |
| `disassembly` | Up to four instructions from the stop's `pc`, in the core's current instruction set, as `disas` prints them. Empty when nothing is mapped there. |
| `backtrace` | `{pc, symbol}` frames, innermost first: the core's pc now, then the link register (`r14`, `x30`, `r31`, `ra`) -- or, on the M profile in a handler (LR holds an EXC_RETURN value), the interrupted code's pc and lr from the exception frame. x86 and Xtensa give the pc alone. One level only: there is no unwinder. |
| `recent_blocks` | The last 16 blocks entered, oldest first, as `{pc, symbol}`: how the run got to the stop. |
| `registers` | Every register of the trace schema (docs/trace-format.md's names) up to 8 bytes wide. |
| `mmio_report` | The `--mmio-report` path, or `null`. |
| `snapshot` | The `--snapshot-out` path, or `null`. |
| `hle` | Only when functions are replaced by high-level handlers (docs/hle.md): one `{function, address, library, handler, calls}` per function, `calls` the calls its handler replaced, and `passed` (when nonzero) the calls it let the body run. |
| `net` | Only when a peripheral has an Ethernet port (`"net"`, docs/devices.md): one `{peripheral, backend, tx_frames, tx_bytes, rx_frames, rx_bytes}` per port, `backend` `pcap`, `socket`, `tap`, `fuzz` or `none`. |
| `usb` | Only when a peripheral has a USB port (`"usb"`, docs/devices.md): one object per port -- `peripheral`; `backend` (`usbip`, `fuzz` or `none`); `urbs` (given to the model, the port's own descriptor reads included), `setups`, `in_bytes`, `out_bytes`; `stalls` (URBs ended -EPIPE), `errors` (other non-zero statuses), `resets`, `unlinks` (USBIP_CMD_UNLINKs), `timeouts`, `imports` (OP_REQ_IMPORTs answered); `vid`, `pid` (from the last device descriptor the firmware returned) and `configuration` (the last SET_CONFIGURATION that completed), each `null` until seen. |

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
| `pc_breakpoint` | a host breakpoint: the MCP `breakpoint` tool, `run`'s `until_pc`, the C API's `lb_breakpoint_add`. `pc` is the instruction it stopped before | |
| `watchpoint` | a watchpoint (MCP `watchpoint`, `lb_watchpoint_add`): `pc` is the instruction that made the access, which has completed | `access`, `address`, `size`, `value` |

`fault` is true for `unmapped_*`, `mem_fault`, `undefined_instruction`,
`lifter_error`, `invalid_state`, `security_fault`, `fault_loop`, `lockup`
and `crash_output`.

### In an MCP session

`ladybug mcp`'s `run` and `step` return this object (through the C API's
`lb_stop_json`, the same writer as `emu --json`) with `console` holding
what the guest printed during that run (its last 64 KiB; `console_dropped`
counts the rest), and two more fields: `log`, ladybug's own notes during
the run (`unmapped ...` lines, a Lua `print`; the last 4 KiB, with
`log_dropped`), and `report_patterns`, the summaries of the report's first
five patterns. `mmio_report` and `snapshot` are `null` there: the report
is a tool of its own.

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
| `summary` | How far the run got, in numbers -- the measure two machines for one image are compared by (PLAN.md M28 RH-1): `windows` and `unmodelled_windows` (as below), `registers`, `sites` (distinct instructions that touched a device: it only grows as a boot gets further), `stuck_polls`, and `first_stuck` (the first stuck poll's summary, or `null`). |
| `inference` | Whether M10f's IR inference ran for the report's read sites. It does under `"unmapped": "log"` and `"fault"`, and under `"fuzz"` with `--mmio-models` (sharing that registry); not under `"fuzz"` without models, where it would change what reads return. |
| `unmodelled_stop` | With `--stop-on unmodelled`, the access that stopped the run (`pc`, `symbol`, `access`, `address`, `size`), else `null`. |
| `patterns` | What the accesses say, most useful first: stuck polls, then polls the firmware left, then read-backs and read-once registers. `summary` is a sentence for a reader. |
| `windows` | By base address. A *modelled* window is a machine-file device (`name` is its name). An unmodelled one is the SVD peripheral the address falls in, or else its 4 KiB page (`name` null). |
| `registers` | By address. `address` is where the accesses land (a bit-band or alias access counts against the word it changes; `aliased` counts them, and their values are not kept). `values_read`/`values_written`: up to 8 distinct values each, `values_*_more: true` when there were more. `name` and `reset` come from the SVD. |
| `sites` | The 8 busiest `(pc, register)` pairs, with `more_sites` counting the rest; `inferred` is M10f's model for a read site (`bitextract` `bits`/`shift`, `masked` `mask`, `set` `values`, `constant` `value`, `passthrough`), when inference found one; `tested` is the bits a branch tests, where the report's own analysis follows a shape M10f's does not (Thumb's `lsls #k` into N, a sign test like RISC-V's `bgez`). |

Pattern kinds:

- `poll`: one pc read one register at least 8 times in a row with no other
  device access between. `mask` is the bits it tests: from the inferred
  model or the site's `tested` bits, or, if the loop was left, the bits that changed (`null` if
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
  calibration or reset-cause register read at init -- or one the code
  writes after the run stopped (a clock configuration register read
  before it is set).

`suggest` is what `ladybug scaffold` turns into a model: `model` `rw`
(storage) or `ro` (a fixed value: only a polled register nothing wrote,
whose held bits must not be written away; a register read and not yet
written is storage, since the run may simply have stopped before the
write), `value` the value to read (the SVD's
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

## `ladybug.unpack/1`

`ladybug unpack FILE -o DIR --json` (PLAN.md M33 FT-1): what FILE holds
and what was written into DIR.

```json
{"schema":"ladybug.unpack/1","path":"fw.bin","bytes":6422853,"sha256":"4e22...","out":"x",
 "exit_code":0,"truncated":false,
 "found":[{"format":"tplink","offset":0,"size":6394776,"sha256":"...","dir":"0x00000000-tplink",
   "facts":{"vendor":"OpenWrt","hw_id":"0xc7000002","fw_length":16252928},
   "files":[{"path":"kernel","kind":"file","size":2338109,"sha256":"...","offset":512,
             "part":true,"out":"0x00000000-tplink/kernel",
             "found":[{"format":"lzma","offset":0,...}]}]}]}
```

`found` is a list of nodes, each a format found in a blob: `format`
(`trx`, `tplink`, `seama`, `bcmtag`, `uf2`, `cpio`, `esp-image`,
`esp-partitions`, `mcuboot`, `zip`, `squashfs`, `jffs2`, `ubi`, `ubifs`,
`gzip`, `xz`, `zstd`, `lzma`),
`offset` and `size` in bytes within that blob (integers), the sha256 of
those bytes, `dir` (where its files went, relative to DIR), `facts` (its
header's fields: strings, integers, booleans, words as `"0x..."`; a key
given more than once is an array) and `files`. A file record has `path`
(the name as the archive has it; bytes that are not UTF-8 as `\xNN`),
`kind` (`file`, `dir`, `symlink`, `chardev`, `blockdev`, `fifo`,
`socket`), `size`, `sha256` (files, but not one refused past
`--max-bytes`: files are hashed within it), `offset` (where its bytes are in the
blob, when they are a slice of it), `mode` (octal string), `target`
(symlinks), `major`/`minor` (devices), `part` (a container's part: it is
searched whole), `out` (where it was written, relative to DIR, or
`null`), `refused` (why it was not written: a name that would leave DIR,
a duplicate, past `--max-bytes`), `bad` (why its contents could not be
read: a corrupt block, encryption, an erased partition, a zip member
whose bytes overlap another's) and `found`
(what it holds, the same nodes). Links, devices, fifos and sockets are
never made on disk: `out` is `null`. `exit_code` is 0 when something was
found, 1 when nothing was or FILE could not be read (then `error`), 3
when DIR could not be made or is not empty. `truncated` is true when
`--max-bytes` stopped the writing.

`--max-bytes` (default 1 GiB) bounds work and memory, not only output
(M33 FT-1's proofreading). Every byte a decompressor makes is charged to
it, whether or not the stream turns out good, and so is every buffer a
parser builds for contents, metadata, names or paths. With nothing left,
a stream is not decoded. Files are hashed and written within the same
amount again. One decoder holds at most 4 x (`--max-bytes` + 1 MiB) +
16 MiB (past that its stream is `TooLarge`). So peak memory is about the
input size, plus twice `--max-bytes` of contents, plus one decoder's
bound, plus the records of the entries (a few hundred bytes each). The
search over a blob is linear in its size. A format whose parse failed is
not tried again inside what that parse read of its own image, and zip's
end records and erased flash are indexed once per blob. The text output
escapes control characters, bidirectional overrides and bytes that are
not UTF-8 in names and facts as `\xNN`, and a backslash as `\\`.

## `ladybug.link/1`

`ladybug link FILE --json` (PLAN.md M33 FT-12; docs/link.md): one object
when the set stops.

```json
{"schema":"ladybug.link/1","exit_code":0,"ended":"stopped","time_ns":16058925,"quantum_ns":86805,
 "members":[{"name":"a","stopped":true,"stop_ns":16058925,"clock":800487,"member_time_ns":16009740,
             "state_hash":"13eac73dcfa29971","emu":{"schema":"ladybug.emu/1",...}}],
 "links":[{"kind":"uart","ends":["a:uart1","b:uart1"],"baud":115200,"latency_ns":86805,"bytes":[28,28]}]}
```

A run restored from a saved set (`--restore`) has `restored_ns`, the set
time it started from; its consoles, counts and logs are the whole run's.
One that saved the set has `snapshot`: `{"path": F, "time_ns": T}`.

`ended` is `stopped` (the file's `"stop"` rule held at a boundary) or
`max_time` (`--max-time`) -- with `--replay-member`, the set's own
reason when the replay reaches where its link log says the set ended;
`time_ns` the set time of the last boundary;
`quantum_ns` the slice. Each member (in the file's order; with
`--replay-member` the one replayed): `stopped`, the boundary the set
sees its stop at (`stop_ns`: on the slice's grid, so after `time_ns`
when `--max-time` cut the slice it stopped in short), its machine clock (`clock`, ticks) and that as set time
(`member_time_ns`), `state_hash` with `--state-hash` (emu's), and `emu`,
its `ladybug.emu/1` object (a member still running has the stop
`max-insns`, exit code 0). A scripted peer (docs/link.md) is `{"name",
"script", "model", "stopped", "events", "console"}` instead: the events
it handled, its log as `console`, and with `stopped` (its script's
error) `stop_ns` and `error`. Each link (UART links first, then Ethernet,
then CAN links, each in the file's order): `kind`, its `ends`
(`member:device`), `latency_ns` (the character time, or the shortest
frame's wire time, plus the delay) and `bytes`, the bytes sent from each
end; a `uart` link's `baud`; an `ethernet` link's `rate` (bits a second)
and `frames`, the frames sent from each end:

```json
{"kind":"ethernet","ends":["a:eth","b:eth"],"rate":100000000,"latency_ns":6720,"frames":[9,10],"bytes":[518,572]}
```

A `radio` link is listed with the Ethernet links, in the file's order:
`loss` and `seed` as the link file has them, `latency_ns` 16000, the
`frames` each end sent and their `bytes` on air after the preamble,
`malformed`, the frames a model handed over without a header (dropped),
and `late` and `early`, the frames whose header gave a first bit more
than 8 us before the hand-over, or after it, and that the link timed at
that bound instead (docs/link.md, "Its time"; 0 for a model that keeps
event time; counted from a restore in a restored run):

```json
{"kind":"radio","ends":["a:radio","b:radio"],"loss":0,"seed":1,"malformed":0,"late":0,"early":0,"latency_ns":16000,"frames":[9,0],"bytes":[387,0]}
```

A `can` link's `bitrate` (bits a second), `latency_ns` the shortest
frame's 44 bits, and per end the `frames` it sent that were acknowledged
and their data `bytes`:

```json
{"kind":"can","ends":["a:can1","b:can1"],"bitrate":500000,"latency_ns":88000,"frames":[6,10],"bytes":[20,35]}
```

`exit_code` is the first stopped member's, as emu's, or 0.

## `ladybug.disas/1`

One object per line, one per instruction:

```json
{"schema":"ladybug.disas/1","addr":"0x0800359c","bytes":"f042 0201","text":"orr r2, r2, #0x1","label":null}
```

`bytes` is the encoding as the listing shows it (halfwords for Thumb,
bytes for x86). `label` is the ELF symbol that starts at the instruction
(`"main"`; a sized symbol before an unsized one at the same address),
else `null` -- always `null` for a flat file, under `--no-labels`, and
from the C API's `lb_disas_json`. Added in M32 RE-4 without a new version
(a new field is not one: see Conventions); `ladybug.disas/1` still.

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

Added by PLAN.md M28 (new fields, the same schema version):

- `cmplog` (with `--cmplog`): `input_to_state_execs`, the execs the
  input-to-state stage ran (colorization, the logged runs, the
  candidates), and `finds`, the candidates that reached new code.
- `solve` (with `--solve-stalled`, PLAN.md M33 FT-13 S5): `stalled` (the
  option's N), `solver` (`"enumeration"` or `--solver`'s command),
  `hand_offs`, `entries_done` (queue entries whose path is all asked
  about), `execs` (the campaign's execs the hand-offs made: each entry's
  concolic run and each answer's), `queries` (asked; one asked before,
  word for word, is not), `flips` (the queries by outcome, as
  `ladybug.solve/1`'s `search.flips`: `sat_reached`, `sat_missed`,
  `unsat`, `unknown`, `timeout`, `no_solver`, `failed`) and `finds` (the
  answers that joined the queue or were saved as crashes). A
  `sat_missed` or `failed` above 0 is a bug -- the solver's or ladybug's
  -- as exit 6 is for `emu --sym-target`; a `timeout` above 0 says the
  campaign depended on the host's speed.
- `first_crash.sanitizer` (with `--sanitize`, when a sanitizer finding
  ended the exec): the finding, below. The `stop` is then where the run
  stopped for it (`requested`, at the next block boundary); the finding
  has the access itself.
- `triage_execs` and `crashes`: the campaign's crashes deduplicated,
  minimised and classified (always under `--json`; `--triage` prints the
  same as text). Triage runs after the campaign: `execs`, `edges` and
  `crashing_execs` are the campaign's alone.

```json
"crashes":[{"signature":"0997af565da2df67","class":"heap-buffer-overflow",
  "count":10,"first_exec":118,
  "stop":{"kind":"requested","fault":false,"pc":"0x000002f2","symbol":"parse+0x8a",...},
  "sanitizer":{"kind":"heap-buffer-overflow","pc":"0x000002ee","symbol":"parse+0x86",
    "address":"0x2000003c","size":1,"access":"write",
    "chunk":{"address":"0x20000030","size":12,
      "allocated_by":[{"pc":"0x000002c8","symbol":"parse+0x60"},
                      {"pc":"0x0000042a","symbol":"main+0x36"},...],
      "freed_by":null}},
  "backtrace":[{"pc":"0x000002ee","symbol":"parse+0x86"},{"pc":"0x0000042a","symbol":"main+0x36"},
               {"pc":"0x0000044a","symbol":"Reset_Handler+0x6"}],
  "input_controlled":null,
  "input":"OUT/triage/0997af565da2df67/input","input_len":52,
  "minimized":"OUT/triage/0997af565da2df67/minimized","minimized_len":52}]
```

One object per bucket, in the order first seen:

| Field | |
|---|---|
| `signature` | 16 hex digits: the bucket. A hash of the kind (the stop's, or the sanitizer's), where (the pc; for a fetch from nowhere, the link register at the stop: where the wild pc came from) and the backtrace's return addresses |
| `class` | `bad-pc` (a fetch from where no code is, an invalid state, an undefined instruction outside the image's code: a corrupted pointer or return address), `write-what-where` (a faulting write whose address the input decided, by taint), `write-out-of-bounds`, `read-out-of-bounds`, a sanitizer kind (`heap-buffer-overflow`, `use-after-free`, `double-free`, `invalid-free`, `null-deref`, `code-write`, `stack-overflow`), `crash-output`, or the stop's kind |
| `count` | crashing execs in this bucket (of `crashing_execs`) |
| `first_exec` | the first of them |
| `stop`, `sanitizer` | as `first_crash`'s, from the bucket's replay |
| `backtrace` | the crash's pc, then the return addresses of the calls open at the stop, innermost first: a shadow call stack kept in the replay (a link register that changed to just past a block that ran recently is a call; reaching an address on the stack its return). No unwinder or frame pointers needed, so a heuristic: a function that keeps its return address in a register and reuses the link register can add a frame |
| `input_controlled` | was the faulting address (a data fault) or the pc (a bad pc) computed from the input, by a taint replay with the fuzz input as the source; `null` where it does not apply or the input is not the fuzz stream |
| `input`, `minimized` | the files: the bucket's first input, and that input minimised (chunks removed, then bytes zeroed, while the replay still gives the same kind at the same place); `input_len`, `minimized_len` their sizes |

A sanitizer finding:

| Field | |
|---|---|
| `kind` | as `class` |
| `pc`, `symbol` | the instruction that made the access (for a free, its call site) |
| `address`, `size`, `access` | the access (`size` and `access` absent for a free) |
| `chunk` | the heap's kinds: `address` and `size` as the program asked for them, `allocated_by` (the allocator's call site, then its callers when a backtrace was kept: in triage), `freed_by` (a held chunk's free call site, or `null`) |
| `stack_bottom` | a stack overflow: the running task's `pxStack` |

## `ladybug.info/1`

`version`, `kvm_api_version`, `max_vcpus`, `max_memslots`, and
`capabilities` (booleans). Without KVM: `exit_code` 1 and `error`.

## `ladybug.scaffold/1`

What `ladybug scaffold` wrote and why; see [scaffold](#scaffold) below.

```json
{"schema":"ladybug.scaffold/1","exit_code":0,"out":"board","machine":"board/machine.json",
 "arch":"armv7m","cpu":"cortex-m4","flash":{"base":"0x08000000","size":"0x00008000"},
 "ram":{"base":"0x20000000","size":"0x00040000"},"vector_table":"0x08000000","family":"stm32f4",
 "plugins":[{"file":"/src/ladybug/plugins/lib/stm32.lua","peripheral":"RCC","base":"0x40023800",
             "size":"0x00000400","registers":0,"library":"stm32f4.rcc","matched_by":"address",
             "model":"rcc","covers":"...","leaves_out":"..."},
            {"file":"board/periph_dev_40023000.lua","peripheral":null,"base":"0x40023000",
             "size":"0x00000400","registers":1,"library":null}],
 "notes":["..."]}
```

### scaffold

`notes` are the guesses scaffold made that a person (or agent) should
check: where a base or a size came from, a peripheral with no SVD name,
which family the model library took the part for and why, each library
model wired in and what it leaves out.

`family` is the part's family for the model library (docs/model-library.md;
`null`: unknown, or `--no-library`). In `plugins`, an entry with a
`library` id is a library model: `file` is the library's plugin (nothing is
written for it), `matched_by` is `svd` (the SVD's peripheral name) or
`address` (an instance's base in the family), `covers` and `leaves_out` say
what it models. A library entry that sets machine-file keys (the FE310's
CLINT: `interrupt_controller`, `timebase`) has `file` `null`. An entry with
`library` `null` is a stub scaffold wrote, with `registers` the report's
registers in it. `wired` (PLAN.md M32 RE-4; a new field, so still
`ladybug.scaffold/1`) is how the entry got into the machine, as its
peripheral's `"wired"` in machine.json says too: `reach` (the report saw
the firmware touch it: every stub, and a library model matched to a report
window), `family` (a new machine's library models of the part's family,
reached or not) or `triage` (with `--triage`, the family's models the
static device map says the code touches); `matched_by` is then `family`
or `triage` as well.

## `ladybug.diff/1`

`ladybug diff` and the MCP `diff` tool (docs/mcp.md): the first
instruction where ladybug's trace and a reference's differ.

```json
{
  "schema": "ladybug.diff/1",
  "image": "t_alu.elf", "machine": "riscv-planted.json", "plugins": [],
  "reference": { "spec": "qemu:riscv", "kind": "qemu", "preset": "riscv",
                 "command": ["oracle_riscv.py", "--qemu-args", "-icount shift=3,sleep=off"],
                 "insns": 20000 },
  "ladybug": { "insns": 20000, "stop": "max-insns", "command": ["ladybug", "emu", "..."] },
  "compared": 4159,
  "diverged": true,
  "divergence": {
    "index": 4158, "pc": "0x80000920", "symbol": "report+0x2a",
    "differing": ["x15"],
    "ladybug":   { "line": "pc=80000920 x1=... x15=000000e0 ...", "registers": { "pc": "0x80000920", "x15": "0x000000e0", "...": "..." } },
    "reference": { "line": "pc=80000920 x1=... x15=00000060 ...", "registers": { "pc": "0x80000920", "x15": "0x00000060", "...": "..." } },
    "mmio": [ { "index": 4158, "pc": "0x80000920", "access": "read", "address": "0x10000005",
                "size": 1, "value": "0xe0", "unmapped": false } ],
    "previous": [ { "index": 4142, "pc": "0x8000090c", "symbol": "...", "line": "pc=8000090c ..." } ]
  },
  "ended": null,
  "exit_code": 1,
  "error": null
}
```

| Field | |
|---|---|
| `reference` | `spec` as given; `kind` `qemu`, `oracle` or `trace`; `preset`, `oracle`, `path`, `command` where they apply; `insns`, the lines it traced; for a `qemu-m:` board, `stop`: why QEMU stopped -- `max-insns`, `done-marker`, `idle` (its log quiet 10 s), `timeout` or `qemu-exited N`; with `--console-in`, `console_held`: the input bytes QEMU held before the guest ran (up to 33; past them the comparison is exact only that far, docs/mcp.md) |
| `ladybug` | the instructions it traced, its stop line, its command |
| `compared` | the instructions compared: up to and including the divergence, else as far as both go |
| `divergence` | `null` when they agree. `index`: the instruction (0 is the first traced), the line both traces' formats share (docs/trace-format.md: the instruction and the state it left). `pc`/`symbol`: ladybug's pc there. `differing`: the fields of the line that differ (`pc` among them when the two went different ways). `registers` are the line's fields as `"0x..."`. `mmio`: ladybug's device accesses (MMIO, or unmapped space that completed) by instructions `index - window` .. `index`, oldest first -- `index` is the instruction that made each; `reference_mmio` the same from a binary-trace reference. `previous`: the `last` instructions before it |
| `ended` | with no divergence, which trace ended first (`"ladybug"`: it stopped -- a fault, a halt -- where the reference went on; `"reference"`), or `null` |
| `exit_code` | 0 agree, 1 diverged, 3 a side produced no trace (2 is a bad command line, with no object) |
| `error` | why there is nothing to compare, else `null` |

## `ladybug.hw-diff/1`

`ladybug diff --ref hw:FILE` and the MCP `diff` tool with `hw:FILE`: ladybug
against device accesses recorded on real hardware (docs/hw-trace.md).

```json
{
  "schema": "ladybug.hw-diff/1", "reference": "i2c1.jsonl", "device": "STM32G474RE", "source": "openocd",
  "scope": "windows", "ladybug_exit": 0, "registers_compared": 9,
  "accesses": {
    "matched": 160, "polls_skipped": 0, "events": { "reference": 2584, "ladybug": 2584 },
    "first_divergence": {
      "kind": "read-value", "index": 160,
      "reference": { "op": "r", "addr": "0x40005424", "size": 4, "value": "0x1a", "register": "i2c1+0x24" },
      "ladybug":   { "op": "r", "addr": "0x40005424", "size": 4, "value": "0x19", "register": "i2c1+0x24",
                     "t": 61237, "pc": "0x8000f3a" },
      "context": [ { "op": "r", "addr": "0x40005418", "value": "0x8005", "register": "i2c1+0x18" } ]
    },
    "registers": [ { "addr": "0x40005424", "register": "i2c1+0x24",
                     "reference": { "reads": 120, "writes": 0, "values": ["0x0", "0x1a"] },
                     "ladybug":   { "reads": 120, "writes": 0, "values": ["0x0", "0x19"] } } ]
  },
  "bus": { "transactions": { "reference": 29, "ladybug": 29 }, "matched": 29, "first_divergence": null },
  "diverged": true, "exit_code": 1
}
```

| Field | |
|---|---|
| `scope` | the recording's: `windows` (ladybug's accesses in the 1 KiB windows it touched are compared) or `addresses` (only its addresses and directions) |
| `accesses` | register accesses, polls collapsed (`repeat` on an event that was several). `first_divergence.kind`: `read-value`, `write-value`, `path`, `ladybug-short`; `index` the events matched before it; `context` the last matched events. `registers`: where the two sides' write counts or read values differ. Absent when the recording has no register accesses |
| `bus` | bus transactions in order (I2C: direction, address, bytes, NACK; SPI: MOSI and MISO), against the controllers' `"log": true` lines. Absent when the recording has none |
| `exit_code` | 0 agree, 1 diverged, 3 ladybug produced no log (`error` says why) |

`ladybug hwtrace info FILE --json` and the MCP `hwtrace` tool's `info`
give `ladybug.hw-trace-info/1`: `header`, `records`, `accesses`,
`registers`, `windows` (hex bases), `bus` (`i2c`, `spi` counts),
`exceptions` (exception number -> entries recorded),
`i2c_addresses` (address -> transactions), `busiest` (per register:
`addr`, `reads`, `writes`, up to 8 `values`). `hwtrace import` prints
`ladybug.hw-trace-import/1`: `output`, `records` (exit 1 when there were
none). The recording format itself, `ladybug.hw-trace/1`, is in
docs/hw-trace.md.

## `ladybug.model-draft/1`

`ladybug model --from-log REC --json` and the MCP `model_from_log` tool:
the draft models of a recording's device windows (PLAN.md M31 RE-2;
docs/hw-trace.md, "A model from a recording").

```json
{
  "schema": "ladybug.model-draft/1", "recording": "board.jsonl", "source": "ladybug",
  "models": [
    { "name": "timer1", "base": "0x40009000", "size": "0x1000", "lua": "timer1.lua", "accesses": 59343,
      "registers": [
        { "offset": "0x140", "kind": "flag", "reads": 2906, "writes": 2663,
          "rule": ["bit 0: set when the timer reaches +0x540's value, else as last written"] },
        { "offset": "0x14c", "kind": "status", "reads": 18890, "writes": 243,
          "rule": ["bit 0: after w:0x48, 0x0", "..."] },
        { "offset": "0x548", "kind": "capture", "reads": 15984, "writes": 0,
          "rule": ["bits 0-15 hold the timer as w:0x48 captured it (reset 0x0)"] } ],
      "irqs": [ { "exc": 25, "entries": 2906, "mode": "compare", "regs": [1344, 1356],
                  "lower": ["r:0x140"], "machine_irq": 9 } ],
      "timer": { "period": 7808, "mask": 65535, "base": 60355, "start": "w:0x0" },
      "kinds": { "capture": 1, "flag": 1, "status": 1, "wo": 10 }, "replayed_registers": 0,
      "replay_left": { "values": 0, "lines": 0 },
      "agreement": { "reads": 34874, "agree": 34874, "first_difference": null, "registers": { "0x14c": { "reads": 18890, "agree": 18890 } } },
      "peripheral": { "name": "timer1", "plugin": "/abs/timer1.lua", "model": "timer1",
                      "base": "0x40009000", "size": "0x1000", "irq": 9 } } ],
  "machine": "board-draft.json",
  "check": { "diverged": false, "exit_code": 0, "matched": 59343, "events": { "reference": 59343, "ladybug": 59343 },
             "first_divergence": null, "stuck_polls": [], "retired": 3000000 },
  "exit_code": 0
}
```

| Field | |
|---|---|
| `models[]` | one per device window: the machine file's peripheral the records fall in, else the 1 KiB windows touched (adjacent ones merged), else `--window`. `lua` is where the draft was written (`null` without `-o`/`--library`) |
| `registers[].kind` | what the register is, `+`-joined: `const`, `rw` (bits read back from the last write), `wo` (never read), `console` (written bytes are text: printed), `counter`, `capture` (the device's `timer` as an event stored it), `status` (bits that follow events), `flag` (bits the `timer` sets reaching a compare value), `replay` (bits no rule explains, replayed). `rule` says it in words, a line per rule; `replayed_bits` the mask replayed |
| `irqs[]` | each interrupt whose handler touched the window: `mode` `after` (raised `on[event]` clock units after the event; `precision`: per event, the entries it preceded and the times it occurred), `periodic` (`first`, `period`), `compare` (when `timer` reaches the value in one of `regs`, the offsets, as last written or captured), `times` (how many recorded instants), `none` (the recording has no clock); `lower` the event that lowers the line (`any`); `source` the interrupt the handler claimed from the interrupt controller (off the M profile: a PLIC's claim); `machine_irq` the machine file's `irq` (the M profile's exception - 16, a PLIC's source) |
| `countdown`, `timer` | a countdown a write loads (`load`, the field `shift`/`width`, the events `dec` that count it down; the one that leaves it at zero is the event `KEY/0`), the device's free-running timer (`period` clock units a tick, `mask`, `base`, the write `start` that starts it) (PLAN.md M32 RE-7) |
| `replay_left` | what the draft still replays: the recorded `values` in its trajectories and per-occurrence delays, and the Lua `lines` holding them |
| `agreement` | the recording replayed through the draft (modelgen's simulator of the Lua runtime): reads answered as recorded. All of them unless a counter is off by a tick: a check of the inference, not of the device |
| `peripheral` | the machine file entry for the draft; `machine` the copy of `-M` with it in place (`--machine-out`) |
| `check` | `--check IMAGE`: the image run on `machine` against the recording's drafted windows (as `diff --ref hw:`): `matched`, `events`, `first_divergence` (`ladybug.hw-diff/1`'s), `stuck_polls` (the peripheral report's, in words), `retired` |
| `exit_code` | 0, 2 a bad command line, 3 the recording could not be read or has no accesses (`error`) |

## `ladybug.link-set/1`

The MCP `link` tool (docs/mcp.md): a linked set's state after `open`, a
`run` or a snapshot action.

| Field | |
|---|---|
| `set` | the set's name |
| `time_ns`, `quantum_ns` | set time now, and the slice |
| `ended` | why the last run ended (`max_time`, `stopped`); `null` before the first |
| `exit_code` | a run's: `ladybug link`'s exit status (the first stopped member's) |
| `members[]` | `name`, `kind` (`machine`, `peer`), `stopped`; after a run also `stop` (the member's `ladybug.emu/1` stop, `null` while it runs), `stop_ns`, `clock`, `member_time_ns`, `retired`, `pc` -- a peer: `events`, `error` -- and `console` (since the last run) with `console_total` |
| `links[]` | as `ladybug.link/1`'s |
| `file` | the link file (`open`, `status`) |
| `snapshots[]` | `name`, `time_ns` (`status`, `list`, snapshot actions; `saved` / `restored` name the one acted on, `snapshot_file` the `LBLINK` written) |

`log` returns `{set, time_ns, ends: [{end, kind, file, arrivals}],
pcaps}`, or for one `end` `{set, end, kind, file, total, from, arrivals:
[{clock, ord, hex, text}], set_end: {time_ns, why}}`.

## `ladybug.usb-session/1`

The MCP `usb` tool and `python3 -m ladybug.usbip --run` (PLAN.md M28
IO-3; docs/devices.md): a USB/IP session with the open machine's device.

| Field | |
|---|---|
| `peripheral` | the controller exported |
| `devlist` | OP_REP_DEVLIST's devices: `path`, `busid`, `busnum`, `devnum`, `speed` (2 full), `vid`, `pid`, `bcd_device`, `class`, `subclass`, `protocol`, `configuration`, `num_configurations`, `num_interfaces`, `interfaces` (`[class, subclass, protocol]` each) |
| `import` | OP_REP_IMPORT's device (the same fields, no interfaces) |
| `enumeration` | `steps` (`[name, status, bytes]` per control transfer, in order: status 0, or -32 for a STALL), `device` (the device descriptor's fields), `config_raw` (hex), `configuration` (`value`, `interfaces` with `number`/`class`/`subclass`/`protocol`/`endpoints`, `endpoints` with `address`/`attributes`/`mps`, `total_length`), `strings` (`manufacturer`, `product`, `serial`), `configured`, `get_configuration`, `status`, `unsupported_stalls` (a BOS request STALLed) |
| `cdc` | with `cdc`: `set_line_coding`, `get_line_coding` (hex), `line_coding_ok`, `set_control_line_state`, `encapsulated_command` (statuses), `echoes` (`sent`, `out_status`, `back`, `same` per message), `echo_ok`, `unlink_status` (-104 ECONNRESET), `unlink_ok`, `after_unlink` |
| `usb`, `stop`, `console` | the run's emu --json `usb` (above), its stop's text and the console's last 4 KiB |
| `error` | what went wrong, when something did |

## `ladybug.session/1`

The MCP `open`, `status` and `reload` tools: what is open.

```json
{
  "schema": "ladybug.session/1",
  "image": "PLC.elf", "machine": "board/r2/machine.json", "plugins": [], "svd": null,
  "arch": "arm-m", "cpu": "cortex-m4", "retired": 0,
  "pc": "0x08000d18", "symbol": "Reset_Handler",
  "report": true,
  "regions": [ { "name": "flash", "base": "0x08000000", "size": "0x100000", "kind": "rom" } ],
  "breakpoints": [ { "address": "0x08000400", "symbol": "main" } ],
  "watchpoints": [ { "id": 1, "address": "0x40011004", "size": 4, "access": "write" } ],
  "snapshots": [ { "name": "reset", "kind": "memory", "file": null, "retired": 0,
                   "pc": "0x08000d18", "symbol": "Reset_Handler", "before_reload": false } ],
  "reloads": 0
}
```

`open` adds `scaffold` (the `ladybug.scaffold/1` object) when it wrote the
machine; `reload` adds `reloaded` (the files read again), `state` (`kept`
or `reset`) and, if the old state could not be put back, `note`. A
snapshot's `kind` is `memory` or `file`; `before_reload` means it restores
forced onto a machine whose plugins changed since.

## `ladybug.identify/1`

`ladybug identify IMAGE --json` (PLAN.md M28 RH-3): the library functions
of a stripped image, named from signatures of the objects tools/sigs/
builds (newlib, libgcc, STM32 HAL, ESP-IDF and its FreeRTOS). The image's
own symbols are never read.

```json
{
  "schema": "ladybug.identify/1", "exit_code": 0,
  "image": "PLC.elf", "format": "ELF32", "isa": ["thumb"], "base": null,
  "min_bytes": 12, "signatures": 24933,
  "libraries": [ { "lib": "stm32f4-hal 1.7.6 gcc-6.3.1 -O0/-Og/-Os/-O2", "isa": "thumb",
                   "signatures": 4542, "named": 37 } ],
  "functions": [
    { "address": "0x08001ff8", "name": "HAL_RCC_OscConfig", "size": 1100,
      "lib": "stm32f4-hal 1.7.6 gcc-6.3.1 -O0/-Og/-Os/-O2", "how": "bytes", "strong": 984 },
    { "address": "0x08000e0c", "name": "HAL_GetTick", "size": 12, "lib": "...",
      "how": "callgraph_bytes", "strong": 6, "caller": "0x08002dac" },
    { "address": "0x08005ab8", "name": "HAL_DBGMCU_EnableDBGSleepMode", "size": 28, "lib": "...",
      "how": "bytes", "strong": 24, "aliases": ["HAL_EnableDBGSleepMode"] }
  ],
  "ambiguous": [ { "address": "0x08003860", "size": 2, "names": ["HAL_I2C_MemTxCpltCallback", "HAL_I2C_MemRxCpltCallback"] } ],
  "counts": { "bytes": 57, "bytes_calls": 11, "callgraph_bytes": 6, "callgraph": 25, "ambiguous": 4, "call_conflicts": 0 },
  "scanned": 24592, "error": null
}
```

| Field | |
|---|---|
| `isa` | The instruction sets scanned: from the ELF (`thumb` for an ARM ELF with a Thumb entry or a Cortex-M vector table, else `arm` and `thumb`), a raw image's vector table, or `--arch`. |
| `base` | A raw image's base (`--base`, else M17's base finder); `null` for an ELF or container. |
| `functions[].how` | `bytes`: its bytes matched signatures of this one name. `bytes_calls`: they matched several names, and the calls it makes chose this one. `callgraph_bytes`: too short to scan for (fewer than `min_bytes` unmasked bytes), named by a named function's call to it and confirmed by its signature. `callgraph`: named by a call only (its bytes differ from every signature of that name, or there is none): `size` is `null`. |
| `functions[].strong` | The signature's unmasked bytes: how much evidence the match is. |
| `functions[].aliases` | Other names of the same code: an older HAL's (`stm32_hal_legacy.h`) or CMSIS's (`NVIC_SetPriority` for `__NVIC_SetPriority`). |
| `functions[].caller` | For `callgraph*`: the function whose call named it. |
| `ambiguous` | Matches whose bytes fit several names and nothing chose one: not in `functions`. |
| `counts.call_conflicts` | Calls from a named function to an address named otherwise: a sign of a wrong name on one side. |
| `exit_code` | 0, or 3 when the image or the signatures could not be read (then the object has only `schema`, `exit_code`, `error`). 2 is a bad command line. |

Measured on this repository's images as if stripped
(tests/firmware/identify_check.py): precision 0.99 and recall 0.80 over 15
images; PLAN.md M28 RH-3 has each image's numbers.

## `ladybug.triage/1`

`ladybug triage IMAGE [--svd F] --json` (PLAN.md M28 RH-4): what a
firmware image is, without running it.

```json
{
  "schema": "ladybug.triage/1", "exit_code": 0,
  "image": "PLC.elf", "format": "ELF32", "elf_arch": "arm", "isa": ["thumb"],
  "base": null, "base_how": "the image's own addresses", "entry": "0x08000d19",
  "segments": [ { "addr": "0x08000000", "size": 24592, "zeroed": 0, "perms": "rwx" } ],
  "symbols": 371,
  "vector_table": { "address": "0x08000000", "initial_sp": "0x20030000",
    "entries": [ { "index": 1, "name": "reset", "handler": "0x08000d18", "function": "Reset_Handler" } ] },
  "findings": [
    { "kind": "sdk", "name": "STM32Cube HAL", "version": "1.7.6", "version_from": "signatures",
      "evidence": ["function HAL_Init at 0x08000dc1", "identify: HAL_RCC_OscConfig [stm32f4-hal 1.7.6 ...]"] },
    { "kind": "compiler", "name": "GCC", "version": "6.3.1", "version_from": "elf_comment", "evidence": ["..."] }
  ],
  "esp_app_desc": null,
  "strings": { "count": 312, "interesting": [ { "address": "0x08005c40", "why": "format", "text": "%d\r\n" } ] },
  "identify": { "named": 101, "ambiguous": 4, "functions": [ { "address": "...", "name": "...", "size": 12, "lib": "...", "how": "bytes" } ] },
  "peripherals": [ { "name": "RCC", "base": "0x40023800", "size": 1024,
                     "registers": [ { "name": "CR", "address": "0x40023800", "size": 4 } ] } ],
  "device_map": {
    "layout": "cortex_m", "functions_walked": 302, "blocks": 7199, "lift_failures": 0,
    "truncated": false, "passes": 3, "accesses": 177,
    "functions": [ { "address": "0x08001ff8", "name": "HAL_RCC_OscConfig", "source": "symbol",
      "accesses": [ { "pc": "0x08002002", "address": "0x40023808", "access": "read", "size": 4,
                      "peripheral": "RCC", "register": "CFGR" },
                    { "pc": "0x0800205c", "address": "0x40023800", "access": "write", "size": 4,
                      "value": null, "peripheral": "RCC", "register": "CR" } ] } ],
    "devices": [ { "name": "RCC", "base": "0x40023800",
      "registers": [ { "address": "0x40023800", "name": "CR", "reads": 9, "writes": 6,
                       "functions": ["HAL_RCC_OscConfig", "HAL_RCC_ClockConfig"] } ] } ]
  },
  "svd": "STM32F429.svd", "error": null
}
```

| Field | |
|---|---|
| `isa`, `base`, `base_how` | As `identify` opens the image (M17's detection and base finder). |
| `vector_table` | A Cortex-M table at the image's (first segment's) start: the initial SP and each nonzero handler, by exception name (`reset`, `hardfault`, ..., `systick`, then `irqN`), with the function named there. `null` for other architectures. An image linked to run from an alias of its flash (an STM32's boot alias at 0) is seen at both. |
| `findings` | The RTOS (`rtos`: FreeRTOS, Zephyr, ThreadX, NuttX, RIOT, Keil RTX, Contiki, the CMSIS-RTOS API), SDK (`sdk`: STM32Cube HAL, ESP-IDF, nRF5 SDK, Arduino, Mbed OS, MicroPython, Espruino, ...), libraries (`library`: newlib, libgcc) and compiler (`compiler`: GCC, clang, IAR, Arm Compiler), each with up to six pieces of `evidence` (a function name from the symbols or `identify`, a string, the ELF's `.comment`, ESP-IDF's app descriptor). `version_from`: `string`, `elf_comment`, `esp_app_desc`, `function_return` (what `HAL_GetHalVersion` returns, by the device map's propagation), or `signatures` -- the version of the signatures that matched, the closest the database has: a lower bound on how sure to be. |
| `esp_app_desc` | ESP-IDF's `esp_app_desc_t` (magic 0xABCD5432): project, app version, IDF version. |
| `strings` | Printable runs of 5 bytes or more in the image (`count`) and up to `--strings N` (default 60) of the interesting ones: `why` is `version`, `copyright`, `error`, `url`, `rtos`, `boot`, `sdk`, `secret`, `source`, `device` or `format` (a `%` conversion). |
| `identify` | `identify`'s names (`--no-identify`: `null`). |
| `peripherals` | With `--svd`: the SVD's peripherals and registers, for an importer (tools/ghidra, tools/ida) to make memory blocks and labels of. |
| `device_map` | Which functions touch which device registers, found by constant propagation over each frontend's lifted IR (Cortex-M, RISC-V, MIPS32, A32 and AArch64; otherwise `{ "note": "..." }`). `layout`: what counts as a device -- `cortex_m` (0x40000000-0x5fffffff, 0xa0000000's first 4 KiB, 0xe0000000 up), `esp32c3` (0x60000000-0x600d0fff), `mips` (KSEG1, 0xa0000000-0xbfffffff, less the image's own memory), `outside_image`. `functions_walked`: the image's symbols, `identify`'s names, the vector table, the entry, and the calls and code pointers found on the way (`source`: `symbol`, `identify`, `vector`, `entry`, `call`, `pointer`). `passes`: the interprocedural rounds (arguments every direct call agrees on; RAM words every constant-address store writes with one value). `truncated`: `--max-blocks` (per pass) ran out. An access's `value` is the stored value when it is a constant, else `null`. `devices` groups the accesses by the SVD's peripheral, else by 4 KiB page. |

What the device map cannot see: an address computed from what is not a
constant at that point -- a handle a caller passes through a pointer it
loaded, a table indexed at run time -- and code reached only through
tables. Measured against real runs (tests/firmware/triage_check.py): every
device access site the P2IM PLC and MicroPython make in their first
millions of instructions is in the static map; on ESP-IDF, whose HAL
passes register blocks through context structs, PLAN.md M28 RH-4 has the
share.

## `ladybug.dataflow/1`

A data-flow query (PLAN.md M28 AN-1): `emu --taint SPEC ... --dataflow
FILE`, the C API's `lb_dataflow_json`, MCP's `dataflow` tool. Taint
tracking with one label per source, over the run from where the query
began (`from`) to `retired`.

```json
{
  "schema": "ladybug.dataflow/1", "from": 0, "retired": 6000000,
  "queries": ["console"],
  "labels": [ { "id": 0, "name": "console[0]", "kind": "console", "address": "0x40004404",
                "pc": "0x08007dd8", "symbol": "usart_getc+0xc", "at": 71650 } ],
  "other_sources": 0,
  "decisions": [ { "pc": "0x08003f04", "symbol": "protocol_process+0xc", "kind": "branch",
                   "executions": 3, "tainted": 3, "taken": 3,
                   "sources": ["console[0]", "console[1]", "console[2]"],
                   "last": { "compared": ["0x00000001", "0x00000000"], "taken": true, "sources": ["console[2]"] } } ],
  "branches": [ { "pc": "0x08003c36", "symbol": "protocol_execute_line+0xe", "reached": true,
                  "decided_by": ["console[0]"], "executions": 1, "tainted": 1, "taken": 0,
                  "last": { "compared": ["0x00000000", "0x00000000"], "taken": false, "sources": ["console[0]"] },
                  "note": "its condition depends on the sources listed" } ],
  "pointers": [ { "pc": "0x...", "symbol": "...", "loads": 2, "stores": 0, "last_address": "0x...", "sources": ["..."] } ],
  "jumps": [ { "pc": "0x...", "symbol": "...", "count": 1, "sources": ["..."] } ],
  "device_writes": [ { "address": "0x4000c000", "count": 6, "last_pc": "0x...", "symbol": "uart_putc+0x4", "sources": ["mem 0x00000000+8192"] } ],
  "memory": [ { "address": "0x20000d10", "size": 1, "sources": ["console[0]"] } ],
  "registers": [ { "name": "r3", "sources": ["console[2]"] } ]
}
```

- `queries` are the sources asked for: `console` (the bytes the console's
  receive side hands the firmware; a label per byte, named `console[i]`
  for the i-th byte read: a byte taken from the input on one access waits,
  and labels the next device read whose value it is), `fuzz` (bytes of the
  fuzz input, `fuzz[i]` by offset), `devices` (every device register read,
  `mmio 0x...` per register), `mmio:ADDR[+LEN]` (those registers),
  `mem:ADDR+LEN[:bytes]` (memory as it was when the query began: one label,
  or one per byte). None given: console, fuzz and devices.
- `labels`: each source that came in, where (`address`: the register or
  the byte) and by which instruction (`pc`, `at` the instruction count).
  At most 63; then every new source is "other" (`other_sources` counts
  them).
- `decisions`: each conditional instruction (`kind: branch`: a conditional
  branch or skip; `select`: a conditional move) whose operands a source
  reached at least once, the most tainted first: how often it ran, how
  often with tainted operands, how often taken, every source that reached
  it, and its last execution (`compared`: the two compared values -- on ARM
  often a flag and 0 -- and the outcome).
- `branches`: each address asked about (`--taint-branch`, MCP `branches`),
  whether a condition there ran, and what decided it; `decided_by` empty
  means no source reaches it (constants, code, state from before the query).
- `pointers`: loads and stores whose address came from a source (an
  input-indexed table, a wild pointer); `jumps`: instructions that set the
  pc from a source, other than conditional branches on one.
- `device_writes`: a source's value written to a device (input reaching a
  UART's transmit register, a DMA address); `memory`: RAM holding a
  source's value at the end, as ranges of bytes with the same sources (at
  most 256 ranges); `registers`: the CPU state's registers holding one.

Propagation over-approximates (a result is tainted when any operand is),
as crash triage's does; control dependences are not followed (a value
chosen by an input-decided branch is clean unless its operands are). The
query runs in the interpreter's exact form: several times slower than a
plain run.

## `ladybug.solve/1`

A concolic run (PLAN.md M33 FT-13): `emu --sym SRC ... [--sym-flip
ADDR[#N]] --solve DIR`, written to `DIR/solve.json`. The run goes in the
interpreter's exact form with an expression beside every value a source
reached; `--sym-flip` asks for an input that takes the N-th run (from 1)
of the conditional branch at ADDR the other way, and replays it;
`--sym-target ADDR` searches for an input that reaches ADDR (`search`,
below).

```json
{
  "schema": "ladybug.solve/1", "image": "fz-sym-cm.elf", "sources": ["fuzz"],
  "sound": true, "unsound": [],
  "path": { "branches": 2, "pins": 0, "variables": 16, "nodes": 1468,
            "stale": 0, "lost": 0, "helper_reads": 2, "device_writes": 0,
            "inconsistent": 0, "unexplained_reads": 0, "unexplained_bytes": 0,
            "unexplained_by": {},
            "listed": [ { "kind": "branch", "pc": "0x00000116", "symbol": "check_crc+0x36",
                          "occurrence": 1, "taken": false } ] },
  "queries": [ { "kind": "flip", "pc": "0x00000116", "symbol": "check_crc+0x36", "occurrence": 1,
                 "taken": false, "result": "sat", "solver": "z3", "message": null,
                 "query": "DIR/query-0.smt2", "variables": 4, "constraints": 1,
                 "input": "DIR/input-0.bin", "console": null,
                 "changed": [ { "source": "fuzz[2]", "from": 0, "to": 124 } ],
                 "mem": null, "pins": [], "generation": 0, "parent": null,
                 "replay": { "verdict": "reached", "taken": true, "retired": 112, "diverged": null } } ],
  "search": null, "mmio": null
}
```

- `sources`: `fuzz` (the fuzz input's bytes, `fuzz[i]` by offset),
  `console` (console input bytes, matched to the device read whose value
  each is), `mem:ADDR+LEN` (memory as the run began, a variable per byte),
  `fuzz:STREAM` or `fuzz:*` (a typed input's named stream, PLAN.md M33
  FT-5: the bytes its device says it hands the guest, `dev:fuzz_took`,
  each matched to the device read that returns it -- busdev's sensor
  replies). With a typed input `fuzz[i]` is byte i of the default record
  and `fuzz:STREAM[i]` byte i of a named one, and an answer's input file
  is the whole container with those bytes changed in place (no length,
  no header, no other record).
  The `fuzz` source needs a machine whose unmapped reads take the fuzz
  input (`"unmapped": "fuzz"`): on any other it is refused (exit 2;
  the C API's setup error).
- `sound`: no answer is untrustworthy; `unsound`: the indexes in
  `queries` of those that are -- `failed` (the solver's answer does not
  satisfy the query under ladybug's own evaluator, or could not be read)
  and `sat` answers whose replay `missed`. Either is a bug, whatever else
  the command found: `emu` exits 6, MCP's `solve` says `sound` false and
  a `warning`.
- `path`: the run's symbolic branches (`occurrence` counts every run of
  the branch at that pc) and pins: values a source reached that the run
  used concretely (`why`: an address, a jump target, a helper's or a
  floating-point operand, ...), each a constraint that keeps it. `stale`
  counts values the tracker dropped because something wrote them behind
  the IR's back (a write through the address space that no IR store
  made -- a device's DMA, an exception's stacking, a store through
  another name of the bytes -- drops the memory it wrote whatever the
  value), `lost` expressions over the node cap (each pinned: `why`
  `cap`); `listed` is the first 4096 items.
- Every byte of the fuzz input is attributed to what took it: a guest
  load's own bytes (the `fuzz` policy's, or an MMIO model's, whose
  `bitextract` or `masked` transform the expression says) become its
  variables (a `set` model's index byte too: its expression is the value
  the byte modulo the count picks); any other take -- a bit-band window's
  read of its target, a device's, the fuzzed interrupt trigger's, an
  injection's -- stays concrete (no variable: an answer keeps it) and is
  counted: `unexplained_reads` takes, `unexplained_bytes` their bytes,
  `unexplained_by` the bytes by taker (`access`, `bitband`, `model`,
  `device`, `irq`, `inject`; only those with any).
- `queries[].result`: `sat`, `unsat`, `unknown`, `timeout` (`--sym-timeout`,
  1 ms to a week, default 10000 ms; the solver runs in a process group of
  its own, killed whole), `no-solver` (more than 16 variable bits and no
  external solver: the query is in its `.smt2` file), `not-reached`,
  `not-symbolic` (the sources do not decide the branch), `failed`.
  `solver`: `enumeration` (the in-tree search, up to 16 bits), or the
  external command (`--solver CMD`, else `$LADYBUG_SMT`, else `z3`,
  `bitwuzla`, `cvc5` on the PATH; `--solver none`: the enumeration
  alone). The query is QF_BV SMT-LIB2: the flipped branch's condition
  negated, with the path's constraints that share a variable with it.
  z3 answers a command's queries in one process (`z3 -in`, each query
  between `push` and `pop`, killed and started again past a timeout);
  any other command runs once per query on its `.smt2` file. Every
  query's script is kept, whoever answers it.
- `input`/`console`: the answer as a whole input file (the original with
  the changed bytes); `mem` (null without a `mem` source, or without an
  answer): each `mem` source's bytes as the answer has them, whole --
  `[{"source": "mem:0x20000000+2", "hex": "4142"}]`; `changed` is against
  the input whose run the query was asked in (the seed's, or `parent`'s
  answer: a search's query, null for the seed's run); `replay`: the answer run from the start again,
  `reached` when the branch went the other way (`diverged`: the first
  branch on the path that went otherwise than the answer predicted).
- `search` (`--sym-target`, else null): SAGE's generational search. The
  seed's run is expanded: each symbolic branch on its path whose
  iteration -- its runs at that pc since it last went the other way, so
  a loop's every visit counts afresh -- is at most `loop_bound`
  (`--sym-loop-bound`, default 8), is flipped, each branch side at most
  twice per expansion -- at a visit's first iteration and at a later one
  (a query, `generation` its parent's plus one; a query
  word for word as one asked before is not asked again); each answer
  is run at once from the start -- its replay, which must take the
  branch the other way (`replay.verdict` `missed` is a bug), its score
  (the branch outcomes it adds to the search's coverage) and the
  target's check (an instruction boundary at ADDR, inside a block or
  not; `sequence`: `--sym-target A,B,...,T`'s addresses, reached when
  they run in that order, and a run's score is first how far along them
  it got). The machine is left stopped on the target; one already stopped
  there when the search starts is reached by the seed at 0 instructions
  and stays. The best-scoring input not yet expanded is expanded next (only
  past the branch its answer flipped). `stopped`: `reached`,
  `exhausted` (nothing left to flip) or `max-queries`
  (`--sym-max-queries`, default 1000). `by_query`: the index in
  `queries` of the answer that reached it (null: the seed); `input`
  (`DIR/target-input.bin`), `console`, `mem` (as a query's): the
  reaching input, every source of it; `runs`: the
  inputs run, `expanded`: the inputs expanded; `flips`: the queries by
  outcome (`sat_reached`, `sat_missed`, `unsat`, `unknown`, `timeout`,
  `no_solver`, `failed`). Every answer is run, those after the target
  is reached too.

```json
"search": { "target": "0x00000090", "symbol": "win_lin", "sequence": ["0x00000090"], "reached": true, "stopped": "reached",
            "by_query": 0, "generation": 1, "input": "DIR/target-input.bin", "console": null, "mem": null,
            "retired": 151, "runs": 7, "expanded": 1, "loop_bound": 8, "max_queries": 1000,
            "flips": { "sat_reached": 5, "sat_missed": 0, "unsat": 0, "unknown": 0, "timeout": 0,
                       "no_solver": 0, "failed": 0 } }
```

- `mmio` (`--sym-mmio`, else null; PLAN.md M33 FT-13 S4): the models the
  seed's rounds made. Each read of a site whose model is `fuzz` (none
  found by the in-block inference, which with `--sym-mmio` keeps only
  `passthrough`) and fed whole by the input is a source; its window is
  the path's branches from the read to `window` (256) instructions on or
  the site's next read, those whose condition depends on the read.
  `mask`: the bits they demand. `constants`: the distinct constants they
  compare the value with (through a zero- or sign-extension, or a whole
  byte of it: `uxtb`, `(uint8_t)DR`). All compares against constants: a
  `set` of every one of them (Fuzzware's rule) when there are at most
  `set_max` (256, what the index byte reaches); else `bitextract`
  (contiguous) or `masked`; none when every bit is demanded and no
  compare says more, or no branch tests it. A `wait`: the site read
  again inside the window with exactly one symbolic branch between the
  two reads, that branch the read's own, the same outcome over three
  reads in a row -- a loop that tests the value twice between its reads
  (a line reader's `'\n'` and its digit test) is none. A wait whose
  site's other conditions all compare with constants is a set: its
  `exit` (the value that leaves it, solved by the enumeration) first,
  then the constants, then `stay`, so a zero input byte passes it;
  otherwise the bits, as above. The seed is run again with each round's models
  (`rounds`, at most 64) until none is new; then the models are frozen
  and the flip or search starts from the seed's run under them. `round`:
  the round that made it; `reads`, `conditions`: what it was made of. The
  model file (`--mmio-models-out`) has them, `"by": "sym"`.

```json
"mmio": { "window": 256, "set_max": 256, "rounds": 2, "models": [
  { "round": 0, "pc": "0x000000ec", "symbol": "sr_poll+0x8", "addr": "0x40004010", "reads": 16,
    "conditions": 16, "mask": "0x00000020", "model": "set", "values": ["0x00000020", "0x00000000"],
    "constants": 0, "wait": true, "exit": "0x00000020", "stay": "0x00000000", "widened": false } ] }
```

## `ladybug.timeline/1`, `ladybug.last-write/1`, `ladybug.last-change/1`

Reverse execution in a driven session (PLAN.md M28 AN-2): the C API's
`lb_timeline_json`, `lb_last_write_json`, `lb_reg_last_change_json`, and
MCP's `reverse` tool.

```json
{ "schema": "ladybug.timeline/1", "start": 0, "now": 6000000, "frontier": 6000000,
  "keyframe_every": 500000, "keyframes": 13, "stores": 873420, "stores_dropped": false, "restarts": 0 }
```

`start` is where the timeline begins (its first keyframe), `now` the
instruction count, `frontier` the furthest instruction run; the machine
can be put anywhere between `start` and `frontier`. `restarts` counts the
times a snapshot restore or reset started it again.

```json
{ "schema": "ladybug.last-write/1", "address": "0x20000d10", "size": 1, "now": 6000000, "timeline_start": 0,
  "writes": [ { "at": 71717, "pc": "0x08003fc4", "symbol": "protocol_process+0xcc",
                "address": "0x20000d10", "size": 1, "value": "0x00000024", "by": "instruction" } ],
  "complete": true }
```

`writes`, newest first: the instruction count after the store (`at`: go
there to be just after it), who made it (`by`: `instruction`,
`exception_entry` -- a stacked frame --, `peripheral` -- a device's DMA
for that pc --, or `host`: an injection), where it landed and what it
wrote. `complete` is false once the store log (4 million entries) has
dropped its oldest.

```json
{ "schema": "ladybug.last-change/1", "register": "r4", "now": 6000000, "searched_from": 0,
  "found": true, "at": 5550985, "pc": "0x0800794e", "symbol": "debounce_isr+0x86",
  "old": "0x00000001", "new": "0x00000000" }
```

The last instruction (no further back than `searched_from`) after which
the register held a different value; `found: false` if none did.

## `ladybug.fork/1`, `ladybug.compare/1`

MCP's `fork` and `compare` tools (PLAN.md M28 AG-8).

```json
{ "schema": "ladybug.fork/1", "from": "clocks",
  "base": { "retired": 1205, "pc": "0x08000738", "symbol": "HAL_RCC_OscConfig" },
  "forks": [ { "machine": "agents", "pid": 3120001, "applied": ["machine"],
               "pc": "0x08000738", "symbol": "HAL_RCC_OscConfig", "retired": 1205 } ] }
```

`applied` says what a candidate changed in its fork (`machine`,
`plugins`, `hle`); a candidate that failed has `error` instead, and the
fork is still listed (with the base's models).

```json
{ "schema": "ladybug.compare/1", "goal": { "output": "tick 2" }, "run": { "max_insns": 120000000, "until_output": "tick 2" },
  "results": [ { "machine": "agents", "reached": true, "stop": "end_output", "pc": "0x...", "symbol": "...",
                 "retired": 34342598, "console_bytes": 120, "console_tail": "...",
                 "sites": 120, "stuck_polls": 0, "first_stuck": null, "unmodelled_windows": 0,
                 "memory": { "rss_kib": 40600, "pss_kib": 21809, "private_dirty_kib": 13988 } } ],
  "best": "agents" }
```

`results` are ranked: the goal reached, then fewer `stuck_polls`, then more
`sites` (both from each machine's report `summary`, which counts from its
`open` or last reload), then more console output. `memory` (a fork's, from
/proc) shows what copy-on-write costs it.

## `ladybug.agent-bench/1`, `ladybug.agent-bench-score/1`

The rehosting benchmark (tests/agent-bench/, PLAN.md M28 AG-9).
`score.py` prints one `ladybug.agent-bench-score/1` object: `task`,
`machine`, `goal`, `success`, `stop`, `retired`, `reached_at` (the
instruction count at the goal, null if not reached), `console_bytes`,
`console_tail`, `seconds`, or `error` (the machine did not open). Exit 0
reached, 1 not, 2 a bad task, 3 the machine did not open. `run.py` writes
`ladybug.agent-bench/1`: `commit`, `mode` (`mcp` or `cli`), `model`,
`results` (per task and run: `success`, `score`, `tool_calls`, `tools` by
name, `rounds` -- firmware runs --, `scaffold_calls`, `tool_errors`,
`mcp_tools`, `mcp_servers`, `snapshots_saved`, `restores` and
`rounds_from_snapshot` -- a CLI `emu --snapshot-out`/`--restore`, an MCP
`snapshot` save/restore or `fork`, and the runs after one or after a
`reload` that kept the state (PLAN.md M32 RE-5) --, `turns`, `wall_s`,
`agent_ms`, `cost_usd`, `agent_says` -- its last line --,
`looked_at_answers`), `succeeded`, `runs`.

## `ladybug.bdiff/1`

`ladybug bdiff -M MACHINE OLD NEW [--console-in F] [--input F]` and the MCP
`bdiff` tool (PLAN.md M28 PK-3, [bdiff.md](bdiff.md)): two versions of a
firmware run on the same input, aligned by function name. `a` is OLD, `b`
is NEW throughout.

```json
{
  "schema": "ladybug.bdiff/1", "exit_code": 1, "error": null, "diverged": true,
  "a": { "image": "v1.elf", "machine": "board.json", "names": "symbols", "functions": 13,
         "insns": 998, "stop": "halt at pc=0x000001b4", "exit": 0, "console_bytes": 23,
         "device_accesses": 83, "segments": 173 },
  "b": { "image": "v2.elf", "...": "..." },
  "input": { "console_in": "in.txt", "input": null }, "max_insns": 1000000,
  "control_flow": {
    "same": false,
    "first": { "...": "divergences[0]" },
    "divergences": [
      { "kind": "call", "segment_a": 72, "segment_b": 72, "in": "cmd_set",
        "from": { "a": { "index": 646, "pc": "0x0000010e", "function": "cmd_set", "symbol": "cmd_set+0x28" },
                  "b": { "index": 650, "pc": "0x00000108", "function": "cmd_set", "symbol": "cmd_set+0x22" } },
        "a": { "index": 647, "pc": "0x00000230", "function": "pwm_write", "symbol": "pwm_write" },
        "b": { "index": 651, "pc": "0x00000230", "function": "log_reject", "symbol": "log_reject" },
        "previous": [ { "function": "parse_uint", "insns_a": 30, "insns_b": 30 } ],
        "resynced": { "a": { "...": "" }, "b": { "...": "" }, "skipped_a": 2, "skipped_b": 1 } },
      { "kind": "path", "in": "_ZN6Modbus4pollEPth",
        "branch": { "a": { "pc": "0x08000b48", "symbol": "_ZN6Modbus4pollEPth+0x14", "...": "" }, "b": { "...": "" } },
        "a": { "pc": "0x08000b56", "...": "" }, "b": { "pc": "0x08000b4a", "...": "" },
        "then": { "a": { "...": "" }, "b": { "...": "" } } }
    ],
    "code_changed": ["cmd_set"],
    "executed_a": 12, "executed_b": 13, "executed_both": 12, "differ": 7,
    "only_a": [], "only_b": ["log_reject"],
    "functions": [ { "function": "pwm_write", "a": { "entries": 2, "segments": 2, "insns": 14, "offsets": 7 },
                     "b": { "entries": 1, "segments": 1, "insns": 7, "offsets": 7 } } ],
    "functions_omitted": 0
  },
  "device": {
    "same": false, "accesses_a": 83, "accesses_b": 100,
    "first": { "n": 14, "a": { "n": 14, "index": 652, "pc": "0x00000236", "symbol": "pwm_write+0x6",
                               "access": "write", "address": "0x40020020", "size": 4, "value": "0x00000001" },
               "b": { "...": "" } },
    "only_a": [ { "function": "pwm_write", "access": "write", "address": "0x40020020", "size": 4,
                  "value": "0x00000001", "count": 1 } ],
    "only_b": [ "..." ], "omitted": 0
  },
  "output": { "same": false, "bytes_a": 23, "bytes_b": 32, "first": 13,
              "a": "pwm ready\nOK\nOK\n5\nbye\n", "b": "pwm ready\nOK\nERR range 8\n5\nbye\n",
              "diff": ["--- a", "+++ b", "@@ -2,3 +2,3 @@", " OK", "-OK", "+ERR range 8", " 5"] },
  "static": { "functions_a": 13, "functions_b": 15, "only_a": [], "only_b": ["log_reject", "rejected"],
              "resized": [ { "function": "print_uint", "size_a": 70, "size_b": 72 } ] }
}
```

| Field | |
|---|---|
| `a.names` | Where the function names came from: `symbols` (the ELF's; data objects with a size are in the table too, harmlessly), `identify` (a stripped image), or `names:FILE`. `functions` counts the table. |
| `a.insns`, `a.stop`, `a.exit` | The run: instructions retired, `emu`'s stop line, its exit status (0, 1 a fault, 4 `--stop-on unmodelled`; 2 and 3 are an `error`). |
| segment, `function`, `symbol` | A segment is a maximal run of instructions in one function. `function` is the table's name for a pc, or `after:NAME` for code past the end of NAME that no entry covers (a stripped image's application code), or `<unnamed>` before the first entry; `symbol` adds `+0xOFF`. `index` is the instruction's number in its run. |
| `control_flow.divergences[].kind` | `call`: the next function differs (a call or return one version makes and the other does not); `in` is the function both were in and `from` the instruction each left it at. `path`: the same function, a different path: `branch` is the last instruction both ran alike (the branch that went the other way; `null` if they differ from its first), `a`/`b` the next instruction each ran, `then` the different calls it led to. `path_length`: one left the function where the other went on in it. `ended`: one run ended (`ended`) while the other went on. |
| `resynced` | Where the walk picked both runs up again (both in the same functions for 4 segments), and how many segments it skipped on each side; `false` if they never realign within 4000 segments (the walk stops there). |
| `code_changed` | Functions whose copies have different instruction boundaries (from the disassembler): their offsets are not compared, only what they call. |
| `functions` | The functions whose `entries` (segments starting at offset 0), `segments` or `insns` differ, or that only one version ran (`a` or `b` `null`), in order of first execution; `offsets` is the count of distinct instructions run. At most `--limit` (default 50) rows. |
| `device` | Every MMIO and unmapped access, as (function, access, address, size, value). `first` is the first position where the two sequences differ (`n` its position in the sequence, `index` the instruction); `only_a`/`only_b` the accesses one made more often than the other, with how many more (`count`). |
| `output` | The console (stdout): the first differing byte, 32 bytes either side of it from each, and a unified line diff (`diff_omitted` beyond `--limit` lines). |
| `static` | The function tables: names only one has, and same-named functions whose size changed. |
| `exit_code` | 0 the versions behave the same on this input, 1 they diverge, 2 a bad command line (`--align`), 3 a version could not be run or named (`error`). |

## `ladybug.ci/1`

`ladybug ci` (PLAN.md M31 RE-1, [ci.md](ci.md)): a firmware project's
checks and, with a base, bdiff against it. Written to `--out`/result.json;
`--json` prints it too.

```json
{
  "schema": "ladybug.ci/1", "exit_code": 1, "error": null, "passed": false, "name": "bdiff-app",
  "config": "/w/fw/ladybug-ci.json", "root": "/w/fw", "out": "/w/fw/ladybug-ci-out",
  "machine": "/w/fw/board.json", "image": "/w/fw/build/fw.elf", "ladybug": "/opt/ladybug/bin/ladybug",
  "head_sha": "14616a9de0ff...", "base": "/w/fw/ladybug-ci-out/base/build/fw.elf",
  "base_label": "HEAD~1 at a815a640e3c6", "base_sha": "a815a640e3c6...",
  "checks": [
    { "name": "set-ctrl", "kind": "emu", "passed": false,
      "reasons": ["console lacks 'OK\\nOK\\n5'", "console has 'ERR'"], "exit": 0, "seconds": 9.56,
      "retired": 1120, "stop": "halt at pc=0x000001b4", "stop_kind": "halt", "console": "pwm ready\n...",
      "console_bytes": 31, "command": ["ladybug", "emu", "..."], "json": "set-ctrl.json", "stderr_tail": "..." },
    { "name": "trace-v1", "kind": "diff", "passed": false, "reasons": ["diverges from trace:... at instruction 6, ..."],
      "exit": 1, "seconds": 0.17, "ref": "trace:/w/fw/test/v1.lbt", "compared": 7, "ended": null,
      "divergence": { "...": "ladybug.diff/1's" }, "command": ["..."], "json": "trace-v1.json", "stderr_tail": "" }
  ],
  "base_checks": [ { "name": "set-ctrl", "passed": true, "...": "..." } ],
  "bdiff": { "exit": 1, "seconds": 3.1, "command": ["..."], "result": { "schema": "ladybug.bdiff/1", "...": "..." } },
  "comment": { "posted": true, "action": "edited", "id": 101, "url": "https://github.com/..." },
  "seconds": 70.7
}
```

| Field | |
|---|---|
| `exit_code`, `passed` | 0 every check passed; 1 a check failed (or bdiff diverged with the config's `bdiff.fail`); 3 a build, the base's worktree, bdiff or the comment could not be done (`error` says which). 2 (a bad command line or checks file) has no result. |
| `checks[]` | In the checks file's order. `reasons`: why it failed, empty when it passed. `exit`: the tool's exit status (137: killed at its `timeout`). An `emu` check has the run's `retired`, `stop` (its text), `console` (the last 4000 bytes); a `diff` check `ref`, `compared`, `ended` and `divergence` as `ladybug.diff/1`'s. `json`: the tool's own output in `--out`. `stderr_tail`: the end of its stderr, for a failed check. |
| `base_checks` | The same checks on the base (`--base-checks`), else `null`. |
| `base`, `base_label`, `base_sha` | The base image, and with `--base-ref` the ref and commit; `null` without a base. |
| `bdiff` | With a base: bdiff's exit status and its `ladybug.bdiff/1` object (`result`; `result.error` when it could not compare), else `null`. |
| `comment` | With `--comment`: `posted`, and `action` (`created`/`edited`), `id`, `url`; or `dry_run`, or `why` it was not posted. Else `null`. |
