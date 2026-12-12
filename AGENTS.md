# AGENTS.md

ladybug is a multi-architecture firmware emulator in Zig (and an x86 KVM
hypervisor). Its standard is **QEMU-exactness**: every frontend executes
what QEMU executes, instruction for instruction, and the gate proves it on
every merge. A change that makes a trace differ from QEMU's is a bug, even
when the guest still "works".

To rehost a firmware image (build a machine file and peripheral models for
it), follow `.claude/skills/rehost/SKILL.md`. M27 AG-7's trial (PLAN.md)
measured it: fresh agents with the skill and the CLI took an STM32G4 HAL
application and a SiFive FE310 bare-metal hello to their consoles in two
rounds each; `tests/firmware/agent-trial/` is what they wrote.

## The MCP server

`ladybug mcp` is an MCP server on stdio: one emulated machine per session,
with tools to run, inspect, snapshot, reload models and diff against QEMU
(docs/mcp.md). After `zig build`, register it with Claude Code:

```sh
claude mcp add ladybug -- "$PWD/zig-out/bin/ladybug" mcp
```

or as a project `.mcp.json`:

```json
{ "mcpServers": { "ladybug": { "command": "/abs/path/zig-out/bin/ladybug", "args": ["mcp"] } } }
```

It runs `python3` (or `$LADYBUG_PYTHON`) with the build's own library.
Besides the rehosting loop it holds several machines and forks them
(`fork`, `compare`, `keep`), answers data-flow queries (`dataflow`), solves
for the input that takes a branch or reaches an address (`solve`),
goes back in time (`reverse`) and runs linked sets of machines and
scripted peers (`link`, docs/link.md). `tests/agent-bench/` measures agents
rehosting with these tools (it spends agent tokens: not in the gate).
`ladybug diff` is the same divergence finder on the command line.

A firmware project runs its ladybug checks, and `bdiff` against a pull
request's base, in its own CI with `ladybug ci` and the GitHub Action in
`tools/action/` (docs/ci.md; the gate's `ci` check drives both).

On a machine without this checkout, `tools/setup.sh --from DIST/` (a
release directory from `tools/release.py build`) or `tools/setup.sh
--docker` installs ladybug, checks it and registers the MCP server
(docs/packaging.md).

## Layout

| Where | What |
|---|---|
| `src/main.zig`, `src/root.zig` | the two entry points: the `ladybug` command's dispatch, the library root |
| `src/frontend/` | what a person or program talks to: option parsing (`cli.zig`), `--json` objects, the C API, the GDB stub, the debuggers, the Python launcher, the KVM commands (`kvm_cli.zig`) |
| `src/core/` | one emulated machine (`session.zig`: build it from a machine file, run, snapshot), machine files, loaders and image formats, snapshots and the snapshot tree, the timeline, KVM to the interpreter (`x86_kvm.zig`) |
| `src/kvm.zig`, `src/kvm/` | the x86 KVM hypervisor (M1-M4): the KVM ABI and handles, the machine (`machine.zig`), its memory, boot modes (`x86_64.zig`), port and MMIO devices, snapshots, the debugger's target |
| `src/emu/` | the engine: address space (`space.zig`), engine and block cache, chaining, the system, traces, snapshot files, coverage; `emu/modelling/` the MMIO report and inferred models, `emu/plugins/` Lua and native plugins, `emu/io/` USB, network, host I/O, console input |
| `src/fuzz/` | the fuzzer, crash buckets and triage, the sanitizer, `ladybug fuzz` |
| `src/rehost/` | scaffold, the model library, high-level handlers |
| `src/arch/` | the frontends (decoder, lifter to the IR, CPU state, disassembler): `arm/{m,a,a64}`, `mips`, `riscv`, `xtensa`, `x86`; the contract each meets, and the checklist for adding one, is docs/frontends.md (checked at compile time by `src/emu/contract.zig`); a frontend's generated tables and tests in its `gen/`, written by `tools/gen_*.py` (do not edit; the gate's gen-tables check regenerates them) |
| `src/ir/` | the IR, its optimiser, interpreter and JIT (docs/ir.md) |
| `machines/` | machine files for real boards; `tests/firmware/machines/` for the test boards |
| `plugins/` | shipped peripheral models (Lua, C); `plugins/lib/` the model library scaffold wires in (docs/model-library.md), `plugins/hle/` the high-level handler libraries (docs/hle.md) |
| `docs/` | the reference: machine files, plugins, JSON output, traces, snapshots, Python, the MCP server, the debugger |
| `python/ladybug/` | the bindings over `include/ladybug.h`, the MCP server (`mcp.py`), `ladybug diff` (`diff.py`), `ladybug bdiff` (`bdiff.py`, docs/bdiff.md), `ladybug ci` (`ci.py`, docs/ci.md), recorded hardware (`hwtrace.py`) and `ladybug model` (`modelgen.py`: draft models from recordings, docs/hw-trace.md) |
| `tools/release.py`, `tools/docker/`, `tools/setup.sh` | release tarballs and wheels, the Docker image, one-command setup (docs/packaging.md) |
| `tools/action/` | the GitHub Action for firmware projects: `ladybug ci` on a push or pull request (docs/ci.md) |
| `src/analysis/`, `tools/sigs/` | static analysis: library functions by signature (`identify.zig`, `sigs/`), triage and the static device map (docs/static-analysis.md); data flow, instrumentation and Lua analysis scripts |
| `tools/ghidra/`, `tools/ida/` | importers of identify/triage JSON and drcov coverage into Ghidra and IDA |
| `tests/firmware/` | the firmware checks and the gate (`percommit.py`; its checks by area in `gate/`, a new check goes into its area's module) |
| `firmware/images/` | large images (fetched or built by `firmware/*.sh`; not in git) |
| `PLAN.md` | the roadmap: each milestone's design, results and findings, M22 on (M1-M21 in `docs/history/plan-m1-m21.md`; a code comment's "PLAN.md M12.4" is there). Read the milestone you are working in before coding |

## Build and test

```sh
zig build                          # zig-out/bin/ladybug (Debug)
zig build -Doptimize=ReleaseFast   # what benchmarks and the reference build use
zig build test                     # every unit test; must pass on every commit
```

Zig 0.16. Each module carries its unit tests beside the code (`test "..."`
blocks); new behaviour gets one there. `--prefix DIR --cache-dir DIR`
keeps two builds apart.

## The gate

`tests/firmware/percommit.py` runs every check (traces against a reference
build, every architecture against QEMU, snapshots, fuzzing, the
disassemblers against their references, ...): `--list` says what each
does, `--quick` is the per-commit tier, the full run is for a milestone or
a merge.

```sh
python3 tests/firmware/percommit.py --out G --ladybug DEBUG/bin/ladybug \
    --fast-ladybug FAST/bin/ladybug --ref-ladybug RELEASE/bin/ladybug
```

DEBUG and FAST are this code built Debug and ReleaseFast (the slow boot
checks run FAST); RELEASE is the reference, a ReleaseFast build of the
commit before (for a change of behaviour, of this one). Done means 0
failed **and 0 skipped**: a skip is a missing prerequisite, not a pass,
and the gate exits 1 on either. A check skips only by exiting 77 after
saying why; any other nonzero exit is a failure. A fresh checkout or
worktree needs, before its first run:

- `firmware/images/` populated (in a worktree, a symlink to the main
  checkout's; `firmware/build_*.sh` and `fetch.sh` make it, the
  `agent_trial` check's from `build_agent_trial.sh`, the `link-eth`
  check's lwIP client from `build_io.sh an385netc`, the `link-can`
  check's two-node CAN image from `build_io.sh f407can`, the
  `link-openeth` and `esp32c3-openeth-kernel` checks' ESP-IDF Ethernet
  app from `build_esp32c3.sh openeth`, the `link-wifi` check's ESP-IDF
  Wi-Fi station from `build_esp32c3.sh wifi` (it fetches Espressif's
  Wi-Fi, PHY and coexistence libraries into the ESP-IDF tree, and needs
  the openeth app beside it), the `link-radio`
  check's Zephyr Bluetooth samples and the `link-154` check's Zephyr
  802.15.4 echo pair from `build_radio.sh`, the `fuzz-bus`
  and `fuzz-solve` checks' bus firmware from `build_io.sh g474busfuzz`);
- the C test plugins: `python3 -c "import sys; sys.path.insert(0,'tests/firmware'); import bench; bench.build_plugins('include')"`
  (reference traces recorded without them differ);
- `make` in `tests/firmware` and in each of `tests/firmware/arch/*`,
  `mips` (and again with `ENDIAN=el`), `riscv`, `xtensa`, `x86` and
  `tests/firmware/fuzz/arch`, with `make CPU=m23` in
  `tests/firmware/arch/v8m`, `make CPU=X` for each X of m3, m4, m7, m33
  and m55 in `tests/firmware/arch/mpu`, and `tests/firmware/fuzz/build.sh`
  (the fuzz images; without them the `corpus` check counts fewer than
  every trace run);
- `LADYBUG_PYTHON` set to a Python with the bindings' requirements (the
  repository's `.venv`) for the python check.
- `llvm-nm` (LLVM's binutils) on the PATH: several checks read the test
  images' symbols with it (`sym-p2im` skips without it, saying so).
- z3 (4.13.0 is the reference) on the PATH, or `LADYBUG_SMT` naming an
  SMT-LIB2 solver, for the `sym-z3`, `sym-p2im-z3` and `fuzz-solve-z3`
  checks (the build never links it).
- for the `unpack` check: the reference extractors' venv, `python3 -m
  venv .tmp/unpack-venv && .tmp/unpack-venv/bin/pip install
  --require-hashes -r tests/firmware/unpack/requirements.txt` (or
  `LADYBUG_UNPACK_VENV`), `firmware/fetch.sh --linux --products
  --unpack`, the ESP32-C3 images (and ESP-IDF's tree beside them),
  and mksquashfs, unsquashfs, cpio, binwalk, zstd, xz and 7z (7-Zip,
  the reference for SquashFS 3.x) on the PATH.

Run every ladybug and QEMU process under `timeout -s KILL N`: a guest that
spins forever is an ordinary outcome. `emu --json` writes its one object
to stdout (redirect it; there is no output-file option), and with
`"unmapped": "log"` stderr gets a line per unmodelled access -- send it to
a file, not to your context.

## Conventions

- Commit messages: `M<n> <item>: what changed` (see `git log`), the body
  saying why. Commit the source and its tests together.
- A finding outside the task in hand goes into PLAN.md under the milestone
  that found it, not into a silent fix.
- Text output is for people and stays stable; programs read `--json`
  (docs/json.md, versioned schemas, documented exit codes).
