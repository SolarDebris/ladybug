# The rehosting benchmark (PLAN.md M28 AG-9)

A fixed set of firmware images, each with a goal, for measuring how well a
fresh agent rehosts with ladybug's tools and the rehost skill -- and for
catching a change to the tools or the skill that makes agents slower.

| File | What |
|---|---|
| `tasks.json` | the tasks (`ladybug.agent-bench-tasks/1`): image, SVD, other inputs (`inputs`: a mask ROM), goal (console text, or a function reached), budget in instructions, time limit, a reference machine |
| `prompt.md` | what an agent is told: the image, the goal, the output contract (`OUT/machine.json`), the skill, the tools, the rules |
| `score.py` | runs a machine on a task's image and says whether it reaches the goal (`ladybug.agent-bench-score/1`) |
| `run.py` | the runner: a headless Claude Code per task, the stream parsed, the result scored (`ladybug.agent-bench/1`) |
| `reference/` | known-good machines where the repository has none (the PLC's, from the model library; RE-3's two, written by hand) |
| `fixtures/stream.jsonl` | a recorded agent stream, for the parser's test |

The tasks: AG-7's two trial images (an STM32G474 HAL application, an FE310
bare-metal hello), RH-1's targets (GRBL on an STM32F407, the Modbus PLC
on an STM32F429, MicroPython on the micro:bit) and M31 RE-3's two RTOS
images on SoC families the others lack (`firmware/build_agent_bench.sh`):
a Zephyr 3.7.1 application on the nRF52840 and a FreeRTOS V11.1.0 one on
the RP2040, the latter with the chip's mask ROM as a second input
(`inputs` in tasks.json: each is named in the prompt). Both references
are hand-written machines in `reference/`.

One task is long (M32 RE-5, `"long": true`): *linux-riscv32-spi*, where a
round is expensive, to measure whether agents take the short way
(`snapshot`, `reload`, `fork`, `reverse`; or `emu --snapshot-at` and
`--restore`). The agent starts from a machine (`start`: `inputs/
linux-riscv32-spi/`, copied into its output directory, its paths outside
made absolute): Linux 6.12 under OpenSBI on QEMU's RISC-V virt board, whose
device tree adds a SiFive SPI controller with a W25Q128 flash and a
command line with the kernel's full memory test. The kernel reaches the
controller about 6.8 billion instructions after reset (about 2 minutes
on ReleaseFast), oopses there and panics (`stall` in tasks.json); the
goal is the flash's second partition registered, a few million
instructions later. The reference is a hand-written `sifive_spi.lua`.
Because each boot takes minutes, its checks run on a ReleaseFast build in
the gate's `agent_bench_long` (`tests/firmware/agent_bench_long_check.py`:
the stall where tasks.json says, the scripted solution from reset, and
the MCP loop from a snapshot before the probe); `agent_bench` skips it.

| Directory | What |
|---|---|
| `inputs/` | what a task starts from (`start`): the board so far |
| `results/` | recorded bench runs (RE-5 on): run.py's `results.json` per arm, each run with a `summary` of its transcript (what the agent did, how it ran the firmware) |

## Running it

```sh
zig build -Doptimize=ReleaseFast --prefix /tmp/lb-rel
python3 tests/agent-bench/run.py --ladybug /tmp/lb-rel/bin/ladybug            # every task, MCP mode
python3 tests/agent-bench/run.py --ladybug ... --tasks fe310-hello --mode cli  # one task, no MCP server
python3 tests/agent-bench/run.py --ladybug ... --repeat 3 --jobs 2 --out results/
python3 tests/agent-bench/run.py --ladybug ... --dry-run                       # prompts and commands only
```

It needs the Claude Code CLI (`claude`, or `--claude PATH`), logged in,
and the images (`firmware/fetch.sh`, `firmware/build_agent_trial.sh`).
Each agent runs `claude -p ... --output-format stream-json` in its own
directory under `--out`, with `--strict-mcp-config` (in `mcp` mode
`--mcp-config` names `ladybug mcp`, its only server; in `cli` mode it has
none -- a subagent cannot register an MCP server with itself, M27 AG-7
found, so a headless CLI is how an agent gets one) and `--allowedTools`
limited to file tools, the ladybug binary, `timeout` and a few shell
commands for looking at files. Nothing needs the network beyond the
agent's own API. The agent is told not to read the repository's `tests/`
and `firmware/` (the answers are there); `looked_at_answers` in the
results says if it did.

**It costs agent tokens** (about $0.40 and 2-5 minutes per task at the
time of writing), so it is not in the gate; the gate's `agent_bench` check
covers its scoring and parsing without an agent.

## Scoring a machine by hand

```sh
python3 tests/agent-bench/score.py --ladybug zig-out/bin/ladybug g474-hal path/to/out/
```

Exit 0 when the goal is reached within the task's budget, 1 when not.
