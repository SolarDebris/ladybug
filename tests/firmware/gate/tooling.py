"""The gate's checks of the tools around the emulator: the agent-facing JSON
and MCP server, rehosting (scaffold, the model library, HLE), static
analysis, the importers, packaging, bdiff and the Python bindings (PLAN.md
M31 ST-6).

--list's entries:

  agent         agent_check.py: the agent-facing tools (PLAN.md M27) on the
                 P2IM PLC, MicroPython (micro:bit, models removed) and the
                 ESP32-C3 hello_world (timers removed) -- emu --json and its
                 setup/usage failures, --stop-on unmodelled (exit 4), the
                 MMIO report's polls (inferred bits, SVD names), scaffold's
                 machines and models moving each boot on, inspect/disas
                 --json (skipped without the images; ~5 s)
  mcp            mcp_check.py: `ladybug mcp` driven by a scripted MCP client
                 (PLAN.md M27 AG-4/5) -- both protocol eras, tool errors;
                 the PLC's rehosting loop (run until unmodelled, the report,
                 scaffold from it, edit a model, reload, restore, rerun past
                 the stall); `diff` finding a planted 16550 LSR bug against
                 QEMU, a recorded trace and on the command line (skipped
                 without the images or qemu-system-riscv32; ~15 s)
  agent_trial    agent_trial_check.py: M27 AG-7's acceptance trial as a
                 regression -- the machine files and models fresh agents wrote
                 for the STM32G474 HAL application and the FE310 hello
                 (tests/firmware/agent-trial/) reach their consoles
                 (expected.txt, QEMU sifive_e's), and scaffold's first round
                 names each one's first poll bit (skipped without
                 firmware/build_agent_trial.sh's images; ~60 s)
  library        library_check.py: the peripheral model library (PLAN.md
                 M28 RH-1) against scaffold's stubs -- the same rehosting
                 loop from the same first machine on the P2IM PLC and CNC,
                 MicroPython, AG-7's STM32G474 and FE310 firmware; the
                 library's boots get further by the report's summary and
                 reach each firmware's console or main loop, and from
                 scaffold's first round with the family's models (M32
                 RE-4) as far in no more rounds; pinned SDK examples on
                 the bench parts' first rounds to their consoles (M32
                 RE-6: the RP2040's two cores, boot2 through XIP_SSI)
                 (skipped without the images, firmware/build_library.sh's
                 among them; ~25 s)
  hle            hle_check.py: high-level emulation of functions (PLAN.md
                 M28 RH-2) -- the STM32G474 HAL firmware to its ticks with
                 no peripheral modelled, the library's machine without its
                 UART and timers plus three replaced HAL calls, trace
                 marking, every frontend's calling convention on its
                 t_hello (and Thumb-to-ARM interworking), ESP-IDF's
                 hello_world to esp_restart, the error paths (skipped
                 without the images; ~20 s)
  identify       identify_check.py: `ladybug identify` (PLAN.md M28 RH-3) on
                 the P2IM firmware, AG-7's STM32G474 app, ESP-IDF's ESP32-C3
                 apps and MicroPython, as if stripped: precision and recall
                 against each ELF's own symbols, floors at the measured
                 numbers; the PLC with its symbol table zeroed and as a raw
                 .bin, emu --names on it (skipped without the images or
                 pyelftools; ~15 s)
  triage         triage_check.py: `ladybug triage` (PLAN.md M28 RH-4) -- the
                 PLC's, MicroPython's, the ESP32-C3's, Zephyr's, Espruino's
                 and the ESP32's facts (RTOS/SDK/compiler and versions, the
                 vector table), the static device map against real runs'
                 device accesses (floors at the measured shares), stripped
                 and raw, the MCP tools (skipped without the images; ~100 s)
  ghidra         ghidra_check.py: the Ghidra/IDA importers' input (triage and
                 identify JSON, drcov as Lighthouse reads it) and, where
                 Ghidra is installed, tools/ghidra/LadybugImport.java run
                 headless on the stripped PLC and MicroPython (PLAN.md M28
                 PK-2; skipped without the images; ~20 s)
  analysis       analysis_check.py: data-flow queries and reverse execution
                 as tools (PLAN.md M28 AN-1, AN-2) on GRBL given a `$$` line --
                 `emu --taint/--dataflow` and MCP's dataflow tool: which
                 console byte decides which branch, where it lands; MCP's
                 reverse tool: who last wrote the line buffer, registers N
                 back, a register's last change, goto (skipped without the
                 image; ~35 s)
  fork           fork_check.py: forked MCP sessions (PLAN.md M28 AG-8) --
                 AG-7's STM32G474 firmware forked four ways from a
                 snapshot with candidate models, compared to `tick 2` in
                 parallel, the best kept (skipped without
                 build_agent_trial.sh's images; ~40 s)
  agent_bench    agent_bench_check.py: the rehosting benchmark's scoring
                 and fixtures (PLAN.md M28 AG-9; never an agent) -- the task
                 file, score.py on every task's reference machine (reached)
                 and on scaffold's stubs (not), scaffold's first round with
                 the family's library models (reached: M32 RE-4), run.py's
                 stream parser on a
                 recorded transcript, its prompts in both modes (skipped
                 without the images; ~25 s)
  agent_bench_long agent_bench_long_check.py: the benchmark's long tasks
                 (PLAN.md M32 RE-5), on the ReleaseFast build: the RISC-V
                 Linux board with a SiFive SPI flash -- the start machine
                 stalls in the controller's probe after 6.8 billion
                 instructions, the scripted solution reaches the flash's
                 partitions from reset, and through `ladybug mcp` a
                 snapshot before the probe, the model added and `reload`
                 reach them in a few million (skipped without
                 build_riscv32.sh's image; ~5 min)
  package        package_check.py: the release packaging (PLAN.md M28
                 PK-1) -- tools/release.py packs this build's prefix as a
                 tarball and a wheel; the tarball's ladybug runs hello,
                 the wheel installs offline into a fresh venv and its
                 console script, bindings and MCP server work from
                 there; tools/setup.sh's dry run; and zig build
                 cross-compiles for aarch64 Linux and macOS (~2 min)
  bdiff          bdiff_check.py: `ladybug bdiff` (PLAN.md M28 PK-3) on
                 planted changes -- the test app built twice (a fixed
                 range check, every function moved) and the P2IM PLC
                 with a branch inverted, with symbols and stripped
                 (identify's names): the divergence named where it was
                 planted (skipped without zig or the PLC; ~1 min)
  python         tools/pycheck.py: the Python bindings' pytest suite
                 (python/tests, docs/python.md) against that build
  python-harness python_harness_check.py: this harness's bench and GRBL
                 analysis paths ported to the bindings, against the CLI's
                 own answers for the same runs
  ci             ci_check.py: `ladybug ci`, the GitHub Action's command
                 (PLAN.md M31 RE-1, docs/ci.md), on a throwaway repository
                 of the bdiff app (base v1, head v2): --build --base-ref
                 with four checks (console, a regression, a recorded-trace
                 diff, QEMU), bdiff's divergence in the summary, the step
                 summary, the dry-run comment and a local stand-in for the
                 GitHub API (created, then edited) (skipped without zig,
                 git or qemu-system-riscv32; ~80 s)
  unpack         unpack_check.py: `ladybug unpack` (PLAN.md M33 FT-1) against
                 reference extractors -- every extracted file's sha256 and
                 link's target: cpio -i, Python's zipfile, imgtool, esptool
                 image-info and gen_esp32part.py on the ESP32-C3 flash
                 images, uf2conv.py on MicroPython's Pico UF2, binwalk on
                 TRX/TP-Link/SEAMA, Python's gzip/lzma, ESP-IDF's otatool
                 for the OTA slot, unsquashfs, 7-Zip on SquashFS 3.x,
                 jefferson, ubireader on UBI and UBIFS, xz -t on streams
                 with a flipped byte; hostile archives write nothing outside
                 DIR; a 4 MiB adversarial blob per format within a time
                 and memory bound (skipped without the images, the tools
                 or .tmp/unpack-venv; ~60 s)
"""

from . import C, HERE, TOOLS

CHECKS = [
    C("agent", [f"{HERE}/agent_check.py", "--ladybug", "{lb}"], est=10),
    C("mcp", [f"{HERE}/mcp_check.py", "--ladybug", "{lb}"], est=30),
    C("agent_trial", [f"{HERE}/agent_trial_check.py", "--ladybug", "{lb}"], est=60),
    C("library", [f"{HERE}/library_check.py", "--ladybug", "{lb}"], est=25),
    C("hle", [f"{HERE}/hle_check.py", "--ladybug", "{lb}"], est=20),
    # PLAN.md M28 RH-3/RH-4/PK-2.
    C("identify", [f"{HERE}/identify_check.py", "--ladybug", "{lb}"], est=15),
    C("triage", [f"{HERE}/triage_check.py", "--ladybug", "{lb}"], est=100),
    C("ghidra", [f"{HERE}/ghidra_check.py", "--ladybug", "{lb}"], cpu=2, mem=2, est=25),
    C("analysis", [f"{HERE}/analysis_check.py", "--ladybug", "{lb}"], est=35),
    C("fork", [f"{HERE}/fork_check.py", "--ladybug", "{lb}"], cpu=3, est=40),
    C("agent_bench", [f"{HERE}/agent_bench_check.py", "--ladybug", "{lb}"], est=25),
    # PLAN.md M32 RE-5: boots of billions of instructions, so ReleaseFast.
    C("agent_bench_long", [f"{HERE}/agent_bench_long_check.py", "--ladybug", "{fast}"], mem=1, est=320),
    # PLAN.md M28 PK-1/PK-3.
    C("package", [f"{HERE}/package_check.py", "--ladybug", "{lb}"], cpu=4, mem=2, est=120),
    C("bdiff", [f"{HERE}/bdiff_check.py", "--ladybug", "{lb}"], est=60),
    C("python", [f"{TOOLS}/pycheck.py", "{lb}"], est=5),
    C("python-harness", [f"{HERE}/python_harness_check.py", "--ladybug", "{lb}"], est=60),
    # PLAN.md M31 RE-1.
    C("ci", [f"{HERE}/ci_check.py", "--ladybug", "{lb}"], est=80),
    # PLAN.md M33 FT-1.
    C("unpack", [f"{HERE}/unpack_check.py", "--ladybug", "{lb}"], est=45),
]

QUICK_TIER = ()
# cnc-long and the GRBL analysis dominate; api covers the surface a
# harness leans on and runs in a couple of seconds.
QUICK = {"python-harness": ["--only", "api"]}
SUMMARY = {}
