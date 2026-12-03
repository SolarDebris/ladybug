#!/usr/bin/env python3
"""The standing gate: every check that must pass, one line of result each.

  percommit.py --commit HEAD                build it (bench.py's cache) and check it
  percommit.py --ladybug zig-out/bin/ladybug
  percommit.py --ladybug L --quick          the per-commit tier (below)
  percommit.py --commit HEAD --out DIR      keep each check's full output in DIR
  percommit.py --ladybug L --only snapshot,reader
  percommit.py --ladybug L -j 1             one check at a time
  percommit.py --list                       what it runs, and what each needs

Two tiers. The full run (no --quick) is every check below and belongs at
each milestone boundary, and before a merge. --quick is the per-commit
tier: unit, trace, determinism, snapshot, the disassemblers and arch --
the unit tests, the trace against the reference, and every architecture
against QEMU -- in about 4 minutes on a Debug build (the full run is
16-18 at -j 12 on this 24-CPU machine with other builds beside it, 77
at -j 1). --quick also narrows the slow checks (the readers, fastmem,
jit and tracejoin to a representative subset of runs, instr without its
bench, python-harness to its API, irqfz to 40 seeds), which matters only
when one of them is named with --only.

The checks run side by side as jobs on a pool (-j N, by default half the
CPUs, or one per GB of MemAvailable if that is fewer). Each has its own
scratch directory, which is its working directory and its $TMPDIR, so
no two share a temporary file or an output. A check
that runs its own threads takes that many of the N slots, and each one
declares roughly how much memory it needs; a job starts only when its
slots are free and the memory left (--mem, by default 3/4 of what is
available when the gate starts) covers it, so the heavy ones do not all
land at once. The longest start first. A few checks are split into
jobs (arch, one per architecture; instr, four of its steps) and still
report one line. The report keeps the order below, each line printed as
soon as it and every line above it are in, and a check's verdict does
not depend on -j. Before the pool starts, the arch suites' test programs
are built, so no two jobs run one `make` together, and then the
reference traces are recorded (once per reference build and rebuild of
the test programs). --out DIR also gets jobs.txt: each job's seconds and
peak memory, which is where the estimates in CHECKS come from.

The checks, in report order (every one is in-tree; the reference
binary for the trace comparison is --ref-ladybug, by default the oldest
build in bench.py's cache; its traces are recorded once, next to it, as
tracecheck.json):

  unit           `zig build test` in the build's source tree (the
                 repository for --ladybug, bench.py's checkout for --commit)
  trace          tracecheck.py: all 71 runs' traces against a reference
  trace-opt1     ... with --opt-after 1 (optimise every block at once)
  trace-defer    ... with --defer (deferred global writes)
  determinism    tracecheck.py --determinism: the same run twice, bit for bit
  optcheck       tools/optcheck.py: optimised == interpreted, 4 budgets
  fastmem        fastmem_check.py: the fast memory path changes no MMIO or hook
  snapshot       snapshot_check.py: snapshot and restore == the whole run
  snapfile       snapfile_reader_check.py: the file, read from its doc alone
  reader         trace_reader_check.py: the binary trace, from its doc alone
  render         trace_render_check.py: trace render == emu --trace
  snaptree       tools/snaptree_check.py: the in-memory snapshot tree
  revcheck       tools/revcheck.py: reverse execution against a forward run
  replay         replay_check.py (echo): console input typed through a pty,
                 recorded, and replayed twice -- console, trace and state
                 identical, a mid-session snapshot restored under the replay
                 finishes the same, bad logs refused (~5 s)
  instr          instr_check.py: the Lua hooks, --coverage (through
                 drcov_check.py) and --profile on GRBL, as four jobs
                 (instr itself is drcov; instr-hooks, instr-observe and
                 instr-bench the rest)
  fuzz           fuzz_check.py: `ladybug fuzz` on each family (PLAN.md M23
                 FZ-1) -- A64, RV32, MIPS, Xtensa and the ESP32-C3 find
                 fuzz/arch/target.c's planted bug at the recorded exec with
                 the recorded input, twice, and it replays under emu
                 --input; with MMIO models the status poll is inferred; and
                 the Cortex-M parser campaign's stats and queue are FZ-1's
                 parent's; the P2IM PLC and CNC with inferred models give
                 their recorded stats and models (M27 AG-3) (Xtensa and
                 the C3 skipped without their toolchain and ROM)
  fuzz-boot      fuzz_boot_check.py: snapshot fuzzing of a booted system
                 (PLAN.md M23 FZ-2) -- RV32 Linux booted to a user program's
                 prompt, and an ESP-IDF app on the ESP32-C3 to its own,
                 snapshotted there and fuzzed through the console: each
                 finds target.c's planted bug at the recorded exec, twice,
                 and the find replays from the snapfile in a fresh process
                 to the same stop and instruction count (skipped without
                 firmware/build_riscv32.sh's and build_esp32c3.sh fuzz's
                 images)
  fuzz-bugs      fuzz_check.py --m28: CmpLog, the sanitizers and crash
                 triage (PLAN.md M28 FZ-3..5) -- FZ-1's five targets from an
                 all-zero seed with --cmplog crash at the recorded exec,
                 twice, and replay; fuzz/arch/heap.c on a Cortex-M3 and
                 RV32 with --sanitize --cmplog --json: its overflow,
                 use-after-free and double free as the recorded buckets,
                 twice, each minimised input clean without the sanitizer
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
                 reach each firmware's console or main loop (skipped
                 without the images; ~25 s)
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
                 and on scaffold's stubs (not), run.py's stream parser on a
                 recorded transcript, its prompts in both modes (skipped
                 without the images; ~25 s)
  io             io_check.py: the target's world (PLAN.md M28 W4) on
                 firmware/build_io.sh's images, as jobs on one line --
                 io (bus: an STM32G474 HAL application with the library's
                 I2C/SPI and busdev's EEPROM, sensor, SSD1306 and NOR
                 flash holding FAT and LittleFS, host files written back,
                 the display's PNG), io-hw (recorded hardware: every
                 importer, diff --ref hw: agreeing and each divergence
                 kind, bus-level compares, the replay model), io-net
                 (lwIP on the MPS2-AN385's LAN9118: a scripted peer's
                 ARP, pings, TCP echo and UDP over a socket on ladybug and
                 on QEMU, a pcap replayed twice to the same bytes, packet
                 fuzzing finding the planted overflow, TAP refused with the
                 reason), io-usb (PLAN.md M28 IO-3: ST's USB Device
                 library CDC-ACM on the F407's OTG_FS, stm32_otg.lua,
                 exported over USB/IP and enumerated by a user-mode client
                 with CDC echoes and an unlink; the session recorded as a
                 seed; fuzzing it finds the planted overflow at the same
                 exec twice and the crash replays) (skipped without the
                 images; ~2 min)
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
  memwatch      memwatch_check.py: a write through a bit-band window is
                 reported where the byte changed, by the trace, an
                 on_write hook and the debugger's lw
  gdbstub        gdbstub_check.py: gdb -nx -batch against emu --gdb on each
                 arch's t_hello (break, registers, x, stepi, a watchpoint,
                 finish, reverse-stepi/-continue, monitor), every register
                 against the trace at the same instruction count (~10 s)
  formats        formats_check.py: every test ELF as Intel HEX, S-records,
                 raw (at --base and --base auto), uImage, FIT and Android
                 boot image runs to the ELF's trace; the base finder on
                 the Linux kernels and on random data; corrupt images
                 refused (~1 min)
  tracejoin      tools/tracejoin_check.py: every run with superblock traces
                 on and off -- state hash, stop and console identical
  jit            tools/jitcheck.py: every run with the JIT on and --no-jit,
                 as shipped and with every block compiled at once
  a-fastmem      a_fastmem_check.py: every arch/v7a test and a demand pager,
                 the fast memory path on vs --no-fast-mem (ARMv7-A; fastmem
                 covers the M profile)
  irqfz          tools/irqfz_check.py: 200 random hot loops under SysTick
                 (tools/xfz/gen3.py), traces and the optimiser on vs off
  hazard         tools/trace_hazard_check.py: the fixed cases traces can
                 get wrong (an interrupt at a hot block boundary, code a
                 chain overwrites, a hook's stop inside a chain)
  x86-fuzz       tools/x86_fuzz_diff.py: 100 random register programs
  x86-fuzz-mem   ... and 100 with memory operands, against unicorn
  x86-fuzz-32/16 ... 50 each in 32-bit protected and in real mode (memory
                 operands), against unicorn's UC_MODE_32 and UC_MODE_16
  x86-fuzz-sse   ... 50 + 50 (-mem) of SSE to SSE3 on edge-value XMM registers, half
                 with memory operands (XMM, MXCSR's controls, GPRs, flags)
  x86-kvm        kvm_check.py: each x86 test under KVM, the interpreter
                 started from a KVM snapshot at the start and every tenth
                 and compared register for register after every step
                 (skipped without /dev/kvm)
  *-disas        tools/{a64,mips,riscv,x86,xtensa}_disas_diff.py: each
                 disassembler against its reference on 60000 random words
                 (RISC-V's at both XLENs, and riscv(64)-gc-disas the gc
                 harts' F/D/B/Zicond, llvm-objdump where capstone 5 has
                 nothing; Xtensa's, objdump, for dc233c and lx106, skipped
                 without firmware/build_xtensa.sh's toolchain, and the
                 ESP32's against ESP-IDF's objdump, skipped without
                 firmware/build_esp32.sh's)
  a32-max-fuzz, a32-max-fuzz-t
                 tools/a32_fuzz_diff.py --max: 40 random programs of what
                 QEMU's max adds to AArch32 (FP16, RDM, DotProd, FHM, FCMA,
                 BF16, I8MM, JSCVT, SB), A32 and T32, against QEMU 11's
                 virt -cpu max, D0-D7/D16-D23 and FPSCR folded into every
                 line (PLAN.md M30 CV-3)
  riscv-gc-fuzz, riscv64-gc-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu: 30 random F/D/B
                 programs per XLEN against QEMU 11's gc hart, every
                 instruction's x, f and fcsr (PLAN.md M24)
  riscv64-h-fuzz tools/riscv_fuzz_diff.py --oracle qemu --hyp: 30 random
                 programs of H/VS/S/M CSR instructions, HLV/HSV, fences and
                 mode changes into VS/VU against QEMU 11's rv64 with h=on,
                 every instruction's x (PLAN.md M24 RVF-4)
  riscv-csr-fuzz, riscv64-csr-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu --fp --csr: 30
                 random F/D programs per XLEN with CSR instructions and
                 mstatus writes mixed in, against QEMU 11's gc hart
                 (PLAN.md M29 EX-3)
  riscv-trap-fuzz, riscv64-trap-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu --trap: 30 random
                 programs per XLEN of mip/mie/mideleg/medeleg writes, the
                 ACLINT's MSIP and mtimecmp, MIE/SIE, ECALL/EBREAK and
                 MRET/SRET to M, S and U (PMP open or not), with M and S
                 trap handlers, every instruction's trace line against
                 QEMU 11's gc hart on -icount (PLAN.md M30 EX-4)
  riscv64h-kvm   linux/riscv_virt.py --h: Linux with KVM on the H hart boots
                 a nested kernel under kvmtool to its panic, then the shell;
                 the whole console QEMU's byte for byte (the ReleaseFast
                 build; skipped without firmware/build_riscv64h.sh's images)
  rv32-smp-console
                 linux/riscv_virt.py --smp 2: the RV32 two-hart boot to the
                 shell, the whole console QEMU 11's -icount one byte for
                 byte, every timestamp (PLAN.md M30 EX-4; the ReleaseFast
                 build; skipped without firmware/build_riscv32.sh's images)
  a32-smp-console
                 linux/armsr_armv7.py --smp 2: armsr armv7 on two A15s to
                 the shell, its console to the first console input against
                 QEMU 11's -icount one (-seed 1) line for line, timestamps
                 included -- the first 68 lines, to QEMU's PL061, which the
                 machine does not have (PLAN.md M30 EX-4; the ReleaseFast
                 build; skipped without the image)
  python         tools/pycheck.py: the Python bindings' pytest suite
                 (python/tests, docs/python.md) against that build
  python-harness python_harness_check.py: this harness's bench and GRBL
                 analysis paths ported to the bindings, against the CLI's
                 own answers for the same runs
  run-c, run-lua run.py: the firmware tests, C and Lua plugins
  *-kernel       mips/kernel_check.py: the Malta kernels (both byte orders),
                 the RISC-V32, RISC-V64, RV64GC (M24) and RV64 H (RVF-4) ones, the x86-64 one (from
                 reset, through qboot), the Xtensa lx60 one and the AArch64
                 secure chain (TF-A, OP-TEE, Linux) against QEMU's trace, by
                 fingerprint; skipped without the images (firmware/fetch.sh,
                 firmware/build_riscv32.sh, build_riscv64.sh, build_riscv64gc.sh, build_riscv64h.sh,
                 build_x86_64.sh,
                 build_xtensa.sh, build_tfa.sh); rv32-smp-, rv64-smp-, a64-smp-,
                 a64-smp-gicv3- and a32-smp-kernel the two-core boots
                 (PLAN.md M19, M25), both
                 cores' trace by ladybug's own fingerprint
  a64-boot-stub  linux/boot_stub_check.py: armsr armv8 on one core from
                 reset, QEMU's -kernel boot stub first, its first 250,000
                 instructions against QEMU 11's trace (-icount, the tree it
                 passes; PLAN.md M30 EX-4; skipped without the image)
  a64-aa32-linux linux/arm64_aa32.py: a 32-bit static program under an arm64
                 Linux with COMPAT (PLAN.md M25 EL-2), its console and its
                 AArch32 instruction trace against QEMU's (the reference
                 build); skipped without firmware/build_arm64.sh's image;
                 a64-kvm-linux, linux/arm64_kvm.py: that kernel at EL2 with
                 KVM runs a nested Linux under kvmtool to its first console
                 line (PLAN.md M25 EL-1), the console QEMU's but for the
                 timestamps; a64-kvm-gicv3-linux the same on the GICv3
                 (ICH/ICV, the ITS; PLAN.md M29 CV-1)
  snapboot      linux/snapshot_boot_check.py: Linux boots (armsr armv8 on
                 GICv2, GICv3, two CPUs on each, the secure chain, armv7, RV32
                 with two harts) snapshotted mid-way, restored and run on:
                 snapfile and console the straight run's byte for byte, and
                 two straight runs' the same (PLAN.md M22); skipped without
                 the images
  esp32c3-hello  linux/esp32c3_hello.py: ESP-IDF's hello_world on the ESP32-C3,
                 two boots' console against Espressif's QEMU fork's
                 (skipped without firmware/build_esp32c3.sh's images); and
                 esp32c3-kernel, its trace from reset by fingerprint;
                 esp32c3-crypto (the reference build) and esp32c3-echo, M23's
                 crypto app and uart_echo (linux/esp32c3_crypto.py, _echo.py)
  esp32-hello    linux/esp32_hello.py: ESP-IDF's hello_world on the ESP32 (two
                 LX6 cores), two boots' console -- through the software reset
                 -- against Espressif's QEMU fork's, ESP-IDF's log timestamps
                 masked for now (skipped without firmware/build_esp32.sh's
                 images); esp32-kernel, both cores' trace from reset by
                 fingerprint, its first 55M instructions (the reference
                 build); and
                 esp32-isa, xtensa/esp32_isa.py: the ESP32 core's FPU,
                 booleans, options, run-time clock and two cores against the
                 fork's -M esp32 -kernel, trace for trace
  esp32s3-hello  linux/esp32s3_hello.py: hello_world on the ESP32-S3 (two
                 LX7 cores), two boots' console against the fork's
                 (firmware/build_esp32s3.sh's images); esp32s3-kernel, both
                 cores' trace from reset by fingerprint (the reference
                 build); esp32s3-isa, the LX7 core and every TIE opcode
                 against -M esp32s3 -kernel, trace for trace
  esp32s3-crypto linux/esp32s3_apps.py crypto: M29 CV-2's crypto app on the
                 S3's AES, SHA (the SHA-512 family), RSA, HMAC, DS and GDMA,
                 its console the fork's byte for byte (the reference build);
                 esp32s3-crypto-kernel, both cores' trace by fingerprint;
                 esp32s3-psram, the PSRAM app's console (the fork's -m 2M);
                 esp32s3-psram-oct(-kernel), the app on octal PSRAM (-m 4M
                 is_octal): console (timestamps masked) and 59M lines
  cv2-bus        bus_check.py: the nRF52's TWIM/SPIM (nrfx) and the ESP32-C3/
                 S3's I2C and SPI2 (ESP-IDF) on busdev.lua's devices, each
                 app's console and hwtrace lines (no QEMU models them)
  cv3-bus        bus_check.py: M30 CV-3's -- the nRF52840's SPIM3 hardware
                 chip select (nrfx), ESP-IDF's spi_master with DMA (GDMA's
                 SPI2 channel) and i2c_slave answering a master, on the
                 ESP32-C3 and S3
  esp32-emac     emac_check.py: ESP-IDF's esp_eth on the ESP32's EMAC
                 (esp32_emac.lua) answering io/netpeer.py's ARP, pings, TCP
                 echo and UDP (the reference build)
  x86-seabios    x86/seabios_check.py: SeaBIOS (QEMU's bios-256k.bin) on the
                 pc from reset past its boot prompt, its console QEMU's byte
                 for byte and 10M instructions by fingerprint; skipped
                 without that file or with another build of it
  arch         arch/run_arch.py --trace: every ARM profile, MIPS32
                 (both byte orders), RV32IMAC, RV64IMAC, Xtensa (dc233c and lx106)
                 and x86-64 against QEMU, one job per
                 architecture

A check whose feature the build does not have (exit 2, or a tool that is
not in the tree yet) is reported as "skipped", not as a failure. The exit
code is 1 if any check failed, 0 otherwise.
"""
from __future__ import annotations

import argparse
import dataclasses
import glob
import hashlib
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(REPO, "tools")
CACHE = os.path.join(os.environ.get("TMPDIR", "/tmp"), "ladybug-bench")


@dataclasses.dataclass
class Check:
    """One job. `cmd` is a script run with this interpreter ({lb} is the
    build, {ref} the reference build, {json} its recorded traces, {src} the
    build's source tree), or a program when `script` is False. `cpu` is how
    many threads it keeps busy, `mem` roughly its peak in GB, `est` its
    seconds on a Debug build (only the order jobs start in depends on it).
    A check whose `group` is set reports on its group's line."""
    name: str
    cmd: list
    cpu: int = 1
    mem: float = 0.25
    est: float = 60
    script: bool = True
    group: str | None = None


def C(name, cmd, **kw):
    return Check(name, cmd, **kw)


TRACE = [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--compare", "{json}", "--ref-ladybug", "{ref}"]
KERNEL = [f"{HERE}/mips/kernel_check.py", "--ladybug", "{lb}", "--max-insns", "20000000", "--fingerprint"]
# run_arch.py's names, in report order (the arch line).
ARCHES = ("v6m", "dspvfp", "v8m", "v8m23", "v81m", "a32", "v7a", "v8a32", "a64", "mips", "mipsel", "riscv", "riscv64",
          "xtensa", "xtensa-lx106", "x86")
# ... and their seconds on a Debug build where it is more than a few.
ARCH_EST = {"a64": 650, "v7a": 360, "riscv": 140, "riscv64": 200, "a32": 50, "dspvfp": 25, "mips": 20,
            "mipsel": 20, "xtensa": 60, "xtensa-lx106": 40}
# ... and their peak memory, in GB, where it is more than a little.
ARCH_MEM = {"v7a": 4.0, "riscv": 5.5, "riscv64": 5.5}

CHECKS = [
    C("unit", ["zig", "build", "test"], script=False, cpu=4, mem=2, est=30),
    C("trace", TRACE, est=130),
    C("trace-opt1", TRACE + ["--flags=--opt-after 1"], est=155),
    C("trace-defer", TRACE + ["--flags=--defer"], est=130),
    C("determinism", [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--determinism", "--repeat", "5"],
      est=10),
    C("optcheck", [f"{TOOLS}/optcheck.py", "{lb}"], cpu=8, est=90),
    C("fastmem", [f"{HERE}/fastmem_check.py", "--ladybug", "{lb}"], est=435),
    C("snapshot", [f"{HERE}/snapshot_check.py", "--ladybug", "{lb}"], est=350),
    C("snapfile", [f"{HERE}/snapfile_reader_check.py", "--ladybug", "{lb}"], est=400),
    C("reader", [f"{HERE}/trace_reader_check.py", "--ladybug", "{lb}", "--jobs", "3"], cpu=3, est=310),
    C("render", [f"{HERE}/trace_render_check.py", "--ladybug", "{lb}"], est=460),
    C("snaptree", [f"{TOOLS}/snaptree_check.py", "{lb}"], cpu=6, est=30),
    C("revcheck", [f"{TOOLS}/revcheck.py", "{lb}"], cpu=6, mem=5.5, est=150),
    # instr's steps are four jobs, the longest pole otherwise. A check split
    # into jobs reports on one line, the first job's (here drcov, which the
    # whole check ends with), or a failing job's.
    C("instr", [f"{HERE}/instr_check.py", "--ladybug", "{lb}", "--only", "drcov"],
      group="instr", est=150),
    C("instr-hooks", [f"{HERE}/instr_check.py", "--ladybug", "{lb}", "--only", "count,dump,line"],
      group="instr", est=250),
    C("instr-observe", [f"{HERE}/instr_check.py", "--ladybug", "{lb}", "--only", "early,observe"],
      group="instr", est=350),
    C("instr-bench", [f"{HERE}/instr_check.py", "--ladybug", "{lb}", "--only", "bench"],
      group="instr", est=420),
    C("replay", [f"{HERE}/replay_check.py", "--ladybug", "{lb}"], est=10),
    C("fuzz", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}"], cpu=6, est=60),
    C("fuzz-boot", [f"{HERE}/fuzz_boot_check.py", "--ladybug", "{lb}"], mem=1, est=100),
    C("fuzz-bugs", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}", "--m28"], cpu=6, est=60),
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
    # PLAN.md M28 W4 (IO-1..IO-4): one line, a job per part.
    C("io", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "bus"], group="io", est=30),
    C("io-hw", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "hw"], group="io", est=60),
    C("io-net", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "net"], group="io", est=40),
    C("io-usb", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "usb"], group="io", est=150),
    # PLAN.md M28 PK-1/PK-3.
    C("package", [f"{HERE}/package_check.py", "--ladybug", "{lb}"], cpu=4, mem=2, est=120),
    C("bdiff", [f"{HERE}/bdiff_check.py", "--ladybug", "{lb}"], est=60),
    C("memwatch", [f"{HERE}/memwatch_check.py", "--ladybug", "{lb}", "--strict"], est=5),
    C("gdbstub", [f"{HERE}/gdbstub_check.py", "--ladybug", "{lb}"], est=20),
    C("formats", [f"{HERE}/formats_check.py", "--ladybug", "{lb}", "--jobs", "6"], cpu=6, mem=1, est=245),
    C("tracejoin", [f"{TOOLS}/tracejoin_check.py", "{lb}"], est=50),
    C("jit", [f"{TOOLS}/jitcheck.py", "{lb}"], est=160),
    C("a-fastmem", [f"{HERE}/a_fastmem_check.py", "--ladybug", "{lb}"], est=40),
    C("irqfz", [f"{TOOLS}/irqfz_check.py", "{lb}", "--seeds", "0:200", "--jobs", "4"], cpu=4, est=440),
    C("hazard", [f"{TOOLS}/trace_hazard_check.py", "{lb}"], est=310),
    C("a64-disas", [f"{TOOLS}/a64_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("mips-disas", [f"{TOOLS}/mips_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("mipsel-disas", [f"{TOOLS}/mips_disas_diff.py", "--ladybug", "{lb}", "--count", "60000",
                       "--endian", "el"], est=2),
    C("riscv-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("riscv64-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000",
                        "--xlen", "64"], est=2),
    # The gc harts' F, D, B and Zicond (PLAN.md M24): capstone, and LLVM's
    # llvm-objdump where capstone 5 has nothing.
    C("riscv-gc-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000", "--gc"],
      est=4),
    C("riscv64-gc-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000", "--gc",
                           "--xlen", "64"], est=4),
    # ... and random F/D/B programs against QEMU 11 itself, every
    # instruction's x, f and fcsr compared.
    # QEMU max's AArch32 additions against QEMU 11 itself (PLAN.md M30 CV-3).
    C("a32-max-fuzz", [f"{TOOLS}/a32_fuzz_diff.py", "--ladybug", "{lb}", "--max", "--programs", "40",
                       "--length", "20"], est=30),
    C("a32-max-fuzz-t", [f"{TOOLS}/a32_fuzz_diff.py", "--ladybug", "{lb}", "--max", "--thumb", "--programs", "40",
                         "--length", "20", "--seed", "2"], est=30),
    C("riscv-gc-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                        "--bitmanip", "--programs", "30", "--length", "60"], est=60),
    C("riscv64-gc-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                          "--bitmanip", "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    # The H extension (PLAN.md M24 RVF-4): random programs in every mode,
    # VS and VU included, against QEMU 11's rv64 with h=on.
    C("riscv64-h-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--hyp",
                         "--programs", "30", "--length", "80", "--xlen", "64"], est=120),
    # QEMU 11's CSR ways on the older harts (PLAN.md M29 EX-3): CSRRS/CSRRC
    # of a zero register writing nothing, mstatus's SXL/UXL, sie/sip.
    C("riscv-csr-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                         "--csr", "--programs", "30", "--length", "60"], est=60),
    C("riscv64-csr-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                           "--csr", "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    # ... and interrupts, delegation and xRET with trap handlers (PLAN.md
    # M30 EX-4): the interrupt order, MRET's fault and its stale tval.
    C("riscv-trap-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--trap",
                          "--programs", "30", "--length", "60"], est=60),
    C("riscv64-trap-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--trap",
                            "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    C("x86-disas", [f"{TOOLS}/x86_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=5),
    # Xtensa's reference is binutils' objdump (capstone 5 has none), from
    # firmware/build_xtensa.sh's toolchain: skipped without it.
    C("xtensa-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000"], est=5),
    C("xtensa-lx106-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000",
                             "--core", "lx106"], est=5),
    # The ESP32's core against ESP-IDF's xtensa-esp32-elf objdump
    # (firmware/build_esp32.sh): skipped without it.
    C("xtensa-esp32-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000",
                             "--core", "esp32"], est=5),
    # The ESP32-S3's core and TIE against ESP-IDF's xtensa-esp32s3-elf
    # objdump (PLAN.md M23, ESP-3): skipped without it.
    C("xtensa-esp32s3-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "200000",
                               "--core", "esp32s3"], est=10),
    C("x86-fuzz", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "100"], est=30),
    C("x86-fuzz-mem", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "100", "--mem"],
      est=30),
    C("x86-fuzz-32", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--mem",
                      "--mode", "32"], est=15),
    C("x86-fuzz-16", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--mem",
                      "--mode", "16"], est=15),
    C("x86-fuzz-sse", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--sse"], est=15),
    C("x86-fuzz-sse-mem", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--sse",
                           "--mem"], est=15),
    C("x86-kvm", [f"{HERE}/kvm_check.py", "--ladybug", "{lb}"], cpu=2, mem=1.5, est=40),
    C("python", [f"{TOOLS}/pycheck.py", "{lb}"], est=5),
    C("python-harness", [f"{HERE}/python_harness_check.py", "--ladybug", "{lb}"], est=60),
    C("run-c", [f"{HERE}/run.py", "--no-build", "--ladybug", "{lb}", "--work", "{scratch}/work"], est=85),
    C("run-lua", [f"{HERE}/run.py", "--no-build", "--ladybug", "{lb}", "--lua", "--work", "{scratch}/work"],
      est=90),
    # The OpenWrt Malta kernel against QEMU -icount's trace, by fingerprint
    # (PLAN.md M13, MIPS-4); skipped without the image (firmware/fetch.sh).
    C("malta-kernel", KERNEL + [f"{HERE}/mips/expected/malta-be.kernel.sha1",
                                f"{REPO}/firmware/images/linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf"],
      mem=1, est=280),
    # ... and the little-endian one (MIPS-6).
    C("malta-le-kernel", KERNEL + [f"{HERE}/mips/expected/malta-le.kernel.sha1",
                                   "--machine", f"{REPO}/machines/malta-el.json",
                                   f"{REPO}/firmware/images/linux/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf"],
      mem=1, est=280),
    # The RISC-V32 kernel under OpenSBI (PLAN.md M13, RV-4); skipped without
    # the image (firmware/build_riscv32.sh).
    C("riscv-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv-virt.kernel.sha1",
                                "--machine", f"{REPO}/machines/riscv-virt-linux.json",
                                f"{REPO}/firmware/images/linux/riscv32/Image"],
      mem=1, est=230),
    # ... and the RISC-V64 one (M20, RV64-5); skipped without the image
    # (firmware/build_riscv64.sh).
    C("riscv64-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64-virt.kernel.sha1",
                                  "--machine", f"{REPO}/machines/riscv64-virt-linux.json",
                                  f"{REPO}/firmware/images/linux/riscv64/Image"],
      mem=1, est=230),
    # The RV64GC one (M24, RVF-3: F, D and the B parts, a hard-float
    # userland); skipped without the image (firmware/build_riscv64gc.sh).
    C("riscv64gc-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64gc-virt.kernel.sha1",
                                    "--machine", f"{REPO}/machines/riscv64gc-virt-linux.json",
                                    f"{REPO}/firmware/images/linux/riscv64gc/Image"],
      mem=1, est=230),
    # The H hart's (M24, RVF-4: KVM built in; OpenSBI with H); skipped
    # without the image (firmware/build_riscv64h.sh).
    C("riscv64h-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64h-virt.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv64h-virt-linux.json",
                                   f"{REPO}/firmware/images/linux/riscv64h/Image"],
      mem=1, est=230),
    # ... and that image's whole boot -- KVM, the nested guest under lkvm, the
    # shell -- its console QEMU's byte for byte (on the reference build: ~2.5G
    # instructions).
    C("riscv64h-kvm", [f"{HERE}/linux/riscv_virt.py", "--h", "--timeout", "900", "--ladybug", "{ref}",
                       "--record", "{scratch}/riscv64h.console",
                       "--compare", f"{HERE}/linux/expected/riscv64h-virt.qemu.console"], mem=1, est=60),
    # The x86-64 kernel on microvm under qboot, from reset (PLAN.md M14,
    # X86-6); skipped without the image (firmware/build_x86_64.sh).
    C("x86-kernel", KERNEL + [f"{HERE}/x86/expected/x86-microvm.kernel.sha1",
                              "--machine", f"{REPO}/machines/x86-microvm-linux.json",
                              f"{REPO}/firmware/images/linux/x86_64/bzImage"],
      mem=1, est=230),
    # The Xtensa lx60 kernel (dc233c; PLAN.md M20, XT-7); skipped without
    # the image (firmware/build_xtensa.sh).
    C("xtensa-kernel", KERNEL + [f"{HERE}/xtensa/expected/xtensa-lx60.kernel.sha1",
                                 "--machine", f"{REPO}/machines/xtensa-lx60-linux.json",
                                 f"{REPO}/firmware/images/linux/xtensa/Image.elf"],
      mem=1, est=230),
    # ESP-IDF's hello_world on the ESP32-C3 against Espressif's QEMU fork
    # (PLAN.md M20, ESP32-C3): two boots' console, and the trace from reset by
    # fingerprint; skipped without the images (firmware/build_esp32c3.sh).
    C("esp32c3-hello", [f"{HERE}/linux/esp32c3_hello.py", "--ladybug", "{lb}"], mem=1, est=40),
    C("esp32c3-kernel", KERNEL + [f"{HERE}/riscv/expected/esp32c3-hello.kernel.sha1",
                                  "--machine", f"{REPO}/machines/esp32c3.json",
                                  f"{REPO}/firmware/images/esp32c3/hello_world/flash.bin"],
      mem=1, est=200),
    # M23's ESP32-C3 apps (PLAN.md E1): the crypto blocks' console (400M
    # instructions: on the reference build, a Release one), and uart_echo
    # answering input recorded with --record-input, then replayed; skipped
    # without the images (firmware/build_esp32c3.sh apps).
    C("esp32c3-crypto", [f"{HERE}/linux/esp32c3_crypto.py", "--ladybug", "{ref}"], mem=1, est=30),
    C("esp32c3-echo", [f"{HERE}/linux/esp32c3_echo.py", "--ladybug", "{lb}"], mem=1, est=60),
    # The crypto app's trace: 400M instructions agree with the fork's
    # (recorded); the first 100M, through the SHA and AES self-tests, on the
    # reference build.
    C("esp32c3-crypto-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "100000000",
                                "--fingerprint", f"{HERE}/riscv/expected/esp32c3-crypto.kernel.sha1",
                                "--machine", f"{REPO}/machines/esp32c3.json",
                                f"{REPO}/firmware/images/esp32c3/crypto/flash.bin"], mem=1, est=200),
    # ESP-IDF's hello_world on the ESP32 against Espressif's QEMU fork (PLAN.md
    # M23, ESP-2): two boots' console (200M instructions, the reference
    # build; ESP-IDF's log timestamps masked until the two-core schedule after
    # the APP_CPU starts is the fork's -- PLAN.md's ESP-2 entry), both cores'
    # trace from reset by fingerprint as far as it agrees (55M), and the ESP32
    # core's own tests against the fork's -M esp32 -kernel; skipped without
    # the images (firmware/build_esp32.sh).
    C("esp32-hello", [f"{HERE}/linux/esp32_hello.py", "--ladybug", "{ref}", "--mask-times"], mem=1, est=30),
    C("esp32-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "55000000",
                       "--fingerprint", f"{HERE}/xtensa/expected/esp32-hello.kernel.sha1",
                       "--machine", f"{REPO}/machines/esp32.json",
                       f"{REPO}/firmware/images/esp32/hello_world/flash.bin"], mem=1, est=200),
    C("esp32-isa", [f"{HERE}/xtensa/esp32_isa.py", "--ladybug", "{lb}"], mem=1, est=240),
    # The ESP32-S3 (PLAN.md M23, ESP-3): its LX7 core and the TIE (every
    # opcode the fork translates, three random cases each, the vector
    # unit's state read back) against the fork's -M esp32s3 -kernel, trace
    # for trace; skipped without the images (firmware/build_esp32s3.sh).
    C("esp32s3-isa", [f"{HERE}/xtensa/esp32_isa.py", "--ladybug", "{lb}", "--core", "esp32s3"], mem=1, est=240),
    C("esp32s3-hello", [f"{HERE}/linux/esp32s3_hello.py", "--ladybug", "{ref}"], mem=1, est=30),
    C("esp32s3-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "79000000",
                         "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-hello.kernel.sha1",
                         "--machine", f"{REPO}/machines/esp32s3.json",
                         f"{REPO}/firmware/images/esp32s3/hello_world/flash.bin"], mem=1, est=200),
    # M29 CV-2's ESP32-S3 apps (PLAN.md): the crypto blocks and GDMA, the
    # console the fork's byte for byte (455M instructions: the reference
    # build), and both cores' trace from reset by fingerprint; skipped
    # without the images (firmware/build_esp32s3.sh apps).
    C("esp32s3-crypto", [f"{HERE}/linux/esp32s3_apps.py", "crypto", "--ladybug", "{ref}"], mem=1, est=40),
    C("esp32s3-crypto-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "90000000",
                                "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-crypto.kernel.sha1",
                                "--machine", f"{REPO}/machines/esp32s3.json",
                                f"{REPO}/firmware/images/esp32s3/crypto/flash.bin"], mem=1, est=220),
    # ... and PSRAM (machines/esp32s3-psram.json against the fork's -m 2M):
    # the chip on SPI1's CS1, its pages in the cache window, GDMA to them.
    C("esp32s3-psram", [f"{HERE}/linux/esp32s3_apps.py", "psram", "--ladybug", "{lb}"], mem=1, est=40),
    # Its trace from reset, both cores, by the fork's fingerprint: the first
    # 77M of 81.8M (ladybug's agrees through 77,897,413; PLAN.md M29 CV-2).
    # ... and on octal PSRAM (PLAN.md M30 CV-3): the console (its log
    # timestamps from 258 ms on masked) and both cores' trace from reset by
    # the fork's fingerprint, the first 59M lines.
    C("esp32s3-psram-oct", [f"{HERE}/linux/esp32s3_apps.py", "psram-oct", "--ladybug", "{lb}"], mem=1, est=40),
    C("esp32s3-psram-oct-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "59000000",
                                   "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-psram-oct.kernel.sha1",
                                   "--machine", f"{REPO}/machines/esp32s3-psram-oct.json",
                                   f"{REPO}/firmware/images/esp32s3/psram-oct/flash.bin"], mem=1, est=200),
    C("esp32s3-psram-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{ref}", "--max-insns", "77000000",
                               "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-psram.kernel.sha1",
                               "--machine", f"{REPO}/machines/esp32s3-psram.json",
                               f"{REPO}/firmware/images/esp32s3/psram/flash.bin"], mem=1, est=200),
    # The bus controllers no QEMU models (PLAN.md M29 CV-2): the nRF52's
    # TWIM/SPIM under nrfx, the ESP32-C3/S3's I2C and GP-SPI2 under ESP-IDF,
    # on busdev.lua's devices; skipped without the images.
    C("cv2-bus", [f"{HERE}/bus_check.py", "--ladybug", "{lb}", "--only", "nrf52,esp32c3,esp32s3"], mem=1, est=60),
    # ... and M30 CV-3's: SPIM3's hardware chip select, GP-SPI2 by GDMA,
    # the C3/S3 I2C as a slave.
    C("cv3-bus", [f"{HERE}/bus_check.py", "--ladybug", "{lb}", "--only", "nrf52-spim3,esp32c3-bus2,esp32s3-bus2"],
      mem=1, est=60),
    # ... and the ESP32's EMAC under ESP-IDF's esp_eth and lwIP, answering
    # io/netpeer.py (no QEMU has it); skipped without the image.
    C("esp32-emac", [f"{HERE}/emac_check.py", "--ladybug", "{ref}"], mem=1, est=40),
    # SeaBIOS on QEMU's pc from reset, past its boot prompt (PLAN.md M14,
    # X86-7): the console and a 10M-instruction fingerprint; skipped
    # without QEMU's bios-256k.bin of the pinned build.
    C("x86-seabios", [f"{HERE}/x86/seabios_check.py", "--ladybug", "{lb}"], mem=1, est=60),
    # The AArch64 secure boot chain -- TF-A, OP-TEE, Linux at EL2 (M20,
    # EL3-5); skipped without the images (firmware/build_tfa.sh).
    C("a64-secure-kernel", KERNEL + [f"{HERE}/linux/expected/tfa-virt.kernel.sha1",
                                     "--machine", f"{REPO}/machines/virt-a57-secure-linux.json",
                                     f"{REPO}/firmware/images/linux/tfa/Image"],
      mem=1, est=230),
    # Two cores (PLAN.md M19): the RISC-V32 and RISC-V64 Buildroot kernels
    # and the armsr armv8 one, both cores' interleaved trace (cpu=) by
    # fingerprint -- ladybug's own, its core 0's pc stream checked against
    # QEMU's -smp 2 when recorded (QEMU's own interleaving is not
    # repeatable under tracing); skipped without the images.
    C("rv32-smp-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv-virt-smp2.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv-virt-linux-smp2.json",
                                   f"{REPO}/firmware/images/linux/riscv32/Image"],
      mem=1, est=230),
    # ... and the RV32 one's whole boot to the shell, its console QEMU's
    # byte for byte, every timestamp (PLAN.md M30 EX-4: the schedule is
    # QEMU -icount's turn for turn to the first console input).
    C("rv32-smp-console", [f"{HERE}/linux/riscv_virt.py", "--smp", "2", "--ladybug", "{ref}",
                           "--machine", f"{REPO}/machines/riscv-virt-linux-smp2.json",
                           "--record", "{scratch}/rv32-smp2.console",
                           "--compare", f"{HERE}/linux/expected/riscv-virt-smp2.qemu.console"], mem=1, est=30),
    C("rv64-smp-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64-virt-smp2.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv64-virt-linux-smp2.json",
                                   f"{REPO}/firmware/images/linux/riscv64/Image"],
      mem=1, est=230),
    C("a64-smp-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv8-smp2.kernel.sha1",
                                  "--machine", f"{REPO}/machines/virt-a57-linux-smp2.json",
                                  f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # ... the armsr armv7 one on two Cortex-A15s (PLAN.md M25 MC-2) ...
    C("a32-smp-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv7-smp2.kernel.sha1",
                                  "--machine", f"{REPO}/machines/virt-a15-linux-smp2.json",
                                  f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # ... and its boot to the shell, the console to the first input QEMU
    # -icount's line for line to QEMU's PL061 (PLAN.md M30 EX-4).
    C("a32-smp-console", [f"{HERE}/linux/armsr_armv7.py", "--smp", "2", "--ladybug", "{ref}",
                          "--record", "{scratch}/armv7-smp2.console", "--timeout", "1200",
                          "--compare", f"{HERE}/linux/expected/armsr-armv7-smp2.qemu.console", "--agree", "68"],
      mem=1, est=150),
    # ... and on the GICv3, a redistributor per core (PLAN.md M25 MC-1).
    C("a64-smp-gicv3-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv8-gicv3-smp2.kernel.sha1",
                                        "--machine", f"{REPO}/machines/virt-a57-gicv3-linux-smp2.json",
                                        f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # The one-core arm64 boot from reset, QEMU's -kernel boot stub first
    # (PLAN.md M30 EX-4): 250,000 instructions against QEMU's trace.
    C("a64-boot-stub", [f"{HERE}/linux/boot_stub_check.py", "--ladybug", "{lb}", "--work", "{scratch}/stub"],
      mem=1, est=60),
    # A 32-bit process under an arm64 Linux with COMPAT (PLAN.md M25 EL-2):
    # its console and its AArch32 instructions against QEMU's; skipped
    # without firmware/build_arm64.sh's image.
    C("a64-aa32-linux", [f"{HERE}/linux/arm64_aa32.py", "--ladybug", "{ref}", "--work", "{scratch}/aa32"],
      mem=1, est=120),
    # ... and KVM in it (PLAN.md M25 EL-1): at EL2 it runs a nested Linux
    # to its first console line, the console QEMU's; skipped without
    # firmware/build_arm64.sh's kvm/Image.
    C("a64-kvm-linux", [f"{HERE}/linux/arm64_kvm.py", "--ladybug", "{ref}", "--work", "{scratch}/kvm"],
      mem=1.5, est=90),
    # ... and on the GICv3 (PLAN.md M29 CV-1): KVM over ICH/ICV, the
    # host's ITS and LPIs.
    C("a64-kvm-gicv3-linux", [f"{HERE}/linux/arm64_kvm.py", "--ladybug", "{ref}", "--gic", "3",
                              "--work", "{scratch}/kvm3"], mem=1.5, est=60),
    # A Linux boot snapshotted mid-way and restored ends in the straight
    # run's snapfile and console, byte for byte, and two straight runs agree
    # (PLAN.md M22, D1): armsr armv8 (GICv2, GICv3, two CPUs), the secure
    # chain, armsr armv7, RV32 with two harts; skipped without the images.
    C("snapboot", [f"{HERE}/linux/snapshot_boot_check.py", "--ladybug", "{lb}", "--jobs", "3"], cpu=3, mem=1.5,
      est=150),
] + [C(f"arch-{a}", [f"{HERE}/arch/run_arch.py", "--arch", a, "--trace", "--ladybug", "{lb}",
                     "--max-insns", "300000"], group="arch", est=ARCH_EST.get(a, 20),
                     mem=ARCH_MEM.get(a, 0.25)) for a in ARCHES]

# The per-commit tier (--quick).
# Seconds into the run after which a wide job that does not fit stops the
# ones behind it from starting: it would otherwise wait on narrow ones.
STARVE = 60

QUICK_TIER = ("unit", "trace", "determinism", "snapshot", "a64-disas", "mips-disas", "mipsel-disas",
              "riscv-disas", "riscv64-disas", "riscv-gc-disas", "riscv64-gc-disas", "x86-disas", "xtensa-disas",
              "xtensa-lx106-disas", "xtensa-esp32-disas", "xtensa-esp32s3-disas", "arch")

# --quick: extra arguments that narrow the slow checks. The runs named here
# cover every trace formatter and plugin kind -- v6m, dspvfp (FP registers in
# the line), v8m TrustZone, v81m, a32, a board test, MicroPython with C and
# with Lua plugins, CNC, and both fuzz replays -- which is what the readers
# can actually regress on; the full set re-reads 71 runs of the same shapes.
# upy-lua and cnc are left out: they are 2-3M-instruction runs that cost most
# of the time and add no record shape the others lack (upy-c covers plugins,
# t_lob covers alias records, the fuzz replays cover injection).
QUICK_ONLY = ("arch/v6m/t_ldst,arch/dspvfp/t_vfp,arch/v8m/m33/t_sau_tt,arch/v81m/t_lob,"
              "arch/a32/v5te/t_modes,tests/mps2-an385/t_except,upy-c,fuzz/")
QUICK = {"reader": ["--only", QUICK_ONLY],
         "tracejoin": ["--only", QUICK_ONLY],
         "jit": ["--only", QUICK_ONLY],
         "snapfile": ["--only", QUICK_ONLY],
         "fastmem": ["--only", QUICK_ONLY],
         # instr's bench step is 10 bench runs; the hook checks are the point.
         "instr": ["--only", "drcov"],
         "instr-hooks": ["--only", "count,dump"],
         "instr-observe": ["--only", "early,observe"],
         "instr-bench": None,
         # cnc-long and the GRBL analysis dominate; api covers the surface a
         # harness leans on and runs in a couple of seconds.
         "python-harness": ["--only", "api"],
         "irqfz": ["--seeds", "0:40"]}

# run.py verdicts that are not "pass" and never will be: no oracle models
# them. Anything else in its summary is a regression.
RUN_OK_STATUSES = {"pass", "exception-unverified", "systick-unverified", "oracle-limited"}

# run.py's pass count at the time this gate was written: fewer means a
# regression, more means the floor should be raised.
RUN_PASS_FLOOR = 60


def build(commit) -> str:
    """Build a commit through bench.py (its cache, ReleaseFast) and return it."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "bench.py"), "--commit", commit,
                        "--runs", "1", "--only", "t_alu"], capture_output=True, text=True)
    m = re.search(r"^builds: (\S+)", r.stdout, re.M)
    if not m:
        sys.exit(f"percommit: bench.py did not build {commit}:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    lb = os.path.join(CACHE, m.group(1), "zig-out", "bin", "ladybug")
    if not os.path.exists(lb):
        sys.exit(f"percommit: {lb} is missing after a build of {commit}")
    return lb


def reference_record(ref) -> str | None:
    """The reference build's traces as tracecheck.py --record writes them, kept
    next to that build so it is recorded once per reference, not per commit.
    Named by the build and the tree that runs it: builds installed side by
    side (--prefix DIR/bin) share that directory, and a gate run from
    another worktree records paths into its own tree."""
    key = hashlib.sha256(f"{os.path.realpath(ref)}\0{REPO}".encode()).hexdigest()[:12]
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(ref))), f"tracecheck-{key}.json")
    newest = os.path.getmtime(ref)
    try:   # ... and once per rebuild of the programs it runs
        sys.path.insert(0, HERE)
        import tracecheck
        newest = max([newest] + [os.path.getmtime(w["image"]) for w in tracecheck.runs()
                                 if os.path.exists(w["image"])])
    except Exception:
        pass
    if os.path.exists(path) and os.path.getmtime(path) >= newest:
        return path
    r = subprocess.run([sys.executable, os.path.join(HERE, "tracecheck.py"),
                        "--ladybug", ref, "--record", path], capture_output=True, text=True)
    if not os.path.exists(path):
        print(f"percommit: could not record the reference traces: {(r.stdout + r.stderr)[-300:]}")
        return None
    return path


def reference(exclude) -> str | None:
    cands = sorted(glob.glob(os.path.join(CACHE, "*", "zig-out", "bin", "ladybug")),
                   key=os.path.getmtime)
    return next((c for c in cands if os.path.realpath(c) != os.path.realpath(exclude)), None)


def prebuild():
    """Each arch suite's `make`, once, before any job starts: arch-mips and
    arch-mipsel share a directory (as do the v8m pair, and arch-v7a with
    a-fastmem), and two makes of one tree at once can each see the other's
    half-written object. The jobs still run theirs, which are then no-ops.
    The firmware test programs too: run-c and run-lua each `make` them when
    tests/firmware/build is missing, and in a fresh tree they did it at once."""
    subprocess.run(["make", "-s", "-C", HERE], capture_output=True)
    sys.path.insert(0, os.path.join(HERE, "arch"))
    try:
        import run_arch
    except Exception as e:   # an older tree, or a missing oracle module
        print(f"percommit: arch suites not prebuilt ({type(e).__name__}: {e})")
        return
    seen = set()
    for a in run_arch.ARCHES.values():
        d = os.path.normpath(os.path.join(run_arch.HERE, a["dir"]))
        key = (d, tuple(a["make"]))
        if key not in seen:
            seen.add(key)
            subprocess.run(a["make"], cwd=d, capture_output=True)


def summarise(name, out, rc):
    """The last line that looks like a verdict, and whether it reads as a pass."""
    lines = [l for l in out.splitlines() if l.strip()]
    if name.startswith("run-"):
        # run.py exits 1 unless every case is a "pass", and a few can never be
        # (no oracle models them). So the rule is a whitelist, not a blacklist
        # of words: every status in the summary must be "pass" or one of the
        # known-permanent ones, and the pass count must not have fallen.
        # (A blacklist missed crash=, timeout=, unsupported-insn= and
        # unmapped-access=, which the pass floor only catches when an existing
        # case regresses, not when a new case is added broken.)
        s = next((l for l in reversed(lines) if l.startswith("summary:")), lines[-1] if lines else "")
        counts = dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", s))
        n = counts.get("pass", 0)
        unexpected = sorted(k for k, v in counts.items() if k not in RUN_OK_STATUSES and v)
        ok = n >= RUN_PASS_FLOOR and not unexpected
        return s + (f"   [unexpected: {', '.join(unexpected)}]" if unexpected else ""), ok
    if name == "determinism":
        n, bad = sum("deterministic" in l for l in lines), sum("NONDET" in l for l in lines)
        return f"{n} deterministic, {bad} not", rc == 0 and not bad
    if name == "snapshot":
        keep = [l for l in lines if re.match(r"^(runs|refuse|diff):", l)]
        return " ".join(keep), rc == 0
    if name == "unit" and rc == 0:
        return "zig build test: every test passed", True
    return (lines[-1] if lines else "(no output)"), rc == 0


@dataclasses.dataclass
class Result:
    text: str
    rc: int
    secs: float
    maxrss_gb: float


def run_job(argv, scratch, env, cwd, procs, lock) -> Result:
    """One check in its scratch directory; stdout then stderr, as the serial
    gate read them. Its own session, so an interrupt takes its children."""
    t = time.time()
    with open(os.path.join(scratch, ".stdout"), "w+b") as so, \
            open(os.path.join(scratch, ".stderr"), "w+b") as se:
        try:
            p = subprocess.Popen(argv, stdout=so, stderr=se, stdin=subprocess.DEVNULL, env=env, cwd=cwd,
                                 start_new_session=True)
        except OSError as e:
            return Result(f"{argv[0]}: {e}", 2, 0.0, 0.0)
        with lock:
            procs.add(p)
        _, status, ru = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        with lock:
            procs.discard(p)
        so.seek(0)
        se.seek(0)
        text = (so.read() + se.read()).decode("utf-8", errors="replace")
    return Result(text, p.returncode, time.time() - t, ru.ru_maxrss / (1 << 20))


# Memory a job slot is budgeted by default: most checks peak well under it,
# and --mem keeps the few big ones (CHECKS' mem=) from landing together.
JOB_GB = 1.0


def default_jobs(avail) -> int:
    """Half the CPUs, but no more slots than MemAvailable has JOB_GBs: on a
    machine whose memory something else holds, the gate runs narrower
    rather than into swap."""
    n = max(1, (os.cpu_count() or 2) // 2)
    return max(1, min(n, int(avail / JOB_GB))) if avail else n


def mem_available_gb() -> float | None:
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / (1 << 20)
    except OSError:
        pass
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--commit")
    g.add_argument("--ladybug")
    ap.add_argument("--ref-ladybug", help="the build whose traces are the reference")
    ap.add_argument("--out", help="keep each check's full output in this directory")
    ap.add_argument("--only", help="a comma-separated subset of the check names")
    ap.add_argument("--quick", action="store_true",
                    help="the per-commit tier (unit, trace, determinism, snapshot, the disassemblers,"
                         " arch), with the slow checks narrowed if --only names them")
    ap.add_argument("-j", "--jobs", type=int,
                    help="checks side by side, in CPU slots (default: half the CPUs, and no more"
                         f" than one per {JOB_GB:g} GB of MemAvailable)")
    ap.add_argument("--mem", type=float,
                    help="GB the jobs together may plan to use (default: 3/4 of MemAvailable)")
    ap.add_argument("--scratch", help="where the jobs' scratch directories go (default: a new"
                                      " directory under tests/firmware/.cache, removed afterwards)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if a.list:
        print(__doc__)
        return 0
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug) if a.ladybug else build(a.commit or "HEAD")
    src = REPO if a.ladybug else os.path.dirname(os.path.dirname(os.path.dirname(lb)))
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    want = a.only.split(",") if a.only else list(QUICK_TIER) if a.quick else None
    avail = mem_available_gb()
    slots = max(1, a.jobs if a.jobs else default_jobs(avail))
    mem = a.mem if a.mem else max(4.0, 0.75 * avail) if avail else 1e9
    ref = a.ref_ladybug or reference(lb)
    print(f"percommit: {lb}" + (f"\n  reference: {ref}" if ref else "\n  reference: none (trace checks skipped)"))

    # Report lines in order: a check is one line, a group (arch) one line for
    # all its jobs. `lines[key]` is filled as results come in.
    order, jobs, members = [], [], {}
    lines: dict[str, list] = {}
    bad = skipped = 0

    def selected(c):
        return not want or c.name in want or (c.group and c.group in want)

    for c in CHECKS:
        if not selected(c):
            continue
        key = c.group or c.name
        if key not in members:
            order.append(key)
            members[key] = []
        members[key].append(c)
        if c.script and not os.path.exists(c.cmd[0]):
            lines[key] = [f"{c.name:<12} skipped (no {os.path.relpath(c.cmd[0], REPO)})"]
            skipped += 1
            continue
        if not c.script and not shutil.which(c.cmd[0]):
            lines[key] = [f"{c.name:<12} skipped (no {c.cmd[0]})"]
            skipped += 1
            continue
        if "{ref}" in c.cmd and not ref:
            lines[key] = [f"{c.name:<12} skipped (no reference build)"]
            skipped += 1
            continue
        if a.quick and c.name in QUICK and QUICK[c.name] is None:
            continue
        jobs.append(c)

    # The arch suites are built before the reference traces are recorded:
    # tracecheck.py runs their programs too, and a reference recorded on a
    # program `make` then rebuilds would disagree with every later run.
    if any(c.group == "arch" or c.name in ("a-fastmem", "run-c", "run-lua") or "{ref}" in c.cmd
           for c in jobs):
        prebuild()
    ref_json = reference_record(ref) if ref and any("{ref}" in c.cmd for c in jobs) else None
    for c in jobs[:]:
        if "{ref}" in c.cmd and not ref_json:
            lines[c.name] = [f"{c.name:<12} skipped (no reference build)"]
            skipped += 1
            jobs.remove(c)

    root = os.path.abspath(a.scratch) if a.scratch else None
    if root:
        os.makedirs(root, exist_ok=True)
    else:
        os.makedirs(os.path.join(HERE, ".cache"), exist_ok=True)
        root = tempfile.mkdtemp(prefix="percommit-", dir=os.path.join(HERE, ".cache"))
    results: dict[str, Result] = {}
    done: queue.Queue = queue.Queue()
    procs: set = set()
    lock = threading.Lock()
    started: dict[str, float] = {}

    def start(c):
        started[c.name] = time.time()
        scratch = os.path.join(root, c.name)
        os.makedirs(os.path.join(scratch, "tmp"), exist_ok=True)
        fmt = dict(lb=lb, ref=ref or "", json=ref_json or "", scratch=scratch, src=src)
        full = [x.format(**fmt) for x in c.cmd]
        full = ([sys.executable] + full) if c.script else full
        if a.quick:
            full += QUICK.get(c.name) or []
        env = dict(os.environ, TMPDIR=os.path.join(scratch, "tmp"), PYTHONDONTWRITEBYTECODE="1")
        cwd = src if c.name == "unit" else scratch

        def go():
            try:
                r = run_job(full, scratch, env, cwd, procs, lock)
            except Exception as e:   # never leave the pool waiting
                r = Result(f"percommit: {type(e).__name__}: {e}", 1, 0.0, 0.0)
            done.put((c, r))
        threading.Thread(target=go, daemon=True).start()

    def report(key) -> list | None:
        """The finished line(s) for one report entry, or None while a job of
        it is still running."""
        if key in lines:
            return lines[key]
        cs = [c for c in members[key] if c in jobs]
        if any(c.name not in results for c in cs):
            return None
        nonlocal bad, skipped
        if key == "arch":
            out = []
            for c in cs:
                r = results[c.name]
                m = re.search(r"(\d+)/(\d+) arch tests match", r.text)
                out.append(f"{c.name[5:]} {m.group(0).split(' ')[0] if m else 'FAIL'}")
                bad += r.rc != 0 or not m or m.group(1) != m.group(2)
            return [f"{'arch':<12} " + ", ".join(out)]
        c = cs[0]
        r = results[c.name]
        if len(cs) > 1:
            # A check split into jobs (instr): the first is the check's own
            # line; a failing job's last words replace it.
            failing = [results[x.name] for x in cs if results[x.name].rc not in (0, 2)]
            r = Result((failing[0] if failing and r.rc in (0, 2) else r).text,
                       r.rc if r.rc == 2 or not failing else 1,
                       sum(results[x.name].secs for x in cs), max(results[x.name].maxrss_gb for x in cs))
        if r.rc == 2:
            skipped += 1
            return [f"{c.name:<12} skipped ({(r.text.strip().splitlines() or ['exit 2'])[-1][:90]})"]
        line, ok = summarise(c.name, r.text, r.rc)
        bad += not ok
        return [f"{c.name:<12} {'' if ok else 'FAIL '}{line[:140]}  [{r.secs:.0f}s]"]

    printed = 0

    def flush():
        nonlocal printed
        while printed < len(order):
            got = report(order[printed])
            if got is None:
                return
            lines[order[printed]] = got
            for l in got:
                print(l)
            printed += 1

    # Longest first; one at a time, in report order, so each line comes as
    # soon as its check is done.
    pending = sorted(jobs, key=lambda c: -c.est) if slots > 1 else list(jobs)
    running: dict[str, Check] = {}
    t0 = time.time()
    try:
        flush()
        while pending or running:
            used = sum(min(c.cpu, slots) for c in running.values())
            planned = sum(c.mem for c in running.values())
            for c in list(pending):
                if used + min(c.cpu, slots) <= slots and (planned + c.mem <= mem or not running):
                    pending.remove(c)
                    running[c.name] = c
                    used += min(c.cpu, slots)
                    planned += c.mem
                    start(c)
                elif c.cpu > 1 and used + min(c.cpu, slots) > slots and time.time() - t0 > STARVE:
                    # A wide job the narrow ones have overtaken for a while
                    # keeps the slots that come free, or it never runs.
                    break
            c, r = done.get()
            del running[c.name]
            results[c.name] = r
            if a.out:
                open(os.path.join(a.out, c.name + ".txt"), "w").write(r.text)
            flush()
    except KeyboardInterrupt:
        with lock:
            for p in procs:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        raise
    finally:
        if a.out and results:
            with open(os.path.join(a.out, "jobs.txt"), "w") as f:
                f.write(f"# -j {slots}, --mem {mem:.0f} GB, wall {time.time() - t0:.0f}s\n")
                for name, r in sorted(results.items(), key=lambda kv: -kv[1].secs):
                    f.write(f"{name:<16} {r.secs:7.0f}s  from {started[name] - t0:5.0f}s"
                            f"  maxrss {r.maxrss_gb:5.2f} GB  rc {r.rc}\n")
        if not a.scratch:
            shutil.rmtree(root, ignore_errors=True)
        for d in (HERE, os.path.join(HERE, "arch"), TOOLS):
            subprocess.run(["rm", "-rf", os.path.join(d, "__pycache__")])
    # run.py used to leave each case's `ladybug.trace` in .cache/work (about
    # 1.1 GB for the whole set); the gate now gives it a scratch directory,
    # but a work directory from an older run is still dead weight. The oracle
    # traces beside it (.cache/<case>-<oracle>-...) are kept: they cost a
    # QEMU run to rebuild.
    work = os.path.join(HERE, ".cache", "work")
    if os.path.isdir(work):
        subprocess.run(["rm", "-rf", work])
    print(f"percommit: {bad} failed, {skipped} skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
