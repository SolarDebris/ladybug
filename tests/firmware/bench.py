#!/usr/bin/env python3
"""ladybug performance benchmark: MIPS and wall time for a fixed set of workloads.

  bench.py --commit A B C           build those commits (ReleaseFast) and time them
  bench.py --ladybug PATH ...       time existing binaries
  bench.py ... --runs 5 --qemu      5 runs each, plus QEMU's wall time where the
                                    workload has a QEMU board
  bench.py ... --json out.json      also write the results as JSON
  bench.py ... --compare base.json  print the ratio to an earlier --json result
                                    (with several builds, ratios are to the first)
  bench.py ... --only loop,upy-c    a subset (names below)
  bench.py ... --flags "--opt-after 1"   extra `emu` options for every run
  bench.py ... --fuzz               also the snapshot fuzzing campaigns'
                                    executions per second (fuzz-linux,
                                    fuzz-esp32c3; --only picks them too)

Timing noise: where a binary's file pages land changes its speed by 10-15%
here, so every timed run uses a fresh copy of the binary (a new file, a new
placement), and with several builds the runs are interleaved build by build
(run 1 of every build, then run 2, ...) so placement and any drift average
out across them rather than favouring one.

A commit is exported with `git archive` into --cache (default
$TMPDIR/ladybug-bench/<sha>), deps/ copied from the working tree, and built
with `zig build -Doptimize=ReleaseFast`; the C plugins in
tests/firmware/plugins are rebuilt against that commit's include/ before its
runs. The workloads themselves (firmware, machine files, Lua models) always
come from the working tree, so every commit runs the same thing.

Instruction counts: a workload either runs to a fixed --max-insns (count =
that), or to its own end (WFI after DONE) and its count is taken once from
`ladybug emu --trace` from `--state-hash`'s retired count, one untraced
run of the same image that is then timed. Every run's console output
is checked for the workload's marker, so a wrong-result run is reported, not
timed. MIPS = instructions / median wall time. QEMU (plain TCG, no tracing)
is timed from launch to its console showing the same marker, so it includes
QEMU's start-up, as ladybug's time includes its own.

Workloads:
  loop        tight ALU/load-store loop, Cortex-M3, mps2-an385 (~200M insns)
  t_alu       tests/firmware t_alu, mps2-an385 (runs to DONE)
  t_vfp       arch/dspvfp t_vfp, stm32f4-fpu (runs to DONE)
  upy-c       MicroPython micro:bit, C plugins, 100M insns
  upy-lua     MicroPython micro:bit, Lua plugins, 100M insns
  cnc         P2IM CNC (GRBL) boot to its "Grbl 0.8c ['$' for help]" prompt
  cnc-long    P2IM CNC, 50M insns (steady state after the prompt)
  irq-loop    bench/irqloop.c: a hot loop of short blocks under SysTick at
              eight periods, ~9.1M insns. The case superblock traces once
              ran an interrupt handler inline for (tools/trace_hazard_check.py)
  smc         bench/smc.c: a RAM function patched from a hot loop, ~5.4M insns
  a-mmu       arch/v7a/src/b_mmuram.c on virt-a15 (Cortex-A15): the
              short-descriptor MMU on, identity-mapped, and a load/store loop
              across four 1 MB sections, 17.1M insns (DONE at 17079924; QEMU
              gives the same DONE 8599a21c). S2's A-profile half
  a32-alu     arch/a32 t_alu (ARMv5TE), versatilepb, 250k insns (DONE by ~200k;
              the A32 runtime idles in a loop rather than stopping)
  a64-loop, a32-loop, a64-branchy, a32-branchy
              loop.c and branchy.c built for AArch64 (virt-a53, arch/a64's
              runtime) and for A32 (virt-a15, arch/v7a's): what an A64
              instruction costs against an A32 one, on the same C (M21).
              Their runtimes spin after DONE, so each runs to a count just
              past it (83.9M, 96.4M, 18.0M, 18.4M)
  mmio-poll   bench/mmio_poll.c: MMIO polling (UART STATE, SysTick CVR) next to
              RAM loads/stores, mps2-an385 with the C plugin (~ 25M insns)
  mmio-lua    the same with the Lua CMSDK UART (mps2-an385-lua)
  branchy     bench/branchy.c: short blocks and tight loops, mps2-an385
              (~18M insns; the hottest blocks are 2-8 instructions, against
              loop's 15-18, so block dispatch dominates rather than hiding)
  tz-ram      arch/v8m/src/b_ramloop.c on mps2-an505 (Cortex-M33, secure):
              a load/store-heavy loop over a 4 KiB table, ~17M insns. The
              fast memory path is off whenever the address space has an MMU
              and the Security Extension installs one, so this is the run
              that shows what that costs

Fuzzing workloads (--fuzz; PLAN.md M23 FZ-2), executions per second rather
than MIPS: fuzz_boot_check.py's targets, each booted once per build to its
prompt and snapshotted, then a campaign of a fixed number of execs from
that snapshot (its seed and seed packet, no --stop-on-crash), timed from
launch (the snapfile's load and the prime included) to the end:
  fuzz-linux    RV32 Linux, target.c as a user program, input on the 16550
                (FUZZ_ITERS["linux"] execs)
  fuzz-esp32c3  the ESP-IDF app on the ESP32-C3, input on UART0
                (FUZZ_ITERS["esp32c3"] execs)

Boots (--boots; PLAN.md M26 SP-1), wall time to a console line rather than
MIPS: every Linux boot and ESP firmware the gate has, ladybug's and QEMU's
(or Espressif's fork's) the same boot as the gate's own linux/*.py and
oracles run it -- the same machine files, images and QEMU command lines,
-icount and all -- timed from launch to the same console text, then
killed. Runs alternate (ladybug, QEMU, ladybug, ...), each ladybug run on
a fresh copy of the binary; the medians and their ratio are reported, one
line per end point (a boot with several, such as RV64H's host and its
nested guest, is timed once to each):
  bench.py --ladybug L --boots [--only armv8,rv32] [--runs 3] [--no-qemu]
  bench.py --list-boots             the boots and their end points
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
IMAGES = os.path.join(REPO, "firmware", "images")
BENCH_BUILD = os.path.join(HERE, "bench", "build")
LOOP_ITERS = 100000   # ~ 97M instructions
POLL_ITERS = 4000     # ~ 25M instructions
BRANCHY_ITERS = 2000  # ~ 18M instructions, in blocks of 2-8
TZ_ITERS = 4000       # ~ 17M instructions, almost all loads and stores
IRQ_ITERS = 400000    # ~ 9.1M insns, SysTick at eight periods (see bench/irqloop.c)
SMC_ITERS = 200000    # ~ 5.4M insns, a RAM function patched from a hot loop
AMMU_ITERS = 3500     # DONE at 17079924 instructions (the v7-A runtime idles after it)
AMMU_INSNS = 17_100_000

CC = ["clang", "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft",
      "-ffreestanding", "-fno-builtin", "-nostdlib", "-O1", "-Wall", "-DBOARD_MPS2_AN385",
      "-I", os.path.join(HERE, "src")]


def build_atomic(elf: str, build) -> str:
    """`elf`, built by `build(tmpdir) -> path` if it is not there yet: the
    objects and the link go to a private directory and the result is renamed
    into place. The gate runs its checks side by side and several build the
    same workload, so a file built in place (or a shared common.o) could be
    read half-written by another check; `rename` is atomic, and whichever
    copy lands last is the same bytes."""
    if os.path.exists(elf):
        return elf
    os.makedirs(os.path.dirname(elf), exist_ok=True)
    d = tempfile.mkdtemp(dir=os.path.dirname(elf), prefix=".build-")
    try:
        os.replace(build(d), elf)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return elf


def build_loop(iters: int, prog: str = "loop") -> str:
    def build(d):
        objs = []
        for src, name in ((os.path.join(HERE, "bench", prog + ".c"), f"{prog}_{iters}.o"),
                          (os.path.join(HERE, "src", "common.c"), "common.o")):
            o = os.path.join(d, name)
            proc.run(CC + [f"-DITERS={iters}", "-c", "-o", o, src], 300, check=True, stdout=None, stderr=None)
            objs.append(o)
        out = os.path.join(d, "out.elf")
        proc.run(["ld.lld", "-T", os.path.join(HERE, "src", "link.ld"), "--gc-sections", "-nostdlib",
                  "--defsym=FLASH_BASE=0x00000000", "--defsym=RAM_SIZE=0x10000", "-o", out] + objs, 300,
                 check=True, stdout=None, stderr=None)
        return out
    return build_atomic(os.path.join(BENCH_BUILD, f"{prog}_{iters}.elf"), build)


# ARMv8-M (Cortex-M33, secure) for the TrustZone workloads: the fast memory
# path is off whenever the address space has an MMU, and the Security
# Extension installs one, so these are the runs M12.P's S2 is aimed at.
V8M = os.path.join(HERE, "arch", "v8m")
CC_V8M = ["clang", "--target=thumbv8m.main-none-eabi", "-mcpu=cortex-m33", "-mcmse", "-mthumb",
          "-O1", "-g", "-ffreestanding", "-fno-builtin", "-nostdlib", "-Wall",
          "-I", os.path.join(V8M, "src")]


def build_v8m(iters: int, prog: str = "b_ramloop") -> str:
    """A v8-M bench firmware, linked for mps2-an505's secure world."""
    def build(d):
        objs = []
        for src, name in ((os.path.join(V8M, "src", prog + ".c"), f"{prog}_m33_{iters}.o"),
                          (os.path.join(V8M, "src", "rt.c"), f"rt_m33_{iters}.o")):
            o = os.path.join(d, name)
            proc.run(CC_V8M + [f"-DITERS={iters}", "-c", "-o", o, src], 300, check=True, stdout=None, stderr=None)
            objs.append(o)
        out = os.path.join(d, "out.elf")
        proc.run(["ld.lld", "-T", os.path.join(V8M, "src", "link.ld"), "-o", out] + objs, 300,
                 check=True, stdout=None, stderr=None)
        return out
    return build_atomic(os.path.join(BENCH_BUILD, f"{prog}_m33_{iters}.elf"), build)


# ARMv7-A (Cortex-A15 on QEMU's virt) for the A-profile MMU workload, built
# with arch/v7a's runtime (start.S, rt.c, svc.c) and link script.
V7A = os.path.join(HERE, "arch", "v7a")
CC_V7A = ["clang", "--target=armv7a-none-eabi", "-mcpu=cortex-a15", "-marm", "-O1", "-g",
          "-ffreestanding", "-fno-builtin", "-nostdlib", "-Wall", "-DUART_BASE=0x09000000",
          "-I", os.path.join(V7A, "src")]


def build_v7a(iters: int, prog: str = "b_mmuram") -> str:
    """A v7-A bench firmware, linked as arch/v7a's tests are."""
    def build(d):
        objs = []
        for src in (prog + ".c", "start.S", "rt.c", "svc.c"):
            o = os.path.join(d, f"{os.path.splitext(src)[0]}_v7a_{iters}.o")
            cc = CC_V7A
            if src == prog + ".c":
                # The workload itself as ARMv5TE: see the note in b_mmuram.c.
                cc = [x for x in CC_V7A if not x.startswith(("--target", "-mcpu"))] + \
                     ["--target=armv5te-none-eabi", "-mcpu=arm926ej-s"]
            proc.run(cc + [f"-DITERS={iters}", "-c", "-o", o, os.path.join(V7A, "src", src)], 300,
                     check=True, stdout=None, stderr=None)
            objs.append(o)
        # start.o first, as arch/v7a's Makefile links it: the vector table leads.
        objs = [objs[1], objs[0]] + objs[2:]
        out = os.path.join(d, "out.elf")
        proc.run(["ld.lld", "-T", os.path.join(V7A, "src", "link.ld"), "-o", out] + objs, 300,
                 check=True, stdout=None, stderr=None)
        return out
    return build_atomic(os.path.join(BENCH_BUILD, f"{prog}_v7a_{iters}.elf"), build)


# The same bench C (loop.c, branchy.c) for the A profile, per instruction
# set: AArch64 with arch/a64's runtime (virt-a53) and A32 with arch/v7a's
# (virt-a15), bench/aprof/common.h standing in for the M-profile one. What
# A64 costs per instruction against A32 is the comparison these make.
A64 = os.path.join(HERE, "arch", "a64")
CC_A64 = ["clang", "--target=aarch64-none-elf", "-mcpu=cortex-a53", "-O1", "-g", "-ffreestanding",
          "-fno-builtin", "-nostdlib", "-mgeneral-regs-only", "-Wall"]


def build_aprof(isa: str, prog: str, iters: int) -> str:
    os.makedirs(BENCH_BUILD, exist_ok=True)
    elf = os.path.join(BENCH_BUILD, f"{prog}_{isa}_{iters}.elf")
    if os.path.exists(elf):
        return elf
    rt = A64 if isa == "a64" else V7A
    cc = (CC_A64 if isa == "a64" else CC_V7A) + ["-I", os.path.join(HERE, "bench", "aprof"),
                                                 "-I", os.path.join(rt, "src")]
    srcs = [os.path.join(HERE, "bench", prog + ".c")] + \
        [os.path.join(rt, "src", s) for s in (("start.S", "vectors.S", "rt.c") if isa == "a64"
                                               else ("start.S", "rt.c", "svc.c"))]
    objs = []
    for src in srcs:
        o = os.path.join(BENCH_BUILD, f"{os.path.splitext(os.path.basename(src))[0]}_{prog}_{isa}_{iters}.o")
        proc.run(cc + [f"-DITERS={iters}", "-c", "-o", o, src], 300, check=True, stdout=None, stderr=None)
        objs.append(o)
    # The runtime's start.o first, as the arch Makefiles link it.
    objs = [objs[1]] + [objs[0]] + objs[2:]
    proc.run(["ld.lld", "-T", os.path.join(HERE, "bench", "aprof", isa + ".ld"), "-o", elf] + objs, 300,
             check=True, stdout=None, stderr=None)
    return elf


def W(name, machine, image, marker, max_insns=None, qemu=None, needs=None):
    return dict(name=name, machine=machine, image=image, marker=marker, max_insns=max_insns,
                qemu=qemu, needs=needs)


def workloads():
    m = lambda f: os.path.join(HERE, "machines", f)
    upy = os.path.join(IMAGES, "cortex-m", "micropython-microbit.elf")
    cnc = os.path.join(IMAGES, "fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf")
    return [
        W("loop", m("mps2-an385.json"), ("loop", LOOP_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("t_alu", m("mps2-an385.json"), os.path.join(HERE, "build/mps2-an385/t_alu.elf"),
          r"DONE [0-9a-f]{8}", qemu=["-M", "mps2-an385"]),
        W("t_vfp", m("stm32f4-fpu.json"), os.path.join(HERE, "arch/dspvfp/build/t_vfp.elf"),
          r"DONE [0-9a-f]{8}", qemu=["-M", "netduinoplus2"]),
        W("upy-c", m("nrf51-microbit.json"), upy, r">>> ", max_insns=100_000_000),
        W("upy-lua", m("nrf51-microbit-lua.json"), upy, r">>> ", max_insns=100_000_000),
        W("cnc", m("stm32f4.json"), cnc, r"Grbl 0\.8c \['\$' for help\]", max_insns=71_000),
        W("cnc-long", m("stm32f4.json"), cnc, r"Grbl 0\.8c \['\$' for help\]", max_insns=50_000_000),
        W("mmio-poll", m("mps2-an385.json"), ("mmio_poll", POLL_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("mmio-lua", m("mps2-an385-lua.json"), ("mmio_poll", POLL_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("branchy", m("mps2-an385.json"), ("branchy", BRANCHY_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("tz-ram", m("mps2-an505.json"), lambda: build_v8m(TZ_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an505", "-cpu", "cortex-m33"]),
        W("irq-loop", m("mps2-an385.json"), ("irqloop", IRQ_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("smc", m("mps2-an385.json"), ("smc", SMC_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("a-mmu", os.path.join(REPO, "machines", "virt-a15.json"), lambda: build_v7a(AMMU_ITERS),
          r"DONE 8599a21c", max_insns=AMMU_INSNS,
          qemu=["-M", "virt,highmem=off", "-cpu", "cortex-a15", "-m", "256"]),
        W("a32-alu", os.path.join(REPO, "machines", "versatilepb.json"),
          os.path.join(HERE, "arch/a32/build/v5te/t_alu.elf"), r"DONE [0-9a-f]{8}",
          max_insns=250_000, qemu=["-M", "versatilepb", "-cpu", "arm926"], needs="armv5te"),
        W("a64-loop", os.path.join(REPO, "machines", "virt-a53.json"),
          lambda: build_aprof("a64", "loop", LOOP_ITERS), r"DONE [0-9a-f]+",
          max_insns=84_000_000,
          qemu=["-M", "virt", "-cpu", "cortex-a53"]),
        W("a32-loop", os.path.join(REPO, "machines", "virt-a15.json"),
          lambda: build_aprof("a32", "loop", LOOP_ITERS), r"DONE [0-9a-f]+",
          max_insns=96_500_000,
          qemu=["-M", "virt,highmem=off", "-cpu", "cortex-a15", "-m", "256"]),
        W("a64-branchy", os.path.join(REPO, "machines", "virt-a53.json"),
          lambda: build_aprof("a64", "branchy", BRANCHY_ITERS), r"DONE [0-9a-f]+",
          max_insns=18_100_000,
          qemu=["-M", "virt", "-cpu", "cortex-a53"]),
        W("a32-branchy", os.path.join(REPO, "machines", "virt-a15.json"),
          lambda: build_aprof("a32", "branchy", BRANCHY_ITERS), r"DONE [0-9a-f]+",
          max_insns=18_500_000,
          qemu=["-M", "virt,highmem=off", "-cpu", "cortex-a15", "-m", "256"]),
    ]


# ---------------------------------------------------------------------------
# Snapshot fuzzing (--fuzz): executions per second.

FUZZ_ITERS = {"linux": 1000, "esp32c3": 20000}


def bench_fuzz(builds, a, only, copies, results):
    sys.path.insert(0, HERE)
    import fuzz_boot_check as F  # noqa: E402
    for name, t in F.TARGETS.items():
        wname = f"fuzz-{name}"
        if (only and wname not in only) or (not only and not a.fuzz):
            continue
        if not all(os.path.exists(p) for p in [t["image"]] + t["needs"]):
            print(f"{wname:<12} missing {t['image']}")
            continue
        if name == "linux":
            proc.run(["make", "-s", "-C", F.ARCH, "build/fz-linux-rv32.cpio"], 1800,
                     check=True, stdout=None, stderr=None)
        iters = FUZZ_ITERS[name]
        for label, exe, inc in builds:
            build_plugins(inc)
            work = tempfile.mkdtemp(prefix="ladybug-bench-fuzz-")
            try:
                snap = os.path.join(work, "boot.snap")
                F.snapshot(exe, t, snap)
                times = []
                execs = None
                for _ in range(a.runs):
                    cp = fresh_copy(exe, copies)
                    out = os.path.join(work, "run")
                    shutil.rmtree(out, ignore_errors=True)
                    os.makedirs(os.path.join(out, "seeds"))
                    with open(os.path.join(out, "seeds", "packet"), "wb") as f:
                        f.write(F.PACKET)
                    cmd = [cp, "fuzz", "--machine", t["machine"], t["image"], "--start", "snapshot:" + snap,
                           "--console-input", "--end-output", F.PROMPT] + t["flags"] + \
                          ["--corpus", os.path.join(out, "seeds"), "--out", os.path.join(out, "out"),
                           "--seed", str(t["seed"]), "--iters", str(iters), "--max-insns", str(t["max_insns"])]
                    t0 = time.monotonic()
                    p = proc.run(cmd, 3600, text=True, raises=True)
                    times.append(time.monotonic() - t0)
                    os.unlink(cp)
                    m = re.search(r"done: (\d+) execs", p.stdout)
                    execs = int(m.group(1)) if m else None
                if execs is None:
                    print(f"{wname:<12} {label}: the campaign did not finish")
                    continue
                med = statistics.median(times)
                r = dict(execs=execs, median_s=med, min_s=min(times), execs_per_s=execs / med, runs=len(times))
                results[label][wname] = r
                print(f"{wname:<12} {label:<12} {execs:>8} execs {med:>9.3f} {min(times):>8.3f} "
                      f"{r['execs_per_s']:>9.1f} execs/s")
            finally:
                shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Boots (--boots): wall time to the same console text, ladybug against QEMU.

def _linux(name, alias=None):
    """A fresh copy of linux/NAME.py (each configure_* mutates its module)."""
    import importlib.util
    sys.path.insert(0, os.path.join(HERE, "linux"))
    sys.path.insert(0, HERE)
    spec = importlib.util.spec_from_file_location(alias or name, os.path.join(HERE, "linux", name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def Boot(name, lb, qemu, marks, image, qemu_env=None, files=(), what=""):
    """`lb`: ladybug's arguments after `emu`; `qemu`: the reference's argv,
    where "{serial}" (a file the console goes to, else stdout) and
    "{efuse}" (a scratch copy of files[0]) are filled in per run; `marks`:
    [(label, regex, count, send)] -- the time at the count'th match of
    regex after the previous mark, then `send` (bytes or None) typed in."""
    return dict(name=name, lb=lb, qemu=qemu, marks=marks, image=image, qemu_env=qemu_env or {},
                files=list(files), what=what)


OPENWRT_ENTER = rb"Please press Enter to activate this console\."
LOGIN = rb"login: $"


def boots():
    out = []
    ow = [("enter", OPENWRT_ENTER, 1, None)]
    br = [("login", LOGIN, 1, None)]
    for smp in (1, 2):
        A = _linux("armsr_armv7", f"armv7_{smp}")
        if smp == 2:
            A.configure_smp()
        out.append(Boot(f"armv7{'-smp2' if smp == 2 else ''}", ["-M", A.LADYBUG_MACHINE, "--console-in", "-", A.IMAGE],
                        A.QEMU + ["-kernel", A.IMAGE, "-append", A.APPEND], ow, A.IMAGE,
                        what=f"OpenWrt armsr armv7, Cortex-A15 x{smp}, to procd's 'press Enter'"))
    for gic in (2, 3):
        for smp in (1, 2):
            A = _linux("armsr_armv8", f"armv8_{gic}_{smp}")
            if smp == 2:
                A.configure_smp()
            if gic == 3:
                A.configure_gicv3()
            n = "armv8" + ("-gicv3" if gic == 3 else "") + ("-smp2" if smp == 2 else "")
            out.append(Boot(n, ["-M", A.LADYBUG_MACHINE, "--console-in", "-", A.IMAGE],
                            A.QEMU + ["-kernel", A.IMAGE, "-append", A.APPEND], ow, A.IMAGE,
                            what=f"OpenWrt armsr armv8, Cortex-A57 x{smp}, GICv{gic}, to 'press Enter'"))
    T = _linux("arm64_aa32")
    out.append(Boot("arm64-compat", ["-M", T.MACHINE, "--console-in", "-", T.IMAGE],
                    T.A.QEMU + ["-kernel", T.IMAGE, "-append", T.A.APPEND],
                    [("login", rb"ladybug login: $", 1, None)], T.IMAGE,
                    what="Buildroot arm64 (Linux 6.12, COMPAT) at EL1, to the login"))
    K = _linux("arm64_kvm")
    out.append(Boot("arm64-kvm", ["-M", K.MACHINE, "--console-in", "-", K.IMAGE], K.QEMU,
                    [("login", rb"ladybug login: $", 1, b"root\n"),
                     ("shell", rb"\n# $", 1, K.RUN.encode() + b"\n"),
                     ("guest", K.GUEST + rb"[^\n]*\n", 1, None)], K.IMAGE,
                    what="arm64 at EL2 with KVM: the login, then lkvm to the nested guest's first line"))
    M = _linux("malta")
    for e in ("be", "le"):
        b = M.BOARDS[e]
        out.append(Boot(f"malta-{e}", ["-M", os.path.join(REPO, b["machine"]), "--console-in", "-", M.image(b)],
                        [b["qemu"]] + M.QEMU_ARGS + ["-kernel", M.image(b)], ow, M.image(b),
                        what=f"OpenWrt malta {e.upper()} (24Kc), to 'press Enter'"))
    for n, kw in (("rv32", dict(xlen=32)), ("rv32-smp2", dict(xlen=32, smp=2)), ("rv64", dict(xlen=64)),
                  ("rv64-smp2", dict(xlen=64, smp=2)), ("rv64gc", dict(xlen=64, gc=True)),
                  ("rv64h", dict(xlen=64, h=True))):
        R = _linux("riscv_virt", "rv_" + n.replace("-", "_"))
        R.configure(**kw)
        marks = br
        what = f"Buildroot {n}, to the login"
        if n == "rv64h":
            marks = [("host", rb"kvm: starting the guest", 1, None),
                     ("guest", rb"Info: KVM session ended normally\.", 1, None),
                     ("login", LOGIN, 1, None)]
            what = "RV64 H: the host to init's lkvm, the nested guest to its panic and lkvm's end, the login"
        out.append(Boot(n, ["-M", R.MACHINE, "--console-in", "-", R.image()],
                        [R.QEMU] + R.QEMU_ARGS + ["-kernel", R.image()], marks, R.image(), what=what))
    X = _linux("x86_microvm")
    out.append(Boot("x86", ["-M", X.MACHINE, "--console-in", "-", X.image()],
                    ["qemu-system-x86_64"] + X.QEMU_ARGS + ["-kernel", X.image()], br, X.image(),
                    what="Buildroot x86-64 on microvm through qboot, to the login"))
    XT = _linux("xtensa_lx60")
    out.append(Boot("xtensa", ["-M", XT.MACHINE, "--console-in", "-", XT.IMAGE],
                    [XT.QEMU] + XT.QEMU_ARGS + ["-kernel", XT.IMAGE], br, XT.IMAGE,
                    what="Buildroot Xtensa dc233c on lx60, to the login"))
    S = _linux("tfa_virt")
    out.append(Boot("secure", ["-M", S.MACHINE, "--console-in", "-", os.path.join(S.IMG, "Image")],
                    S.qemu_cmd("{serial2}"), [("login", rb"ladybug login: $", 1, None)],
                    os.path.join(S.IMG, "Image"),
                    what="TF-A BL1/BL2/BL31, OP-TEE and Linux 6.12, to the login"))
    import oracle_esp32 as E  # noqa: E402
    import oracle_esp32c3 as C3  # noqa: E402
    for n, mod, machine, flash_dir in (("esp32", "esp32_hello", "esp32", "esp32"),
                                       ("esp32c3", "esp32c3_hello", None, "esp32c3"),
                                       ("esp32s3", "esp32s3_hello", "esp32s3", "esp32s3")):
        H = _linux(mod)
        efuse = os.path.join(os.path.dirname(H.FLASH), "efuse.bin")
        if machine:
            q = E.command(H.FLASH, "{efuse}", "{serial}", E.ICOUNT, (), machine)
        else:
            q = C3.command(H.FLASH, "{efuse}", "{serial}", C3.ICOUNT)
        out.append(Boot(n, ["--machine", H.MACHINE, "--max-insns", "400000000", H.FLASH], q,
                        [("reset2", re.escape(H.MARK), 2, None)], H.FLASH, qemu_env={"LD_PRELOAD": "{shim}"},
                        files=[efuse, H.ROM],
                        what="ESP-IDF hello_world, two boots to the second software reset's ROM banner"))
    return out


def time_boot(argv, b, timeout, env=None, serial=None):
    """Launch argv, follow its console (stdout, or the file `serial`) through
    b's marks, typing each one's input; the seconds from launch to each mark,
    or None from the first that never came."""
    p = proc.popen(argv, timeout + 60, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL if serial else subprocess.PIPE,
                   stderr=subprocess.DEVNULL, env=env)
    import select
    buf, start, times = b"", 0, []
    t0 = time.perf_counter()
    try:
        for label, rx, count, send in b["marks"]:
            rxc = re.compile(rx, re.M)
            while len(rxc.findall(buf[start:])) < count:
                dead = p.poll() is not None
                if time.perf_counter() - t0 > timeout:
                    return times + [None] * (len(b["marks"]) - len(times)), buf
                if serial:
                    time.sleep(0.002)
                    try:
                        with open(serial, "rb") as f:
                            buf = f.read()
                    except FileNotFoundError:
                        pass
                else:
                    r, _, _ = select.select([p.stdout], [], [], 0.05)
                    if r:
                        chunk = os.read(p.stdout.fileno(), 65536)
                        buf += chunk
                        dead = dead and not chunk
                if dead and len(rxc.findall(buf[start:])) < count:
                    return times + [None] * (len(b["marks"]) - len(times)), buf
            times.append(time.perf_counter() - t0)
            ms = list(rxc.finditer(buf, start))
            start = ms[count - 1].end()
            if send:
                p.stdin.write(send)
                p.stdin.flush()
        return times, buf
    finally:
        p.kill()
        p.wait()


def qemu_run(b, work, timeout):
    """One run of b's reference, its {serial}/{efuse}/{shim} filled in."""
    serial = os.path.join(work, "serial.txt")
    for f in (serial, os.path.join(work, "serial2.txt")):
        if os.path.exists(f):
            os.unlink(f)
    subst = {"{serial}": serial, "{serial2}": os.path.join(work, "serial2.txt"),
             "{efuse}": os.path.join(work, "efuse.bin")}
    if b["files"]:
        shutil.copyfile(b["files"][0], subst["{efuse}"])
    env = None
    if b["qemu_env"]:
        import oracle_esp32c3 as C3  # noqa: E402
        subst["{shim}"] = C3.rand_shim(work)
        env = dict(os.environ)
        for k, v in b["qemu_env"].items():
            env[k] = subst.get(v, v)

    def fill(a):
        for k, v in subst.items():
            a = a.replace(k, v)
        return a
    argv = [fill(a) for a in b["qemu"]]
    uses_file = any("{serial}" in a for a in b["qemu"])
    return time_boot(argv, b, timeout, env=env, serial=serial if uses_file else None)


def bench_boots(builds, a, only, copies, results):
    work = tempfile.mkdtemp(prefix="ladybug-bench-boot-")
    rows = []
    try:
        for b in boots():
            if only and b["name"] not in only:
                continue
            missing = [f for f in [b["image"]] + b["files"] if not os.path.exists(f)]
            if missing or not shutil.which(b["qemu"][0]) and not os.path.exists(b["qemu"][0]):
                print(f"{b['name']:<14} missing {missing[0] if missing else b['qemu'][0]}")
                continue
            lt = {label: [] for label, _, _ in builds}
            qt = []
            for _ in range(a.runs):
                for label, exe, _inc in builds:
                    cp = fresh_copy(exe, copies)
                    try:
                        t, buf = time_boot([cp, "emu"] + b["lb"], b, a.boot_timeout)
                    finally:
                        os.unlink(cp)
                    lt[label].append(t)
                    if a.keep:
                        open(os.path.join(a.keep, f"{b['name']}.{label.replace('/', '_').replace(':', '_')}.console"),
                             "wb").write(buf)
                if not a.no_qemu:
                    t, buf = qemu_run(b, work, a.boot_timeout)
                    qt.append(t)
                    if a.keep:
                        open(os.path.join(a.keep, f"{b['name']}.qemu.console"), "wb").write(buf)
            for i, (mark, _, _, _) in enumerate(b["marks"]):
                qs = [t[i] for t in qt if t[i] is not None]
                q = statistics.median(qs) if qs else None
                for label, _exe, _inc in builds:
                    ls = [t[i] for t in lt[label] if t[i] is not None]
                    med = statistics.median(ls) if ls else None
                    r = dict(median_s=med, runs_s=[t[i] for t in lt[label]], qemu_s=q,
                             qemu_runs_s=[t[i] for t in qt], ratio=(med / q) if med and q else None)
                    results[label][f"boot:{b['name']}:{mark}"] = r
                    rows.append((b["name"], mark, label, r))
                    short = os.path.basename(os.path.dirname(os.path.dirname(label))) if os.sep in label else label
                    fmt = lambda v: f"{v:9.2f}" if v is not None else "        -"
                    print(f"{b['name']:<14} {mark:<7} {short[:16]:<16} {fmt(med)} {fmt(q)} "
                          f"{(format(r['ratio'], '.2f') + 'x') if r['ratio'] else '-':>8}"
                          f"   runs {' '.join(f'{x:.1f}' if x else '-' for x in r['runs_s'])}"
                          f" | qemu {' '.join(f'{x:.1f}' if x else '-' for x in r['qemu_runs_s'])}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return rows


def build_commit(rev: str, cache: str) -> tuple[str, str]:
    sha = proc.run(["git", "-C", REPO, "rev-parse", "--short=10", rev], 60, check=True, text=True).stdout.strip()
    root = os.path.join(cache, sha)
    exe = os.path.join(root, "zig-out", "bin", "ladybug")
    if not os.path.exists(exe):
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        archive = proc.run(["git", "-C", REPO, "archive", sha], 600, check=True).stdout
        proc.run(["tar", "-x", "-C", root], 600, input=archive, check=True, stdout=None, stderr=None)
        deps = os.path.join(REPO, "deps")
        if os.path.isdir(deps) and not os.path.exists(os.path.join(root, "deps")):
            shutil.copytree(deps, os.path.join(root, "deps"), symlinks=True)
        r = proc.run(["zig", "build", "-Doptimize=ReleaseFast"], 3600, cwd=root, text=True)
        if r.returncode != 0:
            sys.exit(f"build of {sha} failed:\n{r.stderr[-2000:]}")
    return sha, root


def build_plugins(include_dir: str):
    """Rebuild the C plugins against one commit's include/ -- compiling to a
    private name and renaming into place, because another process may be
    loading these very files.

    The machine files name `plugins/build/liblbt_*.so`, so every check that
    runs a machine with a C plugin dlopens them while this runs. Writing them
    in place let a concurrent run see a half-written library: `ladybug` exited
    3 at setup, which (before 66266e0) the arch runner reported as a passing
    suite. `rename` within a directory is atomic, and a process that already
    has the old file open keeps it, so the swap is invisible either way."""
    out = os.path.join(HERE, "plugins", "build")
    os.makedirs(out, exist_ok=True)
    for p in ("cmsdk_uart", "stm32", "nrf"):
        final = os.path.join(out, f"liblbt_{p}.so")
        tmp = f"{final}.{os.getpid()}.new"
        try:
            proc.run(["cc", "-O2", "-g", "-shared", "-fPIC", "-std=c11", "-fvisibility=hidden",
                      "-I", include_dir, "-o", tmp, os.path.join(HERE, "plugins", f"{p}.c")], 300,
                     check=True, stdout=None, stderr=None)
            os.replace(tmp, final)          # atomic within the directory
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


FLAGS: list[str] = []


def fresh_copy(exe: str, d: str) -> str:
    """A new file holding the binary: its pages land somewhere new."""
    dst = os.path.join(d, f"lb-{os.getpid()}-{time.perf_counter_ns()}")
    shutil.copyfile(exe, dst)
    os.chmod(dst, 0o755)
    return dst


def run_ladybug(exe, w, image, max_insns, trace=False):
    cmd = [exe, "emu", "--machine", w["machine"]] + FLAGS
    if max_insns:
        cmd += ["--max-insns", str(max_insns)]
    if trace:
        cmd += ["--trace"]
    t0 = time.perf_counter()
    p = proc.run(cmd + [image], 1800, raises=True)
    dt = time.perf_counter() - t0
    return dt, p.stdout.decode("latin-1"), p.stderr.decode("latin-1")


def count_insns(exe, w, image) -> int:
    """Instructions a self-terminating workload retires, from --state-hash's
    `retired=`, which costs one untraced run rather than reading a trace."""
    p = proc.run([exe, "emu", "--machine", w["machine"], "--state-hash",
                  "--max-insns", "200000000"] + FLAGS + [image], 1800, text=True, errors="replace")
    m = re.search(r"^state: \S+ retired=(\d+)", p.stderr, re.M)
    if m:
        return int(m.group(1))
    # An older build without --state-hash: count the trace's lines instead.
    q = proc.popen([exe, "emu", "--machine", w["machine"], "--trace",
                    "--max-insns", "20000000"] + FLAGS + [image], 1800,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    n = sum(1 for line in q.stderr if line.startswith(b"pc="))
    q.wait()
    return n


def time_qemu(w, image, timeout=600.0) -> float | None:
    rx = re.compile(w["marker"])
    with tempfile.TemporaryDirectory() as d:
        ser = os.path.join(d, "s")
        cmd = ["qemu-system-arm"] + w["qemu"] + ["-display", "none", "-monitor", "none",
                                                 "-serial", f"file:{ser}", "-kernel", image]
        t0 = time.perf_counter()
        p = proc.popen(cmd, timeout + 60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while time.perf_counter() - t0 < timeout:
                if os.path.exists(ser) and rx.search(open(ser, "rb").read().decode("latin-1")):
                    return time.perf_counter() - t0
                if p.poll() is not None:
                    return None
                time.sleep(0.002)
            return None
        finally:
            p.kill()
            p.wait()


def main(argv=None) -> int:
    global FLAGS
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--list-boots", action="store_true")
    g.add_argument("--commit", nargs="+")
    g.add_argument("--ladybug", nargs="+")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--qemu", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--json")
    ap.add_argument("--compare")
    ap.add_argument("--flags", default="")
    ap.add_argument("--fuzz", action="store_true")
    ap.add_argument("--cache", default=os.path.join(tempfile.gettempdir(), "ladybug-bench"))
    ap.add_argument("--boots", action="store_true", help="the Linux and ESP boots instead (PLAN.md M26)")
    ap.add_argument("--no-qemu", action="store_true", help="with --boots: ladybug's times alone")
    ap.add_argument("--boot-timeout", type=float, default=3600)
    ap.add_argument("--keep", help="with --boots: write each run's console into this directory")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    if a.list_boots:
        for b in boots():
            print(f"{b['name']:<14} {b['what']}")
            print(f"{'':<14} marks: {', '.join(m[0] for m in b['marks'])}")
        return 0
    FLAGS = a.flags.split()

    builds = []   # (label, exe, include_dir)
    if a.commit:
        for c in a.commit:
            label, root = build_commit(c, a.cache)
            builds.append((label, os.path.join(root, "zig-out", "bin", "ladybug"), os.path.join(root, "include")))
    else:
        for l in a.ladybug:
            builds.append((os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(l))))) + ":" + os.path.basename(l)
                           if "zig-out" in l else os.path.abspath(l), os.path.abspath(l), os.path.join(REPO, "include")))
    base = json.load(open(a.compare))["results"] if a.compare else None
    only = set(a.only.split(",")) if a.only else None
    copies = tempfile.mkdtemp(prefix="ladybug-bench-")

    results = {label: {} for label, _, _ in builds}
    print(f"builds: {' '.join(l for l, _, _ in builds)}   runs={a.runs}" + (f"   flags: {a.flags}" if a.flags else ""))
    for w in ([] if a.boots else workloads()):
        if only and w["name"] not in only:
            continue
        image = w["image"]
        if callable(image):
            image = image()                      # a workload that builds itself
        elif isinstance(image, tuple):
            image = build_loop(image[1], image[0])
        if not os.path.exists(image) or not os.path.exists(w["machine"]):
            print(f"{w['name']:<10} missing {image if not os.path.exists(image) else w['machine']}")
            continue
        per = {}   # label -> dict(times, insns, bad)
        for label, exe, inc in builds:
            build_plugins(inc)
            dt, out, err = run_ladybug(exe, w, image, w["max_insns"])
            if not re.search(w["marker"], out):
                why = (err.strip().splitlines() or ["no output"])[-1]
                results[label][w["name"]] = dict(error=why)
                print(f"{w['name']:<10} {label}: not runnable here: {why[:90]}")
                continue
            if w["max_insns"]:
                if "stop: max-insns" not in err:
                    print(f"{w['name']:<10} {label}: stopped before max-insns: {err.strip().splitlines()[-1]}")
                insns = w["max_insns"]
            elif callable(w["image"]) or isinstance(w["image"], tuple):
                # Measured on the image that is actually timed. (This was an
                # extrapolation from two short builds, count(N) = a*N + b;
                # that came out 4 instructions low for loop at N=100000, so
                # the loop is not quite linear in its iteration count.)
                insns = count_insns(exe, w, image)
            else:
                insns = count_insns(exe, w, image)
            per[label] = dict(times=[], insns=insns, bad=0)
        # interleaved timed runs, each on a fresh copy of the binary
        for _ in range(a.runs):
            for label, exe, inc in builds:
                if label not in per:
                    continue
                build_plugins(inc)   # each commit's ABI header
                cp = fresh_copy(exe, copies)
                try:
                    dt, out, err = run_ladybug(cp, w, image, w["max_insns"])
                finally:
                    os.unlink(cp)
                if re.search(w["marker"], out):
                    per[label]["times"].append(dt)
                else:
                    per[label]["bad"] += 1
        q = None
        if a.qemu and w["qemu"]:
            qt = [t for t in (time_qemu(w, image) for _ in range(a.runs)) if t is not None]
            q = statistics.median(qt) if qt else None
        first = None
        for label, exe, inc in builds:
            if label not in per or not per[label]["times"]:
                if label in per:
                    print(f"{w['name']:<10} {label}: every run failed its output check")
                continue
            t = per[label]["times"]
            med = statistics.median(t)
            r = dict(insns=per[label]["insns"], median_s=med, min_s=min(t), mips=per[label]["insns"] / med / 1e6,
                     runs=len(t), failed_runs=per[label]["bad"], qemu_s=q)
            results[label][w["name"]] = r
            ref = None
            if base is not None and w["name"] in base and "mips" in base[w["name"]]:
                ref = base[w["name"]]["mips"]
            elif first is not None:
                ref = first
            if first is None:
                first = r["mips"]
            vs = f"{r['mips'] / ref:.2f}x" if ref else ""
            note = f"{per[label]['bad']} runs failed the output check" if per[label]["bad"] else ""
            print(f"{w['name']:<10} {label:<12} {r['insns']:>12} {med:>9.3f} {min(t):>8.3f} {r['mips']:>8.1f} "
                  f"{(f'{q:.3f}' if q else '-'):>8} {vs:>8}  {note}")
    if a.boots:
        if a.keep:
            os.makedirs(a.keep, exist_ok=True)
        print(f"{'boot':<14} {'mark':<7} {'build':<16} {'ladybug':>9} {'qemu':>9} {'ratio':>8}")
        bench_boots(builds, a, only, copies, results)
    else:
        bench_fuzz(builds, a, only, copies, results)
    shutil.rmtree(copies, ignore_errors=True)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(dict(builds=[l for l, _, _ in builds], runs=a.runs, flags=a.flags,
                           when=time.strftime("%Y-%m-%d %H:%M:%S"),
                           results=results[builds[0][0]] if len(builds) == 1 else results), f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
