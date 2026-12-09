#!/usr/bin/env python3
"""Two of this harness's own paths, ported to the Python bindings, and checked
against what the CLI says about the same runs.

This is the outside-user exercise for docs/python.md: nothing here reads the
bindings' source, only the doc, and every number it produces is compared with
the CLI's own answer for the same workload.

  bench   bench.py's timing path, through `Machine`: for each of a few
          workloads, run the same instruction budget and check the guest
          printed the same marker, retired the same count, and reaches a
          comparable MIPS. The CLI's figures come from bench.py itself, so a
          binding that silently ran something else shows up as a different
          count or a missing marker rather than as a speed difference.

  analyse instr/grbl.lua's analysis, rewritten with Python hooks: count calls
          to two functions, dump a buffer when it is written, and make a
          function return early. The counts, the dumps and the console effect
          must equal what the Lua script reports through the CLI -- the two
          hook surfaces are meant to be the same machinery.

  api     the smaller promises of the doc that a harness leans on: regions,
          symbol(), host read/write refusing a device, reset() zeroing the
          count, an in-memory snapshot round trip, a file snapshot across
          processes (against `emu --restore`), and the documented errors.

Needs a build with the shared library (`zig build` puts it in zig-out/lib);
without one it says so and exits 2, as the gate's "skipped".

  python_harness_check.py --ladybug zig-out/bin/ladybug [--only bench,analyse,api]
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import bench  # noqa: E402

CNC = os.path.join(REPO, "firmware/images/fuzzware/02-comparison-with-state-of-the-art",
                   "P2IM/CNC/CNC.elf")
STM32F4 = os.path.join(HERE, "machines", "stm32f4.json")
MPS2 = os.path.join(HERE, "machines", "mps2-an385.json")
CNC_INSNS = 6_000_000

# The GRBL addresses instr/grbl.lua uses, by symbol so a different build of
# the ELF cannot make this silently measure nothing.
GRBL = ("protocol_execute_runtime", "report_grbl_settings", "settings", "protocol_execute_line")
CONSOLE_IN = b"$$\n"     # as instr_check.py feeds it, so both analyses see the same run


def nm(elf):
    out = subprocess.run(["llvm-nm", "-S", elf], capture_output=True, text=True, check=True).stdout
    d = {}
    for l in out.splitlines():
        p = l.split()
        if len(p) == 3:
            d[p[2]] = (int(p[0], 16), None)
        elif len(p) == 4:
            d[p[3]] = (int(p[0], 16), int(p[1], 16))
    return d


def import_bindings(lb):
    """Import `ladybug` the way the doc says: PYTHONPATH=python, the library
    found in the checkout or through LADYBUG_LIB."""
    sys.path.insert(0, os.path.join(REPO, "python"))
    lib = os.path.join(os.path.dirname(os.path.dirname(lb)), "lib", "libladybug.so")
    if os.path.exists(lib):
        os.environ["LADYBUG_LIB"] = lib
    try:
        import ladybug
    except Exception as e:                      # LibraryNotFound, or no package
        print(f"python_harness_check: cannot import the bindings: {type(e).__name__}: {e}")
        return None
    return ladybug


def cli_bench(lb, names):
    """bench.py's own numbers for these workloads: {name: (insns, median_s)}."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "bench.py"), "--ladybug", lb,
                        "--runs", "3", "--only", ",".join(names)], capture_output=True, text=True)
    out = {}
    for m in re.finditer(r"^(\S+)\s+\S+\s+(\d+)\s+(\d+\.\d+)", r.stdout, re.M):
        out[m.group(1)] = (int(m.group(2)), float(m.group(3)))
    return out


def check_bench(ladybug, lb):
    """bench.py's timing path through Machine, against bench.py's own run."""
    workloads = [("loop", MPS2, bench.build_loop(bench.LOOP_ITERS, "loop"), None, rb"DONE [0-9a-f]{8}"),
                 ("mmio-poll", MPS2, bench.build_loop(bench.POLL_ITERS, "mmio_poll"), None,
                  rb"DONE [0-9a-f]{8}"),
                 ("cnc-long", STM32F4, CNC, 50_000_000, rb"Grbl 0\.8c")]
    cli = cli_bench(lb, [w[0] for w in workloads])
    bad = []
    for name, machine, image, budget, marker in workloads:
        if not os.path.exists(image):
            continue
        t0 = time.perf_counter()
        with ladybug.Machine(machine, image) as m:
            stop = m.run(budget or 0)
            secs = time.perf_counter() - t0
            retired, console = m.retired, bytes(m.console_output)
        cli_insns, cli_secs = cli.get(name, (None, None))
        mips = retired / secs / 1e6
        if not re.search(marker, console):
            bad.append(f"{name}: the guest did not print {marker!r} (console {console[-60:]!r})")
        elif cli_insns is not None and retired != cli_insns:
            bad.append(f"{name}: retired {retired}, the CLI says {cli_insns}")
        else:
            ratio = (secs / cli_secs) if cli_secs else 0
            print(f"bench: {name:<10} {retired:>10} insns  {secs:6.3f}s  {mips:5.1f} MIPS"
                  f"   (the CLI: {cli_secs:6.3f}s, {ratio:.2f}x)")
            if ratio > 2.0:
                bad.append(f"{name}: {ratio:.2f}x the CLI's time, more than the call overhead should cost")
    return bad


def check_analyse(ladybug, lb, tmpdir):
    """instr/grbl.lua's analysis in Python, against the Lua script's own run."""
    if not os.path.exists(CNC):
        return ["cnc: the image is missing (firmware/fetch.sh)"]
    s = nm(CNC)
    runtime, settings_fn, exec_line = s[GRBL[0]][0], s[GRBL[1]][0], s[GRBL[3]][0]
    buf, buflen = s[GRBL[2]]
    buflen = buflen or 0x40
    bad = []

    def analyse(early):
        calls = {GRBL[0]: 0, GRBL[1]: 0, GRBL[3]: 0}
        dumps, earlies = [], 0
        with ladybug.Machine(STM32F4, CNC, console_in=CONSOLE_IN) as m:
            @m.on_pc(runtime)
            def _rt(ev):
                calls[GRBL[0]] += 1

            @m.on_pc(settings_fn)
            def _st(ev):
                calls[GRBL[1]] += 1

            @m.on_pc(exec_line)
            def _el(ev):
                calls[GRBL[3]] += 1

            @m.on_write(buf, buf + buflen)
            def _w(ev):
                if len(dumps) < 4:
                    dumps.append(m.read(buf, buflen))

            if early:
                @m.on_pc(settings_fn)
                def _early(ev):
                    nonlocal earlies
                    earlies += 1
                    m.pc = m.regs.lr & ~1

            m.run(CNC_INSNS)
            return calls, dumps, earlies, bytes(m.console_output), m.retired

    def lua(script):
        cin = os.path.join(tmpdir, "grbl.in")
        open(cin, "wb").write(CONSOLE_IN)
        p = subprocess.run([lb, "emu", "--machine", STM32F4, "--max-insns", str(CNC_INSNS),
                            "--console-in", cin, "--script", os.path.join(HERE, "instr", script), CNC],
                           capture_output=True, text=True, errors="replace")
        said = {}
        for m in re.finditer(r"^lb: count (\S+) (\d+)$", p.stdout, re.M):
            said[m.group(1)] = int(m.group(2))
        d = [bytes.fromhex(h) for h in re.findall(r"^lb: dump \d+ .*: ([0-9a-f]+)$", p.stdout, re.M)]
        e = next((int(m.group(1)) for m in [re.match(r"lb: early (\d+)", l)
                                            for l in p.stdout.splitlines()] if m), 0)
        return said, d, e, p.stdout, p.stderr

    for early, script in ((False, "grbl.lua"), (True, "grbl_early.lua")):
        calls, dumps, earlies, console, retired = analyse(early)
        l_calls, l_dumps, l_early, l_out, l_err = lua(script)
        if "unknown option" in l_err:
            return ["this build has no --script, so there is nothing to compare against"]
        what = "early" if early else "observe"
        if calls != l_calls:
            bad.append(f"{what}: Python counts {calls}, the Lua script {l_calls}")
        if dumps != l_dumps[:len(dumps)]:
            i = next((k for k in range(len(dumps)) if k >= len(l_dumps) or dumps[k] != l_dumps[k]), 0)
            bad.append(f"{what}: dump {i + 1} differs:\n    python {dumps[i].hex()}"
                       f"\n    lua    {l_dumps[i].hex() if i < len(l_dumps) else '(none)'}")
        if early:
            if earlies != l_early:
                bad.append(f"{what}: {earlies} early returns, the Lua script {l_early}")
            if b"$0=" in console:
                bad.append("early: the settings dump still reached the console")
            if b"Grbl 0.8c" not in console:
                bad.append("early: the banner is gone too, so more than the dump was skipped")
        if not bad:
            print(f"analyse: {what:<8} counts {calls}, {len(dumps)} dumps, {earlies} early"
                  f" -- the same as {script} through the CLI")
    return bad


def check_api(ladybug, lb, tmp):
    """The doc's smaller promises, each against the CLI or an invariant."""
    bad = []
    image = bench.build_loop(1, "snapdiff")
    s = nm(image)
    # mps2-an385.json names its three UART plugins itself, so `plugins=` here
    # would load a fourth and a snapshot of it would not match the machine.
    with ladybug.Machine(MPS2, image) as m:
        # regions and symbol()
        names = {r.name for r in m.regions}
        if "ssram1" not in names or "uart0" not in names:
            bad.append(f"regions: {sorted(names)} does not look like mps2-an385")
        if m.symbol("scribble") != s["scribble"][0]:
            bad.append(f"symbol('scribble') is {m.symbol('scribble'):#x}, llvm-nm says {s['scribble'][0]:#x}")
        # a host write and read back; a device address refused
        m.write_u32(0x20000040, 0xdeadbeef)
        if m.read_u32(0x20000040) != 0xdeadbeef:
            bad.append("write_u32/read_u32 did not round trip")
        try:
            m.read(0x40004000, 4)
            bad.append("read of a device address was not refused")
        except ladybug.BadAddress:
            pass
        except Exception as e:
            bad.append(f"read of a device raised {type(e).__name__}, want BadAddress")
        # run_to a symbol, then the in-memory snapshot round trip
        m.run_to(m.symbol("scribble"), 1_000_000)
        at = m.retired
        m.snapshot("before")
        m.step(50)
        if m.retired == at:
            bad.append("step(50) did not advance the instruction count")
        m.goto("before")
        if m.retired != at:
            bad.append(f"goto('before') came back at {m.retired}, took it at {at}")
        # a file snapshot, continued by the CLI
        snap = os.path.join(tmp, "p.lbs")
        m.save(snap)
        r = subprocess.run([lb, "emu", "--machine", MPS2, "--restore", snap, "--state-hash"],
                           capture_output=True, text=True, errors="replace")
        cli_state = re.search(r"^state: (\S+) retired=(\d+)", r.stderr, re.M)
        if not cli_state:
            # The image path the snapshot carries is what --restore uses when
            # no image is given; a file saved through the C API has had it
            # zeroed (reported). Say so exactly, then continue with the image
            # named, so the rest of the round trip is still checked.
            info = subprocess.run([lb, "snapshot", "info", snap], capture_output=True, text=True,
                                  errors="replace").stdout
            line = next((l for l in info.splitlines() if l.startswith("image")), "")
            bad.append("the image path in a snapshot saved from Python is not readable, so"
                       f" `emu --restore` without an image fails: {line.strip()[:90]!r}")
            r = subprocess.run([lb, "emu", "--machine", MPS2, "--restore", snap, "--state-hash", image],
                               capture_output=True, text=True, errors="replace")
            cli_state = re.search(r"^state: (\S+) retired=(\d+)", r.stderr, re.M)
        # the same continuation in Python
        m.run(0)
        if not cli_state:
            bad.append(f"the CLI could not restore the file: {r.stderr.strip().splitlines()[-1:]}")
        elif int(cli_state.group(2)) != m.retired:
            bad.append(f"continuing the snapshot: Python retired {m.retired},"
                       f" `emu --restore` {cli_state.group(2)}")
        else:
            print(f"api:     a snapshot saved from Python and continued by `emu --restore`"
                  f" ends at the same instruction ({m.retired})")
        # reset() zeroes the count
        m.reset()
        if m.retired != 0:
            bad.append(f"after reset() the count is {m.retired}, the doc says zero")
    # the documented errors
    for args, want in (((os.path.join(tmp, "nope.json"), image), ladybug.SetupError),
                       ((MPS2, os.path.join(tmp, "nope.elf")), ladybug.SetupError)):
        try:
            ladybug.Machine(*args).close()
            bad.append(f"Machine{args} did not raise")
        except want:
            pass
        except Exception as e:
            bad.append(f"Machine{args} raised {type(e).__name__}, want {want.__name__}")
    if not bad:
        print("api:     regions, symbol, host access, run_to, step, snapshot, reset and the errors all"
              " behave as documented")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    ladybug = import_bindings(lb)
    if ladybug is None:
        return 77
    print(f"python_harness_check: bindings {ladybug.version()} over {os.environ.get('LADYBUG_LIB', '(found by the loader)')}")
    want = a.only.split(",") if a.only else None
    bad = []
    with tempfile.TemporaryDirectory(prefix="lb-py-") as tmp:
        for name, fn in (("bench", lambda: check_bench(ladybug, lb)),
                         ("analyse", lambda: check_analyse(ladybug, lb, tmp)),
                         ("api", lambda: check_api(ladybug, lb, tmp))):
            if want and name not in want:
                continue
            try:
                bad += [f"{name}: {x}" for x in fn()]
            except Exception as e:
                import traceback
                bad.append(f"{name}: {type(e).__name__}: {e}\n" +
                           "".join(traceback.format_tb(e.__traceback__))[-600:])
    for l in bad:
        print("FAIL: " + l)
    print("ok" if not bad else f"{len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
