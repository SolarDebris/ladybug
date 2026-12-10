#!/usr/bin/env python3
"""link-uart: machines linked over a UART on one clock (PLAN.md M33 FT-12,
stage 1; `ladybug link`, src/core/linkset.zig).

  link_check.py --ladybug L [--work DIR]

Builds link/link_uart.c twice (the pinger and the ponger, two LM3S6965EVBs
over UART1, consoles on UART0) with clang into the work directory, then:

  pingpong   the pair exchanges four pings and pongs to their consoles and
             both exit; the per-member traces, link logs and JSON are
             byte-identical across two runs, with the members in the other
             order, and with the slice halved and at 1 us
  replay     each member replayed alone from its link log
             (`--replay-member`) traces as it did in the set, and so does
             `emu --replay-input` of the log on the member's machine and
             image, with the same state hash
  idle       corpus runs linked in pairs over their console UARTs (what
             one sends, the other never reads): each member's trace is its
             solo `emu --trace` trace -- the slices' cuts (`runUntil`, the
             sleep's skip stopped at each boundary) cannot be seen; with a
             two-core member too (arch/v7a t_smp, qemu-rr-icount)
  two-core   t_smp's console sent to the ponger, which answers into the
             two-core machine's UART0: traces identical across runs, member
             order and the slice (a two-core member's turns may depend on
             the slice: PLAN.md FT-12; here they do not)
  slices     a byte stored in a block that a boundary cuts, and one stored
             at a boundary's first tick so that it arrives on a device's
             deadline at the next: the receiver (one that polls its UART
             every few ticks; the ponger, asleep until its UART's poll)
             traces the same with the slice at its longest, halved, 1 us
             and an odd length, and the byte arrives a character time after
             the instruction that stored it
  stops      the pair under each stop rule ("any", "all", a named member):
             each member replayed alone from its link log stops where the
             set did, with the trace and state it had there
  refused    a member with no timebase and no "hz", a quantum longer than
             a link's latency, a device that is not there, a member with
             "schedule": "threads", baud 0, a member named twice, a link
             from a device to itself: exit 3, why
  qemu       the same pair on two qemu-system-arm -M lm3s6965evb joined by
             a -chardev socket: the same consoles (QEMU links in host time:
             a reference for content, not timing)

Exits 77 (skip) without clang/ld.lld, qemu-system-arm, or the corpus
programs it pairs (tests/firmware's make).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402

LINK = os.path.join(HERE, "link")
LM3S = os.path.join(LINK, "lm3s6965evb-link.json")
A15 = os.path.join(LINK, "virt-a15-smp2-link.json")
T_SMP = os.path.join(HERE, "arch", "v7a", "build", "t_smp.elf")
HZ = 50_000_000

failures: list[str] = []


def check(ok: bool, what: str) -> bool:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}", flush=True)
    if not ok:
        failures.append(what)
    return ok


def run(cmd, timeout=600, **kw):
    return subprocess.run(["timeout", "-s", "KILL", str(timeout)] + cmd, capture_output=True, **kw)


def build(work: str) -> dict:
    out = {}
    for role in ("ping", "pong"):
        o, elf = os.path.join(work, f"{role}.o"), os.path.join(work, f"{role}.elf")
        r = run(["clang", "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-mthumb", "-O1", "-g",
                 "-ffreestanding", "-fno-builtin", "-nostdlib", "-Wall", "-Wextra", "-Werror",
                 f"-DROLE_{role.upper()}", "-c", os.path.join(LINK, "link_uart.c"), "-o", o], 120)
        if r.returncode != 0:
            sys.exit(f"link_check: clang failed:\n{r.stderr.decode()}")
        r = run(["ld.lld", "-T", os.path.join(HERE, "src", "link.ld"), "--defsym=FLASH_BASE=0",
                 "--defsym=RAM_SIZE=0x10000", "--gc-sections", "-o", elf, o], 120)
        if r.returncode != 0:
            sys.exit(f"link_check: ld.lld failed:\n{r.stderr.decode()}")
        out[role] = elf
    return out


def build_asm(work: str, name: str, src: str, **defs) -> str:
    """One of link/'s assembly programs, with `defs` as -D's."""
    o, elf = os.path.join(work, f"{name}.o"), os.path.join(work, f"{name}.elf")
    r = run(["clang", "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-c", *[f"-D{k}={v}" for k, v in defs.items()],
             os.path.join(LINK, src), "-o", o], 120)
    if r.returncode != 0:
        sys.exit(f"link_check: clang failed:\n{r.stderr.decode()}")
    r = run(["ld.lld", "-T", os.path.join(LINK, "link_asm.ld"), "-o", elf, o], 120)
    if r.returncode != 0:
        sys.exit(f"link_check: ld.lld failed:\n{r.stderr.decode()}")
    return elf


def arrivals(path: str) -> list[tuple[int, int, bytes]]:
    """A link log's arrival records: (clock, ord, bytes) (input_log.zig's format)."""
    with open(path, "rb") as f:
        b = f.read()
    at, out = 84, []
    while at < len(b) and b[at] == ord("A"):
        clock, o, n = int.from_bytes(b[at + 1:at + 9], "little"), int.from_bytes(b[at + 9:at + 13], "little"), \
            int.from_bytes(b[at + 13:at + 17], "little")
        out.append((clock, o, b[at + 17:at + 17 + n]))
        at += 17 + n + 4
    return out


def log_body(path: str) -> bytes:
    """A link log up to its 'S' record (the header and the arrivals)."""
    with open(path, "rb") as f:
        b = f.read()
    at = 84
    while at < len(b) and b[at] == ord("A"):
        at += 17 + int.from_bytes(b[at + 13:at + 17], "little") + 4
    return b[:at]


def set_end(path: str) -> tuple[int, int] | None:
    """A link log's 'S' record: the set time it ended at and why (0: the stop rule)."""
    with open(path, "rb") as f:
        b = f.read()
    at = len(log_body(path))
    if at + 17 != len(b) or b[at] != ord("S"):
        return None
    return int.from_bytes(b[at + 1:at + 9], "little"), int.from_bytes(b[at + 9:at + 13], "little")


def link_file(path: str, members: dict, links: list, **kw) -> str:
    d = {"link": 1, "members": members, "links": links, **kw}
    with open(path, "w") as f:
        json.dump(d, f, indent=1)
    return path


def member(machine: str, image: str) -> dict:
    m = {"machine": machine, "image": image}
    with open(machine) as f:
        if "timebase" not in json.load(f):
            m["hz"] = HZ
    return m


def link_run(lb, lf, work, tag, *extra, timeout=600):
    """`ladybug link --json` with its traces and link logs under work/tag."""
    td, ld = os.path.join(work, tag, "trace"), os.path.join(work, tag, "logs")
    r = run([lb, "link", lf, "--json", "--state-hash", "--trace-dir", td, "--link-log", ld, *extra], timeout)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    return r, js, td, ld


def digest(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def solo_trace(lb, w, path) -> tuple[int, str]:
    """`emu --trace` as tracecheck runs it: the pc= lines to `path`; the stop line."""
    cmd = [lb, "emu", "--machine", w["machine"], "--trace"] + w.get("extra", [])
    if w.get("max_insns"):
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    with open(path, "wb") as f, tempfile.TemporaryFile() as err:
        p = subprocess.run(["timeout", "-s", "KILL", "1800"] + cmd, stdout=subprocess.DEVNULL, stderr=err)
        err.seek(0)
        stop = ""
        for line in err:
            if line.startswith(b"pc="):
                f.write(line)
            elif line.startswith(b"stop:"):
                stop = line.decode().strip()
    return p.returncode, stop


def prefix_equal(a: str, b: str) -> tuple[int, int, int]:
    """Lines of a and b, and the first line (1-based) where they differ (0: none in the shorter)."""
    na = nb = 0
    first = 0
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.readline(), fb.readline()
            if x:
                na += 1
            if y:
                nb += 1
            if not x or not y:
                for _ in fa:
                    na += 1
                for _ in fb:
                    nb += 1
                return na, nb, first
            if x != y and not first:
                first = na
                for _ in fa:
                    na += 1
                for _ in fb:
                    nb += 1
                return na, nb, first


# -- the parts -------------------------------------------------------------------

def part_pingpong(lb, work, imgs) -> str:
    print("pingpong")
    a, b = member(LM3S, imgs["ping"]), member(LM3S, imgs["pong"])
    uart = [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200}]
    lf = link_file(os.path.join(work, "pp.json"), {"a": a, "b": b}, uart, stop="all")
    swap = link_file(os.path.join(work, "pp-swap.json"), {"b": b, "a": a}, uart, stop="all")
    r, js, td, ld = link_run(lb, lf, work, "pp1")
    if not check(r.returncode == 0 and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return lf
    mem = {m["name"]: m for m in js["members"]}
    check(js["schema"] == "ladybug.link/1" and js["ended"] == "stopped", f"ladybug.link/1, stopped: {js['ended']}")
    check(mem["a"]["emu"]["console"] == "ping: start\n" + "".join(f"ping: got 'pong {i}'\n" for i in range(4)) + "ping: done\n",
          f"the pinger's console: {mem['a']['emu']['console']!r}")
    check(mem["b"]["emu"]["console"] == "pong: start\n" + "".join(f"pong: got 'ping {i}'\n" for i in range(4)) + "pong: done\n",
          f"the ponger's console: {mem['b']['emu']['console']!r}")
    check(all(m["stopped"] and m["emu"]["stop"]["kind"] == "halt" for m in js["members"]), "both end with SYS_EXIT")
    check(js["links"][0]["bytes"] == [28, 28], f"28 bytes each way: {js['links'][0]['bytes']}")
    want = {m: digest(os.path.join(td, f"{m}.trace")) for m in "ab"}
    logs = {m: log_body(os.path.join(ld, f"{m}.uart1.lbinput")) for m in "ab"}
    check(all(set_end(os.path.join(ld, f"{m}.uart1.lbinput")) == (js["time_ns"], 0) for m in "ab"),
          f"each link log ends with the set's end, {js['time_ns']} ns, by its stop rule")
    q = js["quantum_ns"]
    check(q == 86805, f"the quantum is the character time at 115200 baud: {q} ns")
    for tag, f, extra in (("pp2", lf, ()), ("pp-swap", swap, ()), ("pp-half", lf, ("--quantum", str(q // 2))),
                          ("pp-1us", lf, ("--quantum", "1us"))):
        r2, js2, td2, ld2 = link_run(lb, f, work, tag, *extra)
        if not check(r2.returncode == 0 and js2 is not None, f"{tag}: runs"):
            continue
        same = all(digest(os.path.join(td2, f"{m}.trace")) == want[m] for m in "ab") and \
            all(log_body(os.path.join(ld2, f"{m}.uart1.lbinput")) == logs[m] for m in "ab")
        mem2 = {m["name"]: m for m in js2["members"]}
        same = same and all(mem2[m]["state_hash"] == mem[m]["state_hash"] and mem2[m]["emu"]["console"] == mem[m]["emu"]["console"]
                            and mem2[m]["clock"] == mem[m]["clock"] for m in "ab")
        # The link logs' arrivals; their last record, the set's end, is
        # the boundary after the last stop, which the slice moves.
        check(same, f"{tag}: every member's trace, link log arrivals, console, clock and state as the first run's")
    return lf


def part_replay(lb, work, imgs, lf):
    print("replay")
    td1, ld = os.path.join(work, "pp1", "trace"), os.path.join(work, "pp1", "logs")
    r = run([lb, "link", lf, "--json", "--state-hash"], 120)
    full = {m["name"]: m for m in json.loads(r.stdout)["members"]}
    for m, img in (("a", imgs["ping"]), ("b", imgs["pong"])):
        td = os.path.join(work, f"replay-{m}")
        r = run([lb, "link", lf, "--json", "--state-hash", "--replay-member", m, "--link-log", ld, "--trace-dir", td], 120)
        js = json.loads(r.stdout) if r.returncode == 0 else None
        ok = js is not None and len(js["members"]) == 1 and \
            digest(os.path.join(td, f"{m}.trace")) == digest(os.path.join(td1, f"{m}.trace")) and \
            js["members"][0]["state_hash"] == full[m]["state_hash"]
        check(ok, f"{m} alone from its link log: its trace and state in the set")
        # The link log is an input log: emu replays it on the member's UART1.
        out = os.path.join(work, f"emu-replay-{m}.trace")
        r = run([lb, "emu", "-M", LM3S, img, "--replay-input", os.path.join(ld, f"{m}.uart1.lbinput"),
                 "--trace", "--state-hash"], 120)
        lines = r.stderr.splitlines(keepends=True)
        with open(out, "wb") as f:
            f.writelines(l for l in lines if l.startswith(b"pc="))
        state = next((l.decode().split()[1] for l in lines if l.startswith(b"state:")), "")
        check(digest(out) == digest(os.path.join(td1, f"{m}.trace")) and state == full[m]["state_hash"],
              f"{m}: emu --replay-input of its link log traces as the set did (state {state})")


# The slices part: 125000 baud, a character time of 80 us (4000 ticks at
# 50 MHz), and each case's sender with its store placed by instruction
# count -- 2 + 2*NLOOP + 1 + PAD retired before it (link_sender.S).
SLICE_BAUD = 125000
SLICE_QUANTA = ("auto", "40000", "1us", "7919")
SLICE_CASES = [
    # The store at 96005, in the block that began at 95990 (after the
    # delay loop): the boundary at 96000 (80 us slices) cuts the block
    # before it, and the byte arrives at 100005 -- after that boundary's
    # slice, but the block's start would have it at 99990, before it.
    ("cut", dict(NLOOP=47994, PAD=14), "poller", 100005),
    # The store at 96000, a boundary's first tick (80 us and 40 us slices):
    # the byte arrives at 100000, the next boundary (at 80 us) and the
    # receiver's UART poll (every 100000 ticks from 0), due at that tick.
    ("edge", dict(NLOOP=47998, PAD=1), "irqrx", 100000),
]


def part_slices(lb, work, imgs):
    print("slices")
    rxs = {"poller": build_asm(work, "poller", "link_poller.S"), "irqrx": build_asm(work, "irqrx", "link_irqrx.S")}
    for case, defs, rx, at in SLICE_CASES:
        sender = build_asm(work, f"sender-{case}", "link_sender.S", **defs)
        recv = rxs[rx]
        lf = link_file(os.path.join(work, f"sl-{case}.json"), {"a": member(LM3S, sender), "b": member(LM3S, recv)},
                       [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": SLICE_BAUD}], stop="b")
        first = None
        for q in SLICE_QUANTA:
            tag = f"sl-{case}-{q}"
            r, js, td, ld = link_run(lb, lf, work, tag, "--max-time", "5ms", *(("--quantum", q) if q != "auto" else ()))
            if not check(r.returncode in (0, 1) and js is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
                continue
            got = arrivals(os.path.join(ld, "b.uart1.lbinput"))
            check([(c, b) for c, _, b in got] == [(at, b"p")],
                  f"{tag}: 'p' arrives at the receiver's tick {at}, a character time after its store: {got}")
            mem = {m["name"]: m for m in js["members"]}
            # The receiver's trace says when it saw the byte (the poller's
            # reads, the spin the interrupt broke); the sender runs on to
            # the boundary after the receiver's exit, which the slice moves.
            res = (digest(os.path.join(td, "a.trace")), digest(os.path.join(td, "b.trace")), mem["b"]["state_hash"],
                   mem["b"]["clock"])
            if first is None:
                first = (q, res)
                check(mem["b"]["stopped"] and mem["b"]["emu"]["console"] == "p\n",
                      f"{tag}: the receiver printed the byte and exited ({mem['b']['emu']['console']!r})")
                continue
            check(res == first[1], f"{tag}: the sender's trace, the receiver's trace, state and clock as with the slice {first[0]}")


# Pairs of corpus runs, and the set time that takes both past their solo
# runs' budgets (null: their budgets' worth of ticks; mips t_timer sleeps
# for most of its first 100 ms).
IDLE_PAIRS = [
    ("tests/lm3s6965evb/t_except", "tests/mps2-an385/t_hello", None),
    ("riscv/t_timer", "mips/eb/t_timer", 100_000_000),
    ("arch/v6m/t_hello", "tests/stm32vldiscovery/t_it", None),
    ("arch/v8m/m33/t_hello", "tests/netduinoplus2/t_alu", None),
]


def console_uart(machine: str) -> str | None:
    """The first UART that does not take console input: its sends go on the link."""
    with open(machine) as f:
        d = json.load(f)
    for p in d.get("peripherals", []):
        if any(k in p["name"] for k in ("uart", "usart")) and p.get("args", {}).get("rx") != "console":
            return p["name"]
    return None


def max_time_for(w) -> int:
    """Set time for the member to retire its budget at least (its clock is at
    least its instructions)."""
    with open(w["machine"]) as f:
        tb = json.load(f).get("timebase")
    n = w.get("max_insns") or 2_000_000
    return n * (tb["tick_ns"] if tb else 1_000_000_000 // HZ) + 1


def part_idle(lb, work) -> bool:
    print("idle")
    runs = {w["name"]: w for w in tracecheck.runs()}
    pairs = [(runs.get(a), runs.get(b), t) for a, b, t in IDLE_PAIRS]
    smp = dict(name="arch/v7a/t_smp", machine=os.path.join(REPO, "machines", "virt-a15-smp2.json"), image=T_SMP,
               max_insns=600_000)
    pairs.append((smp, runs.get("tests/lm3s6965evb/t_hello"), None))
    for x, y, _ in pairs:
        if x is None or y is None or not os.path.exists(x["image"]) or not os.path.exists(y["image"]):
            print("link_check: a corpus program it pairs (IDLE_PAIRS) or arch/v7a t_smp is not built: make in tests/firmware and its arch dirs")
            return False
    for i, (x, y, t) in enumerate(pairs):
        ex, ey = console_uart(x["machine"]), console_uart(y["machine"])
        tag = f"idle{i}"
        lf = link_file(os.path.join(work, f"{tag}.json"), {"x": member(x["machine"], x["image"]), "y": member(y["machine"], y["image"])},
                       [{"kind": "uart", "ends": [f"x:{ex}", f"y:{ey}"], "baud": 115200}], stop="all")
        mt = t or max(max_time_for(x), max_time_for(y))
        r, js, td, _ = link_run(lb, lf, work, tag, "--max-time", str(mt), timeout=1800)
        if not check(r.returncode in (0, 1) and js is not None, f"{x['name']} + {y['name']}: runs ({r.stderr.decode()[-200:]})"):
            continue
        mem = {m["name"]: m for m in js["members"]}
        for k, w in (("x", x), ("y", y)):
            solo = os.path.join(work, f"{tag}-{k}.solo")
            _, stop = solo_trace(lb, w, solo)
            na, ns, first = prefix_equal(os.path.join(td, f"{k}.trace"), solo)
            # The set ran the member at least as far as the solo run's budget,
            # or both stopped in the same place.
            covered = na >= ns if stop.startswith("stop: max-insns") else na == ns
            check(first == 0 and covered,
                  f"{w['name']} linked: {na} trace lines, the solo run's {ns} ({stop}); first difference: {first or 'none'}")
    return True


def part_two_core(lb, work, imgs):
    print("two-core")
    m, b = member(A15, T_SMP), member(LM3S, imgs["pong"])
    uart = [{"kind": "uart", "ends": ["m:uart0", "b:uart1"], "baud": 115200}]
    lf = link_file(os.path.join(work, "smp.json"), {"m": m, "b": b}, uart, stop="all")
    swap = link_file(os.path.join(work, "smp-swap.json"), {"b": b, "m": m}, uart, stop="all")
    r, js, td, ld = link_run(lb, lf, work, "smp1", "--max-time", "12ms", timeout=1800)
    if not check(r.returncode == 0 and js is not None, f"two cores and one run ({r.stderr.decode()[-200:]})"):
        return
    mem = {x["name"]: x for x in js["members"]}
    sent = js["links"][0]["bytes"]
    check(sent[0] > 0 and sent[1] > 0 and mem["b"]["stopped"], f"t_smp's console went over, pongs came back: {sent}")
    want = {k: digest(os.path.join(td, f"{k}.trace")) for k in "mb"}
    for tag, f, extra in (("smp2", lf, ()), ("smp-swap", swap, ()), ("smp-half", lf, ("--quantum", str(js["quantum_ns"] // 2)))):
        r2, js2, td2, _ = link_run(lb, f, work, tag, "--max-time", "12ms", timeout=1800)
        ok = r2.returncode == 0 and js2 is not None and all(digest(os.path.join(td2, f"{k}.trace")) == want[k] for k in "mb")
        if ok:
            m2 = {x["name"]: x for x in js2["members"]}
            ok = all(m2[k]["state_hash"] == mem[k]["state_hash"] and m2[k]["clock"] == mem[k]["clock"] for k in "mb")
        check(ok, f"{tag}: both members' traces, clocks and states as the first run's")


def part_stops(lb, work, imgs):
    print("stops")
    a, b = member(LM3S, imgs["ping"]), member(LM3S, imgs["pong"])
    uart = [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200}]
    for rule in ("any", "all", "a", "b"):
        lf = link_file(os.path.join(work, f"stop-{rule}.json"), {"a": a, "b": b}, uart, stop=rule)
        r, js, td, ld = link_run(lb, lf, work, f"stop-{rule}", timeout=120)
        if not check(r.returncode in (0, 1) and js is not None and js["ended"] == "stopped",
                     f"stop {rule!r}: the set stops ({r.returncode}, {r.stderr.decode()[-200:]})"):
            continue
        mem = {m["name"]: m for m in js["members"]}
        for m in "ab":
            rd = os.path.join(work, f"stop-{rule}-replay-{m}")
            r2 = run([lb, "link", lf, "--json", "--state-hash", "--replay-member", m, "--link-log", ld, "--trace-dir", rd], 120)
            try:
                js2 = json.loads(r2.stdout)
            except ValueError:
                js2 = None
            ok = js2 is not None and len(js2["members"]) == 1
            if ok:
                x = js2["members"][0]
                ok = digest(os.path.join(rd, f"{m}.trace")) == digest(os.path.join(td, f"{m}.trace")) and \
                    x["state_hash"] == mem[m]["state_hash"] and x["clock"] == mem[m]["clock"] and \
                    x["stopped"] == mem[m]["stopped"] and js2["ended"] == js["ended"] and js2["time_ns"] <= js["time_ns"]
            check(ok, f"stop {rule!r}: {m} replayed alone ends where the set left it (exit {r2.returncode}; "
                  f"set: {mem[m]['clock']} ticks at {js['time_ns']} ns; replay: "
                  f"{(js2['members'][0]['clock'], js2['time_ns']) if js2 and js2['members'] else r2.stderr.decode()[-200:]})")


def part_refused(lb, work, imgs):
    print("refused")
    a = {"machine": LM3S, "image": imgs["ping"]}
    cases = [
        ("no hz", {"a": a, "b": member(LM3S, imgs["pong"])}, [{"kind": "uart", "ends": ["a:uart1", "b:uart1"]}], {}, "hz"),
        ("quantum", {"a": member(LM3S, imgs["ping"]), "b": member(LM3S, imgs["pong"])},
         [{"kind": "uart", "ends": ["a:uart1", "b:uart1"]}], {"quantum": 100000}, "latency"),
        ("no device", {"a": member(LM3S, imgs["ping"]), "b": member(LM3S, imgs["pong"])},
         [{"kind": "uart", "ends": ["a:uart9", "b:uart1"]}], {}, "uart9"),
        ("baud 0", {"a": member(LM3S, imgs["ping"]), "b": member(LM3S, imgs["pong"])},
         [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 0}], {}, "baud"),
        ("self-link", {"a": member(LM3S, imgs["ping"])}, [{"kind": "uart", "ends": ["a:uart1", "a:uart1"]}], {}, "itself"),
    ]
    # Two cores on host threads: not exact, and a set is.
    with open(A15) as f:
        thr = json.load(f)
    thr["schedule"] = "threads"
    thr_m = os.path.join(work, "virt-a15-smp2-threads.json")
    with open(thr_m, "w") as f:
        json.dump(thr, f)
    cases.append(("threads", {"m": member(thr_m, T_SMP), "b": member(LM3S, imgs["pong"])},
                  [{"kind": "uart", "ends": ["m:uart0", "b:uart1"]}], {}, "threads"))
    for what, members, links, kw, word in cases:
        lf = link_file(os.path.join(work, f"bad-{what.replace(' ', '-')}.json"), members, links, **kw)
        r = run([lb, "link", lf, "--max-time", "1ms"], 60)
        check(r.returncode == 3 and word in r.stderr.decode(), f"{what}: exit 3 ({r.returncode}), {r.stderr.decode().strip()[:160]}")
    # A member named twice: JSON with the key twice, which json.dump cannot write.
    twice = os.path.join(work, "bad-dup.json")
    with open(twice, "w") as f:
        m = json.dumps(member(LM3S, imgs["ping"]))
        f.write(f'{{"link": 1, "members": {{"a": {m}, "a": {m}}}}}')
    r = run([lb, "link", twice, "--max-time", "1ms"], 60)
    check(r.returncode == 3 and "twice" in r.stderr.decode(), f"a member twice: exit 3 ({r.returncode}), {r.stderr.decode().strip()[:160]}")


def part_qemu(work, imgs, lb, lf):
    print("qemu")
    # Linux's abstract socket namespace: no file, and no 108-byte limit on
    # the path of the gate's scratch directory.
    sock = f"ladybug-link-check-{os.getpid()}"
    cons = {k: os.path.join(work, f"qemu-{k}.console") for k in "ab"}
    base = ["qemu-system-arm", "-M", "lm3s6965evb", "-display", "none", "-monitor", "none",
            "-semihosting-config", "enable=on,target=native"]
    for p in cons.values():
        if os.path.exists(p):
            os.unlink(p)
    srv = subprocess.Popen(["timeout", "-s", "KILL", "60"] + base + [
        "-chardev", f"socket,id=l,path={sock},abstract=on,server=on,wait=on", "-serial", f"file:{cons['a']}",
        "-serial", "chardev:l", "-kernel", imgs["ping"]], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    # It says when it listens ("QEMU waiting for connection on: ...").
    said = srv.stderr.readline().decode(errors="replace")
    cli = run(base + ["-chardev", f"socket,id=l,path={sock},abstract=on", "-serial", f"file:{cons['b']}",
                      "-serial", "chardev:l", "-kernel", imgs["pong"]], 60)
    rest = srv.stderr.read().decode(errors="replace")
    srv.wait()
    if not check(cli.returncode == 0 and srv.returncode == 0,
                 f"both QEMUs exit 0 ({srv.returncode}, {cli.returncode}): {said.strip()} {rest.strip()} {cli.stderr.decode().strip()}"):
        return
    r = run([lb, "link", lf, "--json"], 120)
    js = json.loads(r.stdout)
    for m in js["members"]:
        q = open(cons[m["name"]]).read() if os.path.exists(cons[m["name"]]) else None
        check(q == m["emu"]["console"], f"{m['name']}: the console as two QEMUs over a socket print it ({q!r})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to build and run (default: a temporary directory)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    for tool in ("clang", "ld.lld", "qemu-system-arm"):
        if not shutil.which(tool):
            print(f"link_check: {tool} is not installed")
            return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-check-")
    os.makedirs(work, exist_ok=True)
    imgs = build(work)
    lf = part_pingpong(lb, work, imgs)
    part_replay(lb, work, imgs, lf)
    part_slices(lb, work, imgs)
    part_stops(lb, work, imgs)
    if not part_idle(lb, work):
        # A missing prerequisite skips -- unless something already failed.
        if failures:
            print(f"link-uart: {len(failures)} FAILED (and the idle part could not run)")
            return 1
        return 77
    part_two_core(lb, work, imgs)
    part_refused(lb, work, imgs)
    part_qemu(work, imgs, lb, lf)
    if failures:
        print(f"link-uart: {len(failures)} FAILED")
        return 1
    print("link-uart: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
