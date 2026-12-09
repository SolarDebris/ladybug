#!/usr/bin/env python3
"""Draft models from recordings (PLAN.md M31 RE-2): `ladybug model
--from-log` on recordings of the rehosting targets, each device run three
ways -- its hand-written model, replay.lua on the recording, the draft --
and the whole board drafted at once.

Each target runs on its hand-written machine with `emu --mmio-log` (the
recording: what a recorder on the hardware would have seen; ladybug never
drives hardware). Then, per device, the machine with that device replaced
runs to the hand run's console end (or its budget): the instructions, the
console bytes in common, and the device's accesses aligned with the
recording (hwtrace.compare, as `diff --ref hw:`). The draft run's own
`--mmio-log` is replayed through modelgen.Sim: every value the Lua
answered must be the simulator's. Across firmware: the G474 bus
application's drafts on the AG-7 trial firmware and back (the same part,
other code): rules carry over, a replay does not.

PLAN.md M32 RE-7: what each draft still replays (recorded values, and the
draft's Lua lines that hold them), as RE-2 drafted it (`infer(...,
beyond=False)`) and now -- the I2C NBYTES countdown, the nRF TIMERs'
captures, compare interrupts and event flags -- each draft still giving
the hand run exactly; and a RISC-V recording, the interrupt's source the
PLIC claim.

    model_check.py --ladybug zig-out/bin/ladybug            # the gate's subset
    model_check.py --ladybug ... --table                     # every device: PLAN's table

Exit 0 all passed, 1 a failure, 77 an image missing (firmware/build_io.sh,
firmware/build_agent_trial.sh).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "python"))
sys.path.insert(0, HERE)

from ladybug import hwtrace, modelgen  # noqa: E402
import proc  # noqa: E402

IMG = os.path.join(ROOT, "firmware", "images")
BUS_APP = os.path.join(IMG, "io", "stm32g474-bus", "app.elf")
BUS_FLASH = os.path.join(IMG, "io", "stm32g474-bus", "flash.img")
TRIAL = os.path.join(ROOT, "tests", "firmware", "agent-trial")
REPLAY = os.path.join(ROOT, "plugins", "lib", "replay.lua")


def bus_machine(d):
    import io_check
    return io_check.machine_in(d)


def bus_fresh(d):
    shutil.copy(BUS_FLASH, os.path.join(d, "flash.img"))
    for f in ("eeprom.bin", "oled.png"):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))


# name: machine (a path, or a function of the run directory), image,
# budget, end marker, the devices measured one at a time, the gate's.
TARGETS = {
    "g474-bus": dict(machine=bus_machine, image=BUS_APP, budget=30_000_000, end="io-bus done",
                     fresh=bus_fresh, devices=["i2c1", "spi1", "lpuart1", "rcc", "pwr", "flash_if"],
                     gate=["i2c1", "lpuart1"]),
    "g474-trial": dict(machine=os.path.join(TRIAL, "stm32g474", "machine.json"),
                       image=os.path.join(IMG, "agent-trial", "stm32g474", "app.elf"), budget=3_000_000,
                       end="tick 0", devices=["rcc", "lpuart1", "pwr", "flash_if"], gate=["rcc"]),
    "fe310": dict(machine=os.path.join(TRIAL, "fe310", "machine.json"),
                  image=os.path.join(IMG, "agent-trial", "fe310", "hello.elf"), budget=3_000_000,
                  end="hello world!", devices=["prci", "uart0"], gate=["uart0"]),
    "upy": dict(machine=os.path.join(HERE, "machines", "nrf51-microbit-lua.json"),
                image=os.path.join(IMG, "cortex-m", "micropython-microbit.elf"), budget=3_000_000,
                end=">>> ", devices=["uart0", "timer0", "timer1", "rtc0", "rtc1", "clock", "rng"], gate=["timer1"]),
    # MicroPython past its prompt: TIMER0/TIMER1/RTC1's interrupts (the
    # ticker and the display), the budget the measure.
    "upy-run": dict(machine=os.path.join(HERE, "machines", "nrf51-microbit-lua.json"),
                    image=os.path.join(IMG, "cortex-m", "micropython-microbit.elf"), budget=3_000_000,
                    end=None, devices=["timer0", "timer1", "rtc1"], gate=["timer0", "timer1"]),
    # Off the M profile (PLAN.md M32 RE-7): RISC-V virt's 16550 behind the
    # PLIC, its THRE interrupt the machine external interrupt, the source
    # the handler claims (10) the machine file's irq. Not exact (`inexact`):
    # the THRE line is high from IER's write while the hart has the
    # interrupt masked, and a draft times an interrupt by its entries --
    # draft and replay.lua part where the firmware reads the PLIC's pending
    # bit.
    "rv-plic": dict(machine=os.path.join(ROOT, "machines", "riscv-virt-bare.json"),
                    image=os.path.join(HERE, "riscv", "build", "t_plic.elf"), budget=200_000,
                    end="DONE", devices=["uart0"], gate=["uart0"], inexact=True),
}
# Drafts carried to another firmware on the same part: (from, to, devices).
CROSS = [("g474-bus", "g474-trial", ["rcc", "lpuart1"]), ("g474-trial", "g474-bus", ["rcc", "lpuart1"])]

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))


class Target:
    def __init__(self, lb, name, spec, tmp):
        self.lb, self.name, self.spec = lb, name, spec
        self.d = os.path.join(tmp, name)
        os.makedirs(self.d, exist_ok=True)
        m = spec["machine"]
        self.machine = m(self.d) if callable(m) else m
        with open(self.machine) as f:
            self.mdesc = json.load(f)
        self.rec = os.path.join(self.d, "recording.jsonl")
        self.hand = None

    def periph(self, name):
        for p in self.mdesc.get("peripherals", []):
            if p.get("name") == name:
                return p
        return None

    def run(self, machine, log=None, ranges=()):
        if self.spec.get("fresh"):
            self.spec["fresh"](self.d)
        cmd = [self.lb, "emu", "-M", machine, self.spec["image"], "--max-insns", str(self.spec["budget"]), "--json"]
        if self.spec["end"]:
            cmd += ["--end-output", self.spec["end"]]
        if log:
            cmd += ["--mmio-log", log]
            for b, s in ranges:
                cmd += ["--mmio-log-range", f"{b:#x}+{s:#x}"]
        r = proc.run(cmd, 600, text=True, errors="replace", cwd=self.d)
        try:
            o = json.loads(r.stdout)
        except ValueError:
            o = {"exit_code": r.returncode, "error": r.stderr[-300:]}
        o["console"] = (o.get("console") or "").replace("\r", "")
        return o

    def record(self):
        self.hand = self.run(self.machine, self.rec)
        _, recs = hwtrace.load(self.rec, exc=True)
        self.recs = modelgen.prepare(recs, self.mdesc)
        return self.hand

    def window(self, dev):
        p = self.periph(dev)
        return (hwtrace.num(p["base"]), hwtrace.num(p["size"]), dev)

    def draft(self, devs, rec=None, tag="draft"):
        """The machine with `devs` drafted (from `rec`, default this
        target's recording); the draft object."""
        out = os.path.join(self.d, f"m-{tag}-{'-'.join(devs) if devs else 'all'}.json")
        lua = os.path.join(self.d, f"{tag}-{'-'.join(devs) if devs else 'all'}.lua")
        obj = modelgen.draft(rec or self.rec, output=lua, machine=self.machine,
                             window=[self.window(x) for x in devs], machine_out=out)
        return out, obj

    def replay(self, devs, rec=None):
        rec = rec or self.rec
        entries = []
        for x in devs:
            b, s, _ = self.window(x)
            entries.append({"name": x, "plugin": REPLAY, "model": "replay", "base": hex(b), "size": hex(s),
                            "files": {"trace": rec}})
        out = os.path.join(self.d, f"m-replay-{'-'.join(devs)}.json")
        modelgen.machine_with(self.machine, entries, out)
        return out


def common(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def measure(t: Target, machine, windows_, rec_recs, ref_console):
    """One arm: run, then the console in common with the hand run's and
    the device accesses aligned with the recording's."""
    log = os.path.join(t.d, "arm.jsonl")
    if os.path.exists(log):
        os.remove(log)
    o = t.run(machine, log, [(b, s) for b, s, _ in windows_])
    _, mine = hwtrace.load(log) if os.path.exists(log) else ({}, [])
    ref = [r for r in rec_recs if "op" in r and any(b <= r["addr"] < b + s for b, s, _ in windows_)]
    cmp = hwtrace.compare(ref, mine)
    fd = cmp.get("first_divergence")
    return {"retired": o.get("retired"), "stop": (o.get("stop") or {}).get("kind"), "exit": o.get("exit_code"),
            "console": common(o["console"], ref_console), "of": len(ref_console),
            "matched": cmp.get("matched"), "events": cmp.get("events", {}).get("reference"),
            "first": None if not fd else f"{fd['kind']}@{fd['index']}", "log": mine, "plugin_error": o.get("error")}


def sim_agrees(model_obj: dict, recs_all, log_recs, window) -> tuple[int, int, object]:
    """Replay the draft run's own log through the simulator: (reads,
    agreeing, first difference)."""
    b, s, name = window
    md = modelgen.infer(recs_all, {"name": name, "base": b, "size": s})
    sim = modelgen.Sim(md)
    n = agree = 0
    first = None
    for r in log_recs:
        if "op" not in r or not b <= r["addr"] < b + s:
            continue
        off = r["addr"] - b
        if r["op"] == "w":
            sim.write(off, r["value"], r.get("t"))
            continue
        v = sim.read(off, r.get("t"))
        n += 1
        if v == r["value"]:
            agree += 1
        elif first is None:
            first = (n, hex(off), hex(v), hex(r["value"]))
    return n, agree, first


def left(rl):
    return f"{rl['values']} values/{rl['lines']} lines"


def fmt(m):
    reached = "end" if m["stop"] == "end_output" else (m["stop"] or f"exit {m['exit']}")
    return (f"{m['retired']} insns ({reached}), console {m['console']}/{m['of']}, "
            f"accesses {m['matched']}/{m['events']}" + (f" first {m['first']}" if m["first"] else ""))


def run_target(lb, name, tmp, devices, table_rows):
    spec = TARGETS[name]
    t = Target(lb, name, spec, tmp)
    hand = t.record()
    hc = hand["console"]
    check(hand.get("exit_code") == 0 and (spec["end"] or "") in hc,
          f"{name}: the hand-written machine reaches {spec['end'] or 'its budget'!r} in {hand.get('retired')} insns; "
          f"recorded {sum(1 for r in t.recs if 'op' in r)} accesses, "
          f"{sum(1 for r in t.recs if 'exc' in r and r['event'] == 'enter')} exception entries")
    out = {"target": t, "hand": hand}
    for dev in devices:
        w = t.window(dev)
        mo, obj = t.draft([dev])
        md = obj["models"][0]
        dm = measure(t, mo, [w], t.recs, hc)
        n, agree, first = sim_agrees(md, t.recs, dm["log"], w)
        rm = measure(t, t.replay([dev]), [w], t.recs, hc)
        md["before"] = modelgen.replay_left(modelgen.infer(t.recs, {"name": dev, "base": w[0], "size": w[1]},
                                                           beyond=False))
        kinds = ", ".join(f"{k} {v}" for k, v in md["kinds"].items())
        irq = "; ".join(f"exc {q['exc']} {q['mode']}" for q in md["irqs"]) or "none"
        hand_ok = dm["retired"] == hand["retired"] and dm["console"] == len(hc) and not dm["first"]
        # On its own recording a draft gives the hand run exactly (RE-7:
        # recognising more must not cost that), but where `inexact` says why.
        check(n == agree and dm["exit"] == 0 and (hand_ok or spec.get("inexact")),
              f"{name}/{dev}: draft ({len(md['registers'])} registers: {kinds}; interrupt {irq}): {fmt(dm)}; "
              f"the Lua answered {agree} of {n} reads as the simulator"
              + (f" (first difference {first})" if first else "") + f" | replay: {fmt(rm)}"
              + f" | replay left {left(md['before'])} -> {left(md['replay_left'])}"
              + ("" if hand_ok else " [draft differs from the hand run]"))
        table_rows.append((name, dev, hand, rm, dm, md))
        out[dev] = (dm, rm, md)
    return out


def t_all(lb, name, tmp, table_rows):
    """Every device of the recording drafted at once (the M profile's PPB
    and a CLINT stay the machine's)."""
    spec = TARGETS[name]
    t = Target(lb, name + "-all", spec, tmp)
    hand = t.record()
    mo, obj = t.draft([], tag="all")
    wins = [(hwtrace.num(m["base"]), hwtrace.num(m["size"]), m["name"]) for m in obj["models"]]
    dm = measure(t, mo, wins, t.recs, hand["console"])
    names = ", ".join(m["name"] for m in obj["models"])
    check(dm["exit"] == 0 and dm["console"] == len(hand["console"]) and not dm["first"],
          f"{name}: every device drafted ({len(obj['models'])}: {names}): {fmt(dm)} "
          f"(hand: {hand.get('retired')} insns)")
    table_rows.append((name, "all drafted", hand, None, dm, None))
    return dm, hand


def t_cross(lb, src, dst, devs, tmp, table_rows):
    a = Target(lb, src + "-x", TARGETS[src], tmp)
    a.record()
    b = Target(lb, dst + "-x", TARGETS[dst], tmp)
    hand = b.record()
    for dev in devs:
        w = b.window(dev)
        mo, obj = b.draft([dev], rec=a.rec, tag=f"from-{src}")
        dm = measure(b, mo, [w], b.recs, hand["console"])
        rm = measure(b, b.replay([dev], rec=a.rec), [w], b.recs, hand["console"])
        check(dm["exit"] == 0, f"{src} -> {dst} {dev}: draft {fmt(dm)} | replay {fmt(rm)} "
              f"(hand {hand.get('retired')} insns)")
        table_rows.append((f"{dst} (recorded on {src})", dev, hand, rm, dm, obj["models"][0]))


def t_library(lb, tmp):
    """A draft written as a library (`--library DIR --family`) that
    scaffold wires in: the AG-7 G474 trial's machine without LPUART1, its
    report, scaffold with the drafted library, and the console back."""
    t = Target(lb, "g474-trial-lib", TARGETS["g474-trial"], tmp)
    hand = t.record()
    lib = os.path.join(t.d, "lib")
    modelgen.draft(t.rec, machine=t.machine, window=[t.window("lpuart1")], library=lib, family="stm32g4")
    m = dict(t.mdesc)
    m["peripherals"] = [p for p in m["peripherals"] if p["name"] != "lpuart1"]
    base = os.path.dirname(t.machine)
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.join(base, p["plugin"])
    nolp = os.path.join(t.d, "without-lpuart1.json")
    with open(nolp, "w") as f:
        json.dump(m, f, indent=1)
    rep = os.path.join(t.d, "report.json")
    proc.run([lb, "emu", "-M", nolp, t.spec["image"], "--max-insns", "300000",
              "--mmio-report", rep], 300, cwd=t.d)
    r = proc.run([lb, "scaffold", t.spec["image"], "--machine", nolp, "--report",
                  rep, "--out", os.path.join(t.d, "r2"), "--library", lib, "--family", "stm32g4", "--json",
                  "--force"], 300, text=True, cwd=t.d)
    try:
        wired = [p.get("library") for p in json.loads(r.stdout).get("plugins", []) if p.get("library")]
    except ValueError:
        wired = []
    o = t.run(os.path.join(t.d, "r2", "machine.json"))
    check(wired == ["stm32g4.lpuart1"] and o["console"] == hand["console"] and o.get("retired") == hand.get("retired"),
          f"g474-trial: scaffold --library wires the drafted LPUART1 ({wired}); the console back in "
          f"{o.get('retired')} insns (hand: {hand.get('retired')})")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--table", action="store_true", help="every target and device, and print PLAN's table")
    ap.add_argument("--only", help="targets (comma-separated)")
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    names = a.only.split(",") if a.only else list(TARGETS)
    need = [TARGETS[n]["image"] for n in names] + ([BUS_FLASH] if "g474-bus" in names else [])
    missing = [f for f in need if not os.path.exists(f)]
    if missing:
        return proc.skip("SKIP: missing " + ", ".join(os.path.relpath(f, ROOT) for f in missing)
                         + " (firmware/build_io.sh, firmware/build_agent_trial.sh, firmware/fetch.sh, "
                           "make -C tests/firmware/riscv)")
    tmp = a.keep or tempfile.mkdtemp(prefix="model-check-")
    os.makedirs(tmp, exist_ok=True)
    rows: list = []
    try:
        res = {}
        for n in names:
            devs = TARGETS[n]["devices"] if a.table else TARGETS[n]["gate"]
            res[n] = run_target(lb, n, tmp, devs, rows)
        # The gate's assertions: IO-4's I2C1 recording drafted gives the
        # hand run exactly; the console UART's draft prints the console.
        if "g474-bus" in res:
            dm, rm, md = res["g474-bus"]["i2c1"]
            hand = res["g474-bus"]["hand"]
            check(dm["retired"] == hand["retired"] and dm["console"] == len(hand["console"]) and not dm["first"],
                  f"g474-bus/i2c1: the draft gives the hand run: {dm['retired']} insns, the console, "
                  f"{dm['matched']} of {dm['events']} accesses")
            # The command line: `ladybug model --from-log ... --check`.
            t = res["g474-bus"]["target"]
            t.spec["fresh"](t.d)
            r = proc.run([lb, "model", "--from-log", t.rec, "-M", t.machine,
                          "--window", "i2c1=0x40005400+0x400", "-o", os.path.join(t.d, "cli.lua"),
                          "--machine-out", os.path.join(t.d, "m-cli.json"), "--check", t.spec["image"],
                          "--emu-args", "--end-output 'io-bus done'", "--json"], 600, text=True, cwd=t.d)
            try:
                o = json.loads(r.stdout)
            except ValueError:
                o = {"error": r.stderr[-300:]}
            c = o.get("check") or {}
            check(r.returncode == 0 and o.get("schema") == "ladybug.model-draft/1" and c.get("diverged") is False
                  and c.get("matched") == dm["events"] and c.get("stuck_polls") == [],
                  f"g474-bus: `ladybug model --from-log --check` on I2C1: {c.get('matched')} events matched, "
                  f"diverged {c.get('diverged')}, stuck polls {c.get('stuck_polls')} {o.get('error') or ''}")
            dm, rm, md = res["g474-bus"]["lpuart1"]
            check(dm["console"] == len(hand["console"]) and any(r["kind"] == "console" for r in md["registers"]),
                  f"g474-bus/lpuart1: the draft's TDR is a console ({dm['console']} bytes as the hand run); "
                  f"replay.lua prints {rm['console']}")
        # Beyond replay (PLAN.md M32 RE-7): the I2C controller's NBYTES
        # countdown derives its ISR; the nRF TIMERs' captures, compare
        # interrupts and event flags leave nothing replayed; RISC-V's
        # interrupt source is the PLIC claim. Each run as recorded.
        if "g474-bus" in res:
            dm, rm, md = res["g474-bus"]["i2c1"]
            isr = next(r for r in md["registers"] if r["offset"] == "0x18")
            check(md.get("countdown", {}).get("load") == "w:0x4" and "replay" not in isr["kind"]
                  and md["replay_left"]["values"] < md["before"]["values"] and not dm["first"],
                  f"g474-bus/i2c1: NBYTES a countdown ({md.get('countdown')}), the ISR {isr['kind']}; "
                  f"replay left {left(md['before'])} -> {left(md['replay_left'])}")
        if "upy-run" in res:
            for dev in ("timer0", "timer1"):
                dm, rm, md = res["upy-run"][dev]
                check(md.get("timer") and [q["mode"] for q in md["irqs"]] == ["compare"]
                      and md["replay_left"]["values"] == 0 and not dm["first"],
                      f"upy-run/{dev}: a timer ({md.get('timer')}), the interrupt at its compare, "
                      f"{', '.join(r['kind'] for r in md['registers'] if r['kind'] not in ('wo', 'const'))}; "
                      f"replay left {left(md['before'])} -> {left(md['replay_left'])}; "
                      f"{dm['matched']} of {dm['events']} accesses")
        if "rv-plic" in res:
            dm, rm, md = res["rv-plic"]["uart0"]
            q = md["irqs"][0] if md["irqs"] else {}
            check(q.get("source") == 10 and md["peripheral"].get("irq") == 10
                  and dm["matched"] >= rm["matched"] and dm["console"] >= rm["console"],
                  f"rv-plic/uart0: exception {q.get('exc'):#x} claimed as source {q.get('source')}, the machine's "
                  f"irq {md['peripheral'].get('irq')}: {fmt(dm)} (replay.lua: {fmt(rm)})")
        # The interrupt: TIMER1's drafted from the recording's exception
        # records keeps MicroPython's ticker going; replay.lua has none.
        if "upy-run" in res:
            dm, rm, md = res["upy-run"]["timer1"]
            check(md["irqs"] and md["irqs"][0]["exc"] == 25 and dm["matched"] == dm["events"] and not dm["first"]
                  and rm["first"],
                  f"upy-run/timer1: the draft raises exception 25 (IRQ 9) as recorded: {dm['matched']} of "
                  f"{dm['events']} accesses in {dm['retired']} insns; replay.lua stops at {rm['first']}"
                  + (f" (replay run: exit {rm['exit']}: {rm['plugin_error']})" if rm["exit"] else ""))
        for n in [x for x in names if not TARGETS[x].get("inexact")] if a.table else \
                [x for x in ("g474-bus", "fe310", "upy-run") if x in names]:
            t_all(lb, n, tmp, rows)
        if "g474-trial" in names:
            t_library(lb, tmp)
        for src, dst, devs in CROSS:
            if src in names and dst in names:
                t_cross(lb, src, dst, devs if a.table else devs[:1], tmp, rows)
    except Exception as e:  # noqa: BLE001 - a crash is a failed check
        import traceback
        traceback.print_exc()
        check(False, f"{type(e).__name__}: {e}")
    if a.table:
        print("| Target | Device | hand | replay | draft (kinds; interrupt) |")
        print("|---|---|---|---|---|")
        for name, dev, hand, rm, dm, md in rows:
            h = f"{hand.get('retired')} ({'end' if (hand.get('stop') or {}).get('kind') == 'end_output' else 'budget'})"
            kinds = ""
            if md:
                kinds = "; " + ", ".join(f"{k} {v}" for k, v in md["kinds"].items())
                if md["irqs"]:
                    kinds += "; " + ", ".join(f"exc {q['exc']} {q['mode']}" for q in md["irqs"])
            print(f"| {name} | {dev} | {h} | {fmt(rm) if rm else '-'} | {fmt(dm)}{kinds} |")
        print()
        print("| Target | Device | replay left, RE-2 (values/lines) | RE-7 | draft's kinds |")
        print("|---|---|---|---|---|")
        for name, dev, hand, rm, dm, md in rows:
            if md and "before" in md:
                ks = ", ".join(f"{k} {v}" for k, v in md["kinds"].items())
                if md["irqs"]:
                    ks += "; " + ", ".join(f"exc {q['exc']} {q['mode']}" for q in md["irqs"])
                print(f"| {name} | {dev} | {left(md['before'])} | {left(md['replay_left'])} | {ks} |")
    for ok, line in results:
        print(("PASS " if ok else "FAIL ") + line)
    failed = sum(1 for ok, _ in results if not ok)
    print(f"model: {len(results) - failed} of {len(results)} passed")
    if not a.keep:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
