#!/usr/bin/env python3
"""The agent-facing tools on real firmware (PLAN.md M27 AG-1..3): `--json`,
the MMIO report, `--stop-on unmodelled` and `ladybug scaffold`.

  agent_check.py --ladybug L [--keep DIR]

On the P2IM PLC (STM32F4, HAL; its Fuzzware machine with "unmapped":
"log"), MicroPython for the micro:bit (nRF51, every peripheral model
removed, tests/firmware/svd's trimmed nRF51 SVD) and ESP-IDF's
hello_world on the ESP32-C3 (machines/esp32c3.json without its timers):

  json        emu --json: one ladybug.emu/1 object, the stop as fields, the
              registers, a backtrace; stdout has nothing else; the text run
              unchanged; a setup failure is still one object (exit 3)
  unmodelled  --stop-on unmodelled: exit 4 at the first unclaimed access,
              the same in the JSON, the text stop line and the report
  report      the PLC's stuck poll (PWR.CSR bit 16, ODRDY) with the bit from
              M10f's inference; the nRF51's named by the SVD
  scaffold    a machine from the PLC's ELF, then models from its report:
              the next run gets past the poll the models answer; the nRF51's
              memory map (256 KiB flash, 16 KiB RAM, the UICR apart); the
              ESP32-C3 extended past the timer write that stopped it
  inspect     inspect --json and disas --json parse

Exit 2 (skipped) without the images (firmware/fetch.sh; the ESP32-C3's
from firmware/build_esp32c3.sh).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
PLC = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf")
UPY = os.path.join(IMG, "cortex-m/micropython-microbit.elf")
C3 = os.path.join(IMG, "esp32c3/hello_world/flash.bin")
C3_ROM = os.path.join(IMG, "esp32c3/esp32c3-rom.bin")
NRF_SVD = os.path.join(HERE, "svd", "nrf51-trimmed.svd")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def run(lb, args, timeout=600):
    r = subprocess.run(["timeout", "-s", "KILL", str(timeout), lb] + args, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def jrun(lb, args, timeout=600):
    rc, out, err = run(lb, args + ["--json"], timeout)
    try:
        return rc, json.loads(out), err
    except ValueError:
        return rc, {"_bad": out[:300]}, err


def last_stop(err):
    return next((l for l in reversed(err.splitlines()) if l.startswith("stop: ")), "(no stop line)")


def machines(tmp):
    """The PLC's machine with unmapped accesses logged, the micro:bit's
    without models, the ESP32-C3's without timers (paths made absolute)."""
    m = json.load(open(os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")))
    m["unmapped"] = "log"
    plc = os.path.join(tmp, "plc.json")
    json.dump(m, open(plc, "w"), indent=1)
    m = json.load(open(os.path.join(HERE, "machines", "nrf51-microbit.json")))
    m["peripherals"] = []
    for r in m["memory"]:
        r.pop("writes", None)
    nrf = os.path.join(tmp, "nrf51.json")
    json.dump(m, open(nrf, "w"), indent=1)
    mdir = os.path.join(ROOT, "machines")
    m = json.load(open(os.path.join(mdir, "esp32c3.json")))
    m["bios"] = os.path.normpath(os.path.join(mdir, m["bios"]))
    for p in m["peripherals"]:
        if p.get("plugin", "").startswith("../"):
            p["plugin"] = os.path.normpath(os.path.join(mdir, p["plugin"]))
    m["peripherals"] = [p for p in m["peripherals"] if p["name"] not in ("timg0", "timg1", "systimer")]
    c3 = os.path.join(tmp, "c3.json")
    json.dump(m, open(c3, "w"), indent=1)
    return plc, nrf, c3


def poll(report, addr):
    return next((p for p in report.get("patterns", []) if p.get("kind") == "poll" and p.get("address") == addr), None)


def t_json(lb, plc, tmp):
    rc, j, err = jrun(lb, ["emu", "-M", plc, "--max-insns", "200000", PLC])
    st = j.get("stop", {})
    check(rc == 0 and j.get("schema") == "ladybug.emu/1" and j.get("exit_code") == 0 and st.get("kind") == "budget"
          and j.get("retired") == 200000 and "r15" in j.get("registers", {}) and j.get("backtrace")
          and len(j.get("recent_blocks", [])) == 16 and j.get("disassembly") and st.get("symbol"),
          f"json: emu --json: {st.get('kind')} at {st.get('pc')} ({st.get('symbol')}), {j.get('retired')} retired, "
          f"{len(j.get('registers', {}))} registers, {len(j.get('backtrace', []))}-frame backtrace")
    rc2, out, err2 = run(lb, ["emu", "-M", plc, "--max-insns", "200000", PLC])
    check(rc2 == 0 and out == "" and last_stop(err2) == "stop: max-insns" and last_stop(err) == "stop: max-insns",
          f"json: the text run unchanged (stdout empty, {last_stop(err2)!r}), and --json's stderr the same")
    rc3, j3, _ = jrun(lb, ["emu", "-M", plc, os.path.join(tmp, "no-such.elf")])
    check(rc3 == 3 and j3.get("exit_code") == 3 and "cannot load" in str(j3.get("error")),
          f"json: a setup failure is one object too: exit {rc3}, error {j3.get('error')!r}")
    rc4, j4, _ = jrun(lb, ["emu", "-M", plc, "-o", "x.json", PLC])
    check(rc4 == 2 and j4.get("exit_code") == 2 and "'-o'" in str(j4.get("error")),
          f"json: a usage error names the option: exit {rc4}, error {j4.get('error')!r}")
    rc4, j4, _ = jrun(lb, ["emu", "-M", plc, "--stop-on", "sideways", PLC])
    check(rc4 == 2 and j4.get("exit_code") == 2, f"json: a usage error: exit {rc4}, {j4.get('error')!r}")
    t_boot_stop(lb, tmp)


def t_boot_stop(lb, tmp):
    """A guest that stops in its reset (PLAN.md M32 BUG-6): a Cortex-M
    reset vector without the Thumb bit is an invalid state before the
    first instruction. The run's object all the same (not the setup
    failure's), and the report, the coverage and the binary trace
    finished as at any other stop."""
    mach = os.path.join(tmp, "boot-stop.json")
    json.dump({"name": "boot-stop", "arch": "armv7m", "cpu": "cortex-m4",
               "memory": [{"name": "flash", "kind": "rom", "base": "0x0", "size": "0x10000"},
                          {"name": "ram", "kind": "ram", "base": "0x20000000", "size": "0x10000"}],
               "flash": "flash", "vector_table": "0x0"}, open(mach, "w"))
    img = os.path.join(tmp, "boot-stop.bin")
    with open(img, "wb") as f:
        f.write((0x20001000).to_bytes(4, "little") + (0x100).to_bytes(4, "little") + bytes(0x200))
    rep, cov, tr = (os.path.join(tmp, "boot-stop." + x) for x in ("report.json", "drcov", "trace"))
    for p in (rep, cov, tr):
        if os.path.exists(p):
            os.remove(p)
    rc, j, err = jrun(lb, ["emu", "-M", mach, "--format", "bin", "--mmio-report", rep, "--coverage", cov,
                           "--trace-out", tr, img])
    st = j.get("stop", {})
    r = json.load(open(rep)) if os.path.exists(rep) else {}
    drcov = open(cov, "rb").read(5) if os.path.exists(cov) else b""
    _, info, _ = run(lb, ["trace", "info", tr]) if os.path.exists(tr) else (1, "", "")
    check(rc == 1 and j.get("schema") == "ladybug.emu/1" and j.get("exit_code") == 1 and "error" in j
          and j.get("error") is None and st.get("kind") == "invalid_state" and j.get("retired") == 0
          and "r15" in j.get("registers", {}) and last_stop(err).startswith("stop: ")
          and r.get("schema") == "ladybug.mmio-report/1" and drcov == b"DRCOV" and "stop" in info,
          f"json: a stop in the reset: exit {rc}, {st.get('kind')}, error {j.get('error', '(absent)')!r}, "
          f"{j.get('retired')} retired, {len(j.get('registers', {}))} registers; report "
          f"{r.get('schema')}, coverage {drcov!r}, trace info {'has' if 'stop' in info else 'lacks'} the stop")
    rc2, out, err2 = run(lb, ["emu", "-M", mach, "--format", "bin", img])
    check(rc2 == 1 and out == "" and last_stop(err2) == last_stop(err),
          f"json: ... and the text run's stop line the same: exit {rc2}, {last_stop(err2)!r}")


def t_unmodelled(lb, plc, tmp):
    rep = os.path.join(tmp, "plc-u.report.json")
    rc, j, err = jrun(lb, ["emu", "-M", plc, "--max-insns", "2000000", "--stop-on", "unmodelled",
                           "--mmio-report", rep, PLC])
    st = j.get("stop", {})
    r = json.load(open(rep)) if os.path.exists(rep) else {}
    u = r.get("unmodelled_stop") or {}
    want = "stop: unmodelled read 4 bytes at 0x40023800 at pc=0x0800359a"
    check(rc == 4 and j.get("exit_code") == 4 and st.get("kind") == "unmodelled" and st.get("address") == "0x40023800"
          and st.get("pc") == "0x0800359a" and st.get("symbol") == "SystemInit+0x2" and last_stop(err) == want
          and u.get("address") == "0x40023800",
          f"unmodelled: exit {rc}, {st.get('access')} {st.get('address')} at {st.get('symbol')}; {last_stop(err)!r}")


def t_report(lb, plc, nrf, tmp):
    rep = os.path.join(tmp, "plc.report.json")
    rc, _, err = run(lb, ["emu", "-M", plc, "--max-insns", "2000000", "--mmio-report", rep, PLC])
    r = json.load(open(rep)) if os.path.exists(rep) else {}
    p = poll(r, "0x40007004") or {}
    q = poll(r, "0x40023800") or {}
    check(rc == 0 and r.get("schema") == "ladybug.mmio-report/1" and r.get("inference") and p.get("stuck")
          and p.get("mask") == "0x00010000" and p.get("symbol") == "HAL_PWREx_EnableOverDrive+0x2a"
          and q.get("mask") == "0x00020000" and not q.get("stuck")
          and r["patterns"][0].get("address") == "0x40007004",
          f"report: PLC: {p.get('summary')}")
    rep2 = os.path.join(tmp, "upy.report.json")
    rc, _, _ = run(lb, ["emu", "-M", nrf, "--max-insns", "300000", "--mmio-report", rep2, "--svd", NRF_SVD, UPY])
    r2 = json.load(open(rep2)) if os.path.exists(rep2) else {}
    p2 = poll(r2, "0x40000104") or {}
    clock = next((w for w in r2.get("windows", []) if w.get("svd_peripheral") == "CLOCK"), {})
    check(rc == 0 and p2.get("register") == "CLOCK.EVENTS_LFCLKSTARTED" and p2.get("stuck")
          and clock.get("base") == "0x40000000" and not clock.get("modelled"),
          f"report: micro:bit with the nRF51 SVD: {p2.get('summary')}")


def t_scaffold(lb, plc, nrf, c3, tmp):
    # PLC: a machine from the ELF, its report, models from the report.
    r1, r2 = os.path.join(tmp, "plc-r1"), os.path.join(tmp, "plc-r2")
    rc, j, _ = jrun(lb, ["scaffold", PLC, "--out", r1])
    check(rc == 0 and j.get("schema") == "ladybug.scaffold/1" and j.get("arch") == "armv7m"
          and j.get("flash") == {"base": "0x08000000", "size": "0x00010000"}
          and j.get("ram") == {"base": "0x20000000", "size": "0x00040000"} and j.get("vector_table") == "0x08000000",
          f"scaffold: PLC's ELF -> {j.get('arch')} {j.get('cpu')}, flash {j.get('flash')}, RAM {j.get('ram')}")
    rep1 = os.path.join(r1, "report.json")
    rc1, _, _ = run(lb, ["emu", "-M", os.path.join(r1, "machine.json"), "--max-insns", "2000000",
                         "--mmio-report", rep1, PLC])
    # Stubs (M27 AG-3); the library's models are library_check.py's.
    rc, j2, _ = jrun(lb, ["scaffold", PLC, "--machine", os.path.join(r1, "machine.json"), "--report", rep1,
                          "--out", r2, "--no-library"])
    plugins = sorted(p["base"] for p in j2.get("plugins", []))
    rep2 = os.path.join(r2, "report.json")
    rc2, _, err2 = run(lb, ["emu", "-M", os.path.join(r2, "machine.json"), "--max-insns", "2000000",
                            "--mmio-report", rep2, PLC])
    after = json.load(open(rep2)) if os.path.exists(rep2) else {}
    before_poll = poll(json.load(open(rep1)), "0x40007004") if os.path.exists(rep1) else None
    now = poll(after, "0x40007004") or {}
    check(rc1 == 0 and rc == 0 and plugins == ["0x40007000", "0x40023000"] and rc2 == 0
          and before_poll and before_poll.get("mask") == "0x00010000"
          and now.get("mask") == "0x00020000" and now.get("stuck"),
          f"scaffold: PLC models for {plugins}; the next run waits on the next bit: {now.get('summary')}")
    # The micro:bit: the memory map from the ELF, the UICR apart; the SVD's core.
    rc, j, _ = jrun(lb, ["scaffold", UPY, "--svd", NRF_SVD, "--out", os.path.join(tmp, "upy-r1")])
    m = json.load(open(os.path.join(tmp, "upy-r1", "machine.json"))) if rc == 0 else {}
    mem = {r["name"]: (r["base"], r["size"]) for r in m.get("memory", [])}
    check(rc == 0 and j.get("cpu") == "cortex-m0" and m.get("arch") == "armv6m"
          and mem.get("flash") == ("0x00000000", "0x00040000") and mem.get("ram") == ("0x20000000", "0x00004000")
          and mem.get("rom1") == ("0x10001000", "0x00001000"),
          f"scaffold: micro:bit -> {m.get('arch')} {j.get('cpu')}, {mem}")
    # The ESP32-C3 without its timers: stopped at TIMG0's write-protect
    # key; the scaffolded stub lets the 2nd-stage bootloader load the app.
    rep = os.path.join(tmp, "c3.report.json")
    rc, j, _ = jrun(lb, ["emu", "-M", c3, "--max-insns", "3000000", "--stop-on", "unmodelled",
                         "--mmio-report", rep, C3])
    st = j.get("stop", {})
    check(rc == 4 and st.get("address") == "0x6001f064" and st.get("value") == "0x50d83aa1"
          and "2nd stage bootloader" in j.get("console", ""),
          f"scaffold: ESP32-C3 without timers stops at {st.get('access')} {st.get('address')} = {st.get('value')}")
    out = os.path.join(tmp, "c3-r2")
    rcs, js, _ = jrun(lb, ["scaffold", C3, "--machine", c3, "--report", rep, "--out", out])
    rc, j, _ = jrun(lb, ["emu", "-M", os.path.join(out, "machine.json"), "--max-insns", "3000000", C3])
    check(rcs == 0 and len(js.get("plugins", [])) == 1 and rc == 0
          and "Loaded app from partition" in j.get("console", ""),
          f"scaffold: ESP32-C3 + {[os.path.basename(p['file']) for p in js.get('plugins', [])]}: "
          f"{'the bootloader loads the app' if 'Loaded app' in j.get('console', '') else 'stuck'}")


def t_inspect(lb):
    rc, j, _ = jrun(lb, ["inspect", PLC])
    check(rc == 0 and j.get("schema") == "ladybug.inspect/1" and j.get("entry") == "0x08000d19"
          and j.get("elf_arch") == "arm" and len(j.get("segments", [])) == 3,
          f"inspect: {j.get('format')}, entry {j.get('entry')}, {len(j.get('segments', []))} segments")
    rc, out, _ = run(lb, ["disas", "--json", "--arch", "armv7em", PLC])
    lines = [json.loads(l) for l in out.splitlines()]
    first = next((l for l in lines if l["addr"] == "0x0800359a"), None)
    check(rc == 0 and first and first["text"] == "ldr r2, [r3]" and first["bytes"] == "681a",
          f"inspect: disas --json: {first}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = subprocess.run([lb, "scaffold", "--help"], capture_output=True, text=True)
    if "--report" not in r.stdout:
        print("agent: this ladybug has no scaffold (before PLAN.md M27): skipped")
        return 77
    missing = [p for p in (PLC, UPY, C3, C3_ROM) if not os.path.exists(p)]
    if missing:
        print(f"agent: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-agent-")
    os.makedirs(tmp, exist_ok=True)
    try:
        plc, nrf, c3 = machines(tmp)
        t_json(lb, plc, tmp)
        t_unmodelled(lb, plc, tmp)
        t_report(lb, plc, nrf, tmp)
        t_scaffold(lb, plc, nrf, c3, tmp)
        t_inspect(lb)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"agent: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
