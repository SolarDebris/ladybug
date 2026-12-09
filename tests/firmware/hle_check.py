#!/usr/bin/env python3
"""High-level emulation of functions (PLAN.md M28 RH-2) on real firmware.

  hle_check.py --ladybug L [--keep DIR]

  g474     AG-7's STM32G474 HAL trial firmware on a scaffolded machine with
           no peripheral at all: with stm32_hal's handlers it prints its
           banner, SYSCLK 170000000 Hz and its ticks (--end-output), and
           without them it prints nothing
  minimal  the same firmware on the model library's machine with its UART
           and timer models taken out: HAL_UART_Transmit, HAL_Delay and
           HAL_GetTick replaced get it to "tick 2"
  trace    a replaced call in a binary trace: `trace info` counts them, the
           rendering shows `hle: HAL_UART_Transmit(...)`
  conv     each frontend's convention through a compiler's calls: every arch
           suite's t_hello with puts_/report (and puthex) replaced (AAPCS on
           the M and A profiles, AArch64, MIPS o32 both endians, RISC-V 32
           and 64, Xtensa windowed and CALL0, SysV x86-64); and v7a's t_be_t,
           whose Thumb main calls ARM report: the return interworks
  esp      ESP-IDF's hello_world on the ESP32-C3 with esp_idf's handlers
           (symbols from the app ELF): to esp_restart in a few million
           instructions, the ten one-second delays skipped
  errors   an unknown symbol and a failing handler are exit 3 with the
           reason; a handler that returns false lets the body run

Exit 2 (skipped) without the images (the AG-7 trial images in
firmware/images/agent-trial/; firmware/build_esp32c3.sh).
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
sys.path.insert(0, os.path.join(HERE, "arch"))
IMG = os.path.join(ROOT, "firmware", "images")
G474 = os.path.join(IMG, "agent-trial/stm32g474/app.elf")
G474_SVD = os.path.join(IMG, "agent-trial/stm32g474/STM32G474xx.svd")
G474_EXPECTED = os.path.join(IMG, "agent-trial/stm32g474/expected.txt")
C3 = os.path.join(IMG, "esp32c3/hello_world/flash.bin")
C3_ELF = os.path.join(IMG, "esp32c3/hello_world/hello_world.elf")
C3_ROM = os.path.join(IMG, "esp32c3/esp32c3-rom.bin")
CONV = os.path.join(HERE, "hle", "conv.lua")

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


def hle_by_name(j):
    return {h["function"]: h for h in j.get("hle", [])}


def t_g474(lb, tmp):
    d = os.path.join(tmp, "g474")
    rc, sj, _ = jrun(lb, ["scaffold", G474, "--out", d, "--force"])
    m = json.load(open(os.path.join(d, "machine.json")))
    m["hle"] = [{"library": "stm32_hal", "args": {"sysclk": 170000000}}]
    mp = os.path.join(d, "hle.json")
    json.dump(m, open(mp, "w"), indent=1)
    want = [l for l in open(G474_EXPECTED).read().splitlines() if l.strip()][:3]
    rc, j, err = jrun(lb, ["emu", "-M", mp, "--max-insns", "5000000", "--end-output", "tick 2", G474])
    lines = [l for l in j.get("console", "").replace("\r", "").splitlines() if l.strip()]
    h = hle_by_name(j)
    check(rc == 0 and not m["peripherals"] and lines[:3] == want and "tick 2" in j.get("console", "")
          and h.get("HAL_UART_Transmit", {}).get("calls", 0) > 0 and h.get("HAL_Delay", {}).get("calls", 0) >= 2,
          f"g474: no peripheral modelled, stm32_hal: exit {rc}, {lines[:4]}, "
          f"HAL_UART_Transmit x{h.get('HAL_UART_Transmit', {}).get('calls')}, HAL_Delay x{h.get('HAL_Delay', {}).get('calls')}, "
          f"{j.get('retired')} instructions")
    rc2, j2, _ = jrun(lb, ["emu", "-M", os.path.join(d, "machine.json"), "--max-insns", "5000000", G474])
    check(rc2 == 0 and j2.get("console", "") == "" and "hle" not in j2,
          f"g474: without the handlers: {len(j2.get('console', ''))} B of console, stop {j2.get('stop', {}).get('text')} "
          f"at {j2.get('stop', {}).get('symbol')}")
    return mp


def t_minimal(lb, tmp):
    # The library's machine for it (M28 RH-1), then out with its UART and
    # timers: the three functions replaced instead.
    import library_check as LC
    out = os.path.join(tmp, "g474-lib")
    rc, _, _ = jrun(lb, ["scaffold", G474, "--out", os.path.join(out, "r0"), "--force", "--svd", G474_SVD])
    hist = LC.loop(lb, "g474", G474, G474_SVD, 3_000_000, os.path.join(out, "r0", "machine.json"), out, True, 8)
    last = os.path.join(out, f"r{len(hist)}", "machine.json")
    m = json.load(open(last))
    before = len(m["peripherals"])
    m["peripherals"] = [p for p in m["peripherals"] if p.get("model") not in ("usart", "tim")]
    m["hle"] = [{"library": "stm32_hal", "functions": ["HAL_UART_Transmit", "HAL_Delay", "HAL_GetTick"]}]
    mp = os.path.join(out, "minimal.json")
    json.dump(m, open(mp, "w"), indent=1)
    rc, j, err = jrun(lb, ["emu", "-M", mp, "--max-insns", "20000000", "--end-output", "tick 2", G474])
    names = sorted(p["name"] for p in m["peripherals"])
    check(rc == 0 and "tick 2" in j.get("console", "") and before > len(m["peripherals"])
          and not any(p.get("model") in ("usart", "tim") for p in m["peripherals"]) and len(j.get("hle", [])) == 3,
          f"minimal: library models {names} (no UART, no timer) and 3 functions replaced: exit {rc}, "
          f"console {j.get('console', '')[:60]!r}...")


def t_trace(lb, mp, tmp):
    tr = os.path.join(tmp, "g474.lbt")
    rc, _, _ = run(lb, ["emu", "-M", mp, "--max-insns", "400000", "--trace-out", tr, G474])
    rc2, info, _ = run(lb, ["trace", "info", tr])
    rc3, text, _ = run(lb, ["trace", "render", tr])
    n = next((int(l.split()[-1]) for l in info.splitlines() if l.startswith("calls replaced by hle handlers")), 0)
    line = next((l for l in text.splitlines() if l.startswith("hle: HAL_UART_Transmit(")), "")
    check(rc == 0 and rc2 == 0 and n > 0 and line and "-> 0x0" in line,
          f"trace: {n} replaced calls in `trace info`; {line!r}")


def build_suite(arch):
    import run_arch
    a = run_arch.ARCHES[arch]
    d = os.path.join(run_arch.HERE, a["dir"])
    # The gate's prerequisites build each suite's default variant; the
    # others (mipsel, rv64, lx106) are built here, as run_arch does.
    if not os.path.exists(os.path.join(d, os.path.dirname(a["elfs"]), "t_hello.elf")):
        subprocess.run(a["make"], cwd=d, capture_output=True)
    return d, a


def t_conv(lb, tmp):
    import run_arch
    for arch, has_report in (("v6m", True), ("v7a", True), ("a64", True), ("mips", True), ("mipsel", True),
                             ("riscv", True), ("riscv64", True), ("xtensa", True), ("xtensa-lx106", True),
                             ("x86", False)):
        d, a = build_suite(arch)
        elf = os.path.join(d, os.path.dirname(a["elfs"]), "t_hello.elf")
        machine = os.path.normpath(os.path.join(run_arch.HERE, a["lmachine"]))
        if not os.path.exists(elf):
            check(False, f"conv: {arch}: no {os.path.relpath(elf, ROOT)} (make failed?)")
            continue
        fns = "puts_,report" if has_report else "puts_"
        rc, j, err = jrun(lb, ["emu", "-M", machine, "--max-insns", "2000000", "--hle", f"{CONV}:{fns}", elf])
        c = j.get("console", "")
        h = hle_by_name(j)
        ok = rc == 0 and c.startswith("[hello from") and ("DONE" in c) and h.get("puts_", {}).get("calls", 0) >= 1
        if has_report:
            ok = ok and "[report " in c and h.get("report", {}).get("calls", 0) >= 1
        check(ok, f"conv: {arch}: {c[:70]!r}... puts_ x{h.get('puts_', {}).get('calls')}"
                  + (f", report x{h.get('report', {}).get('calls')}" if has_report else ""))
    # Thumb calling ARM and back (the A profile's interworking return).
    d, a = build_suite("v7a")
    elf = os.path.join(d, "build", "t_be_t.elf")
    machine = os.path.normpath(os.path.join(run_arch.HERE, a["lmachine"]))
    rc, plain, _ = run(lb, ["emu", "-M", machine, "--max-insns", "2000000", elf])
    rc2, j, _ = jrun(lb, ["emu", "-M", machine, "--max-insns", "2000000", "--hle", f"{CONV}:report", elf])
    want = [f"[report {l.replace(': ', ' ', 1)}]" for l in plain.splitlines() if l.startswith("be_t: ")]
    got = [l for l in j.get("console", "").splitlines() if l.startswith("[report")]
    check(rc2 == 0 and want and got == want, f"conv: v7a t_be_t (Thumb main, ARM report): {len(got)} reports as the unreplaced run's")


def t_esp(lb, tmp):
    mdir = os.path.join(ROOT, "machines")
    m = json.load(open(os.path.join(mdir, "esp32c3.json")))
    m["bios"] = os.path.normpath(os.path.join(mdir, m["bios"]))
    for p in m["peripherals"]:
        if p.get("plugin", "").startswith("../"):
            p["plugin"] = os.path.normpath(os.path.join(mdir, p["plugin"]))
    m["hle"] = [{"library": "esp_idf", "symbols": C3_ELF, "functions": ["puts", "printf", "vTaskDelay", "esp_restart"]}]
    mp = os.path.join(tmp, "c3-hle.json")
    json.dump(m, open(mp, "w"), indent=1)
    rc, j, err = jrun(lb, ["emu", "-M", mp, "--max-insns", "20000000", C3])
    c = j.get("console", "")
    h = hle_by_name(j)
    check(rc == 0 and j.get("stop", {}).get("kind") == "requested" and "Restarting now." in c
          and "This is esp32c3 chip with 1 CPU core(s)" in c and h.get("vTaskDelay", {}).get("calls") == 11
          and j.get("retired", 0) < 10_000_000,
          f"esp: hello_world to esp_restart in {j.get('retired')} instructions, vTaskDelay x{h.get('vTaskDelay', {}).get('calls')}, "
          f"printf x{h.get('printf', {}).get('calls')}")


def t_errors(lb, tmp):
    import run_arch
    d, a = build_suite("riscv")
    elf = os.path.join(d, os.path.dirname(a["elfs"]), "t_hello.elf")
    machine = os.path.normpath(os.path.join(run_arch.HERE, a["lmachine"]))
    rc, j, err = jrun(lb, ["emu", "-M", machine, "--hle", f"{CONV}:no_such_function=puts_", elf])
    check(rc == 3 and "no_such_function" in (j.get("error") or "") + err,
          f"errors: an unknown symbol: exit {rc}, {err.strip().splitlines()[-1:] }")
    bad = os.path.join(tmp, "bad.lua")
    open(bad, "w").write('handler("puts_", function(call) error("boom") end)\n')
    rc, j, err = jrun(lb, ["emu", "-M", machine, "--max-insns", "2000000", "--hle", f"{bad}:puts_", elf])
    st = j.get("stop", {})
    check(rc == 3 and st.get("kind") == "plugin_error" and "boom" in (st.get("text") or "") + err,
          f"errors: a handler that fails: exit {rc}, {st.get('kind')}: {st.get('text')}")
    passby = os.path.join(tmp, "pass.lua")
    open(passby, "w").write('handler("puts_", function(call) return false end)\n')
    rc0, plain, _ = run(lb, ["emu", "-M", machine, "--max-insns", "2000000", elf])
    rc, j, err = jrun(lb, ["emu", "-M", machine, "--max-insns", "2000000", "--hle", f"{passby}:puts_", elf])
    h = hle_by_name(j).get("puts_", {})
    check(rc == 0 and j.get("console") == plain and h.get("passed", 0) >= 1 and h.get("calls") == 0,
          f"errors: a handler returning false: the body runs ({h.get('passed')} calls passed on, console as without)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = subprocess.run([lb, "emu", "--help"], capture_output=True, text=True)
    if "--hle" not in r.stdout + r.stderr:
        print("hle: this ladybug has no --hle (before PLAN.md M28 RH-2): skipped")
        return 77
    missing = [p for p in (G474, G474_SVD, G474_EXPECTED, C3, C3_ELF, C3_ROM) if not os.path.exists(p)]
    if missing:
        print(f"hle: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-hle-")
    os.makedirs(tmp, exist_ok=True)
    try:
        mp = t_g474(lb, tmp)
        t_minimal(lb, tmp)
        t_trace(lb, mp, tmp)
        t_conv(lb, tmp)
        t_esp(lb, tmp)
        t_errors(lb, tmp)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"hle: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
