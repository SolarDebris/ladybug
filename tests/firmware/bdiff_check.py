#!/usr/bin/env python3
"""`ladybug bdiff` on planted behavioural changes (PLAN.md M28 PK-3).

  bdiff_check.py --ladybug L [--keep DIR]

Two cases, each a pair of versions run on the same input:

  app   tests/firmware/bdiff/app.c built twice with Zig's clang: version 2
        fixes an off-by-one in a range check (version 1 lets `S 8 1` write
        the PWM block's CTRL register) and adds a function first in the
        file, so every function moves. The diff must name the call that
        parts (cmd_set: pwm_write in v1, log_reject in v2), the CTRL write
        only v1 makes, and the output ("OK" against "ERR range 8"); on an
        input that does not reach the bug, neither the device accesses
        nor the output may differ.
  plc   the P2IM PLC with one conditional branch inverted (`ble` -> `bgt`
        at 0x08000b48 in Modbus::poll), with its symbols and with both
        copies stripped (names from `ladybug identify` only): the first
        divergence is a path one at the inverted branch, inside
        Modbus::poll -- by symbol, or after the identify-named function
        before it when stripped. Each also against itself: no difference.

Exit 0 all passed, 1 a check failed, 2 skipped (no zig for the app, no
PLC image, no pyelftools for the stripping).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
APP = os.path.join(HERE, "bdiff", "app.c")
APP_MACHINE = os.path.join(HERE, "bdiff", "machine.json")
LINK = os.path.join(ROOT, "examples", "cortex-m", "link.ld")
PLC = os.path.join(ROOT, "firmware", "images", "fuzzware", "02-comparison-with-state-of-the-art", "P2IM", "PLC",
                   "PLC.elf")
PLC_MACHINE = os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")
PLC_BRANCH = 0x08000B48      # Modbus::poll+0x14: `ble` (0xdd05) over the available() call
PLC_PATCH = (b"\x05\xdd", b"\x05\xdc")  # ble -> bgt
BUG_INPUT = b"S 1 5\nS 8 1\nG 1\nQ\n"
CLEAN_INPUT = b"S 1 5\nG 1\nQ\n"

failed = 0


def check(ok: bool, what: str):
    global failed
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failed += 1


def bdiff(lb, args, timeout=600):
    r = subprocess.run(["timeout", "-s", "KILL", str(timeout), lb, "bdiff", *args], stdin=subprocess.DEVNULL,
                       capture_output=True)
    try:
        obj = json.loads(r.stdout)
    except ValueError:
        obj = {"error": r.stderr.decode("latin-1")[-500:]}
    return r.returncode, obj


def build_app(out: str, v2: bool) -> None:
    cmd = ["zig", "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m3", "-Os", "-g", "-ffreestanding",
           "-nostdlib", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-Wall", "-Werror", "-T", LINK,
           "-Wl,-e,reset_handler"] + (["-DV2"] if v2 else []) + [APP, "-o", out]
    subprocess.run(cmd, check=True, timeout=300)


def calls(obj):
    return [d for d in (obj.get("control_flow") or {}).get("divergences") or () if d["kind"] == "call"]


def app_case(lb, wd):
    v1, v2 = os.path.join(wd, "v1.elf"), os.path.join(wd, "v2.elf")
    build_app(v1, False)
    build_app(v2, True)
    bug, clean = os.path.join(wd, "bug.txt"), os.path.join(wd, "clean.txt")
    open(bug, "wb").write(BUG_INPUT)
    open(clean, "wb").write(CLEAN_INPUT)

    rc, j = bdiff(lb, ["-M", APP_MACHINE, v1, v2, "--console-in", bug])
    json.dump(j, open(os.path.join(wd, "app.json"), "w"), indent=1)
    check(rc == 1 and j.get("diverged") is True and j.get("error") is None,
          f"app: v1 against v2 on the bug's input diverges (exit {rc}, error {j.get('error')})")
    if rc != 1 or not j.get("control_flow"):
        return
    a, b = j["a"], j["b"]
    check(a["names"] == "symbols" and b["names"] == "symbols" and b["functions"] > a["functions"],
          f"app: names from the symbols, {a['functions']} and {b['functions']} entries")
    cs = [d for d in calls(j) if d.get("in") == "cmd_set"]
    ok = bool(cs) and cs[0]["a"]["function"] == "pwm_write" and cs[0]["b"]["function"] == "log_reject"
    check(ok, "app: the call that parts is found -- in cmd_set, v1 calls pwm_write and v2 log_reject"
          + (f" (v1 at {cs[0]['from']['a']['pc']}, v2 at {cs[0]['from']['b']['pc']})" if cs else ""))
    if cs:
        check(cs[0]["from"]["a"]["pc"] != cs[0]["from"]["b"]["pc"],
              "app: ... although cmd_set is at a different address in each version (aligned by name)")
    d = j["device"]
    ctrl = [x for x in d["only_a"] if x["address"] == "0x40020020"]
    check(len(ctrl) == 1 and ctrl[0]["function"] == "pwm_write" and ctrl[0]["access"] == "write"
          and ctrl[0]["value"] == "0x00000001" and not [x for x in d["only_b"] if x["address"].startswith("0x400200")],
          f"app: the CTRL write (0x40020020 = 1, by pwm_write) only v1 makes; {d['accesses_a']} and "
          f"{d['accesses_b']} device accesses")
    o = j["output"]
    check(not o["same"] and "OK" in o["a"] and "ERR range 8" in o["b"] and "+ERR range 8" in o["diff"],
          f"app: the output parts at byte {o.get('first')}: {o.get('a')!r} against {o.get('b')!r}")
    st, cc = j["static"], j["control_flow"]["code_changed"]
    check("log_reject" in st["only_b"] and not st["only_a"] and "cmd_set" in cc,
          f"app: log_reject is new ({st['only_b']}), cmd_set's code changed (so it is compared by its calls): "
          f"code_changed {cc}, resized {[r['function'] for r in st['resized']]}")
    fn = {r["function"]: r for r in j["control_flow"]["functions"]}
    check("log_reject" in j["control_flow"]["only_b"] and fn.get("pwm_write", {}).get("a", {}).get("entries") == 2
          and fn["pwm_write"]["b"]["entries"] == 1,
          "app: per function, pwm_write runs twice in v1 and once in v2; log_reject only in v2")

    rc, j = bdiff(lb, ["-M", APP_MACHINE, v1, v1, "--console-in", bug])
    check(rc == 0 and j.get("diverged") is False, f"app: v1 against itself: no difference (exit {rc})")
    rc, j = bdiff(lb, ["-M", APP_MACHINE, v1, v2, "--console-in", clean])
    divs = (j.get("control_flow") or {}).get("divergences") or []
    check(j.get("device", {}).get("same") is True and j.get("output", {}).get("same") is True
          and all(x.get("in") == "reset_handler" for x in divs),
          "app: on an input that misses the bug, the same device accesses and output; control flow parts only "
          f"in reset_handler (v2's longer .bss clear): {[x.get('in') for x in divs]}")


def strip_copy(src, dst):
    """identify_check.py's: the ELF with .symtab and .strtab zeroed."""
    from elftools.elf.elffile import ELFFile
    data = bytearray(open(src, "rb").read())
    e = ELFFile(open(src, "rb"))
    for name in (".symtab", ".strtab"):
        s = e.get_section_by_name(name)
        if s is not None:
            data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]] = bytes(s["sh_size"])
    open(dst, "wb").write(data)


def patch_copy(src, dst, vaddr, old, new):
    from elftools.elf.elffile import ELFFile
    data = bytearray(open(src, "rb").read())
    e = ELFFile(open(src, "rb"))
    for seg in e.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= vaddr < seg["p_vaddr"] + seg["p_filesz"]:
            off = seg["p_offset"] + vaddr - seg["p_vaddr"]
            if bytes(data[off:off + len(old)]) != old:
                raise SystemExit(f"{src}: not the PLC this check knows ({data[off:off + 2].hex()} at 0x{vaddr:x})")
            data[off:off + len(new)] = new
            open(dst, "wb").write(data)
            return
    raise SystemExit(f"0x{vaddr:x} is in no segment of {src}")


def plc_case(lb, wd):
    orig, patched = os.path.join(wd, "plc.elf"), os.path.join(wd, "plc-patched.elf")
    shutil.copyfile(PLC, orig)
    patch_copy(PLC, patched, PLC_BRANCH, *PLC_PATCH)
    so, sp = os.path.join(wd, "plc-stripped.elf"), os.path.join(wd, "plc-patched-stripped.elf")
    strip_copy(orig, so)
    strip_copy(patched, sp)
    inp = os.path.join(wd, "plc-input.bin")
    rnd = random.Random(1)
    open(inp, "wb").write(bytes(rnd.randrange(256) for _ in range(4096)))
    common = ["-M", PLC_MACHINE, "--input", inp, "--max-insns", "200000"]
    want = f"0x{PLC_BRANCH:08x}"
    for label, a, b, names, where in (("symbols", orig, patched, "symbols", "_ZN6Modbus4pollEPth"),
                                      ("stripped", so, sp, "identify", None)):
        rc, j = bdiff(lb, common + [a, b])
        json.dump(j, open(os.path.join(wd, f"plc-{label}.json"), "w"), indent=1)
        f = (j.get("control_flow") or {}).get("first") or {}
        br = (f.get("branch") or {}).get("a") or {}
        ok = (rc == 1 and j["a"]["names"] == names and f.get("kind") == "path" and br.get("pc") == want
              and f["b"]["pc"] != f["a"]["pc"] and (where is None or f.get("in") == where))
        check(ok, f"plc {label}: names from {j.get('a', {}).get('names')} ({j.get('a', {}).get('functions')} "
                  f"functions); the first divergence is a path one at the inverted branch: {f.get('kind')} in "
                  f"{f.get('in')} after {br.get('symbol')} ({br.get('pc')}), then a at {f.get('a', {}).get('symbol')}, "
                  f"b at {f.get('b', {}).get('symbol')}; error {j.get('error')}")
        if where is None and ok:
            check(f["in"].startswith("after:") and f["a"]["function"] == f["b"]["function"],
                  f"plc stripped: the code is keyed by the named function before it ({f['in']})")
        rc, j = bdiff(lb, common + [a, a])
        check(rc == 0 and j.get("diverged") is False, f"plc {label}: the original against itself: no difference (exit {rc})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the images and JSON here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    if not shutil.which("zig"):
        print("skipped: no zig on PATH for the test app")
        return 77
    if not os.path.exists(PLC):
        print(f"skipped: no {os.path.relpath(PLC, ROOT)} (firmware/fetch.sh)")
        return 77
    try:
        import elftools  # noqa: F401
    except ImportError:
        print("skipped: no pyelftools")
        return 77
    wd = a.keep or tempfile.mkdtemp(prefix="bdiff-check-")
    os.makedirs(wd, exist_ok=True)
    try:
        app_case(lb, wd)
        plc_case(lb, wd)
    finally:
        if not a.keep:
            shutil.rmtree(wd, ignore_errors=True)
    print(f"bdiff: {'all passed' if not failed else f'{failed} failed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
