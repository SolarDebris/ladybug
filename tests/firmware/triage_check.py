#!/usr/bin/env python3
"""`ladybug triage` on real firmware (PLAN.md M28 RH-4).

  triage_check.py --ladybug L [--keep DIR]

  facts       the PLC (STM32F4 HAL, newlib-nano, GCC 6.3.1, its vector
              table), MicroPython's version string, ESP-IDF's app
              descriptor and FreeRTOS on the ESP32-C3, Zephyr, Espruino,
              the Xtensa ESP32 (facts but no device map)
  device map  the PLC's static map: RCC and PWR touched by the functions
              that do (HAL_RCC_OscConfig, HAL_PWREx_EnableOverDrive), SVD
              names from the trimmed nRF51 SVD on MicroPython; stripped
              (symbol table zeroed) the names come from identify
  vs a run    the device accesses (pc, register) a real run of the PLC and
              of MicroPython makes (emu --mmio-report) that the static map
              also has: the measured share, with a floor
  raw         the PLC as a raw .bin: the base finder's 0x08000000
  json        a missing image is one object, exit 3; no image is exit 2

Exit 2 (skipped) without the images.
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
P2IM = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM")
PLC = os.path.join(P2IM, "PLC/PLC.elf")
PLC_BIN = os.path.join(P2IM, "PLC/PLC.bin")
UPY = os.path.join(IMG, "cortex-m/micropython-microbit.elf")
C3 = os.path.join(IMG, "esp32c3/hello_world/hello_world.elf")
ESP32 = os.path.join(IMG, "esp32/hello_world/hello_world.elf")
ZEPHYR = os.path.join(IMG, "fuzzware/03-fuzzing-new-targets/zephyr-os/prebuilt_samples/CVE-2020-10065/zephyr-CVE-2020-10065.elf")
ESPRUINO = os.path.join(IMG, "cortex-m/espruino-stm32f4discovery.elf")
NRF_SVD = os.path.join(HERE, "svd", "nrf51-trimmed.svd")
PLC_MACHINE = os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")

# The share of a real run's device accesses (pc, register) the static map
# has: measured (PLAN.md M28 RH-4) less a little.
FLOOR = {"p2im-plc": 0.90, "micropython-microbit": 0.90, "esp32c3-hello_world": 0.35}
C3_FLASH = os.path.join(IMG, "esp32c3/hello_world/flash.bin")
C3_MACHINE = os.path.join(ROOT, "machines", "esp32c3.json")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def triage(lb, path, *extra):
    r = subprocess.run(["timeout", "-s", "KILL", "600", lb, "triage", path, "--json", *extra], capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout), r.stderr
    except ValueError:
        return r.returncode, {"_bad": r.stdout[:300]}, r.stderr


def finding(j, name):
    return next((f for f in j.get("findings", []) if f["name"] == name), None)


def accesses(j):
    """(function name, address, access) of the static map."""
    out = set()
    for f in (j.get("device_map") or {}).get("functions", []):
        for x in f["accesses"]:
            out.add((f["name"], int(x["address"], 16), x["access"]))
    return out


def sites(j):
    out = set()
    for f in (j.get("device_map") or {}).get("functions", []):
        for x in f["accesses"]:
            out.add((int(x["pc"], 16), int(x["address"], 16)))
    return out


def strip_copy(src, dst):
    from elftools.elf.elffile import ELFFile
    data = bytearray(open(src, "rb").read())
    e = ELFFile(open(src, "rb"))
    for name in (".symtab", ".strtab"):
        s = e.get_section_by_name(name)
        if s is not None:
            data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]] = bytes(s["sh_size"])
    open(dst, "wb").write(data)


def dynamic(lb, machine, image, tmp, name, insns, extra=(), modelled=False, pcs=None):
    """(pc, register address) of every device access site a real run's
    report lists (in the unmodelled windows, or all; pcs in `pcs` only)."""
    rep = os.path.join(tmp, f"{name}.report.json")
    subprocess.run(["timeout", "-s", "KILL", "600", lb, "emu", "-M", machine, "--max-insns", str(insns),
                    "--mmio-report", rep, *extra, image], capture_output=True, text=True)
    j = json.load(open(rep))
    out = set()
    for w in j["windows"]:
        if w.get("modelled") and not modelled:
            continue
        for r in w["registers"]:
            for s in r["sites"]:
                pc = int(s["pc"], 16)
                if pcs is None or any(lo <= pc < hi for lo, hi in pcs):
                    out.add((pc, int(r["address"], 16)))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = subprocess.run([lb, "triage", "--help"], capture_output=True, text=True)
    if "--max-blocks" not in r.stdout:
        print("triage: this ladybug has no triage (before PLAN.md M28): skipped")
        return 77
    need = (PLC, PLC_BIN, UPY, C3, C3_FLASH, ESP32, ZEPHYR, ESPRUINO)
    missing = [p for p in need if not os.path.exists(p)]
    if missing:
        print(f"triage: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
        return 77
    try:
        import elftools  # noqa: F401
    except ImportError:
        print("triage: skipped (no pyelftools)")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-triage-")
    os.makedirs(tmp, exist_ok=True)
    try:
        # facts
        rc, j, err = triage(lb, PLC)
        check(rc == 0 and j.get("schema") == "ladybug.triage/1" and j["isa"] == ["thumb"] and j["entry"] == "0x08000d19",
              f"facts: PLC: thumb, entry {j.get('entry')} (exit {rc}) {err[-200:]}")
        vt = j.get("vector_table") or {}
        check(vt.get("address") == "0x08000000" and vt.get("initial_sp") == "0x20030000" and
              any(e["name"] == "reset" and e["function"] == "Reset_Handler" for e in vt.get("entries", [])),
              f"facts: PLC vector table at {vt.get('address')}, SP {vt.get('initial_sp')}, {len(vt.get('entries', []))} handlers, reset -> Reset_Handler")
        hal, nano, gcc = finding(j, "STM32Cube HAL"), finding(j, "newlib-nano"), finding(j, "GCC")
        check(hal and nano and nano["version"] == "2.5.0" and gcc and gcc["version"] == "6.3.1" and gcc["version_from"] == "elf_comment",
              f"facts: PLC: STM32Cube HAL ({hal and hal['version_from']}), newlib-nano {nano and nano['version']}, GCC {gcc and gcc['version']}")
        plc = accesses(j)
        rcc = {x for x in plc if x[0] == "HAL_RCC_OscConfig" and 0x40023800 <= x[1] < 0x40023c00}
        pwr = {x for x in plc if x[0] == "HAL_PWREx_EnableOverDrive" and x[1] == 0x40007004 and x[2] == "read"}
        check(len(rcc) >= 5 and pwr, f"device map: PLC: HAL_RCC_OscConfig touches {len(rcc)} RCC registers; "
              f"HAL_PWREx_EnableOverDrive reads PWR.CSR: {bool(pwr)}; {len(plc)} accesses in all")
        # Stripped: identify names the functions.
        bare = os.path.join(tmp, "PLC-stripped.elf")
        strip_copy(PLC, bare)
        rc, js, _ = triage(lb, bare)
        sp = accesses(js)
        check(rc == 0 and js["symbols"] == 0 and any(x[0] == "HAL_RCC_OscConfig" for x in sp),
              f"device map: PLC stripped: {len(sp)} accesses, HAL_RCC_OscConfig named by identify: "
              f"{any(x[0] == 'HAL_RCC_OscConfig' for x in sp)}")
        # The same against a run.
        machine = json.load(open(PLC_MACHINE))
        machine["unmapped"] = "log"
        for k in ("peripherals",):
            machine[k] = [p for p in machine.get(k, []) if p.get("name") in ("systick",)]
        m = os.path.join(tmp, "plc.json")
        for mr in machine.get("memory", []):
            pass
        json.dump(machine, open(m, "w"))
        dyn = dynamic(lb, m, PLC, tmp, "plc", 3_000_000)
        stat = sites(j)
        share = len(dyn & stat) / len(dyn) if dyn else 0
        check(dyn and share >= FLOOR["p2im-plc"],
              f"vs a run: PLC: {len(dyn & stat)} of the {len(dyn)} device access sites a 3M-instruction run makes "
              f"are in the static map ({share:.2f}; floor {FLOOR['p2im-plc']}); missing e.g. {sorted(dyn - stat)[:3]}")
        # MicroPython, with an SVD.
        rc, ju, _ = triage(lb, UPY, "--svd", NRF_SVD)
        up = finding(ju, "MicroPython")
        named = [x for f in (ju.get("device_map") or {}).get("functions", []) for x in f["accesses"] if x.get("peripheral") == "CLOCK"]
        check(rc == 0 and up and up["version"] == "v1.9.2-34-gd64154c73" and named,
              f"facts: MicroPython {up and up['version']}; device map: {len(named)} CLOCK accesses named by the SVD")
        nrf = json.load(open(os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")))  # just for the shape
        um = os.path.join(tmp, "upy.json")
        json.dump({"name": "upy", "arch": "armv6m", "cpu": "cortex-m0",
                   "memory": [{"name": "flash", "kind": "rom", "base": "0x0", "size": "0x40000"},
                              {"name": "uicr", "kind": "rom", "base": "0x10001000", "size": "0x1000"},
                              {"name": "ram", "kind": "ram", "base": "0x20000000", "size": "0x4000"}],
                   "flash": "flash", "unmapped": "log"}, open(um, "w"))
        del nrf
        dyn = dynamic(lb, um, UPY, tmp, "upy", 2_000_000)
        stat = sites(ju)
        share = len(dyn & stat) / len(dyn) if dyn else 0
        check(dyn and share >= FLOOR["micropython-microbit"],
              f"vs a run: MicroPython (no symbols): {len(dyn & stat)} of {len(dyn)} sites in the static map "
              f"({share:.2f}; floor {FLOOR['micropython-microbit']})")
        # ESP32-C3.
        rc, jc, _ = triage(lb, C3)
        idf, rtos = finding(jc, "ESP-IDF"), finding(jc, "FreeRTOS")
        desc = jc.get("esp_app_desc") or {}
        dm = jc.get("device_map") or {}
        c3dev = {int(d["base"], 16) for d in dm.get("devices", [])}
        check(rc == 0 and idf and idf["version"] == "v5.5.6" and idf["version_from"] == "esp_app_desc" and rtos and
              desc.get("project") == "hello_world" and 0x60000000 in c3dev and dm.get("layout") == "esp32c3",
              f"facts: ESP32-C3 hello_world: ESP-IDF {idf and idf['version']} ({idf and idf['version_from']}), FreeRTOS, "
              f"project {desc.get('project')}; device map {dm.get('accesses')} accesses, UART0's page: {0x60000000 in c3dev}")
        # ... against a run of it on machines/esp32c3.json: the app's own
        # sites (its IRAM and flash code), every device modelled or not.
        dyn = dynamic(lb, C3_MACHINE, C3_FLASH, tmp, "c3", 20_000_000, modelled=True,
                      pcs=[(0x42000000, 0x43000000), (0x40380000, 0x403e0000)])
        stat = sites(jc)
        share = len(dyn & stat) / len(dyn) if dyn else 0
        check(dyn and share >= FLOOR["esp32c3-hello_world"],
              f"vs a run: ESP32-C3 hello_world: {len(dyn & stat)} of the {len(dyn)} app-side device access sites of a run to "
              f"its restart countdown are in the static map ({share:.2f}; floor {FLOOR['esp32c3-hello_world']}: ESP-IDF's HAL "
              f"reaches most register blocks through context structs the propagation does not follow)")
        rc, jz, _ = triage(lb, ZEPHYR)
        check(rc == 0 and finding(jz, "Zephyr") and finding(jz, "GCC")["version"] == "9.2.0",
              f"facts: Zephyr's CVE-2020-10065 build: Zephyr, GCC {finding(jz, 'GCC') and finding(jz, 'GCC')['version']}")
        rc, je, _ = triage(lb, ESPRUINO)
        es = finding(je, "Espruino")
        check(rc == 0 and es and es["version"] == "2v25" and (je.get("device_map") or {}).get("accesses", 0) > 0,
              f"facts: Espruino {es and es['version']}; device map {(je.get('device_map') or {}).get('accesses')} accesses (FP code walked)")
        rc, jx, _ = triage(lb, ESP32)
        check(rc == 0 and jx["isa"] == ["xtensa"] and finding(jx, "ESP-IDF") and "note" in (jx.get("device_map") or {}),
              f"facts: ESP32 (Xtensa): ESP-IDF, and no device map: {(jx.get('device_map') or {}).get('note')}")
        # raw
        rc, jr, _ = triage(lb, PLC_BIN)
        check(rc == 0 and jr.get("base") == "0x08000000" and jr.get("format") == "flat" and len(accesses(jr)) > 50,
              f"raw: PLC.bin at {jr.get('base')} ({jr.get('base_how')}), {len(accesses(jr))} accesses")
        # The MCP tools, over a real `ladybug mcp` (no machine open).
        sys.path.insert(0, HERE)
        import mcp_check
        errlog = open(os.path.join(tmp, "mcp.err"), "w")
        c = mcp_check.Client(lb, errlog)
        try:
            c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                     "clientInfo": {"name": "triage_check", "version": "1"}})
            c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            names = {t["name"] for t in c.request("tools/list").get("result", {}).get("tools", [])}
            ti, e1 = c.tool("identify", image=PLC)
            tt, e2 = c.tool("triage", image=UPY, svd=NRF_SVD, functions_limit=5)
            ti, tt = ti or {"_error": e1}, tt or {"_error": e2, "device_map": {}}
            ok = ({"identify", "triage"} <= names and len(ti.get("functions", [])) == len((j.get("identify") or {}).get("functions", []))
                  and finding(tt, "MicroPython") and len(tt["device_map"]["functions"]) <= 5 and tt["peripherals"] == 9)
            check(ok, f"mcp: identify names {len(ti.get('functions', []))} functions; triage: MicroPython "
                      f"{(finding(tt, 'MicroPython') or {}).get('version')}, device map trimmed to "
                      f"{len((tt.get('device_map') or {}).get('functions', []))} functions "
                      f"(+{(tt.get('device_map') or {}).get('functions_omitted')}), {tt.get('peripherals')} peripherals")
        finally:
            c.close()
            errlog.close()
        # json errors
        rc, jn, _ = triage(lb, os.path.join(tmp, "nope.elf"))
        check(rc == 3 and jn.get("exit_code") == 3 and jn.get("error"), f"json: a missing image: exit {rc}, {jn}")
        r = subprocess.run([lb, "triage"], capture_output=True, text=True)
        check(r.returncode == 2, f"json: no image: exit {r.returncode}")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"triage: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
