#!/usr/bin/env python3
"""Generate the M10f acceptance machine files: one per documented Fuzzware
bug target (the CVE reproducers in 03-fuzzing-new-targets and the P2IM
crash-analysis targets), from each target's Fuzzware config.yml.

    tests/firmware/fuzz/gen_m10f.py           # writes machines/m10f-*.json
    tests/firmware/fuzz/gen_m10f.py --check   # also boot each with no input

The memory map is the config's, grown to cover every ELF segment (configs
describe only what the .bin needed). Every peripheral is left unmapped and
`"unmapped": "fuzz"`, the README's approach. What these files deliberately
do NOT carry is the rest of the Fuzzware config -- the periodic interrupt
trigger and the per-site MMIO models -- because that is what M10f is to
add; the scoreboard (firmware/MANIFEST.md, "M10f acceptance set") measures
how many of the listed bugs each ladybug version reaches.
"""
import argparse
import json
import os
import subprocess
import sys

import yaml
from elftools.elf.elffile import ELFFile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FW = os.path.join(ROOT, "firmware", "images", "fuzzware")

# name -> (sample dir relative to FW, elf, cpu)
T = "03-fuzzing-new-targets/"
P = "02-comparison-with-state-of-the-art/P2IM/"
TARGETS = {
    "cve-2020-10064": (T + "zephyr-os/prebuilt_samples/CVE-2020-10064", "zephyr-CVE-2020-10064.elf", "cortex-m4"),
    "cve-2020-10065": (T + "zephyr-os/prebuilt_samples/CVE-2020-10065", "zephyr-CVE-2020-10065.elf", "cortex-m4"),
    "cve-2020-10066": (T + "zephyr-os/prebuilt_samples/CVE-2020-10066", "zephyr-CVE-2020-10066.elf", "cortex-m4"),
    "cve-2021-3319": (T + "zephyr-os/prebuilt_samples/CVE-2021-3319", "zephyr-CVE-2021-3319.elf", "cortex-m4"),
    "cve-2021-3320": (T + "zephyr-os/prebuilt_samples/CVE-2021-3320", "zephyr-CVE-2021-3320.elf", "cortex-m4"),
    "cve-2021-3321": (T + "zephyr-os/prebuilt_samples/CVE-2021-3321", "zephyr-CVE-2021-3321.elf", "cortex-m4"),
    "cve-2021-3322": (T + "zephyr-os/prebuilt_samples/CVE-2021-3322", "zephyr-CVE-2021-3322.elf", "cortex-m4"),
    "cve-2021-3323": (T + "zephyr-os/prebuilt_samples/CVE-2021-3323", "zephyr-CVE-2021-3323.elf", "cortex-m4"),
    "cve-2021-3329": (T + "zephyr-os/prebuilt_samples/CVE-2021-3329", "zephyr-CVE-2021-3329.elf", "cortex-m4"),
    "cve-2021-3330": (T + "zephyr-os/prebuilt_samples/CVE-2021-3330", "zephyr-CVE-2021-3330.elf", "cortex-m4"),
    "cve-2020-12140": (T + "contiki-ng/prebuilt_samples/CVE-2020-12140", "hello-world.elf", "cortex-m3"),
    "cve-2020-12141": (T + "contiki-ng/prebuilt_samples/CVE-2020-12141", "snmp-server.elf", "cortex-m3"),
    "p2im-cnc": (P + "CNC", "CNC.elf", "cortex-m4"),
    "p2im-heat_press": (P + "Heat_Press", "Heat_Press.elf", "cortex-m3"),
    "p2im-plc": (P + "PLC", "PLC.elf", "cortex-m4"),
    "p2im-soldering_iron": (P + "Soldering_Iron", "Soldering_Iron.elf", "cortex-m3"),
}


def machine_for(name, sample, elf, cpu):
    cfg = yaml.safe_load(open(os.path.join(FW, sample, "config.yml")))
    spans = []
    entry = None
    for rname, r in (cfg.get("memory_map") or {}).items():
        if rname in ("mmio", "nvic", "irq_ret"):
            continue
        base, size = int(r["base_addr"]), int(r["size"])
        if r.get("is_entry") or (entry is None and r.get("file")):
            entry = base
        spans.append([base, base + size, rname, "rom" if "x" in str(r.get("permissions", "")) else "ram"])
    for seg in ELFFile(open(os.path.join(FW, sample, elf), "rb")).iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_memsz"]:
            for a in {seg["p_paddr"], seg["p_vaddr"]}:
                spans.append([a & ~0xFFF, (a + seg["p_memsz"] + 0xFFF) & ~0xFFF, "seg", "ram"])
    spans.sort()
    merged = []
    for lo, hi, n, k in spans:
        if merged and lo <= merged[-1][1]:
            m = merged[-1]
            m[1] = max(m[1], hi)
            if k == "rom":
                m[3] = "rom"
            if m[2] == "seg" and n != "seg":
                m[2] = n
        else:
            merged.append([lo, hi, n, k])
    mem = []
    for i, (lo, hi, n, k) in enumerate(merged):
        mem.append({"name": n if n != "seg" else f"seg{i}", "kind": k,
                    "base": f"0x{lo:08x}", "size": f"0x{hi - lo:x}"})
    rom = next((m["name"] for m in mem if m["kind"] == "rom"), mem[0]["name"])
    return {
        "name": "m10f-" + name,
        "description": (f"M10f acceptance target {name}: memory map from {sample}/config.yml "
                        "(grown to cover the ELF), every peripheral fed from the fuzz input. "
                        "No interrupt trigger and no MMIO models yet -- that is M10f."),
        "arch": "armv7m", "cpu": cpu, "memory": mem, "flash": rom,
        "vector_table": f"0x{entry if entry is not None else 0:08x}",
        "peripherals": [], "nvic_irqs": 96, "unmapped": "fuzz",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    a = ap.parse_args()
    os.makedirs(os.path.join(HERE, "machines"), exist_ok=True)
    for name, (sample, elf, cpu) in TARGETS.items():
        path = os.path.join(HERE, "machines", f"m10f-{name}.json")
        json.dump(machine_for(name, sample, elf, cpu), open(path, "w"), indent=2)
        line = f"{name:<22} {os.path.relpath(path, ROOT)}"
        if a.check:
            r = subprocess.run([a.ladybug, "emu", "--machine", path, "--max-insns", "5000000",
                                os.path.join(FW, sample, elf)], capture_output=True, text=True,
                               timeout=300)
            stop = next((l for l in reversed(r.stderr.splitlines()) if l.startswith("stop:")),
                        r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "?")
            line += f"  (empty input) {stop}"
        print(line, flush=True)


if __name__ == "__main__":
    sys.exit(main())
