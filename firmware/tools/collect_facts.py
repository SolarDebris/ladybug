#!/usr/bin/env python3
"""Collect the facts MANIFEST.md states about each corpus image, so none of
them are guessed:

    firmware/tools/collect_facts.py [--insns N] [name ...]   -> firmware/facts.json

Per image: ELF machine/flags and ARM build attributes, LOAD segments, symbol
count and `main`, reset SP/PC from the vector table, and what the image does
under the Unicorn oracle with every peripheral reading as zero (ladybug's
`unmapped: log` policy): the stop reason, the hottest PCs in the last 10% of
the run (symbolised), which peripheral pages it read, and any UART output.
For images a QEMU board models, the UART text QEMU produces is recorded too.
"""
from __future__ import annotations

import argparse
import bisect
import io
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.dirname(HERE)
ROOT = os.path.dirname(FW)
sys.path.insert(0, os.path.join(ROOT, "tests", "firmware"))
import boards  # noqa: E402

from elftools.elf.elffile import ELFFile  # noqa: E402

ARCH_CPU = {"armv6m": "cortex-m0", "armv7m": "cortex-m3", "armv7em": "cortex-m4"}


def elf_facts(path):
    data = open(path, "rb").read()
    elf = ELFFile(io.BytesIO(data))
    segs = [dict(vaddr=s["p_vaddr"], paddr=s["p_paddr"], filesz=s["p_filesz"], memsz=s["p_memsz"],
                 flags=s["p_flags"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    syms = []
    st = elf.get_section_by_name(".symtab")
    if st:
        for s in st.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
                syms.append((s["st_value"] & ~1, s.name))
    syms.sort()
    attrs = subprocess.run(["readelf", "-A", path], capture_output=True, text=True).stdout
    cpu_name = re.search(r"Tag_CPU_name: \"?([^\"\n]+)", attrs)
    cpu_arch = re.search(r"Tag_CPU_arch: (\S+)", attrs)
    fp = re.search(r"Tag_FP_arch: (.+)", attrs)
    main = next((a for a, n in syms if n == "main"), None)
    return dict(
        sha256=__import__("hashlib").sha256(data).hexdigest(),
        size=len(data), e_machine=elf["e_machine"], e_flags=hex(elf["e_flags"]),
        entry=hex(elf["e_entry"]), segments=segs, n_func_symbols=len(syms),
        main=hex(main) if main is not None else None,
        tag_cpu_name=cpu_name.group(1) if cpu_name else None,
        tag_cpu_arch=cpu_arch.group(1) if cpu_arch else None,
        tag_fp_arch=fp.group(1).strip() if fp else None), syms


def symbolise(syms, addr):
    i = bisect.bisect_right([a for a, _ in syms], addr) - 1
    if i < 0:
        return None
    a, n = syms[i]
    return f"{n}+0x{addr - a:x}"


def read_word(path, addr):
    elf = ELFFile(open(path, "rb"))
    for s in elf.iter_segments():
        if s["p_type"] == "PT_LOAD" and s["p_paddr"] <= addr < s["p_paddr"] + s["p_filesz"]:
            off = addr - s["p_paddr"]
            return struct.unpack("<I", s.data()[off:off + 4])[0]
    return None


def unicorn_run(image, board, cpu, insns):
    cmd = [sys.executable, os.path.join(ROOT, "tests", "firmware", "oracle_unicorn.py"),
           "--board", board, "--cpu", cpu, "--max-insns", str(insns), "--stop-on-self-loop",
           "--hot", image]
    p = subprocess.run(cmd, capture_output=True, timeout=3600)
    err = p.stderr.decode("latin-1").splitlines()
    out = p.stdout.decode("latin-1")
    stop = next((l[6:] for l in reversed(err) if l.startswith("stop: ")), None)
    hot = next((l.split(": ", 2)[2] for l in err if l.startswith("oracle: hot pcs")), "")
    pages = next((l.split(": ", 2)[2] for l in err if l.startswith("oracle: mmio pages")), "")
    retired = next((int(l.split()[1]) for l in err if l.endswith("instructions retired")), None)
    return dict(stop=stop, retired=retired, uart=out[:400],
                hot=[h for h in hot.split(", ") if h], mmio_pages=pages.split()), p.returncode


def qemu_uart(image, machine, regex):
    cmd = [sys.executable, os.path.join(ROOT, "tests", "firmware", "oracle_qemu.py"),
           "--machine", machine, "--timeout", "10", "--done-regex", regex, image]
    p = subprocess.run(cmd, capture_output=True, timeout=60)
    return p.stdout.decode("latin-1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--insns", type=int, default=2_000_000)
    ap.add_argument("names", nargs="*")
    a = ap.parse_args()
    corpus = json.load(open(os.path.join(FW, "corpus.json")))["images"]
    out_path = os.path.join(FW, "facts.json")
    facts = json.load(open(out_path)) if os.path.exists(out_path) else {}
    for e in corpus:
        if a.names and e["name"] not in a.names:
            continue
        img = os.path.join(FW, e["image"])
        if not os.path.exists(img):
            print(f"{e['name']}: missing {img}", file=sys.stderr)
            continue
        board = e["board"]
        if board.endswith(".yml"):
            board = os.path.join(FW, board)
        b = boards.get(board)
        cpu = ARCH_CPU[e["arch"]]
        f, syms = elf_facts(img)
        f["vtor"] = hex(b.vtor)
        sp, pc = read_word(img, b.vtor), read_word(img, b.vtor + 4)
        f["reset_sp"] = hex(sp) if sp is not None else None
        f["reset_pc"] = hex(pc) if pc is not None else None
        f["reset_pc_sym"] = symbolise(syms, pc & ~1) if pc else None
        f["memory_map"] = [dict(name=r.name, base=hex(r.base), size=hex(r.size), kind=r.kind)
                           for r in b.regions]
        run, rc = unicorn_run(img, board, cpu, a.insns)
        run["hot_sym"] = [f"{h} ({symbolise(syms, int(h.split('x')[1], 16)) or '?'})"
                          for h in run["hot"]]
        if run["stop"] and run["stop"].split()[-1].startswith("0x"):
            run["stop_sym"] = symbolise(syms, int(run["stop"].split()[-1], 16))
        f["raz_run"] = run
        if e.get("qemu_machine"):
            f["qemu_uart"] = qemu_uart(img, e["qemu_machine"], e.get("qemu_uart_regex", "$^"))
        facts[e["name"]] = f
        print(f"{e['name']:<28} {run['stop']}  hot={run['hot_sym'][:1]}", flush=True)
        json.dump(facts, open(out_path, "w"), indent=1)


if __name__ == "__main__":
    main()
