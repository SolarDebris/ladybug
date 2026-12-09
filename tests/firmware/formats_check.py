#!/usr/bin/env python3
"""Firmware image formats against ELF (PLAN.md M17).

Every test ELF tracecheck.py runs (the arch suites, MIPS both ways,
RV32IMAC, the board tests; MicroPython and GRBL when firmware/images has
them), converted with objcopy to Intel HEX, S-records and a raw binary,
and wrapped by mkimage.py in a uImage (plain and gzip), a FIT (gzip,
external data, crc32 and sha1 hashes) and an Android boot image, must run
to the same trace, console output and stop as the ELF itself. The raw
binary runs twice: at the ELF's lowest address (`--base`), and at
`--base auto`, whose answer must be that address.

Then the base finder alone (`ladybug inspect`): the Linux kernels in
firmware/images (the arm64, armv7 and RISC-V Images, and the two Malta
vmlinux ELFs stripped to raw) must come out where ladybug's Linux boots put
them, and random data must have no clear base on every machine.

And the refusals: a uImage with a corrupt data CRC, a hex file with a bad
checksum and a truncated S-record file are clear setup errors (exit 3).

  formats_check.py --ladybug zig-out/bin/ladybug [--only SUBSTR] [--jobs N]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import mkimage  # noqa: E402
import tracecheck  # noqa: E402

RM = lambda f: os.path.join(REPO, "machines", f)
IMG = lambda f: os.path.join(REPO, "firmware", "images", f)

# The real firmware runs, at a short budget: the point is the loader.
REAL_BUDGET = 300_000
# Runs whose ELF was wrapped from a release file, which is checked instead.
RELEASES = {"upy-c": IMG("dl/micropython-microbit-v1.1.1.hex")}


def elf_info(path):
    """(lowest file-backed physical address, entry, uImage/FIT arch name) of an ELF."""
    b = open(path, "rb").read()
    is64, big = b[4] == 2, b[5] == 2
    e = ">" if big else "<"
    machine = struct.unpack_from(e + "H", b, 18)[0]
    if is64:
        entry, phoff = struct.unpack_from(e + "QQ", b, 24)
        phentsize, phnum = struct.unpack_from(e + "HH", b, 54)
    else:
        entry, phoff = struct.unpack_from(e + "II", b, 24)
        phentsize, phnum = struct.unpack_from(e + "HH", b, 42)
    low = None
    for i in range(phnum):
        o = phoff + i * phentsize
        if is64:
            ptype, _, _, _, paddr, filesz = struct.unpack_from(e + "IIQQQQ", b, o)
        else:
            ptype, _, _, paddr, filesz = struct.unpack_from(e + "IIIII", b, o)
        if ptype == 1 and filesz > 0:
            low = paddr if low is None else min(low, paddr)
    arch = {40: "arm", 183: "arm64", 8: "mips", 243: "riscv", 62: "x86_64"}[machine]
    return low, entry, arch, ("elf64-little" if is64 else "elf32-big" if big else "elf32-little")


def objcopy(fmt, bfd, src, dst):
    """objcopy -O FMT (GNU binutils' generic ELF reader; llvm-objcopy if
    there is no GNU one)."""
    if shutil.which("objcopy"):
        r = subprocess.run(["objcopy", "-I", bfd, "-O", fmt, src, dst], capture_output=True)
        if r.returncode == 0:
            return
    subprocess.run(["llvm-objcopy", "-O", fmt, src, dst], check=True, capture_output=True)


def has_sections(path):
    b = open(path, "rb").read(64)
    e = ">" if b[5] == 2 else "<"
    return struct.unpack_from(e + "H", b, 60 if b[4] == 2 else 48)[0] > 0


def variants(w, d):
    """The image variants of one run: (name, image, extra emu options)."""
    low, entry, arch, bfd = elf_info(w["image"])
    if not has_sections(w["image"]):
        # Wrapped from a vendor release by firmware/tools/mkelf.py, with no
        # sections for objcopy to copy: the release file itself instead.
        rel = RELEASES.get(w["name"])
        return low, ([("release", rel, [])] if rel and os.path.exists(rel) else [])
    stem = os.path.join(d, re.sub(r"[^\w.-]", "_", w["name"]))
    out = []
    for fmt, ext in (("ihex", "hex"), ("srec", "srec")):
        objcopy(fmt, bfd, w["image"], f"{stem}.{ext}")
        out.append((fmt, f"{stem}.{ext}", []))
    raw = f"{stem}.bin"
    objcopy("binary", bfd, w["image"], raw)
    out.append(("bin", raw, ["--base", hex(low), "--entry", hex(entry)]))
    out.append(("bin-auto", raw, ["--base", "auto", "--entry", hex(entry)]))
    data = open(raw, "rb").read()
    for name, blob in (("uimage", mkimage.uimage(data, low, entry, arch)),
                       ("uimage-gz", mkimage.uimage(data, low, entry, arch, "gzip")),
                       ("fit", mkimage.fit(data, low, entry, arch, "gzip", external=True)),
                       ("android", mkimage.android(data, low, 2))):
        path = f"{stem}.{name}"
        open(path, "wb").write(blob)
        # The Android header has no entry of its own: the kernel's address.
        out.append((name, path, ["--entry", hex(entry)] if name == "android" else []))
    return low, out


def check_run(lb, w, d):
    """Run one ELF and its variants; the lines to print and the failures."""
    lines, bad = [], 0
    try:
        low, vs = variants(w, d)
    except Exception as e:  # noqa: BLE001 -- a conversion failure is a failed run
        return [f"{w['name']:<36} FAIL converting: {e}"], 1
    ref = tracecheck.run_one(lb, w)
    auto = ""
    for name, image, extra in vs:
        v = dict(w, image=image, extra=w.get("extra", []) + extra)
        got = run_full(lb, v)
        what = [k for k in ("trace", "console", "stop") if got[k] != ref[k]]
        if name == "bin-auto":
            m = re.search(r"--base auto: (0x[0-9a-f]+)(.*)", got["log"])
            auto = "; auto " + (m.group(1) + m.group(2) if m else "none")
            if not m or int(m.group(1), 16) != low:
                what.append(f"base {m.group(1) if m else 'none'} != {low:#x}")
        if what:
            bad += 1
            lines.append(f"{w['name']:<36} {name:<10} FAIL: {', '.join(what)} "
                         f"(insns {ref['insns']} -> {got['insns']}; stop {got['stop']!r})")
    lines.append(f"{w['name']:<36} {len(vs) - bad}/{len(vs)} formats match "
                 f"({ref['insns']} insns, {ref['stop']}{auto})")
    return lines, bad


def run_full(lb, w):
    """tracecheck.run_one, keeping ladybug's own stderr lines too."""
    cmd = [lb, "emu", "--machine", w["machine"], "--trace"] + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    p = subprocess.run(cmd, capture_output=True)
    import hashlib
    th, n, other = hashlib.sha256(), 0, []
    for line in p.stderr.splitlines(keepends=True):
        if line.startswith(b"pc="):
            th.update(line)
            n += 1
        else:
            other.append(line.decode("latin-1").rstrip())
    stop = next((l for l in reversed(other) if l.startswith("stop:")), other[-1] if other else "")
    return dict(trace=th.hexdigest(), insns=n, console=hashlib.sha256(p.stdout).hexdigest(),
                stop=stop, log="\n".join(other))


def inspect_base(lb, machine, image):
    r = subprocess.run([lb, "inspect", "--machine", machine, image], capture_output=True, text=True)
    m = re.search(r"^base: (0x[0-9a-f]+|no clear base)(.*)$", r.stdout, re.M)
    if not m:
        return None, (r.stdout + r.stderr).strip()[-200:]
    return (None if m.group(1) == "no clear base" else int(m.group(1), 16)), m.group(0)


def check_kernels(lb, d):
    """The base finder on the Linux kernels: where the Linux machines load them."""
    lines, bad = [], 0
    ks = [("arm64 Image", RM("virt-a57-linux.json"), IMG("linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"), 0x4020_0000),
          ("armv7 zImage", RM("virt-a15-linux.json"), IMG("linux/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin"), 0x4001_0000),
          ("riscv32 Image", RM("riscv-virt-linux.json"), IMG("linux/riscv32/Image"), 0x8040_0000)]
    for name, mach, elf in (("malta-be vmlinux, raw", RM("malta.json"), IMG("linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf")),
                            ("malta-le vmlinux, raw", RM("malta-el.json"), IMG("linux/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf"))):
        if os.path.exists(elf):
            low, _, _, bfd = elf_info(elf)
            raw = os.path.join(d, os.path.basename(elf) + ".bin")
            objcopy("binary", bfd, elf, raw)
            ks.append((name, mach, raw, low))
    for name, mach, image, want in ks:
        if not os.path.exists(image):
            lines.append(f"kernel {name:<24} skipped (no {os.path.relpath(image, REPO)})")
            continue
        got, line = inspect_base(lb, mach, image)
        ok = got == want
        bad += not ok
        lines.append(f"kernel {name:<24} {'ok  ' if ok else 'FAIL'} want {want:#x}: {line}")
    return lines, bad


def check_random(lb, d):
    """Random data has no clear base, on every kind of machine."""
    lines, bad = [], 0
    path = os.path.join(d, "random.bin")
    open(path, "wb").write(random.Random(17).randbytes(256 << 10))
    for mach in (os.path.join(HERE, "machines", "stm32f4.json"), RM("versatilepb.json"), RM("virt-a53.json"),
                 RM("malta-bare.json"), RM("malta-bare-el.json"), RM("riscv-virt-bare.json")):
        got, line = inspect_base(lb, mach, path)
        ok = got is None and "no clear base" in line
        bad += not ok
        lines.append(f"random on {os.path.basename(mach):<22} {'ok  ' if ok else 'FAIL'} {line}")
    return lines, bad


def check_refusals(lb, d):
    """Corrupt images are setup errors that say what is wrong."""
    elf = os.path.join(HERE, "arch", "a32", "build", "v5te", "t_hello.elf")
    if not os.path.exists(elf):
        return ["refusals skipped (no arch/a32 build)"], 0
    low, entry, arch, bfd = elf_info(elf)
    raw, hexf, srec = (os.path.join(d, "refuse." + x) for x in ("bin", "hex", "srec"))
    objcopy("binary", bfd, elf, raw)
    objcopy("ihex", bfd, elf, hexf)
    objcopy("srec", bfd, elf, srec)
    u = bytearray(mkimage.uimage(open(raw, "rb").read(), low, entry, arch))
    u[-1] ^= 1
    open(raw + ".uimage", "wb").write(u)
    lines = open(hexf).read().splitlines()
    rec = bytes.fromhex(lines[3][1:])
    lines[3] = ":" + (rec[:-1] + bytes([rec[-1] ^ 1])).hex().upper()
    open(hexf, "w").write("\n".join(lines) + "\n")
    srec_lines = open(srec).read().splitlines()
    open(srec, "w").write("\n".join(srec_lines[:-1]) + "\n")
    out, bad = [], 0
    for path, want in ((raw + ".uimage", "DataCrcMismatch"), (hexf, "BadChecksum at line 4"),
                       (srec, "MissingEndRecord")):
        r = subprocess.run([lb, "emu", "--machine", RM("versatilepb.json"), "--max-insns", "10", path],
                           capture_output=True, text=True)
        ok = r.returncode == 3 and want in r.stderr
        bad += not ok
        out.append(f"refuse {os.path.basename(path):<20} {'ok  ' if ok else 'FAIL'} "
                   f"exit {r.returncode}: {r.stderr.strip().splitlines()[-1] if r.stderr.strip() else ''}")
    return out, bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", help="substring filter on run names")
    ap.add_argument("--jobs", type=int, default=min(16, os.cpu_count() or 4))
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    ws = []
    for w in tracecheck.runs():
        if w["name"].startswith("fuzz/") or w["name"] == "upy-lua" or not os.path.exists(w["image"]):
            continue
        if a.only and a.only not in w["name"]:
            continue
        if w["name"] in ("upy-c", "cnc"):
            w = dict(w, max_insns=REAL_BUDGET)
        ws.append(w)
    if not ws:
        print("formats_check: no test ELFs built (make in tests/firmware and its arch dirs)")
        return 77
    bad = runs = 0
    with tempfile.TemporaryDirectory(prefix="ladybug-formats-") as d:
        with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
            futs = [pool.submit(check_run, lb, w, d) for w in ws]
            futs.append(pool.submit(check_kernels, lb, d))
            futs.append(pool.submit(check_random, lb, d))
            futs.append(pool.submit(check_refusals, lb, d))
            for f in futs:
                lines, b = f.result()
                for l in lines:
                    print(l)
                bad += b
        runs = len(ws)
    print(f"formats: {runs} ELFs, each as 8 formats; kernels, random data, refusals: {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
