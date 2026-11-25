#!/usr/bin/env python3
"""M12.SI S1, as an outside user: read `emu --snapshot-out` files with a
reader written only from docs/snapshot-format.md, and check them against
the binary trace (read by trace_reader_check's doc-only reader).

For every tracecheck run: snapshot at instruction N (half the run, or --at)
and record the same run's first N instructions with --trace-out. Then:

  - HEAD: arch and cpu equal the trace's arch record; retired == N and
    equals ENGN's retired; ENGN's clock is sleep_offset + retired except
    where the run stopped inside a block (resume_at 2), per the doc; the image hash, recomputed from the ELF's
    PT_LOAD segments as the doc describes, equals the stored one; the
    machine hash equals sha256 of the machine file.
  - CPUS: the schema equals the trace's; every register equals the trace
    reader's state after N instructions.
  - MEM: the region table equals the trace's (name, base, size, kind); the
    deflate stream inflates to raw_len; every RAM byte the trace saw
    written or read has, in a stored page, the value the trace last saw
    there; every byte the trace saw stored to is in a stored page.
  - every section is present and none runs past the end.

  snapfile_reader_check.py --ladybug L [--only S] [--at N]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402
import trace_reader_check as trc  # noqa: E402

def wanted(only, name):
    """--only is a comma-separated list of substrings; no --only means every run."""
    return not only or any(part and part in name for part in only.split(","))


class TraceReader(trc.Reader):
    """trace_reader_check's reader, also noting the RAM bytes stores wrote."""

    def mem(self):
        flags, size, addr = self.d[self.p], self.d[self.p + 1], struct.unpack_from("<Q", self.d, self.p + 10)[0]
        ho = 8 if flags & 8 else 0
        region = struct.unpack_from("<H", self.d, self.p + 26 + ho)[0]
        # Only a write to a region the snapshot stores pages for: RAM or ROM.
        # A bit-band alias (kind 4) is an alias of a device register, not a page.
        if flags & 1 and not flags & 6 and region < len(self.regions) and self.regions[region][0] in (0, 1):
            self.written.update(range(addr, addr + size))
        super().mem()


SECTIONS = (b"HEAD", b"CPUS", b"CORE", b"MEM\0", b"DEVS", b"ENGN")


class Buf:
    def __init__(self, d):
        self.d, self.p = d, 0

    def u(self, f):
        v = struct.unpack_from("<" + f, self.d, self.p)
        self.p += struct.calcsize("<" + f)
        return v if len(v) > 1 else v[0]

    def raw(self, n):
        b = self.d[self.p:self.p + n]
        if len(b) != n:
            raise ValueError("short read")
        self.p += n
        return b

    def str16(self):
        return self.raw(self.u("H")).decode()


def read_snapshot(data):
    if data[:8] != b"LBSNAP\0\0":
        raise ValueError(f"magic {data[:8]!r}")
    ver, _ = struct.unpack_from("<HH", data, 8)
    if ver != 2:
        raise ValueError(f"version {ver}: this reader follows the v2 doc")
    p, secs = 12, {}
    while p < len(data):
        tag, n = data[p:p + 4], struct.unpack_from("<I", data, p + 4)[0]
        if p + 8 + n > len(data):
            raise ValueError(f"section {tag!r} runs past the end")
        secs[tag] = data[p + 8:p + 8 + n]
        p += 8 + n
    missing = [t for t in SECTIONS if t not in secs]
    if missing:
        # The doc writes "MEM" as a 4-byte tag without saying how it is padded.
        if missing == [b"MEM\0"] and b"MEM " in secs:
            secs[b"MEM\0"] = secs[b"MEM "]
        else:
            raise ValueError(f"missing sections {missing} (have {list(secs)})")
    s = {}
    b = Buf(secs[b"HEAD"])
    s["ladybug"], s["arch"], s["cpu"] = b.str16(), b.str16(), b.str16()
    s["machine"], s["image"] = b.raw(32), b.raw(32)
    s["image_path"] = b.str16()
    s["plugins"] = [(b.str16(), b.raw(32)) for _ in range(b.u("I"))]
    s["retired"] = b.u("Q")
    b = Buf(secs[b"CPUS"])
    s["schema"] = {}
    for _ in range(b.u("I")):
        n = b.str16()
        s["schema"][n] = (b.u("I"), b.u("B"))
    s["state"] = b.raw(b.u("I"))
    b = Buf(secs[b"MEM\0"])
    s["regions"] = []
    for _ in range(b.u("I")):
        name, base, size, kind = b.str16(), b.u("Q"), b.u("Q"), b.u("B")
        s["regions"].append((kind, base, size, name))
    pages = [(b.u("I"), b.u("I"), b.u("I")) for _ in range(b.u("I"))]
    raw_len, zlen = b.u("Q"), b.u("Q")
    raw = zlib.decompress(b.raw(zlen), -15)
    if len(raw) != raw_len or sum(p[2] for p in pages) != raw_len:
        raise ValueError(f"MEM: inflated {len(raw)}, raw_len {raw_len}, pages sum {sum(p[2] for p in pages)}")
    s["mem"], off = {}, 0
    for ri, idx, ln in pages:
        s["mem"][(ri, idx)] = raw[off:off + ln]
        off += ln
    b = Buf(secs[b"ENGN"])
    s["engn_retired"] = b.u("Q")
    s["sleep_offset"], s["clock"] = b.u("Q"), b.u("Q")
    s["resume_at"] = b.u("B")
    return s


def image_hash(elf):
    """The doc: per loaded segment in order, address u64, length u64, bytes,
    zero-fill length u64; then the entry point; a zero-fill-only segment
    whose p_paddr is not its p_vaddr is not loaded. (Which address -- p_paddr or
    p_vaddr -- and whether the entry is a u64 the doc does not say: try both.)"""
    d = open(elf, "rb").read()
    assert d[:4] == b"\x7fELF" and d[4] in (1, 2), "not an ELF"
    e = ">" if d[5] == 2 else "<"   # big-endian MIPS
    segs = []
    if d[4] == 1:
        entry, phoff = struct.unpack_from(e + "II", d, 24)
        phentsize, phnum = struct.unpack_from(e + "HH", d, 42)
        for i in range(phnum):
            t, off, va, pa, fsz, msz = struct.unpack_from(e + "IIIIII", d, phoff + i * phentsize)
            if t == 1 and msz and not (fsz == 0 and pa != va):
                segs.append((va, pa, d[off:off + fsz], msz - fsz))
    else:
        # ELF64 (x86-64): p_type, p_flags, then u64 offset, vaddr, paddr,
        # filesz, memsz.
        entry, phoff = struct.unpack_from(e + "QQ", d, 24)
        phentsize, phnum = struct.unpack_from(e + "HH", d, 54)
        for i in range(phnum):
            t, _, off, va, pa, fsz, msz = struct.unpack_from(e + "IIQQQQQ", d, phoff + i * phentsize)
            if t == 1 and msz and not (fsz == 0 and pa != va):
                segs.append((va, pa, d[off:off + fsz], msz - fsz))
    out = {}
    for which in ("paddr", "vaddr"):
        h = hashlib.sha256()
        for va, pa, data, zf in segs:
            h.update(struct.pack("<QQ", pa if which == "paddr" else va, len(data)) + data + struct.pack("<Q", zf))
        h.update(struct.pack("<Q", entry))
        out[which] = h.digest()
    return out


def check(lb, w, at, tmp):
    snap, lbt = os.path.join(tmp, "s.snap"), os.path.join(tmp, "s.lbt")
    base = [lb, "emu", "--machine", w["machine"]] + w.get("extra", [])
    lim = ["--max-insns", str(w["max_insns"])] if w["max_insns"] else []
    r = subprocess.run(base + ["--state-hash"] + lim + [w["image"]], capture_output=True, text=True, errors="replace")
    st = [l for l in r.stderr.splitlines() if l.startswith("state:")]
    total = int(st[-1].split("retired=")[1]) if st else 0
    n = at or total // 2
    if not 0 < n < total:
        return None
    subprocess.run(base + ["--snapshot-at", f"insn={n}", "--snapshot-out", snap, w["image"]], capture_output=True)
    subprocess.run(base + ["--trace-out", lbt, "--max-insns", str(n), w["image"]], capture_output=True)
    if not os.path.exists(snap):
        return ["no snapshot written"]
    s = read_snapshot(open(snap, "rb").read())
    t = TraceReader(open(lbt, "rb").read())
    t.written = set()
    for _ in t.lines():
        pass
    bad = []
    if (s["arch"], s["cpu"]) != (t.arch, t.cpu):
        bad.append(f"arch/cpu {s['arch']}/{s['cpu']} vs trace {t.arch}/{t.cpu}")
    if s["retired"] != n or s["engn_retired"] != n:
        bad.append(f"retired HEAD {s['retired']} ENGN {s['engn_retired']}, want {n}")
    # The engine adds the two as u64: an offset below zero (faults that take
    # no time, with exact time) wraps.
    slept_clock = (s["engn_retired"] + s["sleep_offset"]) & 0xFFFFFFFFFFFFFFFF
    if s["resume_at"] != 2 and s["clock"] != slept_clock:
        bad.append(f"clock {s['clock']} != retired {s['engn_retired']} + slept {s['sleep_offset']}"
                   f" (resume_at {s['resume_at']})")
    elif s["resume_at"] == 2 and s["clock"] > slept_clock:
        bad.append(f"clock {s['clock']} is past retired + slept {slept_clock}")
    if s["machine"] != hashlib.sha256(open(w["machine"], "rb").read()).digest():
        bad.append("machine hash is not sha256 of the machine file")
    if w["image"].endswith(".elf"):
        ih = image_hash(w["image"])
        if s["image"] not in ih.values():
            bad.append("image hash: neither p_paddr nor p_vaddr reading of the doc reproduces it")
    if s["schema"] != t.schema:
        bad.append(f"schema differs from the trace's ({len(s['schema'])} vs {len(t.schema)} entries)")
    else:
        sv = {k: int.from_bytes(s["state"][o:o + wd], "little") for k, (o, wd) in s["schema"].items()}
        tv = {k: int.from_bytes(t.state[o:o + wd], "little") for k, (o, wd) in t.schema.items()}
        # r15 (MIPS: pc and ds; x86: rip) is skipped: in the trace's state it is only
        # current at block ends (the text trace takes each line's pc from
        # the insn record), so it is stale mid-block; the snapshot's is
        # where the next instruction is (and whether it is a pending delay
        # slot), which snapshot_check.py covers by restoring.
        d = [f"{k} {sv[k]:x} vs trace {tv[k]:x}" for k in sv if sv[k] != tv[k] and k not in ("r15", "pc", "ds", "rip")]
        if d:
            bad.append("registers: " + ", ".join(d[:5]))
    if [(k, b, z, nm) for k, b, z, nm in s["regions"]] != t.regions:
        bad.append(f"regions differ: {s['regions'][:3]} vs {t.regions[:3]}")
    # RAM bytes the trace knows. Pages not stored hold the image or the fill,
    # which only the ELF knows; check the stored pages.
    wrong = checked = 0
    first = None
    for (ri, idx), page in s["mem"].items():
        _, rbase, _, _ = s["regions"][ri]
        a0 = rbase + idx * 4096
        for i in range(len(page)):
            v = t.shadow.get(a0 + i)
            if v is not None:
                checked += 1
                if v != page[i]:
                    wrong += 1
                    first = first or f"{a0 + i:#x}: snapshot {page[i]:#x} trace {v:#x}"
    if wrong:
        bad.append(f"memory: {wrong} of {checked} bytes the trace saw differ, first {first}")
    stored = set()
    for (ri, idx), pg in s["mem"].items():
        a0 = s["regions"][ri][1] + idx * 4096
        stored.update(range(a0, a0 + len(pg)))
    unseen = len(t.written - stored)
    os.unlink(snap)
    os.unlink(lbt)
    return bad, checked, unseen


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", help="comma-separated substrings of run names")
    ap.add_argument("--at", type=int)
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    ok = diff = 0
    with tempfile.TemporaryDirectory(prefix="lb-snr-") as tmp:
        for w in tracecheck.runs():
            if not wanted(a.only, w["name"]) or not os.path.exists(w["image"]):
                continue
            try:
                r = check(lb, w, a.at, tmp)
            except (ValueError, AssertionError, zlib.error, struct.error) as e:
                r = ([f"unreadable: {e}"], 0, 0)
            if r is None:
                continue
            bad, checked, unseen = r
            if bad:
                diff += 1
                print(f"{w['name']:<40} " + "\n    ".join(bad))
            else:
                ok += 1
            if unseen:
                diff += not bad
                ok -= not bad
                print(f"{w['name']:<40} {unseen} RAM bytes the trace saw stored to are in no stored page")
    print(f"{ok} read exactly, {diff} differ (of {ok + diff})")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
