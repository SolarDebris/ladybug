#!/usr/bin/env python3
"""IR 3 part 2a, as an outside user: read `emu --trace-out` files (format v2) with a
reader written only from docs/trace-format.md (no ladybug code), and check
what it reads against the same run's other outputs.

For every tracecheck run:

  - registers: the reader follows the doc's line discipline (insn, rehold,
    fault_insn, release) and, for every line the text trace (`--trace`)
    prints, the pc and every `name=value` the text shows must equal the
    reader's state, looked up by name through the arch record's schema
    (sp/lr/pc as r13/r14/r15). Names the schema cannot answer are listed.
  - memory: a byte shadow of RAM built from the mem records, following
    v3's resolved `addr` (so an alias or bit-band write lands on the byte
    it changed) and forgetting the tail of a host write, whose value
    carries only its first bytes. A store's "old" value and a RAM load's
    value must agree with every byte the shadow already knows.
  - MMIO: per-address reads, writes and first pc from the mem records with
    the MMIO flag must equal `emu --mmio-stats` on the same run.
  - counts: the stop record's retired count against the insn + fault_insn
    records, and the stop description against the text run's stop line.

  trace_reader_check.py --ladybug L [--only S]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402
import proc  # noqa: E402

ALIAS = {"sp": "r13", "lr": "r14", "pc": "r15"}
TOKEN = re.compile(rb"([a-z][a-z0-9_]*)=([0-9a-f]+)")


def wanted(only, name):
    """--only is a comma-separated list of substrings; no --only means every run."""
    return not only or any(part and part in name for part in only.split(","))


class Reader:
    def __init__(self, data: bytes):
        self.d, self.p = data, 0
        if data[:8] != b"LBTRACE\0":
            raise ValueError("bad magic")
        self.version, _ = struct.unpack_from("<HH", data, 8)
        if self.version != 3:
            raise ValueError(f"trace version {self.version}: this reader follows the v3 doc")
        self.unknown_tags = {}
        self.p = 12
        self.state = None
        self.schema, self.regions = {}, []
        self.shadow = {}
        self.mmio = {}
        self.insns = self.faults = 0
        self.stop = None
        self.mem_errors = []
        self.aliased = self.host_writes = 0
        self.bitband_dev = set()      # device bytes reached through a bit-band window
        self.events = {}

    def u(self, fmt):
        v = struct.unpack_from("<" + fmt, self.d, self.p)
        self.p += struct.calcsize("<" + fmt)
        return v if len(v) > 1 else v[0]

    def str8(self):
        n = self.u("B")
        s = self.d[self.p:self.p + n].decode()
        self.p += n
        return s

    def delta(self):
        for _ in range(self.u("H")):
            word, count = self.u("H"), self.u("B")
            self.state[word * 4:(word + count) * 4] = self.d[self.p:self.p + count * 4]
            self.p += count * 4

    def regs(self):
        r = {n: int.from_bytes(self.state[o:o + w], "little") for n, (o, w) in self.schema.items()}
        if self.arch == "arm-m" and "nf" in r:
            # Not in the schema: composed as docs/trace-format.md states.
            it = r.get("itstate", 0)
            r["xpsr"] = ((r["nf"] != 0) << 31 | (r["zf"] != 0) << 30 | (r["cf"] != 0) << 29 |
                         (r["vf"] != 0) << 28 | (r.get("qf", 0) != 0) << 27 | (it & 3) << 25 | 1 << 24 |
                         (r.get("ge", 0) & 0xf) << 16 | ((it & 0xff) >> 2) << 10 | r.get("ipsr", 0) & 0x1ff)
        if self.arch == "x86" and "fpstt" in r:
            # The FP suffix's registers (docs/trace-format.md), composed
            # from the state's halves; the schema's xmm<k> and fpr<n> are
            # 64-bit pieces whose names the text reuses for the whole.
            raw = dict(r)
            for n in range(16):
                r["xmm%d" % n] = raw["xmm%d" % (2 * n + 1)] << 64 | raw["xmm%d" % (2 * n)]
            for n in range(8):
                r["fpr%d" % n] = raw["fpr_se%d" % n] << 64 | raw["fpr%d" % n]
            r["fcw"] = raw["fpuc"]
            r["fsw"] = (raw["fpus"] & ~0x3800) | (raw["fpstt"] & 7) << 11
            r["ftw"] = sum((raw["fptags%d" % i] == 0) << i for i in range(8))
        if self.arch == "arm-a" and "ctl" in r:
            # Likewise CPSR (`ctl`: mode 4:0, T 5, F 6, I 7, A 8, E 9).
            it = r.get("itstate", 0)
            r["cpsr"] = ((r["nf"] != 0) << 31 | (r["zf"] != 0) << 30 | (r["cf"] != 0) << 29 |
                         (r["vf"] != 0) << 28 | (r.get("qf", 0) != 0) << 27 | (it & 3) << 25 |
                         (r.get("ge", 0) & 0xf) << 16 | ((it & 0xff) >> 2) << 10 | (r["ctl"] & 0x3ff))
        return r

    def mem(self):
        flags, size, pc, addr, value = self.u("B"), self.u("B"), self.u("Q"), self.u("Q"), self.u("Q")
        old = self.u("Q") if flags & 8 else None
        region = self.u("H")
        host_len = self.u("Q") if flags & 32 else None    # host write: the whole range
        issued = self.u("Q") if flags & 64 else None      # aliased: the address the guest named
        write, dev, unmapped = flags & 1, flags & 2, flags & 4
        self.big = flags & 128   # value's most significant byte at addr
        if issued is not None:
            self.aliased += 1
        if host_len is not None:
            self.host_writes += 1
        if (dev or unmapped) and host_len is None:
            # --mmio-stats counts unmapped ("unmapped": "log") accesses too,
            # and keys every access by the address the guest named, which for
            # an aliased access is `issued` (an AN547 device reached through
            # its 0x5.. alias is counted at the 0x5.. address). A host write
            # is ladybug's, not the guest's, so it is not in the table.
            key = issued if issued is not None else addr
            e = self.mmio.setdefault(key, [0, 0, pc])
            e[1 if write else 0] += 1
            if issued is not None and 0x4200_0000 <= issued < 0x4400_0000:
                self.bitband_dev.add(key)
        ram = region != 0xffff and region < len(self.regions) and self.regions[region][0] in (0, 1)
        if dev or unmapped or not ram:
            return
        mask = (1 << (8 * size)) - 1
        if write:
            if old is not None:
                self.check(addr, size, old & mask, pc, "store's old")
            for i in range(size):
                self.shadow[addr + i] = self.byte(value, size, i)
            # A host write carries only its first `size` bytes, so the rest of
            # the range is no longer known: forget it rather than trust it.
            if host_len is not None and host_len > size:
                for k in range(addr + size, addr + host_len):
                    self.shadow.pop(k, None)
        else:
            self.check(addr, size, value & mask, pc, "load")
            for i in range(size):
                self.shadow[addr + i] = self.byte(value, size, i)

    def byte(self, v, size, i):
        """The byte of a `size`-byte value at addr + i, in the access's order."""
        return (v >> (8 * (size - 1 - i if self.big else i))) & 0xff

    def check(self, addr, size, v, pc, what):
        for i in range(size):
            k = self.shadow.get(addr + i)
            if k is not None and k != self.byte(v, size, i):
                if len(self.mem_errors) < 5:
                    self.mem_errors.append(f"{what} at pc={pc:#x} addr={addr:#x}/{size}: {v:#x}, shadow byte {i} is {k:#x}")
                return

    def lines(self):
        """Yield (pc, regs) for each line the text trace would print."""
        held = None
        while self.p < len(self.d):
            tag, length = self.u("B"), self.u("I")
            end = self.p + length
            if end > len(self.d):
                raise ValueError(f"record {tag:#x} at {self.p - 5} runs past the end")
            if tag == 0x01:
                self.arch, self.cpu = self.str8(), self.str8()
                self.flags, size = self.u("I"), self.u("I")
                for _ in range(self.u("H")):
                    n = self.str8()
                    self.schema[n] = (self.u("I"), self.u("B"))
                    o, w = self.schema[n]
                    if not 1 <= w <= 8 or o + w > size:
                        raise ValueError(f"schema entry {n} at {o}/{w} outside the {size}-byte state")
                for _ in range(self.u("H")):
                    kind, base, sz = self.u("B"), self.u("Q"), self.u("Q")
                    self.regions.append((kind, base, sz, self.str8()))
                self.state = bytearray(self.d[self.p:self.p + size]) + bytes(-size % 4)
                self.p += size
            elif tag == 0x02:
                pc, _extra = self.u("Q"), self.u("I")
                self.delta()
                self.insns += 1
                if held:
                    yield held
                held = (pc, self.regs())
            elif tag == 0x03:
                self.delta()
                if held:
                    held = (held[0], self.regs())
            elif tag == 0x04:
                pc = self.u("Q")
                self.delta()
                self.faults += 1
                if held:
                    yield held
                held = None
                yield (pc, self.regs())
            elif tag == 0x05:
                if held:
                    yield held
                held = None
            elif tag == 0x06:
                n = self.u("I")
                self.p += n
            elif tag == 0x07:
                self.mem()
            elif tag == 0x08:
                kind, _n, _f, _t = self.u("B"), self.u("I"), self.u("Q"), self.u("Q")
                self.events[kind] = self.events.get(kind, 0) + 1
            elif tag == 0x09:
                retired, n = self.u("Q"), self.u("I")
                self.stop = (retired, self.d[self.p:self.p + n].decode("latin-1"))
                self.p += n
            elif tag == 0x0a:
                self.delta()
            elif tag == 0xff:
                break
            else:
                self.unknown_tags[tag] = self.unknown_tags.get(tag, 0) + 1
            if self.p > end:
                raise ValueError(f"record {tag:#x} read {self.p - end} bytes past its length")
            self.p = end
        if held:
            yield held


def run_cmd(lb, w, flags):
    cmd = [lb, "emu", "--machine", w["machine"]] + w.get("extra", []) + flags
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    return cmd + [w["image"]]


def check(lb, w, tmp, unknown_names, notes):
    lbt = os.path.join(tmp, "t.lbt")
    p = proc.run(run_cmd(lb, w, ["--trace-out", lbt, "--mmio-stats"]), 1800)
    log = p.stderr.decode("latin-1").splitlines()
    stats = {}
    for l in log:
        m = re.match(r"\s+0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\d+)\s+0x([0-9a-f]+)", l)
        if m:
            stats[int(m.group(1), 16)] = [int(m.group(2)), int(m.group(3)), int(m.group(4), 16)]
    r = Reader(open(lbt, "rb").read())
    text = proc.popen(run_cmd(lb, w, ["--trace"]), 1800, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    bad = []
    n = 0
    tstop = ""
    gen = r.lines()
    for line in text.stderr:
        if line.startswith(b"stop:"):
            tstop = line.decode("latin-1").strip()[6:]
        if not line.startswith(b"pc="):
            continue
        got = next(gen, None)
        n += 1
        if got is None:
            bad.append(f"text line {n}: the reader has no more lines")
            break
        pc, regs = got
        # A MIPS16 pc carries the ISA bit; the text line, like QEMU's,
        # prints it without.
        if r.arch.startswith("mips"):
            pc &= ~1
        toks = TOKEN.findall(line)
        if int(toks[0][1], 16) != pc:
            bad.append(f"line {n}: pc {toks[0][1].decode()} vs reader {pc:#x}")
            break
        diffs = []
        for name, val in toks[1:]:
            nm = name.decode()
            key = nm if nm in regs else ALIAS.get(nm)
            if key not in regs:
                unknown_names.add(nm)
                continue
            if int(val, 16) != regs[key]:
                diffs.append(f"{nm}={val.decode()} reader {regs[key]:x}")
        if diffs:
            bad.append(f"line {n} pc={pc:#x}: {', '.join(diffs[:4])}")
            break
    # Stopped early on a difference, the text run may still be writing
    # into a pipe nobody reads.
    if bad:
        text.kill()
    text.wait()
    extra = sum(1 for _ in gen)
    if extra and not bad:
        bad.append(f"reader has {extra} lines after the text trace's {n}")
    bad += r.mem_errors
    ms = {a: v for a, v in r.mmio.items()}
    if ms != stats:
        keys = sorted(set(ms) | set(stats))
        d = [a for a in keys if ms.get(a) != stats.get(a)]
        # Known and reported: --mmio-stats leaves out a write to a device made
        # through a Cortex-M bit-band window, which the trace does record.
        known = [a for a in d if a in r.bitband_dev and stats.get(a) is None]
        rest = [a for a in d if a not in known]
        if known:
            notes.append(f"{len(known)} bit-band device write address(es) the trace has and "
                         f"--mmio-stats omits, e.g. {known[0]:#x}")
        if rest:
            bad.append("mmio: " + "; ".join(f"{a:#x}: trace {ms.get(a)} stats {stats.get(a)}"
                                            for a in rest[:4]))
    if r.stop is None:
        bad.append("no stop record")
    else:
        if r.stop[0] != r.insns + r.faults:
            bad.append(f"stop retired {r.stop[0]} vs {r.insns} insn + {r.faults} fault_insn records")
        if r.stop[1] != tstop:
            bad.append(f"stop {r.stop[1]!r} vs text {tstop!r}")
    al, ho = r.aliased, r.host_writes
    os.unlink(lbt)
    return bad, n, al, ho


ALIASED = HOST = 0


def check_one(lb, w, tmp):
    """check() in a directory of its own, for a worker process."""
    unknown, notes = set(), []
    with tempfile.TemporaryDirectory(dir=tmp) as d:
        bad, n, al, ho = check(lb, w, d, unknown, notes)
    return bad, n, al, ho, unknown, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", help="comma-separated substrings of run names")
    ap.add_argument("--jobs", type=int, default=1,
                    help="runs checked side by side (the report is the same, in run order)")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    ok = diff = 0
    unknown, notes = set(), []
    runs = [w for w in tracecheck.runs() if wanted(a.only, w["name"]) and os.path.exists(w["image"])]
    with tempfile.TemporaryDirectory(prefix="lb-trr-") as tmp, \
            concurrent.futures.ProcessPoolExecutor(max(1, a.jobs)) as pool:
        futs = [pool.submit(check_one, lb, w, tmp) for w in runs]
        for w, f in zip(runs, futs):
            global ALIASED, HOST
            bad, n, al, ho, u, ns = f.result()
            unknown |= u
            notes += ns
            ALIASED += al
            HOST += ho
            if bad:
                diff += 1
                print(f"{w['name']:<40} ({n} lines) " + "\n    ".join(bad))
            else:
                ok += 1
    if unknown:
        print(f"text-trace names the schema does not answer: {', '.join(sorted(unknown))}")
    if ALIASED or HOST:
        print(f"v3 records seen: {ALIASED} aliased, {HOST} host writes")
    for l in dict.fromkeys(notes):
        print("note: " + l)
    print(f"{ok} read exactly, {diff} differ (of {ok + diff})")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
