#!/usr/bin/env python3
"""MIPS32 oracle for the future MIPS frontend: run an image on
`qemu-system-mips{,el} -M malta`, capture ttyS0, and convert QEMU's
per-instruction CPU log into a ladybug-style trace.

    oracle_mips.py [--el] [--trace-file F] [--timeout S] [--max-insns N]
                   [--from-entry | --from-reset] [--census N] image.elf

Proposed trace line for `ladybug emu --trace` on MIPS (the Thumb contract,
transposed): one line per retired instruction, values after it retires,
lowercase %08x:

    pc=XXXXXXXX r1=XXXXXXXX ... r31=XXXXXXXX hi=XXXXXXXX lo=XXXXXXXX

  - pc is the address of the retired instruction.
  - A branch and its delay slot are two lines: the branch's line shows the
    link register already written (jal/bal/jalr), the delay slot's line is
    the last before the target. An annulled delay slot (branch-likely not
    taken) does not retire and has no line.
  - r0 is omitted (always 0).

How: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain` makes QEMU dump
the GPRs before every instruction (delay slots included, flagged in `ds`).
Line i = instruction i's pc + the state logged before instruction i+1.

Boot state: QEMU runs a small bootloader at 0xbfc00000 first, which leaves
a0=2 (argc), a1/a2 = argv/envp in KSEG0, a3 = RAM size, t9 = entry,
sp = 0x80001fc0... and then jumps to the ELF entry. By default the trace
starts at the first instruction of the ELF entry (--from-entry), so a
ladybug Malta machine must reproduce that register state (listed at the
top of the trace file as a comment).

--stream: for a kernel, stream QEMU's log through a FIFO and write the
trace as it comes, stopping after --max-insns (or at --stop-pc): a log file
would grow by gigabytes a second. --mem and --seed set QEMU's -m and -seed;
the seed fixes the "rngseed" QEMU puts in the PROM environment, which the
kernel parses (the digits steer its branches), so a fixed seed is what makes
a kernel's trace reproducible. -kernel is given as a bare name, run from the
image's directory, so argv[0] in the PROM environment is that name.

--census N: instead of a trace, run the first N instructions (from reset)
with `-d exec,nochain` only and print a histogram of instruction forms
executed (capstone MIPS32), for sizing the frontend.
"""
from __future__ import annotations

import argparse
import collections
import os
import re
import shlex
import sys

import qemu_oracle as Q

STATE_RE = re.compile(
    r"pc=0x([0-9a-f]+) HI=0x([0-9a-f]+) LO=0x([0-9a-f]+) ds ([0-9a-f]+) [0-9a-f]+ (\d+)\s*\n"
    r"GPR00: r0 (\w+) at (\w+) v0 (\w+) v1 (\w+)\s*\n"
    r"GPR04: a0 (\w+) a1 (\w+) a2 (\w+) a3 (\w+)\s*\n"
    r"GPR08: t0 (\w+) t1 (\w+) t2 (\w+) t3 (\w+)\s*\n"
    r"GPR12: t4 (\w+) t5 (\w+) t6 (\w+) t7 (\w+)\s*\n"
    r"GPR16: s0 (\w+) s1 (\w+) s2 (\w+) s3 (\w+)\s*\n"
    r"GPR20: s4 (\w+) s5 (\w+) s6 (\w+) s7 (\w+)\s*\n"
    r"GPR24: t8 (\w+) t9 (\w+) k0 (\w+) k1 (\w+)\s*\n"
    r"GPR28: gp (\w+) sp (\w+) s8 (\w+) ra (\w+)")
# The core ladybug models: a 24Kc, which is QEMU's default Malta core (a
# 24Kf) without the FPU -- only Config1.FP tells them apart.
CPU = "24Kc"

# QEMU's hflags: the pending-branch kind (target/mips/internal.h).
MIPS_HFLAG_BMASK = 0x3800
MIPS_HFLAG_BL = 0x1800
EXEC_RE = re.compile(r"^Trace \d+: \S+ \[[0-9a-f]+/([0-9a-f]+)/", re.M)


def parse_states(text):
    def state(m):
        bcond = int(m.group(5))
        g = [int(x, 16) & 0xFFFFFFFF for i, x in enumerate(m.groups()) if i != 4]
        pc, hi, lo, ds = g[0], g[1], g[2], g[3]
        gpr = g[4:36]
        # One instruction per TB makes QEMU visit the delay slot of a
        # branch-likely that was not taken (hflags BL, bcond 0) only to
        # skip it: an annulled slot, which does not retire.
        if ds & MIPS_HFLAG_BMASK == MIPS_HFLAG_BL and bcond == 0:
            return None
        return (pc, gpr, hi, lo, ds)
    return Q.states_of(text, STATE_RE, state, mask=0xFFFFFFFF)


def fmt(pc, gpr, hi, lo):
    return "pc=%08x " % pc + " ".join("r%d=%08x" % (i, gpr[i]) for i in range(1, 32)) + \
        " hi=%08x lo=%08x" % (hi, lo)


def entry_of(image):
    return Q.entry_of(image, 0xFFFFFFFF)


def _line(pc, st):
    return fmt(pc, st[1], st[2], st[3])


def _head(st):
    return "# boot state at entry: " + fmt(st[0], st[1], st[2], st[3])


def _qemu(el):
    return "qemu-system-mipsel" if el else "qemu-system-mips"


def run_qemu(image, el, timeout, done_regex, dflags, workdir, mem="128", extra=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    Q.unlink(serial, log)
    cmd = [_qemu(el), "-M", "malta", "-cpu", CPU, "-m", mem,
           "-display", "none", "-monitor", "none", "-serial", f"file:{serial}",
           "-kernel", image] + list(extra)
    if dflags:
        cmd += Q.trace_args(dflags, log)
    uart, reason = Q.run_until_done(cmd, serial, timeout, done_regex)
    return uart, log, reason


def stream_trace(image, el, max_insns, stop_pc, timeout, mem, seed, append, extra, out, workdir, done_regex=None):
    serial = os.path.join(workdir, "serial.txt")
    with Q.Stream(workdir, serial, timeout, done_regex) as s, open(out, "w") as o:
        cmd = [_qemu(el), "-M", "malta", "-cpu", CPU, "-m", mem,
               "-display", "none", "-monitor", "none", "-serial", f"file:{serial}", "-nic", "none",
               "-kernel", os.path.basename(image)] + Q.trace_args("cpu,exec,nochain,int", s.fifo)
        if seed is not None:
            cmd += ["-seed", str(seed)]
        if append is not None:
            cmd += ["-append", append]
        cmd += extra
        s.start(cmd, cwd=os.path.dirname(os.path.abspath(image)))
        t = Q.Tracer(lambda l: o.write(l + "\n"), _line, _head, entry_of(image), max_insns, stop_pc)
        n = Q.stream_regex_trace(s, STATE_RE, parse_states, t, 0xFFFFFFFF)
    return s.uart, n


def census(image, el, n, timeout, workdir):
    """Stream QEMU's exec log through a FIFO and stop QEMU after n
    instructions: a file would grow by gigabytes while QEMU keeps booting."""
    import capstone
    pcs = []
    with Q.Stream(workdir, None, timeout, name="exec.fifo") as s:
        s.start([_qemu(el), "-M", "malta", "-cpu", CPU, "-m", "128",
                 "-display", "none", "-monitor", "none", "-serial", "null", "-kernel", image]
                + Q.trace_args("exec,nochain", s.fifo))
        buf = ""
        for chunk in s.chunks(lambda: len(pcs) >= n):
            buf += chunk
            lines = buf.split("\n")
            buf = lines.pop()
            for line in lines:
                m = EXEC_RE.match(line)
                if m:
                    pcs.append(int(m.group(1), 16) & 0xFFFFFFFF)
                    if len(pcs) >= n:
                        break
    mode = capstone.CS_MODE_MIPS32 | (capstone.CS_MODE_LITTLE_ENDIAN if el else capstone.CS_MODE_BIG_ENDIAN)
    md = capstone.Cs(capstone.CS_ARCH_MIPS, mode)
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(open(image, "rb"))
    segs = [(s["p_vaddr"] & 0xFFFFFFFF, s.data()) for s in elf.iter_segments()
            if s["p_type"] == "PT_LOAD" and s["p_filesz"]]

    def word(pc):
        for base, d in segs:
            if base <= pc < base + len(d) - 3:
                return d[pc - base: pc - base + 4]
        return None
    dyn = collections.Counter()
    static = set()
    unknown = collections.Counter()
    outside = 0
    for pc in pcs:
        w = word(pc)
        if w is None:
            outside += 1   # bootloader at 0xbfc00000, or code written at run time
            continue
        insn = next(md.disasm(w, pc), None)
        if insn is None:
            unknown[w.hex()] += 1
            continue
        dyn[insn.mnemonic] += 1
        static.add((insn.mnemonic, pc))
    per_mn_static = collections.Counter(mn for mn, _ in static)
    print(f"# instruction census: first {len(pcs)} executed instructions of {os.path.basename(image)}")
    print(f"# {outside} executed outside the image (QEMU's boot stub, or code the kernel copied/wrote)")
    print(f"# {len(dyn)} distinct mnemonics, {len(static)} distinct instruction addresses")
    print(f"{'mnemonic':<12} {'executed':>10} {'%':>7} {'sites':>7}")
    total = sum(dyn.values()) or 1
    for mn, c in dyn.most_common():
        print(f"{mn:<12} {c:>10} {100.0 * c / total:>6.2f}% {per_mn_static[mn]:>7}")
    if unknown:
        print("# words capstone could not decode:", dict(unknown.most_common(10)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--el", action="store_true", help="little-endian (qemu-system-mipsel)")
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{8}$|^EXCEPTION ")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    ap.add_argument("--from-reset", action="store_true", help="include QEMU's boot stub")
    ap.add_argument("--census", type=int, metavar="N")
    ap.add_argument("--stream", action="store_true", help="stream a long trace (a kernel's) through a FIFO")
    ap.add_argument("--stop-pc", type=lambda v: int(v, 16), help="with --stream: end after this pc's line")
    ap.add_argument("--mem", default="128")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--append")
    ap.add_argument("--qemu-args", default="", help="more QEMU options, e.g. \"-icount shift=9,sleep=off\"")
    ap.add_argument("--workdir")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    wd = Q.workdir(a.workdir, "lb-mips-")
    if a.census:
        return census(a.image, a.el, a.census, a.timeout, wd)
    if a.stream:
        if not a.trace_file:
            ap.error("--stream needs --trace-file")
        uart, n = stream_trace(a.image, a.el, a.max_insns, a.stop_pc, a.timeout, a.mem, a.seed,
                               a.append, shlex.split(a.qemu_args), a.trace_file, wd,
                               a.done_regex)
        sys.stdout.write(uart)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    uart, log, reason = run_qemu(a.image, a.el, a.timeout, a.done_regex,
                                 "cpu,exec,nochain,int" if a.trace_file else None, wd,
                                 extra=shlex.split(a.qemu_args))
    sys.stdout.write(uart)
    if a.trace_file:
        with open(log, errors="replace") as f:
            st = parse_states(f.read())
        n = Q.write_entry_trace(a.trace_file, st, _line, _head,
                                None if a.from_reset else entry_of(a.image), a.max_insns)
        if n is None:
            print("oracle: entry point never reached", file=sys.stderr)
            return 1
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
