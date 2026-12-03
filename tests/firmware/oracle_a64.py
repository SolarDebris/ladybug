#!/usr/bin/env python3
"""AArch64 oracle: run an image on QEMU virt and/or under Unicorn and emit the
pinned ladybug A64 trace format.

    oracle_a64.py [--oracle qemu|unicorn] [--boot bare|linux] [--trace-file F]
                  [--uart 0x09000000] [--timeout S] [--board virt,...] image.elf
    oracle_a64.py --stream --qemu-args "..." --trace-file F --max-insns N image

--board is QEMU's -M (virt,secure=on,virtualization=on for the EL2/EL3
tests). --stream traces a long run -- the secure boot chain's, from reset
(tests/firmware/linux/tfa_virt.py has its QEMU command line) -- through a
FIFO, QEMU's whole command line given with --qemu-args less the logging;
the image is then unused.

Pinned A64 trace line (one per retired instruction, values *after* it retires,
lowercase %016x):

    pc=… x0=… … x30=… sp=… nzcv=… el=… daif=… spsel=…

  - x0..x30 are the 64-bit GPRs; sp is the current SP (SP_ELx per SPSel).
  - nzcv is bits[31:28] of PSTATE (0/1 each), packed as one nibble value here.
  - el is the current exception level (CurrentEL>>2), daif the 4 mask bits,
    spsel 0 (SP_EL0) or 1 (SP_ELx).
  - After an instruction that leaves the core in AArch32 at EL0 (PLAN.md
    M25 EL-2), what QEMU's AArch32 dump has instead, in %08x:
    pc=… r0=… … r12=… sp=… lr=… cpsr=…

Boot convention (machine file `"boot"`):
  - bare:  all registers zero at entry.
  - linux: QEMU direct-kernel boot -- x0 = DTB address, x1..x3 = 0.

QEMU: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain` dumps the A64 CPU
state before each instruction. Unicorn: UC_HOOK_CODE reading X0..X30/SP/PC and
NZCV (PSTATE) after each step -- Unicorn tracks EL/DAIF/SPSel internally but
does not expose them all, so the QEMU oracle is authoritative for those fields.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

import qemu_oracle as Q

# QEMU aarch64 CPU dump: X00=.. .. X30=.., SP=.., PC=.., PSTATE=.. (flags) EL. .
XRE = re.compile(r"X(\d\d)=([0-9a-f]{16})")
SP_RE = re.compile(r"\bSP=([0-9a-f]{16})")
PC_RE = re.compile(r"\bPC=([0-9a-f]{16})")
PSTATE_RE = re.compile(r"PSTATE=([0-9a-f]{8,16})")
EL_RE = re.compile(r"\bEL([0-3])([ht])")


# QEMU's AArch32 dump (an AArch32 EL0 under an AArch64 EL1, PLAN.md M25
# EL-2): R00=.. R15=.., then PSR=.. with the flags and the mode.
RRE = re.compile(r"R(\d\d)=([0-9a-f]{8})")
PSR_RE = re.compile(r"\bPSR=([0-9a-f]{8})")
A32 = "a32"


def fmt(pc, xs, sp=None, pstate=None, el=None, spsel=None):
    """The pinned line for the instruction at `pc` and the state after it.
    After one that leaves the core in AArch32 (xs is then (A32, r0-r15,
    psr)): `r0-r12 sp lr cpsr` in %08x, as ladybug's A64 core writes it."""
    if isinstance(xs, tuple) and xs and xs[0] == A32:
        _, rs, psr = xs
        body = " ".join("r%d=%08x" % (i, rs[i]) for i in range(13))
        return "pc=%016x %s sp=%08x lr=%08x cpsr=%08x" % (pc, body, rs[13], rs[14], psr)
    nzcv = (pstate >> 28) & 0xF
    daif = (pstate >> 6) & 0xF
    daif = (pstate >> 6) & 0xF
    body = " ".join("x%d=%016x" % (i, xs[i]) for i in range(31))
    return ("pc=%016x " % pc + body +
            " sp=%016x nzcv=%x el=%x daif=%x spsel=%x" % (sp, nzcv, el, daif, spsel))


STOPPED_RE = Q.STOPPED_RE


def parse_states(text, limit=None):
    """Per-instruction CPU dumps, in order. QEMU logs a TB's state on entry but
    may then not run it ("Stopped execution of TB chain before ..."); such an
    entry is dropped, exactly as the A32 and M-profile oracles do."""
    starts = []
    for m in re.finditer(r" PC=[0-9a-f]{16}|^R00=[0-9a-f]{8}", text, re.M):
        starts.append(m.start())
        if limit is not None and len(starts) > limit + 64:
            text = text[:m.start()]          # enough states; drop the rest
            starts.pop()
            break
    events = [(pos, "s") for pos in starts]
    events += [(m.start(), "x", int(m.group(1), 16)) for m in STOPPED_RE.finditer(text)]
    events.sort(key=lambda e: e[0])
    bounds = starts + [len(text)]
    out = []
    for ev in events:
        if ev[1] == "x":
            if out and out[-1][0] == ev[2]:
                out.pop()
            continue
        i = starts.index(ev[0])
        block = text[bounds[i]:bounds[i + 1]]
        if block.startswith("R00="):
            rs = {int(a): int(b, 16) for a, b in RRE.findall(block)}
            psr = PSR_RE.search(block)
            if len(rs) < 16 or not psr:
                continue
            out.append((rs[15], (A32, [rs[k] for k in range(16)], int(psr.group(1), 16))))
            continue
        pc = PC_RE.search(block)
        xs = {int(a): int(b, 16) for a, b in XRE.findall(block)}
        sp = SP_RE.search(block)
        ps = PSTATE_RE.search(block)
        el = EL_RE.search(block)
        if not (pc and sp and ps) or len(xs) < 31:
            continue
        out.append((int(pc.group(1), 16), [xs.get(k, 0) for k in range(31)],
                    int(sp.group(1), 16), int(ps.group(1), 16),
                    int(el.group(1)) if el else 1,
                    1 if (el and el.group(2) == "h") else 0))
    return out


def run_qemu(image, timeout, done_regex, trace, workdir, uart, board="virt", cpu="cortex-a53"):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    Q.unlink(serial, log)
    cmd = ["qemu-system-aarch64", "-M", board, "-cpu", cpu, "-m", "512",
           "-display", "none", "-monitor", "none", "-serial", f"file:{serial}",
           "-kernel", image]
    if trace:
        cmd += Q.trace_args("cpu,exec,nochain", log)
    uart_txt, reason = Q.run_until_done(cmd, serial, timeout, done_regex)
    return uart_txt, log, reason


def unicorn_trace(image, uart_base, max_insns, trace_path, boot, dtb):
    from unicorn import (Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_ALL)
    from unicorn import arm64_const as A
    from elftools.elf.elffile import ELFFile
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    elf = ELFFile(open(image, "rb"))
    segs = [(s["p_paddr"], s.data()) for s in elf.iter_segments()
            if s["p_type"] == "PT_LOAD" and s["p_filesz"]]
    lo = min(a for a, _ in segs) & ~0xFFFFF
    uc.mem_map(lo, 0x400000, UC_PROT_ALL)
    # PL011 model: FR (0x18) reads TXFE|RXFE (0x90) as QEMU's does; the rest 0.
    uc.mmio_map(uart_base & ~0xFFF, 0x1000,
                lambda uc, o, s, d: 0x90 if o == (uart_base & 0xFFF) + 0x18 else 0, None,
                lambda uc, o, s, v, d: sys.stdout.write(chr(v & 0xFF))
                if o == (uart_base & 0xFFF) else None, None)
    for a, d in segs:
        uc.mem_write(a, d)
    # bare boot: every register zero (the image sets its own SP), matching
    # QEMU's direct ELF entry; Unicorn's reset PSTATE is already EL1h with
    # DAIF masked (0x3c5), the same as QEMU's.
    if boot == "linux":
        uc.reg_write(A.UC_ARM64_REG_X0, dtb)
    xregs = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
    out = open(trace_path, "w") if trace_path else None
    n = [0]

    prev = [None]

    def hook(uc, addr, size, _):
        if prev[0] is not None:
            if out:
                xs = [uc.reg_read(r) for r in xregs]
                sp = uc.reg_read(A.UC_ARM64_REG_SP)
                ps = uc.reg_read(A.UC_ARM64_REG_PSTATE)
                out.write(fmt(prev[0], xs, sp, ps, (ps >> 2) & 3, ps & 1) + "\n")
            n[0] += 1
            if n[0] >= max_insns:
                uc.emu_stop()
                return
        prev[0] = addr
    uc.hook_add(UC_HOOK_CODE, hook)
    try:
        uc.emu_start(elf["e_entry"], 0xFFFFFFFFFFFF, count=max_insns)
    except UcError as e:
        print(f"stop: unicorn {e}", file=sys.stderr)
    if out:
        out.close()
    print(f"oracle: {n[0]} instructions", file=sys.stderr)


# One state dump: from its " PC=" to the next one's.
DUMP_RE = re.compile(r" PC=[0-9a-f]{16}(?:(?! PC=)[\s\S])*")


def stream_trace(qemu_args, max_insns, timeout, out, workdir):
    """A long trace from reset through a FIFO (qemu_oracle.Stream): QEMU's
    log is never on disk. Returns the lines written."""
    with open(out, "w") as o, Q.Stream(workdir, None, timeout) as s:
        s.start(["qemu-system-aarch64"] + qemu_args + Q.trace_args("cpu,exec,nochain", s.fifo))
        tracer = Q.Tracer(lambda l: o.write(l + "\n"), lambda pc, st: fmt(pc, *st[1:]), max_insns=max_insns)
        return Q.stream_regex_trace(s, DUMP_RE, parse_states, tracer, ~0)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--oracle", choices=["qemu", "unicorn"], default="qemu")
    ap.add_argument("--boot", choices=["bare", "linux"], default="bare")
    ap.add_argument("--dtb", type=lambda x: int(x, 0), default=0x40000000)
    ap.add_argument("--uart", type=lambda x: int(x, 0), default=0x09000000)
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=25.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{16}$|^UNHANDLED|^FAULT")
    ap.add_argument("--max-insns", type=int, default=20_000_000)
    ap.add_argument("--workdir")
    ap.add_argument("--cpu", default="cortex-a53",
                    help="QEMU's CPU (max for t_aa32v82: PLAN.md M30 CV-3)")
    ap.add_argument("--board", default="virt",
                    help="QEMU's -M (virt,secure=on,virtualization=on for the EL2/EL3 tests)")
    ap.add_argument("--stream", action="store_true",
                    help="stream a long trace through a FIFO (with --qemu-args; the image is unused)")
    ap.add_argument("--qemu-args", help="with --stream: QEMU's whole command line, less the logging")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    if a.stream:
        import shlex
        n = stream_trace(shlex.split(a.qemu_args), a.max_insns, a.timeout, a.trace_file,
                         Q.workdir(a.workdir, "lb-a64-"))
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    if a.oracle == "unicorn":
        unicorn_trace(a.image, a.uart, a.max_insns, a.trace_file, a.boot, a.dtb)
        return 0
    wd = Q.workdir(a.workdir, "lb-a64-")
    text, log, reason = run_qemu(a.image, a.timeout, a.done_regex, bool(a.trace_file), wd, a.uart, a.board, a.cpu)
    sys.stdout.write(text)
    if a.trace_file:
        # read at most ~ (max_insns+64) states' worth of log: a WFI loop under
        # one-insn-per-tb logging can make the log arbitrarily large
        with open(log, errors="replace") as f:
            txt = f.read(min(os.path.getsize(log), (a.max_insns + 64) * 1600))
        st = parse_states(txt, a.max_insns)
        n = Q.write_trace(a.trace_file, st, lambda pc, s: fmt(pc, *s[1:]), a.max_insns)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
