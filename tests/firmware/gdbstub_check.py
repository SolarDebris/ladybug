#!/usr/bin/env python3
"""The GDB stub against gdb itself (PLAN.md M16): `gdb -nx -batch` attached to
`ladybug emu --gdb` on each architecture's t_hello-like test.

  gdbstub_check.py --ladybug zig-out/bin/ladybug [--tests DIR] [--only a64,mips]

For each one, gdb breaks at main (from the ELF's symbols), reads the
registers and memory (`info registers`, `x/4x`), steps (`stepi`), runs to a
read watchpoint on the string puts_ prints, returns (`finish`), goes back
one instruction (`reverse-stepi`) and back to main's breakpoint
(`reverse-continue`), and moves the guest from a `monitor` command. At every
stop `monitor icount` says where it is, and every register gdb shows is
checked against ladybug's own trace at that instruction count (a trace
line is the state an instruction left, with that instruction's pc: gdb's
pc is the next line's). The words `x/4x` shows at main are checked against
the ELF.

The stub listens on port 0 (the kernel's choice, which ladybug prints), so
runs never collide. Exit 2 if gdb is missing, 1 on any mismatch.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

MIPS_NAMES = ["zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
              "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp",
              "s8", "ra"]
RISCV_NAMES = ["zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "fp", "s1", "a0", "a1", "a2", "a3", "a4",
               "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3",
               "t4", "t5", "t6"]


def arm_regs(status):
    """gdb name -> function of the trace line's fields."""
    m = {f"r{i}": (lambda t, i=i: t[f"r{i}"]) for i in range(13)}
    m.update(sp=lambda t: t["sp"], lr=lambda t: t["lr"])
    m[status] = lambda t: t[status]
    return m


def a64_regs():
    m = {f"x{i}": (lambda t, i=i: t[f"x{i}"]) for i in range(31)}
    m["sp"] = lambda t: t["sp"]
    # SPSR's layout: NZCV, DAIF, M[3:0] = EL << 2 | SPSel.
    m["cpsr"] = lambda t: t["nzcv"] << 28 | t["daif"] << 6 | t["el"] << 2 | t["spsel"]
    return m


def mips_regs():
    m = {MIPS_NAMES[i]: (lambda t, i=i: t[f"r{i}"]) for i in range(1, 32)}
    m.update(hi=lambda t: t["hi"], lo=lambda t: t["lo"])
    return m


def riscv_regs():
    return {RISCV_NAMES[i]: (lambda t, i=i: t[f"x{i}"]) for i in range(1, 32)}


def x86_regs():
    m = {n: (lambda t, n=n: t[n]) for n in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp")}
    m.update({f"r{i}": (lambda t, i=i: t[f"r{i}"]) for i in range(8, 16)})
    m["eflags"] = lambda t: t["rflags"]
    m.update({s: (lambda t, s=s: t[s]) for s in ("cs", "ss", "ds", "es", "fs", "gs")})
    return m


def vfp_regs(n):
    """d<k> from the trace's s<2k> and s<2k+1>, and FPSCR."""
    m = {f"d{k}": (lambda t, k=k: t[f"s{2 * k + 1}"] << 32 | t[f"s{2 * k}"]) for k in range(n)}
    m["fpscr"] = lambda t: t["fpscr"]
    return m


# name, machine, ELF (relative to --tests; "@" for the repo root), the
# register holding puts_'s argument, the registers to check, and the ones
# beyond `info registers` (printed one by one).
ARCHES = [
    ("m3", "machines/mps2-an385.json", "build/mps2-an385/t_hello.elf", "$r0", arm_regs("xpsr"), {}),
    ("m4f", "machines/stm32f4-fpu.json", "arch/dspvfp/build/t_vfp.elf", "$r0", arm_regs("xpsr"), vfp_regs(16)),
    ("m33", "machines/mps2-an505.json", "arch/v8m/build/m33/t_hello.elf", "$r0", arm_regs("xpsr"), {}),
    ("a32", "@machines/versatilepb.json", "arch/a32/build/v5te/t_hello.elf", "$r0", arm_regs("cpsr"), {}),
    ("v7a", "@machines/virt-a15.json", "arch/v7a/build/t_hello.elf", "$r0", arm_regs("cpsr"), {}),
    ("a64", "@machines/virt-a53.json", "arch/a64/build/t_hello.elf", "$x0", a64_regs(), {}),
    ("mips", "@machines/malta-bare.json", "mips/build/eb/t_hello.elf", "$a0", mips_regs(), {}),
    ("mipsel", "@machines/malta-bare-el.json", "mips/build/el/t_hello.elf", "$a0", mips_regs(), {}),
    ("riscv", "@machines/riscv-virt-bare.json", "riscv/build/t_hello.elf", "$a0", riscv_regs(), {}),
    ("x86", "@machines/x86-bare.json", "x86/build/t_hello.elf", "$rdi", x86_regs(), {}),
]

# Where the test's ELF names main's breakpoint: gdb's own `break main`.
STEPS = ["attach", "main", "stepi", "watch", "finish", "rstepi", "rcont", "monitor"]


def script(elf, port, arg, extra):
    """The gdb commands, with a marker before each stop's report."""
    def report(tag):
        out = [f"echo @@{tag}\\n", "monitor icount", "info registers"]
        out += [f"p/x ${r}" for r in extra]
        return out
    return [
        "set pagination off", "set confirm off", "set width 0", "set height 0",
        f"file {elf}", f"target remote 127.0.0.1:{port}",
        *report("attach"),
        "break main", "continue", *report("main"),
        "echo @@mem\\n", "x/4xw main", "x/4x $sp",
        "stepi", *report("stepi"),
        "break puts_", "continue", "delete",
        f"rwatch -l *(char*)({arg}+1)", "continue", *report("watch"),
        "delete", "finish", *report("finish"),
        "reverse-stepi", *report("rstepi"),
        "break main", "reverse-continue", *report("rcont"),
        "echo @@monitor-out\\n", "monitor s 3", "maint flush register-cache", *report("monitor"),
        "kill",
    ]


def parse_regs(text):
    """`info registers` and `p/x` output: name -> value. Both of gdb's
    layouts: a line per register, and MIPS's table of names over values."""
    regs = {}
    lines = text.splitlines()
    for i, l in enumerate(lines):
        m = re.match(r"^([a-z][\w.]*)\s+(0x[0-9a-f]+)\b", l)
        if m:
            regs[m.group(1)] = int(m.group(2), 16)
            continue
        toks = l.split()
        if toks and re.match(r"^R\d+$", toks[0]):
            toks = toks[1:]
        if toks and all(re.match(r"^[0-9a-f]{8,16}$", t) for t in toks) and i > 0:
            names = lines[i - 1].split()
            if len(names) == len(toks):
                for n, v in zip(names, toks):
                    regs[n] = int(v, 16)
    return regs


def parse_prints(text, extra):
    """`p/x $d0` lines, in the order printed."""
    vals = [int(v, 16) for v in re.findall(r"^\$\d+ = (0x[0-9a-f]+)", text, re.M)]
    return dict(zip(extra, vals))


def sections(out):
    parts = {}
    for chunk in out.split("@@")[1:]:
        tag, _, body = chunk.partition("\n")
        parts[tag.strip()] = body
    return parts


def trace_at(lb, machine, elf, n):
    """The registers after instruction n and the pc of the next: trace lines
    n and n + 1."""
    p = subprocess.run([lb, "emu", "--machine", machine, "--trace", "--max-insns", str(n + 1), elf],
                       capture_output=True, text=True, errors="replace", timeout=120)
    lines = [l for l in p.stderr.splitlines() if l.startswith("pc=")]
    if len(lines) < n + 1:
        return None
    def fields(l):
        return {k: int(v, 16) for k, v in re.findall(r"(\w+)=([0-9a-f]+)", l)}
    t = fields(lines[n - 1]) if n > 0 else {}
    t["next_pc"] = fields(lines[n])["pc"]
    return t


def elf_words(path, sym, count):
    """`count` words at symbol `sym` in the ELF, in its byte order: what
    `x/4xw main` should show."""
    data = open(path, "rb").read()
    is64, le = data[4] == 2, data[5] == 1
    e = "<" if le else ">"
    machine, = struct.unpack_from(e + "H", data, 0x12)
    if is64:
        shoff, = struct.unpack_from(e + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3a)
    else:
        shoff, = struct.unpack_from(e + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(e + "HH", data, 0x2e)

    def sh(i):
        o = shoff + i * shentsize
        if is64:
            name, typ, _, addr, off, size, link, _, _, entsize = struct.unpack_from(e + "IIQQQQIIQQ", data, o)
        else:
            name, typ, _, addr, off, size, link, _, _, entsize = struct.unpack_from(e + "IIIIIIIIII", data, o)
        return dict(type=typ, addr=addr, off=off, size=size, link=link, entsize=entsize)
    secs = [sh(i) for i in range(shnum)]
    addr = None
    for s in secs:
        if s["type"] != 2:  # SHT_SYMTAB
            continue
        strtab = secs[s["link"]]
        for k in range(s["size"] // s["entsize"]):
            o = s["off"] + k * s["entsize"]
            if is64:
                name, _, _, _, value, _ = struct.unpack_from(e + "IBBHQQ", data, o)
            else:
                name, value, _, _, _, _ = struct.unpack_from(e + "IIIBBH", data, o)
            end = data.index(b"\0", strtab["off"] + name)
            if data[strtab["off"] + name:end] == sym.encode():
                # A Thumb function's address has bit 0 set.
                addr = value & ~1 if machine == 40 else value
                break
    if addr is None:
        return None
    for s in secs:
        if s["type"] == 1 and s["addr"] <= addr < s["addr"] + s["size"]:  # PROGBITS
            o = s["off"] + addr - s["addr"]
            return list(struct.unpack_from(e + f"{count}I", data, o))
    return None


def check_arch(lb, tests, name, machine, elf, arg, want, extra, verbose):
    machine = os.path.join(REPO, machine[1:]) if machine.startswith("@") else os.path.join(tests, machine)
    elf = os.path.join(tests, elf)
    if not os.path.exists(elf) or not os.path.exists(machine):
        return None, f"skipped (no {os.path.relpath(elf if not os.path.exists(elf) else machine, tests)})"
    lbp = subprocess.Popen([lb, "emu", "--machine", machine, "--gdb", "127.0.0.1:0", "--max-insns", "5000000", elf],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    port = None
    head = []
    for line in lbp.stderr:
        head.append(line)
        m = re.search(r"waiting for a connection on [\d.]+:(\d+)", line)
        if m:
            port = m.group(1)
            break
    if port is None:
        lbp.wait()
        return False, "the stub did not start: " + "".join(head).strip()[-200:]
    cmds = []
    for c in script(elf, port, arg, list(extra)):
        cmds += ["-ex", c]
    try:
        # One stream: gdb writes a monitor command's output to stderr.
        g = subprocess.run(["gdb", "-nx", "-batch"] + cmds, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors="replace", timeout=180)
        out = g.stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        out += "\n(gdb timed out)"
    try:
        lbp.wait(timeout=30)
    except subprocess.TimeoutExpired:
        lbp.kill()
        lbp.wait()
    lbp.stderr.close()
    if verbose:
        print(out)
    parts = sections(out)
    bad = []
    counts = {}
    for step in STEPS:
        body = parts.get(step)
        if body is None:
            bad.append(f"{step}: no report (gdb: {out.strip().splitlines()[-1][:120] if out.strip() else ''})")
            continue
        m = re.match(r"\s*(\d+)\s*\n", body)
        if not m:
            bad.append(f"{step}: no icount")
            continue
        n = counts[step] = int(m.group(1))
        if n == 0:
            continue  # before the first instruction: no trace line to compare
        t = trace_at(lb, machine, elf, n)
        if t is None:
            bad.append(f"{step}: no trace at {n}")
            continue
        regs = parse_regs(body)
        regs.update(parse_prints(body, list(extra)))
        pc_name = "rip" if "rip" in regs else "pc"
        checks = dict(want)
        checks.update(extra)
        diffs = [f"{r}={regs[r]:#x} want {f(t):#x}" if r in regs else f"{r} missing"
                 for r, f in checks.items() if r not in regs or regs[r] != f(t)]
        if regs.get(pc_name) != t["next_pc"]:
            diffs.append(f"pc={regs.get(pc_name, -1):#x} want {t['next_pc']:#x}")
        if diffs:
            bad.append(f"{step}@{n}: " + ", ".join(diffs[:4]) + (" ..." if len(diffs) > 4 else ""))
    # What gdb said around the stops.
    if "watch" in parts and not re.search(r"Hardware read watchpoint \d+.*\n\s*\nValue = ", out):
        bad.append("watch: no watchpoint hit reported")
    # `finish` from puts_ stops in its caller: the last frame gdb names
    # before the marker.
    frames = re.findall(r"^(?:0x[0-9a-f]+ in )?(\w+) \(", parts.get("watch", ""), re.M)
    if not frames or frames[-1] == "puts_":
        bad.append(f"finish: still in {frames[-1] if frames else '?'}")
    # gdb's MIPS steps a branch and its delay slot as one.
    steps = (1, 2) if name.startswith("mips") else (1,)
    if counts.get("stepi") is not None and counts.get("main") is not None and counts["stepi"] - counts["main"] not in steps:
        bad.append(f"stepi: {counts['main']} -> {counts['stepi']}")
    if counts.get("rstepi") is not None and counts.get("finish") is not None and counts["finish"] - counts["rstepi"] not in steps:
        bad.append(f"reverse-stepi: {counts['finish']} -> {counts['rstepi']}")
    if counts.get("rcont") is not None and counts.get("rcont") != counts.get("main"):
        bad.append(f"reverse-continue: at {counts.get('rcont')}, main's breakpoint was {counts.get('main')}")
    if "monitor-out" in parts and "stepped to" not in parts["monitor-out"]:
        bad.append("monitor: no output from `monitor s 3`")
    if counts.get("monitor") is not None and counts.get("rcont") is not None and counts["monitor"] != counts["rcont"] + 3:
        bad.append(f"monitor s 3: {counts['rcont']} -> {counts['monitor']}")
    # x/4xw main against the ELF.
    words = elf_words(elf, "main", 4)
    mem = parts.get("mem", "")
    got = [int(x, 16) for x in re.findall(r"0x[0-9a-f]+", mem.splitlines()[0].split(":", 1)[1])] if ":" in mem else []
    if words is None or got[:4] != words:
        bad.append(f"x/4xw main: {[hex(x) for x in got[:4]]} want {[hex(x) for x in (words or [])]}")
    if bad:
        return False, "; ".join(bad)
    return True, "ok (" + ", ".join(f"{s}@{counts[s]}" for s in STEPS if s in counts) + ")"


class Remote:
    """A bare remote-protocol client, for what gdb's commands do not reach
    (Ctrl-C at a chosen moment, a binary X packet, `monitor phys`)."""

    def __init__(self, port):
        import socket
        self.s = socket.create_connection(("127.0.0.1", int(port)), timeout=20)
        self.buf = b""

    def raw(self, b):
        self.s.sendall(b)

    def send(self, payload: bytes):
        esc = b""
        for c in payload:
            esc += bytes([0x7D, c ^ 0x20]) if c in b"#$}*" else bytes([c])
        self.raw(b"$" + esc + b"#%02x" % (sum(esc) & 0xff))

    def recv(self) -> bytes:
        while True:
            m = re.search(rb"\$([^#]*)#([0-9a-f]{2})", self.buf)
            if m:
                self.buf = self.buf[m.end():]
                if int(m.group(2), 16) != sum(m.group(1)) & 0xff:
                    raise ValueError("bad checksum from the stub")
                self.raw(b"+")
                return m.group(1)
            chunk = self.s.recv(4096)
            if not chunk:
                raise EOFError
            self.buf += chunk

    def ask(self, payload: bytes) -> bytes:
        self.send(payload)
        return self.recv()


def raw_check(lb, tests):
    """Ctrl-C stops a `c`; X writes binary data (escaped bytes and all) that
    m reads back; `monitor phys` reads physical memory; a register written
    with P reads back; qXfer serves the description in pieces."""
    import time
    machine = os.path.join(REPO, "machines/virt-a53.json")
    elf = os.path.join(tests, "arch/a64/build/t_hello.elf")
    if not os.path.exists(elf):
        return None, "skipped (no a64 t_hello)"
    # No --max-insns: the run below spins on a loop of its own, so only
    # Ctrl-C stops it.
    lbp = subprocess.Popen([lb, "emu", "--machine", machine, "--gdb", "127.0.0.1:0", elf],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    bad = []
    try:
        port = None
        for line in lbp.stderr:
            m = re.search(r"waiting for a connection on [\d.]+:(\d+)", line)
            if m:
                port = m.group(1)
                break
        r = Remote(port)
        sup = r.ask(b"qSupported:multiprocess+;swbreak+;hwbreak+;xmlRegisters=aarch64")
        for want in (b"qXfer:features:read+", b"ReverseStep+", b"ReverseContinue+", b"swbreak+"):
            if want not in sup:
                bad.append(f"qSupported lacks {want.decode()}")
        xml = b""
        while True:
            part = r.ask(b"qXfer:features:read:target.xml:%x,40" % len(xml))
            xml += part[1:]
            if part[:1] == b"l":
                break
        if b"org.gnu.gdb.aarch64.core" not in xml or b"org.gnu.gdb.aarch64.fpu" not in xml:
            bad.append("target.xml lacks the aarch64 features")
        # X: bytes that need escaping, into RAM below the stack.
        data = bytes([0x23, 0x24, 0x7D, 0x2A, 0x00, 0xFF, 0x03, 0x41])
        addr = 0x40090000
        if r.ask(b"X%x,%x:" % (addr, len(data)) + data) != b"OK":
            bad.append("X refused")
        if r.ask(b"m%x,%x" % (addr, len(data))) != data.hex().encode():
            bad.append("m does not read back what X wrote")
        # The MMU is off here: physical reads the same.
        r.ask(b"qRcmd," + b"phys on".hex().encode())
        while r.recv() != b"OK":
            pass
        if r.ask(b"m%x,4" % addr) != data[:4].hex().encode():
            bad.append("monitor phys: a physical read differs")
        r.ask(b"qRcmd," + b"phys off".hex().encode())
        while r.recv() != b"OK":
            pass
        # P then p: x5 (register 5) is 8 bytes, little-endian.
        if r.ask(b"P5=efbeadde00000000") != b"OK" or r.ask(b"p5") != b"efbeadde00000000":
            bad.append("P/p x5 does not round-trip")
        # Run free, then Ctrl-C: on a `b .` of its own (t_hello's end is a
        # WFE, which halts the core as QEMU's does since PLAN.md M31 EX-6, and
        # a core asleep for good stops the run).
        spin = 0x40090100
        if r.ask(b"M%x,4:00000014" % spin) != b"OK" or r.ask(b"P20=%s" % spin.to_bytes(8, "little").hex().encode()) != b"OK":
            bad.append("M/P of the spin loop refused")
        r.send(b"vCont;c")
        time.sleep(0.3)
        r.raw(b"\x03")
        stop = r.recv()
        if not stop.startswith(b"T02"):
            bad.append(f"Ctrl-C: {stop[:40]!r}, not T02")
        r.send(b"k")
    except (OSError, EOFError, ValueError) as e:
        bad.append(f"protocol: {e}")
    finally:
        try:
            lbp.wait(timeout=10)
        except subprocess.TimeoutExpired:
            lbp.kill()
            lbp.wait()
            bad.append("ladybug did not exit after k")
        lbp.stderr.close()
    return (False, "; ".join(bad)) if bad else (True, "ok (qXfer, X/m, monitor phys, P/p, Ctrl-C)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--tests", default=HERE, help="tests/firmware with its builds (default: this one)")
    ap.add_argument("--only", help="comma-separated arch names")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    if not shutil.which("gdb"):
        print("no gdb")
        return 77
    lb = os.path.abspath(a.ladybug)
    want = a.only.split(",") if a.only else None
    passed = failed = skipped = 0
    for name, machine, elf, arg, regs, extra in ARCHES:
        if want and name not in want:
            continue
        ok, msg = check_arch(lb, a.tests, name, machine, elf, arg, regs, extra, a.verbose)
        print(f"{name:<8} {msg}", flush=True)
        if ok is None:
            skipped += 1
        elif ok:
            passed += 1
        else:
            failed += 1
    if not want or "raw" in want:
        ok, msg = raw_check(lb, a.tests)
        print(f"{'raw':<8} {msg}", flush=True)
        if ok is None:
            skipped += 1
        elif ok:
            passed += 1
        else:
            failed += 1
    print(f"gdbstub: {passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
