#!/usr/bin/env python3
"""Differential test harness: ladybug emu vs. oracles.

    tests/firmware/run.py                   # everything in the suite
    tests/firmware/run.py t_alu t_it        # by name (substring match)
    tests/firmware/run.py --suite tests     # only our ground-truth tests
    tests/firmware/run.py --suite corpus    # only firmware/ corpus images
    tests/firmware/run.py --oracle unicorn  # force an oracle
    tests/firmware/run.py --record          # re-record expected UART from QEMU
    tests/firmware/run.py -v                # show the diverging lines in full

For every image it runs

    ladybug emu --machine machines/<board>.json --trace --max-insns N <image>

and an oracle (QEMU with a per-instruction CPU log for boards QEMU models,
Unicorn otherwise), diffs the two traces line by line, reports the first
divergent instruction with both register sets and capstone disassembly, and
compares UART output against the recorded expectation.

Result classes:
    pass              traces agree and UART matches
    diverge           traces disagree (first divergence reported)
    uart-mismatch     traces agree as far as they go, UART output differs
    unsupported-insn  ladybug stopped on an undefined-instruction the oracle ran
    unmapped-access   ladybug stopped on an unmapped access the oracle did not
    crash             ladybug died (signal, panic, non-zero exit, no stop line)
    timeout           ladybug exceeded the wall-clock limit
    not-implemented   `ladybug emu` does not exist yet
    no-machine        the machine file this image needs is missing
    load-error        ladybug refused the image/machine before running
    exception-unverified / systick-unverified
                      traces agree up to an exception entry or a SysTick read,
                      which the Unicorn oracle cannot model (not a verdict)
    oracle-error      the oracle itself failed (not a ladybug verdict)

Exit status is 0 only if every attempted image passed.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import boards  # noqa: E402

LADYBUG = os.environ.get("LADYBUG", os.path.join(ROOT, "zig-out", "bin", "ladybug"))
MACHINES = os.path.join(ROOT, "machines")
CACHE = os.path.join(HERE, ".cache")
# Our tests are built for each of these boards (tests/firmware/build/<board>/).
TEST_BOARDS = ["lm3s6965evb", "mps2-an385", "stm32vldiscovery", "netduinoplus2"]
# Tests whose instruction trace cannot be compared: SysTick fires on QEMU's
# virtual clock, not after a fixed instruction count, so the interleaving of
# handler and thread code is emulator-specific. Their UART output is exact.
# Targets the Unicorn oracle cannot judge: p2im-cnc's vector table has an
# unaligned initial SP (0x2001ffff) and does `ldr sp,=0x2001ffff`; ladybug and
# QEMU force SP[1:0]=0 (RES0), Unicorn does not, so the run diverges from the
# first stacking. Not a ladybug bug.
ORACLE_LIMITED = {"p2im-cnc"}
UART_ONLY = set()
# Traced up to the first asynchronous exception, then UART only.
TRACE_SYNC = {"t_except"}
TRACE_RE = re.compile(
    r"^pc=([0-9a-f]{8})((?: (?:r\d+|sp|lr|xpsr)=[0-9a-f]{8})+)\s*$")
FIELD_RE = re.compile(r"(\w+)=([0-9a-f]{8})")


@dataclasses.dataclass
class Case:
    name: str
    image: str
    board: str                # boards.BOARDS key or Fuzzware config path
    machine: str | None       # path to ladybug machine json
    max_insns: int
    suite: str
    expect_uart: str | None = None   # path to expected UART text
    oracle: str | None = None        # force "qemu" / "unicorn"
    compare: str = "trace"           # "trace" or "uart" (UART + stop only)
    cpu: str | None = None           # core override for the oracle
    notes: str = ""


# ---------------------------------------------------------------- discovery

def discover(args) -> list[Case]:
    cases = []
    if args.suite in ("all", "tests"):
        bdir = os.path.join(HERE, "build")
        if not os.path.isdir(bdir):
            subprocess.run(["make", "-s", "-C", HERE], check=False)
        for board in TEST_BOARDS:
            d = os.path.join(bdir, board)
            for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                if not f.endswith(".elf"):
                    continue
                n = f[:-4]
                b = boards.BOARDS[board]
                cases.append(Case(
                    f"{n}@{board}", os.path.join(d, f), board,
                    machine_path(b.ladybug_machine), args.max_insns or 2_000_000, "tests",
                    expect_uart=os.path.join(HERE, "expected", board, n + ".uart"),
                    compare=("uart" if n in UART_ONLY else
                             "trace-sync" if n in TRACE_SYNC else "trace"),
                    notes=("uart-only: exception timing" if n in UART_ONLY else
                           "trace to first IRQ" if n in TRACE_SYNC else "")))
    if args.suite in ("all", "corpus"):
        cj = os.path.join(ROOT, "firmware", "corpus.json")
        if os.path.exists(cj):
            with open(cj) as f:
                corpus = json.load(f)
            for e in corpus["images"]:
                # m10f/product entries are catalogue + fuzz-scoreboard, driven
                # by their own scripts, not the differential harness.
                if e.get("group") in ("m10f", "product"):
                    continue
                if e.get("arch", "armv7m") not in ("armv7m", "armv6m", "armv7em"):
                    continue
                img = os.path.join(ROOT, "firmware", e["image"])
                board = e["board"]
                if board.endswith(".yml"):
                    board = os.path.join(ROOT, "firmware", board)
                cpu = ARCH_CPU.get(e.get("arch", "armv7m"), "cortex-m3")
                mach = e.get("machine")
                if mach == "auto":
                    mach = gen_machine(e["name"], board, cpu, img)
                cases.append(Case(
                    e["name"], img, board,
                    machine_path(mach) if mach else None,
                    args.max_insns or e.get("max_insns", 200_000), "corpus", cpu=cpu,
                    expect_uart=(os.path.join(ROOT, "firmware", e["expect_uart"])
                                 if e.get("expect_uart") else None),
                    oracle=e.get("oracle"), compare=e.get("compare", "trace"),
                    notes=e.get("note") or f'{e.get("vendor", "")} {e.get("soc", "")}'.strip()))
    if args.names:
        cases = [c for c in cases if any(n in c.name for n in args.names)]
    return cases


ARCH_CPU = {"armv6m": "cortex-m0", "armv7m": "cortex-m3", "armv7em": "cortex-m4"}


def gen_machine(name, board, cpu, image=None):
    """Write a ladybug machine file for a corpus board (memory only, every
    peripheral left to the `log` policy: reads 0, writes dropped), matching
    what the Unicorn oracle does with the same board. Returns its path."""
    try:
        b = boards.get(board)
    except (KeyError, FileNotFoundError):
        return None
    by_name = {r.name: r for r in b.regions}
    # Start from the board's regions, then grow them to cover every ELF
    # segment (Fuzzware configs only describe what the .bin needed, so .bss or
    # a second RAM bank can fall outside).
    spans = []
    for r in b.regions:
        if r.kind in ("mmio", "alias"):
            continue
        kind = "rom" if r.base <= b.vtor < r.base + r.size else "ram"
        spans.append([r.base, r.base + r.size, r.name, kind])
    if image and os.path.exists(image) and open(image, "rb").read(4) == b"\x7fELF":
        from elftools.elf.elffile import ELFFile
        for i, seg in enumerate(ELFFile(open(image, "rb")).iter_segments()):
            if seg["p_type"] != "PT_LOAD" or not seg["p_memsz"]:
                continue
            for addr in {seg["p_paddr"], seg["p_vaddr"]}:
                lo = addr & ~0xFFF
                hi = (addr + seg["p_memsz"] + 0xFFF) & ~0xFFF
                spans.append([lo, hi, f"seg{i}", "ram"])
    spans.sort()
    merged = []
    for lo, hi, n, k in spans:
        if merged and lo <= merged[-1][1]:
            m = merged[-1]
            m[1] = max(m[1], hi)
            if k == "rom":
                m[3] = "rom"
            if m[2].startswith("seg") and not n.startswith("seg"):
                m[2] = n
        else:
            merged.append([lo, hi, n, k])
    mem = [{"name": n, "kind": k, "base": f"0x{lo:08x}", "size": f"0x{hi - lo:x}"}
           for lo, hi, n, k in merged]
    for r in b.regions:
        if r.kind == "alias":
            mem.append({"name": r.name, "kind": "alias", "base": f"0x{r.base:08x}",
                        "size": f"0x{r.size:x}", "target": f"0x{by_name[r.target].base:08x}"})
    rom = next((m["name"] for m in mem if m["kind"] == "rom"), None)
    m = {"name": name, "description": f"generated by tests/firmware/run.py from {board}",
         "arch": "armv7m", "cpu": cpu, "memory": mem, "vector_table": f"0x{b.vtor:08x}",
         "peripherals": [], "unmapped": "log"}
    if rom:
        m["flash"] = rom
    d = os.path.join(CACHE, "machines")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, name + ".json")
    # Written by rename: run-c and run-lua generate the same files side by
    # side under the gate, and a reader must never see one half-written.
    fd, tmp = tempfile.mkstemp(dir=d, prefix=f".{name}-")
    with os.fdopen(fd, "w") as f:
        json.dump(m, f, indent=2)
    os.replace(tmp, path)
    return path


LUA = False   # --lua: use the -lua.json twin of a machine file where one exists


def machine_path(name):
    if not name:
        return None
    if name.endswith(".json"):
        p = os.path.join(ROOT, name) if not os.path.isabs(name) else name
    else:
        p = os.path.join(MACHINES, name + ".json")
    if LUA and not p.endswith("-lua.json") and os.path.exists(p[:-5] + "-lua.json"):
        p = p[:-5] + "-lua.json"
    return p


# ------------------------------------------------------------------ ladybug

def ladybug_has_emu() -> tuple[bool, str]:
    if not os.path.exists(LADYBUG):
        return False, f"{LADYBUG} not built (run `zig build`)"
    p = subprocess.run([LADYBUG, "emu"], capture_output=True, text=True, timeout=10)
    text = p.stdout + p.stderr
    if "unknown command" in text.lower():
        return False, "`ladybug emu` not recognised: " + text.strip().splitlines()[0]
    return True, ""


def run_ladybug(case: Case, workdir: str, timeout: float):
    trace = os.path.join(workdir, "ladybug.trace")
    cmd = [LADYBUG, "emu", "--machine", case.machine] + \
        (["--trace"] if case.compare != "uart" else []) + \
        ["--max-insns", str(case.max_insns), case.image]
    t0 = time.time()
    with open(trace, "w") as ferr:
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=ferr, timeout=timeout)
            rc, out, to = p.returncode, p.stdout.decode("latin-1"), False
        except subprocess.TimeoutExpired as e:
            rc, out, to = None, (e.stdout or b"").decode("latin-1"), True
    return dict(cmd=cmd, rc=rc, uart=out, trace=trace, timeout=to, secs=time.time() - t0)


# ------------------------------------------------------------------ oracles

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()[:16]


def run_oracle(case: Case, kind: str, workdir: str):
    """Returns dict(trace=path, uart=str, stop=str) in pc-mode insn; cached."""
    key = f"{case.name}-{kind}-{sha(case.image)}-{case.max_insns}"
    cdir = os.path.join(CACHE, key)
    meta = os.path.join(cdir, "meta.json")
    if os.path.exists(meta):
        with open(meta) as f:
            return json.load(f)
    # The oracle runs in a private directory that is renamed to `cdir` once
    # it has succeeded, so two runs filling the same entry at once (run-c and
    # run-lua under the gate) never write one trace together, and an entry
    # that exists is complete. A failed run is left in `workdir`.
    os.makedirs(CACHE, exist_ok=True)
    tdir = tempfile.mkdtemp(dir=CACHE, prefix=f".{key}-")
    trace = os.path.join(tdir, "oracle.trace")
    if kind == "qemu":
        b = boards.get(case.board)
        cmd = [sys.executable, os.path.join(HERE, "oracle_qemu.py"), "--machine", b.qemu_machine,
               "--trace-file", trace, "--max-insns", str(case.max_insns),
               "--workdir", os.path.join(tdir, "qemu"), case.image]
    else:
        cmd = [sys.executable, os.path.join(HERE, "oracle_unicorn.py"), "--board", case.board,
               "--trace-file", trace, "--max-insns", str(case.max_insns), case.image]
        if case.cpu:
            cmd[2:2] = ["--cpu", case.cpu]
    p = subprocess.run(cmd, capture_output=True, timeout=900)
    err = p.stderr.decode("latin-1").strip().splitlines()
    stop = next((l[6:] for l in reversed(err) if l.startswith("stop: ")), "unknown")
    res = dict(trace=trace, uart=p.stdout.decode("latin-1"), stop=stop, rc=p.returncode,
               stderr="\n".join(err[-5:]), cmd=cmd)
    if p.returncode != 0:
        failed = os.path.join(workdir, f"oracle-{kind}")
        shutil.rmtree(failed, ignore_errors=True)
        shutil.move(tdir, failed)
        return json.loads(json.dumps(res).replace(tdir, failed))
    res = json.loads(json.dumps(res).replace(tdir, cdir))
    with open(os.path.join(tdir, "meta.json"), "w") as f:
        json.dump(res, f)
    if os.path.isdir(cdir) and not os.path.exists(meta):
        shutil.rmtree(cdir, ignore_errors=True)     # a failed run's, from before this scheme
    try:
        os.rename(tdir, cdir)
    except OSError:                 # filled meanwhile by another run: use that
        shutil.rmtree(tdir, ignore_errors=True)
        if not os.path.exists(meta):
            raise
        with open(meta) as f:
            return json.load(f)
    return res


def pick_oracle(case: Case, forced: str | None) -> str:
    if forced:
        return forced
    if case.oracle:
        return case.oracle
    try:
        b = boards.get(case.board)
    except KeyError:
        return "unicorn"
    return "qemu" if b.qemu_machine else "unicorn"


# ---------------------------------------------------------------- diffing

def parse_trace_file(path):
    """Yield (pc, {reg: val}) for trace lines; collect other lines."""
    other = []
    lines = []
    with open(path, errors="replace") as f:
        for line in f:
            m = TRACE_RE.match(line.rstrip("\n"))
            if m:
                lines.append(line.rstrip("\n"))
            else:
                other.append(line.rstrip("\n"))
    return lines, other


def fields(line):
    return dict(FIELD_RE.findall(line))


def to_next_mode(lines):
    """insn-mode -> next-mode: line i takes line i+1's pc."""
    out = []
    for i in range(len(lines) - 1):
        nxt = lines[i + 1][3:11]
        out.append("pc=" + nxt + lines[i][11:])
    return out


def load_image_bytes(path, aliases=()):
    """Return a function addr -> bytes (for disassembly). `aliases` is
    [(base, size, target)] from the board, e.g. STM32 flash seen at 0."""
    with open(path, "rb") as f:
        data = f.read()
    chunks = []
    if data[:4] == b"\x7fELF":
        import io
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(data))
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                d = seg.data()
                chunks.append((seg["p_vaddr"], d))
                if seg["p_paddr"] != seg["p_vaddr"]:
                    chunks.append((seg["p_paddr"], d))
    else:
        chunks.append((0, data))

    def read(addr, n):
        for base, d in chunks:
            if base <= addr < base + len(d):
                return d[addr - base: addr - base + n]
        for base, size, target in aliases:
            if base <= addr < base + size:
                return read(addr - base + target, n)
        return b""
    return read


def board_aliases(board):
    try:
        b = boards.get(board)
    except Exception:
        return []
    by = {r.name: r for r in b.regions}
    return [(r.base, r.size, by[r.target].base) for r in b.regions if r.kind == "alias"]


def load_address(read, pc, regs):
    """Effective address of a simple load at pc, given the registers before it."""
    try:
        import capstone
        from capstone import arm_const as C
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
        md.detail = True
        i = next(md.disasm(read(pc, 4), pc), None)
        if i is None or not i.mnemonic.startswith("ldr"):
            return None
        mem = next((op.mem for op in i.operands if op.type == C.ARM_OP_MEM), None)
        if mem is None:
            return None
        name = lambda r: i.reg_name(r).replace("sb", "r9").replace("sl", "r10") \
            .replace("fp", "r11").replace("ip", "r12")
        base = int(regs.get(name(mem.base), "0"), 16) if mem.base else 0
        idx = int(regs.get(name(mem.index), "0"), 16) if mem.index else 0
        return (base + idx + mem.disp) & 0xFFFFFFFF
    except Exception:
        return None


def disasm(read, pc, count=1):
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    except Exception as e:  # pragma: no cover
        return [f"(capstone unavailable: {e})"]
    code = read(pc, 4 * count + 4)
    out = []
    for i in md.disasm(code, pc):
        out.append(f"{i.address:08x}: {i.bytes.hex():<8} {i.mnemonic} {i.op_str}")
        if len(out) >= count:
            break
    return out or [f"{pc:08x}: (no bytes in image at this address)"]


def first_divergence(lb, orc):
    n = min(len(lb), len(orc))
    for i in range(n):
        if lb[i] != orc[i]:
            return i
    return None if len(lb) == len(orc) else n


def describe_divergence(i, lb, orc, read, pc_mode, orc_insn):
    out = []
    a = lb[i] if i < len(lb) else None
    b = orc[i] if i < len(orc) else None
    # the instruction that retired at line i, in insn-mode terms
    insn_pc = int(orc_insn[i][3:11], 16) if i < len(orc_insn) else (
        int(b[3:11], 16) if b else None)
    out.append(f"first divergence at retired instruction #{i + 1}")
    if insn_pc is not None:
        prev = []
        for j in range(max(0, i - 3), i):
            if j < len(orc_insn):
                prev.append(disasm(read, int(orc_insn[j][3:11], 16))[0])
        for p in prev:
            out.append("      " + p)
        out.append("  >>> " + disasm(read, insn_pc)[0])
    if a is None or b is None:
        out.append(f"  ladybug trace has {len(lb)} lines, oracle {len(orc)}")
        if a is None and b is not None:
            out.append(f"  oracle continues : {b}")
        if b is None and a is not None:
            out.append(f"  ladybug continues: {a}")
        return out
    fa, fb = fields(a), fields(b)
    diffs = [k for k in fb if fa.get(k) != fb[k]]
    out.append("  differs in: " + ", ".join(f"{k} ladybug={fa.get(k)} oracle={fb[k]}" for k in diffs))
    out.append(f"  ladybug: {a}")
    out.append(f"  oracle : {b}")
    if i > 0:
        out.append(f"  (previous, agreed): {lb[i - 1]}")
    return out


# ---------------------------------------------------------------- one case

def classify(case, lb, orc_res, verbose):
    lb_lines, lb_other = parse_trace_file(lb["trace"])
    stop = next((l[6:] for l in reversed(lb_other) if l.startswith("stop: ")), None)
    detail = []
    if lb["timeout"]:
        return "timeout", [f"no exit within the wall-clock limit ({len(lb_lines)} lines traced)"], stop
    if any("not wired up" in l or "not yet built" in l or "not implemented" in l.lower()
           for l in lb_other[-3:]):
        return "not-implemented", lb_other[-3:], stop
    panic = [l for l in lb_other if "panic" in l.lower() or "segmentation" in l.lower()]
    if lb["rc"] is not None and lb["rc"] < 0:
        return "crash", [f"killed by signal {-lb['rc']}"] + lb_other[-6:], stop
    if stop is None and not lb_lines and lb_other and lb_other[-1].startswith("ladybug:"):
        return "load-error", lb_other[-3:], stop
    if panic or stop is None:
        return "crash", [f"exit code {lb['rc']}, no `stop:` line"] + lb_other[-8:], stop
    if lb["rc"] not in (0, None) and not stop:
        return "crash", [f"exit code {lb['rc']}"] + lb_other[-8:], stop

    if case.compare == "uart":
        detail.append(f"uart-only comparison; ladybug stop: {stop}; {len(lb_lines)} lines traced")
        if stop.startswith("undefined-instruction"):
            return "unsupported-insn", detail, stop
        if stop.startswith("unmapped"):
            return "unmapped-access", detail, stop
        exp = open(case.expect_uart, encoding="latin-1", newline="").read() if case.expect_uart and \
            os.path.exists(case.expect_uart) else (orc_res or {}).get("uart", "")
        if lb["uart"] != exp:
            return "uart-mismatch", detail + uart_diff(exp, lb["uart"]), stop
        return "pass", detail, stop

    if orc_res is None or orc_res.get("rc", 0) != 0:
        return "oracle-error", [str(orc_res and orc_res.get("stderr"))], stop

    orc_insn, _ = parse_trace_file(orc_res["trace"])
    # pc-mode auto-detect: does ladybug's first line name the entry point?
    pc_mode = "insn"
    if lb_lines and orc_insn and lb_lines[0][3:11] != orc_insn[0][3:11]:
        if len(orc_insn) > 1 and lb_lines[0][3:11] == orc_insn[1][3:11]:
            pc_mode = "next"
    orc = orc_insn if pc_mode == "insn" else to_next_mode(orc_insn)

    read = load_image_bytes(case.image, board_aliases(case.board))
    cut_note = None
    if case.compare == "trace-sync":
        # Compare every instruction up to the first *asynchronous* exception
        # (PendSV, SysTick or an external IRQ) in the QEMU trace. Synchronous
        # ones (SVC, faults) are deterministic and are checked; interrupt
        # timing depends on each emulator's clock, and when a pended PendSV
        # is taken is implementation-defined (QEMU: right after the store to
        # ICSR; ladybug: at the end of the block).
        k = next((j for j, l in enumerate(orc)
                  if (int(fields(l)["xpsr"], 16) & 0x1FF) >= 14 and
                  (j == 0 or (int(fields(orc[j - 1])["xpsr"], 16) & 0x1FF) !=
                   (int(fields(l)["xpsr"], 16) & 0x1FF))), None)
        if k is not None:
            cut_note = (f"compared up to instruction #{k} (QEMU takes exception "
                        f"{int(fields(orc[k])['xpsr'], 16) & 0x1FF} there)")
            orc, orc_insn, lb_lines = orc[:k], orc_insn[:k], lb_lines[:k]
    i = first_divergence(lb_lines, orc)
    ends_ok = False
    if cut_note and i is not None and i >= len(orc):
        ends_ok = True
    elif i is not None and i >= min(len(lb_lines), len(orc)):
        # one side is a prefix of the other. Acceptable when both stopped at
        # the same place for the same reason, give or take the final WFI line.
        short = abs(len(lb_lines) - len(orc))
        ostop = orc_res["stop"]
        if short <= 1 and (stop.split()[0] == ostop.split()[0] or
                           (ostop == "done-marker" and stop.startswith("wfi"))):
            ends_ok = True
        if stop.startswith("max-insns") and len(lb_lines) < len(orc):
            ends_ok = False
        # ladybug slept in WFI for good; QEMU sometimes wakes from WFI and
        # keeps cycling through the same `wfi; b .` loop. Nothing new runs.
        if not ends_ok and stop.startswith("wfi") and len(orc) > len(lb_lines) and lb_lines:
            wfi_pc = int(lb_lines[-1][3:11], 16)
            tail = {int(l[3:11], 16) for l in orc[len(lb_lines):]}
            if tail <= {wfi_pc, wfi_pc + 2}:
                ends_ok = True
    if i is None or ends_ok:
        detail.append(f"{len(lb_lines)} instructions agree (pc-mode {pc_mode}); "
                      f"ladybug stop: {stop}; oracle stop: {orc_res['stop']}")
        if cut_note:
            detail.append(cut_note + "; UART compared in full")
        if case.expect_uart:
            if os.path.exists(case.expect_uart):
                exp = open(case.expect_uart, encoding="latin-1", newline="").read()
                if lb["uart"] != exp:
                    return "uart-mismatch", detail + uart_diff(exp, lb["uart"]), stop
            else:
                detail.append(f"(no expected UART recorded at {case.expect_uart}; run --record)")
        return "pass", detail, stop

    desc = describe_divergence(i, lb_lines, orc, read, pc_mode, orc_insn)
    desc.append(f"  ladybug stop: {stop}; oracle stop: {orc_res['stop']}")
    if case.name.split("@")[0] in ORACLE_LIMITED:
        desc.append("  known oracle limitation (unaligned SP in Unicorn); not a ladybug bug")
        return "oracle-limited", desc, stop
    if i >= len(lb_lines):
        if stop.startswith("undefined-instruction") or stop.startswith("unsupported"):
            return "unsupported-insn", desc, stop
        if stop.startswith("unmapped"):
            return "unmapped-access", desc, stop
    kind = pick_oracle(case, None)
    if kind == "unicorn" and i < len(lb_lines) and i < len(orc):
        fa, fb = fields(lb_lines[i]), fields(orc[i])
        ipsr_l, ipsr_o = int(fa["xpsr"], 16) & 0x1FF, int(fb["xpsr"], 16) & 0x1FF
        if ipsr_l != ipsr_o:
            desc.append(f"  ladybug entered exception {ipsr_l} (lr={fa['lr']}); the Unicorn "
                        "oracle has no exception model, so nothing past here is checked")
            return "exception-unverified", desc, stop
        prev = fields(orc[i - 1]) if i else {}
        ea = load_address(read, int(orc_insn[i][3:11], 16), prev)
        if ea is not None and 0xE000E010 <= ea < 0xE000E020:
            desc.append(f"  load from SysTick (0x{ea:08x}): a live counter in ladybug, a plain "
                        "register in the Unicorn oracle, so values cannot be compared")
            return "systick-unverified", desc, stop
    if case.suite == "corpus" and kind == "unicorn":
        # Unicorn skips the code hook for some instructions inside IT blocks;
        # flag when the oracle's line is inside one.
        if i < len(orc_insn):
            xpsr = int(fields(orc_insn[i - 1] if i else orc_insn[i]).get("xpsr", "0"), 16)
            if xpsr & 0x0600fc00:
                desc.append("  note: oracle is Unicorn and this is inside an IT block, where "
                            "Unicorn is known to drop trace lines; confirm with QEMU")
    return "diverge", desc, stop


def uart_diff(exp, got):
    import difflib
    d = list(difflib.unified_diff(exp.splitlines(), got.splitlines(), "expected", "ladybug",
                                  lineterm="", n=1))
    return ["UART differs:"] + ["  " + l for l in d[:20]]


# -------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="*")
    ap.add_argument("--suite", choices=["all", "tests", "corpus"], default="all")
    ap.add_argument("--oracle", choices=["qemu", "unicorn"])
    ap.add_argument("--max-insns", type=int)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--record", action="store_true",
                    help="record expected UART from QEMU for the tests suite and exit")
    ap.add_argument("--no-build", action="store_true", help="do not run `zig build` first")
    ap.add_argument("--ladybug", help="ladybug binary (default zig-out/bin/ladybug, or $LADYBUG)")
    ap.add_argument("--machines-dir", help="where machine JSON files live (default machines/)")
    ap.add_argument("--lua", action="store_true",
                    help="run each machine's Lua-plugin twin (<name>-lua.json) where one exists")
    ap.add_argument("--work", help="where each case's ladybug trace goes (default .cache/work;"
                                   " give two runs side by side different ones)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    global LADYBUG, MACHINES, LUA
    LUA = a.lua
    if a.ladybug:
        LADYBUG = os.path.abspath(a.ladybug)
        a.no_build = True
    if a.machines_dir:
        MACHINES = os.path.abspath(a.machines_dir)

    if a.record:
        return record(a)

    if not a.no_build and os.path.exists(os.path.join(ROOT, "build.zig")):
        b = subprocess.run(["zig", "build"], cwd=ROOT, capture_output=True, text=True)
        if b.returncode != 0:
            print("zig build failed:\n" + b.stderr[-2000:])
            return 1

    cases = discover(a)
    have_emu, why = ladybug_has_emu()
    results = []
    work = os.path.abspath(a.work) if a.work else os.path.join(CACHE, "work")
    os.makedirs(work, exist_ok=True)
    for c in cases:
        wd = os.path.join(work, c.name)
        shutil.rmtree(wd, ignore_errors=True)
        os.makedirs(wd)
        if not os.path.exists(c.image):
            results.append((c, "missing-image", [f"{c.image} (run firmware/fetch.sh)"], None))
            continue
        if not have_emu:
            results.append((c, "not-implemented", [why], None))
            continue
        if not c.machine or not os.path.exists(c.machine):
            results.append((c, "no-machine", [f"needs {c.machine or '(no machine named)'}"], None))
            continue
        kind = pick_oracle(c, a.oracle)
        orc = run_oracle(c, kind, wd) if c.compare != "uart" else None
        lb = run_ladybug(c, wd, a.timeout)
        verdict, detail, stop = classify(c, lb, orc, a.verbose)
        detail.insert(0, "repro: " + " ".join(lb["cmd"]) + f"   [oracle: {kind}]")
        results.append((c, verdict, detail, stop))
        print(f"{c.name:<28} {verdict}", flush=True)

    print()
    print(f"{'image':<28} {'suite':<7} {'result':<20} {'ladybug stop':<32} notes")
    print("-" * 100)
    for c, v, d, stop in results:
        print(f"{c.name:<28} {c.suite:<7} {v:<20} {str(stop or '-')[:32]:<32} {c.notes[:40]}")
    print()
    for c, v, d, stop in results:
        if v != "pass" and (a.verbose or v not in ("not-implemented", "no-machine", "missing-image")):
            print(f"== {c.name}: {v}")
            for line in d:
                print("   " + line)
    counts = {}
    for _, v, _, _ in results:
        counts[v] = counts.get(v, 0) + 1
    print("summary: " + ", ".join(f"{k}={n}" for k, n in sorted(counts.items())))
    if not have_emu:
        print(f"note: {why}")
    return 0 if all(v == "pass" for _, v, _, _ in results) else 1


def record(a):
    a.suite = "tests"
    cases = discover(a)
    for c in cases:
        os.makedirs(os.path.dirname(c.expect_uart), exist_ok=True)
        b = boards.get(c.board)
        p = subprocess.run([sys.executable, os.path.join(HERE, "oracle_qemu.py"),
                            "--machine", b.qemu_machine, c.image],
                           capture_output=True, timeout=120)
        out = p.stdout.decode("latin-1")
        with open(c.expect_uart, "w") as f:
            f.write(out)
        last = out.strip().splitlines()[-1] if out.strip() else "(no output)"
        print(f"{c.name:<16} {last}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
