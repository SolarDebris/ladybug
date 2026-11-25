#!/usr/bin/env python3
"""Instruction sweep: test every distinct Thumb-2 instruction found in real
firmware, one at a time, and report *every* one ladybug gets wrong, not just
the first.

    tests/firmware/sweep.py                  # harvest from test + corpus ELFs
    tests/firmware/sweep.py --per-form 3 --seed 7 -v
    tests/firmware/sweep.py --ladybug path/to/ladybug --keep DIR

How: encodings are harvested with capstone from the test ELFs and the
Cortex-M corpus, deduplicated by (mnemonic, operand shape), and each one is
wrapped in a snippet that first loads every register and NZCVQ from a table,
so a wrong result in one snippet cannot leak into the next:

    ldr   r0, =flags  ; msr apsr_nzcvq, r0
    ldr   r12, =regs_i ; ldm r12, {r0-r12}
    ldr   lr, =lr_i
    <instruction under test>
    nop

Two register profiles: random/edge values for data processing, and pointers
into a scratch RAM buffer for loads/stores (so they touch memory both sides
model identically). A final snippet reads the scratch buffer back so stores
are checked too. Branches, PC writes, IT, exceptions, system and coprocessor
instructions are left out.

The image is linked for machines/lm3s6965evb.json and run under ladybug and
the Unicorn oracle; traces are compared at each instruction under test. If
ladybug stops early (undefined instruction, unmapped access), that snippet is
recorded and the sweep is rebuilt without it and resumed.
"""
from __future__ import annotations

import argparse
import collections
import glob
import io
import json
import os
import random
import re
import subprocess
import sys
import tempfile

import capstone
from capstone import arm_const as C
from elftools.elf.elffile import ELFFile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import oracle_unicorn  # noqa: E402

SCRATCH = 0x2000A000          # 4 KiB scratch buffer, pre-filled with a pattern
STACK = 0x2000F000
TRACE_RE = re.compile(r"^pc=([0-9a-f]{8})((?: \w+=[0-9a-f]{8})+)")

EXCLUDE_MN = re.compile(
    r"^(b|bl|blx|bx|cbz|cbnz|tbb|tbh|it\w*|svc|bkpt|udf|wfi|wfe|sev|yield|cps\w*|"
    r"msr|mrs|ldc\w*|stc\w*|mcr\w*|mrc\w*|mcrr\w*|mrrc\w*|cdp\w*|v\w+|"
    r"hint|dbg|pld\w*|pli|nop|clrex|ldrex\w*|strex\w*)$")
COND_BRANCH = re.compile(r"^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$")
EDGE = [0, 1, 2, 0x1F, 0x20, 0x21, 0x7F, 0x80, 0xFF, 0x8000, 0xFFFF, 0x12345678,
        0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xDEADBEEF, 0xFFFFFFFE,
        0xFFFFFFFF, 0xA5A5A5A5]


def harvest(paths, per_form):
    """Return list of (bytes, mnemonic, op_str, uses_memory)."""
    forms = collections.defaultdict(list)
    seen = set()
    for path in paths:
        try:
            elf = ELFFile(open(path, "rb"))
        except Exception:
            continue
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD" or not (seg["p_flags"] & 1) or not seg["p_filesz"]:
                continue
            data, base = seg.data(), seg["p_vaddr"]
            md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
            md.detail = True
            md.skipdata = True
            for i in md.disasm(data, base):
                if i.id == 0 or i.mnemonic in (".byte", ".short", ".word"):
                    continue
                mn = i.mnemonic.split(".")[0]
                if EXCLUDE_MN.match(mn) or COND_BRANCH.match(mn):
                    continue
                try:
                    regs_read, regs_write = i.regs_access()
                except capstone.CsError:
                    continue
                if C.ARM_REG_PC in regs_write or "pc" in i.op_str.split(",")[0]:
                    continue
                if i.mnemonic.startswith(("pop", "ldm")) and "pc" in i.op_str:
                    continue
                # conditional instructions are only legal inside IT
                if i.cc not in (C.ARM_CC_AL, C.ARM_CC_INVALID):
                    continue
                if bytes(i.bytes) in seen:
                    continue
                seen.add(bytes(i.bytes))
                mem = any(op.type == C.ARM_OP_MEM for op in i.operands) or \
                    mn.startswith(("ldm", "stm", "push", "pop"))
                # operand shape: registers -> R, immediates -> #
                shape = re.sub(r"#-?(0x)?[0-9a-f]+", "#", i.op_str)
                shape = re.sub(r"\b(r\d+|sb|sl|fp|ip|lr|sp)\b", "R", shape)
                key = (i.mnemonic, shape)
                # index registers get small values so base + index stays in RAM
                idx = frozenset(REGNUM.get(i.reg_name(op.mem.index), -1)
                                for op in i.operands
                                if op.type == C.ARM_OP_MEM and op.mem.index)
                if len(forms[key]) < per_form:
                    forms[key].append((bytes(i.bytes), i.mnemonic, i.op_str, (mem, idx)))
    out = []
    for v in forms.values():
        out.extend(v)
    return out


REGNUM = {f"r{n}": n for n in range(13)}
REGNUM.update(sb=9, sl=10, fp=11, ip=12)


def gen_values(rng, memspec):
    mem, idx = memspec
    if mem:
        return [rng.randrange(0, 16) if n in idx else SCRATCH + 0x400 + 4 * rng.randrange(0, 64)
                for n in range(13)], SCRATCH + 0x800
    return [rng.choice(EDGE) if rng.random() < 0.5 else rng.getrandbits(32)
            for _ in range(13)], rng.getrandbits(32)


def build(snips, rng_seed, workdir):
    """Assemble and link the sweep image. Returns (elf, [(insn_addr, snippet)])."""
    rng = random.Random(rng_seed)
    asm = [".syntax unified", ".thumb", ".section .isr_vector,\"a\"", ".word 0x%08x" % (STACK + 0x800),
           ".word _start", ".rept 14", ".word hang", ".endr",
           ".text", ".thumb_func", ".global _start", "_start:"]
    data = [".data", ".align 2"]
    marks = []
    for k, (code, mn, ops, mem) in enumerate(snips):
        regs, lr = gen_values(rng, mem)
        if mem[1] and (C.ARM_REG_LR in () or "lr" in ops.split("[")[-1]):
            lr = rng.randrange(0, 16)   # lr used as an index register
        flags = rng.choice([0, 0xF8000000, 0x20000000, 0x60000000, 0x90000000, 0x10000000])
        data.append(f"regs_{k}: .word " + ", ".join(f"0x{v:08x}" for v in regs))
        asm += [f"s{k}:", f"ldr r0, =0x{flags:08x}", "msr apsr_nzcvq, r0",
                f"ldr sp, =0x{STACK:08x}", f"ldr r12, =regs_{k}", "ldm r12, {r0-r12}",
                f"ldr lr, =0x{lr:08x}", f"t{k}:"]
        if len(code) == 2:
            asm.append(".inst.n 0x%04x" % int.from_bytes(code, "little"))
        else:
            hw1 = int.from_bytes(code[0:2], "little")
            hw2 = int.from_bytes(code[2:4], "little")
            asm.append(".inst.w 0x%04x%04x" % (hw1, hw2))
        asm.append("nop")
        if k % 40 == 39:
            asm += [f"b.w lp{k}", ".ltorg", f"lp{k}:"]
    # read the scratch buffer back so stores are compared too
    asm += ["readback:", f"ldr r12, =0x{SCRATCH + 0x400:08x}"]
    for off in range(0, 0x500, 48):
        asm += [f"add r12, r12, #{48 if off else 0}", "ldm r12, {r0-r11}", "nop"]
    asm += ["wfi", ".thumb_func", "hang: b hang", ".ltorg"]
    # scratch: deterministic pattern, initialised by the loader (.data)
    data += [".section .scratch,\"aw\"", ".align 2"]
    pat = random.Random(1).getrandbits
    data += [".word " + ", ".join(f"0x{pat(32):08x}" for _ in range(16)) for _ in range(0x1000 // 64)]
    src = os.path.join(workdir, "sweep.S")
    with open(src, "w") as f:
        f.write("\n".join(asm + data) + "\n")
    ld = os.path.join(workdir, "sweep.ld")
    with open(ld, "w") as f:
        f.write(f"""MEMORY {{ FLASH (rx) : ORIGIN = 0, LENGTH = 256K
                   RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }}
SECTIONS {{
  .isr_vector : {{ KEEP(*(.isr_vector)) }} > FLASH
  .text : {{ *(.text*) }} > FLASH
  .data 0x20000000 : {{ *(.data*) }} > RAM
  .scratch 0x{SCRATCH:08x} : {{ *(.scratch) }} > RAM
}}
""")
    obj = os.path.join(workdir, "sweep.o")
    elf = os.path.join(workdir, "sweep.elf")
    r = subprocess.run(["clang", "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-c",
                        "-o", obj, src], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("assemble failed:\n" + r.stderr[-3000:])
    r = subprocess.run(["ld.lld", "-T", ld, "-o", elf, obj], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("link failed:\n" + r.stderr[-3000:])
    # map snippet index -> address of the instruction under test
    syms = {}
    for s in ELFFile(open(elf, "rb")).get_section_by_name(".symtab").iter_symbols():
        syms[s.name] = s["st_value"] & ~1
    return elf, {syms[f"t{k}"]: k for k in range(len(snips))}, syms


def read_trace(path):
    out = {}
    last = None
    with open(path, errors="replace") as f:
        for line in f:
            m = TRACE_RE.match(line)
            if m:
                pc = int(m.group(1), 16)
                out[pc] = line.strip()
                last = pc
            elif line.startswith("stop: "):
                out["stop"] = line.strip()[6:]
    out["last"] = last
    return out


def run_batch(a, snips, active, wd, stopped, oracle_skip, results):
    """Run one batch of snippets (indices into snips), resuming past any
    snippet ladybug stops on. Returns the scratch readback verdict."""
    rbres = None
    for rnd in range(a.max_rounds):
        cur = [snips[i] for i in active]
        elf, at, syms = build(cur, a.seed, wd)
        ltrace = os.path.join(wd, "ladybug.trace")
        with open(ltrace, "w") as f:
            subprocess.run([a.ladybug, "emu", "--machine", a.machine, "--trace",
                            "--max-insns", "2000000", elf], stdout=subprocess.DEVNULL, stderr=f,
                           timeout=600)
        otrace = os.path.join(wd, "oracle.trace")
        subprocess.run([sys.executable, os.path.join(HERE, "oracle_unicorn.py"), "--board",
                        "lm3s6965evb", "--max-insns", "2000000", "--trace-file", otrace, elf],
                       capture_output=True)
        lt, ot = read_trace(ltrace), read_trace(otrace)
        # oracle stops first? drop that snippet and retry
        ostop = ot.get("stop") or open(otrace).read()[-200:]
        progressed = False
        for addr, k in sorted(at.items()):
            gi = active[k]
            if addr not in ot:
                break
            if addr not in lt:
                break
            if gi in results:
                continue
            m = re.search(r"xpsr=([0-9a-f]{8})", lt[addr])
            if m and int(m.group(1), 16) & 0x1FF:
                # ladybug took an exception on this instruction (faults are
                # delivered since 170676f): not a wrong result but an
                # instruction it rejects. Record it and rebuild without it.
                break
            results[gi] = "ok" if lt[addr] == ot[addr] else (lt[addr], ot[addr])
            progressed = True
        rb = syms.get("readback")
        if rb is not None and "readback" not in results:
            lines_l = {pc: l for pc, l in lt.items() if isinstance(pc, int) and pc >= rb}
            lines_o = {pc: l for pc, l in ot.items() if isinstance(pc, int) and pc >= rb}
            if lines_o and len(lines_l) == len(lines_o):
                results["readback"] = "ok" if lines_l == lines_o else next(
                    (lines_l[pc], lines_o[pc]) for pc in sorted(lines_o) if lines_l.get(pc) != lines_o[pc])
        if rnd == 0 and not any(isinstance(p, int) and p in at for p in lt):
            raise SystemExit("ladybug reached no instruction under test: " + str(lt.get("stop")))
        # did anybody stop before the end?
        done = all(active[k] in results for k in at.values())
        if done:
            break
        # find the first snippet not reached by ladybug or oracle
        first_missing = next(k for addr, k in sorted(at.items()) if active[k] not in results)
        gi = active[first_missing]
        reason = lt.get("stop", "?")
        fa = sorted(at)[first_missing]
        if fa in lt:
            m = re.search(r"xpsr=([0-9a-f]{8})", lt[fa])
            if m and int(m.group(1), 16) & 0x1FF:
                reason = f"fault delivered (exception {int(m.group(1), 16) & 0x1FF})"
        if (sorted(at)[first_missing]) not in ot:
            oracle_skip.append(gi)
        else:
            stopped.append((gi, reason))
        active = [i for i in active if i != gi and i not in results]
        if not active:
            break
        if not progressed and a.verbose:
            print(f"round {rnd}: no progress; dropping snippet {gi}", flush=True)
    return results.pop("readback", None)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    ap.add_argument("--machine", default=os.path.join(ROOT, "machines", "lm3s6965evb.json"))
    ap.add_argument("--per-form", type=int, default=2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-rounds", type=int, default=60)
    ap.add_argument("--keep", help="work directory to keep")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("sources", nargs="*", help="ELFs to harvest (default: tests + corpus)")
    a = ap.parse_args(argv)

    srcs = a.sources or (sorted(glob.glob(os.path.join(HERE, "build", "lm3s6965evb", "*.elf"))) +
                         sorted(glob.glob(os.path.join(ROOT, "firmware", "images", "cortex-m", "*.elf"))))
    if not a.sources:
        cj = os.path.join(ROOT, "firmware", "corpus.json")
        if os.path.exists(cj):
            for e in json.load(open(cj))["images"]:
                p = os.path.join(ROOT, "firmware", e["image"])
                if os.path.exists(p) and e.get("arch") in ("armv7m", "armv6m"):
                    srcs.append(p)
    snips = harvest(srcs, a.per_form)
    print(f"harvested {len(snips)} instruction forms from {len(srcs)} images", flush=True)

    wd = a.keep or tempfile.mkdtemp(prefix="lb-sweep-")
    if not a.keep:   # a scratch dir of ours: remove it on exit
        import atexit, shutil
        atexit.register(shutil.rmtree, wd, True)
    os.makedirs(wd, exist_ok=True)
    stopped = []       # (snippet, reason) where ladybug stopped early
    oracle_skip = []   # snippets the oracle itself cannot run
    results = {}       # snippet index (into snips) -> "ok" | mismatch text
    readbacks = []
    BATCH = 300        # snippets per image: register tables must fit in RAM
    for b0 in range(0, len(snips), BATCH):
        rb = run_batch(a, snips, list(range(b0, min(b0 + BATCH, len(snips)))), wd,
                       stopped, oracle_skip, results)
        if rb is not None:
            readbacks.append(rb)
        print(f"batch {b0 // BATCH + 1}: {len(results)} compared so far", flush=True)
    rbres = next((r for r in readbacks if r != "ok"), "ok" if readbacks else None)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    bad = {k: v for k, v in results.items() if v != "ok"}
    print(f"\ncompared {len(results)} instructions: {len(results) - len(bad)} agree, "
          f"{len(bad)} differ; ladybug stopped on {len(stopped)}; oracle could not run {len(oracle_skip)}")
    by_mn = collections.defaultdict(list)
    for k, (lb, orc) in bad.items():
        code, mn, ops, mem = snips[k]
        fa = dict(re.findall(r"(\w+)=([0-9a-f]{8})", lb))
        fb = dict(re.findall(r"(\w+)=([0-9a-f]{8})", orc))
        diff = ", ".join(f"{r}: ladybug={fa.get(r)} oracle={fb[r]}" for r in fb if fa.get(r) != fb[r])
        by_mn[mn].append(f"{code.hex():<8} {mn} {ops:<28} {diff}")
    if rbres not in (None, "ok"):
        print("\n-- scratch memory differs after all stores ran (first differing readback):")
        print("  ladybug: " + rbres[0])
        print("  oracle : " + rbres[1])
    if by_mn:
        print("\n-- wrong results (encoding, instruction, differing registers)")
        for mn in sorted(by_mn):
            for line in by_mn[mn][: 3 if not a.verbose else 50]:
                print("  " + line)
    if stopped:
        print("\n-- ladybug stopped on (encoding, instruction, stop reason)")
        for k, reason in stopped:
            code, mn, ops, _ = snips[k]
            print(f"  {code.hex():<8} {mn} {ops:<28} {reason}")
    if oracle_skip and a.verbose:
        print("\n-- oracle could not run")
        for k in oracle_skip:
            code, mn, ops, _ = snips[k]
            print(f"  {code.hex():<8} {mn} {ops}")
    return 1 if bad or stopped else 0


if __name__ == "__main__":
    sys.exit(main())
