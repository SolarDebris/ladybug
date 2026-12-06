"""`ladybug bdiff`: run two versions of a firmware on the same input and
report where their behaviour parts (PLAN.md M28 PK-3), as one JSON object
(`ladybug.bdiff/1`, docs/json.md; docs/bdiff.md is the user's guide).

    ladybug bdiff -M board.json v1.elf v2.elf --console-in input.txt
    ladybug bdiff -M plc.json old.bin new.bin --input packet.bin --align identify
    ladybug bdiff -M a.json --machine-b b.json old.elf new.elf --text

Both versions run under ladybug (`emu --trace-out`, the console on
stdout) with the same console input (`--console-in`) and fuzz-stream
input (`--input`). Each gets a function table -- its ELF symbols, else
`ladybug identify`'s names for a stripped image, or `--names-a/-b` (an
identify or triage --json file, as `emu --names` takes) -- and its run
becomes a sequence of segments: maximal runs of instructions in one
function, with each instruction's offset from the function's start.
Code no table entry covers is keyed by the function before it
(`after:NAME`), so a stripped image patched in place still lines up.
Functions are matched by name, never by address: a rebuilt version has
everything moved.

Reported:
  control_flow  the first segment where the versions part: a different
                function next ("call": one calls or returns where the
                other does not), or the same function on a different path
                inside it ("path": the offset where it branched
                differently -- compared only where both versions' copies
                have the same instruction boundaries, else the function's
                code changed and only what it calls is compared); then
                per function, the calls and instructions that differ, and
                the functions only one version ran
  device        the device accesses (function, read/write, address, size,
                value) in order: the first that differs, and the ones only
                one version made, by function
  output        the console: the first byte that differs, both excerpts,
                and a line diff
  static        functions only one table has, and ones whose size changed

Exit status: 0 the versions behave the same on this input, 1 they
diverge, 2 a bad command line, 3 a version could not be run (`error`
says why) -- as `ladybug diff`, whose trace reader and runner
conventions this reuses (diff.py).
"""

from __future__ import annotations

import argparse
import bisect
import collections
import difflib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

from .diff import DiffError, ladybug_binary, read_trace

SCHEMA = "ladybug.bdiff/1"
EXIT_SAME, EXIT_DIVERGED, EXIT_USAGE, EXIT_SETUP = 0, 1, 2, 3
ALIGN = ("auto", "symbols", "identify")


def hx(v: int) -> str:
    return f"0x{v:08x}"


# -- function tables -----------------------------------------------------------


class Functions:
    """One version's functions: (start, end, name), sorted, non-empty."""

    def __init__(self, entries, source: str):
        best: dict[int, tuple[int, str]] = {}
        for start, size, name in entries:
            if not name:
                continue
            start &= ~1  # a Thumb function's symbol has the low bit set
            # Aliases (one start, several names) resolve the same way on
            # both versions: the longest extent, then the first name.
            cur = best.get(start)
            if cur is None or size > cur[0] or (size == cur[0] and name < cur[1]):
                best[start] = (size, name)
        starts = sorted(best)
        self.entries: list[tuple[int, int, str]] = []
        for i, s in enumerate(starts):
            size, name = best[s]
            nxt = starts[i + 1] if i + 1 < len(starts) else None
            # A name with no size (triage's functions) runs to the next one.
            end = s + size if size else (nxt if nxt is not None else s + 1)
            self.entries.append((s, end, name))
        self.starts = [e[0] for e in self.entries]
        self.by_name = {e[2]: e for e in self.entries}
        self.source = source
        self._cache: dict[int, tuple[str, int]] = {}

    def __len__(self):
        return len(self.entries)

    def locate(self, pc: int) -> tuple[str, int]:
        """(key, offset): the function `pc` is in and how far into it; for
        code no entry covers, `after:NAME` (the entry before it) and the
        offset from that entry's end."""
        hit = self._cache.get(pc)
        if hit is not None:
            return hit
        i = bisect.bisect_right(self.starts, pc) - 1
        if i < 0:
            r = ("<unnamed>", pc)
        else:
            s, e, name = self.entries[i]
            r = (name, pc - s) if pc < e else ("after:" + name, pc - e)
        self._cache[pc] = r
        return r

    def symbol(self, pc: int) -> str:
        key, off = self.locate(pc)
        return key if off == 0 else f"{key}+0x{off:x}"


def _symbols(machine) -> list[tuple[int, int, str]]:
    def num(v):
        return int(v, 0) if isinstance(v, str) else int(v)
    return [(num(s["addr"]), num(s.get("size") or 0), s["name"]) for s in machine.symbols()
            if s.get("name") and num(s.get("size") or 0)]


def run_identify(lb: str, image: str, timeout: float) -> list[tuple[int, int, str]]:
    try:
        r = subprocess.run([lb, "identify", image, "--json"], stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        raise DiffError(f"identify took more than {timeout:g} s on {image}") from None
    try:
        obj = json.loads(r.stdout.decode("utf-8", "replace"))
    except ValueError:
        raise DiffError(f"identify failed on {image}: " + r.stderr.decode("latin-1").strip()[-300:]) from None
    if obj.get("error"):
        raise DiffError(f"identify: {obj['error']}")
    return names_from_obj(obj)


def names_from_obj(obj: dict) -> list[tuple[int, int, str]]:
    """identify's or triage's --json, read as `emu --names` reads it
    (src/analysis/identify.zig namesFromJson)."""
    sch = str(obj.get("schema", ""))
    if not (sch.startswith("ladybug.identify/") or sch.startswith("ladybug.triage/")):
        raise DiffError("a names file is identify's or triage's --json output")
    lists = [obj.get("functions")]
    if isinstance(obj.get("identify"), dict):
        lists[0] = obj["identify"].get("functions")
    if isinstance(obj.get("device_map"), dict):
        lists.append(obj["device_map"].get("functions"))
    out = []
    for l in lists:
        for f in l or ():
            if isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("address"), str):
                try:
                    a = int(f["address"], 0)
                except ValueError:
                    continue
                size = f.get("size") if isinstance(f.get("size"), int) and f["size"] > 0 else 0
                out.append((a, size, f["name"]))
    return out


def open_machine(machine: str, image: str, plugins=()):
    """The image loaded through the bindings (symbols, disassembly), or
    None where the library cannot load it."""
    try:
        from . import Machine

        return Machine(machine, image, plugins=list(plugins))
    except Exception:  # noqa: BLE001 - symbols and shapes are optional
        return None


def function_table(align: str, *, lb: str, image: str, m, names: str | None, timeout: float) -> Functions:
    if names:
        with open(names, encoding="utf-8") as f:
            return Functions(names_from_obj(json.load(f)), f"names:{names}")
    syms = _symbols(m) if m is not None and align in ("auto", "symbols") else []
    if align == "symbols" or (align == "auto" and syms):
        if not syms:
            raise DiffError(f"{image} has no function symbols (try --align identify)")
        return Functions(syms, "symbols")
    return Functions(run_identify(lb, image, timeout), "identify")


class Shapes:
    """Each function's instruction boundaries, from the disassembler: two
    copies of a function with the same boundaries can be compared offset
    by offset (an inverted branch, a changed constant); with different ones
    the code changed and only the calls and accesses are compared."""

    def __init__(self, m, table: Functions):
        self.m, self.table, self.cache = m, table, {}

    def get(self, name: str):
        if name in self.cache:
            return self.cache[name]
        shape = None
        e = self.table.by_name.get(name)
        if self.m is not None and e is not None:
            start, end, _ = e
            try:
                ins = self.m.disassemble(start, max(1, min((end - start) // 2 + 1, 8192)))
                shape = tuple(int(x["addr"], 16) - start for x in ins if int(x["addr"], 16) < end)
            except Exception:  # noqa: BLE001
                shape = None
        self.cache[name] = shape
        return shape


def comparable(name: str, sa: Shapes, sb: Shapes) -> bool:
    if name.startswith("after:") or name == "<unnamed>":
        return True  # no extent to compare: a patched-in-place image's gap
    a, b = sa.get(name), sb.get(name)
    return a is None or b is None or a == b


# -- running one version ---------------------------------------------------------


def run_version(lb: str, machine: str, image: str, workdir: str, tag: str, *, plugins=(), console_in=None,
                input_file=None, max_insns: int, emu_args=(), timeout: float) -> dict:
    lbt = os.path.join(workdir, f"{tag}.lbt")
    cmd = [lb, "emu", "--machine", machine, "--trace-out", lbt, "--max-insns", str(max_insns)]
    for p in plugins:
        cmd += ["--plugin", p]
    if console_in:
        cmd += ["--console-in", console_in]
    if input_file:
        cmd += ["--input", input_file]
    cmd += list(emu_args) + [image]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise DiffError(f"{tag}: ladybug did not finish within {timeout:g} s") from None
    err = r.stderr.decode("latin-1")
    if r.returncode in (2, 3) or not os.path.exists(lbt):
        last = [l for l in err.splitlines() if l.strip()][-2:]
        raise DiffError(f"{tag}: ladybug could not run {image} (exit {r.returncode}): " + " / ".join(last))
    stop = next((l[6:] for l in reversed(err.splitlines()) if l.startswith("stop: ")), None)
    t = read_trace(lbt, pcs=True)
    return {"pcs": t["pcs"], "mmio": t["mmio"], "console": r.stdout, "stop": stop, "exit": r.returncode,
            "command": cmd}


def segments(pcs: list[int], table: Functions) -> list[tuple[str, int, list[int]]]:
    """[(key, first instruction index, offsets)]: maximal runs in one
    function."""
    out: list[tuple[str, int, list[int]]] = []
    locate = table.locate
    key = None
    offs: list[int] = []
    for i, pc in enumerate(pcs):
        k, o = locate(pc)
        if k != key:
            offs = [o]
            out.append((k, i, offs))
            key = k
        else:
            offs.append(o)
    return out


def per_function(segs) -> dict[str, dict]:
    agg: dict[str, dict] = {}
    for k, i, offs in segs:
        a = agg.get(k)
        if a is None:
            a = agg[k] = {"first": i, "entries": 0, "segments": 0, "insns": 0, "_offs": set()}
        a["segments"] += 1
        a["insns"] += len(offs)
        a["entries"] += offs[0] == 0
        a["_offs"].update(offs)
    for a in agg.values():
        a["offsets"] = len(a.pop("_offs"))
    return agg


# -- comparing -----------------------------------------------------------------


def _side(pcs, table, seg, k: int | None = None) -> dict:
    """Where one version is at segment `seg` (instruction `k` into it)."""
    key, i, offs = seg
    k = len(offs) - 1 if k is None else min(k, len(offs) - 1)
    pc = pcs[i + k]
    return {"index": i + k, "pc": hx(pc), "function": key, "symbol": table.symbol(pc)}


RESYNC_WINDOW = 4000   # segments either side searched for a realignment
RESYNC_RUN = 4         # segments that must agree for one


def resync(sa, sb, ja: int, jb: int):
    """The nearest (p, q), p >= ja and q >= jb, where both runs are back in
    the same functions for RESYNC_RUN segments: least p + q. None if
    there is none within the window."""
    def gram(s, x):
        return tuple(seg[0] for seg in s[x:x + RESYNC_RUN])
    first_b: dict[tuple, int] = {}
    for q in range(jb, min(len(sb), jb + RESYNC_WINDOW)):
        first_b.setdefault(gram(sb, q), q)
    first_a: dict[tuple, int] = {}
    for p in range(ja, min(len(sa), ja + RESYNC_WINDOW)):
        first_a.setdefault(gram(sa, p), p)
    best = None
    for g, p in first_a.items():
        q = first_b.get(g)
        if q is not None and len(g) == RESYNC_RUN:
            # Least skipped in all; of those, the most even split (a call
            # replaced by another skips as much on both sides).
            cost = (p - ja + q - jb, abs((p - ja) - (q - jb)))
            if best is None or cost < best[0]:
                best = (cost, p, q)
    return None if best is None else (best[1], best[2])


def control_divergences(A, B, sha: Shapes, shb: Shapes, context: int, limit: int):
    """Every place the two runs part, in order: [divergence], and the
    functions whose code changed (compared by what they call only). After
    each, the walk picks up where both are back in step (resync)."""
    sa, sb = A["segments"], B["segments"]
    pa, pb, ta, tb = A["pcs"], B["pcs"], A["table"], B["table"]
    changed: list[str] = []
    seen_changed: set[str] = set()
    out: list[dict] = []
    ja = jb = 0

    def context_of(d, ja, jb):
        d["previous"] = [{"function": sa[ja - x][0], "insns_a": len(sa[ja - x][2]), "insns_b": len(sb[jb - x][2])}
                         for x in range(min(context, ja, jb), 0, -1)]
        return d

    while ja < len(sa) and jb < len(sb) and len(out) < limit:
        ka, kb = sa[ja][0], sb[jb][0]
        if ka != kb:
            d = {"kind": "call", "segment_a": ja, "segment_b": jb}
            if ja and jb and sa[ja - 1][0] == sb[jb - 1][0]:
                d["in"] = sa[ja - 1][0]
                d["from"] = {"a": _side(pa, ta, sa[ja - 1]), "b": _side(pb, tb, sb[jb - 1])}
            d["a"], d["b"] = _side(pa, ta, sa[ja], 0), _side(pb, tb, sb[jb], 0)
            prev = out[-1] if out else None
            # A branch that went the other way and then called elsewhere is
            # one divergence: the call is what the path led to.
            if prev and prev["kind"].startswith("path") and prev.get("segment_a") == ja - 1 \
                    and prev.get("segment_b") == jb - 1:
                prev["then"] = {"a": d["a"], "b": d["b"]}
            else:
                out.append(context_of(d, ja, jb))
            r = resync(sa, sb, ja, jb)
            if r is None:
                out[-1]["resynced"] = False
                break
            out[-1]["resynced"] = {"a": _side(pa, ta, sa[r[0]], 0), "b": _side(pb, tb, sb[r[1]], 0),
                                   "skipped_a": r[0] - ja, "skipped_b": r[1] - jb}
            ja, jb = r
            continue
        oa, ob = sa[ja][2], sb[jb][2]
        if oa != ob:
            if not comparable(ka, sha, shb):
                if ka not in seen_changed:
                    seen_changed.add(ka)
                    changed.append(ka)
            else:
                k = next((x for x in range(min(len(oa), len(ob))) if oa[x] != ob[x]), min(len(oa), len(ob)))
                d = {"kind": "path", "segment_a": ja, "segment_b": jb, "in": ka,
                     # The last instruction both ran alike: where they branched.
                     "branch": None if k == 0 else {"a": _side(pa, ta, sa[ja], k - 1),
                                                    "b": _side(pb, tb, sb[jb], k - 1)},
                     "a": _side(pa, ta, sa[ja], k) if k < len(oa) else None,
                     "b": _side(pb, tb, sb[jb], k) if k < len(ob) else None}
                if d["a"] is None or d["b"] is None:
                    # One left the function where the other went on in it.
                    d["kind"] = "path_length"
                    if d["a"] is None:
                        d["a"] = _side(pa, ta, sa[ja + 1], 0) if ja + 1 < len(sa) else None
                    if d["b"] is None:
                        d["b"] = _side(pb, tb, sb[jb + 1], 0) if jb + 1 < len(sb) else None
                out.append(context_of(d, ja, jb))
        ja += 1
        jb += 1
    if len(out) < limit and (ja < len(sa)) != (jb < len(sb)) and (not out or out[-1].get("resynced") is not False):
        out.append(context_of({"kind": "ended", "segment_a": ja, "segment_b": jb,
                               "ended": "a" if ja >= len(sa) else "b",
                               "a": _side(pa, ta, sa[ja], 0) if ja < len(sa) else None,
                               "b": _side(pb, tb, sb[jb], 0) if jb < len(sb) else None},
                              min(ja, len(sa)), min(jb, len(sb))))
    return out, changed


def function_differences(A, B, limit: int):
    fa, fb = per_function(A["segments"]), per_function(B["segments"])
    rows = []
    for k in set(fa) | set(fb):
        a, b = fa.get(k), fb.get(k)
        if a and b and (a["entries"], a["segments"], a["insns"]) == (b["entries"], b["segments"], b["insns"]):
            continue
        order = min(x["first"] for x in (a, b) if x)
        row = {"function": k, "a": None, "b": None}
        for side, x in (("a", a), ("b", b)):
            if x:
                row[side] = {"entries": x["entries"], "segments": x["segments"], "insns": x["insns"],
                             "offsets": x["offsets"]}
        rows.append((order, row))
    rows.sort(key=lambda r: r[0])
    rows = [r for _, r in rows]
    only_a = [r["function"] for r in rows if r["b"] is None]
    only_b = [r["function"] for r in rows if r["a"] is None]
    return {"executed_a": len(fa), "executed_b": len(fb), "executed_both": len(set(fa) & set(fb)),
            "only_a": only_a[:limit], "only_b": only_b[:limit], "differ": len(rows),
            "functions": rows[:limit], "functions_omitted": max(0, len(rows) - limit)}


def _accesses(V) -> list[tuple]:
    t = V["table"]
    return [(t.locate(int(x["pc"], 16))[0], x["access"], x["address"], x["size"], x["value"]) for x in V["mmio"]]


def _access_obj(V, j: int) -> dict:
    x = V["mmio"][j]
    return {"n": j, "index": x["index"], "pc": x["pc"], "symbol": V["table"].symbol(int(x["pc"], 16)),
            "access": x["access"], "address": x["address"], "size": x["size"], "value": x["value"]}


def device_divergence(A, B, limit: int) -> dict:
    ta, tb = _accesses(A), _accesses(B)
    first = None
    n = min(len(ta), len(tb))
    j = next((x for x in range(n) if ta[x] != tb[x]), n)
    if j < n or len(ta) != len(tb):
        first = {"n": j, "a": _access_obj(A, j) if j < len(ta) else None,
                 "b": _access_obj(B, j) if j < len(tb) else None}
    ca, cb = collections.Counter(ta), collections.Counter(tb)

    def only(c1, c2, t):
        extra = c1 - c2
        rows, seen = [], set()
        for x in t:
            if x in extra and x not in seen:
                seen.add(x)
                rows.append({"function": x[0], "access": x[1], "address": x[2], "size": x[3], "value": x[4],
                             "count": extra[x]})
        return rows

    oa, ob = only(ca, cb, ta), only(cb, ca, tb)
    return {"accesses_a": len(ta), "accesses_b": len(tb), "same": first is None, "first": first,
            "only_a": oa[:limit], "only_b": ob[:limit],
            "omitted": max(0, len(oa) - limit) + max(0, len(ob) - limit)}


def output_divergence(ca: bytes, cb: bytes, limit: int) -> dict:
    out = {"bytes_a": len(ca), "bytes_b": len(cb), "same": ca == cb}
    if ca == cb:
        return out
    n = min(len(ca), len(cb))
    j = next((x for x in range(n) if ca[x] != cb[x]), n)
    lo = max(0, j - 32)
    out["first"] = j
    out["a"] = ca[lo:j + 32].decode("utf-8", "replace")
    out["b"] = cb[lo:j + 32].decode("utf-8", "replace")
    la = ca.decode("utf-8", "replace").splitlines()
    lb = cb.decode("utf-8", "replace").splitlines()
    d = list(difflib.unified_diff(la, lb, "a", "b", n=1, lineterm=""))
    out["diff"] = d[:limit]
    if len(d) > limit:
        out["diff_omitted"] = len(d) - limit
    return out


def static_differences(ta: Functions, tb: Functions, limit: int) -> dict:
    na, nb = set(ta.by_name), set(tb.by_name)
    resized = [{"function": k, "size_a": ta.by_name[k][1] - ta.by_name[k][0],
                "size_b": tb.by_name[k][1] - tb.by_name[k][0]}
               for k in sorted(na & nb)
               if ta.by_name[k][1] - ta.by_name[k][0] != tb.by_name[k][1] - tb.by_name[k][0]]
    return {"functions_a": len(ta), "functions_b": len(tb), "only_a": sorted(na - nb)[:limit],
            "only_b": sorted(nb - na)[:limit], "resized": resized[:limit]}


def bdiff(image_a: str, image_b: str, *, machine: str, machine_b: str | None = None, plugins=(),
          console_in: str | None = None, input_file: str | None = None, max_insns: int = 1_000_000,
          emu_args=(), align: str = "auto", names_a: str | None = None, names_b: str | None = None,
          context: int = 8, limit: int = 50, ladybug: str | None = None, timeout: float = 900,
          workdir: str | None = None) -> dict:
    """Run both versions and compare: the `ladybug.bdiff/1` object."""
    obj = {"schema": SCHEMA, "a": {"image": image_a, "machine": machine},
           "b": {"image": image_b, "machine": machine_b or machine},
           "input": {"console_in": console_in, "input": input_file}, "max_insns": max_insns,
           "diverged": False, "control_flow": None, "device": None, "output": None, "static": None,
           "exit_code": EXIT_SETUP, "error": None}
    if align not in ALIGN:
        obj["error"] = f"--align is one of {', '.join(ALIGN)}"
        obj["exit_code"] = EXIT_USAGE
        return obj
    own_dir = workdir is None
    wd = tempfile.mkdtemp(prefix="ladybug-bdiff-") if own_dir else workdir
    machines = []
    try:
        lb = ladybug_binary(ladybug)
        V = {}
        for tag, image, mach, names in (("a", image_a, machine, names_a), ("b", image_b, machine_b or machine, names_b)):
            if not os.path.exists(image):
                raise DiffError(f"{tag}: no image {image!r}")
            m = open_machine(mach, image, plugins)
            if m is not None:
                machines.append(m)
            table = function_table(align, lb=lb, image=image, m=m, names=names, timeout=timeout)
            r = run_version(lb, mach, image, wd, tag, plugins=plugins, console_in=console_in,
                            input_file=input_file, max_insns=max_insns, emu_args=emu_args, timeout=timeout)
            r["table"], r["m"] = table, m
            r["segments"] = segments(r["pcs"], table)
            V[tag] = r
            obj[tag].update({"names": table.source, "functions": len(table), "insns": len(r["pcs"]),
                             "stop": r["stop"], "exit": r["exit"], "console_bytes": len(r["console"]),
                             "device_accesses": len(r["mmio"]), "segments": len(r["segments"])})
        A, B = V["a"], V["b"]
        sha, shb = Shapes(A["m"], A["table"]), Shapes(B["m"], B["table"])
        divs, changed = control_divergences(A, B, sha, shb, context, limit)
        cf = {"same": not divs, "first": divs[0] if divs else None, "divergences": divs,
              "code_changed": changed[:limit]}
        cf.update(function_differences(A, B, limit))
        if not divs and cf["differ"]:
            cf["same"] = False
        obj["control_flow"] = cf
        obj["device"] = device_divergence(A, B, limit)
        obj["output"] = output_divergence(A["console"], B["console"], limit)
        obj["static"] = static_differences(A["table"], B["table"], limit)
        obj["diverged"] = not (cf["same"] and obj["device"]["same"] and obj["output"]["same"])
        obj["exit_code"] = EXIT_DIVERGED if obj["diverged"] else EXIT_SAME
    except DiffError as e:
        obj["error"] = str(e)
    except OSError as e:
        obj["error"] = str(e)
    finally:
        for m in machines:
            try:
                m.close()
            except Exception:  # noqa: BLE001
                pass
        if own_dir:
            shutil.rmtree(wd, ignore_errors=True)
    return obj


def _where(s: dict | None) -> str:
    return "(ended)" if s is None else f"{s['symbol']} ({s['pc']}, instruction {s['index']})"


def _divergence_line(f: dict) -> str:
    if f["kind"] == "call":
        inside = f" in {f['in']}" if f.get("in") else ""
        return f"control flow parts{inside}: a goes to {_where(f['a'])}, b to {_where(f['b'])}"
    if f["kind"] == "ended":
        return f"control flow: {f['ended']}'s run ends first"
    br = f.get("branch")
    at = f" after {br['a']['symbol']}" if br else ""
    then = f.get("then")
    tail = f"; then a goes to {then['a']['function']}, b to {then['b']['function']}" if then else ""
    return f"control flow parts inside {f['in']}{at}: a at {_where(f['a'])}, b at {_where(f['b'])}{tail}"


def summary(obj: dict) -> str:
    """The object in a few lines, for people (`--text`)."""
    if obj.get("error"):
        return f"bdiff: {obj['error']}"
    a, b = obj["a"], obj["b"]
    out = [f"a: {a['insns']} instructions, {a['functions']} functions ({a['names']}), stop: {a['stop']}",
           f"b: {b['insns']} instructions, {b['functions']} functions ({b['names']}), stop: {b['stop']}"]
    if not obj["diverged"]:
        out.append("no behavioural difference on this input")
        return "\n".join(out)
    cf = obj["control_flow"]
    for f in cf.get("divergences") or ():
        out.append(_divergence_line(f))
    for r in cf["functions"][:8]:
        def c(x):
            return "-" if x is None else f"{x['entries']} entries/{x['insns']} insns"
        out.append(f"  {r['function']}: a {c(r['a'])}, b {c(r['b'])}")
    d = obj["device"]
    if not d["same"]:
        out.append(f"device accesses: a {d['accesses_a']}, b {d['accesses_b']}")
        for side in ("only_a", "only_b"):
            for x in d[side][:6]:
                out.append(f"  only {side[-1]}: {x['function']} {x['access']} {x['address']} = {x['value']}"
                           + (f" (x{x['count']})" if x["count"] > 1 else ""))
    o = obj["output"]
    if not o["same"]:
        out.append(f"output parts at byte {o['first']}: a {o['a']!r} / b {o['b']!r}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug bdiff", description=__doc__.split("\n\n")[0],
                                 epilog="docs/bdiff.md; docs/json.md ladybug.bdiff/1")
    ap.add_argument("a", help="the first version (the old one)")
    ap.add_argument("b", help="the second version (the new one)")
    ap.add_argument("-M", "--machine", required=True, help="the machine file (both versions, unless --machine-b)")
    ap.add_argument("--machine-b", help="a machine file for the second version")
    ap.add_argument("--plugin", action="append", default=[], help="a plugin for both runs, as emu --plugin")
    ap.add_argument("--console-in", help="the console input both runs receive (a file)")
    ap.add_argument("--input", help="the fuzz-stream input both runs read (a file), as emu --input")
    ap.add_argument("--max-insns", type=int, default=1_000_000)
    ap.add_argument("--emu-args", default="", help="more arguments for both `ladybug emu` runs")
    ap.add_argument("--align", choices=ALIGN, default="auto",
                    help="function names from the images' symbols, or identify's (default: symbols when there are any)")
    ap.add_argument("--names-a", help="identify/triage --json names for the first version")
    ap.add_argument("--names-b", help="... for the second")
    ap.add_argument("--context", type=int, default=8, help="segments before the divergence to list")
    ap.add_argument("--limit", type=int, default=50, help="most rows per list")
    ap.add_argument("--ladybug", help="the ladybug binary (default: $LADYBUG_BIN)")
    ap.add_argument("--timeout", type=float, default=900)
    ap.add_argument("--text", action="store_true", help="a summary for people instead of JSON")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code else 0
    obj = bdiff(a.a, a.b, machine=a.machine, machine_b=a.machine_b, plugins=a.plugin, console_in=a.console_in,
                input_file=a.input, max_insns=a.max_insns, emu_args=shlex.split(a.emu_args), align=a.align,
                names_a=a.names_a, names_b=a.names_b, context=a.context, limit=a.limit, ladybug=a.ladybug,
                timeout=a.timeout)
    print(summary(obj) if a.text else json.dumps(obj, indent=1))
    return obj["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
