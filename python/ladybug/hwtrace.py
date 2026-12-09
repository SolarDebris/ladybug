"""Device accesses recorded on real hardware (PLAN.md M28 IO-4;
docs/hw-trace.md): the `ladybug.hw-trace/1` format, importers from what a
user records, and the comparison `ladybug diff --reference hw:FILE` makes.

    ladybug hwtrace import --from openocd session.log -o rec.jsonl
    ladybug hwtrace import --from itm swo.bin --dwt 0=0x40013804 -o rec.jsonl
    ladybug hwtrace info rec.jsonl [--json]
    ladybug diff -M board.json fw.elf --ref hw:rec.jsonl

ladybug never drives the hardware: these are files the user made with a
debugger, a logic analyser or a trace probe.

The format: JSON lines. The first is a header,
  {"schema": "ladybug.hw-trace/1", "source": "openocd", "device": "STM32F407",
   "scope": "windows"|"addresses"}
(`scope`: what the recorder saw -- every access in the 1 KiB windows it
touched, the default, or only the addresses it names, as a DWT comparator
watches one)
then one record per line, either a register access
  {"op": "r"|"w", "addr": INT, "size": 1|2|4|8, "value": INT, "t": INT?, "pc": INT?}
or a bus transaction
  {"bus": "i2c", "op": "r"|"w", "addr7": INT, "data": [INT, ...], "nack": true?}
  {"bus": "spi", "mosi": [INT, ...], "miso": [INT, ...]}
or an exception entry or return (PLAN.md M31 RE-2; `load` leaves them out
unless asked)
  {"exc": INT, "event": "enter"|"return", "t": INT?, "pc": INT?}
`t` is a time in the recorder's own unit (only its order matters); `pc`
the instruction that made the access when the recorder knows it.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from fractions import Fraction

SCHEMA = "ladybug.hw-trace/1"
DIFF_SCHEMA = "ladybug.hw-diff/1"
INFO_SCHEMA = "ladybug.hw-trace-info/1"
FORMATS = ("csv", "openocd", "gdb", "itm", "saleae-i2c", "saleae-spi", "ladybug")


class TraceError(Exception):
    pass


# -- the format ----------------------------------------------------------------------------


def num(v) -> int:
    if isinstance(v, bool):
        raise TraceError(f"not a number: {v!r}")
    if isinstance(v, int):
        return v
    s = str(v).strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    if s.startswith("0b"):
        return int(s[2:], 2)
    return int(s, 10)


def load(path: str, exc: bool = False) -> tuple[dict, list[dict]]:
    """The header and the records of a hw-trace file; exception records
    only with `exc` (what reads only accesses and bus transactions never
    sees them)."""
    header: dict = {}
    recs: list[dict] = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                o = json.loads(line)
            except ValueError as e:
                raise TraceError(f"{path}:{n}: not JSON: {e}") from None
            if "schema" in o:
                if o["schema"] != SCHEMA:
                    raise TraceError(f"{path}:{n}: schema {o['schema']!r}, expected {SCHEMA}")
                header = o
                continue
            o = validate(o, f"{path}:{n}")
            if exc or "exc" not in o:
                recs.append(o)
    if not header:
        raise TraceError(f"{path}: no header line ({{\"schema\": \"{SCHEMA}\"}})")
    return header, recs


def validate(o: dict, where: str = "") -> dict:
    if "exc" in o:
        o["exc"] = num(o["exc"])
        if o.get("event") not in ("enter", "return"):
            raise TraceError(f"{where}: exception event must be enter or return")
        for k in ("t", "pc"):
            if k in o and o[k] is not None:
                o[k] = num(o[k])
        return o
    if "bus" in o:
        if o["bus"] not in ("i2c", "spi"):
            raise TraceError(f"{where}: bus {o['bus']!r} (i2c or spi)")
        return o
    if o.get("op") not in ("r", "w"):
        raise TraceError(f"{where}: op must be r or w")
    for k in ("addr", "value"):
        if k not in o:
            raise TraceError(f"{where}: no {k}")
        o[k] = num(o[k])
    o["size"] = num(o.get("size", 4))
    if o["size"] not in (1, 2, 4, 8):
        raise TraceError(f"{where}: size {o['size']}")
    for k in ("t", "pc"):
        if k in o and o[k] is not None:
            o[k] = num(o[k])
    return o


def dump(header: dict, recs: list[dict], out) -> None:
    h = {"schema": SCHEMA}
    h.update({k: v for k, v in header.items() if k != "schema"})
    out.write(json.dumps(h) + "\n")
    for r in recs:
        out.write(json.dumps(r) + "\n")


def scale(v) -> Fraction:
    """A time scale: a positive number, or "N/D" (exact)."""
    try:
        if isinstance(v, str) and "/" in v:
            n, d = v.split("/", 1)
            f = Fraction(int(n.strip(), 0), int(d.strip(), 0))
        else:
            f = Fraction(str(v).strip()) if isinstance(v, str) else Fraction(v)
    except (ValueError, ZeroDivisionError):
        raise TraceError(f"not a time scale: {v!r} (a number or N/D)") from None
    if f <= 0:
        raise TraceError(f"not a time scale: {v!r} (it must be positive)")
    return f


def scale_time(recs: list[dict], factor) -> list[dict]:
    """The records with each `t` in clock units: `t * factor`, rounded to
    the nearest unit (`factor`: clock units per unit of the recorder's
    clock, as `scale`). Only rates and delays carry over: where the
    recorder's clock started is its own."""
    f = scale(factor)
    out = []
    for r in recs:
        if r.get("t") is None:
            out.append(r)
            continue
        r = dict(r)
        r["t"] = int(round(r["t"] * f))
        out.append(r)
    return out


# -- importers ---------------------------------------------------------------------------


def from_csv(text: str, **_) -> list[dict]:
    """A generic CSV: a header row naming op (or rw, dir), addr (address),
    value (data), and optionally size, t (time), pc. `op` is r/w,
    read/write or R/W; numbers decimal or 0x hex."""
    rd = csv.DictReader(io.StringIO(text))
    alias = {"rw": "op", "dir": "op", "direction": "op", "type": "op", "address": "addr", "data": "value",
             "val": "value", "time": "t", "timestamp": "t", "width": "size"}
    out = []
    for n, row in enumerate(rd, 2):
        r = {}
        for k, v in row.items():
            if k is None or v is None or v == "":
                continue
            key = alias.get(k.strip().lower(), k.strip().lower())
            r[key] = v.strip()
        if not r:
            continue
        op = r.get("op", "").lower()
        op = {"read": "r", "write": "w", "rd": "r", "wr": "w"}.get(op, op)
        rec = {"op": op, "addr": num(r["addr"]), "size": num(r.get("size", 4)), "value": num(r["value"])}
        if "t" in r:
            rec["t"] = num(r["t"]) if re.fullmatch(r"(0x)?[0-9a-fA-F]+", r["t"]) else int(float(r["t"]) * 1e9)
        if "pc" in r:
            rec["pc"] = num(r["pc"])
        out.append(validate(rec, f"line {n}"))
    return out


_OCD_SIZE = {"w": 4, "h": 2, "b": 1}


def from_openocd(text: str, **_) -> list[dict]:
    """An OpenOCD telnet session or log: `mdw/mdh/mdb ADDR [N]` and the
    lines they print (`0x40013800: 000000c0 00000000`), `mww/mwh/mwb ADDR
    VALUE`."""
    out = []
    size = 4
    for line in text.splitlines():
        s = line.strip().lstrip(">").strip()
        m = re.match(r"(?:\S+\s+)?m([dw])([whb])\s+(?:phys\s+)?(0x[0-9a-fA-F]+|\d+)(?:\s+(0x[0-9a-fA-F]+|\d+))?", s)
        if m:
            kind, sz, addr, arg = m.groups()
            size = _OCD_SIZE[sz]
            if kind == "w" and arg is not None:
                out.append({"op": "w", "addr": num(addr), "size": size, "value": num(arg)})
            continue
        m = re.match(r"(0x[0-9a-fA-F]+):((?:\s+[0-9a-fA-F]+)+)\s*(?:\S.*)?$", s)
        if m:
            base = num(m.group(1))
            for k, word in enumerate(m.group(2).split()):
                if len(word) != size * 2:
                    break
                out.append({"op": "r", "addr": base + k * size, "size": size, "value": int(word, 16)})
    return out


_GDB_SIZE = {"b": 1, "h": 2, "w": 4, "g": 8}
_GDB_TYPES = {"char": 1, "unsigned char": 1, "uint8_t": 1, "short": 2, "unsigned short": 2, "uint16_t": 2,
              "int": 4, "unsigned int": 4, "uint32_t": 4, "long": 4, "unsigned long": 4, "long long": 8,
              "uint64_t": 8}


def from_gdb(text: str, **_) -> list[dict]:
    """A GDB session log (`set logging on`, or a terminal copy): `x/Nx[bhwg]
    ADDR` and its output lines, `set {TYPE}ADDR = V` / `set *(TYPE*)ADDR = V`,
    `p/x *(TYPE*)ADDR` and its `$N = V`."""
    out = []
    size = 4
    pending_p = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("(gdb)"):
            s = s[5:].strip()
        m = re.match(r"x/(\d*)x([bhwg])?\s+(.+)$", s)
        if m:
            size = _GDB_SIZE.get(m.group(2) or "w", 4)
            continue
        m = re.match(r"set\s+(?:var\s+)?(?:\{([^}]+)\}|\*\s*\(([^)*]+)\s*\*\s*\))\s*(0x[0-9a-fA-F]+|\d+)\s*=\s*(\S+)", s)
        if m:
            t = (m.group(1) or m.group(2)).replace("volatile", "").strip()
            out.append({"op": "w", "addr": num(m.group(3)), "size": _GDB_TYPES.get(t, 4), "value": num(m.group(4))})
            continue
        m = re.match(r"p(?:rint)?(?:/x)?\s+\*\s*\(([^)*]+)\s*\*\s*\)\s*(0x[0-9a-fA-F]+|\d+)", s)
        if m:
            t = m.group(1).replace("volatile", "").strip()
            pending_p = (num(m.group(2)), _GDB_TYPES.get(t, 4))
            continue
        m = re.match(r"\$\d+\s*=\s*(0x[0-9a-fA-F]+|\d+)", s)
        if m and pending_p:
            out.append({"op": "r", "addr": pending_p[0], "size": pending_p[1], "value": num(m.group(1))})
            pending_p = None
            continue
        m = re.match(r"(0x[0-9a-fA-F]+)(?:\s*<[^>]*>)?:((?:\s+0x[0-9a-fA-F]+)+)", s)
        if m:
            base = num(m.group(1))
            for k, word in enumerate(m.group(2).split()):
                out.append({"op": "r", "addr": base + k * size, "size": size, "value": num(word)})
    return out


def from_itm(data: bytes, dwt: dict[int, int] | None = None, **_) -> list[dict]:
    """A raw SWO capture in the ITM/DWT protocol (ARMv7-M ARM, D4): the
    DWT's data trace packets. A data value packet (discriminator 16-23)
    names its comparator, not the address: `dwt` maps comparator ->
    address (what DWT_COMPn was set to). Address offset packets (9-15,
    odd) refine the address's low 16 bits; a PC value packet (8-14, even)
    before a data value gives its `pc`; local timestamps give `t`.
    Exception trace packets (discriminator 1: the exception number and
    entered/exited/returned) are exception records (`load(exc=True)`).
    Synchronisation, overflow, instrumentation (software) packets and
    extension packets are skipped."""
    dwt = dwt or {}
    out = []
    i, t = 0, 0
    pcs: dict[int, int] = {}
    offs: dict[int, int] = {}
    n = len(data)
    while i < n:
        h = data[i]
        if h == 0x00:  # synchronisation: zeros then 0x80
            i += 1
            while i < n and data[i] == 0x00:
                i += 1
            if i < n and data[i] == 0x80:
                i += 1
            continue
        if h == 0x70:  # overflow
            i += 1
            continue
        if h & 0x0F == 0x00 and h & 0x70:
            # Local timestamp format 1 (C bit 7: continuation bytes follow)
            # or format 2 (one byte: bits 6:4).
            i += 1
            if h & 0x80:
                v, sh = 0, 0
                while i < n:
                    b = data[i]
                    i += 1
                    v |= (b & 0x7F) << sh
                    sh += 7
                    if not b & 0x80:
                        break
                t += v
            else:
                t += (h >> 4) & 0x7
            continue
        if h & 0x0B == 0x08:  # extension packet
            i += 1
            if h & 0x80:
                while i < n and data[i] & 0x80:
                    i += 1
                i += 1
            continue
        sz = h & 0x3
        if sz == 0:  # reserved, or global timestamp headers (0x94, 0xb4)
            i += 1
            if h in (0x94, 0xB4):
                while i < n and data[i] & 0x80:
                    i += 1
                i += 1
            continue
        nbytes = {1: 1, 2: 2, 3: 4}[sz]
        payload = data[i + 1:i + 1 + nbytes]
        i += 1 + nbytes
        if len(payload) < nbytes:
            break
        v = int.from_bytes(payload, "little")
        if not h & 0x4:
            continue  # instrumentation (software source) packet
        disc = h >> 3
        if disc == 1 and nbytes == 2:
            fn = (v >> 12) & 3
            if fn in (1, 2):  # 3, "returned to", is the next one's resumption
                out.append({"exc": v & 0x1FF, "event": "enter" if fn == 1 else "return", "t": t})
            continue
        if 8 <= disc <= 15:
            comp = (disc >> 1) & 3
            if disc & 1:
                offs[comp] = v
            else:
                pcs[comp] = v
        elif 16 <= disc <= 23:
            comp = (disc >> 1) & 3
            write = bool(disc & 1)
            if comp not in dwt and comp not in offs:
                continue
            addr = dwt.get(comp, 0)
            if comp in offs:
                addr = (addr & ~0xFFFF) | offs.pop(comp)
            rec = {"op": "w" if write else "r", "addr": addr, "size": nbytes, "value": v, "t": t}
            if comp in pcs:
                rec["pc"] = pcs.pop(comp)
            out.append(rec)
    return out


def _saleae_rows(text: str):
    rd = csv.DictReader(io.StringIO(text))
    for row in rd:
        yield {(k or "").strip().strip('"').lower(): (v or "").strip().strip('"') for k, v in row.items()}


def from_saleae_i2c(text: str, address_8bit: bool = False, **_) -> list[dict]:
    """Saleae Logic 2's I2C analyser, exported as CSV: rows of type start,
    address (address, read, ack), data (data, ack), stop. Each start (or
    repeated start) to its stop or the next start is one transaction."""
    out = []
    cur = None
    for r in _saleae_rows(text):
        typ = r.get("type", "")
        if typ == "start":
            if cur:
                out.append(cur)
            cur = None
        elif typ == "address":
            a = num(r.get("address", "0"))
            if address_8bit:
                a >>= 1
            read = r.get("read", "").lower() in ("true", "1", "r", "read")
            cur = {"bus": "i2c", "op": "r" if read else "w", "addr7": a, "data": []}
            if r.get("ack", "true").lower() in ("false", "0", "nak", "nack"):
                cur["nack"] = True
        elif typ == "data" and cur is not None:
            cur["data"].append(num(r.get("data", "0")))
        elif typ == "stop":
            if cur:
                out.append(cur)
            cur = None
    if cur:
        out.append(cur)
    return out


def from_saleae_spi(text: str, **_) -> list[dict]:
    """Saleae Logic 2's SPI analyser, exported as CSV: enable, result
    (mosi, miso) rows, disable. Enable to disable is one transaction."""
    out = []
    cur = None
    for r in _saleae_rows(text):
        typ = r.get("type", "")
        if typ == "enable":
            cur = {"bus": "spi", "mosi": [], "miso": []}
        elif typ == "result":
            if cur is None:
                cur = {"bus": "spi", "mosi": [], "miso": []}
            cur["mosi"].append(num(r.get("mosi", "0") or "0"))
            cur["miso"].append(num(r.get("miso", "0") or "0"))
        elif typ == "disable" and cur is not None:
            out.append(cur)
            cur = None
    if cur and cur["mosi"]:
        out.append(cur)
    return out


def import_file(fmt: str, path: str, **kw) -> list[dict]:
    if fmt == "itm":
        with open(path, "rb") as f:
            return from_itm(f.read(), **kw)
    with open(path, errors="replace") as f:
        text = f.read()
    if fmt == "ladybug":
        return ladybug_bus_lines(text) + [validate(json.loads(line)) for line in text.splitlines()
                                          if line.startswith(("{\"op\"", "{\"exc\""))]
    fn = {"csv": from_csv, "openocd": from_openocd, "gdb": from_gdb, "saleae-i2c": from_saleae_i2c,
          "saleae-spi": from_saleae_spi}[fmt]
    return fn(text, **kw)


def ladybug_bus_lines(text: str) -> list[dict]:
    """Bus transactions a controller model logged (`"log": true`):
    `[i2c1] hwtrace {...}` lines on ladybug's stderr."""
    out = []
    for line in text.splitlines():
        m = re.search(r"hwtrace (\{.*\})\s*$", line)
        if m:
            try:
                out.append(json.loads(m.group(1)))
            except ValueError:
                pass
    return out


# -- what a recording holds --------------------------------------------------------------


def info(header: dict, recs: list[dict]) -> dict:
    regs: dict[int, dict] = {}
    bus = {"i2c": 0, "spi": 0}
    addrs7: dict[int, int] = {}
    exceptions: dict[int, int] = {}
    for r in recs:
        if "exc" in r:
            if r["event"] == "enter":
                exceptions[r["exc"]] = exceptions.get(r["exc"], 0) + 1
            continue
        if "bus" in r:
            bus[r["bus"]] += 1
            if r["bus"] == "i2c":
                addrs7[r["addr7"]] = addrs7.get(r["addr7"], 0) + 1
            continue
        e = regs.setdefault(r["addr"], {"addr": r["addr"], "reads": 0, "writes": 0, "values": []})
        e["reads" if r["op"] == "r" else "writes"] += 1
        if r["op"] == "r" and r["value"] not in e["values"] and len(e["values"]) < 8:
            e["values"].append(r["value"])
    windows = sorted({a & ~0x3FF for a in regs})
    return {"schema": INFO_SCHEMA, "header": header, "records": len(recs),
            "accesses": sum(1 for r in recs if "bus" not in r and "exc" not in r), "registers": len(regs),
            "exceptions": {str(k): v for k, v in sorted(exceptions.items())},
            "windows": [hex(w) for w in windows], "bus": bus,
            "i2c_addresses": {hex(k): v for k, v in sorted(addrs7.items())},
            "busiest": sorted(regs.values(), key=lambda e: -(e["reads"] + e["writes"]))[:16]}


# -- the comparison ----------------------------------------------------------------------


def _collapse(recs: list[dict]) -> list[dict]:
    """Consecutive reads of one register returning one value are one
    event (a poll), with a count."""
    out: list[dict] = []
    for r in recs:
        p = out[-1] if out else None
        if p and r["op"] == "r" and p["op"] == "r" and p["addr"] == r["addr"] and p["value"] == r["value"]:
            p["n"] += 1
            continue
        e = dict(r)
        e["n"] = 1
        out.append(e)
    return out


def _same(a: dict, b: dict) -> bool:
    return a["op"] == b["op"] and a["addr"] == b["addr"] and a["value"] == b["value"]


def _brief(e: dict | None, names) -> dict | None:
    if e is None:
        return None
    o = {"op": e["op"], "addr": hex(e["addr"]), "size": e.get("size", 4), "value": hex(e["value"])}
    if names:
        nm = names(e["addr"])
        if nm:
            o["register"] = nm
    if e.get("n", 1) > 1:
        o["repeat"] = e["n"]
    for k in ("t", "pc"):
        if e.get(k) is not None:
            o[k] = hex(e[k]) if k == "pc" else e[k]
    return o


def compare(ref: list[dict], lb: list[dict], *, strict: bool = False, names=None, context: int = 6,
            scope: str = "windows") -> dict:
    """Align ladybug's device accesses with the recording's. Polls are
    collapsed on both sides; unless `strict`, a poll the two sides left
    after a different number of distinct values (hardware read BUSY then
    READY, ladybug READY at once) is skipped and counted, not a
    divergence. The first difference left is classified:

      read-value   the same register read, a different value: the model
                   answers what the hardware did not
      write-value  the same register written, a different value: the
                   firmware computed it differently (an earlier read, or
                   the configuration)
      path         a different register or direction: the firmware took
                   another path
      ladybug-short / reference-short   one side ended first
    """
    if scope == "addresses":
        seen = {(r["addr"], r["op"]) for r in ref if "bus" not in r}
        keep = lambda r: (r["addr"], r["op"]) in seen  # noqa: E731
    else:
        windows = {r["addr"] & ~0x3FF for r in ref if "bus" not in r}
        keep = lambda r: (r["addr"] & ~0x3FF) in windows  # noqa: E731
    ra = _collapse([r for r in ref if "bus" not in r])
    la = _collapse([r for r in lb if "bus" not in r and keep(r)])
    i = j = 0
    skipped = 0
    matched: list[dict] = []
    first = None
    while i < len(ra) and j < len(la):
        a, b = ra[i], la[j]
        if _same(a, b):
            matched.append(a)
            i += 1
            j += 1
            continue
        if not strict and a["op"] == "r" and b["op"] == "r" and a["addr"] == b["addr"]:
            # A poll: one side saw an extra value of the same register.
            if i + 1 < len(ra) and ra[i + 1]["op"] == "r" and ra[i + 1]["addr"] == a["addr"] and ra[i + 1]["value"] == b["value"]:
                i += 1
                skipped += 1
                continue
            if j + 1 < len(la) and la[j + 1]["op"] == "r" and la[j + 1]["addr"] == b["addr"] and la[j + 1]["value"] == a["value"]:
                j += 1
                skipped += 1
                continue
        if a["op"] == b["op"] and a["addr"] == b["addr"]:
            kind = "read-value" if a["op"] == "r" else "write-value"
        else:
            kind = "path"
        first = {"kind": kind, "index": len(matched), "reference": _brief(a, names), "ladybug": _brief(b, names),
                 "context": [_brief(m, names) for m in matched[-context:]]}
        break
    if first is None and (i < len(ra) or j < len(la)):
        if i < len(ra):
            first = {"kind": "ladybug-short", "index": len(matched), "reference": _brief(ra[i], names),
                     "ladybug": None, "context": [_brief(m, names) for m in matched[-context:]]}
        # ladybug running on past the recording is not a divergence: the
        # recording is a window of the run.
    regs = _register_table(ra, la, names)
    return {"matched": len(matched), "polls_skipped": skipped, "events": {"reference": len(ra), "ladybug": len(la)},
            "first_divergence": first, "registers": regs}


def _register_table(ra, la, names) -> list[dict]:
    """Per register, where the two sides' counts or read values differ."""
    def table(evs):
        t: dict[int, dict] = {}
        for e in evs:
            x = t.setdefault(e["addr"], {"reads": 0, "writes": 0, "values": set()})
            x["reads" if e["op"] == "r" else "writes"] += 1
            if e["op"] == "r":
                x["values"].add(e["value"])
        return t
    tr, tl = table(ra), table(la)
    out = []
    for addr in sorted(set(tr) | set(tl)):
        a, b = tr.get(addr), tl.get(addr)
        if a and b and a["values"] == b["values"] and a["writes"] == b["writes"]:
            continue
        row = {"addr": hex(addr)}
        if names and names(addr):
            row["register"] = names(addr)
        for side, x in (("reference", a), ("ladybug", b)):
            row[side] = None if x is None else {"reads": x["reads"], "writes": x["writes"],
                                                "values": [hex(v) for v in sorted(x["values"])][:8]}
        out.append(row)
    return out


def compare_bus(ref: list[dict], lb: list[dict], context: int = 4) -> dict:
    """The bus transactions in order: address, direction and bytes."""
    rb = [r for r in ref if "bus" in r]
    buses = {r["bus"] for r in rb}
    lbb = [r for r in lb if r.get("bus") in buses]
    def key(r):
        if r["bus"] == "i2c":
            return ("i2c", r["op"], r["addr7"], tuple(r.get("data", [])), bool(r.get("nack")))
        return ("spi", tuple(r.get("mosi", [])), tuple(r.get("miso", [])))
    n = 0
    first = None
    for a, b in zip(rb, lbb):
        if key(a) != key(b):
            first = {"index": n, "reference": a, "ladybug": b, "context": rb[max(0, n - context):n]}
            break
        n += 1
    if first is None and len(rb) > len(lbb):
        first = {"index": n, "reference": rb[n], "ladybug": None, "context": rb[max(0, n - context):n]}
    return {"transactions": {"reference": len(rb), "ladybug": len(lbb)}, "matched": n, "first_divergence": first}


# -- the ladybug side --------------------------------------------------------------------


def machine_names(machine: str | None):
    """addr -> "periph+0xOFF" from the machine file's peripherals."""
    if not machine:
        return None
    try:
        with open(machine) as f:
            m = json.load(f)
    except (OSError, ValueError):
        return None
    wins = []
    for p in m.get("peripherals", []):
        try:
            wins.append((num(p["base"]), num(p["size"]), p["name"]))
        except (KeyError, TraceError, ValueError):
            continue

    def name(addr):
        for b, s, nm in wins:
            if b <= addr < b + s:
                return f"{nm}+{hex(addr - b)}"
        return None
    return name


def diff_reference(image: str, path: str, *, machine: str | None, lb: str, max_insns: int, emu_args=(),
                   plugins=(), timeout: float = 900, strict: bool = False, workdir: str | None = None) -> dict:
    """Run ladybug with --mmio-log over the recording's windows and compare."""
    import subprocess
    import tempfile
    header, ref = load(path)
    obj = {"schema": DIFF_SCHEMA, "reference": path, "device": header.get("device"), "source": header.get("source")}
    scope = header.get("scope", "windows")
    obj["scope"] = scope
    wins = sorted({r["addr"] & ~0x3FF for r in ref if "bus" not in r})
    # Removed when the function returns (the object's finalizer).
    tmpdir = None if workdir else tempfile.TemporaryDirectory(prefix="lb-hwdiff-")
    tmp = workdir or tmpdir.name
    log = os.path.join(tmp, "ladybug.jsonl")
    cmd = ["timeout", "-s", "KILL", str(int(timeout)), lb, "emu"]
    if machine:
        cmd += ["-M", machine]
    for p in plugins:
        cmd += ["--plugin", p]
    cmd += ["--max-insns", str(max_insns), "--mmio-log", log]
    for w in wins:
        cmd += ["--mmio-log-range", f"{hex(w)}+0x400"]
    cmd += list(emu_args) + [image]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    obj["ladybug_exit"] = r.returncode
    if not os.path.exists(log):
        obj["error"] = "ladybug produced no device log: " + r.stderr.strip()[-400:]
        obj["exit_code"] = 3
        return obj
    _, mine = load(log) if wins else ({}, [])
    mine = mine + ladybug_bus_lines(r.stderr)
    names = machine_names(machine)
    obj["registers_compared"] = len({x["addr"] for x in ref if "bus" not in x})
    if wins:
        obj["accesses"] = compare(ref, mine, strict=strict, names=names, scope=scope)
    if any("bus" in x for x in ref):
        obj["bus"] = compare_bus(ref, mine)
    diverged = (obj.get("accesses") or {}).get("first_divergence") or (obj.get("bus") or {}).get("first_divergence")
    obj["diverged"] = bool(diverged)
    obj["exit_code"] = 1 if diverged else 0
    return obj


def summary(obj: dict) -> str:
    lines = [f"reference {obj['reference']} ({obj.get('source') or '?'})"]
    if obj.get("error"):
        return lines[0] + "\n  error: " + obj["error"]
    acc = obj.get("accesses")
    if acc:
        lines.append(f"  accesses: {acc['matched']} matched of {acc['events']['reference']} recorded "
                     f"({acc['polls_skipped']} poll differences skipped)")
        fd = acc["first_divergence"]
        if fd:
            def s(e):
                if not e:
                    return "(nothing)"
                return f"{e['op']} {e.get('register') or e['addr']} = {e['value']}"
            lines.append(f"  first divergence ({fd['kind']}) after {fd['index']}: hardware {s(fd['reference'])}, "
                         f"ladybug {s(fd['ladybug'])}")
    bus = obj.get("bus")
    if bus:
        lines.append(f"  bus: {bus['matched']} of {bus['transactions']['reference']} transactions match")
        if bus["first_divergence"]:
            fd = bus["first_divergence"]
            lines.append(f"  first bus divergence at {fd['index']}: hardware {json.dumps(fd['reference'])}, "
                         f"ladybug {json.dumps(fd['ladybug'])}")
    if not obj.get("diverged"):
        lines.append("  no divergence")
    return "\n".join(lines)


# -- the command ---------------------------------------------------------------------------


def _dwt_map(items) -> dict[int, int]:
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        out[int(k)] = num(v)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug hwtrace", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    im = sub.add_parser("import", help="convert a recording to ladybug.hw-trace/1")
    im.add_argument("--from", dest="fmt", required=True, choices=FORMATS)
    im.add_argument("input")
    im.add_argument("-o", "--output", required=True)
    im.add_argument("--device", help="the part, for the header")
    im.add_argument("--dwt", action="append", help="itm: comparator N watched ADDR (N=ADDR)")
    im.add_argument("--address-8bit", action="store_true", help="saleae-i2c: addresses are 8-bit (shifted)")
    inf = sub.add_parser("info", help="summarise a recording")
    inf.add_argument("file")
    inf.add_argument("--json", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        if a.cmd == "import":
            kw = {}
            if a.fmt == "itm":
                kw["dwt"] = _dwt_map(a.dwt)
            if a.fmt == "saleae-i2c":
                kw["address_8bit"] = a.address_8bit
            recs = import_file(a.fmt, a.input, **kw)
            header = {"source": a.fmt, "input": os.path.basename(a.input)}
            if a.fmt == "itm":
                header["scope"] = "addresses"
            if a.device:
                header["device"] = a.device
            with open(a.output, "w") as f:
                dump(header, recs, f)
            print(json.dumps({"schema": "ladybug.hw-trace-import/1", "output": a.output, "records": len(recs)}))
            return 0 if recs else 1
        header, recs = load(a.file, exc=True)
        obj = info(header, recs)
        if a.json:
            print(json.dumps(obj, indent=1))
        else:
            print(f"{a.file}: {obj['records']} records ({obj['accesses']} register accesses to "
                  f"{obj['registers']} registers in {len(obj['windows'])} windows; "
                  f"{obj['bus']['i2c']} I2C, {obj['bus']['spi']} SPI transactions"
                  + ("; exceptions entered: " + ", ".join(f"{k} x{v}" for k, v in obj["exceptions"].items())
                     if obj["exceptions"] else "") + ")")
            for e in obj["busiest"][:8]:
                print(f"  {hex(e['addr'])}: {e['reads']} reads {e['writes']} writes values "
                      + " ".join(hex(v) for v in e["values"]))
        return 0
    except (TraceError, OSError, KeyError, ValueError) as e:
        print(f"ladybug hwtrace: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
