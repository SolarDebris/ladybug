"""A draft device model from a recording (PLAN.md M31 RE-2;
docs/hw-trace.md): `ladybug model --from-log REC -o draft.lua`.

A recording (`ladybug.hw-trace/1`: `emu --mmio-log`, or `hwtrace import`
of a debugger log or an ITM capture) is the device's behaviour seen once.
The draft says it as rules a person can read and edit -- per register,
the bits a read gives back from the last write (echo), the bits that
never change (fixed), a counter, and for each other bit "after this
event, v0 for K reads, then v1" -- and replays the recording only for
the bits no rule explains. The interrupt: the exception whose handler
touches the device, raised after the access that preceded each entry.
Across registers (PLAN.md M32 RE-7): a countdown a write loads (an I2C
controller's NBYTES), a free-running timer its registers capture, the
interrupt when that timer reaches a value written, the event flags it
sets; off the M profile the interrupt's source from the handler's claim.

    ladybug model --from-log i2c1.jsonl -o i2c1_draft.lua -M board.json \\
        --machine-out board-draft.json --check fw.elf --json

The draft is one Lua file in plugins/lib/'s shape: a register table (what
to edit) and a fixed runtime under it. `--check IMAGE` runs the firmware
on the machine with the draft in place (`diff --ref hw:REC`, with a
peripheral report) and says where it parts from the recording and which
polls are left waiting.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

from . import hwtrace

SCHEMA = "ladybug.model-draft/1"
WINDOW = 0x400


class DraftError(Exception):
    pass


def _mask(size: int) -> int:
    return (1 << (8 * size)) - 1


def _hex(v: int) -> str:
    return f"0x{v:x}"


def _key(op: str, off: int, value: int | None = None) -> str:
    """An event's name in the rule tables: "w:0x28", "r:0x24", a write
    refined by its value "w:0x4=0x2000"; the Lua runtime builds the same."""
    k = f"{op}:{off:#x}"
    return k if value is None else f"{k}={value:#x}"


# -- the device's accesses -------------------------------------------------------------------


def windows(recs: list[dict], machine: dict | None = None, given=()) -> list[dict]:
    """The device windows a recording covers: `given` ((base, size) or
    (base, size, name)), else the machine file's peripherals the records
    fall in, else the 1 KiB windows touched, adjacent ones merged. On
    the M profile the private peripheral bus (0xe0000000 up: the NVIC,
    SysTick, the SCB) is the core's, never a draft's."""
    addrs = sorted({r["addr"] for r in recs if "op" in r})
    if _m_machine(machine):
        addrs = [a for a in addrs if a < 0xE0000000]
    # A machine-level interrupt controller (the CLINT's mtime, a PLIC's
    # claim) is the machine file's, not a peripheral.
    ics = ic_ranges(machine)
    addrs = [a for a in addrs if not any(lo <= a < hi for lo, hi in ics)]
    if given:
        out = []
        for g in given:
            base, size = g[0], g[1]
            name = g[2] if len(g) > 2 and g[2] else f"dev_{base:x}"
            out.append({"name": name, "base": base, "size": size})
        return out
    out: list[dict] = []
    left = []
    if machine:
        periphs = []
        for p in machine.get("peripherals", []):
            try:
                periphs.append((hwtrace.num(p["base"]), hwtrace.num(p["size"]), p))
            except (KeyError, hwtrace.TraceError, ValueError, TypeError):
                continue
        for a in addrs:
            hit = next((x for x in periphs if x[0] <= a < x[0] + x[1]), None)
            if hit is None:
                left.append(a)
                continue
            if not any(w["base"] == hit[0] for w in out):
                w = {"name": hit[2].get("name") or f"dev_{hit[0]:x}", "base": hit[0], "size": hit[1]}
                if "irq" in hit[2]:
                    w["machine_irq"] = hit[2]["irq"]
                out.append(w)
    else:
        left = addrs
    pages = sorted({a & ~(WINDOW - 1) for a in left})
    runs: list[list[int]] = []
    for p in pages:
        if runs and runs[-1][1] == p:
            runs[-1][1] = p + WINDOW
        else:
            runs.append([p, p + WINDOW])
    for lo, hi in runs:
        out.append({"name": f"dev_{lo:x}", "base": lo, "size": hi - lo})
    return sorted(out, key=lambda w: w["base"])


def device_events(recs: list[dict], base: int, size: int, countdown: dict | None = None) -> list[dict]:
    """The window's accesses (offsets) and every exception record, in
    the recording's order; with `countdown`, the accesses that leave it
    at zero keyed apart (`_apply_countdown`)."""
    out = []
    for r in recs:
        if "exc" in r:
            out.append(r)
        elif "op" in r and base <= r["addr"] < base + size:
            e = dict(r)
            e["off"] = r["addr"] - base
            out.append(e)
    if countdown:
        _apply_countdown(out, countdown)
    return out


def _ek(e: dict) -> str:
    """An access's event key: "w:0x28", or "w:0x28/0" when it leaves the
    device's countdown at zero."""
    return e.get("key") or _key(e["op"], e["off"])


def _ev(e: dict):
    """The value an event's rules are split by: the value written, or for
    a countdown's "/0" event the value that loaded it; None for a read."""
    if "kval" in e:
        return e["kval"]
    return e["value"] if e["op"] == "w" else None


# -- a countdown a write loads ----------------------------------------------------------------


def _apply_countdown(evs: list[dict], cd: dict) -> None:
    """A write to `cd["load"]` loads a count from its field (`shift`,
    `width`); each `dec` event takes one off (not below zero). A `dec`
    event that leaves it at zero is the event "KEY/0", split by the value
    that loaded the count: the I2C controller's NBYTES, its TXIS/RXNE
    while bytes are left and TC or STOPF (by the AUTOEND written) after
    the last one. The Lua runtime keys its events the same way."""
    n, load = 0, None
    fm = (1 << cd["width"]) - 1
    for e in evs:
        if "op" not in e:
            continue
        e.pop("key", None)
        e.pop("kval", None)
        k = _key(e["op"], e["off"])
        if k == cd["load"]:
            # Its rules split by the rest of the value: the count is the
            # countdown's, not a configuration of its own.
            n, load = (e["value"] >> cd["shift"]) & fm, e["value"] & ~(fm << cd["shift"])
            e["kval"] = load
        elif k in cd["dec"]:
            n = max(0, n - 1)
            if n == 0:
                e["key"], e["kval"] = k + "/0", load


def _countdown_candidates(evs: list[dict]):
    """Countdowns the recording is consistent with: a written register's
    8-bit field n, then between that write and the next to the register,
    a set of events (one to three keys, no read of a polled register)
    that happen n times in total -- every time n > 0, at least twice."""
    acc = [e for e in evs if "op" in e]
    polled = {a["off"] for a, b in zip(acc, acc[1:]) if a["op"] == b["op"] == "r" and a["off"] == b["off"]}
    by_off: dict[int, list[int]] = {}
    for i, e in enumerate(acc):
        if e["op"] == "w":
            by_off.setdefault(e["off"], []).append(i)
    out = []
    for off, idx in sorted(by_off.items()):
        if len(idx) < 2:
            continue
        # The keys of each interval between writes to `off`.
        spans = []
        for j, i in enumerate(idx):
            end = idx[j + 1] if j + 1 < len(idx) else len(acc)
            cnt: dict[str, int] = {}
            for e in acc[i + 1:end]:
                if e["off"] == off or (e["op"] == "r" and e["off"] in polled):
                    continue
                k = _key(e["op"], e["off"])
                cnt[k] = cnt.get(k, 0) + 1
            spans.append((acc[i]["value"], cnt, j + 1 == len(idx)))
        for shift in (0, 8, 16, 24):
            ns = [((v >> shift) & 0xFF, cnt, last) for v, cnt, last in spans]
            live = [(n, cnt, last) for n, cnt, last in ns if n > 0]
            if len(live) < 2 or len({n for n, _, _ in live}) < 2:
                continue
            keys = set()
            for _, cnt, _ in live:
                keys |= set(cnt)
            # A key never more often than the count (the recording's last
            # interval may stop short).
            keys = sorted(k for k in keys if all(cnt.get(k, 0) <= n for n, cnt, _ in live))
            found = None
            for size in (1, 2, 3):
                for combo in _combos(keys, size):
                    ok = all(sum(cnt.get(k, 0) for k in combo) == n or
                             (last and sum(cnt.get(k, 0) for k in combo) < n) for n, cnt, last in live)
                    if ok:
                        found = combo
                        break
                if found:
                    break
            if found:
                out.append({"load": _key("w", off), "shift": shift, "width": 8, "dec": list(found)})
    return out


# -- a free-running counter: captured, compared ------------------------------------------------


def _fit_counter(samples: list[tuple[int, int]], width: int):
    """Samples (t, value) of a counter `((t - base) // period) & mask`:
    the narrowest mask (8, 16, 24, 32 bits, up to `width`), an integer
    period and the range of bases every sample fits exactly, as
    (period, mask, lo, hi); None when none does. Three distinct values at
    least; the values are unwrapped in time order (less than a whole span
    between two samples)."""
    samples = sorted(set(samples))
    if len(samples) < 3 or len({v for _, v in samples}) < 3:
        return None
    for w in (8, 16, 24, 32):
        if w > width:
            break
        m = (1 << w) - 1
        if any(v > m for _, v in samples):
            continue
        us = [samples[0][1]]
        for (_, a), (_, b) in zip(samples, samples[1:]):
            us.append(us[-1] + ((b - a) & m))
        dt, dv = samples[-1][0] - samples[0][0], us[-1] - us[0]
        if dv <= 0 or dv > dt:
            continue
        p0 = dt / dv
        for p in sorted({max(1, int(p0) - 1), max(1, int(p0)), int(p0) + 1}):
            lo = max(t - (u + 1) * p + 1 for (t, _), u in zip(samples, us))
            hi = min(t - u * p for (t, _), u in zip(samples, us))
            if lo <= hi:
                return (p, m, lo, hi)
    return None


def _count(timer: dict, t: int, base: int | None) -> int:
    if base is None or t is None or t < base:
        return 0
    return ((t - base) // timer["period"]) & timer["mask"]


class _TimerBase:
    """The device timer's base as the runtime keeps it: from its start
    event's time (each occurrence), or the fitted base from the outset."""

    def __init__(self, timer: dict):
        self.timer = timer
        self.base = None if timer.get("start") else timer["base"]

    def see(self, e: dict) -> bool:
        if self.timer.get("start") and e["op"] == "w" and _ek(e) == self.timer["start"]:
            self.base = e.get("t")
            return True
        return False

    def value(self, t) -> int:
        return _count(self.timer, t, self.base)


def _timer_with_start(evs: list[dict], fit, first_t: int) -> list[dict]:
    """The timers a fit allows: started by a write (the base is its
    time, the last occurrence before the first sample, in the fit's range
    modulo the span) -- what carries to another firmware -- else at the
    fit's base."""
    p, m, lo, hi = fit
    span = (m + 1) * p
    out = []
    last: dict[str, int] = {}
    seen: dict[str, int] = {}
    for e in evs:
        if "op" not in e or e["op"] != "w":
            continue
        seen[_ek(e)] = seen.get(_ek(e), 0) + 1
        if e.get("t") is not None and e["t"] <= first_t:
            last[_ek(e)] = e["t"]
    # The latest first; of writes at one instant, the one written least
    # (a start task, not a register the firmware keeps writing).
    for k, t in sorted(last.items(), key=lambda kv: (-kv[1], seen[kv[0]], kv[0])):
        if (t - lo) % span <= hi - lo:
            out.append({"period": p, "mask": m, "base": t, "start": k})
    out.append({"period": p, "mask": m, "base": hi})
    return out


class _FlagState:
    """An event flag as the runtime keeps it: its bit, and since when the
    timer reaching the compare value sets it (the later of the flag's
    last write, the compare value's last change, the timer's start)."""

    def __init__(self):
        self.bit, self.since = 0, None

    def settle(self, timer: dict, base, cval, now: int) -> None:
        if not self.bit and cval is not None and base is not None and self.since is not None:
            x = _next_match(timer, base, [cval], self.since)
            if x is not None and x <= now:
                self.bit = 1


def _flag_fits(evs: list[dict], off: int, mask: int, cmp: int, timer: dict, caps) -> bool:
    """Does bit `mask` of `off` read as an event flag -- set when the
    timer reaches the value in `cmp` (as written or captured), else what
    was last written to it (the nRF TIMER's EVENTS_COMPARE[n] and
    CC[n]) -- in every read of the recording?"""
    caps = caps or {}
    tb = _TimerBase(timer)
    fl = _FlagState()
    cval = None
    for e in evs:
        if "op" not in e:
            continue
        t = e.get("t")
        if t is None:
            return False
        if e["op"] == "w":
            k = _ek(e)
            start = timer.get("start") == k
            if start or e["off"] == cmp or cmp in caps.get(k, ()):
                fl.settle(timer, tb.base, cval, t)
                tb.see(e)
                if e["off"] == cmp:
                    cval = e["value"]
                elif cmp in caps.get(k, ()):
                    cval = tb.value(t)
                fl.since = t
            if e["off"] == off:
                fl.bit, fl.since = (1 if e["value"] & mask else 0), t
        elif e["off"] == off:
            fl.settle(timer, tb.base, cval, t)
            if fl.bit != (1 if e["value"] & mask else 0):
                return False
    return True


def _capture_pairs(evs: list[dict]) -> dict[tuple[int, str], list[tuple[int, int, bool]]]:
    """(register, write key) -> samples (t of the write, value read,
    whether it is the register's own last write) for each read that
    follows such a write, to another register, with no write between: a
    counter a task samples (the nRF TIMER's CAPTURE[n] into CC[n])."""
    out: dict[tuple[int, str], list] = {}
    last = None  # (key, t, offset) of the last write in the window
    wrote: dict[int, int] = {}  # register -> its last value written
    for e in evs:
        if "op" not in e:
            continue
        if e["op"] == "w":
            last = (_ek(e), e.get("t"), e["off"])
            wrote[e["off"]] = e["value"]
            continue
        if last is None or last[2] == e["off"] or last[1] is None:
            continue
        out.setdefault((e["off"], last[0]), []).append((last[1], e["value"], wrote.get(e["off"]) == e["value"]))
    return out


def _combos(items, k):
    if k == 0:
        yield ()
        return
    for i, x in enumerate(items):
        for rest in _combos(items[i + 1:], k - 1):
            yield (x,) + rest


# -- the inference, per register ----------------------------------------------------------


def _fit_bit(samples: list[tuple[int, int]]):
    """(k, bit) samples of one event -> (v0, K, v1): v0 for reads k < K,
    v1 from K on (K = 0: v1 at once). None when no such switch fits."""
    by_k: dict[int, int] = {}
    for k, b in samples:
        if by_k.setdefault(k, b) != b:
            return None
    ks = sorted(by_k)
    v0 = by_k[ks[0]]
    switch = next((i for i, k in enumerate(ks) if by_k[k] != v0), None)
    if switch is None:
        return (v0, 0, v0)
    if any(by_k[k] == v0 for k in ks[switch:]):
        return None
    if switch == 0:
        return (v0, 0, v0)
    return (v0, ks[switch - 1] + 1, 1 - v0)


def _rule_samples(evs: list[dict], off: int):
    """Per read of `off`: (the last event's key, the written value or
    None, reads of `off` since it, the value read, its index)."""
    last = ("reset", None)
    k = 0
    out = []
    for e in evs:
        if "op" not in e:
            continue
        if e["off"] == off and e["op"] == "r":
            out.append((last[0], last[1], k, e["value"]))
            k += 1
            continue
        last = (_ek(e), _ev(e))
        k = 0
    return out


def _fit_rules(samples, bits: int, width: int):
    """Event rules for each bit in `bits`: {bit: {key: (v0, K, v1)}} for
    the bits explained, and the mask of those that are not."""
    explained: dict[int, dict] = {}
    unexplained = 0
    for b in range(width):
        if not bits >> b & 1:
            continue
        table: dict[str, tuple] = {}
        ok = True
        groups: dict[str, list] = {}
        for key, val, k, v in samples:
            groups.setdefault(key, []).append((val, k, v >> b & 1))
        for key, ss in groups.items():
            fit = _fit_bit([(k, x) for _, k, x in ss])
            if fit is not None:
                table[key] = fit
                continue
            # A write, split by the value written (a countdown's "/0"
            # event: by the value that loaded it).
            if any(val is None for val, _, _ in ss):
                ok = False
                break
            byv: dict[int, list] = {}
            for val, k, x in ss:
                byv.setdefault(val, []).append((k, x))
            for val, s2 in byv.items():
                f2 = _fit_bit(s2)
                if f2 is None:
                    ok = False
                    break
                table[f"{key}={val:#x}"] = f2
            if not ok:
                break
        if ok:
            explained[b] = table
        else:
            unexplained |= 1 << b
    return explained, unexplained


def _group_rules(explained: dict[int, dict]) -> list[dict]:
    """Bits with the same events and the same K per event are one mask:
    [{mask, init: [v0, K, v1], on: {key: [v0, K, v1]}}] with v0/v1 as
    values over the mask."""
    groups: dict[tuple, dict] = {}
    for b, table in sorted(explained.items()):
        sig = tuple(sorted((k, f[1]) for k, f in table.items()))
        g = groups.setdefault(sig, {"mask": 0, "on": {}})
        g["mask"] |= 1 << b
        for k, (v0, kk, v1) in table.items():
            r = g["on"].setdefault(k, [0, kk, 0])
            r[0] |= v0 << b
            r[2] |= v1 << b
    out = []
    for g in groups.values():
        init = g["on"].pop("reset", None)
        out.append({"mask": g["mask"], "init": init or [0, 0, 0], "on": dict(sorted(g["on"].items()))})
    return out


def _counter(reads: list[dict], width: int):
    """A counter: three or more reads, increasing modulo the width, the
    value linear in the clock to within one tick (`period` clock units a
    tick, or `mul` ticks a unit), or without a clock a constant step per
    read. None otherwise."""
    if len(reads) < 3 or len({r["value"] for r in reads}) < 3:
        return None
    m = _mask(width // 8)
    half = 1 << (width - 1)
    vals = [reads[0]["value"]]
    for a, b in zip(reads, reads[1:]):
        d = (b["value"] - a["value"]) & m
        if d >= half:
            return None
        vals.append(vals[-1] + d)
    if vals[-1] == vals[0]:
        return None
    ts = [r.get("t") for r in reads]
    if all(t is not None for t in ts) and ts[-1] > ts[0]:
        dt, dv = ts[-1] - ts[0], vals[-1] - vals[0]
        if dv <= dt:
            period = max(1, round(dt / dv))
            pred = [vals[0] + (t - ts[0]) // period for t in ts]
            c = {"period": period, "base": ts[0] - vals[0] * period, "mask": m}
        else:
            mul = round(dv / dt)
            pred = [vals[0] + (t - ts[0]) * mul for t in ts]
            c = {"mul": mul, "v0": vals[0], "t0": ts[0], "mask": m}
        if all(abs(p - v) <= 1 for p, v in zip(pred, vals)):
            return c
        return None
    steps = {b - a for a, b in zip(vals, vals[1:])}
    if len(steps) == 1:
        return {"step": steps.pop(), "v0": reads[0]["value"], "mask": m}
    return None


def _console(writes: list[dict]) -> bool:
    """Bytes, mostly text: a transmit register (if reads do not give
    them back: the FE310's txdata is read for its FULL bit)."""
    if len(writes) < 4 or any(w["value"] > 0xFF for w in writes) or len({w["value"] for w in writes}) < 4:
        return False
    if not any(65 <= w["value"] <= 122 for w in writes):
        return False
    text = sum(1 for w in writes if 32 <= w["value"] < 127 or w["value"] in (9, 10, 13))
    return text * 4 >= len(writes) * 3


def infer_register(evs: list[dict], off: int, timer: dict | None = None, capture=(), flag_cmps=(),
                   flag_caps=None) -> dict:
    """The register at `off` from the window's events: its descriptor
    (what the draft's table holds) and what it is, in words. `capture`:
    the events that store the device's `timer` in it, as a write does;
    `flag_cmps`: the registers whose value the timer reaching may set a
    bit of it (`flag_caps`: the device's captures, {key: [registers]})."""
    reads = [e for e in evs if "op" in e and e["off"] == off and e["op"] == "r"]
    writes = [e for e in evs if "op" in e and e["off"] == off and e["op"] == "w"]
    size = max(e["size"] for e in reads + writes)
    width = 8 * size
    m = _mask(size)
    d: dict = {"offset": off, "size": size, "reads": len(reads), "writes": len(writes)}
    if not reads:
        d.update(kind="console" if _console(writes) else "wo", echo=m, reset=0)
        if d["kind"] == "console":
            d["console"] = True
        return d
    capture = set(capture) if timer else set()
    tb = _TimerBase(timer) if capture else None
    # 1. echo: what a read gives back from the last write (or capture).
    echo, seen_after_write = m, False
    store = None
    pre: list[int] = []
    for e in evs:
        if "op" not in e:
            continue
        if tb is not None:
            tb.see(e)
        if e["off"] != off:
            if capture and e["op"] == "w" and _ek(e) in capture:
                store = tb.value(e.get("t")) & m
            continue
        if e["op"] == "w":
            store = e["value"] & m
        elif store is None:
            pre.append(e["value"])
        else:
            seen_after_write = True
            echo &= ~(e["value"] ^ store) & m
    if not seen_after_write:
        echo = 0
    for v in pre:  # bits that varied before the first write are not echo
        echo &= ~(v ^ pre[0]) & m
    reset = (pre[0] & echo) if pre else 0
    if echo:
        # Echo bits must also not be explained better as fixed: a bit
        # every read and every write holds at one value is fixed.
        same = m
        for e in reads + writes:
            same &= ~(e["value"] ^ reads[0]["value"]) & m
        echo &= ~same
        reset &= echo
    # 2. fixed: the same in every read.
    rest = m & ~echo
    fixedmask = rest
    for r in reads:
        fixedmask &= ~(r["value"] ^ reads[0]["value"])
    fixed = reads[0]["value"] & fixedmask
    varying = rest & ~fixedmask
    d.update(echo=echo, reset=reset, fixed=fixed)
    parts = []
    if not echo & 0xFF and _console(writes):
        d["console"] = True
        parts.append("console")
    if capture and echo:
        d["capture"] = sorted(capture)
        parts.append("capture")
    if echo and (writes or not capture):
        parts.append("rw")
    if not varying:
        d["kind"] = "+".join(parts) if parts else "const"
        return d
    # 3. a counter (the whole register).
    if not echo:
        c = _counter(reads, width)
        if c is not None:
            d.update(kind="counter", counter=c, fixed=0, echo=0, reset=0)
            return d
    # 4. event rules, bit by bit.
    explained, unexplained = _fit_rules(_rule_samples(evs, off), varying, width)
    rules = _group_rules(explained)
    if rules:
        d["rules"] = rules
        parts.append("status")
    # 5. an event flag the timer sets reaching a compare value.
    if unexplained and timer and flag_cmps:
        flags = []
        for b in range(width):
            if not unexplained >> b & 1:
                continue
            for c in flag_cmps:
                if c != off and _flag_fits(evs, off, 1 << b, c, timer, flag_caps):
                    flags.append({"mask": 1 << b, "cmp": c})
                    unexplained &= ~(1 << b)
                    break
        if flags:
            d["flags"] = flags
            parts.append("flag")
    # 6. the rest replayed, from each event that changes it.
    if unexplained:
        d["replay"] = _replay(evs, off, unexplained)
        parts.append("replay")
    d["kind"] = "+".join(parts)
    return d


def _replay(evs: list[dict], off: int, mask: int) -> dict:
    """The bits in `mask` replayed: an event *changes* them when a read
    right after it differs from the read before it; each occurrence of
    such an event starts a trajectory (the reads until the next one, run-
    length coded, the last value held). Polls between events that change
    nothing (a status register read while waiting for data) then do not
    shift a data register's values, and a status register polled longer
    or shorter than in the recording stays in step with the firmware's
    writes. With no such event it is the recording's values in order.
    A read of a register the firmware polls (read twice in a row) is no
    such event: how often it happens is the firmware's timing, not the
    device's."""
    acc = [e for e in evs if "op" in e]
    polled = {a["off"] for a, b in zip(acc, acc[1:]) if a["op"] == b["op"] == "r" and a["off"] == b["off"]}
    prev, last, changes = None, None, set()
    for e in acc:
        if e["off"] == off and e["op"] == "r":
            v = e["value"] & mask
            if prev is not None and v != prev and last is not None:
                changes.add(last)
            prev, last = v, None
        elif not (e["op"] == "r" and e["off"] in polled):
            last = _ek(e)
    on: dict[str, list[list[int]]] = {"reset": [[]]}
    cur = on["reset"][0]
    order: list[list[int]] = [cur]
    for e in evs:
        if "op" not in e:
            continue
        if e["off"] == off and e["op"] == "r":
            v = e["value"] & mask
            if cur and cur[-2] == v:
                cur[-1] += 1
            else:
                cur += [v, 1]
            continue
        k = _ek(e)
        if k in changes:
            cur = []
            on.setdefault(k, []).append(cur)
            order.append(cur)
    # An occurrence no read followed answers what the next read was.
    nxt = None
    for t in reversed(order):
        if t:
            nxt = t[0]
        elif nxt is not None:
            t += [nxt, 1]
    for t in order:
        if not t:
            t += [prev if prev is not None else 0, 1]
    # Consecutive occurrences with the same trajectory: [times, trajectory].
    packed: dict[str, list] = {}
    for k, ts in on.items():
        out: list = []
        for t in ts:
            if out and out[-1][1] == t:
                out[-1][0] += 1
            else:
                out.append([1, t])
        packed[k] = out
    return {"mask": mask, "on": packed}


# -- the interrupt -------------------------------------------------------------------------


def _ekey(r: dict):
    """An exception entry's interrupt: (exception number, the source its
    handler claimed from an interrupt controller, or None)."""
    return (r["exc"], r.get("src"))


def claim_sources(recs: list[dict], ic_ranges=(), skip=False) -> list[dict]:
    """The recording with each exception entry whose handler starts by
    claiming an interrupt -- its first access a read, nonzero, from the
    interrupt controller (`ic_ranges`) or written back to the same
    address before the next exception (a PLIC's claim and completion) --
    marked with the value claimed (`src`): off the M profile every
    device's interrupt is the same exception (RISC-V's machine external
    interrupt) and the source tells them apart. `skip`: the M profile,
    whose exception number is the interrupt already."""
    if skip:
        return recs
    out = list(recs)
    n = len(recs)
    for i, r in enumerate(recs):
        if "exc" not in r or r["event"] != "enter":
            continue
        j = i + 1
        while j < n and "op" not in recs[j] and "exc" not in recs[j]:
            j += 1
        if j >= n or recs[j].get("op") != "r" or not recs[j]["value"]:
            continue
        a, v = recs[j]["addr"], recs[j]["value"]
        ok = any(lo <= a < hi for lo, hi in ic_ranges)
        k = j + 1
        while not ok and k < n and "exc" not in recs[k]:
            x = recs[k]
            ok = x.get("op") == "w" and x["addr"] == a and x["value"] == v
            k += 1
        if ok:
            out[i] = dict(r, src=v)
    return out


def _returns(recs) -> bool:
    return any(r.get("event") == "return" for r in recs if "exc" in r)


def irq_owners(recs: list[dict]) -> dict[tuple, int]:
    """(exception number, claimed source) -> the address its handler
    accesses first (after the claim), most often: the device that raised
    it starts its handler (its status or event register), while the
    devices the handler then drives (a display timer writing GPIO) do
    not. A recording with no exception returns (RISC-V's) ends a handler
    at the next entry."""
    nested = _returns(recs)
    stack: list[list] = []
    firsts: dict[tuple, dict[int, int]] = {}
    for r in recs:
        if "exc" in r:
            if r["event"] == "enter":
                if not nested:
                    stack.clear()
                stack.append([_ekey(r), None, "src" in r])
            elif stack:
                stack.pop()
            continue
        if "op" in r and stack and stack[-1][1] is None:
            if stack[-1][2]:
                stack[-1][2] = False  # the claim itself
                continue
            stack[-1][1] = r["addr"]
            c = firsts.setdefault(stack[-1][0], {})
            c[r["addr"]] = c.get(r["addr"], 0) + 1
    return {n: max(c.items(), key=lambda kv: (kv[1], -kv[0]))[0] for n, c in firsts.items()}


def _next_match(timer: dict, base, vals, now: int):
    """When the timer next equals one of `vals` after `now` (a value it
    equals now: a whole span on), or None. The Lua runtime's `cmp_next`."""
    if base is None or not vals:
        return None
    p, m = timer["period"], timer["mask"]
    n = (now - base) // p
    c = n & m
    best = None
    for v in vals:
        d = ((v & m) - c) & m
        if d == 0:
            d = m + 1
        x = base + (n + d) * p
        if best is None or x < best:
            best = x
    return best


def _compare_check(evs: list[dict], key, timer: dict, regs, capmap, lower: str) -> bool:
    """The interrupt raised when the timer reaches the value in any of
    `regs` (as last written or captured), lowered by `lower`: does it give
    the recording's entries, each at or after a raise and none missing?
    The runtime's rule, run over the recording."""
    tb = _TimerBase(timer)
    vals: dict[int, int] = {}
    x = None
    high = False
    pending: list[int] = []
    entries = 0

    def fire_until(t):
        nonlocal x, high
        while x is not None and x <= t:
            if not high:
                high = True
                pending.append(x)
            x = _next_match(timer, tb.base, vals.values(), x)

    for e in evs:
        t = e.get("t")
        if t is None:
            return False
        fire_until(t)
        if "exc" in e:
            if e["event"] == "enter" and _ekey(e) == key:
                if not pending:
                    return False
                pending.pop(0)
                entries += 1
            continue
        k = _ek(e)
        if high and (lower == "any" or k == lower):
            # The access that lowers it, before the entry it raised: not
            # the handler's, so not this rule's interrupt.
            if pending:
                return False
            high = False
        moved = tb.see(e)
        if e["op"] == "w":
            if e["off"] in regs:
                vals[e["off"]] = e["value"]
                moved = True
            for o in capmap.get(k, ()):
                if o in regs:
                    vals[o] = tb.value(t)
                    moved = True
        if moved:
            x = _next_match(timer, tb.base, vals.values(), t)
    return entries > 0 and len(pending) <= 1


def _fit_compare(evs: list[dict], key, entries: list[int], timer, capmap, lower):
    """A compare timer: the interrupt at the instant the device's timer
    reaches the value written (or captured) into one of its registers.
    With a timer (from captures) the registers whose value the timer
    shows at each entry; without one, the timer fitted from the entries
    and the values written before them. (timer, registers) when the
    rule gives every recorded entry (`_compare_check`), else None."""
    if any(t is None for t in entries) or not entries:
        return None
    # The registers' values at each entry, as written (or captured).
    cur: dict[int, int] = {}
    at: list[dict[int, int]] = []
    tb = _TimerBase(timer) if timer else None
    written: dict[int, int] = {}
    for e in evs:
        if "exc" in e:
            if e["event"] == "enter" and _ekey(e) == key:
                at.append(dict(cur))
            continue
        if tb is not None:
            tb.see(e)
        if e["op"] == "w":
            cur[e["off"]] = e["value"]
            written[e["off"]] = written.get(e["off"], 0) + 1
            if tb is not None:
                for o in capmap.get(_ek(e), ()):
                    cur[o] = tb.value(e.get("t"))
    if len(at) != len(entries):
        return None
    tried = []
    if timer:
        tried.append(timer)
    else:
        for off, n in sorted(written.items(), key=lambda kv: -kv[1]):
            if n < 2:
                continue
            samples = [(t, a[off]) for t, a in zip(entries, at) if off in a]
            fit = _fit_counter(samples, 32)
            if fit:
                tried += _timer_with_start(evs, fit, entries[0])
    for tm in tried:
        tb = _TimerBase(tm)
        # The base at each entry, as the runtime has it then.
        bases = []
        i = 0
        for e in evs:
            if "exc" in e:
                if e["event"] == "enter" and _ekey(e) == key:
                    bases.append(tb.base)
                continue
            tb.see(e)
        cands = []
        for t, a, b in zip(entries, at, bases):
            c = _count(tm, t, b)
            cands.append({o for o, v in a.items() if (v & tm["mask"]) == c})
        if any(not c for c in cands):
            continue
        regs: set[int] = set()
        left = list(cands)
        while left:
            # The register that explains most entries left; of equals, the
            # one written least (a compare value is set and kept, an event
            # register the handler clears is written every time), then the
            # one nearest those picked (compare registers sit together).
            pick = max(sorted({o for c in left for o in c}),
                       key=lambda o: (sum(1 for c in left if o in c), -written.get(o, 0),
                                      -min((abs(o - r) for r in regs), default=0)))
            regs.add(pick)
            left = [c for c in left if pick not in c]
        if _compare_check(evs, key, tm, regs, capmap, lower):
            return tm, sorted(regs)
    return None


def infer_irqs(evs: list[dict], owned=None, timer: dict | None = None, capmap=None, compare: bool = True):
    """The interrupts whose handlers touch the window, each with when the
    device raises it and what lowers it: ([irq], the timer a compare rule
    uses). `owned`: only these (exception, source) keys (`irq_owners`:
    the ones whose handlers begin here).

    The trigger of an entry is the window's last access before it (not a
    read of a polled register: how often that happens is the firmware's
    timing); "reset" when there is none. One delay per trigger event is a
    rule ("after"); else entries at a steady interval are "periodic";
    else a compare timer, raised when the device's timer reaches a value
    written (`_fit_compare`), if one gives every entry; else the delay is
    replayed per occurrence of each trigger event (an occurrence that
    raised nothing: -1)."""
    if not any("exc" in e for e in evs):
        return [], None
    capmap = capmap or {}
    nested = _returns(evs)
    acc = [e for e in evs if "op" in e]
    polled = {a["off"] for a, b in zip(acc, acc[1:]) if a["op"] == b["op"] == "r" and a["off"] == b["off"]}
    stack: list[tuple] = []
    episodes: dict[tuple, list[dict]] = {}
    cur: dict[int, dict] = {}
    trigger = None              # (key, occurrence, t)
    count: dict[str, int] = {}  # occurrences of each event so far
    for e in evs:
        if "exc" in e:
            n = _ekey(e)
            if e["event"] == "enter":
                if not nested:
                    stack.clear()
                ep = {"exc": n, "t": e.get("t"), "trigger": trigger, "first": None, "accesses": 0}
                stack.append(n)
                cur[len(stack)] = ep
                episodes.setdefault(n, []).append(ep)
            elif stack:
                stack.pop()
            continue
        if stack:
            ep = cur[len(stack)]
            ep["accesses"] += 1
            if ep["first"] is None:
                ep["first"] = e
        if e["op"] == "r" and e["off"] in polled:
            continue
        k = _ek(e)
        trigger = (k, count.get(k, 0), e.get("t"))
        count[k] = count.get(k, 0) + 1
    out = []
    used = None
    for n, eps in sorted(episodes.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
        mine = [ep for ep in eps if ep["accesses"]]
        if not mine or (owned is not None and n not in owned):
            continue
        irq: dict = {"exc": n[0], "entries": len(mine)}
        if n[1] is not None:
            irq["source"] = n[1]
        # Lowered by the access the handler starts with.
        firsts = {_ek(ep["first"]) for ep in mine}
        irq["lower"] = sorted(firsts) if len(firsts) == 1 else ["any"]
        ts = [ep["t"] for ep in mine]
        if any(t is None for t in ts):
            irq["mode"] = "none"
            out.append(irq)
            continue
        if len(mine) == len(eps):
            irq["_key"], irq["_ts"] = n, ts
        delays: dict[str, dict[int, int]] = {}
        for ep in mine:
            k, j, t0 = ep["trigger"] or ("reset", 0, 0)
            if t0 is None:
                break
            delays.setdefault(k, {}).setdefault(j, max(0, ep["t"] - t0))
        else:
            occ = {k: (count.get(k, 0) if k != "reset" else 1) for k in delays}
            irq["precision"] = {k: [len(d), occ[k]] for k, d in sorted(delays.items())}
            clean = all(len(set(d.values())) == 1 and len(d) == occ[k] for k, d in delays.items())
            per = None if clean else _periodic(ts)
            if per is None:
                on = {}
                for k, d in sorted(delays.items()):
                    seq = [d.get(j, -1) for j in range(occ[k])]
                    rle: list[list[int]] = []
                    for x in seq:
                        if rle and rle[-1][1] == x:
                            rle[-1][0] += 1
                        else:
                            rle.append([1, x])
                    on[k] = rle
                irq.update(mode="after", on=on)
                out.append(irq)
                continue
            irq.pop("precision")
            irq.update(mode="periodic", first=ts[0], period=per)
            out.append(irq)
            continue
        per = _periodic(ts)
        if per is not None:
            irq.update(mode="periodic", first=ts[0], period=per)
        else:
            irq.update(mode="times", times=ts)
        out.append(irq)
    # Delays no one rule gives (replayed per occurrence, or the recorded
    # instants): a compare timer, if one gives every entry.
    for irq in out:
        n, ts = irq.pop("_key", None), irq.pop("_ts", None)
        replayed = irq["mode"] == "times" or (irq["mode"] == "after" and
                                              not all(len(v) == 1 for v in irq["on"].values()))
        if n is None or not replayed or not compare:
            continue
        cmp = _fit_compare(evs, n, ts, used or timer, capmap, irq["lower"][0])
        if cmp is not None:
            used = cmp[0]
            for k in ("on", "precision", "times"):
                irq.pop(k, None)
            irq.update(mode="compare", regs=cmp[1])
    return out, used


def _periodic(ts: list[int]):
    if len(ts) < 3:
        return None
    iv = sorted(b - a for a, b in zip(ts, ts[1:]))
    if iv[0] <= 0 or iv[-1] > iv[0] * 1.05:
        return None
    return iv[len(iv) // 2]


def _m_profile(cpu: str | None) -> bool:
    return cpu is None or cpu.startswith("cortex-m")


def _m_machine(machine: dict | None) -> bool:
    """A machine file of the M profile (its `cpu` a Cortex-M, or its
    `arch` armv6m/armv7m/armv8m...)."""
    arch = str((machine or {}).get("arch", ""))
    return str((machine or {}).get("cpu") or "").startswith("cortex-m") or (
        arch.startswith("armv") and arch.endswith("m"))


def machine_irq(exc: int, cpu: str | None, source: int | None = None, ic_kind: str | None = None) -> int | None:
    """The machine file's `irq` for an interrupt: on the M profile
    exception 16 + n is IRQ n; behind a PLIC (`interrupt_controller`
    kind "plic") the source the handler claimed; elsewhere unknown (the
    JSON gives the exception and the source for the user to wire)."""
    if source is not None and ic_kind == "plic":
        return source
    if source is None and exc >= 16 and _m_profile(cpu):
        return exc - 16
    return None


def ic_ranges(machine: dict | None) -> list[tuple[int, int]]:
    """The machine's own interrupt controller and timer: a CLINT's 64 KiB,
    a PLIC's 64 MiB (QEMU virt's layout) and its CLINT."""
    ic = (machine or {}).get("interrupt_controller")
    if not isinstance(ic, dict) or ic.get("base") is None:
        return []
    lo = hwtrace.num(ic["base"])
    if ic.get("kind") == "plic":
        clint = hwtrace.num(ic.get("clint_base", 0x2000000))
        return [(lo, lo + 0x4000000), (clint, clint + 0x10000)]
    return [(lo, lo + 0x10000)]


# -- the draft as a whole ------------------------------------------------------------------


def _infer_regs(evs, timer=None, capmap=None, flags=False):
    """Every register of the window; `flags`: with event flags the timer
    sets (any register written or captured may hold the compare value)."""
    capmap = capmap or {}
    by_reg: dict[int, list[str]] = {}
    for k, offs in capmap.items():
        for o in offs:
            by_reg.setdefault(o, []).append(k)
    offs = sorted({e["off"] for e in evs if "op" in e})
    cmps = sorted({e["off"] for e in evs if "op" in e and e["op"] == "w"} | set(by_reg)) if flags else ()
    return [infer_register(evs, o, timer, by_reg.get(o, ()), cmps, capmap) for o in offs]


def _timers(evs: list[dict]):
    """The device timers the recording's captures allow (`_capture_pairs`:
    the pair with most samples that fits), each with the captures that
    fit it: [(timer, {write key: [registers]})]."""
    pairs = _capture_pairs(evs)
    sizes = {e["off"]: e["size"] for e in evs if "op" in e}
    for (off, k), samples in sorted(pairs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        fit = _fit_counter([(t, v) for t, v, _ in samples], 8 * sizes[off])
        if not fit:
            continue
        out = []
        for tm in _timer_with_start(evs, fit, min(t for t, _, _ in samples)):
            capmap: dict[str, list[int]] = {}
            # A capture changes what the register reads: an event after
            # which it reads only what was written to it is no capture.
            for (o, kk), ss in sorted(pairs.items()):
                if (len({v for _, v, _ in ss}) > 1 and not all(own for _, _, own in ss)
                        and all(_count(tm, t, tm["base"]) == v for t, v, _ in ss)):
                    capmap.setdefault(kk, []).append(o)
            # With no capture left the timer may still be a compare's.
            out.append((tm, capmap))
        return out
    return []


def infer(recs: list[dict], window: dict, names=None, owners=None, beyond: bool = True) -> dict:
    """One window's draft: its registers and interrupts (`owners`:
    `irq_owners` of the recording, computed here if not given). Beyond
    the per-register rules: a countdown a write loads, a timer its
    registers capture, an interrupt at the timer's compare -- each kept
    only when the draft then replays less of the recording and still
    answers every read as recorded (`beyond` False: none of them, the
    draft as PLAN.md M31 RE-2 made it)."""
    if owners is None:
        owners = irq_owners(recs)
    lo, hi = window["base"], window["base"] + window["size"]
    owned = {n for n, a in owners.items() if lo <= a < hi}

    def build(cd=None, timer=None, capmap=None):
        evs = device_events(recs, lo, window["size"], cd)
        model = dict(window)
        model["registers"] = _infer_regs(evs, timer, capmap)
        model["irqs"], used = infer_irqs(evs, owned, timer, capmap, beyond)
        model["accesses"] = sum(1 for e in evs if "op" in e)
        tm = used or (timer if any(r.get("capture") for r in model["registers"]) else None)
        if tm:
            model["timer"] = tm
            regs = _infer_regs(evs, tm, capmap if tm is timer else None, flags=True)
            if any(r.get("flags") for r in regs):
                model["registers"] = regs
        if cd:
            model["countdown"] = cd
        return model, evs

    best, evs = build()
    score = replay_left(best)["values"]
    for cd in _countdown_candidates(evs) if beyond else ():
        m2, _ = build(cd)
        s2 = replay_left(m2)["values"]
        if s2 < score and _exact(m2, recs):
            best, score = m2, s2
    cd = best.get("countdown")
    for tm, capmap in _timers(device_events(recs, lo, window["size"], cd)) if beyond else ():
        m2, _ = build(cd, tm, capmap)
        s2 = replay_left(m2)["values"]
        # A capture says what a counter read also says, and more (the
        # value held until the next capture): taken at an equal score.
        if (s2 < score or (s2 == score and "timer" in m2 and "timer" not in best)) and _exact(m2, recs):
            best, score = m2, s2
            break
    if names:
        for r in best["registers"]:
            nm = names(window["base"] + r["offset"])
            if nm:
                r["name"] = nm
    return best


def _exact(model: dict, recs: list[dict]) -> bool:
    a = agreement(model, recs)
    return a["agree"] == a["reads"]


def replay_left(model: dict) -> dict:
    """What the draft still replays rather than says as a rule: the
    recorded values in its replay trajectories, delays replayed per
    occurrence and recorded instants (`values`), and the Lua lines they
    take (`lines`, as `lua_source` writes them)."""
    values = lines = 0
    for r in model["registers"]:
        rp = r.get("replay")
        if rp:
            values += sum(len(t) // 2 for ts in rp["on"].values() for _, t in ts)
            lines += len(_replay_lua(rp).splitlines())
    for q in model["irqs"]:
        if q["mode"] == "after" and not all(len(v) == 1 for v in q["on"].values()):
            values += sum(len(v) for v in q["on"].values())
            lines += len(_irq_lua(q))
        elif q["mode"] == "times":
            values += len(q["times"])
            lines += len(_irq_lua(q))
    return {"values": values, "lines": lines}


class Sim:
    """The draft's runtime, in Python: what the Lua answers, given the
    same accesses (and the clock, for counters)."""

    def __init__(self, model: dict):
        self.regs = {r["offset"]: r for r in model["registers"]}
        self.store = {o: r.get("reset", 0) for o, r in self.regs.items()}
        self.mem: dict[int, int] = {}
        self.nreads = {o: 0 for o in self.regs}
        self.state = {o: [list(g["init"]) for g in r.get("rules", [])] for o, r in self.regs.items()}
        self.cnt = {o: [0] * len(r.get("rules", [])) for o, r in self.regs.items()}
        # The replayed bits: the trajectory (event, occurrence) and where in it.
        self.rkey = {o: "reset" for o in self.regs}
        self.ridx = {o: 0 for o in self.regs}
        self.rpos = {o: [0, 0] for o in self.regs}
        self.occ: dict[int, dict[str, list]] = {o: {} for o in self.regs}
        # The countdown (its count, the value that loaded it), the timer's
        # base and the captures by event.
        self.cd = model.get("countdown")
        self.cd_n, self.cd_v = 0, None
        self.timer = model.get("timer")
        self.tbase = None if not self.timer or self.timer.get("start") else self.timer["base"]
        self.caps: dict[str, list[int]] = {}
        for o, r in self.regs.items():
            for k in r.get("capture", ()):
                self.caps.setdefault(k, []).append(o)
        # Event flags: (register, flag, its state); the registers' last
        # values written or captured (a flag's compare value).
        self.flags = [(o, f, _FlagState()) for o, r in self.regs.items() for f in r.get("flags", ())]
        self.cmpv: dict[int, int] = {}

    def key(self, op, off, value):
        """The event's key, and the value its rules are split by (the
        countdown's "/0" events: the value that loaded it)."""
        k = _key(op, off)
        cd = self.cd
        if cd:
            if k == cd["load"]:
                fm = (1 << cd["width"]) - 1
                self.cd_n, self.cd_v = (value >> cd["shift"]) & fm, value & ~(fm << cd["shift"])
                return k, self.cd_v
            elif k in cd["dec"]:
                self.cd_n = max(0, self.cd_n - 1)
                if self.cd_n == 0:
                    return k + "/0", self.cd_v
        return k, (value if op == "w" else None)

    def count(self, t):
        return _count(self.timer, t, self.tbase)

    def _event(self, op, off, value, t=None):
        raw = value
        k, value = self.key(op, off, value)
        kv = f"{k}={value:#x}" if value is not None else None
        if op == "w" and self.timer:
            start = k == self.timer.get("start")
            capd = self.caps.get(k, ())
            hit = [(f, fs) for _, f, fs in self.flags if start or f["cmp"] == off or f["cmp"] in capd]
            for f, fs in hit:
                fs.settle(self.timer, self.tbase, self.cmpv.get(f["cmp"]), t)
            if start:
                self.tbase = t
            self.cmpv[off] = raw
            for o in capd:
                c = self.count(t)
                self.store[o] = c & _mask(self.regs[o]["size"])
                self.cmpv[o] = c
            for _, fs in hit:
                fs.since = t
        for ro, r in self.regs.items():
            if op == "r" and ro == off:
                continue
            for gi, g in enumerate(r.get("rules", [])):
                rule = (g["on"].get(kv) if kv else None) or g["on"].get(k)
                if rule:
                    self.state[ro][gi] = list(rule)
                    self.cnt[ro][gi] = 0
            rp = r.get("replay")
            if rp and k in rp["on"]:
                ents = rp["on"][k]
                p = self.occ[ro].get(k)
                if p is None:
                    p = [0, 1]
                else:
                    p[1] += 1
                    if p[1] > ents[p[0]][0] and p[0] + 1 < len(ents):
                        p = [p[0] + 1, 1]
                self.occ[ro][k] = p
                self.rkey[ro], self.ridx[ro] = k, p[0]
                self.rpos[ro] = [0, 0]

    def _replayed(self, off, r):
        t = r["replay"]["on"][self.rkey[off]][self.ridx[off]][1]
        pos = self.rpos[off]
        i = pos[0]
        v = t[i]
        pos[1] += 1
        if pos[1] >= t[i + 1] and i + 2 < len(t):
            pos[0], pos[1] = i + 2, 0
        return v

    def read(self, off, t=None):
        r = self.regs.get(off) or self.regs.get(off & ~3)
        if r is None:
            self._event("r", off, None, t)
            return self.mem.get(off, 0)
        o = r["offset"]
        c = r.get("counter")
        if c is not None:
            if "step" in c:
                v = (c["v0"] + c["step"] * self.nreads[o]) & c["mask"]
            elif "period" in c:
                v = ((t - c["base"]) // c["period"]) & c["mask"]
            else:
                v = (c["v0"] + (t - c["t0"]) * c["mul"]) & c["mask"]
        else:
            v = (self.store[o] & r.get("echo", 0)) | r.get("fixed", 0)
            for gi, g in enumerate(r.get("rules", [])):
                v0, kk, v1 = self.state[o][gi]
                v |= (v0 if self.cnt[o][gi] < kk else v1) & g["mask"]
            if r.get("replay"):
                v |= self._replayed(o, r) & r["replay"]["mask"]
            for fo, f, fs in self.flags:
                if fo == o:
                    fs.settle(self.timer, self.tbase, self.cmpv.get(f["cmp"]), t)
                    v |= f["mask"] if fs.bit else 0
        self.nreads[o] += 1
        for gi in range(len(self.cnt[o])):
            self.cnt[o][gi] += 1
        self._event("r", o, None, t)
        return v

    def write(self, off, value, t=None):
        r = self.regs.get(off) or self.regs.get(off & ~3)
        if r is None:
            self.mem[off] = value
        else:
            self.store[r["offset"]] = value & _mask(r["size"])
            off = r["offset"]
            for fo, f, fs in self.flags:
                if fo == off:
                    fs.bit, fs.since = (1 if value & f["mask"] else 0), t
        self._event("w", off, value, t)


def agreement(model: dict, recs: list[dict]) -> dict:
    """Replay the window's accesses through the draft: per register, the
    reads it answers as recorded."""
    sim = Sim(model)
    per: dict[int, list[int]] = {}
    first = None
    n = 0
    for e in device_events(recs, model["base"], model["size"]):
        if "op" not in e:
            continue
        if e["op"] == "w":
            sim.write(e["off"], e["value"], e.get("t"))
            continue
        v = sim.read(e["off"], e.get("t"))
        a = per.setdefault(e["off"], [0, 0])
        a[1] += 1
        if v == e["value"]:
            a[0] += 1
        elif first is None:
            first = {"index": n, "offset": _hex(e["off"]), "recorded": _hex(e["value"]), "draft": _hex(v)}
        n += 1
    return {"reads": sum(a[1] for a in per.values()), "agree": sum(a[0] for a in per.values()),
            "first_difference": first, "registers": {_hex(o): {"reads": a[1], "agree": a[0]} for o, a in sorted(per.items())}}


# -- the Lua -------------------------------------------------------------------------------

RUNTIME = r'''
-- The runtime: applies the tables above. A read gives
--   (last write or capture & echo) | fixed | each rule mask's v0 or v1 | the replayed bits
-- (or the counter); then every access is an event for the other
-- registers' rules and replays (a read of a register is not one for its own).
local CAPS, CMPREG = {}, {}
for off, r in pairs(REGS) do
  for _, k in ipairs(r.capture or {}) do
    CAPS[k] = CAPS[k] or {}
    table.insert(CAPS[k], off)
  end
end
for _, q in ipairs(IRQS) do
  if q.mode == "compare" then for _, off in ipairs(q.regs) do CMPREG[off] = true end end
end
local FLAGS = {}
for off, r in pairs(REGS) do
  for _, f in ipairs(r.flags or {}) do table.insert(FLAGS, { reg = off, mask = f.mask, cmp = f.cmp }) end
end

-- The event's key ("w:0x28"; "w:0x28/0" when it leaves the countdown at
-- zero) and the value its rules are split by.
local function ev_key(self, op, off, value)
  local k = string.format("%s:0x%x", op, off)
  if CD then
    if k == CD.load then
      local fm = (1 << CD.width) - 1
      self.cd_n, self.cd_v = (value >> CD.shift) & fm, value & ~(fm << CD.shift)
      return k, self.cd_v
    elseif CD.dec[k] then
      if self.cd_n > 0 then self.cd_n = self.cd_n - 1 end
      if self.cd_n == 0 then return k .. "/0", self.cd_v end
    end
  end
  if op == "w" then return k, value end
  return k, nil
end

local function count(self, now)
  if not self.tbase or now < self.tbase then return 0 end
  return ((now - self.tbase) // TIMER.period) & TIMER.mask
end

-- When the timer next equals v after `now` (one it equals now: a whole
-- span on).
local function match_after(self, v, now)
  local p, m = TIMER.period, TIMER.mask
  local n = (now - self.tbase) // p
  local d = ((v & m) - (n & m)) & m
  if d == 0 then d = m + 1 end
  return self.tbase + (n + d) * p
end

local function cmp_next(self, q, now)
  if not self.tbase then return nil end
  local best
  for _, off in ipairs(q.regs) do
    local v = self.cmpv[off]
    if v then
      local x = match_after(self, v, now)
      if not best or x < best then best = x end
    end
  end
  return best
end

-- An event flag: set once the timer has reached its compare value since
-- the flag was written, the value changed or the timer started.
local function flag_settle(self, i, fl, now)
  if self.fbit[i] == 0 and self.tbase and self.fsince[i] then
    local v = self.cmpv[fl.cmp]
    if v and match_after(self, v, self.fsince[i]) <= now then self.fbit[i] = 1 end
  end
end

local function cmp_arm(self, dev, line, q, now)
  local x = cmp_next(self, q, now)
  self.cmp_at[line] = x
  if x then dev:schedule(line - 1, x) else dev:cancel(line - 1) end
end

local function event(self, dev, op, off, value)
  local raw = value
  local k
  k, value = ev_key(self, op, off, value)
  local kv = value and string.format("%s=0x%x", k, value) or nil
  local moved = {}
  if op == "w" and TIMER then
    local now = dev:icount()
    local start = k == TIMER.start
    local cs = CAPS[k]
    local hit
    for i, fl in ipairs(FLAGS) do
      local h = start or fl.cmp == off
      if not h and cs then
        for _, o in ipairs(cs) do h = h or o == fl.cmp end
      end
      if h then
        flag_settle(self, i, fl, now)
        hit = hit or {}
        hit[#hit + 1] = i
      end
    end
    if start then
      self.tbase = now
      moved.all = true
    end
    self.cmpv[off] = raw
    if CMPREG[off] then moved[off] = true end
    if cs then
      for _, o in ipairs(cs) do
        local c = count(self, now)
        self.store[o] = c & ((1 << (8 * REGS[o].size)) - 1)
        self.cmpv[o] = c
        if CMPREG[o] then moved[o] = true end
      end
    end
    for _, i in ipairs(hit or {}) do self.fsince[i] = now end
  end
  for roff, r in pairs(REGS) do
    if not (op == "r" and roff == off) then
      if r.rules then
        local st, cnt = self.state[roff], self.cnt[roff]
        for gi, g in ipairs(r.rules) do
          local rule = (kv and g.on[kv]) or g.on[k]
          if rule then
            st[gi][1], st[gi][2], st[gi][3] = rule[1], rule[2], rule[3]
            cnt[gi] = 0
          end
        end
      end
      local rp = r.replay
      local ents = rp and rp.on[k]
      if ents then
        local p = self.occ[roff][k]
        if not p then
          p = { 1, 1 }
          self.occ[roff][k] = p
        else
          p[2] = p[2] + 1
          if p[2] > ents[p[1]][1] and p[1] < #ents then p[1], p[2] = p[1] + 1, 1 end
        end
        self.rkey[roff], self.ridx[roff] = k, p[1]
        self.rpos[roff][1], self.rpos[roff][2] = 1, 0
      end
    end
  end
  for line, q in ipairs(IRQS) do
    if self.high[line] and (q.lower == "any" or q.lower == k) then
      self.high[line] = false
      dev:irq(line - 1, false)
    end
    if q.mode == "compare" then
      local again = moved.all
      for _, o in ipairs(q.regs) do again = again or moved[o] end
      if again then cmp_arm(self, dev, line, q, dev:icount()) end
    end
    local ents = q.mode == "after" and q.on[k]
    if ents then
      local occ = self.iocc[line]
      local p = occ[k]
      if not p then
        p = { 1, 1 }
        occ[k] = p
      else
        p[2] = p[2] + 1
        if p[2] > ents[p[1]][1] and p[1] < #ents then p[1], p[2] = p[1] + 1, 1 end
      end
      local d = ents[p[1]][2]
      if d >= 0 then dev:schedule(line - 1, dev:icount() + d) end
    end
  end
end

local function arm(self, dev)
  for line, q in ipairs(IRQS) do
    self.next_time[line] = 1
    self.iocc[line] = {}
    if q.mode == "after" and q.on.reset and q.on.reset[1][2] >= 0 then dev:schedule(line - 1, q.on.reset[1][2])
    elseif q.mode == "periodic" then dev:schedule(line - 1, q.first)
    elseif q.mode == "times" and #q.times > 0 then dev:schedule(line - 1, q.times[1]) end
  end
end

local function fresh(self)
  self.store, self.mem, self.nreads, self.state, self.cnt = {}, {}, {}, {}, {}
  self.rkey, self.ridx, self.rpos, self.occ = {}, {}, {}, {}
  self.high, self.next_time, self.iocc = {}, {}, {}
  self.cd_n, self.cd_v = 0, nil
  self.tbase = TIMER and not TIMER.start and TIMER.base or nil
  self.cmpv, self.cmp_at = {}, {}
  self.fbit, self.fsince = {}, {}
  for i = 1, #FLAGS do self.fbit[i] = 0 end
  for off, r in pairs(REGS) do
    self.store[off] = r.reset or 0
    self.nreads[off] = 0
    self.state[off], self.cnt[off] = {}, {}
    for gi, g in ipairs(r.rules or {}) do
      self.state[off][gi] = { g.init[1], g.init[2], g.init[3] }
      self.cnt[off][gi] = 0
    end
    self.rkey[off], self.ridx[off], self.rpos[off], self.occ[off] = "reset", 1, { 1, 0 }, {}
  end
  return self
end

function draft.create(dev, args)
  local self = fresh({})
  arm(self, dev)
  return self
end

function draft.reset(self, dev, kind)
  fresh(self)
  arm(self, dev)
end

local function replayed(self, off, rp)
  local t = rp.on[self.rkey[off]][self.ridx[off]][2]
  local pos = self.rpos[off]
  local i = pos[1]
  local v = t[i]
  pos[2] = pos[2] + 1
  if pos[2] >= t[i + 1] and i + 2 <= #t then pos[1], pos[2] = i + 2, 0 end
  return v
end

function draft.read(self, dev, offset, size)
  local r = REGS[offset] or REGS[offset & ~3]
  if not r then
    event(self, dev, "r", offset)
    return self.mem[offset] or 0
  end
  local off = REGS[offset] and offset or (offset & ~3)
  local v
  local c = r.counter
  if c then
    if c.step then v = (c.v0 + c.step * self.nreads[off]) & c.mask
    elseif c.period then v = ((dev:icount() - c.base) // c.period) & c.mask
    else v = (c.v0 + (dev:icount() - c.t0) * c.mul) & c.mask end
  else
    v = (self.store[off] & (r.echo or 0)) | (r.fixed or 0)
    for gi, g in ipairs(r.rules or {}) do
      local st = self.state[off][gi]
      v = v | ((self.cnt[off][gi] < st[2] and st[1] or st[3]) & g.mask)
    end
    if r.replay then v = v | (replayed(self, off, r.replay) & r.replay.mask) end
    for i, fl in ipairs(FLAGS) do
      if fl.reg == off then
        flag_settle(self, i, fl, dev:icount())
        if self.fbit[i] ~= 0 then v = v | fl.mask end
      end
    end
  end
  self.nreads[off] = self.nreads[off] + 1
  local cnt = self.cnt[off]
  for gi = 1, #cnt do cnt[gi] = cnt[gi] + 1 end
  event(self, dev, "r", off)
  return v
end

function draft.write(self, dev, offset, size, value)
  local r = REGS[offset] or REGS[offset & ~3]
  local off = offset
  if not r then
    self.mem[offset] = value
  else
    off = REGS[offset] and offset or (offset & ~3)
    self.store[off] = value & ((1 << (8 * r.size)) - 1)
    if r.console then dev:console_write(string.char(value & 0xff)) end
    for i, fl in ipairs(FLAGS) do
      if fl.reg == off then
        self.fbit[i] = (value & fl.mask) ~= 0 and 1 or 0
        self.fsince[i] = dev:icount()
      end
    end
  end
  event(self, dev, "w", off, value)
end

function draft.tick(self, dev, key, now)
  local line = key + 1
  local q = IRQS[line]
  if not q then return end
  self.high[line] = true
  dev:irq(key, true)
  if q.mode == "periodic" then
    dev:schedule(key, now + q.period)
  elseif q.mode == "times" then
    local i = self.next_time[line] + 1
    self.next_time[line] = i
    if q.times[i] then dev:schedule(key, q.times[i]) end
  elseif q.mode == "compare" then
    cmp_arm(self, dev, line, q, self.cmp_at[line] or now)
  end
end
'''


def _lua_ident(name: str) -> str:
    s = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
    return s if s and not s[0].isdigit() else "m_" + s


def _bits(mask: int) -> str:
    bs = [b for b in range(64) if mask >> b & 1]
    if not bs:
        return "none"
    runs, start = [], bs[0]
    for a, b in zip(bs, bs[1:] + [None]):
        if b != a + 1:
            runs.append(f"{start}" if start == a else f"{start}-{a}")
            if b is not None:
                start = b
    return "bit" + ("s " if len(bs) > 1 else " ") + ",".join(runs)


def _say(r: dict) -> list[str]:
    """A register's rule, in words, for the comment above its entry."""
    nm = f" {r['name']}" if r.get("name") else ""
    out = [f"+{r['offset']:#05x}{nm}: {r['kind']} ({r['reads']} reads, {r['writes']} writes)"]
    k = r["kind"]
    if k == "console":
        out.append("  written bytes go to the console")
    elif k == "wo":
        out.append("  never read: storage")
    if r.get("capture"):
        out.append(f"  {_bits(r['echo'])} hold the timer as {', '.join(r['capture'])} captured it"
                   + (", or what was last written" if r["writes"] else "") + f" (reset {_hex(r.get('reset', 0))})")
    elif r.get("echo"):
        out.append(f"  {_bits(r['echo'])} read back what was last written (reset {_hex(r.get('reset', 0))})")
    if r.get("fixed") or (k == "const"):
        out.append(f"  reads hold {_hex(r.get('fixed', 0))} in the bits nothing else drives")
    c = r.get("counter")
    if c:
        if "step" in c:
            out.append(f"  a counter: {_hex(c['v0'])}, then +{c['step']} a read")
        elif "period" in c:
            out.append(f"  a counter: one tick every {c['period']} clock units")
        else:
            out.append(f"  a counter: {c['mul']} ticks a clock unit")
    for g in r.get("rules", []):
        for key, (v0, kk, v1) in g["on"].items():
            if kk:
                out.append(f"  {_bits(g['mask'])}: after {key}, {_hex(v0)} for {kk} read(s), then {_hex(v1)}")
            else:
                out.append(f"  {_bits(g['mask'])}: after {key}, {_hex(v1)}")
    for f in r.get("flags", ()):
        out.append(f"  {_bits(f['mask'])}: set when the timer reaches +{f['cmp']:#x}'s value, else as last written")
    rp = r.get("replay")
    if rp:
        evs = [k for k in rp["on"] if k != "reset"]
        n = sum(c * sum(t[1::2]) for ts in rp["on"].values() for c, t in ts)
        if evs:
            out.append(f"  {_bits(rp['mask'])}: no rule fits; the recording's {n} values replayed, from each "
                       f"{', '.join(evs)} on")
        else:
            out.append(f"  {_bits(rp['mask'])}: no rule fits; the recording's {n} values replayed in order")
    return out


def _lua_table(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return _hex(v) if v >= 0 else str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "{ " + ", ".join(_lua_table(x) for x in v) + " }"
    if isinstance(v, dict):
        items = []
        for k, x in v.items():
            key = k if k.isidentifier() else f"[{json.dumps(k)}]"
            items.append(f"{key} = {_lua_table(x)}")
        return "{ " + ", ".join(items) + " }"
    raise TypeError(v)


def _replay_lua(rp: dict) -> str:
    """The replayed trajectories, one an line (long ones wrapped)."""
    out = ["{ mask = " + _hex(rp["mask"]) + ", on = {"]
    for k, ts in rp["on"].items():
        key = k if k.isidentifier() else f"[{json.dumps(k)}]"
        out.append(f"      {key} = {{")
        for n, t in ts:
            pairs = [f"{_hex(t[i])}, {t[i + 1]}" for i in range(0, len(t), 2)]
            chunks = [", ".join(pairs[i:i + 8]) for i in range(0, len(pairs), 8)]
            out.append(f"        {{ {n}, {{ " + ",\n            ".join(chunks) + " } },")
        out.append("      },")
    out.append("    } }")
    return "\n".join(out)


def _irq_lua(q: dict) -> list[str]:
    """An interrupt's IRQS entry: one line, or for delays replayed per
    occurrence and recorded instants a line per eight."""
    d = {"exc": q["exc"], "mode": q["mode"], "lower": q["lower"][0]}
    if "source" in q:
        d["source"] = q["source"]
    if q["mode"] == "after" and not all(len(v) == 1 for v in q["on"].values()):
        out = ["  " + _lua_table(d)[:-2] + ", on = {"]
        for k, v in q["on"].items():
            key = k if k.isidentifier() else f"[{json.dumps(k)}]"
            items = [_lua_table(x) for x in v]
            out.append(f"      {key} = {{")
            out += ["        " + ", ".join(items[i:i + 8]) + "," for i in range(0, len(items), 8)]
            out.append("      },")
        out.append("    } },")
        return out
    if q["mode"] == "times":
        items = [_lua_table(x) for x in q["times"]]
        return (["  " + _lua_table(d)[:-2] + ", times = {"]
                + ["      " + ", ".join(items[i:i + 8]) + "," for i in range(0, len(items), 8)] + ["    } },"])
    if q["mode"] == "after":
        d["on"] = q["on"]
    elif q["mode"] == "periodic":
        d["first"], d["period"] = q["first"], q["period"]
    elif q["mode"] == "compare":
        d["regs"] = q["regs"]
    return ["  " + _lua_table(d) + ","]


def lua_source(model: dict, recording: str) -> str:
    name = _lua_ident(model["name"])
    lines = [
        f"-- {model['name']}: a draft model of the device at {_hex(model['base'])} (size {_hex(model['size'])}),",
        f"-- drafted from {os.path.basename(recording)} ({model['accesses']} accesses) by",
        "-- `ladybug model --from-log` (PLAN.md M31 RE-2; docs/hw-trace.md).",
        "--",
        "-- A draft: each register's rule is what the recording showed, no more.",
        "-- Edit REGS and IRQS; the runtime under them applies them. Per register:",
        "--   echo    bits a read gives back from the last write (reset: before any)",
        "--   fixed   bits every read holds",
        "--   counter the value from the clock (period: clock units a tick)",
        "--   rules   per mask, per event (\"w:OFF\" a write, \"w:OFF=VAL\" a write of",
        "--           VAL, \"r:OFF\" a read of another register): {v0, K, v1} -- the",
        "--           bits read v0 for K reads after the event, then v1; init: before",
        "--           any event",
        "--   replay  the bits in mask no rule explains, as recorded: per event",
        "--           that changes them, the trajectory after each occurrence as",
        "--           {occurrences, {value, reads, ...}} (the last value held, the",
        "--           last entry for any further occurrence); \"reset\": before any",
        "--   capture the events that store the device's TIMER in it, as a write does",
        "--   flags   bits set when TIMER reaches the value of register `cmp` (as",
        "--           written or captured), else what was last written to them",
        "",
    ]
    cd = model.get("countdown")
    if cd:
        lines += [f"-- A countdown: a write to +{cd['load'][2:]} loads bits {cd['shift']}-"
                  f"{cd['shift'] + cd['width'] - 1} of the value; each",
                  f"-- {', '.join(cd['dec'])} takes one off. The one that leaves it at zero is the",
                  "-- event \"KEY/0\" (\"KEY/0=VAL\": VAL the value that loaded it).",
                  "local CD = " + _lua_table({"load": cd["load"], "shift": cd["shift"], "width": cd["width"],
                                              "dec": {k: True for k in cd["dec"]}}), ""]
    else:
        lines += ["local CD = nil", ""]
    tm = model.get("timer")
    if tm:
        how = (f"from each {tm['start']} (at {tm['base']} in the recording)" if tm.get("start")
               else f"from {tm['base']}")
        lines += [f"-- The device's timer: one tick every {tm['period']} clock units {how},",
                  f"-- counting modulo {_hex(tm['mask'] + 1)}.",
                  "local TIMER = " + _lua_table({k: v for k, v in tm.items() if v is not None}), ""]
    else:
        lines += ["local TIMER = nil", ""]
    lines.append("local REGS = {")
    for r in model["registers"]:
        for c in _say(r):
            lines.append("  -- " + c)
        fields = [f"size = {r['size']}"]
        for k in ("echo", "reset", "fixed"):
            if r.get(k):
                fields.append(f"{k} = {_hex(r[k])}")
        if r.get("console"):
            fields.append("console = true")
        if r.get("capture"):
            fields.append("capture = " + _lua_table(r["capture"]))
        if r.get("flags"):
            fields.append("flags = " + _lua_table(r["flags"]))
        if r.get("counter"):
            fields.append(f"counter = {_lua_table({k: v for k, v in r['counter'].items()})}")
        if r.get("rules"):
            gs = []
            for g in r["rules"]:
                gs.append("      { mask = " + _hex(g["mask"]) + ", init = " + _lua_table(g["init"]) + ",\n        on = "
                          + _lua_table(g["on"]) + " }")
            fields.append("rules = {\n" + ",\n".join(gs) + " }")
        if r.get("replay"):
            fields.append("replay = " + _replay_lua(r["replay"]))
        lines.append(f"  [{_hex(r['offset'])}] = {{ " + ",\n    ".join(fields) + " },")
    lines.append("}")
    lines.append("")
    lines.append("-- Interrupts: line i-1 (the machine file's \"irq\"/\"irqs\" in order). mode")
    lines.append("-- \"after\": raised a delay (clock units) after an event -- `on[event]` is")
    lines.append("-- {occurrences, delay} per occurrence of the event in order, -1 raising")
    lines.append("-- nothing, the last entry for any further one; \"reset\" counts from 0;")
    lines.append("-- \"periodic\": at `first`, then every `period`; \"times\": at the recorded")
    lines.append("-- instants; \"compare\": when TIMER reaches the value in any of `regs` (as")
    lines.append("-- last written or captured). Lowered by the `lower` event (the access the")
    lines.append("-- handler begins with), or any access. `source`: the interrupt the handler")
    lines.append("-- claimed from the interrupt controller.")
    lines.append("local IRQS = {")
    for q in model["irqs"]:
        if q["mode"] == "none":
            continue
        if q["mode"] == "after":
            lines.append(f"  -- exception {q['exc']}, {q['entries']} entries in the recording; each trigger "
                         "followed by it / seen: " + ", ".join(f"{k} {a}/{b}" for k, (a, b) in q["precision"].items()))
            if all(len(v) == 1 for v in q["on"].values()):
                lines.append("  -- (a rule: the same delay after every occurrence)")
            else:
                lines.append("  -- (the delays replayed per occurrence: no one delay fits)")
        elif q["mode"] == "periodic":
            lines.append(f"  -- exception {q['exc']}, {q['entries']} entries at a steady interval")
        elif q["mode"] == "compare":
            lines.append(f"  -- exception {q['exc']}, {q['entries']} entries, each when the timer reached "
                         + " or ".join(f"+{o:#x}" for o in q["regs"]))
        else:
            lines.append(f"  -- exception {q['exc']}, {q['entries']} entries with no steady trigger: their instants")
        lines += _irq_lua(q)
    lines.append("}")
    lines.append("")
    lines.append("local draft = {}")
    lines.append(RUNTIME.strip("\n"))
    lines.append("")
    lines.append(f'return {{ name = "draft-{name}", models = {{ {name} = draft }} }}')
    return "\n".join(lines) + "\n"


# -- machine files and the library ---------------------------------------------------------


def _load_machine(path: str | None) -> dict | None:
    if not path:
        return None
    if os.path.isdir(path):
        path = os.path.join(path, "machine.json")
    with open(path) as f:
        return json.load(f)


def peripheral_entry(model: dict, lua_path: str, cpu: str | None, ic_kind: str | None = None) -> dict:
    p = {"name": model["name"], "plugin": os.path.abspath(lua_path), "model": _lua_ident(model["name"]),
         "base": _hex(model["base"]), "size": _hex(model["size"])}
    lines = [machine_irq(q["exc"], cpu, q.get("source"), ic_kind) for q in model["irqs"] if q["mode"] != "none"]
    if "machine_irq" in model and len(lines) <= 1:
        p["irq"] = model["machine_irq"]
    elif len(lines) == 1 and lines[0] is not None:
        p["irq"] = lines[0]
    elif lines and all(x is not None for x in lines):
        p["irqs"] = lines
    return p


def machine_with(machine_path: str, entries: list[dict], out: str) -> None:
    """A copy of the machine with the drafts in place of the peripherals
    over their windows (paths made absolute, as MCP's `hle` copy)."""
    from .mcp import absolutise_machine
    if os.path.isdir(machine_path):
        machine_path = os.path.join(machine_path, "machine.json")
    with open(machine_path) as f:
        m = json.load(f)
    absolutise_machine(m, os.path.dirname(os.path.abspath(machine_path)))
    ps = m.setdefault("peripherals", [])
    for e in entries:
        lo, hi = hwtrace.num(e["base"]), hwtrace.num(e["base"]) + hwtrace.num(e["size"])
        keep = []
        for p in ps:
            try:
                b = hwtrace.num(p["base"])
                s = hwtrace.num(p["size"])
            except (KeyError, hwtrace.TraceError, ValueError, TypeError):
                keep.append(p)
                continue
            if b < hi and lo < b + s:
                continue
            keep.append(p)
        ps[:] = keep + [e]
    with open(out, "w") as f:
        json.dump(m, f, indent=1)
        f.write("\n")


def library_entry(lib_dir: str, model: dict, lua_name: str, family: str | None, cpu: str | None,
                  ic_kind: str | None = None) -> None:
    """Add (or replace) the draft's entry in DIR/manifest.json, so
    `scaffold --library DIR` can wire it in (docs/model-library.md)."""
    path = os.path.join(lib_dir, "manifest.json")
    if os.path.exists(path):
        with open(path) as f:
            man = json.load(f)
    else:
        man = {"schema": "ladybug.model-library/1", "description": "drafted models (ladybug model --from-log)",
               "families": {}, "models": []}
    fam = family or "drafted"
    man.setdefault("families", {}).setdefault(fam, {"match": [fam], "description": "drafted from recordings"})
    mid = f"{fam}.{_lua_ident(model['name'])}"
    inst = {"name": model["name"].upper(), "base": _hex(model["base"])}
    irqs = [machine_irq(q["exc"], cpu, q.get("source"), ic_kind) for q in model["irqs"] if q["mode"] != "none"]
    if irqs and irqs[0] is not None:
        inst["irq"] = irqs[0]
    kinds = sorted({r["kind"] for r in model["registers"]})
    replayed = [r for r in model["registers"] if r.get("replay")]
    entry = {"id": mid, "families": [fam], "svd": [model["name"].upper()], "plugin": lua_name,
             "model": _lua_ident(model["name"]), "size": _hex(model["size"]), "instances": [inst],
             "covers": f"drafted from a recording: {len(model['registers'])} registers ({', '.join(kinds)})",
             "leaves_out": ("replays " + ", ".join(f"+{r['offset']:#x} {_hex(r['replay']['mask'])}" for r in replayed))
             if replayed else "anything the recording did not show"}
    man["models"] = [x for x in man.get("models", []) if x.get("id") != mid] + [entry]
    with open(path, "w") as f:
        json.dump(man, f, indent=1)
        f.write("\n")


# -- the check: the firmware on the draft ------------------------------------------------


def check(image: str, machine: str, recording: str, *, lb: str, max_insns: int, emu_args=(),
          timeout: float = 600, workdir: str | None = None, windows_=None) -> dict:
    """`diff --ref hw:REC` on the machine with the draft -- over the
    drafted windows only (`windows_`: (base, size) pairs) -- and the
    draft's stuck polls from a peripheral report of the same run."""
    tmpdir = None if workdir else tempfile.TemporaryDirectory(prefix="lb-model-")
    tmp = workdir or tmpdir.name
    report = os.path.join(tmp, "report.json")
    if windows_:
        header, recs = hwtrace.load(recording)
        mine = [r for r in recs if "op" in r and any(b <= r["addr"] < b + s for b, s in windows_)]
        recording = os.path.join(tmp, "drafted.jsonl")
        with open(recording, "w") as f:
            hwtrace.dump(header, mine, f)
    obj = hwtrace.diff_reference(image, recording, machine=machine, lb=lb, max_insns=max_insns,
                                 emu_args=list(emu_args) + ["--mmio-report", report], timeout=timeout,
                                 workdir=tmp)
    out = {"diverged": obj.get("diverged"), "exit_code": obj.get("exit_code")}
    acc = obj.get("accesses") or {}
    if acc:
        out["matched"] = acc.get("matched")
        out["events"] = acc.get("events")
        out["first_divergence"] = acc.get("first_divergence")
    if obj.get("error"):
        out["error"] = obj["error"]
    try:
        with open(report) as f:
            rep = json.load(f)
        out["stuck_polls"] = [p.get("summary") for p in rep.get("patterns", []) if p.get("kind") == "poll"
                              and p.get("stuck")]
        out["retired"] = rep.get("retired")
    except (OSError, ValueError):
        pass
    return out


def _lb() -> str:
    from .diff import ladybug_binary
    return ladybug_binary()


def _window_arg(s: str):
    name = None
    if "=" in s:
        name, s = s.split("=", 1)
    r = None
    if "+" in s:
        lo, ln = s.split("+", 1)
        r = (hwtrace.num(lo), hwtrace.num(ln))
    elif "-" in s:
        lo, hi = s.split("-", 1)
        r = (hwtrace.num(lo), hwtrace.num(hi) - hwtrace.num(lo) + 1)
    if r is None or r[1] <= 0:
        raise DraftError(f"--window {s}: give [NAME=]LO+LEN or LO-HI")
    return (r[0], r[1], name)


def prepare(recs: list[dict], machine: dict | None = None, t_scale=None) -> list[dict]:
    """A loaded recording made ready to infer from: its times in clock
    units (`t_scale`), and off the M profile each exception entry marked
    with the source its handler claimed (`claim_sources`). Without a
    machine a recording with returns and exception numbers under 256 is
    taken for the M profile's."""
    if t_scale is not None:
        recs = hwtrace.scale_time(recs, t_scale)
    m_profile = _m_machine(machine) or (
        machine is None and _returns(recs) and all(r["exc"] < 256 for r in recs if "exc" in r))
    return claim_sources(recs, ic_ranges(machine), skip=m_profile)


def draft(recording: str, *, output: str | None = None, machine: str | None = None, window=(),
          name: str | None = None, machine_out: str | None = None, library: str | None = None,
          family: str | None = None, check_image: str | None = None, max_insns: int = 30_000_000,
          emu_args=(), lb: str | None = None, t_scale=None) -> dict:
    """The whole command: infer, write the Lua (and the machine, the
    manifest), check. Returns the ladybug.model-draft/1 object.
    `t_scale`: clock units per unit of the recording's `t` (a number or
    "N/D"), for a recorder with its own time unit."""
    header, recs = hwtrace.load(recording, exc=True)
    m = _load_machine(machine)
    recs = prepare(recs, m, t_scale)
    cpu = (m or {}).get("cpu")
    ic = (m or {}).get("interrupt_controller")
    ic_kind = ic.get("kind") if isinstance(ic, dict) else None
    wins = windows(recs, m, [_window_arg(w) if isinstance(w, str) else w for w in window])
    if not wins:
        raise DraftError(f"{recording}: no register accesses")
    if name and len(wins) == 1:
        wins[0]["name"] = name
    names = hwtrace.machine_names(os.path.join(machine, "machine.json") if machine and os.path.isdir(machine)
                                  else machine)
    owners = irq_owners(recs)
    models = [infer(recs, w, names, owners) for w in wins]
    obj: dict = {"schema": SCHEMA, "recording": recording, "source": header.get("source"), "models": []}
    if library:
        os.makedirs(library, exist_ok=True)
    entries = []
    for i, md in enumerate(models):
        if library:
            path = os.path.join(library, f"{_lua_ident(md['name'])}.lua")
        elif output and len(models) == 1:
            path = output
        elif output:
            stem, ext = os.path.splitext(output)
            path = f"{stem}_{_lua_ident(md['name'])}{ext or '.lua'}"
        else:
            path = None
        if path:
            with open(path, "w") as f:
                f.write(lua_source(md, recording))
            if library:
                library_entry(library, md, os.path.basename(path), family, cpu, ic_kind)
        entry = peripheral_entry(md, path or f"{_lua_ident(md['name'])}.lua", cpu, ic_kind)
        entries.append(entry)
        regs = []
        for r in md["registers"]:
            o = {"offset": _hex(r["offset"]), "kind": r["kind"], "reads": r["reads"], "writes": r["writes"]}
            if r.get("name"):
                o["name"] = r["name"]
            o["rule"] = _say(r)[1:]
            if r.get("replay"):
                o["replayed_bits"] = _hex(r["replay"]["mask"])
            regs.append(o)
        irqs = []
        for q in md["irqs"]:
            iq = {k: v for k, v in q.items() if k not in ("times",)}
            mi = machine_irq(q["exc"], cpu, q.get("source"), ic_kind)
            if mi is not None:
                iq["machine_irq"] = mi
            if "times" in q:
                iq["times"] = len(q["times"])
            irqs.append(iq)
        mo = {"name": md["name"], "base": _hex(md["base"]), "size": _hex(md["size"]), "lua": path,
              "accesses": md["accesses"], "registers": regs, "irqs": irqs,
              "kinds": {k: sum(1 for r in md["registers"] if r["kind"] == k)
                        for k in sorted({r["kind"] for r in md["registers"]})},
              "replayed_registers": sum(1 for r in md["registers"] if r.get("replay")),
              "replay_left": replay_left(md), "agreement": agreement(md, recs), "peripheral": entry}
        if md.get("countdown"):
            mo["countdown"] = md["countdown"]
        if md.get("timer"):
            mo["timer"] = md["timer"]
        obj["models"].append(mo)
    if machine_out:
        if not machine:
            raise DraftError("--machine-out needs -M (the machine to copy)")
        if any(e["plugin"] is None for e in entries):
            raise DraftError("--machine-out needs -o or --library (where the draft is)")
        machine_with(machine, entries, machine_out)
        obj["machine"] = machine_out
    if check_image:
        if not machine_out:
            raise DraftError("--check needs --machine-out (the machine to run)")
        obj["check"] = check(check_image, machine_out, recording, lb=lb or _lb(), max_insns=max_insns,
                             emu_args=emu_args, windows_=[(md["base"], md["size"]) for md in models])
    obj["exit_code"] = 0
    return obj


def summary(obj: dict) -> str:
    out = []
    for m in obj["models"]:
        a = m["agreement"]
        out.append(f"{m['name']} at {m['base']}: {len(m['registers'])} registers "
                   f"({', '.join(f'{k} {v}' for k, v in m['kinds'].items())}), "
                   f"{m['replayed_registers']} with bits replayed; the recording's {a['reads']} reads, "
                   f"{a['agree']} answered as recorded" + (f" -> {m['lua']}" if m["lua"] else ""))
        if m.get("countdown"):
            cd = m["countdown"]
            out.append(f"  a countdown: {cd['load']} loads bits {cd['shift']}-{cd['shift'] + cd['width'] - 1}, "
                       f"{', '.join(cd['dec'])} count it down")
        if m.get("timer"):
            tm = m["timer"]
            out.append(f"  a timer: a tick every {tm['period']} clock units, modulo {_hex(tm['mask'] + 1)}"
                       + (f", started by {tm['start']}" if tm.get("start") else ""))
        rl = m["replay_left"]
        if rl["values"]:
            out.append(f"  replayed: {rl['values']} recorded values ({rl['lines']} lines of the draft)")
        for r in m["registers"]:
            out.append(f"  +{r['offset']}{' ' + r['name'] if r.get('name') else ''}: {r['kind']}")
        for q in m["irqs"]:
            how = {"after": lambda q: "after " + ", ".join(
                       f"{k} (+{v[0][1]})" if len(v) == 1 else f"{k} ({len(v)} delays replayed)"
                       for k, v in q["on"].items()),
                   "periodic": lambda q: f"every {q['period']} from {q['first']}",
                   "compare": lambda q: "when the timer reaches " + " or ".join(f"+{o:#x}" for o in q["regs"]),
                   "times": lambda q: f"at {q['times']} recorded instants",
                   "none": lambda q: "no clock: when unknown"}[q["mode"]](q)
            out.append(f"  interrupt: exception {q['exc']}" + (f" source {q['source']}" if "source" in q else "")
                       + (f" (irq {q['machine_irq']})" if "machine_irq" in q
                                                                 else "") + f", {how}; lowered by {q['lower'][0]}")
    if obj.get("machine"):
        out.append(f"machine with the draft: {obj['machine']}")
    c = obj.get("check")
    if c:
        if c.get("error"):
            out.append(f"check: {c['error']}")
        else:
            fd = c.get("first_divergence")
            out.append(f"check: {c.get('matched')} events matched; " +
                       (f"first divergence {fd['kind']} after {fd['index']}" if fd else "no divergence"))
            for s in c.get("stuck_polls") or []:
                out.append(f"  stuck: {s}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug model", description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-log", dest="log", required=True, metavar="REC",
                    help="a ladybug.hw-trace/1 recording (emu --mmio-log, hwtrace import)")
    ap.add_argument("-o", "--output", help="the draft's Lua file (several windows: one file each, suffixed)")
    ap.add_argument("-M", "--machine", help="the machine file: peripheral windows and names, the CPU")
    ap.add_argument("--window", action="append", default=[], metavar="[NAME=]LO+LEN",
                    help="the device's window (repeatable; default: the machine's peripheral or the 1 KiB "
                         "windows the recording touches)")
    ap.add_argument("--name", help="the model's name (one window)")
    ap.add_argument("--machine-out", help="write a copy of -M with the draft in place of the window's peripheral")
    ap.add_argument("--library", metavar="DIR", help="write the draft into DIR with a manifest entry for scaffold")
    ap.add_argument("--family", help="--library: the family id the entry is for")
    ap.add_argument("--check", metavar="IMAGE", help="run IMAGE on --machine-out against the recording")
    ap.add_argument("--max-insns", type=int, default=30_000_000)
    ap.add_argument("--t-scale", metavar="F",
                    help="clock units per unit of the recording's t (a number or N/D): a recorder's own time "
                         "unit (a trace probe's cycles, a logic analyser's ns) to the machine clock")
    ap.add_argument("--emu-args", default="", help="more `ladybug emu` options for --check (one string)")
    ap.add_argument("--json", action="store_true", help="print ladybug.model-draft/1")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    import shlex
    try:
        obj = draft(a.log, output=a.output, machine=a.machine, window=a.window, name=a.name,
                    machine_out=a.machine_out, library=a.library, family=a.family, check_image=a.check,
                    max_insns=a.max_insns, emu_args=shlex.split(a.emu_args), t_scale=a.t_scale)
    except (DraftError, hwtrace.TraceError, OSError, ValueError, KeyError) as e:
        if a.json:
            print(json.dumps({"schema": SCHEMA, "exit_code": 3, "error": str(e)}))
        print(f"ladybug model: {e}", file=sys.stderr)
        return 3
    print(json.dumps(obj, indent=1) if a.json else summary(obj))
    return 0


if __name__ == "__main__":
    sys.exit(main())
