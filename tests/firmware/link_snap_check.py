#!/usr/bin/env python3
"""link-snap: a linked set saved at a boundary and restored goes on as the
set that was not interrupted (PLAN.md M33 FT-12, stage 2; `ladybug link
--snapshot-out/--snapshot-at/--restore`, src/core/linksnap.zig,
docs/link.md).

  link_snap_check.py --ladybug L [--work DIR]

For each pair -- link-uart's ping-pong (two LM3S6965EVBs over UART1) and
its two-core member (t_smp on virt-a15-smp2 with the ponger), link-eth's
two MPS2-AN385s (the lwIP echo client and server) and link-can's two
STM32F407s -- the pair runs once uncut, then for three set times T, each
taken from the uncut run where something is in flight (a byte on a UART's
wire, a frame on the Ethernet line or the CAN bus; the first and third
moved to the next boundary, the second as it is, off the slice's grid),
and for three more in the run's last slice (its start + 1, its middle, its
end - 1: where a member that stops in it has stopped and the set has not
yet seen it -- `cut` only):

  cut       the run to T with `--max-time T --snapshot-out F`, then
            `--restore F` to the uncut run's end: per member the saved
            run's trace followed by the restored run's is the uncut trace
            (the line of each core's last instruction before T is the
            restored run's first: an interrupt taken next redoes it);
            the restored run's link logs and the link's pcap are the uncut
            run's byte for byte (the snapshot carries what was written so
            far); consoles, clocks, state hashes, stops, each link's
            counts, the set's end and why, as the uncut run's
  at        `--snapshot-at T --snapshot-out F` and running on: everything
            as the uncut run (taking a snapshot moves nothing), and for a T
            on the grid the file is the cut's, byte for byte
  twice     the first cut's set restored, run to the third T, saved again
            and restored: the three traces in a row are the uncut trace,
            and the rest as above (the file itself need not be the one
            saved at the third T without the restore: a Lua model's table
            is serialised in the order a restore left it in)

Then, on the ping-pong:

  refused   a snapshot restored under a link file with another baud, with
            a member's image changed, cut short, of another version, one
            machine's LBSNAP, and with `--link-log` when the saved run
            wrote none: exit 3 saying which, nothing run; `--restore` or
            `--snapshot-out` with `--replay-member`, and `--snapshot-at`
            alone: exit 2
  replay    a member replayed alone (`--replay-member`) from the link logs
            a restored run wrote: its trace and state in the uncut set,
            from power-on

Exits 77 (skip) without clang/ld.lld or arch/v7a's t_smp (the UART pairs);
without the io images (firmware/build_io.sh an385net an385netc f407can) it
runs the pairs it can, then exits 77 naming what was missing -- 1 if
anything failed.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402
import link_eth_check as le  # noqa: E402
import link_can_check as lcan  # noqa: E402

check = lc.check
run = lc.run


class Pair:
    """A link file's members and links, the ends that have link logs, and
    how long it runs (None: until its stop rule)."""

    def __init__(self, name, members, links, ends, end=None, stop="all", timeout=600):
        self.name, self.members, self.links, self.ends, self.end, self.stop = name, members, links, ends, end, stop
        self.timeout = timeout
        self.pcap = "pcap" in links[0]

    def link_file(self, d: str, **over) -> str:
        links = [dict(l) for l in self.links]
        if self.pcap:
            links[0]["pcap"] = os.path.join(d, "link.pcap")
        spec = {"link": 1, "members": self.members, "links": links, "stop": self.stop}
        spec.update(over)
        path = os.path.join(d, "link.json")
        with open(path, "w") as f:
            json.dump(spec, f, indent=1)
        return path

    def run(self, lb, work, tag, *extra, end="default", logs=True, **over):
        """`ladybug link --json` under work/<pair>-<tag>: (the process, its
        JSON or None, the directory)."""
        d = os.path.join(work, f"{self.name}-{tag}")
        os.makedirs(d, exist_ok=True)
        cmd = [lb, "link", self.link_file(d, **over), "--json", "--state-hash", "--trace-dir", os.path.join(d, "trace")]
        if logs:
            cmd += ["--link-log", os.path.join(d, "logs")]
        end = self.end if end == "default" else end
        if end is not None:
            cmd += ["--max-time", str(end)]
        r = run(cmd + list(extra), self.timeout)
        try:
            js = json.loads(r.stdout)
        except ValueError:
            js = None
        return r, js, d


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def pcap_times(path: str) -> list[int]:
    """Each record's timestamp in a nanosecond pcap, in ns."""
    b = read(path)
    at, out = 24, []
    while at + 16 <= len(b):
        sec, ns, n, _ = struct.unpack_from("<IIII", b, at)
        out.append(sec * 1_000_000_000 + ns)
        at += 16 + n
    return out


def flights(pair: Pair, js: dict, d: str) -> list[int]:
    """Set times at which something is in flight in the uncut run: the
    instant after a frame leaves (its pcap time), or half a character
    before a UART byte arrives (its link log's key, the receiver's clock)."""
    if pair.pcap:
        return [t + 1 for t in pcap_times(os.path.join(d, "link.pcap"))]
    out = []
    lat = js["links"][0]["latency_ns"]
    per_tick = {m["name"]: m["member_time_ns"] / m["clock"] for m in js["members"]}
    for e in pair.ends:
        for clock, _, _ in lc.arrivals(os.path.join(d, "logs", f"{e}.lbinput")):
            out.append(int(clock * per_tick[e.split(".")[0]]) - lat // 2)
    return sorted(t for t in out if t > 0)


def summary(js: dict) -> dict:
    """What of a run's JSON must not depend on where it was cut."""
    return {
        "ended": js["ended"], "time_ns": js["time_ns"], "exit_code": js["exit_code"], "links": js["links"],
        "members": [{k: m.get(k) for k in ("name", "stopped", "stop_ns", "clock", "member_time_ns", "state_hash")} |
                    {"console": m["emu"]["console"], "stop": m["emu"]["stop"], "retired": m["emu"].get("instructions")}
                    for m in js["members"]],
    }


def same_outputs(pair: Pair, what: str, full, got, traces: list[str]):
    """`got` (JSON, directory) against the uncut run `full`: the traces in
    `traces` (directories, in order) joined are the uncut traces; logs,
    pcap and summary equal."""
    fjs, fd = full
    gjs, gd = got
    for m in pair.members:
        joined = b"".join(read(os.path.join(t, "trace", f"{m}.trace")) for t in traces)
        whole = read(os.path.join(fd, "trace", f"{m}.trace"))
        ok = joined == whole
        where = ""
        if not ok:
            a, b = joined.splitlines(), whole.splitlines()
            n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            where = f" (first difference at line {n + 1} of {len(b)}; the pieces have {len(a)})"
        check(ok, f"{what}: {m}'s trace{' in ' + str(len(traces)) + ' pieces' if len(traces) > 1 else ''} is the uncut trace{where}")
    for e in pair.ends:
        check(read(os.path.join(gd, "logs", f"{e}.lbinput")) == read(os.path.join(fd, "logs", f"{e}.lbinput")),
              f"{what}: {e}'s link log is the uncut run's, byte for byte")
    if pair.pcap:
        check(read(os.path.join(gd, "link.pcap")) == read(os.path.join(fd, "link.pcap")), f"{what}: the link's pcap is the uncut run's")
    a, b = summary(gjs), summary(fjs)
    diff = [k for k in a if a[k] != b[k]]
    check(not diff, f"{what}: consoles, clocks, states, stops, the links' counts and the set's end as the uncut run's"
          + (f" -- differs in {diff}: {json.dumps({k: a[k] for k in diff})[:300]}" if diff else ""))


def part_pair(lb, work, pair: Pair):
    print(pair.name)
    r, fjs, fd = pair.run(lb, work, "full")
    if not check(r.returncode in (0, 1) and fjs is not None, f"the uncut run (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    q, end = fjs["quantum_ns"], fjs["time_ns"]
    fl = [t for t in flights(pair, fjs, fd) if t < end - q]
    if not check(len(fl) >= 3, f"the uncut run has traffic to cut in ({len(fl)} bytes or frames in flight)"):
        return None

    def grid(t):
        return -(-t // q) * q
    cuts = [grid(fl[len(fl) // 3]), fl[len(fl) // 2], grid(fl[2 * len(fl) // 3])]
    if cuts[1] % q == 0:
        cuts[1] += 1
    check(cuts[0] < cuts[1] < cuts[2] < end, f"three cuts in the traffic, the second off the {q} ns grid: {cuts} of {end} ns")
    # ... and in the last slice: a member that stops there has stopped by
    # the cut, and the set must still end at its boundary, not at the cut.
    cuts += [end - q + 1, end - q // 2, end - 1]
    full = (fjs, fd)
    snaps = []
    for i, t in enumerate(cuts):
        snap = os.path.join(work, f"{pair.name}-cut{i}.lblink")
        snaps.append(snap)
        r1, js1, d1 = pair.run(lb, work, f"save{i}", "--snapshot-out", snap, end=t)
        if not check(r1.returncode in (0, 1) and js1 is not None and js1.get("snapshot") == {"path": snap, "time_ns": t}
                     and js1["time_ns"] == t and os.path.exists(snap),
                     f"cut {i}: saved at {t} ns (exit {r1.returncode}) {r1.stderr.decode()[-200:]}"):
            continue
        r2, js2, d2 = pair.run(lb, work, f"rest{i}", "--restore", snap)
        if not check(r2.returncode in (0, 1) and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        same_outputs(pair, f"cut at {t}", full, (js2, d2), [d1, d2])
        if i >= 3:
            # (--snapshot-at these is the end's own boundary: nothing new.)
            continue
        # Taking the snapshot on the way changes nothing.
        at = os.path.join(work, f"{pair.name}-at{i}.lblink")
        r3, js3, d3 = pair.run(lb, work, f"at{i}", "--snapshot-at", str(t), "--snapshot-out", at)
        if check(r3.returncode in (0, 1) and js3 is not None and js3.get("snapshot", {}).get("time_ns") == grid(t),
                 f"--snapshot-at {t}: saved at the boundary {grid(t)} and ran on (exit {r3.returncode}) {r3.stderr.decode()[-200:]}"):
            same_outputs(pair, f"--snapshot-at {t}", full, (js3, d3), [d3])
            if t % q == 0:
                check(read(at) == read(snap), f"--snapshot-at {t}: the file is the one the run that stopped there saved")
    # Two cuts in a row.
    if all(os.path.exists(s) for s in snaps):
        again = os.path.join(work, f"{pair.name}-again.lblink")
        ra, jsa, da = pair.run(lb, work, "twice-a", "--restore", snaps[0], "--snapshot-out", again, end=cuts[2])
        rb, jsb, db = pair.run(lb, work, "twice-b", "--restore", again)
        if check(ra.returncode in (0, 1) and rb.returncode in (0, 1) and jsa is not None and jsb is not None,
                 f"twice: restored at {cuts[0]}, saved at {cuts[2]}, restored ({ra.returncode}, {rb.returncode}) "
                 f"{ra.stderr.decode()[-150:]} {rb.stderr.decode()[-150:]}"):
            same_outputs(pair, "twice", full, (jsb, db), [os.path.join(work, f"{pair.name}-save0"), da, db])
        # ... and both in the last slice.
        late = os.path.join(work, f"{pair.name}-late.lblink")
        ra, jsa, da = pair.run(lb, work, "late-a", "--restore", snaps[3], "--snapshot-out", late, end=cuts[5])
        rb, jsb, db = pair.run(lb, work, "late-b", "--restore", late)
        if check(ra.returncode in (0, 1) and rb.returncode in (0, 1) and jsa is not None and jsb is not None,
                 f"twice in the last slice: restored at {cuts[3]}, saved at {cuts[5]}, restored ({ra.returncode}, {rb.returncode}) "
                 f"{ra.stderr.decode()[-150:]} {rb.stderr.decode()[-150:]}"):
            same_outputs(pair, "twice in the last slice", full, (jsb, db), [os.path.join(work, f"{pair.name}-save3"), da, db])
    return full, cuts, snaps


def part_refused(lb, work, pair: Pair, cuts, snaps, imgs):
    print("refused")
    snap = snaps[0]

    def refused(what, word, *extra, code=3, snapshot=snap, logs=True, **over):
        r, js, _ = pair.run(lb, work, "bad-" + what.split()[0], "--restore", snapshot, *extra, logs=logs, **over)
        err = r.stderr.decode()
        check(r.returncode == code and word in err and r.stdout == b"",
              f"{what}: exit {code} ({r.returncode}), nothing run: {err.strip()[-200:]}")

    links = [dict(pair.links[0], baud=57600)]
    refused("baud: another link file", "link file differs", links=links)
    members = dict(pair.members, a=dict(pair.members["a"], image=imgs["pong"]))
    refused("image: a member's image changed", "member \"a\": the image differs", members=members)
    b = read(snap)
    cut = os.path.join(work, "cut-short.lblink")
    with open(cut, "wb") as f:
        f.write(b[:len(b) // 2])
    refused("short: the file cut in half", "truncated", snapshot=cut)
    ver = os.path.join(work, "version.lblink")
    with open(ver, "wb") as f:
        f.write(b[:8] + bytes([b[8] + 1]) + b[9:])
    refused("version: another version", "version", snapshot=ver)
    # One machine's snapshot is not a set's.
    one = os.path.join(work, "one.lbsnap")
    m = pair.members["a"]
    run([lb, "emu", "-M", m["machine"], m["image"], "--snapshot-at", "insn=100", "--snapshot-out", one], 120)
    refused("lbsnap: one machine's snapshot", "LBSNAP", snapshot=one)
    nolog = os.path.join(work, "nolog.lblink")
    r, _, _ = pair.run(lb, work, "nolog-save", "--snapshot-out", nolog, end=cuts[0], logs=False)
    check(r.returncode in (0, 1) and os.path.exists(nolog), f"a set saved without --link-log ({r.returncode})")
    refused("nolog: --link-log on a snapshot saved without", "did not write link logs", snapshot=nolog)
    r, js, d = pair.run(lb, work, "nolog-rest", "--restore", nolog, logs=False)
    check(r.returncode in (0, 1) and js is not None and js.get("restored_ns") == cuts[0],
          f"the same snapshot without --link-log restores ({r.returncode})")
    refused("replay: --restore with --replay-member", "--replay-member", "--replay-member", "a", code=2)
    r, _, _ = pair.run(lb, work, "bad-at", "--snapshot-at", "1ms")
    check(r.returncode == 2 and b"--snapshot-out" in r.stderr, f"--snapshot-at with no --snapshot-out: exit 2 ({r.returncode})")


def part_replay(lb, work, pair: Pair, full):
    print("replay")
    fjs, fd = full
    mem = {m["name"]: m for m in fjs["members"]}
    rest = os.path.join(work, f"{pair.name}-rest1")
    for m in pair.members:
        d = os.path.join(work, f"{pair.name}-replay-{m}")
        os.makedirs(d, exist_ok=True)
        r = run([lb, "link", pair.link_file(d), "--json", "--state-hash", "--replay-member", m, "--link-log",
                 os.path.join(rest, "logs"), "--trace-dir", os.path.join(d, "trace")], 300)
        try:
            js = json.loads(r.stdout)
        except ValueError:
            js = None
        ok = js is not None and len(js["members"]) == 1 and js["members"][0]["state_hash"] == mem[m]["state_hash"] and \
            read(os.path.join(d, "trace", f"{m}.trace")) == read(os.path.join(fd, "trace", f"{m}.trace"))
        check(ok, f"{m} alone from a restored run's link logs: its whole trace and state in the uncut set ({r.returncode})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to build and run (default: a temporary directory)")
    ap.add_argument("--only", help="pairs to run, comma-separated (uart, smp, eth, can)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    for tool in ("clang", "ld.lld"):
        if not shutil.which(tool):
            print(f"link_snap_check: {tool} is not installed")
            return 77
    if not os.path.exists(lc.T_SMP):
        print("link_snap_check: arch/v7a's t_smp is not built (make in tests/firmware/arch/v7a)")
        return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-snap-check-")
    os.makedirs(work, exist_ok=True)
    imgs = lc.build(work)
    only = a.only.split(",") if a.only else None
    uart = Pair("uart", {"a": lc.member(lc.LM3S, imgs["ping"]), "b": lc.member(lc.LM3S, imgs["pong"])},
                [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200}], ["a.uart1", "b.uart1"])
    smp = Pair("smp", {"m": lc.member(lc.A15, lc.T_SMP), "b": lc.member(lc.LM3S, imgs["pong"])},
               [{"kind": "uart", "ends": ["m:uart0", "b:uart1"], "baud": 115200}], ["m.uart0", "b.uart1"], end=12_000_000,
               timeout=1800)
    pairs = [uart, smp]
    missing = []
    if os.path.exists(le.SERVER) and os.path.exists(le.CLIENT):
        pairs.append(Pair("eth", {"a": {"machine": le.MACHINE["a"], "image": le.SERVER, "hz": le.HZ},
                                  "b": {"machine": le.MACHINE["b"], "image": le.CLIENT, "hz": le.HZ}},
                          [{"kind": "ethernet", "ends": ["a:eth", "b:eth"], "rate": 100_000_000, "pcap": "wire.pcap"}],
                          ["a.eth", "b.eth"], end=8_000_000))
    else:
        missing.append("io/an385-net or io/an385-net-client is not built (firmware/build_io.sh an385net an385netc; the eth pair)")
    if os.path.exists(lcan.IMAGE):
        pairs.append(Pair("can", {m: {"machine": lcan.MACHINE[m], "image": lcan.IMAGE, "hz": lcan.HZ} for m in "ab"},
                          [{"kind": "can", "ends": ["a:can1", "b:can1"], "bitrate": lcan.BITRATE, "pcap": "bus.pcap"}],
                          ["a.can1", "b.can1"], end=50_000_000))
    else:
        missing.append("io/stm32f407-can is not built (firmware/build_io.sh f407can; the can pair)")
    for p in pairs:
        if only and p.name not in only:
            continue
        res = part_pair(lb, work, p)
        if p is uart and res is not None:
            full, cuts, snaps = res
            if all(os.path.exists(s) for s in snaps):
                part_refused(lb, work, p, cuts, snaps, imgs)
                part_replay(lb, work, p, full)
    if lc.failures:
        print(f"link-snap: {len(lc.failures)} FAILED")
        return 1
    if missing:
        for m in missing:
            print(f"link_snap_check: {m}")
        print("link-snap: every other part passed; skipped what needs the above")
        return 77
    print("link-snap: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
