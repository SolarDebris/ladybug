#!/usr/bin/env python3
"""link-peer: a member of a linked set that is a Lua script, not a machine
(PLAN.md M33 FT-12, stage 2; src/core/linkpeer.zig, docs/link.md "A
scripted peer").

  link_peer_check.py --ladybug L [--work DIR] [--only uart,can,refused]

  uart      link-uart's pinger (an LM3S6965EVB, link/link_uart.c) with
            link/peer_pong.lua at the other end of its UART1: the script
            gathers each line and answers it from a timer 50 us later
  can       link-can's node A (an STM32F407 under ST's HAL CAN,
            firmware/io/can/main_f407.c) with link/peer_can_b.lua as node
            B: the script wins the first arbitration, answers four pings,
            offers three frames at once (the bus takes them by
            identifier), sends an extended frame and answers a remote
            one -- the firmware checks every frame itself ("0 failed")

For each: the machine's console and the peer's log are what the exchange
must print, the bus's pcap has the frames in the order arbitration gives;
then

  again     the same run twice, and with the members in the other order:
            the machine's trace, both ends' link logs, the pcap, the
            peer's log and its count of events, byte for byte
  slices    with three other slices: the machine's trace, state and
            clock, the peer's log and events, each log's arrivals and the
            pcap, the same (a peer's events fall where they fall whatever
            the slice)
  replay    each member alone from its link log (`--replay-member`): the
            machine's trace and state, the peer's log and events, as in
            the set
  snapshot  the set cut at three times in the traffic and 1 ns before
            its end (`--max-time T
            --snapshot-out`, then `--restore`): the two traces in a row
            are the uncut trace; logs, pcap, console, the peer's log and
            events, the machine's state, the uncut run's

  refused   a script that is not there, that is not Lua, with no such
            model, whose create raises; a member with a script and a
            machine; `"stop"` naming a peer; two UART links on one peer; a
            snapshot restored with the script changed: exit 3, saying
            which. A set of peers alone with no --max-time: exit 2; two
            peers on an Ethernet link exchange a frame at its wire time. A
            script whose tick raises stops the set at that boundary: exit
            3 with the script's message, the member `stopped` with its
            `error`. A snapshot restored under other `args` or another
            `model` of the same script: exit 3; `--restore` with a
            `--max-time` before the snapshot: exit 2. `dev:schedule(15,
            t)` (the link's key) and `%p` are errors
  blind     a script that prints tables, functions and `dev` -- by
            `tostring`, `print` and `string.format` -- logs their types'
            names, the same in two runs: no host address reaches a peer

Exits 77 (skip) without clang/ld.lld (the pinger); without
io/stm32f407-can (firmware/build_io.sh f407can) it runs the rest, then
exits 77 saying so -- 1 if anything failed.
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
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402
import link_can_check as lcan  # noqa: E402
import link_snap_check as ls  # noqa: E402

check = lc.check
run = lc.run
read = ls.read
PONG = os.path.join(lc.LINK, "peer_pong.lua")
CAN_B = os.path.join(lc.LINK, "peer_can_b.lua")


class Case(ls.Pair):
    """A pair of one machine and one peer."""

    def __init__(self, name, machine, peer, members, links, ends, quanta):
        super().__init__(name, members, links, ends, stop=machine)
        self.machine, self.peer, self.quanta = machine, peer, quanta


def members(js: dict) -> dict:
    return {m["name"]: m for m in js["members"]}


def facts(case: Case, js: dict) -> dict:
    """What of a run must not depend on its slices, its order or a cut."""
    mem = members(js)
    m, p = mem[case.machine], mem[case.peer]
    return {"console": m["emu"]["console"], "clock": m["clock"], "state": m["state_hash"], "stop": m["emu"]["stop"],
            "peer log": p["console"], "peer events": p["events"], "peer stopped": p["stopped"],
            "links": [{k: v for k, v in l.items() if k != "ends"} for l in js["links"]]}


def differs(a: dict, b: dict) -> str:
    d = [k for k in a if a[k] != b[k]]
    return f" -- differs in {d}: {json.dumps({k: a[k] for k in d})[:300]}" if d else ""


def pcap_ids(path: str) -> list[int]:
    """The identifier word of each frame in a SocketCAN pcap."""
    b = read(path)
    at, out = 24, []
    while at + 16 <= len(b):
        n = struct.unpack_from("<I", b, at + 8)[0]
        out.append(struct.unpack_from(">I", b, at + 16)[0])
        at += 16 + n
    return out


def part_case(lb, work, case: Case, want_console: str, want_peer: list[str]):
    print(case.name)
    r, js, d = case.run(lb, work, "full")
    if not check(r.returncode == 0 and js is not None and js["ended"] == "stopped",
                 f"the set runs until the machine stops (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    f = facts(case, js)
    check(f["console"] == want_console, f"{case.machine}'s console is the exchange's: {f['console']!r}")
    got = f["peer log"].splitlines()
    check(len(got) == len(want_peer) and all(w in g for w, g in zip(want_peer, got)),
          f"the peer's log has what it was sent, in order: {got}")
    check(not f["peer stopped"] and f["peer events"] > 0, f"the peer handled {f['peer events']} events and did not stop")
    trace = read(os.path.join(d, "trace", f"{case.machine}.trace"))
    check(len(trace) > 0 and not os.path.exists(os.path.join(d, "trace", f"{case.peer}.trace")),
          "the machine has a trace, the peer (which runs no instructions) none")

    def same(what, got_js, gd, exact=True):
        check(read(os.path.join(gd, "trace", f"{case.machine}.trace")) == trace, f"{what}: {case.machine}'s trace is the same")
        for e in case.ends:
            a, b = os.path.join(gd, "logs", f"{e}.lbinput"), os.path.join(d, "logs", f"{e}.lbinput")
            if exact:
                check(read(a) == read(b), f"{what}: {e}'s link log is the same, byte for byte")
            else:
                check(lc.log_body(a) == lc.log_body(b) and len(lc.arrivals(a)) > 0, f"{what}: {e}'s link log has the same arrivals")
        if case.pcap:
            check(read(os.path.join(gd, "link.pcap")) == read(os.path.join(d, "link.pcap")), f"{what}: the bus's pcap is the same")
        g = facts(case, got_js)
        check(g == f, f"{what}: console, clock, state, the peer's log and events, the link's counts the same" + differs(g, f))

    # again
    r2, js2, d2 = case.run(lb, work, "again")
    if check(r2.returncode == 0 and js2 is not None, "the same run again"):
        same("again", js2, d2)
        check(js2["time_ns"] == js["time_ns"], "again: the set ends at the same time")
    swapped = {k: case.members[k] for k in reversed(list(case.members))}
    r2, js2, d2 = case.run(lb, work, "swap", members=swapped)
    if check(r2.returncode == 0 and js2 is not None and [m["name"] for m in js2["members"]] == list(swapped),
             "the members in the other order"):
        same("the other order", js2, d2)

    # slices
    for q in case.quanta:
        r2, js2, d2 = case.run(lb, work, f"q{q}", "--quantum", str(q))
        if check(r2.returncode == 0 and js2 is not None and js2["quantum_ns"] == q, f"with a slice of {q} ns (exit {r2.returncode}) {r2.stderr.decode()[-200:]}"):
            same(f"slice {q}", js2, d2, exact=False)

    # replay
    for m in (case.machine, case.peer):
        rd = os.path.join(work, f"{case.name}-replay-{m}")
        r2 = run([lb, "link", os.path.join(d, "link.json"), "--json", "--state-hash", "--replay-member", m,
                  "--link-log", os.path.join(d, "logs"), "--trace-dir", os.path.join(rd, "trace")], 300)
        try:
            js2 = json.loads(r2.stdout)
        except ValueError:
            js2 = None
        if not check(r2.returncode == 0 and js2 is not None and len(js2["members"]) == 1 and js2["time_ns"] == js["time_ns"],
                     f"{m} replayed alone from its link log, to the set's end (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        x = js2["members"][0]
        if m == case.machine:
            check(read(os.path.join(rd, "trace", f"{m}.trace")) == trace and x["state_hash"] == f["state"] and x["clock"] == f["clock"]
                  and x["emu"]["console"] == f["console"], f"replay: {m}'s trace, state, clock and console are the set's")
        else:
            check(x["console"] == f["peer log"] and x["events"] == f["peer events"],
                  f"replay: the peer's log and events are the set's ({x['events']} events)")

    # snapshot
    q, end = js["quantum_ns"], js["time_ns"]
    fl = [t for t in ls.flights(case, {"links": js["links"], "members": [m | {"member_time_ns": m.get("member_time_ns", 1), "clock": m.get("clock", 1)}
                                                                       for m in js["members"]]}, d) if t < end - q]
    if not check(len(fl) >= 3, f"traffic to cut in ({len(fl)} bytes or frames in flight)"):
        return js, d
    # ... and one in the last slice, the machine stopped and not yet seen.
    cuts = [fl[len(fl) // 4], -(-fl[len(fl) // 2] // q) * q, fl[3 * len(fl) // 4], end - 1]
    snaps = []
    for i, t in enumerate(cuts):
        snap = os.path.join(work, f"{case.name}-cut{i}.lblink")
        r1, js1, d1 = case.run(lb, work, f"save{i}", "--snapshot-out", snap, "--max-time", str(t))
        if not check(r1.returncode == 0 and js1 is not None and js1.get("snapshot") == {"path": snap, "time_ns": t},
                     f"cut {i}: saved at {t} ns (exit {r1.returncode}) {r1.stderr.decode()[-300:]}"):
            continue
        snaps.append(snap)
        r2, js2, d2 = case.run(lb, work, f"rest{i}", "--restore", snap)
        if not check(r2.returncode == 0 and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        what = f"cut at {t}"
        joined = b"".join(read(os.path.join(x, "trace", f"{case.machine}.trace")) for x in (d1, d2))
        check(joined == trace, f"{what}: the saved run's trace and the restored run's in a row are the uncut trace")
        for e in case.ends:
            check(read(os.path.join(d2, "logs", f"{e}.lbinput")) == read(os.path.join(d, "logs", f"{e}.lbinput")),
                  f"{what}: {e}'s link log is the uncut run's, byte for byte")
        if case.pcap:
            check(read(os.path.join(d2, "link.pcap")) == read(os.path.join(d, "link.pcap")), f"{what}: the bus's pcap is the uncut run's")
        g = facts(case, js2)
        check(g == f and js2["time_ns"] == end, f"{what}: console, clock, state, the peer's log and events, the end, the uncut run's" + differs(g, f))
    return js, d, snaps


def link_file(path: str, members_: dict, links: list, **kw) -> str:
    with open(path, "w") as f:
        json.dump({"link": 1, "members": members_, "links": links, **kw}, f, indent=1)
    return path


def part_refused(lb, work, imgs, uart: Case, snaps: list[str]):
    print("refused")
    w = os.path.join(work, "refused")
    os.makedirs(w, exist_ok=True)

    def script(name: str, text: str) -> str:
        p = os.path.join(w, name)
        with open(p, "w") as f:
            f.write(text)
        return p
    a = lc.member(lc.LM3S, imgs["ping"])
    link = [{"kind": "uart", "ends": ["a:uart1", "p:tty"], "baud": 115200}]
    model = "local peer = {}\nfunction peer.read() return 0 end\nfunction peer.write() end\n"
    ret = "return { name = 'x', models = { peer = peer } }\n"
    raises = script("raises.lua", model + "function peer.create(dev, args) error('no, thank you') end\n" + ret)
    later = script("later.lua", model + "function peer.create(dev, args) dev:schedule(0, 1500000) return {} end\n"
                   "function peer.tick(self, dev, key, now) if key == 0 then error('gave up at ' .. now) end end\n" + ret)
    cases = [
        ("a script that is not there", {"a": a, "p": {"script": os.path.join(w, "nowhere.lua")}}, link, {}, "nowhere.lua"),
        ("a script that is not Lua", {"a": a, "p": {"script": script("bad.lua", "this is not lua\n")}}, link, {}, "bad.lua"),
        ("a model the script does not have", {"a": a, "p": {"script": PONG, "model": "ponger"}}, link, {}, "no model \"ponger\""),
        ("a create that raises", {"a": a, "p": {"script": raises}}, link, {}, "no, thank you"),
        ("a script and a machine", {"a": a, "p": {"script": PONG, "machine": lc.LM3S}}, link, {}, "has no \"machine\""),
        ("args on a machine", {"a": dict(a, args={}), "p": {"script": PONG}}, link, {}, "scripted peer's"),
        ("\"stop\" naming a peer", {"a": a, "p": {"script": PONG}}, link, {"stop": "p"}, "never stops"),
        ("two UART links on one peer", {"a": a, "b": lc.member(lc.LM3S, imgs["pong"]), "p": {"script": PONG}},
         link + [{"kind": "uart", "ends": ["b:uart1", "p:tty2"], "baud": 115200}], {}, "one UART end"),
    ]
    for what, mem, links, kw, word in cases:
        r = run([lb, "link", link_file(os.path.join(w, "l.json"), mem, links, **kw), "--max-time", "1ms"], 60)
        check(r.returncode == 3 and word in r.stderr.decode() and not r.stdout,
              f"{what}: exit 3 saying so (exit {r.returncode}: {r.stderr.decode().strip()[-200:]})")
    lf = link_file(os.path.join(w, "peers.json"), {"p": {"script": PONG}, "q": {"script": PONG}},
                   [{"kind": "uart", "ends": ["p:tty", "q:tty"], "baud": 115200}])
    r = run([lb, "link", lf], 60)
    check(r.returncode == 2 and "--max-time" in r.stderr.decode(), f"peers alone with no --max-time: exit 2 (exit {r.returncode})")
    r = run([lb, "link", lf, "--max-time", "2ms", "--json"], 60)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    check(r.returncode == 0 and js is not None and js["ended"] == "max_time" and js["time_ns"] == 2_000_000
          and all(not m["stopped"] for m in js["members"]), f"peers alone run to --max-time (exit {r.returncode})")

    # Two peers on an Ethernet link, no machine: p's 60-byte frame leaves
    # at 1000 ns and holds the line 6720 ns (84 bytes with preamble, FCS
    # and gap at 100 Mb/s); q's echo of it takes as long back.
    eth = script("eth.lua", model + """function peer.create(dev, args)
  if args.first then dev:schedule(0, args.first) end
  return { echo = args.echo }
end
function peer.tick(self, dev, key, now)
  if key == 0 then dev:net_send(string.rep("\\xab", 60)) return end
  while dev:net_pending() do
    local f = dev:net_recv()
    dev:log(#f .. " bytes at " .. now)
    if self.echo then dev:net_send(f) end
  end
end
""" + ret)
    lf = link_file(os.path.join(w, "eth.json"), {"p": {"script": eth, "args": {"first": 1000}}, "q": {"script": eth, "args": {"echo": True}}},
                   [{"kind": "ethernet", "ends": ["p:eth", "q:eth"], "rate": 100_000_000}])
    outs = []
    for extra in ([], ["--quantum", "1000"]):
        r = run([lb, "link", lf, "--max-time", "1ms", "--json"] + extra, 60)
        try:
            mem = members(json.loads(r.stdout))
            outs.append((mem["p"]["console"], mem["q"]["console"], mem["p"]["events"], mem["q"]["events"]))
        except (ValueError, KeyError):
            outs.append(r.stderr.decode()[-200:])
    check(outs[0] == ("[p] 60 bytes at 14440\n", "[q] 60 bytes at 7720\n", 2, 1) and outs[1] == outs[0],
          f"two peers on an Ethernet link: the frame arrives after its wire time, its echo after two, in either slice ({outs})")

    # No host address reaches a peer: what it prints of a table, a
    # function or its dev is the type's name (or its own __tostring).
    blind = script("blind.lua", model + """function peer.create(dev, args)
  local mine = setmetatable({}, { __tostring = function() return "mine" end })
  dev:log(tostring({}) .. " " .. tostring(print) .. " " .. string.format("%s %5s %d%%", {}, mine, 7))
  print({}, 7, mine, peer.create, ("%s"):format(dev) == tostring(dev))
  return {}
end
""" + ret)
    lf = link_file(os.path.join(w, "blind.json"), {"p": {"script": blind}}, [])
    outs = []
    for _ in range(2):
        r = run([lb, "link", lf, "--max-time", "1ms", "--json"], 60)
        try:
            outs.append(members(json.loads(r.stdout))["p"]["console"])
        except (ValueError, KeyError):
            outs.append(r.stderr.decode()[-200:])
    check(outs[0] == "[p] table function table  mine 7%\n[p] table 7 mine function true\n" and outs[1] == outs[0],
          f"blind: tables and functions print as their types' names, the same twice ({outs})")
    for what, body, word in (
        ("%p", "dev:log(string.format('%5p', {}))", "host address"),
        ("dev:schedule(15, t), the link's key", "dev:schedule(15, 100)", "the link's"),
    ):
        bad = script("bad2.lua", model + "function peer.create(dev, args) " + body + " return {} end\n" + ret)
        r = run([lb, "link", link_file(os.path.join(w, "bad2.json"), {"p": {"script": bad}}, []), "--max-time", "1ms"], 60)
        check(r.returncode == 3 and word in r.stderr.decode(), f"{what}: an error, exit 3 (exit {r.returncode}: {r.stderr.decode().strip()[-160:]})")

    # A tick that raises: the set stops at that boundary, exit 3.
    lf = link_file(os.path.join(w, "later.json"), {"a": a, "p": {"script": later}}, link, stop="a")
    r = run([lb, "link", lf, "--json", "--max-time", "20ms"], 60)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    p = members(js)["p"] if js else {}
    check(r.returncode == 3 and js is not None and js["ended"] == "stopped" and p.get("stopped") and "gave up at 1500000" in p.get("error", "")
          and 1_500_000 < p.get("stop_ns", 0) == js["time_ns"] <= 1_500_000 + js["quantum_ns"] and "gave up at 1500000" in r.stderr.decode(),
          f"a tick that raises stops the set at the next boundary, exit 3 with the script's message (exit {r.returncode}): {json.dumps(p)[:200]}")
    snap = os.path.join(w, "err.lblink")
    r = run([lb, "link", lf, "--max-time", "20ms", "--snapshot-out", snap], 60)
    check(r.returncode == 3 and "plugin error" in r.stderr.decode() and not os.path.exists(snap),
          f"a set its script's error stopped is not saved (exit {r.returncode}: {r.stderr.decode().strip()[-160:]})")

    # A snapshot under a changed script.
    if snaps:
        with open(PONG) as f:
            changed = script("peer_pong.lua", f.read() + "\n-- changed\n")
        mem = dict(uart.members)
        mem[uart.peer] = {"script": changed}
        lf = link_file(os.path.join(w, "changed.json"), mem, uart.links, stop=uart.machine)
        r = run([lb, "link", lf, "--restore", snaps[0]], 60)
        check(r.returncode == 3 and "script differs" in r.stderr.decode() and not r.stdout,
              f"a snapshot restored with the peer's script changed: exit 3 (exit {r.returncode}: {r.stderr.decode().strip()[-200:]})")
        for what, peer in (("other args", {"script": PONG, "args": {"think_ns": 60000}}),
                           ("no args (the default is not what was given)", {"script": PONG})):
            mem[uart.peer] = peer
            lf = link_file(os.path.join(w, "args.json"), mem, uart.links, stop=uart.machine)
            r = run([lb, "link", lf, "--restore", snaps[0]], 60)
            check(r.returncode == 3 and "\"model\" or \"args\"" in r.stderr.decode() and not r.stdout,
                  f"a snapshot restored with {what}: exit 3 (exit {r.returncode}: {r.stderr.decode().strip()[-200:]})")
        r = run([lb, "link", os.path.join(work, "uart-full", "link.json"), "--restore", snaps[0], "--max-time", "1000"], 60)
        check(r.returncode == 2 and "before the snapshot's time" in r.stderr.decode() and not r.stdout,
              f"--restore with a --max-time before the snapshot: exit 2 (exit {r.returncode}: {r.stderr.decode().strip()[-160:]})")
        mem[uart.peer] = lc.member(lc.LM3S, imgs["pong"])
        lf = link_file(os.path.join(w, "machine.json"), mem, [{"kind": "uart", "ends": ["a:uart1", "p:uart1"], "baud": 115200}], stop=uart.machine)
        r = run([lb, "link", lf, "--restore", snaps[0]], 60)
        check(r.returncode == 3 and "link file differs" in r.stderr.decode(),
              f"... and with a machine in the peer's place: exit 3 (exit {r.returncode}: {r.stderr.decode().strip()[-200:]})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to build and run (default: a temporary directory)")
    ap.add_argument("--only", help="parts to run, comma-separated (uart, can, refused)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    for tool in ("clang", "ld.lld"):
        if not shutil.which(tool):
            print(f"link_peer_check: {tool} is not installed")
            return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-peer-check-")
    os.makedirs(work, exist_ok=True)
    imgs = lc.build(work)
    only = a.only.split(",") if a.only else ["uart", "can", "refused"]
    uart = Case("uart", "a", "p", {"a": lc.member(lc.LM3S, imgs["ping"]), "p": {"script": PONG, "args": {"think_ns": 50000}}},
                [{"kind": "uart", "ends": ["a:uart1", "p:tty"], "baud": 115200}], ["a.uart1", "p.tty"], (40_000, 7_001, 500))
    snaps = []
    if "uart" in only or "refused" in only:
        res = part_case(lb, work, uart, "ping: start\n" + "".join(f"ping: got 'pong {i}'\n" for i in range(4)) + "ping: done\n",
                        ["pong peer: up"] + [f"got 'ping {i}' at " for i in range(4)])
        if res is not None and len(res) == 3:
            snaps = res[2]
    missing = None
    if "can" in only:
        if os.path.exists(lcan.IMAGE):
            can = Case("can", "a", "b", {"a": {"machine": lcan.MACHINE["a"], "image": lcan.IMAGE, "hz": lcan.HZ}, "b": {"script": CAN_B}},
                       [{"kind": "can", "ends": ["a:can1", "b:can"], "bitrate": lcan.BITRATE, "pcap": "bus.pcap"}], ["a.can1", "b.can"],
                       (44_000, 9_999, 2_000))
            res = part_case(lb, work, can, lcan.want_console("a"),
                            ["rx 0x123 [4]"] + ["rx 0x101 [4]"] * 4 + ["rx 0x40000150 [4]"])
            if res is not None:
                ids = pcap_ids(os.path.join(res[1], "link.pcap"))
                want = [0x0F0, 0x123] + [0x101, 0x201] * 4 + [0x100, 0x200, 0x300, 0x98FF0001, 0x40000150, 0x150]
                check(ids == want, "the bus's pcap: 0x0F0 wins the first arbitration, each ping its pong, the three by identifier, "
                      f"the extended frame, the remote frame and its answer ({[hex(i) for i in ids]})")
        else:
            missing = "io/stm32f407-can is not built (firmware/build_io.sh f407can; the CAN case)"
    if "refused" in only:
        part_refused(lb, work, imgs, uart, snaps)
    if lc.failures:
        print(f"link-peer: {len(lc.failures)} FAILED")
        return 1
    if missing:
        print(f"link_peer_check: {missing}")
        print("link-peer: every other part passed; skipped what needs the above")
        return 77
    print("link-peer: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
