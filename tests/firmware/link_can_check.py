#!/usr/bin/env python3
"""link-can: two STM32F407s on a CAN bus, one clock (PLAN.md M33 FT-12,
stage 3; `ladybug link`, src/core/linkset.zig, docs/link.md).

  link_can_check.py --ladybug L [--work DIR]

Two STM32F407s (link/f407-can-{a,b}.json: the model library's bxCAN,
stm32.lua's `can`, with a CAN port; PA0 low on a, high on b) run the one
image io/stm32f407-can/app.elf (firmware/io/can/main_f407.c, ST's HAL
CAN) joined by a CAN link at 500 kb/s. Then:

  pair       both consoles as the application prints them (every frame
             with its FIFO and filter match index), both exits 0; the
             link's pcap against the hand-checked log below: the frames,
             their order and their starts -- each start against the one
             before it by this file's own bit stuffer (CRC-15, a stuff bit
             after five equal bits), the arbitration's loser and the three
             mailboxes back to back after the 3-bit intermission
  slices     traces, link logs (but their last record, the set's end, which
             the slice moves under `stop: all`), the pcap, consoles, clocks
             and states byte-identical across two runs, with the members in
             the other order, and with the slice halved, at 1 us and at an
             odd length (docs/link.md's invariant)
  replay     each member replayed alone from its link logs
             (`--replay-member`): trace, console, clock, state, stop and
             end as in the set
  refused    an end that has no CAN port, and `emu --replay-input` of a
             CAN link log: exit 3, saying why

No QEMU reference is feasible: QEMU's CAN controllers are the ZynqMP's,
Versal's CAN FD and the SJA1000 on PCI cards, none on a board the model
library covers, and its can-bus runs in host time. CAN's correctness
rests on linkset.zig's and candev.zig's unit tests and the log here.

Exits 77 (skip) only without the image (firmware/build_io.sh f407can).
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402

LINK = os.path.join(HERE, "link")
MACHINE = {"a": os.path.join(LINK, "f407-can-a.json"), "b": os.path.join(LINK, "f407-can-b.json")}
IMAGE = os.path.join(REPO, "firmware", "images", "io", "stm32f407-can", "app.elf")
HZ = 168_000_000
BITRATE = 500_000
BIT_NS = 1_000_000_000 // BITRATE
# 44 bits: the shortest frame.
QUANTUM = 44 * BIT_NS

check = lc.check
run = lc.run
digest = lc.digest

EFF, RTR = 0x80000000, 0x40000000

# The bus, by hand: (start ns, identifier word, DLC, data). Both nodes
# leave SysTick's fifth tick's handler at the same instruction and offer
# their first frame there, 5 ms and some 2000 instructions in at 168 MHz:
# ready at the next bit boundary, 5012000. 0x0F0 wins; 0x123 follows it,
# its 78 bits and 3 of intermission later. The pings and pongs each wait
# for the other side's poll (1000 instructions) and its handler. B's three
# mailboxes are offered at once when it leaves initialisation mode: by
# identifier, back to back. Then the extended frame, A's remote frame and
# B's answer.
EXPECTED = [
    (5012000, 0x0F0, 4, "deadbeef"),
    (5174000, 0x123, 4, "11223344"),
    (5334000, 0x101, 4, "01020304"),
    (5548000, 0x201, 4, "fefdfcfb"),
    (5756000, 0x101, 4, "02040608"),
    (5972000, 0x201, 4, "fdfbf9f7"),
    (6186000, 0x101, 4, "0306090c"),
    (6394000, 0x201, 4, "fcf9f6f3"),
    (6602000, 0x101, 4, "04080c10"),
    (6816000, 0x201, 4, "fbf7f3ef"),
    (7032000, 0x100, 1, "01"),
    (7148000, 0x200, 1, "02"),
    (7266000, 0x300, 1, "00"),
    (7406000, EFF | 0x18FF0001, 8, "0102030405060708"),
    (7758000, RTR | 0x150, 4, ""),
    (7884000, 0x150, 4, "cafe0001"),
]
# Frames that start the moment the bus is free again: they were waiting --
# 0x123 behind the winner, B's second and third mailboxes, and A's first
# ping, offered within the intermission after its own 0x123 (its
# confirmation's poll and handler take under the 3 bits' 6 us).
BACK_TO_BACK = {1, 2, 11, 12}


def crc15(bits: str) -> int:
    crc = 0
    for b in bits:
        nxt = int(b) ^ ((crc >> 14) & 1)
        crc = (crc << 1) & 0x7fff
        if nxt:
            crc ^= 0x4599
    return crc


def frame_bits(word: int, dlc: int, data: bytes) -> int:
    """A classic CAN frame's bits on the bus, SOF to EOF, stuff bits
    counted -- a second implementation beside candev.zig's (bit strings)."""
    ext, rtr = bool(word & EFF), bool(word & RTR)
    ident = word & 0x1fffffff
    s = "0"
    if ext:
        s += format(ident >> 18, "011b") + "11" + format(ident & 0x3ffff, "018b") + str(int(rtr)) + "00"
    else:
        s += format(ident, "011b") + str(int(rtr)) + "00"
    s += format(dlc, "04b")
    if not rtr:
        s += "".join(format(x, "08b") for x in data)
    s += format(crc15(s), "015b")
    out, run_, prev = 0, 0, None
    for c in s:
        out += 1
        run_ = run_ + 1 if c == prev else 1
        prev = c
        if run_ == 5:
            out += 1
            prev, run_ = ("1" if c == "0" else "0"), 1
    return out + 10


def pcap_frames(path: str) -> tuple[int, list[tuple[int, int, int, str]]]:
    """The link type and (start ns, identifier word, DLC, data hex) of each
    frame in a nanosecond SocketCAN pcap."""
    with open(path, "rb") as f:
        b = f.read()
    linktype = struct.unpack("<I", b[20:24])[0]
    at, out = 24, []
    while at + 16 <= len(b):
        sec, ns, incl, _ = struct.unpack("<IIII", b[at:at + 16])
        rec = b[at + 16:at + 16 + incl]
        out.append((sec * 1_000_000_000 + ns, struct.unpack(">I", rec[:4])[0], rec[4], rec[8:].hex()))
        at += 16 + incl
    return linktype, out


def want_console(m: str) -> str:
    if m == "a":
        rx = ["fifo0 fmi0 std 0xf0 [4] de ad be ef"] + \
            [f"fifo0 fmi0 std 0x201 [4] {' '.join(f'{(~(k * i)) & 0xff:02x}' for k in (1, 2, 3, 4))}" for i in (1, 2, 3, 4)] + \
            ["fifo0 fmi0 std 0x100 [1] 01", "fifo0 fmi0 std 0x200 [1] 02", "fifo0 fmi0 std 0x300 [1] 00",
             "fifo1 fmi0 ext 0x18ff0001 [8] 01 02 03 04 05 06 07 08", "fifo0 fmi0 std 0x150 [4] ca fe 00 01"]
        tail = "can: done, 6 sent, 10 received, 0 failed\n"
        mid = ""
    else:
        rx = ["fifo0 fmi0 std 0x123 [4] 11 22 33 44"] + \
            [f"fifo0 fmi1 std 0x101 [4] {' '.join(f'{(k * i) & 0xff:02x}' for k in (1, 2, 3, 4))}" for i in (1, 2, 3, 4)]
        mid = "can: mailbox 0 holds 0x300\ncan: mailbox 1 holds 0x100\ncan: mailbox 2 holds 0x200\n" \
              "can: mailboxes done in the order 1 2 0\n" + "can: rx fifo0 fmi2 std 0x150 remote [4]\n"
        tail = "can: done, 10 sent, 6 received, 0 failed\n"
    head = f"\nio-can: STM32F407, HAL CAN, node {m.upper()}\ncan: on the bus at 500 kb/s\n"
    return head + "".join(f"can: rx {x}\n" for x in rx) + mid + tail


def link_file(path: str, order=("a", "b")) -> str:
    members = {m: {"machine": MACHINE[m], "image": IMAGE, "hz": HZ} for m in "ab"}
    d = {"link": 1, "members": {k: members[k] for k in order},
         "links": [{"kind": "can", "ends": ["a:can1", "b:can1"], "bitrate": BITRATE, "pcap": "bus.pcap"}],
         "stop": "all"}
    with open(path, "w") as f:
        json.dump(d, f, indent=1)
    return path


def link_run(lb, lf, work, tag, *extra, timeout=600):
    """`ladybug link --json`, its traces and logs under work/tag, the pcap
    there too."""
    d = os.path.join(work, tag)
    os.makedirs(d, exist_ok=True)
    with open(lf) as f:
        spec = json.load(f)
    spec["links"][0]["pcap"] = os.path.join(d, "bus.pcap")
    mine = os.path.join(d, "link.json")
    with open(mine, "w") as f:
        json.dump(spec, f, indent=1)
    r = run([lb, "link", mine, "--json", "--state-hash", "--max-time", "50ms", "--trace-dir", os.path.join(d, "trace"),
             "--link-log", os.path.join(d, "logs"), *extra], timeout)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    return r, js, d


def log_body(path: str) -> bytes:
    """A link log but its last record (the set's end: 'S', u64, u32, CRC)."""
    with open(path, "rb") as f:
        b = f.read()
    return b[:-17] if len(b) >= 17 and b[-17] == ord("S") else b


def log_end(path: str) -> int | None:
    with open(path, "rb") as f:
        b = f.read()
    return struct.unpack("<Q", b[-16:-8])[0] if len(b) >= 17 and b[-17] == ord("S") else None


# -- the parts -------------------------------------------------------------------

def part_pair(lb, work):
    print("pair")
    lf = link_file(os.path.join(work, "pair.json"))
    r, js, d = link_run(lb, lf, work, "pair1")
    if not check(r.returncode == 0 and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    mem = {m["name"]: m for m in js["members"]}
    check(js["schema"] == "ladybug.link/1" and js["ended"] == "stopped", f"ladybug.link/1, ended when both stopped: {js['ended']}")
    check(js["quantum_ns"] == QUANTUM, f"the slice is the shortest frame's 44 bits at 500 kb/s: {js['quantum_ns']} ns")
    for m in "ab":
        check(mem[m]["emu"]["console"] == want_console(m), f"{m}'s console: {mem[m]['emu']['console']!r}")
        check(mem[m]["stopped"] and mem[m]["emu"]["stop"]["kind"] == "halt" and mem[m]["emu"]["exit_code"] == 0,
              f"{m} exits by SYS_EXIT, 0: {mem[m]['emu']['stop']}")
    ln = js["links"][0]
    check(ln["kind"] == "can" and ln["bitrate"] == BITRATE and ln["frames"] == [6, 10] and ln["bytes"] == [20, 35],
          f"the link: 6 frames (20 data bytes) from a, 10 (35) from b: {ln}")
    linktype, got = pcap_frames(os.path.join(d, "bus.pcap"))
    check(linktype == 227, f"the pcap is SocketCAN's (227): {linktype}")
    want = [(t, w, n, x) for t, w, n, x in EXPECTED]
    check(got == want, "the bus as worked by hand: every frame, its order and its start" +
          ("" if got == want else f" -- got {[(t, hex(w), n, x) for t, w, n, x in got]}"))
    # Each start against the one before: no sooner than its end and the
    # intermission, and exactly then for a frame that was waiting.
    bad = []
    for i in range(1, len(got)):
        t0, w0, n0, x0 = got[i - 1]
        free = t0 + (frame_bits(w0, n0, bytes.fromhex(x0)) + 3) * BIT_NS
        if got[i][0] < free or (i in BACK_TO_BACK) != (got[i][0] == free):
            bad.append(f"{i}: {got[i][0]} with the bus free at {free}")
    check(not bad and len(got) == len(EXPECTED), "each frame starts after the last one's stuffed bits and the intermission, "
          f"the waiting ones at once{(' -- ' + '; '.join(bad)) if bad else ''}")
    return js


def part_slices(lb, work, first):
    print("slices")
    d1 = os.path.join(work, "pair1")
    files = ["trace/a.trace", "trace/b.trace", "bus.pcap"]
    logs = ["logs/a.can1.lbinput", "logs/b.can1.lbinput"]
    want = {f: digest(os.path.join(d1, f)) for f in files}
    want.update({f: log_body(os.path.join(d1, f)) for f in logs})
    mem1 = {m["name"]: m for m in first["members"]}
    lf = link_file(os.path.join(work, "pair.json"))
    swap = link_file(os.path.join(work, "pair-swap.json"), order=("b", "a"))
    for tag, f, extra in (("pair2", lf, ()), ("swap", swap, ()), ("half", lf, ("--quantum", str(QUANTUM // 2))),
                          ("1us", lf, ("--quantum", "1us")), ("odd", lf, ("--quantum", "30011"))):
        r, js, d = link_run(lb, f, work, tag, *extra)
        if not check(r.returncode == 0 and js is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
            continue
        mem = {m["name"]: m for m in js["members"]}
        diff = [x for x in files if digest(os.path.join(d, x)) != want[x]]
        diff += [x for x in logs if log_body(os.path.join(d, x)) != want[x]]
        diff += [f"{x}'s end" for x in logs if log_end(os.path.join(d, x)) != js["time_ns"]]
        diff += [f"{m}.{k}" for m in "ab" for k in ("state_hash", "clock") if mem[m][k] != mem1[m][k]]
        diff += [f"{m}.console" for m in "ab" if mem[m]["emu"]["console"] != mem1[m]["emu"]["console"]]
        diff += ["frames"] if js["links"][0]["frames"] != first["links"][0]["frames"] else []
        check(not diff, f"{tag}: traces, link logs, the pcap, consoles, clocks, states and frame counts as the first run's"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_replay(lb, work, first):
    print("replay")
    d1 = os.path.join(work, "pair1")
    mem1 = {m["name"]: m for m in first["members"]}
    for m in "ab":
        td = os.path.join(work, f"replay-{m}")
        r = run([lb, "link", os.path.join(d1, "link.json"), "--json", "--state-hash", "--replay-member", m,
                 "--link-log", os.path.join(d1, "logs"), "--trace-dir", td], 300)
        try:
            rj = json.loads(r.stdout)
            x = rj["members"][0]
        except (ValueError, IndexError, KeyError):
            rj, x = None, None
        diff = ["the run"] if x is None else \
            [k for k, ok in (("trace", digest(os.path.join(td, f"{m}.trace")) == digest(os.path.join(d1, "trace", f"{m}.trace"))),
                             ("state", x["state_hash"] == mem1[m]["state_hash"]),
                             ("clock", x["clock"] == mem1[m]["clock"]),
                             ("console", x["emu"]["console"] == mem1[m]["emu"]["console"]),
                             ("stopped", x["stopped"] == mem1[m]["stopped"]),
                             ("ended", rj["ended"] == ("stopped" if mem1[m]["stopped"] else first["ended"]))) if not ok]
        check(not diff, f"{m} alone from its link log: its trace, console, clock, state, stop and end in the set "
              f"(exit {r.returncode}){(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_refused(lb, work):
    print("refused")
    lf = link_file(os.path.join(work, "noport.json"))
    with open(lf) as f:
        spec = json.load(f)
    spec["links"][0]["ends"] = ["a:usart2", "b:can1"]
    del spec["links"][0]["pcap"]
    with open(lf, "w") as f:
        json.dump(spec, f)
    r = run([lb, "link", lf, "--max-time", "1ms"], 60)
    check(r.returncode == 3 and "no CAN port" in r.stderr.decode(), f"an end with no CAN port: exit 3 ({r.returncode}), "
          f"{r.stderr.decode().strip()[:200]}")
    log = os.path.join(work, "pair1", "logs", "b.can1.lbinput")
    r = run([lb, "emu", "-M", MACHINE["b"], IMAGE, "--replay-input", log, "--max-insns", "1000"], 60)
    check(r.returncode == 3 and "CAN" in r.stderr.decode(),
          f"emu --replay-input of a CAN link log: exit 3 ({r.returncode}), {r.stderr.decode().strip()[:200]}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    if not os.path.exists(IMAGE):
        print(f"link_can_check: {os.path.relpath(IMAGE, REPO)} is not built (firmware/build_io.sh f407can)")
        return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-can-check-")
    os.makedirs(work, exist_ok=True)
    first = part_pair(lb, work)
    if first is not None:
        part_slices(lb, work, first)
        part_replay(lb, work, first)
        part_refused(lb, work)
    if lc.failures:
        print(f"link-can: {len(lc.failures)} FAILED")
        return 1
    print("link-can: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
