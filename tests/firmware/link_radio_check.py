#!/usr/bin/env python3
"""link-radio: nRF52840s on one 2.4 GHz medium, one clock (PLAN.md M33
FT-12, stage 4; `ladybug link`, src/core/linkset.zig, plugins/lib/nrf.lua's
`radio`, docs/link.md).

  link_radio_check.py --ladybug L [--work DIR] [--only beacon,hr,tifs,jam,scaffold,refused]

Zephyr 3.7.1's own Bluetooth samples, unchanged, on its own controller
(firmware/build_radio.sh), on two nRF52840 DKs (link/nrf52840-radio-{a,b}
.json: the model library's RADIO, TIMER0-2 and RTC0/1 on event time, PPI,
RNG, ECB) joined by a radio link.

beacon: samples/bluetooth/beacon (a) and observer (b), 1.5 s.

  pair      a's console says it advertises; b's prints the device found,
            with a's address, the PDU type and the data length
  air       what a sent, from b's link log (the bytes as they were on air)
            against the Bluetooth Core Specification, worked here and not
            by the model: each frame dewhitened by this file's LFSR for
            the channel its frequency is, its CRC-24 by this file's, the
            PDU the ADV_SCAN_IND the sample's source gives (its data, a's
            address from FICR); events of three PDUs on 37, 38, 39 in
            order, less than 10 ms apart (Vol 6 Part B 4.4.2.2), an event
            every advInterval + advDelay: 100 to 150 ms as the host asks
            plus 0 to 10 ms, and not always the same; the pcap
            (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR) the same frames, each at
            its first bit
  slices    traces, link logs, pcap, consoles, clocks and states
            byte-identical across two runs, with the members in the other
            order, and with the slice halved, at 1 us and at an odd length
  replay    each member alone from its link log: trace, console, clock,
            state as in the set
  snapshot  link_snap_check's cuts (a frame in flight; on and off the
            grid; the last slice; twice): the restored run goes on as the
            uncut one -- traces joined, link logs, pcap, states
  loss      "loss": 0.5 loses about half of the frames at b, the same ones
            in two runs and at another slice, others for another seed

hr: samples/bluetooth/peripheral_hr (a) and central_hr (b), 4 s: an
advertiser, an active scanner, a connection, GATT discovery, a
subscription and notifications.

  pair      both consoles: connected, the service's attributes found,
            subscribed, notifications
  air       both sides' frames (each from the other's link log), by this
            file: every CRC (advertising, and CRCInit of the CONNECT_IND
            on the data channels), the ADV_IND and SCAN_RSP the sample's
            source gives, SCAN_REQ, SCAN_RSP and CONNECT_IND each T_IFS
            (150 +- 2 us) after the PDU they answer; the connection's
            first packet in its transmit window; then every event at its
            anchor (connInterval apart), on the data channel Channel
            Selection Algorithm #2 gives for its event counter (4.5.8.3),
            with the access address, the central first and each next
            packet T_IFS after the one before; the sequence numbers'
            rule (SN, NESN: 4.5.9: acknowledged, then a new packet; not,
            then the same again); the 2 Mb/s PHY from the instant
            the LL_PHY_UPDATE_IND names; the heart rate notifications a
            second apart, counting up from the sample's 90
  slices    link logs, pcap, consoles, clocks, states and instruction
            counts identical across two runs, with the members in the
            other order and at two other slice lengths (no traces: a
            member retires 13 million instructions making its ECC key)
  replay    each member alone from its link log: console, clock, state
  snapshot  cut with an advertising PDU in flight and with a connection's
            packet in flight (the receiver mid-frame), restored: link
            logs, pcap, consoles, clocks, states as the uncut run's, and
            the snapshot of the restored run's end the uncut run's, byte
            for byte -- at 4 s, both members asleep, and at an end inside
            a burst of work

tifs: the heart rate pair built with CONFIG_BT_CTLR_RADIO_ENABLE_FAST=n,
which gives CONFIG_BT_CTLR_TIFS_HW=y (firmware/build_radio.sh's
peripheral_hr_tifs and central_hr_tifs), 3 s: the controller turns the
radio round with the RADIO's own TIFS register and its DISABLED_TXEN and
DISABLED_RXEN shortcuts, where the default build uses a TIMER and the PPI.

  pair      the images are build_radio.sh's pinned ones (SHA-256);
            connected, subscribed, a notification
  air       every CRC; every packet that answers one -- SCAN_REQ, SCAN_RSP,
            CONNECT_IND, the peripheral's in each connection event --
            starts T_IFS after the last bit of the one it answers, 150 us
            exactly (9600 ticks): the RADIO counts TIFS from the air's
            end, not from its END event a receive chain later
  reference BabbleSim's run of the same build: its answers 150 us after,
            every one; its ADV_IND and CONNECT_IND ours; the connection
            event by event, every PDU

jam: the beacon, the observer and a third radio, a scripted peer
(link/peer_radio_jam.lua) that transmits whenever it hears a frame, 1.5 s.

  collision on the beacon's frequency its frame is on air while the
            beacon's still is: the observer, which would not take the
            jammer's frame (not its address), loses every one of the
            beacon's and finds nothing; one MHz away, the same frames at
            the same times, it finds the beacon. The same at another slice
  first     the jammer on air before the beacon: for each frame on
            channel 37 a long one on 38 and on 39, still there when the
            beacon has come to the channel and gone. The observer hears
            the jammer's frame begin and takes nothing of it; the
            beacon's, on top of it, is corrupted all the same, and it
            finds nothing. With short frames, over in time, it finds the
            beacon (a model that corrupts only a reception under way
            passes `collision` and fails this)
  counters  the link's `late` and `early`: 0 while the jammer's header
            says the truth; every one of its frames counted when it says
            a millisecond before, or after

scaffold: `ladybug scaffold beacon.elf`, and the machine it writes with no
hand edit as a, the observer on b, 1.5 s.

  machine   the model library's RADIO with its packet port, TIMER0-2 and
            RTC0-2 on event time, ECB, RNG at its rate, as the family's
            models
  runs      a's console: Bluetooth initialized, advertising (the machine
            has no FICR address: the host draws one from the RNG and the
            ECB); b prints the device found at that address; a's frames
            on air are the sample's ADV_SCAN_IND from that address, every
            CRC right

  refused   an end without a packet port, a slice longer than 16 us, a
            radio link with one end: exit 3 (or 2), saying why

Two references, neither the model: the specification's known answers,
worked in this file, and BabbleSim -- the same Zephyr sources built for
its simulated nRF52 (nrf52_bsim: Nordic's own register-level models) and
run as the same pairs, the packets its physical layer saw each device
transmit committed in link/radio-bsim/ (firmware/build_radio_bsim.sh
regenerates them byte for byte). The machine files' FICR addresses are
the reference devices', so:

  reference  beacon: every packet's frequency, PDU and CRC bit for bit,
             the spacing in an event within 16 us of the reference's.
             hr: its ADV_IND and CONNECT_IND (but the fields a random
             number chooses); then the connection event by event -- who sends,
             every PDU whole with its header bits -- for as many events
             as both ran; and this file's CRC-24 and channel selection
             against the reference's own packets

Exits 77 (skip) only without the images (firmware/build_radio.sh).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402
import link_snap_check as ls  # noqa: E402

LINK = os.path.join(HERE, "link")
MACHINE = {"a": os.path.join(LINK, "nrf52840-radio-a.json"), "b": os.path.join(LINK, "nrf52840-radio-b.json")}
IMG = os.path.join(REPO, "firmware", "images", "radio")
IMAGES = {n: os.path.join(IMG, f"{n}.elf") for n in ("beacon", "observer", "peripheral_hr", "central_hr", "peripheral_hr_tifs",
                                                     "central_hr_tifs")}
HZ = 64_000_000
QUANTUM = 16_000
US = HZ // 1_000_000  # ticks a microsecond
# FICR's DEVICEADDR in the machine files, the two top bits set (a static
# random address), as it is on air: least significant byte first. They
# are the addresses the simulated devices of the reference give
# themselves (nrf52_bsim's FICR has none: the host draws one), so that a
# PDU with an address in it is the reference's to the last CRC bit.
ADDR = {"a": bytes.fromhex("394748b29efd"), "b": bytes.fromhex("09a6540ee9eb")}
A_TEXT = ":".join(f"{x:02X}" for x in reversed(ADDR["a"]))
BSIM = os.path.join(LINK, "radio-bsim")
ADV_AA = 0x8E89BED6

check = lc.check
run = lc.run
read = ls.read


# -- the specification, here ----------------------------------------------------

def ble_channel(mhz: int) -> int:
    """Vol 6 Part B 1.4.1: the channel index of an RF centre frequency."""
    if mhz == 2402:
        return 37
    if mhz == 2426:
        return 38
    if mhz == 2480:
        return 39
    k = (mhz - 2402) // 2
    return k - 1 if k <= 11 else k - 2


def whiten(channel: int, data: bytes) -> bytes:
    """Vol 6 Part B 3.2: x^7 + x^4 + 1, position 0 a one and positions 1-6
    the channel index from its most significant bit; each byte least
    significant bit first. As an integer: bit i is position i."""
    reg = 1 | sum(((channel >> (5 - i)) & 1) << (i + 1) for i in range(6))
    out = bytearray()
    for byte in data:
        for k in range(8):
            o = (reg >> 6) & 1
            byte ^= o << k
            reg = ((reg << 1) & 0x7f) | o
            if o:
                reg ^= 1 << 4
        out.append(byte)
    return bytes(out)


def crc24(data: bytes, init: int) -> bytes:
    """Vol 6 Part B 3.1.1: x^24 + x^10 + x^9 + x^6 + x^4 + x^3 + x + 1 over
    the PDU, bits in air order; sent from its most significant bit."""
    crc = init
    for byte in data:
        for k in range(8):
            top = (crc >> 23) & 1
            crc = (crc << 1) & 0xffffff
            if top ^ ((byte >> k) & 1):
                crc ^= 0x00065b
    return bytes(int(f"{(crc >> s) & 0xff:08b}"[::-1], 2) for s in (16, 8, 0))


def csa2(counter: int, aa: int, chmap: int) -> int:
    """Vol 6 Part B 4.5.8.3: Channel Selection Algorithm #2."""
    def perm(x):
        return (int(f"{x >> 8:08b}"[::-1], 2) << 8) | int(f"{x & 0xff:08b}"[::-1], 2)
    ident = ((aa >> 16) ^ aa) & 0xffff
    x = counter ^ ident
    for _ in range(3):
        x = (17 * perm(x) + ident) & 0xffff
    prn = x ^ ident
    ch = prn % 37
    if (chmap >> ch) & 1:
        return ch
    used = [c for c in range(37) if (chmap >> c) & 1]
    return used[(len(used) * prn) >> 16]


class Frame:
    """A frame as a model gave it to the link: who sent it, when its first
    bit was on air (the sender's ticks), where, and its bytes dewhitened
    here."""

    def __init__(self, src: str, raw: bytes):
        self.src = src
        self.mhz, self.mode, self.flags, self.start = struct.unpack_from("<HBBQ", raw, 0)
        self.channel = ble_channel(self.mhz)
        self.aa = struct.unpack_from("<I", raw, 12)[0]
        body = whiten(self.channel, raw[16:])
        self.pdu, self.crc = body[:-3], body[-3:]
        self.raw = raw
        # Preamble one byte at 1 Mb/s, two at 2 Mb/s; 8 or 4 us a byte.
        byte = (8 if self.mode == 0 else 4) * US
        self.end = self.start + ((1 if self.mode == 0 else 2) + 4 + len(body)) * byte

    def crc_ok(self, init: int) -> bool:
        return crc24(self.pdu, init) == self.crc

    def ble_flags(self) -> bool:
        """The header's flags are a BLE frame's: whitened, four address
        bytes, a preamble of one byte at 1 Mb/s and two at 2."""
        return self.flags == 1 | (4 << 1) | ((1 + self.mode) << 4)

    def __repr__(self):
        return f"{self.src}@{self.start / US:.3f}us ch{self.channel} {self.pdu.hex()}"


def frames_of(d: str, js: dict) -> list[Frame]:
    """Every frame of a run, in the order of their first bits: a's from
    b's link log and b's from a's. (The members' clocks are the set's.)"""
    out = []
    for me, other in (("a", "b"), ("b", "a")):
        for _clock, _ord, raw in lc.arrivals(os.path.join(d, "logs", f"{me}.radio.lbinput")):
            out.append(Frame(other, raw))
    out.sort(key=lambda f: (f.start, f.src))
    return out


def pcap_records(path: str) -> tuple[int, list[tuple[int, bytes]]]:
    b = read(path)
    linktype = struct.unpack_from("<I", b, 20)[0]
    at, out = 24, []
    while at + 16 <= len(b):
        sec, ns, n, _ = struct.unpack_from("<IIII", b, at)
        out.append((sec * 1_000_000_000 + ns, b[at + 16:at + 16 + n]))
        at += 16 + n
    return linktype, out


def check_pcap(d: str, frames: list[Frame]):
    linktype, recs = pcap_records(os.path.join(d, "link.pcap"))
    check(linktype == 256, f"the pcap is LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256): {linktype}")
    bad = []
    if len(recs) != len(frames):
        bad.append(f"{len(recs)} records for {len(frames)} frames")
    for i, ((t, rec), f) in enumerate(zip(recs, frames)):
        # RF channel, three zero bytes, the reference access address,
        # flags (dewhitened, the address valid, the PHY in bits 14-15).
        want = struct.pack("<BbbBIH", (f.mhz - 2402) // 2, 0, 0, 0, f.aa, 0x0011 | (f.mode << 14)) + f.raw[12:16] + f.pdu + f.crc
        if t != f.start * 1_000_000_000 // HZ or rec != want:
            bad.append(f"record {i} at {t}: {rec.hex()} for {f!r}")
    check(not bad, f"the pcap: all {len(frames)} frames in the order and at the time of their first bits, the channel of the "
          f"frequency, PDU and CRC dewhitened as this file dewhitens them{(' -- ' + '; '.join(bad[:3])) if bad else ''}")


class Ref:
    """A packet of the reference (firmware/build_radio_bsim.sh: BabbleSim's
    dump of what a device transmitted): who, its first microsecond on air
    and the one after its last, the frequency, the access address, the
    mode, the PDU and the CRC."""

    def __init__(self, src: str, row: list[str]):
        self.src, self.start, self.end, self.mhz = src, int(row[0]), int(row[1]) + 1, 2400 + round(float(row[2]))
        self.aa, self.mode = int(row[3], 16), {16: 0, 32: 1}[int(row[4])]
        body = bytes.fromhex(row[9])
        self.pdu, self.crc = body[:-3], body[-3:]
        self.channel = ble_channel(self.mhz)


def reference(name: str) -> list[Ref] | None:
    out = []
    for m, d in (("a", 0), ("b", 1)):
        path = os.path.join(BSIM, f"{name}.d{d}.Tx.csv")
        if not os.path.exists(path):
            continue
        with open(path) as f:
            rows = [line.strip().split(",") for line in f][1:]
        out += [Ref(m, r) for r in rows if len(r) == 10]
    out.sort(key=lambda r: (r.start, r.src))
    return out


def masked(pdu: bytes) -> bytes:
    """An advertising-channel PDU without what a random number chose: a
    SCAN_REQ's ScanA (the scanner's private address), a CONNECT_IND's
    access address, CRCInit and hop increment."""
    kind = pdu[0] & 0xf
    if kind == 3:
        return pdu[:2] + bytes(6) + pdu[8:]
    if kind == 5:
        return pdu[:14] + bytes(7) + pdu[21:35] + bytes([pdu[35] & 0xe0])
    return pdu


def conn_events(data, interval_units: int, tick: int) -> list[list]:
    """A connection's packets by event: `tick` units of time a
    microsecond, the first packet's start the first anchor."""
    ivl = interval_units * 1250 * tick
    events: dict[int, list] = {}
    for f in data:
        events.setdefault((f.start - data[0].start + ivl // 2) // ivl, []).append(f)
    return [events.get(k, []) for k in range(max(events) + 1)]


# -- running ----------------------------------------------------------------------

def pair(name: str, a: str, b: str, end: int, order=("a", "b"), **link) -> ls.Pair:
    members = {"a": {"machine": MACHINE["a"], "image": IMAGES[a], "hz": HZ},
               "b": {"machine": MACHINE["b"], "image": IMAGES[b], "hz": HZ}}
    return ls.Pair(name, {m: members[m] for m in order},
                   [dict({"kind": "radio", "ends": ["a:radio", "b:radio"], "pcap": "air.pcap"}, **link)],
                   ["a.radio", "b.radio"], end=end, timeout=900)


def run_light(p: ls.Pair, lb, work, tag, *extra, end="default"):
    """Pair.run without traces."""
    d = os.path.join(work, f"{p.name}-{tag}")
    os.makedirs(d, exist_ok=True)
    cmd = [lb, "link", p.link_file(d), "--json", "--state-hash", "--link-log", os.path.join(d, "logs")]
    end = p.end if end == "default" else end
    if end is not None:
        cmd += ["--max-time", str(end)]
    r = run(cmd + list(extra), p.timeout)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    return r, js, d


def end_snapshot(d: str) -> tuple[str, str]:
    """The options that save the set where the run ends. A member's
    `state_hash` is its registers', and two Zephyr machines idle in the
    same thread have the same; the snapshot is everything -- registers,
    RAM, every model's state, the link's frames in flight."""
    return "--snapshot-out", os.path.join(d, "end.lblink")


def outputs(p: ls.Pair, js: dict, d: str, traces: bool) -> dict:
    out = {"summary": ls.summary(js), "pcap": read(os.path.join(d, "link.pcap"))}
    snap = os.path.join(d, "end.lblink")
    if os.path.exists(snap):
        out["snapshot"] = read(snap)
    for e in p.ends:
        out[f"log {e}"] = read(os.path.join(d, "logs", f"{e}.lbinput"))
    if traces:
        for m in "ab":
            out[f"trace {m}"] = read(os.path.join(d, "trace", f"{m}.trace"))
    return out


def same_trace(saved: bytes, other: bytes) -> bool:
    """A run that saves its end (`--snapshot-out`) leaves the trace where
    the restored run takes it up: without the record of the instruction
    it stopped before, which a run that only ends there writes. `saved`
    is such a run's trace; `other` either kind's."""
    return other == saved or (other.startswith(saved) and other[len(saved):].count(b"\n") == 1 and other.endswith(b"\n"))


def differ(want: dict, got: dict) -> list[str]:
    out = []
    for k in want:
        if k not in got:
            continue
        if k.startswith("trace ") and "snapshot" in want and same_trace(want[k], got[k]):
            continue
        if want[k] != got[k]:
            if k == "summary":
                out += [f"summary.{x}" for x in want[k] if want[k][x] != got[k][x]]
            else:
                out.append(k)
    return out


def part_slices(lb, work, p_of, first, traces: bool, slices):
    print("slices")
    fjs, fd = first
    runner = ls.Pair.run if traces else run_light
    want = outputs(p_of(), fjs, fd, traces)
    check(want["summary"]["members"][0]["state_hash"] is not None and "snapshot" in want, "the first run's end is saved")
    for tag, order, extra in [("again", ("a", "b"), ()), ("swap", ("b", "a"), ())] + \
            [(f"q{q}", ("a", "b"), ("--quantum", str(q))) for q in slices]:
        p = p_of(order=order)
        d = os.path.join(work, f"{p.name}-{tag}")
        os.makedirs(d, exist_ok=True)
        # The whole end state, where a snapshot can be the same file: the
        # same members in the same order at the same slice. (It names
        # both; the other runs are compared by what follows from it.)
        whole = tag == "again"
        r, js, d = runner(p, lb, work, tag, *extra, *(end_snapshot(d) if whole else ()))
        if not check(r.returncode in (0, 1) and js is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
            continue
        got = outputs(p, js, d, traces)
        if order != ("a", "b"):
            got["summary"]["members"].reverse()
        diff = differ(want, got)
        check(not diff and ("snapshot" in got) == whole,
              f"{tag}: {'traces, ' if traces else ''}link logs, the pcap, consoles, clocks, register states and counts"
              f"{', and the snapshot of the end (RAM, the models, the link) byte for byte,' if whole else ''} as the "
              f"first run's{(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_replay(lb, work, p: ls.Pair, first, traces: bool):
    print("replay")
    fjs, fd = first
    mem = {m["name"]: m for m in fjs["members"]}
    for m in "ab":
        d = os.path.join(work, f"{p.name}-replay-{m}")
        os.makedirs(d, exist_ok=True)
        cmd = [lb, "link", p.link_file(d), "--json", "--state-hash", "--replay-member", m, "--link-log", os.path.join(fd, "logs"),
               "--max-time", str(p.end)]
        if traces:
            cmd += ["--trace-dir", os.path.join(d, "trace")]
        r = run(cmd, p.timeout)
        try:
            x = json.loads(r.stdout)["members"][0]
        except (ValueError, IndexError, KeyError):
            x = None
        diff = ["the run"] if x is None else \
            [k for k, ok in (("state", x["state_hash"] == mem[m]["state_hash"]), ("clock", x["clock"] == mem[m]["clock"]),
                             ("console", x["emu"]["console"] == mem[m]["emu"]["console"]),
                             ("instructions", x["emu"].get("instructions") == mem[m]["emu"].get("instructions")),
                             ("trace", not traces or same_trace(read(os.path.join(fd, "trace", f"{m}.trace")),
                                                                read(os.path.join(d, "trace", f"{m}.trace"))))) if not ok]
        check(not diff, f"{m} alone from its link log: its {'trace, ' if traces else ''}console, clock, instruction count and "
              f"state in the set (exit {r.returncode}){(' -- differ: ' + ', '.join(diff)) if diff else ''}")


# -- beacon and observer -------------------------------------------------------------

BEACON_END = 1_500_000_000
# samples/bluetooth/beacon/src/main.c's ad[]: flags (no BR/EDR), the
# Eddystone UUID, Eddystone-URL service data for http://www.zephyrproject.org.
BEACON_AD = bytes([2, 0x01, 0x04, 3, 0x03, 0xaa, 0xfe, 20, 0x16, 0xaa, 0xfe, 0x10, 0x00, 0x00]) + b"zephyrproject" + b"\x08"
# ADV_SCAN_IND (0110), TxAdd 1 (a random address); the length; AdvA.
BEACON_PDU = bytes([0x46, 6 + len(BEACON_AD)]) + ADDR["a"] + BEACON_AD


def adv_events(frames: list[Frame], what: str, lo_ms: int = 100, hi_ms: int = 150) -> list[list[Frame]]:
    """The advertiser's PDUs grouped into events (37, 38, 39), the checks
    of 4.4.2.2 made."""
    events, bad = [], []
    for f in frames:
        if f.channel == 37 or not events:
            events.append([])
        events[-1].append(f)
    whole = [e for e in events if [f.channel for f in e] == [37, 38, 39]]
    check(len(whole) >= len(events) - 1 and len(whole) >= 3,
          f"{what}: {len(whole)} advertising events of three PDUs on channels 37, 38, 39 in that order ({len(events)} begun)")
    gaps = [(e[k + 1].start - e[k].start) / US for e in whole for k in (0, 1)]
    check(all(0 < g <= 10_000 for g in gaps) and all(e[k + 1].start >= e[k].end for e in whole for k in (0, 1)),
          f"{what}: consecutive PDUs of an event start no more than 10 ms apart and none before the last one's end "
          f"({min(gaps, default=0):.1f} to {max(gaps, default=0):.1f} us)")
    spacing = [(b[0].start - a[0].start) / US / 1000 for a, b in zip(events, events[1:])]
    for i, s in enumerate(spacing):
        if not lo_ms <= s <= hi_ms + 10:
            bad.append(f"event {i + 1} {s:.3f} ms after event {i}")
    check(not bad and len(set(spacing)) > 1,
          f"{what}: an event every advInterval ({lo_ms} to {hi_ms} ms) + advDelay (0 to 10 ms), the delay not constant: "
          f"{min(spacing, default=0):.3f} to {max(spacing, default=0):.3f} ms{(' -- ' + '; '.join(bad[:3])) if bad else ''}")
    return whole


def part_beacon(lb, work):
    print("beacon: pair")
    p = pair("beacon", "beacon", "observer", BEACON_END)
    os.makedirs(os.path.join(work, "beacon-first"), exist_ok=True)
    r, js, d = p.run(lb, work, "first", *end_snapshot(os.path.join(work, "beacon-first")))
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    mem = {m["name"]: m for m in js["members"]}
    con = {m: mem[m]["emu"]["console"].replace("\r\n", "\n") for m in "ab"}
    check(js["quantum_ns"] == QUANTUM and js["links"][0]["kind"] == "radio" and js["links"][0]["latency_ns"] == QUANTUM,
          f"a radio link, the slice 16 us: {js['quantum_ns']} ns, {js['links'][0]}")
    check("*** Booting Zephyr OS build v3.7.1 ***\nStarting Beacon Demo\n" in con["a"] and "Bluetooth initialized\n" in con["a"]
          and f"Beacon started, advertising as {A_TEXT} (random)\n" in con["a"], f"a's console: {con['a'][-200:]!r}")
    found = f"Device found: {A_TEXT} (random) (RSSI -50), type 2, AD data len 28\n"
    check("Starting Observer Demo\nStarted scanning...\n" in con["b"] and con["b"].count(found) == 1 and
          con["b"].count("Device found") == 1,
          f"b's console: the beacon found once (the scan filters duplicates), a scannable advertisement with 28 bytes of "
          f"data: {con['b'][-200:]!r}")
    print("beacon: air")
    frames = frames_of(d, js)
    ln = js["links"][0]
    check(ln["frames"] == [len(frames), 0] and ln["bytes"] == [sum(len(f.raw) - 12 for f in frames), 0] and ln["malformed"] == 0
          and all(f.src == "a" for f in frames) and len(frames) >= 30,
          f"b's link log holds every frame a sent and b sent none (a passive scan): {len(frames)} frames, {ln}")
    check(ln["late"] == 0 and ln["early"] == 0, f"the link believed every frame's own time (none late, none early): {ln}")
    bad = [repr(f) for f in frames if not f.ble_flags()]
    check(not bad, f"every header says a BLE frame: whitened, a one-byte preamble, four address bytes {bad[:2]}")
    bad = [repr(f) for f in frames if f.mode != 0 or f.aa != ADV_AA or f.channel not in (37, 38, 39)]
    check(not bad, f"every frame at 1 Mb/s on an advertising channel's frequency with the advertising access address {bad[:2]}")
    bad = [repr(f) for f in frames if not f.crc_ok(0x555555)]
    check(not bad, f"every frame's CRC-24 (from 0x555555) over the PDU dewhitened for its channel {bad[:2]}")
    bad = [repr(f) for f in frames if f.pdu != BEACON_PDU]
    check(not bad, f"every PDU is the sample's ADV_SCAN_IND: {BEACON_PDU.hex()} {bad[:2]}")
    whole = adv_events(frames, "a")
    check_pcap(d, frames)
    print("beacon: reference")
    ref = reference("beacon")
    n = min(len(ref), len(frames))
    bad = [f"{i}: {f!r}, the reference {r.mhz} MHz {r.pdu.hex()} {r.crc.hex()}" for i, (f, r) in enumerate(zip(frames, ref))
           if (f.mhz, f.aa, f.mode, f.pdu, f.crc) != (r.mhz, r.aa, r.mode, r.pdu, r.crc)]
    check(n >= 30 and not bad and all(r.src == "a" for r in ref),
          f"BabbleSim's beacon (Zephyr's nrf52_bsim): its first {n} packets and ours, one for one -- the frequency, the access "
          f"address, the PDU and the CRC, bit for bit {bad[:2]}")
    bad = [f"{r.pdu.hex()} {r.crc.hex()}" for r in ref if crc24(r.pdu, 0x555555) != r.crc]
    check(not bad, f"this file's CRC-24 is the reference's on every packet of it {bad[:2]}")
    rgap = {ref[i + 1].start - ref[i].start for i in range(len(ref) - 1) if ref[i].channel in (37, 38) and ref[i + 1].channel != 37}
    gap = {round((e[k + 1].start - e[k].start) / US, 3) for e in whole for k in (0, 1)}
    check(len(rgap) <= 2 and all(abs(g - r) <= 16 for g in gap for r in rgap),
          f"an event's PDUs {min(gap)} to {max(gap)} us apart, the reference's {sorted(rgap)} us (its radio's ramp-up and a "
          f"processor that takes no time): within 16 us")
    rsp = [(b.start - a.start) / 1000 for a, b in zip(ref[::3], ref[3::3])]
    check(all(100 <= x <= 160 for x in rsp), f"(the reference's events: {min(rsp):.3f} to {max(rsp):.3f} ms apart; the delay is "
          f"each radio's random number)")
    first = (js, d)
    part_slices(lb, work, lambda order=("a", "b"): pair("beacon", "beacon", "observer", BEACON_END, order=order), first, True,
                (QUANTUM // 2, 1000, 4999))
    part_replay(lb, work, p, first, True)
    print("beacon: snapshot")
    ls.part_pair(lb, work, pair("beaconsnap", "beacon", "observer", BEACON_END))
    print("beacon: loss")
    got = {}
    for tag, seed, extra in (("l1", 7, ()), ("l2", 7, ()), ("l3", 7, ("--quantum", "4999")), ("l4", 8, ())):
        pl = pair("beacon", "beacon", "observer", BEACON_END, loss=0.5, seed=seed)
        r, ljs, ld = run_light(pl, lb, work, tag, *extra)
        if not check(r.returncode in (0, 1) and ljs is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
            return
        got[tag] = ([raw for _, _, raw in lc.arrivals(os.path.join(ld, "logs", "b.radio.lbinput"))], ljs)
    heard, sent = len(got["l1"][0]), got["l1"][1]["links"][0]["frames"][0]
    check(sent >= 30 and sent // 4 <= heard <= 3 * sent // 4, f"loss 0.5: b hears about half of a's frames: {heard} of {sent}")
    check(got["l1"][0] == got["l2"][0] and got["l1"][0] == got["l3"][0], "the same frames in a second run and at another slice")
    check(got["l1"][0] != got["l4"][0], "other frames for another seed")
    check(f"Device found: {A_TEXT}" in {m["name"]: m for m in got["l1"][1]["members"]}["b"]["emu"]["console"],
          "and the observer still finds the beacon")


# -- the heart rate pair ---------------------------------------------------------------

HR_END = 4_000_000_000
# An instant with member a at work (part_hr's last comparison). It is this
# build of the Zephyr images' (firmware/build_radio.sh pins them); part_hr
# checks that a is running there, so that a rebuild which moves the burst
# fails the check rather than quietly comparing two quiet ends.
HR_BUSY = 3_679_206_084
# How long before HR_BUSY a second run ends, to see a's instructions since.
HR_BUSY_BACK = 2_000
NAME = b"Zephyr Heartrate Sensor"
# samples/bluetooth/peripheral_hr/src/main.c's ad[] and sd[]: flags
# (general discoverable, no BR/EDR), the HRS, BAS and DIS UUIDs; the name.
HR_AD = bytes([2, 0x01, 0x06, 7, 0x03, 0x0d, 0x18, 0x0f, 0x18, 0x0a, 0x18])
# ADV_IND (0000) with ChSel (#2 supported) and TxAdd; SCAN_RSP (0100), TxAdd.
HR_ADV_IND = bytes([0x60, 6 + len(HR_AD)]) + ADDR["a"] + HR_AD
HR_SCAN_RSP = bytes([0x44, 6 + 2 + len(NAME)]) + ADDR["a"] + bytes([1 + len(NAME), 0x09]) + NAME
TIFS = 150 * US


def tifs_ok(prev: Frame, f: Frame) -> bool:
    return abs((f.start - prev.end) - TIFS) <= 2 * US


def part_hr(lb, work):
    print("hr: pair")
    p = pair("hr", "peripheral_hr", "central_hr", HR_END)
    r, js, d = run_light(p, lb, work, "first", *end_snapshot(os.path.join(work, "hr-first")))
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    mem = {m["name"]: m for m in js["members"]}
    con = {m: mem[m]["emu"]["console"].replace("\r\n", "\n") for m in "ab"}
    check(all(s in con["a"] for s in ("Advertising successfully started\n", "Connected\n", "HRS notifications enabled",
                                      "HRS notification status changed: enabled\n")),
          f"a's console: advertising, connected, notifications enabled: {con['a'][-160:]!r}")
    check(all(s in con["b"] for s in ("Scanning successfully started\n", f"[DEVICE]: {A_TEXT} (random), AD evt type 0, AD data len 11, RSSI -50\n",
                                      f"Connected: {A_TEXT} (random)\n", "[ATTRIBUTE] handle ", "[SUBSCRIBED]\n"))
          and con["b"].count("[NOTIFICATION] data ") >= 2 and con["b"].count("[ATTRIBUTE]") == 3,
          f"b's console: the device, connected, three attributes discovered, subscribed, notifications: {con['b'][-200:]!r}")
    print("hr: air")
    frames = frames_of(d, js)
    ln = js["links"][0]
    n = {m: sum(1 for f in frames if f.src == m) for m in "ab"}
    check(ln["frames"] == [n["a"], n["b"]] and ln["malformed"] == 0 and n["a"] > 50 and n["b"] > 50,
          f"each side's link log holds every frame the other sent: {ln}")
    check(ln["late"] == 0 and ln["early"] == 0 and all(f.ble_flags() for f in frames),
          f"the link believed every frame's own time (none late, none early), and every header says a BLE frame: {ln}")
    conn = next((i for i, f in enumerate(frames) if f.aa == ADV_AA and f.pdu[0] & 0xf == 5), None)
    if not check(conn is not None, "a CONNECT_IND on air"):
        return
    adv, data = frames[:conn + 1], frames[conn + 1:]
    bad = [repr(f) for f in adv if f.mode != 0 or f.aa != ADV_AA or f.channel not in (37, 38, 39) or not f.crc_ok(0x555555)]
    check(not bad, f"before the connection: every frame at 1 Mb/s on an advertising channel, its CRC-24 from 0x555555 {bad[:2]}")
    ind = [f for f in adv if f.src == "a" and f.pdu[0] & 0xf == 0]
    bad = [repr(f) for f in ind if f.pdu != HR_ADV_IND]
    check(len(ind) >= 6 and not bad, f"a's ADV_INDs are the sample's: {HR_ADV_IND.hex()} {bad[:2]}")
    adv_events(ind[:-1 if ind[-1].channel != 39 else None], "a")
    # The active scan: SCAN_REQ (0011) to AdvA from a private address,
    # T_IFS after an ADV_IND; SCAN_RSP T_IFS after it.
    reqs = [(i, f) for i, f in enumerate(adv) if f.pdu[0] & 0xf == 3]
    bad = []
    for i, f in reqs:
        rsp = adv[i + 1] if i + 1 < len(adv) else None
        if not (f.src == "b" and f.pdu[0] == 0xc3 and f.pdu[1] == 12 and f.pdu[8:14] == ADDR["a"] and adv[i - 1].pdu == HR_ADV_IND
                and f.channel == adv[i - 1].channel and tifs_ok(adv[i - 1], f)):
            bad.append(f"SCAN_REQ {f!r} after {adv[i - 1]!r}: {(f.start - adv[i - 1].end) / US:.3f} us")
        elif not (rsp is not None and rsp.src == "a" and rsp.pdu == HR_SCAN_RSP and rsp.channel == f.channel and tifs_ok(f, rsp)):
            bad.append(f"SCAN_RSP {rsp!r} after {f!r}")
    check(reqs and not bad, f"{len(reqs)} SCAN_REQ(s) to a, each 150 +- 2 us after an ADV_IND's end on its channel, each answered "
          f"150 +- 2 us after its end by the sample's SCAN_RSP (the name){(' -- ' + '; '.join(bad[:2])) if bad else ''}")
    # CONNECT_IND (0101; ChSel, TxAdd, RxAdd): InitA, AdvA, LLData.
    ci, before = adv[conn], adv[conn - 1]
    ok = ci.src == "b" and ci.pdu[0] == 0xe5 and ci.pdu[1] == 34 and ci.pdu[2:8] == ADDR["b"] and ci.pdu[8:14] == ADDR["a"] and \
        before.pdu == HR_ADV_IND and ci.channel == before.channel and tifs_ok(before, ci)
    check(ok, f"the CONNECT_IND: from b's identity address to a's, 150 +- 2 us after an ADV_IND's end on its channel "
          f"({(ci.start - before.end) / US:.3f} us): {ci!r}")
    aa, = struct.unpack_from("<I", ci.pdu, 14)
    crc_init = int.from_bytes(ci.pdu[18:21], "little")
    win_size, win_offset, interval, latency, timeout = struct.unpack_from("<BHHHH", ci.pdu, 21)
    chmap = int.from_bytes(ci.pdu[30:35], "little")
    check(win_size >= 1 and 6 <= interval <= 3200 and latency == 0 and bin(chmap).count("1") >= 2 and chmap < 1 << 37,
          f"its LLData: access address {aa:#010x}, CRCInit {crc_init:#08x}, window {win_size} at {win_offset}, interval {interval} "
          f"(x 1.25 ms), timeout {timeout}, channel map {chmap:#x}")
    if not check(len(data) > 40 and data[0].src == "b", f"the connection's first packet is the central's ({len(data)} packets)"):
        return
    # 4.5.3: the first packet starts transmitWindowDelay (1.25 ms) and the
    # offset after the CONNECT_IND's end, within the window. Zephyr works
    # the anchor out in whole microseconds from the end it captured of
    # the ADV_IND (its chain delays rounded) and starts the event from an
    # RTC tick, 30.5 us: where the scan fell on the tick grid moves the
    # first packet by up to a tick (the reference's own is 24 us before
    # the window). The bound here, 33 us, is fitted, not derived: a tick
    # and the rounding, the largest the argument above allows and enough
    # for what this run and the reference do (31.8 and 24 us); it is not
    # a margin Zephyr's ticker or the specification states. The message
    # says how far the packet is.
    unit = 1250 * US
    lo = ci.end + unit + win_offset * unit
    anchor = data[0].start
    check(lo - 33 * US <= anchor <= lo + win_size * unit,
          f"its first packet in the transmit window: {(anchor - lo) / US:+.3f} us from the window's start (1.25 ms after the "
          f"CONNECT_IND's end), within a bound fitted to the RTC tick the controller's event start gives it (33 us; not derived)")
    # Events: connInterval apart; in each the central first, then
    # alternately, T_IFS apart.
    ivl = interval * unit
    events: dict[int, list[Frame]] = {}
    for f in data:
        events.setdefault((f.start - anchor + ivl // 2) // ivl, []).append(f)
    bad_anchor, bad_seq, bad_ch, bad_crc, bad_phy = [], [], [], [], []
    phy_instant, phy_new = None, None
    for k in sorted(events):
        ev = events[k]
        if abs(ev[0].start - (anchor + k * ivl)) > 16 * US:
            bad_anchor.append(f"event {k} {(ev[0].start - anchor - k * ivl) / US:+.3f} us")
        for i, f in enumerate(ev):
            if f.src != "ba"[i % 2] or (i and not tifs_ok(ev[i - 1], f)):
                bad_seq.append(f"event {k} packet {i}: {f!r}" + (f" {(f.start - ev[i - 1].end) / US:.3f} us after" if i else ""))
            if f.channel != csa2(k, aa, chmap) or f.aa != aa:
                bad_ch.append(f"event {k}: channel {f.channel}, want {csa2(k, aa, chmap)}")
            if not f.crc_ok(crc_init):
                bad_crc.append(f"event {k} packet {i}: {f!r}")
            want_mode = 1 if phy_instant is not None and k >= phy_instant and phy_new == 2 else 0
            if f.mode != want_mode:
                bad_phy.append(f"event {k} packet {i}: mode {f.mode}")
            # LL_PHY_UPDATE_IND (LLID 3, opcode 0x18): the PHYs (1: 1M,
            # 2: 2M; 0: no change) and the instant.
            if f.src == "b" and f.pdu[0] & 3 == 3 and f.pdu[1] == 5 and f.pdu[2] == 0x18 and phy_instant is None:
                if f.pdu[3] == f.pdu[4] and f.pdu[3] in (1, 2):
                    phy_new, phy_instant = f.pdu[3], struct.unpack_from("<H", f.pdu, 5)[0]
    ks = sorted(events)
    check(ks == list(range(len(ks))) and not bad_anchor, f"{len(ks)} connection events, one every {interval * 1.25:g} ms from the "
          f"first packet, none missing {bad_anchor[:3]}")
    check(not bad_seq, f"in each event the central first, then in turn, each packet 150 +- 2 us after the last one's end {bad_seq[:2]}")
    check(not bad_ch, f"every event on the data channel Channel Selection Algorithm #2 gives its counter, with the connection's "
          f"access address ({len({f.channel for f in data})} channels used) {bad_ch[:3]}")
    check(not bad_crc, f"every packet's CRC-24 from the CONNECT_IND's CRCInit {bad_crc[:2]}")
    check(phy_instant is not None and phy_new == 2 and not bad_phy and any(f.mode == 1 for f in data),
          f"an LL_PHY_UPDATE_IND to 2 Mb/s at instant {phy_instant}: 1 Mb/s before that event, 2 Mb/s from it on {bad_phy[:3]}")
    # 4.5.9: of three packets in a row P, Q, R (R from P's sender), Q
    # acknowledges P when its NESN is not P's SN, and then R is a new
    # packet (SN the other one); otherwise R is P again, bit for bit but
    # its NESN and MD. Nothing is lost on this medium, so a packet not
    # acknowledged is the receiver's flow control (Zephyr's controller
    # takes no packet while it has fewer than three free buffers): few.
    bad, naks = [], 0
    seq = [f for k in ks for f in events[k]]
    for p0, q, r3 in zip(seq, seq[1:], seq[2:]):
        if p0.src == q.src or p0.src != r3.src:
            bad.append(f"the turn at {q!r}")
            continue
        sn = (p0.pdu[0] >> 3) & 1
        if (q.pdu[0] >> 2) & 1 != sn:
            if (r3.pdu[0] >> 3) & 1 == sn:
                bad.append(f"{r3!r} repeats the acknowledged {p0!r}")
        else:
            naks += 1
            if (r3.pdu[0] >> 3) & 1 != sn or r3.pdu[1:] != p0.pdu[1:] or (r3.pdu[0] ^ p0.pdu[0]) & 0x0b:
                bad.append(f"{r3!r} is not {p0!r} again")
    check(not bad and naks * 20 <= len(seq), f"sequence numbers over {len(seq)} packets: an acknowledged packet is followed by a new "
          f"one, one not acknowledged ({naks}, the central's flow control) is sent again unchanged {bad[:2]}")
    # ATT Handle Value Notifications (L2CAP channel 4, opcode 0x1b) from
    # a: the heart rate measurement, flags 6 and the rate.
    notes = [(f.start, f.pdu[9:]) for f in seq if f.src == "a" and f.pdu[0] & 3 == 2 and f.pdu[1] == 9 and f.pdu[4:7] == b"\x04\x00\x1b"]
    rates = [v[1] for _, v in notes]
    gaps = [(b[0] - a[0]) / US / 1e6 for a, b in zip(notes, notes[1:])]
    check(len(notes) >= 2 and all(v[0] == 6 for _, v in notes) and rates == list(range(rates[0], rates[0] + len(rates))) and
          90 < rates[0] <= 95 and all(abs(b[0] - a[0] - HZ) <= 3 * ivl for a, b in zip(notes, notes[1:])),
          f"a's heart rate notifications: {rates}, counting up from the sample's 90, a second apart to three connection "
          f"intervals (each waits for an event with room: {', '.join(f'{g:.3f}' for g in gaps)} s)")
    check_pcap(d, frames)
    print("hr: reference")
    ref = reference("hr")
    rconn = next(i for i, r in enumerate(ref) if r.aa == ADV_AA and r.pdu[0] & 0xf == 5)
    radv, rdata = ref[:rconn + 1], ref[rconn + 1:]

    def kinds(fs):
        out = []
        for f in fs:
            x = (f.src, masked(f.pdu), f.crc if f.pdu[0] & 0xf in (0, 4) else b"")
            if x not in out:
                out.append(x)
        return out
    ours, theirs = kinds(adv), kinds(radv)
    # (Whether the scanner gets a SCAN_REQ in before it connects is the
    # advertiser's random delay against the scan window: here it does,
    # there it does not.)
    check(all(x in ours for x in theirs) and [x[1][0] & 0xf for x in theirs] == [0, 5],
          f"BabbleSim's pair (Zephyr's nrf52_bsim), before the connection: its ADV_IND to the CRC and its CONNECT_IND but the "
          f"access address, CRCInit and hop (random numbers) are ours {[x[1].hex() for x in theirs if x not in ours][:2]}")
    r_aa, = struct.unpack_from("<I", radv[-1].pdu, 14)
    r_init = int.from_bytes(radv[-1].pdu[18:21], "little")
    r_ivl = struct.unpack_from("<H", radv[-1].pdu, 24)[0]
    rev, oev = conn_events(rdata, r_ivl, 1), conn_events(data, interval, US)
    n = min(len(rev), len(oev)) - 1
    bad = []
    for k in range(n):
        a_, b_ = [(f.src, f.mode, f.pdu) for f in oev[k]], [(r.src, r.mode, r.pdu) for r in rev[k]]
        if a_ != b_:
            bad.append(f"event {k}: {[(x[0], x[2].hex()) for x in a_]}, the reference {[(x[0], x[2].hex()) for x in b_]}")
    npkt = sum(len(e) for e in rev[:n])
    check(r_ivl == interval and n >= 60 and not bad,
          f"the connection, event by event for {n} events ({npkt} packets): who sends, at which rate, and every PDU whole "
          f"-- LLID, NESN, SN, MD, length, payload: the LL control procedures, the PHY update's instant, GATT discovery, the "
          f"subscription, each notification in its event -- as the reference's{(' -- ' + '; '.join(bad[:2])) if bad else ''}")
    bad = [f"event {k}" for k in range(n) for r in rev[k] if r.channel != csa2(k, r_aa, 0x1fffffffff) or crc24(r.pdu, r_init) != r.crc]
    check(not bad, f"this file's Channel Selection Algorithm #2 and CRC-24 are the reference's on its own access address and "
          f"CRCInit, every packet {bad[:3]}")
    r_lo = radv[-1].end + 1250
    # Fitted like the bound above: the two runs' scans fall on the RTC's
    # tick grid differently, so their anchors differ by up to a tick.
    check(abs((rdata[0].start - r_lo) - (anchor - lo) / US) <= 32,
          f"(the reference's first packet is {rdata[0].start - r_lo:+d} us from its window's start, ours {(anchor - lo) / US:+.3f}: "
          f"Zephyr's arithmetic on each radio's chain delays; within a tick of each other, a fitted bound)")
    first = (js, d)
    part_slices(lb, work, lambda order=("a", "b"): pair("hr", "peripheral_hr", "central_hr", HR_END, order=order), first, False,
                (QUANTUM // 2, 4999))
    part_replay(lb, work, p, first, False)
    print("hr: snapshot")
    want = outputs(p, js, d, False)
    # An advertising PDU in flight (off the grid), and a central's packet
    # in a 2 Mb/s event: the peripheral is receiving it.
    cuts = [ind[len(ind) // 2].start * 1_000_000_000 // HZ + 20_001]
    late = [f for f in seq if f.src == "b" and f.mode == 1]
    if late:
        cuts.append(late[len(late) // 2].start * 1_000_000_000 // HZ + 30_000)
    for i, t in enumerate(cuts):
        snap = os.path.join(work, f"hr-cut{i}.lblink")
        r1, js1, _ = run_light(p, lb, work, f"save{i}", "--snapshot-out", snap, end=t)
        if not check(r1.returncode in (0, 1) and js1 is not None and js1.get("snapshot", {}).get("time_ns") == t,
                     f"cut {i}: saved at {t} ns (exit {r1.returncode}) {r1.stderr.decode()[-200:]}"):
            continue
        # The restored run saves its end too, and that file is the uncut
        # run's, byte for byte: registers, RAM, every model's state, the
        # link's frames in flight. It was not, for two reasons since fixed
        # (PLAN.md M33 FT-12, the second proofreading, a and b): a Lua
        # model's table restored and saved again had its fields in another
        # order, and `dev:icount()` in a guest's write was one tick less in
        # a run whose translated code was warm (joined traces) than in one
        # that began cold at the cut (rtc_exact's `done` showed it).
        r2, js2, d2 = run_light(p, lb, work, f"rest{i}", "--restore", snap, *end_snapshot(os.path.join(work, f"{p.name}-rest{i}")))
        if not check(r2.returncode in (0, 1) and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        got = outputs(p, js2, d2, False)
        diff = differ(want, got)
        check(not diff and "snapshot" in want and "snapshot" in got,
              f"cut at {t}: link logs, the pcap, consoles, clocks, states and counts as the uncut run's, and the snapshot "
              f"of the end (RAM, the models, the link; {len(got.get('snapshot', b''))} bytes) byte for byte"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
    # And an end that is not a quiet one: at 4 s both members sleep; at
    # HR_BUSY member a is in a burst of work (the instant the two findings
    # above were measured at: its last write to the RTC just made, the
    # code around it warm in the uncut run and cold in the restored one).
    # The set's end there is the same bytes too -- the models' clocks, and
    # the core's own, which is brought up to the boundary a run bounded by
    # time ends at rather than left where the engine last noted it.
    snap = os.path.join(work, "hr-cut0.lblink")
    if os.path.exists(snap):
        ends = []
        for tag, extra in (("busy", ()), ("busyrest", ("--restore", snap))):
            r3, js3, d3 = run_light(p, lb, work, tag, *extra, *end_snapshot(os.path.join(work, f"{p.name}-{tag}")), end=HR_BUSY)
            ran = r3.returncode in (0, 1) and js3 is not None
            if check(ran, f"{tag}: runs to {HR_BUSY} ns (exit {r3.returncode}){'' if ran else ' ' + r3.stderr.decode()[-200:]}"):
                ends.append(outputs(p, js3, d3, False))
        # Member a is at work at HR_BUSY: a run that ends 2 us sooner has
        # retired fewer instructions in it (asleep, it retires none).
        r4, js4, _ = run_light(p, lb, work, "busyback", end=HR_BUSY - HR_BUSY_BACK)
        if check(r4.returncode in (0, 1) and js4 is not None and len(ends) > 0, f"busyback: runs to {HR_BUSY - HR_BUSY_BACK} ns"):
            def retired(js):
                return next(m["emu"].get("instructions") for m in js["members"] if m["name"] == "a")

            now, back = ends[0]["summary"]["members"][0]["retired"], retired(js4)
            check(ends[0]["summary"]["members"][0]["name"] == "a" and now is not None and back is not None and now > back,
                  f"member a is at work at {HR_BUSY} ns: {now} instructions retired, {back} at {HR_BUSY_BACK} ns before "
                  f"(HR_BUSY is this build's; after a rebuild, an instant inside a burst of a's work)")
        if len(ends) == 2:
            diff = differ(ends[0], ends[1])
            check(not diff and "snapshot" in ends[0] and "snapshot" in ends[1],
                  f"an end inside a burst of work ({HR_BUSY} ns), uncut and restored from the first cut: link logs, the pcap, "
                  f"consoles, clocks, states, counts and the snapshot of the end byte for byte "
                  f"({len(ends[0].get('snapshot', b''))} bytes){(' -- differ: ' + ', '.join(diff)) if diff else ''}")


# -- the hardware's T_IFS -----------------------------------------------------------

TIFS_END = 3_000_000_000
# firmware/build_radio.sh's ELF_SHA for the two.
TIFS_SHA = {"peripheral_hr_tifs": "d53ee0656791453fc56dbda5f28e1c016d23a9a5bce6665bb09b0f159f000282",
            "central_hr_tifs": "3a633532aa87a23066c8fc163e5b93382c51662a1956bd01afe6a96d6511d5d3"}


def answers(seq, tick: int) -> list[tuple[str, float]]:
    """Who answers, and how many us after the last bit of the packet
    answered, for every packet that follows one of the other side's by
    less than 400 us (`tick` units of time a microsecond)."""
    return [(f.src, (f.start - p.end) / tick) for p, f in zip(seq, seq[1:]) if p.src != f.src and 0 <= f.start - p.end < 400 * tick]


def part_tifs(lb, work):
    print("tifs: pair")
    # The pair is the build with CONFIG_BT_CTLR_TIFS_HW=y (build_radio.sh
    # refuses to make it otherwise, and pins what it made): with the
    # software-switched pair under these names the part would pass too,
    # and check nothing of the RADIO's own TIFS.
    sums = {n: hashlib.sha256(read(IMAGES[n])).hexdigest() for n in TIFS_SHA}
    if not check(sums == TIFS_SHA, f"the images are build_radio.sh's pinned hardware-TIFS builds "
                 f"{[n for n in sums if sums[n] != TIFS_SHA[n]]}"):
        return
    p = pair("hrtifs", "peripheral_hr_tifs", "central_hr_tifs", TIFS_END)
    r, js, d = run_light(p, lb, work, "first")
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    mem = {m["name"]: m for m in js["members"]}
    con = {m: mem[m]["emu"]["console"].replace("\r\n", "\n") for m in "ab"}
    check("Connected\n" in con["a"] and "HRS notifications enabled" in con["a"] and f"Connected: {A_TEXT} (random)\n" in con["b"]
          and "[SUBSCRIBED]\n" in con["b"] and "[NOTIFICATION] data " in con["b"],
          f"connected, subscribed, a notification: {con['a'][-100:]!r} {con['b'][-100:]!r}")
    print("tifs: air")
    frames = frames_of(d, js)
    ln = js["links"][0]
    conn = next((i for i, f in enumerate(frames) if f.aa == ADV_AA and f.pdu[0] & 0xf == 5), None)
    if not check(conn is not None and ln["late"] == 0 and ln["early"] == 0 and ln["malformed"] == 0,
                 f"a CONNECT_IND on air, every frame at its own time: {ln}"):
        return
    adv, data = frames[:conn + 1], frames[conn + 1:]
    ci = adv[conn]
    aa, = struct.unpack_from("<I", ci.pdu, 14)
    crc_init = int.from_bytes(ci.pdu[18:21], "little")
    interval = struct.unpack_from("<H", ci.pdu, 24)[0]
    bad = [repr(f) for f in adv if not f.crc_ok(0x555555)] + [repr(f) for f in data if f.aa != aa or not f.crc_ok(crc_init)]
    check(len(data) > 40 and not bad, f"every CRC, {len(adv)} advertising packets and {len(data)} of the connection {bad[:2]}")
    got = answers(frames, US)
    by = {m: [g for s, g in got if s == m] for m in "ab"}
    bad = [f"{s} {g:.3f}" for s, g in got if g != 150.0]
    check(len(by["a"]) >= 40 and len(by["b"]) >= 1 and not bad,
          f"T_IFS by the RADIO's TIFS: {len(by['a'])} answers of a's and {len(by['b'])} of b's (each after a reception), "
          f"{min(g for _, g in got):.3f} to {max(g for _, g in got):.3f} us after the last bit of the packet answered: 150 "
          f"exactly (9600 ticks), every one {bad[:3]}")
    print("tifs: reference")
    ref = reference("hrtifs")
    if not check(len(ref) > 40, "the reference (link/radio-bsim/hrtifs.d*.Tx.csv; firmware/build_radio_bsim.sh)"):
        return
    rgot = answers(ref, 1)
    check(len(rgot) >= 40 and {g for _, g in rgot} == {150.0},
          f"BabbleSim's run of the same build: its {len(rgot)} answers each 150 us after the packet answered")
    rconn = next(i for i, x in enumerate(ref) if x.aa == ADV_AA and x.pdu[0] & 0xf == 5)
    radv, rdata = ref[:rconn + 1], ref[rconn + 1:]
    ours = {(f.src, masked(f.pdu)) for f in adv}
    theirs = {(x.src, masked(x.pdu)) for x in radv}
    check(theirs <= ours and {x[1][0] & 0xf for x in theirs} >= {0, 5},
          f"its ADV_IND and its CONNECT_IND (but the access address, CRCInit and hop) are ours "
          f"{[x[1].hex() for x in theirs - ours][:2]}")
    r_ivl = struct.unpack_from("<H", radv[-1].pdu, 24)[0]
    rev, oev = conn_events(rdata, r_ivl, 1), conn_events(data, interval, US)
    n = min(len(rev), len(oev)) - 1
    bad = []
    for k in range(n):
        a_, b_ = [(f.src, f.mode, f.pdu) for f in oev[k]], [(x.src, x.mode, x.pdu) for x in rev[k]]
        if a_ != b_:
            bad.append(f"event {k}: {[(x[0], x[2].hex()) for x in a_]}, the reference {[(x[0], x[2].hex()) for x in b_]}")
    check(r_ivl == interval and n >= 30 and not bad,
          f"the connection, event by event for {n} events: who sends, at which rate, and every PDU whole, as the reference's"
          f"{(' -- ' + '; '.join(bad[:2])) if bad else ''}")


# -- three radios -------------------------------------------------------------------

JAM = os.path.join(LINK, "peer_radio_jam.lua")
# A jamming frame begun at a frame's ADDRESS on channel 37 and still on
# air when the advertiser has finished on 39 (1 Mb/s: 8 us a byte).
AHEAD_LEN = 250


def trio(name: str, **args) -> ls.Pair:
    members = {"a": {"machine": MACHINE["a"], "image": IMAGES["beacon"], "hz": HZ},
               "b": {"machine": MACHINE["b"], "image": IMAGES["observer"], "hz": HZ},
               "j": {"script": JAM, "model": "peer", "args": args}}
    return ls.Pair(name, members, [{"kind": "radio", "ends": ["a:radio", "b:radio", "j:air"], "pcap": "air.pcap"}],
                   ["a.radio", "b.radio", "j.air"], end=BEACON_END, timeout=900)


def part_jam(lb, work):
    print("jam: collision")
    got = {}
    ahead = {"on": 2402, "ahead": [2426, 2480]}
    for tag, args, extra in (("on", {"shift": 0}, ()), ("off", {"shift": 1}, ()), ("onq", {"shift": 0}, ("--quantum", "4999")),
                             ("late", {"shift": 1, "stamp": -1_000_000}, ()), ("early", {"shift": 1, "stamp": 1_000_000}, ()),
                             ("ahead", dict(ahead, ahead_len=AHEAD_LEN), ()), ("short", dict(ahead, ahead_len=20), ())):
        r, js, d = run_light(trio(f"jam-{tag}", **args), lb, work, "run", *extra)
        if not check(r.returncode in (0, 1) and js is not None, f"{tag}: the three run (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
            return
        mem = {m["name"]: m for m in js["members"]}
        heard = [raw for _, _, raw in lc.arrivals(os.path.join(d, "logs", "b.radio.lbinput"))]
        got[tag] = (js["links"][0], mem["b"]["emu"]["console"].replace("\r\n", "\n"), mem["j"]["console"], heard)
    ln, con, jlog, heard = got["on"]
    n = ln["frames"][0]
    mine = [Frame("a", raw) for raw in heard if raw[12:16] == struct.pack("<I", ADV_AA)]
    jams = [raw for raw in heard if raw[12:16] != struct.pack("<I", ADV_AA)]
    check(n >= 30 and ln["frames"] == [n, 0, n] and len(mine) == n and len(jams) == n and "jamming" in jlog,
          f"the jammer answers each of the beacon's {n} frames with one of its own, and the observer's end gets both: {ln}")
    over = [f for f, raw in zip(mine, jams)
            if not (f.mhz == struct.unpack_from("<H", raw)[0] and f.start < struct.unpack_from("<Q", raw, 4)[0] * HZ // 1_000_000_000 < f.end)]
    check(not over, f"each jamming frame's first bit is on the beacon's frequency while the beacon's frame is on air {over[:2]}")
    check(all(f.crc_ok(0x555555) and f.pdu == BEACON_PDU for f in mine) and "Started scanning...\n" in con and "Device found" not in con,
          f"every frame of the beacon's is right on air, and the observer, scanning, finds nothing: each is corrupted by a "
          f"frame the observer would not have taken: {con[-120:]!r}")
    ln2, con2, _, heard2 = got["off"]
    found = f"Device found: {A_TEXT} (random) (RSSI -50), type 2, AD data len 28\n"
    check(ln2["frames"] == [n, 0, n] and con2.count(found) == 1,
          f"the jammer one MHz away, as many frames at the same times: the observer finds the beacon: {con2[-120:]!r}")
    check(got["onq"][1] == con and got["onq"][3] == heard and got["onq"][0] == ln,
          "at another slice (4999 ns): the same frames at the observer, the same console, the same counts")
    # The jammer that is there first. Above, every jamming frame begins
    # inside a reception the observer has under way; here, on channels 38
    # and 39, the jammer's frame is on air before the beacon's begins and
    # until after it ends -- a frame the observer takes nothing of
    # corrupts the one that comes on top of it. (Channel 37's are jammed
    # as above.) With the jammer's frames too short to reach the beacon's
    # the observer finds the beacon on 38 or 39: it is the overlap.
    print("jam: the jammer first")

    def air(raw):
        mhz, _mode, _flags, ns = struct.unpack_from("<HBBQ", raw)
        start = ns * HZ // 1_000_000_000
        return mhz, start, start + (1 + len(raw) - 12) * 8 * US

    for tag in ("ahead", "short"):
        ln3, con3, _, heard3 = got[tag]
        mine3 = [Frame("a", raw) for raw in heard3 if raw[12:16] == struct.pack("<I", ADV_AA)]
        jams3 = [air(raw) for raw in heard3 if raw[12:16] != struct.pack("<I", ADV_AA)]
        later = [f for f in mine3 if f.mhz != 2402]
        under = [f for f in later if any(m == f.mhz and s0 < f.start and f.end < e for m, s0, e in jams3)]
        clear = [f for f in later if not any(m == f.mhz and s0 < f.end and f.start < e for m, s0, e in jams3)]
        ok = ln3["frames"] == [n, 0, n] and len(mine3) == n and len(later) == 2 * n // 3 and ln3["late"] == 0 and ln3["early"] == 0
        if tag == "ahead":
            gap = min((f.start - s0) / US for f in later for m, s0, e in jams3 if m == f.mhz and s0 < f.start < e) if under else 0
            check(ok and len(under) == len(later),
                  f"for each frame on 37 one on 38 and one on 39, {AHEAD_LEN} bytes: each of the beacon's {len(later)} frames there "
                  f"begins and ends under one that began before it ({gap:.0f} us before, at the least): {ln3}")
            check(all(f.crc_ok(0x555555) and f.pdu == BEACON_PDU for f in mine3) and "Started scanning...\n" in con3
                  and "Device found" not in con3,
                  f"and the observer finds nothing, on any channel: a frame it did not take corrupts the one after it: {con3[-120:]!r}")
        else:
            check(ok and len(clear) == len(later),
                  f"the same with frames of 20 bytes, over before the beacon comes to the channel: its {len(later)} frames on 38 "
                  f"and 39 are clear of them")
            check(con3.count(found) == 1, f"and the observer finds the beacon there: {con3[-120:]!r}")
    print("jam: counters")
    check(ln["late"] == 0 and ln["early"] == 0 and ln2["late"] == 0 and ln2["early"] == 0,
          f"a header that says the truth is believed: late 0, early 0 ({ln})")
    ll, le = got["late"][0], got["early"][0]
    check(ll["late"] == ll["frames"][2] >= 30 and ll["early"] == 0,
          f"the jammer's header a millisecond before its hand-over: each of its frames counted late: {ll}")
    check(le["early"] == le["frames"][2] >= 30 and le["late"] == 0,
          f"a millisecond after: each counted early: {le}")
    check(got["late"][1].count(found) == 1 and got["early"][1].count(found) == 1,
          "and re-timed to the bound, off the beacon's frequency, they do no harm")


# -- a scaffolded machine --------------------------------------------------------------

def part_scaffold(lb, work):
    print("scaffold: machine")
    d = os.path.join(work, "scaffold")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, "m")
    r = run([lb, "scaffold", IMAGES["beacon"], "--out", out, "--json"], 300)
    mpath = os.path.join(out, "machine.json")
    if not check(r.returncode == 0 and os.path.exists(mpath), f"scaffold beacon.elf writes a machine (exit {r.returncode}): "
                 f"{r.stderr.decode()[-300:]}"):
        return
    with open(mpath) as f:
        machine = json.load(f)
    per = {x["name"]: x for x in machine["peripherals"]}
    want = {"radio": "radio", "timer0": "timer_exact", "timer1": "timer_exact", "timer2": "timer_exact", "rtc0": "rtc_exact",
            "rtc1": "rtc_exact", "rtc2": "rtc_exact", "ecb": "ecb", "rng": "rng", "ppi": "ppi"}
    got = {n: per.get(n, {}).get("model") for n in want}
    check(got == want and all(per[n].get("wired") == "family" for n in want) and per["radio"].get("net") == {},
          f"the family's models for a Bluetooth image, the RADIO with a packet port: {got}")
    print("scaffold: runs")
    members = {"a": {"machine": mpath, "image": IMAGES["beacon"], "hz": HZ},
               "b": {"machine": MACHINE["b"], "image": IMAGES["observer"], "hz": HZ}}
    p = ls.Pair("scaffolded", members, [{"kind": "radio", "ends": ["a:radio", "b:radio"], "pcap": "air.pcap"}],
                ["a.radio", "b.radio"], end=BEACON_END, timeout=900)
    r, js, rd = run_light(p, lb, work, "run")
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    mem = {m["name"]: m for m in js["members"]}
    con = {m: mem[m]["emu"]["console"].replace("\r\n", "\n") for m in "ab"}
    at = con["a"].find("Beacon started, advertising as ")
    addr = con["a"][at + 31:at + 48] if at >= 0 else ""
    check("Bluetooth initialized\n" in con["a"] and len(addr) == 17 and f"{addr} (random)\n" in con["a"],
          f"a, on the machine as scaffold wrote it: Bluetooth initialized, advertising as {addr}: {con['a'][-200:]!r}")
    check(con["b"].count(f"Device found: {addr} (random) (RSSI -50), type 2, AD data len 28\n") == 1,
          f"b finds it at that address: {con['b'][-160:]!r}")
    frames = frames_of(rd, js)
    ln = js["links"][0]
    try:
        adva = bytes(reversed(bytes.fromhex(addr.replace(":", ""))))
    except ValueError:
        adva = b""
    pdu = BEACON_PDU[:2] + adva + BEACON_AD
    bad = [repr(f) for f in frames if not (f.src == "a" and f.crc_ok(0x555555) and f.pdu == pdu and f.ble_flags())]
    check(len(frames) >= 30 and not bad and ln["late"] == 0 and ln["early"] == 0 and ln["malformed"] == 0,
          f"its {len(frames)} frames on air: the sample's ADV_SCAN_IND from that address, every CRC right, each at its own "
          f"time {bad[:2]} {ln}")


def part_refused(lb, work):
    print("refused")
    p = pair("refused", "beacon", "observer", 1_000_000)

    def refused(what, word, codes=(3,), extra=(), **change):
        d = os.path.join(work, f"refused-{what.split()[0]}")
        os.makedirs(d, exist_ok=True)
        lf = p.link_file(d)
        with open(lf) as f:
            spec = json.load(f)
        spec["links"][0].update(change)
        del spec["links"][0]["pcap"]
        with open(lf, "w") as f:
            json.dump(spec, f)
        r = run([lb, "link", lf, "--max-time", "1ms", *extra], 60)
        err = r.stderr.decode()
        check(r.returncode in codes and word in err, f"{what}: exit {r.returncode}, {err.strip()[-200:]}")
    refused("uarte0 as an end (no packet port)", "no packet port", ends=["a:uarte0", "b:radio"])
    refused("one end", "two ends or more", codes=(2, 3), ends=["a:radio"])
    refused("slice 20 us", "latency", codes=(2, 3), extra=("--quantum", "20000"))
    refused("baud on a radio link", "baud", codes=(2, 3), baud=115200)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    ap.add_argument("--only", help="parts to run, comma-separated (beacon, hr, tifs, jam, scaffold, refused)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    missing = [os.path.relpath(p, REPO) for p in IMAGES.values() if not os.path.exists(p)]
    if missing:
        print(f"link_radio_check: {', '.join(missing)} not built (firmware/build_radio.sh)")
        return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-radio-check-")
    os.makedirs(work, exist_ok=True)
    only = a.only.split(",") if a.only else ["beacon", "hr", "tifs", "jam", "scaffold", "refused"]
    if "beacon" in only:
        part_beacon(lb, work)
    if "hr" in only:
        part_hr(lb, work)
    if "tifs" in only:
        part_tifs(lb, work)
    if "jam" in only:
        part_jam(lb, work)
    if "scaffold" in only:
        part_scaffold(lb, work)
    if "refused" in only:
        part_refused(lb, work)
    if lc.failures:
        print(f"link-radio: {len(lc.failures)} FAILED")
        return 1
    print("link-radio: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
