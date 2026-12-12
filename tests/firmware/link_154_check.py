#!/usr/bin/env python3
"""link-154: two nRF52840s talking IEEE 802.15.4 on one 2.4 GHz medium, one
clock (PLAN.md M33 FT-12, stage 5; `ladybug link`, src/core/linkset.zig,
plugins/lib/nrf.lua's `radio` and `egu`, docs/link.md).

  link_154_check.py --ladybug L [--work DIR] [--only echo,reference,jam,hold,address,scaffold,refused]

Zephyr 3.7.1's own samples/net/sockets/echo_server (a) and echo_client (b)
with their overlay-802154.conf, unchanged (firmware/build_radio.sh's
echo_server_154 and echo_client_154, the pinned builds): IPv6 and UDP
over 6LoWPAN on Zephyr's 802.15.4 L2 and Nordic's nrf_802154 radio driver,
on two nRF52840 DKs (link/nrf52840-154-{a,b}.json) joined by a radio link,
1 s.

echo:

  pair      the images are the pinned ones; a's console: the radio
            initialized, its address, a line for every datagram received
            and sent back; b's: the radio initialized, no error
  air       both sides' frames (each from the other's link log: the bytes
            as they were on air), against IEEE 802.15.4-2006 and RFC 4944
            / 6282 worked in this file and not by the model: channel 26,
            the SFD, the PHR the PSDU's length, every FCS (CRC-16 ITU-T,
            by this file); nobody talks over himself; an acknowledgement
            is the three-byte ACK with the sequence number of a frame
            that asked for one and was alone on air, from the other
            radio, its first bit 192 us (aTurnaroundTime, 12 symbols)
            after the frame's last, exactly, to the tick -- which is also
            what holds a frame's length to (6 + PHR) * 32 us: the
            receiver counts from the last bit it heard; no ACK without
            such a frame; the datagrams, reassembled from their 6LoWPAN
            fragments: each one of the client's to port 4242 is the
            sample's text from its beginning, its UDP checksum right, and
            the server's next datagram is the same bytes back; the pcap
            (LINKTYPE_IEEE802_15_4_WITHFCS) the same frames, each at its
            first bit; the link's `late`, `early` and `malformed` 0
  radio     what the air does not show, from the RADIOs' own logs (the
            model's args.log: every assessment's start, end and answer,
            every TXEN, every 802.15.4 frame that came and whether its
            SFD was taken) in a run of the same pair on copies of the
            machine files with that argument -- whose arrivals, pcap,
            consoles, clocks, register hashes and instruction counts are
            the plain run's (RAM is not compared: the snapshots of
            different machine files are not comparable byte for byte).
            Against the air, as this file reads it:
              every assessment is 128 us, to the tick, and its answer is
              busy exactly when one of its four samples (its start and
              32, 64, 96 us on) is inside another end's frame, the
              radio has that frame by the assessment's end (an 802.15.4
              frame always: 24 us after its first bit; a BLE frame at
              its address and the receive chain, 49.4 us, so one whose
              first 17.4 us the last sample is in is not found: the
              model's, docs/link.md "Not modelled") and the level its
              machine file gives what it hears (args.rssi: -40 dBm
              here) is at or over the threshold the driver sets, -47
              every frame's first bit is 41 us after a TXEN of its radio,
              and no TXEN is without its frame: an acknowledgement's
              TXEN is 151 us after the frame's last bit
              every frame that is not an acknowledgement follows an idle
              assessment of its sender, one frame each, its first bit at
              most 192 us after the assessment's end (aTurnaroundTime:
              what IEEE 802.15.4-2006 7.5.1.4 gives a sender between the
              two; 41 of it the radio's). The time the driver's code
              takes of it is reported, per member
              an SFD a member's log calls missed, whatever the frame:
              the log's word is taken only where the member's own
              assessments and frames show it could not take it between
              104 us after the frame's first bit and its SFD (an
              assessment and the ramp-up before it, a TXEN to 40 us
              after its frame, the reception of a frame whose SFD it
              had taken), or it had not begun
              a frame that asks for an acknowledgement, was alone on air
              and has none: its receiver missed the SFD, so explained,
              or took it and began an assessment of its own within 469
              us of the frame's first bit (GIVE_UP below: nrf_802154
              gives a reception up for the L2's cca() until its BCMATCH
              handler has marked a PSDU as being received); every other
              one has its acknowledgement
            These hold in every run below too (`jam`, `hold`, `address`,
            `scaffold`): no count of them is fitted to a run
  slices    link logs, pcap, consoles, clocks, states and instruction
            counts identical across two runs (the end's snapshot too,
            byte for byte), with the members in the other order and at
            two other slice lengths
  replay    each member alone from its link log: console, clock, state
  snapshot  cut with an ACK in flight, in the turnaround before one (the
            TIMER and the PPI armed), in a frame's reception and where a
            sender is about to transmit (the driver between its channel
            assessment and its frame); restored: link logs, pcap,
            consoles, clocks and states as the uncut run's, and the
            snapshot of the restored run's end the uncut run's, byte for
            byte

reference: BabbleSim's run of the same sources (firmware/
build_radio_bsim.sh's echo154: Nordic's register-level models under the
same driver; link/radio-bsim/echo154.d{0,1}.{Tx,CCA}.csv). The machine
files' FICR gives the reference devices' extended addresses.

  exact     in both, to the microsecond (ours to the tick): every frame
            (6 + PHR) * 32 us on air; every acknowledgement the same
            chain of delays after the frame it answers -- 192 us after
            its last bit here; 191 there, where a reception ends with
            the frame's last microsecond on air and not after it
            (NHW_RADIO.c's Rx_handle_end_response); the acknowledgement of
            a sequence number the same five bytes; this file's FCS right
            for every packet of the reference
  content   each device's frames up to its first datagram -- MLD reports,
            duplicate address detection, router and neighbour
            solicitations and advertisements, as 6LoWPAN compresses them
            -- are the reference's, byte for byte but the sequence
            number (each stack draws its first from its RNG) and so the
            FCS: the same frames in the same order for the multicast
            ones, the same set for the neighbour discovery (a collision
            repeats one); then datagrams of the sample's text both ways
            in both. Not compared: the times of those frames and the
            datagrams' lengths, which the two RNGs choose
  cca       the reference's assessments are 128 us with a sample every
            32, and its frame begins 168 us after the assessment begins,
            every time: its CPU takes no time. Zephyr's L2 does CSMA-CA
            in software here (the driver's cca(), then tx()), so between
            CCAIDLE and TXEN is the driver's code, which on this machine
            takes time: `radio` above holds ours to 128 us and the same
            samples, and the frame to aTurnaroundTime after it. (The
            reference is an nRF52833, whose levels are dBm + 93; the
            machines here are nRF52840s, + 92: no level is compared)

jam: the pair and a third radio, a scripted peer (link/peer_154.lua).

  collision from 300 ms to 400 ms it transmits over every frame longer
            than an ACK, on the frame's frequency: a BLE frame (another
            mode corrupts as well as the frame's own), and in another run
            an 802.15.4 one. The frame it overlaps gets no
            acknowledgement and is not sent again (Zephyr 3.7.1's L2
            gives up a frame that was not acknowledged here); the echo
            stops. Ten seconds later the client says so ("Data packet not
            received"), sends its next datagram, and the echo goes on.
            5 MHz away the same peer does no harm: the members' frames
            are the plain pair's, tick for tick
  counters  late 0, early 0 in each; `radio`'s rules in each (an
            assessment with a sample in the peer's frame is busy,
            whatever the frame's mode)

hold: the peer holds the channel -- 10 us after an ACK's end (the moment
both members are free to send again) it transmits one 802.15.4 frame of
127 bytes, 4.256 ms.

  busy      the assessments with a sample in the peer's frame, by the
            members' logs: at least one, each busy (`radio`'s rule). And
            on air alone: no frame of a member begins from 224 us after
            the peer's first bit until 169 us after its last -- an
            assessment that ended idle had its last sample, 32 us before
            its end, before the peer's first bit, and the frame after it
            begins within aTurnaroundTime, 192 us; one that began after
            the peer's last bit takes 128 us and the radio 41 more. In
            the plain pair a frame begins in that time; here the member
            backs off, sends afterwards, and the echo goes on
  away      the same frame 5 MHz away: the members' frames are the plain
            pair's

address: the peer sends three data frames that ask for an acknowledgement,
each with its FCS right and alone on air (10 us after an ACK's end).

  foreign   to an extended address neither member has, and to a member's
            address in another PAN: the member the frame names (or would)
            took its SFD, by its log, and no acknowledgement follows
  member    to a member, in its PAN: that member's acknowledgement with
            the frame's sequence number, its first bit 192 us after the
            frame's last, to the tick

scaffold: `ladybug scaffold echo_server_154.elf`, and the machine it
writes with no hand edit as a (the client on its machine as b), 1 s.

  machine   the family's models, with the EGUs
  runs      the echo: a's console, the datagrams on air, every frame's
            acknowledgement 192 us after it; `radio`'s rules, on a copy
            of that machine whose RADIO logs (the frames the same). What
            scaffold writes has no args.rssi: its RADIO hears everything
            at the model's default, -50 dBm, under the driver's
            threshold, so none of a's assessments is busy

  refused   "pcap" and "pcap_154" on one link: exit 2 or 3, saying why (a
            link writes one capture)

Exits 77 (skip) only without the images (firmware/build_radio.sh).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402
import link_snap_check as ls  # noqa: E402
import link_radio_check as lr  # noqa: E402

LINK = os.path.join(HERE, "link")
MACHINE = {"a": os.path.join(LINK, "nrf52840-154-a.json"), "b": os.path.join(LINK, "nrf52840-154-b.json")}
IMG = os.path.join(REPO, "firmware", "images", "radio")
IMAGES = {n: os.path.join(IMG, f"{n}.elf") for n in ("echo_server_154", "echo_client_154")}
# firmware/build_radio.sh's ELF_SHA for the two.
SHA = {"echo_server_154": "d2ee11b6eddfe54bc9563d495afd3cab6654d0690d17e555f44825395ab29354",
       "echo_client_154": "0fde96e262ccac290b3d3359992cd77cdf306945e5df3e83c1d143593aae3a65"}
PEER = os.path.join(LINK, "peer_154.lua")
BSIM = os.path.join(LINK, "radio-bsim")
HZ = 64_000_000
US = HZ // 1_000_000        # ticks a microsecond
BYTE = 32 * US              # a byte at 250 kb/s: two symbols of 16 us
QUANTUM = 16_000
END = 1_000_000_000
MHZ = 2480                  # channel 26 (the overlay's CONFIG_NET_CONFIG_IEEE802154_CHANNEL)
TURNAROUND = 192 * US       # aTurnaroundTime: 12 symbols
CCA = 128 * US              # aCcaTime: 8 symbols
SAMPLES = tuple(k * 32 * US for k in range(4))  # where an assessment looks (NHW_RADIO.c; the product specification's CCA)
RAMP = 41 * US              # TXEN to the first bit: the fast ramp-up's 40 us and the transmit chain's 1
# What the driver writes to CCACTRL here is 0x022d2d00: CCAMODE Ed,
# CCAEDTHRES 45 -- on an nRF52840 (ED_RSSIOFFS -92) energy over -47 dBm.
THRESHOLD = -47
SFD = 160 * US              # the preamble and the SFD: five bytes
CHAIN = 22 * US             # the receive chain: an event of a reception is this long after its bit on air
LOCK = 104 * US             # a receiver takes a frame it was in RX for by this long after the first bit
# Until when a receiver may give a reception up for an assessment of its
# own (the L2's cca()): nrf_802154 ends a reception for the request
# unless it is `receiving_psdu_now`, which its BCMATCH handler sets --
# BCMATCH is after the PHR and the frame control field and sequence
# number, 96 us after the SFD, and the chain. The assessment begins when
# the receiver is ready again, a ramp-up after the driver's RXEN. Between
# the event and the handler's flag, and between the request and RXEN, is
# the driver's code, which no standard bounds: it is given what
# aTurnaroundTime leaves a driver between an assessment and TXEN, 151 us
# (the one bound on its code this file has; `radio` measures at most 54).
GIVE_UP = SFD + 96 * US + CHAIN + 40 * US + (TURNAROUND - RAMP)
REF_TURNAROUND = 191        # the reference's, in its microseconds (part_reference says why)
# The extended addresses as they are on air (FICR's DEVICEID under
# Nordic's OUI, as Zephyr's nRF5 driver makes them; the reference's
# devices have the same).
EXT = {"a": bytes.fromhex("00379b3ef436cef4"), "b": bytes.fromhex("016cf69b5736cef4")}
IP = {"a": bytes.fromhex("20010db8000000000000000000000001"), "b": bytes.fromhex("20010db8000000000000000000000002")}
PORT = 4242
# samples/net/sockets/echo_client/src/echo-client.c's lorem_ipsum, as far
# as a datagram goes (the L2's MTU: 125 bytes).
LOREM = (b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Quisque "
         b"sodales lorem lorem, sed congue enim vehicula a. Sed finibus diam sed ")

check = lc.check
run = lc.run
read = ls.read


def fcs(data: bytes) -> bytes:
    """IEEE 802.15.4-2006 7.2.1.9: the ITU-T CRC-16, x^16 + x^12 + x^5 + 1,
    from 0, over the MHR and the payload, each byte least significant bit
    first; sent low byte first."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return struct.pack("<H", crc)


class Mac:
    """A PSDU's MAC header (7.2.1): the frame control field, the sequence
    number, the addresses as they are on air, the payload."""

    def __init__(self, psdu: bytes):
        self.psdu = psdu
        self.fcf, self.seq = struct.unpack_from("<HB", psdu) if len(psdu) >= 5 else (0xffff, 0)
        self.type, self.ar, compress = self.fcf & 7, bool(self.fcf & 0x20), bool(self.fcf & 0x40)
        dam, sam = (self.fcf >> 10) & 3, (self.fcf >> 14) & 3
        at = 3
        self.dst = self.src = b""
        if dam:
            n = 2 if dam == 2 else 8
            self.dst = psdu[at + 2:at + 2 + n]
            at += 2 + n
        if sam:
            n = 2 if sam == 2 else 8
            at += 0 if compress else 2
            self.src = psdu[at:at + n]
            at += n
        self.payload = psdu[at:-2]
        self.fcs_ok = len(psdu) >= 5 and fcs(psdu[:-2]) == psdu[-2:]
        self.ack = self.type == 2 and len(psdu) == 5

    def masked(self) -> bytes:
        """Without the sequence number and the FCS over it."""
        return self.psdu[:2] + self.psdu[3:-2]


class Frame(Mac):
    """A frame as a model gave it to the link: who sent it, its first bit
    (the sender's ticks: the preamble's), and the bytes after the
    preamble -- the SFD, the PHR, the PSDU."""

    def __init__(self, src: str, raw: bytes, ns: bool = False):
        self.who = src
        self.mhz, self.mode, self.flags, self.start = struct.unpack_from("<HBBQ", raw, 0)
        if ns:                                  # a scripted peer's clock
            self.start = self.start * HZ // 1_000_000_000
        self.raw = raw
        self.sfd, self.phr = (raw[12], raw[13]) if len(raw) >= 14 else (None, None)
        super().__init__(raw[14:])
        # Four bytes of preamble, the SFD, the PHR, the PSDU.
        self.end = self.start + (6 + len(self.psdu)) * BYTE
        self.shape_ok = (self.mhz == MHZ and self.mode == 4 and self.flags == (4 << 4) | (1 << 1) and self.sfd == 0xa7
                         and self.phr == len(self.psdu) and 5 <= self.phr <= 127)

    def __repr__(self):
        return f"{self.who}@{self.start / US:.3f}us {self.psdu[:12].hex()}..({len(self.psdu)})"


def frames_of(d: str, members="ab") -> list[Frame]:
    """Every 802.15.4 frame of the members, in the order of their first
    bits: a's from b's link log and b's from a's. (A third end's frames
    are in both logs: they are told apart by `others`.)"""
    out = []
    for me, other in ((members[0], members[1]), (members[1], members[0])):
        for _clock, _ord, raw in lc.arrivals(os.path.join(d, "logs", f"{me}.radio.lbinput")):
            out.append((other, raw))
    return out


def third(d: str) -> list[bytes]:
    """What a third end sent: the frames both members' logs have."""
    got = frames_of(d)
    in_b = {raw for who, raw in got if who == "a"}
    return list(dict.fromkeys(raw for who, raw in got if who == "b" and raw in in_b))


class Air(tuple):
    """What a third end sent: (MHz, first tick, last tick), and `known`,
    the tick from which a member's RADIO has it -- an 802.15.4 frame 24 us
    after its first bit; any other when the link gives it, at its
    address (a BLE frame at 1 Mb/s: 40 us), and the receive chain's 9.4 us
    later (docs/link.md, "Not modelled")."""

    def __new__(cls, mhz, start, end, mode):
        self = super().__new__(cls, (mhz, start, end))
        self.known = start + (24 * US if mode == 4 else 40 * US + 9400 * US // 1000)
        return self


def split(d: str) -> tuple[list[Frame], list[Air]]:
    """A run's frames of a and b, and what a third end sent."""
    theirs = set(third(d))
    frames = sorted((Frame(who, raw) for who, raw in frames_of(d) if raw not in theirs), key=lambda f: (f.start, f.who))
    air = []
    for raw in third(d):
        mhz, mode, _flags, ns = struct.unpack_from("<HBBQ", raw)
        start = ns * HZ // 1_000_000_000
        # A peer's 802.15.4 frame: four bytes of preamble and the rest;
        # its BLE one: one of preamble, 8 us a byte.
        air.append(Air(mhz, start, start + ((4 + len(raw) - 12) * BYTE if mode == 4 else (1 + len(raw) - 12) * 8 * US), mode))
    return frames, sorted(air, key=lambda x: x[1])


def overlaps(f: Frame, frames: list[Frame], air=()) -> bool:
    return any(g is not f and g.start < f.end and f.start < g.end for g in frames) or \
        any(m == f.mhz and s < f.end and f.start < e for m, s, e in air)


def exchange(frames, air=(), turnaround=TURNAROUND, unit=US, until=None) -> dict:
    """The acknowledgement rules over a run's frames (`turnaround` in the
    frames' unit of time, `unit` of them a microsecond; `until`: where the
    run ended). For each frame that asks for an acknowledgement: the
    other radio's ACK with its sequence number, if one begins within 2 ms
    of its end, must begin `turnaround` after it, and the frame must not
    have overlapped another. Without one the frame was `lost` if it
    overlapped, `unanswered` if it was alone on air (its receiver was not
    listening: assessing the channel for a frame of its own, or turning
    round)."""
    bad, acked, lost, unanswered = [], 0, [], []
    used = set()
    for i, f in enumerate(frames):
        if f.ack or not f.ar or (until is not None and f.end + turnaround + 40 * unit > until):
            continue
        ack = next((g for g in frames[i + 1:i + 6] if g.ack and g.who != f.who and g.seq == f.seq
                    and f.end <= g.start <= f.end + 2000 * unit), None)
        over = overlaps(f, frames, air)
        if ack is None:
            (lost if over else unanswered).append(f)
            continue
        used.add(id(ack))
        if over:
            bad.append(f"{f!r} overlapped another and was acknowledged")
        elif ack.start != f.end + turnaround:
            bad.append(f"{f!r}: its acknowledgement {(ack.start - f.end) / unit:.3f} us after its last bit")
        else:
            acked += 1
    stray = [g for g in frames if g.ack and id(g) not in used]
    return {"bad": bad, "acked": acked, "lost": lost, "unanswered": unanswered, "stray": stray}


# -- 6LoWPAN (RFC 4944 fragments, RFC 6282 IPHC and UDP NHC) --------------------------

def iid(ext: bytes) -> bytes:
    """An interface identifier from an extended address as it is on air
    (least significant byte first): the EUI-64 with its universal/local
    bit turned (RFC 4944, 6)."""
    e = bytes(reversed(ext))
    return bytes([e[0] ^ 2]) + e[1:]


class Lowpan:
    """One frame's 6LoWPAN payload: a fragment header if there is one, and
    for a datagram's first or only frame the IPv6 header's fields IPHC
    carries -- the addresses, the next header -- and what follows them."""

    def __init__(self, m: Mac):
        p = m.payload
        self.frag = None            # (datagram size, tag, offset in bytes)
        self.kind = "?"
        self.src = self.dst = None
        self.sport = self.dport = self.cksum = None
        self.data = b""
        if len(p) >= 4 and p[0] & 0xf8 == 0xc0:
            self.frag = (((p[0] & 7) << 8) | p[1], struct.unpack_from(">H", p, 2)[0], 0)
            p = p[4:]
        elif len(p) >= 5 and p[0] & 0xf8 == 0xe0:
            self.frag = (((p[0] & 7) << 8) | p[1], struct.unpack_from(">H", p, 2)[0], p[4] * 8)
            self.kind, self.data = "fragment", p[5:]
            return
        if len(p) < 2 or p[0] & 0xe0 != 0x60:
            return
        b0, b1 = p[0], p[1]
        at = 2 + (1 if b1 & 0x80 else 0)
        at += (4, 3, 1, 0)[(b0 >> 3) & 3]                      # traffic class and flow label
        nh = None
        if not b0 & 4:
            nh = p[at]
            at += 1
        if not b0 & 3:
            at += 1                                            # hop limit
        sam, dam = (b1 >> 4) & 3, b1 & 3
        if b1 & 0x40:                                          # SAC: a context, or unspecified
            n = (0, 8, 2, 0)[sam]
            self.src = bytes(16) if sam == 0 else None
        else:
            n = (16, 8, 2, 0)[sam]
            self.src = (p[at:at + 16] if sam == 0 else bytes.fromhex("fe80000000000000") +
                        (p[at:at + 8] if sam == 1 else bytes.fromhex("000000fffe00") + p[at:at + 2] if sam == 2 else iid(m.src)))
        at += n
        if b1 & 8:                                             # a multicast destination
            n = (16, 6, 4, 1)[dam]
            x = p[at:at + n]
            self.dst = (x if dam == 0 else bytes([0xff, x[0]]) + bytes(9) + x[1:] if dam == 1 else
                        bytes([0xff, x[0]]) + bytes(11) + x[1:] if dam == 2 else bytes.fromhex("ff02") + bytes(13) + x)
        else:
            n = (16, 8, 2, 0)[dam]
            self.dst = None if b1 & 4 else (
                p[at:at + 16] if dam == 0 else bytes.fromhex("fe80000000000000") +
                (p[at:at + 8] if dam == 1 else bytes.fromhex("000000fffe00") + p[at:at + 2] if dam == 2 else iid(m.dst)))
        at += n
        if nh is None:                                         # next header compressed: UDP's NHC
            c = p[at]
            if c & 0xf8 != 0xf0:
                return
            at += 1
            pp = c & 3
            if pp == 0:
                self.sport, self.dport = struct.unpack_from(">HH", p, at)
                at += 4
            elif pp == 1:
                self.sport, self.dport = struct.unpack_from(">H", p, at)[0], 0xf000 | p[at + 2]
                at += 3
            elif pp == 2:
                self.sport, self.dport = 0xf000 | p[at], struct.unpack_from(">H", p, at + 1)[0]
                at += 3
            else:
                self.sport, self.dport = 0xf0b0 | (p[at] >> 4), 0xf0b0 | (p[at] & 15)
                at += 1
            if not c & 4:
                self.cksum = struct.unpack_from(">H", p, at)[0]
                at += 2
            self.kind, self.data = "udp", p[at:]
            return
        if nh == 0 and len(p) >= at + 2:                       # hop-by-hop options
            nh, at = p[at], at + (p[at + 1] + 1) * 8
        if nh == 58 and len(p) > at:
            self.kind = {133: "RS", 134: "RA", 135: "NS", 136: "NA", 143: "MLDv2"}.get(p[at], f"icmpv6 {p[at]}")
            self.data = p[at:]


def udp_checksum(src: bytes, dst: bytes, sport: int, dport: int, data: bytes) -> int:
    """RFC 768 over RFC 8200's pseudo-header."""
    n = 8 + len(data)
    b = src + dst + struct.pack(">IHBB", n, 0, 0, 17) + struct.pack(">HHHH", sport, dport, n, 0) + data
    if len(b) & 1:
        b += b"\0"
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s & 0xffff) or 0xffff


class Datagram:
    def __init__(self, who, first: "Lowpan", start):
        self.who, self.src, self.dst, self.sport, self.dport, self.cksum = who, first.src, first.dst, first.sport, first.dport, first.cksum
        self.data, self.start, self.size = first.data, start, first.frag[0] if first.frag else None

    def ok(self) -> bool:
        return (self.src is not None and self.dst is not None and self.cksum is not None and
                (self.size is None or self.size == 48 + len(self.data)) and
                udp_checksum(self.src, self.dst, self.sport, self.dport, self.data) == self.cksum)


def datagrams(frames, delivered=lambda f: True) -> list[Datagram]:
    """The UDP datagrams of a run, each where its last frame was: from
    whole frames (`delivered`), a fragmented one put together by its tag
    (RFC 4944 5.3: the first fragment has the compressed headers, which
    stand for 48 bytes of the datagram; the others say where they go)."""
    out, open_ = [], {}
    for f in frames:
        if f.ack or f.type != 1 or not delivered(f):
            continue
        lp = Lowpan(f)
        if lp.kind == "udp" and lp.frag is None:
            out.append(Datagram(f.who, lp, f.start))
        elif lp.kind == "udp":
            open_[(f.who, lp.frag[1])] = Datagram(f.who, lp, f.start)
        elif lp.kind == "fragment" and (f.who, lp.frag[1]) in open_:
            dg = open_[(f.who, lp.frag[1])]
            if lp.frag[2] == 48 + len(dg.data):
                dg.data += lp.data
                if len(dg.data) + 48 == dg.size:
                    out.append(open_.pop((f.who, lp.frag[1])))
    return out


def echo_rule(dgs: list[Datagram], src={"a": "a", "b": "b"}) -> tuple[list[str], int]:
    """Each datagram of the client's (b) to the port is the sample's text
    from its beginning; the server's (a) next one is that back."""
    bad, n = [], 0
    for i, dg in enumerate(dgs):
        if not dg.ok():
            bad.append(f"datagram {i} of {dg.who}: its size or UDP checksum")
        if dg.who == "b":
            if not (dg.dport == PORT and dg.dst == IP["a"] and dg.src == IP["b"] and 0 < len(dg.data) <= len(LOREM)
                    and dg.data == LOREM[:len(dg.data)]):
                bad.append(f"datagram {i} of b: {dg.data[:20]!r}.. to port {dg.dport}")
        else:
            q = dgs[i - 1] if i else None
            if q is None or q.who != "b" or (dg.sport, dg.dport, dg.src, dg.dst, dg.data) != (q.dport, q.sport, q.dst, q.src, q.data):
                bad.append(f"datagram {i} of a is not the one before it sent back")
            else:
                n += 1
    return bad, n


# -- what the air does not show: the radios' own logs ----------------------------------

def level(path: str) -> int:
    """The level, in dBm, a machine file's RADIO hears every frame at
    (the model's args.rssi; 50 without)."""
    with open(path) as f:
        m = json.load(f)
    return -int(next(per for per in m["peripherals"] if per["name"] == "radio").get("args", {}).get("rssi", 50))


def logging(path: str, tag: str, out: str) -> str:
    """A copy of a machine file whose RADIO logs under `tag` (the model's
    args.log), its plugins by their absolute paths."""
    with open(path) as f:
        m = json.load(f)
    for per in m["peripherals"]:
        if not os.path.isabs(per["plugin"]):
            per["plugin"] = os.path.normpath(os.path.join(os.path.dirname(path), per["plugin"]))
        if per["name"] == "radio":
            per.setdefault("args", {})["log"] = tag
    with open(out, "w") as f:
        json.dump(m, f, indent=1)
    return out


LOGGED = {}


def logged(work: str) -> dict:
    if not LOGGED:
        d = os.path.join(work, "machines")
        os.makedirs(d, exist_ok=True)
        for m in "ab":
            LOGGED[m] = logging(MACHINE[m], m, os.path.join(d, f"{m}.json"))
    return LOGGED


def radio_log(stderr: bytes) -> dict:
    """Each member's assessments as (start, end, busy), its TXENs, and the
    802.15.4 frames that came to it on its frequency, by their first bit:
    whether the SFD was taken. In the member's ticks."""
    out = {m: types.SimpleNamespace(cca=[], txen=[], sfd={}) for m in "ab"}
    for m, kind, rest in re.findall(rb"^\[radio\] radio ([ab]) (cca|txen|sfd) ([0-9a-z ]+)$", stderr, re.M):
        w, x = rest.decode().split(), out[m.decode()]
        if kind == b"cca":
            x.cca.append((int(w[0]), int(w[1]), {"busy": True, "idle": False}[w[2]]))
        elif kind == b"txen":
            x.txen.append(int(w[0]))
        else:
            x.sfd[int(w[0])] = {"taken": True, "missed": False}[w[1]]
    return out


def deaf(r, mine: list[Frame], others: list[tuple], first: int) -> bool:
    """Whether a member's own log and frames (`mine`) and the others' on
    air (`others`: first and last ticks) show it could not take the frame
    whose first bit was at `first`. A receiver takes a frame when it is in
    RX, and in no reception, from 104 us after the first bit to the SFD's
    last bit and the chain. It is not in RX: for an assessment, from a
    ramp-up before it (the driver assesses by RXEN with the
    RXREADY_CCASTART shortcut, 40 us) to its end; from a TXEN to 40 us
    after its frame's last bit (the ramp-up back, at the soonest); before
    it has done anything. And it is in a reception from an SFD it took to
    that frame's end and the chain."""
    lo, hi = first + LOCK, first + SFD + CHAIN
    began = min([t0 for t0, _t1, _was in r.cca] + r.txen + [t for t, took in r.sfd.items() if took], default=None)
    return (began is None or hi < began or any(t0 - 40 * US <= hi and lo <= t1 for t0, t1, _was in r.cca) or
            any(f.start - RAMP <= hi and lo <= f.end + 40 * US for f in mine) or
            any(s < first and lo <= e + CHAIN and r.sfd.get(s) is True for s, e in others))


def check_radio(what: str, frames: list[Frame], air, log: dict, x: dict, until: int, minimum: int = 20, machines=MACHINE) -> dict:
    """The `radio` rules of this file's head: `log` against the frames on
    air (`frames` the members', and a third end's among them as "j";
    `air` what else was sent), `x`, their acknowledgements, and `until`,
    where the run ended."""
    bad, n, busy = [], 0, 0
    for m in "ab":
        others = [(f.start, f.end, f.start + 24 * US) for f in frames if f.who != m] + [(a[1], a[2], a.known) for a in air if a[0] == MHZ]
        hears = level(machines[m]) >= THRESHOLD
        for t0, t1, was in log[m].cca:
            n += 1
            want = hears and any(s <= t0 + k < e and known < t1 for k in SAMPLES for s, e, known in others)
            busy += want
            if t1 - t0 != CCA:
                bad.append(f"{m}'s assessment at {t0 / US:.3f} us took {(t1 - t0) / US:.3f}")
            if was != want:
                bad.append(f"{m}'s assessment at {t0 / US:.3f} us: {'busy' if was else 'idle'}")
    check(not bad and n >= minimum,
          f"{what}: the radios' {n} assessments are 128 us each, to the tick, and busy exactly when one of the four samples "
          f"is inside another end's frame that the radio has by the assessment's end (heard at "
          f"{', '.join(f'{level(machines[m])} dBm by {m}' for m in 'ab')}; the threshold is {THRESHOLD}): {busy} busy, "
          f"{n - busy} idle {bad[:3]}")
    bad = []
    for m in "ab":
        want = [f.start - RAMP for f in frames if f.who == m]
        # (A TXEN in the run's last 41 us has no frame yet.)
        got = [t for t in log[m].txen if t + RAMP < until]
        if want != got:
            odd = sorted(set(want) ^ set(got))
            bad.append(f"{m}: {len(want)} frames, {len(got)} TXENs; at {[t / US for t in odd[:3]]} us")
    check(not bad, f"{what}: every frame's first bit is 41 us after a TXEN of its radio, and every TXEN has its frame "
          f"(an acknowledgement's is 151 us after the frame's last bit) {bad[:2]}")
    bad, took = [], {m: [] for m in "ab"}
    for m in "ab":
        idle = [t1 for _t0, t1, was in log[m].cca if not was]
        used = set()
        for f in frames:
            if f.who != m or f.ack:
                continue
            before = [t for t in idle if t <= f.start]
            if not before or before[-1] in used or f.start - before[-1] > TURNAROUND:
                bad.append(f"{f!r}: " + (f"{(f.start - before[-1]) / US:.3f} us after its sender's last idle assessment"
                                         if before else "no assessment before it"))
                continue
            used.add(before[-1])
            took[m].append(f.start - before[-1] - RAMP)
    spread = "; ".join(f"{m}'s code took {min(v) / US:.3f} to {max(v) / US:.3f} us of it ({len(v)} frames)" for m, v in took.items() if v)
    check(not bad and all(took.values()),
          f"{what}: every frame that is not an acknowledgement follows an idle assessment of its sender, one each, its "
          f"first bit within 192 us of the assessment's end (aTurnaroundTime; 41 of it the radio's): {spread} {bad[:3]}")
    # Every SFD a member's log calls missed, whoever the frame was for:
    # the log's word is taken only where the member's own assessments and
    # frames show it could not have been receiving.
    bad, n_missed, n_taken = [], 0, 0
    theirs = {m: [(f.start, f.end) for f in frames if f.who != m] + [(a[1], a[2]) for a in air if a[0] == MHZ] for m in "ab"}
    for m in "ab":
        mine = [f for f in frames if f.who == m]
        for first, took_it in log[m].sfd.items():
            if took_it:
                n_taken += 1
            else:
                n_missed += 1
                if not deaf(log[m], mine, theirs[m], first):
                    bad.append(f"{m} missed the SFD of the frame at {first / US:.3f} us, and nothing in its log says why")
    check(not bad and n_taken >= minimum,
          f"{what}: of the 802.15.4 frames that came to a member on its frequency {n_taken} had their SFD taken; the "
          f"{n_missed} missed are each explained by the member's own log -- between 104 us after the frame's first bit and "
          f"its SFD it was assessing the channel (from the ramp-up before), transmitting (a TXEN to 40 us after its frame) "
          f"or receiving a frame whose SFD it had taken, or it had not begun {bad[:3]}")
    bad, missed, left = [], 0, 0
    other = {"a": "b", "b": "a"}
    for f in frames:
        if f.who not in other or f.ack or not f.ar or f in x["lost"] or overlaps(f, frames, air):
            continue
        if f not in x["unanswered"]:
            continue
        r = log[other[f.who]]
        taken = r.sfd.get(f.start)
        inside = sorted(t0 for t0, _t1, _was in r.cca if f.start < t0 < f.end)
        if taken is False and deaf(r, [g for g in frames if g.who == other[f.who]], theirs[other[f.who]], f.start):
            missed += 1
        elif taken and inside and inside[0] - f.start < GIVE_UP:
            left += 1
        else:
            bad.append(f"{f!r} has no acknowledgement; its receiver's log: SFD {taken}, its first assessment in the frame "
                       f"{((inside[0] - f.start) / US) if inside else None} us into it")
    un = [f for f in x["unanswered"] if f.who in other]
    check(not bad and x["acked"] >= 1,
          f"{what}: of the frames alone on air that ask for an acknowledgement {x['acked']} have it; of the {len(un)} that "
          f"have none, the receiver missed the SFD of {missed} (explained as above) and gave the reception of {left} up "
          f"for an assessment of its own that began within {GIVE_UP // US} us of the frame's first bit {bad[:2]}")
    return {"assessments": n, "busy": busy, "took": took}


# -- the pair -------------------------------------------------------------------------

class Pair154(ls.Pair):
    """A pair whose radio link writes its 802.15.4 capture."""

    def link_file(self, d: str, **over) -> str:
        links = [dict(l) for l in self.links]
        links[0]["pcap_154"] = os.path.join(d, "link.pcap")
        spec = {"link": 1, "members": self.members, "links": links, "stop": self.stop}
        spec.update(over)
        path = os.path.join(d, "link.json")
        with open(path, "w") as f:
            json.dump(spec, f, indent=1)
        return path


def pair(name: str, end: int = END, order=("a", "b"), machines=MACHINE, peer=None) -> Pair154:
    members = {"a": {"machine": machines["a"], "image": IMAGES["echo_server_154"], "hz": HZ},
               "b": {"machine": machines["b"], "image": IMAGES["echo_client_154"], "hz": HZ}}
    members = {m: members[m] for m in order}
    ends = ["a:radio", "b:radio"]
    if peer is not None:
        members["j"] = {"script": PEER, "model": "peer", "args": peer}
        ends.append("j:air")
    return Pair154(name, members, [{"kind": "radio", "ends": ends}], [e.replace(":", ".") for e in ends], end=end, timeout=900)


def consoles(js: dict) -> dict:
    return {m["name"]: (m["emu"]["console"] if "emu" in m else m.get("console", "")).replace("\r\n", "\n") for m in js["members"]}


REPLIED = "UDP (IPv6): Received and replied with "


def replies(con: str) -> list[int]:
    out = []
    for line in con.split("\n"):
        at = line.find(REPLIED)
        if at >= 0:
            out.append(int(line[at + len(REPLIED):].split()[0]))
    return out


def check_air(what: str, frames: list[Frame], js: dict, con: dict, minimum: int):
    """The rules every run of the pair alone keeps, by the air alone
    (check_radio has the ones that need the radios' logs)."""
    bad = [repr(f) for f in frames if not f.shape_ok]
    check(len(frames) >= minimum and not bad,
          f"{what}: {len(frames)} frames, each on {MHZ} MHz in the link's mode 4 with four bytes of preamble, the SFD 0xa7 and "
          f"a PHR that is its PSDU's length {bad[:2]}")
    bad = [repr(f) for f in frames if not f.fcs_ok]
    check(not bad, f"{what}: every FCS is this file's CRC-16 of the frame {bad[:2]}")
    last, bad = {}, []
    for f in frames:
        if f.who in last and f.start < last[f.who].end:
            bad.append(f"{f!r} before {last[f.who]!r} ended")
        last[f.who] = f
    check(not bad, f"{what}: no radio begins a frame before its last one ended {bad[:2]}")
    x = exchange(frames, until=js["time_ns"] * HZ // 1_000_000_000)
    check(not x["bad"] and x["acked"] >= minimum // 4,
          f"{what}: {x['acked']} frames that ask for an acknowledgement have it from the other radio, with their sequence "
          f"number, the first bit 192 us after the frame's last, to the tick; none that overlapped another has one "
          f"({len(x['lost'])} overlapped, {len(x['unanswered'])} more have none: `radio`) {x['bad'][:2]}")
    check(not x["stray"], f"{what}: no acknowledgement but those {[repr(g) for g in x['stray'][:2]]}")
    dgs = datagrams(frames, lambda f: not overlaps(f, frames))
    bad, n = echo_rule(dgs)
    got = replies(con["a"])
    sent = [len(d.data) for d in dgs if d.who == "a"]
    check(not bad and n >= minimum // 16 and sent[:len(got)] == got and 0 <= len(sent) - len(got) <= 3,
          f"{what}: {len(dgs)} UDP datagrams (reassembled from their fragments, each checksum right): {n} of the client's, the "
          f"sample's text from its beginning, each sent back by the server as it came -- the lengths its console prints "
          f"({len(got)} lines; its logging thread is at most three behind at the end) {bad[:2]}")
    ln = js["links"][0]
    check(ln["late"] == 0 and ln["early"] == 0 and ln["malformed"] == 0 and ln["frames"][:2] ==
          [sum(f.who == "a" for f in frames), sum(f.who == "b" for f in frames)],
          f"{what}: the link's count of each end's frames is theirs; late 0, early 0, malformed 0: {ln}")
    return x, dgs


def check_pcap(d: str, frames: list[Frame]):
    linktype, recs = lr.pcap_records(os.path.join(d, "link.pcap"))
    check(linktype == 195, f"the pcap is LINKTYPE_IEEE802_15_4_WITHFCS (195): {linktype}")
    bad = []
    if len(recs) != len(frames):
        bad.append(f"{len(recs)} records for {len(frames)} frames")
    for i, ((t, rec), f) in enumerate(zip(recs, frames)):
        if t != f.start * 1_000_000_000 // HZ or rec != f.psdu:
            bad.append(f"record {i} at {t}: {rec.hex()} for {f!r}")
    check(not bad, f"the pcap: all {len(frames)} frames in the order and at the time of their first bits, each record the "
          f"PSDU with its FCS{(' -- ' + '; '.join(bad[:3])) if bad else ''}")


def part_echo(lb, work):
    print("echo: pair")
    bad = [n for n, p in IMAGES.items() if hashlib.sha256(read(p)).hexdigest() != SHA[n]]
    check(not bad, f"the images are firmware/build_radio.sh's pinned builds {bad}")
    p = pair("echo")
    os.makedirs(os.path.join(work, "echo-first"), exist_ok=True)
    r, js, d = lr.run_light(p, lb, work, "first", *lr.end_snapshot(os.path.join(work, "echo-first")))
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    con = consoles(js)
    got = replies(con["a"])
    check("nRF5 802154 radio initialized" in con["a"] and "IPv6 address: 2001:db8::1" in con["a"] and len(got) >= 20,
          f"a, the server: the 802.15.4 radio initialized, its address 2001:db8::1, {len(got)} datagrams received and sent "
          f"back ({min(got, default=0)} to {max(got, default=0)} bytes): {con['a'][-110:]!r}")
    check("nRF5 802154 radio initialized" in con["b"] and "<err>" not in con["b"] and "not received" not in con["b"],
          f"b, the client: the radio initialized and no error (it says nothing of a datagram that came back right, and its "
          f"logging thread has not come to its address by the end; `jam` runs it longer): {con['b'][-70:]!r}")
    print("echo: air")
    frames, third = split(d)
    check(not third and {f.src for f in frames if f.src} == set(EXT.values()),
          f"the two radios' frames, from the extended addresses FICR gives them: {sorted(x.hex() for x in {f.src for f in frames if f.src})}")
    x, dgs = check_air("the pair", frames, js, con, 200)
    kinds = {}
    for f in frames:
        k = "ACK" if f.ack else Lowpan(f).kind
        kinds[k] = kinds.get(k, 0) + 1
    check(all(kinds.get(k, 0) for k in ("ACK", "udp", "fragment", "NS", "NA", "MLDv2")),
          f"what is on air: {', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))}")
    check_pcap(d, frames)
    first = (js, d)
    print("echo: radio")
    pl = pair("echo-logged", machines=logged(work))
    rl, jsl, dl = lr.run_light(pl, lb, work, "run")
    if check(rl.returncode in (0, 1) and jsl is not None, f"the pair on the logging machines runs (exit {rl.returncode}): "
             f"{rl.stderr.decode()[-300:]}"):
        # (A link log's head has its machine's fingerprint: the arrivals
        # are compared, not the files.)
        def plain(run_pair, run_js, run_d):
            out = {k: v for k, v in lr.outputs(run_pair, run_js, run_d, False).items() if k != "snapshot"}
            for e in run_pair.ends:
                out[f"log {e}"] = lc.arrivals(os.path.join(run_d, "logs", f"{e}.lbinput"))
            return out
        diff = lr.differ(plain(p, js, d), plain(pl, jsl, dl))
        log = radio_log(rl.stderr)
        check(not diff and all(log[m].cca and log[m].txen and log[m].sfd for m in "ab"),
              f"with the RADIOs' logs on (args.log), every arrival in the link logs, the pcap, consoles, clocks, the "
              f"hashes of the CPUs' registers and the instruction counts are the plain run's (RAM is not compared){(' -- differ: ' + ', '.join(diff)) if diff else ''}")
        check_radio("the pair", frames, (), log, x, js["time_ns"] * HZ // 1_000_000_000, 100)
    lr.part_slices(lb, work, lambda order=("a", "b"): pair("echo", order=order), first, False, (QUANTUM // 2, 4999))
    lr.part_replay(lb, work, p, first, False)
    print("echo: snapshot")
    want = lr.outputs(p, js, d, False)
    ns = lambda ticks: ticks * 1_000_000_000 // HZ  # noqa: E731
    acks = [f for f in frames if f.ack]
    data = [f for f in frames if not f.ack and f.ar and not overlaps(f, frames) and Lowpan(f).kind in ("udp", "fragment")]
    cuts = []
    if len(acks) > 8 and len(data) > 8:
        mid = data[len(data) // 2]
        cuts = [("an ACK in flight (20 us after its first bit: the link has it, no radio yet)", ns(acks[len(acks) // 3].start) + 20_001),
                ("the turnaround before an ACK (100 us after the frame's last bit)", ns(mid.end) + 100_000),
                ("a frame's reception (1 ms into it)", ns(data[len(data) // 4].start) + 1_000_000),
                ("a sender about to transmit (60 us before its frame's first bit)", ns(data[3 * len(data) // 4].start) - 60_000)]
    check(len(cuts) == 4, "four cuts chosen from the frames on air")
    for i, (what, t) in enumerate(cuts):
        snap = os.path.join(work, f"echo-cut{i}.lblink")
        r1, js1, _ = lr.run_light(p, lb, work, f"save{i}", "--snapshot-out", snap, end=t)
        if not check(r1.returncode in (0, 1) and js1 is not None and js1.get("snapshot", {}).get("time_ns") == t,
                     f"cut {i}: saved at {t} ns (exit {r1.returncode}) {r1.stderr.decode()[-200:]}"):
            continue
        os.makedirs(os.path.join(work, f"echo-rest{i}"), exist_ok=True)
        r2, js2, d2 = lr.run_light(p, lb, work, f"rest{i}", "--restore", snap, *lr.end_snapshot(os.path.join(work, f"echo-rest{i}")))
        if not check(r2.returncode in (0, 1) and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        got = lr.outputs(p, js2, d2, False)
        diff = lr.differ(want, got)
        check(not diff and "snapshot" in want and "snapshot" in got,
              f"cut in {what}, at {t} ns: link logs, the pcap, consoles, clocks, states and counts as the uncut run's, and "
              f"the snapshot of the end ({len(got.get('snapshot', b''))} bytes) byte for byte"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
    return frames, con


# -- the reference ----------------------------------------------------------------------

class Ref(Mac):
    """A packet of the reference (firmware/build_radio_bsim.sh's echo154):
    who, its first microsecond on air and the one after its last, the
    PHR, the PSDU."""

    def __init__(self, who: str, row: list[str]):
        self.who, self.start, self.end, self.mhz = who, int(row[0]), int(row[1]) + 1, 2400 + round(float(row[2]))
        self.modulation = int(row[4])
        body = bytes.fromhex(row[9])
        self.phr = body[0]
        super().__init__(body[1:])

    def __repr__(self):
        return f"{self.who}@{self.start}us {self.psdu[:12].hex()}..({len(self.psdu)})"


def reference() -> tuple[list[Ref], dict] | None:
    out, cca = [], {}
    for m, d in (("a", 0), ("b", 1)):
        tx, cc = (os.path.join(BSIM, f"echo154.d{d}.{k}.csv") for k in ("Tx", "CCA"))
        if not os.path.exists(tx) or not os.path.exists(cc):
            return None
        with open(tx) as f:
            out += [Ref(m, r) for r in (line.strip().split(",") for line in list(f)[1:]) if len(r) == 10]
        with open(cc) as f:
            cca[m] = [line.strip().split(",") for line in list(f)[1:]]
    out.sort(key=lambda r: (r.start, r.who))
    return out, cca


def boot(frames) -> dict:
    """Each device's frames before its first datagram, masked: the
    multicast ones in order, the others as a set."""
    out = {}
    for who in "ab":
        multi, uni = [], set()
        for f in frames:
            if f.who != who or f.ack:
                continue
            if Lowpan(f).kind in ("udp", "fragment"):
                break
            if f.dst == b"\xff\xff":
                multi.append(f.masked())
            else:
                uni.add(f.masked())
        out[who] = (multi, uni)
    return out


def part_reference(echo):
    print("reference")
    got = reference()
    if not check(got is not None, "the reference's packets and assessments (tests/firmware/link/radio-bsim/echo154.*.csv)"):
        return
    ref, cca = got
    bad = [repr(r.psdu[:8].hex()) for r in ref if not (r.fcs_ok and r.mhz == MHZ and r.modulation == 256 and r.phr == len(r.psdu))]
    check(len(ref) >= 200 and not bad, f"the reference's {len(ref)} packets: on {MHZ} MHz, the PHR the PSDU's length, and this "
          f"file's FCS right for each {bad[:2]}")
    bad = [f"{r.start}" for r in ref if r.end - r.start != (6 + r.phr) * 32]
    check(not bad, f"exact: each of its packets is (6 + PHR) * 32 us on air, as each of ours is taken to be {bad[:3]}")
    # NHW_RADIO.c's Rx_handle_end_response takes a reception to end at the
    # physical layer's end_time, the frame's last microsecond on air (an
    # inclusive end: a frame of n us ends at start + n - 1), and the
    # driver's 22 + 129 + 40 + 1 us count from there.
    rx = exchange(ref, turnaround=REF_TURNAROUND, unit=1)
    check(not rx["bad"] and rx["acked"] >= 50 and not rx["stray"] and not rx["unanswered"],
          f"exact: each of its {rx['acked']} frames that ask for an acknowledgement and were alone on air has it "
          f"{REF_TURNAROUND + 1} us after its last microsecond begins -- 191 after the frame is over, every one: its RADIO "
          f"takes a reception to end where the physical layer says, which is the last microsecond on air, not the "
          f"microsecond after; ours has each 192 us after the frame is over, to the tick (aTurnaroundTime). The same "
          f"chain of delays from the end as each model has it; {len(rx['lost'])} of its frames overlapped another and "
          f"have none {rx['bad'][:2]}")
    if echo is None:
        check(False, "the pair's frames to compare (the echo part did not run)")
        return
    frames, _con = echo
    theirs = {r.seq: r.psdu for r in ref if r.ack}
    ours = {f.seq: f.psdu for f in frames if f.ack}
    both = [s for s in ours if s in theirs]
    check(len(both) >= 20 and all(ours[s] == theirs[s] for s in both),
          f"exact: the acknowledgement of a sequence number is the same five bytes in both ({len(both)} numbers both "
          f"acknowledged)")
    bo, br = boot(frames), boot(ref)
    for who, name in (("a", "the server"), ("b", "the client")):
        (mo, uo), (mr, ur) = bo[who], br[who]
        kinds = [Lowpan(Mac(m[:2] + b"\0" + m[2:] + b"\0\0")).kind for m in mo]
        check(mo == mr and len(mo) >= 6,
              f"content: {name}'s {len(mo)} multicast frames before its first datagram are the reference's, in its order, "
              f"byte for byte but the sequence number and the FCS ({', '.join(kinds)})")
        check(uo == ur and len(uo) >= 1,
              f"content: its neighbour discovery to the other's address, as a set, the reference's ({len(uo)} distinct "
              f"frames; {len(ur)} there)")
    dr = datagrams(ref, lambda f: not overlaps(f, ref))
    bad, n = echo_rule(dr)
    check(not bad and n >= 10, f"content: the reference's {len(dr)} datagrams keep this file's rule too -- the text from its "
          f"beginning to port {PORT}, sent back ({n} times), every checksum {bad[:2]}")
    print("reference: cca")
    bad, begun = [], 0
    for who in "ab":
        starts = {}
        for row in cca[who]:
            s, dur, period, e = int(row[0]), int(row[1]), int(row[2]), int(row[11])
            if dur != 128 or period != 32 or e - s != 127:
                bad.append(f"{who}'s assessment at {s}: {dur} us, a sample every {period}")
            starts[s + 168] = row
        for r in ref:
            if r.who == who and not r.ack:
                if r.start in starts:
                    begun += 1
                else:
                    bad.append(f"{who}'s frame at {r.start} us")
    check(not bad and begun >= 100,
          f"the reference's assessments are 128 us with a sample every 32, and each of its {begun} frames that is not an "
          f"acknowledgement begins 168 us after one began (its CPU takes no time, and its assessment ends a microsecond "
          f"before the eighth symbol does); ours are behind the driver's code (`radio`) {bad[:3]}")


# -- a third radio ------------------------------------------------------------------------

JAM = (300_000_000, 400_000_000)
# (The client's log thread prints up to a second after the message is made.)
RECOVER_END = 11_500_000_000
HOLD_AT = 500_000_000
PLAN = [[400_000_000, "foreign"], [500_000_000, "pan"], [600_000_000, "member"]]


def run_trio(lb, work, name, end, **args):
    """The pair on the logging machines and the peer: the run's JSON, the
    consoles, the members' frames, what the peer sent (and its 802.15.4
    frames as "j"'s), the radios' logs."""
    p = pair(name, end=end, machines=logged(work), peer=args)
    r, js, d = lr.run_light(p, lb, work, "run")
    ok = r.returncode in (0, 1) and js is not None
    if not check(ok, f"{name}: the three run (exit {r.returncode}){'' if ok else ': ' + r.stderr.decode()[-300:]}"):
        return None
    frames, air = split(d)
    peers = sorted((Frame("j", raw, ns=True) for raw in third(d) if raw[2] == 4), key=lambda f: f.start)
    return types.SimpleNamespace(js=js, con=consoles(js), frames=frames, air=air, peers=peers, log=radio_log(r.stderr),
                                 until=end * HZ // 1_000_000_000)


def same_frames(a: list[Frame], b: list[Frame]) -> bool:
    return [(f.who, f.start, f.raw) for f in a] == [(f.who, f.start, f.raw) for f in b]


def part_jam(lb, work, echo):
    print("jam: collision")
    if echo is None:
        check(False, "the plain pair's frames to compare (the echo part did not run)")
        return
    plain, _ = echo
    lo, hi = (t * HZ // 1_000_000_000 for t in JAM)
    for tag, mode, end in (("ble", 0, RECOVER_END), ("154", 4, END)):
        got = run_trio(lb, work, f"jam-{tag}", end, jam=list(JAM), mode=mode, len=60 if mode == 0 else 20)
        if got is None:
            continue
        js, con, frames, air = got.js, got.con, got.frames, got.air
        what = "a BLE frame" if mode == 0 else "an 802.15.4 frame"
        hit = [f for f in frames if not f.ack and overlaps(f, [], air)]
        before = [f for f in frames if f.end <= lo]
        check(len(air) >= 1 and "jamming" in con["j"] and same_frames(before, [f for f in plain if f.end <= lo]) and len(before) > 50,
              f"{tag}: until {JAM[0] // 1_000_000} ms the pair's frames are the plain pair's ({len(before)}); then the peer "
              f"sends {what} over each frame it hears: {len(air)}")
        x = exchange(frames, air, until=got.until)
        ar = [f for f in hit if f.ar]
        check(len(ar) >= 1 and not x["bad"] and all(f in x["lost"] for f in ar),
              f"{tag}: the {len(ar)} frame{'s' if len(ar) != 1 else ''} it overlapped that ask for an acknowledgement get none; "
              f"{x['acked']} others have their own, 192 us after {x['bad'][:2]}")
        check_radio(tag, frames, air, got.log, x, got.until)
        first = ar[0] if ar else None
        again = [f for f in frames if first is not None and f.start > first.start and f.who == first.who and f.seq == first.seq
                 and not f.ack]
        quiet = [f for f in frames if first is not None and first.end < f.start < first.end + 2 * HZ and not f.ack
                 and Lowpan(f).kind in ("udp", "fragment")]
        check(first is not None and not again and not quiet,
              f"{tag}: the frame is not sent again, and no datagram follows for two seconds: the echo has stopped "
              f"(Zephyr's L2 gave the frame up; the client waits for its answer)")
        ln = js["links"][0]
        check(ln["late"] == 0 and ln["early"] == 0, f"{tag}: late 0, early 0: {ln}")
        if end == RECOVER_END and first is not None:
            n_before = len([d for d in datagrams(frames, lambda f: not overlaps(f, frames, air)) if d.start < first.start])
            later = [d for d in datagrams(frames, lambda f: not overlaps(f, frames, air)) if d.start > first.start + 9 * HZ]
            bad, n = echo_rule(later)
            check("IPv6 address: 2001:db8::2" in con["b"] and "Starting..." in con["b"] and
                  "Data packet not received" in con["b"] and n >= 5 and not bad,
                  f"{tag}: the client's console has its address 2001:db8::2 and its start; ten seconds on the client says \"Data packet not received\" and sends its next datagram; the echo "
                  f"goes on ({n_before} datagrams before the collision, {len(later)} from "
                  f"{(later[0].start - first.start) / HZ if later else 0:.3f} s after it, {n} sent back) {bad[:2]} "
                  f"{con['b'][-160:]!r}")
    got = run_trio(lb, work, "jam-away", END, jam=list(JAM), mode=0, len=60, shift=5)
    if got is not None:
        js, con, frames, air = got.js, got.con, got.frames, got.air
        check(len(air) >= 10 and all(m == MHZ + 5 for m, _, _ in air) and same_frames(frames, plain),
              f"away: the same peer 5 MHz off, {len(air)} frames of its own: the members' {len(frames)} frames are the plain "
              f"pair's, tick for tick and byte for byte")
        ln = js["links"][0]
        check(ln["late"] == 0 and ln["early"] == 0, f"away: late 0, early 0: {ln}")


def part_hold(lb, work, echo):
    print("hold: busy")
    if echo is None:
        check(False, "the plain pair's frames to compare (the echo part did not run)")
        return
    plain, _ = echo
    got = run_trio(lb, work, "hold-on", END, hold=HOLD_AT)
    if got is None:
        return
    js, con, frames, air = got.js, got.con, got.frames, got.air
    if not check(len(air) == 1 and "sent hold" in con["j"], f"the peer holds the channel once: {con['j'].strip()[-60:]!r}"):
        return
    _, p0, p1 = air[0]
    # (The peer's clock is in ns, and it sends on a whole microsecond.)
    trig = next((f for f in plain if f.ack and 0 <= p0 - (f.end + 10 * US) < US), None)
    check(trig is not None and p1 - p0 == (6 + 127) * BYTE,
          f"its frame, 127 bytes ({(p1 - p0) / US / 1000:.3f} ms), begins 10 us after an acknowledgement's last bit "
          f"({p0 / US / 1000:.3f} ms)")
    x = exchange(frames, air, until=got.until)
    check_radio("hold", frames, air, got.log, x, got.until)
    found = [(m, t0, was) for m in "ab" for t0, _t1, was in got.log[m].cca if any(p0 <= t0 + k < p1 for k in SAMPLES)]
    check(len(found) >= 1 and all(was for _, _, was in found),
          f"{len(found)} assessment{'s' if len(found) != 1 else ''} had a sample in the peer's frame, each busy: "
          f"{', '.join(f'{m} at {(t0 - p0) / US:.3f} us into it' for m, t0, _ in found[:4])}")
    # An idle assessment's last sample was before p0, so it ended within
    # 32 us of p0 and its frame began within aTurnaroundTime of that; one
    # wholly after the frame began at p1 or later.
    lo, hi = p0 + 32 * US + TURNAROUND, p1 + CCA + RAMP
    there = [f for f in plain if not f.ack and lo <= f.start < hi]
    inside = [f for f in frames if not f.ack and lo <= f.start < hi]
    nxt = next((f for f in frames if not f.ack and f.start >= hi), None)
    check(len(there) >= 1 and not inside and nxt is not None,
          f"on air: no frame of a member begins from {(lo - p0) // US} us after its first bit until {(hi - p1) // US} us "
          f"after its last (32 + aTurnaroundTime; an assessment and the ramp-up); in the plain pair {len(there)} do. The "
          f"next begins {((nxt.start - p1) / US) if nxt else 0:.3f} us after the peer's last bit")
    after = [f for f in frames if f.start >= hi]
    dgs = [d for d in datagrams(frames, lambda f: not overlaps(f, frames, air)) if d.start >= hi]
    bad, n = echo_rule(dgs[1:] if dgs and dgs[0].who == "a" else dgs)
    check(not x["bad"] and not x["stray"] and n >= 5 and not bad and len(after) >= 50,
          f"the member backed off and sent afterwards: {len(after)} frames after the peer's, every acknowledgement in its "
          f"place, {n} datagrams sent back {x['bad'][:2]} {bad[:2]}")
    ln = js["links"][0]
    check(ln["late"] == 0 and ln["early"] == 0, f"late 0, early 0: {ln}")
    got = run_trio(lb, work, "hold-away", END, hold=HOLD_AT, shift=5)
    if got is not None:
        js, con, frames, air = got.js, got.con, got.frames, got.air
        check(len(air) == 1 and air[0][0] == MHZ + 5 and air[0][1] == p0 and same_frames(frames, plain),
              f"away: the same frame at the same time 5 MHz off: the members' {len(frames)} frames are the plain pair's")


def part_address(lb, work):
    print("address: foreign")
    got = run_trio(lb, work, "address", END, plan=PLAN)
    if got is None:
        return
    frames, peers, log = got.frames, got.peers, got.log
    by = {f.seq: f for f in peers}
    name = {v: k for k, v in EXT.items()}
    pan = {f.psdu[3:5] for f in frames if not f.ack and f.src}
    acks = [f for f in frames if f.ack]
    bad = [repr(f) for f in peers if not (f.fcs_ok and f.ar and f.type == 1 and f.phr == len(f.psdu) and not overlaps(f, frames)
                                          and any(0 <= f.start - (g.end + 10 * US) < US for g in acks))]
    if not check(sorted(by) == [0x21, 0x22, 0x23] and len(peers) == 3 and not bad and len(pan) == 1,
                 f"the peer's three data frames, each asking for an acknowledgement, its FCS this file's, alone on air, "
                 f"10 us after an acknowledgement's last bit: {[repr(f) for f in peers]} {bad[:2]} {got.con['j'].strip()[-80:]!r}"):
        return
    everything = sorted(frames + peers, key=lambda f: (f.start, f.who))
    x = exchange(everything, until=got.until)
    foreign, other_pan, member = by[0x22], by[0x23], by[0x21]
    heard = [m for m in "ab" if log[m].sfd.get(foreign.start) is True]
    check(foreign.dst not in name and foreign.psdu[3:5] in pan and heard and foreign in x["unanswered"],
          f"to {foreign.dst.hex()}, an address neither has, in their PAN: its SFD taken by {' and '.join(heard) or 'nobody'}, "
          f"and no acknowledgement")
    to = name.get(other_pan.dst)
    check(to is not None and other_pan.psdu[3:5] not in pan and log[to].sfd.get(other_pan.start) is True and other_pan in x["unanswered"],
          f"to {to}'s address in PAN {other_pan.psdu[3:5][::-1].hex()} (theirs is {next(iter(pan))[::-1].hex()}): its SFD taken by {to}, "
          f"and no acknowledgement")
    print("address: member")
    to = name.get(member.dst)
    ack = next((g for g in frames if g.ack and g.seq == member.seq and member.end <= g.start <= member.end + 2000 * US), None)
    check(to is not None and member.psdu[3:5] in pan and log[to].sfd.get(member.start) is True and ack is not None and ack.who == to
          and ack.start == member.end + TURNAROUND and not x["bad"] and not x["stray"],
          f"to {to}'s address in their PAN: {to}'s acknowledgement with its sequence number, the first bit "
          f"{((ack.start - member.end) / US) if ack else 0:.3f} us after the frame's last {x['bad'][:2]}")
    check_radio("address", everything, (), log, x, got.until)
    ln = got.js["links"][0]
    check(ln["late"] == 0 and ln["early"] == 0 and ln["malformed"] == 0, f"late 0, early 0, malformed 0: {ln}")


# -- a scaffolded machine ---------------------------------------------------------------

def part_scaffold(lb, work):
    print("scaffold: machine")
    d = os.path.join(work, "scaffold")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, "m")
    r = run([lb, "scaffold", IMAGES["echo_server_154"], "--out", out, "--json"], 300)
    mpath = os.path.join(out, "machine.json")
    if not check(r.returncode == 0 and os.path.exists(mpath), f"scaffold echo_server_154.elf writes a machine (exit {r.returncode}): "
                 f"{r.stderr.decode()[-300:]}"):
        return
    with open(mpath) as f:
        machine = json.load(f)
    per = {x["name"]: x for x in machine["peripherals"]}
    want = {"radio": "radio", "timer0": "timer_exact", "timer1": "timer_exact", "rtc0": "rtc_exact", "rtc1": "rtc_exact",
            "rng": "rng", "ppi": "ppi", "clock": "clock"} | {f"egu{i}": "egu" for i in range(6)}
    got = {n: per.get(n, {}).get("model") for n in want}
    check(got == want and all(per[n].get("wired") == "family" for n in want) and per["radio"].get("net") == {},
          f"the family's models for an 802.15.4 image, the RADIO with a packet port and the six EGUs: {got}")
    print("scaffold: runs")
    p = pair("scaffolded", machines={"a": mpath, "b": MACHINE["b"]})
    r, js, rd = lr.run_light(p, lb, work, "run")
    if not check(r.returncode in (0, 1) and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    con = consoles(js)
    frames, _ = split(rd)
    got = replies(con["a"])
    check("nRF5 802154 radio initialized" in con["a"] and len(got) >= 20,
          f"a, on the machine as scaffold wrote it (no FICR: Zephyr makes its address of what it reads there): the radio "
          f"initialized, {len(got)} datagrams received and sent back: {con['a'][-100:]!r}")
    # (Its address is another, so its frames come at other times than the
    # plain pair's.)
    x, _ = check_air("scaffolded", frames, js, con, 200)
    pl = pair("scaffolded-logged", machines={"a": logging(mpath, "a", os.path.join(d, "logging.json")), "b": logged(work)["b"]})
    rl, jsl, dl = lr.run_light(pl, lb, work, "run")
    if check(rl.returncode in (0, 1) and jsl is not None and same_frames(split(dl)[0], frames),
             f"the same pair with the RADIOs' logs on: the frames the same (exit {rl.returncode})"):
        check_radio("scaffolded", frames, (), radio_log(rl.stderr), x, js["time_ns"] * HZ // 1_000_000_000, 100,
                    machines={"a": mpath, "b": MACHINE["b"]})


def part_refused(lb, work):
    print("refused")
    p = pair("refused", end=1_000_000)

    def refused(what, word, **change):
        d = os.path.join(work, f"refused-{what.split()[0]}")
        os.makedirs(d, exist_ok=True)
        lf = p.link_file(d)
        with open(lf) as f:
            spec = json.load(f)
        spec["links"][0].update(change)
        with open(lf, "w") as f:
            json.dump(spec, f)
        r = run([lb, "link", lf, "--max-time", "1ms"], 60)
        err = r.stderr.decode()
        check(r.returncode in (2, 3) and word in err, f"{what}: exit {r.returncode}, {err.strip()[-200:]}")
    refused("both captures on one link", "one capture", pcap=os.path.join(work, "refused-both", "ble.pcap"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    ap.add_argument("--only", help="parts to run, comma-separated (echo, reference, jam, hold, address, scaffold, refused)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    missing = [os.path.relpath(p, REPO) for p in IMAGES.values() if not os.path.exists(p)]
    if missing:
        print(f"link_154_check: {', '.join(missing)} not built (firmware/build_radio.sh)")
        return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-154-check-")
    os.makedirs(work, exist_ok=True)
    only = a.only.split(",") if a.only else ["echo", "reference", "jam", "hold", "address", "scaffold", "refused"]
    echo = None
    if "echo" in only:
        echo = part_echo(lb, work)
    elif {"reference", "jam", "hold"} & set(only):
        # The plain pair's frames, without the echo part's checks.
        r, js, d = lr.run_light(pair("echo"), lb, work, "plain")
        if js is not None:
            echo = (split(d)[0], consoles(js))
    if "reference" in only:
        part_reference(echo)
    if "jam" in only:
        part_jam(lb, work, echo)
    if "hold" in only:
        part_hold(lb, work, echo)
    if "address" in only:
        part_address(lb, work)
    if "scaffold" in only:
        part_scaffold(lb, work)
    if "refused" in only:
        part_refused(lb, work)
    if lc.failures:
        print(f"link-154: {len(lc.failures)} FAILED")
        return 1
    print("link-154: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
