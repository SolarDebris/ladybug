"""Frames for PLAN.md M28 IO-1's checks without a peer: the packet fuzzing
seed and a pcap file to replay (io_check.py)."""
from __future__ import annotations

import struct

from netpeer import ME_IP, ME_MAC, GUEST_IP, csum, ipv4, eth, arp, udp_dgram

GUEST_MAC = bytes.fromhex("525400123456")


def udp_frame(payload: bytes, sport: int = 5555, dport: int = 7777) -> bytes:
    return eth(GUEST_MAC, 0x0800, ipv4(17, udp_dgram(sport, dport, payload), 7))


def fuzz_input(frames) -> bytes:
    """The port's fuzz framing: a 2-byte little-endian length per frame."""
    return b"".join(struct.pack("<H", len(f)) + f for f in frames)


def seed() -> bytes:
    """A valid command: set the name to "abcd" (cmd 1, len 4)."""
    return fuzz_input([udp_frame(b"\x01\x04abcd")])


def icmp_echo(seq: int, data: bytes) -> bytes:
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4c42, seq) + data
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    return eth(GUEST_MAC, 0x0800, ipv4(1, icmp, seq))


def pcap(frames, t0_us: int = 0, step_us: int = 0) -> bytes:
    out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for k, f in enumerate(frames):
        t = t0_us + k * step_us
        out += struct.pack("<IIII", t // 1_000_000, t % 1_000_000, len(f), len(f)) + f
    return out


def read_pcap(data: bytes):
    if len(data) < 24:
        return []
    out, at = [], 24
    while at + 16 <= len(data):
        n = struct.unpack("<I", data[at + 8:at + 12])[0]
        out.append(data[at + 16:at + 16 + n])
        at += 16 + n
    return out


__all__ = ["udp_frame", "fuzz_input", "seed", "icmp_echo", "pcap", "read_pcap", "GUEST_MAC", "ME_MAC", "ME_IP",
           "GUEST_IP", "arp", "eth"]
