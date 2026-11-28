"""A scripted Ethernet peer for PLAN.md M28 IO-1's checks: host 192.168.7.1
on a Unix stream socket in QEMU's `-netdev stream` framing (a 4-byte
big-endian length, then the frame), which is what ladybug's `"net":
{"socket": PATH}` and QEMU's `-nic stream,...,addr.type=unix` connect to.

It answers ARP, then asks the guest (192.168.7.2) for its MAC, pings it,
opens a TCP connection to port 7 and checks the echo, closes it, and sends
a UDP ping to port 7777 -- everything a host on the link would do, from a
user-mode script: no TAP, no host network configuration.

    python3 netpeer.py SOCKET [--timeout S]     prints one JSON object
"""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import time

ME_MAC = bytes.fromhex("525400000001")
ME_IP = bytes([192, 168, 7, 1])
GUEST_IP = bytes([192, 168, 7, 2])
BCAST = b"\xff" * 6


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def ipv4(proto: int, payload: bytes, ident: int = 1) -> bytes:
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0, ME_IP, GUEST_IP)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload


def eth(dst: bytes, etype: int, payload: bytes) -> bytes:
    f = dst + ME_MAC + struct.pack("!H", etype) + payload
    return f + b"\0" * max(0, 60 - len(f))


def arp(op: int, tha: bytes, tpa: bytes) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, ME_MAC, ME_IP, tha, tpa)


def tcp_seg(sport, dport, seq, ack, flags, data=b"", win=8192) -> bytes:
    h = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, win, 0, 0)
    pseudo = ME_IP + GUEST_IP + struct.pack("!BBH", 0, 6, len(h) + len(data))
    c = csum(pseudo + h + data)
    return h[:16] + struct.pack("!H", c) + h[18:] + data


def udp_dgram(sport, dport, data) -> bytes:
    h = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    pseudo = ME_IP + GUEST_IP + struct.pack("!BBH", 0, 17, len(h) + len(data))
    c = csum(pseudo + h + data) or 0xffff
    return h[:6] + struct.pack("!H", c) + data


class Peer:
    def __init__(self, conn: socket.socket, deadline: float):
        self.c = conn
        self.deadline = deadline
        self.buf = b""
        self.guest_mac: bytes | None = None
        self.log: list[str] = []
        self.frames_in = 0
        self.frames_out = 0

    def send(self, frame: bytes):
        self.c.sendall(struct.pack("!I", len(frame)) + frame)
        self.frames_out += 1

    def recv(self, until: float) -> bytes | None:
        while True:
            if len(self.buf) >= 4:
                n = struct.unpack("!I", self.buf[:4])[0]
                if len(self.buf) >= 4 + n:
                    f = self.buf[4:4 + n]
                    self.buf = self.buf[4 + n:]
                    self.frames_in += 1
                    self._service(f)
                    return f
            left = min(until, self.deadline) - time.monotonic()
            if left <= 0:
                return None
            self.c.settimeout(left)
            try:
                d = self.c.recv(65536)
            except socket.timeout:
                return None
            if not d:
                return None
            self.buf += d

    def _service(self, f: bytes):
        """Answer the guest's ARP requests for us, whatever we wait for."""
        if len(f) >= 42 and f[12:14] == b"\x08\x06":
            op = struct.unpack("!H", f[20:22])[0]
            if op == 1 and f[38:42] == ME_IP:
                self.send(eth(f[22:28], 0x0806, arp(2, f[22:28], f[28:32])))
                self.log.append("answered the guest's ARP request")

    def wait(self, pred, seconds: float):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            f = self.recv(until)
            if f is None:
                return None
            r = pred(f)
            if r is not None:
                return r
        return None

    def ip_of(self, f, proto):
        if len(f) < 34 or f[12:14] != b"\x08\x00" or f[23] != proto or f[26:30] != GUEST_IP:
            return None
        ihl = (f[14] & 0xf) * 4
        return f[14 + ihl:14 + struct.unpack("!H", f[16:18])[0]]


def run(path: str, timeout: float = 120, retry: float = 2.0) -> dict:
    res = {"connected": False, "arp": None, "pings": 0, "ping_payload_ok": False, "tcp_handshake": False,
           "tcp_echo": None, "tcp_closed": False, "udp_pong": False, "log": []}
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if path.startswith("@"):
        srv.bind("\0" + path[1:])  # the abstract namespace, as ladybug's "@NAME"
    else:
        if os.path.exists(path):
            os.remove(path)
        srv.bind(path)
    srv.listen(1)
    srv.settimeout(timeout)
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        res["error"] = "nobody connected"
        return res
    res["connected"] = True
    t0 = time.monotonic()
    p = Peer(conn, time.monotonic() + timeout)
    try:
        # ARP: who has 192.168.7.2? (repeated until the guest is up)
        def is_arp_reply(f):
            if len(f) >= 42 and f[12:14] == b"\x08\x06" and struct.unpack("!H", f[20:22])[0] == 2 and f[28:32] == GUEST_IP:
                return f[22:28]
            return None
        while time.monotonic() < p.deadline and p.guest_mac is None:
            p.send(eth(BCAST, 0x0806, arp(1, b"\0" * 6, GUEST_IP)))
            p.guest_mac = p.wait(is_arp_reply, retry)
        if p.guest_mac is None:
            res["error"] = "no ARP reply"
            return res
        res["arp"] = p.guest_mac.hex(":")
        res["arp_seconds"] = round(time.monotonic() - t0, 2)
        g = p.guest_mac
        # ICMP echo x3.
        ok_payload = True
        for seq in range(1, 4):
            data = bytes(range(seq, seq + 32))
            icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4c42, seq) + data
            icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]

            def echo_reply(f, seq=seq):
                b = p.ip_of(f, 1)
                if b and b[0] == 0 and struct.unpack("!HH", b[4:8]) == (0x4c42, seq):
                    return b[8:]
                return None
            got = None
            for _ in range(3):
                p.send(eth(g, 0x0800, ipv4(1, icmp, seq)))
                got = p.wait(echo_reply, retry)
                if got is not None:
                    break
            if got is not None:
                res["pings"] += 1
                ok_payload = ok_payload and got == data
        res["ping_payload_ok"] = ok_payload and res["pings"] == 3
        # TCP echo on port 7.
        sport, iss = 40007, 1000

        def seg(flags_want):
            def f_(f):
                b = p.ip_of(f, 6)
                if not b or struct.unpack("!H", b[2:4])[0] != sport:
                    return None
                seq, ack = struct.unpack("!II", b[4:12])
                off = (b[12] >> 4) * 4
                flags = b[13]
                if flags_want(flags, b[off:]):
                    return (seq, ack, flags, b[off:])
                return None
            return f_
        synack = None
        for _ in range(3):
            p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, iss, 0, 0x02), 10)))
            synack = p.wait(seg(lambda fl, d: fl & 0x12 == 0x12), retry)
            if synack:
                break
        if synack:
            res["tcp_handshake"] = True
            rcv = synack[0] + 1
            snd = iss + 1
            p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, snd, rcv, 0x10), 11)))
            msg = b"hello ladybug, echo this back please"
            p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, snd, rcv, 0x18, msg), 12)))
            snd += len(msg)
            echoed = b""
            until = time.monotonic() + 10 * retry
            while len(echoed) < len(msg) and time.monotonic() < until:
                r = p.wait(seg(lambda fl, d: len(d) > 0), retry)
                if r is None:
                    continue
                if r[0] == rcv:
                    echoed += r[3]
                    rcv += len(r[3])
                p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, snd, rcv, 0x10), 13)))
            res["tcp_echo"] = echoed.decode(errors="replace")
            res["tcp_echo_ok"] = echoed == msg
            # Close: FIN, expect its ACK and the guest's FIN.
            p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, snd, rcv, 0x11), 14)))
            fin = p.wait(seg(lambda fl, d: fl & 0x01), 5 * retry)
            if fin:
                p.send(eth(g, 0x0800, ipv4(6, tcp_seg(sport, 7, snd + 1, fin[0] + 1, 0x10), 15)))
                res["tcp_closed"] = True
        # UDP ping on 7777.
        def pong(f):
            b = p.ip_of(f, 17)
            if b and struct.unpack("!H", b[0:2])[0] == 7777 and b[8:12] == b"pong":
                return True
            return None
        for _ in range(3):
            p.send(eth(g, 0x0800, ipv4(17, udp_dgram(5555, 7777, b"\x00\x00"), 20)))
            if p.wait(pong, retry):
                res["udp_pong"] = True
                break
        res["seconds"] = round(time.monotonic() - t0, 2)
    finally:
        res["frames"] = {"in": p.frames_in, "out": p.frames_out}
        res["log"] = p.log
        conn.close()
        srv.close()
    return res


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("socket")
    ap.add_argument("--timeout", type=float, default=120)
    a = ap.parse_args()
    print(json.dumps(run(a.socket, a.timeout)))
