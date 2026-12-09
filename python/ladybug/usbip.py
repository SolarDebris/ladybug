#!/usr/bin/env python3
"""A user-mode USB/IP client (PLAN.md M28 IO-3): what Linux's vhci-hcd and
the usb core do when `usbip attach` imports a device, in Python, so a check
can enumerate a device ladybug exports without root or a kernel module.

  python3 -m ladybug.usbip ADDR [--cdc]
  python3 -m ladybug.usbip --run IMAGE -M MACHINE [--cdc] [--record SEED]

The first talks to a ladybug already exporting a device ("usb": {"usbip":
ADDR} in its machine file); the second runs IMAGE with MACHINE's USB
controller exported, enumerates it and prints emu --json's usb too.
ADDR is a Unix socket (a path, or @NAME in the abstract namespace) or
HOST:PORT. The protocol is the kernel's Documentation/usb/usbip_protocol.rst:
OP_REQ_DEVLIST, OP_REQ_IMPORT, then USBIP_CMD_SUBMIT/RET_SUBMIT and
USBIP_CMD_UNLINK/RET_UNLINK, all big-endian.

As a module: Client(addr).devlist(), .imp(busid), .control(...), .bulk_in,
.bulk_out, .unlink; enumerate_device(client) runs a host's enumeration and
returns what it learnt; cdc_echo(client, ...) the CDC-ACM class traffic;
session(...) the --run mode; parse_records/control_record the fuzz input's
records (src/emu/io/usbdev.zig).
"""
from __future__ import annotations

import json
import socket
import struct
import sys
import time

VERSION = 0x0111
OP_REQ_DEVLIST, OP_REP_DEVLIST, OP_REQ_IMPORT, OP_REP_IMPORT = 0x8005, 0x0005, 0x8003, 0x0003
CMD_SUBMIT, CMD_UNLINK, RET_SUBMIT, RET_UNLINK = 1, 2, 3, 4
EPIPE, ECONNRESET, ETIMEDOUT = -32, -104, -110


class UsbipError(Exception):
    pass


def connect(addr: str, timeout: float = 30.0) -> socket.socket:
    """Connect, retrying while the server is not up yet."""
    end = time.time() + timeout
    while True:
        try:
            if addr.startswith("@") or addr.startswith("/") or addr.startswith("."):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect("\0" + addr[1:] if addr.startswith("@") else addr)
            else:
                host, _, port = addr.rpartition(":")
                s = socket.create_connection((host or "127.0.0.1", int(port)))
            s.settimeout(timeout)
            return s
        except (FileNotFoundError, ConnectionRefusedError, OSError):
            if time.time() > end:
                raise
            time.sleep(0.05)


def recv_exact(s: socket.socket, n: int) -> bytes:
    b = bytearray()
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            raise UsbipError(f"connection closed ({len(b)} of {n} bytes)")
        b += part
    return bytes(b)


def parse_device(b: bytes) -> dict:
    path = b[:256].split(b"\0")[0].decode()
    busid = b[256:288].split(b"\0")[0].decode()
    busnum, devnum, speed = struct.unpack(">III", b[288:300])
    vid, pid, bcd = struct.unpack(">HHH", b[300:306])
    cls, sub, proto, cfgval, ncfg, nif = b[306:312]
    return {"path": path, "busid": busid, "busnum": busnum, "devnum": devnum, "speed": speed,
            "vid": vid, "pid": pid, "bcd_device": bcd, "class": cls, "subclass": sub, "protocol": proto,
            "configuration": cfgval, "num_configurations": ncfg, "num_interfaces": nif}


class Client:
    def __init__(self, addr: str, timeout: float = 30.0):
        self.addr, self.timeout = addr, timeout
        self.s: socket.socket | None = None
        self.seq = 0
        self.devid = 0
        self.done: dict[int, tuple] = {}
        self._in: set[int] = set()

    def close(self):
        if self.s:
            self.s.close()
            self.s = None

    def devlist(self) -> list[dict]:
        s = connect(self.addr, self.timeout)
        try:
            s.sendall(struct.pack(">HHI", VERSION, OP_REQ_DEVLIST, 0))
            ver, code, status = struct.unpack(">HHI", recv_exact(s, 8))
            if code != OP_REP_DEVLIST or status != 0:
                raise UsbipError(f"devlist: code {code:#x} status {status}")
            (n,) = struct.unpack(">I", recv_exact(s, 4))
            devs = []
            for _ in range(n):
                d = parse_device(recv_exact(s, 312))
                d["interfaces"] = []
                for _ in range(d["num_interfaces"]):
                    c, sc, p, _pad = recv_exact(s, 4)
                    d["interfaces"].append([c, sc, p])
                devs.append(d)
            return devs
        finally:
            s.close()

    def imp(self, busid: str) -> dict:
        self.s = connect(self.addr, self.timeout)
        self.s.sendall(struct.pack(">HHI", VERSION, OP_REQ_IMPORT, 0) + busid.encode().ljust(32, b"\0"))
        ver, code, status = struct.unpack(">HHI", recv_exact(self.s, 8))
        if code != OP_REP_IMPORT or status != 0:
            raise UsbipError(f"import {busid}: code {code:#x} status {status}")
        d = parse_device(recv_exact(self.s, 312))
        self.devid = d["busnum"] << 16 | d["devnum"]
        return d

    # -- URBs --------------------------------------------------------------
    def submit(self, ep: int, dir_in: bool, length: int, setup: bytes = b"\0" * 8, data: bytes = b"",
               flags: int = 0) -> int:
        self.seq += 1
        hdr = struct.pack(">IIIII", CMD_SUBMIT, self.seq, self.devid, 1 if dir_in else 0, ep)
        hdr += struct.pack(">iIiii", flags, length, 0, -1, 0) + setup
        self.s.sendall(hdr + (b"" if dir_in else data))
        return self.seq

    def unlink(self, seq: int) -> int:
        self.seq += 1
        self.s.sendall(struct.pack(">IIIII", CMD_UNLINK, self.seq, self.devid, 0, 0) + struct.pack(">I", seq)
                       + b"\0" * 24)
        return self.seq

    def _read_one(self):
        h = recv_exact(self.s, 48)
        cmd, seq = struct.unpack(">II", h[:8])
        if cmd == RET_SUBMIT:
            status, actual = struct.unpack(">iI", h[20:28])
            # The direction is the request's; IN data follows when actual > 0
            # and the request was IN -- the caller knows, so keep it raw.
            self.done[seq] = ("submit", status, actual)
        elif cmd == RET_UNLINK:
            (status,) = struct.unpack(">i", h[20:24])
            self.done[seq] = ("unlink", status, 0)
        else:
            raise UsbipError(f"unexpected reply {cmd}")
        return seq

    def wait(self, seq: int, dir_in: bool = False, timeout: float | None = None):
        """(status, data or actual) of URB `seq`. IN data is read as the
        reply arrives, so replies must be waited for in arrival order when
        several IN URBs are out (as here: one at a time but for unlinks)."""
        self.s.settimeout(timeout or self.timeout)
        while seq not in self.done:
            got = self._read_one()
            kind, status, actual = self.done[got]
            if kind == "submit" and got in self._in and actual > 0:
                self.done[got] = (kind, status, recv_exact(self.s, actual))
            elif kind == "submit" and got in self._in:
                self.done[got] = (kind, status, b"")
        kind, status, v = self.done.pop(seq)
        return status, v


    def control(self, req_type: int, req: int, value: int, index: int, length: int, data: bytes = b""):
        setup = struct.pack("<BBHHH", req_type, req, value, index, length)
        dir_in = bool(req_type & 0x80)
        seq = self.submit(0, dir_in, length if dir_in else len(data), setup, data)
        if dir_in:
            self._in.add(seq)
        return self.wait(seq, dir_in)

    def bulk_out(self, ep: int, data: bytes, flags: int = 0):
        return self.wait(self.submit(ep, False, len(data), data=data, flags=flags))

    def bulk_in_start(self, ep: int, length: int) -> int:
        seq = self.submit(ep, True, length)
        self._in.add(seq)
        return seq

    def bulk_in(self, ep: int, length: int, timeout: float | None = None):
        return self.wait(self.bulk_in_start(ep, length), True, timeout)


def get_descriptor(c: Client, dtype: int, index: int, length: int, langid: int = 0):
    return c.control(0x80, 6, dtype << 8 | index, langid, length)


def string_of(d: bytes) -> str:
    return d[2:d[0]].decode("utf-16-le", "replace") if len(d) >= 2 else ""


def enumerate_device(c: Client) -> dict:
    """What the Linux usb core does with a new device, in order: a port
    reset, the device descriptor's first 64 bytes at address 0, another
    reset, SET_ADDRESS, the whole device descriptor, the configuration
    (9 bytes, then all), the language IDs and strings, SET_CONFIGURATION."""
    out: dict = {"steps": []}

    def step(name, r):
        out["steps"].append([name, r[0], len(r[1]) if isinstance(r[1], bytes) else r[1]])
        return r

    port_reset = lambda: c.control(0x23, 3, 4, 1, 0)  # SET_FEATURE(PORT_RESET), as vhci sends it
    step("port reset", port_reset())
    st, d64 = step("get device descriptor (64)", get_descriptor(c, 1, 0, 64))
    step("port reset", port_reset())
    step("set address 2", c.control(0x00, 5, 2, 0, 0))
    st, dev = step("get device descriptor (18)", get_descriptor(c, 1, 0, 18))
    if st != 0 or len(dev) < 18:
        out["error"] = f"device descriptor: status {st}, {len(dev)} bytes"
        return out
    (blen, dtype, bcdusb, cls, sub, proto, mps0, vid, pid, bcd, imfr, iprod, iser, ncfg) = \
        struct.unpack("<BBHBBBBHHHBBBB", dev[:18])
    out["device"] = {"bcdUSB": bcdusb, "class": cls, "subclass": sub, "protocol": proto, "mps0": mps0,
                     "vid": vid, "pid": pid, "bcd_device": bcd, "num_configurations": ncfg}
    st, c9 = step("get configuration (9)", get_descriptor(c, 2, 0, 9))
    total = struct.unpack("<H", c9[2:4])[0] if len(c9) >= 4 else 9
    st, cfg = step(f"get configuration ({total})", get_descriptor(c, 2, 0, total))
    out["config_raw"] = cfg.hex()
    ifaces, eps, at = [], [], 0
    while at + 2 <= len(cfg) and cfg[at] >= 2:
        if cfg[at + 1] == 4:
            ifaces.append({"number": cfg[at + 2], "class": cfg[at + 5], "subclass": cfg[at + 6],
                           "protocol": cfg[at + 7], "endpoints": cfg[at + 4]})
        elif cfg[at + 1] == 5:
            eps.append({"address": cfg[at + 2], "attributes": cfg[at + 3],
                        "mps": struct.unpack("<H", cfg[at + 4:at + 6])[0]})
        at += cfg[at]
    out["configuration"] = {"value": cfg[5] if len(cfg) > 5 else None, "interfaces": ifaces, "endpoints": eps,
                            "total_length": total}
    st, lang = step("get string 0", get_descriptor(c, 3, 0, 255))
    langid = struct.unpack("<H", lang[2:4])[0] if len(lang) >= 4 else 0x409
    out["strings"] = {}
    for name, idx in (("manufacturer", imfr), ("product", iprod), ("serial", iser)):
        if idx:
            st, sd = step(f"get string {idx}", get_descriptor(c, 3, idx, 255, langid))
            out["strings"][name] = string_of(sd) if st == 0 else None
    st, _ = step("set configuration 1", c.control(0x00, 9, out["configuration"]["value"] or 1, 0, 0))
    out["configured"] = st == 0
    st, cv = step("get configuration", c.control(0x80, 8, 0, 0, 1))
    out["get_configuration"] = cv[0] if st == 0 and cv else None
    st, ds = step("get status", c.control(0x80, 0, 0, 0, 2))
    out["status"] = struct.unpack("<H", ds)[0] if st == 0 and len(ds) == 2 else None
    # A request the device does not support: a STALL (-EPIPE), and the
    # endpoint works after it.
    st, _ = step("get descriptor 0x0f (BOS)", get_descriptor(c, 0x0f, 0, 5))
    out["unsupported_stalls"] = st == EPIPE
    return out


def cdc_echo(c: Client, info: dict, messages=(b"hello, usb", b"x" * 64 + b"yz", b"ladybug")) -> dict:
    """CDC-ACM's class requests, then data through the bulk endpoints."""
    out: dict = {}
    comm = next((i["number"] for i in info["configuration"]["interfaces"] if i["class"] == 2), 0)
    eps = info["configuration"]["endpoints"]
    bin_ = next(e["address"] & 0xf for e in eps if e["attributes"] & 3 == 2 and e["address"] & 0x80)
    bout = next(e["address"] & 0xf for e in eps if e["attributes"] & 3 == 2 and not e["address"] & 0x80)
    lc = struct.pack("<IBBB", 9600, 0, 0, 8)
    out["set_line_coding"] = c.control(0x21, 0x20, 0, comm, 7, lc)[0]
    st, got = c.control(0xa1, 0x21, 0, comm, 7)
    out["get_line_coding"] = got.hex() if st == 0 else st
    out["line_coding_ok"] = st == 0 and got == lc
    out["set_control_line_state"] = c.control(0x21, 0x22, 3, comm, 0)[0]
    # SEND_ENCAPSULATED_COMMAND: the firmware's command (a length byte, then
    # the text) -- the request whose handler carries the planted bug.
    out["encapsulated_command"] = c.control(0x21, 0x00, 0, comm, 5, b"\x04ping")[0]
    echoes = []
    for m in messages:
        st, n = c.bulk_out(bout, m)
        back = b""
        while len(back) < len(m):
            st2, d = c.bulk_in(bin_, 64)
            if st2 != 0:
                break
            back += d
        echoes.append({"sent": len(m), "out_status": st, "back": len(back), "same": back == m})
    out["echoes"] = echoes
    out["echo_ok"] = all(e["same"] for e in echoes)
    # An IN with nothing to send waits; unlinking it cancels it.
    seq = c.bulk_in_start(bin_, 64)
    time.sleep(0.2)
    useq = c.unlink(seq)
    st, _ = c.wait(useq)
    out["unlink_status"] = st
    out["unlink_ok"] = st == ECONNRESET
    # The device still answers after it.
    st, d = get_descriptor(c, 1, 0, 18)
    out["after_unlink"] = st == 0 and len(d) == 18
    return out


# -- the fuzz input's records (src/emu/io/usbdev.zig) ---------------------------------------

def parse_records(data: bytes) -> list[dict]:
    """A `"usb": {"fuzz": true}` input (or a `"record"` file) as records."""
    out, at = [], 0
    while at < len(data):
        h = data[at]
        at += 1
        if h & 0x40:
            out.append({"kind": "reset"})
            continue
        ep = h & 0x0f
        if ep == 0:
            if at + 8 > len(data):
                break
            setup = data[at:at + 8]
            at += 8
            wlen = struct.unpack("<H", setup[6:8])[0]
            d = b""
            if not setup[0] & 0x80 and wlen:
                d = data[at:at + wlen]
                at += len(d)
            out.append({"kind": "control", "setup": setup, "data": d})
        else:
            if at + 2 > len(data):
                break
            n = struct.unpack("<H", data[at:at + 2])[0]
            at += 2
            if h & 0x80:
                out.append({"kind": "in", "ep": ep, "len": n})
            else:
                out.append({"kind": "out", "ep": ep, "data": data[at:at + n]})
                at += n
    return out


def control_record(req_type: int, req: int, value: int, index: int, length: int, data: bytes = b"") -> bytes:
    return bytes([0x80 if req_type & 0x80 else 0]) + struct.pack("<BBHHH", req_type, req, value, index, length) + \
        (b"" if req_type & 0x80 else data.ljust(length, b"\0")[:length])


def session(lb: str, image: str, machine: str, *, peripheral: str | None = None, cdc: bool = False,
            messages=None, record: str | None = None, max_insns: int = 4_000_000_000, timeout: float = 120.0,
            workdir: str | None = None, plugins=()) -> dict:
    """Run `image` under ladybug with its USB controller exported over
    USB/IP, enumerate it (and with `cdc`, a CDC-ACM session), then let the
    run end (`exit_on_detach`): the client's view, and emu --json's usb,
    stop and console. `peripheral` names the controller (default: the
    first with a "usb" port, else the first `stm32_otg.lua` one)."""
    import os
    import subprocess
    import tempfile
    m = json.load(open(machine))
    base = os.path.dirname(os.path.abspath(machine))
    from .mcp import absolutise_machine
    absolutise_machine(m, base)
    per = m.get("peripherals", [])
    want = ([p for p in per if p.get("name") == peripheral] if peripheral else
            [p for p in per if "usb" in p] or [p for p in per if str(p.get("plugin", "")).endswith("stm32_otg.lua")])
    if not want:
        return {"error": f"no USB controller in {machine}" + (f" named {peripheral}" if peripheral else
                                                               " (give `peripheral`)")}
    addr = f"@ladybug-usbip-{os.getpid()}-{int(time.time() * 1000) % 100000}"
    want[0]["usb"] = {"usbip": addr, "exit_on_detach": True}
    if record:
        want[0]["usb"]["record"] = os.path.abspath(record)
    tmp = workdir or tempfile.mkdtemp(prefix="ladybug-usb-")
    mpath = os.path.join(tmp, "usb-machine.json")
    json.dump(m, open(mpath, "w"), indent=1)
    cmd = [lb, "emu", "-M", mpath, image, "--max-insns", str(max_insns), "--json"]
    for p in plugins:
        cmd += ["--plugin", p]
    # Files, not pipes: nobody reads a pipe while the client talks to the
    # device, and an emulator past 64 KiB of output ("unmapped": "log")
    # would block on it, its USB/IP server with it (PLAN.md M32 BUG-4).
    out_path, err_path = os.path.join(tmp, "emu.json"), os.path.join(tmp, "emu.stderr")
    with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
        proc = subprocess.Popen(cmd, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL)
    c = Client(addr, timeout)
    res: dict = {"peripheral": want[0].get("name")}
    try:
        res["devlist"] = c.devlist()
        if not res["devlist"]:
            raise UsbipError("no device exported")
        res["import"] = c.imp(res["devlist"][0]["busid"])
        res["enumeration"] = enumerate_device(c)
        if cdc:
            res["cdc"] = cdc_echo(c, res["enumeration"], *( [messages] if messages else []))
    except (UsbipError, OSError, StopIteration, KeyError) as e:
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        c.close()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    with open(out_path, "rb") as f:
        out = f.read()
    with open(err_path, "rb") as f:
        f.seek(max(0, os.path.getsize(err_path) - 4096))
        err = f.read()
    try:
        j = json.loads(out.decode("utf-8", "replace"))
    except ValueError:
        j = {"error": err.decode("utf-8", "replace").strip()[-500:]}
    res["usb"] = j.get("usb")
    res["stop"] = (j.get("stop") or {}).get("text")
    res["console"] = (j.get("console") or "")[-4000:]
    if j.get("error"):
        res.setdefault("error", j["error"])
    return res


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("addr", nargs="?")
    ap.add_argument("--cdc", action="store_true", help="then CDC-ACM class traffic (an echo)")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--run", metavar="IMAGE", help="run IMAGE under ladybug and export its USB device")
    ap.add_argument("-M", "--machine", help="the machine file (with --run)")
    ap.add_argument("--peripheral", help="the USB controller's peripheral (with --run; default: found)")
    ap.add_argument("--record", help="write the session as a fuzz seed (with --run)")
    a = ap.parse_args()
    if a.run:
        from .diff import ladybug_binary
        if not a.machine:
            ap.error("--run needs -M MACHINE")
        res = session(ladybug_binary(), a.run, a.machine, peripheral=a.peripheral, cdc=a.cdc, record=a.record,
                      timeout=a.timeout)
        json.dump(res, sys.stdout, indent=1)
        print()
        return 1 if "error" in res else 0
    if not a.addr:
        ap.error("give ADDR, or --run IMAGE -M MACHINE")
    c = Client(a.addr, a.timeout)
    res: dict = {}
    try:
        res["devlist"] = c.devlist()
        if not res["devlist"]:
            raise UsbipError("no device exported")
        res["import"] = c.imp(res["devlist"][0]["busid"])
        res["enumeration"] = enumerate_device(c)
        if a.cdc:
            res["cdc"] = cdc_echo(c, res["enumeration"])
    except (UsbipError, OSError) as e:
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        c.close()
    json.dump(res, sys.stdout, indent=1)
    print()
    return 1 if "error" in res else 0


if __name__ == "__main__":
    sys.exit(main())
