#!/usr/bin/env python3
"""link-eth: machines linked over Ethernet on one clock (PLAN.md M33 FT-12,
stage 3; `ladybug link`, src/core/linkset.zig, docs/link.md).

  link_eth_check.py --ladybug L [--work DIR]

Two MPS2-AN385s (link/an385-eth-{a,b}.json: lan9118.lua, packet ports
with no source of their own) joined by an Ethernet link at 100 Mb/s: a
runs the io apps' lwIP echo server (io/an385-net/app.elf), b the echo
client (io/an385-net-client/app.elf, firmware/io/net/client.c), which
starts on its own -- ARP, a ping, a TCP echo of four lines, its side shut,
the server's FIN -- and exits by semihosting. Then:

  pair       both consoles as the applications print them, the client's
             exit, frames each way; the link's pcap holds every frame
  slices     traces, link logs, the link's pcap, consoles, clocks and
             states byte-identical across two runs, with the members in
             the other order, and with the slice halved, at 1 us and at
             an odd length (a frame put in at another boundary is ordered
             and seen alike: docs/link.md's invariant)
  replay     each member replayed alone from its link log
             (`--replay-member`): its trace, console, clock and state as
             in the set; the client stops on its own exit, the server
             where the set ended
  refused    an end that has no packet port, an end whose port has a
             source of its own, and `emu --replay-input` of a frame log:
             exit 3, saying why
  qemu       the same pair on two qemu-system-arm -M mps2-an385 joined by
             -netdev stream, each with a filter-dump pcap (the server
             started first, the client once the server says `net: up`):
             the same consoles, and per side the frames it sent and the
             frames it received equal in content and order -- gratuitous
             ARPs left out of what was received (one sent before the peer
             connects reaches no QEMU peer: host time); timestamps are not
             compared (QEMU links in host time: content, not timing)
  f407       the AN385's client against the same server on an STM32F407
             (io/stm32f407-net: ST's HAL ETH on stm32_eth.lua, its MAC
             from the I2C EEPROM, `hz` 168 MHz): the client's console and
             frames as against the AN385, the server's console; traces,
             logs, pcap, clocks and states identical across runs, member
             order and two more slices; each member replayed alone (its
             trace, console, clock, state, stop and end as in the set; no
             QEMU has the F407's Ethernet)

Exits 77 (skip) at once without the AN385 images (firmware/build_io.sh
an385net an385netc); without qemu-system-arm or the F407 image
(build_io.sh f407net) it runs every other part and then exits 77 naming
what was missing -- or 1 if a part that ran failed.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402

LINK = os.path.join(HERE, "link")
MACHINE = {"a": os.path.join(LINK, "an385-eth-a.json"), "b": os.path.join(LINK, "an385-eth-b.json")}
MAC = {"a": "52:54:00:12:34:56", "b": "52:54:00:12:34:57"}
IMG = os.path.join(REPO, "firmware", "images", "io")
SERVER = os.path.join(IMG, "an385-net", "app.elf")
CLIENT = os.path.join(IMG, "an385-net-client", "app.elf")
F407 = os.path.join(IMG, "stm32f407-net", "app.elf")
F407_MACHINE = os.path.join(HERE, "io", "f407-net.json")
# The F407 application's clock: 168 MHz from the HSI through the PLL.
F407_HZ = 168_000_000
F407_END = "30ms"
# QEMU's mps2-an385 SYSCLK, which the firmware's SysTick (1 ms) assumes.
HZ = 25_000_000
# Past the client's exit (about 5.7 ms): every run ends here, whatever the
# slice, so the server's trace and the logs end alike too.
END = "8ms"

check = lc.check
run = lc.run
digest = lc.digest

BANNER = "\nio-net: MPS2-AN385, LAN9118, lwIP 2.2.1\nlan9118: id 01180001, eeprom mac loaded, phy 0007c0d1, link up\n"


def want_console(m: str, port: int | None) -> str:
    if m == "a":
        return BANNER + "net: up 192.168.7.2, mac 52:54:00:12:34:56, tcp echo 7, udp 7777\n" + \
            f"tcp: connection from 192.168.7.3:{port}\n" + "tcp: echoed 8 bytes\n" * 4 + "tcp: closed\n"
    return BANNER + "net: up 192.168.7.3, mac 52:54:00:12:34:57, echo client of 192.168.7.2\n" + \
        "client: ping reply from 192.168.7.2, 32 bytes\n" + \
        f"client: connected to 192.168.7.2:7 from port {port}\n" + \
        "".join(f"client: echo 'hello {i}'\n" for i in range(4)) + \
        "client: shut down\nclient: the server closed\nclient: done\n"


def client_port(console: str) -> int | None:
    for line in console.splitlines():
        if line.startswith("client: connected to") and " from port " in line:
            return int(line.rsplit(" ", 1)[1])
    return None


def link_file(path: str, order=("a", "b"), pcap="wire.pcap", **kw) -> str:
    members = {"a": {"machine": MACHINE["a"], "image": SERVER, "hz": HZ},
               "b": {"machine": MACHINE["b"], "image": CLIENT, "hz": HZ}}
    link = {"kind": "ethernet", "ends": ["a:eth", "b:eth"], "rate": 100_000_000, "delay_ns": 0, "pcap": pcap}
    d = {"link": 1, "members": {k: members[k] for k in order}, "links": [link], "stop": "all", **kw}
    with open(path, "w") as f:
        json.dump(d, f, indent=1)
    return path


def link_run(lb, lf, work, tag, *extra, timeout=600, end=END):
    """`ladybug link --json` to `end`, its traces and logs under work/tag,
    the link's pcap there too."""
    d = os.path.join(work, tag)
    os.makedirs(d, exist_ok=True)
    with open(lf) as f:
        spec = json.load(f)
    spec["links"][0]["pcap"] = os.path.join(d, "wire.pcap")
    mine = os.path.join(d, "link.json")
    with open(mine, "w") as f:
        json.dump(spec, f, indent=1)
    td, ld = os.path.join(d, "trace"), os.path.join(d, "logs")
    r = run([lb, "link", mine, "--json", "--state-hash", "--max-time", end, "--trace-dir", td, "--link-log", ld, *extra],
            timeout)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    return r, js, d


def pcap_frames(path: str) -> list[bytes]:
    """The frames of a pcap file (any of its timestamp kinds; timestamps
    dropped)."""
    with open(path, "rb") as f:
        b = f.read()
    magic = struct.unpack("<I", b[:4])[0]
    e = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
    at, out = 24, []
    while at + 16 <= len(b):
        incl = struct.unpack(e + "I", b[at + 8:at + 12])[0]
        out.append(b[at + 16:at + 16 + incl])
        at += 16 + incl
    return out


def mac_bytes(m: str) -> bytes:
    return bytes(int(x, 16) for x in MAC[m].split(":"))


def gratuitous_arp(f: bytes) -> bool:
    """An ARP announcement: a request whose sender and target IP are one."""
    return len(f) >= 42 and f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x01" and f[28:32] == f[38:42]


def split(frames: list[bytes], me: str) -> tuple[list[bytes], list[bytes]]:
    """What `me` sent, and what it received (by the source MAC)."""
    mine = mac_bytes(me)
    return [f for f in frames if f[6:12] == mine], [f for f in frames if f[6:12] != mine]


def describe(f: bytes) -> str:
    t = f[12:14]
    if t == b"\x08\x06":
        return f"arp op {f[21]}"
    if t == b"\x08\x00":
        proto = f[23]
        if proto == 6:
            flags = f[14 + (f[14] & 15) * 4 + 13]
            return f"tcp flags {flags:#04x} len {len(f)}"
        return f"ip proto {proto} len {len(f)}"
    return f"type {t.hex()} len {len(f)}"


# -- the parts -------------------------------------------------------------------

def part_pair(lb, work):
    print("pair")
    lf = link_file(os.path.join(work, "pair.json"))
    r, js, d = link_run(lb, lf, work, "pair1")
    if not check(r.returncode == 0 and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    mem = {m["name"]: m for m in js["members"]}
    port = client_port(mem["b"]["emu"]["console"])
    check(js["schema"] == "ladybug.link/1" and js["ended"] == "max_time", f"ladybug.link/1, ended at --max-time: {js['ended']}")
    check(js["quantum_ns"] == 6720, f"the slice is the shortest frame's time at 100 Mb/s: {js['quantum_ns']} ns")
    for m in "ab":
        check(mem[m]["emu"]["console"] == want_console(m, port), f"{m}'s console: {mem[m]['emu']['console']!r}")
    check(mem["b"]["stopped"] and mem["b"]["emu"]["stop"]["kind"] == "halt" and mem["b"]["emu"]["exit_code"] == 0,
          f"the client exits by SYS_EXIT, 0: {mem['b']['emu']['stop']}")
    check(not mem["a"]["stopped"], "the server runs on")
    ln = js["links"][0]
    frames = pcap_frames(os.path.join(d, "wire.pcap"))
    check(ln["kind"] == "ethernet" and min(ln["frames"]) > 0 and len(frames) == sum(ln["frames"]),
          f"frames both ways ({ln['frames']}, {ln['bytes']} bytes), every one in the link's pcap ({len(frames)})")
    return js


def part_slices(lb, work, first):
    print("slices")
    d1 = os.path.join(work, "pair1")
    files = ["trace/a.trace", "trace/b.trace", "logs/a.eth.lbinput", "logs/b.eth.lbinput", "wire.pcap"]
    want = {f: digest(os.path.join(d1, f)) for f in files}
    mem1 = {m["name"]: m for m in first["members"]}
    lf = link_file(os.path.join(work, "pair.json"))
    swap = link_file(os.path.join(work, "pair-swap.json"), order=("b", "a"))
    q = first["quantum_ns"]
    for tag, f, extra in (("pair2", lf, ()), ("swap", swap, ()), ("half", lf, ("--quantum", str(q // 2))),
                          ("1us", lf, ("--quantum", "1us")), ("odd", lf, ("--quantum", "4999"))):
        r, js, d = link_run(lb, f, work, tag, *extra)
        if not check(r.returncode == 0 and js is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
            continue
        mem = {m["name"]: m for m in js["members"]}
        diff = [x for x in files if digest(os.path.join(d, x)) != want[x]]
        diff += [f"{m}.{k}" for m in "ab" for k in ("state_hash", "clock") if mem[m][k] != mem1[m][k]]
        diff += [f"{m}.console" for m in "ab" if mem[m]["emu"]["console"] != mem1[m]["emu"]["console"]]
        diff += ["frames"] if js["links"][0]["frames"] != first["links"][0]["frames"] else []
        check(not diff, f"{tag}: traces, link logs, the pcap, consoles, clocks, states and frame counts as the first run's"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_replay(lb, work, first):
    print("replay")
    d1 = os.path.join(work, "pair1")
    mem1 = {m["name"]: m for m in first["members"]}
    lf = os.path.join(d1, "link.json")
    for m in "ab":
        td = os.path.join(work, f"replay-{m}")
        r = run([lb, "link", lf, "--json", "--state-hash", "--replay-member", m, "--link-log", os.path.join(d1, "logs"),
                 "--trace-dir", td], 300)
        try:
            js = json.loads(r.stdout)
        except ValueError:
            js = None
        ok = js is not None and len(js["members"]) == 1
        if ok:
            x = js["members"][0]
            ok = lc.digest(os.path.join(td, f"{m}.trace")) == lc.digest(os.path.join(d1, "trace", f"{m}.trace")) and \
                x["state_hash"] == mem1[m]["state_hash"] and x["clock"] == mem1[m]["clock"] and \
                x["emu"]["console"] == mem1[m]["emu"]["console"] and x["stopped"] == mem1[m]["stopped"] and \
                js["ended"] == ("stopped" if mem1[m]["stopped"] else first["ended"])
        check(ok, f"{m} alone from its link log: its trace, console, clock and state in the set "
              f"(exit {r.returncode}{'' if js else ', ' + r.stderr.decode()[-200:]})")


def part_refused(lb, work):
    print("refused")
    lf = link_file(os.path.join(work, "noport.json"))
    with open(lf) as f:
        spec = json.load(f)
    spec["links"][0]["ends"] = ["a:uart0", "b:eth"]
    del spec["links"][0]["pcap"]
    with open(lf, "w") as f:
        json.dump(spec, f)
    r = run([lb, "link", lf, "--max-time", "1ms"], 60)
    check(r.returncode == 3 and "packet port" in r.stderr.decode(), f"an end with no packet port: exit 3 ({r.returncode}), "
          f"{r.stderr.decode().strip()[:200]}")
    with open(MACHINE["a"]) as f:
        mach = json.load(f)
    for p in mach["peripherals"]:
        if p["name"] == "eth":
            p["net"] = {"loopback": True}
        p["plugin"] = os.path.join(LINK, p["plugin"])
    src = os.path.join(work, "an385-eth-loopback.json")
    with open(src, "w") as f:
        json.dump(mach, f)
    spec["links"][0]["ends"] = ["a:eth", "b:eth"]
    spec["members"]["a"]["machine"] = src
    with open(lf, "w") as f:
        json.dump(spec, f)
    r = run([lb, "link", lf, "--max-time", "1ms"], 60)
    check(r.returncode == 3 and "source of its own" in r.stderr.decode(),
          f"an end whose port has a source: exit 3 ({r.returncode}), {r.stderr.decode().strip()[:200]}")
    log = os.path.join(work, "pair1", "logs", "b.eth.lbinput")
    r = run([lb, "emu", "-M", MACHINE["b"], CLIENT, "--replay-input", log, "--max-insns", "1000"], 60)
    check(r.returncode == 3 and "Ethernet" in r.stderr.decode(),
          f"emu --replay-input of a frame log: exit 3 ({r.returncode}), {r.stderr.decode().strip()[:200]}")


def part_qemu(work, first):
    print("qemu")
    sock = f"ladybug-link-eth-{os.getpid()}"
    d = os.path.join(work, "qemu")
    os.makedirs(d, exist_ok=True)
    cons = {k: os.path.join(d, f"{k}.console") for k in "ab"}
    pcaps = {k: os.path.join(d, f"{k}.pcap") for k in "ab"}
    for p in list(cons.values()) + list(pcaps.values()):
        if os.path.exists(p):
            os.unlink(p)

    def qemu(m, image, server):
        return ["qemu-system-arm", "-M", "mps2-an385", "-display", "none", "-monitor", "none",
                "-semihosting-config", "enable=on,target=native", "-kernel", image, "-serial", f"file:{cons[m]}",
                "-netdev", f"stream,id=n0,server={'on' if server else 'off'},addr.type=unix,addr.path={sock},addr.abstract=on",
                "-net", f"nic,netdev=n0,model=lan9118,macaddr={MAC[m]}",
                "-object", f"filter-dump,id=f0,netdev=n0,file={pcaps[m]}"]

    srv = subprocess.Popen(["timeout", "-s", "KILL", "120"] + qemu("a", SERVER, True),
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        # The client once the server is up (its NIC receiving, its
        # announcement gone to no one).
        deadline = time.time() + 30
        while time.time() < deadline:
            if os.path.exists(cons["a"]) and "net: up" in open(cons["a"]).read():
                break
            time.sleep(0.05)
        else:
            check(False, f"the QEMU server says net: up ({open(cons['a']).read() if os.path.exists(cons['a']) else 'no console'})")
            return
        cli = run(qemu("b", CLIENT, False), 60)
        time.sleep(1.0)   # the server takes the client's last ACK
    finally:
        srv.kill()
        srv.wait()
    if not check(cli.returncode == 0, f"the QEMU client exits 0 ({cli.returncode}): {cli.stderr.decode().strip()[-300:]}"):
        return
    mem = {m["name"]: m for m in first["members"]}
    for m in "ab":
        q = open(cons[m]).read() if os.path.exists(cons[m]) else None
        check(q == mem[m]["emu"]["console"], f"{m}: the console as on QEMU ({q!r})")
    wire = pcap_frames(os.path.join(work, "pair1", "wire.pcap"))
    sent_lb = {m: split(wire, m)[0] for m in "ab"}
    for m in "ab":
        other = "b" if m == "a" else "a"
        q_sent, q_recv = split(pcap_frames(pcaps[m]), m)
        same = q_sent == sent_lb[m]
        check(same, f"{m}: the {len(q_sent)} frames it sent on QEMU are the {len(sent_lb[m])} it sent here"
              f"{'' if same else ': ' + str([describe(f) for f in q_sent]) + ' vs ' + str([describe(f) for f in sent_lb[m]])}")
        q_in = [f for f in q_recv if not gratuitous_arp(f)]
        lb_in = [f for f in sent_lb[other] if not gratuitous_arp(f)]
        same = q_in == lb_in
        check(same, f"{m}: the {len(q_in)} frames it received on QEMU (gratuitous ARPs aside) are the {len(lb_in)} it received here"
              f"{'' if same else ': ' + str([describe(f) for f in q_in]) + ' vs ' + str([describe(f) for f in lb_in])}")


def f407_machine(work: str) -> str:
    """tests/firmware/io/f407-net.json as a link's end: its packet port with
    no source, its plugin paths absolute, the I2C EEPROM holding a's MAC
    address (52:54:00:12:34:56, where the firmware reads it, 0xfa)."""
    d = os.path.join(work, "f407")
    os.makedirs(d, exist_ok=True)
    with open(F407_MACHINE) as f:
        m = json.load(f)
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(os.path.dirname(F407_MACHINE), p["plugin"]))
        if p["name"] == "eth":
            p["net"] = {}
    ee = bytearray(b"\xff" * 256)
    ee[0xfa:0x100] = mac_bytes("a")
    with open(os.path.join(d, "eeprom.bin"), "wb") as f:
        f.write(ee)
    path = os.path.join(d, "f407-eth.json")
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    return path


def part_f407(lb, work, first):
    """The AN385's client against the io apps' server on an STM32F407 (ST's
    HAL ETH on stm32_eth.lua, 168 MHz): two MACs, two clocks, one link."""
    print("f407")
    mach = f407_machine(work)
    mem1 = {m["name"]: m for m in first["members"]}
    lf = os.path.join(work, "f407.json")
    for tag, order, extra in (("f407-1", ("a", "b"), ()), ("f407-2", ("a", "b"), ()), ("f407-swap", ("b", "a"), ()),
                              ("f407-half", ("a", "b"), ("--quantum", "3360")), ("f407-odd", ("a", "b"), ("--quantum", "4999"))):
        members = {"a": {"machine": mach, "image": F407, "hz": F407_HZ}, "b": {"machine": MACHINE["b"], "image": CLIENT, "hz": HZ}}
        with open(lf, "w") as f:
            json.dump({"link": 1, "members": {k: members[k] for k in order},
                       "links": [{"kind": "ethernet", "ends": ["a:eth", "b:eth"], "pcap": "wire.pcap"}], "stop": "all"}, f)
        r, js, d = link_run(lb, lf, work, tag, *extra, timeout=900, end=F407_END)
        if not check(r.returncode == 0 and js is not None, f"{tag}: runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
            return
        mem = {m["name"]: m for m in js["members"]}
        res = {f: digest(os.path.join(d, f)) for f in ("trace/a.trace", "trace/b.trace", "logs/a.eth.lbinput",
                                                       "logs/b.eth.lbinput", "wire.pcap")}
        res.update({f"{m}.{k}": mem[m][k] for m in "ab" for k in ("state_hash", "clock")})
        if tag == "f407-1":
            want, base = res, (js, d)
            port = client_port(mem["b"]["emu"]["console"])
            ca = mem["a"]["emu"]["console"]
            check(mem["b"]["emu"]["console"] == mem1["b"]["emu"]["console"] and mem["b"]["emu"]["exit_code"] == 0,
                  f"the client's console as against the AN385 server, its exit 0: {mem['b']['emu']['console']!r}")
            check("eeprom: mac 52:54:00:12:34:56" in ca and ca.endswith(
                f"tcp: connection from 192.168.7.3:{port}\n" + "tcp: echoed 8 bytes\n" * 4 + "tcp: closed\n"),
                f"the F407 server's console: its MAC, the connection, four echoes, the close: {ca[-260:]!r}")
            sent_here = split(pcap_frames(os.path.join(d, "wire.pcap")), "b")[0]
            sent_an385 = split(pcap_frames(os.path.join(work, "pair1", "wire.pcap")), "b")[0]
            check(sent_here == sent_an385, f"the client sent the {len(sent_an385)} frames it sends to the AN385 server "
                  f"({len(sent_here)}: {[describe(x) for x in sent_here]})")
            continue
        diff = [k for k in want if res[k] != want[k]]
        check(not diff, f"{tag}: traces, link logs, the pcap, clocks and states as the first run's"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
    js, d = base
    for m in "ab":
        td = os.path.join(work, f"f407-replay-{m}")
        r = run([lb, "link", os.path.join(d, "link.json"), "--json", "--state-hash", "--replay-member", m, "--link-log",
                 os.path.join(d, "logs"), "--trace-dir", td], 600)
        try:
            rj = json.loads(r.stdout)
            x = rj["members"][0]
        except (ValueError, IndexError, KeyError):
            rj, x = None, None
        mset = {mm["name"]: mm for mm in js["members"]}[m]
        diff = ["the run"] if x is None else \
            [k for k, ok in (("trace", digest(os.path.join(td, f"{m}.trace")) == want[f"trace/{m}.trace"]),
                             ("state", x["state_hash"] == want[f"{m}.state_hash"]),
                             ("clock", x["clock"] == want[f"{m}.clock"]),
                             ("console", x["emu"]["console"] == mset["emu"]["console"]),
                             ("stopped", x["stopped"] == mset["stopped"]),
                             ("ended", rj["ended"] == ("stopped" if mset["stopped"] else js["ended"]))) if not ok]
        check(not diff, f"f407: {m} alone from its link log: its trace, console, clock, state, stop and end in the set "
              f"(exit {r.returncode}){(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def main() -> int:
    global F407
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    ap.add_argument("--f407-image", default=F407, help="the F407 server (default: io/stm32f407-net/app.elf)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    F407 = os.path.abspath(a.f407_image)
    for img in (SERVER, CLIENT):
        if not os.path.exists(img):
            print(f"link_eth_check: {os.path.relpath(img, REPO)} is not built (firmware/build_io.sh an385net an385netc)")
            return 77
    # What is missing skips only the part that needs it; the rest runs, and
    # a failure there is a failure, not a skip.
    missing = []
    if not shutil.which("qemu-system-arm"):
        missing.append("qemu-system-arm is not installed (the qemu part)")
    if not os.path.exists(F407):
        missing.append(f"{os.path.relpath(F407, REPO)} is not built (firmware/build_io.sh f407net; the f407 part)")
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-eth-check-")
    os.makedirs(work, exist_ok=True)
    first = part_pair(lb, work)
    if first is not None:
        part_slices(lb, work, first)
        part_replay(lb, work, first)
        part_refused(lb, work)
        if shutil.which("qemu-system-arm"):
            part_qemu(work, first)
        if os.path.exists(F407):
            part_f407(lb, work, first)
    if lc.failures:
        print(f"link-eth: {len(lc.failures)} FAILED")
        return 1
    if missing:
        for m in missing:
            print(f"link_eth_check: {m}")
        print("link-eth: every other part passed; skipped what needs the above")
        return 77
    print("link-eth: all passed")
    return 0

if __name__ == "__main__":
    sys.exit(main())
