#!/usr/bin/env python3
"""link-openeth: an ESP32-C3 on the OpenCores Ethernet MAC of Espressif's
QEMU fork, alone and on an Ethernet link (PLAN.md M33 FT-12, stage 6;
plugins/lib/opencores_eth.lua, machines/esp32c3-openeth.json, docs/link.md).

  link_openeth_check.py --ladybug L [--work DIR] [--only PART,...]

The ESP-IDF application is firmware/esp32c3/openeth (build_esp32c3.sh
openeth: esp_eth on CONFIG_ETH_USE_OPENETH with the DP83848 driver, lwIP at
192.168.7.2, a TCP echo on port 7). Its peer is link-eth's lwIP echo client
on an MPS2-AN385 (io/an385-net-client, 192.168.7.3: ARP, a ping, four lines
echoed over TCP, FIN, SYS_EXIT).

  solo      the C3 alone for 14.1M instructions: its console is the fork's
            byte for byte, and the frames it sends (a gratuitous ARP) are
            the ones the fork's filter-dump holds -- both recorded from
            the fork's esp32c3 with the MAC on a hub with nobody on it,
            under oracle_esp32c3.py's -icount, in
            linux/expected/esp32c3-openeth.qemu.{console,frames}:

              oracle_esp32c3.py --max-insns 14100000 --trace-file T \
                --qemu-args "-nic hubport,hubid=0,model=open_eth,id=n0 \
                  -object filter-dump,id=f0,netdev=n0,file=P" flash.bin

            (the console is its stdout, the frames pcap P's, one line of
            hex each; the filter-dump needs the netdev's id). The trace T
            of that run, instruction for instruction, is the gate's
            esp32c3-openeth-kernel: `mips/kernel_check.py --reference T
            --fingerprint-out riscv/expected/esp32c3-openeth.kernel.sha1`.
  pair      the C3 and the AN385 client on an Ethernet link to 1008 ms: both
            consoles (link up, the ping's reply, the connection, four echoes,
            the close, 32 bytes echoed), the client's SYS_EXIT 0; on the
            wire the client's ARP request answered, the echo request and
            reply, the TCP handshake, the four lines each way and both FINs,
            every frame in the link's pcap; nothing dropped at the MAC
  slices    the same again, in the other member order and with the slice
            at 3360, 4999 and 1000 ns: link logs, the pcap, consoles, clocks,
            state hashes and frame counts as the first run's
  replay    each member alone from its link log (--replay-member): its
            console, clock, state hash and stop as in the set
  snap      the set cut at three times in the exchange (frames in flight;
            the second off the slice's grid) with --snapshot-out and
            restored: the restored run's link logs and pcap are the uncut
            run's byte for byte, and consoles, clocks, state hashes, stops,
            the link's counts and the set's end; --snapshot-at on the way
            moves nothing
  qemu      the same pair on QEMU: the fork's esp32c3 and qemu-system-arm
            -M mps2-an385 joined by -netdev stream, a filter-dump on each
            (the C3 first; the client once it says it is ready): both
            consoles as here, and each side's frames sent and received as
            here in content and order -- with what host time decides left
            out: gratuitous ARPs, the client's first ARP request here (sent
            before the C3's link is up; it asks again a second later), and
            the C3's initial TCP sequence number (lwIP adds its clock: its
            sequence numbers are compared relative to it, checksums aside)

The runs write no traces: a second of both members is 32M lines. What says
two runs are one is each member's state hash and clock at the end, with the
logs and the pcap.

Exits 77 (skip) at once without the images (firmware/build_esp32c3.sh
openeth; firmware/build_io.sh an385netc), naming them. Without the fork
(firmware/images/_tools/qemu-esp, build_esp32c3.sh qemu) or qemu-system-arm
the qemu part cannot run: every other part runs, then it exits 77 naming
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
import link_eth_check as le  # noqa: E402
import link_snap_check as ls  # noqa: E402
import oracle_esp32c3 as oc  # noqa: E402

MACHINE = os.path.join(REPO, "machines", "esp32c3-openeth.json")
IMAGES = os.path.join(REPO, "firmware", "images", "esp32c3")
FLASH = os.path.join(IMAGES, "openeth", "flash.bin")
EFUSE = os.path.join(IMAGES, "openeth", "efuse.bin")
ROM = os.path.join(IMAGES, "esp32c3-rom.bin")
CLIENT = le.CLIENT
CLIENT_MACHINE = le.MACHINE["b"]
EXPECTED = os.path.join(HERE, "linux", "expected")
SOLO_CONSOLE = os.path.join(EXPECTED, "esp32c3-openeth.qemu.console")
SOLO_FRAMES = os.path.join(EXPECTED, "esp32c3-openeth.qemu.frames")
# What the fork's trace was recorded to (riscv/expected/esp32c3-openeth.kernel.sha1
# is its first 14M): the app is up, the link's first look done, at 11.9M.
SOLO_INSNS = 14_100_000
MAC = {"esp": bytes.fromhex("525400123456"), "b": bytes.fromhex("525400123457")}
# Past the client's exit (1005.07 ms: its first ARP request, at power-on,
# finds the C3 still booting, and lwIP asks again after a second).
END = "1008ms"

check = lc.check
run = lc.run
digest = lc.digest

ESP_TAIL = ("eth: link up, mac 52:54:00:12:34:56\r\n"
            "I (186) esp_netif_handlers: eth ip: 192.168.7.2, mask: 255.255.255.0, gw: 192.168.7.1\r\n"
            "eth: ready\r\n"
            "I (186) main_task: Returned from app_main()\r\n"
            "tcp: connected\r\n"
            "tcp: echoed 32 bytes, closed\r\n")


def absolute_machine(path: str, net: dict) -> str:
    """machines/esp32c3-openeth.json written to `path` with its files'
    paths absolute and the MAC's port `net`."""
    with open(MACHINE) as f:
        m = json.load(f)
    base = os.path.dirname(MACHINE)
    m["bios"] = os.path.normpath(os.path.join(base, m["bios"]))
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(base, p["plugin"]))
        if p["name"] == "eth":
            p["net"] = net
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    return path


def link_spec(order=("esp", "b")) -> dict:
    members = {"esp": {"machine": MACHINE, "image": FLASH},
               "b": {"machine": CLIENT_MACHINE, "image": CLIENT, "hz": le.HZ}}
    link = {"kind": "ethernet", "ends": ["esp:eth", "b:eth"], "rate": 100_000_000, "delay_ns": 0, "pcap": "wire.pcap"}
    return {"link": 1, "members": {k: members[k] for k in order}, "links": [link], "stop": "all"}


def link_run(lb, work, tag, *extra, order=("esp", "b"), end=END, timeout=900):
    """`ladybug link --json` under work/tag: (the process, its JSON or
    None, the directory). The link's pcap and the link logs are there."""
    d = os.path.join(work, tag)
    os.makedirs(d, exist_ok=True)
    spec = link_spec(order)
    spec["links"][0]["pcap"] = os.path.join(d, "wire.pcap")
    lf = os.path.join(d, "link.json")
    with open(lf, "w") as f:
        json.dump(spec, f, indent=1)
    cmd = [lb, "link", lf, "--json", "--state-hash", "--link-log", os.path.join(d, "logs")]
    if end is not None:
        cmd += ["--max-time", str(end)]
    r = run(cmd + list(extra), timeout)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    return r, js, d


FILES = ["logs/esp.eth.lbinput", "logs/b.eth.lbinput", "wire.pcap"]


def summary(js: dict) -> dict:
    """What of a run's JSON must be the same in every run of the set."""
    return {
        "ended": js["ended"], "time_ns": js["time_ns"], "exit_code": js["exit_code"],
        "links": [{k: l[k] for k in ("frames", "bytes")} for l in js["links"]],
        "members": {m["name"]: {k: m.get(k) for k in ("stopped", "stop_ns", "clock", "member_time_ns", "state_hash")} |
                    {"console": m["emu"]["console"], "stop": m["emu"]["stop"], "retired": m["emu"]["retired"],
                     "net": m["emu"]["net"]} for m in js["members"]},
    }


def differences(first, d1, js, d, but=()) -> list[str]:
    """What of run `js` (in `d`) is not the first run's: the link logs and
    the pcap byte for byte, and the summary but for the members' keys in
    `but`."""
    a, b = summary(js), summary(first)
    out = [x for x in FILES if digest(os.path.join(d, x)) != digest(os.path.join(d1, x))]
    out += [k for k in a if k != "members" and a[k] != b[k]]
    out += [f"{m}.{k}" for m in a["members"] for k in a["members"][m]
            if k not in but and a["members"][m][k] != b["members"][m].get(k)]
    return out


def tcp(f: bytes):
    """(offset of the TCP header, flags) of an IPv4 TCP frame, or None."""
    if len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6:
        return None
    at = 14 + (f[14] & 15) * 4
    return at, f[at + 13]


def normal(frames: list[bytes], here: bool = False) -> list[bytes]:
    """`frames` (one direction or both, in order) without what the host's
    time decides: no gratuitous ARPs, the C3's TCP sequence numbers
    relative to its initial one (its SYN-ACK's) and TCP checksums zeroed;
    and of ladybug's (`here`) the client's ARP request counted once -- its
    first, at power-on, finds the C3 booting, and lwIP asks again a second
    later: that one repeat of the client's request, no other frame and not
    on QEMU's side."""
    repeat = here
    iss = None
    for f in frames:
        t = tcp(f)
        if t and t[1] == 0x12 and f[6:12] == MAC["esp"]:
            iss = struct.unpack_from(">I", f, t[0] + 4)[0]
    out = []
    for f in frames:
        if le.gratuitous_arp(f):
            continue
        t = tcp(f)
        if t:
            at, flags = t
            g = bytearray(f)
            if iss is not None:
                if f[6:12] == MAC["esp"]:
                    struct.pack_into(">I", g, at + 4, (struct.unpack_from(">I", f, at + 4)[0] - iss) & 0xffffffff)
                elif flags & 0x10:
                    struct.pack_into(">I", g, at + 8, (struct.unpack_from(">I", f, at + 8)[0] - iss) & 0xffffffff)
            g[at + 16:at + 18] = b"\0\0"
            f = bytes(g)
        elif (repeat and f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x01" and f[6:12] == MAC["b"]
              and out and out[-1] == f):
            repeat = False
            continue
        out.append(f)
    return out


def describe(f: bytes) -> str:
    return ("esp" if f[6:12] == MAC["esp"] else "b") + " " + le.describe(f)


# -- the parts -------------------------------------------------------------------

def part_solo(lb, work):
    print("solo")
    d = os.path.join(work, "solo")
    os.makedirs(d, exist_ok=True)
    pcap = os.path.join(d, "solo.pcap")
    mach = absolute_machine(os.path.join(d, "esp32c3-openeth.json"), {"wake": True, "pcap": pcap})
    r = run([lb, "emu", "--json", "--machine", mach, "--max-insns", str(SOLO_INSNS), FLASH], 600)
    try:
        js = json.loads(r.stdout)
    except ValueError:
        js = None
    if not check(r.returncode == 0 and js is not None, f"the C3 alone runs {SOLO_INSNS} instructions (exit {r.returncode}): "
                 f"{r.stderr.decode()[-300:]}"):
        return
    with open(SOLO_CONSOLE, "rb") as f:
        want = f.read()
    got = js["console"].encode()
    n = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y), min(len(got), len(want)))
    check(got == want, f"its console is the fork's with open_eth on an empty hub, {len(want)} bytes"
          + ("" if got == want else f": differs at byte {n}: {want[max(0, n - 40):n + 40]!r} vs {got[max(0, n - 40):n + 40]!r}"))
    check(b"eth: driver ESP_OK" in got and b"eth: link up, mac 52:54:00:12:34:56" in got,
          "the driver found the MAC and its PHY, and the link came up with the MAC's address")
    with open(SOLO_FRAMES) as f:
        fork = [bytes.fromhex(l) for l in f.read().splitlines() if l and not l.startswith("#")]
    mine = le.pcap_frames(pcap)
    check(mine == fork and len(fork) > 0 and all(le.gratuitous_arp(x) for x in fork),
          f"the frames it sent are the fork's ({len(fork)}, gratuitous ARP): {[x.hex() for x in mine]}")
    net = js["net"][0]
    check(net["tx_frames"] == len(fork) and net["rx_frames"] == 0, f"the port's count: {net}")


def part_pair(lb, work):
    print("pair")
    r, js, d = link_run(lb, work, "pair1")
    if not check(r.returncode == 0 and js is not None, f"the pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return None
    mem = {m["name"]: m for m in js["members"]}
    check(js["schema"] == "ladybug.link/1" and js["ended"] == "max_time" and js["quantum_ns"] == 6720,
          f"ladybug.link/1, to --max-time, the slice the shortest frame's 6720 ns: {js['ended']}, {js['quantum_ns']}")
    port = le.client_port(mem["b"]["emu"]["console"])
    check(mem["b"]["emu"]["console"] == le.want_console("b", port), f"the client's console: {mem['b']['emu']['console']!r}")
    check(mem["b"]["stopped"] and mem["b"]["emu"]["stop"]["kind"] == "halt" and mem["b"]["emu"]["exit_code"] == 0,
          f"the client exits by SYS_EXIT, 0: {mem['b']['emu']['stop']}")
    ce = mem["esp"]["emu"]["console"]
    check(ce.endswith(ESP_TAIL) and not mem["esp"]["stopped"],
          f"the C3's console: link up, ready, a connection, 32 bytes echoed; it runs on: {ce[-330:]!r}")
    frames = le.pcap_frames(os.path.join(d, "wire.pcap"))
    ln = js["links"][0]
    check(ln["kind"] == "ethernet" and min(ln["frames"]) > 0 and len(frames) == sum(ln["frames"]),
          f"frames both ways ({ln['frames']}, {ln['bytes']} bytes), every one in the link's pcap ({len(frames)})")
    # The dialogue, by what each frame is.
    got = [describe(f) for f in normal(frames, here=True)]
    want = ["b arp op 1", "esp arp op 2", "b ip proto 1 len 74", "esp ip proto 1 len 74",
            "b tcp flags 0x02 len 58", "esp tcp flags 0x12 len 58"] + \
        ["b tcp flags 0x18 len 62", "esp tcp flags 0x18 len 62"] * 4 + \
        ["b tcp flags 0x11 len 54", "esp tcp flags 0x10 len 54", "esp tcp flags 0x11 len 54", "b tcp flags 0x10 len 54"]
    check(got == want, "on the wire: the ARP request and its reply, the echo request and reply, SYN and SYN-ACK, four "
          f"lines and their echoes, both FINs{'' if got == want else ': ' + str(got)}")
    lines = [f[-8:] for f in frames if tcp(f) and tcp(f)[1] == 0x18]
    check(lines == [x for i in range(4) for x in [f"hello {i}\n".encode()] * 2], f"the payloads, each line and its echo: {lines}")
    ping = [f for f in frames if f[12:14] == b"\x08\x00" and f[23] == 1]
    check(len(ping) == 2 and ping[0][34] == 8 and ping[1][34] == 0 and ping[0][42:] == ping[1][42:],
          "the echo reply carries the request's 32 bytes")
    # The C3's MAC took every frame of the client's (11 with its two before
    # the link was up, held and then filtered or taken): none lost.
    net = mem["esp"]["emu"]["net"][0]
    check(net["rx_frames"] == ln["frames"][1] and net["tx_frames"] == ln["frames"][0], f"the C3's port: {net}")
    return js, d


def part_slices(lb, work, first):
    print("slices")
    fjs, d1 = first
    for tag, order, extra in (("pair2", ("esp", "b"), ()), ("swap", ("b", "esp"), ()),
                              ("half", ("esp", "b"), ("--quantum", "3360")), ("odd", ("esp", "b"), ("--quantum", "4999")),
                              ("1us", ("esp", "b"), ("--quantum", "1us"))):
        r, js, d = link_run(lb, work, tag, *extra, order=order)
        if not check(r.returncode == 0 and js is not None, f"{tag}: runs ({r.stderr.decode()[-200:]})"):
            continue
        # (The set sees the client's stop at the slice's next boundary:
        # `stop_ns` is the slice's.)
        diff = differences(fjs, d1, js, d, but=("stop_ns",) if extra else ())
        check(not diff, f"{tag}: link logs, the pcap, consoles, clocks, states and frame counts as the first run's"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_replay(lb, work, first):
    print("replay")
    fjs, d1 = first
    mem1 = {m["name"]: m for m in fjs["members"]}
    for m in ("esp", "b"):
        r = run([lb, "link", os.path.join(d1, "link.json"), "--json", "--state-hash", "--replay-member", m,
                 "--link-log", os.path.join(d1, "logs"), "--max-time", END], 900)
        try:
            js = json.loads(r.stdout)
            x = js["members"][0]
        except (ValueError, IndexError, KeyError):
            js, x = None, None
        diff = ["the run"] if x is None else \
            [k for k, ok in (("state", x["state_hash"] == mem1[m]["state_hash"]), ("clock", x["clock"] == mem1[m]["clock"]),
                             ("console", x["emu"]["console"] == mem1[m]["emu"]["console"]),
                             ("retired", x["emu"]["retired"] == mem1[m]["emu"]["retired"]),
                             ("stopped", x["stopped"] == mem1[m]["stopped"]),
                             ("ended", js["ended"] == ("stopped" if mem1[m]["stopped"] else fjs["ended"]))) if not ok]
        check(not diff, f"{m} alone from its link log: its console, clock, state and stop in the set (exit {r.returncode})"
              f"{(' -- differ: ' + ', '.join(diff) + ' ' + r.stderr.decode()[-200:]) if diff else ''}")


def part_snap(lb, work, first):
    print("snap")
    fjs, d1 = first
    q, end = fjs["quantum_ns"], fjs["time_ns"]
    # In the exchange: the instant after each of its frames leaves.
    fl = [t + 1 for t in ls.pcap_times(os.path.join(d1, "wire.pcap")) if t > 500_000_000]
    if not check(len(fl) >= 12, f"the uncut run has an exchange to cut in ({len(fl)} frames after 0.5 s)"):
        return

    def grid(t):
        return -(-t // q) * q
    # After the echo request (the reply being made), in the second line's
    # echo, after the client's FIN.
    cuts = [grid(fl[1]), fl[len(fl) // 2], grid(fl[-3])]
    if cuts[1] % q == 0:
        cuts[1] += 1
    check(cuts[0] < cuts[1] < cuts[2] < end, f"three cuts in the exchange, the second off the {q} ns grid: {cuts} of {end} ns")
    for i, t in enumerate(cuts):
        snap = os.path.join(work, f"cut{i}.lblink")
        r1, js1, _ = link_run(lb, work, f"save{i}", "--snapshot-out", snap, end=t)
        if not check(r1.returncode == 0 and js1 is not None and js1.get("snapshot") == {"path": snap, "time_ns": t}
                     and os.path.exists(snap), f"cut {i}: saved at {t} ns (exit {r1.returncode}) {r1.stderr.decode()[-200:]}"):
            continue
        r2, js2, d2 = link_run(lb, work, f"rest{i}", "--restore", snap)
        if not check(r2.returncode == 0 and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode}) {r2.stderr.decode()[-300:]}"):
            continue
        # (A port's counts are of the run: a restored run's start at the cut.)
        diff = differences(fjs, d1, js2, d2, but=("net",))
        check(not diff, f"cut at {t}: the restored run's link logs and pcap are the uncut run's byte for byte, and its "
              f"consoles, clocks, states, stops and counts{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
        os.unlink(snap)
    at = os.path.join(work, "at.lblink")
    r3, js3, d3 = link_run(lb, work, "at", "--snapshot-at", str(cuts[1]), "--snapshot-out", at)
    if check(r3.returncode == 0 and js3 is not None and js3.get("snapshot", {}).get("time_ns") == grid(cuts[1]),
             f"--snapshot-at {cuts[1]}: saved at the boundary {grid(cuts[1])} and ran on (exit {r3.returncode})"):
        diff = differences(fjs, d1, js3, d3)
        check(not diff, f"--snapshot-at: everything as the uncut run{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
    if os.path.exists(at):
        os.unlink(at)


def part_qemu(work, first):
    print("qemu")
    fjs, d1 = first
    sock = f"ladybug-link-openeth-{os.getpid()}"
    d = os.path.join(work, "qemu")
    os.makedirs(d, exist_ok=True)
    cons = {k: os.path.join(d, f"{k}.console") for k in ("esp", "b")}
    pcaps = {k: os.path.join(d, f"{k}.pcap") for k in ("esp", "b")}
    for p in list(cons.values()) + list(pcaps.values()):
        if os.path.exists(p):
            os.unlink(p)
    efuse = os.path.join(d, "efuse.bin")
    shutil.copyfile(EFUSE, efuse)
    # The fork as the oracle runs it (its -icount, its rand()), with the MAC
    # on a stream socket in place of no NIC.
    fork = oc.command(FLASH, efuse, cons["esp"], oc.ICOUNT)
    at = fork.index("-nic")
    fork = fork[:at] + fork[at + 2:] + [
        "-netdev", f"stream,id=n0,server=on,addr.type=unix,addr.path={sock},addr.abstract=on",
        "-net", "nic,netdev=n0,model=open_eth,macaddr=52:54:00:12:34:56",
        "-object", f"filter-dump,id=f0,netdev=n0,file={pcaps['esp']}"]
    client = ["qemu-system-arm", "-M", "mps2-an385", "-display", "none", "-monitor", "none",
              "-semihosting-config", "enable=on,target=native", "-kernel", CLIENT, "-serial", f"file:{cons['b']}",
              "-netdev", f"stream,id=n0,server=off,addr.type=unix,addr.path={sock},addr.abstract=on",
              "-net", "nic,netdev=n0,model=lan9118,macaddr=52:54:00:12:34:57",
              "-object", f"filter-dump,id=f0,netdev=n0,file={pcaps['b']}"]
    srv = subprocess.Popen(["timeout", "-s", "KILL", "180"] + fork, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           env=dict(os.environ, LD_PRELOAD=oc.rand_shim(d)))

    def console(k):
        if not os.path.exists(cons[k]):
            return ""
        with open(cons[k], "rb") as f:
            return f.read().decode(errors="replace")
    try:
        deadline = time.time() + 90
        while time.time() < deadline and srv.poll() is None:
            if "Returned from app_main()" in console("esp"):
                break
            time.sleep(0.05)
        else:
            check(False, f"the fork's C3 comes up ({console('esp')[-200:]!r} "
                  f"{srv.stderr.read().decode()[-300:] if srv.poll() is not None else ''})")
            return
        cli = run(client, 90)
        # The C3 takes the client's last ACK and prints what it echoed.
        deadline = time.time() + 30
        while time.time() < deadline and "closed" not in console("esp"):
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        srv.kill()
        srv.wait()
    if not check(cli.returncode == 0, f"the QEMU client exits 0 ({cli.returncode}): {cli.stderr.decode().strip()[-300:]}"):
        return
    mem = {m["name"]: m for m in fjs["members"]}
    for m in ("esp", "b"):
        q = console(m)
        check(q == mem[m]["emu"]["console"], f"{m}: the console as on QEMU ({q[-200:]!r})")
    wire = le.pcap_frames(os.path.join(d1, "wire.pcap"))
    here = normal(wire, here=True)
    for m in ("esp", "b"):
        theirs = normal(le.pcap_frames(pcaps[m]))
        for what, mine_side in (("sent", True), ("received", False)):
            a = [f for f in theirs if (f[6:12] == MAC[m]) == mine_side]
            b = [f for f in here if (f[6:12] == MAC[m]) == mine_side]
            n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            check(a == b and len(a) > 0, f"{m}: the {len(a)} frames it {what} on QEMU are the {len(b)} it {what} here"
                  + ("" if a == b else f": first difference at {n}: {a[n].hex() if n < len(a) else None} vs "
                     f"{b[n].hex() if n < len(b) else None}"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    ap.add_argument("--only", help="solo, pair, slices, replay, snap, qemu (pair always runs)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    only = set(a.only.split(",")) if a.only else None
    need = [(FLASH, "firmware/build_esp32c3.sh openeth"), (EFUSE, "firmware/build_esp32c3.sh openeth"),
            (ROM, "firmware/build_esp32c3.sh qemu"), (CLIENT, "firmware/build_io.sh an385netc")]
    gone = [f"{os.path.relpath(p, REPO)} ({how})" for p, how in need if not os.path.exists(p)]
    if gone:
        print("link_openeth_check: no image: " + "; ".join(gone))
        return 77
    missing = []
    if not os.path.exists(oc.QEMU):
        missing.append(f"{os.path.relpath(os.path.normpath(oc.QEMU), REPO)} is not built (firmware/build_esp32c3.sh qemu; the qemu part)")
    if not shutil.which("qemu-system-arm"):
        missing.append("qemu-system-arm is not installed (the qemu part)")
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-openeth-check-")
    os.makedirs(work, exist_ok=True)

    def want(part):
        return only is None or part in only
    if want("solo"):
        part_solo(lb, work)
    first = part_pair(lb, work)
    if first is not None:
        if want("slices"):
            part_slices(lb, work, first)
        if want("replay"):
            part_replay(lb, work, first)
        if want("snap"):
            part_snap(lb, work, first)
        if want("qemu") and not missing:
            part_qemu(work, first)
    if not a.work:
        shutil.rmtree(work, ignore_errors=True)
    if lc.failures:
        print(f"link-openeth: {len(lc.failures)} FAILED")
        return 1
    if missing and want("qemu"):
        for m in missing:
            print(f"link_openeth_check: {m}")
        print("link-openeth: every other part passed; skipped what needs the above")
        return 77
    print("link-openeth: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
