#!/usr/bin/env python3
"""link-wifi: an ESP-IDF Wi-Fi station on the ESP32-C3 under the ESP Wi-Fi
stub, on an Ethernet link (PLAN.md M33 FT-12, stage 6's second half;
plugins/hle/esp_wifi.lua, plugins/lib/esp_wifi_port.lua,
machines/esp32c3-wifi.json, docs/hle.md, docs/link.md).

  link_wifi_check.py --ladybug L [--work DIR] [--only PART,...]

There is no QEMU reference for this: Espressif's fork has no Wi-Fi device,
and the libraries the stub replaces are binary. What stands in for one is
the same exchange over open_eth, which the fork does model (link-openeth).

The application is firmware/esp32c3/wifi (build_esp32c3.sh wifi): ESP-IDF's
station example on Espressif's own Wi-Fi libraries, lwIP at 192.168.7.2
(static), a TCP echo on port 7; after the first connection it asks for what
the stub refuses, disconnects and stops. Its peer is link-eth's lwIP echo
client on an MPS2-AN385 (io/an385-net-client, 192.168.7.3: ARP, a ping,
four lines echoed over TCP, FIN, SYS_EXIT).

  pair      the C3 and the client on an Ethernet link to 1150 ms: the C3's
            console whole -- started, connected to its SSID, the address
            from esp_netif, ready, the connection, 32 bytes echoed, the
            six refusals' results, its state read back,
            disconnected, stopped, deinitialised, done --, the
            client's console and its SYS_EXIT 0; on the wire the client's
            ARP request answered, the echo request and reply, the TCP
            handshake, four lines each way and both FINs, every frame in
            the link's pcap; the two frames the client sent before the
            station was associated not heard, the rest all taken
  refuse    the stub's line on stderr for each refused call, in the order
            the application made them, naming the function and what is
            not modelled
  openeth   link-openeth's pair (the same client, firmware/esp32c3/openeth's
            same servers on the fork's Ethernet MAC) run beside it: the
            exchange's frames are the same in content and order, both
            directions, once what differs by construction is taken out as
            link-openeth does against QEMU (gratuitous ARPs, the client's
            repeated first request, the C3's initial TCP sequence number);
            the raw frames differ in nothing else
  slices    the pair again, in the other member order and with the slice
            at 3360, 4999 and 1000 ns: link logs, the pcap, consoles, clocks,
            state hashes and frame counts as the first run's
  replay    each member alone from its link log (--replay-member): its
            console, clock, state hash and stop as in the set
  snap      the set cut at three times in the exchange (frames in flight,
            the stub's task with a frame queued; the second off the
            slice's grid) and once between the disconnection and the stop,
            (the last refusal printed, the disconnection's event on its way),
            with --snapshot-out, and restored: the restored run's link logs
            and pcap are the uncut run's byte for byte, and consoles,
            clocks, state hashes, stops, the link's counts and the set's
            end -- the handlers keep nothing a snapshot does not hold;
            --snapshot-at on the way moves nothing
  stripped  the C3 alone to "wifi: ready", twice: as the machine file has
            it (the handlers' functions by name from the application's ELF),
            and as a stripped image needs it -- no "symbols", every replaced
            function as 0xADDR=HANDLER, the guest functions the stub calls
            in the library's args.symbols (addresses from llvm-nm): the
            same console, the same calls replaced, the same state; with
            one callee left out the run ends as a plugin error naming it
  errors    the machine without the port: esp_wifi_init stops the run as a
            plugin error that says what is missing (exit 3)

The runs write no traces (link-openeth's reason). Exits 77 (skip) at once
without the images, naming them (firmware/build_esp32c3.sh wifi and openeth;
firmware/build_io.sh an385netc).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import link_check as lc  # noqa: E402
import link_eth_check as le  # noqa: E402
import link_openeth_check as lo  # noqa: E402
import link_snap_check as ls  # noqa: E402

MACHINE = os.path.join(REPO, "machines", "esp32c3-wifi.json")
IMAGES = os.path.join(REPO, "firmware", "images", "esp32c3")
FLASH = os.path.join(IMAGES, "wifi", "flash.bin")
ELF = os.path.join(IMAGES, "wifi", "wifi.elf")
ROM = os.path.join(IMAGES, "esp32c3-rom.bin")
CLIENT = le.CLIENT
CLIENT_MACHINE = le.MACHINE["b"]
MAC = lo.MAC
# Past the application's last line (at 1100.4 ms: the client's first ARP
# request, at power-on, finds no station associated to hear it, lwIP asks
# again after a second, and the application waits ten ticks after the
# connection closes).
END = "1150ms"
# In the application's leaving: its last refusal printed, the disconnection
# asked for (WIFI_EVENT_STA_DISCONNECTED queued in the port or on its way
# through the stub's task), "wifi: stopped" still to come. The run being
# deterministic, the time holds until the image or the client changes; the
# snap part checks the console at the cut says so.
LEAVING_NS = 1_100_400_000
# In its deinitialisation or just before: Wi-Fi stopped, "wifi: done" still
# to come.
ENDING_NS = 1_100_800_000

check = lc.check
run = lc.run
digest = lc.digest

# Alone, to "wifi: ready" (at 11.2M instructions) and on into the idle loop.
SOLO_INSNS = 14_000_000

ESP_CONSOLE = ("wifi: start\r\n"
               "wifi: nvs ESP_OK\r\n"
               "wifi: init ESP_OK\r\n"
               "wifi: started\r\n"
               "wifi: connected to ladybug, channel 1, bssid 02:00:00:00:00:01\r\n"
               "I (89) esp_netif_handlers: sta ip: 192.168.7.2, mask: 255.255.255.0, gw: 192.168.7.1\r\n"
               "wifi: got ip 192.168.7.2\r\n"
               "wifi: station 52:54:00:12:34:56, ap ladybug (ESP_OK)\r\n"
               "wifi: ready\r\n"
               "tcp: connected\r\n"
               "tcp: echoed 32 bytes, closed\r\n"
               "wifi: scan ESP_ERR_NOT_SUPPORTED\r\n"
               "wifi: soft-AP ESP_ERR_NOT_SUPPORTED\r\n"
               "wifi: promiscuous ESP_ERR_NOT_SUPPORTED\r\n"
               "wifi: esp-now ESP_ERR_NOT_SUPPORTED\r\n"
               "wifi: modem sleep ESP_ERR_NOT_SUPPORTED\r\n"
               "wifi: soft-AP mac ESP_ERR_WIFI_IF\r\n"
               "wifi: mode 1 (ESP_OK)\r\n"
               "wifi: ps 0 (ESP_OK)\r\n"
               "wifi: config ladybug, as set (ESP_OK)\r\n"
               "wifi: rssi -40 (ESP_OK)\r\n"
               "wifi: disconnected from ladybug, reason 8\r\n"
               "wifi: disconnect ESP_OK\r\n"
               "wifi: tx when left ESP_ERR_WIFI_NOT_ASSOC\r\n"
               "wifi: tx by ref when left ESP_ERR_WIFI_NOT_ASSOC\r\n"
               "wifi: stopped\r\n"
               "wifi: stop ESP_OK\r\n"
               "wifi: tx when stopped ESP_ERR_WIFI_NOT_STARTED\r\n"
               "wifi: set mac 02:00:5e:10:20:30 (ESP_OK)\r\n"
               "wifi: mode null ESP_OK\r\n"
               "wifi: start in mode null ESP_ERR_WIFI_MODE\r\n"
               "wifi: deinit ESP_OK\r\n"
               "wifi: mode after deinit ESP_ERR_WIFI_NOT_INIT\r\n"
               "wifi: done\r\n"
               "I (1139) main_task: Returned from app_main()\r\n")

REFUSALS = [("esp_wifi_scan_start", "scans and their results"),
            ("esp_wifi_set_mode", "the soft-AP"),
            ("esp_wifi_set_promiscuous", "promiscuous mode"),
            ("esp_now_init", "ESP-NOW"),
            ("esp_wifi_set_ps", "modem sleep"),
            ("esp_wifi_get_mac", "the soft-AP's interface")]


def link_spec(order=("esp", "b")) -> dict:
    members = {"esp": {"machine": MACHINE, "image": FLASH},
               "b": {"machine": CLIENT_MACHINE, "image": CLIENT, "hz": le.HZ}}
    link = {"kind": "ethernet", "ends": ["esp:wifi", "b:eth"], "rate": 100_000_000, "delay_ns": 0, "pcap": "wire.pcap"}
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


FILES = ["logs/esp.wifi.lbinput", "logs/b.eth.lbinput", "wire.pcap"]
summary = lo.summary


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


def refusal_lines(stderr: str) -> list[str]:
    return [l for l in stderr.splitlines() if l.startswith("hle: esp_wifi: ")]


# -- the parts -------------------------------------------------------------------

def part_pair(lb, work):
    print("pair")
    r, js, d = link_run(lb, work, "pair1")
    if not check(r.returncode == 0 and js is not None, f"the pair runs (exit {r.returncode})"
                 + ("" if r.returncode == 0 else ": " + r.stderr.decode()[-300:])):
        return None
    mem = {m["name"]: m for m in js["members"]}
    check(js["schema"] == "ladybug.link/1" and js["ended"] == "max_time" and js["quantum_ns"] == 6720,
          f"ladybug.link/1, to --max-time, the slice the shortest frame's 6720 ns: {js['ended']}, {js['quantum_ns']}")
    ce = mem["esp"]["emu"]["console"]
    at = ce.find("wifi: start\r\n")
    check(at >= 0 and "Calling app_main()" in ce[:at], "the application boots: the bootloader, ESP-IDF's start-up, app_main")
    app = ce[at:] if at >= 0 else ""
    n = next((i for i, (x, y) in enumerate(zip(app, ESP_CONSOLE)) if x != y), min(len(app), len(ESP_CONSOLE)))
    check(app == ESP_CONSOLE, "the station's console, whole: started, connected to its SSID, the address from esp_netif, "
          "ready, a connection, 32 bytes echoed, six refusals, its state read back, disconnected, no transmission when "
          "left or stopped, stopped, its address changed, no start in WIFI_MODE_NULL, deinitialised, done"
          + ("" if app == ESP_CONSOLE else f" -- differs at byte {n}: {ESP_CONSOLE[max(0, n - 60):n + 60]!r} vs "
             f"{app[max(0, n - 60):n + 60]!r}"))
    check(not mem["esp"]["stopped"], f"the C3 runs on to the set's end: {mem['esp']['emu']['stop']}")
    port = le.client_port(mem["b"]["emu"]["console"])
    check(mem["b"]["emu"]["console"] == le.want_console("b", port), f"the client's console: {mem['b']['emu']['console']!r}")
    check(mem["b"]["stopped"] and mem["b"]["emu"]["stop"]["kind"] == "halt" and mem["b"]["emu"]["exit_code"] == 0,
          f"the client exits by SYS_EXIT, 0: {mem['b']['emu']['stop']}")
    frames = le.pcap_frames(os.path.join(d, "wire.pcap"))
    ln = js["links"][0]
    check(ln["kind"] == "ethernet" and min(ln["frames"]) > 0 and len(frames) == sum(ln["frames"]),
          f"frames both ways ({ln['frames']}, {ln['bytes']} bytes), every one in the link's pcap ({len(frames)})")
    got = [lo.describe(f) for f in lo.normal(frames, here=True)]
    want = ["b arp op 1", "esp arp op 2", "b ip proto 1 len 74", "esp ip proto 1 len 74",
            "b tcp flags 0x02 len 58", "esp tcp flags 0x12 len 58"] + \
        ["b tcp flags 0x18 len 62", "esp tcp flags 0x18 len 62"] * 4 + \
        ["b tcp flags 0x11 len 54", "esp tcp flags 0x10 len 54", "esp tcp flags 0x11 len 54", "b tcp flags 0x10 len 54"]
    check(got == want, "on the wire: the ARP request and its reply, the echo request and reply, SYN and SYN-ACK, four "
          f"lines and their echoes, both FINs{'' if got == want else ': ' + str(got)}")
    lines = [f[-8:] for f in frames if lo.tcp(f) and lo.tcp(f)[1] == 0x18]
    check(lines == [x for i in range(4) for x in [f"hello {i}\n".encode()] * 2], f"the payloads, each line and its echo: {lines}")
    ping = [f for f in frames if f[12:14] == b"\x08\x00" and f[23] == 1]
    check(len(ping) == 2 and ping[0][34] == 8 and ping[1][34] == 0 and ping[0][42:] == ping[1][42:]
          and ping[0][6:12] == MAC["b"] and ping[1][6:12] == MAC["esp"], "the echo reply carries the request's 32 bytes")
    # The port's count is of what the link delivered; the station took
    # all of it but the client's two frames at power-on, when it was not
    # associated (it is at about 55 ms; the client's gratuitous ARP and
    # its first request leave in its first 3 ms): the client's own ARP
    # retry, a second later, is why the exchange happens at all.
    net = mem["esp"]["emu"]["net"][0]
    early = [f for f, t in zip(frames, ls.pcap_times(os.path.join(d, "wire.pcap"))) if t < 50_000_000]
    check(net["rx_frames"] == ln["frames"][1] and net["tx_frames"] == ln["frames"][0] and len(early) == 2
          and all(f[6:12] == MAC["b"] for f in early),
          f"the port sent and was given every frame of the link ({net}); two of the client's came before the station "
          f"was associated ({len(early)}), and the exchange has none of them")
    return js, d, r.stderr.decode(errors="replace")


def part_refuse(first):
    print("refuse")
    lines = refusal_lines(first[2])
    ok = len(lines) == len(REFUSALS) and all(
        l.startswith(f"hle: esp_wifi: {fn}: not modelled by the Wi-Fi stub ({what}")
        and ("ESP_ERR_WIFI_IF" if fn == "esp_wifi_get_mac" else "ESP_ERR_NOT_SUPPORTED") in l
        for l, (fn, what) in zip(lines, REFUSALS))
    check(ok, f"a line on stderr for each refused call, in the application's order, naming the function and what is "
          f"not modelled: {lines}")


def part_openeth(lb, work, first):
    print("openeth")
    fjs, d1, _ = first
    r, js, d = lo.link_run(lb, work, "openeth")
    if not check(r.returncode == 0 and js is not None, f"link-openeth's pair runs (exit {r.returncode}): {r.stderr.decode()[-300:]}"):
        return
    wifi = le.pcap_frames(os.path.join(d1, "wire.pcap"))
    eth = le.pcap_frames(os.path.join(d, "wire.pcap"))
    a, b = lo.normal(wifi, here=True), lo.normal(eth, here=True)
    n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    check(a == b and len(a) == 18, f"the exchange's {len(a)} frames over the stub are the {len(b)} over open_eth, in content "
          "and order, both directions (gratuitous ARPs, the client's repeated request and the C3's initial sequence "
          "number aside)" + ("" if a == b else f": first difference at {n}: {a[n].hex() if n < len(a) else None} vs "
                             f"{b[n].hex() if n < len(b) else None}"))
    # Frame for frame, raw: what differs is the C3's TCP sequence numbers
    # (its own, and the client's acknowledgements of them) and the
    # checksums over them, nothing else.
    ra = [f for f in wifi if not le.gratuitous_arp(f)]
    rb = [f for f in eth if not le.gratuitous_arp(f)]
    odd = []
    for x, y in zip(ra, rb):
        t = lo.tcp(x)
        if x == y:
            continue
        if t is None or len(x) != len(y):
            odd.append(x.hex())
            continue
        at = t[0]
        seq = slice(at + 4, at + 8) if x[6:12] == MAC["esp"] else slice(at + 8, at + 12)
        gx, gy = bytearray(x), bytearray(y)
        for g in (gx, gy):
            g[seq] = b"\0\0\0\0"
            g[at + 16:at + 18] = b"\0\0"
        if gx != gy:
            odd.append(x.hex())
    check(len(ra) == len(rb) and not odd, f"raw, the two runs' {len(ra)} and {len(rb)} frames differ only in the C3's "
          f"TCP sequence numbers and the checksums over them{'' if not odd else ': ' + str(odd[:3])}")
    c1 = {m["name"]: m for m in fjs["members"]}["b"]["emu"]["console"]
    c2 = {m["name"]: m for m in js["members"]}["b"]["emu"]["console"]
    check(c1 == c2, "the client's console is the same over both")


def part_slices(lb, work, first):
    print("slices")
    fjs, d1, err1 = first
    for tag, order, extra in (("pair2", ("esp", "b"), ()), ("swap", ("b", "esp"), ()),
                              ("half", ("esp", "b"), ("--quantum", "3360")), ("odd", ("esp", "b"), ("--quantum", "4999")),
                              ("1us", ("esp", "b"), ("--quantum", "1us"))):
        r, js, d = link_run(lb, work, tag, *extra, order=order)
        if not check(r.returncode == 0 and js is not None, f"{tag}: runs"
                     + ("" if r.returncode == 0 else f" ({r.stderr.decode()[-200:]})")):
            continue
        # (The set sees the client's stop at the slice's next boundary:
        # `stop_ns` is the slice's.)
        diff = differences(fjs, d1, js, d, but=("stop_ns",) if extra else ())
        if refusal_lines(r.stderr.decode(errors="replace")) != refusal_lines(err1):
            diff.append("the refusals' lines")
        check(not diff, f"{tag}: link logs, the pcap, consoles, clocks, states and frame counts as the first run's"
              f"{(' -- differ: ' + ', '.join(diff)) if diff else ''}")


def part_replay(lb, work, first):
    print("replay")
    fjs, d1, _ = first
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
    fjs, d1, _ = first
    q, end = fjs["quantum_ns"], fjs["time_ns"]
    # In the exchange: the instant after each of its frames leaves.
    fl = [t + 1 for t in ls.pcap_times(os.path.join(d1, "wire.pcap")) if t > 500_000_000]
    if not check(len(fl) >= 12, f"the uncut run has an exchange to cut in ({len(fl)} frames after 0.5 s)"):
        return

    def grid(t):
        return -(-t // q) * q
    # After the echo request (the reply being made), in the second line's
    # echo, after the client's FIN; and where the application leaves the
    # access point.
    cuts = [grid(fl[1]), fl[len(fl) // 2], grid(fl[-3]), grid(LEAVING_NS), grid(ENDING_NS)]
    if cuts[1] % q == 0:
        cuts[1] += 1
    check(cuts[0] < cuts[1] < cuts[2] < cuts[3] < cuts[4] < end,
          f"five cuts, three in the exchange (the second off the {q} ns grid), one in the disconnection and one at the "
          f"deinitialisation: {cuts} of {end} ns")
    for i, t in enumerate(cuts):
        snap = os.path.join(work, f"cut{i}.lblink")
        r1, js1, _ = link_run(lb, work, f"save{i}", "--snapshot-out", snap, end=t)
        if not check(r1.returncode == 0 and js1 is not None and js1.get("snapshot") == {"path": snap, "time_ns": t}
                     and os.path.exists(snap), f"cut {i}: saved at {t} ns (exit {r1.returncode})"
                     + ("" if r1.returncode == 0 else " " + r1.stderr.decode()[-200:])):
            continue
        if i == 3:
            c = {m["name"]: m for m in js1["members"]}["esp"]["emu"]["console"]
            check("wifi: rssi -40 (ESP_OK)\r\n" in c and "wifi: stopped" not in c,
                  f"cut 3 is in the station's leaving: its state read back, not yet stopped ({c[-60:]!r})")
        if i == 4:
            c = {m["name"]: m for m in js1["members"]}["esp"]["emu"]["console"]
            check("wifi: stop ESP_OK\r\n" in c and "wifi: done" not in c,
                  f"cut 4 is at the station's deinitialisation: stopped, not yet done ({c[-60:]!r})")
        r2, js2, d2 = link_run(lb, work, f"rest{i}", "--restore", snap)
        if not check(r2.returncode == 0 and js2 is not None and js2.get("restored_ns") == t,
                     f"cut {i}: restored (exit {r2.returncode})" + ("" if r2.returncode == 0 else " " + r2.stderr.decode()[-300:])):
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


def absolute_machine() -> dict:
    """machines/esp32c3-wifi.json with its files' paths absolute."""
    with open(MACHINE) as f:
        m = json.load(f)
    base = os.path.dirname(MACHINE)
    m["bios"] = os.path.normpath(os.path.join(base, m["bios"]))
    m["hle"][0]["symbols"] = ELF
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(base, p["plugin"]))
    return m


def solo(lb, d, name, m, insns=SOLO_INSNS):
    """`emu --json --state-hash` of the application alone on machine `m`:
    (the process, its JSON with the state hash added, or None)."""
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, name)
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    r = run([lb, "emu", "--json", "--state-hash", "--machine", path, "--max-insns", str(insns), FLASH], 600)
    try:
        j = json.loads(r.stdout)
    except ValueError:
        return r, None
    # The hash is on stderr ("state: HASH retired=N"), not in the object.
    said = [l.split()[1] for l in r.stderr.decode(errors="replace").splitlines() if l.startswith("state: ")]
    j["state_hash"] = said[-1] if said else None
    return r, j


# The guest functions (and the one variable) the stub calls.
CALLEES = ["xTaskCreatePinnedToCore", "vTaskDelete", "ulTaskGenericNotifyTake", "vTaskGenericNotifyGiveFromISR",
           "vPortYieldFromISR", "esp_intr_alloc", "esp_intr_free", "esp_event_post", "malloc", "free", "WIFI_EVENT",
           "ppTask", "wDev_ProcessFiq"]


def part_stripped(lb, work):
    print("stripped")
    d = os.path.join(work, "stripped")
    r1, j1 = solo(lb, d, "named.json", absolute_machine())
    if not check(r1.returncode == 0 and j1 is not None and "wifi: ready\r\n" in j1["console"],
                 f"the C3 alone reaches \"wifi: ready\" in {SOLO_INSNS} instructions (exit {r1.returncode})"
                 + ("" if r1.returncode == 0 else ": " + r1.stderr.decode()[-300:])):
        return
    calls1 = {h["function"]: (h["address"], h["calls"]) for h in j1["hle"]}
    check(all(calls1.get(f, (0, 0))[1] > 0 for f in ("esp_wifi_init", "ppTask", "wDev_ProcessFiq", "esp_wifi_start",
                                                      "esp_wifi_connect", "esp_wifi_internal_reg_rxcb", "esp_wifi_internal_tx")),
          f"the handlers ran: {sorted((f, c[1]) for f, c in calls1.items() if c[1])}")
    nm = subprocess.run(["llvm-nm", ELF], capture_output=True, text=True)
    addr = {l.split()[2]: "0x" + l.split()[0] for l in nm.stdout.splitlines() if len(l.split()) == 3}
    if not check(nm.returncode == 0 and all(c in addr for c in CALLEES), "llvm-nm gives the callees' addresses"):
        return
    m = absolute_machine()
    del m["hle"][0]["symbols"]
    m["hle"][0]["functions"] = [f"{a}={f}" for f, (a, _) in calls1.items()]
    m["hle"][0]["args"] = {"symbols": {c: addr[c] for c in CALLEES}}
    r2, j2 = solo(lb, d, "stripped.json", m)
    if not check(r2.returncode == 0 and j2 is not None, f"with no symbols, by address: runs (exit {r2.returncode})"
                 + ("" if r2.returncode == 0 else ": " + r2.stderr.decode()[-300:])):
        return
    calls2 = {h["handler"]: (h["address"], h["calls"]) for h in j2["hle"]}
    diff = [k for k in ("console", "retired", "state_hash") if j1.get(k) != j2.get(k)] + (["hle"] if calls1 != calls2 else [])
    check(not diff and j1.get("state_hash"), f"by address it is the same run: console, instructions, state hash and "
          f"every handler's calls{(' -- differ: ' + ', '.join(diff)) if diff else ''}")
    # The task's body named only as a callee, not as a function to replace:
    # the libraries' own ppTask would be the task. esp_wifi_init says so.
    m4 = json.loads(json.dumps(m))
    m4["hle"][0]["functions"] = [f for f in m4["hle"][0]["functions"] if not f.endswith("=ppTask")]
    r4, _ = solo(lb, d, "notask.json", m4)
    err = r4.stderr.decode(errors="replace")
    check(r4.returncode == 3 and "ppTask (0x" in err and "has no handler installed" in err,
          f"ppTask not replaced ends the run at esp_wifi_init, by name (exit {r4.returncode}): {err[-260:]!r}")
    # One callee left out: the run ends where the stub first needs it.
    del m["hle"][0]["args"]["symbols"]["esp_event_post"]
    r3, _ = solo(lb, d, "nocallee.json", m)
    err = r3.stderr.decode(errors="replace")
    check(r3.returncode == 3 and "no symbol 'esp_event_post'" in err and "args.symbols" in err,
          f"a callee with no address ends the run as a plugin error naming it (exit {r3.returncode}): {err[-260:]!r}")


def part_errors(lb, work):
    print("errors")
    d = os.path.join(work, "errors")
    m = absolute_machine()
    for p in m["peripherals"]:
        # The port's page back to the catch-all, as machines/esp32c3.json has it.
        if p["name"] == "wifi":
            p.update(name="io_wifi", plugin=m["peripherals"][1]["plugin"], model="io", args={"offset": "0x33000"})
            del p["irq"], p["net"]
    r, _ = solo(lb, d, "noport.json", m)
    err = r.stderr.decode(errors="replace")
    check(r.returncode == 3 and "esp_wifi_init" in err and "no wifi_port at 0x60033000" in err
          and "esp_wifi_port.lua" in err,
          f"without the port esp_wifi_init ends the run as a plugin error naming it (exit {r.returncode}): {err[-300:]!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="where to run (default: a temporary directory)")
    ap.add_argument("--only", help="refuse, openeth, slices, replay, snap, stripped, errors (pair always runs)")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    only = set(a.only.split(",")) if a.only else None
    need = [(FLASH, "firmware/build_esp32c3.sh wifi"), (ELF, "firmware/build_esp32c3.sh wifi"),
            (lo.FLASH, "firmware/build_esp32c3.sh openeth"), (ROM, "firmware/build_esp32c3.sh qemu"),
            (CLIENT, "firmware/build_io.sh an385netc")]
    gone = [f"{os.path.relpath(p, REPO)} ({how})" for p, how in need if not os.path.exists(p)]
    if gone:
        print("link_wifi_check: no image: " + "; ".join(gone))
        return 77
    work = os.path.abspath(a.work) if a.work else tempfile.mkdtemp(prefix="link-wifi-check-")
    os.makedirs(work, exist_ok=True)

    def want(part):
        return only is None or part in only
    first = part_pair(lb, work)
    if first is not None:
        if want("refuse"):
            part_refuse(first)
        if want("openeth"):
            part_openeth(lb, work, first)
        if want("slices"):
            part_slices(lb, work, first)
        if want("replay"):
            part_replay(lb, work, first)
        if want("snap"):
            part_snap(lb, work, first)
    if want("stripped"):
        part_stripped(lb, work)
    if want("errors"):
        part_errors(lb, work)
    if not a.work:
        shutil.rmtree(work, ignore_errors=True)
    if lc.failures:
        print(f"link-wifi: {len(lc.failures)} FAILED")
        return 1
    print("link-wifi: all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
