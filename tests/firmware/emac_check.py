#!/usr/bin/env python3
"""PLAN.md M29 CV-2: the ESP32's EMAC (plugins/lib/esp32_emac.lua) under
ESP-IDF -- firmware/esp32/eth (firmware/build_esp32.sh eth: esp_eth on the
internal EMAC with a LAN87xx PHY, lwIP with 192.168.7.2) on
machines/esp32.json with the EMAC added at 0x3ff69000, its packet port on a
Unix socket to io/netpeer.py: the peer's ARP, three pings, a TCP echo on
port 7 with a clean close and a UDP pong on 7777, as M28 IO-1's lwIP boards
answer it; and the app's console (link up, the echo, the pong).

    emac_check.py --ladybug L [--keep DIR]

Espressif's QEMU fork has no EMAC on the ESP32 (its C3 and S3 have
OpenCores' ethoc, which ESP-IDF drives only as CONFIG_ETH_USE_OPENETH), so
the check is the peer's, not a QEMU trace. Exit 0 if it passes, 1 if not,
2 without the images.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "io"))
sys.path.insert(0, HERE)
import proc  # noqa: E402
IMAGE = os.path.join(ROOT, "firmware", "images", "esp32", "eth", "flash.bin")
ROM = os.path.join(ROOT, "firmware", "images", "esp32", "esp32-v3-rom.bin")

failed = 0


def check(ok, line):
    global failed
    print(("ok    " if ok else "FAIL  ") + line)
    if not ok:
        failed += 1


def machine(path, net):
    src = os.path.join(ROOT, "machines", "esp32.json")
    m = json.load(open(src))
    for k in ("bios", "bios_app"):
        if isinstance(m.get(k), str):
            m[k] = os.path.normpath(os.path.join(ROOT, "machines", m[k]))
    for p in m["peripherals"]:
        if p.get("plugin", "").startswith("../"):
            p["plugin"] = os.path.normpath(os.path.join(ROOT, "machines", p["plugin"]))
    for r in m.get("memory", []):
        for k in ("file", "image"):
            if isinstance(r.get(k), str) and r[k].startswith("../"):
                r[k] = os.path.normpath(os.path.join(ROOT, "machines", r[k]))
    m["peripherals"].append({"name": "emac", "plugin": os.path.join(ROOT, "plugins", "lib", "esp32_emac.lua"),
                             "model": "emac", "base": "0x3ff69000", "size": "0x2000", "irq": 38,
                             "args": {"phy_addr": 1}, "net": net})
    m["name"] = "esp32-emac"
    m["description"] = "emac_check.py: machines/esp32.json with the EMAC (plugins/lib/esp32_emac.lua)"
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep")
    ap.add_argument("--max-insns", type=int, default=2_000_000_000)
    a = ap.parse_args(argv)
    if not (os.path.exists(IMAGE) and os.path.exists(ROM)):
        return proc.skip("emac_check: no images (firmware/build_esp32.sh eth)")
    import io_check
    lb = os.path.abspath(a.ladybug)
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-emac-")
    os.makedirs(tmp, exist_ok=True)
    try:
        sock = "@lb-emac-%d" % os.getpid()
        m = machine(os.path.join(tmp, "esp32-emac.json"), {"socket": sock, "pcap": os.path.join(tmp, "emac.pcap")})
        r, out, err = io_check.with_peer([lb, "emu", "--machine", m, "--max-insns", str(a.max_insns), IMAGE],
                                         sock, timeout=240)
        with open(os.path.join(tmp, "stderr.txt"), "w") as f:
            f.write(err)
        check(io_check.peer_ok(r), "esp32 emac: the peer's exchanges: " + io_check.peer_line(r))
        console = out
        with open(os.path.join(tmp, "console.txt"), "w") as f:
            f.write(console)
        for want in ("eth: link up", "tcp: echoed 36 bytes, closed", "udp: pong"):
            check(want in console, f"esp32 emac: the console says \"{want}\"")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    if failed:
        print(f"emac_check: {failed} failed")
        return 1
    print("emac_check: passes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
