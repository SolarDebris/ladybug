#!/usr/bin/env python3
"""PLAN.md M29 CV-2: the bus controllers that no QEMU models, on real driver
stacks -- each app's console against its expected transcript, which says
what the devices gave back (pages and flash read back as written, the
sensor's sequence, an absent address NACKed), and its bus transactions as
hwtrace lines.

    bus_check.py --ladybug L [--only nrf52,esp32c3,esp32s3] [--record]

  nrf52    firmware/build_io.sh n52bus: nrfx 3.4's TWIM (interrupt-driven)
           and SPIM (blocking, chip select on a GPIO) on an nRF52840
           (tests/firmware/io/nrf52840-bus.json: plugins/lib/nrf.lua's twim,
           spim and gpio with busdev.lua's 24C32, sensor and W25Q32)
  esp32c3  firmware/build_esp32s3.sh bus: ESP-IDF v5.5's i2c_master and
  esp32s3  spi_master (CPU mode) on I2C0 and SPI2 (plugins/lib/esp_bus.lua),
           on machines/esp32c3.json / esp32s3.json with the two controllers
           added (the machine is written here, so it cannot drift from the
           fork's): Espressif's QEMU fork has neither on these chips

--record writes the expected transcripts (tests/firmware/io/expected/)
from this run instead of checking them. Exit 0 if all agree, 1 if not, 2
without the images.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
EXPECTED = os.path.join(HERE, "io", "expected")
LIB = os.path.join(ROOT, "plugins", "lib", "esp_bus.lua")

DEVICES_I2C = [
    {"type": "at24c", "addr": "0x50", "size": 4096},
    {"type": "sensor", "addr": "0x48", "width": 2, "seq": {"0x00": ["0x1900", "0x1910", "0x1a40"]}},
]
DEVICES_SPI = [{"type": "spinor", "cs": 0, "size": "4M", "jedec": "0xef4016"}]

# chip: (machine, I2C0 base, its source, SPI2 base, its source)
ESP = {
    "esp32c3": ("esp32c3.json", 0x60013000, 29, 0x60024000, 19),
    "esp32s3": ("esp32s3.json", 0x60013000, 42, 0x60024000, 21),
}

APPS = {
    "nrf52": dict(image=os.path.join(IMG, "io", "nrf52840-bus", "app.elf"), insns=5_000_000,
                  build="firmware/build_io.sh n52bus"),
    "esp32c3": dict(image=os.path.join(IMG, "esp32c3", "bus", "flash.bin"), insns=60_000_000,
                    build="firmware/build_esp32s3.sh bus"),
    "esp32s3": dict(image=os.path.join(IMG, "esp32s3", "bus", "flash.bin"), insns=150_000_000,
                    build="firmware/build_esp32s3.sh bus"),
}
MARK = "bus: done"

failed = 0


def check(ok, line):
    global failed
    print(("ok    " if ok else "FAIL  ") + line)
    if not ok:
        failed += 1


def split_io(periphs, base, size):
    """The catch-all `io` piece holding [base, base+size) cut around it."""
    out = []
    for p in periphs:
        b, s = int(p["base"], 16), int(p["size"], 16)
        if p["model"] == "io" and b <= base and base + size <= b + s:
            off = int(p.get("args", {}).get("offset", hex(b - 0x60000000)), 16)
            if base > b:
                q = json.loads(json.dumps(p))
                q["size"] = hex(base - b)
                out.append(q)
            if base + size < b + s:
                q = json.loads(json.dumps(p))
                q["name"] = p["name"] + "b"
                q["base"] = hex(base + size)
                q["size"] = hex(b + s - base - size)
                q.setdefault("args", {})["offset"] = hex(off + (base + size - b))
                out.append(q)
        else:
            out.append(p)
    return out


def esp_machine(chip, path):
    name, i2c_base, i2c_irq, spi_base, spi_irq = ESP[chip]
    src = os.path.join(ROOT, "machines", name)
    m = json.load(open(src))
    m["bios"] = os.path.normpath(os.path.join(ROOT, "machines", m["bios"]))
    for p in m["peripherals"]:
        if p.get("plugin", "").startswith("../"):
            p["plugin"] = os.path.normpath(os.path.join(ROOT, "machines", p["plugin"]))
    periphs = split_io(m["peripherals"], i2c_base, 0x1000)
    periphs = split_io(periphs, spi_base, 0x1000)
    periphs.append({"name": "i2c0", "plugin": LIB, "model": "i2c", "base": hex(i2c_base), "size": "0x1000",
                    "irq": i2c_irq, "args": {"log": True, "devices": DEVICES_I2C}})
    periphs.append({"name": "spi2", "plugin": LIB, "model": "spi", "base": hex(spi_base), "size": "0x1000",
                    "irq": spi_irq, "args": {"log": True, "devices": DEVICES_SPI}})
    m["peripherals"] = periphs
    m["name"] = chip + "-bus"
    m["description"] = f"bus_check.py: machines/{name} with I2C0 and SPI2 (plugins/lib/esp_bus.lua)"
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    return path


def hwtrace(stderr):
    out = []
    for line in stderr.splitlines():
        at = line.find("hwtrace ")
        if at >= 0:
            try:
                out.append(json.loads(line[at + 8:]))
            except ValueError:
                pass
    return out


def run_app(lb, app, tmp, record):
    a = APPS[app]
    if not os.path.exists(a["image"]):
        print(f"skip  {app}: no image ({a['build']})")
        return 2
    if app == "nrf52":
        machine = os.path.join(HERE, "io", "nrf52840-bus.json")
    else:
        machine = esp_machine(app, os.path.join(tmp, app + "-bus.json"))
    p = subprocess.run([lb, "emu", "--machine", machine, "--max-insns", str(a["insns"]),
                        "--end-output", "failed\r\n" if app != "nrf52" else "failed\r\n", a["image"]],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
    out = p.stdout.decode("latin-1")
    at = out.find(MARK)
    console = out[:out.find("\n", at) + 1] if at >= 0 else out
    exp = os.path.join(EXPECTED, f"{app}-bus.console")
    if record:
        os.makedirs(EXPECTED, exist_ok=True)
        with open(exp, "w", encoding="latin-1", newline="") as f:
            f.write(console)
        print(f"rec   {app}: {len(console)} bytes")
        return 0
    want = open(exp, encoding="latin-1", newline="").read()
    check(at >= 0 and console == want,
          f"{app}: the console is the expected one ({len(console)} bytes, '{MARK}' {'reached' if at >= 0 else 'not reached'})")
    check("0 failed" in console[at:], f"{app}: the app's own checks all pass")
    t = hwtrace(p.stderr.decode("latin-1"))
    i2c = [x for x in t if x.get("bus") == "i2c"]
    spi = [x for x in t if x.get("bus") == "spi"]
    check(len(i2c) > 0 and len(spi) > 0, f"{app}: {len(i2c)} I2C and {len(spi)} SPI transactions as hwtrace lines")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default="nrf52,esp32c3,esp32s3")
    ap.add_argument("--record", action="store_true")
    a = ap.parse_args(argv)
    lb = os.path.abspath(a.ladybug)
    skipped = 0
    with tempfile.TemporaryDirectory(prefix="lb-bus-") as tmp:
        for app in a.only.split(","):
            if run_app(lb, app, tmp, a.record) == 2:
                skipped += 1
    if failed:
        print(f"bus_check: {failed} failed")
        return 1
    if skipped:
        return 2
    print("bus_check: all agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
