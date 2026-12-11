#!/usr/bin/env python3
"""The target's world (PLAN.md M28 W4): bus devices, recorded hardware,
networking and USB, each on real firmware built by firmware/build_io.sh.

  io_check.py --ladybug L [--only bus,hw,net,usb] [--keep DIR]

  bus   IO-2: AG-7's STM32G474 HAL board with the library's I2C1 and SPI1
        (tests/firmware/io/g474-bus.json) running io/stm32g474-bus/app.elf:
        the console line for line (a 24C32's boot counter, a page write
        read back, the NACK of an absent address, the sensor's register
        sequence, the SSD1306, the W25Q32's JEDEC ID, HELLO.TXT through the
        FAT image, a LittleFS formatted and mounted); the EEPROM and flash
        files written back, so a second run counts boot 2 on both; the
        display's PNG decoded to the frame the firmware drew; every bus
        transaction a hwtrace line; and scaffold's library rounds wiring
        stm32.i2c_v2 and stm32.spi_v2 for the image's I2C1 and SPI1
  hw    IO-4: recordings in each importer's format (OpenOCD, GDB, CSV,
        Saleae I2C and SPI exports, an ITM/DWT SWO capture of the console
        register), made from a run as a recorder would see it, imported and
        compared with `ladybug diff --ref hw:FILE`: the same recording
        agrees; a sensor byte the hardware read differently is a
        read-value divergence at i2c1+0x24; an extra poll of a status
        register is skipped (and a divergence with --strict); a missing
        write is a path divergence; a changed console byte a write-value
        divergence at lpuart1+0x28; I2C and SPI transactions compared at
        the bus level; the replay model answers I2C1 from a recording with
        the console unchanged, and a recording with other sensor values
        changes what the firmware prints
  net   IO-1 (when its images exist)
  usb   IO-3: ST's USB Device library CDC-ACM on an STM32F407's OTG_FS
        (stm32_otg.lua, tests/firmware/io/f407-usb.json) exported over
        USB/IP and enumerated by a user-mode client
        (python/ladybug/usbip.py: DEVLIST, IMPORT, vhci's port
        resets, GET_DESCRIPTOR at address 0, SET_ADDRESS, the device,
        configuration and string descriptors, SET_CONFIGURATION, a STALLed
        request) with the class traffic (line coding, control line state,
        three echoes through the bulk endpoints, an unlinked IN); emu
        --json's usb; the session recorded as a fuzz seed and replayed
        through "usb": {"fuzz": true}; fuzzing from it finds the planted
        overflow in SEND_ENCAPSULATED_COMMAND's handler, the same exec on
        two runs with one seed, and the crash replays; scaffold wires
        stm32.otg_fs; the same model under TinyUSB's dcd_dwc2 (the cross-
        check: QEMU has no USB device controller); the nRF52840's USBD
        (nrf_usbd.lua) under TinyUSB's dcd_nrf5x; MCP usb; a socket in use
        is refused

Exit 0 all passed, 1 a check failed, 2 skipped (an image is missing:
firmware/build_io.sh; or mkfs.fat for none -- the image is prebuilt).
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
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "python"))
from ladybug import hwtrace  # noqa: E402
import proc  # noqa: E402

IMG = os.path.join(ROOT, "firmware", "images", "io")
BUS_APP = os.path.join(IMG, "stm32g474-bus", "app.elf")
BUS_FLASH = os.path.join(IMG, "stm32g474-bus", "flash.img")
BUS_MACHINE = os.path.join(HERE, "io", "g474-bus.json")
G474_SVD = os.path.join(ROOT, "firmware", "images", "agent-trial", "stm32g474", "STM32G474xx.svd")

BUS_EXPECTED = """
io-bus: STM32G474 I2C1 + SPI1
eeprom[0..15]: ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
eeprom boots {n}
eeprom page ok
i2c 0x51 absent
tmp102 25.00 C
tmp102 25.06 C
tmp102 26.25 C
tmp102 config: 60 a0
ssd1306 drawn
jedec: ef 40 16
fat: FAT12   , 512-byte sectors, 4 per cluster, label LADYBUG
fat: HELLO.TXT (36 bytes): hello from a FAT image on SPI flash
{lfs}lfs boot_count {n}
io-bus done
"""

results: list[tuple[bool, str]] = []


def typed(name: str, kind: int, data: bytes) -> bytes:
    """A typed fuzz input of one record (src/fuzz/streams.zig; PLAN.md M33
    FT-5): kind 4 a network port's frames, 5 a USB port's transfers."""
    return b"LBS1" + bytes([len(name)]) + name.encode() + bytes([kind]) + struct.pack("<H", len(data)) + data


def typed_record(data: bytes, name: str) -> tuple[int | None, bytes]:
    """The kind and data of a typed input's first record `name`."""
    at = 4
    while data.startswith(b"LBS1") and at < len(data):
        nl = data[at]
        if at + 1 + nl + 3 > len(data):
            break
        kind = data[at + 1 + nl]
        n = struct.unpack("<H", data[at + 2 + nl:at + 4 + nl])[0]
        body = data[at + 4 + nl:at + 4 + nl + n]
        if data[at + 1:at + 1 + nl] == name.encode():
            return kind, body
        at += 4 + nl + len(body)
    return None, b""


PY_GOTO = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
import ladybug
machine, image, crash, plugins, limit = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
data = open(crash, "rb").read()
def open_():
    return ladybug.Machine(machine, image, plugin_dirs=[plugins], stop_on_fault=True, input=data)
def end(m):
    st = m.run(limit)
    return [m.retired, m.pc, st.text]
m = open_()
whole = end(m)
m.close()
out = {"whole": whole, "goto": [], "seek": []}
for frac in (0.3, 0.5, 0.7, 0.9):
    k = int(whole[0] * frac)
    m = open_()
    m.step(k)
    m.snapshot("s")
    first = end(m)
    m.goto("s")
    out["goto"].append([k, first, end(m)])
    m.close()
    m = open_()
    m.timeline_enable(max(1, whole[0] // 7))
    first = end(m)
    m.seek(k)
    out["seek"].append([k, first, end(m)])
    m.close()
print(json.dumps(out))
"""


def restored_alike(lb, d, machine, image, crash, start, what, limit):
    """A named port's place in its record is a snapshot's (PLAN.md M33 FT-5
    proofreading): the crash input replayed whole, and from snapshots taken
    along the way -- `emu --restore`, the library's goto, a timeline's seek
    -- must stop at the same instruction."""
    import re

    def insns(extra, out=None):
        r = run([lb, "emu", "--machine", machine, "--input", crash, "--stop-on-fault", "--max-insns", str(limit),
                 "--json"] + extra, 300)
        try:
            j = json.loads(r.stdout)
        except ValueError:
            return None
        return (j.get("retired"), (j.get("stop") or {}).get("text"))

    whole = insns(["--start", start, image])
    emu = []
    if whole and whole[0]:
        for frac in (0.3, 0.6, 0.9):
            k = int(whole[0] * frac)
            snap = os.path.join(d, f"at-{k}.snap")
            run([lb, "emu", "--machine", machine, "--input", crash, "--start", start, "--snapshot-at", f"insn={k}",
                 "--snapshot-out", snap, image], 300)
            got = insns(["--restore", snap])
            emu.append((k, got))
    ok_emu = bool(emu) and all(g is not None and g[1] == whole[1] for _, g in emu) and len({g[0] for _, g in emu if g}) == 1
    script = os.path.join(d, "goto.py")
    open(script, "w").write(PY_GOTO)
    env = dict(os.environ, LADYBUG_LIB=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(lb))), "lib", "libladybug.so"))
    r = run([os.environ.get("LADYBUG_PYTHON") or sys.executable, script, os.path.join(ROOT, "python"), machine, image, crash,
             os.path.join(ROOT, "plugins"), str(limit)], 600, env=env)
    try:
        j = json.loads(r.stdout)
    except ValueError:
        j = {"error": (r.stdout + r.stderr)[-300:]}
    ok_py = all(len(j.get(k, [])) == 4 and all(a == b == j["whole"] for _, a, b in j[k]) for k in ("goto", "seek"))
    check(ok_emu and ok_py and "error" not in j,
          f"{what}: typed, the crash replayed from snapshots stops where the whole run does ({whole}): emu --restore "
          f"from insn {[k for k, _ in emu]} -> {[g for _, g in emu]}; the library's whole run {j.get('whole')}, after goto "
          f"{[b for _, _, b in j.get('goto', [])]}, after a timeline seek {[b for _, _, b in j.get('seek', [])]}"
          + (f" -- {j['error']}" if "error" in j else ""))


def stream_refusals(lb, d, what, machine_of, image, start, seed, record_kind, name):
    """A named port and what it is not given (PLAN.md M33 FT-5 proofreading):
    a plain seed, or the name as another kind's record, has no record for
    it and `fuzz` says so; two ports on one name are refused."""
    m = machine_of(os.path.join(d, "norec"), name)
    lines = []
    for tag, data in (("plain", seed), ("kind", typed(name, 1, seed))):
        sd = os.path.join(d, "norec", f"seeds-{tag}")
        os.makedirs(sd, exist_ok=True)
        open(os.path.join(sd, "seed.bin"), "wb").write(data)
        r = run([lb, "fuzz", "--machine", m, "--corpus", sd, "--out", os.path.join(d, "norec", f"out-{tag}"), "--start", start,
                 "--iters", "30", "--max-insns", "200000", "--seed", "1", image], 300)
        lines.append((r.returncode, f'no seed holds a {record_kind} record "{name}"' in r.stderr and "execs" not in r.stdout))
    check(all(rc == 3 and said for rc, said in lines),
          f"{what}: a port on \"{name}\" and seeds without that record (a plain seed; the name as replies): fuzz says "
          f"which record is missing and exits 3 {lines}")


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def run(cmd, timeout=600, **kw):
    return proc.run(cmd, timeout, text=True, errors="replace", **kw)


def machine_in(d: str, src: str = BUS_MACHINE, edit=None) -> str:
    """A copy of a test machine in `d`, its plugin paths made absolute."""
    m = json.load(open(src))
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(os.path.dirname(src), p["plugin"]))
    if edit:
        edit(m)
    path = os.path.join(d, "machine.json")
    json.dump(m, open(path, "w"), indent=1)
    return path


def console_lines(text: str) -> list[str]:
    return [l.rstrip() for l in text.replace("\r\n", "\n").split("\n") if l.strip()]


def png_pixels(path: str):
    d = open(path, "rb").read()
    if d[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos, idat, w, h = 8, b"", 0, 0
    while pos < len(d):
        n, = struct.unpack(">I", d[pos:pos + 4])
        kind, body = d[pos + 4:pos + 8], d[pos + 8:pos + 8 + n]
        if struct.unpack(">I", d[pos + 8 + n:pos + 12 + n])[0] != zlib.crc32(kind + body) & 0xffffffff:
            return None
        if kind == b"IHDR":
            w, h = struct.unpack(">II", body[:8])
        elif kind == b"IDAT":
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = 1 + (w + 7) // 8
    return [[raw[y * stride + 1 + x // 8] >> (7 - x % 8) & 1 for x in range(w)] for y in range(h)]


def expected_frame():
    """What main.c's display() draws, upright (0xa1/0xc8)."""
    fb = [[0] * 128 for _ in range(8)]
    for x in range(128):
        fb[0][x] |= 0x01
        fb[7][x] |= 0x80
    for p in range(8):
        fb[p][0] = 0xff
        fb[p][127] = 0xff
    for x in range(64):
        fb[x // 8][32 + x] |= 1 << (x % 8)
    for x in range(8):
        fb[1][8 + x] = 0xaa if x & 1 else 0x55
    return [[fb[y // 8][x] >> (y % 8) & 1 for x in range(128)] for y in range(64)]


# -- IO-2 ----------------------------------------------------------------------------------


def t_bus(lb, tmp):
    d = os.path.join(tmp, "bus")
    os.makedirs(d, exist_ok=True)
    shutil.copy(BUS_FLASH, os.path.join(d, "flash.img"))
    m = machine_in(d)
    outs = []
    for n in (1, 2):
        r = run([lb, "emu", "-M", m, BUS_APP, "--max-insns", "30000000", "--end-output", "io-bus done"], 300)
        outs.append(r)
        want = BUS_EXPECTED.format(n=n, lfs="lfs: no filesystem (-84), formatting\n" if n == 1 else "")
        got = console_lines(r.stdout)
        ok = got == console_lines(want)
        check(ok, f"bus run {n}: the console line for line ({len(got)} lines; exit {r.returncode})"
              + ("" if ok else f" -- got {got!r}"))
    ee = open(os.path.join(d, "eeprom.bin"), "rb").read() if os.path.exists(os.path.join(d, "eeprom.bin")) else b""
    check(len(ee) == 4096 and ee[0x10:0x14] == struct.pack("<I", 2) and ee[0x40:0x60] == bytes(range(0xa0, 0xc0)),
          f"bus: eeprom.bin written back: 4096 bytes, boot counter {ee[0x10:0x14].hex()}, the page at 0x40")
    fl = open(os.path.join(d, "flash.img"), "rb").read()
    check(len(fl) == 4 << 20 and fl[0x100000:0x100004] != b"\xff\xff\xff\xff" and fl[510:512] == b"\x55\xaa",
          "bus: flash.img written back: the FAT volume kept, LittleFS's blocks at 1 MiB")
    px = png_pixels(os.path.join(d, "oled.png")) if os.path.exists(os.path.join(d, "oled.png")) else None
    want = expected_frame()
    diff = None if px is None else sum(a != b for ra, rb in zip(px, want) for a, b in zip(ra, rb))
    check(px is not None and len(px) == 64 and diff == 0,
          f"bus: oled.png is the frame drawn (128x64, {diff} pixels differ)")
    lines = hwtrace.ladybug_bus_lines(outs[0].stderr)
    i2c = [x for x in lines if x["bus"] == "i2c"]
    spi = [x for x in lines if x["bus"] == "spi"]
    first = i2c[0] if i2c else {}
    check(len(i2c) >= 25 and first.get("addr7") == 0x50 and first.get("op") == "w" and first.get("data") == [0, 0]
          and any(x.get("nack") for x in i2c) is False and len(spi) >= 50 and spi[0]["mosi"][:1] == [0x9f]
          and spi[0]["miso"][1:4] == [0xef, 0x40, 0x16],
          f"bus: {len(i2c)} I2C and {len(spi)} SPI transactions logged (first I2C {first}, first SPI "
          f"{spi[0] if spi else None})")
    # Scaffold's rounds put the library's controllers on I2C1 and SPI1.
    if os.path.exists(G474_SVD):
        added = []
        machine = None
        for k in range(4):
            out = os.path.join(d, f"s{k}")
            args = [lb, "scaffold", BUS_APP, "--svd", G474_SVD, "--out", out, "--force", "--json"]
            if machine:
                rep = os.path.join(d, f"s{k - 1}", "report.json")
                run([lb, "emu", "-M", machine, "--max-insns", "3000000", "--mmio-report", rep, "--svd", G474_SVD, BUS_APP])
                args += ["--machine", machine, "--report", rep]
            r = run(args)
            try:
                j = json.loads(r.stdout)
            except ValueError:
                break
            added += [p.get("library") for p in j.get("plugins", []) if p.get("library")]
            machine = os.path.join(out, "machine.json")
        check("stm32.i2c_v2" in added and "stm32.spi_v2" in added,
              f"bus: scaffold's library rounds wire {sorted(set(a for a in added if 'i2c' in a or 'spi' in a))}")


# -- IO-4 ----------------------------------------------------------------------------------


def recorded(lb, d, ranges, name):
    """A run's device accesses, as a recorder on the hardware would have
    them (the reference's stand-in: ladybug never drives hardware)."""
    shutil.copy(BUS_FLASH, os.path.join(d, "flash.img"))
    for f in ("eeprom.bin", "oled.png"):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    m = machine_in(d)
    log = os.path.join(d, name)
    cmd = [lb, "emu", "-M", m, BUS_APP, "--max-insns", "30000000", "--end-output", "io-bus done", "--mmio-log", log]
    for r in ranges:
        cmd += ["--mmio-log-range", r]
    r = run(cmd, 300)
    _, recs = hwtrace.load(log)
    return m, recs, r


def to_openocd(recs):
    out = ["Open On-Chip Debugger 0.12.0", "> halt"]
    for r in recs:
        if r["op"] == "r":
            out += [f"> mdw 0x{r['addr']:08x}", f"0x{r['addr']:08x}: {r['value']:08x} "]
        else:
            out += [f"> mww 0x{r['addr']:08x} 0x{r['value']:x}"]
    return "\n".join(out) + "\n"


def to_gdb(recs):
    out = []
    for r in recs:
        if r["op"] == "r":
            out += [f"(gdb) x/1xw 0x{r['addr']:x}", f"0x{r['addr']:x}:\t0x{r['value']:08x}"]
        else:
            out += [f"(gdb) set {{unsigned int}}0x{r['addr']:x} = 0x{r['value']:x}"]
    return "\n".join(out) + "\n"


def to_csv(recs):
    return "time,rw,address,data,width\n" + "".join(
        f"{i * 1e-6:.6f},{'R' if r['op'] == 'r' else 'W'},0x{r['addr']:08x},0x{r['value']:x},{r['size']}\n"
        for i, r in enumerate(recs))


def to_saleae_i2c(txns):
    rows = ['name,type,start_time,duration,"ack","address","read","data"']
    t = 0.0
    for x in txns:
        rows.append(f'"I2C [1]","start",{t:.9f},2e-07,,,,')
        rows.append(f'"I2C [1]","address",{t:.9f},9e-05,{"false" if x.get("nack") else "true"},'
                    f'0x{x["addr7"]:02X},{"true" if x["op"] == "r" else "false"},')
        for b in x["data"]:
            rows.append(f'"I2C [1]","data",{t:.9f},9e-05,true,,,0x{b:02X}')
        rows.append(f'"I2C [1]","stop",{t:.9f},2e-07,,,,')
        t += 0.001
    return "\n".join(rows) + "\n"


def to_saleae_spi(txns):
    rows = ['name,type,start_time,duration,"mosi","miso"']
    for x in txns:
        rows.append('"SPI [1]","enable",0,0,,')
        for a, b in zip(x["mosi"], x["miso"]):
            rows.append(f'"SPI [1]","result",0,8e-07,0x{a:02X},0x{b:02X}')
        rows.append('"SPI [1]","disable",0,0,,')
    return "\n".join(rows) + "\n"


def to_itm(writes):
    """An SWO capture: sync, then per write a PC value packet and a data
    value packet of DWT comparator 0 (4 bytes, write), with local
    timestamps and an instrumentation packet on port 0 between."""
    b = bytearray(b"\x00\x00\x00\x00\x00\x80")
    for k, r in enumerate(writes):
        b += bytes([(8 << 3) | 4 | 3]) + struct.pack("<I", r.get("pc", 0))
        b += bytes([(17 << 3) | 4 | 3]) + struct.pack("<I", r["value"])
        b += b"\x30" if k % 2 else bytes([0xC0, 0x85, 0x01])  # format 2, and format 1 with continuation
        if k % 7 == 0:
            b += b"\x01" + bytes([r["value"] & 0xff])
    return bytes(b)


def hw_import(lb, d, fmt, text_or_bytes, name, extra=()):
    src = os.path.join(d, name)
    with open(src, "wb" if isinstance(text_or_bytes, bytes) else "w") as f:
        f.write(text_or_bytes)
    out = src + ".jsonl"
    r = run([lb, "hwtrace", "import", "--from", fmt, src, "-o", out, "--device", "STM32G474RE"] + list(extra))
    return out, r


def fresh(d):
    """The board's host files as the recording's run began."""
    shutil.copy(BUS_FLASH, os.path.join(d, "flash.img"))
    for f in ("eeprom.bin", "oled.png"):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))


def hw_diff(lb, m, ref, extra=()):
    fresh(os.path.dirname(m))
    r = run([lb, "diff", "-M", m, BUS_APP, "--ref", "hw:" + ref, "--max-insns", "30000000",
             "--emu-args", "--end-output 'io-bus done'"] + list(extra), 600)
    try:
        return json.loads(r.stdout), r
    except ValueError:
        return {"_bad": r.stdout[-300:], "_err": r.stderr[-300:]}, r


def t_hw(lb, tmp):
    d = os.path.join(tmp, "hw")
    os.makedirs(d, exist_ok=True)
    m, recs, r0 = recorded(lb, d, ["0x40005400+0x400"], "i2c1.jsonl")
    i2c_txns = [x for x in hwtrace.ladybug_bus_lines(r0.stderr) if x["bus"] == "i2c"]
    spi_txns = [x for x in hwtrace.ladybug_bus_lines(r0.stderr) if x["bus"] == "spi"]
    # Importers: each format back to the same records.
    for fmt, data in (("openocd", to_openocd(recs)), ("gdb", to_gdb(recs)), ("csv", to_csv(recs))):
        out, r = hw_import(lb, d, fmt, data, f"rec.{fmt}")
        ok = r.returncode == 0 and os.path.exists(out)
        got = hwtrace.load(out)[1] if ok else []
        same = [(x["op"], x["addr"], x["value"]) for x in got] == [(x["op"], x["addr"], x["value"]) for x in recs]
        check(ok and same, f"hw: import --from {fmt}: {len(got)} records, the run's {len(recs)} accesses in order")
    out, r = hw_import(lb, d, "saleae-i2c", to_saleae_i2c(i2c_txns), "i2c.csv")
    got = hwtrace.load(out)[1] if r.returncode == 0 else []
    check([(x["op"], x["addr7"], x["data"]) for x in got] == [(x["op"], x["addr7"], x["data"]) for x in i2c_txns],
          f"hw: import --from saleae-i2c: {len(got)} transactions")
    out_spi, r = hw_import(lb, d, "saleae-spi", to_saleae_spi(spi_txns), "spi.csv")
    got = hwtrace.load(out_spi)[1] if r.returncode == 0 else []
    check([(x["mosi"], x["miso"]) for x in got] == [(x["mosi"], x["miso"]) for x in spi_txns],
          f"hw: import --from saleae-spi: {len(got)} transactions")
    rinfo = run([lb, "hwtrace", "info", os.path.join(d, "rec.openocd.jsonl"), "--json"])
    try:
        inf = json.loads(rinfo.stdout)
    except ValueError:
        inf = {}
    check(inf.get("schema") == hwtrace.INFO_SCHEMA and inf.get("windows") == ["0x40005400"],
          f"hw: hwtrace info: {inf.get('accesses')} accesses, {inf.get('registers')} registers, windows {inf.get('windows')}")

    ref = os.path.join(d, "rec.openocd.jsonl")
    j, r = hw_diff(lb, m, ref)
    acc = j.get("accesses") or {}
    check(r.returncode == 0 and j.get("schema") == hwtrace.DIFF_SCHEMA and not j.get("diverged")
          and acc.get("matched") == acc.get("events", {}).get("reference"),
          f"hw: diff --ref hw: the same recording agrees ({acc.get('matched')} events matched, exit {r.returncode})")

    def edited(name, fn):
        h, rr = hwtrace.load(ref)
        rr = fn([dict(x) for x in rr])
        p = os.path.join(d, name)
        with open(p, "w") as f:
            hwtrace.dump(h, rr, f)
        return p

    def change_sensor(rr):
        # The sensor's first byte (0x19 of 0x1900) as the hardware read it: 0x1a.
        for x in rr:
            if x["op"] == "r" and x["addr"] == 0x40005424 and x["value"] == 0x19:
                x["value"] = 0x1a
                break
        return rr
    j, r = hw_diff(lb, m, edited("sensor.jsonl", change_sensor))
    fd = (j.get("accesses") or {}).get("first_divergence") or {}
    check(r.returncode == 1 and fd.get("kind") == "read-value" and (fd.get("reference") or {}).get("register") == "i2c1+0x24"
          and fd["reference"]["value"] == "0x1a" and fd["ladybug"]["value"] == "0x19",
          f"hw: a sensor byte read differently: {fd.get('kind')} at {(fd.get('reference') or {}).get('register')} "
          f"(hardware {(fd.get('reference') or {}).get('value')}, ladybug {(fd.get('ladybug') or {}).get('value')})")

    def extra_poll(rr):
        # The hardware polled ISR once more before TXIS: an ISR read without it.
        for k, x in enumerate(rr):
            if x["op"] == "r" and x["addr"] == 0x40005418 and x["value"] & 2:
                rr.insert(k, dict(x, value=x["value"] & ~2))
                break
        return rr
    poll = edited("poll.jsonl", extra_poll)
    j, r = hw_diff(lb, m, poll)
    j2, r2 = hw_diff(lb, m, poll, ["--strict"])
    check(r.returncode == 0 and (j.get("accesses") or {}).get("polls_skipped") == 1 and r2.returncode == 1
          and ((j2.get("accesses") or {}).get("first_divergence") or {}).get("kind") == "read-value",
          f"hw: an extra poll is skipped ({(j.get('accesses') or {}).get('polls_skipped')} skipped, exit {r.returncode}); "
          f"--strict: {((j2.get('accesses') or {}).get('first_divergence') or {}).get('kind')}")

    def drop_write(rr):
        ws = [k for k, x in enumerate(rr) if x["op"] == "w" and x["addr"] == 0x40005404]
        del rr[ws[3]]
        return rr
    j, r = hw_diff(lb, m, edited("path.jsonl", drop_write))
    fd = (j.get("accesses") or {}).get("first_divergence") or {}
    check(r.returncode == 1 and fd.get("kind") == "path" and len(fd.get("context", [])) > 0,
          f"hw: a write the hardware never saw: {fd.get('kind')} after {fd.get('index')} events "
          f"(ladybug {(fd.get('ladybug') or {}).get('register')})")

    # Bus level: the I2C recording against ladybug's controller log.
    i2c_csv = os.path.join(d, "i2c.csv.jsonl")
    j, r = hw_diff(lb, m, i2c_csv)
    bus = j.get("bus") or {}
    h, rr = hwtrace.load(i2c_csv)
    for x in rr:
        if x["addr7"] == 0x48 and x["op"] == "r":
            x["data"][0] ^= 1
            break
    p = os.path.join(d, "i2c-bad.jsonl")
    with open(p, "w") as f:
        hwtrace.dump(h, rr, f)
    jb, rb = hw_diff(lb, m, p)
    fdb = (jb.get("bus") or {}).get("first_divergence") or {}
    check(r.returncode == 0 and bus.get("matched") == len(i2c_txns) and rb.returncode == 1
          and (fdb.get("reference") or {}).get("addr7") == 0x48,
          f"hw: I2C at the bus level: {bus.get('matched')} of {len(i2c_txns)} transactions agree; a sensor byte "
          f"changed diverges at transaction {fdb.get('index')}")
    j, r = hw_diff(lb, m, out_spi)
    check(r.returncode == 0 and (j.get("bus") or {}).get("matched") == len(spi_txns),
          f"hw: SPI at the bus level: {(j.get('bus') or {}).get('matched')} of {len(spi_txns)} transactions agree")

    # ITM: DWT comparator 0 on LPUART1's TDR -- the console, as SWO sees it.
    _, urecs, _ = recorded(lb, d, ["0x40008028+4"], "tdr.jsonl")
    writes = [x for x in urecs if x["op"] == "w"]
    itm, r = hw_import(lb, d, "itm", to_itm(writes), "swo.bin", ["--dwt", "0=0x40008028"])
    got = hwtrace.load(itm)[1] if r.returncode == 0 else []
    text = bytes(x["value"] & 0xff for x in got).decode(errors="replace")
    check(len(got) == len(writes) and "io-bus done" in text and all("pc" in x for x in got),
          f"hw: import --from itm: {len(got)} TDR writes from DWT data-value packets (the console, {len(text)} chars)")
    j, r = hw_diff(lb, m, itm)
    h, rr = hwtrace.load(itm)
    rr[5]["value"] ^= 0x20
    p = os.path.join(d, "itm-bad.jsonl")
    with open(p, "w") as f:
        hwtrace.dump(h, rr, f)
    jb, rb = hw_diff(lb, m, p)
    fdb = (jb.get("accesses") or {}).get("first_divergence") or {}
    check(r.returncode == 0 and j.get("scope") == "addresses" and rb.returncode == 1 and fdb.get("kind") == "write-value"
          and (fdb.get("reference") or {}).get("register") == "lpuart1+0x28" and fdb.get("index") == 5,
          f"hw: the ITM recording agrees (exit {r.returncode}); a console byte changed: {fdb.get('kind')} at "
          f"{(fdb.get('reference') or {}).get('register')}, event {fdb.get('index')}")

    # Replay: I2C1 answered from the recording.
    def replay_edit(path):
        def ed(mm):
            for p in mm["peripherals"]:
                if p["name"] == "i2c1":
                    p.clear()
                    p.update({"name": "i2c1", "plugin": os.path.join(ROOT, "plugins", "lib", "replay.lua"),
                              "model": "replay", "base": "0x40005400", "size": "0x400", "files": {"trace": path}})
        return ed
    rd = os.path.join(d, "replay")
    os.makedirs(rd, exist_ok=True)
    shutil.copy(BUS_FLASH, os.path.join(rd, "flash.img"))
    rm = machine_in(rd, edit=replay_edit(ref))
    r = run([lb, "emu", "-M", rm, BUS_APP, "--max-insns", "30000000", "--end-output", "io-bus done"], 300)
    check(console_lines(r.stdout) == console_lines(r0.stdout) and "write" not in r.stderr,
          f"hw: replay.lua answers I2C1 from the recording: the console unchanged ({len(console_lines(r.stdout))} lines), "
          "no write left the recording")

    def hot(rr):
        # The hardware's sensor said 0x1b40 (27.25 C) on the second read.
        n = 0
        for k, x in enumerate(rr):
            if x["op"] == "r" and x["addr"] == 0x40005424 and x["value"] == 0x19:
                n += 1
                if n == 2:
                    x["value"] = 0x1b
                    rr[k + [i for i in range(1, 8) if rr[k + i]["addr"] == 0x40005424][0]]["value"] = 0x40
                    break
        return rr
    shutil.copy(BUS_FLASH, os.path.join(rd, "flash.img"))
    rm = machine_in(rd, edit=replay_edit(edited("hot.jsonl", hot)))
    r = run([lb, "emu", "-M", rm, BUS_APP, "--max-insns", "30000000", "--end-output", "io-bus done"], 300)
    check("tmp102 27.25 C" in r.stdout and "tmp102 25.00 C" in r.stdout,
          f"hw: a recording with another sensor value: the firmware prints it "
          f"({[l for l in console_lines(r.stdout) if l.startswith('tmp102 2')]})")


# -- IO-1 ----------------------------------------------------------------------------------

NET_AN385 = os.path.join(IMG, "an385-net", "app.elf")
NET_MACHINE = os.path.join(HERE, "io", "an385-net.json")
NET_F407 = os.path.join(IMG, "stm32f407-net", "app.elf")
NET_F407_MACHINE = os.path.join(HERE, "io", "f407-net.json")
sys.path.insert(0, os.path.join(HERE, "io"))


def net_machine(d, net, src=NET_MACHINE, name="eth"):
    def ed(m):
        for p in m["peripherals"]:
            if p["name"] == name:
                p["net"] = net
    return machine_in(d, src, ed)


def with_peer(cmd, sock, timeout=120):
    """Run `cmd` (which connects to `sock`) against netpeer; the peer's
    result and the process's output."""
    import threading
    import netpeer
    out = {}
    th = threading.Thread(target=lambda: out.update(netpeer.run(sock, timeout)))
    th.start()
    import time
    time.sleep(0.3)
    p = subprocess.Popen(proc.timed(cmd, timeout + 30), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, errors="replace")
    th.join()
    time.sleep(0.3)
    p.kill()
    o, e = p.communicate()
    return out, o, e


def peer_ok(r):
    return (r.get("connected") and r.get("arp") == "52:54:00:12:34:56" and r.get("pings") == 3
            and r.get("ping_payload_ok") and r.get("tcp_handshake") and r.get("tcp_echo_ok")
            and r.get("tcp_closed") and r.get("udp_pong"))


def peer_line(r):
    return (f"ARP {r.get('arp')}, {r.get('pings')}/3 pings, TCP echo {r.get('tcp_echo_ok')}, close "
            f"{r.get('tcp_closed')}, UDP pong {r.get('udp_pong')}, frames {r.get('frames')}"
            + (f" -- {r.get('error')}" if r.get("error") else ""))


def t_net(lb, tmp):
    import netframes
    d = os.path.join(tmp, "net")
    os.makedirs(d, exist_ok=True)
    sock = f"@lbio-{os.getpid()}"
    # The scripted peer against ladybug: ARP, ping, TCP echo, UDP.
    m = net_machine(d, {"socket": sock, "pcap": os.path.join(d, "peer.pcap")})
    r, o, e = with_peer([lb, "emu", "-M", m, NET_AN385, "--max-insns", "4000000000"], sock)
    check(peer_ok(r) and "tcp: echoed 36 bytes" in o,
          f"net (an385, LAN9118): the peer over a socket: {peer_line(r)}")
    frames = netframes.read_pcap(open(os.path.join(d, "peer.pcap"), "rb").read()) \
        if os.path.exists(os.path.join(d, "peer.pcap")) else []
    check(len(frames) == r.get("frames", {}).get("in", -1) + r.get("frames", {}).get("out", -1),
          f"net: the pcap has every frame both ways ({len(frames)})")
    # The STM32F407 on ST's HAL ETH: the MAC from the I2C EEPROM, the DMA.
    if os.path.exists(NET_F407):
        fd = os.path.join(d, "f407")
        os.makedirs(fd, exist_ok=True)
        ee = bytearray(b"\xff" * 256)
        ee[0xfa:0x100] = bytes.fromhex("525400123456")
        open(os.path.join(fd, "eeprom.bin"), "wb").write(ee)
        mf = net_machine(fd, {"socket": sock}, NET_F407_MACHINE)
        rf, of, _ = with_peer([lb, "emu", "-M", mf, NET_F407, "--max-insns", "4000000000"], sock)
        check(peer_ok(rf) and "eeprom: mac 52:54:00:12:34:56" in of and "phy 0007c131, link up" in of,
              f"net (STM32F407, HAL ETH): the MAC from the I2C1 EEPROM, the peer: {peer_line(rf)}")
        # Packet fuzzing through the DMA descriptors too.
        ff = os.path.join(fd, "fuzz")
        os.makedirs(os.path.join(ff, "seeds"), exist_ok=True)
        open(os.path.join(ff, "seeds", "udp.bin"), "wb").write(netframes.seed())
        shutil.copy(os.path.join(fd, "eeprom.bin"), ff)
        mz = net_machine(ff, {"fuzz": True}, NET_F407_MACHINE)
        rz = run([lb, "fuzz", "--machine", mz, "--corpus", os.path.join(ff, "seeds"), "--out", os.path.join(ff, "out"),
                  "--start", "pc=net_idle", "--iters", "20000", "--max-insns", "400000", "--seed", "1",
                  "--stop-on-crash", NET_F407], 600)
        import re
        mz2 = re.search(r"first crash: exec (\d+)[^\n]*", rz.stdout + rz.stderr)
        check(mz2 is not None, f"net (STM32F407): packet fuzzing finds the overflow: "
              f"{mz2.group(0) if mz2 else (rz.stdout + rz.stderr)[-200:]}")
    else:
        check(False, f"net: {os.path.relpath(NET_F407, ROOT)} missing (firmware/build_io.sh f407net)")
    # The same firmware and peer on QEMU's mps2-an385.
    if shutil.which("qemu-system-arm"):
        qc = os.path.join(d, "qemu.console")
        r, _, e = with_peer(["qemu-system-arm", "-M", "mps2-an385", "-display", "none", "-monitor", "none",
                             "-kernel", NET_AN385, "-serial", "file:" + qc, "-netdev",
                             f"stream,id=n0,server=off,addr.type=unix,addr.path={sock[1:]},addr.abstract=on",
                             "-net", "nic,netdev=n0,model=lan9118"], sock)
        qtext = open(qc).read() if os.path.exists(qc) else ""
        check(peer_ok(r) and console_lines(qtext)[:3] == console_lines(o)[:3],
              f"net: QEMU's mps2-an385 with the same peer: {peer_line(r)}; the first three console lines "
              f"{'the same' if console_lines(qtext)[:3] == console_lines(o)[:3] else 'differ'}")
    else:
        check(False, "net: qemu-system-arm is not installed")

    # A pcap replayed, deterministically: ARP, two pings, a UDP ping.
    who = netframes.eth(b"\xff" * 6, 0x0806, netframes.arp(1, b"\0" * 6, netframes.GUEST_IP))
    pin = netframes.pcap([who, netframes.icmp_echo(1, b"A" * 24), netframes.icmp_echo(2, b"B" * 24),
                          netframes.udp_frame(b"\x00\x00")])
    open(os.path.join(d, "in.pcap"), "wb").write(pin)
    outs = []
    for k in (1, 2):
        m = net_machine(d, {"pcap_in": "in.pcap", "gap": 200000, "pcap": f"out{k}.pcap"})
        rr = run([lb, "emu", "-M", m, NET_AN385, "--max-insns", "6000000", "--json"], 300)
        outs.append((rr, open(os.path.join(d, f"out{k}.pcap"), "rb").read()))
    rr, p1 = outs[0]
    fr = netframes.read_pcap(p1)
    sent = [f for f in fr if f[6:12] == netframes.GUEST_MAC]
    kinds = []
    for f in sent:
        if f[12:14] == b"\x08\x06":
            kinds.append("arp-reply" if f[21] == 2 else "arp-request")
        elif f[23] == 1 and f[34] == 0:
            kinds.append("echo-reply")
        elif f[23] == 17 and f[42:46] == b"pong":
            kinds.append("pong")
    try:
        nj = json.loads(rr.stdout).get("net") or []
    except ValueError:
        nj = []
    check([k for k in kinds if k != "arp-request"] == ["arp-reply", "echo-reply", "echo-reply", "pong"]
          and p1 == outs[1][1] and nj and nj[0].get("rx_frames") == 4 and nj[0].get("tx_frames") == len(sent)
          and nj[0].get("backend") == "pcap",
          f"net: a pcap replayed: the guest's frames {kinds}; two runs, the same pcap bytes "
          f"({p1 == outs[1][1]}); emu --json net {nj}")

    # Packet fuzzing finds the planted bug (firmware/io/net/app.c's set_name).
    fz = os.path.join(d, "fuzz")
    os.makedirs(os.path.join(fz, "seeds"), exist_ok=True)
    open(os.path.join(fz, "seeds", "udp.bin"), "wb").write(netframes.seed())
    m = net_machine(fz, {"fuzz": True})
    rf = run([lb, "fuzz", "--machine", m, "--corpus", os.path.join(fz, "seeds"), "--out", os.path.join(fz, "out"),
              "--start", "pc=net_idle", "--iters", "20000", "--max-insns", "200000", "--seed", "1",
              "--stop-on-crash", NET_AN385], 600)
    text = rf.stdout + rf.stderr
    import re
    mm = re.search(r"first crash: exec (\d+)", text)
    mm0 = mm.group(1) if mm else None
    crash = os.path.join(fz, "out", "crashes", "id-000001")
    data = open(crash, "rb").read() if os.path.exists(crash) else b""
    # The crash's frame: a UDP command 1 to port 7777 with a length past the buffer.
    payload, at = b"", 0
    while at + 2 <= len(data):
        n = struct.unpack("<H", data[at:at + 2])[0]
        f = data[at + 2:at + 2 + n]
        at += 2 + n
        if len(f) >= 44 and f[36:38] == b"\x1e\x61" and f[42] == 1:
            payload = f[42:]
    planted = len(payload) >= 2 and payload[1] > 16
    rp = run([lb, "emu", "--machine", m, "--input", crash, "--start", "pc=net_idle", "--stop-on-fault",
              "--max-insns", "3000000", NET_AN385], 120) if data else None
    stop = re.search(r"^stop: (.*)$", (rp.stdout + rp.stderr) if rp else "", re.M)
    check(mm is not None and planted and stop and "input-exhausted" not in stop.group(1),
          f"net: packet fuzzing from a valid UDP seed finds the planted overflow at exec "
          f"{mm.group(1) if mm else None} (command 1, length {payload[1] if len(payload) > 1 else None}); "
          f"replayed: {stop.group(1) if stop else None}")

    # The same from a typed seed (PLAN.md M33 FT-5): the port on the record
    # "eth0", the seed's frames its data, mutated a frame at a time.
    tz = os.path.join(d, "fuzz-typed")
    os.makedirs(tz, exist_ok=True)
    mt = net_machine(tz, {"fuzz": "eth0"})
    runs = []
    for k in (1, 2):
        sd = os.path.join(tz, f"seeds{k}")
        os.makedirs(sd, exist_ok=True)
        open(os.path.join(sd, "udp.bin"), "wb").write(typed("eth0", 4, netframes.seed()))
        out = os.path.join(tz, f"out{k}")
        rt = run([lb, "fuzz", "--machine", mt, "--corpus", sd, "--out", out, "--start", "pc=net_idle", "--iters", "20000",
                  "--max-insns", "200000", "--seed", "1", "--stop-on-crash", NET_AN385], 600)
        mm = re.search(r"first crash: exec (\d+), (\d+) instructions, stop: (.*)", rt.stdout + rt.stderr)
        crash = os.path.join(out, "crashes", "id-000001")
        runs.append((mm.groups() if mm else None, open(crash, "rb").read() if os.path.exists(crash) else b""))
    (g1, c1), (g2, c2) = runs
    kind, body = typed_record(c1, "eth0")
    payload, at, whole, pwhole = b"", 0, True, False
    while at + 2 <= len(body):
        n = struct.unpack("<H", body[at:at + 2])[0]
        f = body[at + 2:at + 2 + n]
        # (Havoc on the raw record, one mutation in three, may cut the last
        # frame: only the frame that does it is held to be whole.)
        whole = whole and len(f) == n
        at += 2 + n
        # The longest command 1 among the frames.
        if len(f) >= 44 and f[36:38] == b"\x1e\x61" and f[42] == 1 and (len(payload) < 2 or f[43] > payload[1]):
            payload, pwhole = f[42:], len(f) == n
    alone = os.path.join(tz, "alone")
    os.makedirs(alone, exist_ok=True)
    ma = net_machine(alone, {"fuzz": "eth0"})
    open(os.path.join(alone, "crash"), "wb").write(c1)
    rp = run([lb, "emu", "--machine", ma, "--input", os.path.join(alone, "crash"), "--start", "pc=net_idle", "--stop-on-fault",
              "--max-insns", "3000000", NET_AN385], 120) if c1 else None
    stop = re.search(r"^stop: (.*)$", (rp.stdout + rp.stderr) if rp else "", re.M)
    check(g1 is not None and g1 == g2 and c1 == c2 and kind == 4 and pwhole and len(payload) >= 2 and payload[1] > 16
          and stop and stop.group(1).strip() == g1[2].strip(),
          f"net: typed, the port on the record \"eth0\" (frames): the planted overflow at exec {g1[0] if g1 else None} "
          f"(the plain seed's: {mm0}), twice the same input ({g1 == g2 and c1 == c2}); the crash's record kind {kind}, "
          f"every frame whole {whole}, the whole frame {pwhole} of command 1 with length {payload[1] if len(payload) > 1 else None}; replayed alone: "
          f"{stop.group(1) if stop else None} (the fuzzer's {g1[2] if g1 else None})")

    if c1:
        restored_alike(lb, alone, ma, NET_AN385, os.path.join(alone, "crash"), "pc=net_idle", "net", 3000000)
    stream_refusals(lb, tz, "net", lambda dd, nm: (os.makedirs(dd, exist_ok=True), net_machine(dd, {"fuzz": nm}))[1],
                    NET_AN385, "pc=net_idle", netframes.seed(), "frames", "eth0")

    def two(dd, name):
        os.makedirs(dd, exist_ok=True)

        def edit(j):
            for q in j["peripherals"]:
                if q["name"] == "eth":
                    q["net"] = {"fuzz": "eth0"}
            j["peripherals"].append({"name": name, "plugin": "lib-stm32", "model": "regfile", "base": "0x50000000",
                                     "size": "0x400", "net": {"fuzz": "eth0"}})
        return machine_in(dd, NET_MACHINE, edit)

    r2 = run([lb, "emu", "-M", two(os.path.join(tz, "two"), "second"), NET_AN385, "--max-insns", "1000"], 60)
    check(r2.returncode == 3 and "the fuzz stream 'eth0' is eth's too" in r2.stderr,
          f"net: two ports on the record \"eth0\" are refused: exit {r2.returncode}, {r2.stderr.strip()[-120:]}")

    # TAP: refused with the reason unless the user has one; never configured.
    m = net_machine(d, {"tap": "lbio-notap0"})
    rt = run([lb, "emu", "-M", m, NET_AN385, "--max-insns", "1000"], 60)
    check(rt.returncode == 3 and "CAP_NET_ADMIN" in rt.stderr or rt.returncode == 0,
          f"net: a TAP this user cannot open: exit {rt.returncode}, {rt.stderr.strip()[-160:]}")


# -- IO-3 ---------------------------------------------------------------------------------

USB_F407 = os.path.join(IMG, "stm32f407-usb", "app.elf")
USB_TUSB = os.path.join(IMG, "stm32f407-tinyusb", "app.elf")
USB_NRF = os.path.join(IMG, "nrf52840-usb", "app.elf")
USB_NRF_MACHINE = os.path.join(HERE, "io", "nrf52840-usb.json")
USB_MACHINE = os.path.join(HERE, "io", "f407-usb.json")


def usb_machine(d, usb, args=None, name="machine.json", src=None, periph="otg_fs"):
    def ed(m):
        for p in m["peripherals"]:
            if p["name"] == periph:
                p["usb"] = usb
                p.setdefault("args", {}).update(args or {})
    path = machine_in(d, src or USB_MACHINE, ed)
    if name != "machine.json":
        os.replace(path, os.path.join(d, name))
        path = os.path.join(d, name)
    return path


def with_usb_client(cmd, sock, fn, timeout=120):
    """Run ladybug (`cmd`, exporting on `sock`) and `fn(client)` against
    it; fn's result, the run's stdout and stderr."""
    from ladybug import usbip as usbipclient
    p = subprocess.Popen(proc.timed(cmd, timeout + 30), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, errors="replace")
    c = usbipclient.Client(sock, 30)
    try:
        res = fn(c)
    except Exception as e:  # noqa: BLE001 - reported as the check's failure
        res = {"error": f"{type(e).__name__}: {e}"}
    finally:
        c.close()
    try:
        o, e = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        o, e = p.communicate()
    return res, o, e


def t_usb(lb, tmp):
    import re
    from ladybug import usbip as U
    d = os.path.join(tmp, "usb")
    os.makedirs(d, exist_ok=True)
    sock = f"@lbusb-{os.getpid()}"
    m = usb_machine(d, {"usbip": sock, "exit_on_detach": True, "record": "session.bin"})

    def session(c):
        r = {"devlist": c.devlist()}
        r["import"] = c.imp(r["devlist"][0]["busid"]) if r["devlist"] else None
        r["enum"] = U.enumerate_device(c)
        r["cdc"] = U.cdc_echo(c, r["enum"])
        return r

    r, o, e = with_usb_client([lb, "emu", "-M", m, USB_F407, "--max-insns", "4000000000", "--json"], sock, session)
    try:
        j = json.loads(o)
    except ValueError:
        j = {}
    console = j.get("console") or ""
    dl = (r.get("devlist") or [{}])[0]
    check(r.get("error") is None and dl.get("vid") == 0x0483 and dl.get("pid") == 0x5740 and dl.get("class") == 2
          and dl.get("interfaces") == [[2, 2, 1], [10, 0, 0]] and (r.get("import") or {}).get("busid") == "1-1",
          f"usb: OP_REQ_DEVLIST from the device's own descriptors: {dl.get('vid', 0):04x}:{dl.get('pid', 0):04x} "
          f"class {dl.get('class')}, interfaces {dl.get('interfaces')}; imported {(r.get('import') or {}).get('busid')}"
          + (f" -- {r.get('error')}" if r.get("error") else ""))
    en = r.get("enum") or {}
    steps = en.get("steps") or []
    bad = [s for s in steps if s[1] != 0 and not s[0].startswith("get descriptor 0x0f")]
    strs = en.get("strings") or {}
    cfg = en.get("configuration") or {}
    check(steps and not bad and strs == {"manufacturer": "ladybug", "product": "ladybug CDC echo", "serial": "LB0001"}
          and en.get("configured") and en.get("get_configuration") == 1 and en.get("status") == 1
          and en.get("unsupported_stalls") and cfg.get("total_length") == 67 and len(cfg.get("endpoints", [])) == 3,
          f"usb: enumerated over USB/IP: {len(steps)} control transfers ({', '.join(s[0] for s in steps[:6])}, ...), "
          f"strings {strs}, configuration {en.get('get_configuration')} of {cfg.get('total_length')} bytes, "
          f"endpoints {[hex(x['address']) for x in cfg.get('endpoints', [])]}, an unsupported request STALLs "
          f"{en.get('unsupported_stalls')}" + (f"; failed {bad}" if bad else ""))
    cdc = r.get("cdc") or {}
    check(cdc.get("line_coding_ok") and cdc.get("echo_ok") and cdc.get("unlink_ok") and cdc.get("after_unlink")
          and cdc.get("encapsulated_command") == 0 and "cdc: echoed" in console and "cdc: command 'ping'" in console
          and "cdc: line coding 9600 8N1" in console,
          f"usb: CDC-ACM class traffic: line coding {cdc.get('get_line_coding')}, echoes "
          f"{[(x['sent'], x['back'], x['same']) for x in cdc.get('echoes', [])]}, an unlinked IN "
          f"{cdc.get('unlink_status')}, the device answering after it {cdc.get('after_unlink')}; console "
          f"{[ln for ln in console_lines(console) if ln.startswith('cdc:')][-1:]}")
    uj = (j.get("usb") or [{}])[0]
    check(uj.get("backend") == "usbip" and uj.get("imports") == 1 and uj.get("vid") == 0x0483 and uj.get("pid") == 0x5740
          and uj.get("configuration") == 1 and uj.get("stalls", 0) >= 1 and uj.get("unlinks") == 1
          and (j.get("stop") or {}).get("kind") == "input_exhausted",
          f"usb: emu --json usb {uj}; the run ended when the client left: {(j.get('stop') or {}).get('text')}")

    # The cross-check (QEMU has no USB device controller): the same model
    # under another driver stack, TinyUSB's dcd_dwc2 -- the same host
    # session, the same results where the stacks agree.
    if os.path.exists(USB_TUSB):
        mt = usb_machine(d, {"usbip": sock + "-tu", "exit_on_detach": True}, name="tinyusb.json")

        def tu_session(c):
            r2 = {"devlist": c.devlist()}
            r2["import"] = c.imp(r2["devlist"][0]["busid"])
            r2["enum"] = U.enumerate_device(c)
            r2["cdc"] = U.cdc_echo(c, r2["enum"])
            return r2
        rt, ot, _ = with_usb_client([lb, "emu", "-M", mt, USB_TUSB, "--max-insns", "4000000000", "--json"],
                                    sock + "-tu", tu_session)
        try:
            jt = json.loads(ot)
        except ValueError:
            jt = {}
        et, ct = rt.get("enum") or {}, rt.get("cdc") or {}
        same = [a[1] == b[1] for a, b in zip(et.get("steps") or [], steps)]
        check(not rt.get("error") and et.get("configured") and (et.get("device") or {}).get("vid") == 0xcafe
              and (et.get("strings") or {}).get("product") == "ladybug TinyUSB CDC" and ct.get("echo_ok")
              and ct.get("unlink_ok") and ct.get("encapsulated_command") == -32 and all(same) and len(same) == len(steps)
              and "cdc: echoed 7 bytes (83 total)" in (jt.get("console") or ""),
              f"usb: the same model under TinyUSB's dcd_dwc2: {(et.get('device') or {}).get('vid', 0):04x}:"
              f"{(et.get('device') or {}).get('pid', 0):04x}, {len(et.get('steps') or [])} control transfers with "
              f"the statuses ST's stack gave ({sum(same)} of {len(steps)}), echoes {ct.get('echo_ok')}, unlink "
              f"{ct.get('unlink_status')}, SEND_ENCAPSULATED_COMMAND STALLed (TinyUSB has none) "
              f"{ct.get('encapsulated_command') == -32}" + (f" -- {rt.get('error')}" if rt.get("error") else ""))
    else:
        check(False, f"usb: {os.path.relpath(USB_TUSB, ROOT)} missing (firmware/build_io.sh f407tusb)")

    # Nordic's USBD (nrf_usbd.lua) under TinyUSB's dcd_nrf5x on an nRF52840.
    if os.path.exists(USB_NRF):
        mn = usb_machine(d, {"usbip": sock + "-nrf", "exit_on_detach": True}, name="nrf.json", src=USB_NRF_MACHINE,
                         periph="usbd")

        def nrf_session(c):
            r3 = {"devlist": c.devlist()}
            r3["import"] = c.imp(r3["devlist"][0]["busid"])
            r3["enum"] = U.enumerate_device(c)
            r3["cdc"] = U.cdc_echo(c, r3["enum"])
            return r3
        rn, on, _ = with_usb_client([lb, "emu", "-M", mn, USB_NRF, "--max-insns", "4000000000", "--json"],
                                    sock + "-nrf", nrf_session)
        try:
            jn = json.loads(on)
        except ValueError:
            jn = {}
        en, cn = rn.get("enum") or {}, rn.get("cdc") or {}
        sn = [a[1] == b[1] for a, b in zip(en.get("steps") or [], steps)]
        nu = (jn.get("usb") or [{}])[0]
        check(not rn.get("error") and en.get("configured") and (en.get("device") or {}).get("pid") == 0x4002
              and (en.get("strings") or {}).get("product") == "ladybug nRF52840 CDC" and cn.get("echo_ok")
              and cn.get("unlink_ok") and all(sn) and len(sn) == len(steps) and nu.get("configuration") == 1
              and "cdc: echoed 7 bytes (83 total)" in (jn.get("console") or ""),
              f"usb: the nRF52840's USBD under TinyUSB's dcd_nrf5x: {(en.get('device') or {}).get('vid', 0):04x}:"
              f"{(en.get('device') or {}).get('pid', 0):04x}, {len(en.get('steps') or [])} control transfers with "
              f"the same statuses ({sum(sn)} of {len(steps)}; SET_ADDRESS in the USBD), echoes {cn.get('echo_ok')}, "
              f"unlink {cn.get('unlink_status')}, emu --json usb configuration {nu.get('configuration')}"
              + (f" -- {rn.get('error')}" if rn.get("error") else ""))
    else:
        check(False, f"usb: {os.path.relpath(USB_NRF, ROOT)} missing (firmware/build_io.sh n52usb)")

    # The session as a seed: records in the fuzz input's format.
    rec_path = os.path.join(d, "session.bin")
    rec = open(rec_path, "rb").read() if os.path.exists(rec_path) else b""
    recs = U.parse_records(rec)
    kinds = [x["kind"] for x in recs]
    enc = [x for x in recs if x["kind"] == "control" and x["setup"][:2] == b"\x21\x00"]
    check(recs and kinds.count("control") == uj.get("setups", 0) - 3 and enc and enc[0]["data"] == b"\x04ping",
          f"usb: the session recorded as a seed: {len(rec)} bytes, {kinds.count('control')} control, "
          f"{kinds.count('out')} OUT, {kinds.count('in')} IN, {kinds.count('reset')} resets")

    # The seed replayed through the fuzz input: the same console, deterministically.
    fz = os.path.join(d, "fuzz")
    os.makedirs(os.path.join(fz, "seeds"), exist_ok=True)
    # The seed without its trailing IN (the one the client unlinked: in a
    # fuzz run it would wait for its timeout every exec).
    seed = rec
    open(os.path.join(fz, "seeds", "session.bin"), "wb").write(seed)
    mz = usb_machine(fz, {"fuzz": True}, {"log": False, "debounce": 5000})
    outs = []
    for _ in range(2):
        rr = run([lb, "emu", "-M", mz, USB_F407, "--input", os.path.join(fz, "seeds", "session.bin"), "--start",
                  "pc=usb_idle", "--max-insns", "20000000", "--json"], 300)
        try:
            outs.append(json.loads(rr.stdout))
        except ValueError:
            outs.append({})
    c1 = outs[0].get("console") or ""
    u1 = (outs[0].get("usb") or [{}])[0]
    check("cdc: command 'ping'" in c1 and "usb: configured" in c1 and c1.count("cdc: echoed") >= 3
          and outs[0].get("stop", {}).get("kind") == "input_exhausted" and c1 == (outs[1].get("console") or "")
          and u1.get("backend") == "fuzz" and u1.get("urbs") == len([x for x in recs if x["kind"] != "reset"]),
          f"usb: the seed through the fuzz input: {u1.get('urbs')} URBs, {u1.get('timeouts')} timed out, console "
          f"{[ln for ln in console_lines(c1) if ln.startswith(('usb:', 'cdc: command'))]}, two runs the same "
          f"{c1 == (outs[1].get('console') or '')}")

    # Fuzzing finds the planted bug, deterministically by seed: a fixed
    # campaign, its crashes deduplicated (stop kind and backtrace).
    camps = []

    def planted_of(c):
        return [x for x in c.get("crashes", []) if any("run_command" in (b.get("symbol") or "") for b in x.get("backtrace", []))]

    for k in (1, 2):
        # The second campaign only as far as the first found the bug.
        p0 = planted_of(camps[0]) if camps else []
        iters = 2000 if k == 1 else (min(x["first_exec"] for x in p0) if p0 else 2000)
        out = os.path.join(fz, f"out{k}")
        rf = run([lb, "fuzz", "--machine", mz, "--corpus", os.path.join(fz, "seeds"), "--out", out,
                  "--start", "pc=usb_idle", "--iters", str(iters), "--max-insns", "2000000", "--seed", "1",
                  "--triage", "--json", USB_F407], 900)
        try:
            camps.append(json.loads(rf.stdout))
        except ValueError:
            camps.append({"error": (rf.stdout + rf.stderr)[-300:]})

    def null_of(c):
        return [x for x in c.get("crashes", []) if (x.get("stop") or {}).get("symbol", "").startswith("USB_ReadPacket")]

    p1, p2 = planted_of(camps[0]), planted_of(camps[1])
    first = [min(x["first_exec"] for x in p) if p else None for p in (p1, p2)]
    inp = p1[0].get("minimized") or p1[0].get("input") if p1 else None
    inp = inp if inp and os.path.isabs(inp) else (os.path.join(fz, inp) if inp else None)
    data = open(inp, "rb").read() if inp and os.path.exists(inp) else b""
    if not data and p1:
        inp = p1[0].get("input")
        inp = inp if os.path.isabs(inp) else os.path.join(fz, inp)
        data = open(inp, "rb").read() if os.path.exists(inp) else b""
    rp = run([lb, "emu", "--machine", mz, "--input", inp, "--start", "pc=usb_idle", "--stop-on-fault",
              "--max-insns", "20000000", "--json", USB_F407], 300) if data else None
    try:
        rj = json.loads(rp.stdout) if rp else {}
    except ValueError:
        rj = {}
    bt = [b.get("symbol") for b in rj.get("backtrace", [])]
    stop = (rj.get("stop") or {}).get("text")
    sig = lambda c: sorted(x["signature"] for x in c.get("crashes", []))  # noqa: E731
    check(first[0] is not None and first == [first[0]] * 2 and sig(camps[1]) and set(sig(camps[1])) <= set(sig(camps[0]))
          and (rj.get("stop") or {}).get("fault") and any("run_command" in (b or "") for b in bt + [stop or ""]),
          f"usb: fuzzing from the session ({camps[0].get('execs')} execs, seed 1) finds the planted overflow in "
          f"run_command at exec {first[0]} (exec {first[1]} on a second run of {camps[1].get('execs')} execs, its "
          f"{len(sig(camps[1]))} crash signatures among the first's {len(sig(camps[0]))}); replayed: {stop}, backtrace {bt}"
          + (f" -- {camps[0].get('error')}" if camps[0].get("error") else ""))
    nl = null_of(camps[0])
    check(nl and nl[0]["first_exec"] == min(x["first_exec"] for x in camps[0]["crashes"]),
          f"usb: and a host-driven write through a NULL pointer in ST's stack (finding: EP0 OUT left armed with "
          f"a NULL buffer -- USBD_LL_PrepareReceive(NULL, 0) -- takes an unexpected data stage) first, at exec "
          f"{nl[0]['first_exec'] if nl else None}: {(nl[0]['stop'] or {}).get('text') if nl else None}")

    # The same from a typed seed (PLAN.md M33 FT-5): the port on the record
    # "usb0", the session its data, mutated a transfer at a time.
    tz = os.path.join(d, "fuzz-typed")
    os.makedirs(os.path.join(tz, "seeds"), exist_ok=True)
    open(os.path.join(tz, "seeds", "session.bin"), "wb").write(typed("usb0", 5, seed))
    mt = usb_machine(tz, {"fuzz": "usb0"}, {"log": False, "debounce": 5000})
    tc = []
    for k in (1, 2):
        p0 = planted_of(tc[0]) if tc else []
        iters = 2000 if k == 1 else (min(x["first_exec"] for x in p0) if p0 else 2000)
        rf = run([lb, "fuzz", "--machine", mt, "--corpus", os.path.join(tz, "seeds"), "--out", os.path.join(tz, f"out{k}"),
                  "--start", "pc=usb_idle", "--iters", str(iters), "--max-insns", "2000000", "--seed", "1",
                  "--triage", "--json", USB_F407], 900)
        try:
            tc.append(json.loads(rf.stdout))
        except ValueError:
            tc.append({"error": (rf.stdout + rf.stderr)[-300:]})
    t1, t2 = planted_of(tc[0]), planted_of(tc[1])
    tfirst = [min(x["first_exec"] for x in t) if t else None for t in (t1, t2)]
    tin = t1[0].get("input") if t1 else None
    tin = tin if tin and os.path.isabs(tin) else (os.path.join(tz, tin) if tin else None)
    tdata = open(tin, "rb").read() if tin and os.path.exists(tin) else b""
    tin2 = t2[0].get("input") if t2 else None
    tin2 = tin2 if tin2 and os.path.isabs(tin2) else (os.path.join(tz, tin2) if tin2 else None)
    tdata2 = open(tin2, "rb").read() if tin2 and os.path.exists(tin2) else b""
    kind, body = typed_record(tdata, "usb0")
    alone = os.path.join(tz, "alone")
    os.makedirs(alone, exist_ok=True)
    ma = usb_machine(alone, {"fuzz": "usb0"}, {"log": False, "debounce": 5000})
    open(os.path.join(alone, "crash"), "wb").write(tdata)
    rp = run([lb, "emu", "--machine", ma, "--input", os.path.join(alone, "crash"), "--start", "pc=usb_idle",
              "--stop-on-fault", "--max-insns", "20000000", "--json", USB_F407], 300) if tdata else None
    try:
        rj = json.loads(rp.stdout) if rp else {}
    except ValueError:
        rj = {}
    bt = [b.get("symbol") for b in rj.get("backtrace", [])]
    stop = (rj.get("stop") or {}).get("text")
    check(tfirst[0] is not None and tfirst == [tfirst[0]] * 2 and tdata == tdata2 and kind == 5 and body
          and (rj.get("stop") or {}).get("fault") and any("run_command" in (b or "") for b in bt + [stop or ""]),
          f"usb: typed, the port on the record \"usb0\" (transfers): the planted overflow in run_command at exec "
          f"{tfirst[0]} (exec {tfirst[1]} on a second run, the same input {tdata == tdata2}; the plain seed's: {first[0]}); the crash's record kind {kind}, "
          f"{len(body)} bytes; replayed alone: {stop}, backtrace {bt}"
          + (f" -- {tc[0].get('error')}" if tc[0].get("error") else ""))

    if tdata:
        restored_alike(lb, alone, ma, USB_F407, os.path.join(alone, "crash"), "pc=usb_idle", "usb", 20000000)
    stream_refusals(lb, tz, "usb", lambda dd, nm: (os.makedirs(dd, exist_ok=True), usb_machine(dd, {"fuzz": nm}, {"log": False, "debounce": 5000}))[1],
                    USB_F407, "pc=usb_idle", seed, "transfers", "usb0")

    # Scaffold's library rounds wire the OTG_FS (by address: no SVD), and
    # the machine they make enumerates once given a USB port.
    added, machine = [], None
    sd = os.path.join(d, "scaffold")
    for k in range(5):
        out = os.path.join(sd, f"s{k}")
        args = [lb, "scaffold", USB_F407, "--out", out, "--force", "--json"]
        if machine:
            rep = os.path.join(sd, f"s{k - 1}", "report.json")
            run([lb, "emu", "-M", machine, "--max-insns", "3000000", "--mmio-report", rep, USB_F407])
            args += ["--machine", machine, "--report", rep]
        rs = run(args)
        try:
            js = json.loads(rs.stdout)
        except ValueError:
            break
        added += [x.get("library") for x in js.get("plugins", []) if x.get("library")]
        machine = os.path.join(out, "machine.json")
        if "stm32.otg_fs" in added:
            break
    enum = {}
    if machine and "stm32.otg_fs" in added:
        mm = json.load(open(machine))
        for x in mm["peripherals"]:
            if x.get("model") == "otg":
                x["usb"] = {"usbip": sock + "-sc", "exit_on_detach": True}
        msc = os.path.join(sd, "usb.json")
        json.dump(mm, open(msc, "w"), indent=1)

        def short(c):
            dv = c.devlist()
            c.imp(dv[0]["busid"])
            return U.enumerate_device(c)
        enum, _, _ = with_usb_client([lb, "emu", "-M", msc, USB_F407, "--max-insns", "4000000000"], sock + "-sc", short)
    check("stm32.otg_fs" in added and enum.get("configured") and (enum.get("strings") or {}).get("product") == "ladybug CDC echo",
          f"usb: scaffold's library rounds wire {[a for a in added if 'otg' in a]} (by address, no SVD); its machine "
          f"with a USB port enumerates: configured {enum.get('configured')}, product "
          f"{(enum.get('strings') or {}).get('product')}" + (f" -- {enum.get('error')}" if enum.get("error") else ""))

    # MCP's `usb`: the same session from an agent's side, recorded as a seed.
    import mcp_check
    errlog = open(os.path.join(d, "mcp.stderr"), "wb")
    os.environ.setdefault("LADYBUG_BIN", lb)
    mc = mcp_check.Client(lb, errlog)
    mres, merr = {}, None
    try:
        mc.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "io_check", "version": "0"}})
        _, merr = mc.tool("open", machine=USB_MACHINE, image=USB_F407)
        if not merr:
            mres, merr = mc.tool("usb", cdc=True, messages=["agent says hi"], record=os.path.join(d, "mcp-seed.bin"),
                                 timeout=120)
    except (TimeoutError, EOFError, ValueError) as ex:
        merr = f"{type(ex).__name__}: {ex}"
    finally:
        mc.close()
        errlog.close()
    mres = mres or {}
    me = mres.get("enumeration") or {}
    mcdc = mres.get("cdc") or {}
    mu = (mres.get("usb") or [{}])[0]
    check(not merr and me.get("configured") and mcdc.get("echo_ok") and (mcdc.get("echoes") or [{}])[0].get("sent") == 13
          and mu.get("configuration") == 1 and os.path.getsize(os.path.join(d, "mcp-seed.bin")) > 100,
          f"usb: MCP usb (open, then usb cdc=true): {(me.get('strings') or {}).get('product')}, "
          f"{len(me.get('steps') or [])} control transfers, echo {mcdc.get('echo_ok')}, emu --json usb "
          f"configuration {mu.get('configuration')}, the seed recorded" + (f" -- {merr}" if merr else ""))

    # A socket in use: refused with the reason.
    import socket as S
    busy = S.socket(S.AF_UNIX, S.SOCK_STREAM)
    busy.bind("\0" + sock[1:] + "-busy")
    busy.listen(1)
    mb = usb_machine(d, {"usbip": sock + "-busy"}, name="busy.json")
    rb = run([lb, "emu", "-M", mb, USB_F407, "--max-insns", "1000"], 60)
    busy.close()
    check(rb.returncode == 3 and "usb" in rb.stderr.lower() and "ListenFailed" in rb.stderr,
          f"usb: a socket in use: exit {rb.returncode}, {rb.stderr.strip()[-140:]}")


# -- driver ---------------------------------------------------------------------------------

PARTS = {"bus": (t_bus, [BUS_APP, BUS_FLASH]), "hw": (t_hw, [BUS_APP, BUS_FLASH]),
         "net": (t_net, [NET_AN385, NET_F407]), "usb": (t_usb, [USB_F407, USB_TUSB, USB_NRF])}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default=",".join(PARTS))
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    parts = [p for p in a.only.split(",") if p]
    missing = sorted({f for p in parts if p in PARTS for f in PARTS[p][1] if not os.path.exists(f)})
    if missing:
        return proc.skip("SKIP: missing " + ", ".join(os.path.relpath(f, ROOT) for f in missing)
                         + " (firmware/build_io.sh)")
    tmp = a.keep or tempfile.mkdtemp(prefix="io-check-")
    os.makedirs(tmp, exist_ok=True)
    for p in parts:
        if p not in PARTS:
            print(f"unknown part {p} (have {', '.join(PARTS)})")
            return 1
        try:
            PARTS[p][0](lb, tmp)
        except Exception as e:  # noqa: BLE001 - a crash is a failed check
            import traceback
            traceback.print_exc()
            check(False, f"{p}: {type(e).__name__}: {e}")
    for ok, line in results:
        print(("PASS " if ok else "FAIL ") + line)
    failed = sum(1 for ok, _ in results if not ok)
    print(f"io: {len(results) - failed} of {len(results)} passed")
    if not a.keep:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
