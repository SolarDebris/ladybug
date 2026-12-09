#!/usr/bin/env python3
"""The peripheral model library against scaffold's stubs (PLAN.md M28 RH-1).

  library_check.py --ladybug L [--keep DIR] [--rounds N] [--only T,...]

For each target the same rehosting loop runs twice from the same first
machine (`ladybug scaffold IMAGE`: the memory map, the family's when the
library has one): run with `--mmio-report`, `scaffold --machine --report`
the next round, until scaffold adds nothing -- once with `--no-library`
(a stub per device, the M27 AG-3 behaviour) and once with the library.
"Further" is the report's own measure (`summary`): more distinct device-
access sites reached, no more stuck polls, and the firmware's console.
The first machine is `--reached-only`'s; a third loop starts from
scaffold's own first round, every library model of the family wired
(PLAN.md M32 RE-4), and must get as far in no more rounds.

  plc     P2IM PLC (STM32F429, HAL, no SVD): the library's PWR answers
          HAL_PWREx_EnableOverDrive; it reaches its Modbus loop
  cnc     P2IM CNC (STM32F407, GRBL, no SVD): it prints GRBL's settings
  upy     MicroPython for the micro:bit (nRF51, the trimmed SVD): its REPL
          banner and prompt
  g474    AG-7's STM32G474 HAL trial firmware (its SVD): its banner and
          the clock line, on library models alone
  fe310   AG-7's FE310 trial firmware (freedom-e-sdk, no SVD): the family's
          memory map, the CLINT, "hello world!"

Then the SDK examples that check the models the bench parts' firmware
uses beyond the five (PLAN.md M32 RE-6; firmware/build_library.sh pins and
builds them): neither part has a QEMU board, so the reference is the
console each example's source prints. Each runs on scaffold's first round
of its family (with the SVD), the boot ROM's file given as the family's
note says, to its console:

  rp2040-multicore   pico-examples' multicore_runner: both cores start in
                     the boot ROM, core 0's flash boot runs boot2 through
                     XIP_SSI, the SDK launches core 1 over the SIO FIFOs and
                     hands it functions to run
  rp2040-fifo-irqs   multicore_fifo_irqs: each core takes its own SIO FIFO
                     interrupt, sleep_ms on the TIMER's alarms
  rp2040-dma         hello_dma: a memory-to-memory DMA copy
  rp2040-dma-chain   dma/control_blocks: a control channel reprograms a
                     data channel through its AL3 trigger (a ring on the
                     write address, CHAIN_TO, IRQ_QUIET's null trigger) and
                     the data channel writes the UART on its TX DREQ
  rp2040-dma-sniff   dma/sniff_crc: the sniffer's bit-reversed CRC-32 over
                     data and its CRC is 0
  rp2040-pio         pio/addition: a PIO state machine adds two numbers
                     by counting down (PULL, MOV with invert, JMP X--/Y--,
                     PUSH)
  rp2040-usb         usb/device/dev_lowlevel: the SDK's own driver for the
                     USB controller, enumerated by a USB/IP client (port
                     resets, SET_ADDRESS, the descriptors, SET_CONFIGURATION)
                     and two packets echoed through its bulk endpoints
  rp2040-pio-spi     pio/spi/spi_loopback: SPI in its four modes on PIO
                     programs, side-set clock, autopush/autopull at 8
                     bits, MOSI read back as MISO

Exit 77 (skipped) without the images (firmware/fetch.sh; the AG-7 trial
images in firmware/images/agent-trial/; firmware/build_library.sh's).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
import tempfile
import time
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
P2IM = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM")
TRIAL = os.path.join(IMG, "agent-trial")

# name: (image, svd, budget, what the library run's console must hold,
#        a symbol the library run's last stop must be in, or None)
TARGETS = {
    "plc": (os.path.join(P2IM, "PLC/PLC.elf"), None, 3_000_000, None, "Modbus"),
    "cnc": (os.path.join(P2IM, "CNC/CNC.elf"), None, 3_000_000, "$0=", "grbl_main"),
    "upy": (os.path.join(IMG, "cortex-m/micropython-microbit.elf"), os.path.join(HERE, "svd", "nrf51-trimmed.svd"),
            3_000_000, "MicroPython v1.9.2", None),
    "g474": (os.path.join(TRIAL, "stm32g474/app.elf"), os.path.join(TRIAL, "stm32g474/STM32G474xx.svd"),
             3_000_000, "SYSCLK 170000000 Hz", None),
    "fe310": (os.path.join(TRIAL, "fe310/hello.elf"), None, 3_000_000, "hello world!", None),
}


LIB = os.path.join(IMG, "library")

# name: (family's image, svd, boot ROM file or None, budget, lines the
#        console must hold)
EXAMPLES = {
    "rp2040-multicore": (os.path.join(LIB, "rp2040/multicore_runner.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["Hello, multicore_runner!", "Factorial 10 is 3628800", "Fibonacci 10 is 55"]),
    "rp2040-fifo-irqs": (os.path.join(LIB, "rp2040/multicore_fifo_irqs.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 20_000_000,
                         ["Hello, multicore_fifo_irqs!", "core 0 got 123, core 1 got 321!"]),
    "rp2040-dma": (os.path.join(LIB, "rp2040/hello_dma.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000, ["Hello, world! (from DMA)"]),
    "rp2040-dma-chain": (os.path.join(LIB, "rp2040/dma_control_blocks.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["DMA control block example:", "Transferring one word at a time.\nDMA finished."]),
    "rp2040-dma-sniff": (os.path.join(LIB, "rp2040/sniff_crc.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["DMA sniff accumulator value: 0x0\r\n", "CRC32 check is good"]),
    "rp2040-pio": (os.path.join(LIB, "rp2040/pio_addition.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                   ["Doing some random additions:", "33 + 43 = 76", "52 + 56 = 108", "69 + 32 = 101"]),
    "rp2040-pio-spi": (os.path.join(LIB, "rp2040/pio_spi_loopback.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                       os.path.join(LIB, "rp2040/bootrom.bin"), 20_000_000,
                       ["CPHA = 0, CPOL = 0\r\nTX: 51 b1 b5 03 70 fd 8b 29 89 03 cd 77 a3 e4 83 e1 2d 1f 03 f7\r\n"
                        "RX: 51 b1 b5 03 70 fd 8b 29 89 03 cd 77 a3 e4 83 e1 2d 1f 03 f7\r\nOK",
                        "CPHA = 1, CPOL = 1\r\nTX: f3 48 eb 11 e5 41 70 b4 69 89 9a ba 6d e3 9e b9 27 83 1e 11\r\n"
                        "RX: f3 48 eb 11 e5 41 70 b4 69 89 9a ba 6d e3 9e b9 27 83 1e 11\r\nOK"]),
    "rp2040-usb": (os.path.join(LIB, "rp2040/dev_lowlevel.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 4_000_000_000,
                   ["BUS RESET", "Set address 2", "Device Enumerated", "RX 19 bytes from host",
                    "Sent 19 bytes to host", "RX 64 bytes from host"]),
}


def usb_lowlevel(c):
    """dev_lowlevel's host: what the Linux usb core does to enumerate it
    (it answers no GET_STATUS or GET_CONFIGURATION: neither is asked),
    then two packets through its bulk loopback (EP1 OUT to EP2 IN)."""
    from ladybug import usbip as U
    r = {"steps": []}
    dl = c.devlist()
    r["devlist"] = [(d["vid"], d["pid"], d["interfaces"]) for d in dl]
    c.imp(dl[0]["busid"])
    port_reset = lambda: c.control(0x23, 3, 4, 1, 0)  # noqa: E731 - as vhci-hcd sends it
    for name, fn in (("port reset", port_reset), ("device (64)", lambda: U.get_descriptor(c, 1, 0, 64)),
                     ("port reset", port_reset), ("set address 2", lambda: c.control(0, 5, 2, 0, 0)),
                     ("device", lambda: U.get_descriptor(c, 1, 0, 18)),
                     ("configuration (9)", lambda: U.get_descriptor(c, 2, 0, 9)),
                     ("configuration", lambda: U.get_descriptor(c, 2, 0, 255)),
                     ("string 0", lambda: U.get_descriptor(c, 3, 0, 255)),
                     ("string 1", lambda: U.get_descriptor(c, 3, 1, 255, 0x409)),
                     ("set configuration 1", lambda: c.control(0, 9, 1, 0, 0))):
        st, v = fn()
        r["steps"].append((name, st, v if isinstance(v, int) else len(v)))
        if name == "string 1":
            r["product"] = U.string_of(v)
    r["echo"] = []
    for msg in (b"hello from the host", b"x" * 64):
        so, n = c.bulk_out(1, msg)
        si, back = c.bulk_in(2, 64)
        r["echo"].append((so, n, si, back == msg))
    return r


# The examples whose check is a USB host's session as well as the console:
# the session (on a USB/IP client), what it must give.
USB_SESSIONS = {
    "rp2040-usb": (usb_lowlevel, lambda r: r.get("devlist") == [(0, 1, [[255, 0, 0]])]
                   and all(s[1] == 0 for s in r.get("steps", [])) and r.get("product") == "Raspberry Pi"
                   and r.get("echo") == [(0, 19, 0, True), (0, 64, 0, True)]),
}


def jrun(lb, args, timeout=900):
    rc, out, err = proc.ladybug(lb, args + ["--json"], timeout)
    try:
        return rc, json.loads(out), err
    except ValueError:
        return rc, {"_bad": out[:300], "_err": err[-300:]}, err


def loop(lb, name, image, svd, budget, first, out, library, rounds):
    """The rehosting loop from `first`: one dict per round."""
    sv = ["--svd", svd] if svd else []
    machine = first
    hist = []
    for k in range(1, rounds + 1):
        d = os.path.join(out, f"r{k}")
        os.makedirs(d, exist_ok=True)
        rep = os.path.join(d, "report.json")
        rc, j, _ = jrun(lb, ["emu", "-M", machine, "--max-insns", str(budget), "--mmio-report", rep] + sv + [image])
        r = json.load(open(rep)) if os.path.exists(rep) else {}
        st = j.get("stop", {})
        hist.append({"round": k, "rc": rc, "stop": st.get("kind"), "symbol": st.get("symbol"),
                     "console": j.get("console", ""), "summary": r.get("summary") or {}, "added": []})
        nd = os.path.join(out, f"r{k + 1}")
        rc, sj, err = jrun(lb, ["scaffold", image, "--machine", machine, "--report", rep, "--out", nd, "--force"]
                           + sv + ([] if library else ["--no-library"]))
        if rc != 0:
            hist[-1]["error"] = f"scaffold exit {rc}: {err.strip()[-300:]}"
            break
        added = [(p.get("library") or os.path.basename(p.get("file") or "")) for p in sj.get("plugins", [])]
        hist[-1]["added"] = added
        if not added:
            break
        machine = os.path.join(nd, "machine.json")
    return hist


def target(lb, name, tmp, rounds):
    image, svd, budget, want, want_sym = TARGETS[name]
    out = os.path.join(tmp, name)
    t0 = time.time()
    # The same first machine for both loops: the memory map only
    # (--reached-only: no family models up front, M32 RE-4).
    rc, j, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "r0"), "--force", "--reached-only"]
                      + (["--svd", svd] if svd else []))
    if rc != 0:
        return name, [(False, f"{name}: the first scaffold failed: exit {rc} {err.strip()[-300:]}")], 0
    first = os.path.join(out, "r0", "machine.json")
    stub = loop(lb, name, image, svd, budget, first, os.path.join(out, "stubs"), False, rounds)
    lib = loop(lb, name, image, svd, budget, first, os.path.join(out, "library"), True, rounds)
    s, l = stub[-1], lib[-1]
    ss, ls = s["summary"], l["summary"]
    res = []
    line = (f"{name}: stubs {len(stub)} round(s), sites {ss.get('sites')}, stuck {ss.get('stuck_polls')}, "
            f"console {len(s['console'])} B, stop {s['stop']} at {s['symbol']}; library {len(lib)} round(s), "
            f"sites {ls.get('sites')}, stuck {ls.get('stuck_polls')}, console {len(l['console'])} B, "
            f"stop {l['stop']} at {l['symbol']} (family {j.get('family')})")
    further = (ls.get("sites", 0) > ss.get("sites", 0) and ls.get("stuck_polls", 9) <= ss.get("stuck_polls", 0)
               and len(l["console"]) >= len(s["console"]))
    res.append((further and not l.get("error") and not s.get("error"), line + (f" -- {l.get('error') or s.get('error')}" if l.get("error") or s.get("error") else "")))
    first_line = l["console"].strip().splitlines()[0] if l["console"].strip() else ""
    if want:
        res.append((want in l["console"] and want not in s["console"],
                    f"{name}: the library's run prints {want!r} (stubs: {'also' if want in s['console'] else 'no'}): {first_line!r}"))
    if want_sym:
        res.append((want_sym in (l["symbol"] or ""), f"{name}: the library's run is in {l['symbol']} (want {want_sym})"))
    libs = sorted({a for r in lib for a in r["added"] if "." in a and not a.endswith(".lua")})
    res.append((bool(libs), f"{name}: library models wired: {', '.join(libs)}"))
    # M32 RE-4: scaffold's first round without --reached-only wires every
    # library model of the family; the loop from there gets as far, in as
    # many rounds at most.
    rc, fj, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "f0"), "--force"]
                       + (["--svd", svd] if svd else []))
    fam_n = sum(1 for p in fj.get("plugins", []) if p.get("wired") == "family")
    fam = loop(lb, name, image, svd, budget, os.path.join(out, "f0", "machine.json"), os.path.join(out, "family"), True, rounds)
    f = fam[-1]
    ok = (rc == 0 and fam_n > 0 and len(fam) <= len(lib) and not f.get("error")
          and (not want or want in f["console"]) and (not want_sym or want_sym in (f["symbol"] or "")))
    res.append((ok, f"{name}: the first round with the family's {fam_n} library models: {len(fam)} round(s) "
                    f"(library loop: {len(lib)}), console {len(f['console'])} B, stop {f['stop']} at {f['symbol']}"
                    f"{', ' + f['error'] if f.get('error') else ''}"))
    return name, res, time.time() - t0


def usb_run(lb, mpath, image, budget, sock, fn, timeout=300):
    """emu of `image` exporting its USB device on `sock`, `fn(client)`
    against it: fn's result, the run's exit code, --json and stderr."""
    import subprocess
    sys.path.insert(0, os.path.join(ROOT, "python"))
    from ladybug import usbip as U
    p = subprocess.Popen(proc.timed([lb, "emu", "-M", mpath, "--max-insns", str(budget), "--json", image], timeout),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    c = U.Client(sock, 60)
    try:
        r = fn(c)
    except Exception as e:  # noqa: BLE001 - reported as the check's failure
        r = {"error": f"{type(e).__name__}: {e}"}
    finally:
        c.close()
    try:
        o, e = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        o, e = p.communicate()
    try:
        j = json.loads(o)
    except ValueError:
        j = {}
    return r, p.returncode, j, e


def example(lb, name, tmp):
    """An SDK example on scaffold's first round of its family: its console."""
    image, svd, rom, budget, want = EXAMPLES[name]
    t0 = time.time()
    out = os.path.join(tmp, name)
    rc, sj, err = jrun(lb, ["scaffold", image, "--out", out, "--force", "--svd", svd])
    mpath = os.path.join(out, "machine.json")
    if rc != 0 or not os.path.exists(mpath):
        return name, [(False, f"{name}: scaffold failed: exit {rc} {err.strip()[-300:]}")], time.time() - t0
    m = json.load(open(mpath))
    if rom:
        # The family's note: the boot ROM's region takes its file.
        for reg in m.get("memory", []):
            if reg.get("name") == "bootrom":
                reg["file"] = rom
    m.pop("unmapped", None)
    sess = USB_SESSIONS.get(name)
    sock = f"@lb-library-{os.getpid()}-{name}"
    if sess:
        for p in m.get("peripherals", []):
            if p.get("model") == "usbctrl":
                p["usb"] = {"usbip": sock, "exit_on_detach": True}
    json.dump(m, open(mpath, "w"), indent=1)
    if sess:
        r, rc, j, err = usb_run(lb, mpath, image, budget, sock, sess[0])
    else:
        rc, j, err = jrun(lb, ["emu", "-M", mpath, "--max-insns", str(budget), image])
    con = j.get("console", "")
    st = j.get("stop", {})
    missing = [w for w in want if w not in con]
    ok = rc == 0 and not missing and not st.get("fault")
    line = (f"{name}: {sj.get('family')} first round ({len(sj.get('plugins', []))} library models, cpus "
            f"{m.get('cpus', 1)}): {len(con)} B of console, stop {st.get('kind')} at {st.get('symbol')}"
            + (f"; missing {missing!r}" if missing else "") + (f"; {err.strip()[-200:]}" if rc != 0 else ""))
    if sess:
        ok = ok and sess[1](r)
        line += (f"; USB/IP: {r.get('devlist')}, {len(r.get('steps', []))} control transfers "
                 f"{[s[1] for s in r.get('steps', [])]}, product {r.get('product')!r}, echoes {r.get('echo')}"
                 + (f" -- {r['error']}" if r.get("error") else ""))
    return name, [(ok, line)], time.time() - t0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the rounds' files here")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--only", help="comma-separated targets")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = proc.run([lb, "scaffold", "--help"], 60, text=True)
    if "--no-library" not in r.stdout:
        return proc.skip("library: this ladybug has no model library (before PLAN.md M28 RH-1): skipped")
    names = a.only.split(",") if a.only else list(TARGETS) + list(EXAMPLES)
    unknown = [n for n in names if n not in TARGETS and n not in EXAMPLES]
    if unknown:
        print(f"library: no target {', '.join(unknown)} (targets: {', '.join(list(TARGETS) + list(EXAMPLES))})")
        return 2
    missing = sorted({p for n in names for p in (TARGETS[n][:2] if n in TARGETS else EXAMPLES[n][:3])
                      if p and not os.path.exists(p)})
    if missing:
        return proc.skip(f"library: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-library-")
    os.makedirs(tmp, exist_ok=True)
    results = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as ex:
            for name, res, secs in ex.map(lambda n: target(lb, n, tmp, a.rounds) if n in TARGETS else example(lb, n, tmp),
                                          names):
                results.extend(res)
                print(f"  ({name}: {secs:.0f} s)")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"library: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
