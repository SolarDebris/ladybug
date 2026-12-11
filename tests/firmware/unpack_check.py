#!/usr/bin/env python3
"""`ladybug unpack` against reference extractors (PLAN.md M33 FT-1).

  unpack_check.py --ladybug L [--only NAME,...] [--keep DIR]

Each case builds or takes an image, runs `ladybug unpack --json` on it and
compares what it wrote -- every regular file's sha256, every link's target,
the directories -- with what a reference tool extracts from the same image:

  cpio-*       GNU cpio -o (newc, crc, odc) / cpio -idm
  hostile-*    archives (cpio, zip) and a UBIFS volume naming ../, absolute
               paths, a duplicate, a file through a symlink, a device:
               nothing outside DIR, nothing linked or made a device, the
               refusals listed
  dfu-*        InfiniTime's nRF DFU zip (firmware/fetch.sh --products):
               Python's zipfile; its MCUboot image: imgtool dumpinfo/verify
  mcuboot      imgtool sign (an unsigned image, hash TLV): payload, version
  esp-*        the ESP32-C3 flash images (firmware/build_esp32c3.sh):
               esptool image-info for each app/bootloader image, ESP-IDF's
               gen_esp32part.py for the partition table (offsets and sizes)
  otadata      ESP-IDF's otatool.py switching between three OTA slots, its
               otadata in a crafted flash: the slot unpack says boots
  uf2         MicroPython's Pico UF2 (fetch.sh --unpack): uf2conv.py
  trx          a TRX of a gzip kernel and a squashfs: binwalk -e
  tplink       the OpenWrt Archer C7 sysupgrade (fetch.sh --linux): binwalk's
               offsets, Python's lzma for the kernel
  seama        a crafted SEAMA in junk: binwalk's offset and size
  streams      gzip, xz and zstd streams in junk: Python's gzip/lzma, zstd
  xz-check     xz streams of each check (CRC32, CRC64, SHA-256) with one
               byte flipped -- in the data, in the check, in the index:
               `xz -t` refuses each, and so must unpack
  squashfs-*   mksquashfs with each compressor (and without fragments, with
               small blocks and fragments always, uncompressed tables), and
               the OpenWrt rootfs: unsquashfs -d, its listing's devices
  squashfs3-*  SquashFS 3.x, both byte orders: OpenWrt Kamikaze 8.09's ar71xx
               rootfs (3.0, big-endian, LZMA; fetch.sh --unpack) and images
               of the same tree from unpack/images.py's writer (zlib and
               LZMA, fragments or none, the long inodes; no 3.x mksquashfs
               here): 7-Zip's `7z x -so` and its listing's kinds
  jffs2-*      JFFS2 images of the same tree, both endians, each compressor
               (zlib, rtime, lzo, none; unpack/images.py's writer: no
               mkfs.jffs2 here) and a small one with versions, a deletion,
               a device: jefferson -d
  ubi-*        UBI images (NOR- and NAND-like, a LEB written twice; images.py's
               writer: no ubinize here) of a squashfs, a static and a
               dynamic volume: ubireader_extract_images, unsquashfs
  ubifs-*      UBIFS: OpenWrt 23.05.5's at91 ubifs-root.ubi (mkfs.ubifs and
               ubinize made it; fetch.sh --unpack) and volumes of the same
               tree from unpack/images.py's writer (each compressor, a deep
               index, bare and inside a UBI; no mkfs.ubifs here):
               ubireader_extract_files
  bcmtag      a crafted BCM63xx tag: no reference tool exists here, so a
               round trip of the writer in unpack/images.py only
  adversarial  a 4 MiB blob per format (unpack/images.py's adv_*) made to
               be quadratic to search or unbounded to decode (PLAN.md M33
               FT-1's proofreading): each within a time and a memory bound

The Python tools come from a venv (LADYBUG_UNPACK_VENV, default
.tmp/unpack-venv; tests/firmware/unpack/requirements.txt). Exit 77
(skipped) when a prerequisite is missing, saying which.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
sys.path.insert(0, os.path.join(HERE, "unpack"))
import images  # noqa: E402

SKIP = 77
OPENWRT = os.path.join(IMG, "linux", "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")
DFU = os.path.join(IMG, "dl", "products", "pinetime-mcuboot-app-dfu-1.16.1.zip")
UF2 = os.path.join(IMG, "dl", "unpack", "RPI_PICO-20241129-v1.24.1.uf2")
UF2CONV = os.path.join(IMG, "dl", "unpack", "uf2conv.py")
KAMIKAZE = os.path.join(IMG, "dl", "unpack", "openwrt-kamikaze-8.09-ar71xx-root.squashfs")
UBIFS_ROOT = os.path.join(IMG, "dl", "unpack", "openwrt-23.05.5-at91-sam9x-atmel_at91sam9263ek-ubifs-root.ubi")
ESP32C3 = os.path.join(IMG, "esp32c3")
GEN_PART = os.path.join(IMG, "_tools", "esp-idf-v5.5.6", "components", "partition_table", "gen_esp32part.py")
OTATOOL = os.path.join(IMG, "_tools", "esp-idf-v5.5.6", "components", "app_update", "otatool.py")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(p: str) -> str:
    with open(p, "rb") as f:
        return sha(f.read())


class Check:
    def __init__(self, lb: str, work: str, venv: str):
        self.lb, self.work, self.venv = lb, work, venv
        self.failed: list[str] = []
        self.passed = 0

    def tool(self, name: str) -> str:
        return os.path.join(self.venv, "bin", name)

    def ok(self, name: str, cond: bool, why: str = "") -> bool:
        if cond:
            self.passed += 1
        else:
            self.failed.append(f"{name}: {why}")
            print(f"FAIL {name}: {why}")
        return cond

    def dir(self, name: str) -> str:
        d = os.path.join(self.work, name)
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        return d

    def unpack(self, path: str, out: str, *extra: str) -> dict:
        r = subprocess.run(["timeout", "-s", "KILL", "300", self.lb, "unpack", path, "-o", out, "--json", *extra],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            j = json.loads(r.stdout)
        except ValueError:
            raise RuntimeError(f"unpack {path}: exit {r.returncode}, no JSON: {r.stderr.decode()[-500:]}")
        j["_exit"] = r.returncode
        return j


def nodes(found, depth=0):
    """Every node of a ladybug.unpack/1 tree, with its parent file record."""
    for n in found:
        yield n
        for f in n["files"]:
            yield from nodes(f.get("found", []), depth + 1)


def first(j: dict, fmt: str) -> dict | None:
    for n in nodes(j["found"]):
        if n["format"] == fmt:
            return n
    return None


def ref_tree(d: str) -> dict:
    """{relpath: ("file", sha) | ("link", target) | ("dir",)} of an extraction."""
    out = {}
    for base, dirs, files in os.walk(d):
        for n in dirs + files:
            p = os.path.join(base, n)
            rel = os.path.relpath(p, d)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir",)
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", sha_file(p))
            else:
                out[rel] = ("node",)
    return out


def norm(p: str) -> str:
    return "/".join(c for c in p.split("/") if c not in ("", "."))


def our_tree(node: dict, out: str) -> tuple[dict, list]:
    """The same map from a node's files, each written file's bytes read back
    from disk; and the records that disagree with their own sha256."""
    t, bad = {}, []
    for f in node["files"]:
        rel = norm(f["path"])
        if f["kind"] == "file":
            if f.get("out") is None:
                t[rel] = ("unwritten", f.get("refused") or f.get("bad"))
                continue
            got = sha_file(os.path.join(out, f["out"]))
            if got != f["sha256"]:
                bad.append(rel)
            t[rel] = ("file", got)
        elif f["kind"] == "symlink":
            t[rel] = ("link", f["target"])
        elif f["kind"] == "dir":
            t[rel] = ("dir",)
        else:
            t[rel] = ("node",)
    # Directories implied by a file's path.
    for rel in list(t):
        parts = rel.split("/")
        for i in range(1, len(parts)):
            t.setdefault("/".join(parts[:i]), ("dir",))
    return t, bad


def compare_tree(c: Check, name: str, node: dict | None, out: str, ref: dict, nodes_ok: bool = True) -> None:
    if not c.ok(name, node is not None, "nothing found"):
        return
    ours, bad = our_tree(node, out)
    c.ok(f"{name} sha256 fields", not bad, f"{bad[:5]}")
    if not nodes_ok:
        ref = {k: v for k, v in ref.items() if v != ("node",)}
        ours = {k: v for k, v in ours.items() if v != ("node",)}
    missing = sorted(k for k in ref if k not in ours)
    extra = sorted(k for k in ours if k not in ref)
    diff = sorted(k for k in ref if k in ours and ours[k] != ref[k])
    c.ok(f"{name} tree", not missing and not extra and not diff,
         f"missing {missing[:5]} extra {extra[:5]} differ {[(k, ours[k], ref[k]) for k in diff[:3]]}")
    nfiles = sum(1 for v in ref.values() if v[0] == "file")
    print(f"  {name}: {nfiles} files, {len(ref)} names against the reference")


def mode_bits(s: str) -> int:
    """ls's ten characters ("-rwsr-xr-t") as permission bits."""
    m = 0
    for i, ch in enumerate(s[1:10]):
        special = 0o4000 >> (i // 3)
        if ch in "rwx":
            m |= 1 << (8 - i)
        elif ch in "st":
            m |= (1 << (8 - i)) | special
        elif ch in "ST":
            m |= special
    return m


def compare_modes(c: Check, name: str, node: dict | None, ref: dict) -> None:
    """Every file's and directory's permission bits against the
    reference's {path: bits}. (Owners are not compared: unpack records
    none.)"""
    if node is None:
        return
    ours = {norm(f["path"]): int(f["mode"], 8) for f in node["files"] if "mode" in f and f["kind"] in ("file", "dir")}
    missing = sorted(k for k in ref if k not in ours)
    diff = sorted(k for k in ref if k in ours and ours[k] != ref[k])
    c.ok(f"{name} modes", bool(ref) and not missing and not diff,
         f"{len(ref)} in the reference; no mode for {missing[:5]}; differ {[(k, oct(ours[k]), oct(ref[k])) for k in diff[:3]]}")


def source_tree(d: str) -> None:
    """Files of awkward sizes, nested directories, links, a hard link pair,
    an empty directory."""
    os.makedirs(os.path.join(d, "bin"))
    os.makedirs(os.path.join(d, "etc", "init.d"))
    os.makedirs(os.path.join(d, "empty"))
    os.makedirs(os.path.join(d, "usr", "lib", "deep", "er"))
    for i, n in enumerate([0, 1, 3, 4095, 4096, 4097, 70000, 300000]):
        with open(os.path.join(d, "usr", "lib", f"f{n}"), "wb") as f:
            f.write(images.payload(n, i + 100))
    with open(os.path.join(d, "bin", "busybox"), "wb") as f:
        f.write(images.payload(150000, 7))
    with open(os.path.join(d, "etc", "init.d", "rcS"), "w") as f:
        f.write("#!/bin/sh\necho hello\n")
    with open(os.path.join(d, "usr", "lib", "deep", "er", "x"), "w") as f:
        f.write("deep")
    os.symlink("busybox", os.path.join(d, "bin", "sh"))
    os.symlink("/bin/busybox", os.path.join(d, "bin", "ls"))
    os.symlink("../../etc/init.d/rcS", os.path.join(d, "usr", "lib", "rc"))
    os.link(os.path.join(d, "bin", "busybox"), os.path.join(d, "bin", "hard"))


# --- cases ---------------------------------------------------------------------

def case_cpio(c: Check) -> None:
    d = c.dir("cpio")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    names = subprocess.run(["find", "."], cwd=src, stdout=subprocess.PIPE, check=True).stdout
    names = b"\n".join(sorted(names.split(b"\n"))[1:]) + b"\n"
    for fmt in ("newc", "crc", "odc"):
        arc = os.path.join(d, f"a.{fmt}.cpio")
        with open(arc, "wb") as f:
            subprocess.run(["cpio", "-o", "--quiet", "-H", fmt], cwd=src, input=names, stdout=f, check=True)
        ref = os.path.join(d, f"ref-{fmt}")
        os.makedirs(ref)
        with open(arc, "rb") as f:
            subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], cwd=ref, stdin=f, check=True)
        out = os.path.join(d, f"out-{fmt}")
        j = c.unpack(arc, out)
        compare_tree(c, f"cpio-{fmt}", first(j, "cpio"), out, ref_tree(ref))


def no_escape(c: Check, name: str, parent: str, out: str) -> None:
    c.ok(f"{name} nothing beside DIR", sorted(os.listdir(parent)) == ["out"], f"{os.listdir(parent)}")
    for base, dirs, files in os.walk(out):
        for n in dirs + files:
            st = os.lstat(os.path.join(base, n))
            c.ok(f"{name} {n} is a plain file or directory",
                 stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), oct(st.st_mode))


def case_hostile(c: Check) -> None:
    d = c.dir("hostile")
    for kind, data in [("cpio", images.hostile_cpio()),
                       ("zip", images.zip_named([("../zipescape", b"x"), ("/abs/zip", b"abs"), ("ok/file", b"ok"),
                                                 ("ok/../../zipescape2", b"y"), ("ok/file", b"again")])),
                       ("ubifs", images.hostile_ubifs())]:
        arc = os.path.join(d, f"h.{kind}")
        with open(arc, "wb") as f:
            f.write(data)
        parent = os.path.join(d, f"p-{kind}")
        os.makedirs(parent)
        out = os.path.join(parent, "out")
        j = c.unpack(arc, out)
        n = first(j, kind)
        if not c.ok(f"hostile-{kind}", n is not None, "nothing found"):
            continue
        no_escape(c, f"hostile-{kind}", parent, out)
        refused = [f["path"] for f in n["files"] if f.get("refused")]
        want = 3
        c.ok(f"hostile-{kind} refusals", len(refused) == want, f"{refused}")
        written = [f["out"] for f in n["files"] if f.get("out") and f["kind"] == "file"]
        c.ok(f"hostile-{kind} the rest inside", all(os.path.isfile(os.path.join(out, w)) for w in written)
             and len(written) >= 2, f"{written}")


def case_dfu(c: Check) -> None:
    if not os.path.exists(DFU):
        c.ok("dfu", False, f"{DFU} missing (firmware/fetch.sh --products)")
        return
    d = c.dir("dfu")
    out = os.path.join(d, "out")
    j = c.unpack(DFU, out)
    z = first(j, "zip")
    ref = os.path.join(d, "ref")
    with zipfile.ZipFile(DFU) as zf:
        zf.extractall(ref)
    compare_tree(c, "dfu-zip", z, out, ref_tree(ref))
    c.ok("dfu-manifest", z is not None and z["facts"].get("nrf_dfu") is True, "not seen as a DFU package")
    m = first(j, "mcuboot")
    app = os.path.join(ref, "pinetime-mcuboot-app-image-1.16.1.bin")
    mcuboot_against_imgtool(c, "dfu-mcuboot", m, out, app)


def mcuboot_against_imgtool(c: Check, name: str, m: dict | None, out: str, img: str) -> None:
    if not c.ok(name, m is not None, "no mcuboot found"):
        return
    info = subprocess.run([c.tool("imgtool"), "dumpinfo", img], stdout=subprocess.PIPE, text=True).stdout
    hdr = int(re.search(r"hdr_size:\s+(0x[0-9a-f]+)", info).group(1), 16)
    size = int(re.search(r"img_size:\s+(0x[0-9a-f]+)", info).group(1), 16)
    ver = re.search(r"version:\s+(\S+)", info).group(1)
    with open(img, "rb") as f:
        raw = f.read()
    body = [f for f in m["files"] if f["path"] == "image.bin"][0]
    c.ok(f"{name} payload", body["sha256"] == sha(raw[hdr:hdr + size]) and body["offset"] == hdr,
         f"offset {body['offset']} vs {hdr}")
    c.ok(f"{name} version", m["facts"]["version"] == ver, f"{m['facts']['version']} vs {ver}")
    v = subprocess.run([c.tool("imgtool"), "verify", img], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
    c.ok(f"{name} hash", m["facts"].get("sha256_ok") == ("correctly validated" in v), v[-200:])


def case_mcuboot(c: Check) -> None:
    d = c.dir("mcuboot")
    body = os.path.join(d, "body.bin")
    with open(body, "wb") as f:
        f.write(images.payload(40000, 3))
    img = os.path.join(d, "signed.bin")
    subprocess.run([c.tool("imgtool"), "sign", "--header-size", "0x200", "--pad-header", "--align", "4",
                    "--version", "1.2.3+5", "--slot-size", "0x20000", body, img], check=True,
                   stdout=subprocess.DEVNULL)
    out = os.path.join(d, "out")
    j = c.unpack(img, out)
    mcuboot_against_imgtool(c, "mcuboot", first(j, "mcuboot"), out, img)


def node_bytes(path: str, n: dict) -> bytes:
    with open(path, "rb") as f:
        f.seek(n["offset"])
        return f.read(n["size"])


def esp_against_esptool(c: Check, name: str, n: dict, data: bytes) -> None:
    d = c.dir(name)
    p = os.path.join(d, "img.bin")
    with open(p, "wb") as f:
        f.write(data)
    info = subprocess.run([c.tool("esptool"), "image-info", p], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True).stdout
    segs = [(int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
            for m in re.finditer(r"^\s+(\d+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)", info, re.M)]
    ours = [f for f in n["files"] if f["path"].startswith("segment")]
    good = len(segs) == len(ours) and len(segs) > 0
    for (i, ln, addr, off), f in zip(segs, ours):
        good = good and f["path"] == f"segment{i}-0x{addr:08x}.bin" and f["size"] == ln and \
            f["offset"] == off + 8 and f["sha256"] == sha(data[off + 8:off + 8 + ln])
    c.ok(f"{name} segments", good, f"esptool {segs[:3]} ours {[(f['path'], f['size'], f['offset']) for f in ours[:3]]}")
    c.ok(f"{name} checksum", n["facts"]["checksum_ok"] == ("(valid)" in info.split("Checksum:")[1].split("\n")[0]),
         info[-300:])
    if "Validation hash" in info:
        c.ok(f"{name} hash", n["facts"].get("sha256_ok") == ("(valid)" in info.split("Validation hash:")[1].split("\n")[0]),
             "")
    m = re.search(r"Project name: (\S+)", info)
    if m:
        c.ok(f"{name} project", n["facts"].get("project") == m.group(1), f"{n['facts'].get('project')}")


def case_esp(c: Check) -> None:
    flashes = sorted(os.path.join(ESP32C3, d, "flash.bin") for d in os.listdir(ESP32C3)) if os.path.isdir(ESP32C3) else []
    flashes = [f for f in flashes if os.path.exists(f)]
    if not c.ok("esp", flashes != [], f"no {ESP32C3}/*/flash.bin (firmware/build_esp32c3.sh)"):
        return
    for fl in flashes[:3]:
        app = os.path.basename(os.path.dirname(fl))
        d = c.dir(f"esp-{app}")
        out = os.path.join(d, "out")
        j = c.unpack(fl, out)
        boot = [n for n in j["found"] if n["format"] == "esp-image"]
        if c.ok(f"esp-{app} bootloader", len(boot) == 1 and boot[0]["offset"] == 0, "no image at 0"):
            esp_against_esptool(c, f"esp-{app}-boot", boot[0], node_bytes(fl, boot[0]))
        pt = [n for n in j["found"] if n["format"] == "esp-partitions"]
        if not c.ok(f"esp-{app} table", len(pt) == 1 and pt[0]["offset"] == 0x8000, "no table at 0x8000"):
            continue
        csv = subprocess.run([sys.executable, "-I", GEN_PART, "-q", os.path.join(os.path.dirname(fl), "partition-table.bin")],
                             stdout=subprocess.PIPE, text=True).stdout
        rows = [l.split(",") for l in csv.splitlines() if l and not l.startswith("#")]
        facts = pt[0]["facts"]
        for r in rows:
            fact = facts.get(f"partition {r[0]}", "")
            # "nvs 0x00009000 24576 bytes" against nvs,data,nvs,0x9000,24K,
            f = fact.split(" ")
            c.ok(f"esp-{app} partition {r[0]}", len(f) == 4 and int(f[1], 16) == int(r[3], 0) and
                 int(f[2]) == csv_size(r[4]), f"{fact} vs {r}")
        with open(fl, "rb") as f:
            flash = f.read()
        for f in pt[0]["files"]:
            if f.get("bad"):
                continue
            c.ok(f"esp-{app} {f['path']} bytes", f["sha256"] == sha(flash[f["offset"]:f["offset"] + f["size"]]), "")
            for sub in f.get("found", []):
                if sub["format"] == "esp-image":
                    with open(os.path.join(out, f["out"]), "rb") as fh:
                        fh.seek(sub["offset"])
                        esp_against_esptool(c, f"esp-{app}-{f['path']}", sub, fh.read(sub["size"]))


def csv_size(s: str) -> int:
    """gen_esp32part.py's CSV size: hex, decimal, or with K or M."""
    s = s.strip()
    mult = {"k": 1024, "m": 1024 * 1024}.get(s[-1:].lower(), 1)
    return int(s[:-1] if mult > 1 else s, 0) * mult


def case_otadata(c: Check) -> None:
    """Which OTA slot boots, against ESP-IDF's otatool.py: it writes the
    otadata that switches to a slot (switch_ota_partition: its sequence
    number arithmetic and CRC); unpack must name that slot. otatool reads
    and writes the flash over a serial port: its target is replaced by
    one that keeps the partition table and the otadata in memory."""
    d = c.dir("otadata")
    for p in (os.path.dirname(GEN_PART), os.path.dirname(OTATOOL)):
        if p not in sys.path:
            sys.path.insert(0, p)
    import gen_esp32part as gen  # noqa: E402
    import otatool  # noqa: E402
    otatool.quiet = True
    parts = [("nvs", 1, 2, 0x9000, 0x4000, 0), ("otadata", 1, 0, 0xD000, 0x2000, 0),
             ("phy_init", 1, 1, 0xF000, 0x1000, 0), ("ota_0", 0, 0x10, 0x10000, 0x10000, 0),
             ("ota_1", 0, 0x11, 0x20000, 0x10000, 0), ("ota_2", 0, 0x12, 0x30000, 0x10000, 0)]
    table = images.esp_partitions(parts)

    class Target:
        partition_table = gen.PartitionTable.from_binary(table)
        written = b""

        def write_partition(self, _which, path):
            with open(path, "rb") as f:
                self.written = f.read()

    t = otatool.OtatoolTarget.__new__(otatool.OtatoolTarget)
    t.target, t.spi_flash_sec_size, t.otadata = Target(), otatool.SPI_FLASH_SEC_SIZE, b"\xff" * 0x2000
    app = images.esp_image([(0x42000020, images.payload(256, 50))], 0x42000020)
    for step, slot in enumerate([1, 2, 0, 0, 2, 1, 1, 0, 2]):
        t.switch_ota_partition(slot)
        t.otadata = t.target.written
        flash = images.esp_flash({0xD000: t.otadata, 0x10000: app, 0x20000: app, 0x30000: app}, table, b"", 0x40000)
        p = os.path.join(d, f"flash{step}.bin")
        with open(p, "wb") as f:
            f.write(flash)
        j = c.unpack(p, os.path.join(d, f"out{step}"))
        pt = first(j, "esp-partitions")
        got = pt["facts"].get("ota_boot") if pt else None
        c.ok(f"otadata step {step}", got == f"ota_{slot}", f"otatool switched to ota_{slot}, unpack says {got}")


def case_adversarial(c: Check) -> None:
    """Each format's adversarial blob: bounded time (the Debug build, a
    generous bound: the quadratic search took hours at this size) and
    bounded memory (the input, what --max-bytes lets a decoder hold --
    decomp.memoryFor -- and the output twice over, plus the process)."""
    d = c.dir("adversarial")
    n = 4 << 20
    for name in images.ADVERSARIAL:
        p = os.path.join(d, f"{name}.bin")
        # Made in a child: ru_maxrss counts what the forking process held
        # (until exec), and making the gzip and xz blobs grows this one.
        subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import images; "
                        "open(sys.argv[3], 'wb').write(images.ADVERSARIAL[sys.argv[2]](int(sys.argv[4])))",
                        os.path.join(HERE, "unpack"), name, p, str(n)], check=True)
        # JFFS2's tree fails under a small budget: the case where every
        # later node was searched from again.
        # The many-names images with the default budget: 16 MiB would stop
        # the unfixed reader early, and it is the time that is bounded.
        mb = 4096 if name == "jffs2" else 1 << 30 if name.endswith("-names") or name.endswith("-dup") else 16 << 20
        out = os.path.join(d, f"out-{name}")
        t0 = time.time()
        proc = subprocess.Popen(["timeout", "-s", "KILL", "300", c.lb, "unpack", p, "-o", out, "--json",
                                 "--max-bytes", str(mb)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _, status, ru = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        secs = time.time() - t0
        rss = ru.ru_maxrss * 1024
        bound = n + 4 * (mb + (1 << 20)) + (16 << 20) + 2 * mb + (96 << 20)
        c.ok(f"adversarial {name} runs", proc.returncode in (0, 1), f"exit {proc.returncode}")
        c.ok(f"adversarial {name} time", secs < 60, f"{secs:.1f} s")
        c.ok(f"adversarial {name} memory", rss < bound, f"{rss >> 20} MiB, bound {bound >> 20} MiB")
        print(f"  adversarial {name}: {secs:.2f} s, {rss >> 20} MiB (--max-bytes {mb})")
        shutil.rmtree(out, ignore_errors=True)


def case_uf2(c: Check) -> None:
    if not c.ok("uf2", os.path.exists(UF2) and os.path.exists(UF2CONV), "firmware/fetch.sh --unpack not run"):
        return
    d = c.dir("uf2")
    ref = os.path.join(d, "ref.bin")
    subprocess.run([c.tool("python"), "-I", UF2CONV, UF2, "-o", ref], check=True, stdout=subprocess.DEVNULL)
    out = os.path.join(d, "out")
    j = c.unpack(UF2, out)
    n = first(j, "uf2")
    if c.ok("uf2 found", n is not None and len(n["files"]) == 1, "no uf2"):
        c.ok("uf2 image", n["files"][0]["sha256"] == sha_file(ref), n["files"][0]["path"])


def case_trx(c: Check) -> None:
    d = c.dir("trx")
    kernel = gzip.compress(images.payload(60000, 5), mtime=0)
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    subprocess.run(["mksquashfs", src, os.path.join(d, "root.sqfs"), "-comp", "xz", "-noappend", "-quiet",
                    "-no-progress"], check=True, stdout=subprocess.DEVNULL)
    with open(os.path.join(d, "root.sqfs"), "rb") as f:
        rootfs = f.read()
    loader = images.payload(1000, 7)
    p = os.path.join(d, "fw.trx")
    with open(p, "wb") as f:
        f.write(images.trx([loader, kernel, rootfs]))
    subprocess.run(["timeout", "-s", "KILL", "120", "binwalk", "-q", "-e", "-C", os.path.join(d, "bw"), p],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ref = {}
    for base, _, files in os.walk(os.path.join(d, "bw")):
        for n in files:
            m = re.match(r"partition_(\d+)\.bin", n)
            if m:
                ref[int(m.group(1))] = sha_file(os.path.join(base, n))
    out = os.path.join(d, "out")
    j = c.unpack(p, out)
    t = first(j, "trx")
    ours = {int(f["path"][len("partition"):]): f["sha256"] for f in t["files"]} if t else {}
    c.ok("trx parts", ours == ref and len(ref) == 3, f"ours {ours} binwalk {ref}")
    c.ok("trx crc", t is not None and t["facts"]["crc_ok"] is True, "")
    gz = first(j, "gzip")
    c.ok("trx kernel gunzipped", gz is not None and gz["files"][0]["sha256"] == sha(gzip.decompress(kernel)), "")
    os.makedirs(os.path.join(d, "sq"))
    compare_squash(c, "trx rootfs", first(j, "squashfs"), out, os.path.join(d, "root.sqfs"), os.path.join(d, "sq"))


def case_tplink(c: Check) -> None:
    if not c.ok("tplink", os.path.exists(OPENWRT), f"{OPENWRT} missing (firmware/fetch.sh --linux)"):
        return
    d = c.dir("tplink")
    scan = subprocess.run(["timeout", "-s", "KILL", "120", "binwalk", OPENWRT], stdout=subprocess.PIPE, text=True).stdout
    hits = {m.group(2).split(",")[0].strip(): int(m.group(1)) for m in re.finditer(r"^(\d+)\s+0x[0-9A-F]+\s+(.*)$", scan, re.M)}
    out = os.path.join(d, "out")
    j = c.unpack(OPENWRT, out)
    t = first(j, "tplink")
    if not c.ok("tplink header", t is not None and t["offset"] == 0, "no TP-Link header at 0"):
        return
    parts = {f["path"]: f for f in t["files"]}
    c.ok("tplink kernel at binwalk's LZMA", parts["kernel"]["offset"] == hits.get("LZMA compressed data"),
         f"{parts['kernel']['offset']} vs {hits}")
    c.ok("tplink rootfs at binwalk's SquashFS", parts["rootfs"]["offset"] == hits.get("SquashFS file system"),
         f"{parts['rootfs']['offset']} vs {hits}")
    with open(OPENWRT, "rb") as f:
        raw = f.read()
    k = parts["kernel"]
    ref = lzma.decompress(raw[k["offset"]:k["offset"] + k["size"]], format=lzma.FORMAT_ALONE)
    lz = first(j, "lzma")
    c.ok("tplink kernel unlzma'd", lz is not None and lz["files"][0]["sha256"] == sha(ref), "")


def case_seama(c: Check) -> None:
    d = c.dir("seama")
    image = images.payload(9000, 8)
    p = os.path.join(d, "fw.bin")
    with open(p, "wb") as f:
        f.write(b"\xff" * 256 + images.seama(image, ["dev=/dev/mtdblock/1", "type=firmware"]) + b"\0" * 64)
    scan = subprocess.run(["timeout", "-s", "KILL", "120", "binwalk", p], stdout=subprocess.PIPE, text=True).stdout
    m = re.search(r"^(\d+)\s+\S+\s+SEAMA firmware header, header size: (\d+) bytes, data size: (\d+)", scan, re.M)
    j = c.unpack(p, os.path.join(d, "out"))
    s = first(j, "seama")
    if c.ok("seama found", s is not None and m is not None, f"ours {s is not None}, binwalk {scan[-300:]}"):
        img = s["files"][0]
        c.ok("seama at binwalk's offset and size", s["offset"] == int(m.group(1)) and
             img["offset"] == int(m.group(2)) and img["size"] == int(m.group(3)) and img["sha256"] == sha(image),
             f"{s['offset']} {img['offset']} {img['size']} vs {m.groups()}")
        c.ok("seama md5", s["facts"]["md5_ok"] is True, "")


def case_streams(c: Check) -> None:
    d = c.dir("streams")
    data = images.payload(100000, 9)
    zst = subprocess.run(["zstd", "-q", "-c"], input=data, stdout=subprocess.PIPE, check=True).stdout
    blob = (b"\0" * 100 + gzip.compress(data, mtime=0) + b"\xee" * 33 + lzma.compress(data) + b"\x11" * 7 + zst + b"\0" * 9)
    p = os.path.join(d, "s.bin")
    with open(p, "wb") as f:
        f.write(blob)
    j = c.unpack(p, os.path.join(d, "out"))
    got = sorted((n["format"], n["files"][0]["sha256"]) for n in j["found"])
    want = sorted([("gzip", sha(gzip.decompress(gzip.compress(data)))), ("xz", sha(lzma.decompress(lzma.compress(data)))),
                   ("zstd", sha(data))])
    c.ok("streams", got == want, f"{got}")


def case_xz_check(c: Check) -> None:
    """A block's check is verified: what `xz -t` refuses, unpack does not
    unpack. (One difference is allowed for, and counted: the decoder does
    not ask that a chunk's range coder end at zero, so a flip in a chunk's
    last byte can decode to the same bytes, which pass their check; xz
    refuses the stream all the same. Never different bytes.)"""
    d = c.dir("xz-check")
    data = images.payload(100000, 9)
    want = sha(data)
    for check, clen in (("crc32", 4), ("crc64", 8), ("sha256", 32)):
        z = subprocess.run(["xz", "-c", f"--check={check}", "--block-size=40000"], input=data, stdout=subprocess.PIPE,
                           check=True).stdout
        index_at = len(z) - 12 - (int.from_bytes(z[-8:-4], "little") + 1) * 4
        # Through the stream, each byte of the last block's check, the index.
        places = [len(z) * k // 23 for k in range(1, 23)] + list(range(index_at - clen, index_at)) + [index_at + 2]
        same = refused = 0
        for pos in places:
            b = bytearray(z)
            b[pos] ^= 0x04
            p = os.path.join(d, f"{check}-{pos}.xz")
            with open(p, "wb") as f:
                f.write(b)
            xz_ok = subprocess.run(["xz", "-t", "-q", "-q", p]).returncode == 0
            j = c.unpack(p, os.path.join(d, f"out-{check}-{pos}"))
            got = [n["files"][0].get("sha256") for n in j["found"] if n["format"] == "xz"]
            if xz_ok:
                c.ok(f"xz-check {check} byte {pos}", False, "xz -t accepts a flipped stream")
            elif not got:
                refused += 1
            elif got == [want]:
                same += 1
            else:
                c.ok(f"xz-check {check} byte {pos}", False, "xz -t refuses it; unpack wrote other bytes")
        c.ok(f"xz-check {check}", refused + same == len(places) and same <= 2 and refused >= len(places) - 2,
             f"{refused} refused, {same} the same bytes, of {len(places)}")
        in_check = sum(1 for pos in range(index_at - clen, index_at))
        print(f"  xz-check {check}: {refused} of {len(places)} flips refused as xz -t does ({in_check} in the check itself), "
              f"{same} decoded to the same bytes")
        # The stream as xz made it is unpacked.
        p = os.path.join(d, f"{check}.xz")
        with open(p, "wb") as f:
            f.write(z)
        j = c.unpack(p, os.path.join(d, f"out-{check}"))
        c.ok(f"xz-check {check} intact", [n["files"][0].get("sha256") for n in j["found"] if n["format"] == "xz"] == [want], "")


def case_bcmtag(c: Check) -> None:
    print("  bcmtag: no reference tool here (binwalk has no BCM63xx tag); a round trip of the writer only")
    d = c.dir("bcmtag")
    rootfs, kernel = images.payload(5000, 10), images.payload(3000, 11)
    p = os.path.join(d, "fw.bin")
    with open(p, "wb") as f:
        f.write(images.bcmtag(rootfs, kernel))
    j = c.unpack(p, os.path.join(d, "out"))
    t = first(j, "bcmtag")
    got = {f["path"]: f["sha256"] for f in t["files"]} if t else {}
    c.ok("bcmtag", got == {"rootfs": sha(rootfs), "kernel": sha(kernel)} and t["facts"]["header_crc_ok"], f"{got}")


def unsquash(c: Check, img: str, ref: str) -> dict:
    """unsquashfs's tree (devices it cannot make as a user are left out of
    both sides), and its listing's device numbers."""
    subprocess.run(["timeout", "-s", "KILL", "300", "unsquashfs", "-q", "-n", "-no-xattrs", "-d", ref, img],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ref_tree(ref)


def squash_devices(img: str) -> dict:
    out = subprocess.run(["unsquashfs", "-lls", "-d", "", img], stdout=subprocess.PIPE, text=True).stdout
    devs = {}
    for m in re.finditer(r"^([cb])\S+\s+\S+\s+(\d+),\s+(\d+)\s+\S+\s+\S+\s+/?(.*)$", out, re.M):
        devs[norm(m.group(4))] = ("chardev" if m.group(1) == "c" else "blockdev", int(m.group(2)), int(m.group(3)))
    return devs


def squash_modes(img: str) -> dict:
    out = subprocess.run(["unsquashfs", "-lls", "-d", "", img], stdout=subprocess.PIPE, text=True).stdout
    modes = {}
    for m in re.finditer(r"^([-d][-rwxsStT]{9}) \S+\s+\d+ \d{4}-\d\d-\d\d \d\d:\d\d /(.+)$", out, re.M):
        modes[norm(m.group(2))] = mode_bits(m.group(1))
    return modes


def compare_squash(c: Check, name: str, node: dict | None, out: str, img: str, d: str) -> None:
    compare_tree(c, name, node, out, unsquash(c, img, os.path.join(d, "ref")), nodes_ok=False)
    compare_modes(c, name, node, squash_modes(img))
    if node is None:
        return
    ours = {norm(f["path"]): (f["kind"], f.get("major"), f.get("minor")) for f in node["files"]
            if f["kind"] in ("chardev", "blockdev")}
    c.ok(f"{name} devices", ours == squash_devices(img), f"{ours} vs {squash_devices(img)}")


def case_squashfs(c: Check) -> None:
    d = c.dir("squashfs")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    with open(os.path.join(src, "usr", "lib", "sparse"), "wb") as f:
        f.write(b"\0" * 400000 + b"tail")
    pseudo = ["-p", "dev d 755 0 0", "-p", "dev/console c 600 0 0 5 1", "-p", "dev/sda b 660 0 0 8 0"]
    variants = [(comp, comp, []) for comp in ("gzip", "lzo", "lz4", "xz", "zstd", "lzma")]
    variants += [("gzip-nofrag", "gzip", ["-no-fragments"]),
                 ("xz-4k-allfrag", "xz", ["-always-use-fragments", "-b", "4096"]),
                 ("zstd-uncompressed", "zstd", ["-noI", "-noD", "-noF"])]
    for tag, comp, extra in variants:
        img = os.path.join(d, f"{tag}.sqfs")
        subprocess.run(["mksquashfs", src, img, "-comp", comp, "-noappend", "-quiet", "-no-progress", *pseudo, *extra],
                       check=True, stdout=subprocess.DEVNULL)
        sub = os.path.join(d, tag)
        os.makedirs(sub)
        out = os.path.join(sub, "out")
        j = c.unpack(img, out)
        compare_squash(c, f"squashfs-{tag}", first(j, "squashfs"), out, img, sub)
    # The OpenWrt rootfs, found inside the TP-Link file.
    if os.path.exists(OPENWRT):
        out = os.path.join(d, "ow-out")
        j = c.unpack(OPENWRT, out)
        t = first(j, "tplink")
        sq = first(j, "squashfs")
        if c.ok("squashfs-openwrt found", t is not None and sq is not None, "no squashfs in the rootfs"):
            rootfs = [f for f in t["files"] if f["path"] == "rootfs"][0]
            img = os.path.join(d, "ow.sqfs")
            with open(OPENWRT, "rb") as f:
                f.seek(rootfs["offset"] + sq["offset"])
                data = f.read(sq["size"])
            with open(img, "wb") as f:
                f.write(data)
            os.makedirs(os.path.join(d, "ow"))
            compare_squash(c, "squashfs-openwrt", sq, out, img, os.path.join(d, "ow"))


def sevenzip_tree(img: str, modes: dict) -> dict:
    """7-Zip's tree of a SquashFS: its technical listing for what each
    name is and how long, `7z x -so` for the bytes -- every file's
    contents and every link's target, one after another in the listing's
    order. (Extracted to a directory, 7-Zip rewrites a link's absolute
    target and drops one that climbs out, so the disk is not asked.)
    `modes` is filled with each file's and directory's permission bits."""
    lst = subprocess.run(["timeout", "-s", "KILL", "300", "7z", "l", "-slt", img], stdout=subprocess.PIPE,
                         text=True, errors="surrogateescape").stdout
    data = subprocess.run(["timeout", "-s", "KILL", "300", "7z", "x", "-so", img], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL).stdout
    out, pos = {}, 0
    modes.clear()
    for block in lst.split("----------", 1)[-1].split("\n\n"):
        f = dict(l.split(" = ", 1) for l in block.splitlines() if " = " in l)
        if "Path" not in f or "Mode" not in f:
            continue
        rel, kind = norm(f["Path"]), f["Mode"][0]
        if kind in "d-":
            modes[rel] = mode_bits(f["Mode"])
        if kind == "d":
            out[rel] = ("dir",)
            continue
        body = data[pos:pos + int(f["Size"])]
        pos += len(body)
        if kind == "l":
            out[rel] = ("link", body.decode(errors="surrogateescape"))
        elif kind == "-":
            out[rel] = ("file", sha(body))
        else:
            out[rel] = ("node",)
    if pos != len(data):
        raise RuntimeError(f"7z gave {len(data)} bytes for a listing of {pos}")
    return out


def case_squashfs3(c: Check) -> None:
    d = c.dir("squashfs3")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    extra = [("console", 5, 0o600, 5, 1), ("sda", 4, 0o660, 8, 0), ("pipe", 6, 0o644, 0, 0)]
    variants = [("be-zlib", ">", {}), ("le-zlib", "<", {}),
                ("be-lzma", ">", dict(comp="lzma", block=65536)), ("le-lzma-check", "<", dict(comp="lzma", check=True)),
                ("be-long-3.1", ">", dict(long=True, minor=1)), ("le-long-nofrag", "<", dict(long=True, fragments=False)),
                ("be-none", ">", dict(comp="none")), ("le-64k", "<", dict(block=65536))]
    imgs = []
    for tag, endian, kw in variants:
        s = images.Squashfs3(endian, **kw)
        s.add_tree(src, extra)
        p = os.path.join(d, f"{tag}.sqfs")
        with open(p, "wb") as f:
            f.write(s.image())
        imgs.append((tag, p, endian == ">", kw.get("comp", "zlib")))
    if c.ok("squashfs3-kamikaze present", os.path.exists(KAMIKAZE), f"{KAMIKAZE} missing (firmware/fetch.sh --unpack)"):
        imgs.append(("kamikaze", KAMIKAZE, True, "lzma"))
    for tag, p, be, comp in imgs:
        sub = os.path.join(d, tag)
        os.makedirs(sub)
        out = os.path.join(sub, "out")
        j = c.unpack(p, out)
        node = first(j, "squashfs")
        modes: dict = {}
        compare_tree(c, f"squashfs3-{tag}", node, out, sevenzip_tree(p, modes), nodes_ok=False)
        compare_modes(c, f"squashfs3-{tag}", node, modes)
        if node is None:
            continue
        facts = node["facts"]
        c.ok(f"squashfs3-{tag} facts", facts.get("big_endian") is be and facts.get("compression") == comp and
             facts.get("version", "").startswith("3."), f"{facts}")
        if tag != "kamikaze":
            devs = {norm(f["path"]): (f["kind"], f.get("major"), f.get("minor")) for f in node["files"]
                    if f["kind"] in ("chardev", "blockdev", "fifo")}
            c.ok(f"squashfs3-{tag} devices", devs == {"console": ("chardev", 5, 1), "sda": ("blockdev", 8, 0),
                                                       "pipe": ("fifo", None, None)}, f"{devs}")


def case_jffs2(c: Check) -> None:
    d = c.dir("jffs2")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    imgs = []
    for endian, tag in (("<", "le"), (">", "be")):
        for compr in ("zlib", "rtime", "lzo", "none"):
            j = images.Jffs2(endian)
            j.add_tree(src, compr)
            imgs.append((f"{tag}-{compr}", j.image(), set()))
        # jefferson extracts a deleted name ("gone": a later dirent of
        # inode 0); the kernel does not, nor does unpack. Left out.
        imgs.append((f"{tag}-small", images.jffs2_small(endian), {"gone"}))
    for tag, data, skip in imgs:
        p = os.path.join(d, f"{tag}.jffs2")
        with open(p, "wb") as f:
            f.write(data)
        ref = os.path.join(d, f"ref-{tag}")
        subprocess.run(["timeout", "-s", "KILL", "120", c.tool("jefferson"), "-d", ref, p],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = os.path.join(d, f"out-{tag}")
        j = c.unpack(p, out)
        node = first(j, "jffs2")
        r = {k: v for k, v in ref_tree(ref).items() if k not in skip}
        compare_tree(c, f"jffs2-{tag}", node, out, r, nodes_ok=False)
        if node is not None and tag.endswith("small"):
            c.ok(f"jffs2-{tag} deleted", all(norm(f["path"]) != "gone" for f in node["files"]), "gone listed")


def case_ubi(c: Check) -> None:
    d = c.dir("ubi")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    sq = os.path.join(d, "root.sqfs")
    subprocess.run(["mksquashfs", src, sq, "-comp", "xz", "-noappend", "-quiet", "-no-progress"], check=True,
                   stdout=subprocess.DEVNULL)
    with open(sq, "rb") as f:
        root = f.read()
    for tag, kw in (("nor", dict(peb=0x10000, vid_off=64, data_off=128)),
                    ("nand", dict(peb=0x20000, vid_off=2048, data_off=4096, stale=True)),
                    ("small", dict(peb=0x2000, vid_off=64, data_off=128, free=3))):
        p = os.path.join(d, f"{tag}.ubi")
        with open(p, "wb") as f:
            f.write(images.ubi([("rootfs", root, False), ("u-boot-env", images.payload(5000, 40), True),
                                ("data", images.payload(70000, 41), False)], **kw))
        ref = os.path.join(d, f"ref-{tag}")
        subprocess.run(["timeout", "-s", "KILL", "120", c.tool("ubireader_extract_images"), "-o", ref, p],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        want = {}
        for base, _, files in os.walk(ref):
            for n in files:
                m = re.match(r"img-\d+_vol-(.*)\.ubifs$", n)
                if m:
                    want[m.group(1)] = sha_file(os.path.join(base, n))
        out = os.path.join(d, f"out-{tag}")
        j = c.unpack(p, out)
        u = first(j, "ubi")
        got = {f["path"]: f["sha256"] for f in u["files"]} if u else {}
        c.ok(f"ubi-{tag} volumes", got == want and len(want) == 3, f"ours {sorted(got)} ubireader {sorted(want)}")
        sub = os.path.join(d, f"sq-{tag}")
        os.makedirs(sub)
        compare_squash(c, f"ubi-{tag} rootfs", first(j, "squashfs"), out, sq, sub)


def ubireader_tree(c: Check, img: str, ref: str) -> dict:
    """ubireader_extract_files' tree: a bare volume's files go into the
    directory, a UBI image's under <image sequence>/<volume>/. (It cannot
    make a device node as a user, and warns; unpack never makes one.)"""
    subprocess.run(["timeout", "-s", "KILL", "300", c.tool("ubireader_extract_files"), "-o", ref, img],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ref_tree(ref)


def case_ubifs(c: Check) -> None:
    d = c.dir("ubifs")
    src = os.path.join(d, "src")
    os.makedirs(src)
    source_tree(src)
    with open(os.path.join(src, "usr", "lib", "sparse"), "wb") as f:
        f.write(b"\0" * 400000 + b"tail")
    devs = [("console", 0o020600, 5, 1), ("sda", 0o060660, 8, 0), ("ttyS300", 0o020660, 4, 364)]
    variants = [(compr, dict(compr=compr), False) for compr in ("none", "lzo", "zlib", "zstd")]
    variants += [("deep", dict(compr="lzo", fanout=3, leb_size=15872), False),
                 ("in-ubi", dict(compr="zstd"), True)]
    imgs = []
    for tag, kw, in_ubi in variants:
        u = images.Ubifs(**kw)
        u.add_tree(src, devs)
        vol = u.image()
        p = os.path.join(d, f"{tag}.ubi" if in_ubi else f"{tag}.ubifs")
        with open(p, "wb") as f:
            f.write(images.ubi([("rootfs", vol, False)], peb=0x20000, vid_off=2048, data_off=4096,
                               image_seq=77) if in_ubi else vol)
        imgs.append((tag, p, "77/rootfs" if in_ubi else "", kw["compr"]))
    if c.ok("ubifs-openwrt present", os.path.exists(UBIFS_ROOT), f"{UBIFS_ROOT} missing (firmware/fetch.sh --unpack)"):
        imgs.append(("openwrt", UBIFS_ROOT, "1727094886/rootfs", "zlib"))
    for tag, p, under, compr in imgs:
        ref = os.path.join(d, f"ref-{tag}")
        tree = ubireader_tree(c, p, ref)
        if under:
            tree = {k[len(under) + 1:]: v for k, v in tree.items() if k.startswith(under + "/")}
        out = os.path.join(d, f"out-{tag}")
        j = c.unpack(p, out)
        node = first(j, "ubifs")
        compare_tree(c, f"ubifs-{tag}", node, out, tree, nodes_ok=False)
        # Modes: ubireader restores them only as root, but lists them --
        # a directory a run, so for one writer image and the real one.
        if tag in ("lzo", "openwrt") and node is not None:
            dirs = sorted(k for k, v in tree.items() if v == ("dir",))
            dirs = [""] + (dirs if tag == "lzo" else [x for x in dirs if x in ("bin", "etc", "lib", "sbin", "usr/bin")])
            modes = {}
            for dn in dirs:
                ls = subprocess.run(["timeout", "-s", "KILL", "120", c.tool("ubireader_list_files"), "-P", "/" + dn, p],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
                for ln in ls.splitlines():
                    f = ln.split(None, 8)
                    if len(f) == 9 and f[0][:2] in ("10", "40") and len(f[0]) <= 6:
                        modes[norm(dn + "/" + f[8])] = int(f[0], 8) & 0o7777
            compare_modes(c, f"ubifs-{tag}", node, modes)
        if node is None:
            continue
        c.ok(f"ubifs-{tag} facts", node["facts"].get("compression") == compr and "uncommitted_buds" not in node["facts"],
             f"{node['facts']}")
        if tag != "openwrt":
            got = {norm(f["path"]): (f["kind"], f.get("major"), f.get("minor")) for f in node["files"]
                   if f["kind"] in ("chardev", "blockdev")}
            c.ok(f"ubifs-{tag} devices", got == {"console": ("chardev", 5, 1), "sda": ("blockdev", 8, 0),
                                                  "ttyS300": ("chardev", 4, 364)}, f"{got}")
        else:
            c.ok("ubifs-openwrt in its UBI volume", first(j, "ubi") is not None and len(tree) > 1000, f"{len(tree)} names")


def lzma_soup(seed: int, size: int) -> bytes:
    """Random chunks, byte runs and word soup: what the proofread's 24 MB
    stream was cut short on."""
    import random
    r = random.Random(seed)
    words = [bytes(r.randrange(97, 123) for _ in range(r.randrange(2, 9))) for _ in range(200)]
    out = bytearray()
    while len(out) < size:
        k = r.randrange(3)
        if k == 0:
            out += r.randbytes(r.randrange(1, 400))
        elif k == 1:
            out += bytes([r.randrange(256)]) * r.randrange(1, 3000)
        else:
            out += b" ".join(r.choice(words) for _ in range(r.randrange(1, 200)))
    return bytes(out[:size])


def case_lzma(c: Check) -> None:
    """.lzma streams of unknown size, whole: megabytes of generated data
    through xz with several lc/lp/pb and dictionary settings, each
    unpacked to the bytes `xz -dc` gives; the committed stream whose
    range coder's code is 0 long before its end (run-literals.lzma: a
    decoder that takes that for the end returns 4 bytes of 6009); and
    one with no end marker, refused as `xz -t` refuses it."""
    d = c.dir("lzma")
    for i, opts in enumerate(["dict=4096", "dict=65536,lc=0,lp=2,pb=0", "dict=5000,lc=1,lp=3,pb=1", "dict=1048576,lc=4,lp=0,pb=4"]):
        src = lzma_soup(5 + i, 3 << 20)
        p = os.path.join(d, f"soup{i}.lzma")
        with open(p, "wb") as f:
            f.write(subprocess.run(["xz", "--format=lzma", f"--lzma1={opts}", "-c"], input=src, stdout=subprocess.PIPE,
                                   check=True).stdout)
        ref = subprocess.run(["xz", "--format=lzma", "-dc", p], stdout=subprocess.PIPE, check=True).stdout
        j = c.unpack(p, os.path.join(d, f"out{i}"))
        got = [(n["files"][0].get("sha256"), n["files"][0].get("size")) for n in j["found"] if n["format"] == "lzma"]
        c.ok(f"lzma {opts}", ref == src and got == [(sha(ref), len(ref))], f"{got} for xz's {len(ref)} bytes")
    fx = os.path.join(ROOT, "src", "analysis", "unpack", "testdata")
    p = os.path.join(fx, "run-literals.lzma")
    ref = subprocess.run(["xz", "--format=lzma", "-dc", p], stdout=subprocess.PIPE, check=True).stdout
    j = c.unpack(p, os.path.join(d, "out-run"))
    got = [(n["files"][0].get("sha256"), n["files"][0].get("size")) for n in j["found"] if n["format"] == "lzma"]
    c.ok("lzma run-literals", ref == images.RUN_LITERALS and got == [(sha(ref), len(ref))], f"{got} for xz's {len(ref)} bytes")
    p = os.path.join(fx, "run-nomarker.lzma")
    xz_ok = subprocess.run(["xz", "--format=lzma", "-t", "-q", "-q", p]).returncode == 0
    j = c.unpack(p, os.path.join(d, "out-nomarker"))
    c.ok("lzma no end marker", not xz_ok and not [n for n in j["found"] if n["format"] == "lzma"],
         f"xz -t accepts {xz_ok}; unpack found {[n['format'] for n in j['found']]}")


CASES = {
    "cpio": case_cpio, "hostile": case_hostile, "dfu": case_dfu, "mcuboot": case_mcuboot, "esp": case_esp,
    "uf2": case_uf2, "trx": case_trx, "tplink": case_tplink, "seama": case_seama, "streams": case_streams, "xz-check": case_xz_check, "lzma": case_lzma,
    "bcmtag": case_bcmtag, "squashfs": case_squashfs, "squashfs3": case_squashfs3, "jffs2": case_jffs2, "ubi": case_ubi, "ubifs": case_ubifs,
    "otadata": case_otadata, "adversarial": case_adversarial,
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--keep", default="")
    a = ap.parse_args()
    venv = os.environ.get("LADYBUG_UNPACK_VENV", os.path.join(ROOT, ".tmp", "unpack-venv"))
    missing = [t for t in ("cpio", "binwalk", "zstd", "mksquashfs", "unsquashfs", "7z", "xz") if not shutil.which(t)]
    if missing:
        print(f"unpack_check: skipped: {', '.join(missing)} not installed")
        return SKIP
    vpy = os.path.join(venv, "bin", "python")
    if subprocess.run([vpy, "-c", "import esptool, imgtool, jefferson, ubireader, lzo"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode if os.path.exists(vpy) else True:
        print(f"unpack_check: skipped: no reference venv at {venv} (python3 -m venv {venv} && "
              f"{venv}/bin/pip install --require-hashes -r tests/firmware/unpack/requirements.txt)")
        return SKIP
    # The writers (images.py) use the venv's lzo: run under it.
    if os.path.realpath(sys.prefix) != os.path.realpath(venv):
        os.execv(vpy, [vpy, os.path.abspath(__file__), *sys.argv[1:]])
    for need, what in [(OPENWRT, "firmware/fetch.sh --linux"), (DFU, "firmware/fetch.sh --products"),
                       (UF2, "firmware/fetch.sh --unpack"), (KAMIKAZE, "firmware/fetch.sh --unpack"), (UBIFS_ROOT, "firmware/fetch.sh --unpack"), (GEN_PART, "firmware/build_esp32c3.sh"),
                       (OTATOOL, "firmware/build_esp32c3.sh"),
                       (os.path.join(ESP32C3, "hello_world", "flash.bin"), "firmware/build_esp32c3.sh")]:
        if not os.path.exists(need):
            print(f"unpack_check: skipped: {need} missing ({what})")
            return SKIP
    work = a.keep or tempfile.mkdtemp(prefix="unpack-check-")
    os.makedirs(work, exist_ok=True)
    c = Check(os.path.abspath(a.ladybug), work, venv)
    only = [x for x in a.only.split(",") if x]
    try:
        for name, f in CASES.items():
            if only and name not in only:
                continue
            try:
                f(c)
            except Exception as e:  # a case that cannot run is a failure, said
                c.ok(name, False, f"{type(e).__name__}: {e}")
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"unpack_check: {c.passed} passed, {len(c.failed)} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
