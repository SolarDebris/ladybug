#!/usr/bin/env python3
"""Write U-Boot legacy uImages, FIT images and Android boot images around a
raw binary, for the image-format checks (PLAN.md M17): U-Boot's `mkimage`
is not installed here, and these are small formats.

  mkimage.py uimage  --load ADDR --entry ADDR --arch arm [--comp gzip] IN OUT
  mkimage.py fit     --load ADDR --entry ADDR --arch arm [--comp gzip] [--external] IN OUT
  mkimage.py android --load ADDR [--version 0|1|2] IN OUT

The uImage is a single-file kernel image (header and data CRC32s). The FIT
has one configuration naming the kernel and a device tree with no load
address (so it stays in place and is not loaded), crc32 and sha1 hash
nodes on the kernel, and its data inline or, with --external, after the
tree (`data-offset`, as `mkimage -E` writes). The Android image is a v0-v2
header with the binary as its kernel and no ramdisk. Everything is
deterministic: no timestamps.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import struct
import sys
import zlib

UIMAGE_ARCH = {"arm": 2, "x86": 3, "mips": 5, "arm64": 22, "x86_64": 24, "riscv": 26}
UIMAGE_COMP = {"none": 0, "gzip": 1, "lzma": 3, "lzo": 4}


def compress(data: bytes, comp: str) -> bytes:
    if comp == "none":
        return data
    if comp == "gzip":
        return gzip.compress(data, compresslevel=9, mtime=0)
    raise SystemExit(f"mkimage.py: cannot compress with {comp}")


def uimage(data: bytes, load: int, entry: int, arch: str, comp: str = "none",
           kind: int = 2, name: str = "ladybug test") -> bytes:
    """A legacy uImage: 64-byte big-endian header, then the payload."""
    payload = compress(data, comp)
    def header(hcrc):
        return struct.pack(">7I4B32s", 0x27051956, hcrc, 0, len(payload), load, entry,
                           zlib.crc32(payload), 5, UIMAGE_ARCH[arch], kind, UIMAGE_COMP[comp],
                           name.encode()[:31])
    return header(zlib.crc32(header(0))) + payload


class Fdt:
    """A flattened device tree writer: begin/prop/end, then blob()."""

    def __init__(self):
        self.struct = bytearray()
        self.strings = bytearray()
        self.names: dict[str, int] = {}

    def _word(self, v):
        self.struct += struct.pack(">I", v)

    def _pad(self):
        while len(self.struct) % 4:
            self.struct.append(0)

    def begin(self, name):
        self._word(1)
        self.struct += name.encode() + b"\0"
        self._pad()

    def end(self):
        self._word(2)

    def prop(self, name, value):
        if isinstance(value, str):
            value = value.encode() + b"\0"
        elif isinstance(value, int):
            value = struct.pack(">I", value)
        if name not in self.names:
            self.names[name] = len(self.strings)
            self.strings += name.encode() + b"\0"
        self._word(3)
        self._word(len(value))
        self._word(self.names[name])
        self.struct += value
        self._pad()

    def blob(self) -> bytes:
        self._word(9)
        hdr, rsv = 40, 16
        s_off = hdr + rsv
        t_off = s_off + len(self.struct)
        total = t_off + len(self.strings)
        head = struct.pack(">10I", 0xd00dfeed, total, s_off, t_off, hdr, 17, 16, 0,
                           len(self.strings), len(self.struct))
        return head + bytes(rsv) + bytes(self.struct) + bytes(self.strings)


def fit(data: bytes, load: int, entry: int, arch: str, comp: str = "none",
        external: bool = False) -> bytes:
    """A FIT image: /images/kernel-1 (+ an fdt-1 with no load address) and
    /configurations/conf-1 naming both."""
    payload = compress(data, comp)
    dtb = Fdt()
    dtb.begin("")
    dtb.prop("compatible", "ladybug,test")
    dtb.end()
    dtb = dtb.blob()
    t = Fdt()
    t.begin("")
    t.prop("description", "ladybug test FIT")
    t.prop("#address-cells", 1)
    t.begin("images")
    ext = []  # (image name, bytes) placed after the tree with --external
    for name, blob, kind, extra in (("kernel-1", payload, "kernel", True), ("fdt-1", dtb, "flat_dt", False)):
        t.begin(name)
        if external:
            off = sum(len(b) + (-len(b) % 4) for _, b in ext)
            t.prop("data-offset", off)
            t.prop("data-size", len(blob))
            ext.append((name, blob))
        else:
            t.prop("data", blob)
        t.prop("type", kind)
        t.prop("arch", arch)
        t.prop("compression", comp if extra else "none")
        if extra:
            t.prop("os", "linux")
            t.prop("load", load)
            t.prop("entry", entry)
            for i, (algo, value) in enumerate((("crc32", struct.pack(">I", zlib.crc32(blob))),
                                               ("sha1", hashlib.sha1(blob).digest()))):
                t.begin(f"hash-{i + 1}")
                t.prop("algo", algo)
                t.prop("value", value)
                t.end()
        t.end()
    t.end()
    t.begin("configurations")
    t.prop("default", "conf-1")
    t.begin("conf-1")
    t.prop("kernel", "kernel-1")
    t.prop("fdt", "fdt-1")
    t.end()
    t.end()
    t.end()
    tree = t.blob()
    if not external:
        return tree
    out = bytearray(tree + bytes(-len(tree) % 4))
    for _, b in ext:
        out += b + bytes(-len(b) % 4)
    return bytes(out)


def android(data: bytes, kernel_addr: int, version: int = 2, page: int = 2048) -> bytes:
    """An Android boot image, header v0-v2, with `data` as the kernel."""
    # The ramdisk, second-stage and tags addresses (of nothing here) wrap
    # at 32 bits: an x86 ROM sits just below 4 GiB.
    m = 0xffff_ffff
    hdr = struct.pack("<8s10I16s512s32s1024s", b"ANDROID!", len(data), kernel_addr, 0,
                      (kernel_addr + 0x0100_0000) & m, 0, (kernel_addr + 0x00f0_0000) & m,
                      (kernel_addr + 0x100) & m, page, version, 0, b"ladybug", b"console=ttyS0",
                      bytes(32), b"")
    if version >= 1:
        hdr += struct.pack("<IQI", 0, 0, 1648 if version == 1 else 1660)
    if version >= 2:
        hdr += struct.pack("<IQ", 0, 0)
    out = bytearray(hdr + bytes(-len(hdr) % page))
    out += data + bytes(-len(data) % page)
    return bytes(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("kind", choices=("uimage", "fit", "android"))
    ap.add_argument("--load", type=lambda s: int(s, 0), required=True)
    ap.add_argument("--entry", type=lambda s: int(s, 0))
    ap.add_argument("--arch", choices=sorted(UIMAGE_ARCH), default="arm")
    ap.add_argument("--comp", choices=sorted(UIMAGE_COMP), default="none")
    ap.add_argument("--external", action="store_true")
    ap.add_argument("--version", type=int, default=2)
    ap.add_argument("input")
    ap.add_argument("output")
    a = ap.parse_args(argv)
    data = open(a.input, "rb").read()
    entry = a.load if a.entry is None else a.entry
    if a.kind == "uimage":
        out = uimage(data, a.load, entry, a.arch, a.comp)
    elif a.kind == "fit":
        out = fit(data, a.load, entry, a.arch, a.comp, a.external)
    else:
        out = android(data, a.load, a.version)
    open(a.output, "wb").write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
