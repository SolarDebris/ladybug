#!/usr/bin/env python3
"""The small images src/analysis/unpack's unit tests embed (PLAN.md M33
FT-1): each parser's round trip and its mutation test start from them.

  mkfixtures.py [--out src/analysis/unpack/testdata]

Run with the check's venv (tests/firmware/unpack/requirements.txt: lzo,
lz4) and the system's xz, zstd, gzip, mksquashfs, cpio. Deterministic
where the tools are (fixed times, sorted input); the files are committed,
so this is only rerun to change them.
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import images  # noqa: E402


def text(n: int = 20000) -> bytes:
    rnd = random.Random(0xF71)
    words = [b"flash", b"boot", b"kernel", b"rootfs", b"partition", b"vendor", b"update", b"image"]
    out = bytearray()
    while len(out) < n:
        if rnd.random() < 0.1:
            out += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 9)))
        else:
            out += rnd.choice(words) + b" "
    return bytes(out[:n])


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, **kw).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "src/analysis/unpack/testdata"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    def put(name: str, data: bytes) -> None:
        with open(os.path.join(a.out, name), "wb") as f:
            f.write(data)

    import lz4.block
    import lzo

    t = text()
    put("text.txt", t)
    put("text.xz", run(["xz", "-c", "--check=crc32"], input=t))
    # Each check xz writes, and four blocks under one index.
    put("text-crc64.xz", run(["xz", "-c", "--check=crc64"], input=t))
    put("text-sha256.xz", run(["xz", "-c", "--check=sha256"], input=t))
    put("text-none.xz", run(["xz", "-c", "--check=none"], input=t))
    put("text-blocks.xz", run(["xz", "-c", "--check=crc64", "--block-size=6000"], input=t))
    put("text.lzma", run(["xz", "-c", "--format=lzma"], input=t))
    # Longer than its dictionary: the decoder's window wraps.
    put("text-dict4k.lzma", run(["xz", "-c", "--format=lzma", "--lzma1=dict=4096"], input=t))
    put("text.zst", run(["zstd", "-q", "-c", "--no-check"], input=t))
    put("text.gz", run(["gzip", "-n", "-c"], input=t))
    put("text.lzo1x", lzo.compress(t, 9, False))
    put("text.lz4b", lz4.block.compress(t, store_size=False))

    for name, data in images.fixtures().items():
        put(name, data)

    # SquashFS with each compressor: blocks of 4 KiB so a small tree has
    # whole blocks, a sparse block, fragments, a link and a device.
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.makedirs(os.path.join(src, "bin"))
        os.makedirs(os.path.join(src, "etc", "init.d"))
        with open(os.path.join(src, "bin", "busybox"), "wb") as f:
            f.write(images.payload(9000, 1))
        with open(os.path.join(src, "etc", "init.d", "rcS"), "w") as f:
            f.write("#!/bin/sh\necho hi\n")
        with open(os.path.join(src, "etc", "zeros"), "wb") as f:
            f.write(b"\0" * 8192 + b"end")
        open(os.path.join(src, "etc", "empty"), "wb").close()
        os.symlink("busybox", os.path.join(src, "bin", "sh"))
        for comp in ("gzip", "lzo", "lz4", "xz", "zstd", "lzma"):
            out = os.path.join(d, f"fs-{comp}.sqfs")
            run(["mksquashfs", src, out, "-comp", comp, "-b", "4096", "-noappend", "-all-root",
                 "-mkfs-time", "0", "-all-time", "0", "-quiet", "-no-progress",
                 "-p", "dev d 755 0 0", "-p", "dev/console c 600 0 0 5 1"])
            with open(out, "rb") as f:
                put(f"fs-{comp}.sqfs", f.read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
