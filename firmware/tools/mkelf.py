#!/usr/bin/env python3
"""Wrap Intel HEX or raw binary firmware in a minimal ELF32 (ARM or MIPS)
so every emulator and oracle can load it with the right addresses.

    mkelf.py in.hex out.elf                       # addresses from the HEX
    mkelf.py --base 0x08000000 in.bin out.elf     # raw image at a base

One PT_LOAD per contiguous chunk, p_vaddr == p_paddr, e_entry = the reset
vector (word 1 of the lowest chunk) for Cortex-M, else the base. No sections;
readelf -l shows everything that matters.
"""
import argparse
import struct


def parse_ihex(path):
    mem = {}
    upper = 0
    for line in open(path):
        line = line.strip()
        if not line.startswith(":"):
            continue
        rec = bytes.fromhex(line[1:])
        n, addr, typ = rec[0], (rec[1] << 8) | rec[2], rec[3]
        data = rec[4:4 + n]
        if (sum(rec) & 0xFF) != 0:
            raise SystemExit(f"bad checksum: {line}")
        if typ == 0:
            base = upper + addr
            for i, b in enumerate(data):
                mem[base + i] = b
        elif typ == 1:
            break
        elif typ == 2:
            upper = ((data[0] << 8) | data[1]) << 4
        elif typ == 4:
            upper = ((data[0] << 8) | data[1]) << 16
    return mem


def chunks_from(mem):
    out = []
    for a in sorted(mem):
        if out and out[-1][0] + len(out[-1][1]) == a:
            out[-1][1].append(mem[a])
        else:
            out.append([a, bytearray([mem[a]])])
    return [(a, bytes(d)) for a, d in out]


def write_elf(path, chunks, machine=40, big=False, entry=None):
    e = ">" if big else "<"
    phoff = 52
    data_off = phoff + 32 * len(chunks)
    if entry is None:
        lo = chunks[0]
        entry = struct.unpack(e + "I", lo[1][4:8])[0] if len(lo[1]) >= 8 else lo[0]
    hdr = b"\x7fELF" + bytes([1, 2 if big else 1, 1, 0]) + bytes(8)
    hdr += struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, entry, phoff, 0,
                       0x5000200 if machine == 40 else 0, 52, 32, len(chunks), 40, 0, 0)
    phs = b""
    blobs = b""
    off = data_off
    for a, d in chunks:
        phs += struct.pack(e + "IIIIIIII", 1, off, a, a, len(d), len(d), 7, 4)
        blobs += d
        off += len(d)
    with open(path, "wb") as f:
        f.write(hdr + phs + blobs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=lambda x: int(x, 0))
    ap.add_argument("--machine", choices=["arm", "mips"], default="arm")
    ap.add_argument("--big-endian", action="store_true")
    ap.add_argument("inp")
    ap.add_argument("out")
    a = ap.parse_args()
    if a.inp.lower().endswith(".hex"):
        chunks = chunks_from(parse_ihex(a.inp))
    else:
        if a.base is None:
            raise SystemExit("--base is required for a raw binary")
        chunks = [(a.base, open(a.inp, "rb").read())]
    write_elf(a.out, chunks, 40 if a.machine == "arm" else 8, a.big_endian)
    for addr, d in chunks:
        print(f"  0x{addr:08x} +0x{len(d):x}")


if __name__ == "__main__":
    main()
