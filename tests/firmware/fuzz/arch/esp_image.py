#!/usr/bin/env python3
"""An ELF as the ESP32-C3's mask ROM boots it: an ESP image (esptool's
elf2image format, components/bootloader_support/include/esp_app_format.h)
at flash offset 0, where the ROM looks for the second-stage bootloader.

  esp_image.py IN.elf OUT.bin

The header is ESP-IDF v5.5.6's bootloader's for the esp32c3 (DIO, 80 MHz,
4 MB, chip id 5, revisions v0.3 to v1.99) with this ELF's entry and
segments; then the segments (address, length, data padded to 4), the
checksum byte (0xEF xor every data byte) at the end of the 16-byte line,
and the SHA-256 of all that, as `hash_appended` says. Deterministic.
"""
import hashlib
import struct
import sys

from elftools.elf.elffile import ELFFile


def image(elf_path):
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        entry = elf["e_entry"]
        segs = []
        for s in elf.iter_segments():
            if s["p_type"] != "PT_LOAD" or s["p_filesz"] == 0:
                continue
            data = s.data()
            data += b"\0" * (-len(data) % 4)
            segs.append((s["p_vaddr"], data))
    # magic, segments, SPI mode (DIO), size 4 MB | speed 80 MHz, entry;
    # WP pin, SPI drive strengths, chip id, min rev, min/max rev full,
    # reserved, hash appended.
    out = struct.pack("<BBBBI", 0xE9, len(segs), 0x02, 0x1F, entry)
    out += struct.pack("<B3sHBHH4sB", 0xEE, b"\0\0\0", 5, 3, 3, 199, b"\0" * 4, 1)
    check = 0xEF
    for addr, data in segs:
        out += struct.pack("<II", addr, len(data)) + data
        for b in data:
            check ^= b
    out += b"\0" * (15 - len(out) % 16) + bytes([check])
    return out + hashlib.sha256(out).digest()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[2], "wb") as f:
        f.write(image(sys.argv[1]))
