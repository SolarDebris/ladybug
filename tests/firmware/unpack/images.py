"""Writers of small update files and filesystems (PLAN.md M33 FT-1), each
following its format's own tool or specification (named at each writer):
the check builds its inputs with them where no tool is installed here, and
mkfixtures.py the unit tests' fixtures.
"""
from __future__ import annotations

import binascii
import hashlib
import io
import struct
import zipfile


def payload(n: int, seed: int) -> bytes:
    """`n` bytes of compressible noise."""
    out = bytearray()
    x = seed * 2654435761 & 0xFFFFFFFF
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out += bytes([x >> 16 & 0xFF]) if x & 3 else b"firmware "
    return bytes(out[:n])


def crc_no_invert(b: bytes) -> int:
    return ~binascii.crc32(b) & 0xFFFFFFFF


# --- TRX (OpenWrt's trx.c / otrx.c) ------------------------------------------

def trx(parts: list, version: int = 1) -> bytes:
    hdr = 28 if version == 1 else 32
    n = 3 if version == 1 else 4
    offs, body, pos = [], b"", hdr
    for p in parts:
        offs.append(pos)
        body += p
        pos += len(p)
    offs += [0] * (n - len(offs))
    length = hdr + len(body)
    rest = struct.pack("<HH", 0, version) + b"".join(struct.pack("<I", o) for o in offs) + body
    crc = crc_no_invert(rest)
    return b"HDR0" + struct.pack("<II", length, crc) + rest


# --- TP-Link v1 (mktplinkfw.c's fw_header) -----------------------------------

def tplink(kernel: bytes, rootfs: bytes, rootfs_ofs: int | None = None) -> bytes:
    h = bytearray(0x200)
    struct.pack_into(">I", h, 0, 0x01000000)    # HEADER_VERSION_V1
    h[4:4 + 7] = b"OpenWrt"
    h[28:28 + 9] = b"ladybug-1"
    struct.pack_into(">II", h, 0x40, 0xC7000002, 1)
    struct.pack_into(">III", h, 0x74, 0x80060000, 0x80060000, 0xF80000)
    rofs = rootfs_ofs if rootfs_ofs is not None else 0x200 + len(kernel)
    struct.pack_into(">IIII", h, 0x80, 0x200, len(kernel), rofs, len(rootfs))
    h[0x4C:0x5C] = hashlib.md5(kernel + rootfs).digest()
    return bytes(h) + kernel + b"\xff" * (rofs - 0x200 - len(kernel)) + rootfs


# --- D-Link SEAMA (OpenWrt's seama.h) ----------------------------------------

def seama(image: bytes, meta: list) -> bytes:
    m = b"".join(s.encode() + b"\0" for s in meta)
    m += b"\0" * (-len(m) % 4)
    return (b"\x5e\xa3\xa4\x17" + struct.pack(">HHI", 0, len(m), len(image))
            + hashlib.md5(image).digest() + m + image)


# --- Broadcom BCM63xx image tag (OpenWrt's bcm_tag.h) ------------------------

def bcmtag(rootfs: bytes, kernel: bytes, base: int = 0xBFC10000) -> bytes:
    t = bytearray(256)

    def put(off, ln, s):
        b = s.encode() if isinstance(s, str) else s
        t[off:off + len(b)] = b[:ln]

    put(0, 4, "6")
    put(4, 20, "Broadcom Corporatio")
    put(24, 14, "ver. 2.0")
    put(38, 6, "6348")
    put(44, 16, "96348GW-11")
    put(60, 2, "1")
    put(62, 10, str(len(rootfs) + len(kernel)))
    put(72, 12, "0")
    put(84, 10, "0")
    put(94, 12, str(base + 256))
    put(106, 10, str(len(rootfs)))
    put(116, 12, str(base + 256 + len(rootfs)))
    put(128, 10, str(len(kernel)))
    struct.pack_into(">I", t, 236, crc_no_invert(bytes(t[:236])))
    return bytes(t) + rootfs + kernel


# --- UF2 (Microsoft's uf2 specification) -------------------------------------

def uf2(segments: list, family: int | None = 0xE48BFF56, per_block: int = 256) -> bytes:
    """`segments`: [(address, bytes)]."""
    blocks = []
    for addr, data in segments:
        for i in range(0, len(data), per_block):
            blocks.append((addr + i, data[i:i + per_block]))
    out = b""
    for n, (addr, data) in enumerate(blocks):
        flags = 0x2000 if family is not None else 0
        out += struct.pack("<IIIIIIII", 0x0A324655, 0x9E5D5157, flags, addr, len(data), n,
                           len(blocks), family or 0)
        out += data + b"\0" * (476 - len(data)) + struct.pack("<I", 0x0AB16F30)
    return out


# --- ESP images (esptool's ESP32FirmwareImage, ESP-IDF's partition table) -----

def esp_image(segments: list, entry: int, chip_id: int = 5, hash_appended: bool = True) -> bytes:
    h = struct.pack("<BBBBI", 0xE9, len(segments), 2, 0x20, entry)
    h += struct.pack("<B3sHBHH4sB", 0xEE, b"\0\0\0", chip_id, 0, 0, 0xFFFF, b"\0" * 4,
                     1 if hash_appended else 0)
    body, chk = b"", 0xEF
    for addr, data in segments:
        data = data + b"\0" * (-len(data) % 4)
        body += struct.pack("<II", addr, len(data)) + data
        for c in data:
            chk ^= c
    img = h + body
    img += b"\0" * (15 - len(img) % 16) + bytes([chk])
    if hash_appended:
        img += hashlib.sha256(img).digest()
    return img


def esp_partitions(parts: list) -> bytes:
    """`parts`: [(label, type, subtype, offset, size, flags)]."""
    t = b""
    for label, ty, sub, off, size, flags in parts:
        t += struct.pack("<2sBBII16sI", b"\xaa\x50", ty, sub, off, size, label.encode(), flags)
    t += b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(t).digest()
    return t + b"\xff" * (0xC00 - len(t))


def esp_otadata(seqs: list) -> bytes:
    """Two sectors of esp_ota_select_entry_t (ESP-IDF's otatool.py)."""
    out = b""
    for seq in seqs:
        e = struct.pack("<I20sI", seq, b"\xff" * 20, 0xFFFFFFFF)
        e += struct.pack("<I", binascii.crc32(struct.pack("<I", seq), 0xFFFFFFFF) & 0xFFFFFFFF)
        out += e + b"\xff" * (0x1000 - len(e))
    return out


def esp_flash(parts_payload: dict, table: bytes, bootloader: bytes, size: int) -> bytes:
    f = bytearray(b"\xff" * size)
    f[0:len(bootloader)] = bootloader
    f[0x8000:0x8000 + len(table)] = table
    for off, data in parts_payload.items():
        f[off:off + len(data)] = data
    return bytes(f)


# --- MCUboot (bootutil's image.h) --------------------------------------------

def mcuboot(body: bytes, load: int = 0, version=(1, 2, 3, 4), hdr_size: int = 0x20,
            protected: bool = False) -> bytes:
    prot = b""
    if protected:
        tlv = struct.pack("<HH", 0x50, 4) + struct.pack("<I", 0x1234)   # a dependency-ish TLV
        prot = struct.pack("<HH", 0x6908, 4 + len(tlv)) + tlv
    h = struct.pack("<IIHHIIBBHII", 0x96F3B83D, load, hdr_size, len(prot), len(body), 0,
                    version[0], version[1], version[2], version[3], 0)
    h += b"\0" * (hdr_size - len(h))
    digest = hashlib.sha256(h + body + prot).digest()
    tlvs = struct.pack("<HH", 0x10, 32) + digest
    return h + body + prot + struct.pack("<HH", 0x6907, 4 + len(tlvs)) + tlvs


# --- zip, an nRF DFU package (nrfutil's layout) --------------------------------

def dfu_zip(app: bytes, dat: bytes) -> bytes:
    manifest = ('{"manifest": {"application": {"bin_file": "app.bin", '
                '"dat_file": "app.dat"}}}').encode()
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, data, method in [("manifest.json", manifest, zipfile.ZIP_STORED),
                                   ("app.bin", app, zipfile.ZIP_DEFLATED),
                                   ("app.dat", dat, zipfile.ZIP_STORED)]:
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 10, 0, 0, 0))
            zi.compress_type = method
            z.writestr(zi, data)
    return b.getvalue()


def zip_named(members: list) -> bytes:
    """A zip of [(name, bytes)] as given (hostile names included)."""
    import warnings
    warnings.filterwarnings("ignore", "Duplicate name")
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, data in members:
            zi = zipfile.ZipInfo("x", date_time=(2026, 12, 10, 0, 0, 0))
            zi.filename = name     # ZipInfo() would normalise it
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return b.getvalue()


# --- cpio (newc, crc and odc, as GNU cpio writes them) -----------------------

def cpio(entries: list, fmt: str = "newc") -> bytes:
    """`entries`: [(name, mode, data, ino, nlink, rdevmajor, rdevminor)]."""
    out = b""

    def pad4(b):
        return b + b"\0" * (-len(b) % 4)

    for name, mode, data, ino, nlink, rmaj, rmin in entries + [("TRAILER!!!", 0, b"", 0, 1, 0, 0)]:
        nm = name.encode() + b"\0"
        if fmt == "odc":
            rdev = (rmaj << 8) | rmin
            h = "070707" + "".join("%06o" % v for v in (0, ino, mode, 0, 0, nlink, rdev))
            h += "%011o" % 0 + "%06o" % len(nm) + "%011o" % len(data)
            out += h.encode() + nm + data
        else:
            magic = "070701" if fmt == "newc" else "070702"
            check = sum(data) & 0xFFFFFFFF if fmt == "crc" else 0
            vals = (ino, mode, 0, 0, nlink, 0, len(data), 0, 0, rmaj, rmin, len(nm), check)
            h = magic + "".join("%08X" % v for v in vals)
            out += pad4(h.encode() + nm) + pad4(data)
    return out + b"\0" * (-len(out) % 512)


def fixtures() -> dict:
    p = payload
    k, r = p(700, 1), p(1500, 2)
    seg_text, seg_data = p(600, 3), p(200, 4)
    app = esp_image([(0x42000020, seg_text), (0x3FC88000, seg_data)], 0x42000100)
    boot = esp_image([(0x403CE000, p(300, 5))], 0x403CE100, hash_appended=False)
    table = esp_partitions([("nvs", 1, 2, 0x9000, 0x4000, 0), ("otadata", 1, 0, 0xD000, 0x2000, 0),
                            ("ota_0", 0, 0x10, 0x10000, 0x8000, 0), ("ota_1", 0, 0x11, 0x18000, 0x8000, 0)])
    flash = esp_flash({0xD000: esp_otadata([3, 2]), 0x10000: app, 0x18000: app}, table, boot, 0x20000)
    return {
        "fw.trx": trx([p(100, 6), k, r]),
        "fw2.trx": trx([p(100, 6), k, r, p(64, 7)], version=2),
        "fw.tplink": tplink(k, r),
        "fw.seama": seama(k + r, ["dev=/dev/mtdblock/1", "type=firmware"]),
        "fw.bcmtag": bcmtag(r, k),
        "fw.uf2": uf2([(0x10000000, p(1000, 8)), (0x10000800, p(300, 9))]),
        "app.esp": app,
        "flash.esp": flash,
        "fw.mcuboot": mcuboot(p(900, 10), protected=True),
        "dfu.zip": dfu_zip(mcuboot(p(900, 10)), b"\x12\x34" * 20),
        "fs.cpio": cpio([("bin", 0o40755, b"", 1, 2, 0, 0), ("bin/sh", 0o100755, p(500, 11), 2, 1, 0, 0),
                         ("bin/link", 0o120777, b"sh", 3, 1, 0, 0), ("dev/null", 0o20666, b"", 4, 1, 1, 3),
                         ("etc/a", 0o100644, b"", 5, 2, 0, 0), ("etc/b", 0o100644, p(40, 12), 5, 2, 0, 0)]),
        "fs.odc.cpio": cpio([("x", 0o100644, p(77, 13), 1, 1, 0, 0)], fmt="odc"),
        "fs.crc.cpio": cpio([("y", 0o100644, p(78, 14), 1, 1, 0, 0)], fmt="crc"),
        "hostile.cpio": hostile_cpio(),
    }


def hostile_cpio() -> bytes:
    """Names that would leave the output directory, a duplicate, a link
    then a file through it, a device node."""
    return cpio([("../escape", 0o100644, b"out!", 1, 1, 0, 0),
                 ("a/../../escape2", 0o100644, b"out!", 2, 1, 0, 0),
                 ("/etc/passwd", 0o100644, b"root:x:0:0", 3, 1, 0, 0),
                 ("dup", 0o100644, b"first", 4, 1, 0, 0),
                 ("dup", 0o100644, b"second", 5, 1, 0, 0),
                 ("link", 0o120777, b"/tmp", 6, 1, 0, 0),
                 ("link/file", 0o100644, b"through the link", 7, 1, 0, 0),
                 ("dev/sda", 0o60660, b"", 8, 1, 8, 0)])
