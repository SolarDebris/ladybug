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


# --- JFFS2 (the kernel's jffs2.h; mkfs.jffs2's layout) -------------------------

def jffs2_crc(b: bytes) -> int:
    """The kernel's crc32(0, ...): no pre- or post-inversion."""
    return binascii.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF


def rtime_compress(data: bytes) -> bytes:
    """JFFS2's rtime (fs/jffs2/compr_rtime.c's compressor)."""
    positions = [0] * 256
    out, pos = bytearray(), 0
    while pos < len(data):
        value = data[pos]
        out.append(value)
        pos += 1
        back = positions[value]
        positions[value] = pos
        run = 0
        while back + run < pos and pos + run < len(data) and data[pos + run] == data[back + run] and run < 255:
            run += 1
        out.append(run)
        pos += run
    return bytes(out)


class Jffs2:
    """A JFFS2 image: nodes in order, 4-byte aligned, the erase blocks
    padded with 0xff. `endian` '<' or '>'."""

    def __init__(self, endian: str = "<", erase: int = 0x10000):
        self.e, self.erase = endian, erase
        self.nodes: list[bytes] = []
        self.ino = 1
        self.version = 0

    def _hdr(self, ntype: int, totlen: int) -> bytes:
        h = struct.pack(self.e + "HHI", 0x1985, ntype, totlen)
        return h + struct.pack(self.e + "I", jffs2_crc(h))

    def dirent(self, pino: int, ino: int, name: str, dtype: int) -> None:
        self.version += 1
        nm = name.encode()
        body = struct.pack(self.e + "IIIIBBH", pino, self.version, ino, 0, len(nm), dtype, 0)
        hdr = self._hdr(0xE001, 40 + len(nm))
        node = hdr + body
        node += struct.pack(self.e + "II", jffs2_crc(node), jffs2_crc(nm)) + nm
        self.nodes.append(node)

    def inode(self, ino: int, mode: int, isize: int, offset: int, data: bytes, compr: str = "none") -> None:
        self.version += 1
        if compr == "zlib":
            import zlib
            c, ctype = zlib.compress(data), 6
        elif compr == "rtime":
            c, ctype = rtime_compress(data), 2
        elif compr == "lzo":
            import lzo
            c, ctype = lzo.compress(data, 1, False), 7
        elif compr == "zero":
            c, ctype = b"", 1
        else:
            c, ctype = data, 0
        if ctype != 0 and ctype != 1 and len(c) >= len(data):
            c, ctype = data, 0
        body = struct.pack(self.e + "IIIHHIIIIIIIBBH", ino, self.version, mode, 0, 0, isize, 0, 0, 0,
                           offset, len(c), len(data), ctype, 0, 0)
        hdr = self._hdr(0xE002, 68 + len(c))
        node = hdr + body + struct.pack(self.e + "I", jffs2_crc(c))
        node += struct.pack(self.e + "I", jffs2_crc(node)) + c
        self.nodes.append(node)

    def new_ino(self) -> int:
        self.ino += 1
        return self.ino

    def add_tree(self, src: str, compr: str = "zlib", page: int = 4096) -> None:
        """Everything under `src` (mkfs.jffs2 -r's walk): directories,
        files in page-sized nodes, symlinks."""
        import os
        import stat as st

        def walk(path: str, pino: int) -> None:
            for name in sorted(os.listdir(path)):
                p = os.path.join(path, name)
                s = os.lstat(p)
                ino = self.new_ino()
                if st.S_ISDIR(s.st_mode):
                    self.dirent(pino, ino, name, 4)
                    self.inode(ino, s.st_mode, 0, 0, b"")
                    walk(p, ino)
                elif st.S_ISLNK(s.st_mode):
                    t = os.readlink(p).encode()
                    self.dirent(pino, ino, name, 10)
                    self.inode(ino, s.st_mode, len(t), 0, t)
                elif st.S_ISREG(s.st_mode):
                    with open(p, "rb") as f:
                        data = f.read()
                    self.dirent(pino, ino, name, 8)
                    if not data:
                        self.inode(ino, s.st_mode, 0, 0, b"")
                    for off in range(0, len(data), page):
                        self.inode(ino, s.st_mode, len(data), off, data[off:off + page], compr)

        walk(src, 1)

    def image(self) -> bytes:
        out = bytearray()
        for n in self.nodes:
            n = n + b"\xff" * (-len(n) % 4)
            # A node does not cross an erase block.
            if len(out) // self.erase != (len(out) + len(n) - 1) // self.erase:
                out += b"\xff" * (-len(out) % self.erase)
            out += n
        out += b"\xff" * (-len(out) % self.erase)
        return bytes(out)


def jffs2_small(endian: str = "<") -> bytes:
    """A small JFFS2: a directory, a file in two nodes (zlib and rtime), a
    file rewritten by a later version, a symlink, a device, a deleted
    file."""
    j = Jffs2(endian, erase=0x2000)
    d = j.new_ino()
    j.dirent(1, d, "etc", 4)
    j.inode(d, 0o40755, 0, 0, b"")
    f = j.new_ino()
    data = payload(6000, 20)
    j.dirent(d, f, "init", 8)
    j.inode(f, 0o100755, len(data), 0, data[:4096], "zlib")
    j.inode(f, 0o100755, len(data), 4096, data[4096:], "rtime")
    g = j.new_ino()
    j.dirent(1, g, "version", 8)
    j.inode(g, 0o100644, 3, 0, b"old")
    j.inode(g, 0o100644, 3, 0, b"new")
    s = j.new_ino()
    j.dirent(d, s, "rc", 10)
    j.inode(s, 0o120777, 4, 0, b"init")
    n = j.new_ino()
    j.dirent(1, n, "console", 2)
    j.inode(n, 0o20600, 2, 0, struct.pack(endian + "H", (5 << 8) | 1))
    x = j.new_ino()
    j.dirent(1, x, "gone", 8)
    j.inode(x, 0o100644, 4, 0, b"gone")
    j.dirent(1, 0, "gone", 8)
    z = j.new_ino()
    j.dirent(1, z, "zeros", 8)
    j.inode(z, 0o100644, 4096, 0, b"\0" * 4096, "zero")
    return j.image()


# --- UBI (the kernel's ubi-media.h; ubinize's layout) -------------------------

def ubi_crc(b: bytes) -> int:
    """crc32_le(UBI_CRC32_INIT, ...): seeded with ~0, no final inversion."""
    return ~binascii.crc32(b) & 0xFFFFFFFF


def ubi(volumes: list, peb: int = 8192, vid_off: int = 64, data_off: int = 128, image_seq: int = 0x1234,
        free: int = 1, stale: bool = False) -> bytes:
    """`volumes`: [(name, bytes, static)], volume ids from 0. With
    `stale`, a first volume's LEB 0 is written twice, the older copy
    (lower sqnum) first."""
    leb = peb - data_off
    sq = [0]

    def ec() -> bytes:
        h = b"UBI#" + bytes([1, 0, 0, 0]) + struct.pack(">QIII", 1, vid_off, data_off, image_seq) + b"\0" * 32
        return h + struct.pack(">I", ubi_crc(h))

    def block(vol_type, vol_id, lnum, data, used_ebs, compat=0, static=False) -> bytes:
        sq[0] += 1
        dsize, dcrc = (len(data), ubi_crc(data)) if static else (0, 0)
        h = b"UBI!" + struct.pack(">BBBBII4sIIII4sQ12s", 1, vol_type, 0, compat, vol_id, lnum, b"\0" * 4,
                                  dsize, used_ebs if static else 0, 0, dcrc, b"\0" * 4, sq[0], b"\0" * 12)
        h += struct.pack(">I", ubi_crc(h))
        p = ec() + b"\xff" * (vid_off - 64) + h
        p += b"\xff" * (data_off - len(p)) + data
        return p + b"\xff" * (peb - len(p))

    slots = min(128, leb // 172)
    vtbl = b""
    for i in range(slots):
        if i < len(volumes):
            name, data, static = volumes[i]
            nb = name.encode()
            r = struct.pack(">IIIBBH128sB23s", (len(data) + leb - 1) // leb or 1, 1, 0, 2 if static else 1, 0,
                            len(nb), nb, 0, b"\0" * 23)
        else:
            r = b"\0" * 168
        vtbl += r + struct.pack(">I", ubi_crc(r))
    pebs = [block(1, 0x7FFFEFFF, 0, vtbl, 0, compat=5), block(1, 0x7FFFEFFF, 1, vtbl, 0, compat=5)]
    for vid, (name, data, static) in enumerate(volumes):
        lebs = [data[i:i + leb] for i in range(0, len(data), leb)] or [b""]
        for lnum, d in enumerate(lebs):
            if stale and vid == 0 and lnum == 0:
                pebs.append(block(2 if static else 1, vid, lnum, b"\xa5" * len(d), len(lebs), static=static))
            pebs.append(block(2 if static else 1, vid, lnum, d, len(lebs), static=static))
    pebs += [ec() + b"\xff" * (peb - 64)] * free
    return b"".join(pebs)


# --- UBIFS (the kernel's ubifs-media.h; no mkfs.ubifs here) --------------------

UBIFS_MAGIC = 0x06101831
UBIFS_COMPR = {"none": 0, "lzo": 1, "zlib": 2, "zstd": 3}


def ubifs_r5(name: bytes) -> int:
    """key_r5_hash: a directory entry's key."""
    a = 0
    for c in name:
        c = c - 256 if c > 127 else c
        a = (a + (c << 4)) & 0xFFFFFFFF
        a = (a + (c >> 4)) & 0xFFFFFFFF
        a = (a * 11) & 0xFFFFFFFF
    a &= 0x1FFFFFFF
    return a + 3 if a <= 2 else a


class Ubifs:
    """What a reader of a UBIFS volume follows -- the superblock, the two
    master LEBs, a log with its commit-start node, and a main area of
    leaves under an index tree `fanout` wide -- as mkfs.ubifs lays it out
    (ubifs-media.h). The LEB properties tree and the orphan area are
    erased: this is for ubireader and `ladybug unpack`, not for mounting."""

    SB_LEBS, MST_LEBS, LOG_LEBS, LPT_LEBS, ORPH_LEBS = 1, 2, 2, 2, 1

    def __init__(self, leb_size: int = 0x1F000, compr: str = "lzo", fanout: int = 8, min_io: int = 8):
        self.leb_size, self.compr, self.fanout, self.min_io = leb_size, compr, fanout, min_io
        self.sqnum = 0
        self.main_first = self.SB_LEBS + self.MST_LEBS + self.LOG_LEBS + self.LPT_LEBS + self.ORPH_LEBS
        self.lebs = {}                      # lnum: bytearray
        self.lnum, self.offs = self.main_first, 0
        self.leaves = []                    # (key tuple, lnum, offs, len)
        self.next_ino = 64
        self.highest = 1

    def node(self, ntype: int, body: bytes) -> bytes:
        self.sqnum += 1
        ln = 24 + len(body)
        rest = struct.pack("<QIBB2x", self.sqnum, ln, ntype, 0) + body
        return struct.pack("<II", UBIFS_MAGIC, crc_no_invert(rest)) + rest

    @staticmethod
    def key(inum: int, ktype: int, x: int) -> bytes:
        return struct.pack("<II", inum, ktype << 29 | x & 0x1FFFFFFF)

    def place(self, n: bytes) -> tuple:
        """A node into the main area, 8-aligned, never across a LEB."""
        if self.offs + len(n) > self.leb_size:
            self.lnum, self.offs = self.lnum + 1, 0
        leb = self.lebs.setdefault(self.lnum, bytearray(b"\xff" * self.leb_size))
        at = (self.lnum, self.offs, len(n))
        leb[self.offs:self.offs + len(n)] = n
        self.offs = (self.offs + len(n) + 7) & ~7
        # The gap to the alignment is zeros in a padding's place.
        leb[at[1] + len(n):min(self.offs, self.leb_size)] = b"\0" * (min(self.offs, self.leb_size) - at[1] - len(n))
        return at

    def leaf(self, key: tuple, ntype: int, body: bytes) -> None:
        self.leaves.append((key,) + self.place(self.node(ntype, body)))

    def inode(self, inum: int, mode: int, size: int, data: bytes = b"", nlink: int = 1, flags: int = 0) -> None:
        self.highest = max(self.highest, inum)
        body = self.key(inum, 0, 0) + bytes(8) + struct.pack(
            "<QQQQQIIIIIIIIIIIIIH26x", self.sqnum + 1, size, 0, 0, 0, 0, 0, 0, nlink, 0, 0, mode, flags, len(data),
            0, 0, 0, 0, UBIFS_COMPR[self.compr])
        assert len(body) == 160 - 24, len(body)
        self.leaf((inum, 0, 0), 0, body + data)

    def dent(self, parent: int, name: bytes, inum: int, dtype: int) -> None:
        h = ubifs_r5(name)
        body = self.key(parent, 2, h) + bytes(8) + struct.pack("<QBBHI", inum, 0, dtype, len(name), 0) + name + b"\0"
        self.leaf((parent, 2, h), 2, body)

    def _compress(self, raw: bytes) -> tuple:
        c = None
        if self.compr == "lzo":
            import lzo
            c = lzo.compress(raw, 1, False)
        elif self.compr == "zlib":
            import zlib
            z = zlib.compressobj(6, zlib.DEFLATED, -11)
            c = z.compress(raw) + z.flush()
        elif self.compr == "zstd":
            import zstandard
            c = zstandard.ZstdCompressor(level=3).compress(raw)
        if c is not None and len(c) < len(raw):
            return UBIFS_COMPR[self.compr], c
        return 0, raw

    def data(self, inum: int, block: int, raw: bytes) -> None:
        ctype, c = self._compress(raw)
        body = self.key(inum, 1, block) + bytes(8) + struct.pack("<IHH", len(raw), ctype, 0) + c
        self.leaf((inum, 1, block), 1, body)

    def file(self, inum: int, mode: int, content: bytes, nlink: int = 1) -> None:
        self.inode(inum, mode, len(content), nlink=nlink)
        for b in range(0, len(content), 4096):
            blk = content[b:b + 4096]
            if blk.strip(b"\0") or len(blk) < 4096 and b + 4096 >= len(content) and blk:
                # A block of zeros is a hole: no node.
                if blk.strip(b"\0"):
                    self.data(inum, b // 4096, blk)

    def add_tree(self, src: str, extra: list = ()) -> None:
        """The tree under `src` from inode 1, a hard link pair as one inode;
        `extra`: (name, mode with its type bits, major, minor) in the root."""
        import os
        import stat as st
        seen = {}

        def walk(d: str, inum: int, top: bool) -> None:
            names = sorted(os.listdir(d))
            subdirs = 0
            for name in names:
                p = os.path.join(d, name)
                s = os.lstat(p)
                if st.S_ISREG(s.st_mode) and s.st_nlink > 1 and (s.st_dev, s.st_ino) in seen:
                    self.dent(inum, name.encode(), seen[s.st_dev, s.st_ino], 0)
                    continue
                self.next_ino += 1
                ino = self.next_ino
                if st.S_ISLNK(s.st_mode):
                    t = os.readlink(p).encode()
                    self.inode(ino, 0o120777, len(t), t)
                    self.dent(inum, name.encode(), ino, 2)
                elif st.S_ISDIR(s.st_mode):
                    subdirs += 1
                    self.dent(inum, name.encode(), ino, 1)
                    walk(p, ino, False)
                elif st.S_ISREG(s.st_mode):
                    seen[s.st_dev, s.st_ino] = ino
                    with open(p, "rb") as f:
                        self.file(ino, 0o100000 | s.st_mode & 0o7777, f.read(), s.st_nlink)
                    self.dent(inum, name.encode(), ino, 0)
            if top:
                for name, mode, major, minor in extra:
                    self.next_ino += 1
                    dev = minor & 0xFF | major << 8 | (minor & ~0xFF) << 12
                    dtype = {0o020000: 4, 0o060000: 3, 0o010000: 5, 0o140000: 6}[mode & 0o170000]
                    self.inode(self.next_ino, mode, 0, struct.pack("<I", dev) if dtype in (3, 4) else b"")
                    self.dent(inum, name.encode(), self.next_ino, dtype)
            self.inode(inum, 0o040755, 160, nlink=2 + subdirs)

        walk(src, 1, True)

    def idx(self, level: int, branches: list) -> bytes:
        body = struct.pack("<HH", len(branches), level)
        for key, lnum, offs, ln in branches:
            body += struct.pack("<III", lnum, offs, ln) + self.key(*key)
        return self.node(9, body)

    def image(self, masters: int = 1, stale_root: bool = False) -> bytes:
        """The volume: LEBs in order. `masters`: how many master nodes each
        master LEB holds, the last one current (an older one names an
        older root when `stale_root`)."""
        level, nodes = 0, sorted(self.leaves)
        old_root = None
        while True:
            up = []
            for i in range(0, len(nodes), self.fanout):
                run = nodes[i:i + self.fanout]
                up.append((run[0][0],) + self.place(self.idx(level, run)))
            if stale_root and old_root is None:
                old_root = up[0]
            if len(up) == 1:
                break
            nodes, level = up, level + 1
        root = up[0]
        leb_cnt = max(self.lebs) + 2

        def mst(r: tuple, cmt: int) -> bytes:
            body = struct.pack("<QQIIIIIIIIQQQQQQIIIIIIIIIII", self.highest, cmt, 0x2, 3, r[1], r[2], r[3],
                               leb_cnt - 1, self.lnum, self.offs, 0, 0, 0, 0, 0, 0, 5, 0, 5, 0, 5, 0, 0, 0, 0, 0, 0)
            body += struct.pack("<I", leb_cnt)
            return self.node(7, body + bytes(512 - 24 - len(body)))

        step = max(512, (512 + self.min_io - 1) // self.min_io * self.min_io)
        m = bytearray(b"\xff" * self.leb_size)
        for i in range(masters):
            current = i == masters - 1
            n = mst(root if current or old_root is None else old_root, i)
            m[i * step:i * step + 512] = n
        sb = struct.pack("<2xBBIIIIIQIIIIIIIH2xIIQI16sI", 0, 0, 0, self.min_io, self.leb_size, leb_cnt, leb_cnt + 64,
                         self.leb_size * 4, self.LOG_LEBS, self.LPT_LEBS, self.ORPH_LEBS, 1, self.fanout, 0, 4,
                         UBIFS_COMPR[self.compr], 0, 0, 0, 1000000000, bytes(range(16)), 0)
        sbn = self.node(6, sb + bytes(4096 - 24 - len(sb)))
        cs = self.node(10, struct.pack("<Q", masters - 1))
        out = bytearray()
        for lnum in range(leb_cnt):
            leb = bytearray(b"\xff" * self.leb_size)
            if lnum == 0:
                leb[:4096] = sbn
            elif lnum in (1, 2):
                leb = m
            elif lnum == 3:
                leb[:len(cs)] = cs
            elif lnum in self.lebs:
                leb = self.lebs[lnum]
            out += leb
        return bytes(out)


def ubifs_small(compr: str = "lzo", **kw) -> bytes:
    """A few inodes of each kind under a two-level index (the unit tests'
    fixture)."""
    u = Ubifs(leb_size=8064, compr=compr, fanout=4)
    u.dent(1, b"bin", 65, 1)
    u.dent(65, b"busybox", 66, 0)
    u.file(66, 0o100755, payload(9000, 1))
    u.dent(65, b"sh", 67, 2)
    u.inode(67, 0o120777, 7, b"busybox")
    u.inode(65, 0o040755, 160, nlink=2)
    u.dent(1, b"etc", 68, 1)
    u.dent(68, b"rcS", 69, 0)
    u.file(69, 0o100755, b"#!/bin/sh\necho hi\n")
    u.dent(68, b"empty", 70, 0)
    u.file(70, 0o100644, b"")
    u.dent(68, b"holes", 71, 0)
    u.file(71, 0o100644, b"\0" * 8192 + b"end")
    u.dent(68, b"hard", 66, 0)
    u.inode(68, 0o040755, 160, nlink=2)
    u.dent(1, b"console", 72, 4)
    u.inode(72, 0o020600, 0, struct.pack("<I", 5 << 8 | 1))
    u.dent(1, b"sda", 73, 3)
    u.inode(73, 0o060660, 0, struct.pack("<I", 8 << 8))
    u.dent(1, b"pipe", 74, 5)
    u.inode(74, 0o010644, 0)
    u.inode(1, 0o040755, 160, nlink=4)
    u.highest = 74
    return u.image(**kw)


def hostile_ubifs() -> bytes:
    """Entries whose names would leave the output directory, a name
    twice, a link then a name through it, a device."""
    u = Ubifs(leb_size=15872)
    for i, (name, mode, data) in enumerate([
            (b"../ubiescape", 0o100644, b"out!"), (b"a/../../ubiescape2", 0o100644, b"out!"),
            (b"/abs/ubi", 0o100644, b"abs"), (b"ok", 0o100644, b"ok"), (b"link", 0o120777, b"/tmp"),
            (b"link/file", 0o100644, b"through the link"), (b"sda", 0o060660, struct.pack("<I", 8 << 8))]):
        ino = 100 + i
        u.dent(1, name, ino, {0o100000: 0, 0o120000: 2, 0o060000: 3}[mode & 0o170000])
        if mode & 0o170000 == 0o100000:
            u.file(ino, mode, data)
        else:
            u.inode(ino, mode, len(data), data)
    # Two entries of one name, under one key as colliding names are.
    u.dent(1, b"ok", 200, 0)
    u.file(200, 0o100644, b"again")
    u.inode(1, 0o040755, 160, nlink=2)
    return u.image()


def ubifs_names(k: int, data_too: bool = False, leb_size: int = 8064, fanout: int = 8) -> bytes:
    """One file of 4096 bytes with `k` directory entries under one key
    (as colliding names are) -- and, with data_too, `k` branches to its
    one data node, which no UBIFS index holds: keys of inodes and data
    are unique."""
    u = Ubifs(leb_size=leb_size, compr="none", fanout=fanout)
    u.inode(1, 0o040755, 160, nlink=2)
    u.inode(65, 0o100644, 4096)
    u.dent(1, b"f", 65, 0)
    u.data(65, 0, bytes(range(256)) * 16)
    ino1, ino65, dent, data = u.leaves
    u.leaves = [ino1, ino65] + [dent] * k + [data] * (k if data_too else 1)
    return u.image()


def adv_ubifs_names(n: int) -> bytes:
    """20 000 names for one inode in 2 MiB: the file was built again for
    each (40 s; hours at 64 MiB)."""
    return ubifs_names(n // 200, leb_size=0x1F000, fanout=6000)


def adv_ubifs_dup(n: int) -> bytes:
    """And 20 000 branches to its one data node beside them."""
    return ubifs_names(n // 200, True, leb_size=0x1F000, fanout=6000)


def adv_ubifs(n: int) -> bytes:
    """An index whose every branch names the same data node: without a
    charge for each read, n / 20 nodes of 4 KiB are checked for a file
    of n / 20 blocks -- and an inode of 2^40 bytes."""
    leb = 0x1F000
    u = Ubifs(leb_size=leb, compr="none", fanout=(leb - 28) // 20)
    u.dent(1, b"big", 100, 0)
    u.inode(100, 0o100644, 1 << 40)
    u.data(100, 0, payload(4096, 3))
    key, lnum, offs, ln = u.leaves[-1]
    u.inode(1, 0o040755, 160, nlink=2)
    lebs = max(4, n // leb - 12)
    for b in range(1, lebs * u.fanout):
        u.leaves.append(((100, 1, b), lnum, offs, ln))
    return u.image()


# --- SquashFS 3.x (squashfs-tools 3.x squashfs_fs.h; no 3.x mksquashfs here) ---

class Squashfs3:
    """A SquashFS 3.0/3.1 image in either byte order: packed bitfield
    headers (filled from the top bit on a big-endian image, from the
    bottom on a little-endian one), zlib or OpenWrt's bare LZMA blocks,
    fragments, the long directory and file inodes when `long`."""

    META = 8192

    def __init__(self, endian: str = ">", block: int = 4096, minor: int = 0, comp: str = "zlib",
                 fragments: bool = True, long: bool = False, check: bool = False):
        self.e, self.block, self.minor, self.comp = endian, block, minor, comp
        self.fragments, self.long, self.check = fragments, long, check
        self.data = bytearray(119)          # the superblock's room, then data blocks
        self.inodes = [bytearray(), []]     # uncompressed tail, finished blocks
        self.dirs = [bytearray(), []]
        self.frag_buf = bytearray()
        self.frag_table = []                # (start, size word)
        self.count = 0

    def _z(self, raw: bytes) -> bytes | None:
        """`raw` compressed, or None when that is no smaller."""
        if self.comp == "none":
            return None
        if self.comp == "lzma":
            import lzma
            c = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=[{
                "id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 20}])
        else:
            import zlib
            c = zlib.compress(raw, 9)
        return c if len(c) < len(raw) else None

    # -- metadata streams: a position's reference is (bytes of the finished
    # blocks before its block, its offset in the block) --
    def _meta_put(self, st: list, b: bytes) -> None:
        st[0] += b
        while len(st[0]) >= self.META:
            st[1].append(self._meta_block(bytes(st[0][:self.META])))
            del st[0][:self.META]

    def _meta_block(self, raw: bytes) -> bytes:
        c = self._z(raw)
        hdr = struct.pack(self.e + "H", len(c) if c is not None else len(raw) | 0x8000)
        return hdr + (b"E" if self.check else b"") + (c if c is not None else raw)

    def _meta_ref(self, st: list) -> tuple:
        return sum(len(b) for b in st[1]), len(st[0])

    def _meta_done(self, st: list) -> bytes:
        if st[0]:
            st[1].append(self._meta_block(bytes(st[0])))
            st[0] = bytearray()
        return b"".join(st[1])

    def _block_word(self, raw: bytes) -> int:
        """A data block appended: its size word."""
        c = self._z(raw)
        self.data += c if c is not None else raw
        return len(c) if c is not None else len(raw) | 1 << 24

    def _flush_fragment(self) -> None:
        if self.frag_buf:
            start = len(self.data)
            self.frag_table.append((start, self._block_word(bytes(self.frag_buf))))
            self.frag_buf = bytearray()

    def _hdr(self, ty: int, mode: int) -> bytes:
        self.count += 1
        t = ty << 12 | mode & 0xFFF if self.e == ">" else ty | (mode & 0xFFF) << 4
        # uid index 0; guid 255: the uid's (what Kamikaze's images hold).
        return struct.pack(self.e + "HBBII", t, 0, 0xFF, 0, self.count)

    def _file(self, mode: int, content: bytes) -> tuple:
        start, words = len(self.data), []
        full = len(content) // self.block * self.block
        tail = content[full:]
        frag, frag_off = 0xFFFFFFFF, 0
        for i in range(0, full, self.block):
            words.append(self._block_word(content[i:i + self.block]))
        if tail and self.fragments:
            if len(self.frag_buf) + len(tail) > self.block:
                self._flush_fragment()
            frag, frag_off = len(self.frag_table), len(self.frag_buf)
            self.frag_buf += tail
        elif tail:
            words.append(self._block_word(tail))
        ref = self._meta_ref(self.inodes)
        e = self.e
        if self.long:
            b = self._hdr(9, mode) + struct.pack(e + "IQIIQ", 1, start, frag, frag_off, len(content))
        else:
            b = self._hdr(2, mode) + struct.pack(e + "QIII", start, frag, frag_off, len(content))
        self._meta_put(self.inodes, b + b"".join(struct.pack(e + "I", w) for w in words))
        return ref, 2, self.count

    def _simple(self, ty: int, mode: int, body: bytes) -> tuple:
        ref = self._meta_ref(self.inodes)
        self._meta_put(self.inodes, self._hdr(ty, mode) + struct.pack(self.e + "I", 1) + body)
        return ref, ty, self.count

    def _dir(self, mode: int, children: list) -> tuple:
        """`children`: (name, (ref, type, number)) of inodes already written."""
        e, be = self.e, self.e == ">"
        listing = bytearray()
        children = sorted(children)
        i = 0
        while i < len(children):
            # A run under one header: the same inode block, at most 256.
            blk, base = children[i][1][0][0], children[i][1][2]
            run = [children[i]]
            for c in children[i + 1:i + 256]:
                if c[1][0][0] != blk or not -32768 <= c[1][2] - base <= 32767:
                    break
                run.append(c)
            listing += struct.pack(e + "BII", len(run) - 1, blk, base)
            for name, ((_, off), ty, num) in run:
                n = name.encode()
                t = off << 3 | ty if be else off | ty << 13
                listing += struct.pack(e + "HBh", t, len(n) - 1, num - base) + n
            i += len(run)
        blk, off = self._meta_ref(self.dirs) if listing else (0, 0)
        self._meta_put(self.dirs, bytes(listing))
        size = len(listing) + 3
        ref = self._meta_ref(self.inodes)
        if self.long:
            w = size << 13 | off if be else size | off << 27
            b = self._hdr(8, mode) + struct.pack(e + "I", 2) + w.to_bytes(5, "big" if be else "little") + \
                struct.pack(e + "IHI", blk, 0, 0)
        else:
            w = size << 13 | off if be else size | off << 19
            b = self._hdr(1, mode) + struct.pack(e + "IIII", 2, w, blk, 0)
        self._meta_put(self.inodes, b)
        return ref, 1, self.count

    def add_tree(self, src: str, extra: list = ()) -> None:
        """The tree under `src`, and `extra` nodes in its root: (name,
        type 4 block/5 char/6 fifo, mode, major, minor)."""
        import os
        import stat as st

        def walk(d: str, top: bool) -> tuple:
            kids = []
            for name in sorted(os.listdir(d)):
                p = os.path.join(d, name)
                s = os.lstat(p)
                if st.S_ISLNK(s.st_mode):
                    t = os.readlink(p).encode()
                    kids.append((name, self._simple(3, 0o777, struct.pack(self.e + "H", len(t)) + t)))
                elif st.S_ISDIR(s.st_mode):
                    kids.append((name, walk(p, False)))
                elif st.S_ISREG(s.st_mode):
                    with open(p, "rb") as f:
                        kids.append((name, self._file(s.st_mode, f.read())))
            if top:
                for name, ty, mode, major, minor in extra:
                    body = struct.pack(self.e + "H", major << 8 | minor) if ty in (4, 5) else b""
                    kids.append((name, self._simple(ty, mode, body)))
            return self._dir(0o755, kids)

        self.root = walk(src, True)

    def image(self) -> bytes:
        e = self.e
        self._flush_fragment()
        out = self.data
        inode_start = len(out)
        out += self._meta_done(self.inodes)
        dir_start = len(out)
        out += self._meta_done(self.dirs)
        # The fragment table: 16-byte entries in metadata blocks, then the
        # index of those blocks.
        index, st = [], [bytearray(), []]
        for i in range(0, len(self.frag_table), 512):
            index.append(len(out))
            raw = b"".join(struct.pack(e + "QII", s, w, 0) for s, w in self.frag_table[i:i + 512])
            out += self._meta_block(raw)
        frag_start = len(out)
        out += b"".join(struct.pack(e + "Q", x) for x in index)
        uid_start = len(out)
        out += struct.pack(e + "I", 0)
        used = len(out)
        (blk, off), _, _ = self.root
        log = self.block.bit_length() - 1
        flags = (0x04 if self.check else 0) | (0 if self.fragments else 0x10) | \
            (0x0B if self.comp == "none" else 0)
        sb = (b"sqsh" if e == ">" else b"hsqs") + struct.pack(
            e + "IIIIIIHHHHBBBIQIIIQQQQQQQ", self.count, used & 0xFFFFFFFF, uid_start, 0, inode_start, dir_start,
            3, self.minor, self.block if self.block < 65536 else 0, log, flags, 1, 0, 0x49973A8A, blk << 16 | off,
            self.block, len(self.frag_table), frag_start, used, uid_start, 0, inode_start, dir_start, frag_start,
            0xFFFFFFFFFFFFFFFF)
        assert len(sb) == 119, len(sb)
        out[:119] = sb
        return bytes(out) + b"\0" * (-len(out) % 4096)


def squashfs3_small(endian: str, **kw) -> bytes:
    """A few inodes of each kind (the unit tests' fixture)."""
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "bin"))
        os.makedirs(os.path.join(d, "etc", "init.d"))
        with open(os.path.join(d, "bin", "busybox"), "wb") as f:
            f.write(payload(9000, 1))
        with open(os.path.join(d, "etc", "init.d", "rcS"), "w") as f:
            f.write("#!/bin/sh\necho hi\n")
        open(os.path.join(d, "etc", "empty"), "wb").close()
        os.symlink("busybox", os.path.join(d, "bin", "sh"))
        os.chmod(os.path.join(d, "bin", "busybox"), 0o755)
        os.chmod(os.path.join(d, "etc", "init.d", "rcS"), 0o755)
        os.chmod(os.path.join(d, "etc", "empty"), 0o644)
        s = Squashfs3(endian, **kw)
        s.add_tree(d, [("console", 5, 0o600, 5, 1), ("sda", 4, 0o660, 8, 0), ("pipe", 6, 0o644, 0, 0)])
        return s.image()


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
        "fs-le.jffs2": jffs2_small("<"),
        "fs-be.jffs2": jffs2_small(">"),
        "fs.ubi": ubi([("rootfs", p(12000, 30), False), ("cfg", p(3000, 31), True)], stale=True),
        "fs-lzo.ubifs": ubifs_small("lzo"),
        "fs-zlib.ubifs": ubifs_small("zlib"),
        "fs-zstd.ubifs": ubifs_small("zstd"),
        "fs-none.ubifs": ubifs_small("none"),
        "fs-masters.ubifs": ubifs_small("lzo", masters=3, stale_root=True),
        "fs-names.ubifs": ubifs_names(300),
        "fs3-names.sqfs": squashfs3_names(50),
        "run-literals.lzma": lzma_literals(RUN_LITERALS),
        "run-nomarker.lzma": lzma_literals(RUN_LITERALS, marker=False),
        "fs3-be.sqfs": squashfs3_small(">"),
        "fs3-le.sqfs": squashfs3_small("<", long=True, minor=1),
        "fs3-be-lzma.sqfs": squashfs3_small(">", comp="lzma", check=True),
        "fs3-le-none.sqfs": squashfs3_small("<", comp="none", fragments=False),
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


# --- adversarial blobs (PLAN.md M33 FT-1's proofreading) -----------------------
# Each is `n` bytes (about) of one format's headers, made so that a search
# that re-reads from every header, or charges nothing for what it makes,
# is quadratic in `n` or unbounded in memory. The check runs each under a
# time and memory bound.

def adv_zip(n: int) -> bytes:
    """Local headers back to back, an end record naming none of them: a
    scan for the end record from each was quadratic."""
    return b"PK\x03\x04" * (n // 4) + b"PK\x05\x06" + b"\0" * 18


def adv_cpio(n: int) -> bytes:
    """newc headers without a trailer: each parse read to the end."""
    one = cpio([("a", 0o100644, b"abcd", 1, 1, 0, 0)])
    one = one[:one.index(b"070701", 6)]
    return one * (n // len(one))


def adv_uf2(n: int) -> bytes:
    """A block per family: a span list searched per block."""
    out = bytearray()
    for i in range(n // 512):
        out += struct.pack("<IIIIIIII", 0x0A324655, 0x9E5D5157, 0x2000, 0x1000 * i, 4, i, n // 512, 0x10000 + i)
        out += b"abcd" + b"\0" * 472 + struct.pack("<I", 0x0AB16F30)
    return bytes(out)


def adv_jffs2(n: int) -> bytes:
    """One name, then inode nodes each saying 1 MiB of zeros for a
    16-byte file (poc/bomb.jffs2's): run under a small --max-bytes the
    tree fails, and a parse from every later node read them all again."""
    j = Jffs2("<")
    j.dirent(1, 2, "f", 8)
    out = bytearray(j.nodes[0] + b"\0" * (-len(j.nodes[0]) % 4))
    v = 1
    while len(out) < n:
        v += 1
        body = struct.pack("<IIIHHIIIIIIIBBH", 2, v, 0o100644, 0, 0, 16, 0, 0, 0, 0, 0, 1 << 20, 1, 0, 0)
        hdr = struct.pack("<HHI", 0x1985, 0xE002, 68)
        hdr += struct.pack("<I", jffs2_crc(hdr))
        node = hdr + body + struct.pack("<I", jffs2_crc(b""))
        out += node + struct.pack("<I", jffs2_crc(node))
    return bytes(out)


def adv_ubi(n: int) -> bytes:
    """2 KiB erase blocks whose last header disagrees on the data offset:
    a parse from every block scanned to it."""
    def ec(data_off: int) -> bytes:
        h = b"UBI#" + bytes([1, 0, 0, 0]) + struct.pack(">QIII", 1, 64, data_off, 1) + b"\0" * 32
        return h + struct.pack(">I", ubi_crc(h))
    peb = ec(128) + b"\xff" * (2048 - 64)
    count = n // 2048
    return peb * (count - 1) + ec(256) + b"\xff" * (2048 - 64)


def adv_trx(n: int) -> bytes:
    """A TRX header every 32 bytes, each the length of the rest and a
    first part past its end: the CRC of the rest was taken from each."""
    out = bytearray()
    while len(out) + 32 <= n:
        left = n - len(out)
        out += b"HDR0" + struct.pack("<IIHHIII", left, 0, 0, 1, left + 1, 0, 0) + b"\0" * 4
    return bytes(out)


def adv_squashfs(n: int) -> bytes:
    """A superblock every 96 bytes, each the size of the rest, its root
    inode garbage."""
    out = bytearray()
    while len(out) + 96 <= n:
        left = n - len(out)
        sb = b"hsqs" + struct.pack("<IIIIHHHHHH", 1, 0, 4096, 0, 1, 12, 0, 1, 4, 0)
        sb += struct.pack("<QQQQQQQQ", 0, left, 0, 0, 96, 96, 96, 0)
        out += sb
    return bytes(out)


def adv_mcuboot(n: int) -> bytes:
    """An MCUboot header every 32 bytes whose image is the rest and whose
    TLVs are not there."""
    out = bytearray()
    while len(out) + 32 <= n:
        left = n - len(out)
        out += struct.pack("<IIHHIIBBHII", 0x96F3B83D, 0, 32, 0, left - 32, 0, 1, 0, 0, 0, 0)
    return bytes(out)


def adv_esp(n: int) -> bytes:
    """An erased first half, then a partition table every 4 KiB, each
    naming 95 partitions of the erased half: a scan of it per table."""
    half = n // 2
    step = half // 95
    parts = [(f"p{i}", 1, 0x80, i * step, step, 0) for i in range(95)]
    table = esp_partitions(parts)[:0x1000]
    table += b"\xff" * (0x1000 - len(table))
    return b"\xff" * half + table * ((n - half) // 0x1000)


def adv_gzip(n: int, each: int = 64 << 20) -> bytes:
    """gzip members each inflating to `each` bytes of zeros, their CRCs
    wrong: a failed stream's work was not charged (poc/badcrc.gz)."""
    import gzip as _gzip
    one = bytearray(_gzip.compress(b"\0" * each, mtime=0))
    one[-8] ^= 0xFF
    return bytes(one) * max(1, n // len(one))


def adv_xz(n: int, each: int = 64 << 20) -> bytes:
    """xz streams of `each` zeros, each one's check wrong."""
    import lzma as _lzma
    one = bytearray(_lzma.compress(b"\0" * each, check=_lzma.CHECK_CRC32))
    # The CRC32 of the block: just before the index (the 12-byte footer and
    # the index follow it).
    idx = one.rindex(b"\x00\x01", 0, len(one) - 12)
    one[idx - 4] ^= 0xFF
    return bytes(one) * max(1, n // len(one))


def lzma_literals(data: bytes, marker: bool = True) -> bytes:
    """An .lzma file (lc 0, lp 0, pb 0, a 4 KiB dictionary, the size
    unknown) of `data` coded as literals only, then the end marker
    (without `marker`: none, which no decoder may accept). A run of zero
    bytes is then a run of zero bits: the range coder's `low` stands
    still, so the decoder's `code` is 0 between its symbols long before
    the end -- where a decoder that takes that for the end stops."""
    low, rng, cache, pending, out = 0, 0xFFFFFFFF, 0, 1, bytearray()

    def shift():
        nonlocal low, cache, pending
        if low < 0xFF000000 or low >= 1 << 32:
            carry = low >> 32
            out.append((cache + carry) & 0xFF)
            out.extend([(0xFF + carry) & 0xFF] * (pending - 1))
            pending, cache = 0, (low >> 24) & 0xFF
        pending += 1
        low = (low & 0x00FFFFFF) << 8

    def bit(probs, i, b):
        nonlocal low, rng
        bound = (rng >> 11) * probs[i]
        if b == 0:
            rng = bound
            probs[i] += (2048 - probs[i]) >> 5
        else:
            low += bound
            rng -= bound
            probs[i] -= probs[i] >> 5
        while rng < 1 << 24:
            rng <<= 8
            shift()

    def direct(v, n):
        nonlocal low, rng
        for k in range(n - 1, -1, -1):
            rng >>= 1
            if (v >> k) & 1:
                low += rng
            while rng < 1 << 24:
                rng <<= 8
                shift()

    is_match, is_rep, lit = [1024] * 12, [1024] * 12, [1024] * 0x300
    len_choice, len_low, slot, align = [1024], [1024] * 8, [1024] * 64, [1024] * 16
    state = 0
    for byte in data:
        bit(is_match, state, 0)
        m = 1
        for k in range(7, -1, -1):
            b = (byte >> k) & 1
            bit(lit, m, b)
            m = (m << 1) | b
        state = 0 if state < 4 else state - 3 if state < 10 else state - 6
    if marker:
        # A match of length 2 at distance 0xFFFFFFFF.
        bit(is_match, state, 1)
        bit(is_rep, state, 0)
        bit(len_choice, 0, 0)
        m = 1
        for _ in range(3):
            bit(len_low, m, 0)
            m <<= 1
        m = 1
        for _ in range(6):
            bit(slot, m, 1)
            m = (m << 1) | 1
        direct((1 << 26) - 1, 26)
        m = 1
        for _ in range(4):
            bit(align, m, 1)
            m = (m << 1) | 1
    for _ in range(5):
        shift()
    return bytes([0]) + struct.pack("<IQ", 4096, (1 << 64) - 1) + bytes(out)


RUN_LITERALS = b"run " + bytes(6000) + b" end\n"


def squashfs3_names(k: int, comp: str = "zlib") -> bytes:
    """`k` directory entries for one inode of size 1 whose data block is
    1 MiB of zeros: a megabyte decompressed for each, and none charged."""
    s = Squashfs3(endian=">", block=1 << 20, comp=comp, fragments=False, long=True)
    start = len(s.data)
    w = s._block_word(b"\0" * (1 << 20))
    ref = s._meta_ref(s.inodes)
    s._meta_put(s.inodes, s._hdr(2, 0o644) + struct.pack(">QIII", start, 0xFFFFFFFF, 0, 1) + struct.pack(">I", w))
    kid = (ref, 2, s.count)
    s.root = s._dir(0o755, [("%06d" % i, kid) for i in range(k)])
    return s.image()


ADVERSARIAL = {
    "squashfs3-names": lambda n: squashfs3_names(n // 1000, "lzma"),
    "ubifs": adv_ubifs,
    "ubifs-names": adv_ubifs_names,
    "ubifs-dup": adv_ubifs_dup,
    "zip": adv_zip, "cpio": adv_cpio, "uf2": adv_uf2, "jffs2": adv_jffs2, "ubi": adv_ubi, "trx": adv_trx,
    "squashfs": adv_squashfs, "mcuboot": adv_mcuboot, "esp-partitions": adv_esp, "gzip": adv_gzip, "xz": adv_xz,
}
