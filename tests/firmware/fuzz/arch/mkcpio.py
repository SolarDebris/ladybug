#!/usr/bin/env python3
"""FZ-2's initrd (PLAN.md M23): the RV32 Linux fuzz target and an inittab
that runs it, as a newc cpio the kernel unpacks over its built-in
initramfs (machines' "initrd", QEMU's -initrd).

    mkcpio.py TARGET.elf OUT.cpio

The archive is the same bytes on every build of the same target: owners
root, times 0, inodes numbered in order, no compression. The inittab
replaces Buildroot's: /proc mounted, then the target on the console --
no rcS (its daemons only make the boot longer) and no getty.
"""
import sys

INITTAB = b"""\
# FZ-2's fuzz target (tests/firmware/fuzz/arch/mkcpio.py)
::sysinit:/bin/mount -t proc proc /proc
console::once:/usr/bin/fztarget
"""


def entry(ino, name, mode, data):
    name_z = name.encode() + b"\0"
    fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_z), 0]
    hdr = b"070701" + b"".join(b"%08x" % f for f in fields)
    out = hdr + name_z
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def main():
    target, out = sys.argv[1], sys.argv[2]
    with open(target, "rb") as f:
        elf = f.read()
    blob = entry(1, "etc/inittab", 0o100644, INITTAB)
    blob += entry(2, "usr/bin/fztarget", 0o100755, elf)
    blob += entry(0, "TRAILER!!!", 0, b"")
    blob += b"\0" * (-len(blob) % 512)
    with open(out, "wb") as f:
        f.write(blob)


if __name__ == "__main__":
    main()
