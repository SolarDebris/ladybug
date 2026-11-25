#!/usr/bin/env python3
"""Assemble a Thumb-2 program linked at address 0 and print it as a Zig u16
array with the disassembly as comments. For hand-written tests that need a
vector table: the assembly source goes in the test as a comment, the bytes
come from here.

Usage: tools/thumb_blob.py [--target TRIPLE] < prog.S
       (default thumbv7em-none-eabi; thumbv8m.main-none-eabi for v8-M)
"""
import os, re, subprocess, sys, tempfile

target = "thumbv7em-none-eabi"
if len(sys.argv) == 3 and sys.argv[1] == "--target":
    target = sys.argv[2]
extra = ["-mcmse"] if "v8m" in target or "v8.1m" in target else []
src = sys.stdin.read()
with tempfile.TemporaryDirectory() as d:
    s, o, e, b = (os.path.join(d, n) for n in ("a.s", "a.o", "a.elf", "a.bin"))
    open(s, "w").write(".syntax unified\n.thumb\n.text\n" + src)
    subprocess.run(["clang", f"--target={target}", *extra, "-c", s, "-o", o], check=True)
    subprocess.run(["ld.lld", "--image-base=0", "-Ttext=0", "-e", "0", o, "-o", e], check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", e, b], check=True)
    data = open(b, "rb").read()
    dis = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", e], capture_output=True, text=True).stdout
comments = {}
for line in dis.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\s+(.*)", line)
    if m:
        t = re.sub(r"\s+", " ", m.group(2).strip())
        comments[int(m.group(1), 16)] = re.sub(r"^([0-9a-f]{2} )+ *", "", t)
if len(data) % 2:
    data += b"\0"
# One line per instruction or data item, its halfwords together.
starts = sorted(o for o in comments if o % 2 == 0) + [len(data)]
if not starts or starts[0] != 0:
    starts = [0] + starts
print("    const code = [_]u16{")
for a, b in zip(starts, starts[1:]):
    hws = " ".join(f"0x{data[o] | data[o+1] << 8:04x}," for o in range(a, b, 2))
    c = comments.get(a)
    print(f"        {hws}" + (f" // {a:04x}: {c}" if c else ""))
print("    };")
