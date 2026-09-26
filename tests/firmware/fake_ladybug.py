#!/usr/bin/env python3
"""Stand-in for `ladybug emu`, built on the Unicorn oracle. It exists only to
self-test run.py's diffing and classification before the real emulator
exists:

    tests/firmware/run.py --ladybug tests/firmware/fake_ladybug.py \\
        --machines-dir <dir with empty <board>.json files> t_hello t_it

Against the QEMU oracle it should pass everything except t_it (Unicorn drops
trace lines inside IT blocks) and t_except (Unicorn has no exception model),
which makes it a handy demonstration of the `diverge` report.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import oracle_unicorn  # noqa: E402

args = sys.argv[1:]
if not args or args[0] != "emu":
    print("usage: fake_ladybug.py emu --machine M [--trace] [--max-insns N] image", file=sys.stderr)
    sys.exit(2)
args = args[1:]
if "--help" in args:
    print("fake ladybug emu --machine <machine.json> [--trace] [--max-insns N] image")
    sys.exit(0)
out = []
board = "mps2-an385"
i = 0
while i < len(args):
    a = args[i]
    if a == "--machine":
        name = os.path.basename(args[i + 1]).rsplit(".", 1)[0]
        board = name if name in oracle_unicorn.boards.BOARDS else board
    if a in ("--machine", "--plugin"):
        i += 2
        continue
    out.append(a)
    i += 1
sys.exit(oracle_unicorn.main(["--board", board] + out))
