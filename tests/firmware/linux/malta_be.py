#!/usr/bin/env python3
"""OpenWrt malta-be to a shell: malta.py --endian be (the MIPS-5 boot)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import malta  # noqa: E402

if __name__ == "__main__":
    sys.exit(malta.main(["--endian", "be"] + sys.argv[1:]))
