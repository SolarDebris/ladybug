#!/usr/bin/env python3
"""Release builds and packages (PLAN.md M28 PK-1, docs/packaging.md).

  release.py build --out DIR [--targets linux-x86_64,macos-arm64,...] [--version V]
      `zig build -Doptimize=ReleaseFast -Dstrip=true` once per target, each
      into DIR/stage/TARGET, then `pack` each: DIR/ladybug-V-TARGET.tar.gz,
      DIR/ladybug-V-py3-none-PLAT.whl, and DIR/SHA256SUMS.
  release.py pack --prefix P --target T --out DIR [--plat TAG] [--version V]
      package one installed prefix (what `zig build -p P` wrote). The gate's
      package check packs its own build this way (`--target native`).
  release.py targets
      the targets and their wheel tags.

Nothing is fetched: build.zig.zon has no dependencies, and the wheel is
written here (a zip with its METADATA, WHEEL and RECORD) rather than by
setuptools, which pip's build isolation would download. Nothing is
uploaded either: the artifacts stay in DIR.

The tarball is the install prefix -- bin/ladybug, lib/libladybug.{so,a}
and the plugins, include/, share/ladybug/{python,plugins} -- plus
share/ladybug/machines (the board files), share/doc/ladybug (docs/) and
share/ladybug/skills/rehost (the agent's guide), LICENSE and README.md.
The wheel is the Python package with libladybug beside it (where the
bindings look first) and that whole prefix under ladybug/_prefix; its
`ladybug` console script (ladybug/_cli.py) runs the bundled binary.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

# name: (zig target, wheel platform tag)
TARGETS = {
    # glibc 2.28: RHEL/Alma/Rocky 8, Debian 10, Ubuntu 18.10 and later.
    "linux-x86_64": ("x86_64-linux-gnu.2.28", "manylinux_2_28_x86_64"),
    "linux-aarch64": ("aarch64-linux-gnu.2.28", "manylinux_2_28_aarch64"),
    "macos-x86_64": ("x86_64-macos.13.0", "macosx_13_0_x86_64"),
    "macos-arm64": ("aarch64-macos.13.0", "macosx_13_0_arm64"),
}

# A fixed timestamp for every archive member: the same build packs to the
# same bytes.
EPOCH = 315532800  # 1980-01-01, the earliest a zip can hold
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def version_of() -> str:
    """python/pyproject.toml's version."""
    text = open(os.path.join(REPO, "python", "pyproject.toml"), encoding="utf-8").read()
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise SystemExit("no version in python/pyproject.toml")
    return m.group(1)


def native_plat() -> str:
    """The wheel tag for a build made on and for this host (it links this
    host's libc, so it is not a manylinux wheel)."""
    m = os.uname().machine
    if sys.platform == "darwin":
        return f"macosx_13_0_{'arm64' if m == 'arm64' else m}"
    return f"linux_{m}"


# -- the files ------------------------------------------------------------------


def extra_files() -> list[tuple[str, str]]:
    """(source, path in the prefix) for what `zig build` does not install
    but a release carries."""
    out = []
    for sub, dest in (("machines", "share/ladybug/machines"), ("docs", "share/doc/ladybug"),
                      (os.path.join(".claude", "skills", "rehost"), "share/ladybug/skills/rehost")):
        root = os.path.join(REPO, sub)
        for dirpath, dirnames, files in os.walk(root):
            dirnames.sort()
            for f in sorted(files):
                src = os.path.join(dirpath, f)
                out.append((src, os.path.join(dest, os.path.relpath(src, root))))
    return out


def prefix_files(prefix: str, *, static_lib: bool = True) -> list[tuple[str, str]]:
    """(source, relative path) for every file of an installed prefix."""
    out = []
    for dirpath, dirnames, files in os.walk(prefix):
        dirnames.sort()
        for f in sorted(files):
            src = os.path.join(dirpath, f)
            rel = os.path.relpath(src, prefix)
            if rel.endswith(".pyc") or "__pycache__" in rel:
                continue
            if not static_lib and rel.endswith(".a"):
                continue
            out.append((src, rel))
    return out


def mode_of(path: str) -> int:
    return 0o755 if os.stat(path).st_mode & stat.S_IXUSR else 0o644


def libname(prefix: str) -> str:
    for n in ("libladybug.so", "libladybug.dylib"):
        if os.path.exists(os.path.join(prefix, "lib", n)):
            return n
    raise SystemExit(f"{prefix}/lib has no libladybug: not an installed ladybug prefix")


# -- the tarball ----------------------------------------------------------------


def write_tarball(prefix: str, out: str, top: str) -> str:
    path = os.path.join(out, f"{top}.tar.gz")
    files = prefix_files(prefix) + extra_files() + [(os.path.join(REPO, "LICENSE"), "LICENSE"),
                                                    (os.path.join(REPO, "README.md"), "README.md")]
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for src, rel in sorted(files, key=lambda x: x[1]):
            ti = tarfile.TarInfo(f"{top}/{rel}")
            ti.size = os.path.getsize(src)
            ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = EPOCH, mode_of(src), 0, 0, "", ""
            with open(src, "rb") as f:
                tf.addfile(ti, f)
    import gzip
    with open(path, "wb") as f:
        with gzip.GzipFile(fileobj=f, mode="wb", mtime=EPOCH, filename="") as gz:
            gz.write(raw.getvalue())
    return path


# -- the wheel ------------------------------------------------------------------


def _record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def metadata(version: str) -> str:
    desc = ("Drive ladybug's firmware emulator from Python: run firmware, hook it, snapshot it, fuzz it, and "
            "serve it to an agent over MCP. This wheel bundles the `ladybug` CLI and libladybug "
            "(docs/packaging.md).")
    return "\n".join([
        "Metadata-Version: 2.1", "Name: ladybug", f"Version: {version}",
        "Summary: Drive ladybug's emulator from Python: run firmware, hook it, snapshot it",
        "Home-page: https://github.com/SolarDebris/ladybug", "License: see LICENSE",
        "Requires-Python: >=3.9", "Provides-Extra: test", "Requires-Dist: pytest>=7; extra == \"test\"",
        "Description-Content-Type: text/markdown", "", desc, ""])


def write_wheel(prefix: str, out: str, version: str, plat: str) -> str:
    name = f"ladybug-{version}-py3-none-{plat}.whl"
    path = os.path.join(out, name)
    dist = f"ladybug-{version}.dist-info"
    members: list[tuple[str, bytes, int]] = []
    pkg = os.path.join(REPO, "python", "ladybug")
    for dirpath, dirnames, files in os.walk(pkg):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for f in sorted(files):
            if f.endswith(".pyc"):
                continue
            src = os.path.join(dirpath, f)
            members.append((f"ladybug/{os.path.relpath(src, pkg)}", open(src, "rb").read(), 0o644))
    lib = libname(prefix)
    members.append((f"ladybug/{lib}", open(os.path.join(prefix, "lib", lib), "rb").read(), 0o755))
    # The prefix as it was installed, less the Python copy (the package is
    # beside it) and the static library (a wheel's user links nothing).
    for src, rel in prefix_files(prefix, static_lib=False) + extra_files():
        if rel.startswith("share/ladybug/python/") or rel == f"lib/{lib}":
            continue
        members.append((f"ladybug/_prefix/{rel}", open(src, "rb").read(), mode_of(src)))
    members.append((f"{dist}/LICENSE", open(os.path.join(REPO, "LICENSE"), "rb").read(), 0o644))
    members.append((f"{dist}/METADATA", metadata(version).encode(), 0o644))
    members.append((f"{dist}/WHEEL", "\n".join(["Wheel-Version: 1.0", "Generator: ladybug tools/release.py",
                                               "Root-Is-Purelib: false", f"Tag: py3-none-{plat}", ""]).encode(),
                    0o644))
    members.append((f"{dist}/entry_points.txt", b"[console_scripts]\nladybug = ladybug._cli:main\n", 0o644))
    members.sort(key=lambda m: m[0])
    record = "".join(f"{n},{_record_hash(d)},{len(d)}\n" for n, d, _ in members) + f"{dist}/RECORD,,\n"
    members.append((f"{dist}/RECORD", record.encode(), 0o644))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, d, mode in members:
            zi = zipfile.ZipInfo(n, ZIP_DATE)
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, d)
    return path


def sha256sums(out: str, files: list[str]) -> str:
    p = os.path.join(out, "SHA256SUMS")
    lines = {}
    if os.path.exists(p):
        for l in open(p):
            if "  " in l:
                h, n = l.rstrip("\n").split("  ", 1)
                lines[n] = h
    for f in files:
        lines[os.path.basename(f)] = hashlib.sha256(open(f, "rb").read()).hexdigest()
    with open(p, "w") as fh:
        for n in sorted(lines):
            fh.write(f"{lines[n]}  {n}\n")
    return p


def pack(prefix: str, target: str, out: str, version: str, plat: str | None = None) -> list[str]:
    os.makedirs(out, exist_ok=True)
    if plat is None:
        plat = TARGETS[target][1] if target in TARGETS else native_plat()
    tgz = write_tarball(prefix, out, f"ladybug-{version}-{target}")
    whl = write_wheel(prefix, out, version, plat)
    sha256sums(out, [tgz, whl])
    return [tgz, whl]


def build(out: str, targets: list[str], version: str, zig: str = "zig", jobs: int | None = None) -> list[str]:
    made = []
    cache = os.path.join(out, "cache")
    for t in targets:
        triple = TARGETS[t][0]
        stage = os.path.join(out, "stage", t)
        shutil.rmtree(stage, ignore_errors=True)
        cmd = [zig, "build", "-Doptimize=ReleaseFast", "-Dstrip=true", f"-Dtarget={triple}", "-p", stage,
               "--cache-dir", cache]
        if jobs:
            cmd.append(f"-j{jobs}")
        print("+", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=REPO, check=True)
        made += pack(stage, t, out, version)
        print(f"{t}: {', '.join(os.path.basename(m) for m in made[-2:])}", flush=True)
    return made


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    b.add_argument("--targets", default=",".join(TARGETS))
    b.add_argument("--version", default=None)
    b.add_argument("--zig", default="zig")
    b.add_argument("-j", "--jobs", type=int)
    p = sub.add_parser("pack")
    p.add_argument("--prefix", required=True)
    p.add_argument("--target", required=True, help=f"one of {', '.join(TARGETS)}, or native")
    p.add_argument("--out", required=True)
    p.add_argument("--plat", help="the wheel's platform tag (default: the target's)")
    p.add_argument("--version", default=None)
    sub.add_parser("targets")
    a = ap.parse_args(argv)
    if a.cmd == "targets":
        for k, (triple, plat) in TARGETS.items():
            print(f"{k:14} {triple:24} {plat}")
        return 0
    version = a.version or version_of()
    if a.cmd == "pack":
        for f in pack(os.path.abspath(a.prefix), a.target, os.path.abspath(a.out), version, a.plat):
            print(f)
        return 0
    targets = [t.strip() for t in a.targets.split(",") if t.strip()]
    bad = [t for t in targets if t not in TARGETS]
    if bad:
        ap.error(f"unknown target(s) {', '.join(bad)}: {', '.join(TARGETS)}")
    for f in build(os.path.abspath(a.out), targets, version, a.zig, a.jobs):
        print(f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
