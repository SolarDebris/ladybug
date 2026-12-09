#!/usr/bin/env python3
"""The release packaging (PLAN.md M28 PK-1, docs/packaging.md).

  package_check.py --ladybug L [--no-cross] [--keep DIR]

On the build L belongs to (its install prefix, L/../..):

  tarball   tools/release.py pack makes the tarball and the wheel; packing
            again gives the same bytes; the tarball holds the Python
            package, the model library, the machine files, the docs and
            the rehost skill; unpacked anywhere, its ladybug runs the
            example firmware and its MCP server answers.
  wheel     the wheel's RECORD matches its contents; it installs offline
            (pip --no-index) into a fresh venv, and from there the
            `ladybug` console script runs the bundled binary (hello), the
            bindings load the bundled library and run a machine, and
            `ladybug mcp` lists its tools with the venv's interpreter.
  setup     tools/setup.sh --from the packed directory does the same end
            to end (install, checks, the MCP config printed); its
            checkout mode, as a dry run, says what it would build.
  cross     zig build -Dtarget=aarch64-linux-gnu.2.28 and aarch64-macos.13.0
            (Debug, -Dstrip) compile and install a binary of that
            architecture (not run: no aarch64 sysroot or macOS here).

Exit 0 all passed, 1 a check failed, 2 skipped (no python3 venv with
ensurepip; without zig, the cross step alone is skipped -- reported as a
failure, since the gate has zig).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
RELEASE = os.path.join(ROOT, "tools", "release.py")
SETUP = os.path.join(ROOT, "tools", "setup.sh")

failed = 0


def check(ok: bool, what: str):
    global failed
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    if not ok:
        failed += 1


def run(cmd, timeout=600, env=None, inp=None, cwd=None):
    r = subprocess.run(["timeout", "-s", "KILL", str(timeout), *cmd], input=inp, capture_output=True, env=env,
                       cwd=cwd)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def clean_env(**extra):
    """The environment without the gate's LADYBUG_* pointers into the build
    being checked: what an installed copy finds, it finds by itself."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("LADYBUG_") and k != "PYTHONPATH"}
    env.update(extra)
    return env


INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                              "clientInfo": {"name": "package_check", "version": "1"}}})
LIST = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})


def mcp_tools(cmd, env) -> tuple[str | None, int]:
    rc, out, err = run(cmd + ["mcp"], 120, env, (INIT + "\n" + LIST + "\n").encode())
    name, n = None, 0
    for line in out.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        r = m.get("result") or {}
        if m.get("id") == 1:
            name = (r.get("serverInfo") or {}).get("name")
        elif m.get("id") == 2:
            n = len(r.get("tools") or [])
    return name, n


def hello(cmd, machines, image, env) -> bool:
    rc, out, _ = run(cmd + ["emu", "-M", os.path.join(machines, "cortex-m-generic.json"), "--max-insns", "100000",
                            image], 120, env)
    return rc == 0 and out == "hello\n"


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def tarball_case(prefix, wd):
    out1, out2 = os.path.join(wd, "pack1"), os.path.join(wd, "pack2")
    t0 = time.time()
    rc, o, e = run([sys.executable, RELEASE, "pack", "--prefix", prefix, "--target", "native", "--out", out1], 900)
    check(rc == 0, f"tarball: release.py pack (exit {rc}, {time.time() - t0:.0f} s) {e.strip()[-300:]}")
    if rc != 0:
        return None
    files = sorted(os.listdir(out1))
    tgz = next(f for f in files if f.endswith(".tar.gz"))
    whl = next(f for f in files if f.endswith(".whl"))
    rc, _, _ = run([sys.executable, RELEASE, "pack", "--prefix", prefix, "--target", "native", "--out", out2], 900)
    same = rc == 0 and sha(os.path.join(out1, tgz)) == sha(os.path.join(out2, tgz)) \
        and sha(os.path.join(out1, whl)) == sha(os.path.join(out2, whl))
    check(same, f"tarball: packing twice gives the same bytes ({tgz}, {whl})")
    sums = open(os.path.join(out1, "SHA256SUMS")).read()
    check(f"{sha(os.path.join(out1, tgz))}  {tgz}" in sums and whl in sums, "tarball: SHA256SUMS lists both")
    top = tgz[:-len(".tar.gz")]
    with tarfile.open(os.path.join(out1, tgz)) as tf:
        names = set(tf.getnames())
        want = [f"{top}/bin/ladybug", f"{top}/bin/hello", f"{top}/lib/libladybug.so", f"{top}/include/ladybug.h",
                f"{top}/share/ladybug/python/ladybug/bdiff.py", f"{top}/share/ladybug/plugins/lib/manifest.json",
                f"{top}/share/ladybug/machines/cortex-m-generic.json", f"{top}/share/doc/ladybug/packaging.md",
                f"{top}/share/ladybug/skills/rehost/SKILL.md", f"{top}/LICENSE"]
        missing = [w for w in want if w not in names]
        check(not missing, f"tarball: {len(names)} files, with the package, model library, machines, docs, skill"
              + (f" -- missing {missing}" if missing else ""))
        ex = os.path.join(wd, "unpacked")
        tf.extractall(ex, filter="data") if hasattr(tarfile, "data_filter") else tf.extractall(ex)
    p = os.path.join(ex, top)
    env = clean_env(LADYBUG_PYTHON=sys.executable)
    check(hello([os.path.join(p, "bin", "ladybug")], os.path.join(p, "share", "ladybug", "machines"),
                os.path.join(p, "bin", "hello"), env), "tarball: the unpacked ladybug runs hello")
    name, n = mcp_tools([os.path.join(p, "bin", "ladybug")], env)
    check(name == "ladybug" and n >= 20, f"tarball: its MCP server answers ({name}, {n} tools)")
    return out1, os.path.join(out1, whl)


def wheel_case(whl, wd):
    with zipfile.ZipFile(whl) as zf:
        rec_name = next(n for n in zf.namelist() if n.endswith(".dist-info/RECORD"))
        bad, n = [], 0
        for line in zf.read(rec_name).decode().splitlines():
            path, h, size = line.split(",")
            if path == rec_name:
                continue
            data = zf.read(path)
            n += 1
            digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            if digest != h or int(size) != len(data):
                bad.append(path)
        exe = zf.getinfo("ladybug/_prefix/bin/ladybug").external_attr >> 16
        check(not bad and n == len(zf.namelist()) - 1 and exe & 0o111,
              f"wheel: RECORD matches its {n} files, the bundled binary is executable" + (f" -- bad {bad[:5]}" if bad else ""))
    venv = os.path.join(wd, "venv")
    rc, _, e = run([sys.executable, "-m", "venv", venv], 300, clean_env())
    if rc != 0:
        print(f"skipped: no venv with pip here ({e.strip()[-200:]})")
        return "skip"
    py = os.path.join(venv, "bin", "python")
    rc, _, e = run([py, "-m", "pip", "install", "--quiet", "--no-index", whl], 600, clean_env())
    check(rc == 0, f"wheel: pip install --no-index into a fresh venv (exit {rc}) {e.strip()[-300:]}")
    if rc != 0:
        return None
    env = clean_env()
    rc, pkg, _ = run([py, "-c", "import os, ladybug; print(os.path.dirname(ladybug.__file__))"], 60, env)
    pkg = pkg.strip()
    check(rc == 0 and pkg.startswith(venv), f"wheel: the package imports from the venv ({pkg})")
    lb = [os.path.join(venv, "bin", "ladybug")]
    rc, v, _ = run(lb + ["version"], 60, env)
    check(rc == 0 and v.startswith("ladybug "), f"wheel: the console script runs the bundled binary: {v.strip()}")
    check(hello(lb, os.path.join(pkg, "_prefix", "share", "ladybug", "machines"),
                os.path.join(pkg, "_prefix", "bin", "hello"), env), "wheel: ... which runs hello")
    code = ("import os, ladybug, ladybug._capi as c; p = os.path.dirname(ladybug.__file__); "
            "m = ladybug.Machine(os.path.join(p, '_prefix/share/ladybug/machines/cortex-m-generic.json'), "
            "os.path.join(p, '_prefix/bin/hello')); m.run(max_insns=100000); "
            "print(bytes(m.console_output) == b'hello\\n' and 'hello', c.lib()._name)")
    rc, o, e = run([py, "-c", code], 120, env)
    check(rc == 0 and len(o.split()) == 2 and o.split()[0] == "hello" and o.split()[1].startswith(pkg),
          f"wheel: the bindings load the bundled library and run a machine: {o.strip() or e.strip()[-300:]}")
    name, n = mcp_tools(lb, env)
    check(name == "ladybug" and n >= 20, f"wheel: `ladybug mcp` answers with the venv's interpreter ({n} tools)")
    return True


def setup_case(packdir, wd):
    venv = os.path.join(wd, "venv-setup")
    rc, o, e = run(["bash", SETUP, "--from", packdir, "--venv", venv, "--mcp", "print"], 900, clean_env())
    cfg = next((l for l in o.splitlines() if l.startswith("{ \"mcpServers\"")), None)
    ok = rc == 0 and o.count("setup: ok") == 3 and cfg is not None
    if ok:
        c = json.loads(cfg)["mcpServers"]["ladybug"]
        ok = c["command"] == os.path.join(venv, "bin", "ladybug") and c["args"] == ["mcp"]
    check(ok, f"setup: tools/setup.sh --from the release directory: installed, 3 checks, the MCP config printed "
              f"(exit {rc}) {(e or '').strip()[-300:]}")
    rc, o, _ = run(["bash", SETUP, "--dry-run", "--mcp", "none", "--prefix", os.path.join(wd, "src-prefix")], 60,
                   clean_env())
    check(rc == 0 and "+ zig build -Doptimize=ReleaseFast" in o and not os.path.exists(os.path.join(wd, "src-prefix")),
          "setup: the checkout mode's dry run names the build and builds nothing")


def cross_case(wd):
    if not shutil.which("zig"):
        check(False, "cross: no zig on PATH")
        return
    cache = os.path.join(wd, "cross-cache")
    for triple, magic, what in (("aarch64-linux-gnu.2.28", b"\x7fELF", "ELF"), ("aarch64-macos.13.0", b"\xcf\xfa\xed\xfe", "Mach-O")):
        p = os.path.join(wd, f"cross-{triple}")
        t0 = time.time()
        rc, _, e = run(["zig", "build", f"-Dtarget={triple}", "-Dstrip=true", "-p", p, "--cache-dir", cache], 1500,
                       cwd=ROOT)
        exe = os.path.join(p, "bin", "ladybug")
        head = open(exe, "rb").read(20) if os.path.exists(exe) else b""
        arch_ok = head[:4] == magic and (what != "ELF" or int.from_bytes(head[18:20], "little") == 183)  # EM_AARCH64
        if what == "Mach-O":
            arch_ok = arch_ok and int.from_bytes(head[4:8], "little") == 0x0100000C  # CPU_TYPE_ARM64
        check(rc == 0 and arch_ok, f"cross: zig build for {triple}: an aarch64 {what} ({time.time() - t0:.0f} s)"
              + (f" {e.strip()[-400:]}" if rc else ""))
        shutil.rmtree(p, ignore_errors=True)
    shutil.rmtree(cache, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--no-cross", action="store_true")
    ap.add_argument("--keep", help="keep the packages and installs here")
    a = ap.parse_args()
    prefix = os.path.dirname(os.path.dirname(os.path.abspath(a.ladybug)))
    if not os.path.exists(os.path.join(prefix, "lib", "libladybug.so")):
        print(f"skipped: {prefix} is not an installed prefix with lib/libladybug.so")
        return 77
    wd = a.keep or tempfile.mkdtemp(prefix="package-check-")
    os.makedirs(wd, exist_ok=True)
    try:
        r = tarball_case(prefix, wd)
        if r:
            packdir, whl = r
            if wheel_case(whl, wd) == "skip":
                return 77
            setup_case(packdir, wd)
        if not a.no_cross:
            cross_case(wd)
    finally:
        if not a.keep:
            shutil.rmtree(wd, ignore_errors=True)
    print(f"package: {'all passed' if not failed else f'{failed} failed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
