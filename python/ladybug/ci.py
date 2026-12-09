"""`ladybug ci`: run a firmware project's ladybug checks and, for a pull
request, `ladybug bdiff` against the base build, then report the result as
Markdown (a GitHub step summary and a PR comment) and JSON (PLAN.md M31
RE-1, docs/ci.md).

    ladybug ci                                   # ./ladybug-ci.json, head only
    ladybug ci --config fw/ladybug-ci.json --base old/fw.elf
    ladybug ci --build --base-ref origin/main --comment --out ci-out

The checks file (`ladybug.ci-config/1`, docs/ci.md):

    { "machine": "board/machine.json", "image": "build/fw.elf",
      "build": "make -C fw",
      "checks": [
        { "name": "boot", "console_in": "test/in.txt", "max_insns": 50000000,
          "end_output": "ready>", "crash_output": ["PANIC"],
          "expect_console": "test/boot.txt" },
        { "name": "vs-qemu", "kind": "diff", "ref": "qemu-m:lm3s6965evb", "max_insns": 20000 } ],
      "bdiff": { "console_in": "test/in.txt", "max_insns": 2000000 } }

Paths in it are relative to the file. An `emu` check passes when the run
exits with `expect_exit` (default 0) and its console matches
`expect_console` (a file, exactly), holds every `contains` and none of
`not_contains`; a `diff` check when `ladybug diff --ref REF` finds no
divergence. With a base (`--base IMAGE`, or `--base-ref REF`: a git
worktree at REF, the config's `build` run there and its `image` taken from
it), bdiff runs the base build against this one on `bdiff`'s input, and
with `--base-checks` the checks run on the base too, so a check that
newly fails is called a regression.

Written to --out (default ladybug-ci-out): result.json (`ladybug.ci/1`),
summary.md, each tool's own JSON and stderr. The summary is appended to
$GITHUB_STEP_SUMMARY when that is set; --comment posts it on the pull
request ($GITHUB_EVENT_PATH's, or --pr N) through the REST API with
$GITHUB_TOKEN, editing ladybug's earlier comment there if it has one;
--dry-run writes the request to comment.json instead of sending it.

Exit status: 0 every check passed, 1 a check failed (or bdiff diverged and
the config's `bdiff.fail` is set), 2 a bad command line or checks file, 3
a build, a worktree or a tool could not run, or the comment could not be
posted.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

from .diff import DiffError, ladybug_binary

SCHEMA = "ladybug.ci/1"
CONFIG_SCHEMA = "ladybug.ci-config/1"
MARKER = "<!-- ladybug-ci -->"
DEFAULT_CONFIG = "ladybug-ci.json"
COMMENT_MAX = 65000

EMU_KEYS = {"name", "kind", "machine", "image", "console_in", "input", "max_insns", "end_output", "crash_output",
            "emu_args", "expect_exit", "expect_console", "contains", "not_contains", "timeout"}
DIFF_KEYS = {"name", "kind", "machine", "image", "ref", "max_insns", "emu_args", "oracle_args", "timeout"}
BDIFF_KEYS = {"console_in", "input", "max_insns", "emu_args", "align", "fail", "timeout"}
TOP_KEYS = {"schema", "machine", "image", "build", "checks", "bdiff", "name"}


class ConfigError(Exception):
    """The checks file or the command line is wrong (exit 2)."""


class RunError(Exception):
    """A build, a worktree or a tool could not run (exit 3)."""


# -- the checks file -----------------------------------------------------------


def _strs(v, what: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    raise ConfigError(f"{what}: a string or a list of strings")


def _args(v, what: str) -> list[str]:
    """emu_args: a list, or one string split as a shell would."""
    if isinstance(v, str):
        return shlex.split(v)
    return _strs(v, what)


def _int(v, what: str, default: int | None) -> int | None:
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ConfigError(f"{what}: a non-negative integer")
    return v


def load_config(path: str) -> dict:
    """Read and check the checks file; paths become absolute (relative to
    the file). Raises ConfigError."""
    try:
        with open(path) as f:
            raw = json.load(f)
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from None
    except ValueError as e:
        raise ConfigError(f"{path} is not JSON: {e}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: the top level is an object")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise ConfigError(f"{path}: unknown keys {sorted(unknown)} (known: {sorted(TOP_KEYS)})")
    if raw.get("schema", CONFIG_SCHEMA) != CONFIG_SCHEMA:
        raise ConfigError(f"{path}: schema {raw['schema']!r}, this ladybug reads {CONFIG_SCHEMA}")
    base = os.path.dirname(os.path.abspath(path))

    def p(v, what):
        if v is None:
            return None
        if not isinstance(v, str) or not v:
            raise ConfigError(f"{what}: a path")
        return os.path.normpath(os.path.join(base, v))

    cfg = {"path": os.path.abspath(path), "dir": base, "name": raw.get("name"),
           "machine": p(raw.get("machine"), "machine"), "image": p(raw.get("image"), "image"),
           "build": raw.get("build"), "checks": [], "bdiff": None}
    if cfg["build"] is not None and not isinstance(cfg["build"], str):
        raise ConfigError("build: a shell command (a string)")
    checks = raw.get("checks", [])
    if not isinstance(checks, list):
        raise ConfigError("checks: a list")
    names = set()
    for i, c in enumerate(checks):
        if not isinstance(c, dict):
            raise ConfigError(f"checks[{i}]: an object")
        kind = c.get("kind", "emu")
        if kind not in ("emu", "diff"):
            raise ConfigError(f"checks[{i}].kind: emu or diff, not {kind!r}")
        where = f"checks[{i}]"
        unknown = set(c) - (EMU_KEYS if kind == "emu" else DIFF_KEYS)
        if unknown:
            raise ConfigError(f"{where}: unknown keys {sorted(unknown)} for a {kind} check")
        name = c.get("name") or f"{kind}-{i + 1}"
        if not isinstance(name, str) or name in names:
            raise ConfigError(f"{where}.name: a string, unique ({name!r})")
        names.add(name)
        # A diff check's "machine": "preset" is the qemu: preset's own (no -M).
        preset = kind == "diff" and c.get("machine") == "preset"
        ck = {"name": name, "kind": kind, "preset": preset,
              "machine": None if preset else p(c.get("machine"), f"{where}.machine"),
              "image": p(c.get("image"), f"{where}.image"),
              "max_insns": _int(c.get("max_insns"), f"{where}.max_insns", None),
              "emu_args": _args(c.get("emu_args"), f"{where}.emu_args"),
              "timeout": _int(c.get("timeout"), f"{where}.timeout", 900)}
        if kind == "emu":
            ck.update(console_in=p(c.get("console_in"), f"{where}.console_in"),
                      input=p(c.get("input"), f"{where}.input"),
                      end_output=_strs(c.get("end_output"), f"{where}.end_output"),
                      crash_output=_strs(c.get("crash_output"), f"{where}.crash_output"),
                      expect_exit=_int(c.get("expect_exit"), f"{where}.expect_exit", 0),
                      expect_console=p(c.get("expect_console"), f"{where}.expect_console"),
                      contains=_strs(c.get("contains"), f"{where}.contains"),
                      not_contains=_strs(c.get("not_contains"), f"{where}.not_contains"))
            if ck["max_insns"] is None:
                ck["max_insns"] = 10_000_000
        else:
            if not isinstance(c.get("ref"), str) or not c["ref"]:
                raise ConfigError(f"{where}.ref: the reference, as `ladybug diff --ref` takes it")
            ref = c["ref"]
            # A recorded trace or hardware log is a file beside the config.
            for pre in ("trace:", "hw:"):
                if ref.startswith(pre):
                    ref = pre + p(ref[len(pre):], f"{where}.ref")
            ck.update(ref=ref, oracle_args=_args(c.get("oracle_args"), f"{where}.oracle_args"))
            if ck["max_insns"] is None:
                ck["max_insns"] = 100_000
        cfg["checks"].append(ck)
    bd = raw.get("bdiff")
    if bd is not None:
        if not isinstance(bd, dict):
            raise ConfigError("bdiff: an object")
        unknown = set(bd) - BDIFF_KEYS
        if unknown:
            raise ConfigError(f"bdiff: unknown keys {sorted(unknown)}")
        cfg["bdiff"] = {"console_in": p(bd.get("console_in"), "bdiff.console_in"),
                        "input": p(bd.get("input"), "bdiff.input"),
                        "max_insns": _int(bd.get("max_insns"), "bdiff.max_insns", 1_000_000),
                        "emu_args": _args(bd.get("emu_args"), "bdiff.emu_args"),
                        "align": bd.get("align", "auto"), "fail": bool(bd.get("fail", False)),
                        "timeout": _int(bd.get("timeout"), "bdiff.timeout", 900)}
    return cfg


# -- running -------------------------------------------------------------------


def _timeout_argv(secs: int) -> list[str]:
    # A guest that spins forever is ordinary: KILL, and QEMU children with it.
    return ["timeout", "-s", "KILL", str(secs)] if shutil.which("timeout") else []


def _run(argv: list[str], *, timeout: int, stdout_path: str | None = None, stderr_path: str,
         cwd: str | None = None) -> tuple[int, bytes]:
    """Run one tool: its stdout (returned, and kept at stdout_path) and
    stderr (to stderr_path: an `unmapped` line per access can be millions)."""
    with open(stderr_path, "wb") as err:
        try:
            r = subprocess.run(_timeout_argv(timeout) + argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=err, cwd=cwd, timeout=timeout + 60)
        except subprocess.TimeoutExpired:
            return 137, b""
        except OSError as e:
            raise RunError(f"cannot run {argv[0]}: {e.strerror}") from None
    if stdout_path:
        with open(stdout_path, "wb") as f:
            f.write(r.stdout)
    return r.returncode, r.stdout


def _tail(path: str, n: int = 1500) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _json(out: bytes) -> dict | None:
    try:
        obj = json.loads(out)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def _safe(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)


def run_emu_check(lb: str, ck: dict, machine: str, image: str, outdir: str, tag: str) -> dict:
    argv = [lb, "emu", "-M", machine, "--json", "--max-insns", str(ck["max_insns"])]
    if ck["console_in"]:
        argv += ["--console-in", ck["console_in"]]
    if ck["input"]:
        argv += ["--input", ck["input"]]
    for t in ck["end_output"]:
        argv += ["--end-output", t]
    for t in ck["crash_output"]:
        argv += ["--crash-output", t]
    argv += ck["emu_args"] + [image]
    stem = os.path.join(outdir, f"{tag}{_safe(ck['name'])}")
    t0 = time.monotonic()
    rc, out = _run(argv, timeout=ck["timeout"], stdout_path=stem + ".json", stderr_path=stem + ".err")
    secs = round(time.monotonic() - t0, 2)
    obj = _json(out) or {}
    console = obj.get("console", "")
    stop = obj.get("stop") or {}
    reasons = []
    if rc == 137:
        reasons.append(f"killed after {ck['timeout']} s")
    elif rc != ck["expect_exit"]:
        what = {1: "the guest faulted or printed a crash marker", 2: "a bad command line",
                3: "ladybug could not set up or run the machine", 4: "an unmodelled access"}.get(rc, "")
        reasons.append(f"exit {rc}, expected {ck['expect_exit']}" + (f" ({what})" if what else ""))
    if obj.get("error"):
        reasons.append(f"error: {obj['error']}")
    expected = None
    if ck["expect_console"]:
        try:
            with open(ck["expect_console"], "rb") as f:
                expected = f.read().decode("utf-8", "replace")
        except OSError as e:
            reasons.append(f"cannot read expect_console {ck['expect_console']}: {e.strerror}")
        if expected is not None and console != expected:
            n = next((i for i, (a, b) in enumerate(zip(console, expected)) if a != b),
                     min(len(console), len(expected)))
            reasons.append(f"console differs from {os.path.basename(ck['expect_console'])} at byte {n}: "
                           f"{console[n:n + 40]!r} against {expected[n:n + 40]!r}")
    for s in ck["contains"]:
        if s not in console:
            reasons.append(f"console lacks {s!r}")
    for s in ck["not_contains"]:
        if s in console:
            reasons.append(f"console has {s!r}")
    return {"name": ck["name"], "kind": "emu", "passed": not reasons, "reasons": reasons, "exit": rc,
            "seconds": secs, "retired": obj.get("retired"), "stop": stop.get("text") or stop.get("kind"),
            "stop_kind": stop.get("kind"), "console": console[-4000:], "console_bytes": len(console),
            "command": argv, "json": os.path.basename(stem + ".json"),
            "stderr_tail": _tail(stem + ".err") if reasons else ""}


def run_diff_check(lb: str, ck: dict, machine: str | None, image: str, outdir: str, tag: str) -> dict:
    argv = [lb, "diff", image, "--ref", ck["ref"], "--max-insns", str(ck["max_insns"])]
    if machine:
        argv += ["-M", machine]
    if ck["emu_args"]:
        argv += ["--emu-args", shlex.join(ck["emu_args"])]
    if ck["oracle_args"]:
        argv += ["--oracle-args", shlex.join(ck["oracle_args"])]
    stem = os.path.join(outdir, f"{tag}{_safe(ck['name'])}")
    t0 = time.monotonic()
    rc, out = _run(argv, timeout=ck["timeout"], stdout_path=stem + ".json", stderr_path=stem + ".err")
    secs = round(time.monotonic() - t0, 2)
    obj = _json(out) or {}
    reasons = []
    div = obj.get("divergence")
    if rc == 137:
        reasons.append(f"killed after {ck['timeout']} s")
    elif obj.get("error") or rc not in (0, 1):
        reasons.append(f"exit {rc}: {obj.get('error') or _tail(stem + '.err', 300).strip()}")
    elif div:
        reasons.append(f"diverges from {ck['ref']} at instruction {div.get('index')}, pc {div.get('pc')}"
                       + (f" ({div['symbol']})" if div.get("symbol") else "")
                       + f": {', '.join(div.get('differing') or [])} differ")
    elif rc != 0:
        reasons.append(f"exit {rc}")
    return {"name": ck["name"], "kind": "diff", "passed": not reasons, "reasons": reasons, "exit": rc,
            "seconds": secs, "ref": ck["ref"], "compared": obj.get("compared"), "ended": obj.get("ended"),
            "divergence": div, "command": argv, "json": os.path.basename(stem + ".json"),
            "stderr_tail": _tail(stem + ".err") if reasons else ""}


def run_checks(lb: str, cfg: dict, machine: str | None, image: str, outdir: str, tag: str = "") -> list[dict]:
    res = []
    for ck in cfg["checks"]:
        m = ck["machine"] or machine
        im = ck["image"] or image
        if ck["kind"] == "emu":
            if not m:
                raise ConfigError(f"check {ck['name']}: no machine file (the config's `machine`, or --machine)")
            res.append(run_emu_check(lb, ck, m, im, outdir, tag))
        else:
            res.append(run_diff_check(lb, ck, None if ck["preset"] else m, im, outdir, tag))
    return res


def run_bdiff(lb: str, bd: dict, machine: str, base: str, head: str, outdir: str) -> dict:
    argv = [lb, "bdiff", "-M", machine, base, head, "--max-insns", str(bd["max_insns"]), "--align", bd["align"]]
    if bd["console_in"]:
        argv += ["--console-in", bd["console_in"]]
    if bd["input"]:
        argv += ["--input", bd["input"]]
    if bd["emu_args"]:
        argv += ["--emu-args", shlex.join(bd["emu_args"])]
    t0 = time.monotonic()
    rc, out = _run(argv, timeout=bd["timeout"], stdout_path=os.path.join(outdir, "bdiff.json"),
                   stderr_path=os.path.join(outdir, "bdiff.err"))
    obj = _json(out) or {"schema": "ladybug.bdiff/1", "exit_code": rc,
                         "error": _tail(os.path.join(outdir, "bdiff.err"), 500).strip() or f"exit {rc}"}
    return {"exit": rc, "seconds": round(time.monotonic() - t0, 2), "command": argv, "result": obj}


def _sh(cmd: str, cwd: str, log: str, timeout: int = 3600) -> None:
    with open(log, "ab") as f:
        f.write(f"$ (cd {cwd} && {cmd})\n".encode())
        f.flush()
        try:
            r = subprocess.run(["sh", "-c", cmd], cwd=cwd, stdin=subprocess.DEVNULL, stdout=f, stderr=f,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RunError(f"`{cmd}` in {cwd}: still running after {timeout} s") from None
    if r.returncode != 0:
        raise RunError(f"`{cmd}` in {cwd} failed (exit {r.returncode}); its output: {log}\n{_tail(log, 800)}")


def _git(args: list[str], cwd: str) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RunError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def base_worktree(cfg: dict, ref: str, outdir: str, build: bool) -> tuple[str, str, str]:
    """A git worktree at REF, built: (its directory, the base image, the
    commit). The image is the config's, at the same place in the tree."""
    if not cfg["image"]:
        raise ConfigError("--base-ref needs the config's `image` (where the build leaves it)")
    top = _git(["rev-parse", "--show-toplevel"], cfg["dir"])
    sha = _git(["rev-parse", "--verify", f"{ref}^{{commit}}"], top)
    wt = os.path.join(outdir, "base")
    if os.path.exists(wt):
        _git(["worktree", "remove", "--force", wt], top)
    _git(["worktree", "add", "--detach", wt, sha], top)
    rel_dir = os.path.relpath(cfg["dir"], top)
    image = os.path.join(wt, os.path.relpath(cfg["image"], top))
    if build and cfg["build"]:
        _sh(cfg["build"], os.path.normpath(os.path.join(wt, rel_dir)), os.path.join(outdir, "build-base.log"))
    if not os.path.exists(image):
        raise RunError(f"the base build left no {os.path.relpath(image, wt)} at {sha[:12]}")
    return wt, image, sha


# -- the summary ---------------------------------------------------------------


def _code(s) -> str:
    s = str(s).replace("`", "'")
    return f"`{s}`" if s else ""


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _fence(text: str, lang: str = "") -> str:
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}{lang}\n{text.rstrip(chr(10))}\n{ticks}"


def _where(s: dict | None) -> str:
    if not s:
        return "?"
    return f"{s.get('symbol') or s.get('function') or '?'} ({s.get('pc', '?')})"


def _bdiff_divergence(d: dict) -> str:
    k = d.get("kind")
    if k == "call":
        return (f"in `{d.get('in')}`, base goes to `{(d.get('a') or {}).get('function')}`, "
                f"this build to `{(d.get('b') or {}).get('function')}` "
                f"(from {_where((d.get('from') or {}).get('a'))} / {_where((d.get('from') or {}).get('b'))})")
    if k == "path":
        br = (d.get("branch") or {}).get("a")
        s = f"inside `{d.get('in')}` the paths part after {_where(br)}" if br else f"inside `{d.get('in')}`"
        then = d.get("then") or {}
        if then.get("a") or then.get("b"):
            s += (f"; then base calls `{(then.get('a') or {}).get('function', '-')}`, "
                  f"this build `{(then.get('b') or {}).get('function', '-')}`")
        return s
    if k == "ended":
        return f"one run ended ({d.get('ended')}) while the other went on"
    return f"{k} in `{d.get('in')}`"


def bdiff_markdown(bd: dict, base_label: str) -> list[str]:
    obj = bd["result"]
    L = [f"### Behaviour against the base ({base_label})", ""]
    if obj.get("error"):
        L += [f"bdiff could not compare them: {_code(obj['error'][-400:])}", ""]
        return L
    a, b = obj.get("a") or {}, obj.get("b") or {}
    cf, dev, out = obj.get("control_flow") or {}, obj.get("device") or {}, obj.get("output") or {}
    if not obj.get("diverged"):
        L += [f"Same behaviour on this input: {b.get('insns')} instructions, {dev.get('accesses_b')} device "
              f"accesses, {out.get('bytes_b')} bytes of output, the same control flow by function.", ""]
        return L
    L += ["| | base | this build |", "|---|---|---|",
          f"| instructions | {a.get('insns')} | {b.get('insns')} |",
          f"| stop | {_cell(a.get('stop'))} | {_cell(b.get('stop'))} |",
          f"| device accesses | {dev.get('accesses_a')} | {dev.get('accesses_b')} |",
          f"| output bytes | {out.get('bytes_a')} | {out.get('bytes_b')} |",
          f"| functions run | {cf.get('executed_a')} | {cf.get('executed_b')} |", ""]
    divs = cf.get("divergences") or []
    if divs:
        L.append(f"**Control flow** parts {len(divs)} time{'s' if len(divs) != 1 else ''}:")
        L += [f"{i + 1}. {_bdiff_divergence(d)}" for i, d in enumerate(divs[:8])]
        if len(divs) > 8:
            L.append(f"{len(divs) - 8} more in bdiff.json")
        L.append("")
    if cf.get("only_a") or cf.get("only_b"):
        L += [f"Functions only the base ran: {', '.join(map(_code, cf.get('only_a') or [])) or '-'}; "
              f"only this build: {', '.join(map(_code, cf.get('only_b') or [])) or '-'}", ""]
    if cf.get("code_changed"):
        L += [f"Code changed in: {', '.join(map(_code, cf['code_changed'][:20]))}", ""]
    if not dev.get("same", True):
        # By register: a console's bytes are one row, not one per character.
        L += ["**Device accesses** only one build made:", "",
              "| build | function | access | address | values | count |", "|---|---|---|---|---|---|"]
        more = 0
        for side, rows in (("base", dev.get("only_a") or []), ("this", dev.get("only_b") or [])):
            regs: dict = {}
            for r in rows:
                k = (r.get("function"), r.get("access"), r.get("address"))
                g = regs.setdefault(k, {"values": [], "count": 0})
                g["values"].append(r.get("value"))
                g["count"] += r.get("count") or 1
            for i, ((fn, acc, addr), g) in enumerate(regs.items()):
                if i >= 8:
                    more += 1
                    continue
                vals = ", ".join(g["values"][:4]) + (f" (+{len(g['values']) - 4})" if len(g["values"]) > 4 else "")
                L.append(f"| {side} | {_code(fn)} | {acc} | {addr} | {vals} | {g['count']} |")
        if more or dev.get("omitted"):
            L.append(f"\n{more + (dev.get('omitted') or 0)} more in bdiff.json")
        L.append("")
    if not out.get("same", True):
        L += [f"**Output** parts at byte {out.get('first')}:", "", _fence("\n".join(out.get("diff") or []), "diff"), ""]
    return L


def shorten(md: str, res: dict) -> str:
    """Paths in the summary as the repository names them: the runner's
    checkout directory and --out mean nothing to a reader."""
    for d, to in ((res.get("out"), "OUT/"), (res.get("root"), "")):
        if d:
            md = md.replace(d.rstrip("/") + "/", to)
    return md


def markdown(res: dict) -> str:
    checks = res["checks"]
    passed = sum(c["passed"] for c in checks)
    title = res.get("name") or os.path.basename(res.get("image") or "") or "firmware"
    verdict = "passed" if res["passed"] else "failed"
    L = [MARKER, f"## ladybug: {title} {verdict}", ""]
    head = f"{passed} of {len(checks)} check{'s' if len(checks) != 1 else ''} passed"
    if res.get("head_sha"):
        head += f" on {res['head_sha'][:12]}"
    bd = res.get("bdiff")
    if bd:
        div = (bd["result"] or {}).get("diverged")
        head += ("; behaviour " + ("differs from" if div else "the same as") + f" the base"
                 if not (bd["result"] or {}).get("error") else "; bdiff could not compare")
    L += [head + ".", ""]
    if checks:
        base_cols = res.get("base_checks") is not None
        L.append("| | check | result | instructions | seconds |" + (" base |" if base_cols else ""))
        L.append("|---|---|---|---|---|" + ("---|" if base_cols else ""))
        basemap = {c["name"]: c for c in res.get("base_checks") or []}
        for c in checks:
            mark = "pass" if c["passed"] else "**FAIL**"
            if c["kind"] == "emu":
                what = "; ".join(c["reasons"]) if c["reasons"] else f"stop: {c.get('stop')}"
                n = c.get("retired")
            else:
                what = "; ".join(c["reasons"]) if c["reasons"] else f"same as {c['ref']} for {c.get('compared')} instructions"
                n = c.get("compared")
            row = f"| {mark} | {_code(c['name'])} | {_cell(what)} | {n if n is not None else '-'} | {c['seconds']} |"
            if base_cols:
                bc = basemap.get(c["name"])
                row += (" - |" if bc is None else (" pass |" if bc["passed"] else " fail |"))
                if bc is not None and bc["passed"] and not c["passed"]:
                    row = row.replace("**FAIL**", "**FAIL** (regression)", 1)
            L.append(row)
        L.append("")
        for c in checks:
            if c["passed"]:
                continue
            L += [f"<details><summary>{_cell(c['name'])}: what it printed</summary>", ""]
            L += [f"Command: {_code(shlex.join(['ladybug'] + c['command'][1:]))}", ""]
            if c["kind"] == "emu":
                L += ["Console (last 2000 bytes):", "", _fence(c.get("console", "")[-2000:] or "(nothing)"), ""]
            elif c.get("divergence"):
                d = c["divergence"]
                L += ["ladybug / reference:", "",
                      _fence(f"{(d.get('ladybug') or {}).get('line', '')}\n{(d.get('reference') or {}).get('line', '')}"),
                      ""]
            if c.get("stderr_tail"):
                L += ["stderr (end):", "", _fence(c["stderr_tail"][-1200:]), ""]
            L += ["</details>", ""]
    if bd:
        L += bdiff_markdown(bd, res.get("base_label") or "base")
    if res.get("error"):
        L += [f"**Error:** {_code(res['error'])}", ""]
    L.append(f"<sub>ladybug ci, {res.get('seconds')} s; result.json is `{SCHEMA}`</sub>")
    return "\n".join(L) + "\n"


# -- posting -------------------------------------------------------------------


def pr_number(given: int | None) -> int | None:
    if given:
        return given
    ev = os.environ.get("GITHUB_EVENT_PATH")
    if not ev:
        return None
    try:
        with open(ev) as f:
            e = json.load(f)
    except (OSError, ValueError):
        return None
    pr = e.get("pull_request") or {}
    if pr.get("number"):
        return int(pr["number"])
    issue = e.get("issue") or {}
    return int(issue["number"]) if issue.get("pull_request") and issue.get("number") else None


def _api(method: str, url: str, token: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ladybug-ci",
        **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read()
    return json.loads(text) if text else None


def _token_user(base: str, token: str) -> str | None:
    """The login the token acts as, or None when the API will not say (an
    Actions GITHUB_TOKEN is refused GET /user)."""
    try:
        return (_api("GET", f"{base}/user", token) or {}).get("login")
    except (urllib.error.URLError, OSError, ValueError, AttributeError):
        return None


def _ours(c: dict, me: str | None) -> bool:
    """A comment ladybug wrote before: the marker, and written by the
    token's user -- or, when that is not known, by a bot (the Actions
    token's github-actions[bot]). Anyone can paste the marker (PLAN.md M32
    BUG-7)."""
    if MARKER not in (c.get("body") or ""):
        return False
    user = c.get("user") or {}
    return user.get("login") == me if me else user.get("type") == "Bot"


def post_comment(body: str, *, repo: str, pr: int, token: str, api: str, dry_run: bool, outdir: str) -> dict:
    """Create ladybug's comment on the PR, or edit the one it left before
    (found by MARKER and its author, `_ours`, among the first 100 comments
    ... and on, page by page)."""
    # GitHub refuses a comment over 65536 characters.
    if len(body) > COMMENT_MAX:
        body = body[:COMMENT_MAX - 200] + "\n\n(cut: the whole summary is summary.md in the job's output)\n"
    base = api.rstrip("/")
    listing =f"{base}/repos/{repo}/issues/{pr}/comments"
    if dry_run:
        plan = {"dry_run": True, "find": f"GET {listing}?per_page=100 (a comment holding {MARKER!r} by the token's user, or by a bot)",
                "then": [{"method": "PATCH", "url": f"{base}/repos/{repo}/issues/comments/ID"},
                         {"method": "POST", "url": listing}], "body": body}
        with open(os.path.join(outdir, "comment.json"), "w") as f:
            json.dump(plan, f, indent=1)
        return {"posted": False, "dry_run": True, "url": listing}
    me = _token_user(base, token)
    existing = None
    page = 1
    while existing is None:
        rows = _api("GET", f"{listing}?per_page=100&page={page}", token) or []
        existing = next((c for c in rows if _ours(c, me)), None)
        if len(rows) < 100:
            break
        page += 1
    if existing:
        r = _api("PATCH", f"{base}/repos/{repo}/issues/comments/{existing['id']}", token, {"body": body})
        return {"posted": True, "action": "edited", "id": existing["id"], "url": (r or {}).get("html_url")}
    r = _api("POST", listing, token, {"body": body})
    return {"posted": True, "action": "created", "id": (r or {}).get("id"), "url": (r or {}).get("html_url")}


# -- the command ---------------------------------------------------------------


def ci(args) -> tuple[int, dict]:
    t0 = time.monotonic()
    outdir = os.path.abspath(args.out)
    os.makedirs(outdir, exist_ok=True)
    cfg = load_config(args.config)
    lb = ladybug_binary(args.ladybug)
    machine = os.path.abspath(args.machine) if args.machine else cfg["machine"]
    image = os.path.abspath(args.image) if args.image else cfg["image"]
    if not image:
        raise ConfigError("no image: the config's `image`, or --image")
    if args.base and args.base_ref:
        raise ConfigError("--base or --base-ref, not both")
    if args.base:
        args.base = os.path.abspath(args.base)
    if args.ladybug:
        lb = os.path.abspath(lb)
    res = {"schema": SCHEMA, "exit_code": 0, "error": None, "passed": True, "name": cfg["name"],
           "config": cfg["path"], "root": cfg["dir"], "out": outdir, "machine": machine, "image": image, "ladybug": lb,
           "head_sha": None, "base": None, "base_label": None, "base_sha": None,
           "checks": [], "base_checks": None, "bdiff": None, "comment": None, "seconds": None}
    try:
        res["head_sha"] = os.environ.get("GITHUB_SHA") or _git(["rev-parse", "HEAD"], cfg["dir"])
    except (RunError, OSError):
        pass
    # The tools run in the config's directory: relative paths in emu_args
    # and oracle_args mean what they say in the file.
    os.chdir(cfg["dir"])
    try:
        work(args, cfg, lb, machine, image, outdir, res)
    except (RunError, DiffError) as e:
        # Still a summary and a comment: a PR whose build broke hears so.
        res.update(error=str(e), passed=False, exit_code=3)
    return finish(args, res, t0, outdir)


def work(args, cfg: dict, lb: str, machine: str | None, image: str, outdir: str, res: dict) -> None:
    if args.build and cfg["build"]:
        _sh(cfg["build"], cfg["dir"], os.path.join(outdir, "build.log"))
    if not os.path.exists(image):
        raise RunError(f"no image at {image}" + ("" if args.build else " (build it first, or pass --build)"))

    base, wt = None, None
    try:
        if args.base_ref:
            wt, base, sha = base_worktree(cfg, args.base_ref, outdir, build=True)
            res.update(base_sha=sha, base_label=f"{args.base_ref} at {sha[:12]}")
        elif args.base:
            base = os.path.abspath(args.base)
            if not os.path.exists(base):
                raise RunError(f"no base image at {base}")
            res["base_label"] = os.path.basename(base)
        res["base"] = base

        res["checks"] = run_checks(lb, cfg, machine, image, outdir)
        if base and args.base_checks:
            res["base_checks"] = run_checks(lb, cfg, machine, base, outdir, tag="base-")
        if base and not args.no_bdiff:
            if not machine:
                raise ConfigError("bdiff needs a machine file (the config's `machine`, or --machine)")
            bd = cfg["bdiff"] or load_config_defaults()
            res["bdiff"] = run_bdiff(lb, bd, machine, base, image, outdir)
    finally:
        if wt and not args.keep_base:
            try:
                _git(["worktree", "remove", "--force", wt], cfg["dir"])
            except RunError:
                pass

    failed = [c["name"] for c in res["checks"] if not c["passed"]]
    bd = res["bdiff"]
    bd_err = bd and (bd["result"] or {}).get("error")
    bd_fail = bd and (bd["result"] or {}).get("diverged") and (cfg["bdiff"] or {}).get("fail")
    res["passed"] = not failed and not bd_fail and not bd_err
    res["exit_code"] = 3 if bd_err else (1 if failed or bd_fail else 0)
    if bd_err:
        res["error"] = f"bdiff: {bd_err}"


def load_config_defaults() -> dict:
    return {"console_in": None, "input": None, "max_insns": 1_000_000, "emu_args": [], "align": "auto",
            "fail": False, "timeout": 900}


def comment(args, md: str, res: dict, outdir: str) -> None:
    """--comment: the summary on the pull request, the outcome in
    res["comment"]. A write the API refuses (403: a pull request from a
    fork runs with a read-only token) is a warning and a note in the step
    summary, and leaves the exit code alone; anything else that stops the
    comment is exit 3."""
    pr = pr_number(args.pr)
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    if not pr or not repo:
        res["comment"] = {"posted": False, "why": "not a pull request (no --pr, no pull_request event)"
                          if not pr else "no repository (--repo or $GITHUB_REPOSITORY)"}
        return
    if not token and not args.dry_run:
        res["comment"] = {"posted": False, "why": "no $GITHUB_TOKEN"}
        res["exit_code"] = max(res["exit_code"], 3)
        return
    try:
        res["comment"] = post_comment(md, repo=repo, pr=pr, token=token or "", api=api,
                                      dry_run=args.dry_run, outdir=outdir)
    except urllib.error.HTTPError as e:
        if e.code != 403:
            res["comment"] = {"posted": False, "why": f"HTTP {e.code}: {e.reason}"}
            res["exit_code"] = max(res["exit_code"], 3)
            return
        why = (f"the token may not comment on pull request #{pr} (HTTP 403: {e.reason}); a pull request "
               "from a fork runs with a read-only token")
        res["comment"] = {"posted": False, "refused": 403, "why": why}
        print(f"ladybug ci: warning: {why}. The summary is in the job's step summary and summary.md.",
              file=sys.stderr)
        step = os.environ.get("GITHUB_STEP_SUMMARY")
        if step and not args.no_step_summary:
            with open(step, "a") as f:
                f.write(f"\n> The pull request comment could not be posted: {why}.\n")
    except (urllib.error.URLError, OSError, ValueError) as e:
        res["comment"] = {"posted": False, "why": f"{type(e).__name__}: {e}"}
        res["exit_code"] = max(res["exit_code"], 3)


def finish(args, res: dict, t0: float, outdir: str) -> tuple[int, dict]:
    res["seconds"] = round(time.monotonic() - t0, 1)
    md = shorten(markdown(res), res)
    with open(os.path.join(outdir, "summary.md"), "w") as f:
        f.write(md)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step and not args.no_step_summary:
        with open(step, "a") as f:
            f.write(md)
    if args.comment:
        comment(args, md, res, outdir)
    with open(os.path.join(outdir, "result.json"), "w") as f:
        json.dump(res, f, indent=1)
    gout = os.environ.get("GITHUB_OUTPUT")
    if gout and not args.no_step_summary:
        div = bool(res["bdiff"] and (res["bdiff"]["result"] or {}).get("diverged"))
        with open(gout, "a") as f:
            f.write(f"result={os.path.join(outdir, 'result.json')}\nsummary={os.path.join(outdir, 'summary.md')}\n"
                    f"passed={'true' if res['passed'] else 'false'}\ndiverged={'true' if div else 'false'}\n")
    return res["exit_code"], res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug ci", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="docs/ci.md has the checks file and the GitHub Action")
    ap.add_argument("--config", "-c", default=DEFAULT_CONFIG, help=f"the checks file (default {DEFAULT_CONFIG})")
    ap.add_argument("--image", help="this build's image (default: the config's)")
    ap.add_argument("-M", "--machine", help="the machine file (default: the config's)")
    ap.add_argument("--build", action="store_true", help="run the config's `build` first")
    ap.add_argument("--base", help="the base build's image: bdiff it against this one")
    ap.add_argument("--base-ref", help="a git ref: check it out in a worktree, build it, bdiff against it")
    ap.add_argument("--base-checks", action="store_true", help="run the checks on the base too (regressions)")
    ap.add_argument("--no-bdiff", action="store_true", help="with a base, skip bdiff (only --base-checks)")
    ap.add_argument("--keep-base", action="store_true", help="leave --base-ref's worktree in --out")
    ap.add_argument("--out", default="ladybug-ci-out", help="where result.json, summary.md and logs go")
    ap.add_argument("--comment", action="store_true", help="post the summary on the pull request")
    ap.add_argument("--pr", type=int, help="the pull request (default: $GITHUB_EVENT_PATH's)")
    ap.add_argument("--repo", help="OWNER/NAME (default: $GITHUB_REPOSITORY)")
    ap.add_argument("--dry-run", action="store_true", help="write the comment request to comment.json, send nothing")
    ap.add_argument("--no-step-summary", action="store_true", help="leave $GITHUB_STEP_SUMMARY/$GITHUB_OUTPUT alone")
    ap.add_argument("--ladybug", help="the ladybug binary (default: $LADYBUG_BIN)")
    ap.add_argument("--json", action="store_true", help="print result.json to stdout instead of the summary")
    args = ap.parse_args(argv)
    try:
        code, res = ci(args)
    except ConfigError as e:
        print(f"ladybug ci: {e}", file=sys.stderr)
        return 2
    except (RunError, DiffError) as e:
        print(f"ladybug ci: {e}", file=sys.stderr)
        if args.json:
            print(json.dumps({"schema": SCHEMA, "exit_code": 3, "error": str(e), "passed": False}))
        return 3
    if args.json:
        print(json.dumps(res, indent=1))
    else:
        print(shorten(markdown(res), res), end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
