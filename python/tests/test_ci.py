"""`ladybug ci`'s checks file, verdicts and Markdown (python/ladybug/ci.py,
PLAN.md M31 RE-1) on made-up results. The real runs -- builds, bdiff, the
comment posted -- are tests/firmware/ci_check.py's."""

import json
import os

import pytest

from ladybug import ci as CI


def write(tmp_path, obj, name="ladybug-ci.json"):
    p = tmp_path / name
    p.write_text(json.dumps(obj))
    return str(p)


def test_config_paths_defaults_and_kinds(tmp_path):
    cfg = CI.load_config(write(tmp_path, {
        "machine": "board/m.json", "image": "build/fw.elf", "build": "make",
        "checks": [{"name": "boot", "console_in": "t/in.txt", "end_output": "ready", "emu_args": "--plugin x.lua"},
                   {"kind": "diff", "ref": "trace:t/good.lbt"},
                   {"kind": "diff", "ref": "qemu:riscv", "machine": "preset", "image": "/abs/t.elf"}],
        "bdiff": {"console_in": "t/in.txt", "fail": True}}))
    d = str(tmp_path)
    assert cfg["machine"] == os.path.join(d, "board", "m.json") and cfg["image"] == os.path.join(d, "build", "fw.elf")
    boot, tr, q = cfg["checks"]
    assert boot["kind"] == "emu" and boot["end_output"] == ["ready"] and boot["emu_args"] == ["--plugin", "x.lua"]
    assert boot["max_insns"] == 10_000_000 and boot["expect_exit"] == 0
    assert tr["name"] == "diff-2" and tr["ref"] == "trace:" + os.path.join(d, "t", "good.lbt") and tr["max_insns"] == 100_000
    assert q["preset"] and q["machine"] is None and q["image"] == "/abs/t.elf" and q["ref"] == "qemu:riscv"
    assert cfg["bdiff"]["fail"] is True and cfg["bdiff"]["max_insns"] == 1_000_000


@pytest.mark.parametrize("obj,msg", [
    ({"checks": [{"kind": "fuzz"}]}, "emu or diff"),
    ({"checks": [{"kind": "diff"}]}, ".ref"),
    ({"checks": [{"name": "a"}, {"name": "a"}]}, "unique"),
    ({"checks": [{"max_insns": -1}]}, "non-negative"),
    ({"checks": [{"expect_console": 3}]}, "a path"),
    ({"checks": [{"kind": "diff", "ref": "qemu:riscv", "end_output": "x"}]}, "unknown keys"),
    ({"bogus": 1}, "unknown keys"),
    ({"schema": "ladybug.ci-config/9"}, "schema"),
    ({"bdiff": {"fial": True}}, "unknown keys"),
])
def test_config_errors(tmp_path, obj, msg):
    with pytest.raises(CI.ConfigError, match=msg.replace(".", r"\.")):
        CI.load_config(write(tmp_path, obj))


def result(checks, bdiff=None, base_checks=None, **kw):
    r = {"schema": CI.SCHEMA, "name": "fw", "image": "/r/build/fw.elf", "passed": all(c["passed"] for c in checks),
         "checks": checks, "base_checks": base_checks, "bdiff": bdiff, "head_sha": "0123456789abcdef",
         "base_label": "main at 89abcdef0123", "seconds": 1.5, "root": "/r", "out": "/r/out", "error": None}
    r.update(kw)
    return r


def emu(name, passed, reasons=(), console=""):
    return {"name": name, "kind": "emu", "passed": passed, "reasons": list(reasons), "retired": 100,
            "seconds": 0.5, "stop": "halt", "console": console, "command": ["/x/ladybug", "emu", "/r/build/fw.elf"],
            "stderr_tail": ""}


def test_markdown_verdicts_regression_and_paths():
    res = result([emu("boot", True), emu("echo", False, ["console lacks 'x|y'"], console="hi\n```\n")],
                 base_checks=[emu("boot", True), emu("echo", True)])
    md = CI.shorten(CI.markdown(res), res)
    assert md.startswith(CI.MARKER) and "## ladybug: fw failed" in md and "1 of 2 checks passed on 0123456789ab" in md
    assert "| **FAIL** (regression) | `echo` | console lacks 'x\\|y' |" in md     # a | in a cell is escaped
    assert "````\nhi\n```\n````" in md                                          # a fence longer than the console's
    assert "`ladybug emu build/fw.elf`" in md and "/r/" not in md


def test_markdown_bdiff_groups_device_rows():
    bd = {"result": {"diverged": True, "a": {"insns": 10}, "b": {"insns": 12},
                     "control_flow": {"divergences": [{"kind": "call", "in": "f", "a": {"function": "g"},
                                                       "b": {"function": "h"}, "from": {}}],
                                      "only_b": ["h"]},
                     "device": {"same": False, "only_a": [], "only_b": [
                         {"function": "putc", "access": "write", "address": "0x40000000", "value": f"0x{c:08x}",
                          "count": 1} for c in b"hello"]},
                     "output": {"same": False, "first": 3, "diff": ["--- a", "+++ b", "-x", "+y"]}}}
    md = CI.markdown(result([], bdiff=bd))
    assert "in `f`, base goes to `g`, this build to `h`" in md and "only this build: `h`" in md
    assert md.count("| this | `putc` |") == 1 and "(+1) | 5 |" in md
    assert "```diff\n--- a\n+++ b\n-x\n+y\n```" in md


def test_pr_number_from_event(tmp_path, monkeypatch):
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 12}}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
    assert CI.pr_number(None) == 12 and CI.pr_number(5) == 5
    ev.write_text(json.dumps({"ref": "refs/heads/main"}))
    assert CI.pr_number(None) is None


def test_comment_dry_run_and_size_cap(tmp_path):
    r = CI.post_comment("x" * 70000, repo="o/r", pr=3, token="", api="https://api.example/", dry_run=True,
                        outdir=str(tmp_path))
    plan = json.loads((tmp_path / "comment.json").read_text())
    assert r == {"posted": False, "dry_run": True, "url": "https://api.example/repos/o/r/issues/3/comments"}
    assert len(plan["body"]) <= CI.COMMENT_MAX and plan["body"].endswith("job's output)\n")
