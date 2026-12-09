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


class FakeApi:
    """GitHub's REST API as `_api` sees it: GET /user refused as it is for
    an Actions token, comments listed, writes refused when read-only (a
    pull request from a fork)."""

    def __init__(self, comments, *, read_only=False, me=None):
        self.comments, self.read_only, self.me, self.calls = comments, read_only, me, []

    def __call__(self, method, url, token, body=None):
        import io
        import urllib.error

        self.calls.append((method, url))
        refuse = urllib.error.HTTPError(url, 403, "Resource not accessible by integration", {}, io.BytesIO(b"{}"))
        if url.endswith("/user"):
            if self.me:
                return {"login": self.me}
            raise refuse
        if method == "GET":
            return self.comments
        if self.read_only:
            raise refuse
        return {"id": 999, "html_url": "https://example.invalid/c"}


BOT = {"login": "github-actions[bot]", "type": "Bot"}
HUMAN = {"login": "someone", "type": "User"}


def test_comment_edits_only_its_own(tmp_path, monkeypatch):
    """PLAN.md M32 BUG-7: the comment edited is one ladybug's token wrote --
    the token's user when the API says who that is, else a Bot -- not any
    holding the marker (a person quoting it)."""
    rows = [{"id": 1, "body": f"quoting {CI.MARKER}", "user": HUMAN},
            {"id": 2, "body": f"{CI.MARKER}\nold", "user": BOT}]
    fake = FakeApi(rows)
    monkeypatch.setattr(CI, "_api", fake)
    r = CI.post_comment("new", repo="o/r", pr=3, token="t", api="https://api.example", dry_run=False,
                        outdir=str(tmp_path))
    assert r["action"] == "edited" and r["id"] == 2
    fake = FakeApi(rows[:1])
    monkeypatch.setattr(CI, "_api", fake)
    r = CI.post_comment("new", repo="o/r", pr=3, token="t", api="https://api.example", dry_run=False,
                        outdir=str(tmp_path))
    assert r["action"] == "created" and ("PATCH", "https://api.example/repos/o/r/issues/comments/1") not in fake.calls
    # A personal token: its own user's comment, not another bot's.
    rows = [{"id": 3, "body": CI.MARKER, "user": BOT}, {"id": 4, "body": CI.MARKER, "user": {"login": "me"}}]
    monkeypatch.setattr(CI, "_api", FakeApi(rows, me="me"))
    r = CI.post_comment("new", repo="o/r", pr=3, token="t", api="https://api.example", dry_run=False,
                        outdir=str(tmp_path))
    assert r["id"] == 4


def test_a_refused_comment_does_not_fail_a_passing_run(tmp_path, monkeypatch, capsys):
    """PLAN.md M32 BUG-7: a pull request from a fork has a read-only token;
    the refused POST (403) is a warning and a note in the step summary, not
    exit 3. Another failure (a network error) still is."""
    import argparse
    import urllib.error

    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 3}}))
    step = tmp_path / "step.md"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(step))
    monkeypatch.setenv("GITHUB_API_URL", "https://api.example")
    args = argparse.Namespace(comment=True, pr=None, repo=None, dry_run=False, no_step_summary=False)
    monkeypatch.setattr(CI, "_api", FakeApi([], read_only=True))
    res = {"exit_code": 0}
    CI.comment(args, "## the summary\n", res, str(tmp_path))
    assert res["exit_code"] == 0 and res["comment"]["posted"] is False and res["comment"]["refused"] == 403
    assert "fork" in capsys.readouterr().err
    assert "could not be posted" in step.read_text()

    def down(*a, **k):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(CI, "_api", down)
    res = {"exit_code": 0}
    CI.comment(args, "## the summary\n", res, str(tmp_path))
    assert res["exit_code"] == 3 and res["comment"]["posted"] is False
