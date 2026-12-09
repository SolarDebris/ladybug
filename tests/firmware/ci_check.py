#!/usr/bin/env python3
"""`ladybug ci`, the GitHub Action's command (PLAN.md M31 RE-1, docs/ci.md),
on a throwaway firmware repository.

  ci_check.py --ladybug L [--keep DIR]

The repository is tests/firmware/bdiff/app.c with a `build` (Zig's clang)
and two commits: the base builds version 1, the head version 2 (the range
check fixed, a function added first so every function moves). Its
ladybug-ci.json has four checks: the clean input's console (both pass),
the bug's input expecting version 1's "OK" (the head fails it: a
regression), a diff against a trace recorded from version 1 (the head
diverges) and a diff of the RISC-V suite's t_hello against QEMU (passes).

  pr      --build --base-ref HEAD~1 --base-checks --comment --dry-run: exit
          1; the verdicts, the regression, bdiff's divergence in cmd_set
          (pwm_write against log_reject), the CTRL write only the base
          makes and the output diff, in result.json and summary.md; the
          step summary and GITHUB_OUTPUT written; comment.json the request
  post    against a local HTTP server standing in for the GitHub REST API:
          the comment created with the token, then edited (one comment) on
          the second run -- which goes through tools/action/action.yml's
          own shell steps (with fail-on-check false: the step passes); a
          person's comment quoting the marker is left alone
  fork    the same server refusing writes (403), as for a pull request
          from a fork: every check passes, exit 0, a warning, the step
          summary saying why
  same    the base build as both: every check passes, bdiff the same, exit 0
  errors  a bad checks file (exit 2); a base ref that does not exist (exit
          3, and still a summary saying why)

Exit 0 all passed, 1 a check failed, 2 skipped (no zig, git or QEMU's
riscv32, or the RISC-V suite not built).
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
APP = os.path.join(HERE, "bdiff", "app.c")
MACHINE = os.path.join(HERE, "bdiff", "machine.json")
LINK = os.path.join(ROOT, "examples", "cortex-m", "link.ld")
T_HELLO = os.path.join(HERE, "riscv", "build", "t_hello.elf")
ACTION = os.path.join(ROOT, "tools", "action", "action.yml")

failed = 0


def check(ok: bool, what: str):
    global failed
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failed += 1
    return ok


BUILD = """#!/bin/sh
set -e
mkdir -p build
zig cc -target thumb-freestanding-eabi -mcpu=cortex_m3 -Os -g -ffreestanding -nostdlib \\
  -fno-unwind-tables -fno-asynchronous-unwind-tables -Wall -Werror -T link.ld -Wl,-e,reset_handler \\
  $(cat flags) app.c -o build/fw.elf
"""


def action_step(name: str) -> str:
    """The `run:` script of action.yml's step NAME (a literal block, so
    read by its indentation: no YAML library needed)."""
    lines = open(ACTION).read().splitlines()
    i = next(k for k, l in enumerate(lines) if l.strip() == f"- name: {name}")
    j = next(k for k in range(i + 1, len(lines)) if lines[k].strip() == "run: |")
    ind = len(lines[j + 1]) - len(lines[j + 1].lstrip())
    body = []
    for l in lines[j + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) < ind:
            break
        body.append(l[ind:])
    return "\n".join(body) + "\n"


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=ci", "-c", "user.email=ci@example.com", "-c", "commit.gpgsign=false",
                    *args], cwd=repo, check=True, capture_output=True)


def make_repo(lb, wd) -> str:
    repo = os.path.join(wd, "fw")
    os.makedirs(os.path.join(repo, "test"))
    shutil.copy(APP, repo)
    shutil.copy(LINK, repo)
    shutil.copy(MACHINE, os.path.join(repo, "board.json"))
    with open(os.path.join(repo, "build.sh"), "w") as f:
        f.write(BUILD)
    os.chmod(os.path.join(repo, "build.sh"), 0o755)
    open(os.path.join(repo, ".gitignore"), "w").write("build/\n")
    open(os.path.join(repo, "flags"), "w").write("")
    open(os.path.join(repo, "test", "clean.txt"), "wb").write(b"S 1 5\nG 1\nQ\n")
    open(os.path.join(repo, "test", "bug.txt"), "wb").write(b"S 1 5\nS 8 1\nG 1\nQ\n")
    open(os.path.join(repo, "test", "clean.expected"), "wb").write(b"pwm ready\nOK\n5\nbye\n")
    # A trace recorded from version 1: what the project trusted.
    subprocess.run(["sh", "build.sh"], cwd=repo, check=True, capture_output=True, timeout=300)
    subprocess.run(["timeout", "-s", "KILL", "120", lb, "emu", "-M", "board.json", "--console-in", "test/clean.txt",
                    "--trace-out", "test/v1.lbt", "build/fw.elf"], cwd=repo, check=True, capture_output=True)
    cfg = {
        "schema": "ladybug.ci-config/1", "name": "bdiff-app",
        "machine": "board.json", "image": "build/fw.elf", "build": "sh build.sh",
        "checks": [
            {"name": "clean", "console_in": "test/clean.txt", "max_insns": 100000,
             "expect_console": "test/clean.expected"},
            {"name": "set-ctrl", "console_in": "test/bug.txt", "max_insns": 100000,
             "contains": ["OK\nOK\n5"], "not_contains": ["ERR"]},
            {"name": "trace-v1", "kind": "diff", "ref": "trace:test/v1.lbt", "max_insns": 100000,
             "emu_args": ["--console-in", "test/clean.txt"]},
            {"name": "qemu-riscv", "kind": "diff", "image": T_HELLO, "machine": "preset", "ref": "qemu:riscv",
             "max_insns": 2000},
        ],
        "bdiff": {"console_in": "test/bug.txt", "max_insns": 100000},
    }
    json.dump(cfg, open(os.path.join(repo, "ladybug-ci.json"), "w"), indent=1)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "v1")
    open(os.path.join(repo, "flags"), "w").write("-DV2\n")
    git(repo, "commit", "-q", "-am", "v2: reject channel 8")
    return repo


def ci(lb, args, env, cwd, timeout=900):
    r = subprocess.run(["timeout", "-s", "KILL", str(timeout), lb, "ci", *args], cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, capture_output=True)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def load(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return {}


def gh_env(wd, api=None):
    env = dict(os.environ)
    ev = os.path.join(wd, "event.json")
    json.dump({"pull_request": {"number": 7}}, open(ev, "w"))
    env.update(GITHUB_EVENT_PATH=ev, GITHUB_REPOSITORY="octo/fw", GITHUB_TOKEN="t0ken",
               GITHUB_STEP_SUMMARY=os.path.join(wd, "step.md"), GITHUB_OUTPUT=os.path.join(wd, "gh-out.txt"))
    env.pop("GITHUB_SHA", None)
    if api:
        env["GITHUB_API_URL"] = api
    else:
        env.pop("GITHUB_API_URL", None)
    return env


def pr_case(lb, wd, repo):
    out = os.path.join(wd, "o-pr")
    env = gh_env(wd)
    rc, so, se = ci(lb, ["--config", "ladybug-ci.json", "--build", "--base-ref", "HEAD~1", "--base-checks",
                         "--comment", "--dry-run", "--keep-base", "--out", out], env, repo)
    res = load(os.path.join(out, "result.json"))
    check(rc == 1 and res.get("schema") == "ladybug.ci/1" and res.get("exit_code") == 1 and res.get("error") is None,
          f"pr: exit {rc} (a check failed), result.json {res.get('schema')}, error {res.get('error')!r}"
          + (f"; stderr {se[-300:]!r}" if rc != 1 else ""))
    v = {c["name"]: c["passed"] for c in res.get("checks", [])}
    bv = {c["name"]: c["passed"] for c in res.get("base_checks") or []}
    check(v == {"clean": True, "set-ctrl": False, "trace-v1": False, "qemu-riscv": True}
          and bv == {"clean": True, "set-ctrl": True, "trace-v1": True, "qemu-riscv": True},
          f"pr: head {v}, base {bv}")
    c = {c["name"]: c for c in res.get("checks", [])}
    sc = c.get("set-ctrl", {})
    check(any("lacks 'OK\\nOK\\n5'" in r for r in sc.get("reasons", [])) and any("has 'ERR'" in r for r in sc.get("reasons", [])),
          f"pr: set-ctrl's reasons {sc.get('reasons')}")
    tr = c.get("trace-v1", {})
    check((tr.get("divergence") or {}).get("index") is not None and tr.get("exit") == 1,
          f"pr: trace-v1 diverges: {tr.get('reasons')}")
    bd = (res.get("bdiff") or {}).get("result") or {}
    cs = [d for d in (bd.get("control_flow") or {}).get("divergences") or [] if d.get("kind") == "call"
          and d.get("in") == "cmd_set"]
    check(bd.get("diverged") is True and cs and cs[0]["a"]["function"] == "pwm_write"
          and cs[0]["b"]["function"] == "log_reject" and (res.get("base_sha") or "")[:1] != "",
          f"pr: bdiff base {res.get('base_label')} against head: diverged {bd.get('diverged')}, cmd_set's call "
          f"{[(d['a']['function'], d['b']['function']) for d in cs[:1]]}")
    md = open(os.path.join(out, "summary.md")).read() if os.path.exists(os.path.join(out, "summary.md")) else ""
    want = ["<!-- ladybug-ci -->", "## ladybug: bdiff-app failed", "2 of 4 checks passed",
            "**FAIL** (regression)", "| pass | `clean` |", "Behaviour against the base (HEAD~1 at",
            "in `cmd_set`, base goes to `pwm_write`, this build to `log_reject`", "| base | `pwm_write` | write | 0x40020020",
            "+ERR range 8", "```diff"]
    miss = [w for w in want if w not in md]
    check(not miss, f"pr: summary.md ({len(md)} bytes) has the verdicts, the regression, bdiff's call, the CTRL "
          f"write and the output diff" + (f"; missing {miss}" if miss else ""))
    step = open(env["GITHUB_STEP_SUMMARY"]).read() if os.path.exists(env["GITHUB_STEP_SUMMARY"]) else ""
    ghout = open(env["GITHUB_OUTPUT"]).read() if os.path.exists(env["GITHUB_OUTPUT"]) else ""
    check(step == md and "passed=false" in ghout and "diverged=true" in ghout,
          f"pr: $GITHUB_STEP_SUMMARY is the summary, $GITHUB_OUTPUT {ghout.split()}")
    cj = load(os.path.join(out, "comment.json"))
    check(cj.get("dry_run") is True and cj.get("body") == md and "/repos/octo/fw/issues/7/comments" in cj.get("find", "")
          and res.get("comment", {}).get("posted") is False,
          f"pr: --dry-run wrote the request ({cj.get('find', '')[:70]}...), sent nothing")
    return os.path.join(out, "base", "build", "fw.elf")


class FakeGitHub(http.server.BaseHTTPRequestHandler):
    """GitHub's REST API as an Actions token sees it: GET /user refused,
    comments written by github-actions[bot]; `read_only` refuses writes
    as a fork pull request's token is refused (403)."""
    comments: list = []
    auth: set = set()
    calls: list = []
    read_only = False

    def log_message(self, *a):
        pass

    def _reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")

    def do_GET(self):
        FakeGitHub.auth.add(self.headers.get("Authorization"))
        FakeGitHub.calls.append(("GET", self.path))
        if self.path.startswith("/repos/octo/fw/issues/7/comments"):
            return self._reply(200, FakeGitHub.comments)
        if self.path == "/user":
            return self._reply(403, {"message": "Resource not accessible by integration"})
        self._reply(404, {})

    def do_POST(self):
        FakeGitHub.auth.add(self.headers.get("Authorization"))
        FakeGitHub.calls.append(("POST", self.path))
        if FakeGitHub.read_only:
            return self._reply(403, {"message": "Resource not accessible by integration"})
        if self.path == "/repos/octo/fw/issues/7/comments":
            c = {"id": 100 + len(FakeGitHub.comments), "body": self._body()["body"],
                 "html_url": "https://example.invalid/c", "user": {"login": "github-actions[bot]", "type": "Bot"}}
            FakeGitHub.comments.append(c)
            return self._reply(201, c)
        self._reply(404, {})

    def do_PATCH(self):
        FakeGitHub.auth.add(self.headers.get("Authorization"))
        FakeGitHub.calls.append(("PATCH", self.path))
        if FakeGitHub.read_only:
            return self._reply(403, {"message": "Resource not accessible by integration"})
        for c in FakeGitHub.comments:
            if self.path == f"/repos/octo/fw/issues/comments/{c['id']}":
                c["body"] = self._body()["body"]
                return self._reply(200, c)
        self._reply(404, {})


def post_case(lb, wd, repo, base_img):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Someone else's comments first: ladybug's is found by its marker
        # and its author, so a person quoting the marker is not edited.
        FakeGitHub.comments.append({"id": 1, "body": "LGTM", "user": {"login": "someone", "type": "User"}})
        FakeGitHub.comments.append({"id": 2, "body": "why does <!-- ladybug-ci --> say so?",
                                    "user": {"login": "someone", "type": "User"}})
        env = gh_env(wd, f"http://127.0.0.1:{srv.server_address[1]}")
        args = ["--config", "ladybug-ci.json", "--base", base_img, "--comment", "--no-step-summary"]
        rc1, _, se1 = ci(lb, args + ["--out", os.path.join(wd, "o-post1")], env, repo)
        r1 = load(os.path.join(wd, "o-post1", "result.json")).get("comment") or {}
        # The second run through the Action's own steps (action.yml's
        # shell, as the runner runs it): its inputs become this command.
        gout = os.path.join(wd, "get-out.txt")
        r = subprocess.run(["bash", "-e", "-c", action_step("Get ladybug")], cwd=repo, capture_output=True,
                           env={**env, "LB_FROM": lb, "LB_DOCKER": "", "SRC": ROOT, "GITHUB_OUTPUT": gout,
                                "RUNNER_TEMP": wd})
        got = open(gout).read().strip() if os.path.exists(gout) else ""
        check(r.returncode == 0 and got == f"lb={os.path.realpath(lb)}",
              f"action: 'Get ladybug' with a binary: {got!r} {r.stderr.decode()[-200:]!r}")
        aenv = {**env, "LB": os.path.realpath(lb), "LB_DOCKER": "", "IN_CONFIG": "ladybug-ci.json",
                "IN_IMAGE": "", "IN_MACHINE": "", "IN_BUILD": "false", "IN_BASE_REF": "", "IN_BASE_IMAGE": base_img,
                "IN_BASE_CHECKS": "false", "IN_COMMENT": "true", "IN_FAIL": "false",
                "IN_OUT": os.path.join(wd, "o-post2"), "GITHUB_STEP_SUMMARY": os.devnull,
                "GITHUB_OUTPUT": os.devnull}
        r = subprocess.run(["timeout", "-s", "KILL", "900", "bash", "-c", action_step("ladybug ci")], cwd=repo,
                           env=aenv, capture_output=True)
        rc2, se2 = r.returncode, r.stderr.decode("utf-8", "replace")
        r2 = load(os.path.join(wd, "o-post2", "result.json")).get("comment") or {}
    finally:
        srv.shutdown()
    ours = [c for c in FakeGitHub.comments if "<!-- ladybug-ci -->" in c["body"] and c["user"]["type"] == "Bot"]
    quoted = next(c for c in FakeGitHub.comments if c["id"] == 2)
    # fail-on-check false: the Action's step passes although a check failed.
    check(rc1 == 1 and r1.get("action") == "created" and rc2 == 0 and r2.get("action") == "edited"
          and r2.get("id") == r1.get("id") and len(ours) == 1 and len(FakeGitHub.comments) == 3
          and quoted["body"] == "why does <!-- ladybug-ci --> say so?",
          f"post: first run {r1.get('action')} comment {r1.get('id')}, second {r2.get('action')} {r2.get('id')}; "
          f"{len(ours)} ladybug comment(s) on the PR" + (f"; stderr {se1[-200:]!r} {se2[-200:]!r}" if not ours else ""))
    md = open(os.path.join(wd, "o-post2", "summary.md")).read() if ours else ""
    check(ours and ours[0]["body"] == md and FakeGitHub.auth == {"Bearer t0ken"}
          and ("PATCH", f"/repos/octo/fw/issues/comments/{ours[0]['id']}") in FakeGitHub.calls,
          f"post: the comment is the summary, sent with the token; calls {[c[0] for c in FakeGitHub.calls]}")


def fork_case(lb, wd, repo, base_img):
    """PLAN.md M32 BUG-7: a pull request from a fork, whose token may not
    write: every check passes, the comment is refused (403) -- exit 0, a
    warning, and the step summary says why."""
    FakeGitHub.comments, FakeGitHub.calls, FakeGitHub.read_only = [], [], True
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        env = gh_env(wd, f"http://127.0.0.1:{srv.server_address[1]}")
        env["GITHUB_STEP_SUMMARY"] = os.path.join(wd, "fork-step.md")
        out = os.path.join(wd, "o-fork")
        rc, so, se = ci(lb, ["--config", "ladybug-ci.json", "--image", base_img, "--base", base_img, "--comment",
                             "--out", out], env, repo)
    finally:
        srv.shutdown()
        FakeGitHub.read_only = False
    res = load(os.path.join(out, "result.json"))
    cm = res.get("comment") or {}
    step = open(env["GITHUB_STEP_SUMMARY"]).read() if os.path.exists(env["GITHUB_STEP_SUMMARY"]) else ""
    check(rc == 0 and res.get("passed") is True and cm.get("posted") is False and cm.get("refused") == 403
          and "fork" in se and "could not be posted" in step and "<!-- ladybug-ci -->" in step
          and ("POST", "/repos/octo/fw/issues/7/comments") in FakeGitHub.calls,
          f"fork: a read-only token's refused comment: exit {rc}, comment {cm}, warning {se.strip()[-160:]!r}")


def same_case(lb, wd, repo, base_img):
    out = os.path.join(wd, "o-same")
    rc, so, se = ci(lb, ["--config", "ladybug-ci.json", "--image", base_img, "--base", base_img, "--out", out,
                         "--no-step-summary"], dict(os.environ), repo)
    res = load(os.path.join(out, "result.json"))
    bd = (res.get("bdiff") or {}).get("result") or {}
    check(rc == 0 and res.get("passed") is True and all(c["passed"] for c in res.get("checks", []))
          and bd.get("diverged") is False and "Same behaviour on this input" in so,
          f"same: version 1 against itself: exit {rc}, checks {[c['passed'] for c in res.get('checks', [])]}, "
          f"bdiff diverged {bd.get('diverged')}" + (f"; {se[-300:]!r}" if rc else ""))


def errors_case(lb, wd, repo):
    bad = os.path.join(wd, "bad.json")
    json.dump({"machine": "board.json", "checks": [{"name": "x", "kind": "fuzz"}]}, open(bad, "w"))
    rc, so, se = ci(lb, ["--config", bad, "--out", os.path.join(wd, "o-bad")], dict(os.environ), repo)
    check(rc == 2 and "checks[0].kind: emu or diff" in se, f"errors: a bad checks file: exit {rc}, {se.strip()!r}")
    out = os.path.join(wd, "o-noref")
    rc, so, se = ci(lb, ["--config", "ladybug-ci.json", "--base-ref", "no-such-ref", "--out", out,
                         "--no-step-summary"], dict(os.environ), repo)
    res = load(os.path.join(out, "result.json"))
    check(rc == 3 and "no-such-ref" in (res.get("error") or "") and "**Error:**" in so,
          f"errors: a base ref that does not exist: exit {rc}, error {(res.get('error') or '')[:80]!r}, "
          f"still a summary")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the work directory here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    missing = [w for w, ok in (("zig", shutil.which("zig")), ("git", shutil.which("git")),
                               ("qemu-system-riscv32", shutil.which("qemu-system-riscv32")),
                               (T_HELLO, os.path.exists(T_HELLO))) if not ok]
    if missing:
        print(f"SKIP: missing {', '.join(missing)}")
        return 77
    wd = a.keep or tempfile.mkdtemp(prefix="ladybug-ci-")
    os.makedirs(wd, exist_ok=True)
    try:
        repo = make_repo(lb, wd)
        base_img = pr_case(lb, wd, repo)
        post_case(lb, wd, repo, base_img)
        fork_case(lb, wd, repo, base_img)
        same_case(lb, wd, repo, base_img)
        errors_case(lb, wd, repo)
    finally:
        if not a.keep:
            shutil.rmtree(wd, ignore_errors=True)
    print(f"ci: {'all passed' if not failed else f'{failed} failed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
