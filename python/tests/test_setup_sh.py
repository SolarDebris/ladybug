"""tools/setup.sh's refusals (PLAN.md M32 BUG-7): under `set -e` a helper
that found nothing used to end the script before its message, so a
release directory with nothing for this host exited 1 in silence. The
installs themselves are tests/firmware/package_check.py's."""

import os
import shutil
import subprocess

import pytest
from conftest import REPO

SETUP = os.path.join(REPO, "tools", "setup.sh")


def setup(*args):
    return subprocess.run(["bash", SETUP, "--mcp", "none", "--dry-run", *args], capture_output=True, text=True,
                          timeout=60)


@pytest.mark.skipif(not shutil.which("bash"), reason="no bash")
def test_nothing_for_this_host_says_so(tmp_path):
    r = setup("--from", str(tmp_path))
    assert r.returncode == 1 and "no wheel or tarball for this host" in r.stderr, r
    r = setup("--from", str(tmp_path / "ladybug-0.0.0-py3-none-nowhere.whl"))
    assert r.returncode == 1 and "no wheel for" in r.stderr, r
    r = setup("--from", str(tmp_path / "missing.tar.gz"))
    assert r.returncode == 1 and "no wheel or tarball for this host" in r.stderr, r


@pytest.mark.skipif(not shutil.which("git"), reason="no git")
def test_the_scripts_it_runs_are_executable():
    """M32 RW-1: `setup.sh --docker` runs tools/docker/build.sh as a
    program, and docs/packaging.md tells people to; it was committed
    without its executable bit, so both failed with `Permission denied`."""
    scripts = ["tools/setup.sh", "tools/docker/build.sh", "tools/release.py"]
    r = subprocess.run(["git", "-C", REPO, "ls-files", "-s", *scripts], capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        pytest.skip("not a git checkout")
    modes = {line.split("\t")[1]: line.split()[0] for line in r.stdout.splitlines()}
    assert modes == {s: "100755" for s in scripts}, modes
