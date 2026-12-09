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
