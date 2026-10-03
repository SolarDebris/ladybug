"""Fixtures for the Python binding tests.

They run against the build in the checkout: `zig build` first, which makes
`zig-out/lib/libladybug.so` and the example firmware `zig-out/bin/hello`.
Without them every test is skipped rather than failed, so a fresh clone
does not look broken.
"""

from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "python"))

# The gate (tools/pycheck.py) points these at the build it made; a bare
# `pytest python/tests` uses the checkout's own `zig build` output.
LIB = os.environ.get("LADYBUG_LIB") or os.path.join(REPO, "zig-out", "lib", "libladybug.so")
IMAGE = os.environ.get("LADYBUG_IMAGE") or os.path.join(REPO, "zig-out", "bin", "hello")
MACHINE = os.path.join(REPO, "machines", "cortex-m-generic.json")
PLUGINS = os.path.join(REPO, "plugins")


def pytest_report_header(config):
    return f"ladybug library: {LIB}{'' if os.path.exists(LIB) else ' (missing: run `zig build`)'}"


@pytest.fixture(scope="session", autouse=True)
def _library():
    if not os.path.exists(LIB):
        pytest.skip(f"no {LIB}: run `zig build`", allow_module_level=True)
    if not os.path.exists(IMAGE):
        pytest.skip(f"no {IMAGE}: run `zig build`", allow_module_level=True)
    os.environ["LADYBUG_LIB"] = LIB
    return LIB


@pytest.fixture
def lb(_library):
    """The module, with the library of this checkout loaded."""
    import ladybug

    return ladybug


@pytest.fixture
def machine(lb):
    """A freshly opened machine, closed when the test ends."""
    m = lb.Machine(MACHINE, IMAGE, plugin_dirs=[PLUGINS])
    yield m
    m.close()


def new_machine(lb, **kwargs):
    """Another machine, for a test that needs two or odd options."""
    kwargs.setdefault("plugin_dirs", [PLUGINS])
    return lb.Machine(MACHINE, IMAGE, **kwargs)
