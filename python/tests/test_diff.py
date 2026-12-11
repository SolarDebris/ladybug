"""`ladybug diff` (python/ladybug/diff.py) against a QEMU Cortex-M board.

M32 RW-1: `qemu-m:lm3s6965evb` on the bdiff app hung past 100 s for 5000
instructions. The oracle ran QEMU until its done marker (`DONE ...`) or the
diff's whole timeout, logging every instruction, and only then cut the log
to --max-insns; a program that never prints the marker (the app waits on
its UART, hello halts into a fault loop) ran QEMU for the full timeout. The
reference now stops at --max-insns, and console input reaches both sides.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time

import pytest
from conftest import IMAGE, MACHINE, REPO

LB = os.environ.get("LADYBUG_BIN") or os.path.join(REPO, "zig-out", "bin", "ladybug")


def _need_qemu():
    if not shutil.which("qemu-system-arm"):
        pytest.skip("no qemu-system-arm")
    from ladybug import diff

    try:
        diff.oracle_python()
    except diff.DiffError as e:
        pytest.skip(str(e))
    if not os.path.exists(LB):
        pytest.skip(f"no {LB}")


def test_qemu_m_stops_at_max_insns_not_the_clock():
    """hello halts after 110 instructions under ladybug; QEMU, with no done
    marker, keeps running (a fault loop). The reference must stop at
    --max-insns, well inside the timeout, and say the run went that far."""
    _need_qemu()
    from ladybug import diff

    t0 = time.monotonic()
    obj = diff.diff(IMAGE, "qemu-m:lm3s6965evb", machine=MACHINE, max_insns=2000, timeout=40, ladybug=LB)
    took = time.monotonic() - t0
    assert obj["error"] is None, obj["error"]
    assert obj["reference"]["insns"] == 2000 and obj["reference"]["stop"] == "max-insns"
    assert obj["compared"] == obj["ladybug"]["insns"] and obj["ended"] == "ladybug" and not obj["diverged"]
    assert took < 20, f"the diff took {took:.1f} s of its 40 s timeout"


def test_qemu_m_time_limit_reports_what_was_traced(tmp_path):
    """A reference that cannot reach --max-insns within the timeout reports
    the instructions it did trace (and why it stopped) instead of an error."""
    _need_qemu()
    from ladybug import diff

    obj = diff.diff(IMAGE, "qemu-m:lm3s6965evb", machine=MACHINE, max_insns=50_000_000, timeout=3,
                    ladybug=LB)
    assert obj["error"] is None, obj["error"]
    assert obj["reference"]["stop"] == "timeout" and 0 < obj["reference"]["insns"] < 50_000_000
    assert obj["compared"] > 100


def _bdiff_app(tmp_path):
    if not shutil.which("zig"):
        pytest.skip("no zig for the bdiff app")
    tf = os.path.join(REPO, "tests", "firmware")
    out = str(tmp_path / "app.elf")
    subprocess.run(["zig", "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m3", "-Os", "-g",
                    "-ffreestanding", "-nostdlib", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                    "-T", os.path.join(REPO, "examples", "cortex-m", "link.ld"), "-Wl,-e,reset_handler",
                    os.path.join(tf, "bdiff", "app.c"), "-o", out], check=True, timeout=300)
    return out, os.path.join(tf, "bdiff", "machine.json")


def test_the_bdiff_app_on_lm3s6965evb_reports(tmp_path):
    """The case that hung: the app polls its UART for a command forever."""
    _need_qemu()
    from ladybug import diff

    app, machine = _bdiff_app(tmp_path)
    t0 = time.monotonic()
    obj = diff.diff(app, "qemu-m:lm3s6965evb", machine=machine, max_insns=5000, timeout=60, ladybug=LB)
    took = time.monotonic() - t0
    assert obj["error"] is None, obj["error"]
    assert obj["reference"]["insns"] == 5000 and obj["compared"] == 5000 and not obj["diverged"]
    assert took < 30, f"the diff took {took:.1f} s"


def test_console_input_reaches_both_sides(tmp_path):
    """--console-in: the app's commands go to ladybug's UART (emu
    --console-in) and to QEMU's (the serial chardev's input-path); both run
    the command (the PWM write at 0x40020000 is in both traces' reach)."""
    _need_qemu()
    from ladybug import diff

    app, machine = _bdiff_app(tmp_path)
    cin = tmp_path / "in.txt"
    cin.write_text("S 3 7\nQ\n")
    obj = diff.diff(app, "qemu-m:lm3s6965evb", machine=machine, max_insns=20000, timeout=60, ladybug=LB,
                    console_in=str(cin))
    assert obj["error"] is None, obj["error"]
    assert "--console-in" in obj["ladybug"]["command"]
    assert any("input-path=" in c for c in obj["reference"]["command"])
    assert obj["reference"]["insns"] > 0 and obj["compared"] > 0


def test_console_input_agrees_with_qemu(tmp_path):
    """With a byte held and the FIFO off, QEMU's PL011 sets FR.RXFF (its
    FIFO is one deep): the model did not, and the app parted from QEMU at
    its first FR read (instruction 57, 0xc0 against 0x80; M32 RW-1).

    It held only while QEMU's main loop delivered the input before the
    vCPU got there: on a loaded host QEMU's FR read 0x90 (RXFE) at
    instruction 57, or at 217 after a DR read whose next byte had not come
    (M33 SP). The diff now starts QEMU only once the input is held, and
    held where a DR read takes the next byte in guest time, so this is
    exact on any host: `console_held` says all 8 bytes were."""
    _need_qemu()
    from ladybug import diff

    app, machine = _bdiff_app(tmp_path)
    cin = tmp_path / "in.txt"
    cin.write_text("S 3 7\nQ\n")
    _agrees(diff.diff(app, "qemu-m:lm3s6965evb", machine=machine, max_insns=20000, timeout=60, ladybug=LB,
                      console_in=str(cin)), held=8)


def test_console_input_with_ctrl_a_agrees_with_qemu(tmp_path):
    """QEMU's serial input goes through a mux chardev, whose escape
    character is Ctrl-A: the diff gives it none (-echr 256), so a Ctrl-A in
    the input reaches the guest as it does ladybug's (with the escape on,
    QEMU ate it and the newline after it, M33 SP)."""
    _need_qemu()
    from ladybug import diff

    app, machine = _bdiff_app(tmp_path)
    cin = tmp_path / "in.txt"
    cin.write_bytes(b"S 3 7\n\x01\nQ\n")
    _agrees(diff.diff(app, "qemu-m:lm3s6965evb", machine=machine, max_insns=20000, timeout=60, ladybug=LB,
                      console_in=str(cin)), held=10)


def _agrees(obj, held):
    assert obj["error"] is None, obj["error"]
    assert not obj["diverged"], obj["divergence"] and (obj["divergence"]["index"], obj["divergence"]["differing"],
                                                       obj["divergence"]["ladybug"]["line"][:80],
                                                       obj["divergence"]["reference"]["line"][:80])
    assert obj["reference"]["console_held"] == held
    # The whole program, to the loop after `Q` (ladybug calls it a halt;
    # QEMU spins in it to max-insns).
    assert obj["ended"] == "ladybug" and obj["ladybug"]["stop"].startswith("halt"), obj["ladybug"]["stop"]
    assert obj["compared"] == obj["ladybug"]["insns"]
