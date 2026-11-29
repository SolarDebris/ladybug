"""The bindings' agent-session calls (C API version 2, PLAN.md M27 AG-4):
breakpoints, watchpoints, console text and input, the peripheral report,
and the JSON objects of docs/json.md, on the example firmware."""

from __future__ import annotations

import json

import pytest
from conftest import IMAGE, MACHINE, PLUGINS

UART = 0x4000C000

NO_UART = json.dumps(
    {
        "arch": "armv7m",
        "cpu": "cortex-m3",
        "memory": [
            {"name": "flash", "kind": "rom", "base": "0x0", "size": "1M"},
            {"name": "sram", "kind": "ram", "base": "0x20000000", "size": "256K"},
        ],
        "flash": "flash",
        "vector_table": "0x0",
        "unmapped": "log",
    }
)


@pytest.fixture
def v2(lb):
    if lb.api_version() < 2:
        pytest.skip("the library is older than C API version 2")
    return lb


def test_breakpoint_stops_before_and_resumes_past(v2, machine):
    putc = machine.symbol("uart_putc")
    machine.history()
    machine.add_breakpoint(putc)
    stop = machine.run(100_000)
    assert stop.kind == v2.StopKind.BREAKPOINT and machine.pc == putc
    first = machine.retired
    stop = machine.run(100_000)
    assert stop.kind == v2.StopKind.BREAKPOINT and machine.retired > first
    j = machine.stop_json()
    assert j["schema"] == "ladybug.emu/1"
    assert j["stop"]["kind"] == "pc_breakpoint" and j["stop"]["symbol"] == "uart_putc"
    assert j["recent_blocks"] and j["registers"]["r15"] == f"0x{putc:08x}"
    machine.remove_breakpoint(putc)
    with pytest.raises(v2.ArgumentError):
        machine.remove_breakpoint(putc)
    assert machine.run(1_000_000).kind == v2.StopKind.HALT


def test_watchpoint_on_the_uart(v2, machine):
    wid = machine.add_watchpoint(UART, 4, writes=True)
    stop = machine.run(100_000)
    assert stop.kind == v2.StopKind.WATCHPOINT and stop.addr == UART
    j = machine.stop_json()
    assert j["stop"]["kind"] == "watchpoint" and j["stop"]["address"] == f"0x{UART:08x}"
    assert j["stop"]["value"] == "0x00000068"  # 'h'
    machine.remove_watchpoint(wid)
    with pytest.raises(v2.ArgumentError):
        machine.remove_watchpoint(wid)


def test_stop_on_output_and_console_input(v2, machine):
    machine.stop_on_output("ell")
    stop = machine.run(100_000)
    assert stop.kind == v2.StopKind.OUTPUT
    assert bytes(machine.console_output).startswith(b"hel")
    assert machine.stop_json()["stop"]["kind"] == "end_output"
    machine.stop_on_output(None)
    machine.console_input(b"typed")
    assert machine.run(1_000_000).kind == v2.StopKind.HALT


def test_disassembly_and_symbols(v2, machine):
    putc = machine.symbol("uart_putc")
    lines = machine.disassemble(putc, 3)
    assert len(lines) == 3 and all(x["schema"] == "ladybug.disas/1" for x in lines)
    assert lines[0]["addr"] == f"0x{putc:08x}"
    assert machine.symbol_at(putc + 2) == "uart_putc+0x2"
    assert machine.symbol_at(0xFFFFFFF0) is None
    names = {s["name"] for s in machine.symbols("UART_PUT")}
    assert {"uart_putc", "uart_puts"} <= names
    assert len(machine.symbols(limit=2)) == 2


def test_report_and_unmodelled_stops(v2):
    with v2.Machine(machine_json=NO_UART, image=IMAGE, plugin_dirs=[PLUGINS]) as m:
        with pytest.raises(v2.ArgumentError):
            m.report()
        m.report_enable()
        m.stop_on_unmodelled(True, new_only=True)
        s1 = m.run(100_000)
        assert s1.kind == v2.StopKind.UNMODELLED and s1.addr == UART + 0x18
        s2 = m.run(100_000)
        assert s2.kind == v2.StopKind.UNMODELLED and s2.addr == UART
        j = m.stop_json()
        assert j["exit_code"] == 4 and j["stop"]["kind"] == "unmodelled"
        assert m.run(1_000_000).kind != v2.StopKind.UNMODELLED
        r = m.report()
        assert r["schema"] == "ladybug.mmio-report/1"
        regs = {reg["address"] for w in r["windows"] for reg in w["registers"]}
        assert f"0x{UART + 0x18:08x}" in regs


def test_errors_are_exceptions_not_crashes(v2, machine):
    with pytest.raises(v2.ArgumentError):
        machine.add_watchpoint(0, 0)
    with pytest.raises(v2.ArgumentError):
        machine.stop_on_unmodelled(True)  # no report yet
    machine.report_enable()
    with pytest.raises(v2.ArgumentError):
        machine.report_enable()
    with pytest.raises(v2.FileError):
        v2.Machine(MACHINE, IMAGE, plugin_dirs=[PLUGINS]).report_enable("/nonexistent.svd")
