"""`ladybug mcp` (python/ladybug/mcp.py, PLAN.md M27 AG-4): the protocol
in both eras, its errors, and a session on the example firmware -- run to
a symbol, snapshot, edit a Lua model, reload, restore, run again."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys

import pytest
from conftest import IMAGE, LIB, MACHINE, PLUGINS, REPO

MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}


@pytest.fixture
def server(lb, tmp_path):
    if lb.api_version() < 2:
        pytest.skip("the library is older than C API version 2")
    from ladybug import mcp

    s = mcp.Session(str(tmp_path / "session"))
    os.makedirs(s.dir, exist_ok=True)
    srv = mcp.Server(s, io.BytesIO())
    yield srv
    s.cleanup()


def rpc(srv, method, params=None, id_=1):
    msg = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        msg["params"] = params
    return srv.handle(msg)


def call(srv, tool, /, **args):
    r = rpc(srv, "tools/call", {"name": tool, "arguments": args})
    assert "result" in r, r
    res = r["result"]
    if res["isError"]:
        return None, res["content"][0]["text"]
    assert json.loads(res["content"][0]["text"]) == res["structuredContent"]
    return res["structuredContent"], None


def ok(srv, tool, /, **args):
    obj, err = call(srv, tool, **args)
    assert err is None, err
    return obj


# -- the protocol ----------------------------------------------------------------


def test_initialize_legacy_and_tools(server):
    r = rpc(server, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "t", "version": "0"}})
    assert r["result"]["protocolVersion"] == "2025-06-18"
    assert r["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert r["result"]["serverInfo"]["name"] == "ladybug"
    # A version it does not know: the newest legacy one.
    r = rpc(server, "initialize", {"protocolVersion": "2023-01-01"})
    assert r["result"]["protocolVersion"] == "2025-11-25"
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    tools = rpc(server, "tools/list")["result"]["tools"]
    names = {t["name"] for t in tools}
    assert {"open", "run", "step", "registers", "read_memory", "write_memory", "disassemble", "symbols",
            "breakpoint", "watchpoint", "snapshot", "mmio_report", "console", "reload", "scaffold", "diff",
            "status", "close"} <= names
    for t in tools:
        assert t["inputSchema"]["type"] == "object" and t["description"]
    assert rpc(server, "ping")["result"] == {}


def test_modern_era(server):
    r = rpc(server, "server/discover", {"_meta": MODERN})["result"]
    assert r["resultType"] == "complete" and "2026-07-28" in r["supportedVersions"]
    assert r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "ladybug"
    r = rpc(server, "tools/list", {"_meta": MODERN})["result"]
    assert r["resultType"] == "complete" and r["tools"]
    bad = rpc(server, "tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}})
    assert bad["error"]["code"] == -32022 and bad["error"]["data"]["requested"] == "1900-01-01"
    assert "2026-07-28" in bad["error"]["data"]["supported"]


def test_protocol_errors(server):
    assert rpc(server, "no/such/method")["error"]["code"] == -32601
    assert rpc(server, "tools/call", {"name": "nope"})["error"]["code"] == -32602
    assert server.handle({"id": 3, "method": "ping"})["error"]["code"] == -32600
    out = io.BytesIO()
    server.out = out
    server.serve([b"not json\n", b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n'])
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert lines[0]["error"]["code"] == -32700 and lines[1]["id"] == 7


def test_tool_errors_are_results(server):
    _, err = call(server, "run")
    assert "no machine is open" in err
    _, err = call(server, "open", image="/nonexistent.elf", machine=MACHINE)
    assert "no image" in err
    ok(server, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    _, err = call(server, "read_memory", address="0x4000c000", size=4)
    assert "a device register" in err
    _, err = call(server, "breakpoint", action="add", address="no_such_symbol")
    assert "no symbol" in err
    _, err = call(server, "registers", set={"xpsr": "0"})
    assert "composed" in err
    _, err = call(server, "snapshot", action="restore", name="never")
    assert "no snapshot" in err
    _, err = call(server, "run", max_insns=0)
    assert "max_insns" in err
    # ... and the session still works.
    assert ok(server, "run")["stop"]["kind"] == "halt"


# -- a session -------------------------------------------------------------------


def test_session_run_inspect_snapshot(server):
    s = ok(server, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    assert s["schema"] == "ladybug.session/1" and s["arch"] == "arm-m" and s["symbol"] == "reset_handler"
    assert any(r["kind"] == "ram" for r in s["regions"])
    ok(server, "snapshot", action="save", name="start")
    r = ok(server, "run", until_pc="uart_putc")
    assert r["schema"] == "ladybug.emu/1" and r["stop"]["kind"] == "pc_breakpoint"
    assert r["stop"]["symbol"] == "uart_putc" and r["recent_blocks"]
    regs = ok(server, "registers", names=["r0", "pc"])["registers"]
    assert regs["r0"] == "0x00000068"  # 'h'
    d = ok(server, "disassemble", count=2)
    assert len(d["instructions"]) == 2 and d["instructions"][0]["symbol"] == "uart_putc"
    assert ok(server, "symbols", name="main")["address"].startswith("0x")
    assert ok(server, "symbols", address="uart_putc+2")["symbol"] == "uart_putc+0x2"
    assert any(x["name"] == "uart_puts" for x in ok(server, "symbols", filter="uart")["symbols"])
    ok(server, "watchpoint", action="add", address="0x4000c000", access="write")
    r = ok(server, "run")
    assert r["stop"]["kind"] == "watchpoint" and r["console"] == "h"
    ok(server, "watchpoint", action="clear")
    ok(server, "breakpoint", action="add", address="uart_putc")
    assert len(ok(server, "breakpoint", action="list")["breakpoints"]) == 1
    ok(server, "breakpoint", action="clear")
    r = ok(server, "run", until_output="ll")
    assert r["stop"]["kind"] == "end_output"
    r = ok(server, "run")
    assert r["stop"]["kind"] == "halt"
    assert ok(server, "console", since=0)["output"] == "hello\n"
    sram = ok(server, "write_memory", address="0x20000100", words=["0x11223344"])
    assert sram["hex"] == "44332211"
    assert ok(server, "read_memory", address="0x20000100", size=4)["words"] == ["0x11223344"]
    back = ok(server, "snapshot", action="restore", name="start")
    assert back["retired"] == 0 and back["symbol"] == "reset_handler"
    st = ok(server, "step", count=3)
    assert st["retired"] == 3
    f = os.path.join(server.s.dir, "x.lbs")
    ok(server, "snapshot", action="save", name="three", file=f)
    ok(server, "run")
    assert ok(server, "snapshot", action="restore", name="three")["retired"] == 3
    # The in-memory one survives a file restore.
    assert ok(server, "snapshot", action="restore", name="start")["retired"] == 0


def test_reload_an_edited_model_then_restore_and_rerun(server, tmp_path):
    """The rehosting loop's inner step: change a Lua model, reload, go back
    to a snapshot, run again -- and see the new model's behaviour."""
    board = tmp_path / "board"
    board.mkdir()
    shutil.copy(os.path.join(PLUGINS, "uart.lua"), board / "uart.lua")
    m = json.load(open(MACHINE))
    (board / "machine.json").write_text(json.dumps(m))
    ok(server, "open", machine=str(board), image=IMAGE)
    ok(server, "snapshot", action="save", name="start")
    assert ok(server, "run")["console"] == "hello\n"
    # The edit: the UART shouts.
    src = (board / "uart.lua").read_text()
    assert "dev:console_write(string.char(ch))" in src
    (board / "uart.lua").write_text(src.replace("dev:console_write(string.char(ch))",
                                                "dev:console_write(string.upper(string.char(ch)))"))
    r = ok(server, "reload")
    assert r["state"] == "kept" and r["reloads"] == 1 and r["retired"] > 0
    snap = next(x for x in r["snapshots"] if x["name"] == "start")
    assert snap["before_reload"]
    back = ok(server, "snapshot", action="restore", name="start")
    assert back["retired"] == 0
    assert ok(server, "run")["console"] == "HELLO\n"
    # A broken model: the reload says why, and a fixed one recovers.
    (board / "uart.lua").write_text("this is not lua")
    _, err = call(server, "reload")
    assert "cannot open the machine" in err
    (board / "uart.lua").write_text(src)
    assert ok(server, "reload", keep_state=False)["retired"] == 0
    assert ok(server, "run")["console"] == "hello\n"


def ladybug_bin():
    b = os.environ.get("LADYBUG_BIN") or os.path.join(os.path.dirname(os.path.dirname(LIB)), "bin", "ladybug")
    return b if os.path.exists(b) else None


def test_unmodelled_report_scaffold(server, tmp_path):
    if not ladybug_bin():
        pytest.skip("no ladybug binary beside the library")
    os.environ.setdefault("LADYBUG_BIN", ladybug_bin())
    m = json.load(open(MACHINE))
    m["peripherals"] = []
    ok(server, "open", machine_json=m, image=IMAGE)
    r = ok(server, "run", until_unmodelled=True)
    assert r["stop"]["kind"] == "unmodelled" and r["stop"]["address"] == "0x4000c018"
    assert r["exit_code"] == 4
    r = ok(server, "run", until_unmodelled=True)
    assert r["stop"]["address"] == "0x4000c000"
    rep = ok(server, "mmio_report")
    assert rep["schema"] == "ladybug.mmio-report/1" and rep["windows"]
    sc = ok(server, "scaffold", out=str(tmp_path / "r2"))
    assert sc["schema"] == "ladybug.scaffold/1"
    assert os.path.exists(tmp_path / "r2" / "machine.json")
    s = ok(server, "open", machine=str(tmp_path / "r2"), image=IMAGE)
    assert s["machine"].endswith("machine.json")
    assert ok(server, "run")["stop"]["kind"] == "halt"


def test_hle_replaces_a_function(server, tmp_path):
    """M28 RH-2: the `hle` tool adds a replacement to the session's machine
    and reloads it; the function's body (here the UART loop) never runs."""
    lib = tmp_path / "puts.lua"
    lib.write_text('handler("uart_puts", function(call) call:console("[" .. call:cstring(call:arg(1)) .. "]") end)\n')
    ok(server, "open", machine=MACHINE, image=IMAGE)
    h = ok(server, "hle", library=str(lib), functions=["uart_puts"])
    assert h["hle"][-1]["functions"] == ["uart_puts"] and h["state"] == "kept"
    assert os.path.exists(h["machine_file"])
    r = ok(server, "run")
    assert r["stop"]["kind"] == "halt"
    assert r["hle"][0]["function"] == "uart_puts" and r["hle"][0]["calls"] == 1
    assert ok(server, "console")["output"] == "[hello\n]"
    # A function the image does not have: an error, and the machine as it was.
    _, msg = call(server, "hle", library=str(lib), functions=["no_such_function=uart_puts"])
    assert "no_such_function" in msg
    assert ok(server, "status")["machine"] == h["machine_file"]


def test_model_from_log_drafts_and_loads(server, tmp_path):
    """M31 RE-2: `model_from_log` drafts the UART from a recording of the
    example firmware (its data register a console) and, with load, puts
    the draft in place of the PL011: the run prints what it printed."""
    lb = ladybug_bin()
    if not lb:
        pytest.skip("no ladybug binary beside the library")
    rec = tmp_path / "rec.jsonl"
    r = subprocess.run(["timeout", "-s", "KILL", "120", lb, "emu", "-M", MACHINE, IMAGE, "--mmio-log", str(rec)],
                       capture_output=True, text=True)
    assert r.returncode == 0 and rec.exists(), r.stderr[-300:]
    ok(server, "open", machine=MACHINE, image=IMAGE)
    d = ok(server, "model_from_log", recording=str(rec), load=True)
    assert d["schema"] == "ladybug.model-draft/1"
    (m,) = d["models"]
    assert m["name"] == "uart0" and m["base"] == "0x4000c000"
    assert any("console" in x["kind"] for x in m["registers"]) and os.path.exists(m["lua"])
    assert m["agreement"]["agree"] == m["agreement"]["reads"]
    assert ok(server, "status")["machine"].endswith(".json")
    r = ok(server, "run")
    assert r["stop"]["kind"] == "halt"
    assert ok(server, "console")["output"] == "hello\n"
    # A recording that is not one: an error, nothing loaded.
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{}\n")
    _, msg = call(server, "model_from_log", recording=str(bad))
    assert "model_from_log" in msg


def test_diff_against_a_recorded_trace(server, tmp_path):
    lb = ladybug_bin()
    if not lb:
        pytest.skip("no ladybug binary beside the library")
    os.environ.setdefault("LADYBUG_BIN", lb)
    good = tmp_path / "good.lbt"
    subprocess.run([lb, "emu", "-M", MACHINE, "--trace-out", str(good), "--max-insns", "200", IMAGE],
                   capture_output=True, timeout=60, check=False)
    board = tmp_path / "bad"
    board.mkdir()
    src = open(os.path.join(PLUGINS, "uart.lua")).read()
    (board / "uart.lua").write_text(src)
    (board / "machine.json").write_text(open(MACHINE).read())
    ok(server, "open", machine=str(board), image=IMAGE)
    same = ok(server, "diff", reference=f"trace:{good}", max_insns=200)
    assert same["schema"] == "ladybug.diff/1" and not same["diverged"] and same["compared"] > 50
    # A planted divergence: the flag register reads with BUSY (bit 3) set,
    # which the firmware never tests -- only the register it loads differs.
    assert src.count("local fr = FR_TXFE\n") == 1   # flags(), both the shadow and the read
    (board / "uart.lua").write_text(src.replace("local fr = FR_TXFE\n", "local fr = FR_TXFE | 0x08\n"))
    ok(server, "reload")
    d = ok(server, "diff", reference=f"trace:{good}", max_insns=200)
    assert d["diverged"] and d["exit_code"] == 1
    dv = d["divergence"]
    assert dv["symbol"].startswith("uart_putc")
    assert len(dv["differing"]) == 1
    reg = dv["differing"][0]
    assert int(dv["ladybug"]["registers"][reg], 16) == int(dv["reference"]["registers"][reg], 16) | 0x08
    last = dv["mmio"][-1]
    assert last["address"] == "0x4000c018" and last["access"] == "read" and last["index"] == dv["index"]
    # The recorded trace's own accesses are there too (a binary trace).
    assert dv["reference_mmio"][-1]["address"] == "0x4000c018"
    assert len(dv["previous"]) == 16


# -- M28: reverse execution, data flow, forks ------------------------------------


@pytest.fixture
def hub(lb, tmp_path):
    if lb.api_version() < 3:
        pytest.skip("the library is older than C API version 3")
    from ladybug import mcp

    s = mcp.Session(str(tmp_path / "session"))
    os.makedirs(s.dir, exist_ok=True)
    h = mcp.Hub(s)
    srv = mcp.Server(h, io.BytesIO())
    yield srv
    h.cleanup()


def test_reverse_last_write_registers_goto(hub):
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    _, err = call(hub, "reverse", action="last_write", address="0x4000c000")
    assert "no timeline" in err
    assert ok(hub, "reverse", action="start", keyframe_every=16)["schema"] == "ladybug.timeline/1"
    r = ok(hub, "run", max_insns=100000)
    assert r["console"] == "hello\n"
    end = ok(hub, "status")["retired"]
    lw = ok(hub, "reverse", action="last_write", address="0x4000c000", size=4, count=6)
    assert [w["value"] for w in lw["writes"]][::-1] == [f"0x{c:08x}" for c in b"hello\n"]
    assert all(w["symbol"].startswith("uart_putc") for w in lw["writes"])
    back = ok(hub, "reverse", action="registers", ago=10, names=["r0", "pc"])
    assert back["at"] == end - 10 and ok(hub, "status")["retired"] == end
    first = lw["writes"][-1]["at"]
    mem = ok(hub, "reverse", action="memory", at=first, address="0x20000000", size=4)
    assert mem["at"] == first and len(mem["hex"]) == 8
    ch = ok(hub, "reverse", action="last_change", register="r0")
    assert ch["found"] and ch["at"] <= end
    _, err = call(hub, "reverse", action="last_change", register="pc")
    assert "pc" in err
    g = ok(hub, "reverse", action="goto", at=first)
    assert g["retired"] == first
    # The replays printed nothing twice.
    assert ok(hub, "console")["output"] == "hello\n"
    _, err = call(hub, "reverse", action="goto", at=end + 100)
    assert "beyond" in err


def test_dataflow_where_the_string_goes(hub):
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    r = ok(hub, "dataflow", sources=["mem:0x0+0x2000"], branches=["uart_putc"], max_insns=100000)
    df = r["dataflow"]
    assert df["schema"] == "ladybug.dataflow/1" and r["console"] == "hello\n"
    assert [w["address"] for w in df["device_writes"]] == ["0x4000c000"]
    assert df["device_writes"][0]["count"] == 6
    assert df["decisions"], "the string's bytes decide uart_puts' loop"
    assert len(df["branches"]) == 1
    _, err = call(hub, "dataflow", sources=["disk"])
    assert "source" in err


SYM_IMAGE = os.path.join(REPO, "tests", "firmware", "fuzz", "arch", "build", "fz-sym-cm.elf")
SYM_MACHINE = os.path.join(REPO, "tests", "firmware", "fuzz", "machines", "fz-heap-cm.json")


def test_solve_flip_and_target(hub, lb):
    """M33 FT-13 S3: `solve` on sym.c's checks (a*3+b == 0x1fe cmplog
    cannot pass) from an all-zero input: the target search reaches
    win_lin by the in-tree enumeration and leaves the machine there; a
    flip of check_lin's branch is answered and replayed."""
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(SYM_IMAGE):
        pytest.skip("no fz-sym-cm.elf: make in tests/firmware/fuzz/arch")
    ok(hub, "open", machine=SYM_MACHINE, image=SYM_IMAGE, input_hex="00" * 16, report=False)
    assert ok(hub, "run", until_pc="main")["stop"]["symbol"] == "main"
    ok(hub, "snapshot", action="save", name="main")
    r = ok(hub, "solve", reach="win_lin", solver="none", max_insns=200000)
    s = r["solve"]
    assert s["schema"] == "ladybug.solve/1"
    se = s["search"]
    assert se["reached"] and se["symbol"] == "win_lin" and se["by_query"] is not None, se
    assert se["flips"]["sat_missed"] == 0 and se["flips"]["failed"] == 0 and se["flips"]["sat_reached"] >= 1
    assert os.path.exists(se["input"])
    # The machine is at the target, the answer its input.
    assert r["symbol"] == "win_lin" and ok(hub, "status")["pc"] == r["pc"]
    win = s["queries"][se["by_query"]]
    assert win["replay"]["verdict"] == "reached" and win["changed"]
    # From the same start: check_lin's branch flipped.
    ok(hub, "snapshot", action="restore", name="main")
    lin = [x for x in s["path"]["listed"] if x["kind"] == "branch" and (x["symbol"] or "").startswith("check_lin+")]
    assert lin, s["path"]
    f = ok(hub, "solve", flip=f"{lin[-1]['pc']}#{lin[-1]['occurrence']}", solver="none", max_insns=200000)["solve"]
    q = f["queries"][0]
    assert q["result"] == "sat" and q["replay"]["verdict"] == "reached" and f["search"] is None, q
    # Asked wrongly: said so.
    _, err = call(hub, "solve", flip="check_lin", reach="win_lin")
    assert "one of flip" in err
    _, err = call(hub, "solve", reach="win_lin", sources=["disk"])
    assert "source" in err


def test_solve_mmio(hub, lb):
    """M33 FT-13: `solve` with `mmio` (emu's --sym-mmio): sym_mmio.c's
    poll is modelled a wait and win_wait behind it is reached. The models
    are the query's: after a snapshot restore a plain `solve` is the one
    a machine never asked with `mmio` gives (the proofreading's finding:
    the registry outlived the query, and the answer stayed the input)."""
    image = SYM_IMAGE.replace("fz-sym-", "fz-symmmio-")
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(image):
        pytest.skip("no fz-symmmio-cm.elf: make in tests/firmware/fuzz/arch")
    ok(hub, "open", machine=SYM_MACHINE, image=image, input_hex="00" * 64, report=False)
    assert ok(hub, "run", until_pc="main")["stop"]["symbol"] == "main"
    ok(hub, "snapshot", action="save", name="main")

    def plain():
        s = ok(hub, "solve", reach="win_wait", solver="none", max_insns=200000)["solve"]
        assert s["mmio"] is None
        se = s["search"]
        return se["reached"], se["runs"], len(s["queries"]), se["flips"], [q["changed"] for q in s["queries"]]

    before = plain()
    assert before[2] > 0, before
    ok(hub, "snapshot", action="restore", name="main")
    r = ok(hub, "solve", reach="win_wait", solver="none", max_insns=200000, mmio=True)
    s = r["solve"]
    assert s["search"]["reached"] and r["symbol"] == "win_wait" and r["sound"], s["search"]
    polls = [x for x in s["mmio"]["models"] if (x["symbol"] or "").startswith("sr_poll")]
    assert polls and polls[0]["wait"], s["mmio"]
    ok(hub, "snapshot", action="restore", name="main")
    assert plain() == before


LIAR = """d=$(dirname "$1"); n=$(cat "$d/count" 2>/dev/null || echo 0); echo $((n+1)) > "$d/count"
if [ "$n" != 0 ]; then echo unsat; exit 0; fi
printf 'sat\\n('
for x in $(grep -o 'declare-const v[0-9]*' "$1" | cut -d' ' -f2); do printf '(%s #x00)' "$x"; done
printf ')\\n'
"""


def test_solve_on_the_target_unsound_and_refused(hub, lb, tmp_path):
    """M33 FT-13 S3's proofreading: `run until_pc=X` then `solve reach=X`
    is reached by the seed at 0 instructions, the machine left on X; a
    solver whose first answer is a lie (every variable the seed's 0x00)
    makes the result `sound: false` with a warning naming the query; and
    what solve cannot do is refused, said once."""
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(SYM_IMAGE):
        pytest.skip("no fz-sym-cm.elf: make in tests/firmware/fuzz/arch")
    ok(hub, "open", machine=SYM_MACHINE, image=SYM_IMAGE, input_hex="00" * 16, report=False)
    at = ok(hub, "run", until_pc="main")
    assert at["stop"]["symbol"] == "main"
    before = ok(hub, "status")
    r = ok(hub, "solve", reach="main", solver="none")
    se = r["solve"]["search"]
    assert se["reached"] and se["by_query"] is None and se["generation"] == 0, se
    assert r["sound"] is True and r["retired"] == before["retired"] and r["pc"] == before["pc"]
    # A lying solver: caught, and said at the top.
    liar = tmp_path / "liar.sh"
    liar.write_text(LIAR)
    r = ok(hub, "solve", reach="win_lin", solver=f"sh {liar}", max_insns=200000)
    assert r["sound"] is False and "failed" in r["warning"], r.get("warning")
    assert r["solve"]["search"]["flips"]["failed"] == 1
    # Refused, the call named once.
    _, err = call(hub, "solve", reach="win_lin", max_insns=0)
    assert "max_insns" in err and err.count("lb_solve") <= 1, err
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    _, err = call(hub, "solve", reach="main")
    assert '"unmapped" is not "fuzz"' in err and err.count("lb_solve") <= 1, err


def test_fork_compare_keep(hub):
    if not hasattr(os, "fork"):
        pytest.skip("no os.fork")
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    ok(hub, "run", max_insns=20)
    ok(hub, "snapshot", action="save", name="early")
    f = ok(hub, "fork", **{"from": "early", "names": ["a", "b"]})
    assert [x["machine"] for x in f["forks"]] == ["a", "b"] and all(x["retired"] == 20 for x in f["forks"])
    ms = ok(hub, "machines")
    assert [m["machine"] for m in ms["machines"]] == ["main", "a", "b"]
    assert all(m["pid"] for m in ms["machines"][1:])
    # A fork runs on its own: main does not move.
    assert ok(hub, "run", target="a", max_insns=5)["retired"] == 25
    assert ok(hub, "status")["retired"] == 20
    c = ok(hub, "compare", goal={"output": "hello"}, run={"max_insns": 100000})
    assert c["schema"] == "ladybug.compare/1" and all(r["reached"] for r in c["results"]), c
    k = ok(hub, "keep", target="b")
    assert k["kept"] == "b" and set(k["closed"]) == {"main", "a"}
    assert ok(hub, "snapshot", action="restore", name="early")["retired"] == 20
    assert ok(hub, "run", max_insns=100000)["console"] == "hello\n"
    assert [m["machine"] for m in ok(hub, "machines")["machines"]] == ["b"]

def test_bdiff_two_versions(server, tmp_path):
    """M28 PK-3: the `bdiff` tool. hello against itself is the same; a copy
    whose greeting is patched prints differently and writes other bytes to
    the UART, but runs the same code: control flow the same."""
    lb = ladybug_bin()
    if not lb:
        pytest.skip("no ladybug binary beside the library")
    os.environ.setdefault("LADYBUG_BIN", lb)
    ok(server, "open", machine=MACHINE, image=IMAGE)
    same = ok(server, "bdiff", new=IMAGE, max_insns=5000)
    assert same["schema"] == "ladybug.bdiff/1" and same["exit_code"] == 0 and not same["diverged"]
    assert same["a"]["names"] == "symbols" and same["a"]["insns"] == same["b"]["insns"] > 50
    data = open(IMAGE, "rb").read()
    assert data.count(b"hello\n") == 1
    other = tmp_path / "jello.elf"
    other.write_bytes(data.replace(b"hello\n", b"jello\n"))
    d = ok(server, "bdiff", new=str(other), max_insns=5000)
    assert d["diverged"] and d["exit_code"] == 1
    assert d["control_flow"]["same"] and d["control_flow"]["divergences"] == []
    assert not d["output"]["same"] and d["output"]["first"] == 0 and d["output"]["b"].startswith("jello")
    assert d["device"]["first"]["a"]["value"].endswith("68") and d["device"]["first"]["b"]["value"].endswith("6a")
    assert d["device"]["first"]["a"]["symbol"].startswith("uart_putc")
    _, msg = call(server, "bdiff", new=str(tmp_path / "missing.elf"))
    assert "no image" in msg


# -- M32 BUG-4: nothing a client sends ends the session -------------------------


def test_a_malformed_call_is_a_protocol_error_not_an_exit(server):
    """A `name` that is a list (unhashable: a TypeError before), arguments
    the tool's inputSchema refuses, a line nested past the recursion limit,
    a result json.dumps refuses, an exception anywhere in dispatch: each is
    a JSON-RPC error carrying the request's id, and the server goes on."""
    r = rpc(server, "tools/call", {"name": ["run"]}, id_=11)
    assert r["id"] == 11 and r["error"]["code"] == -32602
    r = rpc(server, "tools/call", {"name": "open", "arguments": {}}, id_=12)
    assert r["error"]["code"] == -32602 and "image" in r["error"]["message"]
    r = rpc(server, "tools/call", {"name": "run", "arguments": {"max_insns": [1]}}, id_=13)
    assert r["error"]["code"] == -32602 and "max_insns" in r["error"]["message"]
    r = rpc(server, "tools/call", {"name": "run", "arguments": {"no_such": 1}}, id_=14)
    assert r["error"]["code"] == -32602 and "no_such" in r["error"]["message"]
    r = rpc(server, "tools/call", {"name": "breakpoint", "arguments": {"action": "jump"}}, id_=15)
    assert r["error"]["code"] == -32602 and "action" in r["error"]["message"]

    # A result json.dumps refuses, and an exception outside any tool.
    orig_call = server.s.call
    server.s.call = lambda name, args: {"x": {1, 2}}
    try:
        r = rpc(server, "tools/call", {"name": "status"}, id_=16)
    finally:
        server.s.call = orig_call
    assert r["id"] == 16 and r["error"]["code"] == -32603
    orig = server.dispatch

    def boom(*a):
        raise KeyError("boom")

    server.dispatch = boom
    try:
        r = rpc(server, "ping", id_=17)
    finally:
        server.dispatch = orig
    assert r["id"] == 17 and r["error"]["code"] == -32603

    out = io.BytesIO()
    server.out = out
    deep = b"[" * 200000 + b"]" * 200000
    nested = (b'{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"open","arguments":'
              b'{"image":"x","machine_json":' + b'{"a":' * 50000 + b"1" + b"}" * 50000 + b"}}}")
    server.serve([deep + b"\n", nested + b"\n", b'{"jsonrpc":"2.0","id":19,"method":"ping"}\n'])
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert lines[0]["error"]["code"] == -32700
    # Parsed or not (the decoder's depth limit varies), an answer.
    assert "error" in lines[1] or lines[1]["result"]["isError"]
    assert lines[-1] == {"jsonrpc": "2.0", "id": 19, "result": {}}


def test_open_that_fails_keeps_the_open_machine(server, tmp_path):
    """`open` builds the new machine before closing the old one: a machine
    file that does not parse costs nothing."""
    ok(server, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    ok(server, "run", max_insns=20)
    ok(server, "snapshot", action="save", name="at20")
    ok(server, "breakpoint", action="add", address="uart_putc")
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json")
    _, err = call(server, "open", machine=str(bad), image=IMAGE)
    assert err and "cannot open the machine" in err
    st = ok(server, "status")
    assert st["retired"] == 20 and st["machine"] == MACHINE
    assert [s["name"] for s in st["snapshots"]] == ["at20"] and len(st["breakpoints"]) == 1
    r = ok(server, "run", max_insns=100000)
    assert r["stop"]["kind"] == "pc_breakpoint"


def test_reload_and_hle_that_fail_keep_the_machine(server, tmp_path):
    """`reload` and `hle` build before they close: a model that does not
    load leaves the machine as it was, state and all."""
    ok(server, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    ok(server, "run", max_insns=30)
    _, err = call(server, "reload", plugins=[str(tmp_path / "missing.lua")])
    assert err
    st = ok(server, "status")
    assert st["retired"] == 30 and st["plugins"] == [] and st["reloads"] == 0
    broken = tmp_path / "broken.lua"
    broken.write_text("this is not lua")
    _, err = call(server, "hle", library=str(broken))
    assert err and err.startswith("hle:")
    st = ok(server, "status")
    assert st["retired"] == 30 and st["machine"] == MACHINE
    assert ok(server, "run", max_insns=100000)["console"] == "hello\n"


# -- M32 BUG-4: forks ------------------------------------------------------------


def test_keep_takes_the_fork_where_it_ran(hub):
    """`keep` saves the fork's state before writing out its in-memory
    snapshots (each a goto): a fork run on to 35 is kept at 35, not at its
    snapshot's 20."""
    if not hasattr(os, "fork"):
        pytest.skip("no os.fork")
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    ok(hub, "run", max_insns=20)
    ok(hub, "snapshot", action="save", name="early")
    ok(hub, "fork", names=["a"])
    assert ok(hub, "run", target="a", max_insns=15)["retired"] == 35
    k = ok(hub, "keep", target="a")
    assert k["retired"] == 35
    assert ok(hub, "status")["retired"] == 35
    assert ok(hub, "snapshot", action="restore", name="early")["retired"] == 20


def test_compare_that_fails_leaves_no_reply_behind(hub):
    """A compare whose in-process run raises something other than a tool
    error must not leave the forks' replies in their pipes: each later
    call to a fork gets its own answer."""
    if not hasattr(os, "fork"):
        pytest.skip("no os.fork")
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    ok(hub, "run", max_insns=20)
    ok(hub, "fork", names=["a", "b"])
    call(hub, "compare", run={"max_insns": 1000, "console_in": "€"})
    for t in ("a", "b"):
        st = ok(hub, "status", target=t)
        assert st["schema"] == "ladybug.session/1" and st["retired"] == 20, st
        assert ok(hub, "run", target=t, max_insns=5)["retired"] == 25


def test_a_dead_fork_is_reaped(hub):
    """A fork that died is waited for (no zombie) and says so."""
    import signal

    if not hasattr(os, "fork"):
        pytest.skip("no os.fork")
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    f = ok(hub, "fork", names=["a"])
    pid = f["forks"][0]["pid"]
    os.kill(pid, signal.SIGKILL)
    _, err = call(hub, "status", target="a")
    assert err and "gone" in err
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    _, err = call(hub, "status", target="a")
    assert err


def test_a_machine_holding_a_host_port_is_closed_before_its_successor(tmp_path, monkeypatch):
    """PLAN.md M32 BUG-4 (the proofreader's finding): `_replace` built the
    new machine with the old one open. A USB/IP server cannot bind its
    address twice (TCP, @abstract), and on a socket path the old one's
    close unlinked the new one's socket. Such a machine is closed first."""
    from ladybug import mcp
    usb = tmp_path / "usb.json"
    usb.write_text(json.dumps({"peripherals": [{"name": "otg_fs", "usb": {"usbip": "127.0.0.1:3240"}}]}))
    net = tmp_path / "net.json"
    net.write_text(json.dumps({"peripherals": [{"name": "eth", "net": {"socket": "peer.sock"}}]}))
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({"peripherals": [{"name": "eth", "net": {"pcap": "eth.pcap"}}]}))
    assert mcp.Session._holds_host_port({"machine": str(usb)})
    assert mcp.Session._holds_host_port({"machine": str(net)})
    assert not mcp.Session._holds_host_port({"machine": str(plain)})
    assert not mcp.Session._holds_host_port({"machine": str(tmp_path / "missing.json")})

    events = []

    class Fake:
        def __init__(self, name):
            self.name = name

        def close(self):
            events.append(("close", self.name))

    s = mcp.Session(str(tmp_path / "w"))
    for old, new, closed_first in ((usb, usb, True), (plain, usb, True), (usb, plain, True), (plain, plain, False)):
        events.clear()
        s.m, s.args = Fake("old"), {"machine": str(old)}

        def build():
            events.append(("build", None))
            s.m = Fake("new")
        monkeypatch.setattr(s, "_build", build)
        s._replace({"machine": str(new)}, fresh=False)
        want = [("close", "old"), ("build", None)] if closed_first else [("build", None), ("close", "old")]
        assert events == want, (old.name, new.name, events)


# -- linked sets (PLAN.md M33 FT-12 stage 2) ---------------------------------------

TALKER = """
local peer = {}
function peer.create(dev, args)
  if args.every then dev:schedule(0, args.every) end
  return { every = args.every, n = 0, line = "" }
end
function peer.tick(self, dev, key, now)
  if key == 0 then
    dev:console_write("tick " .. self.n .. "\\n")
    self.n = self.n + 1
    dev:schedule(0, now + self.every)
    return
  end
  while true do
    local b = dev:console_read()
    if not b then break end
    if b == 10 then
      dev:log("got '" .. self.line .. "' at " .. now)
      self.line = ""
    else
      self.line = self.line .. string.char(b)
    end
  end
end
function peer.read() return 0 end
function peer.write() end
return { name = "talker", models = { peer = peer } }
"""


def link_env(lb, tmp_path):
    binary = os.environ.get("LADYBUG_BIN") or os.path.join(os.path.dirname(os.path.dirname(LIB)), "bin", "ladybug")
    if not os.path.exists(binary):
        pytest.skip(f"no {binary}")
    os.environ.setdefault("LADYBUG_BIN", binary)
    script = tmp_path / "talker.lua"
    script.write_text(TALKER)
    return str(script)


def test_link_open_run_log_snapshot(server, lb, tmp_path):
    """A set of two scripted peers over a UART: opened from its members,
    run in pieces, its link log read, snapshotted, run on, restored and
    run again to the same bytes."""
    script = link_env(lb, tmp_path)
    assert "link" in {t["name"] for t in rpc(server, "tools/list")["result"]["tools"]}
    o = ok(server, "link", action="open",
           members={"p": {"script": script, "args": {"every": 1_000_000}}, "q": {"script": script}},
           links=[{"kind": "uart", "ends": ["p:tty", "q:tty"], "baud": 115200}])
    assert o["schema"] == "ladybug.link-set/1" and o["set"] == "set" and o["time_ns"] == 0 and o["ended"] is None
    assert [(m["name"], m["kind"], m["stopped"]) for m in o["members"]] == [("p", "peer", False), ("q", "peer", False)]
    assert o["links"][0]["kind"] == "uart" and o["links"][0]["ends"] == ["p:tty", "q:tty"]
    assert o["quantum_ns"] == o["links"][0]["latency_ns"] == 86805

    # "tick 0\n" leaves at 1 ms, a character every 86805 ns: the line is
    # in at 1 ms + 7 characters.
    r = ok(server, "link", action="run", for_ns=2_700_000)
    assert r["time_ns"] == 2_700_000 and r["ended"] == "max_time" and r["exit_code"] == 0
    q = {m["name"]: m for m in r["members"]}["q"]
    assert q["console"] == f"[q] got 'tick 0' at {1_000_000 + 7 * 86805}\n[q] got 'tick 1' at {2_000_000 + 7 * 86805}\n"
    assert q["events"] == 14 and r["links"][0]["bytes"] == [14, 0]

    lg = ok(server, "link", action="log")
    assert [(e["end"], e["arrivals"]) for e in lg["ends"]] == [("p:tty", 0), ("q:tty", 14)] and lg["pcaps"] == []
    lg = ok(server, "link", action="log", end="q:tty", limit=7)
    assert lg["total"] == 14 and "".join(a["text"] for a in lg["arrivals"]) == "tick 0\n"
    assert [a["clock"] for a in lg["arrivals"]] == [1_000_000 + (i + 1) * 86805 for i in range(7)]
    assert lg["set_end"] == {"time_ns": 2_700_000, "why": "max_time"} and os.path.exists(lg["file"])
    lg = ok(server, "link", action="log", end="q:tty", **{"from": 7})
    assert "".join(a["text"] for a in lg["arrivals"]) == "tick 1\n"

    sv = ok(server, "link", action="snapshot", snapshot="save", name="two")
    assert sv["saved"] == "two" and sv["snapshots"] == [{"name": "two", "time_ns": 2_700_000}]
    with open(sv["snapshot_file"], "rb") as f:
        assert f.read(8) == b"LBLINK\0\0"
    first = ok(server, "link", action="run", until_ns=5_200_000)
    q1 = {m["name"]: m for m in first["members"]}["q"]
    # Only what is new since the last run.
    assert q1["console"] == "".join(f"[q] got 'tick {n}' at {(n + 1) * 1_000_000 + 7 * 86805}\n" for n in (2, 3))
    assert first["time_ns"] == 5_200_000
    log1 = open(ok(server, "link", action="log", end="q:tty")["file"], "rb").read()

    back = ok(server, "link", action="snapshot", snapshot="restore", name="two")
    assert back["restored"] == "two" and back["time_ns"] == 2_700_000
    # The log is the restored state's, not the later run's.
    lg = ok(server, "link", action="log", end="q:tty")
    assert lg["total"] == 14 and lg["set_end"] == {"time_ns": 2_700_000, "why": "max_time"}
    assert ok(server, "link", action="log")["ends"][1]["arrivals"] == 14
    # A snapshot that cannot be written where asked is an error, and not taken.
    _, err = call(server, "link", action="snapshot", snapshot="save", name="lost", file=str(tmp_path / "no" / "dir" / "x.lblink"))
    assert "cannot write the snapshot to" in err and "no snapshot was saved" in err and "Errno" not in err
    assert [x["name"] for x in ok(server, "link", action="status")["snapshots"]] == ["two"]
    _, err = call(server, "link", action="run", for_ns=-5)
    assert "for_ns is negative" in err
    # In other pieces: the same run.
    ok(server, "link", action="run", for_ns=1_000_000)
    again = ok(server, "link", action="run", until_ns=5_200_000)
    q2 = {m["name"]: m for m in again["members"]}["q"]
    assert q2["console_total"] == q1["console_total"] and q2["events"] == q1["events"]
    assert again["links"] == first["links"]
    assert open(ok(server, "link", action="log", end="q:tty")["file"], "rb").read() == log1

    _, err = call(server, "link", action="run", until_ns=1)
    assert "past until_ns" in err
    _, err = call(server, "link", action="snapshot", snapshot="restore", name="nope")
    assert "no snapshot 'nope'" in err
    _, err = call(server, "link", action="log", end="x:y")
    assert "no end 'x:y'" in err
    st = ok(server, "link", action="status")
    assert st["time_ns"] == 5_200_000 and st["snapshots"][0]["name"] == "two"
    d = os.path.dirname(sv["snapshot_file"])
    assert ok(server, "link", action="close") == {"closed": "set"}
    assert not os.path.exists(d)
    _, err = call(server, "link", action="run")
    assert "no linked set is open" in err
    # The one-machine tools never saw it.
    assert ok(server, "status")["image"] is None


def test_link_a_machine_and_a_peer_and_refusals(hub, lb, tmp_path):
    """A machine (the example firmware) with a peer on its UART, through
    the hub and beside an open machine; a link file that cannot be set up
    is a tool error and leaves nothing behind."""
    script = link_env(lb, tmp_path)
    ok(hub, "open", machine=MACHINE, image=IMAGE, plugin_dirs=[PLUGINS])
    before = ok(hub, "status")["retired"]
    lf = tmp_path / "pair.json"
    lf.write_text(json.dumps({"link": 1, "members": {"a": {"machine": MACHINE, "image": IMAGE, "hz": 1_000_000},
                                                     "p": {"script": str(script)}},
                              "links": [{"kind": "uart", "ends": ["a:uart0", "p:tty"], "baud": 115200}], "stop": "a"}))
    o = ok(hub, "link", action="open", file=str(lf), set="pair")
    assert o["file"] == str(lf) and [m["kind"] for m in o["members"]] == ["machine", "peer"]
    # The firmware writes "hello\n" to its UART -- the link -- and halts:
    # the set stops at the next boundary, bytes still on the wire.
    r = ok(hub, "link", action="run", set="pair")
    a = r["members"][0]
    assert r["ended"] == "stopped" and r["time_ns"] % r["quantum_ns"] == 0 and a["stopped"] and a["stop"]["kind"] == "halt"
    assert a["retired"] > 0 and a["console"] == "" and r["links"][0]["bytes"] == [6, 0]
    # Stopped is stopped: more time changes nothing.
    r2 = ok(hub, "link", action="run", set="pair", for_ns=1_000_000)
    assert r2["time_ns"] == r["time_ns"] and r2["ended"] == "stopped"
    # A second set beside it; `set` says which.
    ok(hub, "link", action="open", set="solo", members={"p": {"script": script, "args": {"every": 500_000}}}, links=[])
    _, err = call(hub, "link", action="run", for_ns=1)
    assert "which set?" in err
    assert ok(hub, "link", action="run", set="solo", for_ns=2_000_000)["members"][0]["events"] == 3
    assert [s["set"] for s in ok(hub, "link", action="list")["sets"]] == ["pair", "solo"]
    _, err = call(hub, "link", action="open", set="pair", file=str(lf))
    assert "is open" in err

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"link": 1, "members": {"a": {"machine": MACHINE, "image": IMAGE, "hz": 1_000_000},
                                                      "p": {"script": str(script)}},
                               "links": [{"kind": "uart", "ends": ["a:uart9", "p:tty"]}]}))
    _, err = call(hub, "link", action="open", file=str(bad), set="bad")
    assert "ladybug link failed (exit 3)" in err and "uart9" in err
    _, err = call(hub, "link", action="open", set="bad2", members={"p": {"script": str(tmp_path / "none.lua")}})
    assert "none.lua" in err
    assert [s["set"] for s in ok(hub, "link", action="list")["sets"]] == ["pair", "solo"]
    # The open machine is where it was.
    assert ok(hub, "status")["retired"] == before


SPINNER = """
local peer = {}
function peer.create(dev, args) dev:schedule(0, 1000) return { n = 0 } end
function peer.tick(self, dev, key, now)
  if key == 0 then
    dev:console_write("x")
    dev:schedule(0, now + 100000)
  else
    while dev:console_read() do self.n = self.n + 1 end
  end
end
function peer.read() return 0 end
function peer.write() end
return { name = "spinner", models = { peer = peer } }
"""


def test_link_pieces_are_one_run_and_a_failed_run_changes_nothing(server, lb, tmp_path):
    """The example firmware and a peer: run in pieces that end off the
    slice's grid -- one of them after the firmware has halted and before
    the boundary the set sees it at -- the set ends where the run in one
    piece ends, with the same link log (PLAN.md M33 FT-12 proofreading, 1).
    A run killed at its timeout leaves state, logs and pcap as before."""
    script = link_env(lb, tmp_path)
    members = {"a": {"machine": MACHINE, "image": IMAGE, "hz": 1_000_000}, "p": {"script": script}}
    links = [{"kind": "uart", "ends": ["a:uart0", "p:tty"], "baud": 115200}]
    whole = ok(server, "link", action="open", set="whole", members=members, links=links, stop="a")
    one = ok(server, "link", action="run", set="whole")
    assert one["ended"] == "stopped" and one["time_ns"] % one["quantum_ns"] == 0
    end, q = one["time_ns"], one["quantum_ns"]
    log_one = open(ok(server, "link", action="log", set="whole", end="p:tty")["file"], "rb").read()

    ok(server, "link", action="open", set="pieces", members=members, links=links, stop="a")
    # Into the last slice (the firmware halts in it), then 1 ns short of
    # the end, then on: stopped only at the boundary.
    r = ok(server, "link", action="run", set="pieces", until_ns=end - q + 1)
    assert r["ended"] == "max_time" and r["time_ns"] == end - q + 1
    r = ok(server, "link", action="run", set="pieces", until_ns=end - 1)
    a = r["members"][0]
    assert r["ended"] == "max_time" and r["time_ns"] == end - 1 and a["stopped"] and a["stop_ns"] == end
    r = ok(server, "link", action="run", set="pieces", for_ns=5 * q)
    assert r["ended"] == "stopped" and r["time_ns"] == end
    a1, a2 = one["members"][0], r["members"][0]
    assert {k: a1[k] for k in ("stop", "stop_ns", "clock", "retired", "console_total")} == \
        {k: a2[k] for k in ("stop", "stop_ns", "clock", "retired", "console_total")}
    assert r["links"] == one["links"]
    assert open(ok(server, "link", action="log", set="pieces", end="p:tty")["file"], "rb").read() == log_one

    # Two peers that never stop: a run to a time it cannot reach
    # is killed at its timeout, and nothing has moved.
    spin = tmp_path / "spin.lua"
    spin.write_text(SPINNER)
    ok(server, "link", action="open", set="spin", members={"p": {"script": str(spin)}, "q": {"script": str(spin)}},
       links=[{"kind": "uart", "ends": ["p:tty", "q:tty"], "baud": 115200}])
    ok(server, "link", action="run", set="spin", for_ns=1_000_000)
    before = ok(server, "link", action="log", set="spin", end="q:tty")
    raw = open(before["file"], "rb").read()
    _, err = call(server, "link", action="run", set="spin", until_ns=10**15, timeout=0.5)
    assert "more than 0.5 s" in err and "as before the call" in err
    after = ok(server, "link", action="log", set="spin", end="q:tty")
    assert after == before and open(after["file"], "rb").read() == raw
    assert ok(server, "link", action="status", set="spin")["time_ns"] == 1_000_000
    assert ok(server, "link", action="run", set="spin", for_ns=1_000_000)["time_ns"] == 2_000_000
