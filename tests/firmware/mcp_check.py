#!/usr/bin/env python3
"""`ladybug mcp` and `ladybug diff` on real firmware (PLAN.md M27 AG-4/AG-5),
driven the way an agent drives them: a scripted MCP client talking JSON-RPC
to a `ladybug mcp` process over its stdin and stdout.

  mcp_check.py --ladybug L [--keep DIR]

  protocol   initialize (2025-11-25) and tools/list; server/discover and a
             request at an unknown version (2026-07-28's -32022); a tool
             that fails is a tool error and the session carries on
  plc        the P2IM PLC (STM32F4 HAL; its Fuzzware machine with
             "unmapped": "log"): open, snapshot, run until unmodelled
             (RCC at SystemInit), the report's stuck poll (PWR.CSR bit 16);
             scaffold models from the session's report, open them, run:
             stuck on bit 17; edit the PWR model to hold bit 17 too, reload,
             restore the snapshot, rerun: past it
  upy        MicroPython on the micro:bit (nRF51, no models) with the
             trimmed nRF51 SVD: the report names the stuck poll
             CLOCK.EVENTS_LFCLKSTARTED
  diff       tests/firmware/riscv's t_alu on the 16550 model with LSR's
             bit 7 planted: `diff` against QEMU (qemu:riscv) and against a
             recorded trace finds the planted read -- the LSR load, x15
             0xe0 against 0x60, the read of 0x10000005 the last device
             access -- and the unplanted model agrees with QEMU; `ladybug
             diff` on the command line says the same (exit 1)
  fuzz       the `fuzz` tool on FZ-4's Cortex-M heap target
             (tests/firmware/fuzz/arch/heap.c), sanitized, with CmpLog:
             the planted overflow as a triaged bucket (PLAN.md M28 FZ-5)
  robust     PLAN.md M32 BUG-4: malformed calls and JSON nested past the
             parser's depth are JSON-RPC errors, not an exit; an `open` or
             `reload` that fails keeps the machine; after a compare cut
             short each fork answers its own call; a dead fork is waited
             for; `keep` takes a fork where it ran to

Exit 2 (skipped) without the images (firmware/fetch.sh; `make` in
tests/firmware/riscv) or qemu-system-riscv32.
"""
from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
PLC = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf")
UPY = os.path.join(IMG, "cortex-m/micropython-microbit.elf")
NRF_SVD = os.path.join(HERE, "svd", "nrf51-trimmed.svd")
RV_ALU = os.path.join(HERE, "riscv", "build", "t_alu.elf")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


class Client:
    """An MCP client on a `ladybug mcp` process's stdio."""

    def __init__(self, lb, errlog):
        self.p = subprocess.Popen([lb, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog)
        self.next_id = 1
        self.buf = b""
        self.other = []  # replies to no request of ours (a parse error's, id null)

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def request(self, method, params=None, timeout=900):
        i = self.next_id
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": i, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        end = time.time() + timeout
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                reply = json.loads(line)
                if isinstance(reply, dict) and reply.get("id") == i:
                    return reply
                self.other.append(reply)
            left = end - time.time()
            if left <= 0 or not select.select([self.p.stdout], [], [], left)[0]:
                raise TimeoutError(f"no reply to {method} within {timeout} s")
            chunk = os.read(self.p.stdout.fileno(), 1 << 20)
            if not chunk:
                raise EOFError(f"the server exited ({self.p.poll()}) before answering {method}")
            self.buf += chunk

    def tool(self, tool, /, timeout=900, **args):
        """(structured result, None) or (None, the tool error's text)."""
        r = self.request("tools/call", {"name": tool, "arguments": args}, timeout)
        if "error" in r:
            return None, f"protocol error {r['error']}"
        res = r["result"]
        if res.get("isError"):
            return None, res["content"][0]["text"]
        return res["structuredContent"], None

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(30)
        except Exception:  # noqa: BLE001
            self.p.kill()
            self.p.wait()
        return self.p.returncode


def poll(report, addr):
    return next((p for p in report.get("patterns", []) if p.get("kind") == "poll" and p.get("address") == addr), None)


def t_protocol(c):
    r = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "mcp_check", "version": "1"}})
    c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    res = r.get("result", {})
    tools = c.request("tools/list").get("result", {}).get("tools", [])
    check(res.get("protocolVersion") == "2025-11-25" and res.get("serverInfo", {}).get("name") == "ladybug"
          and len(tools) >= 18,
          f"protocol: initialize -> {res.get('protocolVersion')}, {len(tools)} tools")
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    d = c.request("server/discover", {"_meta": meta}).get("result", {})
    bad = c.request("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "1999-01-01"}})
    check(d.get("resultType") == "complete" and "2026-07-28" in d.get("supportedVersions", [])
          and bad.get("error", {}).get("code") == -32022,
          f"protocol: server/discover -> {d.get('supportedVersions')}; an unknown version -> "
          f"{bad.get('error', {}).get('code')}")
    _, err = c.tool("run")
    _, err2 = c.tool("open", image="/nonexistent.elf")
    check(err and "no machine is open" in err and err2 and "no image" in err2,
          f"protocol: tool errors, not a dead server: {err!r}; {err2!r}")


def t_plc(c, tmp):
    m = json.load(open(os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")))
    m["unmapped"] = "log"
    plc = os.path.join(tmp, "plc.json")
    json.dump(m, open(plc, "w"), indent=1)
    s, err = c.tool("open", machine=plc, image=PLC)
    check(s and s.get("arch") == "arm-m" and s.get("report"), f"plc: open: {err or (s['arch'], s['pc'], s['symbol'])}")
    if not s:
        return
    c.tool("snapshot", action="save", name="reset")
    r, err = c.tool("run", until_unmodelled=True, max_insns=2_000_000)
    st = (r or {}).get("stop", {})
    check(st.get("kind") == "unmodelled" and st.get("address") == "0x40023800" and st.get("symbol") == "SystemInit+0x2"
          and r.get("exit_code") == 4,
          f"plc: run until unmodelled: {err or st.get('text')} ({st.get('symbol')})")
    c.tool("snapshot", action="restore", name="reset")
    r, err = c.tool("run", max_insns=2_000_000)
    rep, _ = c.tool("mmio_report")
    p = poll(rep or {}, "0x40007004") or {}
    check(r and r["stop"]["kind"] == "budget" and p.get("stuck") and p.get("mask") == "0x00010000"
          and r.get("report_patterns"),
          f"plc: the report: {p.get('summary')}")
    r2 = os.path.join(tmp, "plc-r2")
    # The stub-editing story (M27 AG-4): stubs, not the library (M28 RH-1).
    sc, err = c.tool("scaffold", out=r2, library=False)
    bases = sorted(x["base"] for x in (sc or {}).get("plugins", []))
    check(bases == ["0x40007000", "0x40023000"], f"plc: scaffold from the session's report: {err or bases}")
    if not sc:
        return
    s, err = c.tool("open", machine=r2, image=PLC)
    c.tool("snapshot", action="save", name="reset")
    r, _ = c.tool("run", max_insns=2_000_000)
    rep, _ = c.tool("mmio_report")
    p = poll(rep or {}, "0x40007004") or {}
    check(s and p.get("stuck") and p.get("mask") == "0x00020000",
          f"plc: with the models: {err or p.get('summary')}")
    # The edit an agent makes: hold bit 17 as well, reload, go back, rerun.
    pwr = os.path.join(r2, "periph_dev_40007000.lua")
    src = open(pwr).read()
    want = "  [0x004] = 0x00010000, -- guess\n"
    check(want in src, "plc: the PWR model holds bit 16 at 0x004")
    open(pwr, "w").write(src.replace(want, "  [0x004] = 0x00030000, -- bit 17 too (ODSWRDY)\n"))
    rl, err = c.tool("reload")
    back, err2 = c.tool("snapshot", action="restore", name="reset")
    r, _ = c.tool("run", max_insns=2_000_000)
    rep, _ = c.tool("mmio_report", patterns_only=True)
    p = poll(rep or {}, "0x40007004") or {}
    check(rl and rl.get("state") == "kept" and back and back.get("retired") == 0 and r
          and not p.get("stuck"),
          f"plc: edit, reload, restore, rerun: {err or err2 or (p.get('summary') or 'no poll on PWR.CSR')}; "
          f"stop {r and r['stop']['text']} at {r and r['stop']['symbol']}")


def t_upy(c, tmp):
    m = json.load(open(os.path.join(HERE, "machines", "nrf51-microbit.json")))
    m["peripherals"] = []
    for r in m["memory"]:
        r.pop("writes", None)
    nrf = os.path.join(tmp, "nrf51.json")
    json.dump(m, open(nrf, "w"), indent=1)
    s, err = c.tool("open", machine=nrf, image=UPY, svd=NRF_SVD)
    r, err2 = c.tool("run", max_insns=300_000)
    rep, _ = c.tool("mmio_report")
    p = poll(rep or {}, "0x40000104") or {}
    check(s and r and p.get("register") == "CLOCK.EVENTS_LFCLKSTARTED" and p.get("stuck"),
          f"upy: {err or err2 or p.get('summary')}")


def planted(tmp):
    """riscv-virt-bare with the 16550's LSR reading bit 7 set."""
    src = open(os.path.join(ROOT, "plugins", "ns16550.lua")).read()
    line = "    local ret = u.lsr\n"
    if src.count(line) != 1:
        return None
    lua = os.path.join(tmp, "ns16550-planted.lua")
    open(lua, "w").write(src.replace(line, "    local ret = u.lsr | 0x80\n"))
    m = json.load(open(os.path.join(ROOT, "machines", "riscv-virt-bare.json")))
    m["peripherals"][0]["plugin"] = lua
    path = os.path.join(tmp, "riscv-planted.json")
    json.dump(m, open(path, "w"), indent=1)
    return path


def the_plant(d):
    """Is this divergence the planted one?"""
    dv = (d or {}).get("divergence") or {}
    last = (dv.get("mmio") or [{}])[-1]
    return (d and d.get("diverged") and dv.get("differing") == ["x15"]
            and dv["ladybug"]["registers"].get("x15") == "0x000000e0"
            and dv["reference"]["registers"].get("x15") == "0x00000060"
            and last.get("address") == "0x10000005" and last.get("access") == "read"
            and last.get("value") == "0xe0" and last.get("index") == dv.get("index"))


def t_diff(c, lb, tmp):
    bad = planted(tmp)
    if not check(bad, "diff: the 16550 model's LSR read, to plant a divergence in"):
        return
    good = os.path.join(ROOT, "machines", "riscv-virt-bare.json")
    s, err = c.tool("open", machine=good, image=RV_ALU)
    same, err = c.tool("diff", reference="qemu:riscv", max_insns=20000)
    check(same and not same["diverged"] and same["compared"] == 20000,
          f"diff: the model as it is against QEMU: {err or same['compared']} instructions agree")
    rec = os.path.join(tmp, "good.lbt")
    subprocess.run(["timeout", "-s", "KILL", "120", lb, "emu", "-M", good, "--trace-out", rec, "--max-insns", "20000",
                    RV_ALU], capture_output=True)
    c.tool("open", machine=bad, image=RV_ALU)
    d, err = c.tool("diff", reference="qemu:riscv", max_insns=20000)
    dv = (d or {}).get("divergence") or {}
    check(the_plant(d), f"diff: planted, against QEMU: {err or ''}instruction {dv.get('index')} at {dv.get('pc')} "
                        f"({dv.get('symbol')}): {dv.get('differing')}, after {(dv.get('mmio') or [{}])[-1]}")
    d2, err = c.tool("diff", reference=f"trace:{rec}", max_insns=20000)
    dv2 = (d2 or {}).get("divergence") or {}
    check(the_plant(d2) and dv2.get("index") == dv.get("index")
          and (dv2.get("reference_mmio") or [{}])[-1].get("value") == "0x60",
          f"diff: planted, against a recorded trace: instruction {dv2.get('index')}, the recorded read "
          f"{(dv2.get('reference_mmio') or [{}])[-1].get('value')}")
    r = subprocess.run(["timeout", "-s", "KILL", "600", lb, "diff", "-M", bad, RV_ALU, "--ref", f"trace:{rec}",
                        "--max-insns", "20000"], capture_output=True, text=True)
    try:
        cli = json.loads(r.stdout)
    except ValueError:
        cli = {}
    check(r.returncode == 1 and the_plant(cli) and cli["divergence"]["index"] == dv.get("index"),
          f"diff: `ladybug diff` exits {r.returncode} with the same divergence")


HEAP_CM = os.path.join(HERE, "fuzz", "arch", "build", "fz-heap-cm.elf")


def t_fuzz(c):
    """PLAN.md M28 FZ-5: the `fuzz` tool on FZ-4's Cortex-M heap target,
    sanitized, from a well-formed packet: the planted overflow, bucketed,
    minimised, with its allocation's call site."""
    seed = (b"\x01\0\0\0" + b"N\x04abcdO\x07V").ljust(52, b"\0").hex()
    s, err = c.tool("open", machine=os.path.join(HERE, "fuzz", "machines", "fz-heap-cm.json"), image=HEAP_CM,
                    report=False)
    if not check(s, f"fuzz: open the heap target: {err or 'ok'}"):
        return
    f, err = c.tool("fuzz", seeds=[seed], iters=2000, seed=1, max_insns=20000, sanitize=True, cmplog=True)
    crashes = (f or {}).get("crashes") or []
    hbo = [b for b in crashes if b.get("class") == "heap-buffer-overflow"]
    san = (hbo[0].get("sanitizer") or {}) if hbo else {}
    chunk = san.get("chunk") or {}
    check(f and f.get("schema") == "ladybug.fuzz/1" and hbo and chunk.get("size") == 12
          and (chunk.get("allocated_by") or [{}])[0].get("symbol", "").startswith("parse")
          and os.path.exists(hbo[0].get("minimized", "")),
          f"fuzz: {err or ''}{len(crashes)} bucket(s) from {(f or {}).get('crashing_execs')} crashing execs; "
          f"the overflow at {san.get('pc')} ({san.get('symbol')}) into a {chunk.get('size')}-byte chunk allocated "
          f"by {(chunk.get('allocated_by') or [{}])[0].get('symbol')}")


def t_robust(c, tmp):
    """PLAN.md M32 BUG-4, each as the audit ran it: what a client sends
    cannot end the session, a machine that does not load costs nothing,
    and forks answer their own calls."""
    good = os.path.join(ROOT, "machines", "riscv-virt-bare.json")
    r = c.request("tools/call", {"name": ["run"], "arguments": {}})
    r2 = c.request("tools/call", {"name": "run", "arguments": {"max_insns": [1]}})
    r3 = c.request("tools/call", {"name": "open", "arguments": {"machine": good}})
    check(r.get("error", {}).get("code") == -32602 and r2.get("error", {}).get("code") == -32602
          and "image" in r3.get("error", {}).get("message", ""),
          f"robust: a list for `name`, a list for max_insns, no image: -32602 "
          f"({r.get('error')}; {r2.get('error')}; {r3.get('error')})")
    c.p.stdin.write(b'{"a":' * 1000000 + b"1" + b"}" * 1000000 + b"\n")
    c.p.stdin.flush()
    pong = c.request("ping")
    check(pong.get("result") == {} and any(isinstance(o, dict) and o.get("error", {}).get("code") == -32700
                                           for o in c.other),
          f"robust: JSON nested a million deep is a parse error, and the server answers on ({c.other[-1:]})")

    s, err = c.tool("open", machine=good, image=RV_ALU)
    if not check(s, f"robust: open t_alu ({err})"):
        return
    c.tool("run", max_insns=50)
    c.tool("snapshot", action="save", name="at50")
    bad = os.path.join(tmp, "bad-machine.json")
    with open(bad, "w") as f:
        f.write("{ not json")
    _, err = c.tool("open", machine=bad, image=RV_ALU)
    st, _ = c.tool("status")
    check(err and st and st.get("retired") == 50 and [x["name"] for x in st.get("snapshots", [])] == ["at50"],
          f"robust: an `open` that fails leaves the machine at 50, its snapshot kept ({err!r}; "
          f"{st and st.get('retired')})")
    _, err = c.tool("reload", plugins=[os.path.join(tmp, "missing.lua")])
    st, _ = c.tool("status")
    check(err and st and st.get("retired") == 50 and st.get("plugins") == [],
          f"robust: a `reload` that fails leaves the machine as it was ({st and st.get('retired')})")

    f, err = c.tool("fork", count=3, names=["fa", "fb", "fc"])
    if not check(f and not any(x.get("error") for x in f["forks"]), f"robust: three forks ({err})"):
        return
    c.tool("compare", targets=["main", "fa", "fb"], run={"max_insns": 1000, "console_in": "€"})
    sa, ea = c.tool("status", target="fa")
    sb, eb = c.tool("status", target="fb")
    check(sa and sb and sa.get("retired") == 50 and sb.get("retired") == 50,
          f"robust: after a compare cut short, each fork answers its own call ({ea or sa.get('schema')}; "
          f"{eb or sb.get('schema')})")
    pid = next(x["pid"] for x in f["forks"] if x["machine"] == "fc")
    os.kill(pid, 9)
    _, err = c.tool("status", target="fc")
    time.sleep(0.2)
    zombie = False
    try:
        with open(f"/proc/{pid}/status") as fh:
            zombie = any(ln.startswith("State:") and "Z" in ln for ln in fh)
    except OSError:
        pass
    check(err and "gone" in err and not zombie, f"robust: a dead fork says so and is waited for ({err!r})")
    r, err = c.tool("run", target="fa", max_insns=15)
    k, err2 = c.tool("keep", target="fa")
    check(r and k and r.get("retired") == 65 and k.get("retired") == 65,
          f"robust: a fork run on to 65 is kept at 65 ({err or err2 or k.get('retired')})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = subprocess.run([lb, "help"], capture_output=True, text=True)
    if " mcp " not in r.stdout:
        print("mcp: this ladybug has no `mcp` (before PLAN.md M27 AG-4): skipped")
        return 77
    if not os.path.exists(HEAP_CM):
        subprocess.run(["make", "-s", "-C", os.path.join(HERE, "fuzz", "arch"), "XT=0"], capture_output=True)
    missing = [p for p in (PLC, UPY, RV_ALU, HEAP_CM) if not os.path.exists(p)]
    if missing:
        print(f"mcp: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
        return 77
    if not shutil.which("qemu-system-riscv32"):
        print("mcp: skipped (no qemu-system-riscv32 for the diff against QEMU)")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-mcp-")
    os.makedirs(tmp, exist_ok=True)
    errlog = open(os.path.join(tmp, "server.stderr"), "wb")
    c = Client(lb, errlog)
    try:
        t_protocol(c)
        t_plc(c, tmp)
        t_upy(c, tmp)
        t_diff(c, lb, tmp)
        t_fuzz(c)
        t_robust(c, tmp)
    except (TimeoutError, EOFError, ValueError) as e:
        check(False, f"the session broke: {e}")
    finally:
        rc = c.close()
        errlog.close()
        check(rc == 0, f"the server exits 0 when its input closes (exit {rc})")
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"mcp: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
