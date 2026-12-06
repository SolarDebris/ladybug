"""A draft model from a recording (PLAN.md M31 RE-2): each inference rule
on a synthetic recording, the interrupt, the simulator that mirrors the
Lua runtime, the Lua text and the machine/manifest outputs (no ladybug
binary needed)."""

import json
import struct

from ladybug import hwtrace as H
from ladybug import modelgen as G

BASE = 0x40001000


def R(op, off, value, t=None, size=4):
    r = {"op": op, "addr": BASE + off, "size": size, "value": value}
    if t is not None:
        r["t"] = t
    return r


def X(n, event, t):
    return {"exc": n, "event": event, "t": t}


WIN = {"name": "dev", "base": BASE, "size": 0x400}


def model(recs):
    return G.infer(recs, dict(WIN))


def reg(m, off):
    return next(r for r in m["registers"] if r["offset"] == off)


def replays_exactly(m, recs):
    a = G.agreement(m, recs)
    return a["agree"] == a["reads"]


def test_const():
    recs = [R("r", 0, 0x1234), R("w", 0, 5), R("r", 0, 0x1234)]
    m = model(recs)
    r = reg(m, 0)
    assert r["kind"] == "const" and r["fixed"] == 0x1234 and not r["echo"]
    assert replays_exactly(m, recs)


def test_rw_echo_with_fixed_bits():
    # Bits 0-7 read back what was written; bit 31 always reads 1.
    recs = [R("r", 4, 0x80000000), R("w", 4, 0x12), R("r", 4, 0x80000012), R("w", 4, 0x34),
            R("r", 4, 0x80000034)]
    m = model(recs)
    r = reg(m, 4)
    assert r["kind"] == "rw"
    # Echo: the bits the writes set (bits never set in any value read or
    # written are fixed at 0, which reads the same).
    assert r["echo"] == 0x36
    assert r["fixed"] == 0x80000000
    assert replays_exactly(m, recs)
    # The simulator echoes a value the recording never wrote.
    s = G.Sim(m)
    s.write(4, 0x26)
    assert s.read(4) & r["echo"] == 0x26 & r["echo"]


def test_echo_not_for_bits_that_varied_before_a_write():
    recs = [R("r", 0, 0), R("r", 0, 1), R("w", 0, 1), R("r", 0, 1)]
    r = reg(model(recs), 0)
    assert not r["echo"] & 1


def test_write_only_storage():
    m = model([R("w", 8, 3), R("w", 8, 4)])
    r = reg(m, 8)
    assert r["kind"] == "wo" and r["echo"] == 0xffffffff


def test_console():
    text = b"hello, world\n"
    recs = [R("w", 0x28, b) for b in text]
    r = reg(model(recs), 0x28)
    assert r["kind"] == "console" and r["console"]
    # A clear register written with a few flag values is not a console.
    r2 = reg(model([R("w", 0x1c, v) for v in (0x20, 0x10, 0x20, 0x20, 0x10, 0x20, 0x20, 0x10)]), 0x1c)
    assert r2["kind"] == "wo"


def test_counter_from_the_clock():
    # One tick every 10 clock units, from 7 at t=100.
    recs = [R("r", 0x24, 7 + (t - 100) // 10, t=t) for t in (100, 135, 260, 999)]
    m = model(recs)
    r = reg(m, 0x24)
    assert r["kind"] == "counter" and r["counter"]["period"] == 10
    assert replays_exactly(m, recs)
    assert G.Sim(m).read(0x24, 2000) == 7 + 190


def test_counter_wraps_and_steps_without_a_clock():
    recs = [R("r", 0, v, size=2) for v in (0xfffe, 0xffff, 0, 1)]
    r = reg(model(recs), 0)
    assert r["kind"] == "counter" and r["counter"]["step"] == 1 and r["counter"]["mask"] == 0xffff


def test_status_bit_follows_an_event():
    # SR bit 0 (READY): clear for two reads after a write to CR (+0), then
    # set; bit 1 (RXNE) set by a write to CR at once, cleared by a read of
    # DR (+4).
    recs = []
    for _ in range(3):
        recs += [R("w", 0, 1), R("r", 8, 0x2), R("r", 8, 0x2), R("r", 8, 0x3), R("r", 4, 0x55), R("r", 8, 0x1)]
    m = model(recs)
    r = reg(m, 8)
    assert r["kind"] == "status" and "replay" not in r
    on = {}
    for g in r["rules"]:
        for k, rule in g["on"].items():
            on[(g["mask"], k)] = rule
    assert on[(0x1, "w:0x0")] == [0, 2, 1]
    assert on[(0x2, "w:0x0")] == [0x2, 0, 0x2]
    assert on[(0x2, "r:0x4")] == [0, 0, 0]
    assert replays_exactly(m, recs)
    # A firmware that polls longer than the recording still sees READY.
    s = G.Sim(m)
    s.write(0, 1)
    assert [s.read(8) & 1 for _ in range(6)] == [0, 0, 1, 1, 1, 1]


def test_rule_split_by_the_value_written():
    # A write of 1 to CR starts a read (RXNE after one poll), of 2 a write
    # (TXE at once): one event, two behaviours.
    recs = []
    for _ in range(2):
        recs += [R("w", 0, 1), R("r", 8, 0), R("r", 8, 1), R("w", 0, 2), R("r", 8, 2)]
    m = model(recs)
    r = reg(m, 8)
    keys = {k for g in r["rules"] for k in g["on"]}
    assert "w:0x0=0x1" in keys and "w:0x0=0x2" in keys
    assert replays_exactly(m, recs)


def test_replay_follows_the_events_that_change_it():
    # A data register read once per byte after its status is polled (a
    # different number of times each byte): the replay is keyed by the
    # transfer's start (the write to +0), not by the polls.
    recs = [R("w", 0, 1)]
    for i, b in enumerate((0x10, 0x99, 0x07)):
        recs += [R("r", 8, 0)] * (i + 1) + [R("r", 8, 1), R("r", 4, b)]
    recs += [R("w", 0, 1), R("r", 8, 1), R("r", 4, 0x42)]
    m = model(recs)
    rp = reg(m, 4)["replay"]
    assert set(rp["on"]) == {"reset", "w:0x0"}
    assert rp["on"]["w:0x0"] == [[1, [0x10, 1, 0x99, 1, 0x07, 1]], [1, [0x42, 1]]]
    assert replays_exactly(m, recs)
    # Polled a different number of times, the bytes stay in order.
    s = G.Sim(m)
    s.write(0, 1)
    got = []
    for _ in range(3):
        for _ in range(5):
            s.read(8)
        got.append(s.read(4))
    assert got == [0x10, 0x99, 0x07]


def test_replay_in_order_when_nothing_changes_it():
    recs = [R("r", 4, v) for v in (1, 1, 2, 9, 9, 9, 3)]
    m = model(recs)
    r = reg(m, 4)
    assert r["kind"] in ("replay", "counter") or "replay" in r["kind"]
    assert replays_exactly(m, recs)


def test_irq_after_a_write():
    # Exception 37 (IRQ 21) is entered 50 clock units after each write to
    # +0x28; its handler reads +0x1c first.
    recs = []
    t = 0
    for i in range(4):
        recs += [R("w", 0x28, 0x41 + i, t=t), X(37, "enter", t + 50), R("r", 0x1c, 0x80, t=t + 55),
                 X(37, "return", t + 60)]
        t += 1000
    m = model(recs)
    (q,) = m["irqs"]
    # One delay after every occurrence: a rule.
    assert q["exc"] == 37 and q["mode"] == "after" and q["on"] == {"w:0x28": [[4, 50]]}
    assert q["lower"] == ["r:0x1c"]
    assert q["precision"] == {"w:0x28": [4, 4]}
    assert G.machine_irq(37, "cortex-m4") == 21 and G.machine_irq(37, "rv32") is None


def test_irq_delays_replayed_per_occurrence():
    # A compare timer: a write of CC (+0x240) then the interrupt a value-
    # dependent while later, the status (+0x100) polled in between (not a
    # trigger: polls are the firmware's timing); the second write raised
    # nothing.
    recs = []
    t = 0
    for i, d in enumerate((300, None, 700, 300)):
        recs += [R("w", 0x240, i, t=t), R("r", 0x100, 0, t=t + 5), R("r", 0x100, 0, t=t + 9)]
        if d is not None:
            recs += [X(24, "enter", t + d), R("r", 0x140, 1, t=t + d + 2), X(24, "return", t + d + 5)]
        t += 2000
    (q,) = model(recs)["irqs"]
    assert q["mode"] == "after" and q["on"] == {"w:0x240": [[1, 300], [1, -1], [1, 700], [1, 300]]}
    assert q["precision"] == {"w:0x240": [3, 4]}
    assert "(the delays replayed per occurrence" in G.lua_source(model(recs), "rec.jsonl")


def test_irq_periodic():
    recs = []
    for i in range(5):
        t = 300 + 1000 * i
        recs += [X(30, "enter", t), R("r", 0x10, 1, t=t + 3), R("w", 0x10, 0, t=t + 5), X(30, "return", t + 9)]
    (q,) = model(recs)["irqs"]
    assert q["mode"] == "periodic" and q["period"] == 1000 and q["first"] == 300


def test_irq_not_this_devices():
    # An exception whose handler never touches the window is not the device's.
    recs = [R("w", 0, 1, t=0), X(15, "enter", 10), X(15, "return", 20), R("r", 0, 1, t=30)]
    assert model(recs)["irqs"] == []


def test_irq_belongs_to_the_device_its_handler_starts_with():
    # A timer's handler reads its event register, then drives a GPIO port
    # (another window): the interrupt is the timer's, not the GPIO's.
    gpio = 0x40002000
    recs = []
    for i in range(4):
        t = 100 + 1000 * i
        recs += [R("w", 0x40, 1, t=t - 50), X(24, "enter", t), R("r", 0x140, 1, t=t + 2),
                 {"op": "w", "addr": gpio + 0x504, "size": 4, "value": i, "t": t + 4}, X(24, "return", t + 9)]
    assert G.irq_owners(recs) == {24: BASE + 0x140}
    assert [q["exc"] for q in model(recs)["irqs"]] == [24]
    assert G.infer(recs, {"name": "gpio", "base": gpio, "size": 0x1000})["irqs"] == []


def test_windows_from_records_and_machine():
    recs = [{"op": "r", "addr": a, "size": 4, "value": 0} for a in (0x40000000, 0x40000404, 0x40010000, 0xe000e010)]
    ws = G.windows(recs)
    assert [(w["base"], w["size"]) for w in ws] == [(0x40000000, 0x800), (0x40010000, 0x400), (0xe000e000, 0x400)]
    mach = {"cpu": "cortex-m4", "peripherals": [{"name": "uart", "base": "0x40010000", "size": "0x100", "irq": 5}]}
    ws = G.windows(recs, mach)
    assert [(w["name"], w["base"]) for w in ws] == [("dev_40000000", 0x40000000), ("uart", 0x40010000)]
    assert ws[1]["machine_irq"] == 5


def test_lua_text_and_outputs(tmp_path):
    recs = []
    for _ in range(2):
        recs += [R("w", 0, 1), R("r", 8, 0x2), R("r", 8, 0x3), R("r", 4, 0x55), R("r", 8, 0x1)]
    for b in b"hello world\n":
        recs.append(R("w", 0x28, b))
    rec = tmp_path / "rec.jsonl"
    with open(rec, "w") as f:
        H.dump({"source": "test"}, recs, f)
    mach = tmp_path / "board.json"
    mach.write_text(json.dumps({"cpu": "cortex-m4", "peripherals": [
        {"name": "uart", "plugin": "uart.lua", "model": "x", "base": hex(BASE), "size": "0x400"},
        {"name": "other", "plugin": "other.lua", "model": "y", "base": "0x50000000", "size": "0x400"}]}))
    lib = tmp_path / "lib"
    obj = G.draft(str(rec), machine=str(mach), machine_out=str(tmp_path / "m2.json"), library=str(lib),
                  family="testfam")
    assert obj["schema"] == "ladybug.model-draft/1" and obj["exit_code"] == 0
    (mo,) = obj["models"]
    assert mo["name"] == "uart" and mo["agreement"]["agree"] == mo["agreement"]["reads"]
    src = open(mo["lua"]).read()
    assert "local REGS = {" in src and 'return { name = "draft-uart", models = { uart = draft } }' in src
    assert "console = true" in src
    m2 = json.load(open(tmp_path / "m2.json"))
    names = [p["name"] for p in m2["peripherals"]]
    assert names == ["other", "uart"]
    assert m2["peripherals"][1]["plugin"] == mo["lua"] and m2["peripherals"][0]["plugin"] == "other.lua"
    man = json.load(open(lib / "manifest.json"))
    assert man["schema"] == "ladybug.model-library/1" and "testfam" in man["families"]
    (e,) = man["models"]
    assert e["id"] == "testfam.uart" and e["plugin"] == "uart.lua" and e["instances"][0]["base"] == hex(BASE)


def test_exception_records_in_traces(tmp_path):
    p = tmp_path / "r.jsonl"
    p.write_text('{"schema": "ladybug.hw-trace/1", "source": "ladybug"}\n'
                 '{"op": "r", "addr": 16, "size": 4, "value": 1, "t": 5}\n'
                 '{"exc": 53, "event": "enter", "t": 9, "pc": 256}\n'
                 '{"exc": 53, "event": "return", "t": 12, "pc": 64}\n')
    assert len(H.load(str(p))[1]) == 1
    h, recs = H.load(str(p), exc=True)
    assert recs[1] == {"exc": 53, "event": "enter", "t": 9, "pc": 256}
    assert H.info(h, recs)["exceptions"] == {"53": 1}
    # ITM exception trace packets: enter 37, exit 37.
    b = b"\x00\x00\x00\x00\x00\x80" + bytes([0x0E]) + struct.pack("<H", 37 | 1 << 12)
    b += bytes([0x0E]) + struct.pack("<H", 37 | 2 << 12) + bytes([0x0E]) + struct.pack("<H", 0 | 3 << 12)
    assert H.from_itm(b) == [{"exc": 37, "event": "enter", "t": 0}, {"exc": 37, "event": "return", "t": 0}]
