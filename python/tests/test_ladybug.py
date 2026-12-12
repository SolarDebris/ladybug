"""The Python bindings, against the example firmware in the checkout.

`examples/cortex-m/hello.c` copies .data, prints "hello\\n" through a PL011
at 0x4000c000 and spins, which is enough to exercise every part of the
interface: registers, memory, each kind of hook, snapshots, traces,
coverage and scripts.
"""

from __future__ import annotations

import os
import struct

import pytest
from conftest import IMAGE, MACHINE, PLUGINS, REPO, new_machine

UART = 0x4000C000
UART_END = 0x4000D000
SRAM = 0x20000000


# -- the library and the machine --------------------------------------------


def test_version(lb):
    assert lb.api_version() >= 1
    assert lb.version()


def test_run_to_completion(machine, lb):
    stop = machine.run(1_000_000)
    assert bytes(machine.console_output) == b"hello\n"
    assert stop.kind == lb.StopKind.HALT
    assert not stop.is_fault
    assert "halt" in str(stop)
    assert machine.retired > 0


def test_console_callback(lb):
    chunks = []
    with new_machine(lb, console=chunks.append) as m:
        m.run(1_000_000)
        assert b"".join(chunks) == b"hello\n"
        assert bytes(m.console_output) == b""  # the callback took it


def test_log_callback(lb):
    """ladybug's own notes, kept apart from the guest's output."""
    notes = []
    with new_machine(lb, log=notes.append) as m:
        m.run(1_000_000)
    assert isinstance(b"".join(notes), bytes)  # may be empty on a clean run


def test_plugins_found_without_a_search_path(lb):
    """A machine file naming "uart.lua" with no path works through the
    library as it does through the CLI: the plugin is looked for beside
    the machine file, then beside libladybug itself."""
    with lb.Machine(MACHINE, IMAGE) as m:
        m.run(1_000_000)
        assert bytes(m.console_output) == b"hello\n"


def test_machine_json(lb):
    with open(MACHINE) as f:
        text = f.read()
    with lb.Machine(machine_json=text, image=IMAGE, plugin_dirs=[PLUGINS]) as m:
        m.run(1_000_000)
        assert bytes(m.console_output) == b"hello\n"


def test_open_options_plumb_through(lb):
    """The options that only matter to a guest that uses them still open."""
    with new_machine(
        lb,
        semihosting=True,
        stop_on_fault=True,
        input=b"\x01\x02\x03\x04",
        console_in=b"go\n",
    ) as m:
        m.run(1_000_000)
        assert bytes(m.console_output) == b"hello\n"


def test_reset_runs_again(machine):
    """A reset starts the count over and the guest boots again."""
    machine.run(1_000_000)
    first = machine.retired
    machine.reset()
    assert machine.retired == 0
    assert machine.pc == machine.symbol("reset_handler")
    machine.console_output.clear()
    machine.run(1_000_000)
    assert bytes(machine.console_output) == b"hello\n"
    assert machine.retired == first


def test_repr_and_context_manager(lb):
    with new_machine(lb) as m:
        assert "Machine(pc=" in repr(m)
    assert repr(m) == "Machine(<closed>)"


# -- registers --------------------------------------------------------------


def test_register_names(machine):
    """The state schema's names, plus the aliases and the composed flags."""
    names = machine.regs.names()
    for want in ("r0", "r1", "r13", "pc", "sp", "lr", "xpsr"):
        assert want in names
    assert len(machine.regs) == len(names)
    assert set(machine.regs) == set(names)


def test_register_read_write(machine):
    machine.regs.r0 = 0xDEADBEEF
    assert machine.regs.r0 == 0xDEADBEEF
    assert machine.regs["r0"] == 0xDEADBEEF
    machine.regs["r1"] = 7
    assert machine.regs.r1 == 7


def test_unknown_register(machine):
    with pytest.raises(KeyError):
        machine.regs["nosuchreg"]
    with pytest.raises(AttributeError):
        machine.regs.nosuchreg
    with pytest.raises(AttributeError):
        machine.regs.nosuchreg = 1


def test_composed_register_is_read_only(machine):
    """xpsr is assembled from the flags, so it reads but does not write."""
    assert isinstance(machine.regs.xpsr, int)
    with pytest.raises(AttributeError):
        machine.regs.xpsr = 0


def test_pc_property(machine):
    start = machine.pc
    machine.pc = start + 2
    assert machine.pc == start + 2
    machine.pc = start


# -- running ----------------------------------------------------------------


def test_step_one_instruction(machine):
    machine.step(1)
    assert machine.retired == 1
    machine.step(4)
    assert machine.retired == 5


def test_run_to_a_symbol(machine):
    """`symbol` gives the address with the Thumb bit already off."""
    putc = machine.symbol("uart_putc")
    assert putc & 1 == 0
    stop = machine.run_to(putc, 1_000_000)
    assert machine.pc == putc, str(stop)
    assert machine.retired > 0
    assert bytes(machine.console_output) == b""  # stopped before the first write


def test_request_stop_from_a_hook(machine, lb):
    """A stop asked for from a hook takes effect at the next block."""
    seen = []

    @machine.on_block
    def quit_early(ev):
        seen.append(ev.pc)
        if len(seen) == 3:
            machine.request_stop()

    stop = machine.run(1_000_000)
    assert stop.kind == lb.StopKind.REQUESTED
    assert len(seen) == 3


# -- memory -----------------------------------------------------------------


def test_memory_round_trip(machine):
    machine.write(SRAM + 0x100, b"\x01\x02\x03\x04")
    assert machine.read(SRAM + 0x100, 4) == b"\x01\x02\x03\x04"
    machine.write_u32(SRAM + 0x200, 0xA5A5_1234)
    assert machine.read_u32(SRAM + 0x200) == 0xA5A5_1234
    assert machine.read(SRAM, 0) == b""


def test_memory_refuses_a_device(machine, lb):
    """A host read of a device would change it, so it is refused."""
    with pytest.raises(lb.BadAddress):
        machine.read(UART, 4)


def test_memory_refuses_nothing(machine, lb):
    with pytest.raises(lb.BadAddress):
        machine.read(0xF000_0000, 4)


def test_regions(machine, lb):
    regions = {r.name: r for r in machine.regions}
    assert regions["flash"].kind == lb.RegionKind.ROM
    assert regions["sram"].kind == lb.RegionKind.RAM
    assert regions["sram"].base == SRAM
    assert SRAM + 4 in regions["sram"]
    assert regions["sram"].end == SRAM + regions["sram"].size


def test_symbol(machine):
    assert machine.symbol("reset_handler") > 0
    assert machine.symbol("uart_puts") < machine.symbol("uart_putc")
    with pytest.raises(KeyError):
        machine.symbol("no_such_function")


# -- hooks ------------------------------------------------------------------


def test_block_hook(machine):
    seen = []
    machine.on_block(seen.append)
    machine.run(1_000_000)
    assert seen
    assert all(e.kind == 1 for e in seen)
    assert seen[0].pc == machine.symbol("reset_handler")


def test_translate_hook(machine):
    blocks = {}

    @machine.on_translate
    def lifted(ev):
        blocks[ev.pc] = (ev.pc_end, ev.insns)

    machine.run(1_000_000)
    assert blocks
    assert all(end > pc and insns > 0 for pc, (end, insns) in blocks.items())


def test_memory_hook_sees_the_uart(machine):
    writes = []
    reads = []
    machine.on_write(UART, UART_END, lambda ev: writes.append(ev))
    machine.on_read(UART, UART_END, lambda ev: reads.append(ev))
    machine.run(1_000_000)
    assert bytes(e.value & 0xFF for e in writes) == b"hello\n"
    assert all(e.is_write and e.is_mmio and not e.is_host for e in writes)
    assert reads and all(not e.is_write for e in reads)
    # Every access was made by a guest instruction, in flash.
    assert all(0 < e.pc < 0x1000 for e in writes)


def test_memory_hook_range_excludes(machine):
    """A hook with a range is not called for accesses outside it."""
    seen = []
    machine.on_mem(SRAM, SRAM + 0x10, lambda ev: seen.append(ev))
    machine.run(1_000_000)
    assert all(SRAM <= e.addr < SRAM + 0x10 for e in seen)


def test_insn_hook_counts_calls(machine):
    """A hook on a function's first instruction runs once per call."""
    hit = []
    machine.on_pc(machine.symbol("uart_putc"), hit.append)
    machine.run(1_000_000)
    assert [e.pc for e in hit] == [machine.symbol("uart_putc")] * len(b"hello\n")


def test_insn_hook_skips_a_function(machine):
    """Function hooking: return from uart_puts before it prints anything."""
    puts = machine.symbol("uart_puts")
    hit = []

    @machine.on_pc(puts)
    def skip(ev):
        hit.append(ev.pc)
        machine.pc = machine.regs.lr & ~1

    stop = machine.run(1_000_000)
    assert hit == [puts], str(stop)
    assert bytes(machine.console_output) == b""
    assert stop.kind == 3  # it still reaches the spin at the end


def test_insn_hook_needs_an_address(machine, lb):
    with pytest.raises(lb.ArgumentError):
        machine.on_insn([], lambda ev: None)


def test_stop_hook(machine):
    stops = []
    machine.on_stop(lambda ev: stops.append(ev.stop))
    machine.run(1_000_000)
    assert len(stops) == 1
    assert stops[0].text
    assert stops[0].kind == 3  # halt


def test_hook_remove(machine):
    seen = []

    @machine.on_block
    def count(ev):
        seen.append(ev.pc)

    machine.step(2)
    before = len(seen)
    assert before
    assert count.hook in machine.hooks
    count.hook.remove()
    assert count.hook not in machine.hooks
    machine.run(1_000_000)
    assert len(seen) == before


def test_an_exception_in_a_hook_reaches_the_caller(machine):
    @machine.on_block
    def boom(ev):
        raise ValueError("from a hook")

    with pytest.raises(ValueError, match="from a hook"):
        machine.run(1_000_000)
    # The machine is still usable: the hook asked for a stop, nothing more.
    boom.hook.remove()
    machine.run(1_000_000)


def test_running_from_a_hook_is_refused(machine, lb):
    errors = []

    @machine.on_block
    def nested(ev):
        try:
            machine.run(10)
        except lb.Reentrant as e:
            errors.append(e)

    machine.step(2)
    assert errors


# -- snapshots --------------------------------------------------------------


def test_snapshot_in_memory(machine):
    machine.run_to(machine.symbol("uart_putc"), 1_000_000)
    machine.snapshot("at-putc")
    at_main = (machine.pc, machine.retired)
    machine.write(SRAM + 0x300, b"junk")
    machine.run(1_000_000)
    assert machine.pc != at_main[0]
    machine.goto("at-putc")
    assert (machine.pc, machine.retired) == at_main
    assert machine.read(SRAM + 0x300, 4) != b"junk"
    # ...and it runs on from there to the same end.
    machine.console_output.clear()
    machine.run(1_000_000)
    assert bytes(machine.console_output) == b"hello\n"


def test_snapshot_goto_unknown(machine, lb):
    with pytest.raises(lb.LadybugError):
        machine.goto("never-taken")


def test_snapshot_file(machine, tmp_path, lb):
    path = tmp_path / "at-putc.lbs"
    machine.run_to(machine.symbol("uart_putc"), 1_000_000)
    machine.save(path)
    assert path.stat().st_size > 0
    before = (machine.pc, machine.retired)
    machine.run(1_000_000)
    machine.load(path)
    assert (machine.pc, machine.retired) == before
    machine.console_output.clear()
    machine.run(1_000_000)
    assert bytes(machine.console_output) == b"hello\n"


def test_snapshot_file_into_another_machine(lb, tmp_path):
    path = tmp_path / "half.lbs"
    with new_machine(lb) as a:
        a.run_to(a.symbol("uart_putc"), 1_000_000)
        a.save(path)
        state = (a.pc, a.retired, a.regs.r0, a.regs.sp)
    with new_machine(lb) as b:
        b.load(path)
        assert (b.pc, b.retired, b.regs.r0, b.regs.sp) == state
        b.run(1_000_000)
        assert bytes(b.console_output) == b"hello\n"


# -- tracing, coverage, scripts ---------------------------------------------


def test_text_trace(machine, tmp_path):
    path = tmp_path / "run.trace"
    machine.trace_text(path)
    machine.run(1_000_000)
    machine.trace_text(None)
    text = path.read_text()
    assert text.startswith("pc=")
    assert len(text.splitlines()) >= machine.retired


def test_binary_trace(machine, tmp_path):
    path = tmp_path / "run.lbt"
    machine.trace_binary(path)
    machine.run(1_000_000)
    machine.trace_binary(None)
    blob = path.read_bytes()
    assert blob[:4] == b"LBTR"  # the format's magic (docs/trace-format.md)
    assert len(blob) > 16


def test_coverage(machine, tmp_path):
    path = tmp_path / "run.drcov"
    machine.coverage(path)
    machine.run(1_000_000)
    machine.write_coverage()
    text = path.read_bytes()
    assert text.startswith(b"DRCOV VERSION: 2")
    assert b"BB Table" in text


def test_script(machine, tmp_path):
    script = tmp_path / "count.lua"
    script.write_text(
        "local n = 0\n"
        "on_block(function(cpu, pc) n = n + 1 end)\n"
        "on_stop(function() print('blocks ' .. n) end)\n"
    )
    notes = []
    machine._on_log = notes.append  # ladybug's own output, including print
    machine.script(script)
    machine.run(1_000_000)
    out = b"".join(notes).decode()
    assert "blocks " in out
    assert int(out.split("blocks ")[1].split()[0]) > 0


def test_broken_script(machine, tmp_path, lb):
    bad = tmp_path / "bad.lua"
    bad.write_text("this is not lua(\n")
    with pytest.raises(lb.LadybugError):
        machine.script(bad)


# -- errors -----------------------------------------------------------------


def test_open_needs_one_machine(lb):
    with pytest.raises(lb.ArgumentError):
        lb.Machine()
    with pytest.raises(lb.ArgumentError):
        lb.Machine(MACHINE, IMAGE, machine_json="{}")


def test_open_a_missing_image(lb):
    with pytest.raises(lb.SetupError) as e:
        lb.Machine(MACHINE, "/nonexistent/firmware.elf", plugin_dirs=[PLUGINS])
    assert str(e.value)


def test_a_closed_machine(lb):
    m = new_machine(lb)
    m.close()
    m.close()  # idempotent
    with pytest.raises(lb.LadybugError):
        m.run(1)
    with pytest.raises(lb.LadybugError):
        m.read(SRAM, 4)


def test_status_on_the_exception(lb):
    try:
        lb.Machine(MACHINE, "/nonexistent/firmware.elf", plugin_dirs=[PLUGINS])
    except lb.LadybugError as e:
        assert e.status == 1  # LB_ERR_SETUP
    else:  # pragma: no cover
        pytest.fail("a missing image was accepted")


def test_struct_sizes_match_the_header():
    """Every struct carries its own size; a mismatch would silently read
    fields the library never wrote."""
    import ctypes

    from ladybug import _capi

    header = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "include", "ladybug.h")
    text = open(header).read()
    # Every struct in the header ends with "} lb_name;": the fields we
    # declare must at least be as many as the header's.
    for name, cls in (
        ("lb_open_options", _capi.OpenOptions),
        ("lb_stop", _capi.StopStruct),
        ("lb_region", _capi.RegionStruct),
        ("lb_hook_event", _capi.HookEvent),
        ("lb_hook_options", _capi.HookOptions),
    ):
        body = text.split("} " + name + ";")[0].rsplit("typedef struct {", 1)[1]
        # One ';' per field declaration, with `uint64_t lo, hi;` counting twice.
        fields = sum(1 + line.count(",") for line in body.splitlines()
                     if line.strip().endswith(";") and not line.strip().startswith("/*")
                     and "(*" not in line)
        funcs = body.count("(*")  # function-pointer fields
        assert len(cls._fields_) >= fields + funcs, f"{name}: header has more fields"
        assert ctypes.sizeof(cls) > 0


# -- what the proofreader probed (round 16) ---------------------------------


def test_a_high_address_is_an_error_not_a_crash(machine, lb):
    """The diagnostic for a failed access must not overflow computing
    addr+len: it used to abort the whole process."""
    for addr, size in ((0xFFFFFFFFFFFFFFFF, 16), (0xFFFFFFFFFFFFFFF0, 32), (2**64 - 1, 1)):
        with pytest.raises(lb.LadybugError):
            machine.read(addr, size)
        with pytest.raises(lb.LadybugError):
            machine.write(addr, b"x" * size)
    assert machine.pc >= 0  # still alive


def test_an_unknown_hook_kind_is_refused(machine, lb):
    """An out-of-range enum from the caller is an error, not a panic."""
    import ctypes

    from ladybug import _capi

    o = _capi.HookOptions()
    o.struct_size = ctypes.sizeof(o)
    o.kind = 99
    o.func = _capi.HOOK_FN(lambda a, b, c: None)
    ident = ctypes.c_uint32(0)
    st = _capi.lib().lb_hook_add(machine._handle, ctypes.byref(o), ctypes.byref(ident))
    assert st == _capi.LB_ERR_ARG
    assert "99" in machine_error(machine)


def test_a_short_options_struct_is_read_only_as_far_as_it_goes(lb):
    """A caller built against an older header has a shorter struct; the
    fields it does not have must read as zero, not past its end."""
    import ctypes

    from ladybug import _capi

    buf = ctypes.create_string_buffer(8)
    ctypes.memmove(buf, (ctypes.c_size_t * 1)(8), 8)
    handle = ctypes.c_void_p()
    st = _capi.lib().lb_open(ctypes.cast(buf, ctypes.POINTER(_capi.OpenOptions)), ctypes.byref(handle))
    assert st == _capi.LB_ERR_ARG
    assert "too small" in _capi.lib().lb_error(None).decode()


def machine_error(m):
    from ladybug import _capi

    return _capi.lib().lb_error(m._handle).decode()


def test_hooks_cannot_be_changed_from_inside_one(machine, lb):
    seen = []

    @machine.on_block
    def b(ev):
        if seen:
            return
        seen.append(ev.pc)
        with pytest.raises(lb.Reentrant):
            machine.on_block(lambda e: None)
        with pytest.raises(lb.Reentrant):
            b.hook.remove()

    machine.step(3)
    assert seen


def test_a_hook_that_removes_itself_keeps_firing_safely(machine, lb):
    """PLAN.md M32 BUG-4: removing a hook from inside itself is refused
    (Reentrant), and the refusal changes nothing -- the hook stays listed,
    stays callable from C, and is removed for real once outside. Before,
    Python forgot it first: nothing held its trampoline, and the next call
    from C jumped into freed memory (SIGSEGV)."""
    import gc

    calls = []
    refused = []

    def self_removing(ev):
        calls.append(ev.pc)
        try:
            machine.hooks[0].remove()
        except lb.Reentrant:
            refused.append(True)

    # Not kept: only the machine holds the Hook.
    machine.on_block(self_removing)
    machine.step(3)
    gc.collect()
    machine.step(50)
    assert len(calls) > 1 and len(refused) == len(calls)
    assert len(machine.hooks) == 1 and not machine.hooks[0].removed
    machine.hooks[0].remove()
    assert machine.hooks == []
    before = len(calls)
    machine.run(1_000_000)
    assert len(calls) == before


def test_removing_a_hook_rewires(machine):
    """A removed memory hook stops being called -- and gives the address
    space back its fast path, which is the same thing from outside."""
    seen = []
    h = machine.on_write(0x4000C000, 0x4000D000, seen.append)
    machine.run_to(machine.symbol("uart_putc"), 1_000_000)
    machine.step(20)
    before = len(seen)
    assert before
    h.hook.remove()
    machine.run(1_000_000)
    assert len(seen) == before


def test_a_snapshot_from_a_mid_instruction_hook_is_refused(machine, lb, tmp_path):
    attempts = []

    @machine.on_mem(0x4000C000, 0x4000D000)
    def w(ev):
        try:
            machine.snapshot("mid")
            attempts.append("allowed")
        except lb.Reentrant:
            attempts.append("refused")

    machine.run(1_000_000)
    assert attempts and set(attempts) == {"refused"}


def test_a_snapshot_from_a_block_hook_resumes_exactly(lb, tmp_path):
    """A block hook is at a settled instruction boundary, so a snapshot
    taken there is a real one: it continues to the same end."""
    with new_machine(lb) as ref:
        ref.run(1_000_000)
        want = (ref.retired, ref.pc, bytes(ref.console_output))

    path = tmp_path / "from-hook.lbs"
    with new_machine(lb) as m:
        putc = m.symbol("uart_putc")
        taken = []

        @m.on_block
        def b(ev):
            if ev.pc == putc and not taken:
                m.snapshot("at-putc")
                m.save(path)
                taken.append(m.retired)

        m.run(1_000_000)
        assert taken and 0 < taken[0] < want[0]
        m.goto("at-putc")
        m.console_output.clear()
        m.run(1_000_000)
        assert (m.retired, m.pc, bytes(m.console_output)) == want

    with new_machine(lb) as m2:
        m2.load(path)
        m2.run(1_000_000)
        assert (m2.retired, m2.pc, bytes(m2.console_output)) == want


def test_machine_json_leaves_no_file_behind(lb, tmp_path):
    """The description goes through a temporary file that is created
    exclusively and deleted before lb_open returns."""
    import glob

    # Where lb_open writes it: $TMPDIR, else /tmp (src/frontend/capi.zig, tmpDir).
    pattern = os.path.join(os.environ.get("TMPDIR") or "/tmp", "ladybug-capi-*.json")
    before = set(glob.glob(pattern))
    with open(MACHINE) as f:
        text = f.read()
    for _ in range(3):
        with lb.Machine(machine_json=text, image=IMAGE, plugin_dirs=[PLUGINS]) as m:
            m.run(1_000_000)
            assert bytes(m.console_output) == b"hello\n"
    assert set(glob.glob(pattern)) == before


# -- "schedule": "threads" (PLAN.md M32 SP-6 item 3) ------------------------


def _threads_machine(lb, tmp_path, code, **kw):
    """Two RV32 harts, each on its own host thread, running `code` (32-bit
    words) from the start of RAM, as tests/emu.zig's."""
    import json

    bios = tmp_path / "bios.bin"
    bios.write_bytes(b"".join(struct.pack("<I", w) for w in code) + bytes(0x100))
    desc = {
        "name": "t", "arch": "rv32imac", "cpu": "rv32", "cpus": 2, "schedule": "threads",
        "memory": [{"name": "ram", "kind": "ram", "base": "0x80000000", "size": "256M"},
                   {"name": "mrom", "kind": "rom", "base": "0x1000", "size": "0xf000", "fill": "0x00"}],
        "flash": "ram", "boot": "linux", "bios": str(bios),
        "dtb": os.path.join(REPO, "machines", "riscv-virt-linux-smp2.dtb"),
        "interrupt_controller": {"kind": "plic", "base": "0xc000000", "clint_base": "0x2000000"},
        "test_device": "0x100000", "unmapped": "fault",
        "timebase": {"tick_ns": 8, "count_hz": 10000000, "boot_ticks": 0},
    }
    return lb.Machine(machine_json=json.dumps(desc), image=str(bios), **kw)


def test_threads_runs_and_refuses_what_is_not_exact(lb, tmp_path):
    """A threads machine runs, and every call that needs one order of
    events (a trace, a step, a snapshot, a hook, a breakpoint, coverage,
    the report) is refused with Unsupported, saying why -- not a trace two
    threads write at once, or a Lua state two threads enter."""
    with _threads_machine(lb, tmp_path, [0x0000006F]) as m:  # j .
        m.run(200_000)
        assert m.retired > 0
        refused = {
            "trace_text": lambda: m.trace_text(tmp_path / "t.txt"),
            "trace_binary": lambda: m.trace_binary(tmp_path / "t.bin"),
            "step": lambda: m.step(1),
            "snapshot": lambda: m.snapshot("a"),
            "save": lambda: m.save(tmp_path / "s.snap"),
            "on_block": lambda: m.on_block(lambda e: None),
            "on_insn": lambda: m.on_insn(0x80000000, lambda e: None),
            "add_breakpoint": lambda: m.add_breakpoint(0x80000000),
            "coverage": lambda: m.coverage(tmp_path / "c.out"),
            "report_enable": lambda: m.report_enable(None),
        }
        for name, call in refused.items():
            with pytest.raises(lb.Unsupported, match='not available with "schedule": "threads"') as e:
                call()
            # The call is named once (Python's prefix), not again by the C side.
            assert str(e.value).count("lb_") <= 1, str(e.value)
        # Still usable after every refusal.
        before = m.retired
        m.run(200_000)
        assert m.retired > before


def test_threads_refuses_an_input_stream(lb, tmp_path):
    """A fuzz input stream is refused at open, as `emu --input` refuses it."""
    with pytest.raises(lb.SetupError, match='input stream is not available with "schedule": "threads"'):
        _threads_machine(lb, tmp_path, [0x0000006F], input=b"abc")


# -- concolic queries (C API version 4, PLAN.md M33 FT-13) --------------------

SYM_IMAGE = os.path.join(REPO, "tests", "firmware", "fuzz", "arch", "build", "fz-sym-cm.elf")
SYM_MACHINE = os.path.join(REPO, "tests", "firmware", "fuzz", "machines", "fz-heap-cm.json")

# A stand-in solver (a process per query, the script its argument): its
# first answer sets every variable to 0x00 -- the all-zero seed's values,
# which cannot take the flipped branch the other way: a lie -- and every
# later query is unsat.
LIAR = """d=$(dirname "$1"); n=$(cat "$d/count" 2>/dev/null || echo 0); echo $((n+1)) > "$d/count"
if [ "$n" != 0 ]; then echo unsat; exit 0; fi
printf 'sat\\n('
for x in $(grep -o 'declare-const v[0-9]*' "$1" | cut -d' ' -f2); do printf '(%s #x00)' "$x"; done
printf ')\\n'
"""


def _sym_machine(lb):
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(SYM_IMAGE):
        pytest.skip("no fz-sym-cm.elf: make in tests/firmware/fuzz/arch")
    return lb.Machine(SYM_MACHINE, SYM_IMAGE, input=b"\0" * 16)


def test_solve_from_a_machine_stopped_on_its_target(lb, tmp_path):
    """M33 FT-13 S3's proofreading: a machine already stopped on the target
    (`run_to`, the engine's next run going straight into the block there)
    is reached by the seed at 0 instructions and left there -- not run on
    into the block and said reached with the pc past it."""
    with _sym_machine(lb) as m:
        main = _sym_symbol(m, "main")
        m.run_to(main, 1_000_000)
        assert m.pc == main
        before = m.retired
        rep = m.solve(str(tmp_path / "q"), target=main, solver="none")
        s = rep["search"]
        assert s["reached"] and s["by_query"] is None and s["generation"] == 0, s
        assert s["retired"] == before and m.retired == before and m.pc == main
        assert rep["sound"] and rep["unsound"] == []


def test_solve_a_lying_solver_is_unsound(lb, tmp_path):
    """A solver whose answer fails ladybug's own check: `failed`, and the
    report's `sound` false naming it."""
    liar = tmp_path / "liar.sh"
    liar.write_text(LIAR)
    with _sym_machine(lb) as m:
        m.run_to(_sym_symbol(m, "main"), 1_000_000)
        rep = m.solve(str(tmp_path / "q"), target=_sym_symbol(m, "win_lin"), solver=f"sh {liar}", max_insns=200_000)
        assert rep["search"]["flips"]["failed"] == 1, rep["search"]
        assert rep["sound"] is False and len(rep["unsound"]) == 1
        q = rep["queries"][rep["unsound"][0]]
        assert q["result"] == "failed" and "evaluator" in q["message"]


MMIO_IMAGE = SYM_IMAGE.replace("fz-sym-", "fz-symmmio-")


def test_solve_mmio_models_the_waits(lb, tmp_path):
    """M33 FT-13: `mmio=True` is `emu --sym-mmio`. Without it no read is
    modelled (the report's `mmio` null); with it sym_mmio.c's three reads
    are modelled first (the status poll a wait) and the search reaches
    either reply through the models."""
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(MMIO_IMAGE):
        pytest.skip("no fz-symmmio-cm.elf: make in tests/firmware/fuzz/arch")

    def at_main():
        m = lb.Machine(SYM_MACHINE, MMIO_IMAGE, input=b"\0" * 64)
        m.run_to(_sym_symbol(m, "main"), 1_000_000)
        return m

    with at_main() as m:
        wins = [_sym_symbol(m, n) for n in ("win_alt", "win_hs")]
        rep = m.solve(str(tmp_path / "plain"), target=wins[1], solver="none", max_insns=200_000, max_queries=10)
        assert rep["mmio"] is None and rep["sound"]
    reached = 0
    for i, win in enumerate(wins):
        with at_main() as m:
            rep = m.solve(str(tmp_path / f"mmio{i}"), target=win, solver="none", max_insns=200_000, mmio=True)
            fns = sorted((x["symbol"] or "").split("+")[0] for x in rep["mmio"]["models"])
            assert fns == ["dr_read", "sr_check", "sr_poll"], rep["mmio"]
            assert [x["wait"] for x in rep["mmio"]["models"] if x["symbol"].startswith("sr_poll")] == [True]
            s = rep["search"]
            assert rep["sound"] and s["reached"] and m.pc == win, s
            assert s["flips"]["sat_missed"] == 0 and s["flips"]["failed"] == 0
            reached += s["by_query"] is not None
    # One of the two replies is the set's first value (the seed's own);
    # the other takes a solved input.
    assert reached >= 1
    with at_main() as m:
        with pytest.raises(lb.LadybugError, match="mmio"):
            m._json_call("lb_solve", b'{"dir": "%s", "target": "0x100", "mmio": 1}' % str(tmp_path).encode(),
                         what="lb_solve")
    with lb.Machine(MACHINE, IMAGE, plugin_dirs=[PLUGINS]) as m:
        with pytest.raises(lb.SetupError, match="no peripheral read to model"):
            m.solve(str(tmp_path / "q"), target=0x100, sources=["mem:0x20000000+4"], mmio=True)


def test_solve_leaves_the_machine_as_it_found_it(lb, tmp_path):
    """M33 FT-13's proofreading: a solve's models are the query's, and a
    snapshot brings back the input it was taken with. After
    `solve(mmio=True)` and `goto`, a plain run and a plain solve are a
    fresh machine's: the same instructions, the same queries."""
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(MMIO_IMAGE):
        pytest.skip("no fz-symmmio-cm.elf: make in tests/firmware/fuzz/arch")

    def summary(rep):
        s = rep["search"]
        return (s["reached"], s["runs"], len(rep["queries"]), s["flips"], [q["changed"] for q in rep["queries"]])

    def at_main():
        m = lb.Machine(SYM_MACHINE, MMIO_IMAGE, input=b"\0" * 64)
        m.run_to(_sym_symbol(m, "main"), 1_000_000)
        return m

    with at_main() as m:
        win = _sym_symbol(m, "win_wait")
        start = m.retired
        m.run(100_000)
        fresh_run = (m.retired - start, m.pc)
    with at_main() as m:
        fresh_solve = summary(m.solve(str(tmp_path / "fresh"), target=win, solver="none", max_insns=200_000))
    with at_main() as m:
        m.snapshot("main")
        rep = m.solve(str(tmp_path / "mmio"), target=win, solver="none", max_insns=200_000, mmio=True)
        assert rep["search"]["reached"] and len(rep["mmio"]["models"]) == 3
        m.goto("main")
        m.run(100_000)
        assert (m.retired - start, m.pc) == fresh_run
        m.goto("main")
        again = summary(m.solve(str(tmp_path / "again"), target=win, solver="none", max_insns=200_000))
        assert again == fresh_solve
        # A plain solve's answer is not the next run's input either.
        m.goto("main")
        m.run(100_000)
        assert (m.retired - start, m.pc) == fresh_run


def test_solve_a_typed_input(lb, tmp_path):
    """M33 FT-13 S5: a typed input (FT-5's container) is solved whole: the
    answer is the container with bytes of its default record changed, the
    other record kept, and the machine is left with it as its input."""
    if lb.api_version() < 4:
        pytest.skip("the library is older than C API version 4")
    if not os.path.exists(SYM_IMAGE):
        pytest.skip("no fz-sym-cm.elf: make in tests/firmware/fuzz/arch")
    other = b"\x05other\x00\x03\x00abc"
    seed = b"LBS1" + other + b"\x00\x00\x10\x00" + b"\0" * 16
    with lb.Machine(SYM_MACHINE, SYM_IMAGE, input=seed) as m:
        m.run_to(_sym_symbol(m, "main"), 1_000_000)
        win = _sym_symbol(m, "win_lin")
        rep = m.solve(str(tmp_path / "q"), target=win, solver="none", max_insns=200_000)
        s = rep["search"]
        assert s["reached"] and s["by_query"] is not None and m.pc == win and rep["sound"], s
        ans = open(s["input"], "rb").read()
        assert len(ans) == len(seed) and ans[:-16] == seed[:-16] and ans[-16:] != seed[-16:]
        assert all(c["source"].startswith("fuzz[") for c in rep["queries"][s["by_query"]]["changed"])
        # Still a usable machine, its input the answer.
        before = m.retired
        m.run(1000)
        assert m.retired > before


def test_solve_refuses_what_it_cannot_do(lb, tmp_path):
    """Bad specs are refused, each saying so once (no doubled prefix), and
    the fuzz source on a machine whose unmapped reads do not take the fuzz
    input is refused rather than searched to nothing."""
    d = str(tmp_path / "q")
    with _sym_machine(lb) as m:
        for bad, what in ((dict(max_insns=0), "max_insns"), (dict(max_insns=-1), "max_insns")):
            with pytest.raises(lb.LadybugError, match=what) as e:
                m.solve(d, target=0x100, **bad)
            assert str(e.value).count("lb_solve") == 1, str(e.value)
        # A flip that is not a string, beside a target: not ignored.
        with pytest.raises(lb.LadybugError, match="flip") as e:
            m._json_call("lb_solve", b'{"dir": "%s", "flip": 256, "target": "0x100"}' % d.encode(), what="lb_solve")
        assert str(e.value).count("lb_solve") == 1, str(e.value)
    if lb.api_version() >= 4:
        with lb.Machine(MACHINE, IMAGE, plugin_dirs=[PLUGINS]) as m:
            with pytest.raises(lb.SetupError, match='"unmapped" is not "fuzz"'):
                m.solve(d, target=0x100, sources=["fuzz"])


def _sym_symbol(m, name):
    """A Thumb function's address, bit 0 dropped."""
    return m.symbol(name) & ~1


def test_a_restore_keeps_a_device_deadline_inside_the_block_it_cuts(lb, tmp_path):
    """RV32 with a timebase (a deadline stops its block on the
    instruction), a model that arms a timer 5 instructions after each
    write: a machine stepped to one instruction before a deadline, then
    taken back there from a snapshot in memory and from one in a file,
    runs on to the end the uncut machine reaches. A restore left the
    devices' cached deadline at "none", and the first block ran whole
    (PLAN.md M33 FT-12; tools/tracejoin_check.py's clock/timer-rv32-icount-5
    is the same machine from the command line)."""
    import sys

    sys.path.insert(0, os.path.join(REPO, "tools"))
    import tracejoin_check as tj

    run = next(r for r in tj.timer_runs(str(tmp_path)) if r["name"] == "clock/timer-rv32-icount-5")
    elf = str(tmp_path / "timer.elf")
    with open(run["image"], "rb") as fh:
        tj.elf32(elf, False, 243, 0x80000000, fh.read(), 0)

    def end(m):
        m.run(1_000_000)
        return m.retired, m.pc, tuple(m.regs[n] for n in m.regs.names())

    with lb.Machine(run["machine"], elf) as m:
        want = end(m)
    assert want[0] > tj.CLOCK_N * 6
    for cut in range(tj.CLOCK_N * 3, tj.CLOCK_N * 3 + 7):
        with lb.Machine(run["machine"], elf) as m:
            m.step(cut)
            assert m.retired == cut
            m.snapshot("cut")
            m.save(tmp_path / "cut.lbs")
            assert end(m) == want, f"stepped to {cut} and run on"
            m.goto("cut")
            assert end(m) == want, f"back at {cut} from a snapshot in memory"
            m.load(tmp_path / "cut.lbs")
            assert end(m) == want, f"back at {cut} from a snapshot file"
        with lb.Machine(run["machine"], elf) as m:
            m.load(tmp_path / "cut.lbs")
            assert end(m) == want, f"another machine from the snapshot file at {cut}"
