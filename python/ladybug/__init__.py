"""ladybug from Python: drive the emulator, hook what the guest does.

    from ladybug import Machine

    with Machine("board.json", "firmware.elf") as m:
        stop = m.run(1_000_000)
        print(stop, hex(m.pc), m.regs.r0)

Everything `ladybug emu` can do is here: registers and memory by name,
hooks on blocks, instructions, memory and exceptions, snapshots in
memory and in a file, the text and binary traces, drcov coverage and Lua
analysis scripts. The bindings are ctypes over include/ladybug.h, so
there is nothing to compile: they need `libladybug.so` from `zig build`,
found beside this package, under `zig-out/lib`, or wherever
`LADYBUG_LIB` points.

See docs/python.md.
"""

from __future__ import annotations

import ctypes
import enum
import os
from typing import Callable, Iterator, Sequence

from . import _capi
from ._capi import LibraryNotFound  # re-exported: a build that is not there yet

__all__ = [
    "Machine",
    "Stop",
    "StopKind",
    "Region",
    "RegionKind",
    "Event",
    "HookKind",
    "Hook",
    "Registers",
    "LadybugError",
    "SetupError",
    "ArgumentError",
    "NoMemory",
    "FileError",
    "BadAddress",
    "Refused",
    "Reentrant",
    "RunEnded",
    "PluginError",
    "Unsupported",
    "LibraryNotFound",
    "version",
    "api_version",
]


# -- errors -----------------------------------------------------------------


class LadybugError(Exception):
    """A call into ladybug failed. `status` is the C `lb_status`."""

    status = 0

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class SetupError(LadybugError):
    """The machine could not be built, or the image not loaded."""


class ArgumentError(LadybugError):
    """An argument was missing, malformed, or named something unknown."""


class NoMemory(LadybugError):
    """ladybug ran out of memory."""


class FileError(LadybugError):
    """A file could not be read or written."""


class BadAddress(LadybugError):
    """The address is not memory, or not writable (a device address is not)."""


class Refused(LadybugError):
    """A snapshot of another machine, image or plugin set."""


class Reentrant(LadybugError):
    """Called from inside a hook, where it is not allowed."""


class RunEnded(LadybugError):
    """The guest stopped in a way that ends the run."""


class PluginError(LadybugError):
    """A peripheral script or analysis script failed."""


class Unsupported(LadybugError):
    """This build cannot do that."""


_ERRORS = {
    _capi.LB_ERR_SETUP: SetupError,
    _capi.LB_ERR_ARG: ArgumentError,
    _capi.LB_ERR_NOMEM: NoMemory,
    _capi.LB_ERR_IO: FileError,
    _capi.LB_ERR_MEMORY: BadAddress,
    _capi.LB_ERR_REFUSED: Refused,
    _capi.LB_ERR_REENTRANT: Reentrant,
    _capi.LB_ERR_STOPPED: RunEnded,
    _capi.LB_ERR_PLUGIN: PluginError,
    _capi.LB_ERR_UNSUPPORTED: Unsupported,
}


def _message(handle) -> str:
    text = _capi.lib().lb_error(handle)
    return text.decode("utf-8", "replace") if text else "(no message)"


def _check(status: int, handle, what: str) -> None:
    if status == _capi.LB_OK:
        return
    cls = _ERRORS.get(status, LadybugError)
    msg = _message(handle)
    # The library's own message may already name the call ("lb_solve: ...").
    raise cls(msg if msg.startswith(f"{what}:") else f"{what}: {msg}", status)


# -- what a run, a region and a hook event say ------------------------------


class StopKind(enum.IntEnum):
    MAX_INSNS = 0
    REQUESTED = 1
    WFI = 2
    HALT = 3
    BKPT = 4
    FAULT = 5
    LOCKUP = 6
    RESET = 7
    INPUT = 8
    PLUGIN = 9
    OTHER = 10
    # API version 2: an agent's session.
    BREAKPOINT = 11
    WATCHPOINT = 12
    UNMODELLED = 13
    OUTPUT = 14


class RegionKind(enum.IntEnum):
    RAM = 0
    ROM = 1
    MMIO = 2
    ALIAS = 3
    OTHER = 4


class HookKind(enum.IntEnum):
    TRANSLATE = 0
    BLOCK = 1
    INSN = 2
    MEM = 3
    EXCEPTION = 4
    STOP = 5


class Stop:
    """Why a run ended. `str(stop)` is the line `ladybug emu` prints."""

    __slots__ = ("kind", "pc", "addr", "is_fault", "text")

    def __init__(self, s: _capi.StopStruct):
        self.kind = StopKind(s.kind) if s.kind in StopKind._value2member_map_ else s.kind
        self.pc = s.pc
        self.addr = s.addr
        self.is_fault = bool(s.is_fault)
        self.text = s.text.decode("utf-8", "replace") if s.text else ""

    def __str__(self) -> str:
        return self.text or str(self.kind)

    def __repr__(self) -> str:
        return f"Stop({self.kind!r}, pc=0x{self.pc:x}, text={self.text!r})"


class Region:
    """One region of the machine's address space."""

    __slots__ = ("name", "base", "size", "kind")

    def __init__(self, r: _capi.RegionStruct):
        self.name = r.name.decode("utf-8", "replace") if r.name else ""
        self.base = r.base
        self.size = r.size
        self.kind = RegionKind(r.kind) if r.kind in RegionKind._value2member_map_ else r.kind

    @property
    def end(self) -> int:
        return self.base + self.size

    def __contains__(self, addr: int) -> bool:
        return self.base <= addr < self.base + self.size

    def __repr__(self) -> str:
        return f"Region({self.name!r}, 0x{self.base:x}+0x{self.size:x}, {self.kind!r})"


class Event:
    """What a hook is told. Copied out of the C struct, so it stays valid
    after the callback returns.

    Which fields mean anything depends on `kind`: a block or instruction
    event has `pc`; a translate event adds `pc_end` and `insns`; a memory
    event has `pc` (the instruction that made the access, 0 for one
    ladybug made), `addr` where it landed, `size`, `value`, `is_write`,
    `is_mmio` and `is_host`; an exception event has `exc_kind` (1 entry,
    2 return, 3 reset), `exc_number`, `from_pc` and `to`; a stop event has
    `stop`.
    """

    __slots__ = (
        "kind",
        "pc",
        "pc_end",
        "insns",
        "addr",
        "size",
        "value",
        "is_write",
        "is_mmio",
        "is_host",
        "exc_kind",
        "exc_number",
        "from_pc",
        "to",
        "stop",
    )

    def __init__(self, e: _capi.HookEvent):
        self.kind = HookKind(e.kind) if e.kind in HookKind._value2member_map_ else e.kind
        self.pc = e.pc
        self.pc_end = e.pc_end
        self.insns = e.insns
        self.addr = e.addr
        self.size = e.len
        self.value = e.value
        self.is_write = bool(e.is_write)
        self.is_mmio = bool(e.is_mmio)
        self.is_host = bool(e.is_host)
        self.exc_kind = e.exc_kind
        self.exc_number = e.exc_number
        self.from_pc = e.from_pc
        self.to = e.to
        self.stop = Stop(e.stop[0]) if e.stop else None

    def __repr__(self) -> str:
        if self.kind == HookKind.MEM:
            what = "write" if self.is_write else "read"
            return f"Event(MEM, {what} 0x{self.addr:x} size={self.size} value=0x{self.value:x} pc=0x{self.pc:x})"
        if self.kind == HookKind.STOP:
            return f"Event(STOP, {self.stop})"
        return f"Event({self.kind.name if isinstance(self.kind, HookKind) else self.kind}, pc=0x{self.pc:x})"


class Hook:
    """A registered hook: what a registrar returns, decorator or not.

    It is callable, so a decorated function still works as a function,
    and `remove()` takes the hook off (closing the machine removes it
    too). `hook.hook` is the hook itself, so either spelling reads:

        @m.on_block
        def seen(ev): ...
        seen.remove()        # or seen.hook.remove()
    """

    def __init__(self, machine: "Machine", id: int, func, trampoline, kind: HookKind):
        self._machine = machine
        self.id = id
        self.kind = kind
        self.func = func
        self.hook = self
        self._trampoline = trampoline  # kept alive: C holds the pointer
        self.removed = False
        # Wear the decorated function's name, so a traceback and a repr
        # still say which hook this is.
        for attr in ("__name__", "__qualname__", "__doc__", "__module__"):
            try:
                setattr(self, attr, getattr(func, attr))
            except AttributeError:
                pass
        self.__wrapped__ = func

    def __call__(self, *args, **kwargs):
        return self.func(*args, **kwargs)

    def remove(self) -> None:
        if self.removed:
            return
        m = self._machine
        # The C call first: from inside a hook it refuses (Reentrant) and
        # keeps calling this hook, so nothing here may change until it has
        # agreed. The trampoline itself stays in `m._trampolines` for the
        # machine's life either way (PLAN.md M32 BUG-4).
        if m._handle:
            _check(_capi.lib().lb_hook_remove(m._handle, self.id), m._handle, "removing a hook")
        self.removed = True
        m._hooks.pop(self.id, None)

    def __repr__(self) -> str:
        return f"Hook({self.kind.name}, id={self.id}{', removed' if self.removed else ''})"


class Registers:
    """The guest's registers by name: `m.regs.r0`, `m.regs["pc"]`.

    The names are the architecture's own, as `docs/instrumentation.md`
    lists them. A name the architecture composes rather than stores
    (`xpsr`, `cpsr`) reads but does not write; so does `retired`.
    """

    def __init__(self, machine: "Machine"):
        object.__setattr__(self, "_machine", machine)

    def names(self) -> list[str]:
        m = self._machine
        L = _capi.lib()
        h = m._live()
        out = []
        for i in range(L.lb_reg_count(h)):
            name = L.lb_reg_name(h, i)
            if name:
                out.append(name.decode("utf-8", "replace"))
        return out

    def __len__(self) -> int:
        return _capi.lib().lb_reg_count(self._machine._live())

    def __iter__(self) -> Iterator[str]:
        return iter(self.names())

    def __getitem__(self, name: str) -> int:
        m = self._machine
        out = ctypes.c_uint64(0)
        h = m._live()
        status = _capi.lib().lb_reg_read(h, name.encode(), ctypes.byref(out))
        if status == _capi.LB_ERR_ARG:
            # ladybug's own words: it knows why, which "no such register"
            # does not say (a composed register reads but does not write).
            raise KeyError(f"{_message(h)} (try m.regs.names())")
        _check(status, h, f"reading register {name!r}")
        return out.value

    def __setitem__(self, name: str, value: int) -> None:
        m = self._machine
        h = m._live()
        status = _capi.lib().lb_reg_write(h, name.encode(), ctypes.c_uint64(value))
        if status == _capi.LB_ERR_ARG:
            raise KeyError(f"{_message(h)} (try m.regs.names())")
        _check(status, h, f"writing register {name!r}")

    def __getattr__(self, name: str) -> int:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self[name]
        except KeyError as e:
            raise AttributeError(str(e)) from None

    def __setattr__(self, name: str, value: int) -> None:
        if name.startswith("_"):
            object.__setattr__(self, name, value)
            return
        try:
            self[name] = value
        except KeyError as e:
            raise AttributeError(str(e)) from None

    def __repr__(self) -> str:
        try:
            have = set(self.names())
            shown = ", ".join(
                f"{n}=0x{self[n]:x}" for n in ("pc", "sp", "lr", "r0", "r1", "r2", "r3") if n in have
            )
        except LadybugError:  # pragma: no cover - a closed machine
            return "Registers(<closed>)"
        return f"Registers({shown})"


# -- the machine ------------------------------------------------------------


def version() -> str:
    """ladybug's own version string."""
    return _capi.lib().lb_version().decode()


def api_version() -> int:
    """The C API version the loaded library provides."""
    return int(_capi.lib().lb_api_version())


class Machine:
    """An emulated machine: a JSON machine description plus an image.

        m = Machine("board.json", "firmware.elf")

    `machine` is a path, or pass `machine_json=` with the JSON itself.
    The guest's console output is collected into `console_output` unless
    `console=` is given a callable, which is handed each chunk of bytes;
    ladybug's own notes go to `log=` the same way (nowhere by default).

    `input=` is the fuzz input stream (what unmapped reads return under
    `"unmapped": "fuzz"`), `console_in=` the bytes a UART receives.
    """

    def __init__(
        self,
        machine: str | os.PathLike | None = None,
        image: str | os.PathLike | None = None,
        *,
        machine_json: str | None = None,
        plugins: Sequence[str | os.PathLike] = (),
        plugin_dirs: Sequence[str | os.PathLike] = (),
        semihosting: bool | None = None,
        stop_on_fault: bool = False,
        console: Callable[[bytes], None] | None = None,
        log: Callable[[bytes], None] | None = None,
        input: bytes | None = None,
        console_in: bytes | None = None,
    ):
        if (machine is None) == (machine_json is None):
            raise ArgumentError("give either a machine file or machine_json, not both")
        # A wheel (PLAN.md M28 PK-1) bundles the install prefix: its lib/
        # holds the shipped plugins (uart.lua, ...) a machine names bare.
        bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_prefix", "lib")
        if os.path.isdir(bundled):
            plugin_dirs = [*plugin_dirs, bundled]
        L = _capi.lib()
        self._handle = None
        self._hooks: dict[int, Hook] = {}
        # Every hook trampoline ever handed to C, kept until lb_close: a
        # Hook object can be dropped while C still holds its pointer.
        self._trampolines: list = []
        self._in_hook = False
        self._pending_error: BaseException | None = None
        self.console_output = bytearray()
        """Everything the guest has printed, unless `console=` took it."""
        self._on_console = console
        self._on_log = log

        def console_cb(ptr, n, _user):
            data = ctypes.string_at(ptr, n)
            if self._on_console is not None:
                self._capture(self._on_console, data)
            else:
                self.console_output += data

        def log_cb(ptr, n, _user):
            if self._on_log is not None:
                self._capture(self._on_log, ctypes.string_at(ptr, n))

        # Kept on the instance: C holds these pointers for the machine's life.
        self._console_tramp = _capi.CONSOLE_FN(console_cb)
        self._log_tramp = _capi.CONSOLE_FN(log_cb)
        self._input = ctypes.create_string_buffer(input) if input else None
        self._console_in = ctypes.create_string_buffer(console_in) if console_in else None

        def strings(seq):
            if not seq:
                return None, 0
            arr = (ctypes.c_char_p * len(seq))(*[os.fspath(x).encode() for x in seq])
            return arr, len(seq)

        self._plugins, n_plugins = strings(plugins)
        self._plugin_dirs, n_dirs = strings(plugin_dirs)

        o = _capi.OpenOptions()
        o.struct_size = ctypes.sizeof(o)
        o.machine_file = os.fspath(machine).encode() if machine is not None else None
        o.machine_json = machine_json.encode() if machine_json is not None else None
        o.image = os.fspath(image).encode() if image is not None else None
        o.plugins = self._plugins
        o.plugin_count = n_plugins
        o.plugin_dirs = self._plugin_dirs
        o.plugin_dir_count = n_dirs
        o.semihosting = -1 if semihosting is None else int(bool(semihosting))
        o.stop_on_fault = int(bool(stop_on_fault))
        o.console = self._console_tramp
        o.log = self._log_tramp
        o.input = ctypes.cast(self._input, ctypes.c_void_p) if self._input else None
        o.input_len = len(input) if input else 0
        o.console_in = ctypes.cast(self._console_in, ctypes.c_void_p) if self._console_in else None
        o.console_in_len = len(console_in) if console_in else 0

        handle = ctypes.c_void_p()
        status = L.lb_open(ctypes.byref(o), ctypes.byref(handle))
        _check(status, None, "lb_open")
        self._handle = handle
        self.regs = Registers(self)
        """The guest's registers: `m.regs.r0`, `m.regs["pc"]`."""

    # -- lifetime ---------------------------------------------------------

    def _live(self):
        if self._handle is None:
            raise LadybugError("the machine is closed")
        return self._handle

    def close(self) -> None:
        """Close the machine. Writes any pending coverage file."""
        if self._handle is None:
            return
        if self._in_hook:
            raise Reentrant("cannot close a machine from inside a hook", _capi.LB_ERR_REENTRANT)
        handle, self._handle = self._handle, None
        _capi.lib().lb_close(handle)
        self._hooks.clear()
        self._trampolines.clear()

    def __enter__(self) -> "Machine":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self):  # pragma: no cover - interpreter teardown
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        if self._handle is None:
            return "Machine(<closed>)"
        return f"Machine(pc=0x{self.pc:x}, retired={self.retired})"

    def reset(self) -> None:
        """Power-on reset: the machine and every peripheral, as opening did."""
        _check(_capi.lib().lb_reset(self._live()), self._handle, "lb_reset")

    # -- running ----------------------------------------------------------

    def _capture(self, func, *args):
        """Call into Python from a C callback. An exception cannot cross
        the C frames, so it is kept and raised when the run returns -- and
        the run is asked to stop, so a broken hook does not run forever."""
        try:
            func(*args)
        except BaseException as e:  # noqa: BLE001 - re-raised after the run
            if self._pending_error is None:
                self._pending_error = e
                if self._handle is not None:
                    _capi.lib().lb_request_stop(self._handle)

    def _finish(self, status: int, stop: _capi.StopStruct, what: str) -> Stop:
        if self._pending_error is not None:
            err, self._pending_error = self._pending_error, None
            raise err
        _check(status, self._handle, what)
        return Stop(stop)

    def _stop_struct(self) -> _capi.StopStruct:
        s = _capi.StopStruct()
        s.struct_size = ctypes.sizeof(s)
        return s

    def run(self, max_insns: int = 0) -> Stop:
        """Run until something stops the guest (0: no instruction bound).

        A fault is not an error here: it comes back in the `Stop`. An
        exception raised by one of your hooks stops the run and is raised
        from this call.
        """
        s = self._stop_struct()
        h = self._live()
        status = _capi.lib().lb_run(h, max_insns, ctypes.byref(s))
        return self._finish(status, s, "lb_run")

    def step(self, n: int = 1) -> Stop:
        """Run `n` instructions."""
        s = self._stop_struct()
        h = self._live()
        status = _capi.lib().lb_step(h, n, ctypes.byref(s))
        return self._finish(status, s, "lb_step")

    def run_to(self, pc: int, max_insns: int = 0) -> Stop:
        """Run until the pc reaches `pc` at the start of a block."""
        s = self._stop_struct()
        h = self._live()
        status = _capi.lib().lb_run_to(h, pc, max_insns, ctypes.byref(s))
        return self._finish(status, s, "lb_run_to")

    def request_stop(self) -> None:
        """Ask the run in progress to stop at the next block boundary.
        Safe from inside a hook."""
        _capi.lib().lb_request_stop(self._live())

    @property
    def retired(self) -> int:
        """Instructions retired since the machine was opened or reset."""
        return int(_capi.lib().lb_retired(self._live()))

    @property
    def pc(self) -> int:
        return int(_capi.lib().lb_pc(self._live()))

    @pc.setter
    def pc(self, value: int) -> None:
        self.regs["pc"] = value

    # -- memory -----------------------------------------------------------

    def read(self, addr: int, size: int) -> bytes:
        """`size` bytes of guest memory. A host read: no hooks fire, and a
        device address is refused (reading a device would change it)."""
        if size < 0:
            raise ArgumentError("size must not be negative")
        if size == 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        h = self._live()
        _check(
            _capi.lib().lb_mem_read(h, addr, ctypes.cast(buf, ctypes.c_void_p), size),
            h,
            f"reading {size} byte(s) at 0x{addr:x}",
        )
        return buf.raw

    def write(self, addr: int, data: bytes) -> None:
        """Write bytes into guest memory, as a host write."""
        if not data:
            return
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        h = self._live()
        _check(
            _capi.lib().lb_mem_write(h, addr, ctypes.cast(buf, ctypes.c_void_p), len(data)),
            h,
            f"writing {len(data)} byte(s) at 0x{addr:x}",
        )

    def read_u32(self, addr: int) -> int:
        """A little-endian 32-bit word."""
        return int.from_bytes(self.read(addr, 4), "little")

    def write_u32(self, addr: int, value: int) -> None:
        self.write(addr, (value & 0xFFFFFFFF).to_bytes(4, "little"))

    @property
    def regions(self) -> list[Region]:
        """The machine's address map, in the machine file's order."""
        L = _capi.lib()
        h = self._live()
        out = []
        for i in range(L.lb_region_count(h)):
            r = _capi.RegionStruct()
            r.struct_size = ctypes.sizeof(r)
            _check(L.lb_region_at(h, i, ctypes.byref(r)), h, "lb_region_at")
            out.append(Region(r))
        return out

    def symbol(self, name: str) -> int:
        """The address of a symbol in the loaded ELF. KeyError if it has none."""
        out = ctypes.c_uint64(0)
        h = self._live()
        status = _capi.lib().lb_symbol(h, name.encode(), ctypes.byref(out))
        if status == _capi.LB_ERR_ARG:
            raise KeyError(f"no symbol {name!r} in the image")
        _check(status, h, f"looking up {name!r}")
        return out.value

    # -- hooks ------------------------------------------------------------

    def _add_hook(
        self,
        kind: HookKind,
        func: Callable[[Event], None],
        *,
        pcs: Sequence[int] = (),
        lo: int = 0,
        hi: int = 0,
        reads: bool = False,
        writes: bool = False,
    ) -> Hook:
        L = _capi.lib()
        h = self._live()

        def trampoline(_m, event_ptr, _user):
            was, self._in_hook = self._in_hook, True
            try:
                self._capture(func, Event(event_ptr[0]))
            finally:
                self._in_hook = was

        tramp = _capi.HOOK_FN(trampoline)
        o = _capi.HookOptions()
        o.struct_size = ctypes.sizeof(o)
        o.kind = int(kind)
        o.func = tramp
        o.user = None
        pc_list = list(pcs)
        if pc_list:
            arr = (ctypes.c_uint64 * len(pc_list))(*pc_list)
            o.pcs = arr
            o.pc_count = len(pc_list)
        else:
            arr = None
        o.lo = lo
        o.hi = hi
        o.reads = int(bool(reads))
        o.writes = int(bool(writes))
        ident = ctypes.c_uint32(0)
        _check(L.lb_hook_add(h, ctypes.byref(o), ctypes.byref(ident)), h, "adding a hook")
        self._trampolines.append((tramp, arr))
        hook = Hook(self, ident.value, func, (tramp, arr), kind)
        self._hooks[ident.value] = hook
        return hook

    @staticmethod
    def _decorate(add):
        """A hook registrar, used as a decorator or called directly. Either
        way it returns the `Hook`, which is callable and carries
        `remove()`; `.hook` is also set on the function where Python
        allows it (a plain function, not a builtin or a bound method)."""

        def apply(func):
            hook = add(func)
            try:
                func.hook = hook
            except AttributeError:  # a builtin or a bound method
                pass
            return hook

        return apply

    def on_block(self, func: Callable[[Event], None] | None = None):
        """Called before every basic block, with the block's pc.

            @m.on_block
            def seen(ev): blocks.add(ev.pc)
        """
        apply = self._decorate(lambda f: self._add_hook(HookKind.BLOCK, f))
        return apply if func is None else apply(func)

    def on_translate(self, func: Callable[[Event], None] | None = None):
        """Called once for each block lifted: `pc`, `pc_end`, `insns`."""
        apply = self._decorate(lambda f: self._add_hook(HookKind.TRANSLATE, f))
        return apply if func is None else apply(func)

    def on_insn(self, pcs: int | Sequence[int], func: Callable[[Event], None] | None = None):
        """Called before the instruction at any of `pcs`.

        Setting `m.pc` from this hook skips that instruction and the guest
        goes on from where you put it: that is function hooking.

            @m.on_pc(m.symbol("delay_ms"))
            def skip(ev): m.pc = m.regs.lr & ~1
        """
        addrs = [pcs] if isinstance(pcs, int) else list(pcs)
        if not addrs:
            raise ArgumentError("on_insn needs at least one address")
        apply = self._decorate(lambda f: self._add_hook(HookKind.INSN, f, pcs=addrs))
        return apply if func is None else apply(func)

    on_pc = on_insn

    def on_mem(
        self,
        lo: int = 0,
        hi: int = 0,
        func: Callable[[Event], None] | None = None,
        *,
        reads: bool = True,
        writes: bool = True,
    ):
        """Called after each guest access to `[lo, hi)`. No range watches
        every access, which costs more: it takes the whole address space
        off the fast memory path."""
        apply = self._decorate(
            lambda f: self._add_hook(HookKind.MEM, f, lo=lo, hi=hi, reads=reads, writes=writes)
        )
        return apply if func is None else apply(func)

    def on_write(self, lo: int = 0, hi: int = 0, func: Callable[[Event], None] | None = None):
        """`on_mem` for writes only."""
        return self.on_mem(lo, hi, func, reads=False, writes=True)

    def on_read(self, lo: int = 0, hi: int = 0, func: Callable[[Event], None] | None = None):
        """`on_mem` for reads only."""
        return self.on_mem(lo, hi, func, reads=True, writes=False)

    def on_exception(self, func: Callable[[Event], None] | None = None):
        """Called when an exception is taken or returned from, or the
        machine is reset: `exc_kind` 1 entry, 2 return, 3 reset."""
        apply = self._decorate(lambda f: self._add_hook(HookKind.EXCEPTION, f))
        return apply if func is None else apply(func)

    def on_stop(self, func: Callable[[Event], None] | None = None):
        """Called once, when the run ends; `ev.stop` says why."""
        apply = self._decorate(lambda f: self._add_hook(HookKind.STOP, f))
        return apply if func is None else apply(func)

    @property
    def hooks(self) -> list[Hook]:
        """The hooks currently registered."""
        return list(self._hooks.values())

    # -- snapshots --------------------------------------------------------

    def save(self, path: str | os.PathLike) -> None:
        """The whole machine to a file (docs/snapshot-format.md)."""
        h = self._live()
        _check(_capi.lib().lb_snapshot_save(h, os.fspath(path).encode()), h, f"saving {path}")

    def load(self, path: str | os.PathLike, force: bool = False) -> None:
        """Put a machine back from a file. A snapshot of another machine,
        image or plugin set is refused unless `force`."""
        h = self._live()
        _check(
            _capi.lib().lb_snapshot_load(h, os.fspath(path).encode(), int(bool(force))),
            h,
            f"loading {path}",
        )

    def snapshot(self, name: str) -> None:
        """Keep a snapshot in memory under `name`: it holds the pages
        written since the one it was taken from, so it is cheap."""
        h = self._live()
        _check(_capi.lib().lb_snapshot_take(h, name.encode()), h, f"taking snapshot {name!r}")

    def goto(self, name: str) -> None:
        """Go back to a snapshot taken with `snapshot`."""
        h = self._live()
        _check(_capi.lib().lb_snapshot_goto(h, name.encode()), h, f"going to snapshot {name!r}")

    # -- tracing, coverage, scripts ---------------------------------------

    def trace_text(self, path: str | os.PathLike | None) -> None:
        """One line per instruction to `path` (None: off)."""
        h = self._live()
        arg = os.fspath(path).encode() if path is not None else None
        _check(_capi.lib().lb_trace_text(h, arg), h, "lb_trace_text")

    def trace_binary(self, path: str | os.PathLike | None) -> None:
        """The binary trace (docs/trace-format.md) to `path` (None: off)."""
        h = self._live()
        arg = os.fspath(path).encode() if path is not None else None
        _check(_capi.lib().lb_trace_binary(h, arg), h, "lb_trace_binary")

    def coverage(self, path: str | os.PathLike) -> None:
        """Record block coverage in drcov format; written when the machine
        is closed, or by `write_coverage`."""
        h = self._live()
        _check(_capi.lib().lb_coverage(h, os.fspath(path).encode()), h, "lb_coverage")

    def write_coverage(self) -> None:
        """Write the coverage file now."""
        _check(_capi.lib().lb_coverage_write(self._live()), self._handle, "lb_coverage_write")

    def script(self, path: str | os.PathLike) -> None:
        """Run a Lua analysis script (docs/instrumentation.md) alongside."""
        h = self._live()
        _check(_capi.lib().lb_script(h, os.fspath(path).encode()), h, f"loading {path}")

    # -- an agent's session (C API version 2) ------------------------------

    def _v2(self, name: str):
        fn = getattr(_capi.lib(), name, None)
        if fn is None or fn.argtypes is None:
            raise Unsupported(f"{name}: the ladybug library is older than C API version 2", _capi.LB_ERR_UNSUPPORTED)
        return fn

    def _json_call(self, name: str, *args, what: str):
        out = ctypes.c_char_p()
        h = self._live()
        _check(self._v2(name)(h, *args, ctypes.byref(out)), h, what)
        return out.value.decode("utf-8", "replace") if out.value else ""

    def history(self) -> None:
        """Keep the last blocks entered from now on, for `recent_blocks` in
        `stop_json()` (a block hook: runs get a little slower)."""
        h = self._live()
        _check(self._v2("lb_history_enable")(h), h, "lb_history_enable")

    def add_breakpoint(self, pc: int) -> None:
        """Stop runs before the instruction at `pc` (`StopKind.BREAKPOINT`).
        Not the first instruction of a run, so a run resumed at a
        breakpoint gets past it."""
        h = self._live()
        _check(self._v2("lb_breakpoint_add")(h, pc), h, f"adding a breakpoint at 0x{pc:x}")

    def remove_breakpoint(self, pc: int) -> None:
        h = self._live()
        _check(self._v2("lb_breakpoint_remove")(h, pc), h, f"removing the breakpoint at 0x{pc:x}")

    def add_watchpoint(self, addr: int, size: int = 4, *, reads: bool = False, writes: bool = True) -> int:
        """Stop runs after the instruction that reads or writes any of
        `[addr, addr+size)` (`StopKind.WATCHPOINT`); returns its id."""
        ident = ctypes.c_uint32(0)
        h = self._live()
        _check(
            self._v2("lb_watchpoint_add")(h, addr, size, int(bool(reads)), int(bool(writes)), ctypes.byref(ident)),
            h,
            f"adding a watchpoint at 0x{addr:x}",
        )
        return ident.value

    def remove_watchpoint(self, ident: int) -> None:
        h = self._live()
        _check(self._v2("lb_watchpoint_remove")(h, ident), h, f"removing watchpoint {ident}")

    def stop_on_output(self, text: str | bytes | None) -> None:
        """End runs once the console has printed `text` (`StopKind.OUTPUT`,
        at the block boundary after it). None turns it off."""
        if isinstance(text, str):
            text = text.encode()
        h = self._live()
        _check(self._v2("lb_stop_on_output")(h, text or None), h, "lb_stop_on_output")

    def console_input(self, data: bytes | str) -> None:
        """Give the console's receive side more bytes, after what it has
        not read yet."""
        if isinstance(data, str):
            data = data.encode()
        if not data:
            return
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        h = self._live()
        _check(self._v2("lb_console_input")(h, ctypes.cast(buf, ctypes.c_void_p), len(data)), h, "lb_console_input")

    def report_enable(self, svd: str | os.PathLike | None = None) -> None:
        """Start the peripheral report (`emu --mmio-report`): every access
        outside RAM and ROM from now on. `svd` names the registers."""
        h = self._live()
        arg = os.fspath(svd).encode() if svd else None
        _check(self._v2("lb_report_enable")(h, arg), h, "lb_report_enable")

    def stop_on_unmodelled(self, on: bool = True, new_only: bool = True) -> None:
        """Make runs stop after an access no model owns
        (`StopKind.UNMODELLED`); with `new_only`, only at an address no run
        stopped at before. Needs `report_enable()`."""
        h = self._live()
        _check(
            self._v2("lb_report_stop_on_unmodelled")(h, int(bool(on)), int(bool(new_only))),
            h,
            "lb_report_stop_on_unmodelled",
        )

    def report(self) -> dict:
        """The report so far: a `ladybug.mmio-report/1` object (docs/json.md)."""
        import json

        return json.loads(self._json_call("lb_report_json", what="lb_report_json"))

    def stop_json(self) -> dict:
        """The last run as a `ladybug.emu/1` object (docs/json.md): the
        stop, registers, disassembly, backtrace and recent blocks.
        `console` is empty: the machine's console is yours."""
        import json

        return json.loads(self._json_call("lb_stop_json", what="lb_stop_json"))

    def disassemble(self, addr: int, count: int = 8) -> list[dict]:
        """`count` instructions from `addr`, as `ladybug.disas/1` objects."""
        import json

        text = self._json_call("lb_disas_json", addr, count, what=f"disassembling at 0x{addr:x}")
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    # -- reverse execution (C API version 3) --

    def timeline_enable(self, keyframe_every: int = 0) -> None:
        """Keep a timeline from now on (a keyframe every `keyframe_every`
        instructions, 0: 1,000,000, and a log of every store), so the
        machine can go back (`seek`) and say who wrote what
        (`last_write`, `last_change`)."""
        h = self._live()
        _check(self._v2("lb_timeline_enable")(h, keyframe_every), h, "lb_timeline_enable")

    def timeline_disable(self) -> None:
        h = self._live()
        _check(self._v2("lb_timeline_disable")(h), h, "lb_timeline_disable")

    def timeline(self) -> dict:
        """`ladybug.timeline/1`: start, now, frontier, keyframes, stores."""
        import json

        return json.loads(self._json_call("lb_timeline_json", what="lb_timeline_json"))

    def seek(self, n: int) -> None:
        """Put the machine at instruction count `n` of the timeline."""
        h = self._live()
        _check(self._v2("lb_timeline_seek")(h, n), h, f"seeking to instruction {n}")

    def last_write(self, addr: int, size: int = 1, count: int = 1) -> dict:
        """The last `count` stores to `[addr, addr+size)`, newest first
        (`ladybug.last-write/1`)."""
        import json

        return json.loads(self._json_call("lb_last_write_json", addr, size, count, what="lb_last_write_json"))

    def last_change(self, reg: str, max_back: int = 0) -> dict:
        """The last instruction that changed register `reg`
        (`ladybug.last-change/1`)."""
        import json

        return json.loads(self._json_call("lb_reg_last_change_json", reg.encode(), max_back,
                                          what="lb_reg_last_change_json"))

    # -- data-flow queries (C API version 3) --

    def dataflow_begin(self, sources=(), branches=()) -> None:
        """Start a data-flow query: runs from now on follow the `sources`
        ("console", "fuzz", "devices", "mmio:ADDR[+LEN]",
        "mem:ADDR+LEN[:bytes]"; none: console, fuzz and devices) and say
        what decides the `branches` (addresses)."""
        import json

        spec = json.dumps({"sources": list(sources), "branches": [f"0x{b:x}" for b in branches]})
        h = self._live()
        _check(self._v2("lb_dataflow_begin")(h, spec.encode()), h, "lb_dataflow_begin")

    def dataflow(self) -> dict:
        """The query so far: a `ladybug.dataflow/1` object."""
        import json

        return json.loads(self._json_call("lb_dataflow_json", what="lb_dataflow_json"))

    def dataflow_end(self) -> None:
        h = self._live()
        _check(self._v2("lb_dataflow_end")(h), h, "lb_dataflow_end")

    # -- concolic queries (C API version 4) --

    def solve(self, dir: str, *, flip: str | None = None, target: int | None = None, sources=(),
              max_insns: int = 1_000_000, timeout_ms: int | None = None, max_queries: int | None = None,
              loop_bound: int | None = None, solver: str | None = None, mmio: bool = False) -> dict:
        """A concolic query from here (`ladybug.solve/1`): `flip`
        ("ADDR[#N]": the N-th run of the branch at ADDR taken the other
        way) or `target` (an address: the generational search for an input
        that reaches it), the `sources` ("fuzz", "fuzz:STREAM" -- a typed
        input's named stream, "fuzz:*" every one --, "console",
        "mem:ADDR+LEN"; none: fuzz) symbolic; the queries and answers go
        to `dir`. `mmio` (`emu --sym-mmio`): the unmodelled peripheral
        reads are modelled first from what the code after each tests (the
        report's `mmio`); the models are the query's and go with it,
        so the machine's later runs read as before. The machine is left
        where the last run stopped, its fuzz input that run's (`goto` a
        snapshot brings back the input it was taken with)."""
        import json

        spec = {"dir": dir, "sources": list(sources), "max_insns": max_insns}
        if mmio:
            spec["mmio"] = True
        if flip is not None:
            spec["flip"] = flip
        if target is not None:
            spec["target"] = f"0x{target:x}"
        for k, v in (("timeout_ms", timeout_ms), ("max_queries", max_queries), ("loop_bound", loop_bound),
                     ("solver", solver)):
            if v is not None:
                spec[k] = v
        return json.loads(self._json_call("lb_solve", json.dumps(spec).encode(), what="lb_solve"))

    def symbol_at(self, addr: int) -> str | None:
        """The symbol `addr` is in, as `name` or `name+0x1c`; None if none."""
        out = ctypes.c_char_p()
        h = self._live()
        status = self._v2("lb_symbol_at")(h, addr, ctypes.byref(out))
        if status == _capi.LB_ERR_ARG:
            return None
        _check(status, h, "lb_symbol_at")
        return out.value.decode("utf-8", "replace") if out.value else None

    def symbols(self, filter: str = "", limit: int = 0) -> list[dict]:
        """The image's symbols whose names contain `filter` (any case), at
        most `limit` (0: all), by address: `{"name", "addr", "size"}`."""
        import json

        text = self._json_call("lb_symbols_json", filter.encode() if filter else None, limit, what="lb_symbols_json")
        return json.loads(text) if text else []
