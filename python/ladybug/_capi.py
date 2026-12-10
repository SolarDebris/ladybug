"""The ctypes declarations of include/ladybug.h, and finding the library.

Nothing here is part of the public interface: `ladybug/__init__.py` is.
Everything is declared against LB_API_VERSION 4, and every struct carries
its own `struct_size`, so this module keeps working against a newer
library that only appends. Version 2-4's functions are declared
only where the library has them: against an older library they are
missing, and the methods that need them raise `Unsupported`.

Kept by hand; the gate's gen-tables check holds every declaration here
to the header (tests/firmware/capi_py_check.py).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys

LB_API_VERSION = 4

# -- the enums, as plain ints (ladybug/__init__.py wraps them) --------------

LB_OK = 0
LB_ERR_SETUP = 1
LB_ERR_ARG = 2
LB_ERR_NOMEM = 3
LB_ERR_IO = 4
LB_ERR_MEMORY = 5
LB_ERR_REFUSED = 6
LB_ERR_REENTRANT = 7
LB_ERR_STOPPED = 8
LB_ERR_PLUGIN = 9
LB_ERR_UNSUPPORTED = 10

LB_HOOK_TRANSLATE = 0
LB_HOOK_BLOCK = 1
LB_HOOK_INSN = 2
LB_HOOK_MEM = 3
LB_HOOK_EXCEPTION = 4
LB_HOOK_STOP = 5

# -- the structs ------------------------------------------------------------

CONSOLE_FN = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_char), ctypes.c_size_t, ctypes.c_void_p)


class OpenOptions(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("machine_file", ctypes.c_char_p),
        ("machine_json", ctypes.c_char_p),
        ("image", ctypes.c_char_p),
        ("plugins", ctypes.POINTER(ctypes.c_char_p)),
        ("plugin_count", ctypes.c_size_t),
        ("plugin_dirs", ctypes.POINTER(ctypes.c_char_p)),
        ("plugin_dir_count", ctypes.c_size_t),
        ("semihosting", ctypes.c_int),
        ("stop_on_fault", ctypes.c_int),
        ("console", CONSOLE_FN),
        ("log", CONSOLE_FN),
        ("user", ctypes.c_void_p),
        ("input", ctypes.c_void_p),
        ("input_len", ctypes.c_size_t),
        ("console_in", ctypes.c_void_p),
        ("console_in_len", ctypes.c_size_t),
    ]


class StopStruct(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("kind", ctypes.c_int),
        ("pc", ctypes.c_uint64),
        ("addr", ctypes.c_uint64),
        ("is_fault", ctypes.c_int),
        ("text", ctypes.c_char_p),
    ]


class RegionStruct(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("name", ctypes.c_char_p),
        ("base", ctypes.c_uint64),
        ("size", ctypes.c_uint64),
        ("kind", ctypes.c_int),
    ]


class HookEvent(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("kind", ctypes.c_int),
        ("pc", ctypes.c_uint64),
        ("pc_end", ctypes.c_uint64),
        ("insns", ctypes.c_uint64),
        ("addr", ctypes.c_uint64),
        ("len", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
        ("is_write", ctypes.c_int),
        ("is_mmio", ctypes.c_int),
        ("is_host", ctypes.c_int),
        ("exc_kind", ctypes.c_int),
        ("exc_number", ctypes.c_uint32),
        ("from_pc", ctypes.c_uint64),
        ("to", ctypes.c_uint64),
        ("stop", ctypes.POINTER(StopStruct)),
    ]


HOOK_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(HookEvent), ctypes.c_void_p)


class HookOptions(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("kind", ctypes.c_int),
        ("func", HOOK_FN),
        ("user", ctypes.c_void_p),
        ("pcs", ctypes.POINTER(ctypes.c_uint64)),
        ("pc_count", ctypes.c_size_t),
        ("lo", ctypes.c_uint64),
        ("hi", ctypes.c_uint64),
        ("reads", ctypes.c_int),
        ("writes", ctypes.c_int),
    ]


# -- finding libladybug -----------------------------------------------------

_LIBNAME = {"darwin": "libladybug.dylib", "win32": "ladybug.dll"}.get(sys.platform, "libladybug.so")


def library_candidates() -> list[str]:
    """Where to look for the library, in order.

    `LADYBUG_LIB` wins, so a checkout can be pointed at one build. Then
    the directory this package sits in (a wheel ships the library beside
    it), then `zig-out/lib` of the repository the package is checked out
    in, then the loader's own search path.
    """
    out: list[str] = []
    env = os.environ.get("LADYBUG_LIB")
    if env:
        out.append(env)
    here = os.path.dirname(os.path.abspath(__file__))
    out.append(os.path.join(here, _LIBNAME))
    repo = os.path.dirname(os.path.dirname(here))
    out.append(os.path.join(repo, "zig-out", "lib", _LIBNAME))
    found = ctypes.util.find_library("ladybug")
    if found:
        out.append(found)
    out.append(_LIBNAME)
    return out


class LibraryNotFound(Exception):
    """The ladybug shared library could not be loaded."""


_lib = None


def lib() -> ctypes.CDLL:
    """The loaded library, declared. Loaded once, on first use."""
    global _lib
    if _lib is not None:
        return _lib
    tried = []
    for path in library_candidates():
        try:
            _lib = ctypes.CDLL(path)
            break
        except OSError as e:
            tried.append(f"{path}: {e}")
    if _lib is None:
        raise LibraryNotFound(
            "cannot load the ladybug library. Build it with `zig build` and point\n"
            "LADYBUG_LIB at it, or install it. Tried:\n  " + "\n  ".join(tried)
        )
    _declare(_lib)
    return _lib


def _declare(L: ctypes.CDLL) -> None:
    u64, u32, sz, i, p, cp = (
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_char_p,
    )
    sig = {
        "lb_api_version": (u32, []),
        "lb_version": (cp, []),
        "lb_error": (cp, [p]),
        "lb_open": (i, [ctypes.POINTER(OpenOptions), ctypes.POINTER(ctypes.c_void_p)]),
        "lb_close": (None, [p]),
        "lb_reset": (i, [p]),
        "lb_run": (i, [p, u64, ctypes.POINTER(StopStruct)]),
        "lb_step": (i, [p, u64, ctypes.POINTER(StopStruct)]),
        "lb_run_to": (i, [p, u64, u64, ctypes.POINTER(StopStruct)]),
        "lb_retired": (u64, [p]),
        "lb_request_stop": (None, [p]),
        "lb_reg_count": (sz, [p]),
        "lb_reg_name": (cp, [p, sz]),
        "lb_reg_read": (i, [p, cp, ctypes.POINTER(u64)]),
        "lb_reg_write": (i, [p, cp, u64]),
        "lb_pc": (u64, [p]),
        "lb_mem_read": (i, [p, u64, p, sz]),
        "lb_mem_write": (i, [p, u64, p, sz]),
        "lb_region_count": (sz, [p]),
        "lb_region_at": (i, [p, sz, ctypes.POINTER(RegionStruct)]),
        "lb_symbol": (i, [p, cp, ctypes.POINTER(u64)]),
        "lb_hook_add": (i, [p, ctypes.POINTER(HookOptions), ctypes.POINTER(u32)]),
        "lb_hook_remove": (i, [p, u32]),
        "lb_snapshot_save": (i, [p, cp]),
        "lb_snapshot_load": (i, [p, cp, i]),
        "lb_snapshot_take": (i, [p, cp]),
        "lb_snapshot_goto": (i, [p, cp]),
        "lb_trace_text": (i, [p, cp]),
        "lb_trace_binary": (i, [p, cp]),
        "lb_coverage": (i, [p, cp]),
        "lb_coverage_write": (i, [p]),
        "lb_script": (i, [p, cp]),
    }
    for name, (ret, args) in sig.items():
        fn = getattr(L, name)
        fn.restype = ret
        fn.argtypes = args
    # API version 2 (an agent's session): only where the library has them.
    ccp = ctypes.POINTER(ctypes.c_char_p)
    sig2 = {
        "lb_history_enable": (i, [p]),
        "lb_breakpoint_add": (i, [p, u64]),
        "lb_breakpoint_remove": (i, [p, u64]),
        "lb_watchpoint_add": (i, [p, u64, u64, i, i, ctypes.POINTER(u32)]),
        "lb_watchpoint_remove": (i, [p, u32]),
        "lb_stop_on_output": (i, [p, cp]),
        "lb_console_input": (i, [p, p, sz]),
        "lb_report_enable": (i, [p, cp]),
        "lb_report_stop_on_unmodelled": (i, [p, i, i]),
        "lb_report_json": (i, [p, ccp]),
        "lb_stop_json": (i, [p, ccp]),
        "lb_disas_json": (i, [p, u64, u32, ccp]),
        "lb_symbol_at": (i, [p, u64, ccp]),
        "lb_symbols_json": (i, [p, cp, sz, ccp]),
    }
    # API version 3: reverse execution (M28 AN-2), data flow (AN-1).
    sig2.update({
        "lb_timeline_enable": (i, [p, u64]),
        "lb_timeline_disable": (i, [p]),
        "lb_timeline_seek": (i, [p, u64]),
        "lb_timeline_json": (i, [p, ccp]),
        "lb_last_write_json": (i, [p, u64, u64, u32, ccp]),
        "lb_reg_last_change_json": (i, [p, cp, u64, ccp]),
        "lb_dataflow_begin": (i, [p, cp]),
        "lb_dataflow_json": (i, [p, ccp]),
        "lb_dataflow_end": (i, [p]),
        # API version 4: concolic queries (M33 FT-13).
        "lb_solve": (i, [p, cp, ccp]),
    })
    for name, (ret, args) in sig2.items():
        try:
            fn = getattr(L, name)
        except AttributeError:
            continue
        fn.restype = ret
        fn.argtypes = args
