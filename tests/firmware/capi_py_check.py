#!/usr/bin/env python3
"""python/ladybug/_capi.py against include/ladybug.h (PLAN.md M32 ST-8).

    capi_py_check.py [--header FILE] [--capi FILE]

The ctypes declarations are written by hand beside the header; this
reads both and says where they disagree:

  - every function the header declares is declared in _capi.py, and no
    other, with the header's restype and argtypes;
  - every header struct has its ctypes.Structure, field for field (name,
    type, order), and _capi.py has no other Structure;
  - every LB_* constant in _capi.py has the header's value.

Types are compared as ctypes sees them: `const char *` is c_char_p (or
POINTER(c_char), for a callback that takes bytes and a length), any
other `void *` or `lb_machine *` is c_void_p, an enum is c_int, a struct
pointer is POINTER(its Structure), a function pointer a CFUNCTYPE with
the same restype and argtypes. Constness is not ctypes' business. Note
that on LP64 c_size_t and c_uint64 are one class, so those two cannot be
told apart (nor do they differ in layout there).

The header is read by a small parser of the C it uses (typedef'd
structs, enums and function pointers, prototypes); anything else in it is
an error, so the header growing a new kind of declaration fails here
rather than going unchecked. _capi.py is imported (it does not load the
library) and its `_declare` run against a recorder.

The gen-tables gate check runs it (gen_tables_check.py, name `capi-py`).
Exit 0 when they agree, 1 when they do not.
"""
from __future__ import annotations

import argparse
import ctypes
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
HEADER = os.path.join(REPO, "include", "ladybug.h")
CAPI = os.path.join(REPO, "python", "ladybug", "_capi.py")

# The header's struct typedefs and the Structure each is in _capi.py.
STRUCTS = {
    "lb_open_options": "OpenOptions",
    "lb_stop": "StopStruct",
    "lb_region": "RegionStruct",
    "lb_hook_event": "HookEvent",
    "lb_hook_options": "HookOptions",
}
# Fields named differently in Python: `from` is a keyword there.
RENAMED = {("lb_hook_event", "from"): "from_pc"}

INTS = {
    "int": ctypes.c_int,
    "uint32_t": ctypes.c_uint32,
    "uint64_t": ctypes.c_uint64,
    "size_t": ctypes.c_size_t,
}


class HeaderError(Exception):
    pass


# -- reading the header ---------------------------------------------------------
#
# A type is one of: ("void",), ("int", name), ("enum", name),
# ("opaque", name), ("struct", name), ("ptr", type), ("fn", ret, [params]).


class Header:
    def __init__(self, text: str):
        self.defines: dict[str, int] = {}
        self.enums: dict[str, dict[str, int]] = {}
        self.opaque: set[str] = set()
        self.structs: dict[str, list[tuple[str, tuple]]] = {}
        self.fnptrs: dict[str, tuple] = {}
        self.functions: dict[str, tuple] = {}
        self._parse(text)

    @property
    def constants(self) -> dict[str, int]:
        out = dict(self.defines)
        for e in self.enums.values():
            out.update(e)
        return out

    def _parse(self, text):
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        text = re.sub(r"//[^\n]*", " ", text)
        body, skip = [], 0
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("#"):
                if s.startswith("#ifdef __cplusplus"):
                    skip += 1
                elif s.startswith("#endif") and skip:
                    skip -= 1
                m = re.match(r"#define\s+(LB_\w+)\s+(\d+)u?\s*$", s)
                if m:
                    self.defines[m.group(1)] = int(m.group(2))
                continue
            if not skip:
                body.append(line)
        text = " ".join(body)
        for decl in split_top(text, ";"):
            decl = " ".join(decl.split())
            if decl:
                self._decl(decl)

    def _decl(self, d):
        m = re.fullmatch(r"typedef struct (\w+) (\w+)", d)
        if m and m.group(1) == m.group(2):
            self.opaque.add(m.group(1))
            return
        m = re.fullmatch(r"typedef enum \{(.*)\} (\w+)", d)
        if m:
            vals = {}
            for item in m.group(1).split(","):
                if item.strip():
                    k, v = item.split("=")
                    vals[k.strip()] = int(v.strip(), 0)
            self.enums[m.group(2)] = vals
            return
        m = re.fullmatch(r"typedef struct \{(.*)\} (\w+)", d)
        if m:
            fields = []
            for f in split_top(m.group(1), ";"):
                if f.strip():
                    fields += self._declarators(f.strip())
            self.structs[m.group(2)] = fields
            return
        m = re.fullmatch(r"typedef (.*)", d)
        if m:
            [(name, t)] = self._declarators(m.group(1))
            if t[0] != "fn" and not (t[0] == "ptr" and t[1][0] == "fn"):
                raise HeaderError(f"cannot read the typedef `{d}`")
            self.fnptrs[name] = t
            return
        m = re.fullmatch(r"(.*?)(\w+) ?\((.*)\)", d)
        if m and not d.startswith("typedef"):
            self.functions[m.group(2)] = ("fn", self._type(m.group(1)), self._params(m.group(3)))
            return
        raise HeaderError(f"cannot read the declaration `{d}`")

    def _params(self, s):
        s = s.strip()
        if s in ("", "void"):
            return []
        return [t for _, t in (self._declarator(p.strip(), named=False) for p in split_top(s, ","))]

    def _declarators(self, s):
        """`uint64_t lo, hi` -> two; a function pointer is one."""
        if "(" in s:
            return [self._declarator(s)]
        parts = [p.strip() for p in s.split(",")]
        first = self._declarator(parts[0])
        base = parts[0][: parts[0].rfind(first[0])]
        base = base.rstrip(" *")
        return [first] + [self._declarator(base + " " + p) for p in parts[1:]]

    def _declarator(self, s, named=True):
        m = re.fullmatch(r"(.*)\(\s*\*\s*(\w*)\s*\)\s*\((.*)\)", s)
        if m:
            return m.group(2), ("ptr", ("fn", self._type(m.group(1)), self._params(m.group(3))))
        m = re.fullmatch(r"(.*?[\s*])(\w+)", s)
        if m and named:
            return m.group(2), self._type(m.group(1))
        if m and m.group(2) not in INTS and m.group(2) not in ("void", "char") \
                and not self._known(m.group(2)):
            return m.group(2), self._type(m.group(1))
        return "", self._type(s)

    def _known(self, name):
        return name in self.enums or name in self.opaque or name in self.structs or name in self.fnptrs

    def _type(self, s):
        toks = re.findall(r"\w+|\*", s)
        stars = toks.count("*")
        words = [t for t in toks if t not in ("*", "const")]
        if len(words) != 1:
            raise HeaderError(f"cannot read the type `{s.strip()}`")
        w = words[0]
        if w == "void":
            t = ("void",)
        elif w == "char":
            t = ("int", "char")
        elif w in INTS:
            t = ("int", w)
        elif w in self.enums:
            t = ("enum", w)
        elif w in self.opaque:
            t = ("opaque", w)
        elif w in self.structs:
            t = ("struct", w)
        elif w in self.fnptrs:
            t = self.fnptrs[w]
        else:
            raise HeaderError(f"unknown type `{w}` in `{s.strip()}`")
        for _ in range(stars):
            t = ("ptr", t)
        return t


def split_top(s, sep):
    """`s` split at `sep` outside braces and parentheses."""
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
        if ch == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def show(t):
    k = t[0]
    if k == "void":
        return "void"
    if k in ("int", "enum", "opaque", "struct"):
        return t[1]
    if k == "ptr":
        return show(t[1]) if t[1][0] == "fn" else show(t[1]) + " *"
    return f"{show(t[1])} (*)({', '.join(show(p) for p in t[2])})"


# -- comparing ------------------------------------------------------------------


def ctname(c):
    if c is None:
        return "None"
    if isinstance(c, type) and issubclass(c, ctypes._Pointer):
        return f"POINTER({ctname(c._type_)})"
    return getattr(c, "__name__", repr(c))


def mismatch(c, t, mod):
    """Why ctypes type `c` is not header type `t`, or None."""
    k = t[0]
    if k == "void":
        return None if c is None else f"{ctname(c)} for void"
    want = None
    if k == "int":
        want = INTS.get(t[1])
    elif k == "enum":
        want = ctypes.c_int
    elif k == "ptr":
        inner = t[1]
        if inner[0] == "fn":
            return fn_mismatch(c, inner, mod)
        if inner == ("int", "char"):
            if c is ctypes.c_char_p or c is ctypes.POINTER(ctypes.c_char):
                return None
            return f"{ctname(c)} for {show(t)}"
        if inner[0] in ("void", "opaque"):
            want = ctypes.c_void_p
        elif inner[0] == "struct":
            cls = getattr(mod, STRUCTS.get(inner[1], ""), None)
            want = ctypes.POINTER(cls) if cls is not None else None
        else:
            if isinstance(c, type) and issubclass(c, ctypes._Pointer):
                why = mismatch(c._type_, inner, mod)
                return None if why is None else f"{ctname(c)} for {show(t)}: {why}"
            return f"{ctname(c)} for {show(t)}"
    if want is None or c is not want:
        return f"{ctname(c)} for {show(t)}"
    return None


def fn_mismatch(c, fn, mod):
    if not (isinstance(c, type) and issubclass(c, ctypes._CFuncPtr)):
        return f"{ctname(c)} for a function pointer"
    if c._flags_ & ctypes._FUNCFLAG_CDECL != ctypes._FUNCFLAG_CDECL:
        return "a callback that is not CFUNCTYPE"
    _, ret, params = fn
    why = mismatch(c._restype_, ret, mod)
    if why:
        return f"the callback's return: {why}"
    args = c._argtypes_ or ()
    if len(args) != len(params):
        return f"a callback of {len(args)} arguments for one of {len(params)}"
    for i, (a, p) in enumerate(zip(args, params)):
        why = mismatch(a, p, mod)
        if why:
            return f"the callback's argument {i + 1}: {why}"
    return None


class _Recorder:
    """Stands in for the CDLL: remembers what `_declare` sets."""

    def __init__(self):
        self.fns: dict[str, object] = {}

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return self.fns.setdefault(name, type("Fn", (), {})())


def load(path):
    spec = importlib.util.spec_from_file_location("_capi_under_check", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check(header_path=HEADER, capi_path=CAPI):
    """(problems, summary) for the two files."""
    try:
        h = Header(open(header_path).read())
    except HeaderError as e:
        return [f"{os.path.basename(header_path)}: {e} (this checker reads only the C the header used so far)"], ""
    mod = load(capi_path)
    rec = _Recorder()
    mod._declare(rec)
    bad = []

    for name in sorted(set(h.functions) - set(rec.fns)):
        bad.append(f"{name}: in the header, not declared in _capi.py")
    for name in sorted(set(rec.fns) - set(h.functions)):
        bad.append(f"{name}: declared in _capi.py, not in the header")
    for name in sorted(set(h.functions) & set(rec.fns)):
        _, ret, params = h.functions[name]
        f = rec.fns[name]
        if not hasattr(f, "restype") or not hasattr(f, "argtypes"):
            bad.append(f"{name}: _capi.py does not set its restype and argtypes")
            continue
        why = mismatch(f.restype, ret, mod)
        if why:
            bad.append(f"{name}: restype {why}")
        if len(f.argtypes) != len(params):
            bad.append(f"{name}: {len(f.argtypes)} argtypes for {len(params)} parameters")
            continue
        for i, (a, p) in enumerate(zip(f.argtypes, params)):
            why = mismatch(a, p, mod)
            if why:
                bad.append(f"{name}: argument {i + 1}: {why}")

    classes = {n for n, v in vars(mod).items()
               if isinstance(v, type) and issubclass(v, ctypes.Structure) and v.__module__ == mod.__name__}
    for cls in sorted(classes - set(STRUCTS.values())):
        bad.append(f"{cls}: a Structure in _capi.py with no header struct named for it here")
    for sname, fields in h.structs.items():
        cname = STRUCTS.get(sname)
        cls = getattr(mod, cname, None) if cname else None
        if cls is None:
            bad.append(f"{sname}: no Structure for it in _capi.py")
            continue
        py = cls._fields_
        if len(py) != len(fields):
            bad.append(f"{cname}: {len(py)} fields for {sname}'s {len(fields)}")
        for i, ((pn, pt), (fn, ft)) in enumerate(zip(py, fields)):
            want = RENAMED.get((sname, fn), fn)
            if pn != want:
                bad.append(f"{cname}: field {i + 1} is `{pn}`, {sname}'s is `{fn}`")
            why = mismatch(pt, ft, mod)
            if why:
                bad.append(f"{cname}.{pn}: {why}")

    consts = h.constants
    ours = {n: v for n, v in vars(mod).items() if re.fullmatch(r"LB_[A-Z0-9_]+", n) and isinstance(v, int)}
    for n, v in sorted(ours.items()):
        if n not in consts:
            bad.append(f"{n}: in _capi.py, not in the header")
        elif consts[n] != v:
            bad.append(f"{n}: {v} in _capi.py, {consts[n]} in the header")

    summary = (f"{len(h.functions)} functions, {len(h.structs)} structs, "
               f"{len(ours)} constants agree with the header")
    return bad, summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--header", default=HEADER)
    ap.add_argument("--capi", default=CAPI)
    a = ap.parse_args(argv)
    bad, summary = check(a.header, a.capi)
    for line in bad:
        print(line)
    print(f"capi-py: {summary}" if not bad else f"capi-py: {len(bad)} disagreements")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
