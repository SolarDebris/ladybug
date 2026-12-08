#!/usr/bin/env python3
"""Function signatures for `ladybug identify` (PLAN.md M28 RH-3).

A signature is a library function's bytes with every byte a relocation
touches masked (the bytes the linker fills in differ per image), its size,
a CRC-32 over the whole of it with the masked bytes zeroed, and the names
it calls at which offsets (the call graph `identify` uses to name callees
and to tell apart functions whose bytes are the same). FLIRT's idea, in a
text format:

    # comments
    @arch thumb                          the instruction set (identify's --arch)
    @lib newlib-nano 4.4.0 Arm-GNU-14.2.Rel1 thumb/v7e-m+fp/hard
    NAME SIZE CRC32 PREFIX MASKS REFS

PREFIX is the first 32 bytes (fewer for a smaller function) as hex, `..`
for a masked byte. MASKS is `off+len,...` (hex offsets and lengths of the
masked runs) or `-`. REFS is `off:kind:name,...` or `-`: kind `t` a Thumb
BL/B.W, `a` an ARM BL/B, `j` a RISC-V JAL, `c` a RISC-V AUIPC+JALR pair,
`cj` a compressed C.J/C.JAL, `w` a 32-bit word holding the address. A
`*` in front of NAME marks a function local to its object (static).

Inputs:

    gen_sigs.py objs  --arch A --lib "NAME VERSION ..." ARCHIVE_OR_OBJECT...
        functions of relocatable objects (.o, or the members of a .a):
        the relocations give the masks. Right for ARM, where the linker
        does not change code size.
    gen_sigs.py linked --arch A --lib "NAME ..." --archives A.a... ELF
        functions of an executable linked with -Wl,--emit-relocs, as the
        linker left them -- for RISC-V, whose linker relaxation shortens
        calls and address loads, so an object's bytes are not the image's.
        Only functions some ARCHIVE defines are kept (not the app's own);
        each gets its archive's name as its library.

Output goes to stdout (or --out); `build_sigs.sh` runs the pinned recipes
into src/analysis/sigs/. Needs pyelftools (as the oracles do).
"""

import argparse
import os
import struct
import sys
import zlib

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import io

PREFIX = 32

# Bytes each relocation type rewrites (from its offset), per machine. A
# type not listed rewrites 4; 0 is a marker relocation (no bytes).
ARM_LEN = {0: 0, 40: 0, 11: 2, 102: 2, 103: 2, 13: 2, 105: 0, 106: 0}
ARM_REF = {10: "t", 30: "t", 28: "a", 29: "a", 2: "w"}
# (R_RISCV_ALIGN and R_RISCV_RELAX mark; the ADD/SUB/SET pairs are label
# differences, their width in the name.)
RISCV_LEN = {0: 0, 51: 0, 43: 0, 41: 0, 42: 0, 18: 8, 19: 8, 44: 2, 45: 2, 46: 2,
             2: 8, 33: 1, 34: 2, 35: 4, 36: 8, 37: 1, 38: 2, 39: 4, 40: 8,
             52: 1, 53: 1, 54: 1, 55: 2, 56: 4, 57: 4}
RISCV_REF = {17: "j", 18: "c", 19: "c", 45: "cj", 1: "w"}
MIPS_LEN = {0: 0}
MIPS_REF = {4: "m26", 2: "w"}
X86_64_LEN = {0: 0, 1: 8, 24: 8}
X86_64_REF = {2: "x", 4: "x"}
I386_LEN = {0: 0}
I386_REF = {2: "x", 4: "x", 1: "w"}
XTENSA_LEN = {0: 0, 11: 0, 1: 4, 20: 3, 21: 3}
XTENSA_REF = {}
MACHINES = {
    "EM_ARM": (ARM_LEN, ARM_REF),
    "EM_RISCV": (RISCV_LEN, RISCV_REF),
    "EM_MIPS": (MIPS_LEN, MIPS_REF),
    "EM_X86_64": (X86_64_LEN, X86_64_REF),
    "EM_386": (I386_LEN, I386_REF),
    "EM_XTENSA": (XTENSA_LEN, XTENSA_REF),
}


def ar_members(data):
    """The members of a System V / GNU `ar` archive: (name, bytes)."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos, names = 8, b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("latin-1").rstrip()
        size = int(hdr[48:58].decode().strip())
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            names = body
            continue
        if name in ("/", "/SYM64/"):
            continue
        if name.startswith("/") and name[1:].isdigit():
            off = int(name[1:])
            name = names[off:names.index(b"/\n", off)].decode("latin-1")
        else:
            name = name.rstrip("/")
        yield name, body


def inputs(paths):
    for p in paths:
        data = open(p, "rb").read()
        if data.startswith(b"!<arch>\n"):
            for name, body in ar_members(data):
                if body[:4] == b"\x7fELF":
                    yield f"{os.path.basename(p)}({name})", body
        elif data[:4] == b"\x7fELF":
            yield os.path.basename(p), data


class Fn:
    __slots__ = ("name", "local", "data", "masks", "refs")

    def __init__(self, name, local, data):
        self.name, self.local, self.data = name, local, bytearray(data)
        self.masks = bytearray(len(data))  # 1 = masked
        self.refs = []

    def mask(self, off, n):
        for i in range(max(0, off), min(len(self.data), off + n)):
            self.masks[i] = 1

    def line(self):
        z = bytes(0 if m else b for b, m in zip(self.data, self.masks))
        crc = zlib.crc32(z) & 0xffffffff
        pre = "".join(".." if self.masks[i] else f"{self.data[i]:02x}" for i in range(min(PREFIX, len(self.data))))
        runs, i, n = [], 0, len(self.masks)
        while i < n:
            if self.masks[i]:
                j = i
                while j < n and self.masks[j]:
                    j += 1
                runs.append(f"{i:x}+{j - i:x}")
                i = j
            else:
                i += 1
        refs = ",".join(f"{o:x}:{k}:{t}" for o, k, t in sorted(set(self.refs)))
        name = ("*" if self.local else "") + self.name
        return f"{name} {len(self.data):x} {crc:08x} {pre} {','.join(runs) or '-'} {refs or '-'}"

    def strong(self):
        """Bytes that are not masked."""
        return len(self.masks) - sum(self.masks)


def callee(name):
    """A name a call can be said to go to: not an assembler-local label
    (`.L12`, which --emit-relocs keeps for a branch inside a function) or an
    ARM mapping symbol (`$t`)."""
    return bool(name) and not name.startswith((".L", "$"))


def is_code_sym(s):
    return (s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0 and s.name
            and isinstance(s["st_shndx"], int))


def reloc_tables(elf):
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection) and sec["sh_info"]:
            yield sec


def ref_name(symtab, sym_index, elf, by_section):
    s = symtab.get_symbol(sym_index)
    if s.name:
        return s.name
    # A section symbol plus an addend: the function at that spot, if one.
    return None


def from_object(data, machine_tabs, keep):
    elf = ELFFile(io.BytesIO(data))
    lens, refkinds = MACHINES.get(elf["e_machine"], ({}, {}))
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        return []
    fns_by_sec = {}
    for s in symtab.iter_symbols():
        if not is_code_sym(s):
            continue
        sec = elf.get_section(s["st_shndx"])
        if not sec["sh_flags"] & 4:  # SHF_EXECINSTR
            continue
        start = s["st_value"] & ~1 if elf["e_machine"] == "EM_ARM" else s["st_value"]
        body = sec.data()[start:start + s["st_size"]]
        if len(body) != s["st_size"]:
            continue
        f = Fn(s.name, s["st_info"]["bind"] == "STB_LOCAL", body)
        fns_by_sec.setdefault(s["st_shndx"], []).append((start, f))
    for rs in reloc_tables(elf):
        target = rs["sh_info"]
        if target not in fns_by_sec:
            continue
        rsym = elf.get_section(rs["sh_link"])
        for r in rs.iter_relocations():
            off, typ = r["r_offset"], r["r_info_type"]
            n = lens.get(typ, 4)
            for start, f in fns_by_sec[target]:
                if start <= off < start + len(f.data):
                    f.mask(off - start, n)
                    k = refkinds.get(typ)
                    if k and r["r_info_sym"]:
                        nm = ref_name(rsym, r["r_info_sym"], elf, None)
                        tsym = rsym.get_symbol(r["r_info_sym"])
                        func = tsym["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE") and callee(nm)
                        if func and (k != "w" or tsym["st_info"]["type"] == "STT_FUNC"):
                            f.refs.append((off - start, k, nm))
    out = []
    for fl in fns_by_sec.values():
        for _, f in fl:
            if keep(f):
                out.append(f)
    return out


def from_linked(path, archive_names, lib_of):
    """Functions of a linked ELF (with --emit-relocs) named in archive_names."""
    elf = ELFFile(open(path, "rb"))
    lens, refkinds = MACHINES.get(elf["e_machine"], ({}, {}))
    symtab = elf.get_section_by_name(".symtab")
    secs = list(elf.iter_sections())
    fns = []  # (addr, Fn, lib)
    seen = set()
    for s in symtab.iter_symbols():
        if not is_code_sym(s) or s.name not in archive_names:
            continue
        sec = secs[s["st_shndx"]]
        if not sec["sh_flags"] & 4:
            continue
        a = s["st_value"]
        if (a, s.name) in seen:
            continue
        seen.add((a, s.name))
        off = a - sec["sh_addr"]
        body = sec.data()[off:off + s["st_size"]]
        if len(body) != s["st_size"]:
            continue
        fns.append((a, Fn(s.name, s["st_info"]["bind"] == "STB_LOCAL", body), lib_of(s.name)))
    fns.sort(key=lambda t: t[0])
    starts = [t[0] for t in fns]
    import bisect
    for rs in reloc_tables(elf):
        rsym = elf.get_section(rs["sh_link"])
        for r in rs.iter_relocations():
            off, typ = r["r_offset"], r["r_info_type"]
            i = bisect.bisect_right(starts, off) - 1
            if i < 0:
                continue
            a, f, _ = fns[i]
            if not (a <= off < a + len(f.data)):
                continue
            f.mask(off - a, lens.get(typ, 4))
            k = refkinds.get(typ)
            if k and r["r_info_sym"]:
                tsym = rsym.get_symbol(r["r_info_sym"])
                if callee(tsym.name) and tsym["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE") and (k != "w" or tsym["st_info"]["type"] == "STT_FUNC"):
                    f.refs.append((off - a, k, tsym.name))
    return fns


def archive_defs(paths):
    """name -> archive basename, for every function an archive defines."""
    d = {}
    for p in paths:
        lib = os.path.basename(p)
        for member, data in inputs([p]):
            elf = ELFFile(io.BytesIO(data))
            st = elf.get_section_by_name(".symtab")
            if st is None:
                continue
            for s in st.iter_symbols():
                if is_code_sym(s):
                    d.setdefault(s.name, lib)
    return d


def header_aliases(headers, names):
    """(new, old) for each `#define OLD NEW` naming one of `names`."""
    import re
    rx = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*(?:/[*/].*)?$")
    out = []
    for h in headers:
        for ln in open(h, errors="replace"):
            m = rx.match(ln)
            if m and m.group(2) in names and m.group(1) != m.group(2):
                out.append((m.group(2), m.group(1)))
    return sorted(set(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("objs", "linked"):
        p = sub.add_parser(c)
        p.add_argument("--arch", required=True)
        p.add_argument("--lib", required=True, help="the @lib line: NAME VERSION and what built it")
        p.add_argument("--out")
        p.add_argument("--min-size", type=lambda x: int(x, 0), default=4)
        p.add_argument("--exclude", action="append", default=[], help="a function name prefix to leave out")
        if c == "linked":
            p.add_argument("--archives", nargs="+", required=True)
            p.add_argument("--label", action="append", default=[], metavar="ARCHIVE=LIB",
                           help="the @lib line for an archive's functions (default: --lib and the archive's name)")
        p.add_argument("--aliases", nargs="+", default=[],
                       help="C headers whose `#define OLD NEW` lines rename a function (a HAL's "
                            "stm32_hal_legacy.h, CMSIS's core_cm*.h): written as @alias NEW OLD")
        p.add_argument("files", nargs="+")
    p = sub.add_parser("merge", help="files of one @arch into one: each @lib once, a line once")
    p.add_argument("--out", required=True)
    p.add_argument("files", nargs="+")
    a = ap.parse_args()

    if a.cmd == "merge":
        arch, groups, seen = None, {}, set()
        for path in a.files:
            lib = None
            for ln in open(path):
                ln = ln.rstrip("\n")
                if not ln or ln.startswith("#"):
                    continue
                if ln.startswith("@arch "):
                    if arch not in (None, ln[6:]):
                        sys.exit(f"{path}: @arch {ln[6:]}, not {arch}")
                    arch = ln[6:]
                elif ln.startswith("@lib "):
                    lib = ln[5:]
                    groups.setdefault(lib, [])
                elif ln.startswith("@alias "):
                    if ln not in seen:
                        seen.add(ln)
                        groups[lib].insert(0, ln)
                elif ln not in seen:
                    seen.add(ln)
                    groups[lib].append(ln)
        with open(a.out, "w") as w:
            w.write("# ladybug identify signatures (tools/sigs/build_sigs.sh; format: tools/sigs/gen_sigs.py)\n")
            w.write(f"@arch {arch}\n")
            for lib, ls in groups.items():
                w.write(f"@lib {lib}\n")
                for ln in ls:
                    w.write(ln + "\n")
        return

    def keep(f):
        return len(f.data) >= a.min_size and not any(f.name.startswith(x) for x in a.exclude)

    lines = []
    if a.cmd == "objs":
        seen = set()
        for member, data in inputs(a.files):
            for f in from_object(data, None, keep):
                ln = f.line()
                if ln not in seen:
                    seen.add(ln)
                    lines.append(ln)
        groups = {a.lib: lines}
    else:
        defs = archive_defs(a.archives)
        labels = dict(x.split("=", 1) for x in a.label)
        groups = {}
        for path in a.files:
            for _, f, lib in from_linked(path, defs, defs.get):
                if keep(f):
                    groups.setdefault(labels.get(lib, f"{a.lib} {lib}"), []).append(f.line())
    names = {ln.split(" ", 1)[0].lstrip("*") for ls in groups.values() for ln in ls}
    aliases = header_aliases(a.aliases, names)
    w = open(a.out, "w") if a.out else sys.stdout
    w.write(f"@arch {a.arch}\n")
    for lib, ls in groups.items():
        w.write(f"@lib {lib}\n")
        for new, old in aliases:
            w.write(f"@alias {new} {old}\n")
        aliases = []
        for ln in sorted(set(ls)):
            w.write(ln + "\n")


if __name__ == "__main__":
    main()
