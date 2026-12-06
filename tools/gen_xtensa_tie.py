#!/usr/bin/env python3
"""Generate src/arch/xtensa/gen/tie_esp32s3.zig from Espressif's QEMU fork
(PLAN.md M23, ESP-3): the ESP32-S3's instruction set as its libisa tables
describe it -- target/xtensa/core-esp32s3/xtensa-modules.inc.c, Tensilica's
generated decoder -- and the names translate_tie_esp32s3.c gives semantics.

    tools/gen_xtensa_tie.py QEMU_SRC [--out FILE]

QEMU_SRC is the fork's source tree (firmware/build_esp32c3.sh's release
tarball, unpacked). What comes out, for ladybug's decoder and disassembler:

  - the format decoder and the x24 and format_32 slots' opcode decoders,
    translated from the C (the same nested tests, in the same order, so the
    first opcode libisa finds is the one found here), returning libisa's
    opcode number;
  - which of those opcodes are the TIE's (the ones the fork's
    translate_tie_esp32s3.c names: QEMU's other opcodes are the core's,
    which ladybug's hand-written decoder handles) and, for each, its
    visible operands in order -- the field each comes from, its register
    file (a, q, f) or none for an immediate, in/out, and the immediate's
    decoded value for every value of its field (the operand's decode
    function, run here by compiling it: they are table-sized, at most 8
    bits);
  - every opcode's name (libisa's), for the disassembler.

The C is not linked into ladybug: the generator compiles the operand decode
functions with the host's C compiler to tabulate them. The fork is
GPL-2.0-or-later; this output is a derived description of its tables.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile

ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
ap.add_argument("qemu_src")
ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "src", "arch", "xtensa", "gen", "tie_esp32s3.zig"))
a = ap.parse_args()

MOD = os.path.join(a.qemu_src, "target", "xtensa", "core-esp32s3", "xtensa-modules.inc.c")
TIE = os.path.join(a.qemu_src, "target", "xtensa", "translate_tie_esp32s3.c")
src = open(MOD).read()
tie_src = open(TIE).read()


def block(start_re):
    """The text of a top-level `... {` ... `};` or function body after start_re."""
    m = re.search(start_re, src, re.M)
    if not m:
        sys.exit(f"not found: {start_re}")
    i = src.index("{", m.end() - 1)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1:j]
    sys.exit("unbalanced")


def enum(name):
    return [x.strip() for x in block(r"^enum " + name + r" \{").split(",") if x.strip()]


fields = enum("xtensa_field_id")          # FIELD_x
opnd_ids = enum("xtensa_operand_id")      # OPERAND_x
iclass_ids = enum("xtensa_iclass_id")     # ICLASS_x
opcode_ids = enum("xtensa_opcode_id")     # OPCODE_x

# opcodes[]: { "name", ICLASS_x, flags, encode_fns, nfu, fu }
opcodes = re.findall(r'\{ "([^"]+)", (ICLASS_\w+),', block(r"^static xtensa_opcode_internal opcodes\[\] = \{"))
assert len(opcodes) == len(opcode_ids), (len(opcodes), len(opcode_ids))

# iclasses[]: { nargs, Iclass_x_args, nstate, ... }
icl = re.findall(r"\{ (\d+), (\w+|0)(?: /\*[^*]*\*/)?,", block(r"^static xtensa_iclass_internal iclasses\[\] = \{"))
assert len(icl) == len(iclass_ids)
iclass_args = {}
for (n, argsname), iid in zip(icl, iclass_ids):
    args = []
    if int(n):
        body = block(r"^static xtensa_arg_internal " + re.escape(argsname) + r"\[\] = \{")
        args = re.findall(r"\{ \{ (OPERAND_\w+) \}, '(.)' \}", body)
        assert len(args) == int(n), argsname
    iclass_args[iid] = args

# operands[]: { "name", FIELD_x, REGFILE_x|-1, num, flags, enc, dec, ator, rtoa }
ob = block(r"^static xtensa_operand_internal operands\[\] = \{")
ops = re.findall(r'\{ "([^"]+)", (FIELD_\w+|-1), (REGFILE_\w+|-1), (\d+),\s*([^,]+),\s*(\w+), (\w+),', ob)
assert len(ops) == len(opnd_ids), (len(ops), len(opnd_ids))
operands = {}
for o, oid in zip(ops, opnd_ids):
    name, field, rf, num, flags, enc, dec = o
    operands[oid] = dict(name=name, field=field, rf=rf, flags=flags, dec=dec)

# Field getters, per slot: tie_t = (tie_t << A) | ((insn[0] << B) >> C);
getter_re = re.compile(r"^static unsigned\n(Field_\w+)_Slot_(\w+)_get \(const xtensa_insnbuf insn\)\n\{\n(.*?)\n\}", re.M | re.S)
getters = {}
for m in getter_re.finditer(src):
    fname, slot, body = m.group(1), m.group(2), m.group(3)
    segs = [tuple(map(int, s)) for s in re.findall(r"tie_t = \(tie_t << (\d+)\) \| \(\(insn\[0\] << (\d+)\) >> (\d+)\);", body)]
    assert segs, fname
    getters[(fname, slot)] = segs


getters_by_fn = {f"{f}_Slot_{sl}_get": segs for (f, sl), segs in getters.items()}
# Each slot's getters, by field number (0: not in the slot).
slot_fields = {}
for sl in ("inst", "slot_format_32_0"):
    fl = [x.strip() for x in block(r"^Slot_" + sl + r"_get_field_fns\[\] = \{").split(",") if x.strip()]
    assert len(fl) == len(fields), (sl, len(fl), len(fields))
    slot_fields[sl] = fl


def zig_getter(segs):
    parts = "var t: u32 = 0;"
    for sh, l, r in segs:
        parts += f" t = (t << {sh}) | ((s << {l}) >> {r});" if sh < 32 else f" t = ((s << {l}) >> {r});"
    return parts + " return t;"


def width(segs):
    return sum(sh for sh, _, _ in segs)


# Which opcodes the TIE gives semantics to.
tie_names = set(re.findall(r'\.name = "([^"]+)"', tie_src[tie_src.index("tie_ops[]"):]))
# QEMU's core translators handle the rest.
name_of = [n for n, _ in opcodes]
missing = tie_names - set(name_of)
assert not missing, missing


# Each TIE opcode's translator and its parameters (translate_tie_esp32s3.c's
# tie_ops[]), the parameters' enum names resolved.
cenums = {"false": 0, "true": 1}
for m in re.finditer(r"typedef enum\s+\w*\s*\{(.*?)\}", tie_src, re.S):
    for i, nm in enumerate(x.strip() for x in m.group(1).split(",") if x.strip()):
        cenums[nm] = i
sem_of = {}
table = tie_src[tie_src.index("tie_ops[]"):]
for m in re.finditer(r'\.name = "([^"]+)",\s*\.translate = (\w+),(?:\s*\.par = \(const uint32_t\[\]\)\{([^}]*)\})?', table):
    pars = [x.strip() for x in (m.group(3) or "").split(",") if x.strip()]
    sem_of[m.group(1)] = (m.group(2), [cenums[x] if x in cenums else int(x, 0) for x in pars])
assert set(sem_of) == tie_names, tie_names - set(sem_of)


# The slot decoders, translated: if (A == n && B == m) return OPCODE_X; and
# nested blocks, (x == a || x == b).
def decoder(fname, slot, p):
    body = block(r"^" + fname + r" \(const xtensa_insnbuf insn\)\n")
    body = re.sub(r"Field_(\w+?)_Slot_" + slot + r"_get \(insn\)", lambda m: f"{p}_{m.group(1)}(s)", body)
    used = set(re.findall(p + r"_(\w+)\(s\)", body))
    body = body.replace("&&", "and").replace("||", "or")
    body = re.sub(r"return OPCODE_(\w+);", lambda m: f"return {opcode_ids.index('OPCODE_' + m.group(1))};", body)
    body = body.replace("return XTENSA_UNDEFINED;", "return null;")
    # C's `if (cond)\n  stmt;` -> Zig's `if (cond) stmt;` is the same, and
    # `if (cond)\n  { ... }` too: only the braces' layout differs.
    lines = []
    for line in body.splitlines():
        line = line.replace("\t", "        ")
        if line.strip():
            lines.append("    " + line)
    funcs = []
    for f in sorted(used):
        funcs.append(f"fn {p}_{f}(s: u32) u32 {{\n    {zig_getter(getters[('Field_' + f, slot)])}\n}}")
    return "\n".join(lines), funcs


x24_body, x24_funcs = decoder("Slot_inst_decode", "inst", "f")
f32_body, f32_funcs = decoder("Slot_slot_format_32_0_decode", "slot_format_32_0", "g")

# The format_32 slot buffer from the instruction word.
perm = block(r"^Slot_format_32_Format_slot_format_32_0_0_get \(const xtensa_insnbuf insn,\n\s+xtensa_insnbuf slotbuf\)\n")
perm_stmts = []
for m in re.finditer(r"slotbuf\[0\] = (.*?);", perm):
    e = m.group(1).replace("insn[0]", "w").replace("slotbuf[0]", "b")
    perm_stmts.append(f"b = {e};")
# The C's `~0xf00` are 32-bit complements.
perm_zig = re.sub(r"~(0x[0-9a-f]+)", r"~@as(u32, \1)", " ".join(perm_stmts))

# TIE opcodes, their visible operands.
REGFILES = {"REGFILE_AR": "ar", "REGFILE_QR": "qr", "REGFILE_FR": "fr", "-1": "imm"}
tie_ops = []   # (opcode index, name, [operand dicts])
sems = {}      # decode function -> (width)
for idx, (name, iclass) in enumerate(opcodes):
    if name not in tie_names:
        continue
    vis = []
    for oid, io in iclass_args[iclass]:
        o = operands[oid]
        if "INVISIBLE" in o["flags"]:
            continue
        assert "PCRELATIVE" not in o["flags"], name
        kind = REGFILES[o["rf"]]
        fname = o["field"]
        segs = {}
        for slot in ("inst", "slot_format_32_0"):
            fn = slot_fields[slot][fields.index(fname)]
            if fn != "0":
                segs[slot] = getters_by_fn[fn]
        assert segs, (name, o["name"], fname)
        w = max(width(s) for s in segs.values())
        if kind == "imm":
            sems.setdefault(o["dec"], 0)
            sems[o["dec"]] = max(sems[o["dec"]], w)
        vis.append(dict(name=o["name"], kind=kind, io=io, field=fname, dec=o["dec"], segs=segs, w=w))
    tie_ops.append((idx, name, vis))

# Tabulate the immediates' decode functions with the host's C compiler.
csrc = ["#include <stdio.h>", "typedef unsigned int uint32;", "#define ATTRIBUTE_UNUSED"]
for m in re.finditer(r"^static const unsigned (CONST_TBL_\w+)\[\] = \{.*?\};", src, re.M | re.S):
    csrc.append(m.group(0))
for d in sems:
    m = re.search(r"^static int\n" + d + r" \(uint32 \*valp[^)]*\)\n\{.*?\n\}", src, re.M | re.S)
    csrc.append(m.group(0))
csrc.append("int main(void) {")
for d, w in sems.items():
    assert w <= 12, (d, w)
    csrc.append(f'  printf("{d}");')
    csrc.append(f"  for (uint32 v = 0; v < {1 << w}u; v++) {{ uint32 x = v; {d}(&x); printf(\" %u\", x); }}")
    csrc.append('  printf("\\n");')
csrc.append("  return 0; }")
with tempfile.TemporaryDirectory() as td:
    cf, exe = os.path.join(td, "sem.c"), os.path.join(td, "sem")
    open(cf, "w").write("\n".join(csrc) + "\n")
    subprocess.run(["cc", "-O0", "-w", "-o", exe, cf], check=True)
    out = subprocess.run([exe], check=True, stdout=subprocess.PIPE, text=True).stdout
tables = {}
for line in out.splitlines():
    parts = line.split()
    tables[parts[0]] = [int(x) for x in parts[1:]]


def ident(name):
    return re.sub(r"[^a-z0-9]", "_", name.lower())


def zig_segs(segs):
    return "&.{" + ", ".join(f".{{ {sh}, {l}, {r} }}" for sh, l, r in segs) + "}"


o = []
o.append("//! Generated by tools/gen_xtensa_tie.py from Espressif's QEMU fork")
o.append("//! (esp-develop-9.2.2-20261109: target/xtensa/core-esp32s3/xtensa-modules.inc.c,")
o.append("//! translate_tie_esp32s3.c's opcode names). Do not edit; rerun the generator.")
o.append("//!")
o.append("//! The ESP32-S3's instruction formats and opcodes as libisa decodes them")
o.append("//! (PLAN.md M23, ESP-3): `decode` gives libisa's opcode for an instruction")
o.append("//! word -- null where libisa finds none -- and, for the TIE's opcodes, the")
o.append("//! visible operands' values, as QEMU's disas_xtensa_insn hands them to its")
o.append("//! translators (`arg[i].imm`). The fork is GPL-2.0-or-later.")
o.append("")
o.append("pub const Format = enum { x24, x16a, x16b, format_32 };")
o.append("")
o.append("/// libisa's format decoder.")
o.append("pub fn format(w: u32) Format {")
o.append("    if (w & 0x8 == 0) return .x24;")
o.append("    if (w & 0xc == 0x8) return .x16a;")
o.append("    if (w & 0xe == 0xc) return .x16b;")
o.append("    return .format_32;")
o.append("}")
o.append("")
o.append("/// The instruction's length from its first byte (libisa's length table).")
o.append("pub fn length(b0: u8) u8 {")
o.append("    return switch (format(b0)) {")
o.append("        .x24 => 3,")
o.append("        .x16a, .x16b => 2,")
o.append("        .format_32 => 4,")
o.append("    };")
o.append("}")
o.append("")
o.append("/// format_32's slot buffer from the instruction word.")
o.append("pub fn slot32(w: u32) u32 {")
o.append("    var b: u32 = 0;")
o.append("    " + perm_zig)
o.append("    return b;")
o.append("}")
o.append("")
o.append("/// The x24 slot's opcode decoder (Slot_inst_decode).")
o.append("pub fn opcodeX24(s: u32) ?u16 {")
o.append(x24_body)
o.append("}")
o.append("")
o.extend(x24_funcs)
o.append("")
o.append("/// format_32's slot's opcode decoder (Slot_slot_format_32_0_decode).")
o.append("pub fn opcode32(s: u32) ?u16 {")
o.append(f32_body)
o.append("}")
o.append("")
# format_32's getters under other names (the two slots share field names).
o.extend(f32_funcs)
o.append("")
o.append(f"pub const opcode_count = {len(opcodes)};")
o.append("/// Every opcode's name, by libisa's number.")
o.append("pub const names = [opcode_count][]const u8{")
for n, _ in opcodes:
    o.append(f'    "{n}",')
o.append("};")
o.append("")
o.append("/// The TIE's opcodes (those translate_tie_esp32s3.c gives semantics).")
o.append("pub const Op = enum(u16) {")
for idx, name, _ in tie_ops:
    o.append(f"    {ident(name)} = {idx},")
o.append("    _,")
o.append("};")
o.append("")
o.append("pub const Kind = enum(u8) { imm, ar, qr, fr };")
o.append("pub const Io = enum(u8) { in, out, inout };")
o.append("/// One bit range of a field: t = (t << n) | ((slot << l) >> r).")
o.append("pub const Seg = struct { u8, u8, u8 };")
o.append("pub const Operand = struct {")
o.append("    name: []const u8,")
o.append("    kind: Kind,")
o.append("    io: Io,")
o.append("    /// The field in the x24 slot and in format_32's (empty: not there).")
o.append("    x24: []const Seg,")
o.append("    f32: []const Seg,")
o.append("    /// An immediate's decoded value for each value of its field.")
o.append("    table: []const u32 = &.{},")
o.append("};")
o.append("")
for d, t in tables.items():
    o.append(f"const t_{ident(d)} = [_]u32{{ " + ", ".join(str(x) for x in t) + " };")
o.append("")
o.append("/// The visible operands of TIE opcode `op`, in order.")
o.append("pub fn operands(op: Op) []const Operand {")
o.append("    return switch (op) {")
IO = {"i": ".in", "o": ".out", "m": ".inout"}
for idx, name, vis in tie_ops:
    items = []
    for v in vis:
        tab = f", .table = &t_{ident(v['dec'])}" if v["kind"] == "imm" else ""
        items.append(f'.{{ .name = "{v["name"]}", .kind = .{v["kind"]}, .io = {IO[v["io"]]}, '
                     f'.x24 = {zig_segs(v["segs"].get("inst", []))}, .f32 = {zig_segs(v["segs"].get("slot_format_32_0", []))}{tab} }}')
    o.append(f"        .{ident(name)} => &.{{ " + ", ".join(items) + " },")
o.append("        _ => &.{},")
o.append("    };")
o.append("}")
o.append("")
xls = sorted({t for t, _ in sem_of.values()})
o.append("/// translate_tie_esp32s3.c's translators (translate_X), which the lifter")
o.append("/// follows one for one.")
o.append("pub const Xl = enum {")
for t in xls:
    o.append(f"    {t[len('translate_'):]},")
o.append("};")
o.append("")
o.append("pub const Sem = struct { xl: Xl, par: [4]u32 = @splat(0) };")
o.append("")
o.append("/// Opcode `op`'s translator and parameters (tie_ops[]'s .translate, .par).")
o.append("pub fn semantics(op: Op) Sem {")
o.append("    return switch (op) {")
for idx, name, _ in tie_ops:
    t, pars = sem_of[name]
    assert len(pars) <= 4, name
    ps = f", .par = .{{ {', '.join(str(x) for x in pars + [0] * (4 - len(pars)))} }}" if pars else ""
    o.append(f"        .{ident(name)} => .{{ .xl = .{t[len('translate_'):]}{ps} }},")
o.append("        _ => unreachable,")
o.append("    };")
o.append("}")
o.append("")
o.append("pub fn isTie(opc: u16) bool {")
o.append("    return switch (@as(Op, @enumFromInt(opc))) {")
o.append("        _ => false,")
o.append("        else => true,")
o.append("    };")
o.append("}")
o.append("")
o.append("pub fn field(segs: []const Seg, s: u32) u32 {")
o.append("    var t: u32 = 0;")
o.append("    for (segs) |g| {")
o.append("        const hi: u32 = if (g[0] >= 32) 0 else t << @intCast(g[0]);")
o.append("        t = hi | ((s << @intCast(g[1])) >> @intCast(g[2]));")
o.append("    }")
o.append("    return t;")
o.append("}")
o.append("")
o.append("/// A decoded instruction: libisa's opcode and, for a TIE one, its visible")
o.append("/// operands' values (a register's number, an immediate's value).")
o.append("pub const Decoded = struct {")
o.append("    opc: u16,")
o.append("    fmt: Format,")
o.append("    n: u8 = 0,")
o.append("    v: [max_operands]u32 = @splat(0),")
o.append("    pub fn tie(self: Decoded) ?Op {")
o.append("        return if (isTie(self.opc)) @enumFromInt(self.opc) else null;")
o.append("    }")
o.append("};")
o.append(f"pub const max_operands = {max(len(v) for _, _, v in tie_ops)};")
o.append("")
o.append("/// libisa's decode of the 24- or 32-bit instruction word `w` (the narrow")
o.append("/// formats are the core's: null).")
o.append("pub fn decode(w: u32) ?Decoded {")
o.append("    const fmt = format(w);")
o.append("    const s, const opc = switch (fmt) {")
o.append("        .x24 => .{ w & 0xffffff, opcodeX24(w & 0xffffff) orelse return null },")
o.append("        .format_32 => .{ slot32(w), opcode32(slot32(w)) orelse return null },")
o.append("        else => return null,")
o.append("    };")
o.append("    var d: Decoded = .{ .opc = opc, .fmt = fmt };")
o.append("    if (!isTie(opc)) return d;")
o.append("    const ops = operands(@enumFromInt(opc));")
o.append("    for (ops, 0..) |op, i| {")
o.append("        const raw = field(if (fmt == .x24) op.x24 else op.f32, s);")
o.append("        d.v[i] = if (op.kind == .imm) op.table[raw] else raw;")
o.append("    }")
o.append("    d.n = @intCast(ops.len);")
o.append("    return d;")
o.append("}")
o.append("")

open(a.out, "w").write("\n".join(o) + "\n")
# zig fmt's layout, so a rerun gives the committed bytes.
subprocess.run(["zig", "fmt", a.out], check=True, stdout=subprocess.DEVNULL)
print(f"{a.out}: {len(opcodes)} opcodes, {len(tie_ops)} TIE, {len(tables)} immediate tables")
