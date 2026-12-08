"""Import what ladybug found statically into IDA (PLAN.md M28 PK-2).

The IDA side of tools/ghidra/LadybugImport.java, over the same JSON:
`ladybug identify --json` or `ladybug triage [--svd F] --json`, and
optionally a drcov file from `ladybug emu --coverage` (IDA's own Lighthouse
plugin reads drcov too; this colours blocks without it).

    File > Script file... > ladybug_import.py   (asks for the files)
    idat -A -S"ladybug_import.py triage.json [run.drcov]" fw.elf

  functions    a function at each address, named (SN_FORCE off: an existing
               user name stays); a repeatable comment with the library and
               how the name was found; aliases as extra names
  peripherals  a segment per SVD peripheral that is not mapped yet (class
               DATA, volatile in spirit: nothing is loaded), a name and a
               dword per register
  device_map   a data reference from each access's instruction to the
               register, "writes RCC.CR = 0x00000001" as a comment there,
               the registers in the function's comment
  drcov        covered blocks coloured

Written against IDA 7.x/8.x/9.x's Python 3 API (ida_*). Not run in this
repository's checks: no IDA here. tests/firmware/ghidra_check.py tests the
JSON both importers read, and the Ghidra one headless.
"""
import json
import struct
import sys

import ida_bytes
import ida_funcs
import ida_kernwin
import ida_name
import ida_nalt
import ida_segment
import ida_xref
import idc

COVER_COLOUR = 0x9FE09F  # BGR


def _hex(s):
    return int(s, 16)


def _thumb(addr, isas):
    if "thumb" in isas:
        try:
            idc.split_sreg_range(addr, "T", 1, idc.SR_user)
        except Exception:
            pass


def import_function(f, isas, stats):
    ea = _hex(f["address"])
    if ida_segment.getseg(ea) is None:
        return
    _thumb(ea, isas)
    if ida_funcs.get_func(ea) is None:
        if idc.create_insn(ea) or ida_bytes.is_code(ida_bytes.get_flags(ea)):
            if ida_funcs.add_func(ea):
                stats["created"] += 1
    cur = ida_name.get_name(ea)
    if not cur or cur.startswith(("sub_", "loc_", "nullsub_", "j_")):
        ida_name.set_name(ea, f["name"], ida_name.SN_NOWARN | ida_name.SN_NOCHECK)
    stats["named"] += 1
    note = "ladybug identify: " + f["name"]
    if f.get("lib"):
        note += " [" + f["lib"] + "]"
    if f.get("how"):
        note += " (" + f["how"] + ")"
    fn = ida_funcs.get_func(ea)
    if fn is not None:
        ida_funcs.set_func_cmt(fn, note, True)
    else:
        idc.set_cmt(ea, note, 1)


def import_peripheral(p, stats):
    base, size = _hex(p["base"]), int(p["size"])
    if size > 0 and ida_segment.getseg(base) is None:
        s = ida_segment.segment_t()
        s.start_ea, s.end_ea = base, base + size
        s.bitness = 1  # 32-bit
        s.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
        if ida_segment.add_segm_ex(s, p["name"], "DATA", ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_QUIET):
            stats["blocks"] += 1
    for r in p.get("registers", []):
        ea = _hex(r["address"])
        if ida_segment.getseg(ea) is None:
            continue
        sz = int(r.get("size", 4))
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, sz)
        {4: ida_bytes.create_dword, 2: ida_bytes.create_word, 1: ida_bytes.create_byte}.get(sz, ida_bytes.create_dword)(ea, sz)
        ida_name.set_name(ea, p["name"] + "_" + r["name"], ida_name.SN_NOWARN | ida_name.SN_NOCHECK)
        stats["labels"] += 1


def import_accesses(f, isas, stats):
    fa = _hex(f["address"])
    touched = []
    for x in f.get("accesses", []):
        pc, reg = _hex(x["pc"]), _hex(x["address"])
        write = x.get("access") == "write"
        what = x.get("peripheral") or ("0x%08x" % reg)
        if x.get("peripheral") and x.get("register"):
            what += "." + x["register"]
        if ida_segment.getseg(pc) is not None:
            ida_xref.add_dref(pc, reg, ida_xref.dr_W if write else ida_xref.dr_R)
            stats["refs"] += 1
            v = (" = " + x["value"]) if write and x.get("value") else ""
            c = ("writes " if write else "reads ") + what + v
            old = idc.get_cmt(pc, 0) or ""
            if c not in old:
                idc.set_cmt(pc, (old + "; " if old else "") + c, 0)
        if what not in touched:
            touched.append(what)
    fn = ida_funcs.get_func(fa)
    if touched and fn is not None:
        old = ida_funcs.get_func_cmt(fn, True) or ""
        ida_funcs.set_func_cmt(fn, (old + "\n" if old else "") + "ladybug triage: touches " + ", ".join(touched), True)


def import_drcov(path, stats):
    data = open(path, "rb").read()
    pos, bases, count = 0, [], None
    while pos < len(data):
        nl = data.find(b"\n", pos)
        nl = len(data) if nl < 0 else nl
        line = data[pos:nl].decode("utf-8", "replace").strip()
        pos = nl + 1
        if line.startswith("BB Table:"):
            count = int("".join(ch for ch in line if ch.isdigit()))
            break
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 5 and parts[0].isdigit():
            bases.append(int(parts[1], 0))
    if count is None:
        print("ladybug: %s is not a drcov file" % path)
        return
    for i in range(count):
        start, size, mod = struct.unpack_from("<IHH", data, pos + 8 * i)
        if mod >= len(bases):
            continue
        ea = bases[mod] + start
        for a in range(ea, ea + max(size, 1)):
            idc.set_color(a, idc.CIC_ITEM, COVER_COLOUR)
        stats["covered"] += 1


def main(argv):
    path = argv[0] if argv else ida_kernwin.ask_file(0, "*.json", "ladybug identify/triage JSON")
    if not path:
        return
    drcov = argv[1] if len(argv) > 1 else (None if argv else ida_kernwin.ask_file(0, "*.drcov", "drcov coverage (cancel for none)"))
    j = json.load(open(path))
    schema = j.get("schema", "")
    if not schema.startswith(("ladybug.identify/", "ladybug.triage/")):
        print("ladybug: %s is not ladybug identify/triage JSON (schema %r)" % (path, schema))
        return
    isas = j.get("isa", [])
    stats = dict(named=0, created=0, blocks=0, labels=0, refs=0, covered=0)
    funcs = (j.get("identify") or {}).get("functions", []) if "identify" in j else j.get("functions", [])
    for f in funcs:
        import_function(f, isas, stats)
    for p in j.get("peripherals", []) or []:
        import_peripheral(p, stats)
    for f in (j.get("device_map") or {}).get("functions", []):
        import_accesses(f, isas, stats)
    if drcov:
        import_drcov(drcov, stats)
    print("ladybug: %(named)d functions named (%(created)d created), %(blocks)d peripheral segments, "
          "%(labels)d register names, %(refs)d device references, %(covered)d covered blocks" % stats)


if __name__ == "__main__":
    main(list(idc.ARGV[1:]) if hasattr(idc, "ARGV") else sys.argv[1:])
