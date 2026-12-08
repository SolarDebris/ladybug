"""`ladybug bdiff`'s comparison (python/ladybug/bdiff.py, PLAN.md M28
PK-3) on made-up runs: the function tables, segments, the control-flow
walk with its resynchronisation, device accesses and output. The real
runs are tests/firmware/bdiff_check.py's."""

from ladybug import bdiff as B


def table(*entries, source="symbols"):
    return B.Functions(entries, source)


class NoShapes:
    """Shapes as when nothing could be disassembled: every function's
    offsets are comparable."""

    def get(self, name):
        return None


class FixedShapes:
    def __init__(self, shapes):
        self.shapes = shapes

    def get(self, name):
        return self.shapes.get(name)


def version(pcs, t, mmio=(), console=b""):
    return {"pcs": list(pcs), "table": t, "segments": B.segments(list(pcs), t), "mmio": list(mmio),
            "console": console}


T = table((0x100, 0x20, "main"), (0x120, 0x10, "f"), (0x130, 0x10, "g"))


def test_locate_names_offsets_gaps_and_thumb_bit():
    t = table((0x101, 0x10, "main"), (0x101, 0x10, "alias_z"), (0x201, 0x8, "f"), (0x300, 0, "g"), (0x400, 4, "h"))
    assert t.locate(0x100) == ("alias_z", 0)       # aliases: one name, the same on both versions
    assert t.locate(0x10e) == ("alias_z", 0xe)
    assert t.locate(0x110) == ("after:alias_z", 0)  # code no entry covers
    assert t.locate(0x150) == ("after:alias_z", 0x40)
    assert t.locate(0x204) == ("f", 4)
    assert t.locate(0x3f0) == ("g", 0xf0)           # no size: up to the next entry
    assert t.locate(0x80) == ("<unnamed>", 0x80)
    assert t.symbol(0x204) == "f+0x4" and t.symbol(0x200) == "f"


def test_segments_split_at_function_changes():
    segs = B.segments([0x100, 0x102, 0x120, 0x122, 0x104], T)
    assert [(k, i, o) for k, i, o in segs] == [("main", 0, [0, 2]), ("f", 2, [0, 2]), ("main", 4, [4])]
    agg = B.per_function(segs)
    assert agg["main"] == {"first": 0, "entries": 1, "segments": 2, "insns": 3, "offsets": 3}
    assert agg["f"]["entries"] == 1 and agg["f"]["insns"] == 2


def test_same_runs_have_no_divergence():
    a = version([0x100, 0x120, 0x104], T)
    b = version([0x100, 0x120, 0x104], T)
    divs, changed = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert divs == [] and changed == []


def test_moved_functions_align_by_name():
    # b's functions all lie 0x1000 higher: nothing differs.
    tb = table((0x1100, 0x20, "main"), (0x1120, 0x10, "f"), (0x1130, 0x10, "g"))
    a = version([0x100, 0x102, 0x120, 0x104], T)
    b = version([0x1100, 0x1102, 0x1120, 0x1104], tb)
    divs, _ = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert divs == []
    assert B.function_differences(a, b, 10)["differ"] == 0


def test_a_call_elsewhere_is_found_and_the_walk_resyncs():
    # main calls f in a, g in b; then both return to main and run the same.
    tail = [0x100, 0x120, 0x104, 0x120, 0x106, 0x120, 0x108, 0x120, 0x10a]
    a = version([0x100, 0x120, 0x102] + tail, T)
    b = version([0x100, 0x130, 0x102] + tail, T)
    divs, _ = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert len(divs) == 1
    d = divs[0]
    assert d["kind"] == "call" and d["in"] == "main"
    assert d["a"]["function"] == "f" and d["b"]["function"] == "g"
    assert d["from"]["a"]["pc"] == "0x00000100"
    assert d["resynced"]["skipped_a"] == d["resynced"]["skipped_b"]


def test_a_branch_taken_differently_is_a_path_divergence_with_its_offset():
    a = version([0x100, 0x102, 0x104, 0x106], T)
    b = version([0x100, 0x102, 0x10c, 0x10e], T)
    divs, _ = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert [d["kind"] for d in divs] == ["path"]
    d = divs[0]
    assert d["in"] == "main" and d["branch"]["a"]["pc"] == "0x00000102"
    assert d["a"]["symbol"] == "main+0x4" and d["b"]["symbol"] == "main+0xc"


def test_a_path_then_a_call_is_one_divergence():
    a = version([0x100, 0x102, 0x120, 0x104], T)
    b = version([0x100, 0x10a, 0x130, 0x104], T)
    divs, _ = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert len(divs) == 1 and divs[0]["kind"] == "path"
    assert divs[0]["then"]["a"]["function"] == "f" and divs[0]["then"]["b"]["function"] == "g"


def test_changed_code_is_compared_by_its_calls_only():
    # main's instructions moved (b has one more): its offsets differ but it
    # calls the same functions, so no divergence -- only code_changed.
    a = version([0x100, 0x102, 0x120, 0x104], T)
    b = version([0x100, 0x104, 0x120, 0x106], T)
    sa, sb = FixedShapes({"main": (0, 2, 4)}), FixedShapes({"main": (0, 2, 4, 6)})
    divs, changed = B.control_divergences(a, b, sa, sb, 4, 10)
    assert divs == [] and changed == ["main"]


def test_one_run_ending_first():
    a = version([0x100, 0x120, 0x104], T)
    b = version([0x100, 0x120, 0x104, 0x130], T)
    divs, _ = B.control_divergences(a, b, NoShapes(), NoShapes(), 4, 10)
    assert divs[-1]["kind"] == "ended" and divs[-1]["ended"] == "a"


def acc(index, pc, access, addr, value, size=4):
    return {"index": index, "pc": f"0x{pc:08x}", "access": access, "address": f"0x{addr:08x}", "size": size,
            "value": f"0x{value:08x}", "unmapped": True}


def test_device_accesses_first_difference_and_extras_by_function():
    ma = [acc(1, 0x122, "write", 0x40000000, 1), acc(5, 0x122, "write", 0x40000020, 1),
          acc(9, 0x132, "read", 0x40000004, 0)]
    mb = [acc(1, 0x122, "write", 0x40000000, 1), acc(9, 0x132, "read", 0x40000004, 0)]
    d = B.device_divergence(version([], T, ma), version([], T, mb), 10)
    assert not d["same"]
    assert d["first"]["n"] == 1 and d["first"]["a"]["address"] == "0x40000020" and d["first"]["a"]["symbol"] == "f+0x2"
    assert d["only_a"] == [{"function": "f", "access": "write", "address": "0x40000020", "size": 4,
                            "value": "0x00000001", "count": 1}]
    assert d["only_b"] == []
    same = B.device_divergence(version([], T, ma), version([], T, ma), 10)
    assert same["same"] and same["first"] is None


def test_output_difference():
    o = B.output_divergence(b"ready\nOK\nbye\n", b"ready\nERR\nbye\n", 10)
    assert not o["same"] and o["first"] == 6
    assert "OK" in o["a"] and "ERR" in o["b"]
    assert "-OK" in o["diff"] and "+ERR" in o["diff"]
    assert B.output_divergence(b"x", b"x", 10) == {"bytes_a": 1, "bytes_b": 1, "same": True}


def test_names_from_identify_and_triage_json():
    ident = {"schema": "ladybug.identify/1", "functions": [{"address": "0x08000100", "name": "HAL_Init", "size": 40}]}
    tri = {"schema": "ladybug.triage/1", "identify": ident,
           "device_map": {"functions": [{"address": "0x08000200", "name": "sub_08000200"}]}}
    assert B.names_from_obj(ident) == [(0x08000100, 40, "HAL_Init")]
    assert B.names_from_obj(tri) == [(0x08000100, 40, "HAL_Init"), (0x08000200, 0, "sub_08000200")]
    try:
        B.names_from_obj({"schema": "ladybug.emu/1"})
    except B.DiffError:
        pass
    else:
        raise AssertionError("a non-identify object was taken")


def test_static_differences():
    ta = table((0x100, 0x20, "main"), (0x120, 0x10, "f"))
    tb = table((0x200, 0x24, "main"), (0x224, 0x10, "f"), (0x234, 0x8, "new"))
    s = B.static_differences(ta, tb, 10)
    assert s["only_b"] == ["new"] and s["only_a"] == []
    assert s["resized"] == [{"function": "main", "size_a": 0x20, "size_b": 0x24}]


def test_bad_align_is_a_usage_error():
    obj = B.bdiff("a.elf", "b.elf", machine="m.json", align="addresses")
    assert obj["exit_code"] == B.EXIT_USAGE and "align" in obj["error"]
