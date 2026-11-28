"""Recorded hardware (PLAN.md M28 IO-4): the importers and the alignment,
on synthetic recordings (no ladybug binary needed)."""

import json
import struct

import pytest

from ladybug import hwtrace as H


def R(op, addr, value, size=4):
    return {"op": op, "addr": addr, "size": size, "value": value}


def test_openocd_session():
    text = """Open On-Chip Debugger 0.12.0
> mdw 0x40011000 2
0x40011000: 000000c0 00000000
> mwh 0x4001100c 0x1234
> mdb 0x40011004
0x40011004: 41
"""
    got = H.from_openocd(text)
    assert got == [R("r", 0x40011000, 0xc0), R("r", 0x40011004, 0), R("w", 0x4001100c, 0x1234, 2),
                   R("r", 0x40011004, 0x41, 1)]


def test_gdb_session():
    text = """(gdb) x/2xw 0x40011000
0x40011000 <huart>:\t0x000000c0\t0x00000001
(gdb) set {unsigned short}0x4001100c = 0x20
(gdb) p/x *(volatile uint8_t *)0x40011004
$1 = 0x41
"""
    got = H.from_gdb(text)
    assert got == [R("r", 0x40011000, 0xc0), R("r", 0x40011004, 1), R("w", 0x4001100c, 0x20, 2),
                   R("r", 0x40011004, 0x41, 1)]


def test_csv_aliases():
    got = H.from_csv("time,rw,address,data\n0.5,R,0x40000000,0x10\n1.0,write,0x40000004,7\n")
    assert [(r["op"], r["addr"], r["value"]) for r in got] == [("r", 0x40000000, 0x10), ("w", 0x40000004, 7)]
    assert got[0]["t"] == 500000000


def test_itm_data_trace():
    # Sync; a PC packet (comparator 0); a 4-byte data value write of
    # comparator 0; a local timestamp; an instrumentation packet (skipped);
    # an address offset packet for comparator 1 then its 1-byte read.
    b = b"\x00\x00\x00\x00\x00\x80"
    b += bytes([(8 << 3) | 4 | 3]) + struct.pack("<I", 0x08000123)
    b += bytes([(17 << 3) | 4 | 3]) + struct.pack("<I", 0x41)
    b += b"\x30" + b"\x01\x99"
    b += bytes([(11 << 3) | 4 | 2]) + struct.pack("<H", 0x1004)
    b += bytes([(18 << 3) | 4 | 1]) + b"\x7f"
    got = H.from_itm(b, dwt={0: 0x40011004, 1: 0x40020000})
    assert got == [{"op": "w", "addr": 0x40011004, "size": 4, "value": 0x41, "t": 0, "pc": 0x08000123},
                   {"op": "r", "addr": 0x40021004, "size": 1, "value": 0x7f, "t": 3}]


def test_saleae_i2c_and_spi():
    i2c = ('name,type,start_time,duration,"ack","address","read","data"\n'
           '"I2C","start",0,0,,,,\n"I2C","address",0,0,true,0x50,false,\n"I2C","data",0,0,true,,,0x00\n'
           '"I2C","start",0,0,,,,\n"I2C","address",0,0,true,0x50,true,\n"I2C","data",0,0,false,,,0xAB\n'
           '"I2C","stop",0,0,,,,\n"I2C","start",0,0,,,,\n"I2C","address",0,0,false,0x51,false,\n'
           '"I2C","stop",0,0,,,,\n')
    got = H.from_saleae_i2c(i2c)
    assert [(x["op"], x["addr7"], x["data"], x.get("nack", False)) for x in got] == [
        ("w", 0x50, [0], False), ("r", 0x50, [0xab], False), ("w", 0x51, [], True)]
    spi = ('name,type,start_time,duration,"mosi","miso"\n"SPI","enable",0,0,,\n'
           '"SPI","result",0,0,0x9F,0xFF\n"SPI","result",0,0,0x00,0xEF\n"SPI","disable",0,0,,\n')
    assert H.from_saleae_spi(spi) == [{"bus": "spi", "mosi": [0x9f, 0], "miso": [0xff, 0xef]}]


def test_load_validates(tmp_path):
    p = tmp_path / "r.jsonl"
    p.write_text('{"schema": "ladybug.hw-trace/1"}\n{"op": "x", "addr": 1, "value": 2}\n')
    with pytest.raises(H.TraceError):
        H.load(str(p))
    p.write_text('{"op": "r", "addr": 1, "value": 2}\n')
    with pytest.raises(H.TraceError):
        H.load(str(p))
    p.write_text('{"schema": "ladybug.hw-trace/1", "source": "t"}\n{"op": "r", "addr": "0x10", "value": "0x2"}\n')
    h, recs = H.load(str(p))
    assert h["source"] == "t" and recs == [R("r", 0x10, 2)]


SR, DR, CR = 0x40011000, 0x40011004, 0x4001100c


def test_compare_agrees_across_poll_counts():
    hw = [R("w", CR, 0x200c)] + [R("r", SR, 0)] * 40 + [R("r", SR, 0x80), R("w", DR, 0x41)]
    lb = [R("w", CR, 0x200c)] + [R("r", SR, 0)] * 3 + [R("r", SR, 0x80), R("w", DR, 0x41), R("r", SR, 0x80)]
    c = H.compare(hw, lb)
    assert c["first_divergence"] is None and c["matched"] == 4


def test_compare_poll_with_extra_value():
    hw = [R("r", SR, 0), R("r", SR, 0x80), R("w", DR, 0x41)]
    lb = [R("r", SR, 0x80), R("w", DR, 0x41)]
    assert H.compare(hw, lb)["polls_skipped"] == 1
    fd = H.compare(hw, lb, strict=True)["first_divergence"]
    assert fd["kind"] == "read-value"


def test_compare_kinds():
    hw = [R("r", SR, 0x80), R("w", DR, 0x41)]
    assert H.compare(hw, [R("r", SR, 0xc0), R("w", DR, 0x41)])["first_divergence"]["kind"] == "read-value"
    assert H.compare(hw, [R("r", SR, 0x80), R("w", DR, 0x42)])["first_divergence"]["kind"] == "write-value"
    assert H.compare(hw, [R("r", SR, 0x80), R("w", CR, 1)])["first_divergence"]["kind"] == "path"
    assert H.compare(hw, [R("r", SR, 0x80)])["first_divergence"]["kind"] == "ladybug-short"
    # ladybug running on past the recording is not a divergence.
    assert H.compare(hw, hw + [R("w", DR, 0x43)])["first_divergence"] is None


def test_compare_scope_addresses():
    hw = [R("w", DR, 0x41), R("w", DR, 0x42)]
    lb = [R("r", SR, 0x80), R("w", DR, 0x41), R("r", SR, 0x80), R("w", DR, 0x42)]
    assert H.compare(hw, lb)["first_divergence"]["kind"] == "path"
    assert H.compare(hw, lb, scope="addresses")["first_divergence"] is None


def test_compare_bus():
    hw = [{"bus": "i2c", "op": "w", "addr7": 0x50, "data": [0, 0]}, {"bus": "i2c", "op": "r", "addr7": 0x50, "data": [1]}]
    lb = hw[:1] + [{"bus": "spi", "mosi": [1], "miso": [2]}, {"bus": "i2c", "op": "r", "addr7": 0x50, "data": [2]}]
    c = H.compare_bus(hw, lb)
    assert c["matched"] == 1 and c["first_divergence"]["index"] == 1


def test_info():
    h, recs = {"schema": H.SCHEMA}, [R("r", SR, 0), R("r", SR, 0x80), R("w", 0x40020000, 1),
                                    {"bus": "i2c", "op": "w", "addr7": 0x50, "data": []}]
    i = H.info(h, recs)
    assert i["registers"] == 2 and i["windows"] == ["0x40011000", "0x40020000"] and i["bus"]["i2c"] == 1
    assert json.dumps(i)
