"""The user-mode USB/IP client (PLAN.md M28 IO-3) against a scripted
server on a socket in the abstract namespace (no ladybug binary needed),
and the fuzz input's records."""

import os
import socket
import struct
import threading

from ladybug import usbip as U

DEV = bytes([18, 1, 0, 2, 0, 0, 0, 64, 0x83, 0x04, 0x40, 0x57, 0, 2, 1, 2, 3, 1])
CFG = bytes([9, 2, 25, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 0xff, 0, 0, 0, 7, 5, 0x81, 2, 64, 0, 0])


def udev(nif):
    return (b"/sys/x".ljust(256, b"\0") + b"1-1".ljust(32, b"\0") + struct.pack(">III", 1, 2, 2)
            + struct.pack(">HHH", 0x0483, 0x5740, 0x200) + bytes([0, 0, 0, 0, 1, nif]))


def server(sock, log):
    """DEVLIST on one connection, IMPORT and URBs on the next: answers
    GET_DESCRIPTOR from DEV/CFG, STALLs anything else on EP0, echoes OUT
    on EP1 back on IN EP1."""
    pending = []
    for _ in range(2):
        c, _ = sock.accept()
        hdr = U.recv_exact(c, 8)
        code = struct.unpack(">H", hdr[2:4])[0]
        if code == U.OP_REQ_DEVLIST:
            c.sendall(struct.pack(">HHII", 0x111, 5, 0, 1) + udev(1) + bytes([0xff, 0, 0, 0]))
            c.close()
            continue
        U.recv_exact(c, 32)
        c.sendall(struct.pack(">HHI", 0x111, 3, 0) + udev(1))
        while True:
            try:
                h = U.recv_exact(c, 48)
            except U.UsbipError:
                return
            cmd, seq, _, d, ep = struct.unpack(">IIIII", h[:20])
            log.append((cmd, ep, d))
            if cmd == U.CMD_UNLINK:
                c.sendall(struct.pack(">IIIIIi", 4, seq, 0, 0, 0, -104) + b"\0" * 24)
                continue
            length = struct.unpack(">I", h[24:28])[0]
            setup = h[40:48]
            data = U.recv_exact(c, length) if d == 0 and length else b""

            def ret(status, payload=b"", actual=None):
                c.sendall(struct.pack(">IIIIIiIIII", 3, seq, 0, 0, 0, status,
                                      len(payload) if actual is None else actual, 0, 0, 0) + b"\0" * 8 + payload)
            if ep == 0:
                if setup[0] == 0x23 or setup[1] in (5, 9):
                    ret(0)
                elif setup[1] == 6 and setup[3] == 1:
                    ret(0, DEV[:struct.unpack("<H", setup[6:8])[0]])
                elif setup[1] == 6 and setup[3] == 2:
                    ret(0, CFG[:struct.unpack("<H", setup[6:8])[0]])
                elif setup[1] == 6 and setup[3] == 3:
                    s = "x".encode("utf-16-le")
                    ret(0, bytes([2 + len(s), 3]) + s if setup[2] else bytes([4, 3, 9, 4]))
                elif setup[1] == 8:
                    ret(0, b"\x01")
                elif setup[1] == 0:
                    ret(0, b"\x00\x00")
                else:
                    ret(U.EPIPE)
            elif d == 0:
                pending.append(data)
                ret(0, actual=len(data))
            else:
                ret(0, pending.pop(0) if pending else b"")


def test_enumerate_against_a_scripted_server():
    name = f"lb-usbip-test-{os.getpid()}"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind("\0" + name)
    s.listen(2)
    log = []
    th = threading.Thread(target=server, args=(s, log), daemon=True)
    th.start()
    c = U.Client("@" + name, 10)
    devs = c.devlist()
    assert devs[0]["vid"] == 0x0483 and devs[0]["interfaces"] == [[0xff, 0, 0]]
    d = c.imp("1-1")
    assert c.devid == 0x10002 and d["busid"] == "1-1"
    e = U.enumerate_device(c)
    assert e["device"]["pid"] == 0x5740 and e["configuration"]["total_length"] == 25
    assert e["configuration"]["endpoints"] == [{"address": 0x81, "attributes": 2, "mps": 64}]
    assert e["configured"] and e["get_configuration"] == 1 and e["unsupported_stalls"]
    assert e["strings"]["manufacturer"] == "x"
    assert c.bulk_out(1, b"ping") == (0, 4)
    assert c.bulk_in(1, 64) == (0, b"ping")
    seq = c.bulk_in_start(1, 64)
    assert c.wait(c.unlink(seq))[0] == U.ECONNRESET
    c.close()
    s.close()
    # vhci's port reset went to the port, as SET_FEATURE(PORT_RESET).
    assert (U.CMD_SUBMIT, 0, 0) in log


def test_records_round_trip():
    rec = (U.control_record(0x80, 6, 0x100, 0, 18) + U.control_record(0x21, 0x20, 0, 0, 7, b"\x80\x25")
           + b"\x41" + b"\x01\x03\x00abc" + b"\x81\x40\x00")
    r = U.parse_records(rec)
    assert [x["kind"] for x in r] == ["control", "control", "reset", "out", "in"]
    assert r[1]["data"] == b"\x80\x25\0\0\0\0\0"
    assert r[3] == {"kind": "out", "ep": 1, "data": b"abc"} and r[4] == {"kind": "in", "ep": 1, "len": 64}
    # A truncated record ends the list.
    assert len(U.parse_records(rec[:5])) == 0


def test_a_chatty_emulator_does_not_block_the_session(tmp_path, monkeypatch):
    """PLAN.md M32 BUG-4: `session` sends the emulator's stdout and stderr
    to files, not pipes nobody reads while the USB/IP client talks to it.
    The stand-in emulator writes 1 MiB to stderr (an "unmapped": "log"
    run's worth) before it would serve; through a pipe it stops at 64 KiB
    and the client times out."""
    import json
    import sys
    import time

    marker = tmp_path / "served"
    fake = tmp_path / "fake-ladybug"
    fake.write_text(f"#!{sys.executable}\n"
                    "import sys\n"
                    "sys.stderr.write('x' * (1 << 20)); sys.stderr.flush()\n"
                    f"open({str(marker)!r}, 'w').close()\n"
                    "print('{\"usb\": {\"ok\": true}, \"stop\": {\"text\": \"detached\"}}')\n")
    fake.chmod(0o755)
    machine = tmp_path / "m.json"
    machine.write_text(json.dumps({"peripherals": [{"name": "otg", "plugin": "stm32_otg.lua"}]}))

    class FakeClient:
        def __init__(self, addr, timeout):
            pass

        def devlist(self):
            end = time.time() + 10
            while not marker.exists():
                if time.time() > end:
                    raise U.UsbipError("the emulator never got past its output")
                time.sleep(0.02)
            raise U.UsbipError("no device exported (as expected)")

        def close(self):
            pass

    monkeypatch.setattr(U, "Client", FakeClient)
    res = U.session(str(fake), "image.elf", str(machine), timeout=20, workdir=str(tmp_path))
    assert "as expected" in res["error"], res
    assert res["usb"] == {"ok": True} and res["stop"] == "detached"
