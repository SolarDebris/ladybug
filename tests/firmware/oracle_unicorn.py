#!/usr/bin/env python3
"""Instruction-level oracle: run a Cortex-M image under Unicorn and print the
exact trace format `ladybug emu --trace` promises, so the two can be diffed
line by line.

    oracle_unicorn.py --board mps2-an385 [--max-insns N] [--trace]
                      [--trace-file F] [--pc-mode insn|next] image.elf|image.bin
    oracle_unicorn.py --board path/to/fuzzware/config.yml ...

Trace line (one per retired instruction, values after it retires):

    pc=XXXXXXXX r0=... r12=XXXXXXXX sp=XXXXXXXX lr=XXXXXXXX xpsr=XXXXXXXX

`pc` is, by default, the address of the instruction that retired
(--pc-mode insn). --pc-mode next prints the address of the next instruction
instead; the harness auto-detects which one ladybug uses.

UART output (the board's UART transmit register) goes to stdout. The last
stderr line is `stop: <reason>`, using ladybug's vocabulary:

    stop: max-insns | wfi | unmapped-fetch 0x.. | unmapped-read 0x.. |
          unmapped-write 0x.. | undefined-instruction 0x.. | self-loop 0x.. |
          oracle-unsupported <what> 0x..

Reset state (documented so ladybug can match it): r0-r12 = 0, sp = word 0 of
the vector table, pc = word 1, lr = 0xffffffff, xpsr = 0x41000000 (T and Z,
matching QEMU), MSP selected, privileged thread mode.

Limitations: Unicorn does not implement the ARMv7-M exception model (no
exception entry for SVC/faults, no SysTick/NVIC). Any exception stops the run
with `oracle-unsupported`; use oracle_qemu.py for those images.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import boards  # noqa: E402

from unicorn import (  # noqa: E402
    Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE,
    UC_HOOK_INTR, UC_HOOK_MEM_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_ERR_INSN_INVALID,
    UC_PROT_ALL,
)
from unicorn import arm_const as A  # noqa: E402

CPU_MODELS = {
    "cortex-m0": A.UC_CPU_ARM_CORTEX_M0,
    "cortex-m3": A.UC_CPU_ARM_CORTEX_M3,
    "cortex-m4": A.UC_CPU_ARM_CORTEX_M4,
    "cortex-m7": A.UC_CPU_ARM_CORTEX_M7,
    "cortex-m33": A.UC_CPU_ARM_CORTEX_M33,
}

SCS_CPUID = {
    "cortex-m0": 0x410CC200, "cortex-m3": 0x410FC231, "cortex-m4": 0x410FC240,
    "cortex-m7": 0x410FC270, "cortex-m33": 0x410FD213,
}

TRACE_REGS = [getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)] + [
    A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_XPSR]
TRACE_NAMES = [f"r{i}" for i in range(13)] + ["sp", "lr", "xpsr"]

# Z set, as both QEMU and Unicorn (and ladybug) reset it: TCG keeps Z as
# "ZF == 0" and zero-initialises ZF. Architecturally the flags are UNKNOWN.
RESET_XPSR = 0x41000000
IT_MASK = (3 << 25) | (0x3F << 10)


def it_advance(it: int) -> int:
    """ARMv7-M ITAdvance()."""
    if it & 0x7 == 0:
        return 0
    return (it & 0xE0) | ((it << 1) & 0x1F)
RESET_LR = 0xFFFFFFFF


def fmt_line(pc: int, vals) -> str:
    vals = list(vals)
    # SP[1:0] are RES0: match hardware/QEMU/ladybug, which Unicorn does not.
    vals[13] &= ~3
    return "pc=%08x " % pc + " ".join(
        "%s=%08x" % (n, v & 0xFFFFFFFF) for n, v in zip(TRACE_NAMES, vals))


def load_image(path: str, default_base: int):
    """Return [(addr, bytes)] chunks. ELF: PT_LOAD at physical address."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return [(default_base, data)], "bin"
    from elftools.elf.elffile import ELFFile
    import io

    elf = ELFFile(io.BytesIO(data))
    chunks = []
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD" or seg["p_filesz"] == 0:
            continue
        chunks.append((seg["p_paddr"], seg.data()[: seg["p_filesz"]]))
    return chunks, "elf"


def elf_memsz(path):
    """{p_paddr: p_memsz} and {p_vaddr: p_memsz} for PT_LOAD segments (.bss)."""
    from elftools.elf.elffile import ELFFile
    out = {}
    for seg in ELFFile(open(path, "rb")).iter_segments():
        if seg["p_type"] == "PT_LOAD":
            out[seg["p_paddr"]] = seg["p_memsz"]
            out.setdefault(seg["p_vaddr"], seg["p_memsz"])
    return out


def align_down(x, a=0x1000):
    return x & ~(a - 1)


def align_up(x, a=0x1000):
    return (x + a - 1) & ~(a - 1)


class Oracle:
    def __init__(self, board: boards.Board, image: str, *, max_insns: int,
                 trace_out, pc_mode: str, stop_on_self_loop: bool,
                 cpu: str | None, uart_out=None, mmio_log=None):
        self.board = board
        self.max_insns = max_insns
        self.trace_out = trace_out
        self.pc_mode = pc_mode
        self.stop_on_self_loop = stop_on_self_loop
        self.uart_out = uart_out or sys.stdout
        self.mmio_log = mmio_log
        self.stop_reason = None
        self.count = 0
        self.prev_pc = None
        self.prev_vals = None
        self.prev_it = None   # low byte of an IT instruction just hooked
        self.itstate = 0      # ITSTATE, tracked by the oracle
        self.it_block = []    # addresses of IT-block instructions not yet seen
        self.mapped = []
        self.mmio_reads = {}
        self.hot = {}   # pc histogram over the last 10% of the run
        self.hot_from = max_insns - max_insns // 10
        # System Control Space reset values, matching QEMU's models.
        self.scs = {0xE000ED00: SCS_CPUID[cpu or board.cpu], 0xE000ED0C: 0xFA050000,
                    0xE000ED14: 0x200}

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(CPU_MODELS[cpu or board.cpu])
        self.uc = uc

        self.buffers = {}  # region name -> ctypes buffer, so aliases share it
        ordered = sorted(board.regions, key=lambda r: (r.kind == "alias", r.base))
        for r in ordered:
            lo, hi = align_down(r.base), align_up(r.base + r.size)
            # skip overlaps (configs sometimes declare nested regions)
            if any(lo < mh and ml < hi for ml, mh, _ in self.mapped):
                continue
            if r.kind == "mmio":
                uc.mmio_map(lo, hi - lo, self._mmio_read, lo, self._mmio_write, lo)
            elif r.kind == "alias":
                # the same bytes visible at a second address (e.g. STM32 flash
                # at 0 as well as at 0x08000000)
                buf = self.buffers[r.target]
                uc.mem_map_ptr(lo, min(hi - lo, ctypes.sizeof(buf)), UC_PROT_ALL, buf)
            else:
                buf = ctypes.create_string_buffer(hi - lo)
                self.buffers[r.name] = buf
                uc.mem_map_ptr(lo, hi - lo, UC_PROT_ALL, buf)
            self.mapped.append((lo, hi, r))
            if r.file:
                with open(r.file, "rb") as f:
                    f.seek(r.file_offset)
                    uc.mem_write(r.base, f.read(r.size))

        chunks, self.fmt = load_image(image, board.vtor)
        self.memsz = elf_memsz(image) if self.fmt == "elf" else {}
        for addr, size in self.memsz.items():
            if size:
                self._ensure_mapped(addr, size)
        for addr, data in chunks:
            self._ensure_mapped(addr, len(data))
            uc.mem_write(addr, bytes(data))

        sp, pc = struct.unpack("<II", uc.mem_read(board.vtor, 8))
        self.entry = pc
        # ARMv7-M: the MSP loaded from the vector table has bits [1:0] forced
        # to 0 (QEMU: initial_msp & 0xfffffffc). P2IM CNC's table says 0x2001ffff.
        uc.reg_write(A.UC_ARM_REG_SP, sp & 0xFFFFFFFC)
        uc.reg_write(A.UC_ARM_REG_LR, RESET_LR)
        uc.reg_write(A.UC_ARM_REG_XPSR, RESET_XPSR)

        uc.hook_add(UC_HOOK_CODE, self._on_code)
        uc.hook_add(UC_HOOK_INTR, self._on_intr)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)

    def _ensure_mapped(self, addr, size):
        """Map any page of [addr, addr+size) the board left unmapped, the way
        the harness grows generated machine files to cover every segment."""
        page = align_down(addr)
        end = align_up(addr + size)
        added = False
        while page < end:
            if not any(lo <= page < hi for lo, hi, _ in self.mapped):
                self.uc.mem_map(page, 0x1000, UC_PROT_ALL)
                self.mapped.append((page, page + 0x1000, boards.Region("image", page, 0x1000)))
                added = True
            page += 0x1000
        if added:
            print(f"oracle: segment 0x{addr:08x}+0x{size:x} outside board map; mapped it",
                  file=sys.stderr)

    # ---- peripherals --------------------------------------------------
    def _uart_status(self, off):
        u = self.board.uart
        if u.kind == "pl011" and off == 0x18:
            return 0x90       # TXFE | RXFE, TXFF clear
        if u.kind == "stm32" and off == 0x00:
            return 0xC0       # TXE | TC
        if u.kind == "nrf" and off == 0x11C:
            return 1          # EVENTS_TXDRDY
        return 0              # cmsdk STATE=0: TX not full

    def _mmio_read(self, uc, off, size, base):
        addr = base + off
        u = self.board.uart
        v = 0
        if u.kind != "none" and u.base <= addr < u.base + 0x1000:
            v = self._uart_status(addr - u.base)
        elif addr >= 0xE0000000:
            word = self.scs.get(addr & ~3, 0)
            if addr & ~3 == 0xE000ED0C:   # AIRCR: VECTKEYSTAT reads 0xFA05
                word = 0xFA050000 | (word & 0x8700)
            v = (word >> (8 * (addr & 3))) & ((1 << (8 * size)) - 1)
        if self.mmio_log is not None:
            self.mmio_log.write(f"read  0x{addr:08x} {size} -> 0x{v:x} pc=0x{self.prev_pc or 0:08x}\n")
        self.mmio_reads[addr] = self.mmio_reads.get(addr, 0) + 1
        return v

    def _mmio_write(self, uc, off, size, value, base):
        addr = base + off
        u = self.board.uart
        if addr >= 0xE0000000:
            # The PPB is a plain register file here: no SysTick, no NVIC.
            sh = 8 * (addr & 3)
            mask = ((1 << (8 * size)) - 1) << sh
            w = self.scs.get(addr & ~3, 0)
            self.scs[addr & ~3] = (w & ~mask) | ((value << sh) & mask)
        tx = {"cmsdk": 0x0, "pl011": 0x0, "stm32": 0x4, "nrf": 0x51C}.get(u.kind)
        if tx is not None and addr == u.base + tx:
            self.uart_out.write(chr(value & 0xFF))
            self.uart_out.flush()
        if self.mmio_log is not None:
            self.mmio_log.write(f"write 0x{addr:08x} {size} <- 0x{value:x}\n")

    # ---- hooks --------------------------------------------------------
    def _regs(self):
        try:
            return self.uc.reg_read_batch(TRACE_REGS)
        except AttributeError:
            return [self.uc.reg_read(r) for r in TRACE_REGS]

    def _emit(self, insn_pc, next_pc, vals):
        self.count += 1
        if self.count > self.hot_from:
            self.hot[insn_pc] = self.hot.get(insn_pc, 0) + 1
        if self.trace_out is not None:
            pc = insn_pc if self.pc_mode == "insn" else next_pc
            self.trace_out.write(fmt_line(pc, vals) + "\n")

    def _stop(self, reason):
        if self.stop_reason is None:
            self.stop_reason = reason
        self.uc.emu_stop()

    def _on_code(self, uc, addr, size, _):
        if self.stop_reason is not None:
            uc.emu_stop()
            return
        vals = list(self._regs())
        vals[15] &= ~IT_MASK  # IT bits are tracked here, see below
        if self.prev_pc is not None:
            if (self.stop_on_self_loop and addr == self.prev_pc
                    and vals == self.prev_vals):
                self._stop(f"self-loop 0x{addr:08x}")
                return
            # Unicorn fires no code hook for an IT-block instruction whose
            # condition fails, and its xPSR never shows ITSTATE mid-block. A
            # skipped instruction changes nothing but ITSTATE, so its line is
            # synthesised from the state we see now; ITSTATE is tracked here.
            if self.prev_it is not None:
                self.itstate = self.prev_it
                self.it_block = self._it_block_addrs(self.prev_pc + 2, self.prev_it)
            elif self.itstate:
                self.itstate = it_advance(self.itstate)
            self._emit(self.prev_pc, addr, self._with_it(vals))
            while self.it_block and self.it_block[0] != addr and self.count < self.max_insns:
                skipped = self.it_block.pop(0)
                self.itstate = it_advance(self.itstate)
                self._emit(skipped, addr, self._with_it(vals))
            if self.it_block and self.it_block[0] == addr:
                self.it_block.pop(0)
            if self.count >= self.max_insns:
                self._stop("max-insns")
                return
        self.prev_pc, self.prev_vals = addr, vals
        hw = bytes(uc.mem_read(addr, 2))
        self.prev_it = hw[0] if hw[1] == 0xBF and hw[0] & 0x0F else None
        # WFI: 16-bit bf30 or 32-bit f3af 8003
        if hw == b"\x30\xbf" or (hw == b"\xaf\xf3" and uc.mem_read(addr + 2, 2) == b"\x03\x80"):
            self._emit(addr, addr + (2 if hw == b"\x30\xbf" else 4), self._with_it(vals))
            self.prev_pc = None
            self._stop("wfi")

    def _it_block_addrs(self, addr, it):
        n = 4 - ((it & 0xF) & -(it & 0xF)).bit_length() + 1  # slots from mask
        out = []
        for _ in range(n):
            out.append(addr)
            hw = int.from_bytes(self.uc.mem_read(addr, 2), "little")
            addr += 4 if (hw & 0xF800) in (0xE800, 0xF000, 0xF800) else 2
        return out

    def _with_it(self, vals):
        it = self.itstate
        out = list(vals)
        out[15] = (out[15] & ~IT_MASK) | ((it & 3) << 25) | ((it >> 2) << 10)
        return out

    def _on_intr(self, uc, intno, _):
        pc = uc.reg_read(A.UC_ARM_REG_PC)
        names = {1: "undefined-instruction", 2: "svc", 7: "bkpt", 3: "prefetch-abort",
                 4: "data-abort"}
        what = names.get(intno, f"exception-{intno}")
        if intno == 1:
            self._stop(f"undefined-instruction 0x{self.prev_pc or pc:08x}")
        else:
            self._stop(f"oracle-unsupported {what} 0x{self.prev_pc or pc:08x}")
        self.prev_pc = None  # the excepting instruction did not retire here

    def _on_unmapped(self, uc, access, addr, size, value, _):
        kind = {UC_MEM_FETCH_UNMAPPED: "unmapped-fetch",
                UC_MEM_READ_UNMAPPED: "unmapped-read",
                UC_MEM_WRITE_UNMAPPED: "unmapped-write"}.get(access, "unmapped-access")
        if self.stop_reason is None:
            self.stop_reason = f"{kind} 0x{addr:08x}"
        self.prev_pc = None
        return False

    def run(self):
        try:
            self.uc.emu_start(self.entry | 1, 0xFFFFFFFF, count=0)
        except UcError as e:
            if self.stop_reason is None:
                if e.errno == UC_ERR_INSN_INVALID:
                    self.stop_reason = f"undefined-instruction 0x{self.uc.reg_read(A.UC_ARM_REG_PC):08x}"
                else:
                    self.stop_reason = f"error {e} pc=0x{self.uc.reg_read(A.UC_ARM_REG_PC):08x}"
        if self.stop_reason is None:
            self.stop_reason = "halted"
        return self.stop_reason


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--board", default="mps2-an385",
                    help="board name (%s) or a Fuzzware config.yml" % ", ".join(boards.BOARDS))
    ap.add_argument("--cpu", choices=sorted(CPU_MODELS), help="override the board's core")
    ap.add_argument("--max-insns", type=int, default=5_000_000)
    ap.add_argument("--trace", action="store_true", help="trace to stderr")
    ap.add_argument("--trace-file", help="trace to this file instead of stderr")
    ap.add_argument("--pc-mode", choices=["insn", "next"], default="insn")
    ap.add_argument("--stop-on-self-loop", action="store_true",
                    help="stop at a `b .` that changes nothing (for behaviour discovery)")
    ap.add_argument("--hot", action="store_true",
                    help="print where the run spent its last 10%% and which MMIO pages it read")
    ap.add_argument("--mmio-log", help="log every peripheral access to this file")
    ap.add_argument("image")
    a = ap.parse_args(argv)

    trace_out = None
    if a.trace_file:
        trace_out = open(a.trace_file, "w", buffering=1 << 20)
    elif a.trace:
        trace_out = sys.stderr
    mmio_log = open(a.mmio_log, "w") if a.mmio_log else None

    o = Oracle(boards.get(a.board), a.image, max_insns=a.max_insns, trace_out=trace_out,
               pc_mode=a.pc_mode, stop_on_self_loop=a.stop_on_self_loop, cpu=a.cpu,
               mmio_log=mmio_log)
    reason = o.run()
    if trace_out not in (None, sys.stderr):
        trace_out.close()
    sys.stdout.flush()
    print(f"oracle: {o.count} instructions retired", file=sys.stderr)
    if a.hot and o.hot:
        top = sorted(o.hot.items(), key=lambda kv: -kv[1])[:5]
        print("oracle: hot pcs over the last 10%: " +
              ", ".join(f"0x{pc:08x}x{n}" for pc, n in top), file=sys.stderr)
        pages = sorted({addr & ~0xFF for addr in o.mmio_reads})
        print("oracle: mmio pages read: " + " ".join(f"0x{p:08x}" for p in pages[:40]),
              file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
