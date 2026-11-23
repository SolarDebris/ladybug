#!/usr/bin/env python3
"""x86 oracle (PLAN.md M14, X86-2/X86-3): run a flat ROM image on
`qemu-system-x86_64 -M microvm` with the CPU pinned to what ladybug models
(qemu64 less SVM -- `CPU` below), capture the UART (the ISA 16550 at port
0x3f8), and convert QEMU's per-instruction CPU log into a ladybug-style
trace.

    oracle_x86.py [--trace-file F] [--timeout S] [--max-insns N]
                  [--from-entry | --from-reset | --start-pc ADDR] [--fpu]
                  [--stream] image.elf|image.bin

The image: a ROM whose size is a multiple of 64 KiB, mapped by QEMU at the
top of 4 GiB (`-bios`). The CPU starts at its reset vector, 0xfffffff0, in
real mode (CS = f000, base ffff0000, EIP fff0, EDX = 00060fb1, CPUID 1's
signature). Given an ELF, the ROM is the .bin beside it (tests/firmware/x86
builds both) and the trace starts at the ELF's entry (--from-entry, the
default): there, _start64, the 64-bit boot has just reached long mode.

The command line (QEMU 11.1.1; `QEMU_ARGS` below):

    qemu-system-x86_64 -M microvm,acpi=off,x-option-roms=off,pic=off,pit=off,
        rtc=off,auto-kernel-cmdline=off -cpu qemu64,-svm -m 128M -smp 1
        -nodefaults -no-user-config -no-reboot -display none -monitor none
        -serial file:SERIAL -bios IMAGE.bin -icount shift=0,sleep=off
        -accel tcg,one-insn-per-tb=on -d cpu,exec,nochain -D LOG

microvm keeps its LAPIC and IOAPIC (they are not optional) and the ISA
16550; the PIC, PIT, RTC, ACPI and option ROMs are off. -no-reboot turns a
triple fault into QEMU's exit, so a test that dies with no IDT ends the run
at once. -icount makes the run deterministic and makes RDTSC count
instructions (shift=0: one nanosecond, one TSC tick, per instruction).

The CPU, `-cpu qemu64,-svm`, reports (CPUID leaf: eax ebx ecx edx):

    0          0000000d 68747541 444d4163 69746e65   max leaf 0xd, "AuthenticAMD"
    1          00060fb1 00000800 80002001 078bfbfd   family 15 model 6 stepping 1
                 (ebx: CLFLUSH 8 qwords, APIC ID 0; ecx: SSE3 CX16 HYPERVISOR;
                  edx: FPU DE PSE TSC MSR PAE MCE CX8 APIC SEP MTRR PGE MCA
                  CMOV PAT PSE36 CLFSH MMX FXSR SSE SSE2; no VME)
    2, 4, 7, 0xd                                     all zero
    80000000   8000000a 68747541 444d4163 69746e65
    80000001   00060fb1 00000000 00000001 2193fbfd   ecx: LAHF_LM; edx: AMD's
                 copy of leaf 1's, with SYSCALL (11), NX (20) and LM (29)
    80000002-4 "QEMU Virtual CPU version 2.5+"
    80000005   01ff01ff 01ff01ff 40020140 40020140   (L1 cache/TLB)
    80000006   00000000 42004200 02008140 00808140   (L2/L3)
    80000007   all zero
    80000008   00003028 00000000 00000000 00000000   48-bit linear, 40-bit physical
    8000000a   all zero                              (SVM's leaf: SVM is off)

(tests/firmware/x86/expected/t_hello.uart holds them as the program reads
them.)

The trace line, one per retired instruction, values after it retires,
lowercase hex at fixed widths. In 64-bit mode (CS.L with EFER.LMA):

    pc=%016x rax=%016x rcx=... rdx rbx rsp rbp rsi rdi r8 ... r15=%016x
       rflags=%08x es=%04x cs=%04x ss=%04x ds=%04x fs=%04x gs=%04x

and in every other mode (real, 16/32-bit protected, compatibility):

    pc=%08x eax=%08x ecx=... edx ebx esp ebp esi edi=%08x
       eflags=%08x es=%04x cs=%04x ss=%04x ds=%04x fs=%04x gs=%04x

  - pc is the linear address of the instruction, CS.base + RIP (EIP/IP),
    which is the trace's pc and the block key's.
  - The registers are in encoding order (rax rcx rdx rbx rsp rbp rsi rdi),
    not QEMU's dump order.
  - rflags is QEMU's, with its lazy flags folded in (cpu_compute_eflags):
    bit 1 always set, RF and VM as they are.
  - The selectors are printed in every mode -- real mode's too, which
    PLAN's sketch left out: a real-mode segment load changes nothing else
    the line shows.
  - The format follows the mode after the instruction: the far jump into
    64-bit code has a 64-bit line, the one out of it a 32-bit line.
  - An instruction that raises an exception, or executes INT n, INT3,
    SYSCALL or SYSRET, has a line with the state the delivery leaves (the
    handler's first instruction's RSP, CS, RFLAGS), as the other oracles
    do: QEMU logs the state before each instruction, and the next one
    logged is the handler's first. A fetch that faults (a #PF on the
    instruction's own bytes, e.g. a CALL into an NX page) has no line:
    QEMU never translates it, so logs nothing, and the fault's state is on
    the line of the instruction before (the CALL's). t_pf checks this.
  - HLT: QEMU logs nothing after a HLT until an interrupt wakes the CPU,
    so the HLT's line would be the state at the handler's first
    instruction (not exercised: no test takes interrupts). finish()'s
    `cli; hlt` has no line; the trace ends with the CLI.
  - RF is QEMU's. A fault pushes RFLAGS with RF set; the handler's IRETQ
    restores it, the IRETQ's line shows RF = 1 and the next instruction's
    line clears it. INT n/INT3 push RF = 0 at every CPL (0x202 from CPL
    3), as an AMD Zen 3 does.
  - A REP string instruction is a line per iteration (under -icount;
    without it QEMU runs the whole REP as one logged instruction). Each
    iteration's line has RIP unchanged and RF set. When RCX reaches 0 the
    instruction runs once more: a line with RCX = 0 that only moves RIP on
    and clears RF. So REP with RCX = n is n + 1 lines, and with RCX = 0
    one. A REPE/REPNE whose condition ends it leaves on that iteration's
    line (RIP moved on, RF clear) with no extra line.
  - RDTSC (CR4.TSD clear) returns the instructions QEMU has executed since
    reset counting the RDTSC itself: a trace from reset's line number,
    1-based, of the RDTSC. A trace line is one icount instruction (REP's
    extra line included). _start64 is preceded by 23 (tests/firmware/x86).

QEMU 11.1 diverges from hardware (an AMD Zen 3 under KVM, which runs the
same images) in ways the tests steer clear of, but which a trace of other
code will show: BSF/BSR of zero with a 32-bit operand zero the upper half
of the destination (hardware keeps all 64 bits); SYSCALL clears every
arithmetic flag along with FMASK's (R11 is right); WRMSR to an MSR that
does not exist is ignored (hardware: #GP); MOV to CR4 with a reserved bit
re-executes forever; a non-canonical stack access raises #GP, not #SS; a
reserved bit in a PTE gives #PF error code 8, without P; SYSRET takes
SS's RPL as Intel does (3 ORed in; AMD leaves STAR's). And KVM's A bits
differ in places from QEMU's (see t_pf.c).

SSE and x87 (X86-4: t_sse, t_sse_int, t_fp; each line below was seen as a
difference between QEMU's UART and KVM's on the same image). qemu64 has
SSE SSE2 SSE3 (and FXSR, MMX, CMOV) and QEMU raises #UD for every later
extension -- SSSE3, SSE4.1/4.2, POPCNT, AVX, SSE4a, MOVBE, MONITOR,
XGETBV -- where KVM's CPU runs them whatever its CPUID says. SSE:
  - two NaN operands give the x87's choice (both quiet or both signalling:
    the larger significand; one of each: the quiet one), not the first
    operand's, as hardware does; a NaN and a number give the NaN, quieted
  - RCPPS/RCPSS/RSQRTPS/RSQRTSS are exact (a division and a square root,
    flags left alone); RSQRT of a negative denormal is the default NaN
    (hardware: -inf)
  - MINPS/MAXPS (ps ss) under DAZ return a denormal source unflushed
  - LDMXCSR and FXRSTOR never raise #GP for MXCSR's reserved bits, and
    keep them (STMXCSR reads back 00011f80)
  - an unmasked SSE exception never traps (no #XM, no #UD without
    OSXMMEXCPT), and the result is written as if masked
  - CR0.EM with CR0.TS: SSE raises #NM (QEMU checks TS first); EM alone
    is #UD as it should be
  - FXSAVE writes FCW FSW, the abridged FTW, FIP/FDP as zeros, MXCSR,
    MXCSR_MASK 0000ffff (hardware 0002ffff), 10 bytes per x87 register
    and the XMM registers: FOP (bytes 6-7), bytes 10-15 of each x87 slot
    and 416-511 are left as they were (hardware zeroes all but 464-511)
  - with CR4.OSFXSR clear FXSAVE/FXRSTOR neither store nor load MXCSR
    (AMD stores it), nor the XMM registers (AMD neither)
x87:
  - C1 is never set for a result rounded up (hardware: set)
  - no stack faults: a push onto a full stack, or an operand from an
    empty register, uses the stale value with no IE/SF/C1 (FCOMPP then
    FSTP of the emptied ST0 stores what was there; hardware stores the
    indefinite)
  - FSQRT of any negative operand, -0 included, sets C2 (and clears C0,
    C1, C3)
  - FST m32/m64 of an extended denormal sets DE; FSCALE, FXTRACT and
    FRNDINT of one do not (hardware: the opposite)
  - FPREM1 leaves the quotient bits (C0 C3 C1) clear in some cases
    where hardware sets them
  - precision control applies to FRNDINT
  - F2XM1 outside [-1, 1] and FYL2XP1 outside its domain are invalid
    (indefinite, IE); hardware computes something
  - FSIN FCOS FPTAN FSINCOS go through the host's double sin/cos/tan:
    an infinity sets C2 and is left (hardware: IE, indefinite), a NaN
    loses the low bits of its payload, the range check is |x| > 2^63
    (2^63 itself is computed, and by the host's libm: t_fp keeps away)
  - FLDCW keeps all 16 bits (FNSTCW of ffff reads ffff; hardware 1f7f)
  - FOP is never saved (FNSTENV/FNSAVE: 0; FXSAVE: unwritten), FDS is
    0, and FLDENV/FRSTOR do not load FIP/FDP: an FNSTENV after them
    differs from the area they loaded
  - only FWAIT raises #MF for a pending unmasked exception (not the next
    waiting x87 instruction), and FLDCW unmasking a flag already set
    does not make it pending
  - with CR0.NE clear FWAIT goes on (hardware stops at it for FERR#'s
    interrupt; t_fp leaves this out so KVM can run it)

A run's first line is a comment with the full state at the start pc --
every GPR in 64 bits, RIP, RFLAGS, CPL, each segment as
selector:base:limit:attributes (QEMU's descriptor flags, the high dword's
bits 8-23 in place), LDTR and TR likewise, GDTR and IDTR as base:limit,
CR0 CR2 CR3 CR4, DR6 DR7, EFER and the interrupt shadow:

    # entry state: pc=... rax=... ... efer=... ii=0

which is what ladybug's machine file starts from to enter there. MSRs
QEMU does not dump are at their reset values there (PAT 0007040600070406,
APIC base fee00900 -- t_mode reads both -- STAR/LSTAR/CSTAR/FMASK/
KERNEL_GS_BASE 0); the TSC is QEMU's icount clock (above).

--fpu: each line also has the FPU state QEMU's `-d cpu,fpu` dumps (FCW,
FSW with TOP, FTW as a bit per physical register in use, MXCSR, FPR0-7 by
physical number, XMM0-15 -- XMM0-7 outside 64-bit code), in the form
docs/trace-format.md gives; ladybug prints it for a machine file with
"fpu": "sse" (machines/x86-bare-fpu.json). t_sse, t_sse_int and t_fp are
traced so.
--linux KERNEL: QEMU's microvm as machines/x86-microvm-linux.json has it
(LINUX_MACHINE, LINUX_ICOUNT, LINUX_ARGS below: the PIC, PIT and RTC on,
-icount shift=3, -rtc clock=vm, the 16550 its console) booting KERNEL, a
bzImage, through the firmware given as the image (qboot.rom): the X86-6
kernel's trace (tests/firmware/linux/x86_microvm.py) -- from reset, with
--from-reset.
--pc: QEMU's pc board (PC_MACHINE, PC_ICOUNT, PC_ARGS below) booting the
image, SeaBIOS's bios-256k.bin, to its boot menu prompt; its console is the
16550 (SeaBIOS's sercon, on because the board has no graphics). The X86-7
trace (machines/x86-pc-seabios.json), with --from-reset and
--done-regex 'Press ESC for boot menu'.
--start-pc ADDR: start at the first execution of ADDR (linear) instead.
--from-reset: the whole run from 0xfffffff0 (X86-3's tests).
--stream: for a kernel, stream QEMU's log through a FIFO and write the
trace as it comes, stopping after --max-insns (or at --stop-pc).
"""
from __future__ import annotations

import argparse
import os
import re
import select
import shlex
import subprocess
import sys
import tempfile
import time

CPU = "qemu64,-svm"
MACHINE = "microvm,acpi=off,x-option-roms=off,pic=off,pit=off,rtc=off,auto-kernel-cmdline=off"
ICOUNT = "shift=0,sleep=off"
DFLAGS = "cpu,exec,nochain"
# --fpu: QEMU's dump gains the x87, MXCSR and XMM state (-d ...,fpu), and
# each trace line the FP suffix docs/trace-format.md gives.
FPU = False
QEMU_ARGS = ["-M", MACHINE, "-cpu", CPU, "-smp", "1", "-nodefaults", "-no-user-config",
             "-no-reboot", "-display", "none", "-monitor", "none"]
# --linux: the Linux boot's board (X86-6).
LINUX_MACHINE = "microvm,acpi=off,x-option-roms=off,pic=on,pit=on,rtc=on,auto-kernel-cmdline=off"
LINUX_ICOUNT = "shift=3,sleep=off"
LINUX_ARGS = ["-rtc", "clock=vm,base=2026-10-01T00:00:00"]
# --pc: QEMU's pc board as SeaBIOS boots it to its prompt (X86-7,
# machines/x86-pc-seabios.json): no ACPI, HPET, SMBus, SMM, vmport or
# graphics (SeaBIOS's console is then the serial port), no kvmvapic option
# ROM, the boot menu on.
PC_MACHINE = "pc-i440fx-11.1,acpi=off,hpet=off,smbus=off,smm=off,vmport=off,graphics=off"
PC_ICOUNT = "shift=3,sleep=off"
PC_ARGS = ["-global", "apic-common.vapic=off", "-rtc", "clock=vm,base=2026-10-01T00:00:00",
           "-boot", "menu=on"]

GPR64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
GPR32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
SEGS = ["es", "cs", "ss", "ds", "fs", "gs"]

_KV = re.compile(r"([A-Z][A-Z0-9]*)\s*=\s*([0-9a-f]+)")
_SEG = re.compile(r"^(ES|CS|SS|DS|FS|GS|LDT|TR) ?=([0-9a-f]{4}) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+)")
_TAB = re.compile(r"^(GDT|IDT)=\s+([0-9a-f]+) ([0-9a-f]+)")
_FL = re.compile(r"\b(CPL|II|A20|SMM|HLT)=(\d+)")
_FPR = re.compile(r"FPR(\d)=([0-9a-f]{16}) ([0-9a-f]{4})")
_XMM = re.compile(r"XMM(\d\d)=([0-9a-f]{16}) ([0-9a-f]{16})")
STOPPED_RE = re.compile(r"Stopped execution of TB chain before \S+ \[([0-9a-f]+)\]")
_QEMU_NAME = {"RAX": "rax", "RBX": "rbx", "RCX": "rcx", "RDX": "rdx", "RSI": "rsi", "RDI": "rdi",
              "RBP": "rbp", "RSP": "rsp", "R8": "r8", "R9": "r9", "R10": "r10", "R11": "r11",
              "R12": "r12", "R13": "r13", "R14": "r14", "R15": "r15",
              "EAX": "rax", "EBX": "rbx", "ECX": "rcx", "EDX": "rdx", "ESI": "rsi", "EDI": "rdi",
              "EBP": "rbp", "ESP": "rsp"}


class State(dict):
    """One QEMU `-d cpu` dump: gprs (low halves only outside 64-bit mode,
    where QEMU prints no more), rip, rflags, segs, crs..."""

    @property
    def pc(self):
        return (self["segs"]["cs"][1] + self["rip"]) & (0xFFFFFFFFFFFFFFFF if self["m64"] else 0xFFFFFFFF)


def parse_block(lines, i):
    """Parse the dump starting at lines[i] (its RAX=/EAX= line); return the
    State and the index after it, or (None, i + 1)."""
    st = State(gpr={}, segs={}, m64=lines[i].startswith("RAX="))
    j = i
    n = len(lines)
    while j < n:
        ln = lines[j]
        if j > i and (ln.startswith("Trace ") or ln.startswith("RAX=") or ln.startswith("EAX=")):
            break
        m = _SEG.match(ln)
        if m:
            st["segs"][m.group(1).lower() if m.group(1) not in ("LDT", "TR") else m.group(1).lower()] = (
                int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16))
            j += 1
            continue
        m = _TAB.match(ln)
        if m:
            st[m.group(1).lower()] = (int(m.group(2), 16), int(m.group(3), 16))
            j += 1
            continue
        for k, v in _KV.findall(ln):
            if k in _QEMU_NAME:
                st["gpr"][_QEMU_NAME[k]] = int(v, 16)
            elif k in ("RIP", "EIP"):
                st["rip"] = int(v, 16)
            elif k in ("RFL", "EFL"):
                st["rflags"] = int(v, 16)
            elif k in ("CR0", "CR2", "CR3", "CR4", "DR6", "DR7", "EFER"):
                st[k.lower()] = int(v, 16)
        for k, v in _FL.findall(ln):
            st[k.lower()] = int(v)
        if FPU:
            for k, v in _KV.findall(ln):
                if k in ("FCW", "FSW", "FTW", "MXCSR"):
                    st[k.lower()] = int(v, 16)
            for r, m, e in _FPR.findall(ln):
                st.setdefault("fpr", {})[int(r)] = (int(e, 16), int(m, 16))
            for r, h, l in _XMM.findall(ln):
                st.setdefault("xmm", {})[int(r)] = (int(h, 16), int(l, 16))
        j += 1
        if ln.startswith("EFER=") and not FPU or FPU and _block_end(ln, st["m64"]):
            break
    if "rip" not in st or "cs" not in st["segs"] or "efer" not in st:
        return None, i + 1
    return st, j


def _block_end(ln, m64):
    """Is this a dump's last line? EFER's, or with --fpu the last XMM pair
    (XMM15 in 64-bit code, else XMM07)."""
    if not FPU:
        return ln.startswith("EFER=")
    return "XMM15=" in ln if m64 else "XMM07=" in ln


def iter_states(lines):
    """Every dump in QEMU's log (an iterable of lines), in order, less the
    ones a TB that stopped before its first instruction logged (icount's
    budget, a pending interrupt): the same instruction is logged again when
    it runs. A dump is held until the next, so such a one can be dropped."""
    block = None
    pending = None
    for ln in lines:
        if ln.startswith("RAX=") or ln.startswith("EAX="):
            block = [ln.rstrip("\n")]
            continue
        if block is not None:
            block.append(ln.rstrip("\n"))
            if _block_end(ln, block[0].startswith("RAX=")) or ln.startswith("Trace "):
                st, _ = parse_block(block, 0)
                block = None
                if st is not None:
                    if pending is not None:
                        yield pending
                    pending = st
            continue
        if ln.startswith("Stopped execution"):
            m = STOPPED_RE.search(ln)
            if m and pending is not None and pending.pc == int(m.group(1), 16):
                pending = None
    if pending is not None:
        yield pending


def parse_states(text):
    return list(iter_states(text.splitlines()))


def fmt(pc, st):
    g = st["gpr"]
    sel = " ".join("%s=%04x" % (s, st["segs"][s][0]) for s in SEGS)
    if st["m64"]:
        line = ("pc=%016x " % pc + " ".join("%s=%016x" % (r, g[r]) for r in GPR64)
                + " rflags=%08x " % st["rflags"] + sel)
    else:
        line = ("pc=%08x " % (pc & 0xFFFFFFFF)
                + " ".join("%s=%08x" % (r32, g[r64] & 0xFFFFFFFF) for r32, r64 in zip(GPR32, GPR64))
                + " eflags=%08x " % st["rflags"] + sel)
    if FPU:
        line += " fcw=%04x fsw=%04x ftw=%02x mxcsr=%08x" % (st.get("fcw", 0), st.get("fsw", 0),
                                                           st.get("ftw", 0), st.get("mxcsr", 0))
        fpr = st.get("fpr", {})
        line += "".join(" fpr%d=%04x%016x" % ((i,) + fpr.get(i, (0, 0))) for i in range(8))
        xmm = st.get("xmm", {})
        line += "".join(" xmm%d=%016x%016x" % ((i,) + xmm.get(i, (0, 0)))
                        for i in range(16 if st["m64"] else 8))
    return line


def fmt_full(st):
    """The whole state, for the entry comment."""
    g = st["gpr"]
    out = ["pc=%016x" % st.pc, "mode=%s" % mode_of(st)]
    out += ["%s=%016x" % (r, g.get(r, 0)) for r in GPR64]
    out += ["rip=%016x" % st["rip"], "rflags=%08x" % st["rflags"], "cpl=%d" % st.get("cpl", 0)]
    for s in SEGS + ["ldt", "tr"]:
        sel, base, lim, attr = st["segs"][s]
        out.append("%s=%04x:%016x:%08x:%08x" % ("ldtr" if s == "ldt" else s, sel, base, lim, attr))
    for t in ("gdt", "idt"):
        out.append("%sr=%016x:%04x" % (t, st[t][0], st[t][1]))
    for c in ("cr0", "cr2", "cr3", "cr4"):
        out.append("%s=%016x" % (c, st[c]))
    out += ["dr6=%016x" % st.get("dr6", 0), "dr7=%016x" % st.get("dr7", 0),
            "efer=%016x" % st["efer"], "a20=%d" % st.get("a20", 1), "ii=%d" % st.get("ii", 0)]
    return " ".join(out)


def mode_of(st):
    if not st["cr0"] & 1:
        return "real"
    if st["efer"] & 0x400:
        return "long" if st["m64"] else "compat"
    return "prot32" if st["segs"]["cs"][3] & 0x400000 else "prot16"


def entry_of(image):
    from elftools.elf.elffile import ELFFile
    with open(image, "rb") as f:
        return ELFFile(f)["e_entry"]


def rom_of(image):
    return image[:-4] + ".bin" if image.endswith(".elf") else image


def qemu_cmd(rom, serial, mem, log=None, extra=()):
    cmd = ["qemu-system-x86_64"] + QEMU_ARGS + ["-m", mem, "-serial", f"file:{serial}",
                                                "-bios", rom, "-icount", ICOUNT]
    if log:
        cmd += ["-accel", "tcg,one-insn-per-tb=on", "-d", DFLAGS, "-D", log]
    return cmd + list(extra)


def _uart(serial):
    return open(serial, "rb").read().decode("latin-1") if os.path.exists(serial) else ""


def run_qemu(rom, timeout, done_regex, trace, workdir, mem="128M", extra=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    for p in (serial, log):
        if os.path.exists(p):
            os.unlink(p)
    p = subprocess.Popen(qemu_cmd(rom, serial, mem, log if trace else None, extra),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    done = re.compile(done_regex, re.M) if done_regex else None
    t0 = time.time()
    reason = "timeout"
    while time.time() - t0 < timeout:
        if p.poll() is not None:
            reason = f"qemu-exited {p.returncode}"
            break
        if done and done.search(_uart(serial)):
            reason = "done-marker"
            time.sleep(0.3)     # the last instructions' log (the HLT's CLI)
            break
        time.sleep(0.05)
    if p.poll() is None:
        p.kill()            # QEMU may ignore SIGTERM while the CPU spins
        p.wait()
    return _uart(serial), log, reason


def stream_trace(rom, start_pc, max_insns, stop_pc, timeout, mem, extra, out, workdir,
                 done_regex=None, from_reset=False):
    fifo = os.path.join(workdir, "trace.fifo")
    serial = os.path.join(workdir, "serial.txt")
    for f in (fifo, serial):
        if os.path.exists(f):
            os.unlink(f)
    os.mkfifo(fifo)
    p = subprocess.Popen(qemu_cmd(rom, serial, mem, fifo, extra),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    done = re.compile(done_regex, re.M) if done_regex else None
    t0 = time.time()
    n = 0
    prev = None
    started = from_reset
    buf = ""
    fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    stop = False
    with open(out, "w") as o:
        def emit(states):
            nonlocal prev, started, n, stop
            for st in states:
                if not started:
                    if st.pc != start_pc:
                        continue
                    started = True
                if prev is None:
                    o.write("# entry state: " + fmt_full(st) + "\n")
                else:
                    o.write(fmt(prev.pc, st) + "\n")
                    n += 1
                    if n >= max_insns or (stop_pc is not None and prev.pc == stop_pc):
                        stop = True
                        return
                prev = st

        while not stop and n < max_insns and time.time() - t0 < timeout:
            if not select.select([fd], [], [], 0.5)[0]:
                if done and done.search(_uart(serial)):
                    break
                if p.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, 1 << 20)
            except BlockingIOError:
                continue
            if not chunk:
                if p.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            buf += chunk.decode("latin-1")
            # Keep the last dump: it may be cut short at the chunk's end.
            cut = max(buf.rfind("\nRAX="), buf.rfind("\nEAX="))
            if cut < 0:
                continue
            emit(parse_states(buf[:cut + 1]))
            buf = buf[cut + 1:]
        if not stop and "\nEFER=" in buf:      # the last dump, if it is whole
            emit(parse_states(buf))
    p.kill()
    p.wait()
    os.close(fd)
    os.unlink(fifo)
    return _uart(serial), n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{16}$|^EXCEPTION ")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--from-entry", action="store_true", help="start at the ELF's entry (the default)")
    g.add_argument("--from-reset", action="store_true", help="start at the reset vector")
    g.add_argument("--start-pc", type=lambda v: int(v, 16),
                   help="start at the first execution of this linear address")
    ap.add_argument("--stream", action="store_true", help="stream a long trace through a FIFO")
    ap.add_argument("--stop-pc", type=lambda v: int(v, 16), help="with --stream: end after this pc's line")
    ap.add_argument("--mem", default="128M")
    ap.add_argument("--qemu-args", default="", help="more QEMU options")
    ap.add_argument("--print-cmd", action="store_true", help="print QEMU's command line")
    ap.add_argument("--workdir")
    ap.add_argument("--fpu", action="store_true",
                    help="the x87, MXCSR and XMM state in each line (QEMU's -d fpu)")
    ap.add_argument("--linux", metavar="KERNEL",
                    help="microvm with its PIC, PIT and RTC, -icount shift=3, booting this bzImage")
    ap.add_argument("--pc", action="store_true",
                    help="the pc board (i440FX, PIIX3) as SeaBIOS boots on it, -icount shift=3")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    global FPU, DFLAGS, ICOUNT
    if a.fpu:
        FPU = True
        DFLAGS += ",fpu"
    if a.linux:
        QEMU_ARGS[1] = LINUX_MACHINE
        ICOUNT = LINUX_ICOUNT
        a.qemu_args = " ".join(shlex.quote(x) for x in LINUX_ARGS + ["-kernel", a.linux]) + " " + a.qemu_args
    if a.pc:
        QEMU_ARGS[1] = PC_MACHINE
        ICOUNT = PC_ICOUNT
        a.qemu_args = " ".join(shlex.quote(x) for x in PC_ARGS) + " " + a.qemu_args
    rom = rom_of(a.image)
    start = None
    if not a.from_reset:
        if a.start_pc is not None:
            start = a.start_pc
        elif a.image.endswith(".elf"):
            start = entry_of(a.image)
        elif a.trace_file:
            ap.error("a .bin image needs --start-pc or --from-reset")
    wd = a.workdir or tempfile.mkdtemp(prefix="lb-x86-")
    if not a.workdir:
        import atexit
        import shutil
        atexit.register(shutil.rmtree, wd, True)
    os.makedirs(wd, exist_ok=True)
    extra = shlex.split(a.qemu_args)
    if a.print_cmd:
        print(shlex.join(qemu_cmd(rom, os.path.join(wd, "serial.txt"), a.mem,
                                  os.path.join(wd, "qemu.log") if a.trace_file else None, extra)),
              file=sys.stderr)
    if a.stream:
        if not a.trace_file:
            ap.error("--stream needs --trace-file")
        uart, n = stream_trace(rom, start, a.max_insns, a.stop_pc, a.timeout, a.mem, extra,
                               a.trace_file, wd, a.done_regex, a.from_reset)
        sys.stdout.write(uart)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    uart, log, reason = run_qemu(rom, a.timeout, a.done_regex, bool(a.trace_file), wd, a.mem, extra)
    sys.stdout.write(uart)
    if a.trace_file:
        n = 0
        with open(log, errors="replace") as f, open(a.trace_file, "w") as o:
            prev = None
            for st in iter_states(f):
                if prev is None:
                    if start is not None and st.pc != start:
                        continue
                    o.write("# entry state: " + fmt_full(st) + "\n")
                else:
                    o.write(fmt(prev.pc, st) + "\n")
                    n += 1
                    if n >= a.max_insns:
                        break
                prev = st
        if prev is None:
            print("oracle: the start pc was never reached", file=sys.stderr)
            return 1
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
