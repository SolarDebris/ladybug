#!/usr/bin/env python3
"""Generate src/arch/arm/m/gen/tests.zig: Thumb-2 lifter tests whose expected
values come from unicorn.

Each snippet below is assembled with clang for thumbv7em, run on unicorn's
Cortex-M from 0x100 to its first `bkpt`, and turned into a Zig test that runs
the same bytes through ladybug's engine and compares every register, the
xPSR, and any memory ranges named after the snippet.

Usage: tools/gen_thumb_tests.py [--out FILE]   (needs clang,
llvm-objcopy, llvm-objdump and the python `unicorn` package)
"""
import os, re, subprocess, sys, tempfile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS
import unicorn.arm_const as AC

BASE = 0x100
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arch", "arm", "m", "gen", "tests.zig"))

SNIPPETS = [
    ("arithmetic sets NZCV", [], """
movs r0, #5
movs r1, #7
adds r2, r0, r1
subs r3, r0, r1
mov.w r4, #0x80000000
adds r5, r4, r4
bkpt #0
"""),
    ("shifts by immediate set the carry from the last bit out", [], """
movs r0, #1
lsls r1, r0, #31
lsrs r2, r1, #1
asrs r3, r1, #31
movs r4, #3
lsrs r5, r4, #1
ldr r6, =0x80000001
rrxs r7, r6
ror r8, r6, #4
asr.w r9, r1, #32
bkpt #0
.ltorg
"""),
    ("shifts by register handle counts of 32 and beyond", [], """
movs r0, #1
movs r1, #32
movs r2, #33
movs r3, #0
mov.w r4, #0x80000000
lsl.w r5, r0, r1
lsls r6, r0, r2
lsrs r7, r4, r1
asrs r8, r4, r2
movs r9, #200
lsl r10, r0, r9
rors r11, r4, r1
lsls r12, r0, r3
bkpt #0
"""),
    ("adc and sbc chain a 64-bit add and subtract", [], """
mvn r0, #0
movs r1, #1
movs r2, #1
movs r3, #0
adds r4, r0, r2
adcs r5, r1, r3
subs r6, r3, r2
sbcs r7, r3, r3
rsbs r8, r1, #0
cmn r0, r2
bkpt #0
"""),
    ("logical ops, with and without modified-immediate carry", [], """
movw r0, #0xf0f0
movt r0, #0x1234
ands r1, r0, #0xff
orr r2, r0, #0xff000000
eors r3, r0, r0
bic r4, r0, #0xf0
orn r5, r3, #0
mvns r6, r0
tst r0, #0x80000000
teq r0, r0
ands r7, r0, #0x80000000
bkpt #0
"""),
    ("32-bit compares set the flags", [], """
mvn lr, #0
cmp.w lr, #0x3440000
mrs r0, apsr
movs r1, #5
cmn.w r1, #5
mrs r2, apsr
cmp.w r1, r1, lsl #1
mrs r3, apsr
teq.w r1, #0x80000000
mrs r4, apsr
bkpt #0
"""),
    ("multiply and divide", [], """
movs r0, #7
mvn r1, #2
mul r2, r0, r1
mla r3, r0, r0, r0
mls r4, r0, r0, r2
umull r5, r6, r1, r1
smull r7, r8, r1, r0
movs r9, #100
udiv r10, r9, r0
sdiv r11, r1, r0
udiv r12, r9, r3
movs r3, #0
udiv r3, r9, r3
bkpt #0
"""),
    ("long multiply-accumulate", [], """
mvn r0, #0
movs r1, #2
movs r2, #5
movs r3, #0
umlal r2, r3, r0, r1
movs r4, #5
movs r5, #0
smlal r4, r5, r0, r1
bkpt #0
"""),
    ("extends, bitfields, byte reversal and bit counts", [], """
ldr r0, =0x8081f2f3
sxtb r1, r0
uxtb r2, r0
sxth r3, r0
uxth r4, r0, ror #8
sxtab r5, r0, r0, ror #16
ubfx r6, r0, #4, #8
sbfx r7, r0, #28, #4
mov r8, r0
bfi r8, r1, #8, #4
bfc r0, #0, #16
rev r9, r8
rev16 r10, r8
revsh r11, r8
clz r12, r10
rbit r0, r12
bkpt #0
.ltorg
"""),
    ("loads and stores in every addressing mode", [(0x20000100, 32)], """
ldr r0, =0x20000100
ldr r1, =0x11223344
str r1, [r0]
strb r1, [r0, #4]
strh r1, [r0, #6]
str r1, [r0, #8]!
str r1, [r0], #4
movs r2, #2
str r1, [r0, r2, lsl #2]
ldr r3, [r0, #-12]
ldrb r4, [r0, #-8]
ldrsh r5, [r0, #-6]
ldrsb r6, [r0, #-9]
ldrh r7, [r0, r2]
ldr r8, lit
ldrd r9, r10, [r0, #-12]
strd r9, r10, [r0, #4]
bkpt #0
.align 2
lit: .word 0xcafef00d
.ltorg
"""),
    ("push, pop and the multiple transfers", [(0x20007fe0, 32), (0x20000200, 16)], """
movs r0, #1
movs r1, #2
movs r2, #3
movs r3, #4
push {r0-r3, lr}
pop {r4-r7}
ldr r8, =0x20000200
stmia r8!, {r0-r2}
ldmdb r8!, {r9-r11}
stmdb r8, {r2, r3}
ldmia r8, {r0, r1, r2, r3}
push.w {r4-r11}
pop.w {r0-r7}
bkpt #0
.ltorg
"""),
    ("branches, loops and calls", [], """
movs r0, #0
movs r1, #5
loop:
adds r0, r0, r1
subs r1, #1
bne loop
cbz r1, skip
movs r2, #99
skip:
cbnz r0, over
movs r3, #99
over:
bl func
movs r5, #1
b done
func:
movs r4, #42
bx lr
done:
bkpt #0
"""),
    ("IT blocks run the right instructions and set flags only outside", [], """
movs r0, #1
cmp r0, #1
ite eq
moveq r1, #10
movne r1, #20
itt ne
movne r2, #30
addne r2, r2, #1
cmp r0, #2
itete lt
movlt r3, #1
movge r3, #2
addlt r3, r3, #3
addge r3, r3, #4
ittt gt
movgt r4, #1
movgt r4, #2
movgt r4, #3
adds r5, r0, #0
it eq
addeq r5, r5, #7
bkpt #0
"""),
    ("table branches", [], """
movs r0, #2
movs r5, #0
tbb [pc, r0]
.byte 2, 3, 4, 5
case0: movs r5, #10
case1: adds r5, #1
case2: adds r5, #2
case3: adds r5, #3
movs r0, #1
tbh [pc, r0, lsl #1]
.hword 2, 3
c0: movs r6, #10
c1: adds r6, #1
bkpt #0
"""),
]


def assemble(src):
    with tempfile.TemporaryDirectory() as d:
        s, o, b = (os.path.join(d, n) for n in ("a.s", "a.o", "a.bin"))
        open(s, "w").write(".syntax unified\n.thumb\n.text\n" + src)
        subprocess.run(["clang", "--target=thumbv7em-none-eabi", "-c", s, "-o", o], check=True)
        subprocess.run(["llvm-objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
        data = open(b, "rb").read()
        dis = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", o],
                             capture_output=True, text=True, check=True).stdout
    comments, bkpt = {}, None
    for line in dis.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\s+(.*)", line)
        if not m:
            continue
        off = int(m.group(1), 16)
        text = re.sub(r"\s+", " ", m.group(2).strip())
        text = re.sub(r"^([0-9a-f]{2} )+ *", "", text)
        if text.startswith("bkpt") and bkpt is None:
            bkpt = off
        comments[off] = text
    if len(data) % 2:
        data += b"\0"
    return data, comments, bkpt


def run_unicorn(data, bkpt, mems):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.mem_map(0, 0x10000)
    uc.mem_map(0x20000000, 0x10000)
    uc.mem_write(BASE, data)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0xffffffff)
    # unicorn starts with Z set, as QEMU does, and as ladybug's reset does
    # to match them; say so explicitly rather than relying on it.
    uc.reg_write(AC.UC_ARM_REG_XPSR, 0x41000000)
    uc.emu_start(BASE | 1, BASE + bkpt)
    regs = [uc.reg_read(getattr(AC, f"UC_ARM_REG_R{i}")) for i in range(13)]
    regs += [uc.reg_read(AC.UC_ARM_REG_SP), uc.reg_read(AC.UC_ARM_REG_LR)]
    return regs, uc.reg_read(AC.UC_ARM_REG_XPSR), [(a, uc.mem_read(a, n).hex()) for a, n in mems]


def main():
    out_path = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--out" else OUT
    out = [HEADER.rstrip("\n") + "\n"]
    for name, mems, src in SNIPPETS:
        data, comments, bkpt = assemble(src)
        regs, xpsr, memdumps = run_unicorn(data, bkpt, mems)
        out.append(f'test "{name}" {{')
        out.append("    const code = [_]u16{")
        for off in range(0, len(data), 2):
            hw = data[off] | data[off + 1] << 8
            c = comments.get(off)
            out.append(f"        0x{hw:04x}," + (f" // {c}" if c else ""))
        out.append("    };")
        out.append("    const m = try M.run(&code, 1000);")
        out.append("    defer m.deinit();")
        out.append("    try expectRegs(m, .{ " + ", ".join(f"0x{r:x}" for r in regs) + f" }}, 0x{xpsr:08x});")
        for a, h in memdumps:
            out.append(f'    try expectMem(m, 0x{a:x}, "{h}");')
        out.append("}")
        out.append("")
    open(out_path, "w").write("\n".join(out))
    print(f"wrote {out_path}: {len(SNIPPETS)} tests")


HEADER = r"""//! Generated by tools/gen_thumb_tests.py from clang and unicorn: do not edit.
//!
//! Lifter tests, one per instruction class, run end to end through the
//! engine: decode, lift, interpret, and compare the registers with what
//! unicorn computes for the same code.
//!
//! Generated by `tools/gen_thumb_tests.py` -- edit the snippets there and
//! rerun it, do not edit this file. The code arrays and expected values are
//! not typed by hand: each snippet is assembled with clang for thumbv7em and run on unicorn's
//! Cortex-M from 0x100 to its first `bkpt`, and its registers, xPSR and any
//! memory it wrote copied in here. So these check ladybug against an
//! independent implementation, not against arithmetic done by hand.

const std = @import("std");
const testing = std.testing;

const emu = @import("../../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Engine = emu.engine.Engine;
const Stop = emu.engine.Stop;
const Cpu = @import("../cpu.zig").Cpu;

const CODE_BASE: u32 = 0x100;
const STACK_TOP: u32 = 0x2000_8000;

/// A flash-and-SRAM Cortex-M with `code` at 0x100, run until it stops.
const M = struct {
    space: AddressSpace,
    cpu: *Cpu,
    stop: Stop = undefined,

    fn run(code: []const u16, max_insns: u64) !*M {
        const self = try testing.allocator.create(M);
        errdefer testing.allocator.destroy(self);
        self.space = AddressSpace.init(testing.allocator);
        errdefer self.space.deinit();
        try self.space.addRom("flash", 0, 0x10000);
        try self.space.addRam("sram", 0x2000_0000, 0x10000);

        var vt: [8]u8 = undefined;
        std.mem.writeInt(u32, vt[0..4], STACK_TOP, .little);
        std.mem.writeInt(u32, vt[4..8], CODE_BASE | 1, .little);
        try self.space.writeBytes(0, &vt);
        try self.space.writeBytes(CODE_BASE, std.mem.sliceAsBytes(code));

        // A Cortex-M4 (ARMv7E-M), so the DSP extension (SXTAB...) decodes.
        self.cpu = try Cpu.create(testing.allocator, &self.space, .{ .model = @import("../cpu.zig").Model.named("cortex-m4").? });
        errdefer self.cpu.destroy(testing.allocator);
        if (self.cpu.reset() != null) return error.ResetFailed;

        var e = Engine(Cpu).init(testing.allocator, self.cpu, &self.space);
        defer e.deinit();
        self.stop = try e.run(max_insns);
        return self;
    }

    fn deinit(self: *M) void {
        self.cpu.destroy(testing.allocator);
        self.space.deinit();
        testing.allocator.destroy(self);
    }
};

fn expectBkpt(m: *M) !void {
    switch (m.stop) {
        .bkpt => {},
        else => {
            var buf: [128]u8 = undefined;
            var w = std.Io.Writer.fixed(&buf);
            try m.stop.describe(&w);
            std.debug.print("\n    expected a bkpt stop, got: {s}\n", .{w.buffered()});
            return error.TestUnexpectedResult;
        },
    }
}

fn expectRegs(m: *M, want: [15]u32, want_xpsr: u32) !void {
    try expectBkpt(m);
    const names = [_][]const u8{ "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr" };
    var ok = true;
    for (want, 0..) |v, i| {
        if (m.cpu.state.r[i] != v) {
            std.debug.print("\n    {s}: expected 0x{x:0>8}, got 0x{x:0>8}", .{ names[i], v, m.cpu.state.r[i] });
            ok = false;
        }
    }
    if (m.cpu.xpsr() != want_xpsr) {
        std.debug.print("\n    xpsr: expected 0x{x:0>8}, got 0x{x:0>8}", .{ want_xpsr, m.cpu.xpsr() });
        ok = false;
    }
    if (!ok) {
        std.debug.print("\n", .{});
        return error.TestUnexpectedResult;
    }
}

fn expectMem(m: *M, addr: u32, comptime hex: []const u8) !void {
    var want: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, hex);
    var got: [hex.len / 2]u8 = undefined;
    try m.space.readBytes(addr, &got);
    try testing.expectEqualSlices(u8, &want, &got);
}

"""

if __name__ == "__main__":
    sys.exit(main())
