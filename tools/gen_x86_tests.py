#!/usr/bin/env python3
"""Generate src/arch/x86/gen/tests.zig: x86-64 lifter tests whose expected
values come from unicorn.

Each snippet below is assembled with GNU as (Intel syntax, 64-bit), run on
unicorn from 0x1000 to its end with RSP = 0x8000, RFLAGS = 2, the 256
bytes at 0x2000 filled with a pattern and the snippet's registers set, and
turned into a Zig test that runs the same bytes through ladybug's engine
(ended by a HLT with interrupts off) and compares every register, RFLAGS
and the bytes at 0x2000.

The snippets keep to what QEMU 5 (unicorn) and QEMU 11 with one
instruction per TB (the oracle) agree on: no BT* after a multiply or
shift, whose undefined flags QEMU 5 takes from the lazy flags, and no ROL
or ROR by more than one, whose OF QEMU 11 takes from the sign bit's change
and QEMU 5 from the SDM's count-of-one formula.

Usage: tools/gen_x86_tests.py [--out FILE]   (needs GNU as, objcopy
and the python `unicorn` package)
"""
import os, subprocess, sys, tempfile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
import unicorn.x86_const as X

BASE = 0x1000
DATA = 0x2000
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arch", "x86", "gen", "tests.zig"))
REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
UREG = [getattr(X, "UC_X86_REG_" + r.upper()) for r in REGS]

SNIPPETS = [
    ("add, sub, adc and sbb set every flag", {"rax": 0x7fffffffffffffff, "rbx": 1}, """
mov rcx, rax
add rcx, rbx
pushfq
pop r8
mov edx, 0xffffffff
add edx, 1
pushfq
pop r9
mov r10b, 0x80
sub r10b, 1
pushfq
pop r11
stc
mov r12, 5
adc r12, -1
sbb r13w, 1
"""),
    ("logic ops clear CF, OF and AF; inc and dec keep CF", {"rax": 0xf0f0f0f0f0f0f0f0}, """
mov rbx, rax
and rbx, 0x0f
or rcx, rax
xor rdx, rdx
pushfq
pop r8
stc
mov esi, 0x7fffffff
inc esi
pushfq
pop r9
dec r10
test rax, rax
"""),
    ("byte and word registers deposit, 32-bit writes zero-extend", {"rax": 0x1122334455667788}, """
mov rbx, rax
mov bl, 0xaa
mov rcx, rax
mov ch, 0xbb
mov rdx, rax
mov dx, 0xcccc
mov rsi, rax
mov esi, 0xdddd
mov r8, rax
mov r8b, 0xee
mov rdi, rax
mov dil, 0x11
mov ah, bl
"""),
    ("movzx, movsx, movsxd, cbw family", {"rax": 0x80, "rbx": 0x8000, "rcx": 0x80000000}, """
movzx r8, al
movsx r9, al
movsx r10d, bx
movzx r11d, bx
movsxd r12, ecx
mov r13, rcx
cdqe
mov r14, rax
mov rax, rbx
cwde
cqo
mov r15, rbx
cwd
"""),
    ("loads and stores through base, index, scale, displacement", {"rbx": DATA, "rsi": 4}, """
mov rax, [rbx]
mov ecx, [rbx + rsi*4 + 8]
mov dx, [rbx + 0x40]
mov r8b, [rbx + rsi*8 - 0]
mov [rbx + 0x10], rax
mov dword ptr [rbx + rsi*2 + 0x20], 0x12345678
mov byte ptr [rbx + 0x30], -1
add qword ptr [rbx + 0x18], 0x100
lea r9, [rbx + rsi*8 + 3]
lea r10d, [rsi + rsi*2 - 1]
"""),
    ("push, pop, call and ret move RSP and the stack", {"rax": 0x1234}, """
push rax
push 0x55
pop rbx
pop rcx
push word ptr [rsp - 8]
pop dx
call 1f
jmp 2f
1:
mov r8, [rsp]
ret
2:
mov r9, rsp
"""),
    ("shifts set CF from the last bit out and OF from the first step", {"rax": 0x8000000000000001, "rcx": 3}, """
mov rbx, rax
shl rbx, 1
pushfq
pop r8
mov rdx, rax
shr rdx, cl
pushfq
pop r9
mov rsi, rax
sar rsi, 63
mov edi, 0x80000000
sar edi, 4
mov r10b, 0x81
shl r10b, cl
pushfq
pop r11
mov r12, rax
shl r12, 0
"""),
    ("rotates move CF and OF only", {"rax": 0x8000000000000001, "rcx": 4}, """
xor r15, r15
mov rbx, rax
rol rbx, 1
pushfq
pop r8
cmp r15, r15
mov rdx, rax
ror rdx, 1
pushfq
pop r9
cmp r15, r15
mov rsi, 0x81
rol sil, 1
pushfq
pop r10
cmp r15, r15
stc
mov rdi, rax
rcl rdi, 1
pushfq
pop r11
cmp r15, r15
stc
mov r12w, 0x8001
rcr r12w, cl
"""),
    ("shld and shrd shift in the other operand", {"rax": 0x123456789abcdef0, "rbx": 0xfedcba9876543210, "rcx": 12}, """
mov rdx, rax
shld rdx, rbx, 4
mov rsi, rax
shrd rsi, rbx, cl
mov edi, eax
shld edi, ebx, cl
mov r8w, ax
shrd r8w, bx, 4
"""),
    ("mul, imul and div", {"rax": 0xfffffffffffffff0, "rbx": 3, "rcx": 7}, """
mov r8, rax
mul rbx
mov r9, rax
mov r10, rdx
mov rax, r8
imul rbx
mov r11, rdx
mov r12, rax
imul r13, rcx, -5
mov eax, 1000
xor edx, edx
div ecx
mov r14, rax
mov r15, rdx
mov ax, -1000
cwd
idiv cx
"""),
    ("byte multiply and divide use AX", {"rax": 0xc8, "rbx": 0x3}, """
mul bl
mov rcx, rax
mov ax, 0x1ff
div bl
mov rdx, rax
mov al, -7
imul bl
"""),
    ("setcc, cmovcc and jcc follow the flags", {"rax": 5, "rbx": 7}, """
cmp rax, rbx
setl cl
setb dl
seta sil
setg dil
cmovl r8, rax
cmovg r9, rbx
mov r10d, -1
cmovge r10d, eax
jl 1f
mov r11, 1
1:
cmp rbx, rax
jbe 2f
mov r12, 2
2:
xor eax, eax
sete r13b
setp r14b
setnp r15b
"""),
    ("bt, bts, btr and btc test and change one bit", {"rax": 0xf0, "rbx": DATA, "rcx": 67}, """
xor r15, r15
bt rax, 4
setc dl
mov rsi, rax
bts rsi, 0
btr rsi, 7
btc rsi, 63
bt qword ptr [rbx], rcx
setc dil
bts qword ptr [rbx], rcx
mov r8, [rbx + 8]
btr dword ptr [rbx + 4], 3
"""),
    ("bsf and bsr find the lowest and highest set bit", {"rax": 0x00f0000000000100, "rbx": 0, "rcx": 0x1234}, """
bsf rdx, rax
bsr rsi, rax
mov rdi, -1
bsf rdi, rbx
pushfq
pop r8
bsr r9w, cx
"""),
    ("xchg, xadd, cmpxchg and bswap", {"rax": 5, "rbx": 6, "rcx": 7, "rdx": DATA}, """
xchg rax, rbx
xadd rcx, rax
mov r8, [rdx]
lock xadd [rdx], rbx
mov r9, [rdx]
mov rax, r9
mov r10, 0x99
lock cmpxchg [rdx], r10
mov r11, [rdx]
cmpxchg [rdx], rcx
mov r12, 0x0102030405060708
bswap r12
mov r13d, 0x11223344
bswap r13d
"""),
    ("cmpxchg8b and cmpxchg16b", {"rsi": DATA}, """
mov rax, [rsi]
mov rdx, [rsi + 8]
mov rbx, 0x1111
mov rcx, 0x2222
lock cmpxchg16b [rsi]
mov r8, [rsi]
mov r9, [rsi + 8]
cmpxchg8b [rsi + 16]
mov r10, rax
mov r11, rdx
"""),
    ("rep movs, stos, cmps and scas", {"rsi": DATA, "rdi": DATA + 0x80, "rcx": 5}, """
rep movsb
mov r8, rcx
mov eax, 0x41
mov ecx, 3
rep stosw
std
mov rsi, rdi
mov rdi, 0x2010
mov ecx, 2
rep movsd
cld
mov rsi, 0x2000
mov rdi, 0x2080
mov ecx, 8
repe cmpsb
mov r9, rcx
mov al, 0x45
mov rdi, 0x2000
mov ecx, 0x40
repne scasb
mov r10, rcx
lodsq
"""),
    ("pushf and popf, lahf and sahf, cmc, std and cld", {"rax": 0x8d5}, """
push rax
popfq
pushfq
pop rbx
lahf
mov cl, ah
mov ah, 0x01
sahf
cmc
pushfq
pop rdx
std
pushfq
pop rsi
cld
"""),
    ("enter and leave build and drop a frame", {"rbp": 0x7000}, """
enter 0x20, 0
mov rbx, rbp
mov rcx, rsp
leave
mov rdx, rsp
enter 0x10, 2
mov rsi, rsp
mov rdi, rbp
leave
"""),
    ("loop, jrcxz and xlat", {"rcx": 5, "rbx": DATA}, """
xor eax, eax
1:
inc eax
loop 1b
mov rdx, rax
jrcxz 2f
mov rsi, 1
2:
mov al, 3
xlatb
"""),
    ("16- and 32-bit operand and address sizes", {"rax": 0xffffffffffffffff, "rbx": 0x100002000, "rcx": DATA}, """
add ax, 1
pushfq
pop r8
mov edx, [ecx + 4]
mov si, [ecx]
lea edi, [ebx + 0x10]
neg cx
not edx
"""),
    ("a store into the running block's code takes effect at once", {}, """
lea rax, [rip + 1f]
mov byte ptr [rax + 1], 0x42
1:
mov cl, 0
mov byte ptr [rip + 2f + 1], 0x43
nop
2:
mov dl, 0
"""),
    ("negative and overflow edge cases", {"rax": 0x8000000000000000, "rbx": 0}, """
neg rax
pushfq
pop rcx
neg rbx
pushfq
pop rdx
mov rsi, 0x7fffffffffffffff
add rsi, 1
pushfq
pop rdi
mov r8, 0x8000000000000000
sub r8, 1
pushfq
pop r9
"""),
]

HEADER = '''//! Generated by tools/gen_x86_tests.py from GNU as and unicorn: do not edit.
//!
//! Lifter tests, one per instruction class, run end to end through the
//! engine: decode, lift, interpret, and compare the registers, RFLAGS and
//! the data at 0x2000 with what unicorn computes for the same code.
//!
//! Generated by `tools/gen_x86_tests.py` -- edit the snippets there and
//! rerun it, do not edit this file. Each snippet is assembled with GNU as
//! and run on unicorn from 0x1000 with RSP 0x8000; its registers, RFLAGS
//! and the data are copied in here. So these check ladybug against an
//! independent implementation, not against arithmetic done by hand.

const std = @import("std");
const testing = std.testing;

const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Engine = emu.engine.Engine;
const Stop = emu.engine.Stop;
const cpu_mod = @import("../cpu.zig");
const Cpu = cpu_mod.Cpu;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x2000;

/// Flat 64-bit long mode at CPL 0, as the X86-2 tests start, on the page
/// tables `identityMap` builds.
pub fn longMode(rip: u64) cpu_mod.Entry {
    var e: cpu_mod.Entry = .{};
    e.rip = rip;
    e.rflags = 2;
    for (&e.segs, 0..) |*s, i| s.* = .{ .sel = if (i == 1) 0x18 else 0x10, .limit = 0xffff_ffff, .attr = if (i == 1) 0x00af_9b00 else 0x00cf_9300 };
    e.cr0 = 0x8000_0011;
    e.cr3 = TABLES;
    e.cr4 = 0x20;
    e.efer = 0xd00;
    return e;
}

/// Where `identityMap` puts the page tables.
pub const TABLES: u64 = 0xc000;

/// 4-level tables at `TABLES` (three pages) mapping the first 1 GiB to
/// itself with 2 MiB pages, RW, A and D preset.
pub fn identityMap(space: *AddressSpace) !void {
    var q: [8]u8 = undefined;
    std.mem.writeInt(u64, &q, (TABLES + 0x1000) | 0x27, .little);
    try space.writeBytes(TABLES, &q);
    std.mem.writeInt(u64, &q, (TABLES + 0x2000) | 0x27, .little);
    try space.writeBytes(TABLES + 0x1000, &q);
    for (0..512) |i| {
        std.mem.writeInt(u64, &q, (@as(u64, i) << 21) | 0xe7, .little);
        try space.writeBytes(TABLES + 0x2000 + i * 8, &q);
    }
}

/// RAM at 0 with `code` (and a HLT) at 0x1000, the pattern at 0x2000, and
/// the registers `init`, run until it stops.
const T = struct {
    space: AddressSpace,
    cpu: *Cpu,
    stop: Stop = undefined,

    fn run(code: []const u8, init: [16]u64) !*T {
        const self = try testing.allocator.create(T);
        errdefer testing.allocator.destroy(self);
        self.space = AddressSpace.init(testing.allocator);
        errdefer self.space.deinit();
        try self.space.addRam("ram", 0, 0x10000);
        try identityMap(&self.space);
        try self.space.writeBytes(CODE, code);
        try self.space.writeBytes(CODE + code.len, &.{0xf4});
        var pat: [256]u8 = undefined;
        for (&pat, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
        try self.space.writeBytes(DATA, &pat);
        var e = longMode(CODE);
        e.r = init;
        self.cpu = try Cpu.create(testing.allocator, &self.space, .{ .entry = e });
        errdefer self.cpu.destroy(testing.allocator);
        _ = self.cpu.reset();
        var eng = Engine(Cpu).init(testing.allocator, self.cpu, &self.space);
        defer eng.deinit();
        self.stop = try eng.run(10_000);
        return self;
    }

    fn deinit(self: *T) void {
        self.cpu.destroy(testing.allocator);
        self.space.deinit();
        testing.allocator.destroy(self);
    }
};

fn expectState(t: *T, want: [16]u64, want_rflags: u64, comptime data: []const u8) !void {
    switch (t.stop) {
        .wfi => {},
        else => {
            var buf: [128]u8 = undefined;
            var w = std.Io.Writer.fixed(&buf);
            try t.stop.describe(&w);
            std.debug.print("\\n    expected the HLT, got: {s}\\n", .{w.buffered()});
            return error.TestUnexpectedResult;
        },
    }
    const names = [16][]const u8{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    var ok = true;
    for (want, 0..) |v, i| {
        if (t.cpu.state.r[i] != v) {
            std.debug.print("\\n    {s}: expected 0x{x:0>16}, got 0x{x:0>16}", .{ names[i], v, t.cpu.state.r[i] });
            ok = false;
        }
    }
    if (t.cpu.state.rflags() != want_rflags) {
        std.debug.print("\\n    rflags: expected 0x{x:0>8}, got 0x{x:0>8}", .{ want_rflags, t.cpu.state.rflags() });
        ok = false;
    }
    var want_data: [data.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_data, data);
    var got: [data.len / 2]u8 = undefined;
    try t.space.readBytes(DATA, &got);
    if (!std.mem.eql(u8, &want_data, &got)) {
        std.debug.print("\\n    the data at 0x2000 differs", .{});
        ok = false;
    }
    if (!ok) {
        std.debug.print("\\n", .{});
        return error.TestUnexpectedResult;
    }
}
'''


def assemble(src, tmp):
    s = os.path.join(tmp, "t.s")
    o = os.path.join(tmp, "t.o")
    b = os.path.join(tmp, "t.bin")
    with open(s, "w") as f:
        f.write(".intel_syntax noprefix\n.text\n" + src + "\n")
    subprocess.run(["as", "--64", "-o", o, s], check=True)
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
    return open(b, "rb").read()


def run(code, init):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(0, 0x10000)
    mu.mem_write(BASE, code)
    mu.mem_write(DATA, bytes((i * 7 + 3) & 0xff for i in range(256)))
    for r in UREG:
        mu.reg_write(r, 0)
    mu.reg_write(X.UC_X86_REG_RSP, 0x8000)
    mu.reg_write(X.UC_X86_REG_RFLAGS, 2)
    for k, v in init.items():
        mu.reg_write(UREG[REGS.index(k)], v)
    mu.emu_start(BASE, BASE + len(code))
    regs = [mu.reg_read(r) for r in UREG]
    return regs, mu.reg_read(X.UC_X86_REG_RFLAGS), bytes(mu.mem_read(DATA, 256))


def main():
    out_path = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--out" else OUT
    out = [HEADER]
    with tempfile.TemporaryDirectory() as tmp:
        for name, init, src in SNIPPETS:
            code = assemble(src, tmp)
            regs, fl, data = run(code, init)
            iv = [0] * 16
            iv[4] = 0x8000
            for k, v in init.items():
                iv[REGS.index(k)] = v
            out.append(f'\ntest "{name}" {{\n')
            out.append("    const code = [_]u8{ " + ", ".join("0x%02x" % b for b in code) + " };\n")
            out.append("    const t = try T.run(&code, .{ " + ", ".join("0x%x" % v for v in iv) + " });\n")
            out.append("    defer t.deinit();\n")
            out.append("    try expectState(t, .{ " + ", ".join("0x%x" % v for v in regs) + " }, 0x%x, \"%s\");\n" % (fl, data.hex()))
            out.append("}\n")
    with open(out_path, "w") as f:
        f.write("".join(out))
    print(f"wrote {out_path}: {len(SNIPPETS)} tests")


if __name__ == "__main__":
    sys.exit(main())
