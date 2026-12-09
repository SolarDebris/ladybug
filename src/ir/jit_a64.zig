//! The AArch64 emitter of `ir.jit` (PLAN.md M32 SP-6 item 2): the x86-64
//! emitter's design, op for op, in A64 instructions. The same compact form
//! and step calls, the same ops inline, the same register copies of
//! recently written operands, the same lazy `Run.cur`, direct chaining
//! through the engine's `chain` and patchable jumps -- so a block runs as
//! its threaded form does, as on x86-64.
//!
//! Register use (AAPCS64): x19 holds the `*Run`, x20 the CPU state, x21
//! the block's frame, x22 the `Env`, x23 the `Env`'s retired count and x24
//! the budget left (`Run.left`) -- all callee-saved, so they survive the
//! calls to steps; the counts are written back before every call and read
//! again after it, as rbp and r15 are on x86-64. x0-x3 are scratch (x0 and
//! x1 a call's arguments, x0 its answer), x16 a call's target and
//! materialised constants, x17 an address offset too large for an
//! instruction's own; x9-x13 hold the copies (`Vals`). x18, the platform
//! register, is never touched. The prologue pushes x29/x30 and x19-x24 (64
//! bytes: sp stays 16-aligned at every call).
//!
//! Where the x86-64 code has a rel32 (branches inside a block), this has a
//! branch's own range: +-1 MiB for a conditional one, +-128 MiB for `b`. A
//! block whose code would need more is not compiled (it stays compact). A
//! patchable jump's target is a literal of the site (`br` through it), so
//! the cache's blocks need not be near one another, and a link or unlink
//! writes only data: no instruction is ever rewritten in place, and only a
//! compile needs the instruction cache made coherent (`Cache.compile`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const jit = @import("jit.zig");
const fast = @import("fast.zig");
const interp = @import("interp.zig");
const Block = @import("block.zig").Block;
const op = @import("op.zig");
const Cache = jit.Cache;

const Reg = u5;
const x0: Reg = 0;
const x1: Reg = 1;
const x2: Reg = 2;
const x3: Reg = 3;
const ip0: Reg = 16;
const ip1: Reg = 17;
const rrun: Reg = 19;
const rst: Reg = 20;
const rfr: Reg = 21;
const renv: Reg = 22;
const rret: Reg = 23;
const rleft: Reg = 24;
const zr: Reg = 31;

const sf: u32 = 0x8000_0000;

/// `[base + disp]`.
const M = struct { base: Reg, disp: i32 };

const Asm = struct {
    c: *Cache,
    gpa: Allocator,
    /// A branch went out of its range: the block is not compiled.
    far: *bool,

    fn ins(a: Asm, w: u32) Allocator.Error!void {
        var x: [4]u8 = undefined;
        std.mem.writeInt(u32, &x, w, .little);
        try a.c.buf.appendSlice(a.gpa, &x);
    }
    fn int(a: Asm, comptime T: type, v: T) Allocator.Error!void {
        var x: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &x, v, .little);
        try a.c.buf.appendSlice(a.gpa, &x);
    }
    fn pos(a: Asm) u32 {
        return @intCast(a.c.buf.items.len);
    }

    /// Point the branch (or literal load) at `at` to `target`.
    fn aim(a: Asm, at: u32, target: u32) void {
        if (!patch(a.c.buf.items, at, target)) a.far.* = true;
    }
    /// A forward branch (its offset 0), to be landed later.
    fn fwd(a: Asm, w: u32) Allocator.Error!u32 {
        const at = a.pos();
        try a.ins(w);
        return at;
    }
    fn land(a: Asm, at: u32) void {
        a.aim(at, a.pos());
    }
    /// A branch to op `target` (or `out_label`), fixed up at the end.
    fn toOp(a: Asm, w: u32, target: u32) Allocator.Error!void {
        try a.c.fixups.append(a.gpa, .{ .at = a.pos(), .op = target });
        try a.ins(w);
    }

    /// `mov xd, v`: the fewest of movz/movn/movk, or one orr of a
    /// logical immediate.
    fn movImm(a: Asm, rd: Reg, v: u64) Allocator.Error!void {
        var zeros: u32 = 0;
        var ones: u32 = 0;
        for (0..4) |i| {
            const h: u16 = @truncate(v >> @intCast(16 * i));
            if (h == 0) zeros += 1;
            if (h == 0xffff) ones += 1;
        }
        if (zeros < 2 and ones < 2) if (logImm(v, true)) |e| {
            // orr xd, xzr, #v
            return a.ins(0xb200_0000 | @as(u32, e) << 10 | @as(u32, zr) << 5 | rd);
        };
        const inv = ones > zeros;
        const skip: u16 = if (inv) 0xffff else 0;
        var first = true;
        for (0..4) |i| {
            const h: u16 = @truncate(v >> @intCast(16 * i));
            if (h == skip) continue;
            const hw: u32 = @intCast(i);
            if (first) {
                // movz, or movn of the inverted half
                const imm: u16 = if (inv) ~h else h;
                try a.ins(@as(u32, if (inv) 0x9280_0000 else 0xd280_0000) | hw << 21 | @as(u32, imm) << 5 | rd);
                first = false;
            } else {
                try a.ins(0xf280_0000 | hw << 21 | @as(u32, h) << 5 | rd); // movk
            }
        }
        if (first) try a.ins(@as(u32, if (inv) 0x9280_0000 else 0xd280_0000) | rd); // all one half: movz 0 / movn 0
    }

    /// A load or store with the unsigned-offset encoding `enc` (of a
    /// `1 << scale`-byte access): its scaled offset, its unscaled one, or
    /// the offset in x17.
    fn ldst(a: Asm, enc: u32, scale: u2, rt: Reg, m: M) Allocator.Error!void {
        const n: i32 = @as(i32, 1) << scale;
        const base = @as(u32, m.base) << 5 | rt;
        if (m.disp >= 0 and @rem(m.disp, n) == 0 and @divExact(m.disp, n) < 4096) {
            return a.ins(enc | @as(u32, @intCast(@divExact(m.disp, n))) << 10 | base);
        }
        const unscaled = enc & ~@as(u32, 0x0100_0000);
        if (m.disp >= -256 and m.disp < 256) {
            const imm9: u32 = @as(u9, @truncate(@as(u32, @bitCast(m.disp))));
            return a.ins(unscaled | imm9 << 12 | base);
        }
        std.debug.assert(m.base != ip1);
        try a.movImm(ip1, @bitCast(@as(i64, m.disp)));
        try a.ins(unscaled | 1 << 21 | @as(u32, ip1) << 16 | 0b011 << 13 | 0b10 << 10 | base);
    }
    fn ldrX(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0xf940_0000, 3, rt, m);
    }
    fn strX(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0xf900_0000, 3, rt, m);
    }
    fn ldrW(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0xb940_0000, 2, rt, m);
    }
    fn strW(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0xb900_0000, 2, rt, m);
    }
    fn ldrB(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0x3940_0000, 0, rt, m);
    }
    fn strB(a: Asm, rt: Reg, m: M) Allocator.Error!void {
        try a.ldst(0x3900_0000, 0, rt, m);
    }
    /// 4 or 8 bytes.
    fn load(a: Asm, w: bool, rt: Reg, m: M) Allocator.Error!void {
        if (w) try a.ldrX(rt, m) else try a.ldrW(rt, m);
    }
    fn store(a: Asm, w: bool, rt: Reg, m: M) Allocator.Error!void {
        if (w) try a.strX(rt, m) else try a.strW(rt, m);
    }
    /// A load of `size`, zero- or sign-extended to 32 or 64 bits (`w`),
    /// as the x86-64 emitter's movzx/movsx/movsxd do.
    fn loadExt(a: Asm, size: op.MemOp.Size, sg: bool, w: bool, rt: Reg, m: M) Allocator.Error!void {
        switch (size) {
            .b => try a.ldst(if (!sg) 0x3940_0000 else if (w) 0x3980_0000 else 0x39c0_0000, 0, rt, m),
            .w => try a.ldst(if (!sg) 0x7940_0000 else if (w) 0x7980_0000 else 0x79c0_0000, 1, rt, m),
            .l => if (w and sg) try a.ldst(0xb980_0000, 2, rt, m) else try a.ldrW(rt, m),
            .q => try a.ldrX(rt, m),
            .o => unreachable,
        }
    }
    fn storeN(a: Asm, size: op.MemOp.Size, rt: Reg, m: M) Allocator.Error!void {
        switch (size) {
            .b => try a.strB(rt, m),
            .w => try a.ldst(0x7900_0000, 1, rt, m),
            .l => try a.strW(rt, m),
            .q => try a.strX(rt, m),
            .o => unreachable,
        }
    }

    /// `mov d, n` (orr, 32 or 64 bits).
    fn mov(a: Asm, w: bool, d: Reg, n: Reg) Allocator.Error!void {
        try a.ins((if (w) sf else 0) | 0x2a00_03e0 | @as(u32, n) << 16 | d);
    }
    /// A three-register data-processing instruction `enc d, n, m`.
    fn rrr(a: Asm, w: bool, enc: u32, d: Reg, n: Reg, m: Reg) Allocator.Error!void {
        try a.ins((if (w) sf else 0) | enc | @as(u32, m) << 16 | @as(u32, n) << 5 | d);
    }
    /// add/sub (immediate, 12 bits): `enc` 0x11000000 add, 0x51000000 sub,
    /// 0x71000000 subs.
    fn addImm(a: Asm, w: bool, enc: u32, d: Reg, n: Reg, imm: u12) Allocator.Error!void {
        try a.ins((if (w) sf else 0) | enc | @as(u32, imm) << 10 | @as(u32, n) << 5 | d);
    }
    /// sbfm/ubfm/bfm (`enc` 0x13000000, 0x53000000, 0x33000000).
    fn bfm(a: Asm, w: bool, enc: u32, d: Reg, n: Reg, immr: u6, imms: u6) Allocator.Error!void {
        const wide: u32 = if (w) sf | 1 << 22 else 0;
        try a.ins(wide | enc | @as(u32, immr) << 16 | @as(u32, imms) << 10 | @as(u32, n) << 5 | d);
    }
    /// A logical instruction with an immediate (`enc` 0x12000000 and,
    /// 0x32000000 orr, 0x52000000 eor, 0x72000000 ands), if `v` is one.
    fn logical(a: Asm, w: bool, enc: u32, d: Reg, n: Reg, v: u64) Allocator.Error!bool {
        const e = logImm(v, w) orelse return false;
        try a.ins((if (w) sf else 0) | enc | @as(u32, e) << 10 | @as(u32, n) << 5 | d);
        return true;
    }
    fn blr(a: Asm, n: Reg) Allocator.Error!void {
        try a.ins(0xd63f_0000 | @as(u32, n) << 5);
    }
};

/// Re-aim the branch or literal load at `at` to `target`; false if it
/// cannot reach.
fn patch(buf: []u8, at: u32, target: u32) bool {
    var w = std.mem.readInt(u32, buf[at..][0..4], .little);
    const rel: i64 = @divExact(@as(i64, target) - @as(i64, at), 4);
    if (w & 0x7c00_0000 == 0x1400_0000) {
        // b (and bl): imm26
        if (rel < -(1 << 25) or rel >= 1 << 25) return false;
        w = (w & 0xfc00_0000) | (@as(u32, @truncate(@as(u64, @bitCast(rel)))) & 0x03ff_ffff);
    } else if (w & 0x7e00_0000 == 0x3600_0000) {
        // tbz/tbnz: imm14
        if (rel < -(1 << 13) or rel >= 1 << 13) return false;
        w = (w & ~@as(u32, 0x3fff << 5)) | (@as(u32, @truncate(@as(u64, @bitCast(rel)))) & 0x3fff) << 5;
    } else {
        // b.cond, cbz/cbnz, ldr (literal): imm19
        if (rel < -(1 << 18) or rel >= 1 << 18) return false;
        w = (w & ~@as(u32, 0x7ffff << 5)) | (@as(u32, @truncate(@as(u64, @bitCast(rel)))) & 0x7ffff) << 5;
    }
    std.mem.writeInt(u32, buf[at..][0..4], w, .little);
    return true;
}

const b_: u32 = 0x1400_0000;
fn bcond(c: u4) u32 {
    return 0x5400_0000 | @as(u32, c);
}
fn cbz(w: bool, rt: Reg) u32 {
    return (if (w) sf else 0) | 0x3400_0000 | rt;
}
fn cbnz(w: bool, rt: Reg) u32 {
    return (if (w) sf else 0) | 0x3500_0000 | rt;
}
const nop: u32 = 0xd503_201f;

const eq: u4 = 0;
const ne: u4 = 1;
const hs: u4 = 2;
const lo: u4 = 3;
const hi: u4 = 8;
const ls: u4 = 9;

/// A64 condition codes for `Cond` (never and always are handled apart).
fn cc(c: op.Cond) u4 {
    return switch (c) {
        .eq => eq,
        .ne => ne,
        .ltu => lo,
        .geu => hs,
        .leu => ls,
        .gtu => hi,
        .lt => 11,
        .ge => 10,
        .le => 13,
        .gt => 12,
        .never, .always => unreachable,
    };
}

/// The N:immr:imms of `v` as a logical immediate of 64 bits (`w`) or 32
/// (of `v`'s low half), if it is one: a run of ones, rotated, repeated in
/// elements of 2 to 64 bits.
pub fn logImm(v0: u64, w: bool) ?u13 {
    var v = v0;
    if (!w) {
        v &= 0xffff_ffff;
        v |= v << 32;
    }
    if (v == 0 or v == std.math.maxInt(u64)) return null;
    var size: u7 = 64;
    while (size > 2) {
        const half: u6 = @intCast(size / 2);
        const mask = (@as(u64, 1) << half) - 1;
        if (v & mask != (v >> half) & mask) break;
        size = half;
    }
    const emask: u64 = if (size == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size)) - 1;
    const elem = v & emask;
    const ones: u7 = @popCount(elem);
    const run: u64 = (@as(u64, 1) << @intCast(ones)) - 1; // ones < size
    var r: u7 = 0;
    while (r < size) : (r += 1) {
        // ROR(run, r) within the element
        const rot = if (r == 0) run else ((run >> @intCast(r)) | (run << @intCast(size - r))) & emask;
        if (rot == elem) {
            const n: u13 = if (size == 64) 1 else 0;
            const imms: u13 = ((~(@as(u13, size) - 1) << 1) & 0x3f) | (ones - 1);
            return n << 12 | @as(u13, r) << 6 | imms;
        }
    }
    return null;
}

/// What `logImm`'s encoding stands for (the architecture's
/// DecodeBitMasks, the wmask), for its test.
fn decodeLogImm(e: u13, w: bool) u64 {
    const n = e >> 12;
    const immr: u6 = @intCast(e >> 6 & 0x3f);
    const imms: u6 = @intCast(e & 0x3f);
    const combined: u7 = @as(u7, @intCast(n)) << 6 | (~imms & 0x3f);
    const len: u3 = @intCast(6 - @clz(combined)); // highest set bit
    const size: u7 = @as(u7, 1) << len;
    const levels: u6 = @intCast(size - 1);
    const s = imms & levels;
    const r = immr & levels;
    const emask: u64 = if (size == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size)) - 1;
    const run: u64 = if (s == 63) std.math.maxInt(u64) else (@as(u64, 1) << (s + 1)) - 1;
    const elem = if (r == 0) run else ((run >> r) | (run << @intCast(size - r))) & emask;
    var out: u64 = 0;
    var i: u8 = 0;
    while (i < 64) : (i += size) out |= elem << @intCast(i);
    return if (w) out else out & 0xffff_ffff;
}

const Bases = struct {
    state: usize,
    state_len: usize,
    frame: usize,
    frame_len: usize,
    temps: []const @import("block.zig").Temp,

    /// Where an operand pointer is, as `[x20|x21 + disp]`.
    fn at(self: Bases, p: [*]u8, size: usize) ?M {
        const x = @intFromPtr(p);
        if (x >= self.state and x - self.state + size <= self.state_len) return .{ .base = rst, .disp = @intCast(x - self.state) };
        if (x >= self.frame and x - self.frame + size <= self.frame_len) return .{ .base = rfr, .disp = @intCast(x - self.frame) };
        return null;
    }

    /// An operand to read: a constant of the block, or where it is.
    fn src(self: Bases, p: [*]u8, size: usize) ?Src {
        const m = self.at(p, size) orelse return null;
        if (m.base == rfr and @rem(m.disp, 8) == 0) {
            const i: usize = @intCast(@divExact(m.disp, 8));
            if (i < self.temps.len and self.temps[i].kind == .constant) {
                const slot: *const u64 = @ptrCast(@alignCast(p));
                if (slot.* == self.temps[i].value) return .{ .i = slot.* };
            }
        }
        return .{ .m = m };
    }
};

const Src = union(enum) { m: M, i: u64 };

/// Copies of recently written operands in registers, as the x86-64
/// emitter's `Vals`: every write still goes to memory; a copy is dropped
/// where control merges and after a call (reloaded instead on a slow path
/// that merges back).
const Vals = struct {
    const pool = [_]Reg{ 9, 10, 11, 12, 13 };
    const Ent = struct { m: M, n: u8, used: u32 };
    ent: [pool.len]?Ent = @splat(null),
    tick: u32 = 0,

    /// A register holding at least `n` low bytes at `m`, if one does.
    fn get(v: *Vals, m: M, n: usize) ?Reg {
        for (&v.ent, 0..) |*e, i| if (e.*) |*x| {
            if (x.m.base == m.base and x.m.disp == m.disp and x.n >= n) {
                v.tick += 1;
                x.used = v.tick;
                return pool[i];
            }
        };
        return null;
    }

    fn kill(v: *Vals, m: M, n: usize) void {
        for (&v.ent) |*e| if (e.*) |x| {
            if (x.m.base == m.base and x.m.disp < m.disp + @as(i32, @intCast(n)) and m.disp < x.m.disp + x.n) e.* = null;
        };
    }

    fn put(v: *Vals, a: Asm, m: M, n: usize, src: Reg) Allocator.Error!void {
        v.kill(m, n);
        var at: usize = 0;
        for (v.ent, 0..) |e, i| {
            if (e == null) {
                at = i;
                break;
            }
            if (e.?.used < v.ent[at].?.used) at = i;
        }
        try a.mov(true, pool[at], src);
        v.tick += 1;
        v.ent[at] = .{ .m = m, .n = @intCast(n), .used = v.tick };
    }

    fn drop(v: *Vals) void {
        v.ent = @splat(null);
    }

    fn reload(v: *const Vals, a: Asm) Allocator.Error!void {
        for (v.ent, 0..) |e, i| if (e) |x| try a.load(x.n == 8, pool[i], x.m);
    }

    /// `reg = n bytes at m` (4 or 8), from a copy if there is one.
    fn ld(v: *Vals, a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        if (v.get(m, if (w) 8 else 4)) |r| return a.mov(w, reg, r);
        try a.load(w, reg, m);
    }

    /// `reg = s`.
    fn ldS(v: *Vals, a: Asm, w: bool, reg: Reg, s: Src) Allocator.Error!void {
        switch (s) {
            .m => |m| try v.ld(a, w, reg, m),
            .i => |x| try a.movImm(reg, if (w) x else x & 0xffff_ffff),
        }
    }

    /// `s` in a register: a copy, or loaded into `scratch`.
    fn inReg(v: *Vals, a: Asm, s: Src, n: usize, scratch: Reg) Allocator.Error!Reg {
        switch (s) {
            .m => |m| {
                if (v.get(m, n)) |r| return r;
                try a.load(n == 8, scratch, m);
            },
            .i => |x| try a.movImm(scratch, if (n == 8) x else x & 0xffff_ffff),
        }
        return scratch;
    }

    fn st(v: *Vals, a: Asm, w: bool, r: Reg, m: M) Allocator.Error!void {
        try a.store(w, r, m);
        try v.put(a, m, if (w) 8 else 4, r);
    }
};

const out_label = std.math.maxInt(u32);

/// The offset into a block's machine code a chained jump enters at: past
/// the pushes, the `Run`, the `Env` and the counts (ten instructions), at
/// the loads of the state and frame bases.
pub const chain_entry = 40;

comptime {
    // The prologue's loads take one instruction each (scaled offsets), so
    // `chain_entry` is the same for every block.
    for (.{ @offsetOf(fast.Run, "env"), @offsetOf(fast.Run, "left"), @offsetOf(interp.Env, "retired") }) |o| {
        if (o % 8 != 0 or o / 8 >= 4096) @compileError("ir.jit (aarch64): a prologue offset is not a scaled one");
    }
}

pub fn emit(c: *Cache, gpa: Allocator, code: *const fast.Code, block: *const Block, owner: usize, sites: *[2]u32) Allocator.Error!bool {
    var far = false;
    const a = Asm{ .c = c, .gpa = gpa, .far = &far };
    c.fixups.clearRetainingCapacity();
    c.labels.clearRetainingCapacity();
    try c.labels.resize(gpa, code.ops.len);
    const bases = Bases{
        .state = @intFromPtr(code.state),
        .state_len = code.state_len,
        .frame = @intFromPtr(code.frame.ptr),
        .frame_len = code.frame.len * 8,
        .temps = if (code.frame.len == block.temps.items.len) block.temps.items else &.{},
    };

    // Prologue.
    try a.ins(0xa9bc_7bfd); // stp x29, x30, [sp, #-64]!
    try a.ins(0x9100_03fd); // mov x29, sp
    try a.ins(0xa900_0000 | 2 << 15 | @as(u32, 20) << 10 | 31 << 5 | 19); // stp x19, x20, [sp, #16]
    try a.ins(0xa900_0000 | 4 << 15 | @as(u32, 22) << 10 | 31 << 5 | 21); // stp x21, x22, [sp, #32]
    try a.ins(0xa900_0000 | 6 << 15 | @as(u32, 24) << 10 | 31 << 5 | 23); // stp x23, x24, [sp, #48]
    try a.mov(true, rrun, x0);
    try a.ldrX(renv, .{ .base = rrun, .disp = @offsetOf(fast.Run, "env") });
    try reloadCounts(a);
    std.debug.assert(a.pos() == chain_entry);
    try a.movImm(rst, bases.state);
    try a.movImm(rfr, bases.frame);
    try entryStore(a, rrun, @offsetOf(fast.Run, "block"), @intFromPtr(block));
    try entryStore(a, rrun, @offsetOf(fast.Run, "code"), @intFromPtr(code));
    try entryStore(a, rrun, @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "pc"), block.pc);
    try a.strW(zr, .{ .base = rrun, .disp = @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "extra") });
    try a.strW(zr, .{ .base = rrun, .disp = @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "op") });
    try a.strB(zr, .{ .base = rrun, .disp = @offsetOf(fast.Run, "in_insn") });
    try entryStore(a, renv, @offsetOf(interp.Env, "chain_tb"), owner);
    var slot_count: [2]u8 = .{ 0, 0 };
    for (code.steps) |st| {
        if (!st.native) continue;
        const inst = &block.insts.items[st.inst];
        if (inst.op == .goto_tb) slot_count[@intCast(inst.imm & 1)] +|= 1;
    }

    c.targets.clearRetainingCapacity();
    try c.targets.appendNTimes(gpa, false, code.ops.len + 1);
    const is_target = c.targets.items;
    for (code.ops, code.steps) |o, st| {
        if (st.flow == .jump or st.flow == .branch) is_target[o.x] = true;
    }
    var k = Insn{ .lazy = jit.lazyInsns(code, block) };
    var v = Vals{};
    for (code.ops, code.steps, 0..) |*o, st, i| {
        c.labels.items[i] = a.pos();
        if (is_target[i]) {
            v.drop();
            k.merge();
        }
        if (st.flow == .jump) {
            try a.toOp(b_, o.x);
            v.drop();
            continue;
        }
        if (st.native) {
            const inst = &block.insts.items[st.inst];
            if (inst.op == .insn_start) {
                try insnStart(a, o, st, &v, &k);
                continue;
            }
            if (try inline1(a, bases, o, inst, &v)) continue;
            if ((inst.op == .guest_ld or inst.op == .guest_st) and try guest(a, bases, o, st, block, inst, &v, &k)) continue;
            if (inst.op == .goto_tb or inst.op == .lookup_and_goto_ptr) {
                const n: u32 = if (inst.op == .goto_tb) @intCast(inst.imm & 1) else 2;
                const site: ?*u32 = if (n < 2 and slot_count[n] == 1) &sites[n] else null;
                try gotoTb(a, n, o.imm, &k, site);
                v.drop();
                continue;
            }
            if (inst.op == .exit_tb) {
                try retireLast(a, &k);
                try setExit(a, &jit.exitTb, o.imm);
                v.drop();
                continue;
            }
        }
        try k.settle(a, st.flow != .exit);
        try callStep(a, o, st);
        v.drop();
    }
    const out: u32 = a.pos();
    // The counts held in registers go back to the `Env` and the budget.
    try a.strX(rret, .{ .base = renv, .disp = @offsetOf(interp.Env, "retired") });
    try a.ldrX(x0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "left") });
    try a.strX(rleft, .{ .base = x0, .disp = 0 });
    try a.ins(0xa940_0000 | 6 << 15 | @as(u32, 24) << 10 | 31 << 5 | 23); // ldp x23, x24, [sp, #48]
    try a.ins(0xa940_0000 | 4 << 15 | @as(u32, 22) << 10 | 31 << 5 | 21); // ldp x21, x22, [sp, #32]
    try a.ins(0xa940_0000 | 2 << 15 | @as(u32, 20) << 10 | 31 << 5 | 19); // ldp x19, x20, [sp, #16]
    try a.ins(0xa8c4_7bfd); // ldp x29, x30, [sp], #64
    try a.ins(0xd65f_03c0); // ret
    for (c.fixups.items) |f| {
        const target = if (f.op == out_label) out else c.labels.items[f.op];
        a.aim(f.at, target);
    }
    return !far;
}

/// `mov x0, v; str x0, [base + disp]`.
fn entryStore(a: Asm, base: Reg, disp: usize, v: u64) Allocator.Error!void {
    try a.movImm(x0, v);
    try a.strX(x0, .{ .base = base, .disp = @intCast(disp) });
}

/// A direct exit's patchable jump (PLAN.md M31 SP-5), as on x86-64 but
/// driven by data: the site's literal pool (at `Code.sites[n]`, 8-aligned)
/// holds the gate word -- 0 unpatched (straight on to the call of the
/// engine's `chain`), 1 patched with the test of the engine's epochs, 2
/// patched without -- the target's entry, the epochs' mask and what they
/// were, and the target's size. `Cache.link` writes the data, then the
/// gate; `unlink` the gate alone. So no instruction is rewritten:
///
///     ldr w0, GATE; cbz w0, slow; tbnz w0, #1, body
///   epochs:
///     ldr x0, [x22 + chain_epochs]; ldr x1, MASK; and x0, x0, x1
///     ldr x1, SEEN; cmp x0, x1; b.ne slow
///   body:
///     ldr x1, I; add x0, x23, x1; ldr x2, [x22 + chain_until]
///     cmp x0, x2; b.hi slow; cmp x24, x1; b.lo slow
///     ldr x2, [x22 + chain_off]; add x0, x23, x2
///     ldr x1, [x22 + chain_clock]; str x0, [x1]
///     ldr x1, [x22 + chain_note]; str x0, [x1]
///     ldr x1, [x22 + chained]; add x1, x1, #1; str x1, [x22 + chained]
///     ldr x16, TARGET; br x16
///     (nop)
///   pool: GATE (u32, u32 0), TARGET, MASK, SEEN, I (u64 each)
///   slow:
pub const site_gate = 0;
pub const site_target = 8;
pub const site_mask = 16;
pub const site_seen = 24;
pub const site_insns = 32;
const site_pool_len = 40;

fn patchSite(a: Asm, site: *u32) Allocator.Error!void {
    const lit_gate = try a.fwd(0x1800_0000 | @as(u32, x0)); // ldr w0, GATE
    const slow0 = try a.fwd(cbz(false, x0));
    const to_body = try a.fwd(0x3700_0000 | 1 << 19 | @as(u32, x0)); // tbnz w0, #1, body
    try a.ldrX(x0, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_epochs") });
    const lit_mask = try a.fwd(0x5800_0000 | @as(u32, x1)); // ldr x1, MASK
    try a.rrr(true, 0x0a00_0000, x0, x0, x1); // and x0, x0, x1
    const lit_seen = try a.fwd(0x5800_0000 | @as(u32, x1)); // ldr x1, SEEN
    try a.rrr(true, 0x6b00_0000, zr, x0, x1); // cmp x0, x1
    const slow1 = try a.fwd(bcond(ne));
    a.land(to_body);
    const lit_insns = try a.fwd(0x5800_0000 | @as(u32, x1)); // ldr x1, I
    try a.rrr(true, 0x0b00_0000, x0, rret, x1); // add x0, x23, x1
    try a.ldrX(x2, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_until") });
    try a.rrr(true, 0x6b00_0000, zr, x0, x2); // cmp x0, x2
    const slow2 = try a.fwd(bcond(hi));
    try a.rrr(true, 0x6b00_0000, zr, rleft, x1); // cmp x24, x1
    const slow3 = try a.fwd(bcond(lo));
    try a.ldrX(x2, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_off") });
    try a.rrr(true, 0x0b00_0000, x0, rret, x2); // add x0, x23, x2
    try a.ldrX(x1, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_clock") });
    try a.strX(x0, .{ .base = x1, .disp = 0 });
    try a.ldrX(x1, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_note") });
    try a.strX(x0, .{ .base = x1, .disp = 0 });
    try a.ldrX(x1, .{ .base = renv, .disp = @offsetOf(interp.Env, "chained") });
    try a.addImm(true, 0x1100_0000, x1, x1, 1);
    try a.strX(x1, .{ .base = renv, .disp = @offsetOf(interp.Env, "chained") });
    const lit_target = try a.fwd(0x5800_0000 | @as(u32, ip0)); // ldr x16, TARGET
    try a.ins(0xd61f_0000 | @as(u32, ip0) << 5); // br x16
    if (a.pos() % 8 != 0) try a.ins(nop);
    const pool = a.pos();
    site.* = pool;
    try a.int(u32, 0); // the gate: unpatched
    try a.int(u32, 0);
    try a.int(u64, 0); // target
    try a.int(u64, 0); // mask
    try a.int(u64, 0); // seen
    try a.int(u64, 1); // I
    std.debug.assert(a.pos() - pool == site_pool_len);
    a.aim(lit_gate, pool + site_gate);
    a.aim(lit_mask, pool + site_mask);
    a.aim(lit_seen, pool + site_seen);
    a.aim(lit_insns, pool + site_insns);
    a.aim(lit_target, pool + site_target);
    for ([_]u32{ slow0, slow1, slow2, slow3 }) |x| a.land(x);
}

/// Patch the site at `w` (its pool, in the writable view) into `to`.
pub fn link(w: [*]u8, to: usize, insns: u64, mask: u64, seen: u64) void {
    const i: u64 = @min(@max(insns, 1), std.math.maxInt(i32));
    std.mem.writeInt(u64, w[site_insns..][0..8], i, .little);
    std.mem.writeInt(u64, w[site_mask..][0..8], mask, .little);
    std.mem.writeInt(u64, w[site_seen..][0..8], seen, .little);
    std.mem.writeInt(u64, w[site_target..][0..8], to + chain_entry, .little);
    // The gate last.
    std.mem.writeInt(u32, w[site_gate..][0..4], if (mask != 0) 1 else 2, .little);
}

pub fn unlink(w: [*]u8) void {
    std.mem.writeInt(u32, w[site_gate..][0..4], 0, .little);
}

fn dropDeadline(a: Asm) Allocator.Error!void {
    try a.strX(zr, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain_until") });
}

/// x23 = the `Env`'s retired count, x24 = the budget left. Leaves x0 alone.
fn reloadCounts(a: Asm) Allocator.Error!void {
    try a.ldrX(rret, .{ .base = renv, .disp = @offsetOf(interp.Env, "retired") });
    try a.ldrX(ip0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "left") });
    try a.ldrX(rleft, .{ .base = ip0, .disp = 0 });
}

fn flushCounts(a: Asm) Allocator.Error!void {
    try a.strX(rret, .{ .base = renv, .disp = @offsetOf(interp.Env, "retired") });
    try a.ldrX(ip0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "left") });
    try a.strX(rleft, .{ .base = ip0, .disp = 0 });
}

/// `Run.cur` and `Run.in_insn` kept lazily, as the x86-64 emitter's
/// `Insn` (see there).
const Insn = struct {
    lazy: bool,
    cur: ?*const fast.Op = null,
    cur_stored: bool = true,
    in_stored: bool = false,

    fn merge(k: *Insn) void {
        if (!k.lazy) return;
        k.cur_stored = k.cur == null;
        k.in_stored = false;
    }

    fn store(k: *Insn, a: Asm, with_cur: bool, keep: bool) Allocator.Error!void {
        const o = k.cur orelse return;
        if (with_cur and !k.cur_stored) {
            try storeCur(a, o);
            if (keep) k.cur_stored = true;
        }
        if (!k.in_stored) {
            try storeInInsn(a);
            if (keep) k.in_stored = true;
        }
    }

    fn settle(k: *Insn, a: Asm, with_cur: bool) Allocator.Error!void {
        try k.store(a, with_cur, true);
    }
};

fn storeInInsn(a: Asm) Allocator.Error!void {
    try a.ins(0x5280_0020); // movz w0, #1
    try a.strB(x0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "in_insn") });
}

fn storeCur(a: Asm, o: *const fast.Op) Allocator.Error!void {
    const cur = @offsetOf(fast.Run, "cur");
    try a.movImm(x0, o.imm);
    try a.strX(x0, .{ .base = rrun, .disp = cur + @offsetOf(interp.Loc, "pc") });
    try a.movImm(x0, o.extra);
    try a.strW(x0, .{ .base = rrun, .disp = cur + @offsetOf(interp.Loc, "extra") });
    try a.movImm(x0, o.x);
    try a.strW(x0, .{ .base = rrun, .disp = cur + @offsetOf(interp.Loc, "op") });
}

/// `goto_tb n` (or `lookup_and_goto_ptr`, n = 2), as on x86-64.
fn gotoTb(a: Asm, n: u32, imm: u64, k: *Insn, site: ?*u32) Allocator.Error!void {
    try retireLast(a, k);
    if (site) |s| try patchSite(a, s);
    // (In x3: `flushCounts` takes x16.)
    try a.ldrX(x3, .{ .base = renv, .disp = @offsetOf(interp.Env, "chain") });
    const no_chain = try a.fwd(cbz(true, x3));
    try flushCounts(a);
    try a.mov(true, x0, rrun);
    try a.ins(0x5280_0000 | n << 5 | @as(u32, x1)); // movz w1, #n
    try a.blr(x3);
    const no_link = try a.fwd(cbz(true, x0));
    try a.ins(0xd61f_0000 | @as(u32, x0) << 5); // br x0
    a.land(no_chain);
    a.land(no_link);
    if (n == 2) try setExit(a, &jit.exitLookup, 0) else try setExit(a, &jit.exitGoto, imm);
}

/// The instruction running retires, if one is (`in_insn`).
fn retireLast(a: Asm, k: *const Insn) Allocator.Error!void {
    if (k.lazy) {
        if (k.cur != null) try a.addImm(true, 0x1100_0000, rret, rret, 1);
    } else {
        try a.ldrB(x0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "in_insn") });
        try a.rrr(true, 0x0b00_0000, rret, rret, x0);
    }
}

fn setExit(a: Asm, f: *const fn (*fast.Run, u64) callconv(.c) void, imm: u64) Allocator.Error!void {
    try a.mov(true, x0, rrun);
    try a.movImm(x1, imm);
    try a.movImm(ip0, @intFromPtr(f));
    try a.blr(ip0);
    try a.toOp(b_, out_label);
}

fn callStep(a: Asm, o: *const fast.Op, st: fast.Stepper) Allocator.Error!void {
    try flushCounts(a);
    try a.movImm(x0, @intFromPtr(o));
    try a.mov(true, x1, rrun);
    try a.movImm(ip0, @intFromPtr(st.s));
    try a.blr(ip0);
    try reloadCounts(a);
    try dropDeadline(a);
    switch (st.flow) {
        .next => {},
        .may_stop => try a.toOp(cbnz(false, x0), out_label),
        .branch => try a.toOp(cbnz(false, x0), o.x),
        .exit => try a.toOp(b_, out_label),
        .jump => unreachable,
    }
}

/// `cmp x24, #n` (or through x16), for a count up to 2^32.
fn cmpLeft(a: Asm, n: u64) Allocator.Error!void {
    if (n < 4096) return a.addImm(true, 0x7100_0000, zr, rleft, @intCast(n));
    try a.movImm(ip0, n);
    try a.rrr(true, 0x6b00_0000, zr, rleft, ip0);
}

/// `d = n + v` (64 bits), `v` any.
fn addConst(a: Asm, d: Reg, n: Reg, v: u64) Allocator.Error!void {
    if (v < 4096) return a.addImm(true, 0x1100_0000, d, n, @intCast(v));
    try a.movImm(ip0, v);
    try a.rrr(true, 0x0b00_0000, d, n, ip0);
}

fn insnStart(a: Asm, o: *const fast.Op, st: fast.Stepper, v: *Vals, k: *Insn) Allocator.Error!void {
    const first = k.cur == null;
    try a.ldrX(x0, .{ .base = rrun, .disp = @offsetOf(fast.Run, "slow") });
    try a.ldrB(x0, .{ .base = x0, .disp = 0 });
    const slow1 = try a.fwd(cbnz(false, x0));
    const need: u64 = 1 + @as(u64, o.y);
    try cmpLeft(a, need);
    const slow2 = try a.fwd(bcond(lo));
    if (need < 4096) {
        try a.addImm(true, 0x5100_0000, rleft, rleft, @intCast(need));
    } else {
        try a.rrr(true, 0x4b00_0000, rleft, rleft, ip0); // x16 holds it (cmpLeft)
    }
    if (k.lazy) {
        const n: u64 = @as(u64, @intFromBool(!first)) + o.y;
        if (n != 0) try addConst(a, rret, rret, n);
    } else {
        const in_insn = M{ .base = rrun, .disp = @offsetOf(fast.Run, "in_insn") };
        try a.ldrB(x0, in_insn);
        try a.rrr(true, 0x0b00_0000, rret, rret, x0);
        if (o.y != 0) try addConst(a, rret, rret, o.y);
        try storeCur(a, o);
        try storeInInsn(a);
    }
    const done = try a.fwd(b_);
    a.land(slow1);
    a.land(slow2);
    try k.store(a, true, false);
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
    k.cur = o;
    if (k.lazy) {
        k.cur_stored = false;
        k.in_stored = k.in_stored and !first;
    } else {
        k.cur_stored = true;
        k.in_stored = true;
    }
}

/// `cmp reg, y`: a 12-bit immediate, else `y` in a register.
fn cmpWith(a: Asm, v: *Vals, w: bool, reg: Reg, y: Src, scratch: Reg) Allocator.Error!void {
    if (y == .i) {
        const yv = if (w) y.i else y.i & 0xffff_ffff;
        if (yv < 4096) return a.addImm(w, 0x7100_0000, zr, reg, @intCast(yv));
    }
    const r = try v.inReg(a, y, if (w) 8 else 4, scratch);
    try a.rrr(w, 0x6b00_0000, zr, reg, r);
}

fn inline1(a: Asm, bs: Bases, o: *const fast.Op, inst: *const op.Inst, v: *Vals) Allocator.Error!bool {
    const w = inst.ty == .i64;
    const n: usize = if (w) 8 else 4;
    const bits: u7 = if (w) 64 else 32;
    const all: u64 = if (w) std.math.maxInt(u64) else std.math.maxInt(u32);
    switch (inst.op) {
        .ext32s, .ext32u, .bswap64 => {
            const d = bs.at(o.d, 8) orelse return false;
            const s = bs.src(o.a, 8) orelse return false;
            try v.ldS(a, true, x0, s);
            switch (inst.op) {
                .ext32s => try a.bfm(true, 0x1300_0000, x0, x0, 0, 31), // sxtw
                .ext32u => try a.mov(false, x0, x0),
                .bswap64 => try a.ins(0xdac0_0c00), // rev x0, x0
                else => unreachable,
            }
            try v.st(a, true, x0, d);
        },
        .mov, .neg, .bit_not, .ext8s, .ext8u, .ext16s, .ext16u, .bswap32 => {
            const d = bs.at(o.d, n) orelse return false;
            const s = bs.src(o.a, n) orelse return false;
            try v.ldS(a, w, x0, s);
            switch (inst.op) {
                .mov => {},
                .neg => try a.rrr(w, 0x4b00_0000, x0, zr, x0),
                .bit_not => try a.rrr(w, 0x2a20_0000, x0, zr, x0), // orn
                .ext8s => try a.bfm(w, 0x1300_0000, x0, x0, 0, 7),
                .ext8u => try a.bfm(false, 0x5300_0000, x0, x0, 0, 7),
                .ext16s => try a.bfm(w, 0x1300_0000, x0, x0, 0, 15),
                .ext16u => try a.bfm(false, 0x5300_0000, x0, x0, 0, 15),
                .bswap32 => try a.ins(0x5ac0_0800), // rev w0, w0
                else => unreachable,
            }
            try v.st(a, w, x0, d);
        },
        .add, .sub, .mul, .bit_and, .bit_or, .bit_xor, .bit_andc, .bit_orc => {
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, x0, x);
            const done = if (ys == .i) imm: {
                const yv = ys.i & all;
                const neg = (0 -% yv) & all;
                break :imm switch (inst.op) {
                    .add, .sub => blk: {
                        const add = inst.op == .add;
                        if (yv < 4096) {
                            try a.addImm(w, if (add) 0x1100_0000 else 0x5100_0000, x0, x0, @intCast(yv));
                            break :blk true;
                        }
                        if (neg < 4096) {
                            try a.addImm(w, if (add) 0x5100_0000 else 0x1100_0000, x0, x0, @intCast(neg));
                            break :blk true;
                        }
                        break :blk false;
                    },
                    .bit_and => try a.logical(w, 0x1200_0000, x0, x0, yv),
                    .bit_or => try a.logical(w, 0x3200_0000, x0, x0, yv),
                    .bit_xor => try a.logical(w, 0x5200_0000, x0, x0, yv),
                    else => false,
                };
            } else false;
            if (!done) {
                const y = try v.inReg(a, ys, n, x1);
                const enc: u32 = switch (inst.op) {
                    .add => 0x0b00_0000,
                    .sub => 0x4b00_0000,
                    .mul => 0x1b00_7c00, // madd, ra = zr
                    .bit_and => 0x0a00_0000,
                    .bit_or => 0x2a00_0000,
                    .bit_xor => 0x4a00_0000,
                    .bit_andc => 0x0a20_0000, // bic
                    .bit_orc => 0x2a20_0000, // orn
                    else => unreachable,
                };
                try a.rrr(w, enc, x0, x0, y);
            }
            try v.st(a, w, x0, d);
        },
        .shl, .shr, .sar, .rotl, .rotr => {
            // The count `b % bits`, as the compact form computes it (and
            // the variable shifts take it).
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const y = bs.src(o.b, 4) orelse return false;
            try v.ldS(a, w, x0, x);
            switch (y) {
                .i => |c0| {
                    const c: u6 = @intCast(c0 % bits);
                    const top: u6 = @intCast(bits - 1);
                    switch (inst.op) {
                        .shl => try a.bfm(w, 0x5300_0000, x0, x0, @intCast((bits - c) % bits), top - c),
                        .shr => try a.bfm(w, 0x5300_0000, x0, x0, c, top),
                        .sar => try a.bfm(w, 0x1300_0000, x0, x0, c, top),
                        .rotr, .rotl => {
                            const r: u6 = if (inst.op == .rotr) c else @intCast((bits - c) % bits);
                            // extr x0, x0, x0, #r (ror)
                            const wide: u32 = if (w) sf | 1 << 22 else 0;
                            try a.ins(wide | 0x1380_0000 | @as(u32, x0) << 16 | @as(u32, r) << 10 | @as(u32, x0) << 5 | x0);
                        },
                        else => unreachable,
                    }
                },
                .m => |m| {
                    try v.ld(a, false, x1, m);
                    const enc: u32 = switch (inst.op) {
                        .shl => 0x1ac0_2000,
                        .shr => 0x1ac0_2400,
                        .sar => 0x1ac0_2800,
                        .rotr, .rotl => 0x1ac0_2c00,
                        else => unreachable,
                    };
                    // rotl by c is ror by -c (mod the width, which rorv takes)
                    if (inst.op == .rotl) try a.rrr(false, 0x4b00_0000, x1, zr, x1);
                    try a.rrr(w, enc, x0, x0, x1);
                },
            }
            try v.st(a, w, x0, d);
        },
        .setcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, x1, x);
            try cmpWith(a, v, w, x1, ys, x2);
            // cset w0, cond (csinc w0, wzr, wzr, !cond)
            try a.ins(0x1a9f_07e0 | @as(u32, cc(inst.cond) ^ 1) << 12 | @as(u32, x0));
            try v.st(a, w, x0, d);
        },
        .movcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            const t = bs.src(o.c, n) orelse return false;
            const f = bs.src(o.e, n) orelse return false;
            try v.ldS(a, w, x0, f);
            try v.ldS(a, w, x1, t);
            try v.ldS(a, w, x2, x);
            try cmpWith(a, v, w, x2, ys, x3);
            // csel x0, x1, x0, cond
            try a.ins((if (w) sf else 0) | 0x1a80_0000 | @as(u32, x0) << 16 | @as(u32, cc(inst.cond)) << 12 | @as(u32, x1) << 5 | x0);
            try v.st(a, w, x0, d);
        },
        .brcond => {
            if (inst.cond == .never) return true;
            if (inst.cond == .always) {
                try a.toOp(b_, o.x);
                v.drop();
                return true;
            }
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, x0, x);
            try cmpWith(a, v, w, x0, ys, x1);
            try a.toOp(bcond(cc(inst.cond)), o.x);
        },
        .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => {
            const src_n: usize = if (inst.op == .extu_i32_i64 or inst.op == .ext_i32_i64) 4 else 8;
            const dst_n: usize = 12 - src_n;
            const d = bs.at(o.d, dst_n) orelse return false;
            const s = bs.src(o.a, src_n) orelse return false;
            switch (s) {
                .i => |c| try a.movImm(x0, switch (inst.op) {
                    .extu_i32_i64, .extrl_i64_i32 => c & 0xffff_ffff,
                    .ext_i32_i64 => @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(c)))))),
                    .extrh_i64_i32 => c >> 32,
                    else => unreachable,
                }),
                .m => |m| switch (inst.op) {
                    .extu_i32_i64, .extrl_i64_i32 => try v.ld(a, false, x0, m),
                    .ext_i32_i64 => {
                        try v.ld(a, false, x0, m);
                        try a.bfm(true, 0x1300_0000, x0, x0, 0, 31); // sxtw
                    },
                    .extrh_i64_i32 => {
                        var hi_ = m;
                        hi_.disp += 4;
                        try a.ldrW(x0, hi_);
                    },
                    else => unreachable,
                },
            }
            try v.st(a, dst_n == 8, x0, d);
        },
        .extract, .sextract, .deposit => {
            const p: u8 = inst.field.pos;
            const len: u8 = inst.field.len;
            // A field inside the word: ubfx, sbfx, bfi. Else the step.
            if (len == 0 or @as(u16, p) + len > bits) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const y = if (inst.op == .deposit) (bs.src(o.b, n) orelse return false) else undefined;
            try v.ldS(a, w, x0, x);
            const hi_: u6 = @intCast(p + len - 1);
            switch (inst.op) {
                .extract => try a.bfm(w, 0x5300_0000, x0, x0, @intCast(p), hi_),
                .sextract => try a.bfm(w, 0x1300_0000, x0, x0, @intCast(p), hi_),
                .deposit => {
                    try v.ldS(a, w, x2, y);
                    try a.bfm(w, 0x3300_0000, x0, x2, @intCast((bits - p) % bits), @intCast(len - 1));
                },
                else => unreachable,
            }
            try v.st(a, w, x0, d);
        },
        .ld => {
            const size = inst.mem.size.bytes();
            if (inst.mem.size == .o) return false;
            const d = bs.at(o.d, n) orelse return false;
            const s = bs.at(o.a, size) orelse return false;
            try a.loadExt(inst.mem.size, inst.mem.signed, w, x0, s);
            try v.st(a, w, x0, d);
        },
        .st => {
            if (inst.mem.size == .o) return false;
            const size = inst.mem.size.bytes();
            const x = bs.src(o.b, n) orelse return false;
            const t = bs.at(o.a, size) orelse return false;
            try v.ldS(a, w, x0, x);
            try a.storeN(inst.mem.size, x0, t);
            v.kill(t, size);
        },
        else => return false,
    }
    return true;
}

/// A guest load or store with the TLB's fast path inline, as the x86-64
/// emitter's `guest` (see there).
fn guest(a: Asm, bs: Bases, o: *const fast.Op, st: fast.Stepper, block: *const Block, inst: *const op.Inst, v: *Vals, k: *Insn) Allocator.Error!bool {
    const m = inst.mem;
    if (m.unpriv or m.size == .o or m.align_to > m.size.bytes()) return false;
    const be = m.endian == .big;
    const w = inst.ty == .i64;
    const n: usize = if (w) 8 else 4;
    const size = m.size.bytes();
    if (size > n) return false;
    const aw = block.temps.items[inst.args[0].index()].ty == .i64;
    const addr = bs.src(o.a, if (aw) 8 else 4) orelse return false;
    const store = inst.op == .guest_st;
    const val_src: Src = if (store) (bs.src(o.b, n) orelse return false) else .{ .m = bs.at(o.d, n) orelse return false };
    const val: M = switch (val_src) {
        .m => |at| at,
        .i => undefined,
    };

    const E = interp.Tlb.Entry;
    const ents: i32 = @offsetOf(interp.Tlb, "entries");
    // x2 = env.tlb; null: the step.
    try a.ldrX(x2, .{ .base = renv, .disp = @offsetOf(interp.Env, "tlb") });
    const slow1 = try a.fwd(cbz(true, x2));
    // x0 = the address; misaligned: the step.
    try v.ldS(a, aw, x0, addr);
    var slow2: ?u32 = null;
    if (size > 1) {
        _ = try a.logical(true, 0x7200_0000, zr, x0, size - 1); // tst x0, #size-1
        slow2 = try a.fwd(bcond(ne));
    }
    // x1 = page; x3 = &entries[(page ^ page >> bits) % size]
    try a.bfm(true, 0x5300_0000, x1, x0, interp.Tlb.page_shift, 63); // lsr x1, x0, #page_shift
    try a.ins(0xca40_0000 | @as(u32, x1) << 16 | @as(u32, interp.Tlb.bits) << 10 | @as(u32, x1) << 5 | x3); // eor x3, x1, x1, lsr #bits
    _ = try a.logical(true, 0x1200_0000, x3, x3, interp.Tlb.size - 1);
    try a.movImm(ip0, @sizeOf(E));
    try a.ins(0x9b00_0000 | @as(u32, ip0) << 16 | @as(u32, x2) << 10 | @as(u32, x3) << 5 | x3); // madd x3, x3, x16, x2
    // The tag, then the permission (and for a store, not its first).
    try a.ldrX(ip0, .{ .base = x3, .disp = ents + @offsetOf(E, "tag") });
    try a.rrr(true, 0x6b00_0000, zr, x1, ip0); // cmp x1, x16
    const slow3 = try a.fwd(bcond(ne));
    try a.ldrB(ip0, .{ .base = x3, .disp = ents + @as(i32, if (store) @offsetOf(E, "write") else @offsetOf(E, "read")) });
    const slow4 = try a.fwd(cbz(false, ip0));
    var slow5: ?u32 = null;
    if (store) {
        try a.ldrB(ip0, .{ .base = x3, .disp = ents + @offsetOf(E, "first_write") });
        slow5 = try a.fwd(cbnz(false, ip0));
    }
    // x0 = host + (addr & page mask)
    _ = try a.logical(true, 0x1200_0000, x0, x0, interp.Tlb.page_size - 1);
    try a.ldrX(ip0, .{ .base = x3, .disp = ents + @offsetOf(E, "host") });
    try a.rrr(true, 0x0b00_0000, x0, x0, ip0);
    const at = M{ .base = x0, .disp = 0 };
    if (store) {
        try v.ldS(a, w, x1, val_src);
        if (be) switch (m.size) {
            .b, .o => {},
            .w => try a.ins(0x5ac0_0400 | @as(u32, x1) << 5 | x1), // rev16 w1, w1
            .l => try a.ins(0x5ac0_0800 | @as(u32, x1) << 5 | x1), // rev w1, w1
            .q => try a.ins(0xdac0_0c00 | @as(u32, x1) << 5 | x1), // rev x1, x1
        };
        try a.storeN(m.size, x1, at);
    } else if (be and m.size != .b) {
        // Load the bytes as they are, swap them, then extend.
        const sg = m.signed;
        switch (m.size) {
            .w => {
                try a.loadExt(.w, false, false, x0, at); // ldrh w0
                try a.ins(0x5ac0_0400); // rev16 w0, w0
                if (sg) try a.bfm(w, 0x1300_0000, x0, x0, 0, 15) else try a.bfm(false, 0x5300_0000, x0, x0, 0, 15);
            },
            .l => {
                try a.ldrW(x0, at);
                try a.ins(0x5ac0_0800); // rev w0, w0
                if (w and sg) try a.bfm(true, 0x1300_0000, x0, x0, 0, 31);
            },
            .q => {
                try a.ldrX(x0, at);
                try a.ins(0xdac0_0c00); // rev x0, x0
            },
            .b, .o => unreachable,
        }
        try a.store(w, x0, val);
    } else {
        try a.loadExt(m.size, m.signed, w, x0, at);
        try a.store(w, x0, val);
    }
    const done = try a.fwd(b_);
    a.land(slow1);
    if (slow2) |x| a.land(x);
    a.land(slow3);
    a.land(slow4);
    if (slow5) |x| a.land(x);
    try k.store(a, true, false);
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
    if (!store) v.kill(val, n);
    return true;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "aarch64 logical immediates: every one encoded stands for its value, and none is missed" {
    var prng = std.Random.DefaultPrng.init(0xa64);
    const rnd = prng.random();
    // Every element size, run length and rotation: encodable.
    var count: usize = 0;
    var size: u8 = 2;
    while (size <= 64) : (size *= 2) {
        var ones: u8 = 1;
        while (ones < size) : (ones += 1) {
            var r: u8 = 0;
            while (r < size) : (r += 1) {
                const emask: u64 = if (size == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size)) - 1;
                const run: u64 = (@as(u64, 1) << @intCast(ones)) - 1;
                const elem = if (r == 0) run else ((run >> @intCast(r)) | (run << @intCast(size - r))) & emask;
                var v: u64 = 0;
                var i: u8 = 0;
                while (i < 64) : (i += size) v |= elem << @intCast(i);
                const e = logImm(v, true) orelse return error.TestUnexpectedResult;
                try testing.expectEqual(v, decodeLogImm(e, true));
                if (size <= 32) {
                    const e32 = logImm(v, false) orelse return error.TestUnexpectedResult;
                    try testing.expect(e32 >> 12 == 0);
                    try testing.expectEqual(v & 0xffff_ffff, decodeLogImm(e32, false));
                }
                count += 1;
            }
        }
    }
    try testing.expectEqual(@as(usize, 5334), count);
    // Random values: an encoding, when there is one, stands for the value.
    for (0..20000) |_| {
        const v = rnd.int(u64);
        if (logImm(v, true)) |e| try testing.expectEqual(v, decodeLogImm(e, true));
    }
    try testing.expect(logImm(0, true) == null);
    try testing.expect(logImm(std.math.maxInt(u64), true) == null);
    try testing.expect(logImm(0xffff_ffff, false) == null);
    try testing.expect(logImm(0x1234_5678, true) == null);
}

test "aarch64 branches are re-aimed in range and refused out of it" {
    var buf: [16]u8 = undefined;
    std.mem.writeInt(u32, buf[0..4], b_, .little);
    try testing.expect(patch(&buf, 0, 12));
    try testing.expectEqual(@as(u32, b_ | 3), std.mem.readInt(u32, buf[0..4], .little));
    std.mem.writeInt(u32, buf[4..8], bcond(ne), .little);
    try testing.expect(patch(&buf, 4, 0));
    try testing.expectEqual(@as(u32, bcond(ne) | 0x7ffff << 5), std.mem.readInt(u32, buf[4..8], .little));
    std.mem.writeInt(u32, buf[8..12], 0x3700_0000 | 1 << 19, .little);
    try testing.expect(patch(&buf, 8, 16));
    try testing.expectEqual(@as(u32, 0x3700_0000 | 1 << 19 | 2 << 5), std.mem.readInt(u32, buf[8..12], .little));
    std.mem.writeInt(u32, buf[12..16], cbz(true, 0), .little);
    try testing.expect(!patch(&buf, 12, 12 + (1 << 20)));
}

/// Emits machine code for a block (on any host: it is only bytes), then
/// runs the block threaded -- so every host checks the emitter accepts
/// what the compact form makes, and an aarch64 host (`jit.zig`'s tests)
/// runs it.
const EmitRunner = struct {
    cache: *Cache,
    emitted: *usize,
    pub fn run(self: EmitRunner, code: *fast.Code, b: *const Block, env: *interp.Env) interp.Error!interp.Exit {
        self.cache.buf.clearRetainingCapacity();
        var sites: [2]u32 = .{ fast.no_site, fast.no_site };
        const ok = emit(self.cache, testing.allocator, code, b, 0, &sites) catch @panic("jit (aarch64): emit failed");
        if (!ok) @panic("jit (aarch64): a branch out of range");
        if (self.cache.buf.items.len % 4 != 0) @panic("jit (aarch64): code not in words");
        for (sites) |s| if (s != fast.no_site and s % 8 != 0) @panic("jit (aarch64): a site's pool not 8-aligned");
        self.emitted.* += 1;
        return fast.run(code, b, env);
    }
};

test "the aarch64 emitter takes every block the compact form makes" {
    var cache: Cache = .{ .mem = undefined, .rw = undefined, .fd = -1 };
    defer {
        cache.buf.deinit(testing.allocator);
        cache.fixups.deinit(testing.allocator);
        cache.labels.deinit(testing.allocator);
        cache.targets.deinit(testing.allocator);
    }
    var n: usize = 0;
    try fast.checkAgainst(testing.allocator, 400, 0x5ee4, EmitRunner{ .cache = &cache, .emitted = &n });
    try testing.expect(n > 0);
}
