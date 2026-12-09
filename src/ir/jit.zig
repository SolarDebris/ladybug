//! Machine code for the compact form (M12.P S4): an x86-64 emitter, an
//! AArch64 one (`jit_a64.zig`, PLAN.md M32 SP-6), and the code cache they
//! write into.
//!
//! What it compiles is `ir.fast.Code` -- an optimised block in the compact
//! form, which the engine runs only where nothing needs every instruction
//! boundary exact -- and what it produces does exactly what the threaded
//! form does, op for op: the same `Run`, the same exits at the same `Loc`s.
//! So the engine's epilogues, its clock and `resume_at` see nothing new.
//!
//! Step 1 of the design in PLAN.md: every op is a call to its own step
//! (`fast.Step`, the body each threaded handler is made of), and the code
//! between them is control: a step that can stop is followed by a test
//! that leaves, a branch by a jump to its target's code, `br` by a jump
//! alone. Correct by construction; what it removes is the threaded form's
//! indirect tail call per op. Later steps put the common ops inline.
//!
//! On Linux the cache is one memory file (memfd) mapped twice: read-execute
//! where the code runs, read-write where it is written -- a block as it is
//! compiled, a direct jump as it is patched to its target or back
//! (PLAN.md M31 SP-5). No mapping is writable and executable at once, and
//! neither a compile nor a patch needs an mprotect. On macOS (arm64), which
//! allows no such double mapping, it is one MAP_JIT mapping that the
//! writing thread switches between writable and executable
//! (`pthread_jit_write_protect_np`) around each write. On AArch64 a compile
//! then makes the instruction cache see the new code; a patch writes only
//! data (`jit_a64.zig`). When the cache is full it is
//! reset whole -- its generation moves on, so every block's machine code
//! is stale at once and the block falls back to its compact form until it
//! is hot again (QEMU's policy; no per-block bookkeeping). A block's bytes
//! are never reused piecemeal, so nothing can jump into a reused hole.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const fast = @import("fast.zig");
const interp = @import("interp.zig");
const Block = @import("block.zig").Block;
const op = @import("op.zig");

/// Machine code is generated for x86-64 Linux hosts (System V), and for
/// AArch64 Linux and macOS hosts (AAPCS64).
pub const supported = (builtin.cpu.arch == .x86_64 and builtin.os.tag == .linux) or
    (builtin.cpu.arch == .aarch64 and (builtin.os.tag == .linux or builtin.os.tag == .macos));

const a64 = @import("jit_a64.zig");
const is_a64 = builtin.cpu.arch == .aarch64;
/// macOS: one MAP_JIT mapping, made writable per thread around a write.
const darwin = builtin.os.tag == .macos;

extern "c" fn pthread_jit_write_protect_np(enabled: c_int) void;
extern "c" fn sys_icache_invalidate(start: *anyopaque, len: usize) void;
extern fn __clear_cache(start: *anyopaque, end: *anyopaque) void;

/// Make the instruction cache see code just written at `p` (`n` bytes,
/// the executable view's address). x86-64 needs nothing.
fn syncCode(p: [*]u8, n: usize) void {
    if (comptime !is_a64) return;
    if (comptime darwin) {
        sys_icache_invalidate(p, n);
    } else {
        __clear_cache(p, p + n);
    }
}

/// macOS: the writing thread's view of the MAP_JIT pages, writable
/// (`on`) or executable. Elsewhere nothing: the views are two mappings.
fn writable(on: bool) void {
    if (comptime darwin) pthread_jit_write_protect_np(if (on) 0 else 1);
}

const page = std.heap.page_size_min;

pub const Cache = struct {
    /// The read-execute view, where the code runs.
    mem: []align(page) u8,
    /// The read-write view of the same pages, where it is written.
    rw: []align(page) u8,
    fd: i32,
    /// Bytes written since the last reset.
    used: usize = 0,
    /// Moves on at every reset; a `Code` whose `jit_gen` differs has no
    /// machine code.
    gen: u32 = 1,
    /// For `--engine-stats`.
    blocks: u64 = 0,
    resets: u64 = 0,
    patches: u64 = 0,
    /// The emitter's buffer, reused.
    buf: std.ArrayList(u8) = .empty,
    fixups: std.ArrayList(Fixup) = .empty,
    labels: std.ArrayList(u32) = .empty,
    targets: std.ArrayList(bool) = .empty,

    const Fixup = struct { at: u32, op: u32 };

    pub const Error = error{ Unsupported, OutOfMemory };

    /// The largest cache: a jump patched from one block to another
    /// (`link`) is rel32, so every block must be within 2 GiB of every
    /// other (PLAN.md M32 BUG-7; `--jit-cache` stops at 2047 MiB).
    pub const max_size: usize = 2047 << 20;

    /// A memory file of `size` bytes (rounded up to pages), none of it
    /// backed until written, and its two views. Past `max_size`: no
    /// cache (`OutOfMemory`), so the engine runs without one.
    pub fn init(size: usize) Error!Cache {
        if (!supported) return error.Unsupported;
        if (size > max_size) return error.OutOfMemory;
        const len = std.mem.alignForward(usize, @max(size, page), page);
        if (comptime darwin) {
            const m = std.posix.mmap(null, len, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .JIT = true }, -1, 0) catch return error.OutOfMemory;
            return .{ .mem = m, .rw = m, .fd = -1 };
        }
        const linux = std.os.linux;
        const fd_rc = linux.memfd_create("ladybug-jit", linux.MFD.CLOEXEC);
        if (linux.errno(fd_rc) != .SUCCESS) return error.OutOfMemory;
        const fd: i32 = @intCast(fd_rc);
        errdefer _ = linux.close(fd);
        if (linux.errno(linux.ftruncate(fd, @intCast(len))) != .SUCCESS) return error.OutOfMemory;
        const x = std.posix.mmap(null, len, .{ .READ = true, .EXEC = true }, .{ .TYPE = .SHARED }, fd, 0) catch return error.OutOfMemory;
        errdefer std.posix.munmap(x);
        const w = std.posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0) catch return error.OutOfMemory;
        return .{ .mem = x, .rw = w, .fd = fd };
    }

    pub fn deinit(self: *Cache, gpa: Allocator) void {
        std.posix.munmap(self.mem);
        if (comptime !darwin) {
            std.posix.munmap(self.rw);
            _ = std.os.linux.close(self.fd);
        }
        self.buf.deinit(gpa);
        self.fixups.deinit(gpa);
        self.labels.deinit(gpa);
        self.targets.deinit(gpa);
        self.* = undefined;
    }

    /// Drop every block's machine code at once.
    pub fn reset(self: *Cache) void {
        self.used = 0;
        self.gen +%= 1;
        if (self.gen == 0) self.gen = 1;
        self.resets += 1;
        // Give the pages back to the file's hole; they read as zeroes.
        if (comptime supported and !darwin) _ = std.os.linux.madvise(self.rw.ptr, self.rw.len, std.os.linux.MADV.REMOVE);
    }

    /// The machine code of `code`, if it has some in this generation.
    pub fn entry(self: *const Cache, code: *const fast.Code) ?*const fast.Entry {
        if (code.jit_gen != self.gen) return null;
        return code.jit;
    }

    /// Compile `code` and record its entry in it. Resets the cache once if
    /// it is full; a block too big for an empty cache stays compact.
    /// `owner` is what the block's entry stores in `Env.chain_tb` (the
    /// engine's block).
    pub fn compile(self: *Cache, gpa: Allocator, code: *fast.Code, block: *const Block, owner: usize) Error!void {
        self.buf.clearRetainingCapacity();
        var sites: [2]u32 = .{ fast.no_site, fast.no_site };
        if (comptime is_a64) {
            // A branch out of its range: the block stays compact.
            if (!try a64.emit(self, gpa, code, block, owner, &sites)) return;
        } else try emit(self, gpa, code, block, owner, &sites);
        const n = self.buf.items.len;
        if (n > self.mem.len) return;
        if (self.used + n > self.mem.len) self.reset();
        const at = self.used;
        writable(true);
        @memcpy(self.rw[at..][0..n], self.buf.items);
        writable(false);
        syncCode(self.mem.ptr + at, n);
        // The next block starts 16-aligned.
        self.used = std.mem.alignForward(usize, at + n, 16);
        code.jit = @ptrCast(@alignCast(self.mem.ptr + at)); // 16-aligned (above); x86-64 needs no cast, aarch64 does
        code.jit_gen = self.gen;
        code.sites = sites;
        self.blocks += 1;
    }

    /// The patchable jump of `code`'s direct exit `n` (its machine code in
    /// this generation), as an address in the executable view; null if it
    /// has none.
    pub fn site(self: *const Cache, code: *const fast.Code, n: u1) ?usize {
        const e = self.entry(code) orelse return null;
        if (code.sites[n] == fast.no_site) return null;
        return @intFromPtr(e) + code.sites[n];
    }

    /// Patch the jump at `at` (`site`) straight into `to`'s machine code
    /// (`chain_entry`), for a block of `insns` instructions; with a
    /// nonzero `mask`: only while `Env.chain_epochs & mask == seen`.
    pub fn link(self: *Cache, at: usize, to: *const fast.Entry, insns: u64, mask: u64, seen: u64) void {
        const w = self.rw.ptr + (at - @intFromPtr(self.mem.ptr));
        if (comptime is_a64) {
            writable(true);
            a64.link(w, @intFromPtr(to), insns, mask, seen);
            writable(false);
            self.patches += 1;
            return;
        }
        const i: u32 = @intCast(@min(@max(insns, 1), std.math.maxInt(i32)));
        std.mem.writeInt(u32, w[site_insns0..][0..4], i, .little);
        std.mem.writeInt(u32, w[site_insns1..][0..4], i, .little);
        std.mem.writeInt(u64, w[site_mask..][0..8], mask, .little);
        std.mem.writeInt(u64, w[site_seen..][0..8], seen, .little);
        const rel: i64 = @as(i64, @intCast(@intFromPtr(to) + chain_entry)) - @as(i64, @intCast(at + site_len));
        std.mem.writeInt(i32, w[site_jmp..][0..4], @intCast(rel), .little);
        // The gate last: on into the epochs' test, or past it.
        const gate: i32 = if (mask != 0) 0 else site_body - (site_gate + 4);
        std.mem.writeInt(i32, w[site_gate..][0..4], gate, .little);
        self.patches += 1;
    }

    /// Unpatch the jump at `at`: its gate straight on to the call of the
    /// engine's `chain`.
    pub fn unlink(self: *Cache, at: usize) void {
        const w = self.rw.ptr + (at - @intFromPtr(self.mem.ptr));
        if (comptime is_a64) {
            writable(true);
            a64.unlink(w);
            writable(false);
            return;
        }
        std.mem.writeInt(i32, w[site_gate..][0..4], site_len - (site_gate + 4), .little);
    }
};

/// Run `code` through its machine code (`entry`) against `env`, as
/// `fast.run` runs it through the threaded form.
pub fn run(e: *const fast.Entry, code: *const fast.Code, block: *const Block, env: *interp.Env) interp.Error!interp.Exit {
    std.debug.assert(env.state.ptr == code.state);
    // A retire hook wants every instruction's own step: the machine code
    // counts them in a register. (The engine never asks for it: a block
    // with a hook about runs in the exact form.)
    if (env.on_retire != null) return fast.run(code, block, env);
    var r = fast.Run{ .env = env, .block = block, .code = code, .cur = .{ .pc = block.pc } };
    r.left = if (env.budget) |*left| left else &r.spare_left;
    r.slow = env.exit_request orelse &never;
    e(&r);
    if (r.err) |err| return err;
    return r.exit;
}

const never: bool = false;

// The exits machine code takes without the step: `Run.exit` set, the last
// instruction already counted retired in r15.
pub fn exitTb(r: *fast.Run, imm: u64) callconv(.c) void {
    r.exit = .{ .exit_tb = imm };
}
pub fn exitGoto(r: *fast.Run, imm: u64) callconv(.c) void {
    r.exit = .{ .goto_tb = imm };
}
pub fn exitLookup(r: *fast.Run, _: u64) callconv(.c) void {
    r.exit = .lookup_and_goto_ptr;
}

// -- x86-64 -------------------------------------------------------------------
//
// Register use: rbx holds the `*Run`, r12 the CPU state, r13 the block's
// frame and r14 the `Env` -- all callee-saved, so they survive the calls
// to steps. Every operand of an op is in the state or the frame, so it is
// `[r12 + disp32]` or `[r13 + disp32]`; rax, rcx, rdx and rdi are scratch,
// rdi and rsi carry a step's arguments, and rsi and r8-r11 hold copies of
// recently written operands (`Vals`). r15 holds the `Env`'s retired count
// and rbp the budget left (`Run.left`) while the code runs: both are
// written back before every call to a step (which may read them) and read
// again after it (which may have changed them), and written back at the
// exit -- so a step, the engine and every exit see them exact, and the
// count of each instruction is a register add, not a read-modify-write of
// memory that the next instruction's must wait on (PLAN.md M30 SP-4). Six
// pushes and an 8-byte adjustment keep the stack 16-aligned at every call.
//
// Inline: `insn_start` (its common path), moves, the integer ALU ops,
// shifts and rotates, compares, `setcond`, `movcond`, branches, the width
// changes, field ops, state loads and stores, and a guest access's TLB hit
// (step 3). Everything else -- a TLB miss, exits, helpers, the
// interpreter's fallback -- is a call to its step, as in step 1.

const Reg = u4;
const rax: Reg = 0;
const rcx: Reg = 1;
const rdx: Reg = 2;
const rbx: Reg = 3;
const rbp: Reg = 5;
const rsi: Reg = 6;
const rdi: Reg = 7;
const r12: Reg = 12;
const r13: Reg = 13;
const r14: Reg = 14;
const r15: Reg = 15;

/// `[base + disp]`.
const M = struct { base: Reg, disp: i32 };

const Asm = struct {
    c: *Cache,
    gpa: Allocator,

    fn byte(a: Asm, x: u8) Allocator.Error!void {
        try a.c.buf.append(a.gpa, x);
    }
    fn bytes(a: Asm, x: []const u8) Allocator.Error!void {
        try a.c.buf.appendSlice(a.gpa, x);
    }
    fn int(a: Asm, comptime T: type, v: T) Allocator.Error!void {
        var x: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &x, v, .little);
        try a.bytes(&x);
    }
    fn pos(a: Asm) u32 {
        return @intCast(a.c.buf.items.len);
    }

    fn rex(a: Asm, w: bool, reg: Reg, rm: Reg, force: bool) Allocator.Error!void {
        const r: u8 = 0x40 | (@as(u8, @intFromBool(w)) << 3) | (@as(u8, reg >> 3) << 2) | (rm >> 3);
        if (r != 0x40 or force) try a.byte(r);
    }

    /// `opc reg, [m]` (or `[m], reg`): [66] [REX] opc modrm [sib] disp32.
    fn mem(a: Asm, pre66: bool, w: bool, opc: []const u8, reg: Reg, m: M) Allocator.Error!void {
        if (pre66) try a.byte(0x66);
        try a.rex(w, reg, m.base, false);
        try a.bytes(opc);
        try a.byte(0x80 | (@as(u8, reg & 7) << 3) | (m.base & 7));
        if (m.base & 7 == 4) try a.byte(0x24);
        try a.int(i32, m.disp);
    }

    /// `opc reg, rm` between registers.
    fn rr(a: Asm, w: bool, opc: []const u8, reg: Reg, rm: Reg) Allocator.Error!void {
        try a.rex(w, reg, rm, false);
        try a.bytes(opc);
        try a.byte(0xc0 | (@as(u8, reg & 7) << 3) | (rm & 7));
    }

    /// `opc reg, x`, x in memory or a register (the same opcode: r/m).
    fn opd(a: Asm, pre66: bool, w: bool, opc: []const u8, reg: Reg, x: Opd) Allocator.Error!void {
        switch (x) {
            .m => |m| try a.mem(pre66, w, opc, reg, m),
            .r => |r| {
                if (pre66) try a.byte(0x66);
                try a.rr(w, opc, reg, r);
            },
        }
    }

    fn load(a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        try a.mem(false, w, &.{0x8b}, reg, m);
    }
    fn store(a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        try a.mem(false, w, &.{0x89}, reg, m);
    }
    /// mov reg, imm64 (or imm32, zero-extended, when it fits).
    fn movImm(a: Asm, reg: Reg, v: u64) Allocator.Error!void {
        if (v <= std.math.maxInt(u32)) {
            try a.rex(false, 0, reg, false);
            try a.byte(0xb8 + @as(u8, reg & 7));
            try a.int(u32, @intCast(v));
        } else if (fitsS32(v)) {
            // mov reg, simm32 (sign-extended)
            try a.rr(true, &.{0xc7}, 0, reg);
            try a.int(u32, @truncate(v));
        } else {
            try a.rex(true, 0, reg, false);
            try a.byte(0xb8 + @as(u8, reg & 7));
            try a.int(u64, v);
        }
    }
    /// shift/rotate group 2 by an immediate: /n.
    fn shiftImm(a: Asm, w: bool, n: u3, reg: Reg, count: u8) Allocator.Error!void {
        try a.rr(w, &.{0xc1}, n, reg);
        try a.byte(count);
    }

    /// A forward rel32 jump (`opc` is 0xe9 or 0x0f,0x8x) to be landed later.
    fn fwd(a: Asm, opc: []const u8) Allocator.Error!u32 {
        try a.bytes(opc);
        const at = a.pos();
        try a.int(i32, 0);
        return at;
    }
    fn land(a: Asm, at: u32) void {
        const rel: i32 = @intCast(@as(i64, a.pos()) - @as(i64, at + 4));
        std.mem.writeInt(i32, a.c.buf.items[at..][0..4], rel, .little);
    }
    /// A rel32 jump to op `target` (or `out_label`), fixed up at the end.
    fn toOp(a: Asm, opc: []const u8, target: u32) Allocator.Error!void {
        try a.bytes(opc);
        try a.c.fixups.append(a.gpa, .{ .at = a.pos(), .op = target });
        try a.int(i32, 0);
    }
};

/// x86 condition codes for `Cond` (never and always are handled apart).
fn cc(c: op.Cond) u8 {
    return switch (c) {
        .eq => 0x4,
        .ne => 0x5,
        .ltu => 0x2,
        .geu => 0x3,
        .leu => 0x6,
        .gtu => 0x7,
        .lt => 0xc,
        .ge => 0xd,
        .le => 0xe,
        .gt => 0xf,
        .never, .always => unreachable,
    };
}

fn fitsS32(v: u64) bool {
    const s: i64 = @bitCast(v);
    return s >= std.math.minInt(i32) and s <= std.math.maxInt(i32);
}

const Bases = struct {
    state: usize,
    state_len: usize,
    frame: usize,
    frame_len: usize,
    /// The block's temps, slot n of the frame being temp n's: a
    /// constant's slot is never written, so its value goes into the code.
    temps: []const @import("block.zig").Temp,

    /// Where an operand pointer is, as `[r12|r13 + disp]`.
    fn at(self: Bases, p: [*]u8, size: usize) ?M {
        const x = @intFromPtr(p);
        if (x >= self.state and x - self.state + size <= self.state_len) return .{ .base = r12, .disp = @intCast(x - self.state) };
        if (x >= self.frame and x - self.frame + size <= self.frame_len) return .{ .base = r13, .disp = @intCast(x - self.frame) };
        return null;
    }

    /// An operand to read: a constant of the block (its value, as the
    /// frame holds it), or where it is.
    fn src(self: Bases, p: [*]u8, size: usize) ?Src {
        const m = self.at(p, size) orelse return null;
        if (m.base == r13 and @rem(m.disp, 8) == 0) {
            const i: usize = @intCast(@divExact(m.disp, 8));
            if (i < self.temps.len and self.temps[i].kind == .constant) {
                const slot: *const u64 = @ptrCast(@alignCast(p));
                if (slot.* == self.temps[i].value) return .{ .i = slot.* };
            }
        }
        return .{ .m = m };
    }
};

/// An operand read: an immediate, or in memory.
const Src = union(enum) { m: M, i: u64 };

/// An operand: in memory, or a copy of it in a register.
const Opd = union(enum) { m: M, r: Reg };

/// Copies of recently written operands in registers (step 4). Every write
/// still goes to memory -- the state, the frame and any epilogue reading
/// it see exactly what they did -- so a copy is only ever a shortcut for
/// a later read, and dropping it is always correct. Copies are dropped
/// where control merges from elsewhere (a branch target) and after a call
/// to a step (it clobbers the registers and may write the state); a slow
/// path that calls a step inside an inline op reloads them from memory
/// instead, so both paths leave the same copies behind.
const Vals = struct {
    const pool = [_]Reg{ rsi, 8, 9, 10, 11 };
    const Ent = struct { m: M, n: u8, used: u32 };
    ent: [pool.len]?Ent = @splat(null),
    tick: u32 = 0,

    /// Where to read `n` bytes at `m`: a register holding at least those
    /// low bytes, or memory.
    fn get(v: *Vals, m: M, n: usize) Opd {
        for (&v.ent, 0..) |*e, i| if (e.*) |*x| {
            if (x.m.base == m.base and x.m.disp == m.disp and x.n >= n) {
                v.tick += 1;
                x.used = v.tick;
                return .{ .r = pool[i] };
            }
        };
        return .{ .m = m };
    }

    /// `m`'s `n` bytes were written some other way.
    fn kill(v: *Vals, m: M, n: usize) void {
        for (&v.ent) |*e| if (e.*) |x| {
            if (x.m.base == m.base and x.m.disp < m.disp + @as(i32, @intCast(n)) and m.disp < x.m.disp + x.n) e.* = null;
        };
    }

    /// `src` holds what was just stored to `m` (`n` bytes): keep a copy.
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
        try a.rr(true, &.{0x89}, src, pool[at]); // mov pool[at], src
        v.tick += 1;
        v.ent[at] = .{ .m = m, .n = @intCast(n), .used = v.tick };
    }

    fn drop(v: *Vals) void {
        v.ent = @splat(null);
    }

    /// After a call on a path that merges back: reload every copy.
    fn reload(v: *const Vals, a: Asm) Allocator.Error!void {
        for (v.ent, 0..) |e, i| if (e) |x| try a.load(x.n == 8, pool[i], x.m);
    }

    /// `reg = n bytes at m`, from a copy if there is one.
    fn ld(v: *Vals, a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        try a.opd(false, w, &.{0x8b}, reg, v.get(m, if (w) 8 else 4));
    }

    /// `reg = s`: an immediate, or as `ld`.
    fn ldS(v: *Vals, a: Asm, w: bool, reg: Reg, s: Src) Allocator.Error!void {
        switch (s) {
            .m => |m| try v.ld(a, w, reg, m),
            .i => |x| try a.movImm(reg, if (w) x else x & 0xffff_ffff),
        }
    }

    /// `s` as the r/m operand of an instruction: a copy or memory, or the
    /// immediate put in `scratch`.
    fn opdS(v: *Vals, a: Asm, s: Src, n: usize, scratch: Reg) Allocator.Error!Opd {
        switch (s) {
            .m => |m| return v.get(m, n),
            .i => |x| {
                try a.movImm(scratch, if (n == 8) x else x & 0xffff_ffff);
                return .{ .r = scratch };
            },
        }
    }

    /// Store `reg` to `m` and keep the copy.
    fn st(v: *Vals, a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        try a.store(w, reg, m);
        try v.put(a, m, if (w) 8 else 4, reg);
    }
};

fn emit(c: *Cache, gpa: Allocator, code: *const fast.Code, block: *const Block, owner: usize, sites: *[2]u32) Allocator.Error!void {
    const a = Asm{ .c = c, .gpa = gpa };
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
    try a.bytes(&.{
        0x53, // push rbx
        0x55, // push rbp
        0x41, 0x54, // push r12
        0x41, 0x55, // push r13
        0x41, 0x56, // push r14
        0x41, 0x57, // push r15
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x48, 0x89, 0xfb, // mov rbx, rdi
    });
    try a.load(true, r14, .{ .base = rbx, .disp = @offsetOf(fast.Run, "env") });
    try reloadCounts(a);
    // Where a chained jump enters (`chain_entry`): the stack, rbx, r14
    // and the counts are the caller's (the same run, and `chainStep`
    // changes neither count), the bases this block's own.
    std.debug.assert(a.pos() == chain_entry);
    try a.rex(true, 0, r12, false);
    try a.byte(0xb8 + @as(u8, r12 & 7));
    try a.int(u64, bases.state);
    try a.rex(true, 0, r13, false);
    try a.byte(0xb8 + @as(u8, r13 & 7));
    try a.int(u64, bases.frame);
    // What the run needs of the block it is in, which a jump into it from
    // another block's machine code must set (`chainStep` did, before
    // PLAN.md M31 SP-5): `Run.block`, `code`, the place (the block's
    // start, no instruction yet), and the engine's block.
    try entryStore(a, rbx, @offsetOf(fast.Run, "block"), @intFromPtr(block));
    try entryStore(a, rbx, @offsetOf(fast.Run, "code"), @intFromPtr(code));
    try entryStore(a, rbx, @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "pc"), block.pc);
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "extra") });
    try a.int(u32, 0);
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = @offsetOf(fast.Run, "cur") + @offsetOf(interp.Loc, "op") });
    try a.int(u32, 0);
    try a.mem(false, false, &.{0xc6}, 0, .{ .base = rbx, .disp = @offsetOf(fast.Run, "in_insn") });
    try a.byte(0);
    try entryStore(a, r14, @offsetOf(interp.Env, "chain_tb"), owner);
    // A direct exit gets a patchable jump if its slot is the only one of
    // that number in the block (a trace's or a lifter's second `goto_tb n`
    // could lead elsewhere).
    var slot_count: [2]u8 = .{ 0, 0 };
    for (code.steps) |st| {
        if (!st.native) continue;
        const inst = &block.insts.items[st.inst];
        if (inst.op == .goto_tb) slot_count[@intCast(inst.imm & 1)] +|= 1;
    }

    // Ops something jumps to: no register copies survive into them.
    c.targets.clearRetainingCapacity();
    try c.targets.appendNTimes(gpa, false, code.ops.len + 1);
    const is_target = c.targets.items;
    for (code.ops, code.steps) |o, st| {
        if (st.flow == .jump or st.flow == .branch) is_target[o.x] = true;
    }
    var k = Insn{ .lazy = lazyInsns(code, block) };
    var v = Vals{};
    for (code.ops, code.steps, 0..) |*o, st, i| {
        c.labels.items[i] = a.pos();
        if (is_target[i]) {
            v.drop();
            k.merge();
        }
        if (st.flow == .jump) {
            try a.toOp(&.{0xe9}, o.x);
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
                try setExit(a, &exitTb, o.imm);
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
    try a.store(true, r15, .{ .base = r14, .disp = @offsetOf(interp.Env, "retired") });
    try a.load(true, rax, .{ .base = rbx, .disp = @offsetOf(fast.Run, "left") });
    try a.store(true, rbp, .{ .base = rax, .disp = 0 });
    try a.bytes(&.{
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0x41, 0x5f, // pop r15
        0x41, 0x5e, // pop r14
        0x41, 0x5d, // pop r13
        0x41, 0x5c, // pop r12
        0x5d, // pop rbp
        0x5b, // pop rbx
        0xc3, // ret
    });
    for (c.fixups.items) |f| {
        const target = if (f.op == out_label) out else c.labels.items[f.op];
        const rel: i32 = @intCast(@as(i64, target) - @as(i64, f.at + 4));
        std.mem.writeInt(i32, c.buf.items[f.at..][0..4], rel, .little);
    }
}

const out_label = std.math.maxInt(u32);

/// The offset into a block's machine code a chained jump enters at: past
/// the pushes and the stack adjustment (the first block's are still in
/// place, and its epilogue is the one every block shares), the `Env` and
/// the counts (already in their registers), at the loads of the state and
/// frame bases (M12.P S4 step 5).
pub const chain_entry = if (is_a64) a64.chain_entry else 17 + 4 * 7;

/// `mov rax, v; mov [base + disp], rax`.
fn entryStore(a: Asm, base: Reg, disp: usize, v: u64) Allocator.Error!void {
    try a.movImm(rax, v);
    try a.store(true, rax, .{ .base = base, .disp = @intCast(disp) });
}

/// A direct exit's patchable jump (PLAN.md M31 SP-5): `site_len` bytes
/// before the call of the engine's `chain`, which its first jump (the
/// gate, at `site_gate`) skips while it is unpatched. Patched
/// (`Cache.link`), the gate goes on into the test of the engine's epochs
/// (masked, `site_mask`, against `site_seen`) for a target on other pages
/// than the source's, or past it (`site_body`) for one on the same; then,
/// while the one deadline allows a block of the target's size (`I`, at
/// `site_insns0` and `site_insns1`) and the budget does too, the clock is
/// noted as `chainStep` and `quietBoundary` note it, the jump counted, and
/// the last jump (`site_jmp`) goes straight into the target:
///
///     jmp slow | jmp epochs | jmp body           ; the gate
///   epochs:
///     mov rax, [r14 + chain_epochs]; mov rcx, MASK; and rax, rcx
///     mov rcx, SEEN; cmp rax, rcx; jne slow
///   body:
///     lea rax, [r15 + I]; cmp rax, [r14 + chain_until]; ja slow
///     cmp rbp, I; jb slow
///     mov rax, r15; add rax, [r14 + chain_off]
///     mov rcx, [r14 + chain_clock]; mov [rcx], rax
///     mov rcx, [r14 + chain_note]; mov [rcx], rax
///     inc qword [r14 + chained]
///     jmp TARGET
///   slow:
pub const site_gate = 1;
pub const site_mask = 14;
pub const site_seen = 27;
pub const site_body = 44;
pub const site_insns0 = 47;
pub const site_insns1 = 67;
pub const site_jmp = 115;
pub const site_len = 119;

fn patchSite(a: Asm) Allocator.Error!void {
    const s = a.pos();
    var slow: [4]u32 = undefined;
    slow[0] = try a.fwd(&.{0xe9}); // the gate: unpatched, jmp slow
    std.debug.assert(slow[0] - s == site_gate);
    try a.load(true, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_epochs") });
    try a.bytes(&.{ 0x48, 0xb9 }); // mov rcx, MASK
    std.debug.assert(a.pos() - s == site_mask);
    try a.int(u64, 0);
    try a.bytes(&.{ 0x48, 0x21, 0xc8 }); // and rax, rcx
    try a.bytes(&.{ 0x48, 0xb9 }); // mov rcx, SEEN
    std.debug.assert(a.pos() - s == site_seen);
    try a.int(u64, 0);
    try a.bytes(&.{ 0x48, 0x39, 0xc8 }); // cmp rax, rcx
    slow[1] = try a.fwd(&.{ 0x0f, 0x85 }); // jne slow
    std.debug.assert(a.pos() - s == site_body);
    try a.bytes(&.{ 0x49, 0x8d, 0x87 }); // lea rax, [r15 + I]
    std.debug.assert(a.pos() - s == site_insns0);
    try a.int(u32, 1);
    try a.mem(false, true, &.{0x3b}, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_until") }); // cmp rax, [..]
    slow[2] = try a.fwd(&.{ 0x0f, 0x87 }); // ja slow
    try a.bytes(&.{ 0x48, 0x81, 0xfd }); // cmp rbp, I
    std.debug.assert(a.pos() - s == site_insns1);
    try a.int(u32, 1);
    slow[3] = try a.fwd(&.{ 0x0f, 0x82 }); // jb slow
    try a.bytes(&.{ 0x4c, 0x89, 0xf8 }); // mov rax, r15
    try a.mem(false, true, &.{0x03}, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_off") }); // add rax, [..]
    try a.load(true, rcx, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_clock") });
    try a.bytes(&.{ 0x48, 0x89, 0x01 }); // mov [rcx], rax
    try a.load(true, rcx, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_note") });
    try a.bytes(&.{ 0x48, 0x89, 0x01 }); // mov [rcx], rax
    try a.mem(false, true, &.{0xff}, 0, .{ .base = r14, .disp = @offsetOf(interp.Env, "chained") }); // inc qword [..]
    try a.byte(0xe9); // jmp TARGET
    std.debug.assert(a.pos() - s == site_jmp);
    try a.int(i32, 0);
    std.debug.assert(a.pos() - s == site_len);
    for (slow) |x| a.land(x);
}

/// After a call out of the machine code: the deadline is gone (a helper, a
/// device, a fill may have changed what the boundary's checks read).
fn dropDeadline(a: Asm) Allocator.Error!void {
    try a.mem(false, true, &.{0xc7}, 0, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain_until") });
    try a.int(u32, 0);
}

/// r15 = the `Env`'s retired count, rbp = the budget left: at the entry,
/// and after every call. Leaves eax (a step's answer) and the flags alone.
fn reloadCounts(a: Asm) Allocator.Error!void {
    try a.load(true, r15, .{ .base = r14, .disp = @offsetOf(interp.Env, "retired") });
    try a.load(true, rcx, .{ .base = rbx, .disp = @offsetOf(fast.Run, "left") });
    try a.load(true, rbp, .{ .base = rcx, .disp = 0 });
}

/// The counts back to memory, before a call.
fn flushCounts(a: Asm) Allocator.Error!void {
    try a.store(true, r15, .{ .base = r14, .disp = @offsetOf(interp.Env, "retired") });
    try a.load(true, rcx, .{ .base = rbx, .disp = @offsetOf(fast.Run, "left") });
    try a.store(true, rbp, .{ .base = rcx, .disp = 0 });
}

/// What the threaded form keeps in `Run` at every `insn_start` -- where
/// the instruction running is (`cur`) and that one is (`in_insn`) -- and
/// that only a step reads: written only before a call, when what is there
/// is not already the instruction's. Exact as long as every path to an op
/// has passed the same `insn_start`s, which holds where no branch crosses
/// one (`lazyInsns`); else (`lazy` false) both are written at every
/// `insn_start`, as before.
const Insn = struct {
    lazy: bool,
    /// The `insn_start` of the instruction now running (none yet: the
    /// block's own start, which `Run` holds).
    cur: ?*const fast.Op = null,
    /// `Run.cur` holds `cur`'s place.
    cur_stored: bool = true,
    /// `Run.in_insn` holds true.
    in_stored: bool = false,

    /// At a branch target: whatever a path stored, assume nothing.
    fn merge(k: *Insn) void {
        if (!k.lazy) return;
        k.cur_stored = k.cur == null;
        k.in_stored = false;
    }

    /// Write what a step reads, before a call on the path every later op
    /// takes (`keep`: and remember it is written). `with_cur` false: only
    /// `in_insn` (an exit's step reads nothing else).
    fn store(k: *Insn, a: Asm, with_cur: bool, keep: bool) Allocator.Error!void {
        const o = k.cur orelse return;
        if (with_cur and !k.cur_stored) {
            try storeCur(a, o);
            if (keep) k.cur_stored = true;
        }
        if (!k.in_stored) {
            try a.mem(false, false, &.{0xc6}, 0, .{ .base = rbx, .disp = @offsetOf(fast.Run, "in_insn") });
            try a.byte(1);
            if (keep) k.in_stored = true;
        }
    }

    /// Before an op's step, called on every path.
    fn settle(k: *Insn, a: Asm, with_cur: bool) Allocator.Error!void {
        try k.store(a, with_cur, true);
    }
};

/// `Run.cur = .{ pc, extra, op }` of the `insn_start` `o`.
fn storeCur(a: Asm, o: *const fast.Op) Allocator.Error!void {
    const cur = @offsetOf(fast.Run, "cur");
    try a.movImm(rax, o.imm);
    try a.store(true, rax, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "pc") });
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "extra") });
    try a.int(u32, o.extra);
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "op") });
    try a.int(u32, o.x);
}

/// Can `cur` and `in_insn` be kept lazily: does every branch leave from
/// and arrive at the same instruction (no `insn_start` between them, in
/// either direction)? Then by induction each op is reached having passed
/// the `insn_start`s before it in the code, and those alone.
pub fn lazyInsns(code: *const fast.Code, block: *const Block) bool {
    // The `insn_start`s before each op, counted up to the branch and up
    // to its target: equal, or one lies between them.
    for (code.ops, code.steps, 0..) |o, st, j| {
        if (st.flow != .jump and st.flow != .branch) continue;
        const lo = @min(j, o.x);
        const hi = @min(@max(j, o.x), code.ops.len);
        for (code.steps[lo..hi], lo..) |s, i| {
            if (i == j) continue;
            if (s.native and block.insts.items[s.inst].op == .insn_start) return false;
        }
    }
    return true;
}

/// `goto_tb n` (or `lookup_and_goto_ptr`, n = 2): what its step does --
/// count the last instruction retired, set the exit -- with the exit set
/// only on the way out: if the engine allows chaining, ask it where to go
/// first, the next block's machine code (entered at `chain_entry`; it
/// sets its own exit) or out. A direct exit with a `site` first goes
/// through its patchable jump (`patchSite`).
fn gotoTb(a: Asm, n: u32, imm: u64, k: *Insn, site: ?*u32) Allocator.Error!void {
    try retireLast(a, k);
    if (site) |s| {
        s.* = a.pos();
        try patchSite(a);
    }
    // mov rax, [r14+chain]; test rax, rax; jz exit
    try a.load(true, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain") });
    try a.rr(true, &.{0x85}, rax, rax);
    const no_chain = try a.fwd(&.{ 0x0f, 0x84 });
    // chainStep reads the counts and changes neither: written back, they
    // stay good in their registers for the block it goes on to.
    try flushCounts(a);
    // mov rdi, rbx; mov esi, n; call rax; test rax, rax; jz exit; jmp rax
    try a.bytes(&.{ 0x48, 0x89, 0xdf, 0xbe });
    try a.int(u32, n);
    try a.bytes(&.{ 0xff, 0xd0 });
    try a.rr(true, &.{0x85}, rax, rax);
    const no_link = try a.fwd(&.{ 0x0f, 0x84 });
    try a.bytes(&.{ 0xff, 0xe0 });
    a.land(no_chain);
    a.land(no_link);
    if (n == 2) try setExit(a, &exitLookup, 0) else try setExit(a, &exitGoto, imm);
}

/// The instruction running retires, if one is (`in_insn`): r15 += 1.
fn retireLast(a: Asm, k: *const Insn) Allocator.Error!void {
    if (k.lazy) {
        if (k.cur != null) try a.bytes(&.{ 0x49, 0xff, 0xc7 }); // inc r15
    } else {
        try a.mem(false, false, &.{ 0x0f, 0xb6 }, rax, .{ .base = rbx, .disp = @offsetOf(fast.Run, "in_insn") }); // movzx eax, byte [in_insn]
        try a.rr(true, &.{0x01}, rax, r15); // add r15, rax
    }
}

/// `f(run, imm)` -- the exit -- then out.
fn setExit(a: Asm, f: *const fn (*fast.Run, u64) callconv(.c) void, imm: u64) Allocator.Error!void {
    try a.bytes(&.{ 0x48, 0x89, 0xdf }); // mov rdi, rbx
    try a.movImm(rsi, imm);
    try a.movImm(rax, @intFromPtr(f));
    try a.bytes(&.{ 0xff, 0xd0 }); // call rax
    try a.toOp(&.{0xe9}, out_label);
}

/// Call the op's step and do the control its flow can need. What the step
/// reads of `Run` must be written first (`Insn`).
fn callStep(a: Asm, o: *const fast.Op, st: fast.Stepper) Allocator.Error!void {
    try flushCounts(a);
    // mov rdi, imm64 (the op); mov rsi, rbx; mov rax, imm64 (the step); call rax
    try a.bytes(&.{ 0x48, 0xbf });
    try a.int(u64, @intFromPtr(o));
    try a.bytes(&.{ 0x48, 0x89, 0xde, 0x48, 0xb8 });
    try a.int(u64, @intFromPtr(st.s));
    try a.bytes(&.{ 0xff, 0xd0 });
    try reloadCounts(a);
    try dropDeadline(a);
    switch (st.flow) {
        .next => {},
        .may_stop => {
            try a.bytes(&.{ 0x85, 0xc0 }); // test eax, eax
            try a.toOp(&.{ 0x0f, 0x85 }, out_label);
        },
        .branch => {
            try a.bytes(&.{ 0x85, 0xc0 });
            try a.toOp(&.{ 0x0f, 0x85 }, o.x);
        },
        .exit => try a.toOp(&.{0xe9}, out_label),
        .jump => unreachable,
    }
}

/// `insn_start`: inline when there is no pending interrupt request and
/// budget left -- count the previous instruction retired and this one
/// started, in the registers -- else the step, which does all of it.
fn insnStart(a: Asm, o: *const fast.Op, st: fast.Stepper, v: *Vals, k: *Insn) Allocator.Error!void {
    const first = k.cur == null;
    // mov rax, [rbx+slow]; cmp byte [rax], 0; jne slow
    try a.load(true, rax, .{ .base = rbx, .disp = @offsetOf(fast.Run, "slow") });
    try a.mem(false, false, &.{0x80}, 7, .{ .base = rax, .disp = 0 });
    try a.byte(0);
    const slow1 = try a.fwd(&.{ 0x0f, 0x85 });
    // Less budget left than this takes (none: the step stops; some: it
    // takes what there is): the step. cmp rbp, n; jb slow; sub rbp, n
    try a.rr(true, &.{0x81}, 7, rbp);
    try a.int(u32, 1 + o.y);
    const slow2 = try a.fwd(&.{ 0x0f, 0x82 });
    try a.rr(true, &.{0x81}, 5, rbp);
    try a.int(u32, 1 + o.y);
    // r15 += in_insn + merged
    if (k.lazy) {
        const n: u32 = @as(u32, @intFromBool(!first)) + o.y;
        if (n != 0) {
            try a.rr(true, &.{0x81}, 0, r15); // add r15, imm32
            try a.int(u32, n);
        }
    } else {
        const in_insn = M{ .base = rbx, .disp = @offsetOf(fast.Run, "in_insn") };
        try a.mem(false, false, &.{ 0x0f, 0xb6 }, rax, in_insn); // movzx eax, byte [in_insn]
        try a.rr(true, &.{0x01}, rax, r15); // add r15, rax
        if (o.y != 0) {
            try a.rr(true, &.{0x81}, 0, r15);
            try a.int(u32, o.y);
        }
        try storeCur(a, o);
        try a.mem(false, false, &.{0xc6}, 0, in_insn);
        try a.byte(1);
    }
    const done = try a.fwd(&.{0xe9});
    a.land(slow1);
    a.land(slow2);
    // The step starts from the previous instruction's `Run`.
    try k.store(a, true, false);
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
    // Both paths are at this instruction now; the step's path wrote its
    // `Run` fields, the inline one not.
    k.cur = o;
    if (k.lazy) {
        k.cur_stored = false;
        k.in_stored = k.in_stored and !first;
    } else {
        k.cur_stored = true;
        k.in_stored = true;
    }
}

/// An op inline, if it is one of the shapes this knows and its operands
/// are where it can address them. False: call its step.
fn inline1(a: Asm, bs: Bases, o: *const fast.Op, inst: *const op.Inst, v: *Vals) Allocator.Error!bool {
    const w = inst.ty == .i64;
    const n: usize = if (w) 8 else 4;
    switch (inst.op) {
        // i64 only: A64's W-register results and REV.
        .ext32s, .ext32u, .bswap64 => {
            const d = bs.at(o.d, 8) orelse return false;
            const s = bs.src(o.a, 8) orelse return false;
            try v.ldS(a, true, rax, s);
            switch (inst.op) {
                .ext32s => try a.rr(true, &.{0x63}, rax, rax), // movsxd rax, eax
                .ext32u => try a.rr(false, &.{0x8b}, rax, rax), // mov eax, eax
                .bswap64 => try a.bytes(&.{ 0x48, 0x0f, 0xc8 }), // bswap rax
                else => unreachable,
            }
            try v.st(a, true, rax, d);
        },
        .mov, .neg, .bit_not, .ext8s, .ext8u, .ext16s, .ext16u, .bswap32 => {
            const d = bs.at(o.d, n) orelse return false;
            const s = bs.src(o.a, n) orelse return false;
            try v.ldS(a, w, rax, s);
            switch (inst.op) {
                .mov => {},
                .neg => try a.rr(w, &.{0xf7}, 3, rax),
                .bit_not => try a.rr(w, &.{0xf7}, 2, rax),
                .ext8s => try a.rr(w, &.{ 0x0f, 0xbe }, rax, rax), // movsx rax, al
                .ext8u => try a.rr(false, &.{ 0x0f, 0xb6 }, rax, rax),
                .ext16s => try a.rr(w, &.{ 0x0f, 0xbf }, rax, rax),
                .ext16u => try a.rr(false, &.{ 0x0f, 0xb7 }, rax, rax),
                .bswap32 => try a.bytes(&.{ 0x0f, 0xc8 }), // bswap eax
                else => unreachable,
            }
            try v.st(a, w, rax, d);
        },
        .add, .sub, .mul, .bit_and, .bit_or, .bit_xor, .bit_andc, .bit_orc => {
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, rax, x);
            // An immediate the group-1 form takes (sign-extended to 64).
            const grp: ?u3 = switch (inst.op) {
                .add => 0,
                .bit_or => 1,
                .bit_and => 4,
                .sub => 5,
                .bit_xor => 6,
                else => null,
            };
            if (ys == .i and grp != null and (!w or fitsS32(ys.i))) {
                try a.rr(w, &.{0x81}, grp.?, rax);
                try a.int(u32, @truncate(ys.i));
            } else {
                const y = try v.opdS(a, ys, n, rcx);
                switch (inst.op) {
                    .add => try a.opd(false, w, &.{0x03}, rax, y),
                    .sub => try a.opd(false, w, &.{0x2b}, rax, y),
                    .mul => try a.opd(false, w, &.{ 0x0f, 0xaf }, rax, y),
                    .bit_and => try a.opd(false, w, &.{0x23}, rax, y),
                    .bit_or => try a.opd(false, w, &.{0x0b}, rax, y),
                    .bit_xor => try a.opd(false, w, &.{0x33}, rax, y),
                    .bit_andc, .bit_orc => {
                        try a.opd(false, w, &.{0x8b}, rcx, y);
                        try a.rr(w, &.{0xf7}, 2, rcx); // not rcx
                        try a.rr(w, &.{if (inst.op == .bit_andc) 0x21 else 0x09}, rcx, rax);
                    },
                    else => unreachable,
                }
            }
            try v.st(a, w, rax, d);
        },
        .shl, .shr, .sar, .rotl, .rotr => {
            // The hardware masks the count to 5 or 6 bits: `b % bits`, as
            // the compact form computes it.
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const y = bs.src(o.b, 4) orelse return false;
            try v.ldS(a, w, rax, x);
            const ext: u3 = switch (inst.op) {
                .shl => 4,
                .shr => 5,
                .sar => 7,
                .rotl => 0,
                .rotr => 1,
                else => unreachable,
            };
            switch (y) {
                .i => |c| try a.shiftImm(w, ext, rax, @intCast(c % @as(u64, if (w) 64 else 32))),
                .m => |m| {
                    try v.ld(a, false, rcx, m);
                    try a.rr(w, &.{0xd3}, ext, rax);
                },
            }
            try v.st(a, w, rax, d);
        },
        .setcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, rcx, x);
            try a.rr(false, &.{0x31}, rax, rax); // xor eax, eax
            try cmpWith(a, v, w, rcx, ys, rdx);
            try a.bytes(&.{ 0x0f, 0x90 + cc(inst.cond), 0xc0 }); // setcc al
            try v.st(a, w, rax, d);
        },
        .movcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            const t = bs.src(o.c, n) orelse return false;
            const f = bs.src(o.e, n) orelse return false;
            try v.ldS(a, w, rax, f);
            try v.ldS(a, w, rcx, t);
            try v.ldS(a, w, rdx, x);
            try cmpWith(a, v, w, rdx, ys, rdi);
            try a.rr(w, &.{ 0x0f, 0x40 + cc(inst.cond) }, rax, rcx); // cmovcc rax, rcx
            try v.st(a, w, rax, d);
        },
        .brcond => {
            if (inst.cond == .never) return true;
            if (inst.cond == .always) {
                try a.toOp(&.{0xe9}, o.x);
                v.drop();
                return true;
            }
            const x = bs.src(o.a, n) orelse return false;
            const ys = bs.src(o.b, n) orelse return false;
            try v.ldS(a, w, rax, x);
            try cmpWith(a, v, w, rax, ys, rcx);
            try a.toOp(&.{ 0x0f, 0x80 + cc(inst.cond) }, o.x);
        },
        .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => {
            const src_n: usize = if (inst.op == .extu_i32_i64 or inst.op == .ext_i32_i64) 4 else 8;
            const dst_n: usize = 12 - src_n;
            const d = bs.at(o.d, dst_n) orelse return false;
            const s = bs.src(o.a, src_n) orelse return false;
            switch (s) {
                .i => |c| try a.movImm(rax, switch (inst.op) {
                    .extu_i32_i64, .extrl_i64_i32 => c & 0xffff_ffff,
                    .ext_i32_i64 => @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(c)))))),
                    .extrh_i64_i32 => c >> 32,
                    else => unreachable,
                }),
                .m => |m| switch (inst.op) {
                    .extu_i32_i64, .extrl_i64_i32 => try v.ld(a, false, rax, m),
                    .ext_i32_i64 => try a.opd(false, true, &.{0x63}, rax, v.get(m, 4)), // movsxd
                    .extrh_i64_i32 => {
                        var hi = m;
                        hi.disp += 4;
                        try a.load(false, rax, hi);
                    },
                    else => unreachable,
                },
            }
            try v.st(a, dst_n == 8, rax, d);
        },
        .extract, .sextract, .deposit => {
            const bits: u8 = if (w) 64 else 32;
            const p: u8 = inst.field.pos;
            const len: u8 = inst.field.len;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.src(o.a, n) orelse return false;
            const all: u64 = if (w) std.math.maxInt(u64) else std.math.maxInt(u32);
            const m: u64 = if (len >= bits) all else (@as(u64, 1) << @intCast(len)) - 1;
            const y = if (inst.op == .deposit) (bs.src(o.b, n) orelse return false) else undefined;
            try v.ldS(a, w, rax, x);
            switch (inst.op) {
                .extract => {
                    if (p != 0) try a.shiftImm(w, 5, rax, p);
                    if (len < bits) {
                        try a.movImm(rcx, m);
                        try a.rr(w, &.{0x21}, rcx, rax); // and rax, rcx
                    }
                },
                .sextract => {
                    if (bits - p - len != 0) try a.shiftImm(w, 4, rax, bits - p - len);
                    if (bits - len != 0) try a.shiftImm(w, 7, rax, bits - len);
                },
                .deposit => {
                    const fm = (m << @intCast(p)) & all;
                    try a.movImm(rcx, ~fm & all);
                    try a.rr(w, &.{0x21}, rcx, rax); // and rax, ~mask
                    try v.ldS(a, w, rdx, y);
                    if (p != 0) try a.shiftImm(w, 4, rdx, p);
                    try a.movImm(rcx, fm);
                    try a.rr(w, &.{0x21}, rcx, rdx); // and rdx, mask
                    try a.rr(w, &.{0x09}, rdx, rax); // or rax, rdx
                },
                else => unreachable,
            }
            try v.st(a, w, rax, d);
        },
        .ld => {
            // From memory: every write reached it, copies or not.
            const size = inst.mem.size.bytes();
            const d = bs.at(o.d, n) orelse return false;
            const s = bs.at(o.a, size) orelse return false;
            const sg = inst.mem.signed;
            switch (inst.mem.size) {
                .b => try a.mem(false, w and sg, &.{ 0x0f, if (sg) 0xbe else 0xb6 }, rax, s),
                .w => try a.mem(false, w and sg, &.{ 0x0f, if (sg) 0xbf else 0xb7 }, rax, s),
                .l => if (w and sg) try a.mem(false, true, &.{0x63}, rax, s) else try a.load(false, rax, s),
                .q => try a.load(true, rax, s),
                .o => return false,
            }
            try v.st(a, w, rax, d);
        },
        .st => {
            if (inst.mem.size == .o) return false;
            const size = inst.mem.size.bytes();
            const x = bs.src(o.b, n) orelse return false;
            const t = bs.at(o.a, size) orelse return false;
            try v.ldS(a, w, rax, x);
            switch (inst.mem.size) {
                .b => try a.mem(false, false, &.{0x88}, rax, t),
                .w => try a.mem(true, false, &.{0x89}, rax, t),
                .l => try a.store(false, rax, t),
                .q => try a.store(true, rax, t),
                .o => return false,
            }
            v.kill(t, size);
        },
        else => return false,
    }
    return true;
}

/// `cmp reg, y`: an immediate the instruction takes, else `y` as an
/// operand (a constant that does not fit put in `scratch`).
fn cmpWith(a: Asm, v: *Vals, w: bool, reg: Reg, y: Src, scratch: Reg) Allocator.Error!void {
    if (y == .i and (!w or fitsS32(y.i))) {
        try a.rr(w, &.{0x81}, 7, reg);
        try a.int(u32, @truncate(y.i));
        return;
    }
    try a.opd(false, w, &.{0x3b}, reg, try v.opdS(a, y, if (w) 8 else 4, scratch));
}

/// A guest load or store with the TLB's fast path inline: a naturally
/// aligned access (so it stays in its page) to a page the TLB holds with
/// the permission it needs goes straight to the host bytes; anything else
/// -- no TLB, a miss, a misaligned address, the first store to a page --
/// calls the step, which does all of it from the start. Little-endian
/// accesses only; unprivileged ones, and those that must be aligned to
/// more than their size, always call.
fn guest(a: Asm, bs: Bases, o: *const fast.Op, st: fast.Stepper, block: *const Block, inst: *const op.Inst, v: *Vals, k: *Insn) Allocator.Error!bool {
    const m = inst.mem;
    if (m.unpriv or m.size == .o or m.align_to > m.size.bytes()) return false;
    // Big-endian (MIPS BE, PLAN.md M29 SP-3): the same, the bytes swapped
    // in a register on the way.
    const be = m.endian == .big;
    const w = inst.ty == .i64;
    const n: usize = if (w) 8 else 4;
    const size = m.size.bytes();
    if (size > n) return false;
    const aw = block.temps.items[inst.args[0].index()].ty == .i64;
    const addr = bs.src(o.a, if (aw) 8 else 4) orelse return false;
    const store = inst.op == .guest_st;
    // A store's value may be a constant; a load's result is a temp.
    const val_src: Src = if (store) (bs.src(o.b, n) orelse return false) else .{ .m = bs.at(o.d, n) orelse return false };
    const val: M = switch (val_src) {
        .m => |at| at,
        .i => undefined, // a store's, which `val` is never used for
    };

    const E = interp.Tlb.Entry;
    const ents: i32 = @offsetOf(interp.Tlb, "entries");
    // rdx = env.tlb; null: the step.
    try a.load(true, rdx, .{ .base = r14, .disp = @offsetOf(interp.Env, "tlb") });
    try a.rr(true, &.{0x85}, rdx, rdx);
    const slow1 = try a.fwd(&.{ 0x0f, 0x84 });
    // rax = the address; misaligned: the step.
    try v.ldS(a, aw, rax, addr);
    var slow2: ?u32 = null;
    if (size > 1) {
        try a.byte(0xa8); // test al, size-1
        try a.byte(size - 1);
        slow2 = try a.fwd(&.{ 0x0f, 0x85 });
    }
    // rcx = page; rdi = &entries[(page ^ page >> bits) % size]
    try a.rr(true, &.{0x89}, rax, rcx); // mov rcx, rax
    try a.shiftImm(true, 5, rcx, interp.Tlb.page_shift);
    try a.rr(true, &.{0x89}, rcx, rdi); // mov rdi, rcx
    try a.shiftImm(true, 5, rdi, interp.Tlb.bits);
    try a.rr(true, &.{0x31}, rcx, rdi); // xor rdi, rcx
    try a.rr(false, &.{0x81}, 4, rdi); // and edi, size-1
    try a.int(u32, interp.Tlb.size - 1);
    try a.rr(true, &.{0x69}, rdi, rdi); // imul rdi, rdi, @sizeOf(Entry)
    try a.int(u32, @sizeOf(E));
    try a.rr(true, &.{0x01}, rdx, rdi); // add rdi, rdx
    // The tag, then the permission (and for a store, not its first).
    try a.mem(false, true, &.{0x3b}, rcx, .{ .base = rdi, .disp = ents + @offsetOf(E, "tag") }); // cmp rcx, [tag]
    const slow3 = try a.fwd(&.{ 0x0f, 0x85 });
    try a.mem(false, false, &.{0x80}, 7, .{ .base = rdi, .disp = ents + @as(i32, if (store) @offsetOf(E, "write") else @offsetOf(E, "read")) });
    try a.byte(0);
    const slow4 = try a.fwd(&.{ 0x0f, 0x84 });
    var slow5: ?u32 = null;
    if (store) {
        try a.mem(false, false, &.{0x80}, 7, .{ .base = rdi, .disp = ents + @offsetOf(E, "first_write") });
        try a.byte(0);
        slow5 = try a.fwd(&.{ 0x0f, 0x85 });
    }
    // rax = host + (addr & page mask)
    try a.rr(false, &.{0x81}, 4, rax); // and eax, page_size-1
    try a.int(u32, interp.Tlb.page_size - 1);
    try a.mem(false, true, &.{0x03}, rax, .{ .base = rdi, .disp = ents + @offsetOf(E, "host") }); // add rax, [host]
    const at = M{ .base = rax, .disp = 0 };
    if (store) {
        try v.ldS(a, w, rcx, val_src);
        if (be) switch (m.size) {
            .b, .o => {},
            .w => try a.bytes(&.{ 0x66, 0xc1, 0xc1, 0x08 }), // rol cx, 8
            .l => try a.bytes(&.{ 0x0f, 0xc9 }), // bswap ecx
            .q => try a.bytes(&.{ 0x48, 0x0f, 0xc9 }), // bswap rcx
        };
        switch (m.size) {
            .b => try a.mem(false, false, &.{0x88}, rcx, at),
            .w => try a.mem(true, false, &.{0x89}, rcx, at),
            .l => try a.store(false, rcx, at),
            .q => try a.store(true, rcx, at),
            .o => unreachable,
        }
    } else if (be and m.size != .b) {
        // Load the bytes as they are, swap them, then extend.
        const sg = m.signed;
        switch (m.size) {
            .w => {
                try a.mem(false, false, &.{ 0x0f, 0xb7 }, rax, at); // movzx eax, word [rax]
                try a.bytes(&.{ 0x66, 0xc1, 0xc0, 0x08 }); // rol ax, 8
                if (sg) {
                    try a.rr(w, &.{ 0x0f, 0xbf }, rax, rax); // movsx rax/eax, ax
                } else {
                    try a.rr(false, &.{ 0x0f, 0xb7 }, rax, rax); // movzx eax, ax
                }
            },
            .l => {
                try a.load(false, rax, at);
                try a.bytes(&.{ 0x0f, 0xc8 }); // bswap eax
                if (w and sg) try a.rr(true, &.{0x63}, rax, rax); // movsxd rax, eax
            },
            .q => {
                try a.load(true, rax, at);
                try a.bytes(&.{ 0x48, 0x0f, 0xc8 }); // bswap rax
            },
            .b, .o => unreachable,
        }
        try a.store(w, rax, val);
    } else {
        const sg = m.signed;
        switch (m.size) {
            .b => try a.mem(false, w and sg, &.{ 0x0f, if (sg) 0xbe else 0xb6 }, rax, at),
            .w => try a.mem(false, w and sg, &.{ 0x0f, if (sg) 0xbf else 0xb7 }, rax, at),
            .l => if (w and sg) try a.mem(false, true, &.{0x63}, rax, at) else try a.load(false, rax, at),
            .q => try a.load(true, rax, at),
            .o => unreachable,
        }
        try a.store(w, rax, val);
    }
    const done = try a.fwd(&.{0xe9});
    a.land(slow1);
    if (slow2) |x| a.land(x);
    a.land(slow3);
    a.land(slow4);
    if (slow5) |x| a.land(x);
    try k.store(a, true, false);
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
    // A load wrote its result to memory on either path.
    if (!store) v.kill(val, n);
    return true;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test {
    _ = a64;
}

test "machine code runs a block as the threaded form does" {
    if (!supported) return error.SkipZigTest;
    var cache = try Cache.init(1 << 20);
    defer cache.deinit(testing.allocator);
    try fast.checkAgainst(testing.allocator, 400, 0x5ee4, JitRunner{ .cache = &cache });
    try testing.expect(cache.blocks > 0);
}

test "a full cache resets, and stale code is not used" {
    if (!supported) return error.SkipZigTest;
    // One page: a handful of blocks fill it.
    try testing.expectError(error.OutOfMemory, Cache.init(Cache.max_size + 1));
    var cache = try Cache.init(page);
    defer cache.deinit(testing.allocator);
    try fast.checkAgainst(testing.allocator, 200, 0x7e5e7, JitRunner{ .cache = &cache });
    try testing.expect(cache.resets > 0);
}

test "machine code keeps the count, the budget and the place exact over a branch back across an insn_start" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    var cache = try Cache.init(1 << 20);
    defer cache.deinit(gpa);
    // A loop of one instruction the verifier would not pass (a branch
    // back over its `insn_start`): `lazyInsns` says no, and `Run`'s place
    // is written at every `insn_start`. The helper stops at 7.
    const H = struct {
        fn step(_: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
            if (args[0] == 7) return error.Stop;
            return args[0] + 1;
        }
        const helpers = [_]interp.Helper{step};
        fn noMem(_: *anyopaque, _: u64, _: interp.AccessInfo) interp.MemError!u64 {
            return interp.MemError.Unmapped;
        }
        fn noStore(_: *anyopaque, _: u64, _: interp.AccessInfo, _: u64) interp.MemError!void {
            return interp.MemError.Unmapped;
        }
    };
    var b = Block.init(gpa);
    defer b.deinit();
    const g = try b.addGlobal("g", .i32, 0);
    const seven = try b.constant(.i32, 7);
    try b.insnStart(0x100, 1);
    const top = try b.newLabel();
    try b.setLabel(top);
    try b.insnStart(0x104, 2);
    try b.callHelper(0, .i32, g, &.{g}, .{});
    try b.brcond(.i32, .ne, g, seven, top);
    try b.insnStart(0x108, 3);
    try b.callHelper(0, .i32, g, &.{g}, .{});
    try b.exitTb(1);
    for ([_]?u64{ null, 0, 1, 2, 3, 4, 5, 6 }) |budget| {
        var s1 = [_]u8{ 3, 0, 0, 0, 0, 0, 0, 0 };
        var s2 = s1;
        var dummy: u8 = 0;
        const mem = interp.Memory{ .ctx = &dummy, .load = H.noMem, .store = H.noStore };
        var e1 = interp.Env{ .state = &s1, .memory = mem, .budget = budget, .helpers = &H.helpers };
        var scratch: [16]u64 = undefined;
        const x1 = try interp.run(&b, &e1, &scratch);
        var code = try fast.compile(gpa, &b, &s2);
        defer code.deinit(gpa);
        try testing.expect(!lazyInsns(&code, &b));
        var e2 = interp.Env{ .state = &s2, .memory = mem, .budget = budget, .helpers = &H.helpers };
        const x2 = try (JitRunner{ .cache = &cache }).run(&code, &b, &e2);
        try testing.expectEqualDeep(x1, x2);
        try testing.expectEqualSlices(u8, &s1, &s2);
        try testing.expectEqual(e1.retired, e2.retired);
        try testing.expectEqual(e1.budget, e2.budget);
    }
}

const JitRunner = struct {
    cache: *Cache,
    pub fn run(self: JitRunner, code: *fast.Code, b: *const Block, env: *interp.Env) interp.Error!interp.Exit {
        self.cache.compile(testing.allocator, code, b, 0) catch @panic("jit: compile failed");
        const e = self.cache.entry(code) orelse return fast.run(code, b, env);
        return @import("jit.zig").run(e, code, b, env);
    }
};
