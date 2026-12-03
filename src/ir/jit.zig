//! Machine code for the compact form (M12.P S4): an x86-64 emitter and the
//! code cache it writes into.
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
//! The cache is one reserved range of address space, committed page by
//! page as code is written. Never writable and executable at once: the
//! pages a block is written into are made read-write, written, and made
//! read-execute again before anything runs. When the cache is full it is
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

/// Machine code is generated only for x86-64 Linux hosts (System V).
pub const supported = builtin.cpu.arch == .x86_64 and builtin.os.tag == .linux;

const page = std.heap.page_size_min;

pub const Cache = struct {
    mem: []align(page) u8,
    /// Bytes written since the last reset.
    used: usize = 0,
    /// Moves on at every reset; a `Code` whose `jit_gen` differs has no
    /// machine code.
    gen: u32 = 1,
    /// For `--engine-stats`.
    blocks: u64 = 0,
    resets: u64 = 0,
    /// The emitter's buffer, reused.
    buf: std.ArrayList(u8) = .empty,
    fixups: std.ArrayList(Fixup) = .empty,
    labels: std.ArrayList(u32) = .empty,

    const Fixup = struct { at: u32, op: u32 };

    pub const Error = error{ Unsupported, OutOfMemory };

    /// Reserve `size` bytes of address space (rounded up to pages), none of
    /// it committed.
    pub fn init(size: usize) Error!Cache {
        if (!supported) return error.Unsupported;
        const len = std.mem.alignForward(usize, @max(size, page), page);
        const m = std.posix.mmap(null, len, .{}, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true }, -1, 0) catch return error.OutOfMemory;
        return .{ .mem = m };
    }

    pub fn deinit(self: *Cache, gpa: Allocator) void {
        std.posix.munmap(self.mem);
        self.buf.deinit(gpa);
        self.fixups.deinit(gpa);
        self.labels.deinit(gpa);
        self.* = undefined;
    }

    /// Drop every block's machine code at once.
    pub fn reset(self: *Cache) void {
        self.used = 0;
        self.gen +%= 1;
        if (self.gen == 0) self.gen = 1;
        self.resets += 1;
        // Give the pages back; they come back zeroed and inaccessible.
        _ = std.os.linux.mprotect(self.mem.ptr, self.mem.len, .{});
        std.posix.madvise(self.mem.ptr, self.mem.len, std.posix.MADV.DONTNEED) catch {};
    }

    /// The machine code of `code`, if it has some in this generation.
    pub fn entry(self: *const Cache, code: *const fast.Code) ?*const fast.Entry {
        if (code.jit_gen != self.gen) return null;
        return code.jit;
    }

    /// Compile `code` and record its entry in it. Resets the cache once if
    /// it is full; a block too big for an empty cache stays compact.
    pub fn compile(self: *Cache, gpa: Allocator, code: *fast.Code, block: *const Block) Error!void {
        self.buf.clearRetainingCapacity();
        try emit(self, gpa, code, block);
        const n = self.buf.items.len;
        if (n > self.mem.len) return;
        if (self.used + n > self.mem.len) self.reset();
        const at = self.used;
        // W^X: the pages this lands on are writable only while it is copied.
        const lo = std.mem.alignBackward(usize, at, page);
        const hi = std.mem.alignForward(usize, at + n, page);
        if (std.os.linux.mprotect(self.mem.ptr + lo, hi - lo, .{ .READ = true, .WRITE = true }) != 0) return error.OutOfMemory;
        @memcpy(self.mem[at..][0..n], self.buf.items);
        if (std.os.linux.mprotect(self.mem.ptr + lo, hi - lo, .{ .READ = true, .EXEC = true }) != 0) @panic("jit: cannot make the code cache executable");
        // The next block starts 16-aligned.
        self.used = std.mem.alignForward(usize, at + n, 16);
        code.jit = @ptrCast(@alignCast(self.mem.ptr + at)); // 16-aligned (above); x86-64 needs no cast, aarch64 does
        code.jit_gen = self.gen;
        self.blocks += 1;
    }
};

/// Run `code` through its machine code (`entry`) against `env`, as
/// `fast.run` runs it through the threaded form.
pub fn run(e: *const fast.Entry, code: *const fast.Code, block: *const Block, env: *interp.Env) interp.Error!interp.Exit {
    std.debug.assert(env.state.ptr == code.state);
    var r = fast.Run{ .env = env, .block = block, .code = code, .cur = .{ .pc = block.pc } };
    r.jit_slow = env.budget != null or env.on_retire != null;
    e(&r);
    if (r.err) |err| return err;
    return r.exit;
}

// -- x86-64 -------------------------------------------------------------------
//
// Register use: rbx holds the `*Run`, r12 the CPU state, r13 the block's
// frame and r14 the `Env` -- all callee-saved, so they survive the calls
// to steps. Every operand of an op is in the state or the frame, so it is
// `[r12 + disp32]` or `[r13 + disp32]`; rax, rcx, rdx and rdi are scratch,
// rdi and rsi carry a step's arguments, and rsi and r8-r11 hold copies of
// recently written operands (`Vals`). Four pushes and an 8-byte
// adjustment keep the stack 16-aligned at every call.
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
const rsi: Reg = 6;
const rdi: Reg = 7;
const r12: Reg = 12;
const r13: Reg = 13;
const r14: Reg = 14;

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

const Bases = struct {
    state: usize,
    state_len: usize,
    frame: usize,
    frame_len: usize,

    /// Where an operand pointer is, as `[r12|r13 + disp]`.
    fn at(self: Bases, p: [*]u8, size: usize) ?M {
        const x = @intFromPtr(p);
        if (x >= self.state and x - self.state + size <= self.state_len) return .{ .base = r12, .disp = @intCast(x - self.state) };
        if (x >= self.frame and x - self.frame + size <= self.frame_len) return .{ .base = r13, .disp = @intCast(x - self.frame) };
        return null;
    }
};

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

    /// Store `reg` to `m` and keep the copy.
    fn st(v: *Vals, a: Asm, w: bool, reg: Reg, m: M) Allocator.Error!void {
        try a.store(w, reg, m);
        try v.put(a, m, if (w) 8 else 4, reg);
    }
};

fn emit(c: *Cache, gpa: Allocator, code: *const fast.Code, block: *const Block) Allocator.Error!void {
    const a = Asm{ .c = c, .gpa = gpa };
    c.fixups.clearRetainingCapacity();
    c.labels.clearRetainingCapacity();
    try c.labels.resize(gpa, code.ops.len);
    const bases = Bases{
        .state = @intFromPtr(code.state),
        .state_len = code.state_len,
        .frame = @intFromPtr(code.frame.ptr),
        .frame_len = code.frame.len * 8,
    };

    // Prologue.
    try a.bytes(&.{
        0x53, // push rbx
        0x41, 0x54, // push r12
        0x41, 0x55, // push r13
        0x41, 0x56, // push r14
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x48, 0x89, 0xfb, // mov rbx, rdi
    });
    // Where a chained jump enters (`chain_entry`): the stack and rbx are
    // the caller's, the bases this block's own.
    std.debug.assert(a.pos() == chain_entry);
    try a.rex(true, 0, r12, false);
    try a.byte(0xb8 + @as(u8, r12 & 7));
    try a.int(u64, bases.state);
    try a.rex(true, 0, r13, false);
    try a.byte(0xb8 + @as(u8, r13 & 7));
    try a.int(u64, bases.frame);
    try a.load(true, r14, .{ .base = rbx, .disp = @offsetOf(fast.Run, "env") });

    // Ops something jumps to: no register copies survive into them.
    const is_target = try gpa.alloc(bool, code.ops.len + 1);
    defer gpa.free(is_target);
    @memset(is_target, false);
    for (code.ops, code.steps) |o, st| {
        if (st.flow == .jump or st.flow == .branch) is_target[o.x] = true;
    }
    var v = Vals{};
    for (code.ops, code.steps, 0..) |*o, st, i| {
        c.labels.items[i] = a.pos();
        if (is_target[i]) v.drop();
        if (st.flow == .jump) {
            try a.toOp(&.{0xe9}, o.x);
            v.drop();
            continue;
        }
        if (st.native) {
            const inst = &block.insts.items[st.inst];
            if (inst.op == .insn_start) {
                try insnStart(a, o, st, &v);
                continue;
            }
            if (try inline1(a, bases, o, inst, &v)) continue;
            if ((inst.op == .guest_ld or inst.op == .guest_st) and try guest(a, bases, o, st, block, inst, &v)) continue;
            if (inst.op == .goto_tb or inst.op == .lookup_and_goto_ptr) {
                try gotoTb(a, o, st, if (inst.op == .goto_tb) @intCast(inst.imm & 1) else 2);
                v.drop();
                continue;
            }
        }
        try callStep(a, o, st);
        v.drop();
    }
    const out: u32 = a.pos();
    try a.bytes(&.{
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0x41, 0x5e, // pop r14
        0x41, 0x5d, // pop r13
        0x41, 0x5c, // pop r12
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
/// place, and its epilogue is the one every block shares), at the loads of
/// the state, frame and `Env` bases (M12.P S4 step 5).
pub const chain_entry = 14;

/// `goto_tb n` (or `lookup_and_goto_ptr`, n = 2): its step (which counts
/// the last instruction retired and sets the exit), then, if the engine
/// allows chaining, ask it where to go:
/// the next block's machine code, entered at `chain_entry`, or out.
fn gotoTb(a: Asm, o: *const fast.Op, st: fast.Stepper, n: u32) Allocator.Error!void {
    try a.bytes(&.{ 0x48, 0xbf });
    try a.int(u64, @intFromPtr(o));
    try a.bytes(&.{ 0x48, 0x89, 0xde, 0x48, 0xb8 });
    try a.int(u64, @intFromPtr(st.s));
    try a.bytes(&.{ 0xff, 0xd0 });
    // mov rax, [r14+chain]; test rax, rax; jz out
    try a.load(true, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "chain") });
    try a.rr(true, &.{0x85}, rax, rax);
    try a.toOp(&.{ 0x0f, 0x84 }, out_label);
    // mov rdi, rbx; mov esi, n; call rax; test rax, rax; jz out; jmp rax
    try a.bytes(&.{ 0x48, 0x89, 0xdf, 0xbe });
    try a.int(u32, n);
    try a.bytes(&.{ 0xff, 0xd0 });
    try a.rr(true, &.{0x85}, rax, rax);
    try a.toOp(&.{ 0x0f, 0x84 }, out_label);
    try a.bytes(&.{ 0xff, 0xe0 });
}

/// Call the op's step and do the control its flow can need.
fn callStep(a: Asm, o: *const fast.Op, st: fast.Stepper) Allocator.Error!void {
    // mov rdi, imm64 (the op); mov rsi, rbx; mov rax, imm64 (the step); call rax
    try a.bytes(&.{ 0x48, 0xbf });
    try a.int(u64, @intFromPtr(o));
    try a.bytes(&.{ 0x48, 0x89, 0xde, 0x48, 0xb8 });
    try a.int(u64, @intFromPtr(st.s));
    try a.bytes(&.{ 0xff, 0xd0 });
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

/// `insn_start`: inline when there is no budget, no retire hook and no
/// pending interrupt request -- count the previous instruction retired,
/// note where this one is -- else the step, which does all of it.
fn insnStart(a: Asm, o: *const fast.Op, st: fast.Stepper, v: *Vals) Allocator.Error!void {
    const run_slow = M{ .base = rbx, .disp = @offsetOf(fast.Run, "jit_slow") };
    const in_insn = M{ .base = rbx, .disp = @offsetOf(fast.Run, "in_insn") };
    const cur = @offsetOf(fast.Run, "cur");
    // cmp byte [rbx+jit_slow], 0; jne slow
    try a.mem(false, false, &.{0x80}, 7, run_slow);
    try a.byte(0);
    const slow1 = try a.fwd(&.{ 0x0f, 0x85 });
    // mov rax, [r14+exit_request]; test rax, rax; jz fast; cmp byte [rax], 0; jne slow
    try a.load(true, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "exit_request") });
    try a.rr(true, &.{0x85}, rax, rax);
    const fast1 = try a.fwd(&.{ 0x0f, 0x84 });
    try a.mem(false, false, &.{0x80}, 7, .{ .base = rax, .disp = 0 });
    try a.byte(0);
    const slow2 = try a.fwd(&.{ 0x0f, 0x85 });
    a.land(fast1);
    // retired += in_insn + merged
    try a.mem(false, false, &.{ 0x0f, 0xb6 }, rax, in_insn); // movzx eax, byte [in_insn]
    if (o.y != 0) {
        try a.bytes(&.{ 0x48, 0x05 }); // add rax, imm32
        try a.int(u32, o.y);
    }
    try a.mem(false, true, &.{0x01}, rax, .{ .base = r14, .disp = @offsetOf(interp.Env, "retired") });
    // cur = .{ pc, extra, op }
    try a.movImm(rax, o.imm);
    try a.store(true, rax, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "pc") });
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "extra") });
    try a.int(u32, o.extra);
    try a.mem(false, false, &.{0xc7}, 0, .{ .base = rbx, .disp = cur + @offsetOf(interp.Loc, "op") });
    try a.int(u32, o.x);
    // in_insn = true
    try a.mem(false, false, &.{0xc6}, 0, in_insn);
    try a.byte(1);
    const done = try a.fwd(&.{0xe9});
    a.land(slow1);
    a.land(slow2);
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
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
            const s = bs.at(o.a, 8) orelse return false;
            try v.ld(a, true, rax, s);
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
            const s = bs.at(o.a, n) orelse return false;
            try v.ld(a, w, rax, s);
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
            const x = bs.at(o.a, n) orelse return false;
            const y = v.get(bs.at(o.b, n) orelse return false, n);
            try v.ld(a, w, rax, x);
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
            try v.st(a, w, rax, d);
        },
        .shl, .shr, .sar, .rotl, .rotr => {
            // The hardware masks the count to 5 or 6 bits: `b % bits`, as
            // the compact form computes it.
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.at(o.a, n) orelse return false;
            const y = bs.at(o.b, 4) orelse return false;
            try v.ld(a, w, rax, x);
            try v.ld(a, false, rcx, y);
            const ext: u3 = switch (inst.op) {
                .shl => 4,
                .shr => 5,
                .sar => 7,
                .rotl => 0,
                .rotr => 1,
                else => unreachable,
            };
            try a.rr(w, &.{0xd3}, ext, rax);
            try v.st(a, w, rax, d);
        },
        .setcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.at(o.a, n) orelse return false;
            const y = v.get(bs.at(o.b, n) orelse return false, n);
            try v.ld(a, w, rcx, x);
            try a.rr(false, &.{0x31}, rax, rax); // xor eax, eax
            try a.opd(false, w, &.{0x3b}, rcx, y); // cmp rcx, y
            try a.bytes(&.{ 0x0f, 0x90 + cc(inst.cond), 0xc0 }); // setcc al
            try v.st(a, w, rax, d);
        },
        .movcond => {
            if (inst.cond == .never or inst.cond == .always) return false;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.at(o.a, n) orelse return false;
            const y = v.get(bs.at(o.b, n) orelse return false, n);
            const t = bs.at(o.c, n) orelse return false;
            const f = bs.at(o.e, n) orelse return false;
            try v.ld(a, w, rax, f);
            try v.ld(a, w, rcx, t);
            try v.ld(a, w, rdx, x);
            try a.opd(false, w, &.{0x3b}, rdx, y);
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
            const x = bs.at(o.a, n) orelse return false;
            const y = v.get(bs.at(o.b, n) orelse return false, n);
            try v.ld(a, w, rax, x);
            try a.opd(false, w, &.{0x3b}, rax, y);
            try a.toOp(&.{ 0x0f, 0x80 + cc(inst.cond) }, o.x);
        },
        .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => {
            const src_n: usize = if (inst.op == .extu_i32_i64 or inst.op == .ext_i32_i64) 4 else 8;
            const dst_n: usize = 12 - src_n;
            const d = bs.at(o.d, dst_n) orelse return false;
            var s = bs.at(o.a, src_n) orelse return false;
            switch (inst.op) {
                .extu_i32_i64, .extrl_i64_i32 => try v.ld(a, false, rax, s),
                .ext_i32_i64 => try a.opd(false, true, &.{0x63}, rax, v.get(s, 4)), // movsxd
                .extrh_i64_i32 => {
                    s.disp += 4;
                    try a.load(false, rax, s);
                },
                else => unreachable,
            }
            try v.st(a, dst_n == 8, rax, d);
        },
        .extract, .sextract, .deposit => {
            const bits: u8 = if (w) 64 else 32;
            const p: u8 = inst.field.pos;
            const len: u8 = inst.field.len;
            const d = bs.at(o.d, n) orelse return false;
            const x = bs.at(o.a, n) orelse return false;
            const all: u64 = if (w) std.math.maxInt(u64) else std.math.maxInt(u32);
            const m: u64 = if (len >= bits) all else (@as(u64, 1) << @intCast(len)) - 1;
            const y = if (inst.op == .deposit) (bs.at(o.b, n) orelse return false) else undefined;
            try v.ld(a, w, rax, x);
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
                    try v.ld(a, w, rdx, y);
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
            const x = bs.at(o.b, n) orelse return false;
            const t = bs.at(o.a, size) orelse return false;
            try v.ld(a, w, rax, x);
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

/// A guest load or store with the TLB's fast path inline: a naturally
/// aligned access (so it stays in its page) to a page the TLB holds with
/// the permission it needs goes straight to the host bytes; anything else
/// -- no TLB, a miss, a misaligned address, the first store to a page --
/// calls the step, which does all of it from the start. Little-endian
/// accesses only; unprivileged ones, and those that must be aligned to
/// more than their size, always call.
fn guest(a: Asm, bs: Bases, o: *const fast.Op, st: fast.Stepper, block: *const Block, inst: *const op.Inst, v: *Vals) Allocator.Error!bool {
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
    const addr = bs.at(o.a, if (aw) 8 else 4) orelse return false;
    const store = inst.op == .guest_st;
    const val = bs.at(if (store) o.b else o.d, n) orelse return false;

    const E = interp.Tlb.Entry;
    const ents: i32 = @offsetOf(interp.Tlb, "entries");
    // rdx = env.tlb; null: the step.
    try a.load(true, rdx, .{ .base = r14, .disp = @offsetOf(interp.Env, "tlb") });
    try a.rr(true, &.{0x85}, rdx, rdx);
    const slow1 = try a.fwd(&.{ 0x0f, 0x84 });
    // rax = the address; misaligned: the step.
    try v.ld(a, aw, rax, addr);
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
        try v.ld(a, w, rcx, val);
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
    try callStep(a, o, st);
    try v.reload(a);
    a.land(done);
    // A load wrote its result to memory on either path.
    if (!store) v.kill(val, n);
    return true;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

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
    var cache = try Cache.init(page);
    defer cache.deinit(testing.allocator);
    try fast.checkAgainst(testing.allocator, 200, 0x7e5e7, JitRunner{ .cache = &cache });
    try testing.expect(cache.resets > 0);
}

const JitRunner = struct {
    cache: *Cache,
    pub fn run(self: JitRunner, code: *fast.Code, b: *const Block, env: *interp.Env) interp.Error!interp.Exit {
        self.cache.compile(testing.allocator, code, b) catch @panic("jit: compile failed");
        const e = self.cache.entry(code) orelse return fast.run(code, b, env);
        return @import("jit.zig").run(e, code, b, env);
    }
};
