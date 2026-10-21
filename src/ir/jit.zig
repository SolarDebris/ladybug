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
    pub fn compile(self: *Cache, gpa: Allocator, code: *fast.Code) Error!void {
        self.buf.clearRetainingCapacity();
        try emit(self, gpa, code);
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
        code.jit = @ptrCast(self.mem.ptr + at);
        code.jit_gen = self.gen;
        self.blocks += 1;
    }
};

/// Run `code` through its machine code (`entry`) against `env`, as
/// `fast.run` runs it through the threaded form.
pub fn run(e: *const fast.Entry, code: *const fast.Code, block: *const Block, env: *interp.Env) interp.Error!interp.Exit {
    std.debug.assert(env.state.ptr == code.state);
    var r = fast.Run{ .env = env, .block = block, .code = code, .cur = .{ .pc = block.pc } };
    e(&r);
    if (r.err) |err| return err;
    return r.exit;
}

// -- x86-64 -------------------------------------------------------------------
//
// Register use: rbx holds the `*Run` (callee-saved, so it survives the
// steps); rdi and rsi carry a step's arguments, rax its result and the
// address it is called through. One push keeps the stack 16-aligned at
// every call.

fn emit(c: *Cache, gpa: Allocator, code: *const fast.Code) Allocator.Error!void {
    const b = &c.buf;
    c.fixups.clearRetainingCapacity();
    c.labels.clearRetainingCapacity();
    try c.labels.resize(gpa, code.ops.len);

    try b.appendSlice(gpa, &.{
        0x53, // push rbx
        0x48, 0x89, 0xfb, // mov rbx, rdi
    });
    for (code.ops, code.steps, 0..) |*o, st, i| {
        c.labels.items[i] = @intCast(b.items.len);
        if (st.flow == .jump) {
            try jmp(c, gpa, 0xe9, o.x);
            continue;
        }
        // mov rdi, imm64 (the op); mov rsi, rbx; mov rax, imm64 (the step); call rax
        try b.appendSlice(gpa, &.{ 0x48, 0xbf });
        try imm64(b, gpa, @intFromPtr(o));
        try b.appendSlice(gpa, &.{ 0x48, 0x89, 0xde, 0x48, 0xb8 });
        try imm64(b, gpa, @intFromPtr(st.s));
        try b.appendSlice(gpa, &.{ 0xff, 0xd0 });
        switch (st.flow) {
            .next => {},
            .may_stop => {
                // test eax, eax; jnz out
                try b.appendSlice(gpa, &.{ 0x85, 0xc0 });
                try jcc(c, gpa, 0x85, out_label);
            },
            .branch => {
                try b.appendSlice(gpa, &.{ 0x85, 0xc0 });
                try jcc(c, gpa, 0x85, o.x);
            },
            .exit => try jmp(c, gpa, 0xe9, out_label),
            .jump => unreachable,
        }
    }
    // Falling off the end cannot happen in a verified block (it ends in an
    // exit), but leave cleanly if it did.
    const out: u32 = @intCast(b.items.len);
    try b.appendSlice(gpa, &.{
        0x5b, // pop rbx
        0xc3, // ret
    });
    for (c.fixups.items) |f| {
        const target = if (f.op == out_label) out else c.labels.items[f.op];
        const rel: i32 = @intCast(@as(i64, target) - @as(i64, f.at + 4));
        std.mem.writeInt(i32, b.items[f.at..][0..4], rel, .little);
    }
}

const out_label = std.math.maxInt(u32);

fn imm64(b: *std.ArrayList(u8), gpa: Allocator, v: u64) Allocator.Error!void {
    var x: [8]u8 = undefined;
    std.mem.writeInt(u64, &x, v, .little);
    try b.appendSlice(gpa, &x);
}

/// jmp rel32 to op `target` (or `out_label`).
fn jmp(c: *Cache, gpa: Allocator, opc: u8, target: u32) Allocator.Error!void {
    try c.buf.append(gpa, opc);
    try c.fixups.append(gpa, .{ .at = @intCast(c.buf.items.len), .op = target });
    try c.buf.appendNTimes(gpa, 0, 4);
}

/// jcc rel32 (0x0f, `cc`) to op `target` (or `out_label`).
fn jcc(c: *Cache, gpa: Allocator, cc: u8, target: u32) Allocator.Error!void {
    try c.buf.appendSlice(gpa, &.{ 0x0f, cc });
    try c.fixups.append(gpa, .{ .at = @intCast(c.buf.items.len), .op = target });
    try c.buf.appendNTimes(gpa, 0, 4);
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
        self.cache.compile(testing.allocator, code) catch @panic("jit: compile failed");
        const e = self.cache.entry(code) orelse return fast.run(code, b, env);
        return @import("jit.zig").run(e, code, b, env);
    }
};
