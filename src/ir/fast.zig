//! The compact execution form: a verified block compiled to an array of
//! small records, each naming its handler and its operands as direct
//! pointers -- into the block's own frame for temps and constants, into the
//! CPU state for globals -- and run by tail-calling from one handler to the
//! next. Nothing is looked up while it runs: no temp table, no operand kind,
//! no opcode switch.
//!
//! The common scalar ops get their own handlers, specialised by type (and
//! condition, size, signedness) at compile time. Everything else -- the FP,
//! vector, double-width and exclusive ops, helper calls, v128 moves -- runs
//! through `interp.exec`, the interpreter's own code, on the same frame
//! (slot n is temp n, as in the interpreter's scratch). Results are the
//! interpreter's by construction for the fallback, and by the same
//! definitions for the rest; tools/optcheck.py compares whole runs.
//!
//! The engine uses it only where it uses the optimised block: no tracing,
//! no taint, a budget that does not end inside the block. An i32 written to
//! a frame slot writes 4 bytes; `interp.get` masks, so the fallback never
//! sees the stale upper half. A little-endian host is assumed (the frame's
//! low half is its first 4 bytes).

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const op = @import("op.zig");
const block_mod = @import("block.zig");
const interp = @import("interp.zig");
const Block = block_mod.Block;
const Inst = op.Inst;
const Opcode = op.Opcode;
const Cond = op.Cond;
const TempRef = op.TempRef;

comptime {
    if (builtin.cpu.arch.endian() != .little) @compileError("the compact form assumes a little-endian host");
}

const Exit = interp.Exit;

/// Threaded by guaranteed tail calls where the backend has them (LLVM:
/// release builds); the self-hosted backend makes ordinary calls, one
/// frame per op run, which a lifted block (no loops) keeps shallow.
const tail: std.builtin.CallModifier = if (builtin.zig_backend == .stage2_llvm) .always_tail else .auto;
const Err = interp.Error;
const P = [*]u8;

/// A handler does its op and tail-calls the next one, or stores the
/// block's exit (or an error) in `Run` and returns. The return type is
/// void so the tail calls stay tail calls (a large result would travel
/// through memory LLVM cannot forward).
pub const Handler = fn (ip: [*]const Op, r: *Run) void;

/// One op's work alone, callable from generated code (`ir.jit`): it does
/// the op and says what follows -- `go_next`, `go_stop` (the exit or error
/// is in `Run`) or `go_jump` (to op `x`). Every `Handler` is one of these
/// inlined into the threading (`thread`), so the two cannot differ.
pub const Step = fn (o: *const Op, r: *Run) callconv(.c) u32;
pub const go_next: u32 = 0;
pub const go_stop: u32 = 1;
pub const go_jump: u32 = 2;

/// What a step can return, for a caller that wants to test only what it
/// must.
pub const Flow = enum {
    /// Always `go_next`.
    next,
    /// `go_next` or `go_stop`.
    may_stop,
    /// `go_next` or `go_jump`.
    branch,
    /// Always `go_jump`.
    jump,
    /// Always `go_stop`.
    exit,
};

/// An op's two forms: the threaded handler and the step it is made of.
pub const Impl = struct { h: *const Handler, s: *const Step, flow: Flow };

fn impl(comptime s: Step, comptime flow: Flow) Impl {
    const H = struct {
        fn h(ip: [*]const Op, r: *Run) void {
            switch (@call(.always_inline, s, .{ &ip[0], r })) {
                go_next => return next(ip, r),
                go_jump => {
                    const t = r.code.ops.ptr + ip[0].x;
                    return @call(tail, t[0].h, .{ t, r });
                },
                else => return,
            }
        }
    };
    return .{ .h = &H.h, .s = &s, .flow = flow };
}

pub const Op = struct {
    h: *const Handler,
    d: P = undefined,
    a: P = undefined,
    b: P = undefined,
    c: P = undefined,
    e: P = undefined,
    imm: u64 = 0,
    extra: u32 = 0,
    /// Branch target (op index), field position, or the source
    /// instruction's index in the block (`Loc.op`: for a boundary, an
    /// access, a fallback).
    x: u32 = 0,
    /// Field length; merged boundaries.
    y: u32 = 0,
    mem: op.MemOp = .{},
};

pub const Run = struct {
    env: *interp.Env,
    block: *const Block,
    code: *const Code,
    cur: interp.Loc,
    in_insn: bool = false,
    exit: Exit = .{ .exit_tb = 0 },
    err: ?Err = null,
    /// Machine code (`ir.jit`) only. It keeps the budget in a register
    /// while it runs and writes it back through `left` around every call
    /// and at its exit: the `Env`'s budget, or `spare_left` when there is
    /// none. It takes `insn_start`'s inline path only while `slow` reads
    /// false: the `Env`'s exit request, or a constant (true when a retire
    /// hook wants every instruction's step).
    left: *u64 = undefined,
    spare_left: u64 = std.math.maxInt(u64),
    slow: *const bool = undefined,
};

/// `Code.sites`: no patchable jump for that exit.
pub const no_site = std.math.maxInt(u32);

pub const Code = struct {
    ops: []Op,
    /// Slot n is temp n: constants filled in once, temps and locals written
    /// as it runs.
    frame: []u64,
    /// The CPU state the global pointers point into, and its length.
    state: [*]u8,
    state_len: usize,
    /// The frame is another `Code`'s (an exit epilogue runs on its block's
    /// temps): not freed with this one.
    shared_frame: bool = false,
    /// Per op, the step it is made of and what it can return: what
    /// `ir.jit` compiles from.
    steps: []Stepper,
    /// Machine code for this block (`ir.jit`), valid while the code cache
    /// is still in generation `jit_gen`. Its bytes belong to the cache.
    jit: ?*const Entry = null,
    jit_gen: u32 = 0,
    /// Per direct exit (`goto_tb` 0 and 1), where in the machine code its
    /// patchable jump is (`ir.jit.site_len` bytes from `jit`), or
    /// `no_site`: the slot is not in the block, or is in it more than once.
    sites: [2]u32 = .{ no_site, no_site },
    /// Runs in this form since it was compiled (or since its machine code
    /// went with a cache reset), up to the JIT's threshold.
    runs: u32 = 0,

    pub fn deinit(self: *Code, gpa: Allocator) void {
        gpa.free(self.ops);
        gpa.free(self.steps);
        if (!self.shared_frame) gpa.free(self.frame);
        self.* = undefined;
    }
};

pub const Stepper = struct {
    s: *const Step,
    flow: Flow,
    /// The instruction it was compiled from (its index in the block).
    inst: u32,
    /// The op has a handler of its own (not the interpreter's fallback),
    /// so its operands are the pointers in its `Op`.
    native: bool,
};

/// A block's machine code: runs `r.code` from its first op, leaving the
/// exit (or the error) in `r` as the threaded form does.
pub const Entry = fn (r: *Run) callconv(.c) void;

/// Run `code`, compiled from `block`, against `env` (whose state must be
/// the one it was compiled for).
pub fn run(code: *const Code, block: *const Block, env: *interp.Env) Err!Exit {
    std.debug.assert(env.state.ptr == code.state);
    var r = Run{ .env = env, .block = block, .code = code, .cur = .{ .pc = block.pc } };
    code.ops[0].h(code.ops.ptr, &r);
    if (r.err) |e| return e;
    return r.exit;
}

// -- operand access -----------------------------------------------------------

inline fn rd(comptime T: type, p: P) T {
    return std.mem.readInt(T, p[0..@sizeOf(T)], .little);
}

inline fn wr(comptime T: type, p: P, v: T) void {
    std.mem.writeInt(T, p[0..@sizeOf(T)], v, .little);
}

inline fn next(ip: [*]const Op, r: *Run) void {
    return @call(tail, ip[1].h, .{ ip + 1, r });
}

fn Signed(comptime T: type) type {
    return if (T == u32) i32 else i64;
}

fn condHolds(comptime T: type, comptime c: Cond, a: T, b: T) bool {
    const S = Signed(T);
    return switch (c) {
        .never => false,
        .always => true,
        .eq => a == b,
        .ne => a != b,
        .ltu => a < b,
        .geu => a >= b,
        .leu => a <= b,
        .gtu => a > b,
        .lt => @as(S, @bitCast(a)) < @as(S, @bitCast(b)),
        .ge => @as(S, @bitCast(a)) >= @as(S, @bitCast(b)),
        .le => @as(S, @bitCast(a)) <= @as(S, @bitCast(b)),
        .gt => @as(S, @bitCast(a)) > @as(S, @bitCast(b)),
    };
}

// -- handlers -----------------------------------------------------------------

fn sInsnStart(ip: *const Op, r: *Run) callconv(.c) u32 {
    const o = ip;
    const env = r.env;
    if (r.in_insn) interp.retire(env, r.cur);
    env.retired += o.y;
    r.cur = .{ .pc = o.imm, .extra = o.extra, .op = o.x };
    if (env.exit_request) |f| if (f.*) {
        f.* = false;
        if (r.in_insn) {
            r.exit = .{ .interrupted = r.cur };
            return go_stop;
        }
    };
    if (env.budget) |*left| {
        if (left.* == 0) {
            r.exit = .{ .budget = r.cur };
            return go_stop;
        }
        left.* -|= 1 + @as(u64, o.y);
    }
    r.in_insn = true;
    return go_next;
}

fn sExitTb(ip: *const Op, r: *Run) callconv(.c) u32 {
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .{ .exit_tb = ip.imm };
    return go_stop;
}

fn sGotoTb(ip: *const Op, r: *Run) callconv(.c) u32 {
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .{ .goto_tb = ip.imm };
    return go_stop;
}

fn sLookup(ip: *const Op, r: *Run) callconv(.c) u32 {
    _ = ip;
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .lookup_and_goto_ptr;
    return go_stop;
}

fn sBr(ip: *const Op, r: *Run) callconv(.c) u32 {
    _ = ip;
    _ = r;
    return go_jump;
}

fn Brcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn s(ip: *const Op, r: *Run) callconv(.c) u32 {
            const o = ip;
            _ = r;
            return if (condHolds(T, c, rd(T, o.a), rd(T, o.b))) go_jump else go_next;
        }
    };
}

fn Setcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const o = ip;
            wr(T, o.d, @intFromBool(condHolds(T, c, rd(T, o.a), rd(T, o.b))));
            return go_next;
        }
    };
}

fn Movcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const o = ip;
            wr(T, o.d, if (condHolds(T, c, rd(T, o.a), rd(T, o.b))) rd(T, o.c) else rd(T, o.e));
            return go_next;
        }
    };
}

fn Bin(comptime T: type, comptime o: Opcode) type {
    const bits = @bitSizeOf(T);
    const Sh = std.math.Log2Int(T);
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const x = ip;
            const a = rd(T, x.a);
            const b = rd(T, x.b);
            const v: T = switch (o) {
                .add => a +% b,
                .sub => a -% b,
                .mul => a *% b,
                .bit_and => a & b,
                .bit_or => a | b,
                .bit_xor => a ^ b,
                .bit_andc => a & ~b,
                .bit_orc => a | ~b,
                .shl => a << @as(Sh, @truncate(b % bits)),
                .shr => a >> @as(Sh, @truncate(b % bits)),
                .sar => @bitCast(@as(Signed(T), @bitCast(a)) >> @as(Sh, @truncate(b % bits))),
                .rotl => std.math.rotl(T, a, b % bits),
                .rotr => std.math.rotr(T, a, b % bits),
                // As `interp.compute`'s: dividing by zero gives zero (the
                // remainder, the dividend), and the signed overflow case
                // the negated dividend.
                .divu => if (b == 0) 0 else a / b,
                .remu => if (b == 0) a else a % b,
                .divs => if (b == 0) 0 else if (b == std.math.maxInt(T)) 0 -% a else @bitCast(@divTrunc(@as(Signed(T), @bitCast(a)), @as(Signed(T), @bitCast(b)))),
                .rems => if (b == 0) a else if (b == std.math.maxInt(T)) 0 else @bitCast(@rem(@as(Signed(T), @bitCast(a)), @as(Signed(T), @bitCast(b)))),
                else => @compileError("not a fast binary op"),
            };
            wr(T, x.d, v);
            return go_next;
        }
    };
}

fn Un(comptime T: type, comptime o: Opcode) type {
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const x = ip;
            const a = rd(T, x.a);
            const v: T = switch (o) {
                .mov => a,
                .neg => 0 -% a,
                .bit_not => ~a,
                .ext8s => @bitCast(@as(Signed(T), @as(i8, @bitCast(@as(u8, @truncate(a)))))),
                .ext8u => a & 0xff,
                .ext16s => @bitCast(@as(Signed(T), @as(i16, @bitCast(@as(u16, @truncate(a)))))),
                .ext16u => a & 0xffff,
                .clz => @clz(a),
                .rbit => @bitReverse(a),
                .bswap32 => if (T == u32) @byteSwap(a) else @byteSwap(@as(u32, @truncate(a))),
                .ext32s => @bitCast(@as(Signed(T), @as(i32, @bitCast(@as(u32, @truncate(a)))))),
                .ext32u => a & 0xffff_ffff,
                .bswap16 => @byteSwap(@as(u16, @truncate(a))),
                .bswap64 => @truncate(@byteSwap(@as(u64, a))),
                .ctz => @ctz(a),
                .ctpop => @popCount(a),
                else => @compileError("not a fast unary op"),
            };
            wr(T, x.d, v);
            return go_next;
        }
    };
}

fn Field(comptime T: type, comptime o: Opcode) type {
    const bits = @bitSizeOf(T);
    return struct {
        fn mask(len: u32) T {
            return if (len >= bits) std.math.maxInt(T) else (@as(T, 1) << @intCast(len)) - 1;
        }
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const x = ip;
            const a = rd(T, x.a);
            const pos: std.math.Log2Int(T) = @intCast(x.x);
            const m = mask(x.y);
            const v: T = switch (o) {
                .extract => (a >> pos) & m,
                .sextract => blk: {
                    const raw = (a >> pos) & m;
                    const sh: std.math.Log2Int(T) = @intCast(bits - x.y);
                    break :blk if (x.y >= bits) raw else @bitCast(@as(Signed(T), @bitCast(raw << sh)) >> sh);
                },
                .deposit => (a & ~(m << pos)) | ((rd(T, x.b) << pos) & (m << pos)),
                else => @compileError("not a field op"),
            };
            wr(T, x.d, v);
            return go_next;
        }
    };
}

fn sExtu(ip: *const Op, _: *Run) callconv(.c) u32 {
    wr(u64, ip.d, rd(u32, ip.a));
    return go_next;
}
fn sExts(ip: *const Op, _: *Run) callconv(.c) u32 {
    wr(u64, ip.d, @bitCast(@as(i64, @as(i32, @bitCast(rd(u32, ip.a))))));
    return go_next;
}
fn sExtrl(ip: *const Op, _: *Run) callconv(.c) u32 {
    wr(u32, ip.d, @truncate(rd(u64, ip.a)));
    return go_next;
}
fn sExtrh(ip: *const Op, _: *Run) callconv(.c) u32 {
    wr(u32, ip.d, @truncate(rd(u64, ip.a) >> 32));
    return go_next;
}

/// State load/store: `a` points at the state offset.
fn Ld(comptime T: type, comptime size: op.MemOp.Size, comptime signed: bool) type {
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const x = ip;
            const v: T = switch (size) {
                .b => if (signed) @bitCast(@as(Signed(T), @as(i8, @bitCast(rd(u8, x.a))))) else rd(u8, x.a),
                .w => if (signed) @bitCast(@as(Signed(T), @as(i16, @bitCast(rd(u16, x.a))))) else rd(u16, x.a),
                .l => if (T == u64 and signed) @bitCast(@as(i64, @as(i32, @bitCast(rd(u32, x.a))))) else rd(u32, x.a),
                else => rd(T, x.a),
            };
            wr(T, x.d, v);
            return go_next;
        }
    };
}

fn St(comptime T: type, comptime size: op.MemOp.Size) type {
    return struct {
        fn s(ip: *const Op, _: *Run) callconv(.c) u32 {
            const x = ip;
            const v = rd(T, x.b);
            switch (size) {
                .b => wr(u8, x.a, @truncate(v)),
                .w => wr(u16, x.a, @truncate(v)),
                .l => wr(u32, x.a, @truncate(v)),
                else => wr(T, x.a, v),
            }
            return go_next;
        }
    };
}

inline fn misaligned(mem: op.MemOp, env: *const interp.Env, addr: u64, size: u8) bool {
    if (mem.align_to > 1 and addr % mem.align_to != 0) return true;
    if (addr % size == 0) return false;
    const trap = if (env.trap_unaligned) |p| p.* else false;
    return mem.align_required or (mem.unaligned_traps and trap);
}

/// The fast memory path: the host bytes of `addr` for an access of `size`
/// that stays in one page the TLB holds with the right permission, or
/// null. `mem` decides alignment as the slow path would.
inline fn tlbBytes(env: *interp.Env, mem: op.MemOp, addr: u64, size: u8, comptime write: bool) ?[*]u8 {
    const t = env.tlb orelse return null;
    if (mem.unpriv) return null;
    const e = t.slot(addr);
    const off = addr & (interp.Tlb.page_size - 1);
    if (e.tag != addr >> interp.Tlb.page_shift or (if (write) !e.write else !e.read)) return null;
    if (off + size > interp.Tlb.page_size or misaligned(mem, env, addr, size)) return null;
    if (write and e.first_write) return null;
    return e.host + off;
}

/// A miss on a page the TLB might hold: ask for it (cold).
fn tlbMiss(env: *interp.Env, addr: u64) void {
    if (env.tlb) |t| t.miss(addr);
}

/// A guest load of a scalar, little- or big-endian (the address space
/// swaps): as `interp.exec`'s, without taint (never attached here).
fn GuestLd(comptime T: type, comptime AT: type) type {
    return struct {
        fn s(ip: *const Op, r: *Run) callconv(.c) u32 {
            const x = ip;
            const env = r.env;
            const addr: u64 = rd(AT, x.a);
            const size = x.mem.size.bytes();
            if (tlbBytes(env, x.mem, addr, size, false)) |p| {
                const v: u64 = switch (x.mem.size) {
                    .b => p[0],
                    .w => std.mem.readInt(u16, p[0..2], x.mem.endian),
                    .l => std.mem.readInt(u32, p[0..4], x.mem.endian),
                    else => std.mem.readInt(u64, p[0..8], x.mem.endian),
                };
                wr(T, x.d, @truncate(if (x.mem.signed) signExtend(v, size) else v));
                return go_next;
            }
            const raw = access: {
                if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                break :access env.memory.load(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem, .rmw = x.imm == op.rmw_imm });
            } catch |e| {
                var at = r.cur;
                at.op = x.x;
                r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .read, .err = e } };
                return go_stop;
            };
            const v = if (x.mem.signed) signExtend(raw, size) else raw;
            wr(T, x.d, @truncate(v));
            tlbMiss(env, addr);
            return go_next;
        }
    };
}

fn GuestSt(comptime T: type, comptime AT: type) type {
    return struct {
        fn s(ip: *const Op, r: *Run) callconv(.c) u32 {
            const x = ip;
            const env = r.env;
            const addr: u64 = rd(AT, x.a);
            const size = x.mem.size.bytes();
            if (tlbBytes(env, x.mem, addr, size, true)) |p| {
                const v = rd(T, x.b);
                switch (x.mem.size) {
                    .b => p[0] = @truncate(v),
                    .w => std.mem.writeInt(u16, p[0..2], @truncate(v), x.mem.endian),
                    .l => std.mem.writeInt(u32, p[0..4], @truncate(v), x.mem.endian),
                    else => std.mem.writeInt(u64, p[0..8], v, x.mem.endian),
                }
                return go_next;
            }
            (access: {
                if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                break :access env.memory.store(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem }, rd(T, x.b));
            }) catch |e| {
                var at = r.cur;
                at.op = x.x;
                r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .write, .err = e } };
                return go_stop;
            };
            // The slow path marked the page dirty (and noticed code): the
            // entry -- the one there, or the one this miss installs -- takes
            // the next stores.
            if (env.tlb) |t| {
                const e = t.slot(addr);
                if (e.tag != addr >> interp.Tlb.page_shift) t.miss(addr);
                if (e.tag == addr >> interp.Tlb.page_shift) e.first_write = false;
            }
            return go_next;
        }
    };
}

/// `guest_ld_excl`: a guest load that also arms the local exclusive
/// monitor, as `interp.exec`'s.
fn GuestLdExcl(comptime T: type, comptime AT: type) type {
    return struct {
        fn s(ip: *const Op, r: *Run) callconv(.c) u32 {
            const x = ip;
            const env = r.env;
            const addr: u64 = rd(AT, x.a);
            const size = x.mem.size.bytes();
            const raw: u64 = if (tlbBytes(env, x.mem, addr, size, false)) |p| switch (x.mem.size) {
                .b => p[0],
                .w => std.mem.readInt(u16, p[0..2], x.mem.endian),
                .l => std.mem.readInt(u32, p[0..4], x.mem.endian),
                else => std.mem.readInt(u64, p[0..8], x.mem.endian),
            } else slow: {
                const v = (access: {
                    if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                    break :access env.memory.load(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem });
                }) catch |e| {
                    var at = r.cur;
                    at.op = x.x;
                    r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .read, .err = e } };
                    return go_stop;
                };
                tlbMiss(env, addr);
                break :slow v;
            };
            if (env.monitor) |mon| mon.* = .{ .valid = true, .addr = addr, .val = raw };
            wr(T, x.d, @truncate(if (x.mem.signed) signExtend(raw, size) else raw));
            return go_next;
        }
    };
}

/// `guest_st_cond`: the store if the monitor holds the address and the
/// memory there still what the exclusive load read; the monitor is cleared
/// either way; the result is 1 if it stored. As `interp.exec`'s.
fn GuestStCond(comptime T: type, comptime AT: type) type {
    return struct {
        fn s(ip: *const Op, r: *Run) callconv(.c) u32 {
            const x = ip;
            const env = r.env;
            const addr: u64 = rd(AT, x.a);
            const size = x.mem.size.bytes();
            if (env.parallel) if (env.memory.cmpxchg) |cx| {
                // Other cores on other host threads: one host
                // compare-and-swap (as `interp.exec`'s).
                const mon = env.monitor orelse {
                    wr(T, x.d, 0);
                    return go_next;
                };
                const hit = mon.valid and mon.addr == addr;
                mon.clear();
                var ok = false;
                if (hit) {
                    const old = (access: {
                        if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                        break :access cx(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem }, mon.val, rd(T, x.b));
                    }) catch |e| {
                        var at = r.cur;
                        at.op = x.x;
                        r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .write, .err = e } };
                        return go_stop;
                    };
                    ok = mon.stillHolds(old, size);
                }
                wr(T, x.d, @intFromBool(ok));
                return go_next;
            };
            const ok = if (env.monitor) |mon| blk: {
                var hit = mon.valid and mon.addr == addr;
                mon.clear();
                if (hit) {
                    const now: u64 = if (tlbBytes(env, x.mem, addr, size, false)) |p| switch (x.mem.size) {
                        .b => p[0],
                        .w => std.mem.readInt(u16, p[0..2], x.mem.endian),
                        .l => std.mem.readInt(u32, p[0..4], x.mem.endian),
                        else => std.mem.readInt(u64, p[0..8], x.mem.endian),
                    } else (access: {
                        if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                        break :access env.memory.load(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem });
                    }) catch |e| {
                        var at = r.cur;
                        at.op = x.x;
                        r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .write, .err = e } };
                        return go_stop;
                    };
                    hit = mon.stillHolds(now, size);
                }
                break :blk hit;
            } else false;
            if (ok) {
                const v = rd(T, x.b);
                if (tlbBytes(env, x.mem, addr, size, true)) |p| {
                    switch (x.mem.size) {
                        .b => p[0] = @truncate(v),
                        .w => std.mem.writeInt(u16, p[0..2], @truncate(v), x.mem.endian),
                        .l => std.mem.writeInt(u32, p[0..4], @truncate(v), x.mem.endian),
                        else => std.mem.writeInt(u64, p[0..8], v, x.mem.endian),
                    }
                } else {
                    (access: {
                        if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                        break :access env.memory.store(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem }, v);
                    }) catch |e| {
                        var at = r.cur;
                        at.op = x.x;
                        r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .write, .err = e } };
                        return go_stop;
                    };
                    if (env.tlb) |t| {
                        const e = t.slot(addr);
                        if (e.tag != addr >> interp.Tlb.page_shift) t.miss(addr);
                        if (e.tag == addr >> interp.Tlb.page_shift) e.first_write = false;
                    }
                }
            }
            wr(T, x.d, @intFromBool(ok));
            return go_next;
        }
    };
}

fn signExtend(v: u64, size: u8) u64 {
    if (size >= 8) return v;
    const sh: u6 = @intCast(64 - @as(u32, size) * 8);
    return @bitCast(@as(i64, @bitCast(v << sh)) >> sh);
}

/// A helper call: up to four arguments (`y` bit i: argument i is i64),
/// the helper number in `imm`, and in `extra` whether there is a result
/// (bit 0) and whether it is i64 (bit 1). As `interp.exec`'s, without
/// taint (never attached here).
fn sCall(ip: *const Op, r: *Run) callconv(.c) u32 {
    const x = ip;
    const env = r.env;
    if (x.imm >= env.helpers.len) {
        r.err = Err.NoSuchHelper;
        return go_stop;
    }
    var vals: [op.MAX_ARGS]u64 = undefined;
    const ptrs = [op.MAX_ARGS]P{ x.a, x.b, x.c, x.e };
    const n = x.y >> 4;
    for (0..n) |i| vals[i] = if (x.y & (@as(u32, 1) << @intCast(i)) != 0) rd(u64, ptrs[i]) else rd(u32, ptrs[i]);
    const v = env.helpers[@intCast(x.imm)](env.helper_ctx, vals[0..n]) catch {
        var at = r.cur;
        at.op = x.x;
        r.exit = .{ .helper_stop = at };
        return go_stop;
    };
    if (x.extra & 1 != 0) {
        if (x.extra & 2 != 0) wr(u64, x.d, v) else wr(u32, x.d, @truncate(v));
    }
    return go_next;
}

/// Anything else: the interpreter's own code, on this frame.
fn sFallback(ip: *const Op, r: *Run) callconv(.c) u32 {
    const inst = &r.block.insts.items[ip.x];
    var at = r.cur;
    at.op = ip.x;
    const x = interp.exec(r.block, r.env, r.code.frame, inst, at) catch |e| {
        r.err = e;
        return go_stop;
    };
    if (x) |exit| {
        r.exit = exit;
        return go_stop;
    }
    return go_next;
}

// -- compiling ----------------------------------------------------------------

fn pick(comptime Gen: fn (comptime type, comptime Cond) type, comptime flow: Flow, ty: op.Type, c: Cond) Impl {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (c) {
                inline else => |cc| return impl(Gen(T, cc).s, flow),
            }
        },
        .v128 => unreachable,
    }
}

fn pickOp(comptime Gen: fn (comptime type, comptime Opcode) type, comptime ops: []const Opcode, ty: op.Type, o: Opcode) ?Impl {
    inline for (ops) |k| {
        if (k == o) return switch (ty) {
            .i32 => impl(Gen(u32, k).s, .next),
            .i64 => impl(Gen(u64, k).s, .next),
            .v128 => null,
        };
    }
    return null;
}

const bin_ops = [_]Opcode{ .add, .sub, .mul, .bit_and, .bit_or, .bit_xor, .bit_andc, .bit_orc, .shl, .shr, .sar, .rotl, .rotr, .divu, .remu, .divs, .rems };
const un_ops = [_]Opcode{ .mov, .neg, .bit_not, .ext8s, .ext8u, .ext16s, .ext16u, .ext32s, .ext32u, .clz, .rbit, .bswap16, .bswap32, .bswap64, .ctz, .ctpop };
const field_ops = [_]Opcode{ .extract, .sextract, .deposit };

fn pickLd(ty: op.Type, mem: op.MemOp) Impl {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (mem.size) {
                inline .b, .w, .l, .q => |sz| {
                    if (@sizeOf(T) < sz.bytes()) unreachable;
                    return if (mem.signed) impl(Ld(T, sz, true).s, .next) else impl(Ld(T, sz, false).s, .next);
                },
                .o => unreachable,
            }
        },
        .v128 => unreachable,
    }
}

fn pickSt(ty: op.Type, mem: op.MemOp) Impl {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (mem.size) {
                inline .b, .w, .l, .q => |sz| {
                    if (@sizeOf(T) < sz.bytes()) unreachable;
                    return impl(St(T, sz).s, .next);
                },
                .o => unreachable,
            }
        },
        .v128 => unreachable,
    }
}

fn pickGuest(comptime T: type, addr_ty: op.Type, store: bool) Impl {
    return switch (addr_ty) {
        .i32 => if (store) impl(GuestSt(T, u32).s, .may_stop) else impl(GuestLd(T, u32).s, .may_stop),
        else => if (store) impl(GuestSt(T, u64).s, .may_stop) else impl(GuestLd(T, u64).s, .may_stop),
    };
}

/// Compile `b` (verified) for the CPU state `state`.
pub fn compile(gpa: Allocator, b: *const Block, state: []u8) Allocator.Error!Code {
    const temps = b.temps.items;
    const frame = try gpa.alloc(u64, temps.len);
    errdefer gpa.free(frame);
    for (temps, 0..) |t, i| frame[i] = if (t.kind == .constant) t.value else 0;
    return compileOn(gpa, b, state, frame, false);
}

/// Compile `b` to run on `frame`, another block's (the same temp table:
/// an exit epilogue).
pub fn compileShared(gpa: Allocator, b: *const Block, state: []u8, frame: []u64) Allocator.Error!Code {
    std.debug.assert(frame.len == b.temps.items.len);
    return compileOn(gpa, b, state, frame, true);
}

fn compileOn(gpa: Allocator, b: *const Block, state: []u8, frame: []u64, shared: bool) Allocator.Error!Code {

    // Op index of each instruction (a label: the op after it).
    const at = try gpa.alloc(u32, b.insts.items.len + 1);
    defer gpa.free(at);
    var n: u32 = 0;
    for (b.insts.items, 0..) |inst, i| {
        at[i] = n;
        if (inst.op != .set_label) n += 1;
    }
    at[b.insts.items.len] = n;

    const ops = try gpa.alloc(Op, n);
    errdefer gpa.free(ops);
    const steps = try gpa.alloc(Stepper, n);
    errdefer gpa.free(steps);
    var k: usize = 0;
    for (b.insts.items, 0..) |*inst, i| {
        if (inst.op == .set_label) continue;
        var o = Op{ .h = undefined };
        const im = compileOne(b, inst, @intCast(i), frame, state, at, &o);
        o.h = im.h;
        ops[k] = o;
        steps[k] = .{ .s = im.s, .flow = im.flow, .inst = @intCast(i), .native = im.s != &sFallback };
        k += 1;
    }
    return .{ .ops = ops, .steps = steps, .frame = frame, .state = state.ptr, .state_len = state.len, .shared_frame = shared };
}

fn compileOne(b: *const Block, inst: *const Inst, index: u32, frame: []u64, state: []u8, at: []const u32, o: *Op) Impl {
    const Ptrs = struct {
        fn of(bb: *const Block, fr: []u64, st: []u8, ref: TempRef) P {
            const t = bb.temps.items[ref.index()];
            return if (t.kind == .global) st.ptr + t.offset else @ptrCast(&fr[ref.index()]);
        }
    };
    const fallback = impl(sFallback, .may_stop);
    o.* = .{ .h = undefined, .x = index };
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    // Any v128 operand: the interpreter's code.
    if (inst.ty == .v128) return fallback;
    for ([_]TempRef{ inst.dst, inst.dst2 } ++ inst.args) |ref| {
        if (!ref.isNone() and b.temps.items[ref.index()].ty == .v128) return fallback;
    }
    if (shape.dst and !inst.dst.isNone()) o.d = Ptrs.of(b, frame, state, inst.dst);
    const ptrs = [_]*P{ &o.a, &o.b, &o.c, &o.e };
    const nargs = if (shape.variadic) inst.argCount() else shape.args;
    for (inst.args[0..nargs], 0..) |a, i| ptrs[i].* = Ptrs.of(b, frame, state, a);

    switch (inst.op) {
        .insn_start => {
            o.* = .{ .h = undefined, .imm = inst.imm, .extra = inst.extra, .y = inst.field.len, .x = index };
            return impl(sInsnStart, .may_stop);
        },
        .exit_tb => {
            o.* = .{ .h = undefined, .imm = inst.imm };
            return impl(sExitTb, .exit);
        },
        .goto_tb => {
            o.* = .{ .h = undefined, .imm = inst.imm };
            return impl(sGotoTb, .exit);
        },
        .lookup_and_goto_ptr => {
            o.* = .{ .h = undefined };
            return impl(sLookup, .exit);
        },
        .br => {
            o.* = .{ .h = undefined, .x = at[b.labels.items[inst.label.index()].at.?] };
            return impl(sBr, .jump);
        },
        .brcond => {
            o.x = at[b.labels.items[inst.label.index()].at.?];
            return pick(Brcond, .branch, inst.ty, inst.cond);
        },
        .setcond => return pick(Setcond, .next, inst.ty, inst.cond),
        .movcond => return pick(Movcond, .next, inst.ty, inst.cond),
        .extu_i32_i64 => return impl(sExtu, .next),
        .ext_i32_i64 => return impl(sExts, .next),
        .extrl_i64_i32 => return impl(sExtrl, .next),
        .extrh_i64_i32 => return impl(sExtrh, .next),
        .extract, .sextract, .deposit => {
            const im = pickOp(Field, &field_ops, inst.ty, inst.op) orelse return fallback;
            o.x = inst.field.pos;
            o.y = inst.field.len;
            return im;
        },
        .ld => {
            if (inst.mem.size == .o or inst.imm > state.len or inst.mem.size.bytes() > state.len - inst.imm) return fallback;
            o.a = state.ptr + inst.imm;
            return pickLd(inst.ty, inst.mem);
        },
        .st => {
            if (inst.mem.size == .o or inst.imm > state.len or inst.mem.size.bytes() > state.len - inst.imm) return fallback;
            o.b = o.a;
            o.a = state.ptr + inst.imm;
            return pickSt(inst.ty, inst.mem);
        },
        .call => {
            var widths: u32 = 0;
            for (inst.args[0..nargs], 0..) |a, i| {
                if (b.temps.items[a.index()].ty == .i64) widths |= @as(u32, 1) << @intCast(i);
            }
            o.imm = inst.imm;
            o.y = widths | (@as(u32, @intCast(nargs)) << 4);
            o.extra = if (inst.dst.isNone()) 0 else 1 | (if (inst.ty == .i64) @as(u32, 2) else 0);
            return impl(sCall, .may_stop);
        },
        .guest_ld_excl, .guest_st_cond => {
            if (inst.mem.size == .o) return fallback;
            o.mem = inst.mem;
            const wide = b.temps.items[inst.args[0].index()].ty != .i32;
            const st_ = inst.op == .guest_st_cond;
            return switch (inst.ty) {
                inline .i32, .i64 => |t| blk: {
                    const T = if (t == .i32) u32 else u64;
                    break :blk if (st_)
                        (if (wide) impl(GuestStCond(T, u64).s, .may_stop) else impl(GuestStCond(T, u32).s, .may_stop))
                    else if (wide) impl(GuestLdExcl(T, u64).s, .may_stop) else impl(GuestLdExcl(T, u32).s, .may_stop);
                },
                .v128 => unreachable,
            };
        },
        .guest_ld, .guest_st => {
            if (inst.mem.size == .o) return fallback;
            o.mem = inst.mem;
            o.imm = inst.imm; // `op.rmw_imm`, or 0
            const addr_ty = b.temps.items[inst.args[0].index()].ty;
            const st_ = inst.op == .guest_st;
            return switch (inst.ty) {
                .i32 => pickGuest(u32, addr_ty, st_),
                .i64 => pickGuest(u64, addr_ty, st_),
                .v128 => unreachable,
            };
        },
        else => {
            if (pickOp(Bin, &bin_ops, inst.ty, inst.op)) |im| return im;
            if (pickOp(Un, &un_ops, inst.ty, inst.op)) |im| return im;
            return fallback;
        },
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

// Random blocks of the ops with handlers of their own, over i32 and i64
// globals, temps and constants, with forward branches, several
// instructions and a budget that may end among them: the compact form and
// the interpreter must leave the same state and exit.
test "the compact form computes what the interpreter does" {
    try checkAgainst(testing.allocator, 400, 0x1adb06, struct {
        pub fn run(_: @This(), code: *Code, b: *const Block, env: *interp.Env) Err!Exit {
            return @import("fast.zig").run(code, b, env);
        }
    }{});
}

/// The random comparison above, for any way of running a `Code`:
/// `runner.run(code, block, env)` (`ir.jit`'s tests run machine code with
/// it). Test support.
pub fn checkAgainst(gpa: Allocator, iterations: usize, seed: u64, runner: anytype) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    // Guest memory: a few pages of RAM at `base` the TLB maps (one of
    // them read-only, every third not at all, as a device page would be),
    // a hash of the address elsewhere, and nothing at all from 0x9000_0000.
    const Mem = struct {
        const base: u64 = 0x2000_0000;
        const pages = 6;
        ram: [pages * 4096]u8,
        tlb: interp.Tlb,
        monitor: interp.Monitor = .{},

        fn in(addr: u64, n: u8) ?usize {
            if (addr < base or addr + n > base + pages * 4096) return null;
            return @intCast(addr - base);
        }
        fn load(ctx: *anyopaque, addr: u64, info: interp.AccessInfo) interp.MemError!u64 {
            const m: *@This() = @ptrCast(@alignCast(ctx));
            const n = info.mem.size.bytes();
            if (in(addr, n)) |i| {
                var v: u64 = 0;
                for (0..n) |k| {
                    const sh: u6 = @intCast(8 * (if (info.mem.endian == .little) k else n - 1 - k));
                    v |= @as(u64, m.ram[i + k]) << sh;
                }
                return v;
            }
            if (addr >= 0x9000_0000) return interp.MemError.Unmapped;
            const x = addr *% 0x9e37_79b9_7f4a_7c15;
            const bits = @as(u32, n) * 8;
            return if (bits >= 64) x else x & ((@as(u64, 1) << @intCast(bits)) - 1);
        }
        fn store(ctx: *anyopaque, addr: u64, info: interp.AccessInfo, v: u64) interp.MemError!void {
            const m: *@This() = @ptrCast(@alignCast(ctx));
            const n = info.mem.size.bytes();
            if (in(addr, n)) |i| {
                for (0..n) |k| {
                    const sh: u6 = @intCast(8 * (if (info.mem.endian == .little) k else n - 1 - k));
                    m.ram[i + k] = @truncate(v >> sh);
                }
                return;
            }
            if (addr >= 0x9000_0000) return interp.MemError.Unmapped;
        }
        fn fill(ctx: *anyopaque, addr: u64) ?interp.Tlb.Entry {
            const m: *@This() = @ptrCast(@alignCast(ctx));
            const i = in(addr, 1) orelse return null;
            const pg = i >> 12;
            if (pg % 3 == 2) return null;
            return .{ .tag = addr >> 12, .host = m.ram[pg << 12 ..].ptr, .read = true, .write = pg != 1 };
        }
        fn init(m: *@This(), bytes: [*]const u8) void {
            @memcpy(&m.ram, bytes[0..m.ram.len]);
            m.tlb = .{ .fill = fill, .ctx = m };
            m.monitor = .{};
            // Most pages already in the TLB (stores still take the slow
            // path first), so the fast paths run from a block's start.
            for (0..pages) |pg| if (bytes[pg] % 4 != 0) m.tlb.miss(base + pg * 4096);
        }
        // Helpers: a hash of the arguments, and one that stops the guest
        // when its first argument is a multiple of 8.
        fn mix(_: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
            var h: u64 = 0x1234 + args.len;
            for (args) |a| h = (h ^ a) *% 0x9e37_79b9_7f4a_7c15;
            return h;
        }
        fn stopper(_: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
            if (args[0] % 8 == 0) return error.Stop;
            return ~args[0];
        }
        const helpers = [_]interp.Helper{ mix, stopper };
        fn env(m: *@This(), state: []u8, budget: ?u64) interp.Env {
            return .{ .state = state, .memory = .{ .ctx = m, .load = load, .store = store }, .budget = budget, .tlb = &m.tlb, .helpers = &helpers, .monitor = &m.monitor };
        }
    };
    const conds = [_]Cond{ .eq, .ne, .lt, .ge, .le, .gt, .ltu, .geu, .leu, .gtu };
    for (0..iterations) |_| {
        var b = Block.init(gpa);
        defer b.deinit();
        var g32: [4]TempRef = undefined;
        var g64: [2]TempRef = undefined;
        for (&g32, 0..) |*g, i| g.* = try b.addGlobal("g", .i32, @intCast(4 * i));
        for (&g64, 0..) |*g, i| g.* = try b.addGlobal("w", .i64, @intCast(16 + 8 * i));
        var v32: std.ArrayList(TempRef) = .empty;
        defer v32.deinit(gpa);
        var v64: std.ArrayList(TempRef) = .empty;
        defer v64.deinit(gpa);
        try v32.appendSlice(gpa, &g32);
        try v64.appendSlice(gpa, &g64);
        const vals = [_]u64{ 0, 1, 31, 32, 63, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x8000_0000_0000_0000, std.math.maxInt(u64) };
        for (vals) |v| {
            try v32.append(gpa, try b.constant(.i32, v));
            try v64.append(gpa, try b.constant(.i64, v));
        }
        var pc: u64 = 0x100;
        try b.insnStart(pc, 0);
        // An open forward branch: its label and the ops left before it is
        // placed. A temp is dead across a branch or a label (the verifier's
        // rule), so both leave only globals and constants to read, and no
        // `insn_start` may be jumped over.
        const n32 = v32.items.len;
        const n64 = v64.items.len;
        var open: ?struct { label: op.LabelRef, left: u8 } = null;
        // The last exclusive load's address (a constant): a conditional
        // store there may succeed.
        var excl_addr: ?TempRef = null;
        for (0..30) |_| {
            if (open) |*o| {
                if (o.left == 0) {
                    try b.setLabel(o.label);
                    v32.shrinkRetainingCapacity(n32);
                    v64.shrinkRetainingCapacity(n64);
                    open = null;
                } else o.left -= 1;
            }
            if (open == null and rnd.uintLessThan(u8, 6) == 0) {
                pc += 4;
                try b.insnStart(pc, 0);
            }
            const wide = rnd.boolean();
            const ty: op.Type = if (wide) .i64 else .i32;
            const pool = if (wide) &v64 else &v32;
            const src = struct {
                fn f(r: std.Random, p: *std.ArrayList(TempRef)) TempRef {
                    return p.items[r.uintLessThan(usize, p.items.len)];
                }
            }.f;
            if (open == null and rnd.uintLessThan(u8, 8) == 0) {
                const l = try b.newLabel();
                const c = if (rnd.uintLessThan(u8, 8) == 0) Cond.always else conds[rnd.uintLessThan(usize, conds.len)];
                if (c == .always) try b.br(l) else try b.brcond(ty, c, src(rnd, pool), src(rnd, pool), l);
                open = .{ .label = l, .left = rnd.uintLessThan(u8, 6) };
                v32.shrinkRetainingCapacity(n32);
                v64.shrinkRetainingCapacity(n64);
                continue;
            }
            const dst = if (rnd.uintLessThan(u8, 3) == 0) (if (wide) g64[rnd.uintLessThan(usize, 2)] else g32[rnd.uintLessThan(usize, 4)]) else try b.newTemp(ty);
            var wrote = true;
            ops: switch (rnd.uintLessThan(u8, 9)) {
                0, 1 => try b.binop(bin_ops[rnd.uintLessThan(usize, bin_ops.len)], ty, dst, src(rnd, pool), src(rnd, pool)),
                2 => {
                    var o = un_ops[rnd.uintLessThan(usize, un_ops.len)];
                    // The 64-bit-only ones.
                    if (!wide and (o == .ext32s or o == .ext32u or o == .bswap64)) o = .bswap16;
                    try b.unop(o, ty, dst, src(rnd, pool));
                },
                3 => try b.setcond(ty, conds[rnd.uintLessThan(usize, conds.len)], dst, src(rnd, pool), src(rnd, pool)),
                4 => try b.movcond(ty, conds[rnd.uintLessThan(usize, conds.len)], dst, src(rnd, pool), src(rnd, pool), src(rnd, pool), src(rnd, pool)),
                5 => {
                    const bits: u8 = ty.bits();
                    const len = 1 + rnd.uintLessThan(u8, bits);
                    const pos = rnd.uintLessThan(u8, bits - len + 1);
                    switch (rnd.uintLessThan(u8, 3)) {
                        0 => try b.extract(ty, dst, src(rnd, pool), pos, len, false),
                        1 => try b.extract(ty, dst, src(rnd, pool), pos, len, true),
                        else => try b.deposit(ty, dst, src(rnd, pool), src(rnd, pool), pos, len),
                    }
                },
                6 => {
                    // Width changes.
                    if (wide) {
                        try b.unop(if (rnd.boolean()) .extu_i32_i64 else .ext_i32_i64, .i64, dst, src(rnd, &v32));
                    } else {
                        try b.unop(if (rnd.boolean()) .extrl_i64_i32 else .extrh_i64_i32, .i32, dst, src(rnd, &v64));
                    }
                },
                7 => {
                    // State and guest memory.
                    const sizes = [_]op.MemOp.Size{ .b, .w, .l, .q };
                    const size = sizes[rnd.uintLessThan(usize, if (wide) 4 else 3)];
                    if (rnd.uintLessThan(u8, 4) == 0) {
                        try b.loadState(ty, dst, @intCast(rnd.uintLessThan(u32, 24)), .{ .size = size, .signed = rnd.boolean() });
                        break :ops;
                    }
                    // Mostly in and around the RAM, mostly aligned.
                    const n = size.bytes();
                    var at: u64 = Mem.base - 8 + rnd.uintLessThan(u64, Mem.pages * 4096 + 16);
                    if (rnd.uintLessThan(u8, 3) != 0) at &= ~@as(u64, n - 1);
                    const addr = if (rnd.uintLessThan(u8, 6) == 0) src(rnd, &v32) else try b.constant(.i32, at);
                    const mem = op.MemOp{
                        .size = size,
                        .signed = rnd.boolean(),
                        .endian = if (rnd.uintLessThan(u8, 6) == 0) .big else .little,
                        .align_required = rnd.uintLessThan(u8, 8) == 0,
                        .unaligned_traps = rnd.uintLessThan(u8, 8) == 0,
                        .unpriv = rnd.uintLessThan(u8, 8) == 0,
                    };
                    switch (rnd.uintLessThan(u8, 8)) {
                        // The exclusive pair: a load that arms the
                        // monitor, a store that needs it (and its result).
                        0 => {
                            try b.emit(.{ .op = .guest_ld_excl, .ty = ty, .dst = dst, .args = .{ addr, .none, .none, .none }, .mem = mem });
                            if (b.temps.items[addr.index()].kind == .constant) excl_addr = addr;
                        },
                        1 => {
                            const a = if (excl_addr != null and rnd.boolean()) excl_addr.? else addr;
                            try b.emit(.{ .op = .guest_st_cond, .ty = ty, .dst = dst, .args = .{ a, src(rnd, pool), .none, .none }, .mem = mem });
                        },
                        2, 3, 4 => try b.guestLoad(ty, dst, addr, mem),
                        else => {
                            try b.guestStore(ty, addr, src(rnd, pool), mem);
                            wrote = false;
                        },
                    }
                },
                else => if (rnd.uintLessThan(u8, 3) == 0) {
                    // A helper call: mixed argument widths, a result or not.
                    var args: [op.MAX_ARGS]TempRef = undefined;
                    const nargs = 1 + rnd.uintLessThan(usize, op.MAX_ARGS);
                    for (args[0..nargs]) |*a| a.* = if (rnd.boolean()) src(rnd, &v64) else src(rnd, &v32);
                    const h: u64 = if (rnd.uintLessThan(u8, 4) == 0) 1 else 0;
                    if (rnd.boolean()) {
                        try b.callHelper(h, ty, dst, args[0..nargs], .{});
                    } else {
                        try b.callHelper(h, ty, null, args[0..nargs], .{});
                        wrote = false;
                    }
                } else {
                    try b.storeState(ty, src(rnd, pool), @intCast(rnd.uintLessThan(u32, 24)), .{ .size = if (wide) .q else .l });
                    wrote = false;
                },
            }
            if (wrote and b.temps.items[dst.index()].kind == .temp) try pool.append(gpa, dst);
        }
        if (open) |o| try b.setLabel(o.label);
        try b.exitTb(3);
        try b.verify();

        const budget: ?u64 = if (rnd.boolean()) null else rnd.uintLessThan(u64, 8);
        var s1: [32]u8 = undefined;
        rnd.bytes(&s1);
        var s2 = s1;
        var scratch: [512]u64 = undefined;
        var ram: [Mem.pages * 4096]u8 = undefined;
        rnd.bytes(&ram);
        var m1: Mem = undefined;
        var m2: Mem = undefined;
        m1.init(&ram);
        m2.init(&ram);
        var e1 = m1.env(&s1, budget);
        const x1 = try interp.run(&b, &e1, &scratch);
        var code = try compile(gpa, &b, &s2);
        defer code.deinit(gpa);
        var e2 = m2.env(&s2, budget);
        const x2 = try runner.run(&code, &b, &e2);
        try testing.expectEqualDeep(x1, x2);
        try testing.expectEqualSlices(u8, &s1, &s2);
        try testing.expectEqualSlices(u8, &m1.ram, &m2.ram);
        try testing.expectEqual(e1.retired, e2.retired);
        try testing.expectEqual(e1.budget, e2.budget);
        try testing.expectEqual(m1.monitor, m2.monitor);
    }
}

test "the fast memory path: loads direct, the first store through the slow path, then direct" {
    // A page of host memory the TLB maps; the "slow" memory counts what
    // reaches it, as the address space's dirty and code tracking would.
    const Mem = struct {
        var page: [4096]u8 = @splat(0);
        var slow_loads: usize = 0;
        var slow_stores: usize = 0;
        fn load(_: *anyopaque, addr: u64, info: interp.AccessInfo) interp.MemError!u64 {
            slow_loads += 1;
            const n = info.mem.size.bytes();
            var v: u64 = 0;
            for (0..n) |i| v |= @as(u64, page[@intCast((addr & 0xfff) + i)]) << @intCast(8 * i);
            return v;
        }
        fn store(_: *anyopaque, addr: u64, info: interp.AccessInfo, v: u64) interp.MemError!void {
            slow_stores += 1;
            for (0..info.mem.size.bytes()) |i| page[@intCast((addr & 0xfff) + i)] = @truncate(v >> @intCast(8 * i));
        }
        fn fill(_: *anyopaque, addr: u64) ?interp.Tlb.Entry {
            if (addr >> 12 != 0x2000_1) return null;
            return .{ .tag = addr >> 12, .host = &page, .read = true, .write = true };
        }
    };
    var dummy: u8 = 0;
    var tlb = interp.Tlb{ .fill = Mem.fill, .ctx = &dummy };
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r1 = try b.addGlobal("r1", .i32, 4);
    const at = try b.constant(.i32, 0x2000_1010);
    try b.insnStart(0x100, 0);
    try b.guestStore(.i32, at, try b.constant(.i32, 0x1122_3344), .{ .size = .l }); // slow (a miss): fills the entry
    try b.guestStore(.i32, at, try b.constant(.i32, 0x5566_7788), .{ .size = .l }); // direct
    try b.guestLoad(.i32, r0, at, .{ .size = .l });
    try b.guestLoad(.i32, r1, try b.constant(.i32, 0x2000_1012), .{ .size = .w, .signed = true });
    try b.exitTb(0);
    try b.verify();
    var state: [8]u8 = @splat(0);
    var env = interp.Env{ .state = &state, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store }, .tlb = &tlb };
    var code = try compile(testing.allocator, &b, &state);
    defer code.deinit(testing.allocator);
    _ = try run(&code, &b, &env);
    try testing.expectEqual(0x5566_7788, std.mem.readInt(u32, state[0..4], .little));
    try testing.expectEqual(0x5566, std.mem.readInt(u32, state[4..8], .little));
    // The first store went the slow way and installed the entry; the second
    // store was direct (the slow path had marked the page); both loads were
    // direct.
    try testing.expectEqual(1, Mem.slow_stores);
    try testing.expectEqual(0, Mem.slow_loads);
    try testing.expect(!tlb.slot(0x2000_1010).first_write);
    // A flush: the next store goes the slow way again.
    tlb.flush();
    _ = try run(&code, &b, &env);
    try testing.expectEqual(2, Mem.slow_stores);
    try testing.expectEqual(0, Mem.slow_loads);
}
