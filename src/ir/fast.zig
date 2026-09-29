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
};

pub const Code = struct {
    ops: []Op,
    /// Slot n is temp n: constants filled in once, temps and locals written
    /// as it runs.
    frame: []u64,
    /// The CPU state the global pointers point into.
    state: [*]u8,
    /// The frame is another `Code`'s (an exit epilogue runs on its block's
    /// temps): not freed with this one.
    shared_frame: bool = false,

    pub fn deinit(self: *Code, gpa: Allocator) void {
        gpa.free(self.ops);
        if (!self.shared_frame) gpa.free(self.frame);
        self.* = undefined;
    }
};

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

fn hInsnStart(ip: [*]const Op, r: *Run) void {
    const o = &ip[0];
    const env = r.env;
    if (r.in_insn) interp.retire(env, r.cur);
    env.retired += o.y;
    r.cur = .{ .pc = o.imm, .extra = o.extra, .op = o.x };
    if (env.exit_request) |f| if (f.*) {
        f.* = false;
        if (r.in_insn) {
            r.exit = .{ .interrupted = r.cur };
            return;
        }
    };
    if (env.budget) |*left| {
        if (left.* == 0) {
            r.exit = .{ .budget = r.cur };
            return;
        }
        left.* -|= 1 + @as(u64, o.y);
    }
    r.in_insn = true;
    return next(ip, r);
}

fn hExitTb(ip: [*]const Op, r: *Run) void {
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .{ .exit_tb = ip[0].imm };
    return;
}

fn hGotoTb(ip: [*]const Op, r: *Run) void {
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .{ .goto_tb = ip[0].imm };
    return;
}

fn hLookup(ip: [*]const Op, r: *Run) void {
    _ = ip;
    if (r.in_insn) interp.retire(r.env, r.cur);
    r.exit = .lookup_and_goto_ptr;
    return;
}

fn hBr(ip: [*]const Op, r: *Run) void {
    const t = r.code.ops.ptr + ip[0].x;
    return @call(tail, t[0].h, .{ t, r });
}

fn Brcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const o = &ip[0];
            if (condHolds(T, c, rd(T, o.a), rd(T, o.b))) {
                const t = r.code.ops.ptr + o.x;
                return @call(tail, t[0].h, .{ t, r });
            }
            return next(ip, r);
        }
    };
}

fn Setcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const o = &ip[0];
            wr(T, o.d, @intFromBool(condHolds(T, c, rd(T, o.a), rd(T, o.b))));
            return next(ip, r);
        }
    };
}

fn Movcond(comptime T: type, comptime c: Cond) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const o = &ip[0];
            wr(T, o.d, if (condHolds(T, c, rd(T, o.a), rd(T, o.b))) rd(T, o.c) else rd(T, o.e));
            return next(ip, r);
        }
    };
}

fn Bin(comptime T: type, comptime o: Opcode) type {
    const bits = @bitSizeOf(T);
    const Sh = std.math.Log2Int(T);
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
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
                else => @compileError("not a fast binary op"),
            };
            wr(T, x.d, v);
            return next(ip, r);
        }
    };
}

fn Un(comptime T: type, comptime o: Opcode) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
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
                else => @compileError("not a fast unary op"),
            };
            wr(T, x.d, v);
            return next(ip, r);
        }
    };
}

fn Field(comptime T: type, comptime o: Opcode) type {
    const bits = @bitSizeOf(T);
    return struct {
        fn mask(len: u32) T {
            return if (len >= bits) std.math.maxInt(T) else (@as(T, 1) << @intCast(len)) - 1;
        }
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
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
            return next(ip, r);
        }
    };
}

fn hExtu(ip: [*]const Op, r: *Run) void {
    wr(u64, ip[0].d, rd(u32, ip[0].a));
    return next(ip, r);
}
fn hExts(ip: [*]const Op, r: *Run) void {
    wr(u64, ip[0].d, @bitCast(@as(i64, @as(i32, @bitCast(rd(u32, ip[0].a))))));
    return next(ip, r);
}
fn hExtrl(ip: [*]const Op, r: *Run) void {
    wr(u32, ip[0].d, @truncate(rd(u64, ip[0].a)));
    return next(ip, r);
}
fn hExtrh(ip: [*]const Op, r: *Run) void {
    wr(u32, ip[0].d, @truncate(rd(u64, ip[0].a) >> 32));
    return next(ip, r);
}

/// State load/store: `a` points at the state offset.
fn Ld(comptime T: type, comptime size: op.MemOp.Size, comptime signed: bool) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
            const v: T = switch (size) {
                .b => if (signed) @bitCast(@as(Signed(T), @as(i8, @bitCast(rd(u8, x.a))))) else rd(u8, x.a),
                .w => if (signed) @bitCast(@as(Signed(T), @as(i16, @bitCast(rd(u16, x.a))))) else rd(u16, x.a),
                .l => if (T == u64 and signed) @bitCast(@as(i64, @as(i32, @bitCast(rd(u32, x.a))))) else rd(u32, x.a),
                else => rd(T, x.a),
            };
            wr(T, x.d, v);
            return next(ip, r);
        }
    };
}

fn St(comptime T: type, comptime size: op.MemOp.Size) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
            const v = rd(T, x.b);
            switch (size) {
                .b => wr(u8, x.a, @truncate(v)),
                .w => wr(u16, x.a, @truncate(v)),
                .l => wr(u32, x.a, @truncate(v)),
                else => wr(T, x.a, v),
            }
            return next(ip, r);
        }
    };
}

inline fn misaligned(mem: op.MemOp, env: *const interp.Env, addr: u64, size: u8) bool {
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
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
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
                return next(ip, r);
            }
            const raw = access: {
                if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                break :access env.memory.load(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem });
            } catch |e| {
                var at = r.cur;
                at.op = x.x;
                r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .read, .err = e } };
                return;
            };
            const v = if (x.mem.signed) signExtend(raw, size) else raw;
            wr(T, x.d, @truncate(v));
            tlbMiss(env, addr);
            return next(ip, r);
        }
    };
}

fn GuestSt(comptime T: type, comptime AT: type) type {
    return struct {
        fn h(ip: [*]const Op, r: *Run) void {
            const x = &ip[0];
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
                return next(ip, r);
            }
            (access: {
                if (misaligned(x.mem, env, addr, size)) break :access interp.MemError.Unaligned;
                break :access env.memory.store(env.memory.ctx, addr, .{ .pc = r.cur.pc, .mem = x.mem }, rd(T, x.b));
            }) catch |e| {
                var at = r.cur;
                at.op = x.x;
                r.exit = .{ .mem_fault = .{ .at = at, .addr = addr, .kind = .write, .err = e } };
                return;
            };
            // The slow path marked the page dirty (and noticed code): the
            // entry -- the one there, or the one this miss installs -- takes
            // the next stores.
            if (env.tlb) |t| {
                const e = t.slot(addr);
                if (e.tag != addr >> interp.Tlb.page_shift) t.miss(addr);
                if (e.tag == addr >> interp.Tlb.page_shift) e.first_write = false;
            }
            return next(ip, r);
        }
    };
}

fn signExtend(v: u64, size: u8) u64 {
    if (size >= 8) return v;
    const sh: u6 = @intCast(64 - @as(u32, size) * 8);
    return @bitCast(@as(i64, @bitCast(v << sh)) >> sh);
}

/// Anything else: the interpreter's own code, on this frame.
fn hFallback(ip: [*]const Op, r: *Run) void {
    const inst = &r.block.insts.items[ip[0].x];
    var at = r.cur;
    at.op = ip[0].x;
    const x = interp.exec(r.block, r.env, r.code.frame, inst, at) catch |e| {
        r.err = e;
        return;
    };
    if (x) |exit| {
        r.exit = exit;
        return;
    }
    return next(ip, r);
}

// -- compiling ----------------------------------------------------------------

fn pick(comptime Gen: fn (comptime type, comptime Cond) type, ty: op.Type, c: Cond) *const Handler {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (c) {
                inline else => |cc| return &Gen(T, cc).h,
            }
        },
        .v128 => unreachable,
    }
}

fn pickOp(comptime Gen: fn (comptime type, comptime Opcode) type, comptime ops: []const Opcode, ty: op.Type, o: Opcode) ?*const Handler {
    inline for (ops) |k| {
        if (k == o) return switch (ty) {
            .i32 => &Gen(u32, k).h,
            .i64 => &Gen(u64, k).h,
            .v128 => null,
        };
    }
    return null;
}

const bin_ops = [_]Opcode{ .add, .sub, .mul, .bit_and, .bit_or, .bit_xor, .bit_andc, .bit_orc, .shl, .shr, .sar, .rotl, .rotr };
const un_ops = [_]Opcode{ .mov, .neg, .bit_not, .ext8s, .ext8u, .ext16s, .ext16u, .clz, .rbit, .bswap32 };
const field_ops = [_]Opcode{ .extract, .sextract, .deposit };

fn pickLd(ty: op.Type, mem: op.MemOp) *const Handler {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (mem.size) {
                inline .b, .w, .l, .q => |sz| {
                    if (@sizeOf(T) < sz.bytes()) unreachable;
                    return if (mem.signed) &Ld(T, sz, true).h else &Ld(T, sz, false).h;
                },
                .o => unreachable,
            }
        },
        .v128 => unreachable,
    }
}

fn pickSt(ty: op.Type, mem: op.MemOp) *const Handler {
    switch (ty) {
        inline .i32, .i64 => |t| {
            const T = if (t == .i32) u32 else u64;
            switch (mem.size) {
                inline .b, .w, .l, .q => |sz| {
                    if (@sizeOf(T) < sz.bytes()) unreachable;
                    return &St(T, sz).h;
                },
                .o => unreachable,
            }
        },
        .v128 => unreachable,
    }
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
    var k: usize = 0;
    for (b.insts.items, 0..) |*inst, i| {
        if (inst.op == .set_label) continue;
        ops[k] = compileOne(b, inst, @intCast(i), frame, state, at);
        k += 1;
    }
    return .{ .ops = ops, .frame = frame, .state = state.ptr, .shared_frame = shared };
}

fn compileOne(b: *const Block, inst: *const Inst, index: u32, frame: []u64, state: []u8, at: []const u32) Op {
    const Ptrs = struct {
        fn of(bb: *const Block, fr: []u64, st: []u8, ref: TempRef) P {
            const t = bb.temps.items[ref.index()];
            return if (t.kind == .global) st.ptr + t.offset else @ptrCast(&fr[ref.index()]);
        }
    };
    const fallback = Op{ .h = &hFallback, .x = index };
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    // Any v128 operand: the interpreter's code.
    if (inst.ty == .v128) return fallback;
    for ([_]TempRef{ inst.dst, inst.dst2 } ++ inst.args) |ref| {
        if (!ref.isNone() and b.temps.items[ref.index()].ty == .v128) return fallback;
    }
    var o = Op{ .h = &hFallback, .x = index };
    if (shape.dst and !inst.dst.isNone()) o.d = Ptrs.of(b, frame, state, inst.dst);
    const ptrs = [_]*P{ &o.a, &o.b, &o.c, &o.e };
    const nargs = if (shape.variadic) inst.argCount() else shape.args;
    for (inst.args[0..nargs], 0..) |a, i| ptrs[i].* = Ptrs.of(b, frame, state, a);

    switch (inst.op) {
        .insn_start => return .{ .h = &hInsnStart, .imm = inst.imm, .extra = inst.extra, .y = inst.field.len, .x = index },
        .exit_tb => return .{ .h = &hExitTb, .imm = inst.imm },
        .goto_tb => return .{ .h = &hGotoTb, .imm = inst.imm },
        .lookup_and_goto_ptr => return .{ .h = &hLookup },
        .br => return .{ .h = &hBr, .x = at[b.labels.items[inst.label.index()].at.?] },
        .brcond => {
            o.h = pick(Brcond, inst.ty, inst.cond);
            o.x = at[b.labels.items[inst.label.index()].at.?];
            return o;
        },
        .setcond => o.h = pick(Setcond, inst.ty, inst.cond),
        .movcond => o.h = pick(Movcond, inst.ty, inst.cond),
        .extu_i32_i64 => o.h = &hExtu,
        .ext_i32_i64 => o.h = &hExts,
        .extrl_i64_i32 => o.h = &hExtrl,
        .extrh_i64_i32 => o.h = &hExtrh,
        .extract, .sextract, .deposit => {
            o.h = pickOp(Field, &field_ops, inst.ty, inst.op) orelse return fallback;
            o.x = inst.field.pos;
            o.y = inst.field.len;
        },
        .ld => {
            if (inst.mem.size == .o or inst.imm > state.len or inst.mem.size.bytes() > state.len - inst.imm) return fallback;
            o.a = state.ptr + inst.imm;
            o.h = pickLd(inst.ty, inst.mem);
        },
        .st => {
            if (inst.mem.size == .o or inst.imm > state.len or inst.mem.size.bytes() > state.len - inst.imm) return fallback;
            o.b = o.a;
            o.a = state.ptr + inst.imm;
            o.h = pickSt(inst.ty, inst.mem);
        },
        .guest_ld, .guest_st => {
            if (inst.mem.size == .o) return fallback;
            o.mem = inst.mem;
            const addr_ty = b.temps.items[inst.args[0].index()].ty;
            const st_ = inst.op == .guest_st;
            o.h = switch (inst.ty) {
                .i32 => if (addr_ty == .i32) (if (st_) &GuestSt(u32, u32).h else &GuestLd(u32, u32).h) else (if (st_) &GuestSt(u32, u64).h else &GuestLd(u32, u64).h),
                .i64 => if (addr_ty == .i32) (if (st_) &GuestSt(u64, u32).h else &GuestLd(u64, u32).h) else (if (st_) &GuestSt(u64, u64).h else &GuestLd(u64, u64).h),
                .v128 => unreachable,
            };
        },
        else => {
            if (pickOp(Bin, &bin_ops, inst.ty, inst.op)) |h| {
                o.h = h;
            } else if (pickOp(Un, &un_ops, inst.ty, inst.op)) |h| {
                o.h = h;
            } else return fallback;
        },
    }
    return o;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

// Random straight-line blocks of the ops with handlers of their own, over
// i32 and i64 globals, temps and constants: the compact form and the
// interpreter must leave the same state.
test "the compact form computes what the interpreter does" {
    var prng = std.Random.DefaultPrng.init(0x1adb06);
    const rnd = prng.random();
    const Mem = struct {
        fn load(_: *anyopaque, addr: u64, info: interp.AccessInfo) interp.MemError!u64 {
            if (addr >= 0x9000_0000) return interp.MemError.Unmapped;
            const x = addr *% 0x9e37_79b9_7f4a_7c15;
            const bits = @as(u32, info.mem.size.bytes()) * 8;
            return if (bits >= 64) x else x & ((@as(u64, 1) << @intCast(bits)) - 1);
        }
        fn store(_: *anyopaque, addr: u64, _: interp.AccessInfo, _: u64) interp.MemError!void {
            if (addr >= 0x9000_0000) return interp.MemError.Unmapped;
        }
    };
    var dummy: u8 = 0;
    const conds = [_]Cond{ .eq, .ne, .lt, .ge, .le, .gt, .ltu, .geu, .leu, .gtu };
    for (0..400) |_| {
        var b = Block.init(testing.allocator);
        defer b.deinit();
        var g32: [4]TempRef = undefined;
        var g64: [2]TempRef = undefined;
        for (&g32, 0..) |*g, i| g.* = try b.addGlobal("g", .i32, @intCast(4 * i));
        for (&g64, 0..) |*g, i| g.* = try b.addGlobal("w", .i64, @intCast(16 + 8 * i));
        var v32: std.ArrayList(TempRef) = .empty;
        defer v32.deinit(testing.allocator);
        var v64: std.ArrayList(TempRef) = .empty;
        defer v64.deinit(testing.allocator);
        try v32.appendSlice(testing.allocator, &g32);
        try v64.appendSlice(testing.allocator, &g64);
        const vals = [_]u64{ 0, 1, 31, 32, 63, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x8000_0000_0000_0000, std.math.maxInt(u64) };
        for (vals) |v| {
            try v32.append(testing.allocator, try b.constant(.i32, v));
            try v64.append(testing.allocator, try b.constant(.i64, v));
        }
        try b.insnStart(0x100, 0);
        for (0..30) |_| {
            const wide = rnd.boolean();
            const ty: op.Type = if (wide) .i64 else .i32;
            const pool = if (wide) &v64 else &v32;
            const src = struct {
                fn f(r: std.Random, p: *std.ArrayList(TempRef)) TempRef {
                    return p.items[r.uintLessThan(usize, p.items.len)];
                }
            }.f;
            const dst = if (rnd.uintLessThan(u8, 3) == 0) (if (wide) g64[rnd.uintLessThan(usize, 2)] else g32[rnd.uintLessThan(usize, 4)]) else try b.newTemp(ty);
            var wrote = true;
            switch (rnd.uintLessThan(u8, 9)) {
                0, 1 => try b.binop(bin_ops[rnd.uintLessThan(usize, bin_ops.len)], ty, dst, src(rnd, pool), src(rnd, pool)),
                2 => {
                    const o = un_ops[rnd.uintLessThan(usize, un_ops.len)];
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
                    const mem = op.MemOp{ .size = size, .signed = rnd.boolean() };
                    if (rnd.boolean()) {
                        try b.loadState(ty, dst, @intCast(rnd.uintLessThan(u32, 24)), mem);
                    } else {
                        try b.guestLoad(ty, dst, src(rnd, &v32), mem);
                    }
                },
                else => {
                    try b.storeState(ty, src(rnd, pool), @intCast(rnd.uintLessThan(u32, 24)), .{ .size = if (wide) .q else .l });
                    wrote = false;
                },
            }
            if (wrote and b.temps.items[dst.index()].kind == .temp) try pool.append(testing.allocator, dst);
        }
        try b.exitTb(3);
        try b.verify();

        var s1: [32]u8 = undefined;
        rnd.bytes(&s1);
        var s2 = s1;
        var scratch: [512]u64 = undefined;
        var e1 = interp.Env{ .state = &s1, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store } };
        const x1 = try interp.run(&b, &e1, &scratch);
        var code = try compile(testing.allocator, &b, &s2);
        defer code.deinit(testing.allocator);
        var e2 = interp.Env{ .state = &s2, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store } };
        const x2 = try run(&code, &b, &e2);
        try testing.expectEqualDeep(x1, x2);
        try testing.expectEqualSlices(u8, &s1, &s2);
        try testing.expectEqual(e1.retired, e2.retired);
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
