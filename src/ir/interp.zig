//! The IR interpreter: runs one translation block, TCI-style.
//!
//! There is no host code generator behind this, on purpose. ladybug's value
//! is in what it can see and change while a guest runs, and every one of
//! those hooks is a line here rather than a patch to generated machine code.
//!
//! Values are carried as `u64` and truncated to the op's type after every
//! operation, so an `i32` op never leaks high bits into the next one. Globals
//! live in the caller's CPU-state bytes and are read and written in place,
//! which means a block that stops half way -- a memory fault, a budget --
//! leaves every earlier guest instruction's effects committed, exactly as the
//! hardware would.

const std = @import("std");

const op = @import("op.zig");
const block_mod = @import("block.zig");
const space_mod = @import("../emu/space.zig");

const Block = block_mod.Block;
const Inst = op.Inst;
const Type = op.Type;
const TempRef = op.TempRef;
const AddressSpace = space_mod.AddressSpace;
const AccessError = space_mod.AccessError;
const AccessKind = space_mod.AccessKind;

/// Returned by a helper that wants the guest to stop. The helper records why
/// in its own context; the interpreter only reports where.
pub const HelperError = error{Stop};

/// A native helper, as `call` invokes it. `ctx` is `Env.helper_ctx`,
/// normally the architecture's CPU object; `args` are the operand values.
pub const Helper = *const fn (ctx: ?*anyopaque, args: []const u64) HelperError!u64;

/// Called after each guest instruction retires, with its address. The CPU
/// state already holds that instruction's results.
pub const RetireHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64) void,
};

pub const Env = struct {
    /// The guest CPU state. Globals are byte offsets into this, and `ld`/`st`
    /// address it directly.
    state: []u8,
    space: *AddressSpace,
    helpers: []const Helper = &.{},
    helper_ctx: ?*anyopaque = null,
    on_retire: ?RetireHook = null,
    /// Guest instructions left to start. Null means no limit. Checked at each
    /// `insn_start`, so the budget is exact even in the middle of a block.
    budget: ?u64 = null,
    /// Guest instructions retired so far, across every block run with this
    /// environment.
    retired: u64 = 0,
};

pub const Exit = union(enum) {
    /// The block ended normally through `exit_tb`, with its immediate.
    exit_tb: u64,
    /// A helper stopped the guest during the instruction at `pc`.
    helper_stop: u64,
    /// A guest access failed during the instruction at `pc`.
    mem_fault: struct { pc: u64, addr: u64, kind: AccessKind, err: AccessError },
    /// The budget ran out. `pc` is the first instruction *not* run.
    budget: u64,
};

pub const Error = error{
    /// `scratch` is smaller than the block's temp table.
    ScratchTooSmall,
    /// A global or `ld`/`st` offset reaches past the end of the CPU state.
    StateOutOfRange,
    /// `call` named a helper the environment does not have.
    NoSuchHelper,
    /// A branch to a label the block never placed. `Block.verify` catches
    /// this; seeing it here means the block was not verified.
    LabelNeverPlaced,
};

/// Run `block` to completion or until something stops it. `scratch` holds
/// the block's temporaries and must have at least one slot per temp.
pub fn run(block: *const Block, env: *Env, scratch: []u64) Error!Exit {
    const temps = block.temps.items;
    const insts = block.insts.items;
    if (scratch.len < temps.len) return Error.ScratchTooSmall;

    var cur_pc: u64 = block.pc;
    // Whether an instruction has started and not yet been reported retired.
    var in_insn = false;

    var ip: usize = 0;
    while (ip < insts.len) {
        const inst = &insts[ip];
        ip += 1;

        switch (inst.op) {
            .insn_start => {
                if (in_insn) retire(env, cur_pc);
                cur_pc = inst.imm;
                if (env.budget) |*left| {
                    if (left.* == 0) return .{ .budget = cur_pc };
                    left.* -= 1;
                }
                in_insn = true;
            },
            .set_label => {},
            .br => ip = try target(block, inst),
            .brcond => {
                const a = try get(block, env, scratch, inst.args[0]);
                const b = try get(block, env, scratch, inst.args[1]);
                if (inst.cond.eval(a, b, inst.ty)) ip = try target(block, inst);
            },
            .exit_tb => {
                if (in_insn) retire(env, cur_pc);
                return .{ .exit_tb = inst.imm };
            },

            .ld => {
                const v = try loadState(env, inst.imm, inst.mem);
                try set(block, env, scratch, inst.dst, v, inst.ty);
            },
            .st => {
                const v = try get(block, env, scratch, inst.args[0]);
                try storeState(env, inst.imm, inst.mem, v);
            },

            .guest_ld => {
                const addr = try get(block, env, scratch, inst.args[0]);
                const size = inst.mem.size.bytes();
                const raw = env.space.load(addr, size, inst.mem.endian) catch |e|
                    return .{ .mem_fault = .{ .pc = cur_pc, .addr = addr, .kind = .read, .err = e } };
                const v = if (inst.mem.signed) signExtendBytes(raw, size) else raw;
                try set(block, env, scratch, inst.dst, v, inst.ty);
            },
            .guest_st => {
                const addr = try get(block, env, scratch, inst.args[0]);
                const v = try get(block, env, scratch, inst.args[1]);
                env.space.store(addr, inst.mem.size.bytes(), inst.mem.endian, v) catch |e|
                    return .{ .mem_fault = .{ .pc = cur_pc, .addr = addr, .kind = .write, .err = e } };
            },

            .call => {
                if (inst.imm >= env.helpers.len) return Error.NoSuchHelper;
                var vals: [op.MAX_ARGS]u64 = undefined;
                const n = inst.argCount();
                for (inst.args[0..n], 0..) |a, i| vals[i] = try get(block, env, scratch, a);
                const r = env.helpers[@intCast(inst.imm)](env.helper_ctx, vals[0..n]) catch
                    return .{ .helper_stop = cur_pc };
                if (!inst.dst.isNone()) try set(block, env, scratch, inst.dst, r, inst.ty);
            },

            else => {
                const v = try compute(block, env, scratch, inst);
                try set(block, env, scratch, inst.dst, v, inst.ty);
            },
        }
    }
    // `Block.verify` guarantees a terminator, so falling off the end means an
    // unverified block. Treat it as an exit rather than inventing an error:
    // the effects so far are real.
    if (in_insn) retire(env, cur_pc);
    return .{ .exit_tb = 0 };
}

fn retire(env: *Env, pc: u64) void {
    env.retired += 1;
    if (env.on_retire) |h| h.func(h.ctx, pc);
}

fn target(block: *const Block, inst: *const Inst) Error!usize {
    return block.labels.items[inst.label.index()].at orelse Error.LabelNeverPlaced;
}

/// The value-producing ops that need nothing but their operands.
fn compute(block: *const Block, env: *Env, scratch: []u64, inst: *const Inst) Error!u64 {
    const ty = inst.ty;
    const m = ty.mask();
    const bits: u7 = @intCast(ty.bits());
    const shape = op.shapeOf(inst.op);

    var a: u64 = 0;
    var b: u64 = 0;
    if (shape.args >= 1) a = (try get(block, env, scratch, inst.args[0])) & m;
    if (shape.args >= 2) b = (try get(block, env, scratch, inst.args[1])) & m;

    return switch (inst.op) {
        .mov => a,
        .movi => inst.imm,
        .add => a +% b,
        .sub => a -% b,
        .mul => a *% b,
        .neg => 0 -% a,
        // Division by zero yields zero, and the signed overflow case yields
        // the dividend: that is what ARM's UDIV/SDIV do with traps off, and a
        // frontend whose architecture traps instead checks before dividing.
        .divu => if (b == 0) 0 else a / b,
        .remu => if (b == 0) a else a % b,
        .divs => blk: {
            if (b == 0) break :blk 0;
            const sa = op.signExtend(a, ty);
            const sb = op.signExtend(b, ty);
            if (sb == -1) break :blk 0 -% a;
            break :blk @bitCast(@divTrunc(sa, sb));
        },
        .rems => blk: {
            if (b == 0) break :blk a;
            const sa = op.signExtend(a, ty);
            const sb = op.signExtend(b, ty);
            if (sb == -1) break :blk 0;
            break :blk @bitCast(@rem(sa, sb));
        },

        .bit_and => a & b,
        .bit_or => a | b,
        .bit_xor => a ^ b,
        .bit_not => ~a,
        .bit_andc => a & ~b,
        .bit_orc => a | ~b,

        // Shift counts are taken modulo the width, as most hosts do and as
        // TCG leaves them. An architecture whose shifts saturate (ARM's
        // register-specified shifts do) handles the large counts in its lifter.
        .shl => a << shiftAmt(b, bits),
        .shr => a >> shiftAmt(b, bits),
        .sar => @bitCast(op.signExtend(a, ty) >> shiftAmt(b, bits)),
        .rotl => rotl(a, b, bits),
        .rotr => rotl(a, (bits - (b % bits)) % bits, bits),

        .deposit => blk: {
            const f = inst.field;
            const fm = fieldMask(f.len) << @intCast(f.pos);
            break :blk (a & ~fm) | ((b << @intCast(f.pos)) & fm);
        },
        .extract => (a >> @intCast(inst.field.pos)) & fieldMask(inst.field.len),
        .sextract => blk: {
            const f = inst.field;
            const raw = (a >> @intCast(f.pos)) & fieldMask(f.len);
            break :blk signExtendBits(raw, f.len);
        },

        .ext8s => signExtendBits(a & 0xff, 8),
        .ext8u => a & 0xff,
        .ext16s => signExtendBits(a & 0xffff, 16),
        .ext16u => a & 0xffff,
        .ext32s => signExtendBits(a & 0xffff_ffff, 32),
        .ext32u => a & 0xffff_ffff,

        .bswap16 => @byteSwap(@as(u16, @truncate(a))),
        .bswap32 => @byteSwap(@as(u32, @truncate(a))),
        .bswap64 => @byteSwap(a),

        .clz => if (a == 0) bits else @as(u64, @clz(a)) - (64 - @as(u64, bits)),

        .setcond => @intFromBool(inst.cond.eval(a, b, ty)),
        .movcond => blk: {
            const c = try get(block, env, scratch, inst.args[2]);
            const d = try get(block, env, scratch, inst.args[3]);
            break :blk if (inst.cond.eval(a, b, ty)) c else d;
        },

        // Handled by `run` before reaching here.
        .set_label, .br, .brcond, .exit_tb, .insn_start, .ld, .st, .guest_ld, .guest_st, .call => unreachable,
    };
}

fn shiftAmt(b: u64, bits: u7) u6 {
    return @intCast(b % bits);
}

fn rotl(a: u64, b: u64, bits: u7) u64 {
    const n: u7 = @intCast(b % bits);
    if (n == 0) return a;
    const m: u64 = if (bits == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
    return ((a << @intCast(n)) | (a >> @intCast(bits - n))) & m;
}

fn fieldMask(len: u8) u64 {
    return if (len >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(len)) - 1;
}

/// Sign-extend the low `len` bits of `v` to 64.
fn signExtendBits(v: u64, len: u8) u64 {
    if (len == 0 or len >= 64) return v;
    const shift: u6 = @intCast(64 - @as(u7, @intCast(len)));
    return @bitCast((@as(i64, @bitCast(v << shift))) >> shift);
}

fn signExtendBytes(v: u64, size: u8) u64 {
    return signExtendBits(v, size * 8);
}

// -- operands ----------------------------------------------------------------

fn get(block: *const Block, env: *Env, scratch: []u64, ref: TempRef) Error!u64 {
    const t = &block.temps.items[ref.index()];
    return switch (t.kind) {
        .constant => t.value,
        .global => try loadState(env, t.offset, .{ .size = if (t.ty == .i32) .l else .q }),
        .local, .temp => scratch[ref.index()],
    };
}

fn set(block: *const Block, env: *Env, scratch: []u64, ref: TempRef, value: u64, ty: Type) Error!void {
    const t = &block.temps.items[ref.index()];
    const v = value & ty.mask();
    switch (t.kind) {
        .constant => unreachable, // `Block.emit` refuses a write to a constant.
        .global => try storeState(env, t.offset, .{ .size = if (t.ty == .i32) .l else .q }, v),
        .local, .temp => scratch[ref.index()] = v,
    }
}

fn loadState(env: *Env, offset: u64, mem: op.MemOp) Error!u64 {
    const n = mem.size.bytes();
    if (offset + n > env.state.len) return Error.StateOutOfRange;
    const bytes = env.state[@intCast(offset)..][0..n];
    var v: u64 = 0;
    for (bytes, 0..) |byte, i| v |= @as(u64, byte) << @intCast(i * 8);
    return if (mem.signed) signExtendBytes(v, n) else v;
}

fn storeState(env: *Env, offset: u64, mem: op.MemOp, value: u64) Error!void {
    const n = mem.size.bytes();
    if (offset + n > env.state.len) return Error.StateOutOfRange;
    const bytes = env.state[@intCast(offset)..][0..n];
    for (bytes, 0..) |*byte, i| byte.* = @truncate(value >> @intCast(i * 8));
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A tiny CPU state for tests: four 32-bit registers and a 64-bit one.
const TestState = extern struct {
    r0: u32 = 0,
    r1: u32 = 0,
    r2: u32 = 0,
    r3: u32 = 0,
    wide: u64 = 0,
};

const Fixture = struct {
    state: TestState = .{},
    space: AddressSpace,
    scratch: [64]u64 = undefined,

    fn init() !Fixture {
        var s = AddressSpace.init(testing.allocator);
        errdefer s.deinit();
        try s.addRam("ram", 0x1000, 0x1000);
        return .{ .space = s };
    }

    fn deinit(self: *Fixture) void {
        self.space.deinit();
    }

    fn env(self: *Fixture) Env {
        return .{ .state = std.mem.asBytes(&self.state), .space = &self.space };
    }
};

fn globals(b: *Block) ![4]TempRef {
    return .{
        try b.addGlobal("r0", .i32, @offsetOf(TestState, "r0")),
        try b.addGlobal("r1", .i32, @offsetOf(TestState, "r1")),
        try b.addGlobal("r2", .i32, @offsetOf(TestState, "r2")),
        try b.addGlobal("r3", .i32, @offsetOf(TestState, "r3")),
    };
}

test "arithmetic leaves the right values in the globals" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const t = try b.newTemp(.i32);

    try b.movi(.i32, r[0], 7);
    try b.movi(.i32, r[1], 5);
    try b.binop(.add, .i32, r[2], r[0], r[1]); // 12
    try b.binop(.sub, .i32, t, r[1], r[0]); // -2
    try b.mov(.i32, r[3], t);
    try b.binop(.mul, .i32, r[0], r[2], r[2]); // 144
    try b.exitTb(0);
    try b.verify();

    var e = f.env();
    try testing.expectEqual(Exit{ .exit_tb = 0 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(144, f.state.r0);
    try testing.expectEqual(12, f.state.r2);
    // An i32 result is truncated to 32 bits: -2, not a 64-bit -2.
    try testing.expectEqual(0xffff_fffe, f.state.r3);
}

test "i32 ops wrap and signed ops sign-extend from 32 bits" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0xffff_ffff);
    try b.binop(.add, .i32, r[1], r[0], try b.constant(.i32, 2)); // wraps to 1
    try b.binop(.sar, .i32, r[2], r[0], try b.constant(.i32, 4)); // -1 >> 4 = -1
    try b.binop(.divs, .i32, r[3], try b.constant(.i32, 0xffff_fff6), try b.constant(.i32, 3)); // -10/3 = -3
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(1, f.state.r1);
    try testing.expectEqual(0xffff_ffff, f.state.r2);
    try testing.expectEqual(0xffff_fffd, f.state.r3);
}

test "division by zero and signed overflow give ARM's answers" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const zero = try b.constant(.i32, 0);

    try b.binop(.divu, .i32, r[0], try b.constant(.i32, 9), zero);
    try b.binop(.divs, .i32, r[1], try b.constant(.i32, 0x8000_0000), try b.constant(.i32, 0xffff_ffff));
    try b.exitTb(0);

    f.state.r0 = 99;
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0, f.state.r0);
    try testing.expectEqual(0x8000_0000, f.state.r1);
}

test "bitfields, extensions, swaps and clz" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0x1234_5678);
    try b.extract(.i32, r[1], r[0], 8, 8, false); // 0x56
    try b.deposit(.i32, r[2], r[0], try b.constant(.i32, 0xab), 16, 8); // 0x12ab5678
    try b.unop(.bswap32, .i32, r[3], r[0]); // 0x78563412
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x56, f.state.r1);
    try testing.expectEqual(0x12ab_5678, f.state.r2);
    try testing.expectEqual(0x7856_3412, f.state.r3);

    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const q = try globals(&b2);
    try b2.movi(.i32, q[0], 0x80);
    try b2.extract(.i32, q[1], q[0], 0, 8, true); // sign-extended 0x80
    try b2.unop(.clz, .i32, q[2], q[0]); // 24
    try b2.unop(.clz, .i32, q[3], try b2.constant(.i32, 0)); // 32
    try b2.exitTb(0);
    _ = try run(&b2, &e, &f.scratch);
    try testing.expectEqual(0xffff_ff80, f.state.r1);
    try testing.expectEqual(24, f.state.r2);
    try testing.expectEqual(32, f.state.r3);
}

test "branches, labels and conditional moves do what the IR says" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const one = try b.constant(.i32, 1);
    const zero = try b.constant(.i32, 0);
    const loop = try b.newLabel();
    const skip = try b.newLabel();

    // r0 = 5; r1 = 0; do { r1 += r0; r0 -= 1 } while (r0 != 0)  => r1 = 15
    try b.movi(.i32, r[0], 5);
    try b.movi(.i32, r[1], 0);
    try b.setLabel(loop);
    try b.binop(.add, .i32, r[1], r[1], r[0]);
    try b.binop(.sub, .i32, r[0], r[0], one);
    try b.brcond(.i32, .ne, r[0], zero, loop);
    // Signed: -1 < 1, so the branch is taken and r2 stays 0.
    try b.brcond(.i32, .lt, try b.constant(.i32, 0xffff_ffff), one, skip);
    try b.movi(.i32, r[2], 0xbad);
    try b.setLabel(skip);
    try b.movcond(.i32, .gtu, r[3], r[1], try b.constant(.i32, 10), one, zero);
    try b.exitTb(3);
    try b.verify();

    var e = f.env();
    try testing.expectEqual(Exit{ .exit_tb = 3 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(15, f.state.r1);
    try testing.expectEqual(0, f.state.r2);
    try testing.expectEqual(1, f.state.r3);
}

test "guest loads and stores go through the address space" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0x1010);
    try b.movi(.i32, r[1], 0x8081_8283);
    try b.guestStore(.i32, r[0], r[1], .{ .size = .l });
    try b.guestLoad(.i32, r[2], r[0], .{ .size = .b, .signed = true });
    try b.guestLoad(.i32, r[3], r[0], .{ .size = .l, .endian = .big });
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x8081_8283, try f.space.load(0x1010, 4, .little));
    try testing.expectEqual(0xffff_ff83, f.state.r2);
    try testing.expectEqual(0x8382_8180, f.state.r3);
}

test "an access outside the address space is a typed stop at the right pc" {
    var f = try Fixture.init();
    defer f.deinit();
    f.space.policy = .fault;
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.insnStart(0x100);
    try b.movi(.i32, r[0], 1);
    try b.insnStart(0x102);
    try b.guestLoad(.i32, r[1], try b.constant(.i32, 0x9000), .{ .size = .l });
    try b.insnStart(0x104);
    try b.movi(.i32, r[2], 1);
    try b.exitTb(0);

    var e = f.env();
    const exit = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x102, exit.mem_fault.pc);
    try testing.expectEqual(0x9000, exit.mem_fault.addr);
    try testing.expectEqual(AccessError.Unmapped, exit.mem_fault.err);
    // The instruction before the fault really ran, and the one after did not.
    try testing.expectEqual(1, f.state.r0);
    try testing.expectEqual(0, f.state.r2);
    try testing.expectEqual(1, e.retired);
}

test "the budget stops exactly at an instruction boundary" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    for (0..4) |i| {
        try b.insnStart(0x200 + i * 2);
        try b.binop(.add, .i32, r[0], r[0], try b.constant(.i32, 1));
    }
    try b.exitTb(0);

    var e = f.env();
    e.budget = 3;
    try testing.expectEqual(Exit{ .budget = 0x206 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(3, f.state.r0);
    try testing.expectEqual(3, e.retired);
}

test "the retire hook sees each instruction after its effects land" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.insnStart(0x10);
    try b.movi(.i32, r[0], 1);
    try b.insnStart(0x12);
    try b.movi(.i32, r[0], 2);
    try b.exitTb(0);

    const Log = struct {
        seen: [4][2]u64 = undefined,
        n: usize = 0,
        state: *TestState,
        fn hook(ctx: ?*anyopaque, pc: u64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.seen[self.n] = .{ pc, self.state.r0 };
            self.n += 1;
        }
    };
    var log = Log{ .state = &f.state };
    var e = f.env();
    e.on_retire = .{ .ctx = &log, .func = Log.hook };
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(2, log.n);
    try testing.expectEqual([2]u64{ 0x10, 1 }, log.seen[0]);
    try testing.expectEqual([2]u64{ 0x12, 2 }, log.seen[1]);
}

test "helpers get their operands, return a value, and can stop the guest" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    const H = struct {
        fn sum(ctx: ?*anyopaque, args: []const u64) HelperError!u64 {
            _ = ctx;
            return args[0] + args[1];
        }
        fn stop(ctx: ?*anyopaque, args: []const u64) HelperError!u64 {
            _ = ctx;
            _ = args;
            return HelperError.Stop;
        }
    };
    const helpers = [_]Helper{ H.sum, H.stop };

    try b.insnStart(0x40);
    try b.callHelper(0, r[0], &.{ try b.constant(.i32, 3), try b.constant(.i32, 4) });
    try b.insnStart(0x42);
    try b.callHelper(1, null, &.{});
    try b.exitTb(0);

    var e = f.env();
    e.helpers = &helpers;
    try testing.expectEqual(Exit{ .helper_stop = 0x42 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(7, f.state.r0);

    var bad = Block.init(testing.allocator);
    defer bad.deinit();
    try bad.callHelper(9, null, &.{});
    try bad.exitTb(0);
    try testing.expectError(Error.NoSuchHelper, run(&bad, &e, &f.scratch));
}

test "CPU-state access and 64-bit globals" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const wide = try b.addGlobal("wide", .i64, @offsetOf(TestState, "wide"));
    const t = try b.newTemp(.i64);

    try b.movi(.i64, wide, 0xffff_ffff_0000_0001);
    try b.loadState(.i64, t, @offsetOf(TestState, "wide") + 4, .{ .size = .l, .signed = true });
    try b.storeState(.i64, t, @offsetOf(TestState, "r0"), .{ .size = .l });
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0xffff_ffff_0000_0001, f.state.wide);
    try testing.expectEqual(0xffff_ffff, f.state.r0);

    var oob = Block.init(testing.allocator);
    defer oob.deinit();
    const t2 = try oob.newTemp(.i64);
    try oob.loadState(.i64, t2, 4096, .{});
    try oob.exitTb(0);
    try testing.expectError(Error.StateOutOfRange, run(&oob, &e, &f.scratch));
}
