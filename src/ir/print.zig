//! Rendering IR as text, in the shape QEMU's `-d op` output takes.
//!
//! This is not a nicety. Nearly every bug in a lifter is visible the moment
//! you can read what it emitted, and nearly invisible until then.

const std = @import("std");

const op = @import("op.zig");
const block_mod = @import("block.zig");
const Block = block_mod.Block;
const Inst = op.Inst;
const TempRef = op.TempRef;
const MemOp = op.MemOp;

/// Name a temporary the way a dump should show it: globals by name, constants
/// by value, the rest by index.
pub fn writeTemp(w: *std.Io.Writer, b: Block, ref: TempRef) !void {
    if (ref.isNone()) {
        try w.writeAll("<none>");
        return;
    }
    if (ref.index() >= b.temps.items.len) {
        try w.print("<bad t{d}>", .{ref.index()});
        return;
    }
    const t = b.temp(ref);
    switch (t.kind) {
        .global => try w.writeAll(t.name),
        .constant => if (t.ty == .v128)
            try w.print("$0x{x}", .{(@as(u128, b.temps.items[ref.index() + 1].value) << 64) | t.value})
        else
            try w.print("$0x{x}", .{t.value}),
        .local => try w.print("loc{d}", .{ref.index()}),
        .temp => try w.print("t{d}", .{ref.index()}),
    }
}

/// The mnemonic for a memory operation, TCG-style: `ld8u`, `st16`, `ld`.
///
/// A full-width access is unsuffixed, matching TCG, so the common case stays
/// short.
fn writeMemMnemonic(w: *std.Io.Writer, base: []const u8, mem: MemOp, is_load: bool) !void {
    try w.writeAll(base);
    if (mem.size != .q) {
        const bits: u16 = @as(u16, mem.size.bytes()) * 8;
        if (is_load) {
            try w.print("{d}{c}", .{ bits, @as(u8, if (mem.signed) 's' else 'u') });
        } else {
            try w.print("{d}", .{bits});
        }
    }
}

/// A big-endian guest access says so; little-endian is the unmarked default,
/// since every target ladybug started with is little-endian.
fn writeEndian(w: *std.Io.Writer, mem: MemOp) !void {
    if (mem.endian == .big) try w.writeAll("_be");
}

/// One instruction, without a trailing newline.
pub fn writeInst(w: *std.Io.Writer, b: Block, inst: Inst) !void {
    const shape = op.shapeOf(inst.op);

    // A call reads like one: `call_i32 t0=$0x5(t1,t2)`, or `call $0x5()`
    // with no result. Listing the result among the arguments, as a plain
    // operand list would, makes it impossible to tell which is which.
    if (inst.op == .call) {
        try w.writeAll("call");
        if (!inst.dst.isNone()) {
            try w.writeAll(inst.ty.suffix());
            try w.writeByte(' ');
            try writeTemp(w, b, inst.dst);
            try w.writeByte('=');
        } else try w.writeByte(' ');
        try w.print("$0x{x}(", .{inst.imm});
        for (inst.args[0..inst.argCount()], 0..) |a, i| {
            if (i != 0) try w.writeByte(',');
            try writeTemp(w, b, a);
        }
        try w.writeByte(')');
        if (inst.flags.pure) try w.writeAll(" pure");
        return;
    }

    // Mnemonic, with the memory width folded in and the type suffix appended.
    switch (inst.op) {
        .ld => try writeMemMnemonic(w, "ld", inst.mem, true),
        .st => try writeMemMnemonic(w, "st", inst.mem, false),
        .guest_ld => {
            try writeMemMnemonic(w, "guest_ld", inst.mem, true);
            try writeEndian(w, inst.mem);
        },
        .guest_st => {
            try writeMemMnemonic(w, "guest_st", inst.mem, false);
            try writeEndian(w, inst.mem);
        },
        .guest_ld_excl, .guest_st_cond, .cmpxchg => {
            try writeMemMnemonic(w, inst.op.name(), inst.mem, inst.op != .guest_st_cond);
            try writeEndian(w, inst.mem);
        },
        else => try w.writeAll(inst.op.name()),
    }
    if (inst.op.isTyped()) try w.writeAll(inst.ty.suffix());

    var wrote_operand = false;
    const sep = struct {
        fn write(writer: *std.Io.Writer, first: *bool) !void {
            try writer.writeAll(if (first.*) " " else ",");
            first.* = false;
        }
    }.write;
    var first = true;

    if (shape.dst and !(shape.variadic and inst.dst.isNone())) {
        try sep(w, &first);
        try writeTemp(w, b, inst.dst);
        wrote_operand = true;
    }
    if (shape.dst2) {
        try sep(w, &first);
        try writeTemp(w, b, inst.dst2);
    }
    const nargs = if (shape.variadic) inst.argCount() else shape.args;
    for (inst.args[0..nargs]) |a| {
        try sep(w, &first);
        try writeTemp(w, b, a);
        wrote_operand = true;
    }

    // `ld`/`st` address the CPU state, which TCG shows as an offset from the
    // environment pointer. Spelling it `env` makes the distinction from a
    // guest access obvious at a glance.
    if (shape.imm and (inst.op == .ld or inst.op == .st)) {
        try sep(w, &first);
        try w.print("env,$0x{x}", .{inst.imm});
    } else if (shape.imm) {
        try sep(w, &first);
        try w.print("$0x{x}", .{inst.imm});
    }
    if (shape.extra) try w.print(",$0x{x}", .{inst.extra});
    if (inst.op == .insn_start and inst.field.len != 0) try w.print(" +{d}", .{inst.field.len});

    if (shape.field) {
        try sep(w, &first);
        try w.print("$0x{x},$0x{x}", .{ inst.field.pos, inst.field.len });
    }
    if (shape.cond) {
        try sep(w, &first);
        try w.writeAll(inst.cond.name());
    }
    if (shape.label) {
        try sep(w, &first);
        try w.print("$L{d}", .{inst.label.index()});
    }
    if (shape.vec) try w.print(" {t}", .{inst.vece});
    if (shape.fp) {
        // `fadd_i32 t0,t1,t2,t3,ctl` then the format, e.g. `f32`, or
        // `f64>s32 rz frac=8` for a conversion.
        const a = inst.fp;
        try w.print(" {t}", .{a.fmt});
        if (inst.op == .fcvt) try w.print(">{t}", .{a.to});
        if (a.round != .control) try w.print(" r{t}", .{a.round});
        if (a.frac != 0) try w.print(" frac={d}", .{a.frac});
        if (a.exact) try w.writeAll(" exact");
        if (a.signal) try w.writeAll(" signal");
        if (a.rv) try w.writeAll(" rv");
    }
}

/// A whole block: a header line naming the guest range, then the instructions.
pub fn writeBlock(w: *std.Io.Writer, b: Block) !void {
    return writeBlockAt(w, b, true);
}

/// `writeBlock`, optionally with each op's guest instruction in the
/// margin (IR 3 part 2c): the pc it was lifted from, which the optimiser
/// carries along (`Inst.src`), so an op that has moved still says where
/// it came from. Only where it changes, so a block reads as blocks of
/// one guest instruction each.
pub fn writeBlockAt(w: *std.Io.Writer, b: Block, pcs: bool) !void {
    try w.print("---- block {x:0>16}..{x:0>16}  ({d} insts, {d} temps)\n", .{
        b.pc,
        b.pc_end,
        b.insts.items.len,
        b.temps.items.len,
    });
    // Only for a lifted block: one with no guest instructions at all (a
    // hand-written test block) reads better without an empty margin.
    const margin = pcs and b.insn_pcs.items.len > 0;
    var last: u16 = op.Inst.no_src;
    for (b.insts.items) |inst| {
        // Labels sit flush left so blocks stand out, as TCG prints them.
        if (inst.op == .set_label) {
            try w.print("$L{d}:\n", .{inst.label.index()});
            continue;
        }
        if (margin) {
            if (inst.src != last) {
                if (b.srcPc(inst)) |pc| try w.print("{x:0>8} ", .{pc}) else try w.writeAll("         ");
                last = inst.src;
            } else try w.writeAll("       . ");
        }
        try w.writeAll(" ");
        try writeInst(w, b, inst);
        try w.writeByte('\n');
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn instText(buf: []u8, b: Block, inst: Inst) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try writeInst(&w, b, inst);
    return w.buffered();
}

fn blockText(buf: []u8, b: Block) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try writeBlock(&w, b);
    return w.buffered();
}

test "temporaries print by kind" {
    var b = Block.init(testing.allocator);
    defer b.deinit();

    const rax = try b.addGlobal("rax", .i64, 0);
    const t = try b.newTemp(.i64);
    const loc = try b.newLocal(.i64);
    const c = try b.constant(.i64, 0x2a);

    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeTemp(&w, b, rax);
    try w.writeByte(' ');
    try writeTemp(&w, b, t);
    try w.writeByte(' ');
    try writeTemp(&w, b, loc);
    try w.writeByte(' ');
    try writeTemp(&w, b, c);
    try testing.expectEqualStrings("rax t1 loc2 $0x2a", w.buffered());
}

test "an out-of-range temporary prints rather than crashing the dump" {
    // A dump is what you reach for when something is already wrong, so it has
    // to survive a malformed block.
    var b = Block.init(testing.allocator);
    defer b.deinit();
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeTemp(&w, b, TempRef.from(99));
    try testing.expectEqualStrings("<bad t99>", w.buffered());
}

test "arithmetic prints as three-address code" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const rax = try b.addGlobal("rax", .i64, 0);
    const t0 = try b.newTemp(.i64);
    const one = try b.constant(.i64, 1);

    var buf: [128]u8 = undefined;
    try b.binop(.add, .i64, t0, rax, one);
    try testing.expectEqualStrings("add_i64 t1,rax,$0x1", try instText(&buf, b, b.insts.items[0]));

    const t32 = try b.newTemp(.i32);
    try b.unop(.neg, .i32, t32, t32);
    try testing.expectEqualStrings("neg_i32 t3,t3", try instText(&buf, b, b.insts.items[1]));
}

test "bitwise ops print with their usual names" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    var buf: [128]u8 = undefined;

    try b.binop(.bit_and, .i64, t0, t0, t0);
    try testing.expectEqualStrings("and_i64 t0,t0,t0", try instText(&buf, b, b.insts.items[0]));
    try b.binop(.bit_xor, .i64, t0, t0, t0);
    try testing.expectEqualStrings("xor_i64 t0,t0,t0", try instText(&buf, b, b.insts.items[1]));
}

test "movi prints its immediate" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    try b.movi(.i64, t0, 0x2a);

    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("movi_i64 t0,$0x2a", try instText(&buf, b, b.insts.items[0]));
}

test "CPU-state access prints as an offset from env" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    var buf: [128]u8 = undefined;

    try b.loadState(.i64, t0, 0x10, .{ .size = .q });
    try testing.expectEqualStrings("ld_i64 t0,env,$0x10", try instText(&buf, b, b.insts.items[0]));

    // A narrow access folds its width into the mnemonic, as TCG does.
    try b.loadState(.i64, t0, 0x8, .{ .size = .l, .signed = true });
    try testing.expectEqualStrings("ld32s_i64 t0,env,$0x8", try instText(&buf, b, b.insts.items[1]));

    try b.storeState(.i64, t0, 0x18, .{ .size = .w });
    try testing.expectEqualStrings("st16_i64 t0,env,$0x18", try instText(&buf, b, b.insts.items[2]));
}

test "guest memory access is visibly distinct from CPU state" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    const addr = try b.newTemp(.i64);
    var buf: [128]u8 = undefined;

    try b.guestLoad(.i64, t0, addr, .{ .size = .l });
    try testing.expectEqualStrings("guest_ld32u_i64 t0,t1", try instText(&buf, b, b.insts.items[0]));

    try b.guestStore(.i64, addr, t0, .{ .size = .q });
    try testing.expectEqualStrings("guest_st_i64 t1,t0", try instText(&buf, b, b.insts.items[1]));
}

test "bitfield ops print their position and length" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const rax = try b.addGlobal("rax", .i64, 0);
    const t0 = try b.newTemp(.i64);
    var buf: [128]u8 = undefined;

    // What a write to `al` looks like.
    try b.deposit(.i64, rax, rax, t0, 0, 8);
    try testing.expectEqualStrings("deposit_i64 rax,rax,t1,$0x0,$0x8", try instText(&buf, b, b.insts.items[0]));

    // ...and a read of `ah`.
    try b.extract(.i64, t0, rax, 8, 8, false);
    try testing.expectEqualStrings("extract_i64 t1,rax,$0x8,$0x8", try instText(&buf, b, b.insts.items[1]));
}

test "conditions print last, as TCG shows them" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    const t1 = try b.newTemp(.i64);
    const l = try b.newLabel();
    var buf: [128]u8 = undefined;

    try b.setcond(.i64, .ltu, t0, t0, t1);
    try testing.expectEqualStrings("setcond_i64 t0,t0,t1,ltu", try instText(&buf, b, b.insts.items[0]));

    try b.movcond(.i64, .eq, t0, t0, t1, t0, t1);
    try testing.expectEqualStrings("movcond_i64 t0,t0,t1,t0,t1,eq", try instText(&buf, b, b.insts.items[1]));

    try b.brcond(.i64, .ne, t0, t1, l);
    try testing.expectEqualStrings("brcond_i64 t0,t1,ne,$L0", try instText(&buf, b, b.insts.items[2]));
}

test "control flow prints without a type suffix" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const l = try b.newLabel();
    var buf: [64]u8 = undefined;

    try b.br(l);
    try testing.expectEqualStrings("br $L0", try instText(&buf, b, b.insts.items[0]));

    try b.exitTb(0x7);
    try testing.expectEqualStrings("exit_tb $0x7", try instText(&buf, b, b.insts.items[1]));

    try b.call(3);
    try testing.expectEqualStrings("call $0x3()", try instText(&buf, b, b.insts.items[2]));
}

test "a whole block reads like TCG output" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    b.pc = 0x10_0000;
    b.pc_end = 0x10_0008;

    const rax = try b.addGlobal("rax", .i64, 0);
    const t0 = try b.newTemp(.i64);
    try b.movi(.i64, t0, 0x2a);
    try b.mov(.i64, rax, t0);
    try b.exitTb(0);
    try b.verify();

    var buf: [512]u8 = undefined;
    const text = try blockText(&buf, b);
    try testing.expectEqualStrings(
        \\---- block 0000000000100000..0000000000100008  (3 insts, 2 temps)
        \\ movi_i64 t1,$0x2a
        \\ mov_i64 rax,t1
        \\ exit_tb $0x0
        \\
    , text);
}

test "labels sit flush left so blocks stand out" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newLocal(.i64);
    const zero = try b.constant(.i64, 0);
    const loop = try b.newLabel();

    try b.movi(.i64, t0, 3);
    try b.setLabel(loop);
    try b.binop(.sub, .i64, t0, t0, try b.constant(.i64, 1));
    try b.brcond(.i64, .ne, t0, zero, loop);
    try b.exitTb(0);
    try b.verify();

    var buf: [512]u8 = undefined;
    const text = try blockText(&buf, b);
    try testing.expectEqualStrings(
        \\---- block 0000000000000000..0000000000000000  (5 insts, 3 temps)
        \\ movi_i64 loc0,$0x3
        \\$L0:
        \\ sub_i64 loc0,loc0,$0x1
        \\ brcond_i64 loc0,$0x0,ne,$L0
        \\ exit_tb $0x0
        \\
    , text);
}

test "a big-endian guest access is marked" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i32);
    const addr = try b.newTemp(.i32);
    var buf: [128]u8 = undefined;

    try b.guestLoad(.i32, t0, addr, .{ .size = .l, .endian = .big });
    try testing.expectEqualStrings("guest_ld32u_be_i32 t0,t1", try instText(&buf, b, b.insts.items[0]));
    try b.guestStore(.i32, addr, t0, .{ .size = .w, .endian = .big });
    try testing.expectEqualStrings("guest_st16_be_i32 t1,t0", try instText(&buf, b, b.insts.items[1]));
}

test "a helper call prints the operands it has" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i32);
    const t1 = try b.newTemp(.i32);
    var buf: [128]u8 = undefined;

    try b.callHelper(5, .i32, t0, &.{t1}, .{});
    try testing.expectEqualStrings("call_i32 t0=$0x5(t1)", try instText(&buf, b, b.insts.items[0]));
    try b.callHelper(6, .i32, null, &.{ t0, t1 }, .{ .pure = true });
    try testing.expectEqualStrings("call $0x6(t0,t1) pure", try instText(&buf, b, b.insts.items[1]));
}

test "insn_start prints the guest address and its extra word" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    var buf: [64]u8 = undefined;
    try b.insnStart(0x800_0100, 0x18);
    try testing.expectEqualStrings("insn_start $0x8000100,$0x18", try instText(&buf, b, b.insts.items[0]));
}

test "double-width and conversion ops print TCG's way" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const lo = try b.newTemp(.i32);
    const hi = try b.newTemp(.i32);
    const w = try b.newTemp(.i64);
    var buf: [96]u8 = undefined;
    try b.op2(.mulu2, .i32, lo, hi, &.{ lo, hi });
    try testing.expectEqualStrings("mulu2_i32 t0,t1,t0,t1", try instText(&buf, b, b.insts.items[0]));
    try b.unop(.extu_i32_i64, .i64, w, lo);
    try testing.expectEqualStrings("extu_i32_i64 t2,t0", try instText(&buf, b, b.insts.items[1]));
}

test "vector ops print their element size, v128 constants in full" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const v = try b.newTemp(.v128);
    const k = try b.constantV128(0x1_0000_0000_0000_0002);
    var buf: [96]u8 = undefined;
    try b.emit(.{ .op = .add_vec, .ty = .v128, .dst = v, .args = .{ v, k, .none, .none }, .vece = .e32 });
    try testing.expectEqualStrings("add_vec_v128 t0,t0,$0x10000000000000002 e32", try instText(&buf, b, b.insts.items[0]));
    try b.emit(.{ .op = .goto_tb, .imm = 1 });
    try testing.expectEqualStrings("goto_tb $0x1", try instText(&buf, b, b.insts.items[1]));
}

test "the guest-pc margin names the instruction each op came from" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    try b.insnStart(0x1000, 0);
    try b.binop(.add, .i32, r0, r0, try b.constant(.i32, 1));
    try b.insnStart(0x1002, 0);
    try b.binop(.add, .i32, r0, r0, try b.constant(.i32, 2));
    try b.exitTb(0);
    try b.verify();
    // Every op knows its guest instruction, and `insn_pcs` has them in order.
    try testing.expectEqualSlices(u64, &.{ 0x1000, 0x1002 }, b.insn_pcs.items);
    try testing.expectEqual(0x1000, b.srcPc(b.insts.items[1]).?);
    try testing.expectEqual(0x1002, b.srcPc(b.insts.items[3]).?);
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeBlock(&w, b);
    const text = w.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "00001000  insn_start") != null);
    try testing.expect(std.mem.indexOf(u8, text, "00001002  insn_start") != null);
    // The second op of each instruction is marked as a continuation.
    try testing.expect(std.mem.indexOf(u8, text, "       .  add_i32") != null);

    // Through the optimiser, an op keeps its guest instruction even where
    // the boundary it followed is gone.
    var o = try @import("opt.zig").optimizeWith(testing.allocator, &b, .{});
    defer o.deinit();
    var found = false;
    for (o.insts.items) |inst| {
        if (inst.op == .add or inst.op == .mov) {
            if (o.srcPc(inst)) |pc| {
                if (pc == 0x1002) found = true;
            }
        }
    }
    try testing.expect(found);
}
