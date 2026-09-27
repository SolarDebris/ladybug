//! Inferring an MMIO model from the lifted IR, ladybug's answer to what
//! Fuzzware needs angr and symbolic execution for.
//!
//! When a peripheral register is read, the firmware does one of a few things
//! with the value, and the lifted IR shows which: it masks a bit and branches
//! on it, compares it against a command byte, stores it straight back, or
//! ignores it. Reading that off the IR lets ladybug fuzz only the bits the
//! firmware actually uses, the way a per-site model does -- without a config
//! written by hand.
//!
//! The analysis is deliberately conservative and *within one block*: it
//! follows the loaded value forward from its `guest_ld` through the same
//! translation block, tracking which temporaries derive from it. It infers a
//! model only when the evidence is unambiguous, and otherwise returns null so
//! the caller keeps full-width fuzzing. So it is sound in the sense that a
//! wrong guess degrades to more fuzzing, never to a value the firmware would
//! not have accepted -- but it is a heuristic, and a value whose use crosses a
//! block boundary is simply not seen. See PLAN.md.

const std = @import("std");
const ir = @import("../ir.zig");
const Model = @import("mmio_model.zig").Model;

const MAX_SET = 8;

/// Infer a model for the value produced by the `guest_ld` at `ld_index` in
/// `block`, or null to keep fuzzing. `scratch_masks`/`scratch_set` are caller
/// buffers so the analysis allocates nothing.
pub fn infer(block: *const ir.Block, ld_index: usize) ?Model {
    const insts = block.insts.items;
    if (ld_index >= insts.len) return null;
    const ld = insts[ld_index];
    if (ld.op != .guest_ld or ld.dst.isNone()) return null;

    // A within-block taint set: temporaries derived from the loaded value.
    // Bounded to keep the analysis allocation-free; a larger block is not
    // analysed (returns null -> keep fuzzing).
    var tainted = [_]bool{false} ** 512;
    if (block.temps.items.len > tainted.len) return null;
    tainted[ld.dst.index()] = true;

    var stored_back = false; // the value written straight back somewhere
    var and_mask: ?u64 = null; // the (single) AND mask applied
    var multi_mask = false; // more than one distinct AND mask -> not a bitextract
    var masked_control = false; // a masked value fed a branch (the bit-test shape)

    var i = ld_index + 1;
    while (i < insts.len) : (i += 1) {
        const inst = insts[i];
        const shape = ir.op.shapeOf(inst.op);

        var tainted_arg = false;
        var other_const: ?u64 = null;
        for (inst.args[0..shape.args]) |a| {
            if (a.isNone()) continue;
            if (tainted[a.index()]) tainted_arg = true else if (constOf(block, a)) |c| other_const = c;
        }
        if (!tainted_arg) continue;

        switch (inst.op) {
            .guest_st => {
                if (!inst.args[1].isNone() and tainted[inst.args[1].index()]) stored_back = true;
            },
            .bit_and => {
                if (other_const) |m| {
                    if (and_mask) |prev| {
                        if (prev != m) multi_mask = true;
                    } else and_mask = m;
                }
            },
            .setcond, .movcond, .brcond => {
                // A tainted value feeding a condition, where a mask was
                // applied on the way, is the "test a bit and branch" pattern.
                if (and_mask != null) masked_control = true;
            },
            else => {},
        }

        if (!inst.dst.isNone() and taintsForward(inst.op)) tainted[inst.dst.index()] = true;
        if (!inst.dst2.isNone() and taintsForward(inst.op)) tainted[inst.dst2.index()] = true;
    }

    if (stored_back) return .passthrough;
    if (masked_control and !multi_mask) {
        if (and_mask) |m| return maskModel(m);
    }
    return null;
}

/// The model for fuzzing exactly the bits of `mask`: a `bitextract` when they
/// form a single contiguous run (the common status-bit case, which reads
/// smaller in the model file), otherwise a `masked` that scatters the fuzzed
/// bits onto the exact positions -- so `SR & (TXE | RXNE)` is handled too.
fn maskModel(mask: u64) ?Model {
    if (mask == 0) return null;
    if (bitextractOf(mask)) |bx| return bx;
    return .{ .masked = mask };
}

/// Does the loaded value flowing through this op carry to its destination?
fn taintsForward(op: ir.Opcode) bool {
    return switch (op) {
        .mov,
        .bit_and,
        .bit_or,
        .bit_xor,
        .bit_not,
        .bit_andc,
        .bit_orc,
        .shl,
        .shr,
        .sar,
        .rotl,
        .rotr,
        .deposit,
        .extract,
        .sextract,
        .ext8s,
        .ext8u,
        .ext16s,
        .ext16u,
        .ext32s,
        .ext32u,
        .extu_i32_i64,
        .ext_i32_i64,
        .extrl_i64_i32,
        .extrh_i64_i32,
        .bswap16,
        .bswap32,
        .bswap64,
        .add,
        .sub,
        .neg,
        => true,
        else => false,
    };
}

fn constOf(block: *const ir.Block, ref: ir.TempRef) ?u64 {
    if (ref.isNone()) return null;
    const t = block.temps.items[ref.index()];
    return if (t.kind == .constant) t.value else null;
}

/// A mask that is a single bit or a contiguous low run becomes a bitextract of
/// that many bits at that shift; anything scattered returns null.
fn bitextractOf(mask: u64) ?Model {
    if (mask == 0) return null;
    const shift: u6 = @intCast(@ctz(mask));
    const shifted = mask >> shift;
    // Contiguous from the bottom once shifted?
    if (shifted & (shifted + 1) != 0) return null;
    const bits: u8 = @intCast(@popCount(mask));
    if (bits >= 32) return null;
    return .{ .bitextract = .{ .bits = bits, .shift = shift } };
}

/// The set of equality-compared constants, if the analysis found one. Returned
/// separately from `infer` because the `set` model owns a value slice that the
/// caller must allocate. Null when no set was inferred. `out` is filled and
/// the returned slice points into it.
pub fn inferSet(block: *const ir.Block, ld_index: usize, out: *[MAX_SET]u64) ?[]const u64 {
    const insts = block.insts.items;
    if (ld_index >= insts.len) return null;
    const ld = insts[ld_index];
    if (ld.op != .guest_ld or ld.dst.isNone()) return null;

    var tainted = [_]bool{false} ** 512;
    if (block.temps.items.len > tainted.len) return null;
    tainted[ld.dst.index()] = true;

    var n: usize = 0;
    var overflow = false;
    var stored_back = false;
    var and_seen = false;

    var i = ld_index + 1;
    while (i < insts.len) : (i += 1) {
        const inst = insts[i];
        const shape = ir.op.shapeOf(inst.op);
        var tainted_arg = false;
        var other_const: ?u64 = null;
        for (inst.args[0..shape.args]) |a| {
            if (a.isNone()) continue;
            if (tainted[a.index()]) tainted_arg = true else if (constOf(block, a)) |c| other_const = c;
        }
        if (!tainted_arg) continue;
        switch (inst.op) {
            .guest_st => if (!inst.args[1].isNone() and tainted[inst.args[1].index()]) {
                stored_back = true;
            },
            .bit_and => and_seen = true,
            .setcond, .movcond, .brcond => {
                if ((inst.cond == .eq or inst.cond == .ne) and other_const != null) {
                    var dup = false;
                    for (out[0..n]) |v| {
                        if (v == other_const.?) dup = true;
                    }
                    if (!dup) {
                        if (n < MAX_SET) {
                            out[n] = other_const.?;
                            n += 1;
                        } else overflow = true;
                    }
                }
            },
            else => {},
        }
        if (!inst.dst.isNone() and taintsForward(inst.op)) tainted[inst.dst.index()] = true;
    }

    // A set model only when the value is compared to constants and not masked
    // (a masked compare is a bitextract) and not stored back (passthrough).
    if (n == 0 or overflow or stored_back or and_seen) return null;
    return out[0..n];
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// Build a block that reads MMIO and then does `body`, returning the ld index.
const B = struct {
    fn read(block: *ir.Block) !ir.TempRef {
        const g = try block.addGlobal("r0", .i32, 0);
        _ = g;
        const addr = try block.newTemp(.i32);
        const v = try block.newTemp(.i32);
        try block.movi(.i32, addr, 0x4000_0000);
        try block.guestLoad(.i32, v, addr, .{ .size = .l });
        return v;
    }
    fn ldIndex(block: *ir.Block) usize {
        for (block.insts.items, 0..) |inst, i| {
            if (inst.op == .guest_ld) return i;
        }
        unreachable;
    }
};

test "a bit test infers a bitextract of those bits" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const masked = try block.newTemp(.i32);
    const zero = try block.constant(.i32, 0);
    const l = try block.newLabel();
    // v & 0x20 ; if != 0 branch
    try block.binop(.bit_and, .i32, masked, v, try block.constant(.i32, 0x20));
    try block.brcond(.i32, .ne, masked, zero, l);
    try block.setLabel(l);
    try block.exitTb(0);

    const m = infer(&block, B.ldIndex(&block)).?;
    try testing.expect(m == .bitextract);
    try testing.expectEqual(1, m.bitextract.bits);
    try testing.expectEqual(5, m.bitextract.shift); // bit 5 == 0x20
}

test "a test of scattered bits infers a masked model" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const masked = try block.newTemp(.i32);
    const zero = try block.constant(.i32, 0);
    const l = try block.newLabel();
    // v & 0xa0 (bits 5 and 7, non-contiguous) ; if != 0 branch
    try block.binop(.bit_and, .i32, masked, v, try block.constant(.i32, 0xa0));
    try block.brcond(.i32, .ne, masked, zero, l);
    try block.setLabel(l);
    try block.exitTb(0);

    const m = infer(&block, B.ldIndex(&block)).?;
    try testing.expect(m == .masked);
    try testing.expectEqual(0xa0, m.masked);
}

test "storing the value back infers passthrough" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const addr2 = try block.newTemp(.i32);
    try block.movi(.i32, addr2, 0x2000_0000);
    try block.guestStore(.i32, addr2, v, .{ .size = .l });
    try block.exitTb(0);

    try testing.expect(infer(&block, B.ldIndex(&block)).? == .passthrough);
}

test "equality compares infer a value set" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const c = try block.newTemp(.i32);
    const l1 = try block.newLabel();
    const l2 = try block.newLabel();
    try block.brcond(.i32, .eq, v, try block.constant(.i32, 0x55), l1);
    try block.setLabel(l1);
    try block.brcond(.i32, .eq, v, try block.constant(.i32, 0xaa), l2);
    try block.setLabel(l2);
    try block.mov(.i32, c, v);
    try block.exitTb(0);

    var out: [8]u64 = undefined;
    const set = inferSet(&block, B.ldIndex(&block), &out).?;
    try testing.expectEqual(2, set.len);
    try testing.expectEqual(0x55, set[0]);
    try testing.expectEqual(0xaa, set[1]);
    // infer() defers the set to inferSet, so it returns null here.
    try testing.expect(infer(&block, B.ldIndex(&block)) == null);
}

test "an ignored value infers nothing (keep fuzzing)" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    _ = try B.read(&block);
    // The value is never used again.
    try block.exitTb(0);
    try testing.expect(infer(&block, B.ldIndex(&block)) == null);
}

test "bitextractOf recognises single and contiguous masks only" {
    try testing.expectEqual(1, bitextractOf(0x1).?.bitextract.bits);
    try testing.expectEqual(4, bitextractOf(0xf).?.bitextract.bits);
    try testing.expectEqual(3, bitextractOf(0x38).?.bitextract.shift); // 0x38 = bits 3..5
    try testing.expect(bitextractOf(0x5) == null); // scattered
    try testing.expect(bitextractOf(0) == null);
}
