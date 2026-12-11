//! Inferring an MMIO model from the lifted IR, ladybug's answer to what
//! Fuzzware needs angr and symbolic execution for.
//!
//! When a peripheral register is read, the firmware does one of a few things
//! with the value, and the lifted IR shows which: it masks a bit and branches
//! on it, compares it against a command byte, stores it back to the
//! register (a read-modify-write: passthrough), stores a byte of it into a
//! buffer (data: fuzzed in full), or ignores it. Reading that off the IR lets ladybug fuzz only the bits the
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
const ir = @import("../../ir.zig");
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

    var stored_back = false; // the value written back to the address it came from
    var stored_word = false; // ...or kept whole somewhere else (a register value)
    var stored_elsewhere = false; // ...or a byte or halfword of it stored: data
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
        if (!tainted_arg) {
            // A register written from something else no longer holds the
            // value (`movs r3, #2` after `ldr r3, [r3, #64]`): what is
            // stored from it later is not the register's.
            if (!inst.dst.isNone()) tainted[inst.dst.index()] = false;
            if (!inst.dst2.isNone()) tainted[inst.dst2.index()] = false;
            continue;
        }

        switch (inst.op) {
            .guest_st => {
                // Passthrough is a value written back to the register it
                // came from (a read-modify-write), or a whole register
                // kept in memory (STM32 HAL's `tmpreg = RCC->APB1ENR`, an
                // -O0 local in a frame slot). A byte or halfword of it
                // stored elsewhere is data -- a receive register's byte
                // going into a buffer -- and keeps full-width fuzzing.
                // FZ-1 found the old rule (any store: passthrough) starving
                // every UART receive loop, which then read back the last
                // value written there, 0 (PLAN.md M27 AG-3).
                if (!inst.args[1].isNone() and tainted[inst.args[1].index()]) {
                    if (sameValue(block, ld.args[0], ld_index, inst.args[0], i, 3)) {
                        stored_back = true;
                    } else if (@intFromEnum(inst.mem.size) < 4) {
                        stored_elsewhere = true;
                    } else stored_word = true;
                }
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

        if (!inst.dst.isNone()) tainted[inst.dst.index()] = taintsForward(inst.op);
        if (!inst.dst2.isNone()) tainted[inst.dst2.index()] = taintsForward(inst.op);
    }

    if (stored_back or (stored_word and !stored_elsewhere)) return .passthrough;
    if (stored_elsewhere) return null;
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

/// Do `a` (as read at instruction `ai`) and `b` (at `bi`, later) hold the
/// same value? The same constant; the same global not written in between;
/// or the same operation on operands that are the same (to `depth`
/// levels): `ldr r2, [r3, #8] ... str r2, [r3, #8]` lifts to two `add`s of
/// r3 and 8.
fn sameValue(block: *const ir.Block, a: ir.TempRef, ai: usize, b: ir.TempRef, bi: usize, depth: u8) bool {
    if (a.isNone() or b.isNone()) return false;
    const ca = valueOf(block, a, ai);
    const cb = valueOf(block, b, bi);
    if (ca != null and cb != null) return ca.? == cb.?;
    const temps = block.temps.items;
    if (a == b) {
        // A global must keep its value between the two reads.
        if (temps[a.index()].kind == .global) return !writtenBetween(block, a, ai, bi);
        return defOf(block, a, ai) == defOf(block, b, bi);
    }
    if (depth == 0) return false;
    const da = defOf(block, a, ai) orelse return false;
    const db = defOf(block, b, bi) orelse return false;
    const x = block.insts.items[da];
    const y = block.insts.items[db];
    if (x.op != y.op or x.imm != y.imm or x.cond != y.cond) return false;
    switch (x.op) {
        .mov, .add, .sub, .bit_and, .bit_or, .bit_xor, .shl, .shr, .ext32u, .extu_i32_i64, .extrl_i64_i32 => {},
        // Two loads of one address with no store between: the register's
        // address fetched twice from a literal pool (`ldr r2, [pc, #56];
        // ldr r3, [pc, #56]`, a compiler's read-modify-write).
        .guest_ld => {
            if (!std.meta.eql(x.mem, y.mem)) return false;
            var k = @min(da, db) + 1;
            while (k < @max(da, db)) : (k += 1) if (block.insts.items[k].op == .guest_st) return false;
        },
        else => return false,
    }
    const shape = ir.op.shapeOf(x.op);
    for (0..shape.args) |k| if (!sameValue(block, x.args[k], da, y.args[k], db, depth - 1)) return false;
    return true;
}

/// The constant a temp holds at instruction `at`: an interned constant,
/// or a temp a `movi` set.
fn valueOf(block: *const ir.Block, ref: ir.TempRef, at: usize) ?u64 {
    if (constOf(block, ref)) |c| return c;
    if (block.temps.items[ref.index()].kind == .global) return null;
    const d = defOf(block, ref, at) orelse return null;
    const inst = block.insts.items[d];
    return if (inst.op == .movi) inst.imm else null;
}

/// The last instruction before `at` that writes `ref`.
fn defOf(block: *const ir.Block, ref: ir.TempRef, at: usize) ?usize {
    var i = @min(at, block.insts.items.len);
    while (i > 0) {
        i -= 1;
        const inst = block.insts.items[i];
        if (inst.dst == ref or inst.dst2 == ref) return i;
    }
    return null;
}

fn writtenBetween(block: *const ir.Block, ref: ir.TempRef, lo: usize, hi: usize) bool {
    var i = lo + 1;
    while (i < hi) : (i += 1) {
        const inst = block.insts.items[i];
        if (inst.dst == ref or inst.dst2 == ref) return true;
    }
    return false;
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
    // The temps that hold the loaded value itself (a copy, a zero
    // extension no narrower than the load), not something made from it:
    // only a compare of one of these with a constant says what the value
    // is compared with. `lsls r3, r3, #27; bpl` computes Z from the
    // shifted value -- a compare of that with 0, and no `value == 0`.
    var exact = [_]bool{false} ** 512;
    exact[ld.dst.index()] = true;
    const ld_bytes: u32 = ld.mem.size.bytes();
    // ... and the temps that hold its sign extension from the load's
    // width (`ldrb; sxtb`): a compare with K says the value is K's low
    // bytes, when K is such an extension at all.
    var sexted = [_]bool{false} ** 512;
    const ld_mask: u64 = if (ld_bytes >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(ld_bytes * 8)) - 1;

    var n: usize = 0;
    var overflow = false;
    var stored_back = false;
    var and_seen = false;

    var i = ld_index + 1;
    while (i < insts.len) : (i += 1) {
        const inst = insts[i];
        const shape = ir.op.shapeOf(inst.op);
        var tainted_arg = false;
        var exact_arg = false;
        var sexted_arg = false;
        var other_const: ?u64 = null;
        for (inst.args[0..shape.args]) |a| {
            if (a.isNone()) continue;
            if (tainted[a.index()]) {
                tainted_arg = true;
                if (exact[a.index()]) exact_arg = true;
                if (sexted[a.index()]) sexted_arg = true;
            } else if (constOf(block, a)) |c| other_const = c;
        }
        if (!tainted_arg) {
            // Overwritten by something else: no longer the value.
            if (!inst.dst.isNone() and inst.dst.index() < exact.len) {
                exact[inst.dst.index()] = false;
                sexted[inst.dst.index()] = false;
            }
            continue;
        }
        // The value a compare with this constant names (null: none).
        const named: ?u64 = if (other_const) |k| named: {
            if (exact_arg) break :named k;
            if (!sexted_arg) break :named null;
            const low = k & ld_mask;
            const neg = low >> @intCast(ld_bytes * 8 - 1) != 0;
            const as32: u64 = if (neg) (low | ~ld_mask) & 0xffff_ffff else low;
            const as64: u64 = if (neg) low | ~ld_mask else low;
            break :named if (k == as32 or k == as64) low else null;
        } else null;
        switch (inst.op) {
            .guest_st => if (!inst.args[1].isNone() and tainted[inst.args[1].index()]) {
                stored_back = true;
            },
            .bit_and => and_seen = true,
            .setcond, .movcond, .brcond => {
                if ((inst.cond == .eq or inst.cond == .ne) and named != null) {
                    var dup = false;
                    for (out[0..n]) |v| {
                        if (v == named.?) dup = true;
                    }
                    if (!dup) {
                        if (n < MAX_SET) {
                            out[n] = named.?;
                            n += 1;
                        } else overflow = true;
                    }
                }
            },
            else => {},
        }
        if (!inst.dst.isNone()) {
            if (taintsForward(inst.op)) tainted[inst.dst.index()] = true;
            const keeps = switch (inst.op) {
                .mov => true,
                .ext32u, .extu_i32_i64, .extrl_i64_i32 => ld_bytes <= 4,
                .ext16u => ld_bytes <= 2,
                .ext8u => ld_bytes <= 1,
                else => false,
            };
            const from = if (inst.args[0].isNone()) null else @as(?usize, inst.args[0].index());
            const was_exact = from != null and exact[from.?];
            const was_sexted = from != null and sexted[from.?];
            exact[inst.dst.index()] = keeps and was_exact;
            sexted[inst.dst.index()] = switch (inst.op) {
                .ext8s => was_exact and ld_bytes == 1,
                .ext16s => was_exact and ld_bytes == 2,
                .mov => was_sexted,
                else => false,
            };
        }
    }

    // A set model only when the value is compared to constants and not masked
    // (a masked compare is a bitextract) and not stored back (passthrough).
    if (n == 0 or overflow or stored_back or and_seen) return null;
    return out[0..n];
}

/// The bits of the loaded value a branch in the block tests, followed through
/// shifts and constant masks: Thumb's single-bit test `lsls r3, r3, #21; bpl`
/// (bit 10 into N), a sign test (`bgez a5` on RISC-V, `bmi`: bit 31), `tst` /
/// `andi` + a zero compare. For the MMIO report only (PLAN.md M27 AG-7): it
/// names the bit a poll waits for where `infer`, whose models drive fuzzing,
/// does not follow the shape. Null when no branch tests the value, when one
/// tests it through anything else (an add, a compare with a non-zero
/// constant), or when the test covers the whole value (`beqz`: no bit to
/// name).
pub fn inferTested(block: *const ir.Block, ld_index: usize) ?u64 {
    const insts = block.insts.items;
    if (ld_index >= insts.len) return null;
    const ld = insts[ld_index];
    if (ld.op != .guest_ld or ld.dst.isNone()) return null;
    const width: u32 = @min(64, @as(u32, ld.mem.size.bytes()) * 8);
    const full: u64 = if (width >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(width)) - 1;

    // Per temp derived from the value: which of its bits are still there
    // (`mask`, in the loaded value's numbering) and where (`shift`: the
    // temp's bit b+shift is the value's bit b). `flag`: a 0/1 result of a
    // compare that tested `mask`.
    const Track = struct { mask: u64, shift: i32, flag: bool };
    var track: [512]?Track = @splat(null);
    if (block.temps.items.len > track.len) return null;
    track[ld.dst.index()] = .{ .mask = full, .shift = 0, .flag = false };

    var tested: u64 = 0;
    var i = ld_index + 1;
    while (i < insts.len) : (i += 1) {
        const inst = insts[i];
        const shape = ir.op.shapeOf(inst.op);
        var t: ?Track = null;
        var other: ?ir.TempRef = null;
        var other_tracked = false;
        for (inst.args[0..shape.args]) |a| {
            if (a.isNone()) continue;
            if (track[a.index()]) |x| {
                if (t != null) other_tracked = true else t = x;
            } else other = a;
        }
        const d = inst.dst;
        if (t == null) {
            // Overwritten from something else: no longer the value.
            if (!d.isNone()) track[d.index()] = null;
            if (!inst.dst2.isNone()) track[inst.dst2.index()] = null;
            continue;
        }
        const x = t.?;
        const k: ?u64 = if (other) |o| valueOf(block, o, i) else null;
        const bits: i32 = @intCast(@min(64, inst.ty.bits()));
        var out: ?Track = null;
        switch (inst.op) {
            .mov, .ext32u, .extu_i32_i64, .extrl_i64_i32 => out = x,
            // The value shifted by a constant (not a constant shifted by it).
            .shl, .shr => if (!other_tracked and k != null and track[inst.args[0].index()] != null) {
                const n: i32 = @intCast(@min(64, k.?));
                const s = if (inst.op == .shl) x.shift + n else x.shift - n;
                var m = x.mask;
                var b: u6 = 0;
                while (true) : (b += 1) {
                    const at = @as(i32, b) + s;
                    if (at < 0 or at >= bits) m &= ~(@as(u64, 1) << b);
                    if (b == 63) break;
                }
                out = .{ .mask = m, .shift = s, .flag = false };
            },
            .bit_and => if (k) |c| {
                var m = x.mask;
                var b: u6 = 0;
                while (true) : (b += 1) {
                    const at = @as(i32, b) + x.shift;
                    if (at < 0 or at >= 64 or (c >> @intCast(at)) & 1 == 0) m &= ~(@as(u64, 1) << b);
                    if (b == 63) break;
                }
                out = .{ .mask = m, .shift = x.shift, .flag = false };
            },
            // A constant xor'ed in (`bpl` is `NF ^ 1`) leaves which bits
            // decide the value; one or'ed in forces its bits.
            .bit_xor => if (k != null and !other_tracked) {
                out = x;
            },
            .bit_or => if (k) |c| if (!other_tracked) {
                var m = x.mask;
                var b: u6 = 0;
                while (true) : (b += 1) {
                    const at = @as(i32, b) + x.shift;
                    if (at >= 0 and at < 64 and (c >> @intCast(at)) & 1 != 0) m &= ~(@as(u64, 1) << b);
                    if (b == 63) break;
                }
                out = .{ .mask = m, .shift = x.shift, .flag = x.flag };
            },
            .extract => {
                const pos: i32 = inst.field.pos;
                const len: i32 = inst.field.len;
                const s = x.shift - pos;
                var m = x.mask;
                var b: u6 = 0;
                while (true) : (b += 1) {
                    const at = @as(i32, b) + s;
                    if (at < 0 or at >= len) m &= ~(@as(u64, 1) << b);
                    if (b == 63) break;
                }
                out = .{ .mask = m, .shift = s, .flag = false };
            },
            .setcond, .brcond => {
                // Against zero only: eq/ne test every bit left, lt/ge
                // the sign bit (of the op's width), a flag's eq/ne the
                // bits it was computed from.
                const vs_zero = !other_tracked and k != null and k.? == 0 and inst.args[1] == (other orelse ir.TempRef.none);
                var m: ?u64 = null;
                if (vs_zero) switch (inst.cond) {
                    .eq, .ne => m = x.mask,
                    .lt, .ge => if (!x.flag) {
                        const sb = bits - 1 - x.shift;
                        if (sb >= 0 and sb < 64 and (x.mask >> @intCast(sb)) & 1 != 0) m = @as(u64, 1) << @intCast(sb);
                    },
                    else => {},
                };
                if (inst.op == .brcond) {
                    if (m) |mm| tested |= mm else return null;
                } else if (m) |mm| out = .{ .mask = mm, .shift = 0, .flag = true };
            },
            else => {},
        }
        if (!d.isNone()) track[d.index()] = out;
        if (!inst.dst2.isNone()) track[inst.dst2.index()] = null;
    }
    if (tested == 0 or tested == full) return null;
    return tested;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "inferTested: Thumb's lsls #21 into N, then bpl, tests bit 10" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const res = try block.newTemp(.i32);
    const nf = try block.newTemp(.i32);
    const zf = try block.newTemp(.i32);
    const zero = try block.constant(.i32, 0);
    const l = try block.newLabel();
    // As the Thumb lifter gives `ldr r3, [r5]; lsls r3, r3, #21; bpl`.
    const cf = try block.newTemp(.i32);
    const pl = try block.newTemp(.i32);
    try block.binop(.shl, .i32, res, v, try block.constant(.i32, 21));
    try block.extract(.i32, cf, v, 11, 1, false); // C: computed, not branched on
    try block.binop(.shr, .i32, nf, res, try block.constant(.i32, 31));
    try block.setcond(.i32, .eq, zf, res, zero); // Z: likewise
    try block.binop(.bit_xor, .i32, pl, nf, try block.constant(.i32, 1));
    try block.brcond(.i32, .ne, pl, zero, l);
    try block.setLabel(l);
    try block.exitTb(0);
    try testing.expectEqual(@as(?u64, 1 << 10), inferTested(&block, B.ldIndex(&block)));
    // infer itself (fuzzing's model) is unchanged by it.
    try testing.expect(infer(&block, B.ldIndex(&block)) == null);
}

test "inferTested: a sign test (bgez) tests bit 31; a mask then a flag tests the mask" {
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const l = try block.newLabel();
        try block.brcond(.i32, .ge, v, try block.constant(.i32, 0), l);
        try block.setLabel(l);
        try block.exitTb(0);
        try testing.expectEqual(@as(?u64, 0x8000_0000), inferTested(&block, B.ldIndex(&block)));
    }
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const masked = try block.newTemp(.i32);
        const zf = try block.newTemp(.i32);
        const zero = try block.constant(.i32, 0);
        const l = try block.newLabel();
        try block.binop(.bit_and, .i32, masked, v, try block.constant(.i32, 0x400));
        try block.setcond(.i32, .eq, zf, masked, zero);
        try block.brcond(.i32, .ne, zf, zero, l);
        try block.setLabel(l);
        try block.exitTb(0);
        try testing.expectEqual(@as(?u64, 0x400), inferTested(&block, B.ldIndex(&block)));
    }
}

test "inferTested: a whole-value zero test or a compare with a constant names no bit" {
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const l = try block.newLabel();
        try block.brcond(.i32, .eq, v, try block.constant(.i32, 0), l);
        try block.setLabel(l);
        try block.exitTb(0);
        try testing.expectEqual(@as(?u64, null), inferTested(&block, B.ldIndex(&block)));
    }
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const l = try block.newLabel();
        try block.brcond(.i32, .eq, v, try block.constant(.i32, 5), l);
        try block.setLabel(l);
        try block.exitTb(0);
        try testing.expectEqual(@as(?u64, null), inferTested(&block, B.ldIndex(&block)));
    }
}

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

test "storing the value back to its register infers passthrough" {
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const set = try block.newTemp(.i32);
    try block.binop(.bit_or, .i32, set, v, try block.constant(.i32, 1));
    // The same address, made again (as a lifter does for the store).
    const addr2 = try block.newTemp(.i32);
    try block.movi(.i32, addr2, 0x4000_0000);
    try block.guestStore(.i32, addr2, set, .{ .size = .l });
    try block.exitTb(0);

    try testing.expect(infer(&block, B.ldIndex(&block)).? == .passthrough);
}

test "a byte of the value stored elsewhere is data, not passthrough (FZ-1's receive loop)" {
    // A receive loop: the data register's byte goes into a RAM buffer
    // (`lbu a1, 0(s1); sb a1, 0(a0)`). M10f called this passthrough (the
    // last value written there, 0), which starved the parser of input; it
    // keeps full-width fuzzing. A whole word kept elsewhere (HAL's
    // `tmpreg = RCC->APB1ENR`, an -O0 local) stays passthrough.
    for ([_]bool{ true, false }) |byte| {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const addr2 = try block.newTemp(.i32);
        try block.movi(.i32, addr2, 0x2000_0000);
        try block.guestStore(.i32, addr2, v, .{ .size = if (byte) .b else .l });
        try block.exitTb(0);
        const m = infer(&block, B.ldIndex(&block));
        if (byte) try testing.expect(m == null) else try testing.expect(m.? == .passthrough);
    }
}

test "a read-modify-write through a base register is passthrough; another base is not" {
    // ldr r2, [r3, #8]; orr r2, #1; str r2, [r3, #8] -- two adds of r3 and
    // 8 -- and the same with the store through r4.
    for ([_]bool{ true, false }) |same| {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const r3 = try block.addGlobal("r3", .i32, 12);
        const r4 = try block.addGlobal("r4", .i32, 16);
        const eight = try block.constant(.i32, 8);
        const a1 = try block.newTemp(.i32);
        try block.binop(.add, .i32, a1, r3, eight);
        const v = try block.newTemp(.i32);
        try block.guestLoad(.i32, v, a1, .{ .size = .l });
        const set = try block.newTemp(.i32);
        try block.binop(.bit_or, .i32, set, v, try block.constant(.i32, 1));
        const a2 = try block.newTemp(.i32);
        try block.binop(.add, .i32, a2, if (same) r3 else r4, eight);
        try block.guestStore(.i32, a2, set, .{ .size = .b }); // a byte: elsewhere, it is data
        try block.exitTb(0);
        const m = infer(&block, B.ldIndex(&block));
        if (same) try testing.expect(m.? == .passthrough) else try testing.expect(m == null);
    }
}

test "a register overwritten after the read no longer carries it" {
    // ldr r3, [..]; str r3, [sp, #12]; movs r3, #2; strb r3, [r4, #68]:
    // the byte stored is the constant, not the register's (PLC's
    // __HAL_RCC_USART3_CLK_ENABLE then `huart->gState = ...`).
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const v = try B.read(&block);
    const r3 = try block.addGlobal("r3", .i32, 12);
    try block.mov(.i32, r3, v);
    const slot = try block.newTemp(.i32);
    try block.movi(.i32, slot, 0x2000_0f00);
    try block.guestStore(.i32, slot, r3, .{ .size = .l });
    try block.movi(.i32, r3, 2);
    const field = try block.newTemp(.i32);
    try block.movi(.i32, field, 0x2000_0044);
    try block.guestStore(.i32, field, r3, .{ .size = .b });
    try block.exitTb(0);
    try testing.expect(infer(&block, B.ldIndex(&block)).? == .passthrough);
}

test "a read-modify-write whose address comes twice from a literal pool is passthrough" {
    // ldr r2, [pc, #56]; ldr r3, [pc, #56]; ldr r3, [r3]; orr; str r3, [r2]
    var block = ir.Block.init(testing.allocator);
    defer block.deinit();
    const pool = try block.newTemp(.i32);
    try block.movi(.i32, pool, 0x0800_59ac);
    const r2 = try block.newTemp(.i32);
    try block.guestLoad(.i32, r2, pool, .{ .size = .l });
    const r3 = try block.newTemp(.i32);
    try block.guestLoad(.i32, r3, pool, .{ .size = .l });
    const v = try block.newTemp(.i32);
    try block.guestLoad(.i32, v, r3, .{ .size = .l });
    const ld_index = block.insts.items.len - 1;
    const set = try block.newTemp(.i32);
    try block.binop(.bit_or, .i32, set, v, try block.constant(.i32, 0x200));
    try block.guestStore(.i32, r2, set, .{ .size = .l });
    try block.exitTb(0);
    try testing.expect(infer(&block, ld_index).? == .passthrough);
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

test "inferSet: a compare of a shifted value is not a compare of the value (ldrb; lsls #27; bpl)" {
    // The M24 bug M33 FT-13 S4 found: Thumb's `ldrb r3, [r2]; lsls r3,
    // r3, #27; bpl` tests bit 4, and the shift's Z flag -- a setcond of
    // the shifted value with 0 -- was taken for `value == 0`: `set [0x0]`,
    // which pins the read to 0 and the bit is never set.
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const res = try block.newTemp(.i32);
        const nf = try block.newTemp(.i32);
        const zf = try block.newTemp(.i32);
        const pl = try block.newTemp(.i32);
        const zero = try block.constant(.i32, 0);
        const l = try block.newLabel();
        try block.binop(.shl, .i32, res, v, try block.constant(.i32, 27));
        try block.binop(.shr, .i32, nf, res, try block.constant(.i32, 31));
        try block.setcond(.i32, .eq, zf, res, zero);
        try block.binop(.bit_xor, .i32, pl, nf, try block.constant(.i32, 1));
        try block.brcond(.i32, .ne, pl, zero, l);
        try block.setLabel(l);
        try block.exitTb(0);
        var out: [MAX_SET]u64 = undefined;
        try testing.expect(inferSet(&block, B.ldIndex(&block), &out) == null);
    }
    // A copy of the value is still the value.
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const c = try block.newTemp(.i32);
        const l = try block.newLabel();
        try block.mov(.i32, c, v);
        try block.brcond(.i32, .eq, c, try block.constant(.i32, 0x55), l);
        try block.setLabel(l);
        try block.exitTb(0);
        var out: [MAX_SET]u64 = undefined;
        const set = inferSet(&block, B.ldIndex(&block), &out).?;
        try testing.expectEqualSlices(u64, &.{0x55}, set);
    }
    // Arithmetic on it, then a compare: not the value's either.
    {
        var block = ir.Block.init(testing.allocator);
        defer block.deinit();
        const v = try B.read(&block);
        const d = try block.newTemp(.i32);
        const l = try block.newLabel();
        try block.binop(.add, .i32, d, v, try block.constant(.i32, 3));
        try block.brcond(.i32, .eq, d, try block.constant(.i32, 0), l);
        try block.setLabel(l);
        try block.exitTb(0);
        var out: [MAX_SET]u64 = undefined;
        try testing.expect(inferSet(&block, B.ldIndex(&block), &out) == null);
    }
}

test "inferSet: what still is the value -- a zero extension, a sign extension; a mask is not" {
    const Case = struct {
        fn run(comptime op: enum { ext8u, ext8s, ext16s, mask }, size: ir.op.MemOp.Size, k: u64) !?u64 {
            var block = ir.Block.init(testing.allocator);
            defer block.deinit();
            _ = try block.addGlobal("r0", .i32, 0);
            const addr = try block.newTemp(.i32);
            const v = try block.newTemp(.i32);
            try block.movi(.i32, addr, 0x4000_0000);
            try block.guestLoad(.i32, v, addr, .{ .size = size });
            const d = try block.newTemp(.i32);
            const l = try block.newLabel();
            switch (op) {
                .ext8u => try block.unop(.ext8u, .i32, d, v),
                .ext8s => try block.unop(.ext8s, .i32, d, v),
                .ext16s => try block.unop(.ext16s, .i32, d, v),
                .mask => try block.binop(.bit_and, .i32, d, v, try block.constant(.i32, 0xf0)),
            }
            try block.brcond(.i32, .eq, d, try block.constant(.i32, k), l);
            try block.setLabel(l);
            try block.exitTb(0);
            var out: [MAX_SET]u64 = undefined;
            const set = inferSet(&block, B.ldIndex(&block), &out) orelse return null;
            try testing.expectEqual(@as(usize, 1), set.len);
            return set[0];
        }
    };
    // `ldrb; uxtb; cmp #0x41`: the byte is 0x41.
    try testing.expectEqual(@as(?u64, 0x41), try Case.run(.ext8u, .b, 0x41));
    // A word load cut to its low byte is not the word: no set.
    try testing.expectEqual(@as(?u64, null), try Case.run(.ext8u, .l, 0x41));
    // `ldrb; sxtb; cmp #-1` (0xffffffff): the byte is 0xff.
    try testing.expectEqual(@as(?u64, 0xff), try Case.run(.ext8s, .b, 0xffff_ffff));
    try testing.expectEqual(@as(?u64, 0x7f), try Case.run(.ext8s, .b, 0x7f));
    try testing.expectEqual(@as(?u64, 0x8000), try Case.run(.ext16s, .w, 0xffff_8000));
    // A constant no sign-extended byte can be: no value to name.
    try testing.expectEqual(@as(?u64, null), try Case.run(.ext8s, .b, 0x80));
    // A sign extension of a wider load's low byte: not the value.
    try testing.expectEqual(@as(?u64, null), try Case.run(.ext8s, .l, 0x7f));
    // A masked compare is a bit test (`infer`'s bitextract), never a set.
    try testing.expectEqual(@as(?u64, null), try Case.run(.mask, .l, 0x10));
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
