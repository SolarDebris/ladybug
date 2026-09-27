//! The block optimiser: constant folding, copy propagation, dead code and
//! dead global writes (which is where a lifter's unread flags go), and
//! folding a temp's single-use copy into the op that computed it.
//!
//! The contract is the one the engine relies on to run the result in place
//! of the lifted block: every guest access, helper call and exit happens
//! in the same order with the same values, and the CPU state is exact at
//! every point the guest can stop --
//!
//! - before a guest access or a helper call (a fault or a helper stop
//!   reports the state there);
//! - at the `insn_start` after an instruction that made one (a device may
//!   have asked for an interrupt, taken before that instruction);
//! - at every exit.
//!
//! Between those points a global may hold a stale value: a flag written by
//! one instruction and overwritten by the next is never written at all. So
//! the optimised block is only run when nothing needs the state at every
//! instruction boundary -- no tracing, no taint, and an instruction budget
//! that does not end inside it (see the engine).

const std = @import("std");
const Allocator = std.mem.Allocator;
const op = @import("op.zig");
const block_mod = @import("block.zig");
const interp = @import("interp.zig");
const Block = block_mod.Block;
const Inst = op.Inst;
const TempRef = op.TempRef;
const Bits = std.DynamicBitSetUnmanaged;

/// An optimised copy of `src`, a verified block. The caller verifies it.
pub fn optimize(gpa: Allocator, src: *const Block) Allocator.Error!Block {
    var b = try src.clone(gpa);
    errdefer b.deinit();
    b.verified = false;
    try forward(gpa, &b);
    try deadCode(gpa, &b);
    try coalesce(gpa, &b);
    mergeBoundaries(&b);
    relabel(&b);
    return b;
}

/// Can the guest stop at this op? Before it, the CPU state must be exact.
fn isStop(o: op.Opcode) bool {
    return switch (o) {
        .guest_ld, .guest_st, .guest_ld_excl, .guest_st_cond, .cmpxchg, .call => true,
        else => false,
    };
}

fn isKind(b: *const Block, ref: TempRef, kind: block_mod.TempKind) bool {
    return !ref.isNone() and b.temps.items[ref.index()].kind == kind;
}

fn constValue(b: *const Block, ref: TempRef) ?u64 {
    if (ref.isNone()) return null;
    const t = b.temps.items[ref.index()];
    if (t.kind != .constant or t.ty == .v128) return null;
    return t.value;
}

fn argCount(inst: *const Inst) usize {
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    return if (shape.variadic) inst.argCount() else shape.args;
}

/// Does this op write `dst` (and `dst2`)?
fn defs(inst: *const Inst) [2]TempRef {
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    return .{ if (shape.dst) inst.dst else .none, if (shape.dst2) inst.dst2 else .none };
}

// -- forward: constants and copies --------------------------------------------

/// What the forward pass knows: temp `i` currently equals `repl[i]` (a
/// constant, a global, or another temp or local).
const Known = struct {
    repl: []TempRef,

    fn get(self: Known, ref: TempRef) TempRef {
        if (ref.isNone() or ref.index() >= self.repl.len) return ref;
        const r = self.repl[ref.index()];
        return if (r.isNone()) ref else r;
    }

    /// `d` was written: nothing equals it, and it equals nothing known.
    fn kill(self: Known, d: TempRef) void {
        if (d.isNone()) return;
        if (d.index() < self.repl.len) self.repl[d.index()] = .none;
        for (self.repl) |*r| {
            if (r.* == d) r.* = .none;
        }
    }

    /// Forget every fact whose value satisfies `pred`.
    fn forgetValues(self: Known, b: *const Block, comptime kind: block_mod.TempKind) void {
        for (self.repl) |*r| {
            if (isKind(b, r.*, kind)) r.* = .none;
        }
    }
};

fn forward(gpa: Allocator, b: *Block) Allocator.Error!void {
    const known = Known{ .repl = try gpa.alloc(TempRef, b.temps.items.len) };
    defer gpa.free(known.repl);
    @memset(known.repl, .none);

    var out: std.ArrayList(Inst) = .empty;
    errdefer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, b.insts.items.len);

    for (b.insts.items) |orig| {
        var inst = orig;
        for (inst.args[0..argCount(&inst)]) |*a| a.* = known.get(a.*);

        switch (inst.op) {
            .set_label => {
                // A join: what held on one path may not on the other.
                @memset(known.repl, .none);
                try out.append(gpa, inst);
                continue;
            },
            .br, .brcond => {
                if (inst.op == .brcond) if (constValue(b, inst.args[0])) |x| if (constValue(b, inst.args[1])) |y| {
                    if (!inst.cond.eval(x, y, inst.ty)) continue; // never taken
                    inst = .{ .op = .br, .label = inst.label };
                };
                // A temp dies at a branch; a use past it cannot name one.
                known.forgetValues(b, .temp);
                try out.append(gpa, inst);
                continue;
            },
            else => {},
        }

        if (inst.op == .movi) {
            inst = .{ .op = .mov, .ty = inst.ty, .dst = inst.dst, .args = .{ try b.constant(inst.ty, inst.imm), .none, .none, .none } };
        } else if (inst.ty != .v128 and interp.isFoldable(inst.op)) {
            try fold(b, &inst);
        }

        for (defs(&inst)) |d| known.kill(d);
        // A helper may change any global behind the IR's back; so may a
        // store to the state over one.
        if (inst.op == .call) known.forgetValues(b, .global);
        if (inst.op == .st) forgetOverlapping(b, known, inst.imm, inst.mem.size.bytes());

        if (inst.op == .mov and inst.ty != .v128 and inst.dst != inst.args[0] and
            (isKind(b, inst.dst, .temp) or isKind(b, inst.dst, .local)) and inst.dst.index() < known.repl.len)
        {
            known.repl[inst.dst.index()] = inst.args[0];
        }
        try out.append(gpa, inst);
    }
    b.insts.deinit(gpa);
    b.insts = out;
}

fn overlaps(b: *const Block, ref: TempRef, off: u64, n: u64) bool {
    const t = b.temps.items[ref.index()];
    const size: u64 = t.ty.bits() / 8;
    return t.offset < off + n and off < t.offset + size;
}

fn forgetOverlapping(b: *const Block, known: Known, off: u64, n: u64) void {
    for (known.repl) |*r| {
        if (isKind(b, r.*, .global) and overlaps(b, r.*, off, n)) r.* = .none;
    }
    for (b.temps.items, 0..) |t, i| {
        if (t.kind == .global and !t.pad and overlaps(b, TempRef.from(i), off, n)) known.kill(TempRef.from(i));
    }
}

/// Fold an op of constants to a constant, or an identity to a copy.
fn fold(b: *Block, inst: *Inst) Allocator.Error!void {
    const n = argCount(inst);
    var vals: [op.MAX_ARGS]u64 = .{ 0, 0, 0, 0 };
    var all = true;
    for (0..n) |i| {
        if (constValue(b, inst.args[i])) |v| vals[i] = v else all = false;
    }
    if (inst.op == .mov) return;
    if (all) {
        const v = interp.evalScalar(inst, vals);
        return toMov(inst, try b.constant(inst.ty, v));
    }
    const ty = inst.ty;
    const m = ty.mask();
    const bits: u64 = ty.bits();
    const a = inst.args[0];
    const x = inst.args[1];
    const ca = constValue(b, a);
    const cx = if (n >= 2) constValue(b, x) else null;
    switch (inst.op) {
        .add, .bit_or, .bit_xor => {
            if (cx) |v| if (v & m == 0) return toMov(inst, a);
            if (ca) |v| if (v & m == 0) return toMov(inst, x);
        },
        .sub, .bit_andc => if (cx) |v| if (v & m == 0) return toMov(inst, a),
        .bit_and => {
            if ((cx != null and cx.? & m == 0) or (ca != null and ca.? & m == 0)) return toMov(inst, try b.constant(ty, 0));
            if (cx) |v| if (v & m == m) return toMov(inst, a);
            if (ca) |v| if (v & m == m) return toMov(inst, x);
        },
        .mul => {
            if ((cx != null and cx.? & m == 0) or (ca != null and ca.? & m == 0)) return toMov(inst, try b.constant(ty, 0));
            if (cx) |v| if (v & m == 1) return toMov(inst, a);
            if (ca) |v| if (v & m == 1) return toMov(inst, x);
        },
        .shl, .shr, .sar, .rotl, .rotr => {
            if (cx) |v| if (v % bits == 0) return toMov(inst, a);
            if (ca) |v| if (v & m == 0 and inst.op != .rotl and inst.op != .rotr) return toMov(inst, try b.constant(ty, 0));
        },
        .extract => if (inst.field.pos == 0 and inst.field.len == bits) return toMov(inst, a),
        .movcond => {
            if (ca != null and cx != null) {
                return toMov(inst, if (inst.cond.eval(ca.?, cx.?, ty)) inst.args[2] else inst.args[3]);
            }
            if (inst.args[2] == inst.args[3]) return toMov(inst, inst.args[2]);
        },
        else => {},
    }
}

fn toMov(inst: *Inst, src: TempRef) void {
    inst.* = .{ .op = .mov, .ty = inst.ty, .dst = inst.dst, .args = .{ src, .none, .none, .none } };
}

// -- backward: dead code ----------------------------------------------------

fn deadCode(gpa: Allocator, b: *Block) Allocator.Error!void {
    const insts = b.insts.items;
    const nt = b.temps.items.len;

    var globals = try Bits.initEmpty(gpa, nt);
    defer globals.deinit(gpa);
    var all = try Bits.initFull(gpa, nt);
    defer all.deinit(gpa);
    for (b.temps.items, 0..) |t, i| {
        if (t.kind == .global and !t.pad) globals.set(i);
    }

    // The instruction boundaries the guest can stop at: after an
    // instruction that made a guest access or a helper call.
    const stop_at = try gpa.alloc(bool, insts.len);
    defer gpa.free(stop_at);
    var touched = false;
    for (insts, 0..) |inst, i| {
        stop_at[i] = false;
        if (inst.op == .insn_start) {
            stop_at[i] = touched;
            touched = false;
        } else if (isStop(inst.op)) touched = true;
    }

    const label_live = try gpa.alloc(?Bits, b.labels.items.len);
    defer {
        for (label_live) |*l| if (l.*) |*x| x.deinit(gpa);
        gpa.free(label_live);
    }
    @memset(label_live, null);
    const keep = try gpa.alloc(bool, insts.len);
    defer gpa.free(keep);
    @memset(keep, true);

    var live = try Bits.initEmpty(gpa, nt);
    defer live.deinit(gpa);

    var i = insts.len;
    while (i > 0) {
        i -= 1;
        const inst = &insts[i];
        switch (inst.op) {
            .exit_tb, .goto_tb, .lookup_and_goto_ptr => {
                live.unsetAll();
                live.setUnion(globals);
                continue;
            },
            .br => {
                live.unsetAll();
                live.setUnion(if (label_live[inst.label.index()]) |l| l else all);
                continue;
            },
            .brcond => {
                live.setUnion(if (label_live[inst.label.index()]) |l| l else all);
                useArgs(b, inst, &live);
                continue;
            },
            .set_label => {
                const l = &label_live[inst.label.index()];
                if (l.*) |*x| x.deinit(gpa);
                l.* = try live.clone(gpa);
                continue;
            },
            .insn_start => {
                if (stop_at[i]) live.setUnion(globals);
                continue;
            },
            else => {},
        }
        const ds = defs(inst);
        const effect = inst.hasSideEffects() or isStop(inst.op);
        if (!effect) {
            var used = false;
            for (ds) |d| {
                if (!d.isNone() and live.isSet(d.index())) used = true;
            }
            if (!used) {
                keep[i] = false;
                continue;
            }
        }
        for (ds) |d| if (!d.isNone()) live.unset(d.index());
        if (isStop(inst.op)) live.setUnion(globals);
        if (inst.op == .ld) {
            for (b.temps.items, 0..) |t, k| {
                if (t.kind == .global and !t.pad and overlaps(b, TempRef.from(k), inst.imm, inst.mem.size.bytes())) live.set(k);
            }
        }
        useArgs(b, inst, &live);
    }

    var w: usize = 0;
    for (insts, 0..) |inst, k| {
        if (keep[k]) {
            insts[w] = inst;
            w += 1;
        }
    }
    b.insts.shrinkRetainingCapacity(w);
}

fn useArgs(b: *const Block, inst: *const Inst, live: *Bits) void {
    for (inst.args[0..argCount(inst)]) |a| {
        if (!a.isNone() and b.temps.items[a.index()].kind != .constant) live.set(a.index());
    }
}

// -- coalescing ---------------------------------------------------------------

/// `t = op ...; mov x, t` with no other use of the temp `t` becomes
/// `x = op ...`: one dispatch fewer, and most lifted register writes look
/// like this.
fn coalesce(gpa: Allocator, b: *Block) Allocator.Error!void {
    const uses = try gpa.alloc(u32, b.temps.items.len);
    defer gpa.free(uses);
    @memset(uses, 0);
    for (b.insts.items) |inst| {
        for (inst.args[0..argCount(&inst)]) |a| {
            if (!a.isNone()) uses[a.index()] += 1;
        }
    }
    const insts = b.insts.items;
    var w: usize = 0;
    var k: usize = 0;
    while (k < insts.len) : (k += 1) {
        const inst = insts[k];
        if (k + 1 < insts.len) {
            const next = insts[k + 1];
            const shape = op.shapeTable[@intFromEnum(inst.op)];
            if (next.op == .mov and next.ty != .v128 and shape.dst and !shape.dst2 and !shape.variadic and
                inst.dst == next.args[0] and isKind(b, inst.dst, .temp) and uses[inst.dst.index()] == 1 and
                b.temps.items[next.dst.index()].ty == b.temps.items[inst.dst.index()].ty)
            {
                var merged = inst;
                merged.dst = next.dst;
                insts[w] = merged;
                w += 1;
                k += 1;
                continue;
            }
        }
        insts[w] = inst;
        w += 1;
    }
    b.insts.shrinkRetainingCapacity(w);
}

// -- instruction boundaries ---------------------------------------------------

/// Drop the `insn_start` of an instruction the guest cannot stop in or
/// before: one with no guest access, helper call, branch, label or exit in
/// it, that does not follow one with an access or a call, and is not the
/// block's first. The next kept `insn_start` counts it in `field.len` (so
/// the retired count is exact wherever it is observed). Every instruction
/// with an exit keeps its own, so none is left uncounted at the end.
fn mergeBoundaries(b: *Block) void {
    const insts = b.insts.items;
    var w: usize = 0;
    var pending: u8 = 0;
    var first = true;
    var prev_stops = false;
    var i: usize = 0;
    while (i < insts.len) : (i += 1) {
        const inst = insts[i];
        if (inst.op != .insn_start) {
            insts[w] = inst;
            w += 1;
            continue;
        }
        // This instruction's body: up to the next insn_start.
        var j = i + 1;
        var quiet = true;
        var stops = false;
        while (j < insts.len and insts[j].op != .insn_start) : (j += 1) {
            const o = insts[j].op;
            if (isStop(o)) stops = true;
            switch (o) {
                .set_label, .br, .brcond, .exit_tb, .goto_tb, .lookup_and_goto_ptr => quiet = false,
                else => {},
            }
        }
        if (stops) quiet = false;
        if (!first and !prev_stops and quiet and pending < std.math.maxInt(u8)) {
            pending += 1;
        } else {
            var keep = inst;
            keep.field.len = pending;
            pending = 0;
            insts[w] = keep;
            w += 1;
        }
        first = false;
        prev_stops = stops;
    }
    b.insts.shrinkRetainingCapacity(w);
}

fn relabel(b: *Block) void {
    for (b.labels.items) |*l| l.at = null;
    for (b.insts.items, 0..) |inst, i| {
        if (inst.op == .set_label) b.labels.items[inst.label.index()].at = i;
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn run(b: *const Block, state: []u8) !interp.Exit {
    const Mem = struct {
        fn load(_: *anyopaque, _: u64, _: interp.AccessInfo) interp.MemError!u64 {
            return 7;
        }
        fn store(_: *anyopaque, _: u64, _: interp.AccessInfo, _: u64) interp.MemError!void {}
    };
    var dummy: u8 = 0;
    var env = interp.Env{ .state = state, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store } };
    var scratch: [64]u64 = undefined;
    return interp.run(b, &env, &scratch);
}

test "folding, copies and dead flags: same exits, fewer ops" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r1 = try b.addGlobal("r1", .i32, 4);
    const nf = try b.addGlobal("nf", .i32, 8);
    // insn 1: r0 = 3 + 4; nf = r0 >> 31
    try b.insnStart(0x100, 0);
    const t0 = try b.newTemp(.i32);
    try b.binop(.add, .i32, t0, try b.constant(.i32, 3), try b.constant(.i32, 4));
    try b.mov(.i32, r0, t0);
    try b.binop(.shr, .i32, nf, r0, try b.constant(.i32, 31));
    // insn 2: r1 = r0 + 0; nf = r1 >> 31 (the first nf is dead: no stop
    // point between, and it is overwritten)
    try b.insnStart(0x102, 0);
    const t1 = try b.newTemp(.i32);
    try b.binop(.add, .i32, t1, r0, try b.constant(.i32, 0));
    try b.mov(.i32, r1, t1);
    try b.binop(.shr, .i32, nf, r1, try b.constant(.i32, 31));
    try b.exitTb(0);
    try b.verify();

    var o = try optimize(testing.allocator, &b);
    defer o.deinit();
    try o.verify();
    try testing.expect(o.insts.items.len < b.insts.items.len);
    var n_nf: usize = 0;
    for (o.insts.items) |inst| {
        if (inst.dst == nf) n_nf += 1;
    }
    try testing.expectEqual(1, n_nf);

    var s1: [12]u8 = @splat(0xaa);
    var s2: [12]u8 = @splat(0xaa);
    _ = try run(&b, &s1);
    _ = try run(&o, &s2);
    try testing.expectEqualSlices(u8, &s1, &s2);
    try testing.expectEqual(7, std.mem.readInt(u32, s2[0..4], .little));
}

test "globals are exact before a guest access and after the instruction that made it" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const nf = try b.addGlobal("nf", .i32, 4);
    try b.insnStart(0x100, 0);
    try b.movi(.i32, nf, 1); // must survive: the load below can fault
    try b.guestLoad(.i32, r0, try b.constant(.i32, 0x1000), .{ .size = .l });
    try b.movi(.i32, nf, 2); // must survive: an interrupt may come before 0x104
    try b.insnStart(0x104, 0);
    try b.movi(.i32, nf, 3); // dead: overwritten with no stop point between
    try b.insnStart(0x108, 0);
    try b.movi(.i32, nf, 4);
    try b.exitTb(0);
    try b.verify();
    var o = try optimize(testing.allocator, &b);
    defer o.deinit();
    try o.verify();
    var seen = [_]bool{false} ** 5;
    for (o.insts.items) |inst| {
        if (inst.op == .mov and inst.dst == nf) seen[@intCast(o.temps.items[inst.args[0].index()].value)] = true;
    }
    try testing.expect(seen[1] and seen[2] and !seen[3] and seen[4]);
}

test "a never-taken branch goes, an always-taken one becomes br" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const skip = try b.newLabel();
    try b.insnStart(0x100, 0);
    const one = try b.constant(.i32, 1);
    try b.brcond(.i32, .eq, one, try b.constant(.i32, 0), skip);
    try b.movi(.i32, r0, 5);
    try b.setLabel(skip);
    try b.exitTb(0);
    try b.verify();
    var o = try optimize(testing.allocator, &b);
    defer o.deinit();
    try o.verify();
    for (o.insts.items) |inst| try testing.expect(inst.op != .brcond);
    var s: [4]u8 = @splat(0);
    _ = try run(&o, &s);
    try testing.expectEqual(5, s[0]);
}
