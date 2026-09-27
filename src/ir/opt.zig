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
    return optimizeWith(gpa, src, .{});
}

pub const Options = struct {
    /// Keep globals in locals between the points where the guest can stop
    /// (`promote`). Off: in this interpreter a global operand costs about
    /// what a local does, so the loads and store-backs it adds cost more
    /// than they save (measured, M12.IR C2: loop 2.98 s -> 3.10 s with
    /// read-only globals only, 3.24 s with all; MicroPython 6.0 -> 6.3 /
    /// 6.8 s). A code generator, or a form whose operands are not direct
    /// pointers into the CPU state, would want it on.
    promote: bool = false,
    /// Every scalar global, not only the ones it pays for (see `promote`).
    promote_all: bool = false,
};

pub fn optimizeWith(gpa: Allocator, src: *const Block, opts: Options) Allocator.Error!Block {
    var b = try src.clone(gpa);
    errdefer b.deinit();
    b.verified = false;
    // The passes rewrite instructions in place: verify checks them all.
    b.emitted = 0;
    try forward(gpa, &b);
    try deadCode(gpa, &b);
    try coalesce(gpa, &b);
    if (opts.promote) {
        try promote(gpa, &b, opts.promote_all);
        try deadCode(gpa, &b);
        try coalesce(gpa, &b);
    }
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
    /// Temps that are (or were) some entry's value: `kill` scans `repl`
    /// only for these. Bits are set, never cleared, so it over-approximates.
    is_value: *Bits,

    fn set(self: Known, key: TempRef, value: TempRef) void {
        self.repl[key.index()] = value;
        if (value.index() < self.is_value.bit_length) self.is_value.set(value.index());
    }

    fn get(self: Known, ref: TempRef) TempRef {
        if (ref.isNone() or ref.index() >= self.repl.len) return ref;
        const r = self.repl[ref.index()];
        return if (r.isNone()) ref else r;
    }

    /// `d` was written: nothing equals it, and it equals nothing known.
    fn kill(self: Known, d: TempRef) void {
        if (d.isNone()) return;
        if (d.index() < self.repl.len) self.repl[d.index()] = .none;
        if (d.index() >= self.is_value.bit_length or !self.is_value.isSet(d.index())) return;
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
    var is_value = try Bits.initEmpty(gpa, b.temps.items.len);
    defer is_value.deinit(gpa);
    const known = Known{ .repl = try gpa.alloc(TempRef, b.temps.items.len), .is_value = &is_value };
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
            known.set(inst.dst, inst.args[0]);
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

// -- globals in locals ----------------------------------------------------------

/// Stop points, as `deadCode` finds them: `insn_start`s after an
/// instruction with a guest access or helper call.
fn stopBoundaries(gpa: Allocator, insts: []const Inst) Allocator.Error![]bool {
    const stop_at = try gpa.alloc(bool, insts.len);
    var touched = false;
    for (insts, 0..) |inst, i| {
        stop_at[i] = false;
        if (inst.op == .insn_start) {
            stop_at[i] = touched;
            touched = false;
        } else if (isStop(inst.op)) touched = true;
    }
    return stop_at;
}

/// Keep each scalar global the block uses in a local: loaded at the
/// start, stored back where the guest can stop (before a guest access or
/// helper call, before the boundary after one, before an exit) if it was
/// written since the last such point, and reloaded after a helper call
/// (which may change any global) or a state store over it. A state load
/// over a global first stores it. The interpreter reads a local from its
/// scratch; a global, from the CPU state.
fn promote(gpa: Allocator, b: *Block, opts_all: bool) Allocator.Error!void {
    const nt = b.temps.items.len;
    // Global temp index -> its local, or none.
    const local = try gpa.alloc(TempRef, nt);
    defer gpa.free(local);
    @memset(local, .none);
    var list: std.ArrayList(TempRef) = .empty;
    defer list.deinit(gpa);
    // Only where it pays in this interpreter, whose global operand costs
    // little more than a local: a global read more than once and never
    // written in the block (no store back), so the local saves state loads
    // and adds only the one at the start (and after a helper).
    const reads = try gpa.alloc(u32, nt);
    defer gpa.free(reads);
    @memset(reads, 0);
    const written = try gpa.alloc(bool, nt);
    defer gpa.free(written);
    @memset(written, false);
    for (b.insts.items) |inst| {
        for (inst.args[0..argCount(&inst)]) |a| if (a.index() < nt) {
            reads[a.index()] += 1;
        };
        for (defs(&inst)) |d| if (!d.isNone() and d.index() < nt) {
            written[d.index()] = true;
        };
        if (inst.op == .st) for (b.temps.items, 0..) |t, k| {
            if (t.kind == .global and !t.pad and overlaps(b, TempRef.from(k), inst.imm, inst.mem.size.bytes())) written[k] = true;
        };
    }
    for (b.temps.items[0..nt], 0..) |t, k| {
        if (t.kind != .global or t.pad or t.ty == .v128) continue;
        if (opts_all or (reads[k] >= 2 and !written[k])) {
            local[k] = try b.newLocal(t.ty);
            try list.append(gpa, TempRef.from(k));
        }
    }
    if (list.items.len == 0) return;

    const stop_at = try stopBoundaries(gpa, b.insts.items);
    defer gpa.free(stop_at);
    var dirty = try Bits.initEmpty(gpa, nt);
    defer dirty.deinit(gpa);
    const at_label = try gpa.alloc(Bits, b.labels.items.len);
    defer {
        for (at_label) |*x| x.deinit(gpa);
        gpa.free(at_label);
    }
    for (at_label) |*x| x.* = try Bits.initEmpty(gpa, nt);

    var out: std.ArrayList(Inst) = .empty;
    errdefer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, b.insts.items.len + 2 * list.items.len);

    const Emit = struct {
        fn load(o: *std.ArrayList(Inst), a: Allocator, bb: *const Block, g: TempRef, l: TempRef) !void {
            const t = bb.temps.items[g.index()];
            try o.append(a, .{ .op = .ld, .ty = t.ty, .dst = l, .imm = t.offset, .mem = .{ .size = if (t.ty == .i32) .l else .q } });
        }
        fn store(o: *std.ArrayList(Inst), a: Allocator, bb: *const Block, g: TempRef, l: TempRef) !void {
            const t = bb.temps.items[g.index()];
            try o.append(a, .{ .op = .st, .ty = t.ty, .args = .{ l, .none, .none, .none }, .imm = t.offset, .mem = .{ .size = if (t.ty == .i32) .l else .q } });
        }
        fn flush(o: *std.ArrayList(Inst), a: Allocator, bb: *const Block, lst: []const TempRef, loc: []const TempRef, d: *Bits) !void {
            for (lst) |g| if (d.isSet(g.index())) try store(o, a, bb, g, loc[g.index()]);
            d.unsetAll();
        }
    };

    for (list.items) |g| try Emit.load(&out, gpa, b, g, local[g.index()]);

    for (b.insts.items, 0..) |orig, i| {
        var inst = orig;
        const sync = isStop(inst.op) or (inst.op == .insn_start and stop_at[i]) or switch (inst.op) {
            .exit_tb, .goto_tb, .lookup_and_goto_ptr => true,
            else => false,
        };
        if (sync) try Emit.flush(&out, gpa, b, list.items, local, &dirty);
        if (inst.op == .set_label) dirty.setUnion(at_label[inst.label.index()]);
        if (inst.op == .ld) {
            for (list.items) |g| if (dirty.isSet(g.index()) and overlaps(b, g, inst.imm, inst.mem.size.bytes())) {
                try Emit.store(&out, gpa, b, g, local[g.index()]);
                dirty.unset(g.index());
            };
        }
        var wrote: [2]TempRef = .{ .none, .none };
        for (defs(&inst), 0..) |d, k| {
            if (!d.isNone() and d.index() < nt and !local[d.index()].isNone()) wrote[k] = d;
        }
        if (!inst.dst.isNone() and inst.dst.index() < nt and !local[inst.dst.index()].isNone()) inst.dst = local[inst.dst.index()];
        if (!inst.dst2.isNone() and inst.dst2.index() < nt and !local[inst.dst2.index()].isNone()) inst.dst2 = local[inst.dst2.index()];
        for (inst.args[0..argCount(&inst)]) |*a| {
            if (a.index() < nt and !local[a.index()].isNone()) a.* = local[a.index()];
        }
        try out.append(gpa, inst);
        for (wrote) |g| if (!g.isNone()) dirty.set(g.index());
        switch (inst.op) {
            .br, .brcond => at_label[inst.label.index()].setUnion(dirty),
            // A helper may have changed any global.
            .call => for (list.items) |g| {
                if (g != wrote[0] and g != wrote[1]) try Emit.load(&out, gpa, b, g, local[g.index()]);
            },
            .st => for (list.items) |g| if (overlaps(b, g, inst.imm, inst.mem.size.bytes())) {
                try Emit.load(&out, gpa, b, g, local[g.index()]);
                dirty.unset(g.index());
            },
            else => {},
        }
    }
    b.insts.deinit(gpa);
    b.insts = out;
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

    var o = try optimizeWith(testing.allocator, &b, .{ .promote = false });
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
    var o = try optimizeWith(testing.allocator, &b, .{ .promote = false });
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

test "promoted globals: stored before a stop and an exit, reloaded after a helper" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r1 = try b.addGlobal("r1", .i32, 4);
    try b.insnStart(0x100, 0);
    try b.binop(.add, .i32, r0, r0, try b.constant(.i32, 1));
    try b.binop(.add, .i32, r0, r0, try b.constant(.i32, 1)); // r0 += 2, one store
    try b.callHelper(0, .i32, null, &.{}, .{}); // reads and writes globals
    try b.insnStart(0x104, 0);
    try b.binop(.add, .i32, r1, r0, try b.constant(.i32, 10));
    try b.exitTb(0);
    try b.verify();
    var o = try optimizeWith(testing.allocator, &b, .{ .promote = true, .promote_all = true });
    defer o.deinit();
    try o.verify();
    // Before the call: r0 stored. After it: r0 reloaded (the helper may
    // have changed it). Before the exit: r1 stored.
    var saw_store_r0_before_call = false;
    var saw_reload_after_call = false;
    var saw_store_r1 = false;
    var after_call = false;
    for (o.insts.items) |inst| {
        if (inst.op == .st and inst.imm == 0 and !after_call) saw_store_r0_before_call = true;
        if (inst.op == .call) after_call = true;
        if (inst.op == .ld and inst.imm == 0 and after_call) saw_reload_after_call = true;
        if (inst.op == .st and inst.imm == 4) saw_store_r1 = true;
        // No op names a global any more.
        for (inst.args[0..argCount(&inst)]) |a| try testing.expect(o.temps.items[a.index()].kind != .global);
    }
    try testing.expect(saw_store_r0_before_call and saw_reload_after_call and saw_store_r1);

    // And it computes the same: the helper adds 100 to r0.
    const H = struct {
        var st: *[8]u8 = undefined;
        fn h(_: ?*anyopaque, _: []const u64) interp.HelperError!u64 {
            const v = std.mem.readInt(u32, st[0..4], .little);
            std.mem.writeInt(u32, st[0..4], v + 100, .little);
            return 0;
        }
    };
    for ([_]*const Block{ &b, &o }) |blk| {
        var state: [8]u8 = @splat(0);
        H.st = &state;
        var dummy: u8 = 0;
        const Mem = struct {
            fn load(_: *anyopaque, _: u64, _: interp.AccessInfo) interp.MemError!u64 {
                return 0;
            }
            fn store(_: *anyopaque, _: u64, _: interp.AccessInfo, _: u64) interp.MemError!void {}
        };
        var env = interp.Env{ .state = &state, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store }, .helpers = &.{H.h} };
        var scratch: [64]u64 = undefined;
        _ = try interp.run(blk, &env, &scratch);
        try testing.expectEqual(102, std.mem.readInt(u32, state[0..4], .little));
        try testing.expectEqual(112, std.mem.readInt(u32, state[4..8], .little));
    }
}
