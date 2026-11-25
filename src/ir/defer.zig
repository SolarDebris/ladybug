//! Deferred global writes: the optimiser's answer to stop points.
//!
//! A lifted ARM block writes NZCV after nearly every instruction, and most
//! of those values are overwritten before anything reads them. Dead code
//! elimination alone cannot drop them: a guest access between the write
//! and the overwrite can fault, and the fault is reported -- and the
//! exception entry stacks the PSR -- with the state exact at that point.
//! So instead of running such a write in place, the block runs it only if
//! that stop is actually taken: the instructions computing it go into the
//! stop's *epilogue*, which the engine runs, on the block's own temps,
//! when a run of the block stops there. A stop that is never taken (the
//! usual case) costs nothing.
//!
//! The same applies at the block's exits, against what the successor
//! reads (`liveIn`): what the successor overwrites before anything can
//! see it need not be written at the exit, and goes into the exit's
//! epilogue, which the engine applies (`Engine.settle`, masked by what
//! the successor has written by then) if anything but the successor's
//! own writes would see it.
//!
//! What may be deferred to a stop `p`: an instruction (or a group of them
//! joined by the temps they pass) that runs on every path to `p`, whose
//! results have not been overwritten by `p`, and whose inputs have not
//! changed by `p` -- then the epilogue computes exactly what the
//! instruction would have. Anything else stays in place.

const std = @import("std");
const Allocator = std.mem.Allocator;
const op = @import("op.zig");
const block_mod = @import("block.zig");
const Block = block_mod.Block;
const Inst = op.Inst;
const TempRef = op.TempRef;
const Bits = std.DynamicBitSetUnmanaged;

/// A set of CPU-state bytes.
pub const StateBits = Bits;

/// Where a run of a block can stop with the state observed.
pub const Kind = enum(u8) {
    /// A guest access (a fault); `ord` is the access's ordinal within its
    /// instruction.
    access,
    /// An instruction boundary (an interrupt request, a budget).
    boundary,
    /// A helper call (a helper stop). A helper may read the state, so
    /// nothing is deferred across one; the key exists for the mask.
    call,
    exit0,
    exit1,
    /// `exit_tb` and `lookup_and_goto_ptr`: everything written, no
    /// epilogue; the mask is the intersection over all of them.
    exit_other,
};

pub const Key = struct {
    kind: Kind,
    pc: u64 = 0,
    ord: u16 = 0,

    pub fn eql(a: Key, b: Key) bool {
        return a.kind == b.kind and a.pc == b.pc and a.ord == b.ord;
    }
};

/// A deferred global write: the epilogue leaves the value in `temp`; the
/// engine stores it unless the byte is masked.
pub const Write = struct { offset: u32, size: u8, temp: TempRef };

pub const Epilogue = struct {
    key: Key,
    /// The instructions, on the block's temps; every global write turned
    /// into a temp write recorded in `writes`. No terminator.
    insts: []Inst,
    writes: []Write,
    /// The bytes `writes` cover.
    wbits: StateBits,

    pub fn deinit(self: *Epilogue, gpa: Allocator) void {
        gpa.free(self.insts);
        gpa.free(self.writes);
        self.wbits.deinit(gpa);
    }
};

/// What `plan` decides for a block.
/// An instruction to insert into the block before instruction `before`:
/// a copy of a global into a temp, taken where a deferred instruction
/// would have read it, so the epilogue reads what the instruction would
/// have -- whatever wrote the global since, in this block or the next.
pub const Insert = struct { before: usize, inst: Inst };

pub const Plan = struct {
    /// Per instruction of the block as planned: kept in place.
    keep: []bool,
    inserts: std.ArrayList(Insert) = .empty,
    epis: std.ArrayList(Epilogue) = .empty,

    pub fn deinit(self: *Plan, gpa: Allocator) void {
        gpa.free(self.keep);
        self.inserts.deinit(gpa);
        for (self.epis.items) |*e| e.deinit(gpa);
        self.epis.deinit(gpa);
    }
};

// -- helpers shared with opt.zig ---------------------------------------------

pub fn argCount(inst: *const Inst) usize {
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    return if (shape.variadic) inst.argCount() else shape.args;
}

pub fn defs(inst: *const Inst) [2]TempRef {
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    return .{ if (shape.dst) inst.dst else .none, if (shape.dst2) inst.dst2 else .none };
}

pub fn isAccess(o: op.Opcode) bool {
    return switch (o) {
        .guest_ld, .guest_st, .guest_ld_excl, .guest_st_cond, .cmpxchg => true,
        else => false,
    };
}

/// Can the guest stop at this op (an access or a helper call)? Before it,
/// the CPU state must be exact, or its deferred part in an epilogue.
pub fn isStop(o: op.Opcode) bool {
    return isAccess(o) or o == .call;
}

fn isGlobal(b: *const Block, ref: TempRef) bool {
    return !ref.isNone() and b.temps.items[ref.index()].kind == .global;
}

fn range(bits: *Bits, off: u64, n: u64, on: bool) void {
    const lo = @min(off, bits.bit_length);
    const hi = @min(off + n, bits.bit_length);
    bits.setRangeValue(.{ .start = lo, .end = hi }, on);
}

fn globalRange(b: *const Block, bits: *Bits, ref: TempRef, on: bool) void {
    if (!isGlobal(b, ref)) return;
    const t = b.temps.items[ref.index()];
    range(bits, t.offset, t.ty.bits() / 8, on);
}

fn hasBackwardBranch(b: *const Block) bool {
    for (b.insts.items, 0..) |inst, i| {
        if (inst.label.isNone() or inst.op == .set_label) continue;
        if (b.labels.items[inst.label.index()].at) |to| {
            if (to <= i) return true;
        }
    }
    return false;
}

/// The state bytes written on every path (`must`) and on some path
/// (`maybe`) before each instruction, in linear order, for a block without
/// backward branches. `must[i]`/`maybe[i]` are the sets *before*
/// instruction i.
const Written = struct {
    must: []Bits,
    maybe: []Bits,
    /// The two above are halves of `sets`; one allocation behind every
    /// set (`bitViews`).
    sets: []Bits,
    words: []usize,

    fn deinit(self: *Written, gpa: Allocator) void {
        gpa.free(self.sets);
        gpa.free(self.words);
    }
};

/// `count` bit sets of `bits` bits each, over one allocation: what a pass
/// over a block wants per instruction, without an allocation per set.
fn bitViews(gpa: Allocator, count: usize, bits: usize, full: bool) Allocator.Error!struct { sets: []Bits, words: []usize } {
    const per = (bits + @bitSizeOf(usize) - 1) / @bitSizeOf(usize) + 1; // + padding word
    const words = try gpa.alloc(usize, count * per);
    errdefer gpa.free(words);
    @memset(words, if (full) std.math.maxInt(usize) else 0);
    const sets = try gpa.alloc(Bits, count);
    for (sets, 0..) |*st, i| {
        st.* = .{ .bit_length = bits, .masks = words[i * per ..].ptr };
        if (full and bits % @bitSizeOf(usize) != 0) {
            // The padding bits past `bits` must be clear, as `initFull` leaves them.
            st.setRangeValue(.{ .start = bits, .end = per * @bitSizeOf(usize) - @bitSizeOf(usize) }, false);
        }
    }
    return .{ .sets = sets, .words = words };
}

/// `deferred[i]`: instruction i is not run in place (it is in an epilogue),
/// so its writes do not count. Null: every instruction counts.
fn written(gpa: Allocator, b: *const Block, state_len: usize, deferred: ?[]const bool) Allocator.Error!Written {
    const insts = b.insts.items;
    const n = insts.len;
    const views = try bitViews(gpa, 2 * (n + 1), state_len, false);
    var w = Written{ .must = views.sets[0 .. n + 1], .maybe = views.sets[n + 1 ..], .sets = views.sets, .words = views.words };
    for (w.must) |*x| x.setAll();
    errdefer w.deinit(gpa);
    // Per label: the accumulated sets over the branches to it.
    const lm = try gpa.alloc(?Bits, b.labels.items.len);
    defer {
        for (lm) |*x| if (x.*) |*y| y.deinit(gpa);
        gpa.free(lm);
    }
    @memset(lm, null);
    const lb = try gpa.alloc(?Bits, b.labels.items.len);
    defer {
        for (lb) |*x| if (x.*) |*y| y.deinit(gpa);
        gpa.free(lb);
    }
    @memset(lb, null);

    var must = try Bits.initEmpty(gpa, state_len);
    defer must.deinit(gpa);
    var maybe = try Bits.initEmpty(gpa, state_len);
    defer maybe.deinit(gpa);
    var reachable = true;
    for (insts, 0..) |*inst, i| {
        if (inst.op == .set_label) {
            const l = inst.label.index();
            if (!reachable) {
                must.setAll();
                maybe.unsetAll();
            }
            if (lm[l]) |x| must.setIntersection(x);
            if (lb[l]) |x| maybe.setUnion(x);
            reachable = true;
        }
        w.must[i].setIntersection(must);
        w.maybe[i].setUnion(maybe);
        switch (inst.op) {
            .br, .brcond => {
                const l = inst.label.index();
                if (lm[l]) |*x| x.setIntersection(must) else lm[l] = try must.clone(gpa);
                if (lb[l]) |*x| x.setUnion(maybe) else lb[l] = try maybe.clone(gpa);
                if (inst.op == .br) reachable = false;
                continue;
            },
            .exit_tb, .goto_tb, .lookup_and_goto_ptr => {
                reachable = false;
                continue;
            },
            else => {},
        }
        if (deferred) |d| if (d[i]) continue;
        for (defs(inst)) |dd| {
            if (!isGlobal(b, dd)) continue;
            globalRange(b, &must, dd, true);
            globalRange(b, &maybe, dd, true);
        }
        if (inst.op == .st) {
            range(&must, inst.imm, inst.mem.size.bytes(), true);
            range(&maybe, inst.imm, inst.mem.size.bytes(), true);
        }
    }
    w.must[n].setIntersection(must);
    w.maybe[n].setUnion(maybe);
    return w;
}

// -- live-in ---------------------------------------------------------------------

/// The state bytes a predecessor's exit to `b` must have written: what `b`
/// reads before writing on some path (a stop point does not count as a
/// read: a fault there runs the predecessor's epilogue), plus what `b`
/// may have written on some path but not all by a stop point or exit
/// (the engine cannot then tell which value the byte holds), plus, before
/// a helper call, everything not yet written on every path (the helper
/// reads the state directly), plus whatever `b` does not write on every
/// path to each of its exits: a value left to the epilogue there would be
/// applied at `b`'s exit anyway, which is no saving, only overhead. So an
/// exit leaves to its epilogue exactly what `b` certainly overwrites. A
/// block with a backward branch: everything.
pub fn liveIn(gpa: Allocator, b: *const Block, state_len: usize) Allocator.Error!StateBits {
    var live = try Bits.initEmpty(gpa, state_len);
    errdefer live.deinit(gpa);
    if (hasBackwardBranch(b)) {
        live.setAll();
        return live;
    }
    const insts = b.insts.items;
    // Backward: read before written.
    const label_live = try gpa.alloc(?Bits, b.labels.items.len);
    defer {
        for (label_live) |*l| if (l.*) |*x| x.deinit(gpa);
        gpa.free(label_live);
    }
    @memset(label_live, null);
    var i = insts.len;
    while (i > 0) {
        i -= 1;
        const inst = &insts[i];
        switch (inst.op) {
            .exit_tb, .goto_tb, .lookup_and_goto_ptr => {
                live.unsetAll();
                continue;
            },
            .br => {
                live.unsetAll();
                if (label_live[inst.label.index()]) |l| live.setUnion(l);
                continue;
            },
            .brcond => {
                if (label_live[inst.label.index()]) |l| live.setUnion(l);
                for (inst.args[0..2]) |a| globalRange(b, &live, a, true);
                continue;
            },
            .set_label => {
                const l = &label_live[inst.label.index()];
                if (l.*) |*x| x.deinit(gpa);
                l.* = try live.clone(gpa);
                continue;
            },
            .insn_start => continue,
            else => {},
        }
        for (defs(inst)) |d| globalRange(b, &live, d, false);
        if (inst.op == .st) range(&live, inst.imm, inst.mem.size.bytes(), false);
        if (inst.op == .call) live.setAll();
        if (inst.op == .ld) range(&live, inst.imm, inst.mem.size.bytes(), true);
        for (inst.args[0..argCount(inst)]) |a| globalRange(b, &live, a, true);
    }
    // Forward: at every stop point and exit, maybe-but-not-must written.
    var w = try written(gpa, b, state_len, null);
    defer w.deinit(gpa);
    var tmp = try Bits.initEmpty(gpa, state_len);
    defer tmp.deinit(gpa);
    for (insts, 0..) |*inst, k| {
        const stop = isStop(inst.op) or inst.op == .insn_start or inst.isTerminator();
        if (!stop) continue;
        tmp.unsetAll();
        tmp.setUnion(w.maybe[k]);
        tmp.setIntersection(w.must[k]);
        tmp.toggleAll(); // ~must
        tmp.setIntersection(w.maybe[k]); // maybe & ~must
        live.setUnion(tmp);
        if (inst.op == .call or inst.isTerminator()) {
            // Everything not written on every path: the helper may read
            // it; at an exit, it would be applied there anyway.
            tmp.unsetAll();
            tmp.setUnion(w.must[k]);
            tmp.toggleAll();
            live.setUnion(tmp);
        }
    }
    return live;
}

// -- liveness ------------------------------------------------------------------

pub const StopRule = enum { read_everything, deferrable };

/// Which instructions a backward liveness pass keeps: those with an effect,
/// and those whose result some kept instruction, stop point or exit reads.
/// At a `goto_tb n` with `exit_live[n]`, only the globals overlapping it
/// are live; at other exits, every global. At a guest access or a boundary,
/// every global under `.read_everything`, nothing extra under `.deferrable`
/// (the epilogue will provide it); at a helper call always everything.
pub fn keepSet(gpa: Allocator, b: *const Block, exit_live: [2]?*const StateBits, rule: StopRule) Allocator.Error![]bool {
    const insts = b.insts.items;
    const nt = b.temps.items.len;

    var globals = try Bits.initEmpty(gpa, nt);
    defer globals.deinit(gpa);
    var all = try Bits.initFull(gpa, nt);
    defer all.deinit(gpa);
    for (b.temps.items, 0..) |t, i| {
        if (t.kind == .global and !t.pad) globals.set(i);
    }
    var at_exit: [2]Bits = undefined;
    for (&at_exit, 0..) |*x, n| {
        x.* = try globals.clone(gpa);
        const el = exit_live[n] orelse continue;
        for (b.temps.items, 0..) |t, i| {
            if (t.kind != .global or t.pad) continue;
            var any = false;
            var byte: u64 = t.offset;
            while (byte < t.offset + t.ty.bits() / 8) : (byte += 1) {
                if (byte < el.bit_length and el.isSet(@intCast(byte))) any = true;
            }
            if (!any) x.unset(i);
        }
    }
    defer for (&at_exit) |*x| x.deinit(gpa);

    // The boundaries after an instruction with an access or a call.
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
    errdefer gpa.free(keep);
    @memset(keep, true);

    var live = try Bits.initEmpty(gpa, nt);
    defer live.deinit(gpa);

    var i = insts.len;
    while (i > 0) {
        i -= 1;
        const inst = &insts[i];
        switch (inst.op) {
            .exit_tb, .lookup_and_goto_ptr => {
                live.unsetAll();
                live.setUnion(globals);
                continue;
            },
            .goto_tb => {
                live.unsetAll();
                live.setUnion(at_exit[@intCast(inst.imm & 1)]);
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
                if (stop_at[i] and rule == .read_everything) live.setUnion(globals);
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
        if (inst.op == .call or (isAccess(inst.op) and rule == .read_everything)) live.setUnion(globals);
        if (inst.op == .ld) {
            for (b.temps.items, 0..) |t, k| {
                if (t.kind == .global and !t.pad and overlaps(b, TempRef.from(k), inst.imm, inst.mem.size.bytes())) live.set(k);
            }
        }
        useArgs(b, inst, &live);
    }
    return keep;
}

fn useArgs(b: *const Block, inst: *const Inst, live: *Bits) void {
    for (inst.args[0..argCount(inst)]) |a| {
        if (!a.isNone() and b.temps.items[a.index()].kind != .constant) live.set(a.index());
    }
}

pub fn overlaps(b: *const Block, ref: TempRef, off: u64, n: u64) bool {
    const t = b.temps.items[ref.index()];
    const size: u64 = t.ty.bits() / 8;
    return t.offset < off + n and off < t.offset + size;
}

/// Would `plan` defer anything in `b`? Two liveness passes, for the
/// engine to decide whether optimising a hot block again is worth it.
pub fn hasCandidates(gpa: Allocator, b: *const Block, exit_live: [2]?*const StateBits) Allocator.Error!bool {
    if (hasBackwardBranch(b)) return false;
    const keep_all = try keepSet(gpa, b, .{ null, null }, .read_everything);
    defer gpa.free(keep_all);
    const keep = try keepSet(gpa, b, exit_live, .deferrable);
    defer gpa.free(keep);
    for (keep_all, keep) |a, k| if (a and !k) return true;
    return false;
}

// -- planning --------------------------------------------------------------------

/// A stop point of the block, in linear order.
const StopPt = struct { index: usize, key: Key, hard: bool };

fn stopPoints(gpa: Allocator, b: *const Block) Allocator.Error![]StopPt {
    var list: std.ArrayList(StopPt) = .empty;
    errdefer list.deinit(gpa);
    var pc: u64 = 0;
    var ord: u16 = 0;
    for (b.insts.items, 0..) |inst, i| {
        switch (inst.op) {
            .insn_start => {
                pc = inst.imm;
                ord = 0;
                try list.append(gpa, .{ .index = i, .key = .{ .kind = .boundary, .pc = pc }, .hard = false });
            },
            .call => try list.append(gpa, .{ .index = i, .key = .{ .kind = .call, .pc = pc, .ord = ord }, .hard = true }),
            .goto_tb => try list.append(gpa, .{ .index = i, .key = .{ .kind = if (inst.imm & 1 == 0) .exit0 else .exit1 }, .hard = false }),
            .exit_tb, .lookup_and_goto_ptr => try list.append(gpa, .{ .index = i, .key = .{ .kind = .exit_other }, .hard = true }),
            else => if (isAccess(inst.op)) {
                try list.append(gpa, .{ .index = i, .key = .{ .kind = .access, .pc = pc, .ord = ord }, .hard = false });
                ord += 1;
            },
        }
    }
    return list.toOwnedSlice(gpa);
}

/// Dominators, for a block without backward branches: `dom[p]` has bit
/// `i` set iff instruction `i` runs on every path from the start to `p`.
/// One forward pass: every branch's source precedes its target.
const Dominators = struct {
    dom: []Bits,
    words: []usize,

    fn init(gpa: Allocator, b: *const Block) Allocator.Error!Dominators {
        const insts = b.insts.items;
        const n = insts.len;
        const views = try bitViews(gpa, n, n, false);
        const dom = views.sets;
        for (dom) |*d| d.setAll();
        // Per label: the intersection over the branches to it so far.
        const lab = try gpa.alloc(?Bits, b.labels.items.len);
        defer {
            for (lab) |*x| if (x.*) |*y| y.deinit(gpa);
            gpa.free(lab);
        }
        @memset(lab, null);
        var cur = try Bits.initEmpty(gpa, n);
        defer cur.deinit(gpa);
        var reachable = true;
        for (insts, 0..) |inst, i| {
            if (inst.op == .set_label) {
                const l = inst.label.index();
                if (!reachable) cur.setAll();
                if (lab[l]) |x| cur.setIntersection(x);
                reachable = true;
            }
            cur.set(i);
            dom[i].setIntersection(cur);
            switch (inst.op) {
                .br, .brcond => {
                    const l = inst.label.index();
                    if (lab[l]) |*x| x.setIntersection(cur) else lab[l] = try cur.clone(gpa);
                    if (inst.op == .br) reachable = false;
                },
                .exit_tb, .goto_tb, .lookup_and_goto_ptr => reachable = false,
                else => {},
            }
        }
        return .{ .dom = dom, .words = views.words };
    }

    fn deinit(self: *Dominators, gpa: Allocator) void {
        gpa.free(self.dom);
        gpa.free(self.words);
    }

    fn dominates(self: *const Dominators, i: usize, p: usize) bool {
        return self.dom[p].isSet(i);
    }
};

/// Where each temp, local and global is written: sorted instruction
/// indices, for range queries. A `st` over a global counts as a write of
/// that global.
const Writers = struct {
    /// Per temp index: its writers, in increasing order.
    by: []std.ArrayList(u32),

    fn init(gpa: Allocator, b: *const Block) Allocator.Error!Writers {
        var w = Writers{ .by = try gpa.alloc(std.ArrayList(u32), b.temps.items.len) };
        @memset(w.by, .empty);
        errdefer w.deinit(gpa);
        for (b.insts.items, 0..) |*inst, i| {
            for (defs(inst)) |d| if (!d.isNone()) try w.add(gpa, d, @intCast(i));
            if (inst.op == .st) {
                for (b.temps.items, 0..) |t, k| {
                    if (t.kind == .global and !t.pad and overlaps(b, TempRef.from(k), inst.imm, inst.mem.size.bytes())) try w.add(gpa, TempRef.from(k), @intCast(i));
                }
            }
        }
        return w;
    }

    fn add(self: *Writers, gpa: Allocator, ref: TempRef, i: u32) Allocator.Error!void {
        const l = &self.by[ref.index()];
        // Appended in increasing order; a `st` at the same index as a def
        // of the same global cannot happen, but keep it sorted anyway.
        if (l.items.len == 0 or l.items[l.items.len - 1] < i) try l.append(gpa, i);
    }

    fn deinit(self: *Writers, gpa: Allocator) void {
        for (self.by) |*l| l.deinit(gpa);
        gpa.free(self.by);
    }

    /// Any write of `ref` in [from, to)?
    fn writtenIn(self: *const Writers, from: usize, to: usize, ref: TempRef) bool {
        const l = &self.by[ref.index()];
        // First index >= from.
        var lo: usize = 0;
        var hi: usize = l.items.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (l.items[mid] < from) lo = mid + 1 else hi = mid;
        }
        return lo < l.items.len and l.items[lo] < to;
    }

    /// The last write of `ref` before `i`, or null.
    fn lastBefore(self: *const Writers, i: usize, ref: TempRef) ?usize {
        const l = &self.by[ref.index()];
        var lo: usize = 0;
        var hi: usize = l.items.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (l.items[mid] < i) lo = mid + 1 else hi = mid;
        }
        return if (lo == 0) null else l.items[lo - 1];
    }
};

/// Decide, for `b` (after copy propagation, before dead code elimination),
/// what stays in place and what each stop point's epilogue computes.
/// `exit_live[n]`: the successor's live-in at `goto_tb n` (null: all
/// live); `self_succ[n]`: that successor is `b` itself, whose frame the
/// epilogue would share with the next iteration.
pub fn plan(gpa: Allocator, b: *Block, state_len: usize, exit_live_in: [2]?*const StateBits, self_succ: [2]bool) Allocator.Error!Plan {
    const insts = b.insts.items;
    const n = insts.len;
    var exit_live = exit_live_in;
    if (hasBackwardBranch(b)) {
        // Nothing deferred, exits fully written.
        return .{ .keep = try keepSet(gpa, b, .{ null, null }, .read_everything) };
    }
    var result = Plan{ .keep = undefined };
    const keep_all = try keepSet(gpa, b, .{ null, null }, .read_everything);
    defer gpa.free(keep_all);
    var keep = try keepSet(gpa, b, exit_live, .deferrable);
    errdefer gpa.free(keep);
    const stops = try stopPoints(gpa, b);
    defer gpa.free(stops);
    var doms = try Dominators.init(gpa, b);
    defer doms.deinit(gpa);
    var writers = try Writers.init(gpa, b);
    defer writers.deinit(gpa);

    // Candidates: kept only for stops or exits. Groups: joined by the
    // temps they pass, and by a global one member writes and another
    // reads (the epilogue passes it through the renamed temp).
    const cand = try gpa.alloc(bool, n);
    defer gpa.free(cand);
    for (0..n) |i| cand[i] = keep_all[i] and !keep[i];
    const group = try gpa.alloc(u32, n);
    defer gpa.free(group);
    for (0..n) |i| group[i] = @intCast(i);
    const UF = struct {
        fn find(g: []u32, x: u32) u32 {
            var r = x;
            while (g[r] != r) r = g[r];
            var y = x;
            while (g[y] != r) {
                const nx = g[y];
                g[y] = r;
                y = nx;
            }
            return r;
        }
        fn join(g: []u32, a: u32, c: u32) void {
            const ra = find(g, a);
            const rc = find(g, c);
            if (ra != rc) g[@max(ra, rc)] = @min(ra, rc);
        }
    };
    // Where each temp is written (its last writer, in linear order).
    const writer = try gpa.alloc(?u32, b.temps.items.len);
    defer gpa.free(writer);
    @memset(writer, null);
    for (insts, 0..) |*inst, i| {
        for (defs(inst)) |d| if (!d.isNone()) {
            writer[d.index()] = @intCast(i);
        };
    }
    for (insts, 0..) |*inst, i| {
        if (!cand[i]) continue;
        for (inst.args[0..argCount(inst)]) |a| {
            if (a.isNone() or b.temps.items[a.index()].kind == .constant) continue;
            if (isGlobal(b, a)) {
                const w = writers.lastBefore(i, a) orelse continue;
                if (cand[w]) UF.join(group, @intCast(i), @intCast(w));
            } else {
                const w = writer[a.index()] orelse continue;
                if (cand[w]) UF.join(group, @intCast(i), w);
            }
        }
    }

    // The unions are final: each candidate's root, once.
    const root_of = try gpa.alloc(u32, n);
    defer gpa.free(root_of);
    for (0..n) |i| root_of[i] = if (cand[i]) UF.find(group, @intCast(i)) else std.math.maxInt(u32);
    const inline_group = try gpa.alloc(bool, n);
    defer gpa.free(inline_group);
    @memset(inline_group, false);
    const Members = struct {
        r: []const u32,
        fn is(self: @This(), i: usize, root: u32) bool {
            return self.r[i] == root;
        }
    };
    const mem = Members{ .r = root_of };
    // Is `ref` written in insts[from..to) by an instruction outside group
    // `root`?
    const WrittenOutside = struct {
        fn in(ws: *const Writers, m: Members, root: u32, from: usize, to: usize, ref: TempRef) bool {
            const l = &ws.by[ref.index()];
            for (l.items) |k| {
                if (k < from) continue;
                if (k >= to) break;
                if (!m.is(k, root)) return true;
            }
            return false;
        }
    };
    // The block's writes with candidates deferred: for the self-loop check.
    var w_def = try written(gpa, b, state_len, cand);
    defer w_def.deinit(gpa);

    // Per group and stop: is the group needed there (a member before the
    // stop wrote a global nothing has overwritten by the stop)?
    const needed_at = try gpa.alloc(bool, stops.len * n); // [stop][root]
    defer gpa.free(needed_at);
    @memset(needed_at, false);
    for (0..n) |i| {
        if (!cand[i]) continue;
        const root = root_of[i];
        for (defs(&insts[i])) |g| {
            if (!isGlobal(b, g)) continue;
            for (stops, 0..) |sp, si| {
                if (sp.index <= i) continue;
                if (!writers.writtenIn(i + 1, sp.index, g)) needed_at[si * n + root] = true;
            }
        }
    }
    // Every member before a stop the group is needed at must be on every
    // path to it, with nothing outside the group having written its
    // outputs, and nothing at all its temp inputs, by then; else the
    // group stays in place.
    for (0..n) |r| {
        if (!cand[r] or root_of[r] != r) continue;
        const root: u32 = @intCast(r);
        var ok = true;
        check: for (stops, 0..) |sp, si| {
            if (!needed_at[si * n + r]) continue;
            if (sp.hard) {
                ok = false;
                break;
            }
            for (0..sp.index) |i| {
                if (!mem.is(i, root)) continue;
                const inst = &insts[i];
                if (!doms.dominates(i, sp.index)) {
                    ok = false;
                    break :check;
                }
                for (defs(inst)) |d| if (!d.isNone() and WrittenOutside.in(&writers, mem, root, i + 1, sp.index, d)) {
                    ok = false;
                    break :check;
                };
                for (inst.args[0..argCount(inst)]) |a| {
                    if (a.isNone() or isGlobal(b, a) or b.temps.items[a.index()].kind == .constant) continue;
                    if (writers.writtenIn(i + 1, sp.index, a)) {
                        ok = false;
                        break :check;
                    }
                }
            }
            // A self-loop's exit: the epilogue may run after the next
            // iteration has recomputed its inputs, at any stop past that
            // point; there, its writes must all have been redone.
            const exit_n: ?usize = switch (sp.key.kind) {
                .exit0 => 0,
                .exit1 => 1,
                else => null,
            };
            if (exit_n) |en| if (self_succ[en]) {
                for (0..n) |i| {
                    if (!mem.is(i, root)) continue;
                    for (insts[i].args[0..argCount(&insts[i])]) |a| {
                        if (a.isNone() or b.temps.items[a.index()].kind == .constant) continue;
                        // A temp from a kept instruction, or a global (its
                        // copy is taken where the group starts): recomputed
                        // by the next iteration at that instruction.
                        const w: usize = if (isGlobal(b, a)) i else (writer[a.index()] orelse continue);
                        if (!isGlobal(b, a) and cand[w]) continue; // recomputed by the epilogue itself
                        for (stops) |sp2| {
                            if (sp2.index <= w or sp2.key.kind == .exit0 or sp2.key.kind == .exit1 or sp2.key.kind == .exit_other) continue;
                            for (0..n) |j| {
                                if (!mem.is(j, root)) continue;
                                for (defs(&insts[j])) |g| {
                                    if (!isGlobal(b, g)) continue;
                                    const t = b.temps.items[g.index()];
                                    var byte: u64 = t.offset;
                                    while (byte < t.offset + t.ty.bits() / 8) : (byte += 1) {
                                        if (byte < state_len and !w_def.must[sp2.index].isSet(@intCast(byte))) {
                                            ok = false;
                                            break :check;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };
        }
        if (!ok) {
            for (0..n) |i| if (mem.is(i, root)) {
                inline_group[i] = true;
            };
        }
    }
    // The globals a deferred group reads from outside itself are copied
    // into temps where the group's first member sits (`Plan.inserts`): an
    // epilogue then reads only temps, which nothing changes until the
    // block runs again (a successor writes its own frame). A group reading
    // a global that is written between its first member and the read, or
    // saving fewer instructions than the copies cost, stays in place.
    const GKey = struct { root: u32, g: TempRef };
    var gsnap: std.AutoHashMapUnmanaged(GKey, TempRef) = .empty;
    defer gsnap.deinit(gpa);
    for (0..n) |r| {
        if (!cand[r] or inline_group[r] or root_of[r] != r) continue;
        const root: u32 = @intCast(r);
        var members: usize = 0;
        var first: usize = n;
        for (0..n) |i| {
            if (mem.is(i, root)) {
                members += 1;
                first = @min(first, i);
            }
        }
        var copies: usize = 0;
        var bad = false;
        for (0..n) |i| {
            if (!mem.is(i, root)) continue;
            for (insts[i].args[0..argCount(&insts[i])]) |a| {
                if (!isGlobal(b, a)) continue;
                // Written by a member: the epilogue's own renamed temp.
                if (writers.lastBefore(i, a)) |w| if (mem.is(w, root)) continue;
                // The copy is taken where the group starts: it is what `a`
                // held there, so it serves this read only if nothing wrote
                // `a` in between -- checked for every read, the second
                // included (proofreader round 13: a kept instruction
                // between two members rewrote the global).
                if (writers.writtenIn(first, i, a)) {
                    bad = true;
                    break;
                }
                if (gsnap.contains(.{ .root = root, .g = a })) continue;
                const t = try b.newTemp(b.temps.items[a.index()].ty);
                try gsnap.put(gpa, .{ .root = root, .g = a }, t);
                copies += 1;
            }
            if (bad) break;
        }
        if (bad or copies >= members) {
            for (0..n) |i| if (mem.is(i, root)) {
                inline_group[i] = true;
            };
            continue;
        }
        var it = gsnap.iterator();
        while (it.next()) |kv| {
            if (kv.key_ptr.root != root) continue;
            const g = b.temps.items[kv.key_ptr.g.index()];
            // The copy belongs to the instruction it is taken before.
            try result.inserts.append(gpa, .{ .before = first, .inst = .{ .op = .mov, .ty = g.ty, .dst = kv.value_ptr.*, .src = insts[first].src, .args = .{ kv.key_ptr.g, .none, .none, .none } } });
        }
    }
    for (0..n) |i| if (inline_group[i]) {
        keep[i] = true;
        cand[i] = false;
        root_of[i] = std.math.maxInt(u32);
    };
    _ = &exit_live;

    // The epilogues: at each stop, the members before it of every group
    // needed there, in order, their global writes turned into temps.
    for (stops, 0..) |sp, si| {
        if (sp.hard) continue;
        var any = false;
        for (0..sp.index) |i| {
            if (cand[i] and needed_at[si * n + root_of[i]]) any = true;
        }
        if (!any) continue;
        var e_insts: std.ArrayList(Inst) = .empty;
        errdefer e_insts.deinit(gpa);
        var writes: std.ArrayList(Write) = .empty;
        errdefer writes.deinit(gpa);
        var wbits = try Bits.initEmpty(gpa, state_len);
        errdefer wbits.deinit(gpa);
        // Global -> the temp holding its value so far, within this epilogue.
        var renamed: std.AutoHashMapUnmanaged(TempRef, TempRef) = .empty;
        defer renamed.deinit(gpa);
        for (0..sp.index) |i| {
            if (!cand[i]) continue;
            const root = root_of[i];
            if (!needed_at[si * n + root]) continue;
            var inst = insts[i];
            for (inst.args[0..argCount(&inst)]) |*a| {
                if (!isGlobal(b, a.*)) continue;
                if (renamed.get(a.*)) |t| {
                    a.* = t;
                } else {
                    a.* = gsnap.get(.{ .root = root, .g = a.* }).?;
                }
            }
            for ([_]*TempRef{ &inst.dst, &inst.dst2 }) |d| {
                if (!isGlobal(b, d.*)) continue;
                const g = b.temps.items[d.*.index()];
                const t = try b.newTemp(g.ty);
                try renamed.put(gpa, d.*, t);
                try writes.append(gpa, .{ .offset = g.offset, .size = @intCast(g.ty.bits() / 8), .temp = t });
                range(&wbits, g.offset, g.ty.bits() / 8, true);
                d.* = t;
            }
            try e_insts.append(gpa, inst);
        }
        try result.epis.append(gpa, .{
            .key = sp.key,
            .insts = try e_insts.toOwnedSlice(gpa),
            .writes = try writes.toOwnedSlice(gpa),
            .wbits = wbits,
        });
    }
    result.keep = keep;
    return result;
}

/// After the block is final: the `must` set at each stop point and exit,
/// by instruction index, for the engine's masks.
pub const Stop = struct { index: u32, key: Key, must: StateBits };

pub fn stopsOf(gpa: Allocator, b: *const Block, state_len: usize) Allocator.Error![]Stop {
    var w = try written(gpa, b, state_len, null);
    defer w.deinit(gpa);
    const pts = try stopPoints(gpa, b);
    defer gpa.free(pts);
    const out = try gpa.alloc(Stop, pts.len);
    errdefer gpa.free(out);
    for (pts, 0..) |sp, i| {
        out[i] = .{ .index = @intCast(sp.index), .key = sp.key, .must = try w.must[sp.index].clone(gpa) };
    }
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "written: must and maybe over a diamond" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r1 = try b.addGlobal("r1", .i32, 4);
    const skip = try b.newLabel();
    try b.insnStart(0x100, 0);
    try b.movi(.i32, r0, 1);
    try b.brcond(.i32, .eq, r0, try b.constant(.i32, 0), skip);
    try b.movi(.i32, r1, 2);
    try b.setLabel(skip);
    try b.exitTb(0);
    try b.verify();
    var w = try written(testing.allocator, &b, 8, null);
    defer w.deinit(testing.allocator);
    const at_exit = b.insts.items.len - 1;
    try testing.expect(w.must[at_exit].isSet(0) and !w.must[at_exit].isSet(4));
    try testing.expect(w.maybe[at_exit].isSet(0) and w.maybe[at_exit].isSet(4));
}

test "a global written then read in place is never deferred" {
    // ldr r1, [pc] ; adds r1, r1, r3: the load's write of r1 feeds the add.
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r1 = try b.addGlobal("r1", .i32, 4);
    const r3 = try b.addGlobal("r3", .i32, 12);
    const nf = try b.addGlobal("nf", .i32, 16);
    const pc = try b.addGlobal("pc", .i32, 60);
    try b.insnStart(0x100, 0);
    const t = try b.newTemp(.i32);
    try b.guestLoad(.i32, t, try b.constant(.i32, 0x1000), .{ .size = .l });
    try b.mov(.i32, r1, t);
    try b.insnStart(0x102, 0);
    const t2 = try b.newTemp(.i32);
    try b.binop(.add, .i32, t2, r1, r3);
    try b.binop(.shr, .i32, nf, t2, try b.constant(.i32, 31));
    try b.mov(.i32, r1, t2);
    try b.insnStart(0x104, 0);
    try b.movi(.i32, pc, 0x200);
    try b.emit(.{ .op = .goto_tb, .imm = 0 });
    try b.verify();
    var pl = try plan(testing.allocator, &b, 64, .{ null, null }, .{ false, false });
    defer pl.deinit(testing.allocator);
    // Instruction 2 is `mov r1, t`: kept.
    try testing.expect(pl.keep[2]);
}

test "MicroPython 0x183e8: a global read by a later instruction is not deferred" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r1 = try b.addGlobal("r1", .i32, 4);
    const r3 = try b.addGlobal("r3", .i32, 12);
    const r4 = try b.addGlobal("r4", .i32, 16);
    const r5 = try b.addGlobal("r5", .i32, 20);
    const lr = try b.addGlobal("lr", .i32, 56);
    const pc = try b.addGlobal("pc", .i32, 60);
    const nf = try b.addGlobal("NF", .i32, 64);
    const zf = try b.addGlobal("ZF", .i32, 68);
    const cf = try b.addGlobal("CF", .i32, 72);
    const vf = try b.addGlobal("VF", .i32, 76);
    const c = struct {
        fn f(bb: *Block, v: u64) !TempRef {
            return bb.constant(.i32, v);
        }
    }.f;
    try b.insnStart(0x183e8, 0);
    const t24 = try b.newTemp(.i32);
    try b.guestLoad(.i32, t24, try c(&b, 0x1841c), .{ .size = .l });
    try b.mov(.i32, r1, t24);
    try b.insnStart(0x183ea, 0);
    const t26 = try b.newTemp(.i32);
    const t27 = try b.newTemp(.i32);
    try b.binop(.shl, .i32, t26, r4, try c(&b, 3));
    try b.extract(.i32, t27, r4, 29, 1, false);
    try b.binop(.shr, .i32, nf, t26, try c(&b, 31));
    try b.setcond(.i32, .eq, zf, t26, try c(&b, 0));
    try b.mov(.i32, cf, t27);
    try b.mov(.i32, r3, t26);
    try b.insnStart(0x183ec, 0);
    try b.binop(.shr, .i32, nf, r5, try c(&b, 31));
    try b.setcond(.i32, .eq, zf, r5, try c(&b, 0));
    try b.mov(.i32, r0, r5);
    try b.insnStart(0x183ee, 0);
    const t30 = try b.newTemp(.i32);
    const t31 = try b.newTemp(.i32);
    const t32 = try b.newTemp(.i32);
    const t33 = try b.newTemp(.i32);
    const t34 = try b.newTemp(.i32);
    const t35 = try b.newTemp(.i32);
    try b.binop(.add, .i32, t30, r1, r3);
    try b.setcond(.i32, .ltu, t31, t30, r1);
    try b.binop(.bit_xor, .i32, t32, r1, t30);
    try b.binop(.bit_xor, .i32, t33, r3, t30);
    try b.binop(.bit_and, .i32, t34, t32, t33);
    try b.binop(.shr, .i32, t35, t34, try c(&b, 31));
    try b.mov(.i32, cf, t31);
    try b.mov(.i32, vf, t35);
    try b.binop(.shr, .i32, nf, t30, try c(&b, 31));
    try b.setcond(.i32, .eq, zf, t30, try c(&b, 0));
    try b.mov(.i32, r1, t30);
    try b.insnStart(0x183f0, 0);
    try b.movi(.i32, lr, 0x183f5);
    try b.movi(.i32, pc, 0x27fc2);
    try b.emit(.{ .op = .goto_tb, .imm = 0 });
    try b.verify();
    // The successor reads r0, r4 and sp, and the pc; nothing else.
    var li = try Bits.initEmpty(testing.allocator, 80);
    defer li.deinit(testing.allocator);
    li.setRangeValue(.{ .start = 0, .end = 4 }, true);
    li.setRangeValue(.{ .start = 16, .end = 20 }, true);
    li.setRangeValue(.{ .start = 52, .end = 56 }, true);
    li.setRangeValue(.{ .start = 60, .end = 64 }, true);
    var pl = try plan(testing.allocator, &b, 80, .{ &li, null }, .{ false, false });
    defer pl.deinit(testing.allocator);
    // `mov r1, t24` (2), `mov r3, t26` (9) and the add at 0x183ee that
    // reads them are one group: either all in place, or all in the same
    // epilogues, the add reading the renamed temps.
    const same = pl.keep[2] == pl.keep[9] and pl.keep[9] == pl.keep[15];
    try testing.expect(same);
    if (!pl.keep[2]) {
        // The boundary before 0x183ec: r1 and r3 written, the add not yet.
        const e = for (pl.epis.items) |*x| {
            if (x.key.kind == .boundary and x.key.pc == 0x183ec) break x;
        } else unreachable;
        var wrote_r1 = false;
        var wrote_r3 = false;
        for (e.writes) |w| {
            if (w.offset == 4) wrote_r1 = true;
            if (w.offset == 12) wrote_r3 = true;
        }
        try testing.expect(wrote_r1 and wrote_r3);
        for (e.insts) |inst| try testing.expect(inst.op != .add);
        // The exit: r1 comes from the add (through renamed temps).
        const ex = for (pl.epis.items) |*x| {
            if (x.key.kind == .exit0) break x;
        } else unreachable;
        var has_add = false;
        for (ex.insts) |inst| {
            if (inst.op == .add) {
                has_add = true;
                for (inst.args[0..2]) |a| try testing.expect(b.temps.items[a.index()].kind != .global);
            }
        }
        try testing.expect(has_add);
    }
}

test "a group reading a global twice, rewritten in between by a kept instruction, stays in place (proofreader round 13)" {
    // t = r5 ^ 1 ; r5 = 7 (kept: live at the exit) ; nf = t + r5 ;
    // ldr (a stop) ; nf = 0 ; exit. {t, nf} would be deferred to the
    // load's epilogue with r5 copied where the group starts -- the old r5,
    // but the second read wants the new one. The group must stay put.
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r5 = try b.addGlobal("r5", .i32, 20);
    const nf = try b.addGlobal("nf", .i32, 64);
    const r1 = try b.addGlobal("r1", .i32, 4);
    try b.insnStart(0x100, 0);
    const t = try b.newTemp(.i32);
    try b.binop(.bit_xor, .i32, t, r5, try b.constant(.i32, 1));
    try b.movi(.i32, r5, 7);
    try b.binop(.add, .i32, nf, t, r5);
    try b.insnStart(0x102, 0);
    try b.guestLoad(.i32, r1, try b.constant(.i32, 0x1000), .{ .size = .l });
    try b.insnStart(0x104, 0);
    try b.movi(.i32, nf, 0);
    try b.exitTb(0);
    try b.verify();
    var pl = try plan(testing.allocator, &b, 80, .{ null, null }, .{ false, false });
    defer pl.deinit(testing.allocator);
    // Instructions 1 (t = r5 ^ 1) and 3 (nf = t + r5) are kept.
    try testing.expect(pl.keep[1] and pl.keep[3]);
    for (pl.epis.items) |e| try testing.expect(e.insts.len == 0);
}
