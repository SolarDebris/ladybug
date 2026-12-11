//! Symbolic expressions over the IR (PLAN.md M33 FT-13): what a concolic
//! run carries beside the concrete values, and how a question about them
//! leaves ladybug as an SMT-LIB2 script.
//!
//! An expression is a node in a hash-consed DAG kept in one arena per run
//! (`Exprs`): an operation, a width in bits (1..128) and up to three
//! children, or a constant, or a variable -- a source byte (`fuzz[17]`,
//! `console[2]`, `mem[0x20000010]`). Id 0 is "concrete": no expression.
//! The operations are QF_BV's, so a node prints as one SMT-LIB2 term; a
//! comparison is a 1-bit vector (1 true), which keeps every node a vector.
//!
//! Every node also carries its value under the run's own input (`cur`):
//! the concrete run computes the same value, so a shadow whose `cur`
//! disagrees with the concrete value it shadows is stale (a helper, a
//! device or an exception entry wrote behind the IR's back) and is
//! dropped. The evaluator (`evalOp`) is SMT-LIB2's semantics, edges
//! included, so an answer the in-tree enumeration finds is one a solver
//! would accept, and the reverse.
//!
//! `lift` and `lift2` turn an IR op into an expression with the IR's
//! defined edges spelled out (shift counts modulo the width, division by
//! zero, the saturating ops); the unit tests below check every op against
//! `interp.evalScalar` at both widths. The tracker that runs beside the
//! interpreter (`Tracker`) is below them.

const std = @import("std");
const Allocator = std.mem.Allocator;
const op = @import("op.zig");
const block_mod = @import("block.zig");

const Block = block_mod.Block;
const Inst = op.Inst;
const TempRef = op.TempRef;

/// A node's index in its `Exprs`; 0 is "concrete" (no expression).
pub const Id = u32;

pub const Kind = enum(u8) {
    konst,
    variable,
    add,
    sub,
    mul,
    udiv,
    urem,
    sdiv,
    srem,
    band,
    bor,
    bxor,
    bnot,
    neg,
    shl,
    lshr,
    ashr,
    /// `w` bits of `a` from bit `lo`.
    extract,
    /// `a` above `b`.
    concat,
    /// `a` widened to `w`.
    zext,
    sext,
    /// `a` (1 bit) ? `b` : `c`.
    ite,
    /// 1 if `a == b` (1 bit).
    eq,
    ult,
    slt,
    ule,
    sle,

    pub fn arity(k: Kind) u8 {
        return switch (k) {
            .konst, .variable => 0,
            .bnot, .neg, .extract, .zext, .sext => 1,
            .ite => 3,
            else => 2,
        };
    }
};

pub const Node = struct {
    kind: Kind,
    /// Width in bits, 1..128.
    w: u8,
    /// `extract`: the lowest bit taken.
    lo: u8 = 0,
    a: Id = 0,
    b: Id = 0,
    c: Id = 0,
    /// `konst`: the value; `variable`: its index in `Exprs.vars`.
    val: u128 = 0,
};

/// Where a variable's bits come from.
pub const Source = enum {
    /// A byte of the fuzz input, by offset.
    fuzz,
    /// A byte of the console input, by offset.
    console,
    /// A byte of guest memory, by address.
    mem,

    pub fn name(s: Source) []const u8 {
        return @tagName(s);
    }
};

pub const Var = struct {
    source: Source,
    offset: u64,
    w: u8 = 8,
    /// Its value in the run that made it.
    cur: u128,
    /// Its node.
    id: Id = 0,

    pub fn format(v: Var, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (v.source) {
            .mem => try w.print("mem[0x{x}]", .{v.offset}),
            else => try w.print("{s}[{d}]", .{ v.source.name(), v.offset }),
        }
    }
};

pub const Error = error{
    OutOfMemory,
    /// The arena is at its node cap: the expression is not built (the
    /// tracker pins what it would have been built from).
    Cap,
};

pub fn mask(w: u8) u128 {
    return if (w >= 128) std.math.maxInt(u128) else (@as(u128, 1) << @intCast(w)) - 1;
}

fn msb(v: u128, w: u8) bool {
    return (v >> @intCast(w - 1)) & 1 != 0;
}

fn negW(v: u128, w: u8) u128 {
    return (0 -% v) & mask(w);
}

/// SMT-LIB2's `bvudiv`: by zero, all ones.
fn udivW(a: u128, b: u128, w: u8) u128 {
    return if (b == 0) mask(w) else a / b;
}

/// SMT-LIB2's `bvurem`: by zero, the dividend.
fn uremW(a: u128, b: u128) u128 {
    return if (b == 0) a else a % b;
}

/// One operation on its operands' values, as SMT-LIB2 defines it. `wa`
/// and `wb` are the operands' widths (`concat`, the extensions and the
/// signed comparisons need them).
pub fn evalOp(n: Node, wa: u8, wb: u8, va: u128, vb: u128, vc: u128) u128 {
    const w = n.w;
    const m = mask(w);
    return switch (n.kind) {
        .konst => n.val & m,
        .variable => unreachable,
        .add => (va +% vb) & m,
        .sub => (va -% vb) & m,
        .mul => (va *% vb) & m,
        .udiv => udivW(va, vb, w),
        .urem => uremW(va, vb),
        // bvsdiv and bvsrem: the unsigned operation on the magnitudes.
        .sdiv => blk: {
            const sa = msb(va, w);
            const sb = msb(vb, w);
            const q = udivW(if (sa) negW(va, w) else va, if (sb) negW(vb, w) else vb, w);
            break :blk if (sa != sb) negW(q, w) else q;
        },
        .srem => blk: {
            const sa = msb(va, w);
            const r = uremW(if (sa) negW(va, w) else va, if (msb(vb, w)) negW(vb, w) else vb);
            break :blk if (sa) negW(r, w) else r;
        },
        .band => va & vb,
        .bor => va | vb,
        .bxor => va ^ vb,
        .bnot => ~va & m,
        .neg => negW(va, w),
        .shl => if (vb >= w) 0 else (va << @intCast(vb)) & m,
        .lshr => if (vb >= w) 0 else va >> @intCast(vb),
        .ashr => blk: {
            const s = msb(va, w);
            if (vb >= w) break :blk if (s) m else 0;
            const sh: u7 = @intCast(vb);
            const r = va >> sh;
            break :blk if (s) (r | (m & ~(m >> sh))) else r;
        },
        .extract => (va >> @intCast(n.lo)) & m,
        .concat => ((va << @intCast(wb)) | vb) & m,
        .zext => va,
        .sext => if (msb(va, wa)) (va | (m & ~mask(wa))) else va,
        .ite => if (va & 1 != 0) vb else vc,
        .eq => @intFromBool(va == vb),
        .ult => @intFromBool(va < vb),
        .ule => @intFromBool(va <= vb),
        .slt => @intFromBool((va ^ (@as(u128, 1) << @intCast(wa - 1))) < (vb ^ (@as(u128, 1) << @intCast(wa - 1)))),
        .sle => @intFromBool((va ^ (@as(u128, 1) << @intCast(wa - 1))) <= (vb ^ (@as(u128, 1) << @intCast(wa - 1)))),
    };
}

/// The expressions of one run: nodes, their values under the run's input,
/// and the variables.
pub const Exprs = struct {
    gpa: Allocator,
    nodes: std.ArrayList(Node) = .empty,
    /// Each node's value under the run's own input.
    curs: std.ArrayList(u128) = .empty,
    map: std.AutoHashMapUnmanaged(Node, Id) = .empty,
    vars: std.ArrayList(Var) = .empty,
    /// No new node past this many (`Error.Cap`), unless `force`.
    cap: usize = 1 << 19,
    /// Build past the cap (a pin must be recorded whatever the size).
    force: bool = false,

    pub fn init(gpa: Allocator) Allocator.Error!Exprs {
        var x: Exprs = .{ .gpa = gpa };
        // Id 0: "concrete".
        try x.nodes.append(gpa, .{ .kind = .konst, .w = 1 });
        try x.curs.append(gpa, 0);
        return x;
    }

    pub fn deinit(self: *Exprs) void {
        self.nodes.deinit(self.gpa);
        self.curs.deinit(self.gpa);
        self.map.deinit(self.gpa);
        self.vars.deinit(self.gpa);
    }

    /// Forget every node and variable (a new run).
    pub fn reset(self: *Exprs) void {
        self.nodes.shrinkRetainingCapacity(1);
        self.curs.shrinkRetainingCapacity(1);
        self.map.clearRetainingCapacity();
        self.vars.clearRetainingCapacity();
    }

    pub fn node(self: *const Exprs, id: Id) Node {
        return self.nodes.items[id];
    }

    pub fn width(self: *const Exprs, id: Id) u8 {
        return self.nodes.items[id].w;
    }

    pub fn cur(self: *const Exprs, id: Id) u128 {
        return self.curs.items[id];
    }

    pub fn isConst(self: *const Exprs, id: Id) bool {
        return self.nodes.items[id].kind == .konst;
    }

    pub fn count(self: *const Exprs) usize {
        return self.nodes.items.len;
    }

    fn intern(self: *Exprs, n: Node) Error!Id {
        if (self.map.get(n)) |id| return id;
        if (!self.force and self.nodes.items.len >= self.cap) return error.Cap;
        const id: Id = @intCast(self.nodes.items.len);
        const v: u128 = switch (n.kind) {
            .konst => n.val,
            .variable => self.vars.items[@intCast(n.val)].cur & mask(n.w),
            else => evalOp(n, self.width(n.a), if (n.b != 0) self.width(n.b) else 0, self.cur(n.a), if (n.b != 0) self.cur(n.b) else 0, if (n.c != 0) self.cur(n.c) else 0),
        };
        try self.nodes.append(self.gpa, n);
        errdefer _ = self.nodes.pop();
        try self.curs.append(self.gpa, v);
        errdefer _ = self.curs.pop();
        try self.map.put(self.gpa, n, id);
        return id;
    }

    /// A node of `kind` over `a`, `b`, `c`, folded when every operand is a
    /// constant.
    fn make(self: *Exprs, n: Node) Error!Id {
        const ar = n.kind.arity();
        const all_const = (ar < 1 or self.isConst(n.a)) and (ar < 2 or self.isConst(n.b)) and (ar < 3 or self.isConst(n.c));
        if (all_const) {
            const v = evalOp(n, self.width(n.a), if (ar >= 2) self.width(n.b) else 0, self.cur(n.a), if (ar >= 2) self.cur(n.b) else 0, if (ar >= 3) self.cur(n.c) else 0);
            return self.konst(n.w, v);
        }
        return self.intern(n);
    }

    pub fn konst(self: *Exprs, w: u8, v: u128) Error!Id {
        return self.intern(.{ .kind = .konst, .w = w, .val = v & mask(w) });
    }

    /// A new variable of `w` bits whose value in this run is `cur`.
    pub fn variable(self: *Exprs, source: Source, offset: u64, w: u8, cur_v: u128) Error!Id {
        const idx = self.vars.items.len;
        try self.vars.append(self.gpa, .{ .source = source, .offset = offset, .w = w, .cur = cur_v & mask(w) });
        errdefer _ = self.vars.pop();
        const saved = self.force;
        self.force = true;
        defer self.force = saved;
        const id = try self.intern(.{ .kind = .variable, .w = w, .val = idx });
        self.vars.items[idx].id = id;
        return id;
    }

    pub fn konstOf(self: *const Exprs, id: Id) ?u128 {
        const n = self.nodes.items[id];
        return if (n.kind == .konst) n.val else null;
    }

    fn isAllOnes(self: *const Exprs, id: Id) bool {
        const v = self.konstOf(id) orelse return false;
        return v == mask(self.width(id));
    }

    // -- the operations, simplified where it is free ---------------------

    pub fn bin(self: *Exprs, kind: Kind, a: Id, b: Id) Error!Id {
        const w = self.width(a);
        std.debug.assert(w == self.width(b));
        const ka = self.konstOf(a);
        const kb = self.konstOf(b);
        switch (kind) {
            .add, .bor, .bxor => {
                if (kb == 0) return a;
                if (ka == 0) return b;
            },
            .sub, .shl, .lshr, .ashr => if (kb == 0) return a,
            .band => {
                if (kb == 0 or ka == 0) return self.konst(w, 0);
                if (self.isAllOnes(b)) return a;
                if (self.isAllOnes(a)) return b;
            },
            .mul => {
                if (kb == 0 or ka == 0) return self.konst(w, 0);
                if (kb == 1) return a;
                if (ka == 1) return b;
            },
            else => {},
        }
        if (a == b) switch (kind) {
            .band, .bor => return a,
            .bxor, .sub => return self.konst(w, 0),
            else => {},
        };
        return self.make(.{ .kind = kind, .w = w, .a = a, .b = b });
    }

    pub fn un(self: *Exprs, kind: Kind, a: Id) Error!Id {
        if (self.node(a).kind == kind and (kind == .bnot or kind == .neg)) return self.node(a).a;
        return self.make(.{ .kind = kind, .w = self.width(a), .a = a });
    }

    /// `w` bits of `a` from bit `lo`.
    pub fn extract(self: *Exprs, a: Id, lo: u8, w: u8) Error!Id {
        const na = self.node(a);
        std.debug.assert(@as(u16, lo) + w <= na.w);
        if (lo == 0 and w == na.w) return a;
        switch (na.kind) {
            .extract => return self.extract(na.a, na.lo + lo, w),
            .concat => {
                const wb = self.width(na.b);
                if (@as(u16, lo) + w <= wb) return self.extract(na.b, lo, w);
                if (lo >= wb) return self.extract(na.a, lo - wb, w);
            },
            .zext => {
                const wa = self.width(na.a);
                if (@as(u16, lo) + w <= wa) return self.extract(na.a, lo, w);
                if (lo >= wa) return self.konst(w, 0);
            },
            else => {},
        }
        return self.make(.{ .kind = .extract, .w = w, .lo = lo, .a = a });
    }

    /// `hi` above `lo`.
    pub fn concat(self: *Exprs, hi: Id, lo: Id) Error!Id {
        const nh = self.node(hi);
        const nl = self.node(lo);
        const w: u16 = @as(u16, nh.w) + nl.w;
        std.debug.assert(w <= 128);
        // Consecutive pieces of one node fold back into it.
        if (nh.kind == .extract and nl.kind == .extract and nh.a == nl.a and nh.lo == @as(u16, nl.lo) + nl.w)
            return self.extract(nl.a, nl.lo, @intCast(w));
        if (self.konstOf(hi) == 0) return self.zext(lo, @intCast(w));
        return self.make(.{ .kind = .concat, .w = @intCast(w), .a = hi, .b = lo });
    }

    pub fn zext(self: *Exprs, a: Id, w: u8) Error!Id {
        const na = self.node(a);
        std.debug.assert(w >= na.w);
        if (w == na.w) return a;
        if (na.kind == .zext) return self.zext(na.a, w);
        return self.make(.{ .kind = .zext, .w = w, .a = a });
    }

    pub fn sext(self: *Exprs, a: Id, w: u8) Error!Id {
        const na = self.node(a);
        std.debug.assert(w >= na.w);
        if (w == na.w) return a;
        if (na.kind == .sext) return self.sext(na.a, w);
        return self.make(.{ .kind = .sext, .w = w, .a = a });
    }

    /// `a` at `w` bits: its low bits, or zero-extended.
    pub fn fit(self: *Exprs, a: Id, w: u8) Error!Id {
        const wa = self.width(a);
        if (wa == w) return a;
        return if (wa > w) self.extract(a, 0, w) else self.zext(a, w);
    }

    pub fn ite(self: *Exprs, c: Id, a: Id, b: Id) Error!Id {
        std.debug.assert(self.width(c) == 1 and self.width(a) == self.width(b));
        if (self.konstOf(c)) |v| return if (v != 0) a else b;
        if (a == b) return a;
        return self.make(.{ .kind = .ite, .w = self.width(a), .a = c, .b = a, .c = b });
    }

    /// A comparison: a 1-bit vector.
    pub fn cmp(self: *Exprs, kind: Kind, a: Id, b: Id) Error!Id {
        std.debug.assert(self.width(a) == self.width(b));
        if (a == b) switch (kind) {
            .eq, .ule, .sle => return self.konst(1, 1),
            .ult, .slt => return self.konst(1, 0),
            else => {},
        };
        return self.make(.{ .kind = kind, .w = 1, .a = a, .b = b });
    }

    pub fn not1(self: *Exprs, a: Id) Error!Id {
        return self.un(.bnot, a);
    }

    /// The IR's condition over `a` and `b` (both of one width).
    pub fn cond(self: *Exprs, c: op.Cond, a: Id, b: Id) Error!Id {
        return switch (c) {
            .never => self.konst(1, 0),
            .always => self.konst(1, 1),
            .eq => self.cmp(.eq, a, b),
            .ne => self.not1(try self.cmp(.eq, a, b)),
            .lt => self.cmp(.slt, a, b),
            .ge => self.not1(try self.cmp(.slt, a, b)),
            .le => self.cmp(.sle, a, b),
            .gt => self.not1(try self.cmp(.sle, a, b)),
            .ltu => self.cmp(.ult, a, b),
            .geu => self.not1(try self.cmp(.ult, a, b)),
            .leu => self.cmp(.ule, a, b),
            .gtu => self.not1(try self.cmp(.ule, a, b)),
        };
    }

    // -- evaluation under another input ----------------------------------

    /// The nodes `roots` depend on, in id order (children first).
    pub fn cone(self: *const Exprs, gpa: Allocator, roots: []const Id) Allocator.Error![]Id {
        var seen: std.AutoHashMapUnmanaged(Id, void) = .empty;
        defer seen.deinit(gpa);
        var stack: std.ArrayList(Id) = .empty;
        defer stack.deinit(gpa);
        var out: std.ArrayList(Id) = .empty;
        errdefer out.deinit(gpa);
        for (roots) |r| if (r != 0) try stack.append(gpa, r);
        while (stack.pop()) |id| {
            const g = try seen.getOrPut(gpa, id);
            if (g.found_existing) continue;
            try out.append(gpa, id);
            const n = self.nodes.items[id];
            const ar = n.kind.arity();
            if (ar >= 1) try stack.append(gpa, n.a);
            if (ar >= 2) try stack.append(gpa, n.b);
            if (ar >= 3) try stack.append(gpa, n.c);
        }
        std.mem.sortUnstable(Id, out.items, {}, std.sort.asc(Id));
        return out.toOwnedSlice(gpa);
    }

    /// The variables (their indexes) `ids` (a `cone`) mention, ascending.
    pub fn varsOf(self: *const Exprs, gpa: Allocator, ids: []const Id) Allocator.Error![]u32 {
        var out: std.ArrayList(u32) = .empty;
        errdefer out.deinit(gpa);
        for (ids) |id| {
            const n = self.nodes.items[id];
            if (n.kind == .variable) try out.append(gpa, @intCast(n.val));
        }
        std.mem.sortUnstable(u32, out.items, {}, std.sort.asc(u32));
        return out.toOwnedSlice(gpa);
    }

    /// Evaluate the nodes of `ids` (a `cone`, in order) into `vals`
    /// (indexed like `ids`), each variable's value from `value(index)`.
    pub fn evalCone(self: *const Exprs, ids: []const Id, vals: []u128, ctx: anytype, comptime value: fn (@TypeOf(ctx), u32) u128) void {
        for (ids, 0..) |id, i| {
            const n = self.nodes.items[id];
            vals[i] = switch (n.kind) {
                .konst => n.val,
                .variable => value(ctx, @intCast(n.val)) & mask(n.w),
                else => blk: {
                    const ar = n.kind.arity();
                    const va = vals[indexIn(ids, n.a)];
                    const vb = if (ar >= 2) vals[indexIn(ids, n.b)] else 0;
                    const vc = if (ar >= 3) vals[indexIn(ids, n.c)] else 0;
                    break :blk evalOp(n, self.width(n.a), if (ar >= 2) self.width(n.b) else 0, va, vb, vc);
                },
            };
        }
    }

    pub fn indexIn(ids: []const Id, id: Id) usize {
        return std.sort.binarySearch(Id, ids, id, struct {
            fn f(k: Id, x: Id) std.math.Order {
                return std.math.order(k, x);
            }
        }.f).?;
    }
};

// -- the IR's ops as expressions ----------------------------------------------

/// The expression of a single-result scalar op (`interp.isFoldable`, or
/// `movi`): `ops` are its operands' expressions at their own temps' widths
/// (a concrete operand as a constant). The result is `inst.ty`'s width.
pub fn lift(x: *Exprs, inst: *const Inst, ops: []const Id) Error!Id {
    const w: u8 = inst.ty.bits();
    if (inst.op == .movi) return x.konst(w, inst.imm);
    const nargs = op.shapeTable[@intFromEnum(inst.op)].args;
    var a: Id = 0;
    var b: Id = 0;
    switch (inst.op) {
        .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => {},
        else => {
            if (nargs >= 1) a = try x.fit(ops[0], w);
            if (nargs >= 2) b = try x.fit(ops[1], w);
        },
    }
    const zero = try x.konst(w, 0);
    const wm1 = try x.konst(w, w - 1);
    return switch (inst.op) {
        .mov => a,
        .add => x.bin(.add, a, b),
        .sub => x.bin(.sub, a, b),
        .mul => x.bin(.mul, a, b),
        .neg => x.un(.neg, a),
        .bit_and => x.bin(.band, a, b),
        .bit_or => x.bin(.bor, a, b),
        .bit_xor => x.bin(.bxor, a, b),
        .bit_not => x.un(.bnot, a),
        .bit_andc => x.bin(.band, a, try x.un(.bnot, b)),
        .bit_orc => x.bin(.bor, a, try x.un(.bnot, b)),
        // By zero: 0 and the dividend; signed by -1: the negation and 0
        // (the IR's, which is ARM's with traps off).
        .divu => x.ite(try x.cmp(.eq, b, zero), zero, try x.bin(.udiv, a, b)),
        .remu => x.ite(try x.cmp(.eq, b, zero), a, try x.bin(.urem, a, b)),
        .divs => blk: {
            const m1 = try x.konst(w, mask(w));
            break :blk x.ite(try x.cmp(.eq, b, zero), zero, try x.ite(try x.cmp(.eq, b, m1), try x.un(.neg, a), try x.bin(.sdiv, a, b)));
        },
        .rems => blk: {
            const m1 = try x.konst(w, mask(w));
            break :blk x.ite(try x.cmp(.eq, b, zero), a, try x.ite(try x.cmp(.eq, b, m1), zero, try x.bin(.srem, a, b)));
        },
        // Counts modulo the width (32 and 64 are powers of two).
        .shl => x.bin(.shl, a, try x.bin(.band, b, wm1)),
        .shr => x.bin(.lshr, a, try x.bin(.band, b, wm1)),
        .sar => x.bin(.ashr, a, try x.bin(.band, b, wm1)),
        .rotl, .rotr => blk: {
            const n = try x.bin(.band, b, wm1);
            const back = try x.bin(.band, try x.bin(.sub, try x.konst(w, w), n), wm1);
            const l = if (inst.op == .rotl) n else back;
            const r = if (inst.op == .rotl) back else n;
            break :blk x.bin(.bor, try x.bin(.shl, a, l), try x.bin(.lshr, a, r));
        },
        .deposit => blk: {
            const f = inst.field;
            const fm: u128 = mask(f.len) << @intCast(f.pos);
            const keep = try x.bin(.band, a, try x.konst(w, ~fm));
            const put = try x.bin(.band, try x.bin(.shl, b, try x.konst(w, f.pos)), try x.konst(w, fm));
            break :blk x.bin(.bor, keep, put);
        },
        .extract => x.zext(try x.extract(a, inst.field.pos, inst.field.len), w),
        .sextract => x.sext(try x.extract(a, inst.field.pos, inst.field.len), w),
        .ext8s => x.sext(try x.extract(a, 0, 8), w),
        .ext8u => x.zext(try x.extract(a, 0, 8), w),
        .ext16s => x.sext(try x.extract(a, 0, 16), w),
        .ext16u => x.zext(try x.extract(a, 0, 16), w),
        .ext32s => x.sext(try x.extract(a, 0, 32), w),
        .ext32u => x.zext(try x.extract(a, 0, 32), w),
        .bswap16, .bswap32, .bswap64 => blk: {
            const nb: u8 = switch (inst.op) {
                .bswap16 => 2,
                .bswap32 => 4,
                else => 8,
            };
            var r = try x.extract(a, 0, 8);
            var i: u8 = 1;
            while (i < nb) : (i += 1) r = try x.concat(r, try x.extract(a, 8 * i, 8));
            break :blk x.zext(r, w);
        },
        .rbit => blk: {
            var r = try x.extract(a, 0, 1);
            var i: u8 = 1;
            while (i < w) : (i += 1) r = try x.concat(r, try x.extract(a, i, 1));
            break :blk r;
        },
        // The width for zero, as the IR's.
        .clz, .ctz => blk: {
            // Built from the far end inwards, so the outermost `ite`, the
            // set bit nearest the end counted from, wins.
            var r = try x.konst(w, w);
            var k: u8 = 0;
            while (k < w) : (k += 1) {
                const bit: u8 = if (inst.op == .clz) k else w - 1 - k;
                const res: u8 = if (inst.op == .clz) w - 1 - bit else bit;
                r = try x.ite(try x.extract(a, bit, 1), try x.konst(w, res), r);
            }
            break :blk r;
        },
        .ctpop => blk: {
            var r = try x.zext(try x.extract(a, 0, 1), w);
            var i: u8 = 1;
            while (i < w) : (i += 1) r = try x.bin(.add, r, try x.zext(try x.extract(a, i, 1), w));
            break :blk r;
        },
        .extu_i32_i64 => x.zext(try x.fit(ops[0], 32), 64),
        .ext_i32_i64 => x.sext(try x.fit(ops[0], 32), 64),
        .extrl_i64_i32 => x.extract(try x.fit(ops[0], 64), 0, 32),
        .extrh_i64_i32 => x.extract(try x.fit(ops[0], 64), 32, 32),
        .setcond => x.zext(try x.cond(inst.cond, a, b), w),
        .movcond => x.ite(try x.cond(inst.cond, a, b), try x.fit(ops[2], w), try x.fit(ops[3], w)),
        else => unreachable,
    };
}

/// The double-result ops (`add2` .. `sat_u`): `.{ dst, dst2 }`.
pub fn lift2(x: *Exprs, inst: *const Inst, ops: []const Id) Error![2]Id {
    const w: u8 = inst.ty.bits();
    const nargs = op.shapeTable[@intFromEnum(inst.op)].args;
    var v: [4]Id = .{ 0, 0, 0, 0 };
    for (0..nargs) |i| v[i] = try x.fit(ops[i], w);
    switch (inst.op) {
        .add2, .sub2 => {
            const a = try x.concat(v[1], v[0]);
            const b = try x.concat(v[3], v[2]);
            const r = try x.bin(if (inst.op == .add2) .add else .sub, a, b);
            return .{ try x.extract(r, 0, w), try x.extract(r, w, w) };
        },
        .mulu2, .muls2 => {
            const a = if (inst.op == .mulu2) try x.zext(v[0], 2 * w) else try x.sext(v[0], 2 * w);
            const b = if (inst.op == .mulu2) try x.zext(v[1], 2 * w) else try x.sext(v[1], 2 * w);
            const r = try x.bin(.mul, a, b);
            return .{ try x.extract(r, 0, w), try x.extract(r, w, w) };
        },
        .addsat_s, .subsat_s => {
            // Exactly, one bit wider, then clamped.
            const a = try x.sext(v[0], w + 1);
            const b = try x.sext(v[1], w + 1);
            const e = try x.bin(if (inst.op == .addsat_s) .add else .sub, a, b);
            const hi = try x.konst(w, mask(w - 1));
            const lo = try x.konst(w, @as(u128, 1) << @intCast(w - 1));
            const over = try x.cmp(.slt, try x.sext(hi, w + 1), e);
            const under = try x.cmp(.slt, e, try x.sext(lo, w + 1));
            const r = try x.ite(over, hi, try x.ite(under, lo, try x.extract(e, 0, w)));
            return .{ r, try x.zext(try x.bin(.bor, over, under), w) };
        },
        .addsat_u => {
            const e = try x.bin(.add, try x.zext(v[0], w + 1), try x.zext(v[1], w + 1));
            const over = try x.extract(e, w, 1);
            return .{ try x.ite(over, try x.konst(w, mask(w)), try x.extract(e, 0, w)), try x.zext(over, w) };
        },
        .subsat_u => {
            const under = try x.cmp(.ult, v[0], v[1]);
            return .{ try x.ite(under, try x.konst(w, 0), try x.bin(.sub, v[0], v[1])), try x.zext(under, w) };
        },
        .sat_s, .sat_u => {
            const bits: u8 = @intCast(inst.imm);
            // `Inst.validate` keeps `sat_u`'s width below the type's (and
            // `sat_s`'s within it): at `w` the bound would be all ones, a
            // negative `hi` to the signed compares below.
            std.debug.assert(if (inst.op == .sat_s) bits >= 1 and bits <= w else bits < w);
            const hi_v: u128 = if (inst.op == .sat_s) mask(bits - 1) else mask(bits);
            const lo_v: u128 = if (inst.op == .sat_s) negW(@as(u128, 1) << @intCast(bits - 1), w) else 0;
            const hi = try x.konst(w, hi_v);
            const lo = try x.konst(w, lo_v);
            const over = try x.cmp(.slt, hi, v[0]);
            const under = try x.cmp(.slt, v[0], lo);
            const r = try x.ite(over, hi, try x.ite(under, lo, v[0]));
            return .{ r, try x.zext(try x.bin(.bor, over, under), w) };
        },
        else => unreachable,
    }
}

// -- SMT-LIB2 ------------------------------------------------------------------

/// Write a QF_BV script asserting every 1-bit `asserts` node is 1, and
/// asking for the values of `vars` (indexes into `Exprs.vars`): a
/// `declare-const` per variable, a `define-fun` per shared node.
pub fn writeScript(x: *const Exprs, gpa: Allocator, w: *std.Io.Writer, asserts: []const Id, vars: []const u32) !void {
    try w.writeAll(script_header);
    try writeAsserts(x, gpa, w, asserts, vars);
    try w.writeAll("(check-sat)\n");
    try writeGetValue(w, vars);
}

/// What a script starts with, once per solver process.
pub const script_header = "(set-option :produce-models true)\n(set-logic QF_BV)\n";

/// `writeScript`'s middle: the declarations, the shared nodes and the
/// assertions (an incremental solver gets them between `push` and `pop`).
pub fn writeAsserts(x: *const Exprs, gpa: Allocator, w: *std.Io.Writer, asserts: []const Id, vars: []const u32) !void {
    const ids = try x.cone(gpa, asserts);
    defer gpa.free(ids);
    for (vars) |vi| {
        const v = x.vars.items[vi];
        try w.print("(declare-const v{d} (_ BitVec {d})) ; {f}\n", .{ vi, v.w, v });
    }
    for (ids) |id| {
        const n = x.nodes.items[id];
        switch (n.kind) {
            .konst, .variable => continue,
            else => {},
        }
        try w.print("(define-fun e{d} () (_ BitVec {d}) ", .{ id, n.w });
        try writeTerm(x, w, n);
        try w.writeAll(")\n");
    }
    for (asserts) |a| {
        try w.writeAll("(assert (= ");
        try writeRef(x, w, a);
        try w.writeAll(" #b1))\n");
    }
}

/// `writeScript`'s `get-value` of `vars` (nothing if there are none).
pub fn writeGetValue(w: *std.Io.Writer, vars: []const u32) !void {
    if (vars.len > 0) {
        try w.writeAll("(get-value (");
        for (vars, 0..) |vi, i| try w.print("{s}v{d}", .{ if (i > 0) " " else "", vi });
        try w.writeAll("))\n");
    }
}

fn writeRef(x: *const Exprs, w: *std.Io.Writer, id: Id) !void {
    const n = x.nodes.items[id];
    switch (n.kind) {
        .konst => try w.print("(_ bv{d} {d})", .{ n.val, n.w }),
        .variable => try w.print("v{d}", .{n.val}),
        else => try w.print("e{d}", .{id}),
    }
}

fn writeTerm(x: *const Exprs, w: *std.Io.Writer, n: Node) !void {
    const name: []const u8 = switch (n.kind) {
        .add => "bvadd",
        .sub => "bvsub",
        .mul => "bvmul",
        .udiv => "bvudiv",
        .urem => "bvurem",
        .sdiv => "bvsdiv",
        .srem => "bvsrem",
        .band => "bvand",
        .bor => "bvor",
        .bxor => "bvxor",
        .bnot => "bvnot",
        .neg => "bvneg",
        .shl => "bvshl",
        .lshr => "bvlshr",
        .ashr => "bvashr",
        .concat => "concat",
        .eq => "=",
        .ult => "bvult",
        .slt => "bvslt",
        .ule => "bvule",
        .sle => "bvsle",
        else => "",
    };
    switch (n.kind) {
        .konst, .variable => unreachable,
        .extract => {
            try w.print("((_ extract {d} {d}) ", .{ @as(u16, n.lo) + n.w - 1, n.lo });
            try writeRef(x, w, n.a);
            try w.writeAll(")");
        },
        .zext, .sext => {
            try w.print("((_ {s} {d}) ", .{ if (n.kind == .zext) "zero_extend" else "sign_extend", n.w - x.width(n.a) });
            try writeRef(x, w, n.a);
            try w.writeAll(")");
        },
        .ite => {
            try w.writeAll("(ite (= ");
            try writeRef(x, w, n.a);
            try w.writeAll(" #b1) ");
            try writeRef(x, w, n.b);
            try w.writeAll(" ");
            try writeRef(x, w, n.c);
            try w.writeAll(")");
        },
        .eq, .ult, .slt, .ule, .sle => {
            try w.print("(ite ({s} ", .{name});
            try writeRef(x, w, n.a);
            try w.writeAll(" ");
            try writeRef(x, w, n.b);
            try w.writeAll(") #b1 #b0)");
        },
        .bnot, .neg => {
            try w.print("({s} ", .{name});
            try writeRef(x, w, n.a);
            try w.writeAll(")");
        },
        else => {
            try w.print("({s} ", .{name});
            try writeRef(x, w, n.a);
            try w.writeAll(" ");
            try writeRef(x, w, n.b);
            try w.writeAll(")");
        },
    }
}

/// What a solver said.
pub const Answer = enum { sat, unsat, unknown };

/// Read a solver's reply to `writeScript`: `sat` and the `get-value`
/// model (`((v3 #x41) (v7 (_ bv2 8)))`) into `values` (by variable
/// index; a variable the model leaves out keeps its value), or `unsat`
/// or `unknown`. Null if the reply is not one.
pub fn parseReply(text: []const u8, values: []u128) ?Answer {
    var it = std.mem.tokenizeAny(u8, text, " \t\r\n");
    const first = it.next() orelse return null;
    if (std.mem.eql(u8, first, "unsat")) return .unsat;
    if (std.mem.eql(u8, first, "unknown") or std.mem.eql(u8, first, "timeout")) return .unknown;
    if (!std.mem.eql(u8, first, "sat")) return null;
    // The model: `v<index>` followed by its value, parentheses aside.
    var i: usize = 0;
    const rest = it.rest();
    while (i < rest.len) {
        if (rest[i] != 'v') {
            i += 1;
            continue;
        }
        var j = i + 1;
        while (j < rest.len and std.ascii.isDigit(rest[j])) j += 1;
        if (j == i + 1) {
            i += 1;
            continue;
        }
        const idx = std.fmt.parseInt(usize, rest[i + 1 .. j], 10) catch return null;
        while (j < rest.len and (rest[j] == ' ' or rest[j] == '\n' or rest[j] == '\t' or rest[j] == '\r')) j += 1;
        var v: u128 = 0;
        if (std.mem.startsWith(u8, rest[j..], "#x")) {
            var k = j + 2;
            while (k < rest.len and std.ascii.isHex(rest[k])) k += 1;
            v = std.fmt.parseInt(u128, rest[j + 2 .. k], 16) catch return null;
            j = k;
        } else if (std.mem.startsWith(u8, rest[j..], "#b")) {
            var k = j + 2;
            while (k < rest.len and (rest[k] == '0' or rest[k] == '1')) k += 1;
            v = std.fmt.parseInt(u128, rest[j + 2 .. k], 2) catch return null;
            j = k;
        } else if (std.mem.startsWith(u8, rest[j..], "(_ bv")) {
            var k = j + 5;
            while (k < rest.len and std.ascii.isDigit(rest[k])) k += 1;
            v = std.fmt.parseInt(u128, rest[j + 5 .. k], 10) catch return null;
            j = k;
        } else return null;
        if (idx < values.len) values[idx] = v;
        i = j;
    }
    return .sat;
}

/// The in-tree solver: every assignment of `vars` (at most `max_bits`
/// of them together), the others at their run's values, until every
/// `asserts` node is 1. True with `values` (by variable index) set; false
/// if none is (unsat). Null if the variables are too wide to try.
/// The bits of each node in `ids` (a `cone`, ascending) that can change a
/// root's value (`roots`, each wholly demanded): a sound over-approximation,
/// so the bits outside it may keep any value. A 32-bit status register
/// tested for one bit demands that bit: what makes an MMIO poll's query
/// small enough to enumerate.
pub fn demanded(x: *const Exprs, gpa: Allocator, ids: []const Id, roots: []const Id) Allocator.Error![]u128 {
    const d = try gpa.alloc(u128, ids.len);
    @memset(d, 0);
    for (roots) |r| if (r != 0) {
        const i = Exprs.indexIn(ids, r);
        d[i] = mask(x.nodes.items[r].w);
    };
    var i = ids.len;
    while (i > 0) {
        i -= 1;
        const dn = d[i];
        if (dn == 0) continue;
        const n = x.nodes.items[ids[i]];
        const w = n.w;
        const add = struct {
            fn f(xs: *const Exprs, is: []const Id, ds: []u128, child: Id, bits: u128) void {
                if (child == 0 or bits == 0) return;
                const k = Exprs.indexIn(is, child);
                ds[k] |= bits & mask(xs.nodes.items[child].w);
            }
        }.f;
        const full = struct {
            fn f(xs: *const Exprs, c: Id) u128 {
                return mask(xs.nodes.items[c].w);
            }
        }.f;
        const konstB: ?u128 = if (n.b != 0 and x.nodes.items[n.b].kind == .konst) x.nodes.items[n.b].val else null;
        const konstA: ?u128 = if (n.a != 0 and x.nodes.items[n.a].kind == .konst) x.nodes.items[n.a].val else null;
        // Up to the highest demanded bit: carries only go up.
        const low: u128 = mask(@intCast(128 - @clz(dn)));
        switch (n.kind) {
            .konst, .variable => {},
            .add, .sub, .mul => {
                add(x, ids, d, n.a, low);
                add(x, ids, d, n.b, low);
            },
            .neg => add(x, ids, d, n.a, low),
            .band => {
                add(x, ids, d, n.a, dn & (konstB orelse full(x, n.a)));
                add(x, ids, d, n.b, dn & (konstA orelse full(x, n.b)));
            },
            .bor => {
                add(x, ids, d, n.a, dn & ~(konstB orelse 0));
                add(x, ids, d, n.b, dn & ~(konstA orelse 0));
            },
            .bxor => {
                add(x, ids, d, n.a, dn);
                add(x, ids, d, n.b, dn);
            },
            .bnot => add(x, ids, d, n.a, dn),
            .shl, .lshr, .ashr => if (konstB) |kb| {
                if (kb < w) {
                    const k: u7 = @intCast(kb);
                    switch (n.kind) {
                        .shl => add(x, ids, d, n.a, dn >> k),
                        .lshr => add(x, ids, d, n.a, dn << k),
                        else => {
                            // The top k bits are copies of the sign.
                            const sign_fill = if (k == 0) 0 else dn & ~mask(@intCast(w - k));
                            add(x, ids, d, n.a, (dn << k) | (if (sign_fill != 0) @as(u128, 1) << @intCast(w - 1) else 0));
                        },
                    }
                } else if (n.kind == .ashr) add(x, ids, d, n.a, @as(u128, 1) << @intCast(w - 1));
            } else {
                add(x, ids, d, n.a, full(x, n.a));
                add(x, ids, d, n.b, full(x, n.b));
            },
            .extract => add(x, ids, d, n.a, dn << @intCast(n.lo)),
            .concat => {
                const wb = x.nodes.items[n.b].w;
                add(x, ids, d, n.b, dn);
                add(x, ids, d, n.a, dn >> @intCast(wb));
            },
            .zext => add(x, ids, d, n.a, dn),
            .sext => {
                const wa = x.nodes.items[n.a].w;
                add(x, ids, d, n.a, dn | (if (dn >> @intCast(wa) != 0) @as(u128, 1) << @intCast(wa - 1) else 0));
            },
            .ite => {
                add(x, ids, d, n.a, 1);
                add(x, ids, d, n.b, dn);
                add(x, ids, d, n.c, dn);
            },
            else => {
                const ar = n.kind.arity();
                if (ar >= 1) add(x, ids, d, n.a, full(x, n.a));
                if (ar >= 2) add(x, ids, d, n.b, full(x, n.b));
                if (ar >= 3) add(x, ids, d, n.c, full(x, n.c));
            },
        }
    }
    return d;
}

/// Scatter the low bits of `k` into the set bits of `m` (pdep).
fn deposit(k: u64, m: u128) u128 {
    var out: u128 = 0;
    var rest = k;
    var mm = m;
    while (mm != 0) {
        const low = mm & (~mm +% 1);
        if (rest & 1 != 0) out |= low;
        rest >>= 1;
        mm &= mm - 1;
    }
    return out;
}

pub fn enumerate(x: *const Exprs, gpa: Allocator, asserts: []const Id, vars: []const u32, values: []u128, max_bits: u8) Allocator.Error!?bool {
    const ids = try x.cone(gpa, asserts);
    defer gpa.free(ids);
    // Only the bits the asserts can see are tried; the rest keep the run's.
    const dem = try demanded(x, gpa, ids, asserts);
    defer gpa.free(dem);
    const masks = try gpa.alloc(u128, vars.len);
    defer gpa.free(masks);
    var bits: u32 = 0;
    for (vars, 0..) |vi, j| {
        const vid = x.vars.items[vi].id;
        masks[j] = if (vid != 0 and std.sort.binarySearch(Id, ids, vid, struct {
            fn f(a: Id, b: Id) std.math.Order {
                return std.math.order(a, b);
            }
        }.f) != null) dem[Exprs.indexIn(ids, vid)] else 0;
        bits += @popCount(masks[j]);
    }
    std.debug.assert(max_bits <= 32);
    if (bits > max_bits) return null;
    const vals = try gpa.alloc(u128, ids.len);
    defer gpa.free(vals);
    const where = try gpa.alloc(usize, asserts.len);
    defer gpa.free(where);
    for (asserts, 0..) |a, i| where[i] = Exprs.indexIn(ids, a);
    for (x.vars.items, 0..) |v, i| {
        if (i < values.len) values[i] = v.cur;
    }
    const total: u64 = @as(u64, 1) << @intCast(bits);
    var k: u64 = 0;
    while (k < total) : (k += 1) {
        var rest = k;
        for (vars, 0..) |vi, j| {
            const nb: u6 = @intCast(@popCount(masks[j]));
            values[vi] = (x.vars.items[vi].cur & ~masks[j]) | deposit(rest, masks[j]);
            rest >>= nb;
        }
        x.evalCone(ids, vals, values, struct {
            fn f(vs: []u128, i: u32) u128 {
                return vs[i];
            }
        }.f);
        var ok = true;
        for (where) |wi| if (vals[wi] & 1 == 0) {
            ok = false;
            break;
        };
        if (ok) return true;
    }
    return false;
}

// -- the tracker ----------------------------------------------------------------
//
// Called by the lifted interpreter where it calls `env.taint` (`Env.sym`),
// so it runs only in the exact form; null on every ordinary run. A shadow
// per temp, per CPU-state byte and per guest-memory byte (a sparse map)
// holds an expression or 0. Addresses stay concrete: a symbolic address, a
// computed jump, a helper's or an FP op's symbolic operand is *pinned*
// (`expr == its value` joins the path, so an answer keeps it). Each
// `brcond` whose condition has an expression joins the path with its
// outcome. A hook that reads an operand reads it before the op writes its
// result, so the shadows and the concrete values are of one instant.

/// Guest memory as the tracker sees it, from whoever decides the sources.
pub const MemIface = struct {
    ctx: *anyopaque,
    /// A load of `n` bytes at `addr` read `raw` (zero-extended): the
    /// expression of a source read (`n * 8` bits), or 0 if it is not one.
    source: *const fn (ctx: *anyopaque, x: *Exprs, addr: u64, n: u8, raw: u64) Id,
    /// Where the shadow keeps the byte at `addr` of the access just made,
    /// if it is plain memory: its physical address, aliases followed, so
    /// two names of one byte (an alias region, MIPS's KSEG0 and KSEG1)
    /// share a shadow. Null: not memory (a device, a bit-band window).
    ramKey: *const fn (ctx: *anyopaque, addr: u64) ?u64,
    /// Before a guest load's access: what input it takes from here to
    /// `source` is its own.
    before: ?*const fn (ctx: *anyopaque) void = null,
};

/// Why a value was pinned.
pub const Why = enum {
    /// A load's or store's address.
    address,
    /// A store to the program counter: a computed jump.
    jump,
    /// A helper's operand (`call`).
    helper,
    /// An FP op's operand (softfloat's rules are not SMT's FP theory).
    float,
    /// A vector op's scalar operand.
    vector,
    /// An atomic's compare.
    atomic,
    /// The arena's node cap: what the expression was built from.
    cap,
};

pub const Item = struct {
    kind: enum { branch, pin },
    pc: u64,
    /// A branch: its occurrence at `pc` (the `brcond`s run there so far,
    /// this one included, symbolic or not).
    occ: u32 = 0,
    /// 1 bit: the condition (a branch) or `expr == its value` (a pin).
    cond: Id,
    /// A branch: whether it was taken. A pin: true.
    taken: bool = true,
    why: ?Why = null,
    /// The instructions the run had started when it was met
    /// (`Tracker.insns`): how far it is from a read, for `--sym-mmio`'s
    /// window.
    at: u64 = 0,

    /// The 1-bit expression that holds on this path.
    pub fn holds(it: Item, x: *Exprs) Error!Id {
        return if (it.taken) it.cond else x.not1(it.cond);
    }
};

/// Told when the instruction at `Tracker.watch_pc` starts; true: the run
/// stops there.
pub const WatchHook = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, pc: u64) bool,
};

/// Told of every `brcond`, for a caller that waits for one.
pub const BranchHook = struct {
    ctx: *anyopaque,
    /// `item`: its index in the path, if its condition is symbolic.
    func: *const fn (ctx: *anyopaque, pc: u64, occ: u32, taken: bool, item: ?usize) void,
};

pub const Tracker = struct {
    gpa: Allocator,
    x: *Exprs,
    /// One per block temporary (sized to the interpreter's scratch).
    temps: []Id,
    /// One 8-bit expression per byte of the CPU state.
    state: []Id,
    /// One 8-bit expression per byte of guest memory that has one, by
    /// `MemIface.ramKey`.
    mem: std.AutoHashMapUnmanaged(u64, Id) = .empty,
    iface: MemIface,
    path: std.ArrayList(Item) = .empty,
    occ: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    /// The instruction being run (set at each boundary).
    pc: u64 = 0,
    /// The instructions started since the tracker was reset (each
    /// boundary).
    insns: u64 = 0,
    /// Where the program counter is in the state (a store there with an
    /// expression is a computed jump); size 0: unknown.
    pc_off: u64 = 0,
    pc_size: u64 = 0,
    on_branch: ?BranchHook = null,
    /// An instruction a caller waits for (`--sym-target`): `on_watch` is
    /// told each time the one at `watch_pc` starts (the lifted
    /// interpreter's boundary, so an address inside a block is seen too).
    watch_pc: u64 = no_watch,
    on_watch: ?WatchHook = null,
    stats: Stats = .{},

    pub const no_watch = std.math.maxInt(u64);

    pub const Stats = struct {
        /// Shadows dropped because the concrete value had moved away
        /// from them (written behind the IR's back).
        stale: u64 = 0,
        /// Expressions not built (the node cap, or memory).
        lost: u64 = 0,
        /// Helpers that read the CPU state while it held expressions
        /// (reported, not pinned: the replay is the check).
        helper_reads: u64 = 0,
        /// Symbolic values stored to something that is not memory.
        device_writes: u64 = 0,
        /// Branches whose expression disagreed with their outcome
        /// (dropped).
        inconsistent: u64 = 0,
    };

    pub fn init(gpa: Allocator, x: *Exprs, temps: []Id, state: []Id, iface: MemIface) Tracker {
        @memset(temps, 0);
        @memset(state, 0);
        return .{ .gpa = gpa, .x = x, .temps = temps, .state = state, .iface = iface };
    }

    pub fn deinit(self: *Tracker) void {
        self.mem.deinit(self.gpa);
        self.path.deinit(self.gpa);
        self.occ.deinit(self.gpa);
    }

    /// Forget the shadows and the path (a new run; the expressions are
    /// the caller's to reset).
    pub fn reset(self: *Tracker) void {
        @memset(self.temps, 0);
        @memset(self.state, 0);
        self.mem.clearRetainingCapacity();
        self.path.clearRetainingCapacity();
        self.occ.clearRetainingCapacity();
        self.stats = .{};
        self.insns = 0;
    }

    /// Give the memory bytes `[addr, addr+len)` expressions (a `mem:`
    /// source): one variable per byte, its value `bytes[i]`, kept at
    /// `key + i` (`MemIface.ramKey`).
    pub fn symbolicMemory(self: *Tracker, addr: u64, key: u64, bytes: []const u8) Error!void {
        for (bytes, 0..) |b, i| {
            const v = try self.x.variable(.mem, addr + i, 8, b);
            try self.mem.put(self.gpa, key + i, v);
        }
    }

    /// Something other than the IR wrote `[key, key+len)` (a device's DMA,
    /// an exception's stacking, an alias): its shadows go, whatever the
    /// value written -- an equal one included, which the stale check
    /// cannot see.
    pub fn forget(self: *Tracker, key: u64, len: u64) void {
        if (self.mem.count() == 0 or len == 0) return;
        if (len > self.mem.count()) {
            var it = self.mem.iterator();
            var drop: std.ArrayList(u64) = .empty;
            defer drop.deinit(self.gpa);
            while (it.next()) |kv| if (kv.key_ptr.* -% key < len) {
                drop.append(self.gpa, kv.key_ptr.*) catch return self.forgetAll();
            };
            for (drop.items) |k| _ = self.mem.remove(k);
            return;
        }
        for (0..len) |i| _ = self.mem.remove(key +% i);
    }

    /// A write whose bytes cannot be placed: every memory shadow goes.
    pub fn forgetAll(self: *Tracker) void {
        self.mem.clearRetainingCapacity();
    }

    /// An instruction boundary at `pc` (the lifted interpreter's): the
    /// watched one is told, and the interpreter stops there (true) if it
    /// can -- inside a block; one that starts a block is the engine's
    /// `stop_at`'s to stop before.
    pub inline fn boundary(self: *Tracker, pc: u64) bool {
        self.pc = pc;
        self.insns += 1;
        if (pc != self.watch_pc) return false;
        const h = self.on_watch orelse return false;
        return h.func(h.ctx, pc);
    }

    /// Before a guest load's access (`MemIface.before`).
    pub fn beforeLoad(self: *Tracker) void {
        if (self.iface.before) |f| f(self.iface.ctx);
    }

    pub fn resetTemps(self: *Tracker, n: usize) void {
        @memset(self.temps[0..@min(n, self.temps.len)], 0);
    }

    // -- operands --------------------------------------------------------

    fn readLE(bytes: []const u8, off: u64, n: u64) u64 {
        if (off + n > bytes.len) return 0;
        var v: u64 = 0;
        for (0..@intCast(n)) |i| v |= @as(u64, bytes[@intCast(off + i)]) << @intCast(i * 8);
        return v;
    }

    /// `ref`'s concrete value, as `interp.get` reads it.
    fn valueOf(block: *const Block, ref: TempRef, state: []const u8, scratch: []const u64) u64 {
        const t = block.temps.items[ref.index()];
        return switch (t.kind) {
            .constant => t.value,
            .global => readLE(state, t.offset, t.ty.bits() / 8),
            .local, .temp => scratch[ref.index()] & t.ty.mask(),
        };
    }

    /// `ref`'s expression, or 0 if it is concrete. A shadow that no longer
    /// agrees with `ref`'s concrete value is dropped.
    fn symOf(self: *Tracker, block: *const Block, ref: TempRef, state: []const u8, scratch: []const u64) Id {
        if (ref.isNone()) return 0;
        const t = block.temps.items[ref.index()];
        if (t.ty == .v128) return 0;
        return switch (t.kind) {
            .constant => 0,
            .global => self.stateExpr(t.offset, t.ty.bits() / 8, state[0..]),
            .local, .temp => self.tempExpr(ref.index(), scratch[ref.index()] & t.ty.mask()),
        };
    }

    /// As `symOf`, checked against `expect` (an operand the op has
    /// already overwritten: the address of a load into itself).
    fn symOfExpect(self: *Tracker, block: *const Block, ref: TempRef, expect: u64) Id {
        if (ref.isNone()) return 0;
        const t = block.temps.items[ref.index()];
        if (t.ty == .v128) return 0;
        const e: Id = switch (t.kind) {
            .constant => 0,
            .global => blk: {
                const off = t.offset;
                const n = t.ty.bits() / 8;
                if (off + n > self.state.len) break :blk 0;
                var any = false;
                for (self.state[off..][0..n]) |b| any = any or b != 0;
                if (!any) break :blk 0;
                var vals: [8]u8 = undefined;
                for (0..n) |i| vals[i] = @truncate(expect >> @intCast(8 * i));
                break :blk self.bytesExpr(self.state[off..][0..n], vals[0..n], .little);
            },
            .local, .temp => if (ref.index() < self.temps.len) self.temps[ref.index()] else 0,
        };
        if (e == 0) return 0;
        if (self.x.cur(e) != expect & t.ty.mask()) {
            self.stats.stale += 1;
            return 0;
        }
        return e;
    }

    fn tempExpr(self: *Tracker, i: usize, value: u64) Id {
        if (i >= self.temps.len) return 0;
        const e = self.temps[i];
        if (e == 0) return 0;
        if (self.x.cur(e) != value) {
            self.temps[i] = 0;
            self.stats.stale += 1;
            return 0;
        }
        return e;
    }

    /// The operand as an expression: its own, or its value as a constant.
    fn opnd(self: *Tracker, block: *const Block, ref: TempRef, e: Id, state: []const u8, scratch: []const u64) Error!Id {
        if (e != 0) return e;
        const t = block.temps.items[ref.index()];
        return self.x.konst(t.ty.bits(), valueOf(block, ref, state, scratch));
    }

    /// The expression of `n` (<= 8) bytes whose shadows are `ids` and
    /// concrete values `vals` (memory order), read in `order`; shadows
    /// that disagree with their byte are dropped. 0 if none is left.
    fn bytesExpr(self: *Tracker, ids: []Id, vals: []const u8, order: std.builtin.Endian) Id {
        var any = false;
        for (ids, vals) |*id, v| if (id.* != 0) {
            if (self.x.cur(id.*) != v) {
                id.* = 0;
                self.stats.stale += 1;
            } else any = true;
        };
        if (!any) return 0;
        return self.assemble(ids, vals, order) catch {
            // Past the node cap: the value is used concrete, so the bytes
            // it was built from keep theirs.
            self.stats.lost += 1;
            for (ids) |id| self.pin(id, .cap);
            return 0;
        };
    }

    fn assemble(self: *Tracker, ids: []const Id, vals: []const u8, order: std.builtin.Endian) Error!Id {
        const n = ids.len;
        // Most significant first.
        var r: Id = 0;
        for (0..n) |k| {
            const i = if (order == .little) n - 1 - k else k;
            const b = if (ids[i] != 0) ids[i] else try self.x.konst(8, vals[i]);
            r = if (r == 0) b else try self.x.concat(r, b);
        }
        return r;
    }

    /// The expression of the state bytes `[off, off+n)` (little-endian, as
    /// the interpreter keeps the state), or 0.
    pub fn stateExpr(self: *Tracker, off: u64, n: u64, state: []const u8) Id {
        if (n == 0 or n > 8 or off + n > self.state.len or off + n > state.len) return 0;
        const ids = self.state[@intCast(off)..][0..@intCast(n)];
        var any = false;
        for (ids) |b| any = any or b != 0;
        if (!any) return 0;
        return self.bytesExpr(ids, state[@intCast(off)..][0..@intCast(n)], .little);
    }

    fn writeState(self: *Tracker, off: u64, n: u64, e_in: Id) void {
        if (off + n > self.state.len) return;
        const ids = self.state[@intCast(off)..][0..@intCast(n)];
        var e = e_in;
        if (e != 0 and self.pc_size != 0 and off < self.pc_off + self.pc_size and self.pc_off < off + n) {
            // A computed jump: where it went is kept, not solved for.
            self.pin(e, .jump);
            e = 0;
        }
        if (e == 0 or n > 16) return @memset(ids, 0);
        const fitted = self.x.fit(e, @intCast(n * 8)) catch return self.lose(ids, e);
        for (ids, 0..) |*id, i| id.* = self.x.extract(fitted, @intCast(8 * i), 8) catch return self.lose(ids, e);
    }

    /// `e` could not be kept (the node cap): it is pinned, its bytes
    /// concrete.
    fn lose(self: *Tracker, ids: []Id, e: Id) void {
        self.stats.lost += 1;
        self.pin(e, .cap);
        @memset(ids, 0);
    }

    fn writeDst(self: *Tracker, block: *const Block, ref: TempRef, e: Id) void {
        if (ref.isNone()) return;
        const t = block.temps.items[ref.index()];
        const i = ref.index();
        const bits = t.ty.bits();
        var v = e;
        if (v != 0 and (t.ty == .v128 or self.x.isConst(v))) v = 0;
        if (v != 0 and self.x.width(v) != bits) v = self.x.fit(v, bits) catch blk: {
            self.stats.lost += 1;
            self.pin(v, .cap);
            break :blk 0;
        };
        switch (t.kind) {
            .constant => {},
            .global => self.writeState(t.offset, bits / 8, v),
            .local, .temp => {
                if (i < self.temps.len) self.temps[i] = v;
                if (t.ty == .v128 and i + 1 < self.temps.len) self.temps[i + 1] = 0;
            },
        }
    }

    /// `e == its value` joins the path.
    fn pin(self: *Tracker, e: Id, why: Why) void {
        if (e == 0 or self.x.isConst(e)) return;
        const saved = self.x.force;
        self.x.force = true;
        defer self.x.force = saved;
        const k = self.x.konst(self.x.width(e), self.x.cur(e)) catch return self.noteLost();
        const c = self.x.cmp(.eq, e, k) catch return self.noteLost();
        self.path.append(self.gpa, .{ .kind = .pin, .pc = self.pc, .cond = c, .why = why, .at = self.insns }) catch self.noteLost();
    }

    fn noteLost(self: *Tracker) void {
        self.stats.lost += 1;
    }

    fn lostPins(self: *Tracker, a: Id, b: Id) void {
        self.stats.lost += 1;
        self.pin(a, .cap);
        self.pin(b, .cap);
    }

    fn stateHasExpr(self: *const Tracker) bool {
        for (self.state) |b| if (b != 0) return true;
        return false;
    }

    // -- the hooks -----------------------------------------------------------

    /// Before a value-producing op (not a memory access or control flow)
    /// runs: its result's expression from its operands'.
    pub fn compute(self: *Tracker, block: *const Block, inst: *const Inst, state: []const u8, scratch: []const u64) void {
        const shape = op.shapeTable[@intFromEnum(inst.op)];
        const n: usize = if (shape.variadic) inst.argCount() else shape.args;
        var syms: [op.MAX_ARGS]Id = .{ 0, 0, 0, 0 };
        var any = false;
        for (0..n) |i| {
            syms[i] = self.symOf(block, inst.args[i], state, scratch);
            any = any or syms[i] != 0;
        }
        if (inst.op == .call and inst.flags.reads_globals and self.stateHasExpr()) self.stats.helper_reads += 1;
        if (any) blk: {
            if (inst.ty == .v128 or shape.fp or shape.vec or inst.op == .call) {
                const why: Why = if (inst.op == .call) .helper else if (shape.fp) .float else .vector;
                for (syms[0..n]) |e| self.pin(e, why);
                break :blk;
            }
            var ops: [op.MAX_ARGS]Id = .{ 0, 0, 0, 0 };
            const ok = ok: {
                for (0..n) |i| ops[i] = self.opnd(block, inst.args[i], syms[i], state, scratch) catch break :ok false;
                if (shape.dst2) {
                    const r = lift2(self.x, inst, ops[0..n]) catch break :ok false;
                    self.writeDst(block, inst.dst, r[0]);
                    self.writeDst(block, inst.dst2, r[1]);
                } else {
                    const r = lift(self.x, inst, ops[0..n]) catch break :ok false;
                    self.writeDst(block, inst.dst, r);
                }
                break :ok true;
            };
            if (ok) return;
            self.stats.lost += 1;
            for (syms[0..n]) |e| self.pin(e, .cap);
        }
        self.writeDst(block, inst.dst, 0);
        self.writeDst(block, inst.dst2, 0);
    }

    /// A `brcond` whose outcome was `taken`.
    pub fn branch(self: *Tracker, block: *const Block, inst: *const Inst, taken: bool, state: []const u8, scratch: []const u64) void {
        const g = self.occ.getOrPut(self.gpa, self.pc) catch return self.noteLost();
        if (!g.found_existing) g.value_ptr.* = 0;
        g.value_ptr.* += 1;
        const occ = g.value_ptr.*;
        var item: ?usize = null;
        const sa = self.symOf(block, inst.args[0], state, scratch);
        const sb = self.symOf(block, inst.args[1], state, scratch);
        if (sa != 0 or sb != 0) blk: {
            const w = inst.ty.bits();
            // Past the node cap the condition is not built: its operands
            // are pinned, so an answer keeps this branch as it went.
            const a = self.x.fit(self.opnd(block, inst.args[0], sa, state, scratch) catch break :blk self.lostPins(sa, sb), w) catch break :blk self.lostPins(sa, sb);
            const b = self.x.fit(self.opnd(block, inst.args[1], sb, state, scratch) catch break :blk self.lostPins(sa, sb), w) catch break :blk self.lostPins(sa, sb);
            const c = self.x.cond(inst.cond, a, b) catch break :blk self.lostPins(sa, sb);
            if (self.x.isConst(c)) break :blk;
            if ((self.x.cur(c) != 0) != taken) {
                self.stats.inconsistent += 1;
                break :blk;
            }
            self.path.append(self.gpa, .{ .kind = .branch, .pc = self.pc, .occ = occ, .cond = c, .taken = taken, .at = self.insns }) catch break :blk self.noteLost();
            item = self.path.items.len - 1;
        }
        if (self.on_branch) |h| h.func(h.ctx, self.pc, occ, taken, item);
    }

    /// Before an `ld` from the CPU state.
    pub fn stateLoad(self: *Tracker, block: *const Block, inst: *const Inst, state: []const u8) void {
        const n = inst.mem.size.bytes();
        var e = if (n > 8) 0 else self.stateExpr(inst.imm, n, state);
        if (e != 0 and inst.mem.signed) e = self.x.sext(e, @max(inst.ty.bits(), self.x.width(e))) catch blk: {
            self.stats.lost += 1;
            self.pin(e, .cap);
            break :blk 0;
        };
        self.writeDst(block, inst.dst, e);
    }

    /// Before an `st` to the CPU state.
    pub fn stateStore(self: *Tracker, block: *const Block, inst: *const Inst, state: []const u8, scratch: []const u64) void {
        const n = inst.mem.size.bytes();
        const e = if (n > 8) 0 else self.symOf(block, inst.args[0], state, scratch);
        self.writeState(inst.imm, n, e);
    }

    /// After a guest load (`guest_ld`, `guest_ld_excl`) at `addr` that
    /// read `raw` (zero-extended; ignored for a 16-byte load).
    pub fn guestLoad(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, raw: u64) void {
        const n = inst.mem.size.bytes();
        self.pin(self.symOfExpect(block, inst.args[0], addr), .address);
        if (n > 8) return self.writeDst(block, inst.dst, 0);
        var e = self.iface.source(self.iface.ctx, self.x, addr, n, raw);
        if (e == 0) e = self.memExpr(addr, n, raw, inst.mem.endian);
        if (e != 0) {
            const w = @max(inst.ty.bits(), self.x.width(e));
            e = (if (inst.mem.signed) self.x.sext(e, w) else self.x.zext(e, w)) catch blk: {
                self.stats.lost += 1;
                self.pin(e, .cap);
                break :blk 0;
            };
        }
        self.writeDst(block, inst.dst, e);
    }

    fn memExpr(self: *Tracker, addr: u64, n: u8, raw: u64, order: std.builtin.Endian) Id {
        if (self.mem.count() == 0) return 0;
        const key = self.iface.ramKey(self.iface.ctx, addr) orelse return 0;
        var ids: [8]Id = undefined;
        var vals: [8]u8 = undefined;
        var any = false;
        for (0..n) |i| {
            ids[i] = self.mem.get(key + i) orelse 0;
            any = any or ids[i] != 0;
            const sh: u6 = @intCast(8 * (if (order == .little) i else n - 1 - i));
            vals[i] = @truncate(raw >> sh);
        }
        if (!any) return 0;
        const e = self.bytesExpr(ids[0..n], vals[0..n], order);
        // Put back what `bytesExpr` found stale.
        for (0..n) |i| if (ids[i] == 0) {
            _ = self.mem.remove(key + i);
        };
        return e;
    }

    /// After a guest store (`guest_st`) at `addr`.
    pub fn guestStore(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, state: []const u8, scratch: []const u64) void {
        const n = inst.mem.size.bytes();
        self.pin(self.symOfExpect(block, inst.args[0], addr), .address);
        const v = if (n > 8) 0 else self.symOf(block, inst.args[1], state, scratch);
        self.storeBytes(addr, n, v, inst.mem.endian);
    }

    fn storeBytes(self: *Tracker, addr: u64, n: u8, v: Id, order: std.builtin.Endian) void {
        const key = self.iface.ramKey(self.iface.ctx, addr) orelse {
            if (v != 0) self.stats.device_writes += 1;
            return;
        };
        if (v == 0 and self.mem.count() == 0) return;
        var bytes: [16]Id = @splat(0);
        if (v != 0) built: {
            // Past the node cap the value goes to memory concrete, pinned.
            const e = self.x.fit(v, n * 8) catch {
                self.lostPins(v, 0);
                break :built;
            };
            for (0..n) |i| {
                const sh: u8 = @intCast(8 * (if (order == .little) i else n - 1 - i));
                bytes[i] = self.x.extract(e, sh, 8) catch {
                    @memset(&bytes, 0);
                    self.lostPins(v, 0);
                    break :built;
                };
            }
        }
        for (0..n) |i| {
            const b = bytes[i];
            if (b == 0) {
                _ = self.mem.remove(key + i);
            } else self.mem.put(self.gpa, key + i, b) catch {
                self.stats.lost += 1;
                _ = self.mem.remove(key + i);
            };
        }
    }

    /// After a conditional store (`guest_st_cond`): its value went to
    /// memory if `stored`; its result is concrete.
    pub fn storeCond(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, stored: bool, state: []const u8, scratch: []const u64) void {
        if (stored) {
            const n = inst.mem.size.bytes();
            self.pin(self.symOfExpect(block, inst.args[0], addr), .address);
            self.storeBytes(addr, n, self.symOf(block, inst.args[1], state, scratch), inst.mem.endian);
        }
        self.writeDst(block, inst.dst, 0);
    }

    /// After a `cmpxchg` at `addr` that read `old` (and stored if
    /// `stored`): the compare is pinned, the result concrete.
    pub fn atomic(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, old: u64, expected: u64, stored: bool, state: []const u8, scratch: []const u64) void {
        const n = inst.mem.size.bytes();
        self.pin(self.symOfExpect(block, inst.args[0], addr), .address);
        self.pin(self.memExpr(addr, n, old, inst.mem.endian), .atomic);
        self.pin(self.symOfExpect(block, inst.args[1], expected), .atomic);
        if (stored) self.storeBytes(addr, n, self.symOf(block, inst.args[2], state, scratch), inst.mem.endian);
        self.writeDst(block, inst.dst, 0);
    }
};

// -----------------------------------------------------------------------------

const testing = std.testing;
const interp = @import("interp.zig");

fn edgeValues(w: u8) [12]u64 {
    const m: u64 = @truncate(mask(w));
    return .{ 0, 1, 2, w - 1, w, w + 1, m >> 1, (m >> 1) + 1, m, m - 1, 0x80, 0xff };
}

/// Check `lift` for one op and operands against `interp.evalScalar`: the
/// expression's value under the run's input (`cur`), and under another
/// assignment through `evalCone` (the enumeration's path).
fn checkOne(inst: *const Inst, vals: [4]u64, other: [4]u64) !void {
    var x = try Exprs.init(testing.allocator);
    defer x.deinit();
    const w: u8 = inst.ty.bits();
    const n = op.shapeTable[@intFromEnum(inst.op)].args;
    var ops: [4]Id = .{ 0, 0, 0, 0 };
    var ws: [4]u8 = .{ w, w, w, w };
    switch (inst.op) {
        .extu_i32_i64, .ext_i32_i64 => ws[0] = 32,
        .extrl_i64_i32, .extrh_i64_i32 => ws[0] = 64,
        else => {},
    }
    for (0..n) |i| ops[i] = try x.variable(.fuzz, i, ws[i], vals[i]);
    const e = try lift(&x, inst, ops[0..n]);
    var raw: [4]u64 = .{ 0, 0, 0, 0 };
    for (0..n) |i| raw[i] = vals[i] & @as(u64, @truncate(mask(ws[i])));
    const want = interp.evalScalar(inst, raw) & inst.ty.mask();
    if (x.cur(e) != want) {
        std.debug.print("{t} {t} {any}: cur {x} want {x}\n", .{ inst.op, inst.ty, raw, x.cur(e), want });
        return error.TestUnexpectedResult;
    }
    // Under another input.
    var raw2: [4]u64 = .{ 0, 0, 0, 0 };
    for (0..n) |i| raw2[i] = other[i] & @as(u64, @truncate(mask(ws[i])));
    const ids = try x.cone(testing.allocator, &.{e});
    defer testing.allocator.free(ids);
    const out = try testing.allocator.alloc(u128, ids.len);
    defer testing.allocator.free(out);
    var assign: [4]u128 = .{ raw2[0], raw2[1], raw2[2], raw2[3] };
    x.evalCone(ids, out, &assign, struct {
        fn f(a: *[4]u128, i: u32) u128 {
            return a[i];
        }
    }.f);
    const want2 = interp.evalScalar(inst, raw2) & inst.ty.mask();
    const got2 = out[Exprs.indexIn(ids, e)];
    if (got2 != want2) {
        std.debug.print("{t} {t} {any} (other): got {x} want {x}\n", .{ inst.op, inst.ty, raw2, got2, want2 });
        return error.TestUnexpectedResult;
    }
}

test "every scalar op's expression equals the interpreter's value, at both widths" {
    var prng = std.Random.DefaultPrng.init(0x5917_13);
    const r = prng.random();
    const ops_list = [_]op.Opcode{ .mov, .add, .sub, .mul, .neg, .divu, .remu, .divs, .rems, .bit_and, .bit_or, .bit_xor, .bit_not, .bit_andc, .bit_orc, .shl, .shr, .sar, .rotl, .rotr, .deposit, .extract, .sextract, .ext8s, .ext8u, .ext16s, .ext16u, .ext32s, .ext32u, .bswap16, .bswap32, .bswap64, .clz, .ctz, .ctpop, .rbit, .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32, .setcond, .movcond };
    for (ops_list) |o| for ([_]op.Type{ .i32, .i64 }) |ty| {
        switch (o) {
            .ext32s, .ext32u, .bswap64 => if (ty == .i32) continue,
            .extu_i32_i64, .ext_i32_i64 => if (ty == .i32) continue,
            .extrl_i64_i32, .extrh_i64_i32 => if (ty == .i64) continue,
            else => {},
        }
        const w = ty.bits();
        const edges = edgeValues(w);
        var trial: usize = 0;
        while (trial < 300) : (trial += 1) {
            var inst = Inst{ .op = o, .ty = ty };
            if (o == .setcond or o == .movcond) inst.cond = @enumFromInt(r.uintLessThan(u8, 12));
            if (o == .deposit or o == .extract or o == .sextract) {
                const len = r.intRangeAtMost(u8, 1, w);
                inst.field = .{ .pos = r.uintAtMost(u8, w - len), .len = len };
            }
            var v: [4]u64 = undefined;
            var v2: [4]u64 = undefined;
            for (0..4) |i| {
                v[i] = if (trial < 144) edges[(trial / (if (i == 0) @as(usize, 1) else 12)) % 12] else r.int(u64);
                v2[i] = if (r.boolean()) edges[r.uintLessThan(usize, 12)] else r.int(u64);
            }
            if (trial % 7 == 0) v[1] = v[0]; // equal operands: the comparisons' edge
            try checkOne(&inst, v, v2);
        }
    };
}

test "the double-width and saturating ops' expressions equal the interpreter's" {
    var prng = std.Random.DefaultPrng.init(0x5917_14);
    const r = prng.random();
    const ops_list = [_]op.Opcode{ .add2, .sub2, .mulu2, .muls2, .addsat_s, .subsat_s, .addsat_u, .subsat_u, .sat_s, .sat_u };
    for (ops_list) |o| for ([_]op.Type{ .i32, .i64 }) |ty| {
        const w = ty.bits();
        const edges = edgeValues(w);
        var trial: usize = 0;
        while (trial < 400) : (trial += 1) {
            var inst = Inst{ .op = o, .ty = ty };
            if (o == .sat_s) inst.imm = r.intRangeAtMost(u8, 1, w);
            if (o == .sat_u) inst.imm = r.uintLessThan(u8, w);
            var vals: [4]u64 = undefined;
            for (0..4) |i| vals[i] = if (trial < 200) edges[r.uintLessThan(usize, 12)] else r.int(u64);
            var x = try Exprs.init(testing.allocator);
            defer x.deinit();
            const n = op.shapeTable[@intFromEnum(o)].args;
            var ops: [4]Id = .{ 0, 0, 0, 0 };
            for (0..n) |i| ops[i] = try x.variable(.fuzz, i, w, vals[i]);
            const e = try lift2(&x, &inst, ops[0..n]);
            const want = interp.evalDouble(&inst, vals);
            if (x.cur(e[0]) != want[0] or x.cur(e[1]) != want[1]) {
                std.debug.print("{t} {t} imm={d} {any}: {x},{x} want {x},{x}\n", .{ o, ty, inst.imm, vals, x.cur(e[0]), x.cur(e[1]), want[0], want[1] });
                return error.TestUnexpectedResult;
            }
        }
    };
}

test "SMT-LIB2's division and shift edges, as the evaluator has them" {
    const n8 = Node{ .kind = .udiv, .w = 8 };
    try testing.expectEqual(@as(u128, 0xff), evalOp(n8, 8, 8, 7, 0, 0));
    try testing.expectEqual(@as(u128, 7), evalOp(.{ .kind = .urem, .w = 8 }, 8, 8, 7, 0, 0));
    // bvsdiv by zero: -1 for a non-negative dividend, 1 for a negative one.
    try testing.expectEqual(@as(u128, 0xff), evalOp(.{ .kind = .sdiv, .w = 8 }, 8, 8, 5, 0, 0));
    try testing.expectEqual(@as(u128, 1), evalOp(.{ .kind = .sdiv, .w = 8 }, 8, 8, 0xfb, 0, 0));
    try testing.expectEqual(@as(u128, 0xfb), evalOp(.{ .kind = .srem, .w = 8 }, 8, 8, 0xfb, 0, 0));
    // -7 / 2 = -3, -7 % 2 = -1 (truncating); INT_MIN / -1 wraps.
    try testing.expectEqual(@as(u128, 0xfd), evalOp(.{ .kind = .sdiv, .w = 8 }, 8, 8, 0xf9, 2, 0));
    try testing.expectEqual(@as(u128, 0xff), evalOp(.{ .kind = .srem, .w = 8 }, 8, 8, 0xf9, 2, 0));
    try testing.expectEqual(@as(u128, 0x80), evalOp(.{ .kind = .sdiv, .w = 8 }, 8, 8, 0x80, 0xff, 0));
    try testing.expectEqual(@as(u128, 0), evalOp(.{ .kind = .shl, .w = 8 }, 8, 8, 1, 8, 0));
    try testing.expectEqual(@as(u128, 0xff), evalOp(.{ .kind = .ashr, .w = 8 }, 8, 8, 0x80, 9, 0));
    try testing.expectEqual(@as(u128, 0xe0), evalOp(.{ .kind = .ashr, .w = 8 }, 8, 8, 0x80, 2, 0));
    try testing.expectEqual(@as(u128, 1), evalOp(.{ .kind = .slt, .w = 1 }, 8, 8, 0x80, 0x7f, 0));
    try testing.expectEqual(@as(u128, 0xfff0), evalOp(.{ .kind = .sext, .w = 16 }, 8, 0, 0xf0, 0, 0));
    try testing.expectEqual(@as(u128, 0x1234), evalOp(.{ .kind = .concat, .w = 16 }, 8, 8, 0x12, 0x34, 0));
}

test "pieces of one value fold back into it, and constants fold" {
    var x = try Exprs.init(testing.allocator);
    defer x.deinit();
    const v = try x.variable(.fuzz, 0, 32, 0xdeadbeef);
    const b0 = try x.extract(v, 0, 8);
    const b1 = try x.extract(v, 8, 8);
    const b2 = try x.extract(v, 16, 8);
    const b3 = try x.extract(v, 24, 8);
    const back = try x.concat(b3, try x.concat(b2, try x.concat(b1, b0)));
    try testing.expectEqual(v, back);
    const half = try x.concat(b1, b0);
    try testing.expectEqual(try x.extract(v, 0, 16), half);
    // Constants fold to constants.
    const k = try x.bin(.add, try x.konst(32, 2), try x.konst(32, 3));
    try testing.expectEqual(@as(?u128, 5), x.konstOf(k));
    // Hash-consing: the same node twice is one node.
    const s1 = try x.bin(.add, v, try x.konst(32, 1));
    const s2 = try x.bin(.add, v, try x.konst(32, 1));
    try testing.expectEqual(s1, s2);
    try testing.expectEqual(@as(u128, 0xdeadbef0), x.cur(s1));
}

test "the script for a query, as SMT-LIB2" {
    var x = try Exprs.init(testing.allocator);
    defer x.deinit();
    const a = try x.variable(.fuzz, 3, 8, 0x10);
    const b = try x.variable(.fuzz, 4, 8, 0x20);
    // a*3 + b == 0x41, at 32 bits as the IR computes it.
    const a32 = try x.zext(a, 32);
    const b32 = try x.zext(b, 32);
    const sum = try x.bin(.add, try x.bin(.mul, a32, try x.konst(32, 3)), b32);
    const c = try x.cmp(.eq, sum, try x.konst(32, 0x41));
    var buf: std.Io.Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    try writeScript(&x, testing.allocator, &buf.writer, &.{c}, &.{ 0, 1 });
    try testing.expectEqualStrings(
        \\(set-option :produce-models true)
        \\(set-logic QF_BV)
        \\(declare-const v0 (_ BitVec 8)) ; fuzz[3]
        \\(declare-const v1 (_ BitVec 8)) ; fuzz[4]
        \\(define-fun e3 () (_ BitVec 32) ((_ zero_extend 24) v0))
        \\(define-fun e4 () (_ BitVec 32) ((_ zero_extend 24) v1))
        \\(define-fun e6 () (_ BitVec 32) (bvmul e3 (_ bv3 32)))
        \\(define-fun e7 () (_ BitVec 32) (bvadd e6 e4))
        \\(define-fun e9 () (_ BitVec 1) (ite (= e7 (_ bv65 32)) #b1 #b0))
        \\(assert (= e9 #b1))
        \\(check-sat)
        \\(get-value (v0 v1))
        \\
    , buf.written());
}

test "a solver's reply is read back into the variables" {
    var vals = [_]u128{ 0, 0, 0, 0 };
    try testing.expectEqual(Answer.sat, parseReply("sat\n((v0 #x41)\n (v2 #b1))\n", &vals).?);
    try testing.expectEqual(@as(u128, 0x41), vals[0]);
    try testing.expectEqual(@as(u128, 1), vals[2]);
    try testing.expectEqual(Answer.sat, parseReply("sat\n((v1 (_ bv200 8)))", &vals).?);
    try testing.expectEqual(@as(u128, 200), vals[1]);
    try testing.expectEqual(Answer.unsat, parseReply("unsat\n(error \"model is not available\")", &vals).?);
    try testing.expectEqual(Answer.unknown, parseReply("unknown\n", &vals).?);
    try testing.expect(parseReply("(error \"line 3\")", &vals) == null);
}

test "demanded bits: a bit outside them never changes the root" {
    const gpa = testing.allocator;
    var x = try Exprs.init(gpa);
    defer x.deinit();
    const v = try x.variable(.mem, 0, 32, 0);
    const u = try x.variable(.mem, 4, 16, 0);
    const k = struct {
        fn f(xs: *Exprs, w: u8, c: u128) !Id {
            return xs.konst(w, c);
        }
    }.f;
    const roots = [_]Id{
        // An MMIO poll: (v << 14) >> 31 == 0, one bit.
        try x.cmp(.eq, try x.bin(.lshr, try x.bin(.shl, v, try k(&x, 32, 14)), try k(&x, 32, 31)), try k(&x, 32, 0)),
        try x.cmp(.eq, try x.bin(.band, v, try k(&x, 32, 0x80)), try k(&x, 32, 0)),
        try x.cmp(.eq, try x.bin(.bor, v, try k(&x, 32, 0xffff_ff00)), try k(&x, 32, 0xffff_ff12)),
        try x.cmp(.ult, try x.extract(try x.bin(.add, v, try x.zext(u, 32)), 8, 8), try k(&x, 8, 0x40)),
        try x.cmp(.slt, try x.sext(try x.extract(v, 0, 8), 32), try k(&x, 32, 3)),
        try x.cmp(.eq, try x.bin(.ashr, v, try k(&x, 32, 28)), try k(&x, 32, 0xffff_ffff)),
        try x.cmp(.eq, try x.extract(try x.concat(try x.extract(u, 0, 8), try x.extract(v, 24, 8)), 4, 8), try k(&x, 8, 0x5a)),
        try x.cmp(.eq, try x.bin(.mul, try x.bin(.bxor, v, try k(&x, 32, 0x1234)), try k(&x, 32, 3)), try k(&x, 32, 9)),
        try x.cmp(.ule, try x.bin(.udiv, v, try x.zext(u, 32)), try k(&x, 32, 2)),
        try x.ite(try x.cmp(.eq, try x.extract(u, 15, 1), try k(&x, 1, 1)), try x.extract(v, 3, 1), try x.extract(v, 9, 1)),
    };
    var rng = std.Random.DefaultPrng.init(0x5eed);
    const r = rng.random();
    for (roots) |root| {
        const ids = try x.cone(gpa, &.{root});
        defer gpa.free(ids);
        const dem = try demanded(&x, gpa, ids, &.{root});
        defer gpa.free(dem);
        const mv: u128 = if (x.nodes.items[v].kind == .variable and std.mem.indexOfScalar(Id, ids, v) != null) dem[Exprs.indexIn(ids, v)] else 0;
        const mu: u128 = if (std.mem.indexOfScalar(Id, ids, u) != null) dem[Exprs.indexIn(ids, u)] else 0;
        const vals = try gpa.alloc(u128, ids.len);
        defer gpa.free(vals);
        const at = Exprs.indexIn(ids, root);
        for (0..2000) |_| {
            var a = [2]u128{ r.int(u32), r.int(u16) };
            x.evalCone(ids, vals, &a, struct {
                fn f(c: *[2]u128, i: u32) u128 {
                    return c[i];
                }
            }.f);
            const want = vals[at];
            a[0] ^= r.int(u32) & ~mv & 0xffff_ffff;
            a[1] ^= r.int(u16) & ~mu & 0xffff;
            x.evalCone(ids, vals, &a, struct {
                fn f(c: *[2]u128, i: u32) u128 {
                    return c[i];
                }
            }.f);
            try testing.expectEqual(want, vals[at]);
        }
    }
    // The poll demands one bit of the 32.
    const ids = try x.cone(gpa, &.{roots[0]});
    defer gpa.free(ids);
    const dem = try demanded(&x, gpa, ids, &.{roots[0]});
    defer gpa.free(dem);
    try testing.expectEqual(@as(u128, 1 << 17), dem[Exprs.indexIn(ids, v)]);
}

test "enumeration tries only the demanded bits: a 32-bit register's one bit" {
    var x = try Exprs.init(testing.allocator);
    defer x.deinit();
    const v = try x.variable(.mem, 0, 32, 0x1234_0000);
    const bit = try x.cmp(.eq, try x.bin(.band, v, try x.konst(32, 1 << 17)), try x.konst(32, 0));
    const c = try x.not1(bit);
    var vals = [_]u128{0};
    try testing.expect((try enumerate(&x, testing.allocator, &.{c}, &.{0}, &vals, 16)).?);
    // The answer keeps every other bit of the run's value.
    try testing.expectEqual(@as(u128, 0x1236_0000), vals[0]);
}

test "enumeration answers a two-byte check, and says when there is none" {
    var x = try Exprs.init(testing.allocator);
    defer x.deinit();
    const a = try x.variable(.fuzz, 0, 8, 0x10);
    const b = try x.variable(.fuzz, 1, 8, 0x20);
    const sum = try x.bin(.add, try x.bin(.mul, try x.zext(a, 32), try x.konst(32, 3)), try x.zext(b, 32));
    const c = try x.cmp(.eq, sum, try x.konst(32, 0x1fe));
    var vals = [_]u128{ 0, 0, 0 };
    try testing.expect((try enumerate(&x, testing.allocator, &.{c}, &.{ 0, 1 }, &vals, 16)).?);
    try testing.expectEqual(@as(u128, 0x1fe), (vals[0] * 3 + vals[1]) & 0xffff_ffff);
    // 3a + b <= 3*255 + 255 = 1020: 1021 has no answer.
    const no = try x.cmp(.eq, sum, try x.konst(32, 1021));
    try testing.expect(!(try enumerate(&x, testing.allocator, &.{no}, &.{ 0, 1 }, &vals, 16)).?);
    // Too wide to try.
    const big = try x.variable(.fuzz, 2, 32, 0);
    const c3 = try x.cmp(.eq, big, try x.konst(32, 7));
    try testing.expect((try enumerate(&x, testing.allocator, &.{c3}, &.{2}, &vals, 16)) == null);
}
