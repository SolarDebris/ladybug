//! Concolic queries (PLAN.md M33 FT-13): which input takes this branch
//! the other way.
//!
//! The run is the exact interpreter's, as always; the symbolic tracker of
//! src/ir/sym.zig rides along it (`Env.sym`). This module decides the
//! sources -- the fuzz input's bytes as a read consumes them, the console
//! input's as a device hands them over, memory ranges -- finds the branch
//! asked about on the path, writes the query (the branch negated under
//! the constraints of the path before it that share a variable with it:
//! KLEE's independence) as SMT-LIB2, answers it with an external solver
//! or the in-tree enumeration, writes the answer as an input file, and
//! replays it: the machine restored to where the run started, the answer
//! fed, the branch must go the other way. The concrete run is the truth:
//! a replay that misses names the first branch whose outcome differs.
//!
//! The report is `ladybug.solve/1` (docs/json.md).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stringify = std.json.Stringify;
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const sym = @import("../ir/sym.zig");
const agent_json = @import("../frontend/agent_json.zig");
const space_mod = @import("../emu/space.zig");
const InputStream = space_mod.InputStream;

pub const schema = "ladybug.solve/1";
const Id = sym.Id;

/// The enumeration answers a query over at most this many variable bits.
pub const enum_bits: u8 = 16;

pub const Spec = union(enum) {
    fuzz,
    console,
    mem: struct { addr: u64, len: u64 },

    pub const ParseError = error{BadSource};

    /// `fuzz`, `console`, `mem:ADDR+LEN`.
    pub fn parse(text: []const u8) ParseError!Spec {
        const t = std.mem.trim(u8, text, " ");
        if (std.mem.eql(u8, t, "fuzz")) return .fuzz;
        if (std.mem.eql(u8, t, "console") or std.mem.eql(u8, t, "uart")) return .console;
        if (std.mem.startsWith(u8, t, "mem:")) {
            const rest = t[4..];
            const i = std.mem.indexOfScalar(u8, rest, '+') orelse return error.BadSource;
            const a = std.fmt.parseInt(u64, rest[0..i], 0) catch return error.BadSource;
            const l = std.fmt.parseInt(u64, rest[i + 1 ..], 0) catch return error.BadSource;
            if (l == 0 or l > 1 << 16) return error.BadSource;
            return .{ .mem = .{ .addr = a, .len = l } };
        }
        return error.BadSource;
    }

    pub fn format(self: Spec, w: *Io.Writer) Io.Writer.Error!void {
        switch (self) {
            .fuzz => try w.writeAll("fuzz"),
            .console => try w.writeAll("console"),
            .mem => |m| try w.print("mem:0x{x}+{d}", .{ m.addr, m.len }),
        }
    }
};

/// A branch on the path: the `occ`-th `brcond` run at `pc`.
pub const Branch = struct {
    pc: u64,
    occ: u32 = 1,

    /// `ADDR[#N]`, ADDR through `addr` (a number or a symbol).
    pub fn parse(text: []const u8, ctx: anytype, comptime addr: fn (@TypeOf(ctx), []const u8) ?u64) ?Branch {
        var a = text;
        var occ: u32 = 1;
        if (std.mem.lastIndexOfScalar(u8, text, '#')) |i| {
            occ = std.fmt.parseInt(u32, text[i + 1 ..], 10) catch return null;
            if (occ == 0) return null;
            a = text[0..i];
        }
        return .{ .pc = addr(ctx, a) orelse return null, .occ = occ };
    }
};

pub const Outcome = enum {
    sat,
    unsat,
    unknown,
    timeout,
    /// No solver, and too wide for the enumeration: the query is in its
    /// `.smt2` file for one.
    no_solver,
    /// The branch was never run.
    not_reached,
    /// The branch was run, but its condition has no expression: the
    /// sources do not decide it.
    not_symbolic,
    /// The solver's answer does not satisfy the query under ladybug's own
    /// evaluator, or it could not be read: a bug, said as one.
    failed,

    pub fn name(o: Outcome) []const u8 {
        return switch (o) {
            .no_solver => "no-solver",
            .not_reached => "not-reached",
            .not_symbolic => "not-symbolic",
            else => @tagName(o),
        };
    }
};

pub const Verdict = enum { reached, missed };

pub const Replay = struct {
    verdict: Verdict,
    /// The flipped branch's outcome in the replay (null: not run).
    taken: ?bool,
    /// The first branch on the path whose outcome differs from the
    /// prediction (index into the path's branches), or null.
    diverged: ?struct { index: usize, pc: u64, occ: u32, expected: bool, got: ?bool } = null,
    retired: u64 = 0,
};

pub const Changed = struct { name: []const u8, from: u128, to: u128 };

/// A path item as the report keeps it (the expressions go with a replay).
pub const Seen = struct { kind: @FieldType(sym.Item, "kind"), pc: u64, occ: u32, taken: bool, why: ?sym.Why };

pub const Query = struct {
    branch: Branch,
    outcome: Outcome = .not_reached,
    solver: []const u8 = "",
    /// The path's taken outcome of the branch, if run.
    taken: ?bool = null,
    /// Index of the branch on the path.
    item: ?usize = null,
    /// The constraints of the query: path items (indexes).
    used: []usize = &.{},
    vars: []u32 = &.{},
    changed: []Changed = &.{},
    script: []const u8 = "",
    input_file: []const u8 = "",
    console_file: []const u8 = "",
    replay: ?Replay = null,
    message: []const u8 = "",
};

/// Who answers.
pub const SolverChoice = union(enum) {
    /// `$LADYBUG_SMT`, else the first of z3, bitwuzla, cvc5 that runs,
    /// else the enumeration.
    auto: ?[]const u8,
    /// The enumeration only (`--solver none`).
    none,
    /// This command, its query file appended.
    cmd: []const u8,
};

pub const Concolic = struct {
    gpa: Allocator,
    s: *Session,
    specs: std.ArrayList(Spec) = .empty,
    x: sym.Exprs,
    tk: sym.Tracker = undefined,
    state_ids: []Id = &.{},
    temp_ids: []Id = &.{},
    has_fuzz: bool = false,
    has_console: bool = false,
    console_seen: usize = 0,
    pending: std.ArrayList(struct { byte: u8, v: Id }) = .empty,
    /// The fuzz input's takes, each with its consumer, as the stream
    /// reports them (`InputStream.watch`); `takes[0..settled]` are
    /// attributed. A guest load's own takes are those since its
    /// `MemIface.before`: they become its variables. Every other take
    /// stays concrete -- its bytes are no variable, so an answer keeps
    /// them -- and is counted.
    takes: std.ArrayList(InputStream.Take) = .empty,
    settled: usize = 0,
    /// Takes of the fuzz input that are no guest load's value: concrete.
    unexplained: Unexplained = .{},
    flip: ?Branch = null,
    /// What the run saw of `flip`: its outcome and path index.
    seen: ?struct { taken: bool, item: ?usize } = null,
    /// Stop the run once `flip` is seen (the rest of the path is not
    /// needed).
    stop_at_flip: bool = true,
    attached: bool = false,
    /// The start of the run, for the replays.
    start: ?Session.Snapshot = null,
    /// The run's inputs, for the answers.
    input: []const u8 = "",
    console: []const u8 = "",
    queries: std.ArrayList(Query) = .empty,
    /// The first run's path and what the tracker counted in it.
    first_path: std.ArrayList(Seen) = .empty,
    first_stats: sym.Tracker.Stats = .{},
    first_unexplained: Unexplained = .{},
    first_nodes: usize = 0,
    first_vars: usize = 0,
    arena: std.heap.ArenaAllocator,

    pub const Unexplained = struct {
        /// Takes, and their bytes.
        reads: u64 = 0,
        bytes: u64 = 0,
        /// Bytes by who took them.
        by: std.EnumArray(InputStream.Consumer, u64) = .initFill(0),
    };

    pub fn init(gpa: Allocator, s: *Session) Allocator.Error!Concolic {
        return .{ .gpa = gpa, .s = s, .x = try sym.Exprs.init(gpa), .arena = .init(gpa) };
    }

    pub fn deinit(self: *Concolic) void {
        self.detach();
        if (self.state_ids.len > 0) {
            self.tk.deinit();
            self.gpa.free(self.state_ids);
            self.gpa.free(self.temp_ids);
        }
        self.x.deinit();
        self.specs.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        self.takes.deinit(self.gpa);
        self.queries.deinit(self.gpa);
        self.first_path.deinit(self.gpa);
        if (self.start) |*st| st.deinit();
        self.arena.deinit();
    }

    pub fn addSource(self: *Concolic, spec: Spec) Allocator.Error!void {
        try self.specs.append(self.gpa, spec);
    }

    /// Ready the tracker and keep where the run starts (for the replays).
    pub fn prepare(self: *Concolic) !void {
        if (self.specs.items.len == 0) try self.specs.append(self.gpa, .fuzz);
        for (self.specs.items) |sp| switch (sp) {
            .fuzz => self.has_fuzz = true,
            .console => self.has_console = true,
            else => {},
        };
        const n = self.s.stateBytes().len;
        self.state_ids = try self.gpa.alloc(Id, n);
        self.temp_ids = try self.gpa.alloc(Id, 1 << 14);
        self.tk = sym.Tracker.init(self.gpa, &self.x, self.temp_ids, self.state_ids, .{ .ctx = self, .source = source, .ramKey = ramKey, .before = beforeLoad });
        for (self.s.traceArch().schema) |r| if (std.mem.eql(u8, r.name, "pc") or (self.tk.pc_size == 0 and std.mem.eql(u8, r.name, "r15"))) {
            self.tk.pc_off = r.offset;
            self.tk.pc_size = r.size;
        };
        self.tk.on_branch = .{ .ctx = self, .func = onBranch };
        self.start = try self.s.capture();
    }

    /// Attach the tracker: from here on the session's runs carry
    /// expressions.
    pub fn attach(self: *Concolic) !void {
        const sp = &self.s.sys.space;
        self.console_seen = sp.console_in.pos;
        self.pending.clearRetainingCapacity();
        self.takes.clearRetainingCapacity();
        self.settled = 0;
        self.seen = null;
        for (self.specs.items) |spec| switch (spec) {
            .mem => |m| {
                const bytes = try self.gpa.alloc(u8, m.len);
                defer self.gpa.free(bytes);
                sp.readBytes(m.addr, bytes) catch return error.MemSourceUnreadable;
                const pa = sp.debugPa(m.addr) orelse m.addr;
                const key = if (sp.resolve(pa)) |r| r[1] else pa;
                try self.tk.symbolicMemory(m.addr, key, bytes);
            },
            else => {},
        };
        sp.input.watch = .{ .ctx = self, .took = took };
        // Writes the IR does not make (a device's DMA, an exception's
        // stacking, a store through another name of the bytes) drop the
        // shadows of what they wrote.
        try sp.addHook(.{ .ctx = self, .func = onWrite });
        self.s.setSym(&self.tk);
        self.attached = true;
    }

    pub fn detach(self: *Concolic) void {
        if (!self.attached) return;
        self.s.setSym(null);
        const sp = &self.s.sys.space;
        sp.input.watch = null;
        sp.removeHook(self, onWrite);
        self.attached = false;
    }

    /// A write through the space (the guest's, or one ladybug made on its
    /// behalf): the shadows of the bytes it wrote go, whatever the value.
    /// A store of the IR's own puts its value's back right after
    /// (`Tracker.guestStore`).
    fn onWrite(ctx: ?*anyopaque, a: space_mod.Access) ?u64 {
        if (a.kind != .write or a.phase != .after) return null;
        const self: *Concolic = @ptrCast(@alignCast(ctx.?));
        const sp = &self.s.sys.space;
        const len: u64 = if (a.pa_size != 0) a.pa_size else a.size;
        const pa = if (a.host or sp.identityMapped()) a.pa else a.phys orelse {
            // Behind an MMU, split across pages: where it landed is not
            // known, so nothing in memory is trusted.
            self.tk.forgetAll();
            return null;
        };
        self.tk.forget(if (sp.resolve(pa)) |r| r[1] else pa, len);
        return null;
    }

    /// The stream took input (`InputStream.watch`).
    fn took(ctx: *anyopaque, t: InputStream.Take) void {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        self.takes.append(self.gpa, t) catch self.unattributed(t);
    }

    /// A guest load is about to access memory: what was taken before it
    /// is not its own.
    fn beforeLoad(ctx: *anyopaque) void {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        self.settle();
    }

    /// The takes not yet attributed are no guest load's: concrete.
    fn settle(self: *Concolic) void {
        for (self.takes.items[self.settled..]) |t| self.unattributed(t);
        self.settled = self.takes.items.len;
    }

    fn unattributed(self: *Concolic, t: InputStream.Take) void {
        if (!self.has_fuzz) return;
        self.unexplained.reads += 1;
        self.unexplained.bytes += t.len;
        self.unexplained.by.getPtr(t.by).* += t.len;
    }

    /// The first run is over: keep its path for the report.
    pub fn ranFirst(self: *Concolic) !void {
        self.settle();
        self.detach();
        for (self.tk.path.items) |it| try self.first_path.append(self.gpa, .{ .kind = it.kind, .pc = it.pc, .occ = it.occ, .taken = it.taken, .why = it.why });
        self.first_stats = self.tk.stats;
        self.first_unexplained = self.unexplained;
        self.first_nodes = self.x.count();
        self.first_vars = self.x.vars.items.len;
    }

    fn onBranch(ctx: *anyopaque, pc: u64, occ: u32, taken: bool, item: ?usize) void {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        const f = self.flip orelse return;
        if (f.pc != pc or f.occ != occ or self.seen != null) return;
        self.seen = .{ .taken = taken, .item = item };
        if (self.stop_at_flip) self.s.requestStop();
    }

    /// Where the tracker keeps the byte at `addr` of the access just made
    /// (`sym.MemIface.ramKey`): its physical address -- through the MMU
    /// as that access went (`last_phys`), aliases followed -- if RAM or
    /// ROM is there.
    fn ramKey(ctx: *anyopaque, addr: u64) ?u64 {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        const sp = &self.s.sys.space;
        const pa = if (sp.identityMapped()) addr else sp.last_phys orelse return null;
        const r = sp.resolve(pa) orelse return null;
        return switch (r[0].kind) {
            .ram, .rom => r[1],
            else => null,
        };
    }

    /// A guest load read `raw`: its expression, if it took input. Only
    /// the takes since its `before` are its own; they are its value if
    /// they are the bytes (the `fuzz` policy, a `fuzz` model) or a model's
    /// transform of them that an expression says (`bitextract`,
    /// `masked`). Anything else -- a `set` model, a bit-band window, a
    /// device -- leaves its bytes concrete, counted.
    fn source(ctx: *anyopaque, x: *sym.Exprs, addr: u64, n: u8, raw: u64) Id {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        const sp = &self.s.sys.space;
        const want = raw & @as(u64, @truncate(sym.mask(n * 8)));
        // The fuzz input.
        if (self.settled < self.takes.items.len) {
            const own = self.takes.items[self.settled..];
            self.settled = self.takes.items.len;
            if (!self.has_fuzz) return 0;
            if (credit(x, sp.input.data, own, n, want)) |e| return e;
            for (own) |t| self.unattributed(t);
            return 0;
        }
        // The console: a byte taken from the input waits for the device
        // read that hands it over (as `dataflow.zig` pairs them).
        if (self.has_console) {
            const ci = &sp.console_in;
            const cpos = ci.pos;
            if (cpos < self.console_seen) self.console_seen = cpos;
            while (self.console_seen < cpos) : (self.console_seen += 1) {
                const b = ci.data[self.console_seen];
                const v = x.variable(.console, self.console_seen, 8, b) catch return 0;
                self.pending.append(self.gpa, .{ .byte = b, .v = v }) catch return 0;
            }
            if (self.pending.items.len > 0 and ramKey(self, addr) == null and want == self.pending.items[0].byte) {
                const v = self.pending.orderedRemove(0).v;
                return x.zext(v, n * 8) catch 0;
            }
        }
        return 0;
    }

    /// The expression of an `n`-byte load that read `want` from the takes
    /// `own` of the input `data`, or null if they are not its value.
    fn credit(x: *sym.Exprs, data: []const u8, own: []const InputStream.Take, n: u8, want: u64) ?Id {
        const e: Id = if (own.len == 1) one: {
            const t = own[0];
            const xf: InputStream.Transform = switch (t.by) {
                .access => .bytes,
                .model => t.xform,
                else => return null,
            };
            if (t.len > 8) return null;
            const b = bytesVar(x, data, t.pos, t.len) catch return null;
            break :one switch (xf) {
                .bytes => b,
                .bitextract => |be| bitextractExpr(x, b, be.bits, be.shift) catch return null,
                .masked => |m| pdepExpr(x, b, m) catch return null,
                .set, .none => return null,
            };
        } else many: {
            // A page-crossing access, a byte a part, in order.
            if (own.len != n) return null;
            for (own) |t| if (t.by != .access or t.len != 1) return null;
            var e: Id = 0;
            var i = own.len;
            while (i > 0) {
                i -= 1;
                const v = bytesVar(x, data, own[i].pos, 1) catch return null;
                e = if (e == 0) v else x.concat(e, v) catch return null;
            }
            break :many e;
        };
        const f = x.fit(e, n * 8) catch return null;
        return if (x.cur(f) == want) f else null;
    }

    /// The bytes `data[pos..pos+len]` as variables, little-endian.
    fn bytesVar(x: *sym.Exprs, data: []const u8, pos: usize, len: usize) sym.Error!Id {
        var e: Id = 0;
        var i = pos + len;
        while (i > pos) {
            i -= 1;
            const v = try x.variable(.fuzz, i, 8, data[i]);
            e = if (e == 0) v else try x.concat(e, v);
        }
        return e;
    }

    /// `mmio_model`'s `bitextract`: the low `bits` of `b`, shifted left.
    fn bitextractExpr(x: *sym.Exprs, b: Id, bits: u8, shift: u6) sym.Error!Id {
        var e = try x.extract(b, 0, @min(bits, x.width(b)));
        if (shift > 0) e = try x.concat(e, try x.konst(shift, 0));
        return e;
    }

    /// `mmio_model`'s `masked`: `b`'s low bits scattered onto `m`'s set
    /// bits (PDEP).
    fn pdepExpr(x: *sym.Exprs, b: Id, m: u64) sym.Error!Id {
        const top: u8 = 64 - @as(u8, @clz(m));
        var bit: [64]Id = undefined;
        var k: u8 = 0;
        for (0..top) |p| {
            if ((m >> @intCast(p)) & 1 != 0) {
                bit[p] = try x.extract(b, k, 1);
                k += 1;
            } else bit[p] = try x.konst(1, 0);
        }
        var e = bit[top - 1];
        var p: usize = top - 1;
        while (p > 0) {
            p -= 1;
            e = try x.concat(e, bit[p]);
        }
        return e;
    }

    // -- the query -----------------------------------------------------------

    /// The run is over: answer the query about `flip`, write the answer,
    /// replay it.
    pub fn solveFlip(self: *Concolic, io: Io, dir: []const u8, choice: SolverChoice, timeout_ms: u64, budget: ?u64, err: *Io.Writer) !*Query {
        const a = self.arena.allocator();
        const q = try self.queries.addOne(self.gpa);
        q.* = .{ .branch = self.flip.? };
        const seen = self.seen orelse return q;
        q.taken = seen.taken;
        const k = seen.item orelse {
            q.outcome = .not_symbolic;
            return q;
        };
        q.item = k;
        const path = self.tk.path.items;
        // The other outcome, and what of the path before it shares a
        // variable with it.
        const target = try self.x.not1(try path[k].holds(&self.x));
        var vars_in: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer vars_in.deinit(self.gpa);
        try self.addVars(&vars_in, target);
        const item_vars = try self.gpa.alloc([]u32, k);
        defer {
            for (item_vars) |v| self.gpa.free(v);
            self.gpa.free(item_vars);
        }
        for (path[0..k], 0..) |it, i| {
            const c = try self.x.cone(self.gpa, &.{it.cond});
            defer self.gpa.free(c);
            item_vars[i] = try self.x.varsOf(self.gpa, c);
        }
        const used = try self.gpa.alloc(bool, k);
        defer self.gpa.free(used);
        @memset(used, false);
        var changed = true;
        while (changed) {
            changed = false;
            for (0..k) |i| if (!used[i]) {
                for (item_vars[i]) |v| if (vars_in.contains(v)) {
                    used[i] = true;
                    changed = true;
                    for (item_vars[i]) |w| try vars_in.put(self.gpa, w, {});
                    break;
                };
            };
        }
        var asserts: std.ArrayList(Id) = .empty;
        defer asserts.deinit(self.gpa);
        var used_list: std.ArrayList(usize) = .empty;
        for (0..k) |i| if (used[i]) {
            try asserts.append(self.gpa, try path[i].holds(&self.x));
            try used_list.append(a, i);
        };
        try asserts.append(self.gpa, target);
        q.used = used_list.items;
        const cone = try self.x.cone(self.gpa, asserts.items);
        defer self.gpa.free(cone);
        q.vars = try a.dupe(u32, try self.x.varsOf(a, cone));

        // The script, kept whoever answers.
        const nq = self.queries.items.len - 1;
        q.script = try std.fmt.allocPrint(a, "{s}/query-{d}.smt2", .{ dir, nq });
        {
            var buf: Io.Writer.Allocating = .init(self.gpa);
            defer buf.deinit();
            try sym.writeScript(&self.x, self.gpa, &buf.writer, asserts.items, q.vars);
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.script, .data = buf.written() });
        }
        const values = try a.alloc(u128, self.x.vars.items.len);
        for (self.x.vars.items, 0..) |v, i| values[i] = v.cur;
        q.outcome = try self.answer(io, q, choice, timeout_ms, asserts.items, values, err);
        if (q.outcome != .sat) return q;

        // Checked under ladybug's own evaluator: a solver that reads the
        // script otherwise than the evaluator does is caught here.
        if (!self.holdsUnder(asserts.items, values)) {
            q.outcome = .failed;
            q.message = "the answer does not satisfy the query under ladybug's evaluator";
            return q;
        }
        var ch: std.ArrayList(Changed) = .empty;
        for (q.vars) |vi| {
            const v = self.x.vars.items[vi];
            if (values[vi] != v.cur) try ch.append(a, .{ .name = try std.fmt.allocPrint(a, "{f}", .{v}), .from = v.cur, .to = values[vi] });
        }
        q.changed = ch.items;

        // The answer as input files.
        const new_input = try a.dupe(u8, self.input);
        const new_console = try a.dupe(u8, self.console);
        var mem_bytes: std.ArrayList(struct { addr: u64, b: u8 }) = .empty;
        for (q.vars) |vi| {
            const v = self.x.vars.items[vi];
            const b: u8 = @truncate(values[vi]);
            switch (v.source) {
                .fuzz => if (v.offset < new_input.len) {
                    new_input[@intCast(v.offset)] = b;
                },
                .console => if (v.offset < new_console.len) {
                    new_console[@intCast(v.offset)] = b;
                },
                .mem => try mem_bytes.append(a, .{ .addr = v.offset, .b = b }),
            }
        }
        if (self.has_fuzz) {
            q.input_file = try std.fmt.allocPrint(a, "{s}/input-{d}.bin", .{ dir, nq });
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.input_file, .data = new_input });
        }
        if (self.has_console) {
            q.console_file = try std.fmt.allocPrint(a, "{s}/console-{d}.bin", .{ dir, nq });
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.console_file, .data = new_console });
        }

        // The replay: from the same start, with the answer.
        const orig = try a.alloc(sym.Item, k + 1);
        @memcpy(orig, path[0 .. k + 1]);
        self.detach();
        const sp = &self.s.sys.space;
        if (self.has_fuzz) sp.input.setFuzz(new_input);
        if (self.has_console) sp.console_in.reset(new_console);
        try self.s.apply(&self.start.?, true);
        for (mem_bytes.items) |m| sp.writeBytes(m.addr, &.{m.b}) catch {};
        self.x.reset();
        self.tk.reset();
        self.unexplained = .{};
        try self.attach();
        const st = self.s.run(budget) catch |e| {
            q.message = try std.fmt.allocPrint(a, "the replay failed: {t}", .{e});
            q.replay = .{ .verdict = .missed, .taken = null };
            return q;
        };
        _ = st;
        self.detach();
        q.replay = self.compare(orig, q.branch);
        q.replay.?.retired = self.s.retired();
        return q;
    }

    fn addVars(self: *Concolic, set: *std.AutoHashMapUnmanaged(u32, void), e: Id) !void {
        const c = try self.x.cone(self.gpa, &.{e});
        defer self.gpa.free(c);
        const vs = try self.x.varsOf(self.gpa, c);
        defer self.gpa.free(vs);
        for (vs) |v| try set.put(self.gpa, v, {});
    }

    fn holdsUnder(self: *Concolic, asserts: []const Id, values: []u128) bool {
        const ids = self.x.cone(self.gpa, asserts) catch return false;
        defer self.gpa.free(ids);
        const vals = self.gpa.alloc(u128, ids.len) catch return false;
        defer self.gpa.free(vals);
        self.x.evalCone(ids, vals, values, struct {
            fn f(vs: []u128, i: u32) u128 {
                return vs[i];
            }
        }.f);
        for (asserts) |as| {
            const i = std.sort.binarySearch(Id, ids, as, struct {
                fn f(key: Id, y: Id) std.math.Order {
                    return std.math.order(key, y);
                }
            }.f) orelse return false;
            if (vals[i] & 1 == 0) return false;
        }
        return true;
    }

    /// The replay's branches against the original path's: every branch
    /// before the flipped one as it was, the flipped one the other way.
    fn compare(self: *Concolic, orig: []const sym.Item, b: Branch) Replay {
        const now = self.tk.path.items;
        const want = orig[orig.len - 1];
        const got_taken: ?bool = if (self.seen) |s| s.taken else null;
        var r: Replay = .{ .verdict = if (got_taken != null and got_taken.? != want.taken) .reached else .missed, .taken = got_taken };
        // The first branch that went otherwise than predicted.
        var oi: usize = 0;
        var ni: usize = 0;
        var index: usize = 0;
        while (oi < orig.len) : (oi += 1) {
            const o = orig[oi];
            if (o.kind != .branch) continue;
            while (ni < now.len and now[ni].kind != .branch) ni += 1;
            const last = oi == orig.len - 1;
            const expected = if (last) !o.taken else o.taken;
            if (ni >= now.len) {
                r.diverged = .{ .index = index, .pc = o.pc, .occ = o.occ, .expected = expected, .got = null };
                break;
            }
            const n = now[ni];
            if (n.pc != o.pc or n.occ != o.occ or n.taken != expected) {
                r.diverged = .{ .index = index, .pc = o.pc, .occ = o.occ, .expected = expected, .got = if (n.pc == o.pc and n.occ == o.occ) n.taken else null };
                break;
            }
            ni += 1;
            index += 1;
        }
        _ = b;
        return r;
    }

    fn answer(self: *Concolic, io: Io, q: *Query, choice: SolverChoice, timeout_ms: u64, asserts: []const Id, values: []u128, err: *Io.Writer) !Outcome {
        var bits: u32 = 0;
        for (q.vars) |vi| bits += self.x.vars.items[vi].w;
        const enumerate = struct {
            fn f(c: *Concolic, qq: *Query, as: []const Id, vs: []u128) !Outcome {
                qq.solver = "enumeration";
                const r = try sym.enumerate(&c.x, c.gpa, as, qq.vars, vs, enum_bits) orelse return .no_solver;
                return if (r) .sat else .unsat;
            }
        }.f;
        switch (choice) {
            .none => return enumerate(self, q, asserts, values),
            .cmd => |cmd| return self.external(io, q, cmd, timeout_ms, values, err),
            .auto => |env_cmd| {
                if (env_cmd) |cmd| return self.external(io, q, cmd, timeout_ms, values, err);
                for ([_][]const u8{ "z3 -smt2", "bitwuzla", "cvc5 --lang smt2" }) |cmd| {
                    const o = self.external(io, q, cmd, timeout_ms, values, null) catch |e| switch (e) {
                        error.NoSuchSolver => continue,
                        else => return e,
                    };
                    return o;
                }
                return enumerate(self, q, asserts, values);
            },
        }
    }

    /// Run `cmd` on the query's script, killed past `timeout_ms`.
    fn external(self: *Concolic, io: Io, q: *Query, cmd: []const u8, timeout_ms: u64, values: []u128, err: ?*Io.Writer) !Outcome {
        const a = self.arena.allocator();
        var argv: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeScalar(u8, cmd, ' ');
        while (it.next()) |w| try argv.append(a, w);
        if (argv.items.len == 0) return error.NoSuchSolver;
        try argv.append(a, q.script);
        q.solver = std.fs.path.basename(argv.items[0]);
        const res = runSolver(self.gpa, io, argv.items, timeout_ms) catch |e| switch (e) {
            error.FileNotFound => {
                if (err) |w| try w.print("ladybug: solver '{s}': not found\n", .{argv.items[0]});
                return error.NoSuchSolver;
            },
            error.Timeout => return .timeout,
            else => {
                if (err) |w| try w.print("ladybug: solver '{s}': {t}\n", .{ argv.items[0], e });
                q.message = "the solver could not be run";
                return .failed;
            },
        };
        defer self.gpa.free(res.stdout);
        defer self.gpa.free(res.stderr);
        const ans = sym.parseReply(res.stdout, values) orelse {
            q.message = try std.fmt.allocPrint(a, "the solver's reply is not one: {s}", .{res.stdout[0..@min(res.stdout.len, 200)]});
            return .failed;
        };
        return switch (ans) {
            .sat => .sat,
            .unsat => .unsat,
            .unknown => .unknown,
        };
    }

    // -- the report ------------------------------------------------------------

    /// At most this many of the first run's symbolic branches are listed.
    pub const max_listed = 4096;

    pub fn writeJson(self: *Concolic, w: *Io.Writer, syms: ?*const agent_json.Symbols, image: []const u8) !void {
        var jw: Stringify = .{ .writer = w, .options = .{ .whitespace = .indent_1 } };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("image");
        try jw.write(image);
        try jw.objectField("sources");
        try jw.beginArray();
        var buf: [96]u8 = undefined;
        for (self.specs.items) |sp| {
            var fw = Io.Writer.fixed(&buf);
            sp.format(&fw) catch {};
            try jw.write(fw.buffered());
        }
        try jw.endArray();

        // The first run's path: its symbolic branches, what was pinned,
        // and what the tracker could not follow.
        try jw.objectField("path");
        try jw.beginObject();
        var nb: usize = 0;
        var np: usize = 0;
        for (self.first_path.items) |it| {
            if (it.kind == .branch) nb += 1 else np += 1;
        }
        try jw.objectField("branches");
        try jw.write(nb);
        try jw.objectField("pins");
        try jw.write(np);
        try jw.objectField("variables");
        try jw.write(self.first_vars);
        try jw.objectField("nodes");
        try jw.write(self.first_nodes);
        const st = self.first_stats;
        try jw.objectField("stale");
        try jw.write(st.stale);
        try jw.objectField("lost");
        try jw.write(st.lost);
        try jw.objectField("helper_reads");
        try jw.write(st.helper_reads);
        try jw.objectField("device_writes");
        try jw.write(st.device_writes);
        try jw.objectField("inconsistent");
        try jw.write(st.inconsistent);
        const un = self.first_unexplained;
        try jw.objectField("unexplained_reads");
        try jw.write(un.reads);
        try jw.objectField("unexplained_bytes");
        try jw.write(un.bytes);
        try jw.objectField("unexplained_by");
        try jw.beginObject();
        for (std.enums.values(InputStream.Consumer)) |c| if (un.by.get(c) > 0) {
            try jw.objectField(@tagName(c));
            try jw.write(un.by.get(c));
        };
        try jw.endObject();
        try jw.objectField("listed");
        try jw.beginArray();
        var listed: usize = 0;
        for (self.first_path.items) |it| {
            if (listed == max_listed) break;
            listed += 1;
            try jw.beginObject();
            try jw.objectField("kind");
            try jw.write(@tagName(it.kind));
            try jw.objectField("pc");
            try agent_json.hex(&jw, it.pc);
            try jw.objectField("symbol");
            if (syms) |sy| try sy.write(&jw, it.pc) else try jw.write(null);
            if (it.kind == .branch) {
                try jw.objectField("occurrence");
                try jw.write(it.occ);
                try jw.objectField("taken");
                try jw.write(it.taken);
            } else {
                try jw.objectField("why");
                try jw.write(@tagName(it.why.?));
            }
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();

        try jw.objectField("queries");
        try jw.beginArray();
        for (self.queries.items) |*q| try self.writeQuery(&jw, q, syms);
        try jw.endArray();
        try jw.endObject();
        try w.writeByte('\n');
    }

    fn writeQuery(self: *Concolic, jw: *Stringify, q: *const Query, syms: ?*const agent_json.Symbols) !void {
        try jw.beginObject();
        try jw.objectField("kind");
        try jw.write("flip");
        try jw.objectField("pc");
        try agent_json.hex(jw, q.branch.pc);
        try jw.objectField("symbol");
        if (syms) |sy| try sy.write(jw, q.branch.pc) else try jw.write(null);
        try jw.objectField("occurrence");
        try jw.write(q.branch.occ);
        try jw.objectField("taken");
        try jw.write(q.taken);
        try jw.objectField("result");
        try jw.write(q.outcome.name());
        try jw.objectField("solver");
        try jw.write(if (q.solver.len > 0) q.solver else null);
        try jw.objectField("message");
        try jw.write(if (q.message.len > 0) q.message else null);
        try jw.objectField("query");
        try jw.write(if (q.script.len > 0) q.script else null);
        try jw.objectField("variables");
        try jw.write(q.vars.len);
        try jw.objectField("constraints");
        try jw.write(q.used.len + @as(usize, if (q.item != null) 1 else 0));
        try jw.objectField("input");
        try jw.write(if (q.input_file.len > 0) q.input_file else null);
        try jw.objectField("console");
        try jw.write(if (q.console_file.len > 0) q.console_file else null);
        try jw.objectField("changed");
        try jw.beginArray();
        for (q.changed) |c| {
            try jw.beginObject();
            try jw.objectField("source");
            try jw.write(c.name);
            try jw.objectField("from");
            try jw.write(@as(u64, @truncate(c.from)));
            try jw.objectField("to");
            try jw.write(@as(u64, @truncate(c.to)));
            try jw.endObject();
        }
        try jw.endArray();
        // The values the answer keeps because the path pinned them.
        try jw.objectField("pins");
        try jw.beginArray();
        for (q.used) |i| {
            if (i >= self.first_path.items.len) continue;
            const it = self.first_path.items[i];
            if (it.kind != .pin) continue;
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(jw, it.pc);
            try jw.objectField("symbol");
            if (syms) |sy| try sy.write(jw, it.pc) else try jw.write(null);
            try jw.objectField("why");
            try jw.write(@tagName(it.why.?));
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("replay");
        if (q.replay) |r| {
            try jw.beginObject();
            try jw.objectField("verdict");
            try jw.write(@tagName(r.verdict));
            try jw.objectField("taken");
            try jw.write(r.taken);
            try jw.objectField("retired");
            try jw.write(r.retired);
            try jw.objectField("diverged");
            if (r.diverged) |d| {
                try jw.beginObject();
                try jw.objectField("index");
                try jw.write(d.index);
                try jw.objectField("pc");
                try agent_json.hex(jw, d.pc);
                try jw.objectField("symbol");
                if (syms) |sy| try sy.write(jw, d.pc) else try jw.write(null);
                try jw.objectField("occurrence");
                try jw.write(d.occ);
                try jw.objectField("expected");
                try jw.write(d.expected);
                try jw.objectField("got");
                try jw.write(d.got);
                try jw.endObject();
            } else try jw.write(null);
            try jw.endObject();
        } else try jw.write(null);
        try jw.endObject();
    }
};

/// The longest `--sym-timeout`: a week, in milliseconds (far inside what
/// a nanosecond clock holds).
pub const max_timeout_ms: u64 = 7 * 24 * 3600 * 1000;

pub const SolverError = error{ Timeout, BadTimeout, StreamTooLong } || std.process.SpawnError || Io.File.MultiReader.UnendingError || std.process.Child.WaitError;

/// Run a solver (`argv`), its output collected, killed past `timeout_ms`
/// (1 .. `max_timeout_ms`) -- it and whatever it started: it runs in a
/// process group of its own, and the group is killed, so a wrapper's
/// child does not outlive it. The caller frees `stdout` and `stderr`.
pub fn runSolver(gpa: Allocator, io: Io, argv: []const []const u8, timeout_ms: u64) SolverError!std.process.RunResult {
    if (timeout_ms == 0 or timeout_ms > max_timeout_ms) return error.BadTimeout;
    const deadline: Io.Timeout = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(@intCast(timeout_ms)), .clock = .awake } }).toDeadline(io);
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        // Its own group, its id the child's.
        .pgid = 0,
    });
    const pgid = child.id.?;
    // Whatever is left of the group goes, however this ends.
    defer std.posix.kill(-pgid, .KILL) catch {};
    defer child.kill(io);

    var mr_buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(gpa, io, mr_buf.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer mr.deinit();
    while (mr.fill(64, deadline)) |_| {
        if (mr.reader(0).buffered().len > 1 << 20 or mr.reader(1).buffered().len > 1 << 20) return error.StreamTooLong;
    } else |e| switch (e) {
        error.EndOfStream => {},
        error.Timeout => {
            // Before `child.kill`'s wait: the group, grandchildren too.
            std.posix.kill(-pgid, .KILL) catch {};
            return error.Timeout;
        },
        else => |x| return x,
    }
    try mr.checkAnyError();
    std.posix.kill(-pgid, .KILL) catch {};
    const term = try child.wait(io);
    const out = try mr.toOwnedSlice(0);
    errdefer gpa.free(out);
    const err = try mr.toOwnedSlice(1);
    return .{ .term = term, .stdout = out, .stderr = err };
}

// -----------------------------------------------------------------------------

const testing = std.testing;

test "sources parse as the option spells them" {
    try testing.expectEqual(Spec.fuzz, try Spec.parse("fuzz"));
    try testing.expectEqual(Spec.console, try Spec.parse(" console"));
    const m = try Spec.parse("mem:0x20000000+16");
    try testing.expectEqual(@as(u64, 0x20000000), m.mem.addr);
    try testing.expectEqual(@as(u64, 16), m.mem.len);
    try testing.expectError(error.BadSource, Spec.parse("mem:0x20000000"));
    try testing.expectError(error.BadSource, Spec.parse("mem:0x20000000+0"));
    try testing.expectError(error.BadSource, Spec.parse("devices"));
}

test "a branch is ADDR or ADDR#N" {
    const num = struct {
        fn f(_: void, t: []const u8) ?u64 {
            return std.fmt.parseInt(u64, t, 0) catch null;
        }
    }.f;
    const b = Branch.parse("0x800#3", {}, num).?;
    try testing.expectEqual(@as(u64, 0x800), b.pc);
    try testing.expectEqual(@as(u32, 3), b.occ);
    try testing.expectEqual(@as(u32, 1), Branch.parse("0x800", {}, num).?.occ);
    try testing.expect(Branch.parse("0x800#0", {}, num) == null);
    try testing.expect(Branch.parse("main", {}, num) == null);
}

test "a load is credited with its own takes only, through a model's transform" {
    var x = try sym.Exprs.init(testing.allocator);
    defer x.deinit();
    const data = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0xa5, 0x0f, 0x80, 0x01 };
    const T = InputStream.Take;
    const offsets = struct {
        fn f(xx: *sym.Exprs, e: Id) ![]u64 {
            const c = try xx.cone(testing.allocator, &.{e});
            defer testing.allocator.free(c);
            const vs = try xx.varsOf(testing.allocator, c);
            defer testing.allocator.free(vs);
            const out = try testing.allocator.alloc(u64, vs.len);
            for (vs, out) |v, *o| o.* = xx.vars.items[v].offset;
            std.mem.sort(u64, out, {}, std.sort.asc(u64));
            return out;
        }
    }.f;
    // The fuzz policy: the bytes, little-endian.
    const e1 = Concolic.credit(&x, &data, &.{T{ .pos = 4, .len = 2, .by = .access }}, 2, 0x0fa5).?;
    const v1 = try offsets(&x, e1);
    defer testing.allocator.free(v1);
    try testing.expectEqualSlices(u64, &.{ 4, 5 }, v1);
    // Not its value: refused.
    try testing.expect(Concolic.credit(&x, &data, &.{T{ .pos = 4, .len = 2, .by = .access }}, 2, 0x1234) == null);
    // A bit-band window's, a device's, the interrupt trigger's, an
    // injection's: never a load's value.
    for ([_]InputStream.Consumer{ .bitband, .device, .irq, .inject }) |by|
        try testing.expect(Concolic.credit(&x, &data, &.{T{ .pos = 0, .len = 1, .by = by }}, 1, 0x11) == null);
    // Two takes, one a window's: refused.
    try testing.expect(Concolic.credit(&x, &data, &.{ T{ .pos = 0, .len = 1, .by = .bitband }, T{ .pos = 1, .len = 1, .by = .access } }, 1, 0x22) == null);
    // A page-crossing access, a byte a part.
    const e2 = Concolic.credit(&x, &data, &.{ T{ .pos = 0, .len = 1, .by = .access }, T{ .pos = 1, .len = 1, .by = .access } }, 2, 0x2211).?;
    try testing.expectEqual(@as(u128, 0x2211), x.cur(e2));
    // bitextract: 4 bits of 0xa5 shifted by 3 = 0x28.
    const e3 = Concolic.credit(&x, &data, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .bitextract = .{ .bits = 4, .shift = 3 } } }}, 4, 0x28).?;
    try testing.expectEqual(@as(u8, 32), x.width(e3));
    // masked 0x8101: 0xa5's low three bits (1, 0, 1) onto bits 0, 8, 15.
    const e4 = Concolic.credit(&x, &data, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .masked = 0x8101 } }}, 2, 0x8001).?;
    try testing.expectEqual(@as(u128, 0x8001), x.cur(e4));
    // ... and under another input: 0x02 puts its bit 1 at bit 8.
    const ids = try x.cone(testing.allocator, &.{e4});
    defer testing.allocator.free(ids);
    const vals = try testing.allocator.alloc(u128, ids.len);
    defer testing.allocator.free(vals);
    var assign = [_]u128{0} ** 16;
    for (x.vars.items, 0..) |v, i| assign[i] = if (v.offset == 4) 0x02 else v.cur;
    x.evalCone(ids, vals, &assign, struct {
        fn f(a: *[16]u128, i: u32) u128 {
            return a[i];
        }
    }.f);
    try testing.expectEqual(@as(u128, 0x100), vals[sym.Exprs.indexIn(ids, e4)]);
    // A set model's index: concrete.
    try testing.expect(Concolic.credit(&x, &data, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .set }}, 4, 7) == null);
}

test "the solver's timeout is range-checked, and a timed-out wrapper's children die with it" {
    const io = testing.io;
    try testing.expectError(error.BadTimeout, runSolver(testing.allocator, io, &.{"true"}, 0));
    try testing.expectError(error.BadTimeout, runSolver(testing.allocator, io, &.{"true"}, max_timeout_ms + 1));
    try testing.expectError(error.BadTimeout, runSolver(testing.allocator, io, &.{"true"}, std.math.maxInt(u64)));

    // A wrapper that starts the real work and waits for it: the work
    // (its pid in a file) must not outlive the timeout.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const pidfile = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pid", .{tmp.sub_path});
    defer testing.allocator.free(pidfile);
    const script = try std.fmt.allocPrint(testing.allocator, "sleep 60 & echo $! > {s}; wait", .{pidfile});
    defer testing.allocator.free(script);
    // On a loaded host the wrapper may not reach its `echo` before a short
    // timeout: then try once more with a long one (the pid is what is
    // tested, not how soon the shell starts).
    const text = for ([_]u64{ 2000, 20000 }) |ms| {
        // Each step fails with its own error: the gate's error trace is
        // cut short before the test's own frame.
        if (runSolver(testing.allocator, io, &.{ "sh", "-c", script }, ms)) |res| {
            testing.allocator.free(res.stdout);
            testing.allocator.free(res.stderr);
            return error.WrapperNotTimedOut;
        } else |e| if (e != error.Timeout) return e;
        const t = tmp.dir.readFileAlloc(io, "pid", testing.allocator, .limited(64)) catch continue;
        if (std.mem.trim(u8, t, " \n").len != 0) break t;
        testing.allocator.free(t);
    } else return error.WrapperNeverStarted;
    defer testing.allocator.free(text);
    const pid = std.fmt.parseInt(std.posix.pid_t, std.mem.trim(u8, text, " \n"), 10) catch return error.WrapperPidUnreadable;
    // Gone, or a zombie waiting for its new parent to reap it (up to 30 s
    // on a loaded host; the loop ends as soon as it is).
    var dead = false;
    for (0..3000) |_| {
        var buf: [64]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "/proc/{d}/stat", .{pid});
        const st = Io.Dir.cwd().readFileAlloc(io, path, testing.allocator, .limited(4096)) catch {
            dead = true;
            break;
        };
        defer testing.allocator.free(st);
        const close = std.mem.lastIndexOfScalar(u8, st, ')') orelse break;
        if (st.len > close + 2 and (st[close + 2] == 'Z' or st[close + 2] == 'X')) {
            dead = true;
            break;
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if (!dead) return error.WrapperChildSurvived;

    // An answer in time.
    const r = runSolver(testing.allocator, io, &.{ "sh", "-c", "echo sat" }, 60000) catch |e| {
        std.debug.print("the in-time answer: {t}\n", .{e});
        return error.AnswerNotInTime;
    };
    defer testing.allocator.free(r.stdout);
    defer testing.allocator.free(r.stderr);
    try testing.expectEqualStrings("sat\n", r.stdout);
}

/// A Cortex-M3 session over `code` at 0x100 (Thumb; reset there, the
/// stack in RAM at 0x20000000), "unmapped": "fuzz", the fuzz input `input`.
fn testSession(tmp: *std.testing.TmpDir, code: []const u8, input: []const u8) !*Session {
    const gpa = testing.allocator;
    var flash: [0x200]u8 = @splat(0);
    @memcpy(flash[0x100..][0..code.len], code);
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "fw.bin", .data = &flash });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    var d = session_mod.Diagnostic{};
    const s = Session.create(gpa, testing.io, .{
        .machine_path = "solve.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"armv7m\", \"cpu\": \"cortex-m3\", \"memory\": [{\"name\": \"flash\", \"kind\": \"rom\", \"base\": \"0x0\", \"size\": \"0x10000\"}, {\"name\": \"ram\", \"kind\": \"ram\", \"base\": \"0x20000000\", \"size\": \"0x10000\"}], \"flash\": \"flash\", \"vector_table\": \"0x0\", \"unmapped\": \"fuzz\"}",
        .image_path = img_path,
    }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    s.sys.space.input.setFuzz(input);
    try testing.expect(s.boot() == null);
    return s;
}

fn thumb(comptime hw: []const u16) [hw.len * 2]u8 {
    var out: [hw.len * 2]u8 = undefined;
    for (hw, 0..) |h, i| std.mem.writeInt(u16, out[2 * i ..][0..2], h, .little);
    return out;
}

test "a bit-band store's read of its unmapped target is not the next load's input" {
    // 0x100 ldr r5, =0x42000000   ; bit 0 of 0x40000000, through the window
    // 0x102 movs r4, #1
    // 0x104 str r4, [r5]          ; its read-modify-write takes fuzz[0..4]
    // 0x106 ldr r3, =0x40000004
    // 0x108 ldrb r0, [r3]         ; takes fuzz[4]
    // 0x10a cmp r0, #0x41
    // 0x10c beq 0x112
    // 0x10e b .
    // 0x110 nop
    // 0x112 b .
    // 0x114 .word 0x42000000, 0x40000004
    const code = thumb(&.{ 0x4D04, 0x2401, 0x602C, 0x4B04, 0x7818, 0x2841, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0x0000, 0x4200, 0x0004, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{0} ** 8;
    const s = try testSession(&tmp, &code, &input);
    defer s.destroy();
    var c = try Concolic.init(testing.allocator, s);
    defer c.deinit();
    try c.addSource(.fuzz);
    c.flip = .{ .pc = 0x10c };
    c.input = &input;
    try c.prepare();
    try c.attach();
    _ = try s.run(20);
    try c.ranFirst();
    // The window's four bytes, said unattributed.
    try testing.expectEqual(@as(u64, 1), c.first_unexplained.reads);
    try testing.expectEqual(@as(u64, 4), c.first_unexplained.by.get(.bitband));
    const dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer testing.allocator.free(dir);
    var ebuf: [256]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const q = try c.solveFlip(testing.io, dir, .none, 1000, 20, &ew);
    try testing.expectEqual(Outcome.sat, q.outcome);
    // Over the load's own byte, fuzz[4], and it replays.
    try testing.expectEqual(@as(usize, 1), q.vars.len);
    try testing.expectEqual(@as(u64, 4), c.x.vars.items[q.vars[0]].offset);
    try testing.expectEqual(Verdict.reached, q.replay.?.verdict);
}

test "a write the IR did not make drops a memory shadow, an equal value included" {
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldrb r0, [r3]         ; fuzz[0]
    // 0x104 ldr r2, =0x20000100
    // 0x106 strb r0, [r2]         ; its shadow at 0x20000100
    // 0x108 b 0x10a               ; (a block ends: the host writes here)
    // 0x10a ldrb r1, [r2]
    // 0x10c cmp r1, #0x41
    // 0x10e beq 0x114
    // 0x110 b .
    // 0x112 nop
    // 0x114 b .
    // 0x118 .word 0x40000000, 0x20000100
    const code = thumb(&.{ 0x4B05, 0x7818, 0x4A05, 0x7010, 0xE7FF, 0x7811, 0x2941, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0xBF00, 0x0000, 0x4000, 0x0100, 0x2000 });
    for ([_]bool{ false, true }) |host_write| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const input = [_]u8{0x10} ** 4;
        const s = try testSession(&tmp, &code, &input);
        defer s.destroy();
        var c = try Concolic.init(testing.allocator, s);
        defer c.deinit();
        try c.addSource(.fuzz);
        c.input = &input;
        try c.prepare();
        try c.attach();
        _ = try s.run(5);
        // A device's DMA of the very value the guest stored.
        if (host_write) try s.sys.space.writeBytesHooked(0x2000_0100, &.{0x10});
        _ = try s.run(10);
        try c.ranFirst();
        var branches: usize = 0;
        for (c.first_path.items) |it| {
            if (it.kind == .branch) branches += 1;
        }
        try testing.expectEqual(@as(usize, if (host_write) 0 else 1), branches);
    }
}
