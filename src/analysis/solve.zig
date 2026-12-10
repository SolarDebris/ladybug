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
    fuzz_seen: usize = 0,
    console_seen: usize = 0,
    pending: std.ArrayList(struct { byte: u8, v: Id }) = .empty,
    /// Reads a source consumed whose value is not the bytes it took
    /// (a model's transform): concrete.
    unexplained: u64 = 0,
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
    first_unexplained: u64 = 0,
    first_nodes: usize = 0,
    first_vars: usize = 0,
    arena: std.heap.ArenaAllocator,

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
        self.tk = sym.Tracker.init(self.gpa, &self.x, self.temp_ids, self.state_ids, .{ .ctx = self, .source = source, .isRam = isRam });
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
        self.fuzz_seen = sp.input.pos;
        self.console_seen = sp.console_in.pos;
        self.pending.clearRetainingCapacity();
        self.seen = null;
        for (self.specs.items) |spec| switch (spec) {
            .mem => |m| {
                const bytes = try self.gpa.alloc(u8, m.len);
                defer self.gpa.free(bytes);
                sp.readBytes(m.addr, bytes) catch return error.MemSourceUnreadable;
                try self.tk.symbolicMemory(m.addr, bytes);
            },
            else => {},
        };
        self.s.setSym(&self.tk);
        self.attached = true;
    }

    pub fn detach(self: *Concolic) void {
        if (!self.attached) return;
        self.s.setSym(null);
        self.attached = false;
    }

    /// The first run is over: keep its path for the report.
    pub fn ranFirst(self: *Concolic) !void {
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

    fn isRam(ctx: *anyopaque, addr: u64) bool {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        // An address no region claims may be a virtual one (MIPS's
        // KSEG0, an MMU's): memory. A shadow that does not hold is
        // dropped at the next read anyway (`sym.Tracker`).
        const r = self.s.sys.space.resolve(addr) orelse return true;
        return r[0].kind != .mmio;
    }

    /// A read that consumed input: its expression, the bytes it took
    /// little-endian (`InputStream.take`), if that is what it read.
    fn source(ctx: *anyopaque, x: *sym.Exprs, addr: u64, n: u8, raw: u64) Id {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        const sp = &self.s.sys.space;
        const want = raw & @as(u64, @truncate(sym.mask(n * 8)));
        // The fuzz input.
        const fpos = sp.input.pos;
        if (fpos < self.fuzz_seen) self.fuzz_seen = fpos;
        if (fpos > self.fuzz_seen) {
            const from = self.fuzz_seen;
            self.fuzz_seen = fpos;
            if (self.has_fuzz) {
                if (fpos - from <= 16) {
                    var e: Id = 0;
                    var i = fpos;
                    while (i > from) {
                        i -= 1;
                        const v = x.variable(.fuzz, i, 8, sp.input.data[i]) catch return 0;
                        e = if (e == 0) v else x.concat(e, v) catch return 0;
                    }
                    const f = x.fit(e, n * 8) catch return 0;
                    if (x.cur(f) == want) return f;
                }
                self.unexplained += 1;
            }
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
            if (self.pending.items.len > 0 and !isRam(self, addr) and want == self.pending.items[0].byte) {
                const v = self.pending.orderedRemove(0).v;
                return x.zext(v, n * 8) catch 0;
            }
        }
        return 0;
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
        self.unexplained = 0;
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
        const res = std.process.run(self.gpa, io, .{
            .argv = argv.items,
            .stdout_limit = .limited(1 << 20),
            .stderr_limit = .limited(1 << 20),
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(@intCast(timeout_ms)), .clock = .awake } },
        }) catch |e| switch (e) {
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
        try jw.objectField("unexplained_reads");
        try jw.write(self.first_unexplained);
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
