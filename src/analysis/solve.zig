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
const mmio_model = @import("../emu/modelling/mmio_model.zig");
const streams = @import("../fuzz/streams.zig");

pub const schema = "ladybug.solve/1";
const Id = sym.Id;

/// The enumeration answers a query over at most this many variable bits.
pub const enum_bits: u8 = 16;

pub const Spec = union(enum) {
    fuzz,
    console,
    mem: struct { addr: u64, len: u64 },
    /// A typed fuzz input's named stream (PLAN.md M33 FT-5), as far as
    /// its device says which byte it hands the guest (`dev:fuzz_took`);
    /// `*`: every one.
    stream: []const u8,

    pub const ParseError = error{BadSource};

    /// `fuzz`, `fuzz:STREAM`, `console`, `mem:ADDR+LEN`.
    pub fn parse(text: []const u8) ParseError!Spec {
        const t = std.mem.trim(u8, text, " ");
        if (std.mem.eql(u8, t, "fuzz")) return .fuzz;
        if (std.mem.startsWith(u8, t, "fuzz:")) {
            if (t.len == 5 or t.len > 5 + 255) return error.BadSource;
            return .{ .stream = t[5..] };
        }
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
            .stream => |n| try w.print("fuzz:{s}", .{n}),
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
    /// A search's query word for word as one asked before (internal: not
    /// asked, not kept).
    duplicate,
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
pub const Set = struct { source: sym.Source, offset: u64, b: u8 };
pub const Pin = struct { pc: u64, why: sym.Why };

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
    /// The pins among the constraints (the values an answer keeps).
    pins: []Pin = &.{},
    /// What the answer sets: every variable of the query, changed or not.
    sets: []Set = &.{},
    /// A target search's: the generation of the input the answer makes
    /// (the seed's is 0).
    generation: u32 = 0,
    /// A target search's: the query whose answer's run this one flipped a
    /// branch of (null: the seed's run). `changed` is against that input.
    parent: ?usize = null,
    /// The `mem` sources' bytes the answer sets, whole input (the bytes
    /// of the start with these put in).
    mem: []const Concolic.MemByte = &.{},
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
    /// A named stream is a source (`fuzz:STREAM`): the bytes its device
    /// said it handed over (`Take.stream`), each waiting for the device
    /// read that returns it.
    has_streams: bool = false,
    stream_pending: std.ArrayList(Waiting) = .empty,
    /// Stream bytes a device handed over that no device read returned
    /// (dropped from the queue: concrete).
    stream_dropped: u64 = 0,
    /// The fuzzer's way to run an input from where the campaign starts
    /// (`fuzz --solve-stalled`, PLAN.md M33 FT-13 S5): in place of the
    /// session's capture, apply and run. The tracker is attached around
    /// it.
    runner: ?Runner = null,
    /// A hand-off's queries and answers (`expandBegin` to `expandEnd`).
    qarena: std.heap.ArenaAllocator,
    expand_prefix: []const sym.Item = &.{},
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
    /// Each `mem` source's bytes where the run starts, in `specs`' order.
    mem_seed: std.ArrayList([]const u8) = .empty,
    queries: std.ArrayList(Query) = .empty,
    /// The first run's path and what the tracker counted in it.
    first_path: std.ArrayList(Seen) = .empty,
    first_stats: sym.Tracker.Stats = .{},
    first_unexplained: Unexplained = .{},
    first_nodes: usize = 0,
    first_vars: usize = 0,
    /// `--sym-target`: the instruction the search looks for, whether this
    /// run reached it, and the branch outcomes (`pc << 1 | taken`) every
    /// run so far has taken -- the search's coverage.
    target: ?u64 = null,
    hit: bool = false,
    /// `--sym-target A,B,...,T`: the addresses to pass, in this order, on
    /// the way to the target T (empty: the target alone), and how many
    /// of them this run has passed.
    seq: []const u64 = &.{},
    progress: usize = 0,
    cov: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// Outcomes this run added to `cov` (its score).
    new_cov: u64 = 0,
    /// A branch's occurrences past this are not offered for flipping
    /// (KLEE's loop bound).
    loop_bound: u32 = default_loop_bound,
    /// The most queries a command asks.
    max_queries: u32 = default_max_queries,
    result: ?SearchResult = null,
    /// The solver the queries go to, once chosen; an incremental one's
    /// process, kept across the queries.
    solver: ?Resolved = null,
    inc: ?*Incremental = null,
    io: ?Io = null,
    /// A search's queries by their script's hash: one asked before is not
    /// asked again.
    dedupe: bool = false,
    asked: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// The variables of each path item's condition, as far as a query of
    /// this run has needed them.
    ivars: std.ArrayList([]u32) = .empty,
    /// `--sym-mmio` (S4): the run's peripheral reads the fuzz input fed
    /// whole (an unmapped read, a `fuzz` model), the models made of them,
    /// and the rounds run.
    mmio: bool = false,
    mmio_reads: std.ArrayList(MmioRead) = .empty,
    mmio_models: std.ArrayList(MmioModel) = .empty,
    mmio_rounds: u32 = 0,
    arena: std.heap.ArenaAllocator,
    /// The model registry's inference switches as `prepare` found them
    /// (`--sym-mmio` turns them off for the query).
    registry_was: ?struct { infer: bool, infer_values: bool } = null,
    /// Queries of the hand-offs before this one (their files' numbers).
    query_base: usize = 0,

    pub const Unexplained = struct {
        /// Takes, and their bytes.
        reads: u64 = 0,
        bytes: u64 = 0,
        /// Bytes by who took them.
        by: std.EnumArray(InputStream.Consumer, u64) = .initFill(0),
    };

    pub const Runner = struct {
        ctx: *anyopaque,
        /// Restore the start, feed `input`, run to the stop.
        run: *const fn (ctx: *anyopaque, input: []const u8) anyerror!void,
    };

    const Waiting = struct { byte: u8, v: Id };

    pub fn init(gpa: Allocator, s: *Session) Allocator.Error!Concolic {
        return .{ .gpa = gpa, .s = s, .x = try sym.Exprs.init(gpa), .arena = .init(gpa), .qarena = .init(gpa) };
    }

    /// Where a query's own data is kept: a hand-off's go with it.
    fn qa(self: *Concolic) Allocator {
        return if (self.runner != null) self.qarena.allocator() else self.arena.allocator();
    }

    pub fn deinit(self: *Concolic) void {
        self.detach();
        if (self.registry_was) |w| if (self.s.sys.space.models) |m| {
            m.infer = w.infer;
            m.infer_values = w.infer_values;
        };
        if (self.inc) |p| p.stop(self.io.?);
        self.cov.deinit(self.gpa);
        self.asked.deinit(self.gpa);
        self.clearIVars();
        self.ivars.deinit(self.gpa);
        if (self.state_ids.len > 0) {
            self.tk.deinit();
            self.gpa.free(self.state_ids);
            self.gpa.free(self.temp_ids);
        }
        self.x.deinit();
        self.specs.deinit(self.gpa);
        self.mem_seed.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        self.stream_pending.deinit(self.gpa);
        self.takes.deinit(self.gpa);
        self.mmio_reads.deinit(self.gpa);
        self.mmio_models.deinit(self.gpa);
        self.queries.deinit(self.gpa);
        self.first_path.deinit(self.gpa);
        if (self.start) |*st| st.deinit();
        self.qarena.deinit();
        self.arena.deinit();
    }

    pub fn addSource(self: *Concolic, spec: Spec) Allocator.Error!void {
        try self.specs.append(self.gpa, switch (spec) {
            // The name is kept: the caller's may be an option's text.
            .stream => |n| .{ .stream = try self.arena.allocator().dupe(u8, n) },
            else => spec,
        });
    }

    /// Ready the tracker and keep where the run starts (for the replays).
    /// The `fuzz` source needs a machine whose unmapped reads take the fuzz
    /// input (`"unmapped": "fuzz"`): on any other no load would take it,
    /// and every search would end with nothing to flip.
    pub fn prepare(self: *Concolic) !void {
        if (self.specs.items.len == 0) try self.specs.append(self.gpa, .fuzz);
        if (self.mmio) {
            for (self.specs.items) |spec| {
                if (spec == .fuzz) break;
            } else try self.specs.append(self.gpa, .fuzz);
        }
        const sp = &self.s.sys.space;
        // `--sym-mmio` makes the value models; the registry's in-block
        // inference keeps its read-modify-writes (`passthrough`).
        if (self.mmio) if (sp.models) |m| {
            // Given back by `deinit`: the machine's later runs infer
            // as they did before the query.
            if (self.registry_was == null) self.registry_was = .{ .infer = m.infer, .infer_values = m.infer_values };
            m.infer_values = false;
        };
        for (self.specs.items) |spec| switch (spec) {
            .fuzz => {
                if (sp.policy != .fuzz) return error.FuzzWithoutFuzzPolicy;
                self.has_fuzz = true;
            },
            .console => self.has_console = true,
            .stream => self.has_streams = true,
            .mem => |m| {
                // The source's bytes where the run starts: an answer's
                // input is these with the answer's bytes put in.
                const bytes = try self.arena.allocator().alloc(u8, m.len);
                sp.readBytes(m.addr, bytes) catch return error.MemSourceUnreadable;
                try self.mem_seed.append(self.gpa, bytes);
            },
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
        // A fuzzer's runs start from its own snapshot (`runner`).
        if (self.runner == null) self.start = try self.s.capture();
    }

    /// Attach the tracker: from here on the session's runs carry
    /// expressions.
    pub fn attach(self: *Concolic) !void {
        const sp = &self.s.sys.space;
        self.console_seen = sp.console_in.pos;
        self.pending.clearRetainingCapacity();
        self.stream_pending.clearRetainingCapacity();
        self.takes.clearRetainingCapacity();
        self.mmio_reads.clearRetainingCapacity();
        self.settled = 0;
        self.seen = null;
        self.hit = false;
        self.new_cov = 0;
        self.progress = 0;
        if (self.target) |t| {
            const seq = self.sequence();
            self.tk.watch_pc = seq[0];
            self.tk.on_watch = .{ .ctx = self, .func = onWatch };
            // A target that starts a block is stopped before by the
            // engine (the tracker sees the ones inside a block); the
            // sequence's earlier addresses are only passed.
            if (seq.len == 1) {
                self.s.setStopAt(t);
                // Already on the target, the run about to go straight into
                // the block there (the last stopped on it: `lb_run_to`, the
                // MCP's `run until_pc`): neither the engine's stop-at
                // check nor the tracker (which cannot stop before a run's
                // first instruction) would stop it, and the block would
                // run on. Reached at 0 instructions: the run stops before
                // anything (`detach` sees the pc on the target). After the
                // between-blocks work at a fresh start, `stop_at` does it.
                if (self.s.resumesInBlock() and self.s.programCounter() == t) self.s.requestStop();
            }
        } else {
            // `--sym-mmio`'s rounds run without the target.
            self.tk.watch_pc = sym.Tracker.no_watch;
            self.tk.on_watch = null;
        }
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
        if (self.target != null) {
            self.s.setStopAt(null);
            if (!self.hit and self.progress + 1 == self.sequence().len and self.s.programCounter() == self.target.?) {
                self.hit = true;
                self.progress += 1;
            }
        }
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
        if (t.stream.len > 0) return self.streamTook(t);
        self.takes.append(self.gpa, t) catch self.unattributed(t);
    }

    /// Is the named stream `name` a source of this run?
    fn wantsStream(self: *const Concolic, name: []const u8) bool {
        for (self.specs.items) |spec| switch (spec) {
            .stream => |n| if (std.mem.eql(u8, n, "*") or std.mem.eql(u8, n, name)) return true,
            else => {},
        };
        return false;
    }

    /// A device handed the guest bytes of a named stream: each becomes a
    /// variable -- numbered, as every variable of a typed input, by its
    /// offset in the container -- and waits for the device read that
    /// returns it (`source`).
    fn streamTook(self: *Concolic, t: InputStream.Take) void {
        if (!self.has_streams or !self.wantsStream(t.stream)) return;
        const in = &self.s.sys.space.input;
        const rec = in.named(t.stream) orelse return;
        const base = @intFromPtr(rec.data.ptr) - @intFromPtr(in.typed.ptr);
        for (0..t.len) |i| {
            const at = t.pos + i;
            if (at >= rec.data.len) return;
            const v = self.x.variable(.fuzz, base + at, 8, rec.data[at]) catch return;
            self.stream_pending.append(self.gpa, .{ .byte = rec.data[at], .v = v }) catch return;
        }
    }

    /// Where the fuzz stream's bytes (`InputStream.data`) lie in the
    /// input as it was given: 0 for a plain input, the default record's
    /// data in a typed one. A fuzz variable's offset is its byte's in the
    /// whole input, so an answer is written where its byte is.
    fn fuzzBase(self: *const Concolic) usize {
        const in = &self.s.sys.space.input;
        if (in.typed.len == 0 or in.data.len == 0) return 0;
        return @intFromPtr(in.data.ptr) - @intFromPtr(in.typed.ptr);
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

    /// A run's score in the search: how far along the sequence it got,
    /// then the branch outcomes it added to the coverage.
    fn score(self: *const Concolic) u64 {
        return @as(u64, @intCast(self.progress)) << 40 | @min(self.new_cov, (1 << 40) - 1);
    }

    /// The addresses the target is reached through, in order (its last
    /// the target).
    pub fn sequence(self: *const Concolic) []const u64 {
        return if (self.seq.len > 0) self.seq else (&self.target.?)[0..1];
    }

    /// The next address of the sequence starts: the next is watched, or,
    /// the last, the search is over (the run stops on it).
    fn onWatch(ctx: *anyopaque, pc: u64) bool {
        _ = pc;
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        if (self.hit) return false;
        const seq = self.sequence();
        self.progress += 1;
        if (self.progress < seq.len) {
            self.tk.watch_pc = seq[self.progress];
            if (self.progress + 1 == seq.len) self.s.setStopAt(seq[self.progress]);
            return false;
        }
        self.hit = true;
        self.s.requestStop();
        return true;
    }

    fn onBranch(ctx: *anyopaque, pc: u64, occ: u32, taken: bool, item: ?usize) void {
        const self: *Concolic = @ptrCast(@alignCast(ctx));
        if (self.target != null) {
            const g = self.cov.getOrPut(self.gpa, pc << 1 | @intFromBool(taken)) catch return;
            if (!g.found_existing) self.new_cov += 1;
        }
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
            const base = self.fuzzBase();
            if (credit(x, sp.input.data, base, own, n, want)) |e| {
                // A read the input fed whole: `--sym-mmio`'s to model,
                // by its site as the registry keys it (the physical
                // address: MIPS's KSEG1 is not where the access landed).
                // A `set` model's read too (`set`): whether a wait on it
                // can still be left.
                const is_set = own.len == 1 and own[0].by == .model and own[0].xform == .set;
                if (self.mmio and own.len == 1 and (own[0].by == .access or (own[0].by == .model and own[0].xform == .bytes) or is_set)) {
                    const pa = if (sp.identityMapped()) addr else sp.last_phys orelse addr;
                    self.mmio_reads.append(self.gpa, .{ .pc = self.tk.pc, .addr = pa, .n = n, .e = e, .pos = base + own[0].pos, .at = self.tk.insns, .path = self.tk.path.items.len, .set = is_set }) catch {};
                }
                return e;
            }
            for (own) |t| self.unattributed(t);
            return 0;
        }
        // A named stream's byte its device handed over: the device read
        // that returns it. One the guest never read (a controller that
        // fetched ahead and was stopped) is passed over, a few at most.
        if (self.stream_pending.items.len > 0 and ramKey(self, addr) == null) {
            const q = &self.stream_pending;
            for (q.items[0..@min(q.items.len, 8)], 0..) |p, i| {
                if (p.byte != want) continue;
                self.stream_dropped += i;
                q.replaceRangeAssumeCapacity(0, i + 1, &.{});
                return x.zext(p.v, n * 8) catch 0;
            }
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
    fn credit(x: *sym.Exprs, data: []const u8, base: usize, own: []const InputStream.Take, n: u8, want: u64) ?Id {
        const e: Id = if (own.len == 1) one: {
            const t = own[0];
            const xf: InputStream.Transform = switch (t.by) {
                .access => .bytes,
                .model => t.xform,
                else => return null,
            };
            if (t.len > 8) return null;
            const b = bytesVar(x, data, base, t.pos, t.len) catch return null;
            break :one switch (xf) {
                .bytes => b,
                .bitextract => |be| bitextractExpr(x, b, be.bits, be.shift) catch return null,
                .masked => |m| pdepExpr(x, b, m) catch return null,
                .set => |vals| setExpr(x, b, vals) catch return null,
                .none => return null,
            };
        } else many: {
            // A page-crossing access, a byte a part, in order.
            if (own.len != n) return null;
            for (own) |t| if (t.by != .access or t.len != 1) return null;
            var e: Id = 0;
            var i = own.len;
            while (i > 0) {
                i -= 1;
                const v = bytesVar(x, data, base, own[i].pos, 1) catch return null;
                e = if (e == 0) v else x.concat(e, v) catch return null;
            }
            break :many e;
        };
        const f = x.fit(e, n * 8) catch return null;
        return if (x.cur(f) == want) f else null;
    }

    /// The bytes `data[pos..pos+len]` as variables, little-endian, each
    /// numbered from `base` (`fuzzBase`).
    fn bytesVar(x: *sym.Exprs, data: []const u8, base: usize, pos: usize, len: usize) sym.Error!Id {
        var e: Id = 0;
        var i = pos + len;
        while (i > pos) {
            i -= 1;
            const v = try x.variable(.fuzz, base + i, 8, data[i]);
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

    /// `mmio_model`'s `set`: the value `b` modulo their count picks.
    fn setExpr(x: *sym.Exprs, b: Id, vals: []const u64) !Id {
        if (vals.len == 0 or vals.len > 255 or x.width(b) != 8) return error.NotExpressible;
        const idx = try x.bin(.urem, b, try x.konst(8, vals.len));
        var e = try x.konst(64, vals[vals.len - 1]);
        var i = vals.len - 1;
        while (i > 0) {
            i -= 1;
            e = try x.ite(try x.cmp(.eq, idx, try x.konst(8, i)), try x.konst(64, vals[i]), e);
        }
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

    // -- --sym-mmio: models of the peripheral reads (S4) ------------------------

    /// A read the fuzz input fed whole: its site, its expression (`n`
    /// bytes, the input's `pos`..), when (`Tracker.insns`) and where on
    /// the path (the items before it) it was made.
    pub const MmioRead = struct { pc: u64, addr: u64, n: u8, e: Id, pos: usize, at: u64, path: usize, set: bool = false };

    /// A model `--sym-mmio` gave a site, and why.
    pub const MmioModel = struct {
        round: u32,
        pc: u64,
        addr: u64,
        /// The site's reads, and the conditions of their windows that test
        /// them.
        reads: u32,
        conditions: u32,
        /// The bits of the value the conditions demand.
        mask: u64,
        model: mmio_model.Model,
        /// The distinct constants the conditions compare the value with
        /// (each kept in a `set`; past `mmio_set_max` values, no set).
        constants: u32 = 0,
        /// A wait: a condition the reads repeat with one outcome. `exit`
        /// is the value that leaves it, `stay` the one the run read.
        wait: bool = false,
        exit: ?u64 = null,
        stay: ?u64 = null,
        /// A wait's read and branch item (in the analysed run).
        poll: ?[2]usize = null,
        /// A `set` the site had, widened: a wait its values could not
        /// leave (`exit` the value added).
        widened: bool = false,
    };

    /// A read's window: the instructions after it whose conditions are
    /// its value's uses, up to the site's next read.
    pub const mmio_window: u64 = 256;
    /// The most rounds `--sym-mmio` runs.
    pub const mmio_max_rounds: u32 = 64;
    /// The most values a `set` has: what its index, one input byte,
    /// reaches. A site compared with more constants keeps the bits its
    /// conditions demand instead (its `constants` in the report say so).
    pub const mmio_set_max: usize = 256;

    /// `--sym-mmio`: the run in the tracker (the first) is analysed; while
    /// that gives a site a model, the input is run again from the start
    /// with the models and analysed again. Then the registry's own
    /// inference stops (the models stay as they are for every run that
    /// follows, a search's and its replays, and the file) and the input
    /// is run once more: the run a search or a flip starts from.
    pub fn mmioRounds(self: *Concolic, budget: ?u64) !void {
        const reg = self.s.sys.space.models orelse return error.NoModelRegistry;
        const flip = self.flip;
        const target = self.target;
        self.flip = null;
        self.target = null;
        const seed: Input = .{ .input = self.input, .console = self.console };
        while (self.mmio_rounds < mmio_max_rounds) {
            const n = try self.inferMmio(reg);
            if (n == 0) break;
            self.mmio_rounds += 1;
            try self.runInput(seed, budget);
        }
        reg.infer = false;
        self.flip = flip;
        self.target = target;
        try self.runInput(seed, budget);
        self.first_path.clearRetainingCapacity();
        try self.ranFirst();
    }

    /// Give each site whose model is still `fuzz` (none, or the registry's
    /// default: M24's in-block inference found none) the model its reads'
    /// windows say: the bits their conditions demand (`bitextract`,
    /// `masked`), or the constants they are compared with alone (`set`,
    /// Fuzzware's rule) -- or, a wait, a `set` of the value that leaves it
    /// first, the constants, and the value that stays last, so a zero
    /// input byte passes the wait and any other is a choice. The number
    /// of models set.
    fn inferMmio(self: *Concolic, reg: *mmio_model.Registry) !usize {
        var sites: std.AutoArrayHashMapUnmanaged(mmio_model.Key, std.ArrayList(usize)) = .empty;
        defer {
            for (sites.values()) |*l| l.deinit(self.gpa);
            sites.deinit(self.gpa);
        }
        for (self.mmio_reads.items, 0..) |r, i| {
            const g = try sites.getOrPut(self.gpa, .{ .pc = r.pc, .addr = r.addr });
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.append(self.gpa, i);
        }
        var set: usize = 0;
        for (sites.keys(), sites.values()) |key, list| {
            const m = reg.modelOf(key) orelse continue;
            if (m == .set and reg.bySym(key) and self.mmio_reads.items[list.items[0]].set) {
                // A site a helper reads for more than one wait (NuttX's
                // getreg32: SPI's TXE, then RXNE): a wait none of the
                // set's values leaves adds the value that does -- first
                // joined with the set's first (a zero byte passes each
                // wait when each waits for its bits set), then alone.
                // (Past one index byte's reach the set is not widened: the
                // report's `widened` says which were.)
                if (m.set.len + 3 > mmio_set_max) continue;
                const ex = try self.stuckExit(list.items) orelse continue;
                const al = self.arena.allocator();
                var vals: std.ArrayList(u64) = .empty;
                for ([_]u64{ m.set[0] | ex.value, m.set[0], ex.value }) |v| if (std.mem.indexOfScalar(u64, vals.items, v) == null) try vals.append(al, v);
                for (m.set) |v| if (std.mem.indexOfScalar(u64, vals.items, v) == null) try vals.append(al, v);
                var a = ex.model;
                a.pc = key.pc;
                a.addr = key.addr;
                a.round = self.mmio_rounds;
                a.model = .{ .set = vals.items };
                a.wait = true;
                a.exit = ex.value;
                a.stay = null;
                a.widened = true;
                try reg.setSym(key, a.model);
                a.model = reg.modelOf(key).?;
                try self.mmio_models.append(self.gpa, a);
                set += 1;
                continue;
            }
            if (m != .fuzz) continue;
            if (self.mmio_reads.items[list.items[0]].set) continue;
            var a = try self.analyseSite(list.items) orelse continue;
            a.pc = key.pc;
            a.addr = key.addr;
            a.round = self.mmio_rounds;
            try reg.setSym(key, a.model);
            // The registry's copy of a set's values outlives the run's.
            a.model = reg.modelOf(key).?;
            try self.mmio_models.append(self.gpa, a);
            set += 1;
        }
        return set;
    }

    /// A `set` site's reads hold a wait (two poll steps in a row, one
    /// outcome) that no value of the set leaves: the value that does,
    /// found over the bits the wait's branch demands of the read's value
    /// (at most 16), the run's other values kept. Null: no such wait, or
    /// none found.
    fn stuckExit(self: *Concolic, reads: []const usize) !?struct { value: u64, model: MmioModel } {
        const a = try self.analyseSite(reads) orelse return null;
        const poll = a.poll orelse return null;
        const x = &self.x;
        const r = self.mmio_reads.items[poll[0]];
        const goal = try x.not1(try self.tk.path.items[poll[1]].holds(x));
        const c = try x.cone(self.gpa, &.{goal});
        defer self.gpa.free(c);
        const vals = try self.gpa.alloc(u128, c.len);
        defer self.gpa.free(vals);
        // The value's root: a load narrower than the set's values is a
        // slice of them, and a slice of it may be all the branch sees (a
        // halfword stored, its bytes loaded again).
        var root = r.e;
        while (x.node(root).kind == .extract and x.node(root).lo == 0) root = x.node(root).a;
        const ei = std.sort.binarySearch(Id, c, root, orderId) orelse return null;
        // Some value of the set leaves it: not stuck.
        const rc = try x.cone(self.gpa, &.{r.e});
        defer self.gpa.free(rc);
        const rvars = try x.varsOf(self.gpa, rc);
        defer self.gpa.free(rvars);
        const assign = try self.gpa.alloc(u128, x.vars.items.len);
        defer self.gpa.free(assign);
        if (try sym.enumerate(x, self.gpa, &.{goal}, rvars, assign, enum_bits)) |ok| {
            if (ok) return null;
        } else return null;
        const dem = try sym.demanded(x, self.gpa, c, &.{goal});
        defer self.gpa.free(dem);
        const full: u64 = @truncate(sym.mask(@as(u8, r.n) * 8));
        const dm: u64 = @as(u64, @truncate(dem[ei])) & full;
        if (dm == 0 or @popCount(dm) > enum_bits) return null;
        const count: u64 = @as(u64, 1) << @intCast(@popCount(dm));
        var i: u64 = 1;
        while (i < count) : (i += 1) {
            const v = pdep(i, dm);
            evalOverride(x, c, vals, root, v);
            if (vals[sym.Exprs.indexIn(c, goal)] & 1 != 0) return .{ .value = v, .model = a };
        }
        return null;
    }

    /// `i`'s low bits onto `m`'s set bits.
    fn pdep(i: u64, m: u64) u64 {
        var out: u64 = 0;
        var k: u6 = 0;
        var mm = m;
        while (mm != 0) {
            const low = mm & (~mm +% 1);
            if ((i >> k) & 1 != 0) out |= low;
            mm &= mm - 1;
            k += 1;
        }
        return out;
    }

    /// `ids` (a cone) evaluated under the run's values, but `e` taken to
    /// be `v`.
    fn evalOverride(x: *const sym.Exprs, ids: []const Id, vals: []u128, e: Id, v: u64) void {
        for (ids, 0..) |id, i| {
            const n = x.node(id);
            vals[i] = if (id == e) v & sym.mask(n.w) else switch (n.kind) {
                .konst => n.val,
                .variable => x.vars.items[@intCast(n.val)].cur & sym.mask(n.w),
                else => blk: {
                    const ar = n.kind.arity();
                    const va = vals[sym.Exprs.indexIn(ids, n.a)];
                    const vb = if (ar >= 2) vals[sym.Exprs.indexIn(ids, n.b)] else 0;
                    const vc = if (ar >= 3) vals[sym.Exprs.indexIn(ids, n.c)] else 0;
                    break :blk sym.evalOp(n, x.width(n.a), if (ar >= 2) x.width(n.b) else 0, va, vb, vc);
                },
            };
        }
    }

    /// What a site's reads' windows say of its value (`inferMmio`): the
    /// bits the conditions demand, the constants they compare it with,
    /// and whether the reads are a wait.
    ///
    /// A model never removes an outcome of a branch on the read. A `set`
    /// is made only of the constants (every one, at most `mmio_set_max`),
    /// when every condition compares with one. A wait is a poll: the site
    /// read again inside the window, every symbolic branch between the
    /// two reads this read's, the same branches with the same outcomes
    /// over three reads in a row; the last of them (the one the loop goes
    /// back to the read through) its stay. A wait's set holds the exit
    /// (the stay's branch the other way), every constant, for each other
    /// branch that compares with none the value that takes it the other
    /// way (a line reader's digit test, an error bit's), then the stay:
    /// if one of those is not found, or they are past `mmio_set_max`,
    /// the site keeps the bits its branches demand (`bitextract`,
    /// `masked`). Whether the exit leaves the loop is not known (a line
    /// reader's digit test is the last branch of its loop too, its other
    /// way a digit, not the line's end); the set keeps both ways of every
    /// branch either way, so the search can take any of them.
    fn analyseSite(self: *Concolic, reads: []const usize) !?MmioModel {
        const path = self.tk.path.items;
        const x = &self.x;
        const n = self.mmio_reads.items[reads[0]].n;
        const full: u64 = @truncate(sym.mask(n * 8));
        var mask: u64 = 0;
        var consts: std.ArrayList(u64) = .empty;
        defer consts.deinit(self.gpa);
        // The conditions that compare with no constant: one of each pc,
        // its read and path item.
        const Other = struct { pc: u64, read: usize, item: usize };
        var others: std.ArrayList(Other) = .empty;
        defer others.deinit(self.gpa);
        var conds: u32 = 0;
        // A wait: the branches of two poll steps in a row, the same; its
        // read and the last branch's item and key in the later one.
        var stay: ?struct { read: usize, item: usize, key: u64 } = null;
        var waits: std.ArrayList(u64) = .empty;
        defer waits.deinit(self.gpa);
        var prev_sig: std.ArrayList(u64) = .empty;
        defer prev_sig.deinit(self.gpa);
        var prev_poll = false;
        var here: std.ArrayList(struct { key: u64, item: usize }) = .empty;
        defer here.deinit(self.gpa);
        for (reads, 0..) |ri, j| {
            const r = self.mmio_reads.items[ri];
            const end = @min(r.at + mmio_window, if (j + 1 < reads.len) self.mmio_reads.items[reads[j + 1]].at else std.math.maxInt(u64));
            const rc = try x.cone(self.gpa, &.{r.e});
            defer self.gpa.free(rc);
            const rvars = try x.varsOf(self.gpa, rc);
            defer self.gpa.free(rvars);
            here.clearRetainingCapacity();
            var k = r.path;
            while (k < path.len and path[k].at < end) : (k += 1) {
                const it = path[k];
                if (it.kind != .branch) continue;
                const c = try x.cone(self.gpa, &.{it.cond});
                defer self.gpa.free(c);
                var mine = false;
                for (rvars) |vi| {
                    if (std.sort.binarySearch(Id, c, x.vars.items[vi].id, orderId) != null) mine = true;
                }
                if (!mine) continue;
                conds += 1;
                const dem = try sym.demanded(x, self.gpa, c, &.{it.cond});
                defer self.gpa.free(dem);
                for (rvars) |vi| {
                    const v = x.vars.items[vi];
                    const at = std.sort.binarySearch(Id, c, v.id, orderId) orelse continue;
                    const byte = v.offset - r.pos;
                    if (byte < n) mask |= @as(u64, @truncate(dem[at] & 0xff)) << @intCast(byte * 8);
                }
                if (eqConst(x, it.cond, r.e)) |kv| {
                    if (std.mem.indexOfScalar(u64, consts.items, kv) == null) try consts.append(self.gpa, kv);
                } else for (others.items) |o| {
                    if (o.pc == it.pc) break;
                } else try others.append(self.gpa, .{ .pc = it.pc, .read = ri, .item = k });
                try here.append(self.gpa, .{ .key = it.pc << 1 | @intFromBool(it.taken), .item = k });
            }
            // A poll step: the site read again within the window, and
            // every symbolic branch between the two reads this read's (a
            // loop that only polls it, its counters concrete). A loop
            // that does more between its reads (a command's retry) is no
            // wait.
            var poll = false;
            if (j + 1 < reads.len and here.items.len > 0) {
                const nx = self.mmio_reads.items[reads[j + 1]];
                if (nx.at - r.at <= mmio_window) {
                    var all: usize = 0;
                    for (path[r.path..@min(nx.path, path.len)]) |it2| {
                        if (it2.kind == .branch) all += 1;
                    }
                    poll = all == here.items.len;
                }
            }
            // Two poll steps in a row with the same branches and outcomes
            // (three reads): a wait, its last branch's outcome its
            // staying. One step is not enough: two loops' reads of one
            // site can follow each other with nothing between (main's
            // wait, then a handshake's).
            var same = poll and prev_poll and prev_sig.items.len == here.items.len;
            if (same) for (here.items, prev_sig.items) |h, p| {
                if (h.key != p) same = false;
            };
            if (same) {
                const last = here.items[here.items.len - 1];
                stay = .{ .read = ri, .item = last.item, .key = last.key };
                if (std.mem.indexOfScalar(u64, waits.items, last.key >> 1) == null) try waits.append(self.gpa, last.key >> 1);
            }
            prev_poll = poll;
            prev_sig.clearRetainingCapacity();
            for (here.items) |h| try prev_sig.append(self.gpa, h.key);
        }
        if (conds == 0) return null;
        var out: MmioModel = .{ .round = 0, .pc = 0, .addr = 0, .reads = @intCast(reads.len), .conditions = conds, .mask = mask & full, .model = .passthrough, .constants = @intCast(consts.items.len) };
        if (stay) |st| out.poll = .{ st.read, st.item };
        // A set's reads: their index is no value to model.
        if (self.mmio_reads.items[reads[0]].set) return out;
        if (stay) |st| wait: {
            const al = self.arena.allocator();
            var vals: std.ArrayList(u64) = .empty;
            const ex = try self.exitOf(st.read, st.item, consts.items) orelse break :wait;
            try vals.append(al, ex);
            for (consts.items) |cv| if (std.mem.indexOfScalar(u64, vals.items, cv) == null) try vals.append(al, cv);
            // Every other branch that compares with no constant, the
            // other way too.
            for (others.items) |o| {
                if (std.mem.indexOfScalar(u64, waits.items, o.pc) != null) continue;
                const fv = try self.exitOf(o.read, o.item, consts.items) orelse break :wait;
                if (std.mem.indexOfScalar(u64, vals.items, fv) == null) try vals.append(al, fv);
            }
            const sv: u64 = @truncate(x.cur(self.mmio_reads.items[st.read].e) & full);
            if (std.mem.indexOfScalar(u64, vals.items, sv) == null) try vals.append(al, sv);
            if (vals.items.len > mmio_set_max) break :wait;
            out.model = .{ .set = vals.items };
            out.wait = true;
            out.exit = ex;
            out.stay = sv;
            return out;
        }
        if (others.items.len == 0 and consts.items.len > 0 and consts.items.len <= mmio_set_max) {
            out.model = .{ .set = try self.arena.allocator().dupe(u64, consts.items) };
            return out;
        }
        out.model = maskModel(mask & full) orelse return null;
        if (mask & full == full) return null;
        return out;
    }

    /// The value of read `ri` that takes path item `k` (a wait's branch)
    /// the other way, the run's other values kept: by the enumeration over
    /// the bits the branch demands of it, else among the constants it is
    /// compared with. Null: none found.
    fn exitOf(self: *Concolic, ri: usize, k: usize, consts: []const u64) !?u64 {
        const x = &self.x;
        const r = self.mmio_reads.items[ri];
        const goal = try x.not1(try self.tk.path.items[k].holds(x));
        const rc = try x.cone(self.gpa, &.{r.e});
        defer self.gpa.free(rc);
        const rvars = try x.varsOf(self.gpa, rc);
        defer self.gpa.free(rvars);
        const values = try self.gpa.alloc(u128, x.vars.items.len);
        defer self.gpa.free(values);
        const full: u64 = @truncate(sym.mask(r.n * 8));
        if (try sym.enumerate(x, self.gpa, &.{goal}, rvars, values, enum_bits)) |ok| {
            if (!ok) return null;
            var v: u64 = 0;
            for (rvars) |vi| {
                const byte = x.vars.items[vi].offset - r.pos;
                if (byte < r.n) v |= @as(u64, @truncate(values[vi] & 0xff)) << @intCast(byte * 8);
            }
            return v & full;
        }
        // Too wide to enumerate: a constant it is compared with.
        for (consts) |cv| {
            for (x.vars.items, 0..) |vv, i| values[i] = vv.cur;
            for (rvars) |vi| {
                const byte = x.vars.items[vi].offset - r.pos;
                if (byte < r.n) values[vi] = (cv >> @intCast(byte * 8)) & 0xff;
            }
            if (self.holdsUnder(&.{goal}, values)) return cv & full;
        }
        return null;
    }

    fn orderId(a: Id, b: Id) std.math.Order {
        return std.math.order(a, b);
    }

    /// `cond` is `e == K` or `e != K`: K, at `e`'s width. Through what
    /// the lifters make of a compare: a flag (`setcond`, a 1-bit value
    /// widened) tested against zero, `e - K == 0` (Thumb's `cmp`), `e ^ K
    /// == 0`, and `e` widened.
    fn eqConst(x: *const sym.Exprs, cond: Id, e: Id) ?u64 {
        var c = cond;
        var guard: u8 = 0;
        while (guard < 16) : (guard += 1) {
            const nd = x.node(c);
            switch (nd.kind) {
                .bnot => {
                    c = nd.a;
                    continue;
                },
                .eq => {},
                else => return null,
            }
            var other = nd.a;
            const k = x.konstOf(nd.b) orelse blk: {
                other = nd.b;
                break :blk x.konstOf(nd.a) orelse return null;
            };
            const on = x.node(other);
            // A flag kept in a byte of the state (Thumb's Z), maybe
            // inverted (`bne`): `flag == 0` and `flag == 1` test the
            // compare it was set from.
            if (k <= 1) if (boolOf(x, other)) |b| {
                c = b;
                continue;
            };
            // A next-pc select (MIPS's, RISC-V's): `ite(c, A, B) == A`.
            if (on.kind == .ite) if (x.konstOf(on.b)) |ka| if (x.konstOf(on.c)) |kb| if (ka != kb and (k == ka or k == kb)) {
                c = on.a;
                continue;
            };
            if (k == 0) switch (on.kind) {
                // A flag: `flag == 0` is the flag's negation.
                .zext => if (x.width(on.a) == 1) {
                    c = on.a;
                    continue;
                },
                .sub, .bxor => if (x.konstOf(on.b)) |k2| return valueOf(x, on.a, k2, e),
                .add => if (x.konstOf(on.b)) |k2| return valueOf(x, on.a, (0 -% k2) & sym.mask(on.w), e),
                else => {},
            };
            return valueOf(x, other, k, e);
        }
        return null;
    }

    /// The 1-bit compare a 0-or-1 value is (widened, a byte of it, `^ 1`,
    /// `ite(c, 1, 0)`), either polarity, or null.
    fn boolOf(x: *const sym.Exprs, id: Id) ?Id {
        var c = id;
        var guard: u8 = 0;
        while (guard < 16) : (guard += 1) {
            const n = x.node(c);
            if (n.w == 1) return c;
            switch (n.kind) {
                .zext => c = n.a,
                .extract => if (n.lo == 0) {
                    c = n.a;
                } else return null,
                .bxor => {
                    if (x.konstOf(n.b) == 1) c = n.a else if (x.konstOf(n.a) == 1) c = n.b else return null;
                },
                .ite => {
                    const kb = x.konstOf(n.b) orelse return null;
                    const kc = x.konstOf(n.c) orelse return null;
                    if (kb + kc != 1 or kb * kc != 0) return null;
                    c = n.a;
                },
                else => return null,
            }
        }
        return null;
    }

    /// `other == k` as a value of `e`, or null: `other` is `e` or a slice
    /// of it (a byte of a word: `uxtb`, `(uint8_t)DR`, `andi 0xff` -- the
    /// tracker keeps a slice of a read's bytes as those bytes' own
    /// variables), maybe widened or masked. The bits of `e` outside the
    /// slice are left 0.
    fn valueOf(x: *const sym.Exprs, other_in: Id, k_in: u128, e: Id) ?u64 {
        var other = other_in;
        var k = k_in;
        if (k & ~sym.mask(x.width(other)) != 0) return null;
        var shift: u32 = 0;
        var guard: u8 = 0;
        while (guard < 32) : (guard += 1) {
            if (sliceIn(x, e, other, 0)) |s| {
                shift += s;
                break;
            }
            const on = x.node(other);
            const wo = x.width(other);
            switch (on.kind) {
                // The constant must be one the narrower value can equal
                // at the compare's width.
                .zext => if (k >> @intCast(x.width(on.a)) != 0) return null,
                .sext => {
                    const wi = x.width(on.a);
                    const low = k & sym.mask(wi);
                    const back: u128 = if ((low >> @intCast(wi - 1)) & 1 != 0) low | (~sym.mask(wi) & sym.mask(wo)) else low;
                    if (back != k) return null;
                    k = low;
                },
                // Whole bytes only: a narrower field's test (`SR & 0x9`, a
                // flag) is no compare of the value with a constant.
                .extract => if (on.lo % 8 == 0 and on.w % 8 == 0) {
                    shift += on.lo;
                } else return null,
                .band => {
                    const m: u128, const rest: Id = if (x.konstOf(on.b)) |m| .{ m, on.a } else if (x.konstOf(on.a)) |m| .{ m, on.b } else return null;
                    if (m & (m +% 1) != 0 or @popCount(m) % 8 != 0 or k & ~m != 0) return null;
                    other = rest;
                    continue;
                },
                else => return null,
            }
            other = on.a;
        } else return null;
        const we = x.width(e);
        if (shift >= we or (k << @intCast(shift)) & ~sym.mask(we) != 0) return null;
        return @truncate(k << @intCast(shift));
    }

    /// Where `t` lies in `e`, a read's bytes put together (`concat`, the
    /// high part first): its lowest bit, or null.
    fn sliceIn(x: *const sym.Exprs, e: Id, t: Id, depth: u8) ?u32 {
        if (e == t) return 0;
        const n = x.node(e);
        if (n.kind != .concat or depth > 16) return null;
        if (sliceIn(x, n.b, t, depth + 1)) |s| return s;
        if (sliceIn(x, n.a, t, depth + 1)) |s| return @as(u32, x.width(n.b)) + s;
        return null;
    }

    /// The model for fuzzing exactly `m`'s bits: a contiguous run is a
    /// `bitextract`, scattered bits a `masked`.
    fn maskModel(m: u64) ?mmio_model.Model {
        if (m == 0) return null;
        const shift: u6 = @intCast(@ctz(m));
        const run = m >> shift;
        if (run & (run +% 1) == 0) return .{ .bitextract = .{ .bits = @intCast(@popCount(m)), .shift = shift } };
        return .{ .masked = m };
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
        const nq = self.queries.items.len - 1;
        _ = try self.ask(io, dir, nq, k, choice, timeout_ms, err) orelse return q;
        const child = try self.answerFiles(io, dir, nq, .{ .input = self.input, .console = self.console });

        // The replay: from the same start, with the answer.
        const orig = try a.dupe(sym.Item, self.tk.path.items[0 .. k + 1]);
        self.runInput(child, budget) catch |e| {
            const qq = &self.queries.items[nq];
            qq.message = try std.fmt.allocPrint(a, "the replay failed: {t}", .{e});
            qq.replay = .{ .verdict = .missed, .taken = null };
            return qq;
        };
        const qq = &self.queries.items[nq];
        qq.replay = self.compare(orig, qq.branch);
        qq.replay.?.retired = self.s.retired();
        return qq;
    }

    /// An input to run from the start: the fuzz input, the console's, the
    /// bytes of the `mem` sources.
    pub const Input = struct {
        input: []const u8,
        console: []const u8,
        mem: []const MemByte = &.{},
    };
    pub const MemByte = struct { addr: u64, b: u8 };

    /// Run `in` from the start, the tracker attached (the path, the
    /// coverage, the target as `attach` sets them), and detach.
    pub fn runInput(self: *Concolic, in: Input, budget: ?u64) !void {
        self.detach();
        const sp = &self.s.sys.space;
        if (self.has_fuzz or self.has_streams) sp.input.setFuzz(in.input);
        if (self.has_console) sp.console_in.reset(in.console);
        try self.s.apply(&self.start.?, true);
        for (in.mem) |m| sp.writeBytes(m.addr, &.{m.b}) catch {};
        self.clearIVars();
        self.x.reset();
        self.tk.reset();
        self.unexplained = .{};
        try self.attach();
        defer self.detach();
        _ = try self.s.run(budget);
        self.settle();
    }

    fn clearIVars(self: *Concolic) void {
        for (self.ivars.items) |v| self.gpa.free(v);
        self.ivars.clearRetainingCapacity();
    }

    /// Ask about path item `k` (a branch): the other outcome under the
    /// constraints of the path before it that share a variable with it.
    /// Fills `queries[nq]` (its outcome, its variables, the bytes an
    /// answer changes) and returns the answer's values by variable index
    /// -- checked under ladybug's own evaluator -- or null if there is no
    /// answer to use.
    fn ask(self: *Concolic, io: Io, dir: []const u8, nq: usize, k: usize, choice: SolverChoice, timeout_ms: u64, err: *Io.Writer) !?[]u128 {
        const a = self.qa();
        const q = &self.queries.items[nq];
        q.item = k;
        q.taken = self.tk.path.items[k].taken;
        const path = self.tk.path.items;
        // The other outcome, and what of the path before it shares a
        // variable with it.
        const target = try self.x.not1(try path[k].holds(&self.x));
        var vars_in: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer vars_in.deinit(self.gpa);
        try self.addVars(&vars_in, target);
        // Each item's variables, kept for the run's other queries.
        while (self.ivars.items.len < k) {
            const c = try self.x.cone(self.gpa, &.{path[self.ivars.items.len].cond});
            defer self.gpa.free(c);
            const vs = try self.x.varsOf(self.gpa, c);
            self.ivars.append(self.gpa, vs) catch |e| {
                self.gpa.free(vs);
                return e;
            };
        }
        const item_vars = self.ivars.items[0..k];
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
        var pins: std.ArrayList(Pin) = .empty;
        for (0..k) |i| if (used[i]) {
            try asserts.append(self.gpa, try path[i].holds(&self.x));
            try used_list.append(a, i);
            if (path[i].kind == .pin) try pins.append(a, .{ .pc = path[i].pc, .why = path[i].why.? });
        };
        q.pins = pins.items;
        try asserts.append(self.gpa, target);
        q.used = used_list.items;
        const cone = try self.x.cone(self.gpa, asserts.items);
        defer self.gpa.free(cone);
        q.vars = try a.dupe(u32, try self.x.varsOf(a, cone));

        // The script, kept whoever answers.
        {
            var buf: Io.Writer.Allocating = .init(self.gpa);
            defer buf.deinit();
            try sym.writeScript(&self.x, self.gpa, &buf.writer, asserts.items, q.vars);
            if (self.dedupe and (try self.asked.getOrPut(self.gpa, std.hash.Wyhash.hash(0, buf.written()))).found_existing) {
                q.outcome = .duplicate;
                return null;
            }
            // A fuzzer's hand-off keeps no files unless its solver reads
            // them (no directory: the enumeration).
            if (dir.len > 0) {
                q.script = try std.fmt.allocPrint(a, "{s}/query-{d}.smt2", .{ dir, self.query_base + nq });
                try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.script, .data = buf.written() });
            }
        }
        const values = try a.alloc(u128, self.x.vars.items.len);
        for (self.x.vars.items, 0..) |v, i| values[i] = v.cur;
        q.outcome = try self.answer(io, q, choice, timeout_ms, asserts.items, values, err);
        if (q.outcome != .sat) return null;

        // Checked under ladybug's own evaluator: a solver that reads the
        // script otherwise than the evaluator does is caught here.
        if (!self.holdsUnder(asserts.items, values)) {
            q.outcome = .failed;
            q.message = "the answer does not satisfy the query under ladybug's evaluator";
            return null;
        }
        var ch: std.ArrayList(Changed) = .empty;
        var sets: std.ArrayList(Set) = .empty;
        for (q.vars) |vi| {
            const v = self.x.vars.items[vi];
            if (values[vi] != v.cur) try ch.append(a, .{ .name = try self.varName(a, v), .from = v.cur, .to = values[vi] });
            try sets.append(a, .{ .source = v.source, .offset = v.offset, .b = @truncate(values[vi]) });
        }
        q.changed = ch.items;
        q.sets = sets.items;
        return values;
    }

    /// The answer of `queries[nq]` applied to the input `from`, written as
    /// input files (`DIR/input-N.bin`, `DIR/console-N.bin`).
    fn answerFiles(self: *Concolic, io: Io, dir: []const u8, nq: usize, from: Input) !Input {
        const a = self.arena.allocator();
        const q = &self.queries.items[nq];
        const new_input = try a.dupe(u8, from.input);
        const new_console = try a.dupe(u8, from.console);
        var mem_bytes: std.ArrayList(MemByte) = .empty;
        try mem_bytes.appendSlice(a, from.mem);
        for (q.sets) |st| switch (st.source) {
            .fuzz => if (st.offset < new_input.len) {
                new_input[@intCast(st.offset)] = st.b;
            },
            .console => if (st.offset < new_console.len) {
                new_console[@intCast(st.offset)] = st.b;
            },
            .mem => {
                for (mem_bytes.items) |*m| {
                    if (m.addr == st.offset) {
                        m.b = st.b;
                        break;
                    }
                } else try mem_bytes.append(a, .{ .addr = st.offset, .b = st.b });
            },
        };
        if (self.has_fuzz or self.has_streams) {
            q.input_file = try std.fmt.allocPrint(a, "{s}/input-{d}.bin", .{ dir, nq });
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.input_file, .data = new_input });
        }
        if (self.has_console) {
            q.console_file = try std.fmt.allocPrint(a, "{s}/console-{d}.bin", .{ dir, nq });
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = q.console_file, .data = new_console });
        }
        q.mem = mem_bytes.items;
        return .{ .input = new_input, .console = new_console, .mem = mem_bytes.items };
    }

    /// A variable's name in the report: `fuzz[i]`, `console[i]`,
    /// `mem[ADDR]`; a typed input's by its stream, `fuzz[i]` the default
    /// record's byte i and `fuzz:STREAM[i]` a named record's (the
    /// variable itself is numbered by its byte's offset in the input).
    fn varName(self: *const Concolic, a: Allocator, v: sym.Var) ![]const u8 {
        const typed = self.s.sys.space.input.typed;
        if (v.source == .fuzz and typed.len > 0) {
            var it = streams.iterate(typed);
            while (it.next()) |r| {
                const lo = @intFromPtr(r.data.ptr) - @intFromPtr(typed.ptr);
                if (v.offset < lo or v.offset - lo >= r.data.len) continue;
                if (r.name.len == 0) return std.fmt.allocPrint(a, "fuzz[{d}]", .{v.offset - lo});
                return std.fmt.allocPrint(a, "fuzz:{s}[{d}]", .{ r.name, v.offset - lo });
            }
        }
        return std.fmt.allocPrint(a, "{f}", .{v});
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

    // -- the target search ----------------------------------------------------

    /// The run so far is the seed's (its path in the tracker, `hit` if it
    /// reached the target): search from it, SAGE's generational way, for
    /// an input that reaches `target`. An input's run is expanded --
    /// each symbolic branch on its path past its bound (the branch its
    /// answer flipped), not past the loop bound, whose other outcome no
    /// run has taken and no query has asked for, negated under its prefix
    /// -- and every answer is a child input, run at once: the run is its
    /// replay (the flipped branch must go the other way, or the answer is
    /// `missed`, a bug), its score the branch outcomes it adds to the
    /// coverage, and the target's check. The open input with the best
    /// score is expanded next (the seed first; ties go to the older), its
    /// run made again unless it was the last one made. Ends when the
    /// target is reached, no input is left to expand, or `max_queries`
    /// have been asked.
    pub fn searchTarget(self: *Concolic, io: Io, dir: []const u8, choice: SolverChoice, timeout_ms: u64, budget: ?u64, err: *Io.Writer) !*SearchResult {
        const a = self.arena.allocator();
        self.result = .{ .target = self.target.? };
        const res = &self.result.?;
        res.runs = 1;
        self.flip = null;
        self.stop_at_flip = false;
        var entries: std.ArrayList(Entry) = .empty;
        defer entries.deinit(self.gpa);
        var open: std.ArrayList(usize) = .empty;
        defer open.deinit(self.gpa);
        self.dedupe = true;
        defer self.dedupe = false;
        try entries.append(self.gpa, .{ .in = .{ .input = self.input, .console = self.console }, .score = self.score() });
        // The entry whose run the tracker holds.
        var live: ?usize = 0;
        var reaching: ?usize = null;
        if (self.hit) return self.reachedBy(io, dir, entries.items[0]);
        try open.append(self.gpa, 0);
        search: while (open.items.len > 0) {
            var best: usize = 0;
            for (open.items, 0..) |ei, i| {
                if (entries.items[ei].score > entries.items[open.items[best]].score) best = i;
            }
            const ei = open.orderedRemove(best);
            const e = entries.items[ei];
            if (live != ei) {
                self.runInput(e.in, budget) catch |x| {
                    try err.print("ladybug: --sym-target: an input's run failed: {t}\n", .{x});
                    continue;
                };
                res.runs += 1;
                live = ei;
            }
            res.expanded += 1;
            // The flips: answered while the expressions are this run's.
            var children: std.ArrayList(struct { q: usize, in: Input }) = .empty;
            defer children.deinit(self.gpa);
            var prefix: []const sym.Item = &.{};
            const n_path = self.tk.path.items.len;
            // Each branch's iteration: its runs at that pc since it last
            // went the other way (a loop's visit, counted afresh at each
            // visit: KLEE's loop bound, per context rather than per pc).
            const iters = try self.iterations();
            defer self.gpa.free(iters);
            // A branch side is asked at most twice per expansion: its first
            // run past the bound that is a loop visit's first iteration,
            // and its first that is a later one (`A -> B` through a loop
            // needs a visit's second iteration flipped after the first went
            // one way; every iteration of every poll loop asked spent the
            // budget on polls -- measured on P2IM).
            var here: std.AutoHashMapUnmanaged(u128, void) = .empty;
            defer here.deinit(self.gpa);
            var k = e.bound;
            while (k < n_path) : (k += 1) {
                const it = self.tk.path.items[k];
                if (it.kind != .branch or iters[k] > self.loop_bound) continue;
                const key = @as(u128, @min(iters[k], 2)) << 64 | (it.pc << 1 | @intFromBool(!it.taken));
                if ((try here.getOrPut(self.gpa, key)).found_existing) continue;
                if (self.queries.items.len >= self.max_queries) {
                    res.stopped = .max_queries;
                    break;
                }
                try self.queries.append(self.gpa, .{ .branch = .{ .pc = it.pc, .occ = it.occ }, .generation = e.gen + 1, .parent = e.query });
                const nq = self.queries.items.len - 1;
                _ = try self.ask(io, dir, nq, k, choice, timeout_ms, err) orelse {
                    // Asked before, word for word (SAGE's dedupe): not
                    // asked again, not counted.
                    if (self.queries.items[nq].outcome == .duplicate) _ = self.queries.pop();
                    continue;
                };
                if (prefix.len == 0) prefix = try a.dupe(sym.Item, self.tk.path.items);
                try children.append(self.gpa, .{ .q = nq, .in = try self.answerFiles(io, dir, nq, e.in) });
            }
            // Each answer run: its replay, its score, the target. Once the
            // target is reached the rest are still run (every answer is
            // replayed), not queued.
            for (children.items) |c| {
                const q = &self.queries.items[c.q];
                self.flip = q.branch;
                defer self.flip = null;
                live = null;
                self.runInput(c.in, budget) catch |x| {
                    q.message = try std.fmt.allocPrint(a, "the replay failed: {t}", .{x});
                    q.replay = .{ .verdict = .missed, .taken = null };
                    continue;
                };
                res.runs += 1;
                q.replay = self.compare(prefix[0 .. q.item.? + 1], q.branch);
                q.replay.?.retired = self.s.retired();
                if (q.replay.?.verdict != .reached or res.reached()) continue;
                try entries.append(self.gpa, .{ .in = c.in, .bound = q.item.? + 1, .gen = q.generation, .query = c.q, .score = self.score() });
                live = entries.items.len - 1;
                if (self.hit) {
                    _ = try self.reachedBy(io, dir, entries.items[live.?]);
                    reaching = live;
                    continue;
                }
                try open.append(self.gpa, live.?);
            }
            if (res.reached() or res.stopped == .max_queries) break :search;
        }
        // The machine is left where the reaching input's run stopped.
        if (res.reached() and live != reaching) {
            try self.runInput(entries.items[reaching.?].in, budget);
            res.runs += 1;
        }
        return res;
    }

    /// Each path item's iteration, if a branch (else 0): its runs at
    /// that pc since it last went the other way. The caller frees it.
    fn iterations(self: *Concolic) ![]u32 {
        const iters = try self.gpa.alloc(u32, self.tk.path.items.len);
        errdefer self.gpa.free(iters);
        var last: std.AutoHashMapUnmanaged(u64, struct { taken: bool, n: u32 }) = .empty;
        defer last.deinit(self.gpa);
        for (self.tk.path.items, iters) |it, *n| {
            n.* = 0;
            if (it.kind != .branch) continue;
            const g = try last.getOrPut(self.gpa, it.pc);
            if (!g.found_existing or g.value_ptr.taken != it.taken) g.value_ptr.* = .{ .taken = it.taken, .n = 0 };
            g.value_ptr.n += 1;
            n.* = g.value_ptr.n;
        }
        return iters;
    }

    // -- a fuzzer's hand-off (`fuzz --solve-stalled`, S5) ---------------------

    /// An answer of a hand-off: the entry's input with the answer's bytes
    /// put in, the query it answers, and where its own expansion starts
    /// (past the branch it flipped).
    pub const Child = struct { input: []const u8, query: usize, bound: usize };

    pub const Expanded = struct {
        /// Valid until `expandEnd`.
        children: []const Child,
        /// Queries asked (a duplicate is not).
        asked: u32,
        /// The path item the entry's next turn starts from, and whether
        /// its path is all asked about.
        next: usize,
        done: bool,
    };

    /// Run `input` through the runner with the tracker attached.
    fn runVia(self: *Concolic, input: []const u8) !void {
        const r = self.runner.?;
        self.detach();
        self.clearIVars();
        self.x.reset();
        self.tk.reset();
        self.unexplained = .{};
        try self.attach();
        defer self.detach();
        try r.run(r.ctx, input);
        self.settle();
    }

    /// One expansion of S3's search on a fuzzer's queue entry: `input`
    /// is run (the runner's: one exec of the campaign), and each symbolic
    /// branch on its path from item `from` on is negated under its
    /// prefix by the search's rules (the loop bound, a side at most twice,
    /// no query asked before in this campaign), `max_queries` at most.
    /// The answers are the children, for `replayChild`; `expandEnd`
    /// frees the hand-off. With `dir` empty no script file is kept.
    pub fn expandBegin(self: *Concolic, io: Io, dir: []const u8, input: []const u8, from: usize, max_queries: u32, choice: SolverChoice, timeout_ms: u64, err: *Io.Writer) !Expanded {
        const a = self.qarena.allocator();
        self.flip = null;
        self.stop_at_flip = false;
        self.dedupe = true;
        try self.runVia(input);
        const sp = &self.s.sys.space;
        // Where a console variable's byte is in the input (`fuzz
        // --console-input`: the console's data is the input's, or its
        // default record's).
        const cdata = sp.console_in.data;
        const cbase: ?usize = if (cdata.len > 0 and @intFromPtr(cdata.ptr) >= @intFromPtr(input.ptr) and @intFromPtr(cdata.ptr) + cdata.len <= @intFromPtr(input.ptr) + input.len)
            @intFromPtr(cdata.ptr) - @intFromPtr(input.ptr)
        else
            null;
        const n_path = self.tk.path.items.len;
        const iters = try self.iterations();
        defer self.gpa.free(iters);
        var here: std.AutoHashMapUnmanaged(u128, void) = .empty;
        defer here.deinit(self.gpa);
        var children: std.ArrayList(Child) = .empty;
        var asked: u32 = 0;
        var k = @min(from, n_path);
        while (k < n_path) : (k += 1) {
            const it = self.tk.path.items[k];
            if (it.kind != .branch or iters[k] > self.loop_bound) continue;
            const key = @as(u128, @min(iters[k], 2)) << 64 | (it.pc << 1 | @intFromBool(!it.taken));
            if (here.contains(key)) continue;
            // The budget is spent: this branch is the next turn's first.
            if (asked >= max_queries) break;
            try here.put(self.gpa, key, {});
            try self.queries.append(self.gpa, .{ .branch = .{ .pc = it.pc, .occ = it.occ } });
            const nq = self.queries.items.len - 1;
            _ = try self.ask(io, dir, nq, k, choice, timeout_ms, err) orelse {
                if (self.queries.items[nq].outcome == .duplicate) _ = self.queries.pop() else asked += 1;
                continue;
            };
            asked += 1;
            const child = try a.dupe(u8, input);
            for (self.queries.items[nq].sets) |st| switch (st.source) {
                .fuzz => if (st.offset < child.len) {
                    child[@intCast(st.offset)] = st.b;
                },
                .console => if (cbase) |cb| if (st.offset < cdata.len) {
                    child[cb + @as(usize, @intCast(st.offset))] = st.b;
                },
                .mem => {},
            };
            try children.append(a, .{ .input = child, .query = nq, .bound = k + 1 });
        }
        if (children.items.len > 0) self.expand_prefix = try a.dupe(sym.Item, self.tk.path.items);
        return .{ .children = children.items, .asked = asked, .next = k, .done = k >= n_path };
    }

    /// Run a hand-off's answer (the runner's: one exec of the campaign):
    /// its replay, the flipped branch the other way or `missed`.
    pub fn replayChild(self: *Concolic, child: Child) !Replay {
        const b = self.queries.items[child.query].branch;
        self.flip = b;
        defer self.flip = null;
        try self.runVia(child.input);
        const q = &self.queries.items[child.query];
        q.replay = self.compare(self.expand_prefix[0 .. q.item.? + 1], b);
        q.replay.?.retired = self.s.retired();
        return q.replay.?;
    }

    /// The hand-off is over: its queries (count them first: `tally`),
    /// answers and children go.
    pub fn expandEnd(self: *Concolic) void {
        // A campaign's query files are numbered through its hand-offs.
        self.query_base += self.queries.items.len;
        self.queries.clearRetainingCapacity();
        self.expand_prefix = &.{};
        _ = self.qarena.reset(.retain_capacity);
    }

    const Entry = struct {
        in: Input,
        /// Path items before this are its parent's prefix: not flipped
        /// again.
        bound: usize = 0,
        gen: u32 = 0,
        /// The query whose answer it is (null: the seed).
        query: ?usize = null,
        score: u64 = 0,
    };

    fn reachedBy(self: *Concolic, io: Io, dir: []const u8, e: Entry) !*SearchResult {
        const a = self.arena.allocator();
        const res = &self.result.?;
        res.stopped = .reached;
        res.by = e.query;
        res.generation = e.gen;
        res.retired = self.s.retired();
        if (self.has_fuzz or self.has_streams) {
            res.input_file = try std.fmt.allocPrint(a, "{s}/target-input.bin", .{dir});
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = res.input_file, .data = e.in.input });
        }
        if (self.has_console) {
            res.console_file = try std.fmt.allocPrint(a, "{s}/target-console.bin", .{dir});
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = res.console_file, .data = e.in.console });
        }
        res.mem = e.in.mem;
        return res;
    }

    // -- the solver ------------------------------------------------------------

    /// The solver, once chosen: the enumeration, a process per query on
    /// its script file, or one process for every query (`push`/`pop`).
    pub const Resolved = union(enum) {
        enumeration,
        oneshot: []const u8,
        incremental: []const []const u8,
    };

    /// How `cmd` answers: z3 incrementally (its own `-in`, on stdin);
    /// any other command a process per query, its script appended.
    fn resolveCmd(self: *Concolic, cmd: []const u8) !Resolved {
        const a = self.arena.allocator();
        var argv: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeScalar(u8, cmd, ' ');
        while (it.next()) |w| try argv.append(a, w);
        if (argv.items.len == 0) return error.NoSuchSolver;
        if (std.mem.eql(u8, std.fs.path.basename(argv.items[0]), "z3")) {
            var has_in = false;
            for (argv.items) |w| {
                if (std.mem.eql(u8, w, "-in")) has_in = true;
            }
            if (!has_in) try argv.append(a, "-in");
            return .{ .incremental = argv.items };
        }
        return .{ .oneshot = cmd };
    }

    fn answer(self: *Concolic, io: Io, q: *Query, choice: SolverChoice, timeout_ms: u64, asserts: []const Id, values: []u128, err: *Io.Writer) !Outcome {
        self.io = io;
        if (self.solver == null) self.solver = switch (choice) {
            .none => .enumeration,
            .cmd => |cmd| try self.resolveCmd(cmd),
            .auto => |env_cmd| if (env_cmd) |cmd| try self.resolveCmd(cmd) else auto: {
                // The first of these that runs.
                for ([_][]const u8{ "z3", "bitwuzla", "cvc5 --lang smt2" }) |cmd| {
                    const r = try self.resolveCmd(cmd);
                    const o = self.via(io, q, r, timeout_ms, asserts, values, null) catch |e| switch (e) {
                        error.NoSuchSolver => continue,
                        else => return e,
                    };
                    self.solver = r;
                    return o;
                }
                break :auto .enumeration;
            },
        };
        return self.via(io, q, self.solver.?, timeout_ms, asserts, values, err) catch |e| switch (e) {
            error.NoSuchSolver => {
                q.message = "the solver could not be run";
                return .failed;
            },
            else => return e,
        };
    }

    fn via(self: *Concolic, io: Io, q: *Query, r: Resolved, timeout_ms: u64, asserts: []const Id, values: []u128, err: ?*Io.Writer) !Outcome {
        switch (r) {
            .enumeration => {
                q.solver = "enumeration";
                const ok = try sym.enumerate(&self.x, self.gpa, asserts, q.vars, values, enum_bits) orelse return .no_solver;
                return if (ok) .sat else .unsat;
            },
            .oneshot => |cmd| return self.external(io, q, cmd, timeout_ms, values, err),
            .incremental => |argv| return self.incremental(io, q, argv, timeout_ms, asserts, values, err),
        }
    }

    /// Ask the incremental solver: the query between `push` and `pop`,
    /// `check-sat`, and if sat `get-value`; killed (and started again for
    /// the next query) past `timeout_ms`.
    fn incremental(self: *Concolic, io: Io, q: *Query, argv: []const []const u8, timeout_ms: u64, asserts: []const Id, values: []u128, err: ?*Io.Writer) !Outcome {
        const a = self.qa();
        q.solver = std.fs.path.basename(argv[0]);
        if (timeout_ms == 0 or timeout_ms > max_timeout_ms) return error.BadTimeout;
        const p = self.inc orelse Incremental.start(self.gpa, io, argv) catch |e| switch (e) {
            error.FileNotFound => {
                if (err) |w| try w.print("ladybug: solver '{s}': not found\n", .{argv[0]});
                return error.NoSuchSolver;
            },
            else => {
                if (err) |w| try w.print("ladybug: solver '{s}': {t}\n", .{ argv[0], e });
                return error.NoSuchSolver;
            },
        };
        self.inc = p;
        const deadline: Io.Timeout = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(@intCast(timeout_ms)), .clock = .awake } }).toDeadline(io);
        var buf: Io.Writer.Allocating = .init(self.gpa);
        defer buf.deinit();
        try buf.writer.writeAll("(push 1)\n");
        try sym.writeAsserts(&self.x, self.gpa, &buf.writer, asserts, q.vars);
        try buf.writer.writeAll("(check-sat)\n");
        const outcome: Outcome = done: {
            const r1 = p.ask(io, buf.written(), deadline) catch |e| break :done self.lost(io, q, e);
            defer self.gpa.free(r1);
            const word = std.mem.trim(u8, r1, " \t\r\n");
            if (std.mem.eql(u8, word, "unsat")) break :done .unsat;
            if (std.mem.eql(u8, word, "unknown")) break :done .unknown;
            if (!std.mem.eql(u8, word, "sat")) {
                q.message = try std.fmt.allocPrint(a, "the solver's reply is not one: {s}", .{r1[0..@min(r1.len, 200)]});
                break :done .failed;
            }
            if (q.vars.len == 0) break :done .sat;
            buf.clearRetainingCapacity();
            try sym.writeGetValue(&buf.writer, q.vars);
            const r2 = p.ask(io, buf.written(), deadline) catch |e| break :done self.lost(io, q, e);
            defer self.gpa.free(r2);
            buf.clearRetainingCapacity();
            try buf.writer.print("sat\n{s}", .{r2});
            const ans = sym.parseReply(buf.written(), values) orelse {
                q.message = try std.fmt.allocPrint(a, "the solver's reply is not one: {s}", .{r2[0..@min(r2.len, 200)]});
                break :done .failed;
            };
            break :done switch (ans) {
                .sat => .sat,
                .unsat => .unsat,
                .unknown => .unknown,
            };
        };
        if (self.inc) |pp| pp.send(io, "(pop 1)\n") catch {
            pp.stop(io);
            self.inc = null;
        };
        return outcome;
    }

    /// The incremental solver did not answer: it goes (the next query
    /// starts another).
    fn lost(self: *Concolic, io: Io, q: *Query, e: anyerror) Outcome {
        if (self.inc) |p| p.stop(io);
        self.inc = null;
        return switch (e) {
            error.Timeout => .timeout,
            else => blk: {
                q.message = "the solver stopped answering";
                break :blk .failed;
            },
        };
    }

    /// Run `cmd` on the query's script, killed past `timeout_ms`.
    fn external(self: *Concolic, io: Io, q: *Query, cmd: []const u8, timeout_ms: u64, values: []u128, err: ?*Io.Writer) !Outcome {
        const a = self.qa();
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
        // Whether every answer can be trusted, and which cannot: a solver's
        // answer that failed ladybug's check, a sat answer that did not
        // replay (`unsoundQuery`).
        try jw.objectField("sound");
        try jw.write(self.sound());
        try jw.objectField("unsound");
        try jw.beginArray();
        for (self.queries.items, 0..) |*q, i| if (unsoundQuery(q)) try jw.write(i);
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

        try jw.objectField("search");
        if (self.result) |r| {
            try jw.beginObject();
            try jw.objectField("target");
            try agent_json.hex(&jw, r.target);
            try jw.objectField("symbol");
            if (syms) |sy| try sy.write(&jw, r.target) else try jw.write(null);
            try jw.objectField("sequence");
            try jw.beginArray();
            for (self.sequence()) |pc| try agent_json.hex(&jw, pc);
            try jw.endArray();
            try jw.objectField("reached");
            try jw.write(r.reached());
            try jw.objectField("stopped");
            try jw.write(switch (r.stopped) {
                .reached => "reached",
                .exhausted => "exhausted",
                .max_queries => "max-queries",
            });
            try jw.objectField("by_query");
            try jw.write(r.by);
            try jw.objectField("generation");
            try jw.write(if (r.reached()) r.generation else null);
            try jw.objectField("input");
            try jw.write(if (r.input_file.len > 0) r.input_file else null);
            try jw.objectField("console");
            try jw.write(if (r.console_file.len > 0) r.console_file else null);
            try jw.objectField("mem");
            if (r.reached()) try self.writeMem(&jw, r.mem) else try jw.write(null);
            try jw.objectField("retired");
            try jw.write(if (r.reached()) r.retired else null);
            try jw.objectField("runs");
            try jw.write(r.runs);
            try jw.objectField("expanded");
            try jw.write(r.expanded);
            try jw.objectField("loop_bound");
            try jw.write(self.loop_bound);
            try jw.objectField("max_queries");
            try jw.write(self.max_queries);
            // Every query's outcome, an answer's with its replay's.
            const t = self.tally();
            try jw.objectField("flips");
            try jw.beginObject();
            inline for (@typeInfo(Tally).@"struct".fields) |f| {
                try jw.objectField(f.name);
                try jw.write(@field(t, f.name));
            }
            try jw.endObject();
            try jw.endObject();
        } else try jw.write(null);

        // `--sym-mmio`: the models made, each with what it was made of.
        try jw.objectField("mmio");
        if (self.mmio) {
            try jw.beginObject();
            try jw.objectField("window");
            try jw.write(mmio_window);
            try jw.objectField("set_max");
            try jw.write(mmio_set_max);
            try jw.objectField("rounds");
            try jw.write(self.mmio_rounds);
            try jw.objectField("models");
            try jw.beginArray();
            for (self.mmio_models.items) |m| {
                try jw.beginObject();
                try jw.objectField("round");
                try jw.write(m.round);
                try jw.objectField("pc");
                try agent_json.hex(&jw, m.pc);
                try jw.objectField("symbol");
                if (syms) |sy| try sy.write(&jw, m.pc) else try jw.write(null);
                try jw.objectField("addr");
                try agent_json.hex(&jw, m.addr);
                try jw.objectField("reads");
                try jw.write(m.reads);
                try jw.objectField("conditions");
                try jw.write(m.conditions);
                try jw.objectField("mask");
                try agent_json.hex(&jw, m.mask);
                try jw.objectField("model");
                try jw.write(m.model.name());
                switch (m.model) {
                    .set => |vals| {
                        try jw.objectField("values");
                        try jw.beginArray();
                        for (vals) |v| try agent_json.hex(&jw, v);
                        try jw.endArray();
                    },
                    .bitextract => |be| {
                        try jw.objectField("bits");
                        try jw.write(be.bits);
                        try jw.objectField("shift");
                        try jw.write(be.shift);
                    },
                    .masked => |mk| {
                        try jw.objectField("bits_mask");
                        try agent_json.hex(&jw, mk);
                    },
                    else => {},
                }
                try jw.objectField("constants");
                try jw.write(m.constants);
                try jw.objectField("wait");
                try jw.write(m.wait);
                try jw.objectField("exit");
                if (m.exit) |v| try agent_json.hex(&jw, v) else try jw.write(null);
                try jw.objectField("stay");
                if (m.stay) |v| try agent_json.hex(&jw, v) else try jw.write(null);
                try jw.objectField("widened");
                try jw.write(m.widened);
                try jw.endObject();
            }
            try jw.endArray();
            try jw.endObject();
        } else try jw.write(null);
        try jw.endObject();
        try w.writeByte('\n');
    }

    /// The queries by outcome, a sat one by its replay's verdict.
    pub const Tally = struct {
        sat_reached: u64 = 0,
        sat_missed: u64 = 0,
        unsat: u64 = 0,
        unknown: u64 = 0,
        timeout: u64 = 0,
        no_solver: u64 = 0,
        failed: u64 = 0,
    };

    /// A query whose answer cannot be trusted: the solver's answer failed
    /// ladybug's own check or could not be read (`failed`), or a sat
    /// answer's replay did not take the branch the other way. Either is a
    /// bug -- the solver's or ladybug's -- whatever else the command found.
    pub fn unsoundQuery(q: *const Query) bool {
        return q.outcome == .failed or (q.outcome == .sat and (q.replay == null or q.replay.?.verdict != .reached));
    }

    /// No query was unsound (`unsoundQuery`).
    pub fn sound(self: *const Concolic) bool {
        for (self.queries.items) |*q| if (unsoundQuery(q)) return false;
        return true;
    }

    /// What the command comes to: `unsound` over everything (a lying
    /// solver caught, an answer that did not replay), then `unsolved` (the
    /// flip not answered and replayed, the target not reached), else `ok`.
    pub const Status = enum { ok, unsolved, unsound };

    pub fn status(self: *const Concolic) Status {
        if (!self.sound()) return .unsound;
        if (self.result) |r| return if (r.reached()) .ok else .unsolved;
        if (self.flip != null) {
            const q = if (self.queries.items.len > 0) &self.queries.items[0] else return .unsolved;
            return if (q.outcome == .sat and q.replay != null and q.replay.?.verdict == .reached) .ok else .unsolved;
        }
        return .ok;
    }

    pub fn tally(self: *const Concolic) Tally {
        var t: Tally = .{};
        for (self.queries.items) |q| switch (q.outcome) {
            .sat => if (q.replay != null and q.replay.?.verdict == .reached) {
                t.sat_reached += 1;
            } else {
                t.sat_missed += 1;
            },
            .unsat => t.unsat += 1,
            .unknown => t.unknown += 1,
            .timeout => t.timeout += 1,
            .no_solver => t.no_solver += 1,
            .failed => t.failed += 1,
            .not_reached, .not_symbolic, .duplicate => {},
        };
        return t;
    }

    /// The `mem` sources' bytes of an input whole (null without a `mem`
    /// source): each source's bytes at the start with `set` put in.
    fn writeMem(self: *Concolic, jw: *Stringify, set: []const MemByte) !void {
        if (self.mem_seed.items.len == 0) return jw.write(null);
        try jw.beginArray();
        var k: usize = 0;
        for (self.specs.items) |spec| switch (spec) {
            .mem => |m| {
                const seed = self.mem_seed.items[k];
                k += 1;
                const bytes = try self.gpa.dupe(u8, seed);
                defer self.gpa.free(bytes);
                for (set) |b| if (b.addr >= m.addr and b.addr - m.addr < m.len) {
                    bytes[@intCast(b.addr - m.addr)] = b.b;
                };
                try jw.beginObject();
                try jw.objectField("source");
                var buf: [96]u8 = undefined;
                var fw = Io.Writer.fixed(&buf);
                spec.format(&fw) catch {};
                try jw.write(fw.buffered());
                try jw.objectField("hex");
                const hex = try self.gpa.alloc(u8, bytes.len * 2);
                defer self.gpa.free(hex);
                for (bytes, 0..) |b, i| _ = std.fmt.bufPrint(hex[2 * i ..][0..2], "{x:0>2}", .{b}) catch unreachable;
                try jw.write(hex);
                try jw.endObject();
            },
            else => {},
        };
        try jw.endArray();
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
        try jw.objectField("generation");
        try jw.write(q.generation);
        try jw.objectField("parent");
        try jw.write(q.parent);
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
        try jw.objectField("mem");
        if (q.outcome == .sat) try self.writeMem(jw, q.mem) else try jw.write(null);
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
        for (q.pins) |it| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(jw, it.pc);
            try jw.objectField("symbol");
            if (syms) |sy| try sy.write(jw, it.pc) else try jw.write(null);
            try jw.objectField("why");
            try jw.write(@tagName(it.why));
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

/// `--sym-loop-bound`'s default: a branch's occurrences past 8 are not
/// flipped.
pub const default_loop_bound: u32 = 8;
/// `--sym-max-queries`'s default.
pub const default_max_queries: u32 = 1000;

/// What a target search (`--sym-target`) found.
pub const SearchResult = struct {
    target: u64,
    stopped: enum { reached, exhausted, max_queries } = .exhausted,
    /// The query whose answer reached it (null: the seed did, or nothing).
    by: ?usize = null,
    /// The reaching input's generation (the seed's is 0).
    generation: u32 = 0,
    /// The reaching input, as files (`DIR/target-input.bin`, ...).
    input_file: []const u8 = "",
    console_file: []const u8 = "",
    mem: []const Concolic.MemByte = &.{},
    /// Inputs run (the seed's first run included), and expanded.
    runs: u64 = 0,
    expanded: u64 = 0,
    /// The retired count where the reaching run stopped.
    retired: u64 = 0,

    pub fn reached(r: SearchResult) bool {
        return r.stopped == .reached;
    }
};

/// One solver process for a command's queries, on its stdin and stdout:
/// each query a `push`, its assertions, `check-sat` (and `get-value`), an
/// `echo` of a marker that ends the reply, and a `pop`. Its own process
/// group, killed whole at the end.
pub const Incremental = struct {
    gpa: Allocator,
    child: std.process.Child,
    pgid: std.posix.pid_t,
    mr_buf: Io.File.MultiReader.Buffer(1) = undefined,
    mr: Io.File.MultiReader = undefined,

    const marker = "ladybug-reply-end";

    pub fn start(gpa: Allocator, io: Io, argv: []const []const u8) !*Incremental {
        const self = try gpa.create(Incremental);
        errdefer gpa.destroy(self);
        const child = try std.process.spawn(io, .{
            .argv = argv,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .ignore,
            .pgid = 0,
        });
        self.* = .{ .gpa = gpa, .child = child, .pgid = child.id.? };
        self.mr.init(gpa, io, self.mr_buf.toStreams(), &.{self.child.stdout.?});
        errdefer self.stop(io);
        try self.send(io, sym.script_header);
        return self;
    }

    pub fn send(self: *Incremental, io: Io, text: []const u8) !void {
        try self.child.stdin.?.writeStreamingAll(io, text);
    }

    /// Send `text`, then the marker's `echo`: the reply is what comes
    /// before the marker's line (the caller frees it).
    pub fn ask(self: *Incremental, io: Io, text: []const u8, deadline: Io.Timeout) ![]u8 {
        try self.send(io, text);
        try self.send(io, "(echo \"" ++ marker ++ "\")\n");
        const r = self.mr.reader(0);
        var scanned: usize = 0;
        while (true) {
            const got = r.buffered();
            // A line that is the marker (z3 prints it bare, others quoted).
            while (std.mem.indexOfScalarPos(u8, got, scanned, '\n')) |nl| {
                const line = std.mem.trim(u8, got[scanned..nl], " \t\r\"");
                if (std.mem.eql(u8, line, marker)) {
                    const reply = try self.gpa.dupe(u8, got[0..scanned]);
                    r.toss(nl + 1);
                    return reply;
                }
                scanned = nl + 1;
            }
            if (got.len > 1 << 20) return error.StreamTooLong;
            self.mr.fill(64, deadline) catch |e| switch (e) {
                error.EndOfStream => return error.SolverExited,
                else => |x| return x,
            };
            if (self.mr.streams.contexts()[0].err != null and r.buffered().len == got.len) return error.SolverExited;
        }
    }

    /// Kill it (its group) and free it.
    pub fn stop(self: *Incremental, io: Io) void {
        self.mr.deinit();
        std.posix.kill(-self.pgid, .KILL) catch {};
        self.child.kill(io);
        self.gpa.destroy(self);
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
    // Whatever is left of the group goes, however this ends -- the group
    // first, while its leader is not yet reaped (until then its id cannot
    // be another group's), then the leader reaped. Once `wait` has reaped
    // it the group is not signalled again: the id may be reused.
    defer if (child.id != null) {
        std.posix.kill(-pgid, .KILL) catch {};
        child.kill(io);
    };

    var mr_buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(gpa, io, mr_buf.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer mr.deinit();
    while (mr.fill(64, deadline)) |_| {
        if (mr.reader(0).buffered().len > 1 << 20 or mr.reader(1).buffered().len > 1 << 20) return error.StreamTooLong;
    } else |e| switch (e) {
        error.EndOfStream => {},
        // The group, grandchildren too, goes in the `defer`.
        error.Timeout => return error.Timeout,
        else => |x| return x,
    }
    try mr.checkAnyError();
    // The answer is in: what the solver left running goes before it is
    // reaped.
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
    const e1 = Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 2, .by = .access }}, 2, 0x0fa5).?;
    const v1 = try offsets(&x, e1);
    defer testing.allocator.free(v1);
    try testing.expectEqualSlices(u64, &.{ 4, 5 }, v1);
    // Not its value: refused.
    try testing.expect(Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 2, .by = .access }}, 2, 0x1234) == null);
    // A bit-band window's, a device's, the interrupt trigger's, an
    // injection's: never a load's value.
    for ([_]InputStream.Consumer{ .bitband, .device, .irq, .inject }) |by|
        try testing.expect(Concolic.credit(&x, &data, 0, &.{T{ .pos = 0, .len = 1, .by = by }}, 1, 0x11) == null);
    // Two takes, one a window's: refused.
    try testing.expect(Concolic.credit(&x, &data, 0, &.{ T{ .pos = 0, .len = 1, .by = .bitband }, T{ .pos = 1, .len = 1, .by = .access } }, 1, 0x22) == null);
    // A page-crossing access, a byte a part.
    const e2 = Concolic.credit(&x, &data, 0, &.{ T{ .pos = 0, .len = 1, .by = .access }, T{ .pos = 1, .len = 1, .by = .access } }, 2, 0x2211).?;
    try testing.expectEqual(@as(u128, 0x2211), x.cur(e2));
    // bitextract: 4 bits of 0xa5 shifted by 3 = 0x28.
    const e3 = Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .bitextract = .{ .bits = 4, .shift = 3 } } }}, 4, 0x28).?;
    try testing.expectEqual(@as(u8, 32), x.width(e3));
    // masked 0x8101: 0xa5's low three bits (1, 0, 1) onto bits 0, 8, 15.
    const e4 = Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .masked = 0x8101 } }}, 2, 0x8001).?;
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
    // A set model's index (S4): the byte modulo the count picks the
    // value -- 0xa5 % 3 = 0, 0x10 -- and under another input another.
    const vs3 = [_]u64{ 0x10, 7, 0x30 };
    const e5 = Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .set = &vs3 } }}, 4, 0x10).?;
    try testing.expectEqual(@as(u128, 0x10), x.cur(e5));
    const ids5 = try x.cone(testing.allocator, &.{e5});
    defer testing.allocator.free(ids5);
    const vals5 = try testing.allocator.alloc(u128, ids5.len);
    defer testing.allocator.free(vals5);
    for (x.vars.items, 0..) |v, i| assign[i] = if (v.offset == 4) 0x04 else v.cur;
    x.evalCone(ids5, vals5, &assign, struct {
        fn f(a: *[16]u128, i: u32) u128 {
            return a[i];
        }
    }.f);
    try testing.expectEqual(@as(u128, 7), vals5[sym.Exprs.indexIn(ids5, e5)]);
    // Not its value, or no values: refused.
    try testing.expect(Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .set = &vs3 } }}, 4, 7) == null);
    try testing.expect(Concolic.credit(&x, &data, 0, &.{T{ .pos = 4, .len = 1, .by = .model, .xform = .{ .set = &.{} } }}, 4, 0) == null);
}

/// A process's state letter from `/proc/PID/stat` (`R`, `S`, `Z`, ...), or
/// null if there is no such process. Read with `read` until the end: a
/// proc file's size is 0, so a read sized by it (`readFileAlloc`) gets
/// nothing -- which the test below once took for a live process whenever
/// the zombie had not been reaped yet (a loaded host).
fn procState(pid: std.posix.pid_t) ?u8 {
    const linux = std.os.linux;
    var pbuf: [64]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pbuf, "/proc/{d}/stat", .{pid}) catch return null;
    const rc = linux.open(path.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var buf: [1024]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        switch (linux.errno(r)) {
            .SUCCESS => if (r == 0) break else {
                n += r;
            },
            .INTR => continue,
            // Gone between the open and the read.
            else => return null,
        }
    }
    const st = buf[0..n];
    const close = std.mem.lastIndexOfScalar(u8, st, ')') orelse return null;
    return if (st.len > close + 2) st[close + 2] else null;
}

test "procState reads a live process's and a zombie's state" {
    const io = testing.io;
    try testing.expect(procState(std.os.linux.getpid()) != null);
    var child = try std.process.spawn(io, .{ .argv = &.{ "sh", "-c", "exit 0" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const pid = child.id.?;
    // Exited, not yet reaped: a zombie (up to 30 s on a loaded host).
    var st: ?u8 = null;
    for (0..3000) |_| {
        st = procState(pid);
        if (st == 'Z') break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expectEqual(@as(?u8, 'Z'), st);
    _ = try child.wait(io);
    try testing.expectEqual(@as(?u8, null), procState(pid));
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
        // Each step fails with its own error, said on stderr: the test
        // runner prints neither the error's name nor the test's own frame.
        if (runSolver(testing.allocator, io, &.{ "sh", "-c", script }, ms)) |res| {
            testing.allocator.free(res.stdout);
            testing.allocator.free(res.stderr);
            std.debug.print("the wrapper ({d} ms): not timed out\n", .{ms});
            return error.WrapperNotTimedOut;
        } else |e| if (e != error.Timeout) {
            std.debug.print("the wrapper ({d} ms): runSolver: {t}\n", .{ ms, e });
            return e;
        }
        const t = tmp.dir.readFileAlloc(io, "pid", testing.allocator, .limited(64)) catch continue;
        if (std.mem.trim(u8, t, " \n").len != 0) break t;
        testing.allocator.free(t);
    } else {
        std.debug.print("the wrapper never wrote its child's pid\n", .{});
        return error.WrapperNeverStarted;
    };
    defer testing.allocator.free(text);
    const pid = std.fmt.parseInt(std.posix.pid_t, std.mem.trim(u8, text, " \n"), 10) catch {
        std.debug.print("the wrapper's pid file: '{s}'\n", .{text});
        return error.WrapperPidUnreadable;
    };
    // Gone, or a zombie waiting for its new parent to reap it (up to 30 s
    // on a loaded host; the loop ends as soon as it is).
    var dead = false;
    for (0..3000) |_| {
        const st = procState(pid) orelse {
            dead = true;
            break;
        };
        if (st == 'Z' or st == 'X') {
            dead = true;
            break;
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if (!dead) {
        std.debug.print("the wrapper's child {d} is still running (state {c})\n", .{ pid, procState(pid) orelse '?' });
        return error.WrapperChildSurvived;
    }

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
    return testSessionWith(tmp, code, input, false);
}

/// `mmio_registry`: the MMIO model registry, as --sym-mmio's run has.
fn testSessionWith(tmp: *std.testing.TmpDir, code: []const u8, input: []const u8, mmio_registry: bool) !*Session {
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
        .mmio_registry = mmio_registry,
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

test "--sym-mmio: a status-bit wait is solved to its exit, the data register to the constant it is compared with" {
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r0, [r3]          ; SR: wait for bit 5
    // 0x104 lsls r1, r0, #26
    // 0x106 bpl 0x102
    // 0x108 ldr r0, [r3, #4]      ; DR
    // 0x10a cmp r0, #0x41
    // 0x10c beq 0x112
    // 0x10e b .
    // 0x110 nop
    // 0x112 b .                   ; past both
    // 0x114 .word 0x40000000
    const code = thumb(&.{ 0x4B04, 0x6818, 0x0681, 0xD5FC, 0x6858, 0x2841, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0x0000, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{0} ** 64;
    const s = try testSessionWith(&tmp, &code, &input, true);
    defer s.destroy();
    var c = try Concolic.init(testing.allocator, s);
    defer c.deinit();
    c.mmio = true;
    c.input = &input;
    try c.prepare();
    try c.attach();
    // The all-zero seed spins in the wait until the input runs out.
    _ = try s.run(200);
    try c.ranFirst();
    try testing.expect(s.programCounter() != 0x112);
    try c.mmioRounds(200);
    try testing.expectEqual(@as(usize, 2), c.mmio_models.items.len);
    const sr = c.mmio_models.items[0];
    try testing.expectEqual(@as(u64, 0x102), sr.pc);
    try testing.expect(sr.wait);
    try testing.expectEqual(@as(u64, 0x20), sr.mask);
    // The value that leaves the wait first (a zero byte picks it), then
    // the one that stays.
    try testing.expectEqualSlices(u64, &.{ 0x20, 0 }, sr.model.set);
    const dr = c.mmio_models.items[1];
    try testing.expectEqual(@as(u64, 0x108), dr.pc);
    try testing.expect(!dr.wait);
    try testing.expectEqualSlices(u64, &.{0x41}, dr.model.set);
    const reg = s.sys.space.models.?;
    try testing.expect(reg.bySym(.{ .pc = 0x102, .addr = 0x4000_0000 }) and reg.bySym(.{ .pc = 0x108, .addr = 0x4000_0004 }));
    // The last run, the models frozen, is the zero seed's: past both.
    try testing.expectEqual(@as(u64, 0x112), s.programCounter());
}

test "--sym-mmio: the registry's inference is the query's to switch off, and is given back" {
    // The wait and compare of the test above. A machine whose registry
    // was there before the query (`--mmio-models`, a C API machine's
    // own) infers afterwards as it did before.
    const code = thumb(&.{ 0x4B04, 0x6818, 0x0681, 0xD5FC, 0x6858, 0x2841, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0x0000, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{0} ** 64;
    const s = try testSessionWith(&tmp, &code, &input, true);
    defer s.destroy();
    const reg = s.sys.space.models.?;
    try testing.expect(reg.infer and reg.infer_values);
    {
        var c = try Concolic.init(testing.allocator, s);
        defer c.deinit();
        c.mmio = true;
        c.input = &input;
        try c.prepare();
        try testing.expect(!reg.infer_values);
        try c.attach();
        _ = try s.run(200);
        try c.ranFirst();
        try c.mmioRounds(200);
        try testing.expect(!reg.infer);
    }
    try testing.expect(reg.infer and reg.infer_values);
}

test "--sym-mmio: a helper's read that two waits share gets each wait's exit" {
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r4, =0x121        ; the helper
    // 0x104 blx r4                ; wait for bit 1
    // 0x106 lsls r1, r0, #30
    // 0x108 bpl 0x104
    // 0x10a blx r4                ; then for bit 0
    // 0x10c lsls r1, r0, #31
    // 0x10e bpl 0x10a
    // 0x110 b .                   ; past both
    // 0x112 nop
    // 0x114 .word 0x40000000, 0x121
    // 0x11c nop; nop
    // 0x120 ldr r0, [r3]          ; the one read site
    // 0x122 bx lr
    const code = thumb(&.{ 0x4B04, 0x4C05, 0x47A0, 0x0781, 0xD5FC, 0x47A0, 0x07C1, 0xD5FC, 0xE7FE, 0xBF00, 0x0000, 0x4000, 0x0121, 0x0000, 0xBF00, 0xBF00, 0x6818, 0x4770 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{0} ** 64;
    const s = try testSessionWith(&tmp, &code, &input, true);
    defer s.destroy();
    var c = try Concolic.init(testing.allocator, s);
    defer c.deinit();
    c.mmio = true;
    c.input = &input;
    try c.prepare();
    try c.attach();
    _ = try s.run(400);
    try c.ranFirst();
    try c.mmioRounds(400);
    // The first wait's set, {2, 0}, cannot leave the second: widened by
    // its exit, 1, and the two together first.
    try testing.expectEqual(@as(usize, 2), c.mmio_models.items.len);
    try testing.expectEqualSlices(u64, &.{ 0x2, 0 }, c.mmio_models.items[0].model.set);
    const w = c.mmio_models.items[1];
    try testing.expect(w.widened and w.wait);
    try testing.expectEqual(@as(?u64, 1), w.exit);
    try testing.expectEqualSlices(u64, &.{ 0x3, 0x2, 0x1, 0 }, w.model.set);
    try testing.expectEqual(@as(u64, 0x110), s.programCounter());
}

const zero64 = [_]u8{0} ** 64;

/// `--sym-mmio`'s rounds over `code` from the all-zero seed.
fn mmioRun(tmp: *std.testing.TmpDir, code: []const u8, budget: u64) !struct { s: *Session, c: *Concolic } {
    const s = try testSessionWith(tmp, code, &zero64, true);
    errdefer s.destroy();
    const c = try testing.allocator.create(Concolic);
    errdefer testing.allocator.destroy(c);
    c.* = try Concolic.init(testing.allocator, s);
    errdefer c.deinit();
    c.mmio = true;
    c.input = &zero64;
    try c.prepare();
    try c.attach();
    _ = try s.run(budget);
    try c.ranFirst();
    try c.mmioRounds(budget);
    return .{ .s = s, .c = c };
}

test "--sym-mmio: a line reader's range test is no wait, and its read keeps every value a branch tests" {
    // sym_line.c's loop (PLAN.md M33 FT-13 S4's proofreading):
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r0, [r3]          ; DR
    // 0x104 uxtb r0, r0
    // 0x106 cmp r0, #0x0a
    // 0x108 beq 0x114             ; a line
    // 0x10a subs r0, #0x30
    // 0x10c cmp r0, #9
    // 0x10e bhi 0x102             ; not a digit: read again
    // 0x110 nop                   ; a digit
    // 0x112 b 0x102
    // 0x114 b .
    // 0x116 nop
    // 0x118 .word 0x40000000
    const code = thumb(&.{ 0x4B05, 0x6818, 0xB2C0, 0x280A, 0xD004, 0x3830, 0x2809, 0xD8F8, 0xBF00, 0xE7F6, 0xE7FE, 0xBF00, 0x0000, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try mmioRun(&tmp, &code, 400);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    const c = r.c;
    // The loop goes back through the range test, so its outcome is the
    // wait's stay; S4 solved its exit alone, `set [0x30, 0]`, 0x0a gone.
    // The line's compare (recognised through the `uxtb`) keeps its
    // constant: each branch both ways.
    try testing.expectEqual(@as(usize, 1), c.mmio_models.items.len);
    const dr = c.mmio_models.items[0];
    try testing.expectEqual(@as(u64, 0x102), dr.pc);
    try testing.expect(dr.wait);
    try testing.expectEqual(@as(u32, 1), dr.constants);
    try testing.expectEqualSlices(u64, &.{ 0x30, 0x0a, 0 }, dr.model.set);
    // An index byte at a time under the model: a digit, neither, a line.
    try c.runInput(.{ .input = &.{ 0, 2, 1 }, .console = "" }, 400);
    try testing.expectEqual(@as(u64, 0x114), r.s.programCounter());
}

test "--sym-mmio: a wait with an error bit tested on the way keeps the error's value" {
    // A TWI-style poll: each read tests NACK (bit 8), then RXRDY (bit 2).
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r0, [r3]          ; SR
    // 0x104 lsls r1, r0, #23
    // 0x106 bmi 0x110             ; NACK: an error
    // 0x108 lsls r1, r0, #29
    // 0x10a bpl 0x102             ; RXRDY not yet: read again
    // 0x10c b .                   ; received
    // 0x10e nop
    // 0x110 b .                   ; the error
    // 0x112 nop
    // 0x114 .word 0x40000000
    const code = thumb(&.{ 0x4B04, 0x6818, 0x05C1, 0xD403, 0x0741, 0xD5FA, 0xE7FE, 0xBF00, 0xE7FE, 0xBF00, 0x0000, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try mmioRun(&tmp, &code, 400);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    try testing.expectEqual(@as(usize, 1), r.c.mmio_models.items.len);
    const sr = r.c.mmio_models.items[0];
    try testing.expect(sr.wait);
    // The exit, the error bit's value (S4 left it out), the stay.
    try testing.expectEqualSlices(u64, &.{ 0x4, 0x100, 0 }, sr.model.set);
    try testing.expectEqual(@as(u64, 0x10c), r.s.programCounter());
}

test "--sym-mmio: a compare of the read's low byte is a set of its constant" {
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r0, [r3]
    // 0x104 uxtb r0, r0           ; (uint8_t)DR == 0x41
    // 0x106 cmp r0, #0x41
    // 0x108 beq 0x10e
    // 0x10a b .
    // 0x10c nop
    // 0x10e b .
    // 0x110 .word 0x40000000
    const code = thumb(&.{ 0x4B03, 0x6818, 0xB2C0, 0x2841, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0x0000, 0x4000 });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try mmioRun(&tmp, &code, 200);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    try testing.expectEqual(@as(usize, 1), r.c.mmio_models.items.len);
    try testing.expectEqualSlices(u64, &.{0x41}, r.c.mmio_models.items[0].model.set);
    try testing.expectEqual(@as(u64, 0x10e), r.s.programCounter());
}

test "--sym-mmio: a wait's set keeps every constant its site is compared with" {
    // 0x100 ldr r3, =0x40000000
    // 0x102 ldr r4, =0x139        ; the helper
    // 0x104 blx r4                ; a dispatch: 1 to 7
    // 0x106 cmp r0, #1; beq 0x12a ... 0x11e cmp r0, #7; beq 0x12a
    // 0x122 blx r4                ; then a wait for bit 5
    // 0x124 lsls r1, r0, #26
    // 0x126 bpl 0x122
    // 0x128 b .                   ; past the wait
    // 0x12a b .                   ; a command
    // 0x12c .word 0x40000000, 0x139
    // 0x134 nop; nop
    // 0x138 ldr r0, [r3]          ; the one read site
    // 0x13a bx lr
    const code = thumb(&.{
        0x4B0A, 0x4C0B, 0x47A0, 0x2801, 0xD00F, 0x2802, 0xD00D, 0x2803, 0xD00B, 0x2804, 0xD009,
        0x2805, 0xD007, 0x2806, 0xD005, 0x2807, 0xD003, 0x47A0, 0x0681, 0xD5FC, 0xE7FE, 0xE7FE,
        0x0000, 0x4000, 0x0139, 0x0000, 0xBF00, 0xBF00, 0x6818, 0x4770,
    });
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try mmioRun(&tmp, &code, 400);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    try testing.expectEqual(@as(usize, 1), r.c.mmio_models.items.len);
    const w = r.c.mmio_models.items[0];
    try testing.expect(w.wait);
    // The exit first, the seven constants (S4 kept six), the stay last.
    try testing.expectEqualSlices(u64, &.{ 0x20, 1, 2, 3, 4, 5, 6, 7, 0 }, w.model.set);
    try testing.expectEqual(@as(u32, 7), w.constants);
    try testing.expectEqual(@as(u64, 0x128), r.s.programCounter());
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

/// 0x100 ldr r3, =0x40000000
/// 0x102 ldrb r0, [r3]         ; fuzz[0]
/// 0x104 cmp r0, #0x41
/// 0x106 bne 0x112
/// 0x108 ldrb r1, [r3]         ; fuzz[1], read only past the first check
/// 0x10a cmp r1, #0x42
/// 0x10c bne 0x112
/// 0x10e b 0x114
/// 0x110 nop
/// 0x112 b .                   ; fail
/// 0x114 b .                   ; the target
/// 0x118 .word 0x40000000
const two_checks = thumb(&.{ 0x4B05, 0x7818, 0x2841, 0xD104, 0x7819, 0x2942, 0xD101, 0xE001, 0xBF00, 0xE7FE, 0xE7FE, 0xBF00, 0x0000, 0x4000 });

/// A target search over `two_checks` from an all-zero input.
const Searched = struct { s: *Session, c: *Concolic };

fn searchTwoChecks(tmp: *std.testing.TmpDir, target: u64, max_queries: u32) !Searched {
    return searchTwoChecksSeq(tmp, &.{target}, max_queries);
}

fn searchTwoChecksSeq(tmp: *std.testing.TmpDir, seq: []const u64, max_queries: u32) !Searched {
    const input = [_]u8{0} ** 4;
    const s = try testSession(tmp, &two_checks, &input);
    errdefer s.destroy();
    const c = try testing.allocator.create(Concolic);
    errdefer testing.allocator.destroy(c);
    c.* = try Concolic.init(testing.allocator, s);
    errdefer c.deinit();
    try c.addSource(.fuzz);
    c.target = seq[seq.len - 1];
    if (seq.len > 1) c.seq = seq;
    c.max_queries = max_queries;
    c.input = &input;
    try c.prepare();
    try c.attach();
    _ = try s.run(40);
    try c.ranFirst();
    const dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer testing.allocator.free(dir);
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    _ = try c.searchTarget(testing.io, dir, .none, 1000, 40, &ew);
    return .{ .s = s, .c = c };
}

test "the target search reaches a target two generations away, every answer replayed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try searchTwoChecks(&tmp, 0x114, default_max_queries);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    const res = r.c.result.?;
    try testing.expect(res.reached());
    // The first answer passes the first check; the second, from its run,
    // the second check.
    try testing.expectEqual(@as(u32, 2), res.generation);
    try testing.expectEqual(@as(?usize, 1), res.by);
    const t = r.c.tally();
    try testing.expectEqual(@as(u64, 2), t.sat_reached);
    try testing.expectEqual(@as(u64, 0), t.sat_missed + t.failed);
    const got = try tmp.dir.readFileAlloc(testing.io, "target-input.bin", testing.allocator, .limited(64));
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &.{ 0x41, 0x42, 0, 0 }, got);
    // The machine is left where the reaching run stopped: at the target.
    try testing.expectEqual(@as(u64, 0x114), r.s.programCounter());
}

test "a target inside a block stops the run on it" {
    // 0x10a, the second compare: inside the block that starts at 0x108.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try searchTwoChecks(&tmp, 0x10a, default_max_queries);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    try testing.expect(r.c.result.?.reached());
    try testing.expectEqual(@as(u32, 1), r.c.result.?.generation);
    try testing.expectEqual(@as(u64, 0x10a), r.s.programCounter());
}

test "a target reached through a sequence, in its order only" {
    for ([_][2]u64{ .{ 0x108, 0x114 }, .{ 0x114, 0x108 } }, [_]bool{ true, false }) |seq, want| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const r = try searchTwoChecksSeq(&tmp, &seq, default_max_queries);
        defer {
            r.c.deinit();
            testing.allocator.destroy(r.c);
            r.s.destroy();
        }
        try testing.expectEqual(want, r.c.result.?.reached());
        if (want) {
            try testing.expectEqual(@as(u32, 2), r.c.result.?.generation);
            try testing.expectEqual(@as(u64, 0x114), r.s.programCounter());
        } else try testing.expect(r.c.result.?.stopped == .exhausted);
    }
}

test "the target search stops at --sym-max-queries" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try searchTwoChecks(&tmp, 0x114, 1);
    defer {
        r.c.deinit();
        testing.allocator.destroy(r.c);
        r.s.destroy();
    }
    try testing.expect(!r.c.result.?.reached());
    try testing.expect(r.c.result.?.stopped == .max_queries);
    try testing.expectEqual(@as(usize, 1), r.c.queries.items.len);
}

test "an incremental solver answers each query between push and pop, and is killed past its timeout" {
    const io = testing.io;
    // A stand-in that says unsat to every check-sat and echoes the marker.
    const fake = "while IFS= read -r l; do case \"$l\" in *check-sat*) echo unsat;; *'(echo '*) echo '\"ladybug-reply-end\"';; esac; done";
    const p = try Incremental.start(testing.allocator, io, &.{ "sh", "-c", fake });
    const far: Io.Timeout = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(20000), .clock = .awake } }).toDeadline(io);
    for (0..3) |_| {
        const r = try p.ask(io, "(push 1)\n(assert true)\n(check-sat)\n", far);
        defer testing.allocator.free(r);
        try testing.expectEqualStrings("unsat\n", r);
        try p.send(io, "(pop 1)\n");
    }
    p.stop(io);
    // One that never answers: a timeout, not a hang.
    const mute = try Incremental.start(testing.allocator, io, &.{ "sh", "-c", "cat >/dev/null" });
    defer mute.stop(io);
    const soon: Io.Timeout = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } }).toDeadline(io);
    try testing.expectError(error.Timeout, mute.ask(io, "(check-sat)\n", soon));
    // One that exits: said so.
    const gone = try Incremental.start(testing.allocator, io, &.{ "sh", "-c", "read l; exit 0" });
    defer gone.stop(io);
    try testing.expectError(error.SolverExited, gone.ask(io, "(check-sat)\n", far));
}

/// 0x100 ldr r3, =0x40000000
/// 0x102 ldrb r0, [r3]         ; fuzz[0]
/// 0x104 cmp r0, #0x41
/// 0x106 bne 0x10a             ; a check the target does not need
/// 0x108 nop
/// 0x10a ldrb r1, [r3]         ; fuzz[1]
/// 0x10c cmp r1, #0x42
/// 0x10e bne 0x114
/// 0x110 b 0x116
/// 0x112 nop
/// 0x114 b .                   ; fail
/// 0x116 b .                   ; the target
/// 0x118 .word 0x40000000
const independent_checks = thumb(&.{ 0x4B05, 0x7818, 0x2841, 0xD100, 0xBF00, 0x7819, 0x2942, 0xD101, 0xE001, 0xBF00, 0xE7FE, 0xE7FE, 0x0000, 0x4000 });

test "a solver that lies is caught as failed, and the search that still reaches its target is not sound" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    const dir = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer gpa.free(dir);
    // A stand-in solver (a process per query, the script its argument):
    // its first answer sets every variable to 0x00 -- the seed's values,
    // which cannot take the flipped branch the other way -- the rest to
    // 0x42, the second check's byte.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "liar.sh", .data =
        \\d=$(dirname "$1"); n=$(cat "$d/count" 2>/dev/null || echo 0); echo $((n+1)) > "$d/count"
        \\if [ "$n" = 0 ]; then v=00; else v=42; fi
        \\printf 'sat\n('
        \\for x in $(grep -o 'declare-const v[0-9]*' "$1" | cut -d' ' -f2); do printf '(%s #x%s)' "$x" "$v"; done
        \\printf ')\n'
        \\
    });
    const cmd = try std.fmt.allocPrint(gpa, "sh {s}/liar.sh", .{dir});
    defer gpa.free(cmd);
    const input = [_]u8{0} ** 4;
    const s = try testSession(&tmp, &independent_checks, &input);
    defer s.destroy();
    var c = try Concolic.init(gpa, s);
    defer c.deinit();
    try c.addSource(.fuzz);
    c.target = 0x116;
    c.input = &input;
    try c.prepare();
    try c.attach();
    _ = try s.run(40);
    try c.ranFirst();
    try testing.expect(c.sound());
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const res = try c.searchTarget(testing.io, dir, .{ .cmd = cmd }, 10_000, 40, &ew);
    // Reached by the second answer; the first, the lie, caught.
    try testing.expect(res.reached());
    const t = c.tally();
    try testing.expectEqual(@as(u64, 1), t.failed);
    try testing.expectEqual(@as(u64, 1), t.sat_reached);
    try testing.expect(!c.sound());
    try testing.expectEqual(Concolic.Status.unsound, c.status());
    // The report says so at its top.
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try c.writeJson(&out.writer, null, "fw.bin");
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const o = parsed.value.object;
    try testing.expectEqual(false, o.get("sound").?.bool);
    const un = o.get("unsound").?.array.items;
    try testing.expectEqual(@as(usize, 1), un.len);
    try testing.expectEqual(@as(i64, 0), un[0].integer);
}

test "a search from a machine already stopped on its target is reached by the seed at 0 instructions, the machine left there" {
    // The machine stopped on 0x108 by a stop at a pc (as the C API's
    // `lb_run_to` and the MCP's `run until_pc` leave it): the engine's
    // next run goes straight into the block there.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{ 0x41, 0x42, 0, 0 };
    const s = try testSession(&tmp, &two_checks, &input);
    defer s.destroy();
    s.setStopAt(0x108);
    _ = try s.run(40);
    s.setStopAt(null);
    try testing.expectEqual(@as(u64, 0x108), s.programCounter());
    const before = s.retired();
    var c = try Concolic.init(testing.allocator, s);
    defer c.deinit();
    try c.addSource(.fuzz);
    c.target = 0x108;
    c.input = s.sys.space.input.data;
    try c.prepare();
    try c.attach();
    _ = try s.run(40);
    try c.ranFirst();
    const dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer testing.allocator.free(dir);
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const res = try c.searchTarget(testing.io, dir, .none, 1000, 40, &ew);
    try testing.expect(res.reached());
    try testing.expectEqual(@as(?usize, null), res.by);
    try testing.expectEqual(before, res.retired);
    try testing.expectEqual(before, s.retired());
    try testing.expectEqual(@as(u64, 0x108), s.programCounter());
}

test "a mem source's reaching input is reported whole, and each query names its parent" {
    // `two_checks` over RAM: the bytes at 0x20000000 and 0x20000001.
    var code = two_checks;
    std.mem.writeInt(u16, code[0x08..0x0a], 0x7859, .little); // ldrb r1, [r3, #1]
    std.mem.writeInt(u16, code[0x1a..0x1c], 0x2000, .little); // .word 0x20000000
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    const input = [_]u8{0} ** 4;
    const s = try testSession(&tmp, &code, &input);
    defer s.destroy();
    var c = try Concolic.init(gpa, s);
    defer c.deinit();
    try c.addSource(.{ .mem = .{ .addr = 0x2000_0000, .len = 2 } });
    c.target = 0x114;
    c.input = &input;
    try c.prepare();
    try c.attach();
    _ = try s.run(40);
    try c.ranFirst();
    const dir = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer gpa.free(dir);
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const res = try c.searchTarget(testing.io, dir, .none, 1000, 40, &ew);
    try testing.expect(res.reached());
    try testing.expectEqual(@as(u32, 2), res.generation);
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try c.writeJson(&out.writer, null, "fw.bin");
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const o = parsed.value.object;
    const search = o.get("search").?.object;
    // The reaching input: the source's bytes whole.
    const mem = search.get("mem").?.array.items;
    try testing.expectEqual(@as(usize, 1), mem.len);
    try testing.expectEqualStrings("mem:0x20000000+2", mem[0].object.get("source").?.string);
    try testing.expectEqualStrings("4142", mem[0].object.get("hex").?.string);
    // Generation 2's answer: its parent the first answer, whose parent is
    // the seed (null); each answer's mem input whole.
    const qs = o.get("queries").?.array.items;
    const by: usize = @intCast(search.get("by_query").?.integer);
    const q2 = qs[by].object;
    const parent: usize = @intCast(q2.get("parent").?.integer);
    try testing.expect(qs[parent].object.get("parent").? == .null);
    try testing.expectEqualStrings("4142", q2.get("mem").?.array.items[0].object.get("hex").?.string);
    try testing.expectEqualStrings("4100", qs[parent].object.get("mem").?.array.items[0].object.get("hex").?.string);
}

test "the fuzz source on a machine whose unmapped reads do not take the fuzz input is refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = [_]u8{0} ** 4;
    const s = try testSession(&tmp, &two_checks, &input);
    defer s.destroy();
    s.sys.space.policy = .log;
    var c = try Concolic.init(testing.allocator, s);
    defer c.deinit();
    try c.addSource(.fuzz);
    c.input = &input;
    try testing.expectError(error.FuzzWithoutFuzzPolicy, c.prepare());
    // A mem source is not.
    var c2 = try Concolic.init(testing.allocator, s);
    defer c2.deinit();
    try c2.addSource(.{ .mem = .{ .addr = 0x2000_0000, .len = 2 } });
    try c2.prepare();
}

// -- a fuzzer's hand-off (S5) --------------------------------------------------

const fuzz_mod = @import("../fuzz/fuzz.zig");

/// The fuzzer's exec as a hand-off's runner, the execs counted.
const TestRunner = struct {
    fz: *fuzz_mod.Fuzzer,
    execs: u32 = 0,
    new_edges: usize = 0,

    fn run(ctx: *anyopaque, input: []const u8) anyerror!void {
        const self: *TestRunner = @ptrCast(@alignCast(ctx));
        self.execs += 1;
        self.new_edges = (try self.fz.exec(input)).new_edges;
    }
};

test "a hand-off expands a queue entry through the fuzzer's exec: each answer a child, replayed, bound past its branch" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    const input = [_]u8{0} ** 4;
    const s = try testSession(&tmp, &two_checks, &input);
    defer s.destroy();
    const fz = try s.fuzzer(.{ .max_insns = 40 });
    defer fz.destroy();
    try fz.prime();
    var run: TestRunner = .{ .fz = fz };
    var c = try Concolic.init(gpa, s);
    defer c.deinit();
    c.runner = .{ .ctx = &run, .run = TestRunner.run };
    try c.addSource(.fuzz);
    try c.prepare();
    // No capture of the session: the runs start from the fuzzer's snapshot.
    try testing.expect(c.start == null);
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);

    // The seed: one symbolic branch (the first check; the second byte is
    // read only past it), one answer.
    const ex = try c.expandBegin(testing.io, "", &input, 0, 64, .none, 1000, &ew);
    try testing.expectEqual(@as(u32, 1), run.execs);
    try testing.expectEqual(@as(u32, 1), ex.asked);
    try testing.expect(ex.done);
    try testing.expectEqual(@as(usize, 1), ex.children.len);
    const ch = ex.children[0];
    try testing.expectEqualSlices(u8, &.{ 0x41, 0, 0, 0 }, ch.input);
    // No query file is kept without a directory.
    try testing.expectEqualStrings("", c.queries.items[ch.query].script);
    // Its run is its replay, and an exec of the fuzzer's with new coverage.
    const rp = try c.replayChild(ch);
    try testing.expectEqual(Verdict.reached, rp.verdict);
    try testing.expectEqual(@as(u32, 2), run.execs);
    try testing.expect(run.new_edges > 0);
    try testing.expectEqual(@as(u64, 1), c.tally().sat_reached);
    const child = try gpa.dupe(u8, ch.input);
    defer gpa.free(child);
    const bound = ch.bound;
    c.expandEnd();
    try testing.expectEqual(@as(usize, 0), c.queries.items.len);

    // The child, from its bound on: the second check alone (the first is
    // its parent's prefix), answered into the second byte.
    const ex2 = try c.expandBegin(testing.io, "", child, bound, 64, .none, 1000, &ew);
    try testing.expectEqual(@as(usize, 1), ex2.children.len);
    try testing.expectEqualSlices(u8, &.{ 0x41, 0x42, 0, 0 }, ex2.children[0].input);
    try testing.expectEqual(Verdict.reached, (try c.replayChild(ex2.children[0])).verdict);
    try testing.expectEqual(@as(u64, 0x114), s.programCounter());
    c.expandEnd();

    // The seed again: its query was asked before in this campaign, word
    // for word -- not asked, not counted; its run is still an exec.
    const ex3 = try c.expandBegin(testing.io, "", &input, 0, 64, .none, 1000, &ew);
    try testing.expectEqual(@as(u32, 0), ex3.asked);
    try testing.expectEqual(@as(usize, 0), ex3.children.len);
    try testing.expect(ex3.done);
    c.expandEnd();
    try testing.expectEqual(@as(u32, 5), run.execs);
}

test "a hand-off's budget: the path's rest waits for the entry's next turn" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    // Both checks pass: two symbolic branches on the path.
    const input = [_]u8{ 0x41, 0x42, 0, 0 };
    const s = try testSession(&tmp, &two_checks, &input);
    defer s.destroy();
    const fz = try s.fuzzer(.{ .max_insns = 40 });
    defer fz.destroy();
    try fz.prime();
    var run: TestRunner = .{ .fz = fz };
    var c = try Concolic.init(gpa, s);
    defer c.deinit();
    c.runner = .{ .ctx = &run, .run = TestRunner.run };
    try c.addSource(.fuzz);
    try c.prepare();
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const ex = try c.expandBegin(testing.io, "", &input, 0, 1, .none, 1000, &ew);
    try testing.expectEqual(@as(u32, 1), ex.asked);
    try testing.expect(!ex.done);
    try testing.expectEqual(@as(usize, 1), ex.children.len);
    try testing.expect(ex.children[0].input[0] != 0x41);
    const next = ex.next;
    c.expandEnd();
    const ex2 = try c.expandBegin(testing.io, "", &input, next, 1, .none, 1000, &ew);
    try testing.expectEqual(@as(u32, 1), ex2.asked);
    try testing.expect(ex2.done);
    try testing.expectEqual(@as(usize, 1), ex2.children.len);
    try testing.expect(ex2.children[0].input[0] == 0x41 and ex2.children[0].input[1] != 0x42);
    c.expandEnd();
}

test "a typed input's answer is written into its own record: the default stream's bytes, by their place in the container" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    var buf: [64]u8 = undefined;
    const typed = streams.build(&.{
        .{ .name = "i2c1.sensor", .kind = .replies, .data = &.{ 0x41, 0x42, 0x43 } },
        .{ .name = "", .kind = .bytes, .data = &.{ 0, 0, 0, 0 } },
    }, &buf);
    const s = try testSession(&tmp, &two_checks, typed);
    defer s.destroy();
    const fz = try s.fuzzer(.{ .max_insns = 40 });
    defer fz.destroy();
    try fz.prime();
    var run: TestRunner = .{ .fz = fz };
    var c = try Concolic.init(gpa, s);
    defer c.deinit();
    c.runner = .{ .ctx = &run, .run = TestRunner.run };
    try c.addSource(.fuzz);
    try c.addSource(.{ .stream = "*" });
    try c.prepare();
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const ex = try c.expandBegin(testing.io, "", typed, 0, 64, .none, 1000, &ew);
    try testing.expectEqual(@as(usize, 1), ex.children.len);
    const child = ex.children[0].input;
    // Still the container, every byte but the default record's first as
    // it was.
    const at = @intFromPtr(streams.defaultOf(typed).ptr) - @intFromPtr(typed.ptr);
    try testing.expectEqual(typed.len, child.len);
    for (typed, child, 0..) |a, b, i| try testing.expectEqual(if (i == at) @as(u8, 0x41) else a, b);
    try testing.expectEqualSlices(u8, &.{ 0x41, 0, 0, 0 }, streams.defaultOf(child));
    try testing.expectEqualSlices(u8, &.{ 0x41, 0x42, 0x43 }, streams.find(child, "i2c1.sensor").?.data);
    const q = c.queries.items[ex.children[0].query];
    try testing.expectEqualStrings("fuzz[0]", q.changed[0].name);
    try testing.expectEqual(@as(u64, at), q.sets[0].offset);
    try testing.expectEqual(Verdict.reached, (try c.replayChild(ex.children[0])).verdict);
    c.expandEnd();
}

test "a named stream's byte is the variable of the device read that returns it (fuzz:STREAM), its answer in that record" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    // A device that hands out its stream a byte a read, saying which.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "sens.lua", .data =
        \\local m = {}
        \\function m.create(dev, args) return { i = 0 } end
        \\function m.reset(self, dev, kind) self.i = 0 end
        \\function m.read(self, dev, offset, size)
        \\  local s = dev:fuzz_stream("sens")
        \\  if not s or self.i >= #s then return 0 end
        \\  self.i = self.i + 1
        \\  dev:fuzz_took("sens", self.i - 1)
        \\  return s:byte(self.i)
        \\end
        \\function m.write(self, dev, offset, size, value) end
        \\return { name = "sens", models = { sens = m } }
        \\
    });
    var flash: [0x200]u8 = @splat(0);
    @memcpy(flash[0x100..][0..two_checks.len], &two_checks);
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "fw.bin", .data = &flash });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    const lua_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/sens.lua", .{tmp.sub_path});
    defer gpa.free(lua_path);
    var d = session_mod.Diagnostic{};
    const s = Session.create(gpa, testing.io, .{
        .machine_path = "solve.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"armv7m\", \"cpu\": \"cortex-m3\", \"memory\": [{\"name\": \"flash\", \"kind\": \"rom\", \"base\": \"0x0\", \"size\": \"0x10000\"}, {\"name\": \"ram\", \"kind\": \"ram\", \"base\": \"0x20000000\", \"size\": \"0x10000\"}], \"flash\": \"flash\", \"vector_table\": \"0x0\", \"unmapped\": \"fuzz\", \"peripherals\": [{\"name\": \"sens0\", \"plugin\": \"sens\", \"model\": \"sens\", \"base\": \"0x40000000\", \"size\": \"0x1000\"}]}",
        .image_path = img_path,
        .plugins = &.{lua_path},
    }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    defer s.destroy();
    var buf: [64]u8 = undefined;
    const typed = streams.build(&.{
        .{ .name = "", .kind = .bytes, .data = &.{ 9, 9 } },
        .{ .name = "sens", .kind = .bytes, .data = &.{ 0, 0, 7 } },
    }, &buf);
    s.sys.space.input.setFuzz(typed);
    try testing.expect(s.boot() == null);

    const c = try gpa.create(Concolic);
    defer gpa.destroy(c);
    c.* = try Concolic.init(gpa, s);
    defer c.deinit();
    try c.addSource(.{ .stream = "sens" });
    c.target = 0x114;
    c.input = typed;
    try c.prepare();
    try c.attach();
    _ = try s.run(40);
    try c.ranFirst();
    const dir = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer gpa.free(dir);
    var ebuf: [512]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const res = try c.searchTarget(testing.io, dir, .none, 1000, 40, &ew);
    try testing.expect(res.reached());
    try testing.expectEqual(@as(u32, 2), res.generation);
    const t = c.tally();
    try testing.expectEqual(@as(u64, 2), t.sat_reached);
    try testing.expectEqual(@as(u64, 0), t.sat_missed + t.failed);
    try testing.expectEqualStrings("fuzz:sens[0]", c.queries.items[0].changed[0].name);
    // The reaching input: the container, the stream's two bytes answered,
    // nothing else touched.
    const got = try tmp.dir.readFileAlloc(testing.io, "target-input.bin", gpa, .limited(64));
    defer gpa.free(got);
    try testing.expectEqual(typed.len, got.len);
    try testing.expectEqualSlices(u8, &.{ 0x41, 0x42, 7 }, streams.find(got, "sens").?.data);
    try testing.expectEqualSlices(u8, &.{ 9, 9 }, streams.defaultOf(got));

    // The stream not asked for: its bytes stay concrete, nothing to flip.
    const c2 = try gpa.create(Concolic);
    defer gpa.destroy(c2);
    c2.* = try Concolic.init(gpa, s);
    defer c2.deinit();
    try c2.addSource(.{ .stream = "other" });
    c2.input = typed;
    s.sys.space.input.setFuzz(typed);
    try s.apply(&c.start.?, true);
    try c2.prepare();
    try c2.attach();
    _ = try s.run(40);
    try c2.ranFirst();
    for (c2.tk.path.items) |it| try testing.expect(it.kind != .branch);
}

test "sources: fuzz:STREAM parses, and is printed as it is spelled" {
    const sp = try Spec.parse("fuzz:i2c1.sensor");
    try testing.expectEqualStrings("i2c1.sensor", sp.stream);
    try testing.expectEqualStrings("*", (try Spec.parse("fuzz:*")).stream);
    try testing.expectError(error.BadSource, Spec.parse("fuzz:"));
    var b: [64]u8 = undefined;
    var w = Io.Writer.fixed(&b);
    try sp.format(&w);
    try testing.expectEqualStrings("fuzz:i2c1.sensor", w.buffered());
}
