//! `ladybug fuzz --triage` (PLAN.md M28 FZ-5): the crashes of a standalone
//! campaign, deduplicated, minimised and classified.
//!
//! During the campaign every crashing exec is noted under its cheap key
//! (`fuzz/crashes.zig`), keeping the first few inputs of each. After it,
//! each kept input is replayed with a shadow call stack, and the
//! signature (the key and the stack's frames) makes the buckets. Each
//! bucket's first input is minimised (the crash's key must hold) and
//! replayed once more with taint tracking, for the class; its input and
//! minimised input are written to `<out>/triage/<signature>/`. None of
//! this counts in the campaign's stats.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const ladybug = @import("ladybug");
const fuzz = ladybug.emu.fuzz;
const crashes = ladybug.emu.crashes;
const aj = ladybug.agent_json;
const session_mod = ladybug.session;

/// Inputs kept per key for the signature replays.
const samples_per_key = 4;
/// Execs one minimisation may take.
const minimize_budget = 1024;

const Cheap = struct {
    key: u64,
    count: u64 = 0,
    first_exec: u64,
    samples: std.ArrayList([]u8) = .empty,
};

pub const Bucket = struct {
    signature: u64,
    what: crashes.What,
    class: []const u8,
    count: u64,
    first_exec: u64,
    input: []u8,
    minimized: []u8 = &.{},
    result: fuzz.ExecResult,
    /// The crash's pc, then the return addresses, innermost first.
    frames: []u64,
    taint: ?crashes.Taint = null,
    dir: []u8 = &.{},
};

pub const Triage = struct {
    gpa: Allocator,
    fz: *fuzz.Fuzzer,
    session: *session_mod.Session,
    code: []const [2]u64,
    keys: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    cheap: std.ArrayList(Cheap) = .empty,
    buckets: std.ArrayList(Bucket) = .empty,
    crashing: u64 = 0,
    /// Execs triage took (not in the campaign's stats).
    execs: u64 = 0,

    pub fn init(gpa: Allocator, fz: *fuzz.Fuzzer, session: *session_mod.Session, code: []const [2]u64) Triage {
        return .{ .gpa = gpa, .fz = fz, .session = session, .code = code };
    }

    pub fn deinit(self: *Triage) void {
        for (self.cheap.items) |*c| {
            for (c.samples.items) |s| self.gpa.free(s);
            c.samples.deinit(self.gpa);
        }
        self.cheap.deinit(self.gpa);
        self.keys.deinit(self.gpa);
        for (self.buckets.items) |b| {
            self.gpa.free(b.input);
            self.gpa.free(b.minimized);
            self.gpa.free(b.frames);
            self.gpa.free(b.dir);
        }
        self.buckets.deinit(self.gpa);
    }

    fn link(self: *Triage) ?u64 {
        const abi = self.fz.opts.abi orelse return null;
        return abi.link();
    }

    fn whatOf(self: *Triage, r: fuzz.ExecResult) crashes.What {
        return crashes.what(r, self.link(), self.code);
    }

    /// A crashing exec of the campaign, right after it ran (the machine is
    /// still at its stop).
    pub fn note(self: *Triage, exec_no: u64, input: []const u8, r: fuzz.ExecResult) Allocator.Error!void {
        self.crashing += 1;
        const k = crashes.key(self.whatOf(r));
        const gop = try self.keys.getOrPut(self.gpa, k);
        if (!gop.found_existing) {
            gop.value_ptr.* = self.cheap.items.len;
            try self.cheap.append(self.gpa, .{ .key = k, .first_exec = exec_no });
        }
        const c = &self.cheap.items[gop.value_ptr.*];
        c.count += 1;
        if (c.samples.items.len < samples_per_key) {
            for (c.samples.items) |s| if (std.mem.eql(u8, s, input)) return;
            try c.samples.append(self.gpa, try self.gpa.dupe(u8, input));
        }
    }

    fn exec(self: *Triage, input: []const u8) fuzz.Error!fuzz.ExecResult {
        self.execs += 1;
        return self.fz.exec(input);
    }

    /// After the campaign: the buckets, each minimised, classified and
    /// written under `out_dir`.
    pub fn finish(self: *Triage, io: Io, out_dir: []const u8) !void {
        for (self.cheap.items) |*c| {
            var first_bucket: ?usize = null;
            var others: u64 = 0;
            for (c.samples.items) |s| {
                var bt: fuzz.Backtrace = .{};
                self.execs += 1;
                const r = try self.fz.execTraced(s, &bt);
                if (r.outcome != .crash) continue;
                const w = self.whatOf(r);
                if (crashes.key(w) != c.key) continue;
                const sig = crashes.signature(w, bt.items());
                const idx = for (self.buckets.items, 0..) |b, i| {
                    if (b.signature == sig) break i;
                } else blk: {
                    var frames = try self.gpa.alloc(u64, bt.len + 1);
                    frames[0] = w.where;
                    if (w.wild_pc) frames[0] = aj.stopPc(r.stop) orelse w.where;
                    for (bt.items(), 0..) |f, i| frames[bt.len - i] = f;
                    try self.buckets.append(self.gpa, .{
                        .signature = sig,
                        .what = w,
                        .class = "",
                        .count = 0,
                        .first_exec = c.first_exec,
                        .input = try self.gpa.dupe(u8, s),
                        .result = r,
                        .frames = frames,
                    });
                    break :blk self.buckets.items.len - 1;
                };
                if (first_bucket == null) first_bucket = idx else {
                    self.buckets.items[idx].count += 1;
                    others += 1;
                }
            }
            if (first_bucket) |fb| self.buckets.items[fb].count += c.count - others;
        }
        for (self.buckets.items) |*b| {
            b.minimized = try crashes.minimize(self.gpa, b.input, Still{ .t = self, .key = crashes.key(b.what) }, Still.still, minimize_budget);
            b.taint = self.taintOf(b.minimized) catch null;
            b.class = crashes.class(b.result, b.what, b.taint);
            b.dir = try std.fmt.allocPrint(self.gpa, "{s}/triage/{x:0>16}", .{ out_dir, b.signature });
            const cwd = Io.Dir.cwd();
            cwd.createDirPath(io, b.dir) catch {};
            var p: [std.fs.max_path_bytes]u8 = undefined;
            if (std.fmt.bufPrint(&p, "{s}/input", .{b.dir})) |path| cwd.writeFile(io, .{ .sub_path = path, .data = b.input }) catch {} else |_| {}
            if (std.fmt.bufPrint(&p, "{s}/minimized", .{b.dir})) |path| cwd.writeFile(io, .{ .sub_path = path, .data = b.minimized }) catch {} else |_| {}
        }
    }

    const Still = struct {
        t: *Triage,
        key: u64,
        fn still(self: Still, input: []const u8) bool {
            const r = self.t.exec(input) catch return false;
            return r.outcome == .crash and crashes.key(self.t.whatOf(r)) == self.key;
        }
    };

    /// Replay `input` with taint tracking (the fuzz input as the source):
    /// was the faulting address, or the pc, computed from it?
    fn taintOf(self: *Triage, input: []const u8) !crashes.Taint {
        const s = self.session;
        var shadow = ladybug.emu.triage.Shadow.init(self.gpa, &s.sys.space);
        defer shadow.deinit();
        const state_taint = try self.gpa.alloc(bool, s.stateBytes().len);
        defer self.gpa.free(state_taint);
        @memset(state_taint, false);
        const temp_taint = try self.gpa.alloc(bool, 1 << 14);
        defer self.gpa.free(temp_taint);
        @memset(temp_taint, false);
        var tracker = ladybug.ir.taint.Tracker.init(state_taint, temp_taint, shadow.memShadow());
        s.setTaint(&tracker);
        defer s.setTaint(null);
        _ = try self.exec(input);
        var t = crashes.Taint{};
        if (tracker.fault) |f| t.addr = f.addr_tainted;
        const info = s.traceArch();
        for (info.schema) |r| if (std.mem.eql(u8, r.name, "r15") or std.mem.eql(u8, r.name, "pc")) {
            t.pc = tracker.stateRange(r.offset, @intCast(@min(r.size, 8)));
            break;
        };
        return t;
    }

    fn controlled(b: *const Bucket) ?bool {
        const t = b.taint orelse return null;
        return if (b.what.wild_pc) t.pc else switch (b.result.stop) {
            .mem_fault => t.addr,
            else => null,
        };
    }

    pub fn writeText(self: *Triage, w: *Io.Writer, syms: *const aj.Symbols) !void {
        try w.print("triage: {d} distinct crash(es) from {d} crashing exec(s), {d} triage execs\n", .{ self.buckets.items.len, self.crashing, self.execs });
        for (self.buckets.items, 1..) |*b, n| {
            try w.print("crash {d}: {s}, {d} exec(s) (first {d}), signature {x:0>16}, minimized {d} -> {d} bytes: {s}/minimized\n", .{
                n, b.class, b.count, b.first_exec, b.signature, b.input.len, b.minimized.len, b.dir,
            });
            try w.writeAll("  stop: ");
            if (b.result.sanitizer) |f| {
                try w.writeAll("sanitizer ");
                try f.describe(w);
            } else try b.result.stop.describe(w);
            try w.writeByte('\n');
            try w.writeAll("  backtrace:");
            for (b.frames, 0..) |f, i| {
                var buf: [256]u8 = undefined;
                try w.print("{s} 0x{x:0>8}", .{ if (i == 0) "" else " <-", f });
                if (syms.format(f, &buf)) |name| try w.print(" {s}", .{name});
            }
            try w.writeByte('\n');
        }
    }

    pub fn writeJson(self: *Triage, jw: *std.json.Stringify, syms: *const aj.Symbols) !void {
        try jw.beginArray();
        for (self.buckets.items) |*b| {
            try jw.beginObject();
            try jw.objectField("signature");
            try jw.print("\"{x:0>16}\"", .{b.signature});
            try jw.objectField("class");
            try jw.write(b.class);
            try jw.objectField("count");
            try jw.write(b.count);
            try jw.objectField("first_exec");
            try jw.write(b.first_exec);
            try jw.objectField("stop");
            const cause: aj.Cause = if (b.result.marker) |m| .{ .marker = .{ .action = @tagName(m.action), .text = m.text } } else .none;
            try aj.writeStop(jw, b.result.stop, cause, syms, 0);
            if (b.result.sanitizer) |f| {
                try jw.objectField("sanitizer");
                try writeFinding(jw, f, syms);
            }
            try jw.objectField("backtrace");
            try jw.beginArray();
            for (b.frames) |f| try aj.writeLocation(jw, syms, f);
            try jw.endArray();
            try jw.objectField("input_controlled");
            try jw.write(controlled(b));
            try jw.objectField("input");
            try jw.print("\"{s}/input\"", .{b.dir});
            try jw.objectField("input_len");
            try jw.write(b.input.len);
            try jw.objectField("minimized");
            try jw.print("\"{s}/minimized\"", .{b.dir});
            try jw.objectField("minimized_len");
            try jw.write(b.minimized.len);
            try jw.endObject();
        }
        try jw.endArray();
    }
};

/// A sanitizer finding as JSON (docs/json.md `ladybug.fuzz/1`).
pub fn writeFinding(jw: *std.json.Stringify, f: ladybug.emu.sanitizer.Finding, syms: *const aj.Symbols) !void {
    try jw.beginObject();
    try jw.objectField("kind");
    try jw.write(f.kind.name());
    try jw.objectField("pc");
    try aj.hex(jw, f.pc);
    try jw.objectField("symbol");
    try syms.write(jw, f.pc);
    try jw.objectField("address");
    try aj.hex(jw, f.addr);
    if (f.size > 0) {
        try jw.objectField("size");
        try jw.write(f.size);
        try jw.objectField("access");
        try jw.write(if (f.write) "write" else "read");
    }
    if (f.chunk) |c| {
        try jw.objectField("chunk");
        try jw.beginObject();
        try jw.objectField("address");
        try aj.hex(jw, c.user());
        try jw.objectField("size");
        try jw.write(c.size);
        try jw.objectField("allocated_by");
        try jw.beginArray();
        if (c.n_frames > 0) {
            var i: usize = c.n_frames;
            while (i > 0) {
                i -= 1;
                try aj.writeLocation(jw, syms, c.frames[i]);
            }
        } else try aj.writeLocation(jw, syms, c.alloc_pc);
        try jw.endArray();
        try jw.objectField("freed_by");
        if (c.state == .held) try aj.writeLocation(jw, syms, c.free_pc) else try jw.write(null);
        try jw.endObject();
    }
    if (f.kind == .stack_overflow) {
        try jw.objectField("stack_bottom");
        try aj.hex(jw, f.stack);
    }
    try jw.endObject();
}
