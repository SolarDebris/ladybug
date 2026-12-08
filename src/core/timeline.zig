//! Reverse execution for a driven session (PLAN.md M28 AN-2): the C API's
//! machine keeps a timeline -- keyframes in its snapshot tree and a log of
//! every store -- so a program (the MCP server) can ask what the debugger
//! of src/frontend/emu_debug.zig answers at its prompt: when was this byte last
//! written and by which instruction, what was this register N
//! instructions ago, when did it last change, and go back to instruction
//! N.
//!
//! The method is the debugger's: going forward, a keyframe every `every`
//! instructions (a node of the machine's `snaptree.Tree`, holding the
//! pages dirtied since the one before) and a store log (`StoreLog`); to
//! be at instruction N, restore the last keyframe at or before N and run
//! forward, quietly, to N. A run in pieces is the run in one, so the
//! replay is the run -- provided it sees the console input the run saw:
//! input given while the timeline is on is a divergence (a keyframe is
//! taken there, holding the input buffer as it is then), and a replay
//! from a keyframe uses that keyframe's buffer, so bytes that came later
//! are not seen early.
//!
//! The timeline does not know who drives it. Its owner says how to be
//! quiet while it replays (`Quiet`: mute the console, the report,
//! watchpoints, breakpoints), and whether a run in progress has been
//! asked to stop (`Stopped`) so that a run cut into keyframe-sized chunks
//! stops where the uncut run would have.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stringify = std.json.Stringify;
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const emu = @import("../emu.zig");
const snaptree = @import("snaptree.zig");
const emu_debug = @import("../frontend/emu_debug.zig");
const agent_json = @import("../frontend/agent_json.zig");

pub const StoreLog = emu_debug.StoreLog;
pub const Store = emu_debug.Store;

pub const schema = "ladybug.timeline/1";
pub const default_every: u64 = 1_000_000;

pub const Quiet = struct {
    ctx: *anyopaque,
    /// `on`: a replay starts (mute everything a run reports); `!on`: it
    /// is over (put it all back).
    func: *const fn (ctx: *anyopaque, on: bool) void,
};

pub const Stopped = struct {
    ctx: *anyopaque,
    /// Did something in the chunk just run ask for the run to end (a
    /// watchpoint, an access no model owns)?
    func: *const fn (ctx: *anyopaque) bool,
};

pub const Keyframe = struct {
    retired: u64,
    node: usize,
    /// The console's receive buffer and position when it was taken.
    input: []u8,
    input_pos: usize,
};

pub const Error = error{
    /// Before the first keyframe: the timeline does not reach back there.
    BeforeTimeline,
    /// Past the furthest instruction run: run forward to get there.
    BeyondFrontier,
    /// The guest stopped (a fault, a halt) before the instruction asked for.
    StoppedShort,
} || Allocator.Error || session_mod.RunError || Session.ApplyError || snaptree.Tree.TakeError;

pub const Timeline = struct {
    gpa: Allocator,
    s: *Session,
    tree: *snaptree.Tree,
    quiet: Quiet,
    every: u64 = default_every,
    keyframes: std.ArrayList(Keyframe) = .empty,
    stores: StoreLog,
    /// The furthest instruction count run to on this timeline.
    frontier: u64 = 0,
    /// Where it starts: the first keyframe.
    start: u64 = 0,
    replaying: bool = false,
    hooked: bool = false,
    seq: u64 = 0,
    /// The console input buffer a replay or a seek put in place (owned).
    live_input: []u8 = &.{},
    /// Times the timeline was started again (a restore, a reset).
    restarts: u32 = 0,
    // `lastChange`'s retire observer.
    watch_off: u32 = 0,
    watch_size: u8 = 0,
    watch_prev: u64 = 0,
    watch_at: u64 = 0,
    watch_last: ?struct { at: u64, pc: u64, old: u64, new: u64 } = null,
    watch_limit: u64 = 0,

    pub fn init(gpa: Allocator, s: *Session, tree: *snaptree.Tree, quiet: Quiet, every: u64) Timeline {
        return .{ .gpa = gpa, .s = s, .tree = tree, .quiet = quiet, .every = @max(every, 1), .stores = .{ .gpa = gpa } };
    }

    /// Start: the first keyframe here, and the hook that logs stores.
    pub fn begin(self: *Timeline) Error!void {
        if (!self.hooked) {
            try self.s.sys.space.addHook(.{ .ctx = self, .func = storeHook });
            self.hooked = true;
        }
        try self.keyframe();
        self.start = self.s.retired();
        self.frontier = self.start;
    }

    pub fn deinit(self: *Timeline) void {
        if (self.hooked) {
            const hooks = &self.s.sys.space.hooks;
            for (hooks.items, 0..) |h, i| if (h.ctx == @as(?*anyopaque, self) and h.func == &storeHook) {
                _ = hooks.orderedRemove(i);
                break;
            };
            self.s.sys.space.tlb.flush();
            self.hooked = false;
        }
        self.dropKeyframes(0);
        self.keyframes.deinit(self.gpa);
        self.stores.deinit();
        // The console keeps reading from `live_input` if a seek put it
        // there: hand it a copy it does not have to give back.
        self.releaseInput();
    }

    fn releaseInput(self: *Timeline) void {
        if (self.live_input.len == 0) return;
        const ci = &self.s.sys.space.console_in;
        if (ci.data.ptr == self.live_input.ptr) {
            // Leave the console its bytes: the rest of the buffer, from a
            // buffer it never frees (an empty slice when there is none).
            ci.data = &.{};
            ci.pos = 0;
        }
        self.gpa.free(self.live_input);
        self.live_input = &.{};
    }

    /// Forget every keyframe from index `from` on (their tree nodes too,
    /// where the tree lets a node go).
    fn dropKeyframes(self: *Timeline, from: usize) void {
        while (self.keyframes.items.len > from) {
            const k = self.keyframes.pop().?;
            self.tree.forget(k.node);
            self.gpa.free(k.input);
        }
    }

    fn keyframe(self: *Timeline) Error!void {
        var name_buf: [40]u8 = undefined;
        self.seq += 1;
        const name = std.fmt.bufPrint(&name_buf, "~timeline#{d}@{d}", .{ self.seq, self.s.retired() }) catch unreachable;
        const ci = &self.s.sys.space.console_in;
        const input = try self.gpa.dupe(u8, ci.data);
        errdefer self.gpa.free(input);
        const n = try self.tree.take(name);
        try self.keyframes.append(self.gpa, .{ .retired = self.s.retired(), .node = n, .input = input, .input_pos = ci.pos });
    }

    /// The state was changed by hand (a register, memory, console input):
    /// the future the timeline ran to is not coming. Keep the past, drop
    /// the rest, and keyframe here.
    pub fn diverged(self: *Timeline) Error!void {
        const now = self.s.retired();
        var keep = self.keyframes.items.len;
        while (keep > 0 and self.keyframes.items[keep - 1].retired >= now) keep -= 1;
        self.dropKeyframes(keep);
        self.stores.truncateAfter(now);
        try self.keyframe();
        self.frontier = now;
    }

    /// The machine was put somewhere else entirely (a snapshot restored,
    /// a reset): its past is not this timeline's. Start again here.
    /// `tree_reset`: the tree was emptied under it (a file restore), so
    /// its nodes are gone already.
    pub fn restart(self: *Timeline, tree_reset: bool) Error!void {
        if (tree_reset) {
            for (self.keyframes.items) |k| self.gpa.free(k.input);
            self.keyframes.clearRetainingCapacity();
        } else self.dropKeyframes(0);
        self.stores.clear();
        self.stores.dropped = false;
        self.restarts += 1;
        try self.keyframe();
        self.start = self.s.retired();
        self.frontier = self.start;
    }

    fn storeHook(ctx: ?*anyopaque, a: emu.space.Access) ?u64 {
        const self: *Timeline = @ptrCast(@alignCast(ctx.?));
        if (a.phase != .after or a.kind != .write or self.replaying) return null;
        // The instruction making the access retires as number retired + 1;
        // behind the frontier it is in the log already.
        const at = self.s.retired() + 1;
        if (at <= self.frontier) return null;
        self.stores.push(.{
            .at = at,
            .pc = a.pc,
            .addr = a.pa,
            .size = @intCast(@min(@max(a.pa_size, 1), std.math.maxInt(u32))),
            .value = a.value,
            .host = a.host,
        });
        return null;
    }

    // -- running ---------------------------------------------------------------

    /// Run as `Session.run` does, keyframing on the way past the frontier:
    /// in chunks that end at keyframe boundaries, stopping where the uncut
    /// run would have (a stop, the budget, a breakpoint at a chunk's end,
    /// something `stopped` reports).
    pub fn run(self: *Timeline, max_insns: ?u64, breaks: *const std.AutoHashMapUnmanaged(u64, void), stopped: Stopped) Error!Stop {
        const start = self.s.retired();
        const until: ?u64 = if (max_insns) |n| start + n else null;
        while (true) {
            const now = self.s.retired();
            const left: ?u64 = if (until) |u| u - now else null;
            const next_kf = (now / self.every + 1) * self.every;
            const edge = if (now < self.frontier) self.frontier else next_kf;
            const chunk = if (left) |l| @min(l, edge - now) else edge - now;
            const stop = try self.s.run(chunk);
            const after = self.s.retired();
            if (after > self.frontier) self.frontier = after;
            if (after == next_kf and after >= self.frontier) {
                const last = self.keyframes.items[self.keyframes.items.len - 1].retired;
                if (last < after) try self.keyframe();
            }
            if (stop != .max_insns) return stop;
            if (stopped.func(stopped.ctx)) return stop;
            if (until != null and after >= until.?) return stop;
            // Short of the chunk: something ended it early (a stop request).
            if (after - now < chunk) return stop;
            // At a breakpoint: the uncut run would stop before it.
            if (after != start and breaks.contains(self.s.programCounter())) return stop;
        }
    }

    /// Put the machine at instruction count `n` of this timeline: the last
    /// keyframe at or before it, then forward, quietly. Leaving the
    /// frontier, a keyframe is taken there first, so coming back is a
    /// restore.
    pub fn seek(self: *Timeline, n: u64) Error!void {
        if (n > self.frontier) return error.BeyondFrontier;
        if (n < self.start) return error.BeforeTimeline;
        const now = self.s.retired();
        if (n == now) return;
        if (now == self.frontier and n < now) {
            const last = self.keyframes.items[self.keyframes.items.len - 1].retired;
            if (last < now) try self.keyframe();
        }
        // Back, or forward past a keyframe: from the nearest keyframe.
        var kf: ?Keyframe = null;
        for (self.keyframes.items) |k| {
            if (k.retired <= n) kf = k else break;
        }
        const k = kf orelse return error.BeforeTimeline;
        if (n < now or k.retired > now) try self.restoreKeyframe(k);
        const at = self.s.retired();
        if (n > at) {
            self.quiet.func(self.quiet.ctx, true);
            self.replaying = true;
            defer {
                self.replaying = false;
                self.quiet.func(self.quiet.ctx, false);
            }
            var left = n - at;
            while (left > 0) {
                const before = self.s.retired();
                const stop = try self.s.run(left);
                const ran = self.s.retired() - before;
                if (stop != .max_insns) return error.StoppedShort;
                if (ran == 0) return error.StoppedShort;
                left -= @min(left, ran);
            }
        }
    }

    fn restoreKeyframe(self: *Timeline, k: Keyframe) Error!void {
        try self.tree.restore(k.node);
        const copy = try self.gpa.dupe(u8, k.input);
        const ci = &self.s.sys.space.console_in;
        const old = self.live_input;
        ci.data = copy;
        ci.pos = @min(k.input_pos, copy.len);
        ci.exhausted = false;
        self.live_input = copy;
        if (old.len > 0) self.gpa.free(old);
    }

    // -- questions -------------------------------------------------------------

    /// The newest stores at or before now that touched `[addr, addr+len)`,
    /// newest first, at most `out.len`.
    pub fn lastWrites(self: *const Timeline, addr: u64, len: u64, out: []Store) []Store {
        const now = self.s.retired();
        var k: usize = 0;
        var i = self.stores.len();
        while (i > 0 and k < out.len) {
            i -= 1;
            const st = self.stores.at(i);
            if (st.at > now) continue;
            if (st.addr < addr + len and addr < st.addr + st.size) {
                out[k] = st;
                k += 1;
            }
        }
        return out[0..k];
    }

    pub const Change = struct { at: u64, pc: u64, old: u64, new: u64 };

    /// The last instruction at or before now (and no further back than
    /// `max_back` instructions) that changed the register at state offset
    /// `off` (`size` bytes): replay the segments newest first, watching it
    /// retire by retire. The machine is put back where it was.
    pub fn lastChange(self: *Timeline, off: u32, size: u8, max_back: u64) Error!?Change {
        const now = self.s.retired();
        const floor = @max(self.start, now -| max_back);
        // Coming back is a restore of a keyframe here.
        if (now == self.frontier) {
            const last = self.keyframes.items[self.keyframes.items.len - 1].retired;
            if (last < now) try self.keyframe();
        }
        defer self.seek(now) catch {};
        var seg_end = now;
        var i = self.keyframes.items.len;
        while (i > 0) {
            i -= 1;
            const k = self.keyframes.items[i];
            if (k.retired >= seg_end) continue;
            if (seg_end <= floor) break;
            try self.restoreKeyframe(k);
            self.watch_off = off;
            self.watch_size = size;
            self.watch_prev = self.regValue(off, size);
            self.watch_at = k.retired;
            self.watch_last = null;
            self.watch_limit = seg_end;
            self.quiet.func(self.quiet.ctx, true);
            self.replaying = true;
            self.s.setRetireObserver(.{ .ctx = self, .func = onRetire });
            const r = self.s.run(seg_end - k.retired);
            self.s.setRetireObserver(null);
            self.replaying = false;
            self.quiet.func(self.quiet.ctx, false);
            _ = try r;
            if (self.watch_last) |c| {
                if (c.at > floor) return .{ .at = c.at, .pc = c.pc, .old = c.old, .new = c.new };
                return null;
            }
            seg_end = k.retired;
        }
        return null;
    }

    fn regValue(self: *Timeline, off: u32, size: u8) u64 {
        const st = self.s.stateBytes();
        var v: u64 = 0;
        const n = @min(size, 8);
        if (off + n > st.len) return 0;
        for (0..n) |b| v |= @as(u64, st[off + b]) << @intCast(b * 8);
        return v;
    }

    fn onRetire(ctx: ?*anyopaque, pc: u64, extra: u32) void {
        _ = extra;
        const self: *Timeline = @ptrCast(@alignCast(ctx.?));
        self.watch_at += 1;
        if (self.watch_at > self.watch_limit) return;
        const v = self.regValue(self.watch_off, self.watch_size);
        if (v != self.watch_prev) {
            self.watch_last = .{ .at = self.watch_at, .pc = pc, .old = self.watch_prev, .new = v };
            self.watch_prev = v;
        }
    }

    // -- JSON ------------------------------------------------------------------

    pub fn writeStatus(self: *const Timeline, jw: *Stringify) !void {
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("start");
        try jw.write(self.start);
        try jw.objectField("now");
        try jw.write(self.s.retired());
        try jw.objectField("frontier");
        try jw.write(self.frontier);
        try jw.objectField("keyframe_every");
        try jw.write(self.every);
        try jw.objectField("keyframes");
        try jw.write(self.keyframes.items.len);
        try jw.objectField("stores");
        try jw.write(self.stores.len());
        try jw.objectField("stores_dropped");
        try jw.write(self.stores.dropped);
        try jw.objectField("restarts");
        try jw.write(self.restarts);
        try jw.endObject();
    }

    pub fn writeStore(jw: *Stringify, st: Store, syms: ?*const agent_json.Symbols) !void {
        try jw.beginObject();
        try jw.objectField("at");
        try jw.write(st.at);
        try jw.objectField("pc");
        try agent_json.hex(jw, st.pc);
        try jw.objectField("symbol");
        if (syms != null and st.pc != 0) try syms.?.write(jw, st.pc) else try jw.write(null);
        try jw.objectField("address");
        try agent_json.hex(jw, st.addr);
        try jw.objectField("size");
        try jw.write(st.size);
        try jw.objectField("value");
        try agent_json.hex(jw, st.value);
        try jw.objectField("by");
        try jw.write(if (st.host) (if (st.pc != 0) "peripheral" else "host") else if (st.pc == 0) "exception_entry" else "instruction");
        try jw.endObject();
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the store log answers newest first, at or before now" {
    var log: StoreLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    log.push(.{ .at = 3, .pc = 0x100, .addr = 0x2000_0000, .size = 4, .value = 1 });
    log.push(.{ .at = 5, .pc = 0x104, .addr = 0x2000_0002, .size = 1, .value = 2 });
    log.push(.{ .at = 9, .pc = 0x108, .addr = 0x2000_0010, .size = 4, .value = 3 });
    // A timeline with no session: lastWrites only reads `s.retired()`,
    // so it is exercised through the session tests (tests/capi, the MCP
    // check); here the ring's order is what matters.
    try testing.expectEqual(@as(usize, 3), log.len());
    try testing.expectEqual(@as(u64, 5), log.at(1).at);
    log.truncateAfter(5);
    try testing.expectEqual(@as(usize, 2), log.len());
}
