//! The debugger for `ladybug emu` (M12.SI S3): the REPL of
//! src/frontend/debugger.zig over an emulator session. Registers come from the
//! core's state schema, so it is the same for every architecture;
//! breakpoints stop before the instruction at a pc (the interpreter checks
//! each boundary), watchpoints after an access to a range (an address-space
//! hook), and snapshots are named nodes of a tree in memory
//! (src/core/snaptree.zig) or files.
//!
//! Reverse execution (IR 3 Part 2b): going forward, the debugger keeps a
//! keyframe -- a node of the same tree -- every `keyframe_every`
//! instructions, and a log of every guest store. `goto N` restores the
//! last keyframe at or before N and runs forward to N (deterministically:
//! a run in pieces is the run in one); `rs n` is `goto` n back; `rc`
//! replays the segments before now, newest first, for the last breakpoint
//! or watchpoint hit; `lw` answers from the store log. While replaying,
//! the guest's console output is muted (it said all that already) and the
//! trace is off; its console input comes from the input timeline
//! (src/emu/io/input_log.zig: live, `--record-input` or `--replay-input`),
//! each byte at the instant it first arrived, so the replay is the run.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const debugger = @import("debugger.zig");
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const emu = @import("../emu.zig");
const snaptree = @import("../core/snaptree.zig");
const hexdump = @import("../core/dump.zig").hexdump;
const gdbstub = @import("gdbstub.zig");

pub const Watch = struct {
    addr: u64,
    len: u64,
    write: bool,

    /// A watchpoint as a debugger asked for it, its length clamped (M32
    /// BUG-3): at least one byte, and none past the top of the address
    /// space, so `addr + len - 1` never wraps. Every place that makes or
    /// looks one up by its range (the `w` command, gdb's Z2/Z3/Z4 and z)
    /// goes through here, so a removal finds what an insertion made.
    pub fn make(addr: u64, len: u64, write: bool) Watch {
        return .{ .addr = addr, .len = clampLen(addr, len), .write = write };
    }

    /// One past the last byte, as text shows it: 2^64 for a range that
    /// reaches the top.
    pub fn end(self: Watch) u65 {
        return rangeEnd(self.addr, self.len);
    }
};

/// `len` clamped to [1, 2^64 - addr].
pub fn clampLen(addr: u64, len: u64) u64 {
    const room = std.math.maxInt(u64) - addr; // bytes after addr
    return @min(@max(len, 1) - 1, room) + 1;
}

/// One past the last byte of `[addr, addr + len)`, without wrapping.
pub fn rangeEnd(addr: u64, len: u64) u65 {
    return @as(u65, addr) + len;
}

/// Do `[a, a + alen)` and `[b, b + blen)` share a byte? Compared by their
/// inclusive last bytes, so a range reaching the top of the address space
/// does not wrap to 0 (M32 BUG-3); an empty range overlaps nothing, and
/// one running past the top is cut there.
pub fn overlaps(a: u64, alen: u64, b: u64, blen: u64) bool {
    if (alen == 0 or blen == 0) return false;
    const a_last = a + (clampLen(a, alen) - 1);
    const b_last = b + (clampLen(b, blen) - 1);
    return a <= b_last and b <= a_last;
}

pub const Why = enum { start, step, breakpoint, watchpoint, budget, stop, restored };

/// A writer that passes through or drops everything: the guest console,
/// muted while the debugger replays.
pub const Gate = struct {
    inner: *Io.Writer,
    muted: bool = false,
    interface: Io.Writer,

    pub fn init(inner: *Io.Writer, buffer: []u8) Gate {
        return .{ .inner = inner, .interface = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = buffer } };
    }

    fn pass(self: *Gate, b: []const u8) Io.Writer.Error!void {
        if (!self.muted) try self.inner.writeAll(b);
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Gate = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.pass(d);
            n += d.len;
        }
        for (0..splat) |_| {
            try self.pass(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *Gate = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        try self.inner.flush();
    }
};

pub const Keyframe = struct { retired: u64, node: usize };

/// One recorded store: where it landed (after aliases and bit-band
/// windows), what it put there, and who did it.
pub const Store = struct {
    at: u64,
    pc: u64,
    addr: u64,
    /// The bytes it covered: a host fill (a flash page erase) is long.
    size: u32,
    value: u64,
    /// ladybug wrote it on the guest's behalf (a peripheral's DMA or page
    /// erase, data injection): `pc` is 0 and `size` is what fits.
    host: bool = false,
};

/// The store log: every store made going forward on this timeline, oldest
/// first, in a ring once it is full. Reverse debugging wants the recent
/// past, so the oldest entry is overwritten where it lies -- the first
/// version shifted the whole list down instead, which at four million
/// entries copied ~190 MB per store and turned a long run into a hang.
pub const StoreLog = struct {
    gpa: Allocator,
    /// The ring, grown by doubling up to `cap` and fixed after that.
    buf: []Store = &.{},
    /// Index of the oldest live entry, and how many are live.
    start: usize = 0,
    count: usize = 0,
    /// The most entries kept (48 bytes each, so about 190 MB at the
    /// default). Past that the oldest go, and `lw` says so.
    cap: usize = 4_000_000,
    /// An entry was overwritten or could not be kept, so the log no
    /// longer reaches back to the start of the timeline.
    dropped: bool = false,

    pub fn deinit(self: *StoreLog) void {
        self.gpa.free(self.buf);
        self.buf = &.{};
        self.start = 0;
        self.count = 0;
    }

    pub fn len(self: StoreLog) usize {
        return self.count;
    }

    /// Entry `i`, oldest first.
    pub fn at(self: StoreLog, i: usize) Store {
        return self.buf[(self.start + i) % self.buf.len];
    }

    pub fn push(self: *StoreLog, st: Store) void {
        if (self.count == self.buf.len) {
            if (self.buf.len < self.cap) {
                self.grow() catch {
                    // Out of memory: keep the newest by dropping the
                    // oldest, which is what the full ring does anyway.
                    if (self.buf.len == 0) {
                        self.dropped = true;
                        return;
                    }
                };
            }
            if (self.count == self.buf.len) {
                // Full: the oldest entry is the one being overwritten.
                self.buf[self.start] = st;
                self.start = (self.start + 1) % self.buf.len;
                self.dropped = true;
                return;
            }
        }
        self.buf[(self.start + self.count) % self.buf.len] = st;
        self.count += 1;
    }

    /// Double the ring, laying it out oldest-first so the indices stay
    /// simple. At most log2(cap) times in a run.
    fn grow(self: *StoreLog) Allocator.Error!void {
        const want = @min(if (self.buf.len == 0) 4096 else self.buf.len * 2, self.cap);
        if (want <= self.buf.len) return;
        const next = try self.gpa.alloc(Store, want);
        for (0..self.count) |i| next[i] = self.at(i);
        self.gpa.free(self.buf);
        self.buf = next;
        self.start = 0;
    }

    /// Forget every entry made at or after instruction `now`: the future
    /// they described is no longer coming.
    pub fn truncateAfter(self: *StoreLog, now: u64) void {
        while (self.count > 0 and self.at(self.count - 1).at > now) self.count -= 1;
    }

    pub fn clear(self: *StoreLog) void {
        self.start = 0;
        self.count = 0;
    }
};

/// Where a guest access that a watchpoint matched happened.
pub const Hit = struct {
    addr: u64,
    size: u64,
    value: u64,
    write: bool,
    pc: u64,
    /// ladybug made the access on the guest's behalf, not an instruction.
    host: bool = false,
};

/// What `rc` found: an instruction count to go back to, and why.
pub const Event = struct { at: u64, why: Why, hit: ?Hit };

pub const EmuDebug = struct {
    gpa: Allocator,
    io: Io,
    s: *Session,
    /// Where the text trace goes when `t on`.
    trace_to: *Io.Writer,
    breaks: std.AutoHashMapUnmanaged(u64, void) = .empty,
    watches: std.ArrayList(Watch) = .empty,
    hit: ?Hit = null,
    hook_added: bool = false,
    tree: snaptree.Tree,
    /// The last run's stop, and why the debugger thinks it stopped.
    stop: Stop = .max_insns,
    why: Why = .start,
    /// `--max-insns`: a limit on the instructions retired, over the whole
    /// session.
    limit: ?u64 = null,
    /// The guest console, flushed before the debugger speaks.
    console: ?*Io.Writer = null,
    /// Muted while replaying (null: the console cannot be muted).
    gate: ?*Gate = null,
    /// Keyframes on the current timeline, oldest first.
    timeline: std.ArrayList(Keyframe) = .empty,
    keyframe_every: u64 = 100_000,
    /// Every guest store made going forward on the current timeline
    /// (`StoreLog`).
    stores: StoreLog,
    /// While replaying: watchpoints still stop runs (rc collects their
    /// hits), but the store log is not written.
    replaying: bool = false,
    /// The furthest instruction count the timeline has run to.
    frontier: u64 = 0,
    log_hook: bool = false,
    keyframes_taken: usize = 0,
    tracing: bool = false,
    /// A GDB stub is serving this debugger (`gdb`): not another.
    serving: bool = false,

    pub fn init(gpa: Allocator, io: Io, s: *Session, trace_to: *Io.Writer, limit: ?u64) EmuDebug {
        return .{
            .gpa = gpa,
            .io = io,
            .s = s,
            .trace_to = trace_to,
            .tree = .init(gpa, s),
            .limit = limit,
            .stores = .{ .gpa = gpa },
        };
    }

    pub fn deinit(self: *EmuDebug) void {
        debugger.symbols = null;
        self.s.setDebug(null, false);
        if (self.hook_added) self.removeHook();
        self.breaks.deinit(self.gpa);
        self.watches.deinit(self.gpa);
        self.timeline.deinit(self.gpa);
        self.stores.deinit();
        self.tree.deinit();
    }

    /// Start the timeline here: the first keyframe, and the hook that
    /// logs stores (and checks watchpoints).
    /// Where the REPL resolves a name used as an address.
    fn symbolOf(ctx: *anyopaque, name: []const u8) ?u64 {
        return from(ctx).s.symbol(name);
    }

    pub fn begin(self: *EmuDebug) !void {
        debugger.symbols = .{ .ctx = self, .func = symbolOf };
        try self.s.sys.space.addHook(.{ .ctx = self, .func = watchHook });
        self.hook_added = true;
        try self.keyframe();
        self.frontier = self.s.retired();
    }

    /// A keyframe at `after` if it is a keyframe boundary on new ground
    /// and there is none there yet.
    fn keyframeHere(self: *EmuDebug, after: u64, boundary: u64) !void {
        if (after != boundary or after < self.frontier) return;
        if (self.timeline.items.len > 0 and self.timeline.items[self.timeline.items.len - 1].retired >= after) return;
        try self.keyframe();
    }

    fn keyframe(self: *EmuDebug) !void {
        var name_buf: [32]u8 = undefined;
        self.keyframes_taken += 1;
        const name = std.fmt.bufPrint(&name_buf, "#{d}@{d}", .{ self.keyframes_taken, self.s.retired() }) catch unreachable;
        const n = try self.tree.take(name);
        try self.timeline.append(self.gpa, .{ .retired = self.s.retired(), .node = n });
    }

    /// The state was changed by hand (a register, memory, a restore): what
    /// the timeline says lies ahead no longer does. Keep the past, and
    /// start again from here.
    pub fn diverged(self: *EmuDebug) !void {
        const now = self.s.retired();
        // The keyframes at or past here describe a future that is no
        // longer coming: drop them, and the tree nodes they held.
        while (self.timeline.items.len > 0 and self.timeline.items[self.timeline.items.len - 1].retired >= now) {
            const k = self.timeline.pop().?;
            self.tree.forget(k.node);
        }
        self.stores.truncateAfter(now);
        try self.keyframe();
        self.frontier = now;
    }

    fn muteConsole(self: *EmuDebug, on: bool) void {
        if (self.gate) |g| {
            g.interface.flush() catch {};
            g.muted = on;
        }
        self.s.setTrace(if (!on and self.tracing) self.trace_to else null);
    }

    pub fn target(self: *EmuDebug) debugger.Target {
        return .{ .ctx = self, .vt = &vt };
    }

    fn from(ctx: *anyopaque) *EmuDebug {
        return @ptrCast(@alignCast(ctx));
    }

    // -- running ---------------------------------------------------------------

    /// Run at most `n` instructions (null: until something stops it), and
    /// work out why it stopped. Keyframes are taken on the way.
    pub fn go(self: *EmuDebug, n: ?u64) !void {
        const start = self.s.retired();
        const until: ?u64 = if (n) |k| start + k else null;
        while (true) {
            const now = self.s.retired();
            var budget: ?u64 = if (until) |t| t - now else null;
            if (self.limit) |l| {
                const left = l -| now;
                budget = if (budget) |b| @min(b, left) else left;
            }
            // Behind the frontier, up to it (that stretch has keyframes
            // already); past it, keyframe to keyframe.
            var chunk = budget;
            const next_kf = (now / self.keyframe_every + 1) * self.keyframe_every;
            const edge = if (now < self.frontier) self.frontier else next_kf;
            chunk = if (chunk) |c| @min(c, edge - now) else edge - now;
            self.s.setDebug(if (self.breaks.count() > 0) &self.breaks else null, true);
            self.hit = null;
            self.stop = try self.s.run(chunk);
            const after = self.s.retired();
            if (after > self.frontier) self.frontier = after;
            self.why = switch (self.stop) {
                .max_insns => blk: {
                    if (self.hit != null) break :blk .watchpoint;
                    if (until != null and after >= until.?) break :blk .step;
                    // Arrived at a breakpoint. Not the pc the run started
                    // from: `c` from a breakpoint must get past it.
                    if (after != start and self.breaks.contains(self.s.programCounter())) break :blk .breakpoint;
                    if (budget != null and after - now >= budget.?) break :blk .budget;
                    // The end of a chunk: a keyframe if this is new
                    // ground, and on.
                    try self.keyframeHere(after, next_kf);
                    continue;
                },
                else => .stop,
            };
            try self.keyframeHere(after, next_kf);
            return;
        }
    }

    /// Put the machine at instruction count `n` of the current timeline:
    /// the last keyframe at or before it, then forward, quietly.
    pub fn seek(self: *EmuDebug, n: u64) !void {
        const now = self.s.retired();
        if (n < now) {
            var kf: ?Keyframe = null;
            for (self.timeline.items) |k| {
                if (k.retired <= n) kf = k else break;
            }
            const k = kf orelse return error.BeforeTimeline;
            try self.tree.restore(k.node);
        }
        const at = self.s.retired();
        if (n > at) {
            self.muteConsole(true);
            defer self.muteConsole(false);
            const saved_breaks = self.breaks;
            self.breaks = .empty;
            defer self.breaks = saved_breaks;
            self.replaying = true;
            defer self.replaying = false;
            // No watchpoints while replaying: a replay must not report
            // hits the forward run already reported. Nothing adds to the
            // list during one (the REPL is not reading commands), so
            // hiding it by length and putting it back is enough.
            const saved_watches = self.watches.items.len;
            self.watches.items.len = 0;
            defer self.watches.items.len = saved_watches;
            try self.go(n - at);
            if (self.why == .stop) return; // the guest stopped before n
        }
        self.why = .step;
        self.hit = null;
    }

    /// The last breakpoint or watchpoint hit before now, if any: replay the
    /// timeline's segments, newest first, noting every hit. Returns the
    /// instruction count to go to, and the hit.
    pub fn lastEvent(self: *EmuDebug) !?Event {
        const now = self.s.retired();
        var seg_end = now;
        var i = self.timeline.items.len;
        while (i > 0) {
            i -= 1;
            const k = self.timeline.items[i];
            if (k.retired >= seg_end) continue;
            try self.tree.restore(k.node);
            var best: ?Event = null;
            // A breakpoint at the keyframe itself: a run from here steps
            // over it, so note it before running.
            if (k.retired < now and self.breaks.contains(self.s.programCounter())) best = .{ .at = k.retired, .why = .breakpoint, .hit = null };
            self.muteConsole(true);
            defer self.muteConsole(false);
            self.replaying = true;
            defer self.replaying = false;
            while (self.s.retired() < seg_end) {
                const before = self.s.retired();
                self.s.setDebug(if (self.breaks.count() > 0) &self.breaks else null, true);
                self.hit = null;
                const st = try self.s.run(seg_end - before);
                const at = self.s.retired();
                if (st != .max_insns) break;
                if (self.hit != null) {
                    if (at < now) best = .{ .at = at, .why = .watchpoint, .hit = self.hit };
                } else if (at < seg_end and self.breaks.contains(self.s.programCounter())) {
                    if (at < now) best = .{ .at = at, .why = .breakpoint, .hit = null };
                } else if (at == before) break;
            }
            if (best) |b| return b;
            seg_end = k.retired;
        }
        return null;
    }

    /// Can the guest go on? After a fault or the end of its budget, no.
    pub fn resumable(self: *const EmuDebug) bool {
        return switch (self.why) {
            .start, .step, .breakpoint, .watchpoint, .restored => true,
            .budget, .stop => false,
        };
    }

    /// Why a `goto` or `rs` could not get there.
    fn sayNoGo(self: *EmuDebug, w: *Io.Writer, want: u64, e: anyerror) !void {
        if (e == error.BeforeTimeline) {
            const first = if (self.timeline.items.len > 0) self.timeline.items[0].retired else 0;
            try w.print("instruction {d} is before where this timeline starts ({d}); `goto {d}` is as far back as it goes\n", .{ want, first, first });
        } else try w.print("cannot go to instruction {d}: {t}\n", .{ want, e });
    }

    fn describe(self: *EmuDebug, w: *Io.Writer) !void {
        const pc = self.s.programCounter();
        switch (self.why) {
            .start => try w.print("at pc=0x{x:0>8}, {d} instructions retired", .{ pc, self.s.retired() }),
            .step => try w.print("stepped to pc=0x{x:0>8} ({d} retired)", .{ pc, self.s.retired() }),
            .breakpoint => try w.print("breakpoint at pc=0x{x:0>8} ({d} retired)", .{ pc, self.s.retired() }),
            .watchpoint => {
                const h = self.hit.?;
                try w.print("watchpoint: {s} of {d} byte(s) at 0x{x:0>8}, value 0x{x} (", .{ if (h.write) "write" else "read", h.size, h.addr, h.value });
                if (h.host) {
                    if (h.pc != 0) {
                        try w.print("by pc=0x{x:0>8}, through a peripheral", .{h.pc});
                    } else try w.writeAll("by a peripheral or an injection, not by an instruction");
                } else if (h.pc == 0) {
                    try w.writeAll("by the exception entry");
                } else try w.print("by pc=0x{x:0>8}", .{h.pc});
                try w.print("; now at pc=0x{x:0>8}, {d} retired)", .{ pc, self.s.retired() });
            },
            .restored => try w.print("restored: pc=0x{x:0>8}, {d} retired", .{ pc, self.s.retired() }),
            .budget, .stop => {
                try w.writeAll("stop: ");
                try self.stop.describe(w);
            },
        }
        try w.writeByte('\n');
    }

    fn watchHook(ctx: ?*anyopaque, a: emu.space.Access) ?u64 {
        const self: *EmuDebug = @ptrCast(@alignCast(ctx.?));
        if (a.phase != .after or a.kind == .fetch) return null;
        // The store log: the instruction making the access retires as
        // number retired + 1.
        if (a.kind == .write and a.phase == .after and !self.replaying and self.s.retired() + 1 > self.frontier) {
            // Where it landed, not where it was aimed: a write through a
            // RAM alias or a bit-band window changed `pa`.
            const st = Store{
                .at = self.s.retired() + 1,
                .pc = a.pc,
                .addr = a.pa,
                .size = @intCast(@min(@max(a.pa_size, 1), std.math.maxInt(u32))),
                .value = a.value,
                .host = a.host,
            };
            self.stores.push(st);
        }
        if (self.hit != null) return null;
        for (self.watches.items) |wt| {
            if (wt.write != (a.kind == .write)) continue;
            // Match where the access lands (through an alias or a
            // bit-band window) as well as where it was issued.
            const n = @max(a.pa_size, 1);
            const issued = overlaps(a.addr, a.size, wt.addr, wt.len);
            const landed = overlaps(a.pa, n, wt.addr, wt.len);
            if (issued or landed) {
                self.hit = .{
                    .addr = if (landed) a.pa else a.addr,
                    .size = if (landed) n else a.size,
                    .value = a.value,
                    .write = a.kind == .write,
                    .pc = a.pc,
                    .host = a.host,
                };
                // Stop once the access's instruction is done.
                self.s.stopSoon();
                break;
            }
        }
        return null;
    }

    fn removeHook(self: *EmuDebug) void {
        const hooks = &self.s.sys.space.hooks;
        for (hooks.items, 0..) |h, i| if (h.ctx == @as(?*anyopaque, self)) {
            _ = hooks.orderedRemove(i);
            break;
        };
        self.s.sys.space.tlb.flush();
        self.hook_added = false;
    }

    // -- registers ---------------------------------------------------------------

    fn schema(self: *EmuDebug) []const emu.trace.Reg {
        return self.s.traceArch().schema;
    }

    fn writeRegs(self: *EmuDebug, w: *Io.Writer) !void {
        const info = self.s.traceArch();
        const f = Session.traceFormatter(info.arch).?;
        try f.func(self.s.stateBytes(), info.flags, w, self.s.programCounter());
        // The rest of the state that is not zero.
        const st = self.s.stateBytes();
        var col: usize = 0;
        for (info.schema) |r| {
            if (r.name[0] == 'r' and r.name.len <= 3 and std.ascii.isDigit(r.name[1])) continue;
            const v = emu.snapfile.readLe(st[r.offset..][0..r.size]);
            if (v == 0) continue;
            try w.print("  {s}={x}", .{ r.name, v });
            col += 1;
            if (col % 8 == 0) try w.writeByte('\n');
        }
        if (col % 8 != 0) try w.writeByte('\n');
    }

    fn setReg(self: *EmuDebug, name_in: []const u8, value: u64, w: *Io.Writer) !void {
        const name = if (std.mem.eql(u8, name_in, "sp")) "r13" else if (std.mem.eql(u8, name_in, "lr")) "r14" else if (std.mem.eql(u8, name_in, "pc")) "r15" else name_in;
        for (self.schema()) |r| if (std.mem.eql(u8, r.name, name)) {
            const st = self.s.stateBytes();
            for (0..r.size) |k| st[r.offset + k] = @truncate(value >> @intCast(8 * k));
            if (self.s.trace_rec) |rec| rec.stateChanged(st);
            try self.diverged();
            try w.print("{s} = 0x{x}\n", .{ name_in, value });
            return;
        };
        try w.print("no register '{s}' (see `r`)\n", .{name_in});
    }

    // -- the Target ---------------------------------------------------------------

    const vt = debugger.Target.VTable{
        .help = debugger.EMU_HELP,
        .stays_at_stop = true,
        .report = reportFn,
        .resumable = resumableFn,
        .cont = contFn,
        .step = stepFn,
        .regs = regsFn,
        .pc = pcFn,
        .examine = examineFn,
        .write = writeFn,
        .set_break = setBreakFn,
        .del_break = delBreakFn,
        .list_breaks = listBreaksFn,
        .trace = traceFn,
        .snapshot = snapFn,
        .restore = restoreFn,
        .other = otherFn,
    };

    fn reportFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        if (self.console) |c| c.flush() catch {};
        try w.writeAll("ladybug: ");
        try self.describe(w);
        if (self.resumable()) try self.writeRegs(w);
    }
    fn resumableFn(ctx: *anyopaque) bool {
        return from(ctx).resumable();
    }
    fn contFn(ctx: *anyopaque, _: *Io.Writer) anyerror!void {
        try from(ctx).go(null);
    }
    fn stepFn(ctx: *anyopaque, n: u64, _: *Io.Writer) anyerror!void {
        try from(ctx).go(n);
    }
    fn regsFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        try from(ctx).writeRegs(w);
    }
    fn pcFn(ctx: *anyopaque) anyerror!u64 {
        return from(ctx).s.programCounter();
    }
    fn examineFn(ctx: *anyopaque, at: u64, len: usize, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        const buf = try self.gpa.alloc(u8, @min(len, 1 << 20));
        defer self.gpa.free(buf);
        self.s.sys.space.readVirtual(at, buf) catch |e| {
            try w.print("cannot read 0x{x}: {t} (memory only: not a device)\n", .{ at, e });
            return;
        };
        try hexdump(w, at, buf);
    }
    fn writeFn(ctx: *anyopaque, addr: u64, bytes: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        self.s.sys.space.writeVirtual(addr, bytes) catch |e| {
            try w.print("cannot write 0x{x}: {t}\n", .{ addr, e });
            return;
        };
        try self.diverged();
        try w.print("wrote {d} byte(s) at 0x{x}\n", .{ bytes.len, addr });
    }
    fn setBreakFn(ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        try self.breaks.put(self.gpa, addr, {});
        try w.print("breakpoint at 0x{x}\n", .{addr});
    }
    fn delBreakFn(ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        if (self.breaks.remove(addr)) {
            try w.print("removed breakpoint at 0x{x}\n", .{addr});
        } else try w.print("no breakpoint at 0x{x}\n", .{addr});
    }
    fn listBreaksFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        if (self.breaks.count() == 0) try w.writeAll("no breakpoints\n");
        var it = self.breaks.keyIterator();
        while (it.next()) |k| try w.print("  0x{x}\n", .{k.*});
    }
    fn traceFn(ctx: *anyopaque, on: bool, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        self.tracing = on;
        self.s.setTrace(if (on) self.trace_to else null);
        try w.print("tracing {s}\n", .{if (on) "on" else "off"});
    }
    fn snapFn(ctx: *anyopaque, name: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        const i = self.tree.take(name) catch |e| {
            switch (e) {
                error.NameTaken => try w.print("there is already a snapshot named '{s}'\n", .{name}),
                error.Unsavable => try w.print("cannot snapshot: {s}\n", .{self.s.sys.failure.message() orelse "a peripheral cannot save its state"}),
                else => try w.print("cannot snapshot: {t}\n", .{e}),
            }
            return;
        };
        const n = self.tree.nodes.items[i];
        if (i == 0) {
            try w.print("snapshot '{s}' at {d} instructions (the first: a copy of all memory)\n", .{ name, n.retired });
        } else try w.print("snapshot '{s}' at {d} instructions ({d} page(s) since its parent)\n", .{ name, n.retired, n.pages.len });
    }
    fn restoreFn(ctx: *anyopaque, name: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        if (self.tree.find(name)) |i| {
            self.tree.restore(i) catch |e| {
                try w.print("cannot restore '{s}': {t}\n", .{ name, e });
                return;
            };
        } else {
            // A file.
            const bytes = Io.Dir.cwd().readFileAlloc(self.io, name, self.gpa, .unlimited) catch |e| {
                try w.print("no snapshot named '{s}', and no such file ({t})\n", .{ name, e });
                return;
            };
            defer self.gpa.free(bytes);
            var snap = emu.snapfile.Snapshot.read(self.gpa, bytes) catch |e| {
                try w.print("'{s}' is not a usable snapshot: {t}\n", .{ name, e });
                return;
            };
            defer snap.deinit();
            self.s.apply(&snap, false) catch |e| {
                try w.print("cannot restore '{s}': {s}\n", .{ name, if (e == error.Refused) self.s.snap_diag.message() else @errorName(e) });
                return;
            };
            // The timeline and the tree describe this machine's own run,
            // which this is no longer: start both again here.
            self.tree.reset();
            self.s.sys.space.clearDirty();
            self.timeline.clearRetainingCapacity();
            self.stores.clear();
            self.frontier = self.s.retired();
            try self.keyframe();
        }
        self.why = .restored;
        try self.diverged();
        try w.print("restored '{s}' ({d} instructions)\n", .{ name, self.s.retired() });
        try self.writeRegs(w);
    }
    fn otherFn(ctx: *anyopaque, cmd: *const debugger.Command, w: *Io.Writer) anyerror!bool {
        const self = from(ctx);
        switch (cmd.*) {
            .set_reg => |sr| try self.setReg(sr.name.slice(), sr.value, w),
            .cpu => |n| {
                const cores = self.s.coreCount();
                if (n) |i| {
                    if (i >= cores) {
                        try w.print("there is no core {d} (the machine has {d})\n", .{ i, cores });
                        return true;
                    }
                    self.s.setFocus(@intCast(i));
                    try reportFn(self, w);
                } else {
                    for (0..cores) |i| {
                        const pc = switch (self.s.coreAt(i).*) {
                            inline else => |c| c.cpu.pc(),
                        };
                        try w.print("{s}cpu {d}  pc=0x{x:0>8}\n", .{ if (i == self.s.focus) "* " else "  ", i, pc });
                    }
                }
            },
            .rstep => |n| {
                const now = self.s.retired();
                if (now == 0) {
                    try w.writeAll("already at the start of the timeline\n");
                    return true;
                }
                self.seek(now -| n) catch |e| {
                    try self.sayNoGo(w, now -| n, e);
                    return true;
                };
                try reportFn(self, w);
            },
            .goto => |n| {
                if (n > self.frontier) {
                    try w.print("instruction {d} is beyond what has run ({d}); `c` or `s` to get there\n", .{ n, self.frontier });
                    return true;
                }
                self.seek(n) catch |e| {
                    try self.sayNoGo(w, n, e);
                    return true;
                };
                try reportFn(self, w);
            },
            .rcont => {
                if (self.breaks.count() == 0 and self.watches.items.len == 0) {
                    try w.writeAll("no breakpoints or watchpoints to go back to\n");
                    return true;
                }
                const ev = self.lastEvent() catch |e| {
                    try w.print("cannot go back: {t}\n", .{e});
                    return true;
                };
                if (ev) |e| {
                    try self.seek(e.at);
                    self.why = e.why;
                    self.hit = e.hit;
                } else {
                    const first = if (self.timeline.items.len > 0) self.timeline.items[0].retired else 0;
                    try self.seek(first);
                    try w.writeAll("no breakpoint or watchpoint hit before here: at the start of the timeline\n");
                }
                try reportFn(self, w);
            },
            .last_write => |lw| {
                const now = self.s.retired();
                var i = self.stores.len();
                var found: ?Store = null;
                while (i > 0) {
                    i -= 1;
                    const st = self.stores.at(i);
                    if (st.at > now) continue;
                    if (overlaps(st.addr, st.size, lw.addr, lw.len)) {
                        found = st;
                        break;
                    }
                }
                if (found) |st| {
                    try w.print("0x{x}..0x{x}: last written by ", .{ lw.addr, rangeEnd(lw.addr, lw.len) });
                    if (st.host) {
                        if (st.pc != 0) {
                            try w.print("instruction {d}, pc=0x{x:0>8}, through a peripheral", .{ st.at, st.pc });
                        } else try w.print("a peripheral or an injection at instruction {d}", .{st.at});
                    } else if (st.pc == 0) {
                        try w.print("an exception entry at instruction {d}", .{st.at});
                    } else try w.print("instruction {d}, pc=0x{x:0>8}", .{ st.at, st.pc });
                    try w.print(" ({d} byte(s) at 0x{x}, value 0x{x}); `goto {d}` to be just after it", .{ st.size, st.addr, st.value, st.at });
                    if (self.stores.dropped) try w.writeAll("; the log is full, so an older write to it may have been dropped");
                    try w.writeByte('\n');
                } else try w.print("0x{x}..0x{x}: not written since the debugger started{s}\n", .{ lw.addr, rangeEnd(lw.addr, lw.len), if (self.stores.dropped) " (the store log is full: the oldest writes were dropped)" else "" });
            },
            .watch => |wc| {
                const wt = Watch.make(wc.addr, wc.len, wc.write);
                try self.watches.append(self.gpa, wt);
                try w.print("watching {s} of 0x{x}..0x{x}\n", .{ if (wt.write) "writes" else "reads", wt.addr, wt.end() });
            },
            .del_watch => |addr| {
                var removed = false;
                var i: usize = 0;
                while (i < self.watches.items.len) {
                    if (self.watches.items[i].addr == addr) {
                        _ = self.watches.orderedRemove(i);
                        removed = true;
                    } else i += 1;
                }
                try w.print("{s} at 0x{x}\n", .{ if (removed) "removed the watchpoint" else "no watchpoint", addr });
            },
            .list_watches => {
                if (self.watches.items.len == 0) try w.writeAll("no watchpoints\n");
                for (self.watches.items) |wt| try w.print("  {s} 0x{x}..0x{x}\n", .{ if (wt.write) "write" else "read ", wt.addr, wt.end() });
            },
            .gdb => |where| {
                if (self.serving) {
                    try w.writeAll("gdb is attached already\n");
                    return true;
                }
                self.serving = true;
                defer self.serving = false;
                try w.flush();
                const end = gdbstub.serve(self, where.slice(), w) catch |e| {
                    try w.print("ladybug: gdb: {t}\n", .{e});
                    return true;
                };
                try w.print("ladybug: gdb: {s}\n", .{switch (end) {
                    .detached => "detached",
                    .killed => "killed (the debugger stays: `q` to quit)",
                    .disconnected => "the connection closed",
                }});
                try reportFn(self, w);
            },
            .disas => |d| try self.s.disassemble(d.addr orelse self.s.programCounter(), d.n, w),
            .list_snaps => {
                if (self.tree.nodes.items.len == 0) try w.writeAll("no snapshots\n");
                for (self.tree.nodes.items, 0..) |n, i| {
                    try w.print("  {s}{s:<16} at {d} instructions, {d} page(s)", .{ if (self.tree.base == i) "* " else "  ", n.name, n.retired, n.pages.len });
                    if (n.parent) |p| try w.print(", from '{s}'", .{self.tree.nodes.items[p].name});
                    try w.writeByte('\n');
                }
            },
            .save => |path| {
                var snap = self.s.capture() catch |e| {
                    try w.print("cannot snapshot: {t}\n", .{e});
                    return true;
                };
                defer snap.deinit();
                var bytes: Io.Writer.Allocating = .init(self.gpa);
                defer bytes.deinit();
                try snap.write(self.gpa, &bytes.writer);
                Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path.slice(), .data = bytes.written() }) catch |e| {
                    try w.print("cannot write '{s}': {t}\n", .{ path.slice(), e });
                    return true;
                };
                try w.print("wrote '{s}' ({d} instructions, {d} pages)\n", .{ path.slice(), self.s.retired(), snap.pages.len });
            },
            else => return false,
        }
        return true;
    }
};

/// `ladybug emu --debug` / `--break`: run under the debugger. With
/// `stop_first`, the REPL comes up before the first instruction; else the
/// guest runs until a breakpoint (or a stop). Returns the final stop, or
/// null if the user quit.
pub fn run(gpa: Allocator, io: Io, s: *Session, breaks: []const u64, stop_first: bool, limit: ?u64, console: ?*Io.Writer, gate: ?*Gate, keyframe_every: ?u64, err: *Io.Writer) !?Stop {
    var d = EmuDebug.init(gpa, io, s, err, limit);
    defer d.deinit();
    d.console = console;
    d.gate = gate;
    if (keyframe_every) |k| d.keyframe_every = @max(k, 1);
    try d.begin();
    for (breaks) |b| try d.breaks.put(gpa, b, {});
    if (!stop_first) {
        try d.go(null);
        if (d.why != .breakpoint) return d.stop;
    }
    var stdin_buf: [1024]u8 = undefined;
    var stdin_reader: Io.File.Reader = .init(.stdin(), io, &stdin_buf);
    if (!try debugger.replOn(d.target(), &stdin_reader.interface, stdin_buf.len, err)) return null;
    // Input ended: let the guest finish.
    while (d.resumable()) try d.go(null);
    return d.stop;
}

/// `ladybug emu --gdb [HOST:]PORT`: the debugger, driven by gdb from
/// before the first instruction. When gdb detaches (or goes) the guest
/// runs on to its end; null if gdb killed it.
pub fn runGdb(gpa: Allocator, io: Io, s: *Session, where: []const u8, breaks: []const u64, limit: ?u64, console: ?*Io.Writer, gate: ?*Gate, keyframe_every: ?u64, err: *Io.Writer) !?Stop {
    var d = EmuDebug.init(gpa, io, s, err, limit);
    defer d.deinit();
    d.console = console;
    d.gate = gate;
    if (keyframe_every) |k| d.keyframe_every = @max(k, 1);
    try d.begin();
    for (breaks) |b| try d.breaks.put(gpa, b, {});
    d.serving = true;
    const end = try gdbstub.serve(&d, where, err);
    if (end == .killed) return null;
    // gdb's breakpoints went with it.
    d.breaks.clearRetainingCapacity();
    d.watches.clearRetainingCapacity();
    while (d.resumable()) try d.go(null);
    return d.stop;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a watchpoint to the top of the address space matches without wrapping (M32 BUG-3)" {
    // gdb's `Z2,1,ffffffffffffffff`: before, `addr + len` overflowed at
    // the guest's next access and ended the emulator.
    const w = Watch.make(1, std.math.maxInt(u64), true);
    try testing.expectEqual(std.math.maxInt(u64), w.len); // 1 .. 2^64-1
    try testing.expectEqual(@as(u65, 1) << 64, w.end());
    try testing.expect(overlaps(0x2000_0000, 4, w.addr, w.len));
    try testing.expect(overlaps(std.math.maxInt(u64), 1, w.addr, w.len));
    try testing.expect(!overlaps(0, 1, w.addr, w.len));
    // An access that itself runs off the top.
    try testing.expect(overlaps(std.math.maxInt(u64) - 1, 8, std.math.maxInt(u64), 1));
    try testing.expect(!overlaps(std.math.maxInt(u64) - 1, 1, std.math.maxInt(u64), 1));
    try testing.expectEqual(1, Watch.make(std.math.maxInt(u64), 16, false).len);
    try testing.expectEqual(1, Watch.make(5, 0, false).len);
    try testing.expect(!overlaps(5, 0, 5, 4));
}

test "overlaps agrees with exact arithmetic on hostile ranges" {
    var prng = std.Random.DefaultPrng.init(0x0e1a);
    const rand = prng.random();
    const edge = [_]u64{ 0, 1, 2, 0x7fff_ffff_ffff_ffff, std.math.maxInt(u64) - 1, std.math.maxInt(u64) };
    for (0..2000) |_| {
        var v: [4]u64 = undefined;
        for (&v) |*x| x.* = if (rand.boolean()) edge[rand.uintLessThan(usize, edge.len)] else rand.int(u64) >> rand.int(u6);
        // The reference: ranges in u128, each cut at 2^64.
        const top: u128 = @as(u128, 1) << 64;
        const a_end = @min(@as(u128, v[0]) + v[1], top);
        const b_end = @min(@as(u128, v[2]) + v[3], top);
        const want = v[1] != 0 and v[3] != 0 and v[0] < b_end and v[2] < a_end;
        try testing.expectEqual(want, overlaps(v[0], v[1], v[2], v[3]));
    }
}

test "the store log is a ring, and stays in order" {
    var log = StoreLog{ .gpa = testing.allocator, .cap = 8 };
    defer log.deinit();

    for (1..6) |i| log.push(.{ .at = i, .pc = 0, .addr = i * 4, .size = 4, .value = i });
    try testing.expectEqual(5, log.len());
    try testing.expectEqual(1, log.at(0).at);
    try testing.expectEqual(5, log.at(4).at);
    try testing.expect(!log.dropped);

    // Past the cap the oldest go, the newest stay, and the order holds.
    for (6..20) |i| log.push(.{ .at = i, .pc = 0, .addr = i * 4, .size = 4, .value = i });
    try testing.expectEqual(8, log.len());
    try testing.expect(log.dropped);
    try testing.expectEqual(12, log.at(0).at); // 19 - 8 + 1
    try testing.expectEqual(19, log.at(7).at);
    for (0..log.len() - 1) |i| try testing.expect(log.at(i).at < log.at(i + 1).at);

    // A new timeline forgets what the old one was going to do.
    log.truncateAfter(15);
    try testing.expectEqual(4, log.len());
    try testing.expectEqual(15, log.at(log.len() - 1).at);
    log.push(.{ .at = 16, .pc = 0, .addr = 0, .size = 4, .value = 0 });
    try testing.expectEqual(16, log.at(log.len() - 1).at);
    try testing.expectEqual(12, log.at(0).at);

    log.clear();
    try testing.expectEqual(0, log.len());
}

test "a full store log keeps the newest entries whatever the cap" {
    // One entry: every push replaces it, and `at` still answers.
    var log = StoreLog{ .gpa = testing.allocator, .cap = 1 };
    defer log.deinit();
    for (1..100) |i| log.push(.{ .at = i, .pc = 0, .addr = 0, .size = 1, .value = i });
    try testing.expectEqual(1, log.len());
    try testing.expectEqual(99, log.at(0).at);
    try testing.expect(log.dropped);
}
