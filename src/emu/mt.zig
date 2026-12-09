//! One host thread per core, not exact (`"schedule": "threads"`, PLAN.md
//! M32 SP-6 item 3): what the cores' threads share, and the machine lock
//! that keeps it consistent -- QEMU's MTTCG and its BQL, in small.
//!
//! Each core runs its engine on its own host thread against its own view
//! of the address space (`AddressSpace.makeView`: its own TLB, MMU, fault
//! and code-write records over the machine's one set of regions). What
//! the cores share goes behind one lock, `Shared.lock`, held:
//! - by the engine everywhere in its loop but while a block runs (the
//!   timers, the interrupt checks, a translation, the block cache);
//! - around every helper call (system registers, the interrupt
//!   controllers' CPU interfaces, PSCI, a TLB maintenance broadcast);
//! - around every device access (MMIO, a ROM writer, an unmapped access):
//!   the devices, the interrupt controllers' MMIO and the plugin host --
//!   Lua is single-threaded, and runs on whichever thread holds the lock.
//! RAM is not behind it: a block reads and writes RAM through its core's
//! own TLB; an exclusive store and a compare-and-swap are host atomics
//! (`Env.parallel`), and a RISC-V AMO a compare-and-swap loop.
//!
//! Between the cores, under the lock: a page that becomes code has every
//! other core's TLB flushed (`Req.tlb_flush`) so a store to it goes the slow
//! way; a store to code tells every other core's engine (`peer_written`,
//! `Req.peer_written`); work for another core's own state (a broadcast
//! TLB invalidation) is queued to it (`runOn`, `Req.remote`) and done on its
//! thread at its next block boundary.
//!
//! Time: each core's clock is its own retired instructions plus its sleep,
//! and the machine's (`clock`, what the devices read) the furthest any core
//! has got; a core behind catches up at its next boundary. A core asleep
//! waits on the host (`sleep`) until an interrupt, its own deadline passing
//! on the machine clock, or a stop; when every core sleeps, the one that
//! found it so warps the clock to the soonest deadline, as the exact
//! scheduler's top of the loop does.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;

pub const max_cores = AddressSpace.max_cores;

/// What another thread asked of a core, done at its next boundary
/// (`AddressSpace.mtService`).
pub const Req = struct {
    /// Flush the fast path: a page it may map writable now holds code.
    pub const tlb_flush: u32 = 1;
    /// Blocks of pages another core wrote are to be dropped.
    pub const peer_written: u32 = 2;
    /// Work queued with `runOn`.
    pub const remote: u32 = 4;
};

/// Work for another core's own state, run on that core's thread.
pub const Remote = struct {
    func: *const fn (ctx: *anyopaque, args: [4]u64) void,
    ctx: *anyopaque,
    args: [4]u64 = @splat(0),
};

/// The cores' shared state and the machine lock. Heap-allocated by the
/// session, never moved.
pub const Shared = struct {
    io: Io,
    gpa: Allocator,
    n: u8,
    /// The machine's address space: the devices'. Its `core` names the
    /// core holding the lock (a banked GIC register, a RISC-V hart's own
    /// ACLINT words), as the exact scheduler's `switchCore` does.
    hub: *AddressSpace,
    mutex: Io.Mutex = .init,
    /// Bumped and woken for a core asleep to look again.
    wake_seq: std.atomic.Value(u32) = .init(0),
    req: [max_cores]std.atomic.Value(u32) = @splat(.init(0)),
    remote: [max_cores]std.ArrayList(Remote) = @splat(.empty),
    /// The machine clock: the furthest any core's has got (under the lock).
    clock: u64 = 0,
    /// The run is ending: every core's loop returns at its next boundary.
    stopping: std.atomic.Value(bool) = .init(false),
    /// Cores asleep (under the lock): their deadline on the machine clock,
    /// and the flag an interrupt for them sets (`exit_request`).
    asleep: [max_cores]bool = @splat(false),
    sleepers: u8 = 0,
    wake_at: [max_cores]u64 = @splat(std.math.maxInt(u64)),
    exit_req: [max_cores]?*bool = @splat(null),
    /// Each core's view of the address space (`AddressSpace.makeView`):
    /// a page that becomes code is made read-only in every one of their
    /// TLBs at once (`AddressSpace.revokeWrite`).
    views: [max_cores]?*AddressSpace = @splat(null),

    /// Lock depth on this thread (the lock is re-entered: a helper holding
    /// it may reach a device) and the core this thread runs.
    threadlocal var depth: u32 = 0;
    threadlocal var me: u8 = 0;
    /// The machine whose core this thread runs, for the helper wrappers
    /// (`lockedHelpers`), which have no context of their own.
    pub threadlocal var current: ?*Shared = null;

    pub fn init(io: Io, gpa: Allocator, n: u8, hub: *AddressSpace) Shared {
        return .{ .io = io, .gpa = gpa, .n = n, .hub = hub };
    }

    pub fn deinit(self: *Shared) void {
        for (&self.remote) |*r| r.deinit(self.gpa);
    }

    /// This thread runs core `i` of this machine.
    pub fn enterThread(self: *Shared, i: u8) void {
        current = self;
        me = i;
        depth = 0;
    }

    pub fn leaveThread() void {
        current = null;
        depth = 0;
    }

    pub fn held() bool {
        return depth != 0;
    }

    pub fn lock(self: *Shared) void {
        if (depth == 0) {
            self.mutex.lockUncancelable(self.io);
            self.hub.core = me;
        }
        depth += 1;
    }

    pub fn unlock(self: *Shared) void {
        std.debug.assert(depth != 0);
        if (depth == 1) {
            self.release();
            depth = 0;
            self.mutex.unlock(self.io);
            return;
        }
        depth -= 1;
    }

    /// Before the lock goes: a core asleep that now has something to do
    /// (an interrupt for it, its deadline passed on the machine clock) is
    /// woken -- marked awake here, so a core finding every other asleep
    /// does not warp the clock past a core about to run.
    fn release(self: *Shared) void {
        if (self.sleepers == 0) return;
        var woke = false;
        for (0..self.n) |i| {
            if (!self.asleep[i]) continue;
            const irq = if (self.exit_req[i]) |p| p.* else false;
            if (irq or self.clock >= self.wake_at[i]) {
                self.asleep[i] = false;
                self.sleepers -= 1;
                woke = true;
            }
        }
        if (woke) self.wakeAll();
    }

    /// Every core asleep looks again.
    pub fn wakeAll(self: *Shared) void {
        _ = self.wake_seq.fetchAdd(1, .release);
        self.io.futexWake(u32, &self.wake_seq.raw, std.math.maxInt(u32));
    }

    /// Wake whoever sleeps for a reason only they can judge (a timer armed,
    /// a core released): every core asleep, marked awake.
    pub fn kickSleepers(self: *Shared) void {
        if (self.sleepers == 0) return;
        for (0..self.n) |i| self.asleep[i] = false;
        self.sleepers = 0;
        self.wakeAll();
    }

    /// Core `i` (this thread's, holding the lock once) sleeps until woken,
    /// its deadline `wake` on the machine clock, or a millisecond of host
    /// time (a wake nothing marked: an event register, say).
    pub fn sleep(self: *Shared, i: u8, wake: u64) void {
        std.debug.assert(depth == 1);
        self.asleep[i] = true;
        self.sleepers += 1;
        self.wake_at[i] = wake;
        const seq = self.wake_seq.load(.acquire);
        self.release();
        // Woken already by the release check (another core's wake can
        // not have been ours: we were not yet asleep).
        if (self.asleep[i]) {
            depth = 0;
            self.mutex.unlock(self.io);
            const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromNanoseconds(std.time.ns_per_ms), .clock = .awake } };
            self.io.futexWaitTimeout(u32, &self.wake_seq.raw, seq, timeout) catch {};
            self.mutex.lockUncancelable(self.io);
            self.hub.core = me;
            depth = 1;
            if (self.asleep[i]) {
                self.asleep[i] = false;
                self.sleepers -= 1;
            }
        }
        self.wake_at[i] = std.math.maxInt(u64);
    }

    /// Queue `r` for core `core`'s thread (the lock held).
    pub fn runOn(self: *Shared, core: u8, r: Remote) void {
        std.debug.assert(depth != 0);
        self.remote[core].append(self.gpa, r) catch {
            // Out of memory: the work is lost; the core at least flushes.
            self.request(core, Req.tlb_flush);
            return;
        };
        self.request(core, Req.remote);
    }

    pub fn request(self: *Shared, core: u8, what: u32) void {
        _ = self.req[core].fetchOr(what, .release);
    }

    /// What was asked of core `core` since it last looked.
    pub fn takeRequests(self: *Shared, core: u8) u32 {
        if (self.req[core].load(.monotonic) == 0) return 0;
        return self.req[core].swap(0, .acq_rel);
    }

    /// Run the work queued for core `core` (its thread, the lock held).
    pub fn drainRemote(self: *Shared, core: u8) void {
        const q = &self.remote[core];
        var i: usize = 0;
        while (i < q.items.len) : (i += 1) {
            const r = q.items[i];
            r.func(r.ctx, r.args);
        }
        q.clearRetainingCapacity();
    }

    /// The core's clock at a boundary (`own`, its retired count plus its
    /// sleep): one behind the machine's catches up (the offset it returns
    /// is added to its sleep), one ahead moves the machine's on.
    pub fn syncClock(self: *Shared, own: u64) u64 {
        if (own < self.clock) return self.clock - own;
        self.clock = own;
        return 0;
    }

    /// The run is ending: every core's loop returns at its next boundary,
    /// every core asleep wakes to see it.
    pub fn stopAll(self: *Shared) void {
        self.stopping.store(true, .release);
        for (self.exit_req[0..self.n]) |p| if (p) |x| {
            @atomicStore(bool, x, true, .release);
        };
        self.wakeAll();
    }
};

/// `Table` with every helper called under the machine lock of the thread's
/// machine (`Shared.current`); a thread with none calls straight through.
pub fn lockedHelpers(comptime Helper: type, comptime table: []const Helper) [table.len]Helper {
    var out: [table.len]Helper = undefined;
    inline for (0..table.len) |i| {
        out[i] = struct {
            fn f(ctx: ?*anyopaque, args: []const u64) @typeInfo(@typeInfo(Helper).pointer.child).@"fn".return_type.? {
                const m = Shared.current orelse return table[i](ctx, args);
                m.lock();
                defer m.unlock();
                return table[i](ctx, args);
            }
        }.f;
    }
    return out;
}

const testing = std.testing;

test "mt lock: re-entered on one thread, the hub names its holder, release wakes a sleeper with an interrupt (PLAN.md M32 SP-6)" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    var sh = Shared.init(testing.io, testing.allocator, 2, &space);
    defer sh.deinit();
    sh.enterThread(1);
    defer Shared.leaveThread();
    sh.lock();
    try testing.expectEqual(1, space.core);
    sh.lock();
    sh.unlock();
    try testing.expect(Shared.held());
    // Core 0 asleep until clock 100; an interrupt for it marks it awake
    // as the lock goes.
    var irq = false;
    sh.exit_req[0] = &irq;
    sh.asleep[0] = true;
    sh.sleepers = 1;
    sh.wake_at[0] = 100;
    sh.clock = 50;
    sh.unlock();
    try testing.expect(sh.asleep[0]);
    sh.lock();
    irq = true;
    sh.unlock();
    try testing.expect(!sh.asleep[0]);
    try testing.expectEqual(0, sh.sleepers);
    // ... or its deadline passing on the machine clock.
    irq = false;
    sh.lock();
    sh.asleep[0] = true;
    sh.sleepers = 1;
    try testing.expectEqual(0, sh.syncClock(120));
    try testing.expectEqual(20, sh.syncClock(100));
    sh.unlock();
    try testing.expect(!sh.asleep[0]);
}

test "mt work for another core runs on its thread at its boundary, and helpers wrapped take the lock" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    var sh = Shared.init(testing.io, testing.allocator, 2, &space);
    defer sh.deinit();
    const W = struct {
        var sum: u64 = 0;
        fn add(_: *anyopaque, args: [4]u64) void {
            sum += args[0];
        }
        fn h(_: ?*anyopaque, args: []const u64) error{Stop}!u64 {
            return @intFromBool(Shared.held()) + args[0];
        }
    };
    sh.enterThread(0);
    defer Shared.leaveThread();
    sh.lock();
    sh.runOn(1, .{ .func = W.add, .ctx = &sh, .args = .{ 5, 0, 0, 0 } });
    sh.runOn(1, .{ .func = W.add, .ctx = &sh, .args = .{ 7, 0, 0, 0 } });
    sh.unlock();
    try testing.expectEqual(0, sh.takeRequests(0));
    try testing.expectEqual(Req.remote, sh.takeRequests(1));
    sh.lock();
    sh.drainRemote(1);
    sh.unlock();
    try testing.expectEqual(12, W.sum);
    const Helper = *const fn (?*anyopaque, []const u64) error{Stop}!u64;
    const table = comptime lockedHelpers(Helper, &.{W.h});
    try testing.expectEqual(11, try table[0](null, &.{10}));
    try testing.expect(!Shared.held());
}
