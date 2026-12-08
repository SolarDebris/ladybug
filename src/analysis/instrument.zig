//! Instrumentation (M12.SI part I): one place every observer of a run
//! attaches to, and the one thing they are given to work with.
//!
//! A hook is a function plus a filter. What they can see:
//!
//!   translate   a block was lifted (its address, reach and length)
//!   block       a block is about to run
//!   insn        an instruction at one of a set of pcs is about to run
//!   mem         a guest access, before and after, filtered by range
//!   exception   entry, return, or a reset
//!   stop        the run ended, and why
//!
//! What a hook can do, through the `Ctx` it is handed: read and write
//! registers by name and memory by address, read and set the pc (so an
//! `insn` hook is function hooking: make `HAL_Delay` return at once),
//! stop the run, take and restore snapshots, and write to the log. The
//! state a hook sees is the state the guest has: the engine settles any
//! deferred writes before calling one, and notices a hook that wrote the
//! code about to run.
//!
//! With nothing attached this costs nothing: every hook list is empty and
//! the engine's fast paths are untouched. A pc hook forces the exact form
//! only in the blocks that contain one of its pcs; a memory hook goes
//! through the address space's hook list, which turns the fast memory
//! path off for as long as it is attached.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const emu = @import("../emu.zig");
const interp = @import("../ir.zig").interp;
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;

pub const Action = interp.Action;

/// What a hook is handed: the machine, and what it may do to it.
pub const Ctx = struct {
    s: *Session,
    core: *Core,
    /// The pc the hook was called for (an `insn` hook), else the pc now.
    pc: u64,

    /// A register by schema name (`r0`, `sp`, `lr`, `pc`, `xpsr`, `nf`,
    /// `s3`...), or null if the architecture has no such register.
    pub fn reg(self: Ctx, name: []const u8) ?u64 {
        const r = self.find(name) orelse return self.s.derivedReg(name);
        return emu.snapfile.readLe(self.s.stateBytes()[r.offset..][0..r.size]);
    }

    /// Set one. False if there is no such register, or if it is one the
    /// core composes (`Session.derivedReg`), which is read-only.
    pub fn setReg(self: Ctx, name: []const u8, value: u64) bool {
        const r = self.find(name) orelse return false;
        const st = self.s.stateBytes();
        for (0..r.size) |k| st[r.offset + k] = @truncate(value >> @intCast(8 * k));
        if (self.s.trace_rec) |rec| rec.stateChanged(st);
        return true;
    }

    fn find(self: Ctx, name: []const u8) ?emu.trace.Reg {
        const info = self.s.traceArch();
        // A name the state has is itself (`pc` on RISC-V, MIPS, Xtensa and
        // AArch64); else the architecture's alias for it. The ARM aliases
        // applied everywhere before M28 RH-2: `cpu.pc = x` on RISC-V wrote
        // nothing (there is no r15) and `cpu.sp` on MIPS read r13.
        for (info.schema) |r| if (std.mem.eql(u8, r.name, name)) return r;
        const which = aliasOf(info.arch, name) orelse return null;
        for (info.schema) |r| if (std.mem.eql(u8, r.name, which)) return r;
        return null;
    }

    /// The architecture's conventional names for its stack pointer, link
    /// register and pc, as the state stores them.
    pub fn aliasOf(arch: []const u8, name: []const u8) ?[]const u8 {
        const T = struct { []const u8, []const u8 };
        const table: []const T = if (std.mem.startsWith(u8, arch, "arm-a64"))
            &.{ .{ "lr", "x30" }, .{ "fp", "x29" } }
        else if (std.mem.startsWith(u8, arch, "arm"))
            &.{ .{ "sp", "r13" }, .{ "lr", "r14" }, .{ "pc", "r15" } }
        else if (std.mem.startsWith(u8, arch, "riscv"))
            &.{ .{ "ra", "x1" }, .{ "sp", "x2" }, .{ "lr", "x1" } }
        else if (std.mem.eql(u8, arch, "mips32"))
            &.{ .{ "sp", "r29" }, .{ "ra", "r31" }, .{ "lr", "r31" } }
        else if (std.mem.startsWith(u8, arch, "xtensa"))
            &.{ .{ "sp", "a1" }, .{ "ra", "a0" }, .{ "lr", "a0" } }
        else if (std.mem.eql(u8, arch, "x86"))
            &.{ .{ "sp", "r4" }, .{ "pc", "rip" } }
        else
            &.{};
        for (table) |e| if (std.mem.eql(u8, e[0], name)) return e[1];
        return null;
    }

    /// Guest memory into `buf`. False if any of it is not memory (a
    /// device is not read: a hook must not have side effects it did not
    /// ask for). With an MMU on, `addr` is virtual, mapped as the core
    /// would map a read now.
    pub fn read(self: Ctx, addr: u64, buf: []u8) bool {
        self.s.sys.space.readVirtual(addr, buf) catch return false;
        return true;
    }

    pub fn write(self: Ctx, addr: u64, bytes: []const u8) bool {
        self.s.sys.space.writeVirtual(addr, bytes) catch return false;
        return true;
    }

    /// Where the guest will go next: setting it from an `insn` hook skips
    /// that instruction and dispatches there instead.
    pub fn setPc(self: Ctx, pc: u64) void {
        _ = self.setReg("pc", pc);
        self.core.redirected = true;
    }

    /// End the run (as `--max-insns` does, reported as `requested`).
    pub fn stopRun(self: Ctx) void {
        self.core.stop_asked = true;
    }

    pub fn retired(self: Ctx) u64 {
        return self.s.retired();
    }

    /// Where the log lines go (`--script`'s `print`, a tool's own notes).
    pub fn log(self: Ctx) ?*Io.Writer {
        return self.core.out;
    }
};

pub const MemEvent = struct {
    /// Where the access landed, after aliases and bit-band windows.
    addr: u64,
    /// The bytes it covered (a host write may be long).
    len: u64 = 0,
    size: u8,
    /// A write's value, or what a read returned (`after` only).
    value: u64,
    write: bool,
    /// False before the access, true after it.
    after: bool,
    /// The instruction that made it.
    pc: u64,
    /// The access is to a device, not to memory.
    mmio: bool,
    /// ladybug made it on the guest's behalf (a peripheral's DMA or page
    /// erase, data injection): `pc` is 0.
    host: bool = false,
};

pub const ExcEvent = emu.trace.Event;

/// One attached observer. Every callback is optional; `name` is for
/// messages.
pub const Hook = struct {
    name: []const u8 = "hook",
    ctx: ?*anyopaque = null,
    /// The pcs an `insn` callback wants. Empty: none (the callback is not
    /// called); the core keys them all into one set.
    pcs: []const u64 = &.{},
    /// The ranges a `mem` callback wants. Empty: every access.
    ranges: []const Range = &.{},
    /// Does the `mem` callback want the `before` phase too (to replace a
    /// read's value, as data injection does)? Default: after only.
    want_before: bool = false,

    on_translate: ?*const fn (ctx: ?*anyopaque, c: Ctx, pc: u64, pc_end: u64, insns: u64) void = null,
    on_block: ?*const fn (ctx: ?*anyopaque, c: Ctx, pc: u64) void = null,
    on_insn: ?*const fn (ctx: ?*anyopaque, c: Ctx, pc: u64) void = null,
    on_mem: ?*const fn (ctx: ?*anyopaque, c: Ctx, e: MemEvent) void = null,
    on_exception: ?*const fn (ctx: ?*anyopaque, c: Ctx, e: ExcEvent) void = null,
    on_stop: ?*const fn (ctx: ?*anyopaque, c: Ctx, stop: Stop) void = null,

    pub const Range = struct { lo: u64, hi: u64, write: bool = true, read: bool = true };
};

/// The instrumentation attached to one session.
pub const Core = struct {
    gpa: Allocator,
    s: *Session,
    hooks: std.ArrayList(Hook) = .empty,
    /// Every `insn` pc any hook asked for; what the interpreter checks.
    pcs: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// Where `Ctx.log` writes.
    out: ?*Io.Writer = null,
    /// A hook called `setPc`, or `stopRun`.
    redirected: bool = false,
    stop_asked: bool = false,
    /// True while a hook is running: the address-space hook must not
    /// report a hook's own reads and writes as guest accesses.
    inside: bool = false,
    mem_attached: bool = false,

    pub fn init(gpa: Allocator, s: *Session) Core {
        return .{ .gpa = gpa, .s = s };
    }

    pub fn deinit(self: *Core) void {
        self.detach();
        self.hooks.deinit(self.gpa);
        self.pcs.deinit(self.gpa);
    }

    /// Add a hook. Attach again afterwards (`attach`) if the run has
    /// already started.
    pub fn add(self: *Core, h: Hook) Allocator.Error!void {
        try self.hooks.append(self.gpa, h);
        for (h.pcs) |pc| try self.pcs.put(self.gpa, pc, {});
    }

    fn wants(self: *const Core, comptime field: []const u8) bool {
        for (self.hooks.items) |h| if (@field(h, field) != null) return true;
        return false;
    }

    /// Wire the hooks the session needs into the engine and the address
    /// space. Nothing is installed for a callback nobody wants.
    /// Drop the hook registered with this `ctx` and put the wiring back
    /// the way the hooks that are left want it: its pcs leave the
    /// instruction set, so the blocks that held them are optimised again,
    /// and the address-space hook's range shrinks -- or goes altogether,
    /// which is what puts the no-hook fast path back for a caller that
    /// added a memory hook and then removed it.
    pub fn remove(self: *Core, hook_ctx: ?*anyopaque) Allocator.Error!bool {
        var found = false;
        var i: usize = 0;
        while (i < self.hooks.items.len) {
            if (self.hooks.items[i].ctx == hook_ctx) {
                _ = self.hooks.orderedRemove(i);
                found = true;
            } else i += 1;
        }
        if (!found) return false;
        self.pcs.clearRetainingCapacity();
        for (self.hooks.items) |h| for (h.pcs) |pc| try self.pcs.put(self.gpa, pc, {});
        self.detach();
        try self.attach();
        return true;
    }

    pub fn attach(self: *Core) Allocator.Error!void {
        const s = self.s;
        if (self.wants("on_translate")) s.setTranslateHook(.{ .ctx = self, .func = onTranslate });
        if (self.wants("on_block")) s.addBlockHook(.{ .ctx = self, .func = onBlock });
        if (self.wants("on_insn") and self.pcs.count() > 0) {
            s.setInsnHook(.{ .ctx = self, .pcs = &self.pcs, .func = onInsn });
        }
        if (self.wants("on_mem")) {
            // One range covering every hook's, so the pages nobody watches
            // stay on the fast memory path. A hook with no range at all
            // wants everything. Recomputed on every attach: a hook added
            // after the first widens what the address space reports, and
            // the installed hook is updated in place rather than left
            // with the range it was created with.
            var lo: u64 = std.math.maxInt(u64);
            var hi: u64 = 0;
            var all = false;
            for (self.hooks.items) |h| {
                if (h.on_mem == null) continue;
                if (h.ranges.len == 0) all = true;
                for (h.ranges) |r| {
                    lo = @min(lo, r.lo);
                    hi = @max(hi, r.hi);
                }
            }
            const want = emu.space.Hook{
                .ctx = self,
                .func = onAccess,
                .ranged = !all and hi > lo,
                .lo = lo,
                .hi = hi,
            };
            if (self.mem_attached) {
                for (s.sys.space.hooks.items) |*h| {
                    if (h.ctx == @as(?*anyopaque, self)) {
                        if (h.ranged != want.ranged or h.lo != want.lo or h.hi != want.hi) {
                            h.* = want;
                            // The pages it now watches must leave the fast path.
                            s.sys.space.tlb.flush();
                        }
                    }
                }
            } else {
                try s.sys.space.addHook(want);
                self.mem_attached = true;
            }
        }
        if (self.wants("on_exception")) s.setEventSink(.{ .ctx = self, .func = onException });
    }

    pub fn detach(self: *Core) void {
        const s = self.s;
        s.setTranslateHook(null);
        s.setInsnHook(null);
        if (self.mem_attached) {
            const hooks = &s.sys.space.hooks;
            for (hooks.items, 0..) |h, i| if (h.ctx == @as(?*anyopaque, self)) {
                _ = hooks.orderedRemove(i);
                break;
            };
            s.sys.space.tlb.flush();
            self.mem_attached = false;
        }
    }

    fn ctx(self: *Core, pc: u64) Ctx {
        return .{ .s = self.s, .core = self, .pc = pc };
    }

    /// Call `each` for every hook that has `field`, inside the no-report
    /// window.
    fn enter(self: *Core) bool {
        if (self.inside) return false;
        self.inside = true;
        return true;
    }

    fn leave(self: *Core) void {
        self.inside = false;
    }

    // -- the wiring ---------------------------------------------------------

    fn onTranslate(c: ?*anyopaque, pc: u64, pc_end: u64, insns: u64) void {
        const self: *Core = @ptrCast(@alignCast(c.?));
        if (!self.enter()) return;
        defer self.leave();
        const cx = self.ctx(pc);
        var i: usize = 0;
        while (i < self.hooks.items.len) : (i += 1) {
            const h = self.hooks.items[i];
            if (h.on_translate) |f| f(h.ctx, cx, pc, pc_end, insns);
        }
    }

    fn onBlock(c: ?*anyopaque, pc: u64) void {
        const self: *Core = @ptrCast(@alignCast(c.?));
        if (!self.enter()) return;
        defer self.leave();
        const cx = self.ctx(pc);
        var i: usize = 0;
        while (i < self.hooks.items.len) : (i += 1) {
            const h = self.hooks.items[i];
            if (h.on_block) |f| f(h.ctx, cx, pc);
        }
        self.applyAsks();
    }

    fn onInsn(c: ?*anyopaque, pc: u64) interp.Action {
        const self: *Core = @ptrCast(@alignCast(c.?));
        if (!self.enter()) return .go;
        defer self.leave();
        self.redirected = false;
        const cx = self.ctx(pc);
        for (self.hooks.items) |h| {
            if (h.on_insn) |f| {
                if (h.pcs.len != 0) {
                    var mine = false;
                    for (h.pcs) |p| if (p == pc) {
                        mine = true;
                    };
                    if (!mine) continue;
                }
                f(h.ctx, cx, pc);
            }
        }
        if (self.stop_asked) {
            self.stop_asked = false;
            return .stop;
        }
        if (self.redirected) {
            self.redirected = false;
            return .redirect;
        }
        return .go;
    }

    fn onAccess(c: ?*anyopaque, a: emu.space.Access) ?u64 {
        const self: *Core = @ptrCast(@alignCast(c.?));
        if (a.kind == .fetch) return null;
        if (!self.enter()) return null; // a hook's own access
        defer self.leave();
        const write = a.kind == .write;
        const e = MemEvent{
            .addr = a.pa,
            .len = @max(a.pa_size, 1),
            .size = a.size,
            .value = a.value,
            .write = write,
            .after = a.phase == .after,
            .pc = a.pc,
            .host = a.host,
            .mmio = blk: {
                const sp = &self.s.sys.space;
                if (!sp.identityMapped()) break :blk false;
                const found = sp.resolve(a.pa) orelse break :blk false;
                break :blk found[0].kind == .mmio;
            },
        };
        const cx = self.ctx(a.pc);
        for (self.hooks.items) |h| {
            const f = h.on_mem orelse continue;
            if (!e.after and !h.want_before) continue;
            if (h.ranges.len != 0) {
                var mine = false;
                for (h.ranges) |r| {
                    if (write and !r.write) continue;
                    if (!write and !r.read) continue;
                    if (e.addr < r.hi and r.lo < e.addr + e.len) mine = true;
                    if (a.addr < r.hi and r.lo < a.addr + a.size) mine = true;
                }
                if (!mine) continue;
            }
            f(h.ctx, cx, e);
        }
        self.applyAsks();
        return null;
    }

    fn onException(c: *anyopaque, e: ExcEvent) void {
        const self: *Core = @ptrCast(@alignCast(c));
        if (!self.enter()) return;
        defer self.leave();
        const cx = self.ctx(self.s.programCounter());
        var i: usize = 0;
        while (i < self.hooks.items.len) : (i += 1) {
            const h = self.hooks.items[i];
            if (h.on_exception) |f| f(h.ctx, cx, e);
        }
    }

    /// A hook asked for a stop or a redirect somewhere a redirect makes no
    /// sense (a block or memory hook): a stop still does.
    fn applyAsks(self: *Core) void {
        self.redirected = false;
        if (self.stop_asked) {
            self.stop_asked = false;
            self.s.requestStop();
        }
    }

    /// The run ended: tell the hooks that asked.
    pub fn finish(self: *Core, stop: Stop) void {
        if (!self.enter()) return;
        defer self.leave();
        const cx = self.ctx(self.s.programCounter());
        var i: usize = 0;
        while (i < self.hooks.items.len) : (i += 1) {
            const h = self.hooks.items[i];
            if (h.on_stop) |f| f(h.ctx, cx, stop);
        }
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the hook filters pick out what each hook asked for" {
    // Hook.pcs and Hook.ranges are what the core keys its filters by; the
    // engine-side behaviour is covered by tests/firmware/instr_check.py.
    const h = Hook{ .pcs = &.{ 0x100, 0x200 }, .ranges = &.{.{ .lo = 0x2000_0000, .hi = 0x2000_0010, .read = false }} };
    try testing.expect(h.ranges[0].write and !h.ranges[0].read);
    var pcs: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer pcs.deinit(testing.allocator);
    for (h.pcs) |pc| try pcs.put(testing.allocator, pc, {});
    const ih = interp.InsnHook{ .pcs = &pcs, .func = struct {
        fn f(_: ?*anyopaque, _: u64) interp.Action {
            return .go;
        }
    }.f };
    try testing.expect(ih.wants(0x100) and ih.wants(0x200) and !ih.wants(0x104));
}
