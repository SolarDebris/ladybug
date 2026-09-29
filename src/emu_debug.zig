//! The debugger for `ladybug emu` (M12.SI S3): the REPL of
//! src/debugger.zig over an emulator session. Registers come from the
//! core's state schema, so it is the same for every architecture;
//! breakpoints stop before the instruction at a pc (the interpreter checks
//! each boundary), watchpoints after an access to a range (an address-space
//! hook), and snapshots are named nodes of a tree in memory
//! (src/snaptree.zig) or files.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const debugger = @import("debugger.zig");
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const emu = @import("emu.zig");
const snaptree = @import("snaptree.zig");
const hexdump = @import("dump.zig").hexdump;

pub const Watch = struct { addr: u64, len: u64, write: bool };

pub const Why = enum { start, step, breakpoint, watchpoint, budget, stop, restored };

pub const EmuDebug = struct {
    gpa: Allocator,
    io: Io,
    s: *Session,
    /// Where the text trace goes when `t on`.
    trace_to: *Io.Writer,
    breaks: std.AutoHashMapUnmanaged(u64, void) = .empty,
    watches: std.ArrayList(Watch) = .empty,
    hit: ?struct { addr: u64, size: u8, value: u64, write: bool, pc: u64 } = null,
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

    pub fn init(gpa: Allocator, io: Io, s: *Session, trace_to: *Io.Writer, limit: ?u64) EmuDebug {
        return .{ .gpa = gpa, .io = io, .s = s, .trace_to = trace_to, .tree = .init(gpa, s), .limit = limit };
    }

    pub fn deinit(self: *EmuDebug) void {
        self.s.setDebug(null, false);
        if (self.hook_added) self.removeHook();
        self.breaks.deinit(self.gpa);
        self.watches.deinit(self.gpa);
        self.tree.deinit();
    }

    pub fn target(self: *EmuDebug) debugger.Target {
        return .{ .ctx = self, .vt = &vt };
    }

    fn from(ctx: *anyopaque) *EmuDebug {
        return @ptrCast(@alignCast(ctx));
    }

    // -- running ---------------------------------------------------------------

    /// Run at most `n` instructions (null: until something stops it), and
    /// work out why it stopped.
    pub fn go(self: *EmuDebug, n: ?u64) !void {
        var budget = n;
        if (self.limit) |l| {
            const left = l -| self.s.retired();
            budget = if (budget) |b| @min(b, left) else left;
        }
        const before = self.s.retired();
        self.s.setDebug(if (self.breaks.count() > 0) &self.breaks else null, self.watches.items.len > 0);
        self.hit = null;
        self.stop = try self.s.run(budget);
        self.why = switch (self.stop) {
            .max_insns => blk: {
                if (self.hit != null) break :blk .watchpoint;
                const ran = self.s.retired() - before;
                if (n != null and ran >= n.?) break :blk .step;
                if (self.breaks.contains(self.s.programCounter())) break :blk .breakpoint;
                break :blk .budget;
            },
            else => .stop,
        };
    }

    /// Can the guest go on? After a fault or the end of its budget, no.
    pub fn resumable(self: *const EmuDebug) bool {
        return switch (self.why) {
            .start, .step, .breakpoint, .watchpoint, .restored => true,
            .budget, .stop => false,
        };
    }

    fn describe(self: *EmuDebug, w: *Io.Writer) !void {
        const pc = self.s.programCounter();
        switch (self.why) {
            .start => try w.print("at pc=0x{x:0>8}, {d} instructions retired", .{ pc, self.s.retired() }),
            .step => try w.print("stepped to pc=0x{x:0>8} ({d} retired)", .{ pc, self.s.retired() }),
            .breakpoint => try w.print("breakpoint at pc=0x{x:0>8} ({d} retired)", .{ pc, self.s.retired() }),
            .watchpoint => {
                const h = self.hit.?;
                try w.print("watchpoint: {s} of {d} byte(s) at 0x{x:0>8}, value 0x{x} (by pc=0x{x:0>8}; now at pc=0x{x:0>8}, {d} retired)", .{ if (h.write) "write" else "read", h.size, h.addr, h.value, h.pc, pc, self.s.retired() });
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
        if (a.phase != .after or a.kind == .fetch or self.hit != null) return null;
        for (self.watches.items) |wt| {
            if (wt.write != (a.kind == .write)) continue;
            if (a.addr < wt.addr + wt.len and wt.addr < a.addr + a.size) {
                self.hit = .{ .addr = a.addr, .size = a.size, .value = a.value, .write = a.kind == .write, .pc = a.pc };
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
            try w.print("{s} = 0x{x}\n", .{ name_in, value });
            return;
        };
        try w.print("no register '{s}' (see `r`)\n", .{name_in});
    }

    // -- the Target ---------------------------------------------------------------

    const vt = debugger.Target.VTable{
        .help = debugger.EMU_HELP,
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
        self.s.sys.space.readBytes(at, buf) catch |e| {
            try w.print("cannot read 0x{x}: {t} (memory only: not a device)\n", .{ at, e });
            return;
        };
        try hexdump(w, at, buf);
    }
    fn writeFn(ctx: *anyopaque, addr: u64, bytes: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        self.s.sys.space.writeBytes(addr, bytes) catch |e| {
            try w.print("cannot write 0x{x}: {t}\n", .{ addr, e });
            return;
        };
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
            // Pages the file does not have are as loaded: only a fresh
            // machine has those, so going back to the file from here
            // needs every page written since to be put back first.
            if (self.tree.root == null) _ = try self.tree.take("(start)");
            self.tree.restore(0) catch {};
            self.s.apply(&snap, false) catch |e| {
                try w.print("cannot restore '{s}': {s}\n", .{ name, if (e == error.Refused) self.s.snap_diag.message() else @errorName(e) });
                return;
            };
            self.tree.base = null;
            self.s.sys.space.clearDirty();
        }
        self.why = .restored;
        try w.print("restored '{s}' ({d} instructions)\n", .{ name, self.s.retired() });
        try self.writeRegs(w);
    }
    fn otherFn(ctx: *anyopaque, cmd: *const debugger.Command, w: *Io.Writer) anyerror!bool {
        const self = from(ctx);
        switch (cmd.*) {
            .set_reg => |sr| try self.setReg(sr.name.slice(), sr.value, w),
            .watch => |wt| {
                try self.watches.append(self.gpa, .{ .addr = wt.addr, .len = wt.len, .write = wt.write });
                if (!self.hook_added) {
                    try self.s.sys.space.addHook(.{ .ctx = self, .func = watchHook });
                    self.hook_added = true;
                }
                try w.print("watching {s} of 0x{x}..0x{x}\n", .{ if (wt.write) "writes" else "reads", wt.addr, wt.addr + wt.len });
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
                if (self.watches.items.len == 0 and self.hook_added) self.removeHook();
                try w.print("{s} at 0x{x}\n", .{ if (removed) "removed the watchpoint" else "no watchpoint", addr });
            },
            .list_watches => {
                if (self.watches.items.len == 0) try w.writeAll("no watchpoints\n");
                for (self.watches.items) |wt| try w.print("  {s} 0x{x}..0x{x}\n", .{ if (wt.write) "write" else "read ", wt.addr, wt.addr + wt.len });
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
pub fn run(gpa: Allocator, io: Io, s: *Session, breaks: []const u64, stop_first: bool, limit: ?u64, console: ?*Io.Writer, err: *Io.Writer) !?Stop {
    var d = EmuDebug.init(gpa, io, s, err, limit);
    defer d.deinit();
    d.console = console;
    for (breaks) |b| try d.breaks.put(gpa, b, {});
    if (!stop_first) {
        try d.go(null);
        if (d.why != .breakpoint) return d.stop;
    }
    var stdin_buf: [1024]u8 = undefined;
    var stdin_reader: Io.File.Reader = .init(.stdin(), io, &stdin_buf);
    if (!try debugger.replOn(d.target(), &stdin_reader.interface, stdin_buf.len, err)) return null;
    // Input ended (or the guest can go no further): let it finish.
    if (d.resumable()) try d.go(null);
    return d.stop;
}
