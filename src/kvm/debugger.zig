//! The debugger over the KVM machine (`ladybug run` with a breakpoint, a
//! watchpoint or `-i`): the machine as a `Target` of the REPL in
//! src/frontend/debugger.zig.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const debugger = @import("../frontend/debugger.zig");
const Target = debugger.Target;
const HELP = debugger.HELP;
const replOn = debugger.replOn;
const machine_mod = @import("machine.zig");
const Machine = machine_mod.Machine;
const StopReason = machine_mod.StopReason;
const Snapshot = @import("snapshot.zig").Snapshot;
const hexdump = @import("../core/dump.zig").hexdump;

/// The KVM machine as a `Target`.
const MachineTarget = struct {
    m: *Machine,
    gpa: Allocator,
    io: Io,
    stop: StopReason,

    fn from(ctx: *anyopaque) *MachineTarget {
        return @ptrCast(@alignCast(ctx));
    }

    const vt = Target.VTable{
        .help = HELP,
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
    };

    fn reportFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        try w.writeAll("ladybug: ");
        try self.stop.describe(w);
        try w.writeByte('\n');
        if (self.stop.isResumable()) try self.m.writeRegisters(w);
    }
    fn resumableFn(ctx: *anyopaque) bool {
        return from(ctx).stop.isResumable();
    }
    fn contFn(ctx: *anyopaque, _: *Io.Writer) anyerror!void {
        const self = from(ctx);
        machine_mod.clearInterrupt();
        self.stop = try self.m.resumeGuest();
    }
    fn stepFn(ctx: *anyopaque, n: u64, _: *Io.Writer) anyerror!void {
        const self = from(ctx);
        machine_mod.clearInterrupt();
        for (0..n) |_| {
            self.stop = try self.m.step();
            if (self.stop != .step) break;
        }
    }
    fn regsFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        try from(ctx).m.writeRegisters(w);
    }
    fn pcFn(ctx: *anyopaque) anyerror!u64 {
        return resolve(from(ctx).m, null);
    }
    fn examineFn(ctx: *anyopaque, at: u64, len: usize, w: *Io.Writer) anyerror!void {
        if (from(ctx).m.readLinear(at, len)) |bytes| {
            try hexdump(w, at, bytes);
        } else |read_err| {
            try w.print("cannot read 0x{x}: {t}\n", .{ at, read_err });
        }
    }
    fn writeFn(ctx: *anyopaque, addr: u64, bytes: []const u8, w: *Io.Writer) anyerror!void {
        if (from(ctx).m.writeLinear(addr, bytes)) {
            try w.print("wrote {d} byte(s) at 0x{x}\n", .{ bytes.len, addr });
        } else |e| {
            try w.print("cannot write 0x{x}: {t}\n", .{ addr, e });
        }
    }
    fn setBreakFn(ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void {
        if (from(ctx).m.addBreakpoint(addr)) {
            try w.print("breakpoint at 0x{x}\n", .{addr});
        } else |e| {
            try w.print("cannot break at 0x{x}: {t}\n", .{ addr, e });
        }
    }
    fn delBreakFn(ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void {
        if (try from(ctx).m.removeBreakpoint(addr)) {
            try w.print("removed breakpoint at 0x{x}\n", .{addr});
        } else {
            try w.print("no breakpoint at 0x{x}\n", .{addr});
        }
    }
    fn listBreaksFn(ctx: *anyopaque, w: *Io.Writer) anyerror!void {
        const list = from(ctx).m.breakpointList();
        if (list.len == 0) try w.writeAll("no breakpoints\n");
        for (list) |addr| try w.print("  0x{x}\n", .{addr});
    }
    fn traceFn(ctx: *anyopaque, on: bool, w: *Io.Writer) anyerror!void {
        from(ctx).m.setTracing(on);
        try w.print("tracing {s}\n", .{if (on) "on" else "off"});
    }
    fn snapFn(ctx: *anyopaque, path: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        try writeSnapshot(self.m, self.gpa, self.io, path, w);
    }
    fn restoreFn(ctx: *anyopaque, path: []const u8, w: *Io.Writer) anyerror!void {
        const self = from(ctx);
        try readSnapshot(self.m, self.gpa, self.io, path, w);
    }
};

/// Run the REPL over a KVM machine until the user continues to a terminal
/// stop, or quits.
///
/// Returns the reason the guest finally stopped, or null if the user quit.
pub fn repl(
    m: *Machine,
    gpa: Allocator,
    io: Io,
    initial: StopReason,
    err: *Io.Writer,
) !?StopReason {
    var stdin_buf: [1024]u8 = undefined;
    var stdin_reader: Io.File.Reader = .init(.stdin(), io, &stdin_buf);
    var mt = MachineTarget{ .m = m, .gpa = gpa, .io = io, .stop = initial };
    try err.writeByte('\n');
    if (!try replOn(.{ .ctx = &mt, .vt = &MachineTarget.vt }, &stdin_reader.interface, stdin_buf.len, err)) return null;
    return mt.stop;
}

fn resolve(m: *Machine, addr: ?u64) !u64 {
    if (addr) |a| return a;
    return m.linearRip(try m.getRegs());
}

fn writeSnapshot(m: *Machine, gpa: Allocator, io: Io, path: []const u8, err: *Io.Writer) !void {
    var snap = m.snapshot(gpa) catch |e| {
        try err.print("cannot snapshot: {t}\n", .{e});
        return;
    };
    defer snap.deinit();

    const bytes = try snap.toBytes(gpa);
    defer gpa.free(bytes);

    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes }) catch |e| {
        try err.print("cannot write {s}: {t}\n", .{ path, e });
        return;
    };
    try err.print("wrote {d} bytes of snapshot to {s}\n", .{ bytes.len, path });
}

fn readSnapshot(m: *Machine, gpa: Allocator, io: Io, path: []const u8, err: *Io.Writer) !void {
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
        try err.print("cannot read {s}: {t}\n", .{ path, e });
        return;
    };
    defer gpa.free(bytes);

    var snap = Snapshot.fromBytes(gpa, bytes) catch |e| {
        try err.print("{s} is not a usable snapshot: {t}\n", .{ path, e });
        return;
    };
    defer snap.deinit();

    m.restore(snap) catch |e| {
        try err.print("cannot restore: {t}\n", .{e});
        return;
    };
    try err.print("restored {s}\n", .{path});
    try m.writeRegisters(err);
}
