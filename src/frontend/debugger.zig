//! An interactive debugger over a stopped machine.
//!
//! Deliberately small and gdb-flavoured: the point is to poke at a guest that
//! has hit a breakpoint without leaving the tool. One REPL, over any
//! `Target`: the KVM machine (`ladybug run`) and the emulator
//! (`ladybug emu --debug`, src/frontend/emu_debug.zig). A command a target cannot do
//! says so rather than pretending.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const machine_mod = @import("../core/machine.zig");
const Machine = machine_mod.Machine;
const StopReason = machine_mod.StopReason;
const Snapshot = @import("../core/snapshot.zig").Snapshot;
const hexdump = @import("../core/dump.zig").hexdump;

pub const HELP =
    \\  c                     continue
    \\  s [n]                 step one (or n) instructions
    \\  r                     registers
    \\  x [addr] [len]        hexdump memory (default: at rip, 64 bytes)
    \\  b <addr>              set a breakpoint
    \\  db <addr>             delete a breakpoint
    \\  bl                    list breakpoints
    \\  set <addr> <hex>      write bytes into guest memory
    \\  t [on|off]            toggle instruction tracing
    \\  snap <file>           write a snapshot
    \\  restore <file>        load a snapshot
    \\  q                     quit
    \\
    \\Addresses are linear; `rip` or `.` means the current instruction.
    \\An empty line repeats the last movement command.
    \\
;

/// The emulator's commands (src/frontend/emu_debug.zig).
pub const EMU_HELP =
    \\  c                     continue (to a breakpoint, a watchpoint or a stop)
    \\  s [n]                 step one (or n) instructions
    \\  r                     registers;  reg <name> <value>  sets one
    \\  x [addr] [len]        hexdump memory (default: at pc, 64 bytes)
    \\  disas [addr] [n]      disassemble (default: 8 at pc)
    \\  b <addr> / db / bl    breakpoints
    \\  w <addr> [len]        stop after a write to [addr, addr+len) (default 4)
    \\  rw <addr> [len]       ... or a read;  dw <addr> deletes;  wl lists
    \\  set <addr> <hex>      write bytes into guest memory
    \\  t [on|off]            toggle instruction tracing (stderr)
    \\  snap <name>           take a named snapshot, in memory
    \\  restore <name|file>   go back to a named snapshot, or a snapshot file
    \\  snaps                 list the named snapshots
    \\  save <file>           write the state now to a snapshot file
    \\  rs [n]                step back one (or n) instructions
    \\  rc                    continue backwards to a breakpoint or watchpoint
    \\  goto <n>              go to instruction count n (forwards or back)
    \\  lw <addr> [len]       when was [addr, addr+len) last written, and by what
    \\  gdb [host:]port       serve GDB's remote protocol there until gdb detaches
    \\  cpu [n]               the cores, or core n in focus (several cores)
    \\
    \\After the guest stops (a fault, the end of its budget) the debugger stays:
    \\step back from there with rs, rc or goto.
    \\  q                     quit
    \\
    \\Addresses are guest addresses -- virtual with an MMU on, for x, set and
    \\disas; `pc` or `.` means the current instruction.
    \\An empty line repeats the last movement command.
    \\
;

pub const ParseError = error{
    UnknownCommand,
    /// A command that needs an address or a path got none.
    MissingArgument,
    /// Not a number ladybug can read.
    BadNumber,
    /// `rip` where a concrete address is required.
    NeedsConcreteAddress,
    /// An odd number of hex digits, or a non-hex digit.
    BadHexBytes,
    /// More bytes than one command can carry.
    TooManyBytes,
    /// A path longer than one command can carry.
    PathTooLong,
};

/// The most bytes a single `set` command can write.
pub const MAX_WRITE_BYTES: usize = 256;
/// The longest path `snap` and `restore` accept.
pub const MAX_PATH: usize = 256;

/// A path carried by value.
///
/// Commands own their arguments outright rather than pointing into the line
/// they were parsed from. That line is a reused buffer, so a borrowed slice
/// would dangle the moment the next command is read -- and the repeat-on-blank
/// -line feature makes holding a command past its line the normal case.
pub const Path = struct {
    buf: [MAX_PATH]u8 = undefined,
    len: usize = 0,

    pub fn init(text: []const u8) ParseError!Path {
        if (text.len > MAX_PATH) return ParseError.PathTooLong;
        var p = Path{ .len = text.len };
        @memcpy(p.buf[0..text.len], text);
        return p;
    }

    pub fn slice(self: *const Path) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Bytes carried by value, for the same reason as `Path`.
pub const Bytes = struct {
    buf: [MAX_WRITE_BYTES]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const Bytes) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Command = union(enum) {
    cont,
    step: u64,
    regs,
    set_reg: struct { name: Path, value: u64 },
    watch: struct { addr: u64, len: u64, write: bool },
    del_watch: u64,
    list_watches,
    disas: struct { addr: ?u64, n: u32 },
    list_snaps,
    save: Path,
    rstep: u64,
    rcont,
    goto: u64,
    /// `cpu [n]`: the cores (several, PLAN.md M19), or put core n in focus.
    cpu: ?u64,
    last_write: struct { addr: u64, len: u64 },
    /// `gdb [HOST:]PORT`: the GDB stub, until gdb detaches.
    gdb: Path,
    /// `addr` null means "wherever RIP is".
    examine: struct { addr: ?u64, len: usize },
    set_break: u64,
    del_break: u64,
    list_breaks,
    write_mem: struct { addr: u64, bytes: Bytes },
    trace: bool,
    snapshot: Path,
    restore: Path,
    quit,
    help,
    /// A blank line: do whatever was done last.
    repeat,

    /// Should a blank line replay this?
    ///
    /// Only movement and inspection, following the gdb convention. Silently
    /// re-running `restore` or `snap` because someone leant on Enter would be
    /// a nasty surprise.
    pub fn isRepeatable(self: Command) bool {
        return switch (self) {
            .cont, .step, .regs, .examine, .list_breaks, .help, .rstep, .rcont, .disas, .list_watches, .list_snaps => true,
            else => false,
        };
    }
};

/// How a target resolves a name where an address was expected (an ELF
/// symbol). Null: this target has no symbols.
pub var symbols: ?struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, name: []const u8) ?u64,
} = null;

/// Parse an address. Returns null for `rip`, `pc` or `.`, which the caller
/// resolves against the machine. A word that is not a number is looked up
/// as a symbol (`symbols`).
pub fn parseAddr(word: []const u8) ParseError!?u64 {
    if (std.mem.eql(u8, word, "rip") or std.mem.eql(u8, word, "pc") or
        std.mem.eql(u8, word, "."))
    {
        return null;
    }
    if (word.len == 0) return ParseError.BadNumber;
    return std.fmt.parseInt(u64, word, 0) catch {
        if (symbols) |s| if (s.func(s.ctx, word)) |a| return a;
        return ParseError.BadNumber;
    };
}

fn concreteAddr(word: []const u8) ParseError!u64 {
    return (try parseAddr(word)) orelse ParseError.NeedsConcreteAddress;
}

/// Turn one line of input into a command. The result owns its arguments.
pub fn parse(line: []const u8) ParseError!Command {
    return parseVerb(line, null);
}

/// `parse`, reporting the word the command was spelled with (for a
/// message about a command this target does not have).
pub fn parseVerb(line: []const u8, verb_out: ?*[]const u8) ParseError!Command {
    var it = std.mem.tokenizeAny(u8, line, " \t\r\n");
    const verb = it.next() orelse return .repeat;
    if (verb_out) |v| v.* = verb;

    if (is(verb, &.{ "c", "cont", "continue" })) return .cont;
    if (is(verb, &.{ "s", "si", "step" })) {
        const n = if (it.next()) |w| try concreteAddr(w) else 1;
        return .{ .step = @max(n, 1) };
    }
    if (is(verb, &.{"reg"})) {
        const name = it.next() orelse return .regs;
        const v = try concreteAddr(it.next() orelse return ParseError.MissingArgument);
        return .{ .set_reg = .{ .name = try Path.init(name), .value = v } };
    }
    if (is(verb, &.{ "r", "regs", "info" })) return .regs;
    if (is(verb, &.{ "w", "watch", "rw", "rwatch" })) {
        const addr = try concreteAddr(it.next() orelse return ParseError.MissingArgument);
        const len = if (it.next()) |x| try concreteAddr(x) else 4;
        return .{ .watch = .{ .addr = addr, .len = @max(len, 1), .write = verb[0] == 'w' } };
    }
    if (is(verb, &.{ "dw", "unwatch" })) return .{ .del_watch = try concreteAddr(it.next() orelse return ParseError.MissingArgument) };
    if (is(verb, &.{ "wl", "watches" })) return .list_watches;
    if (is(verb, &.{ "disas", "dis", "u" })) {
        const addr = if (it.next()) |x| try parseAddr(x) else null;
        const n = if (it.next()) |x| try concreteAddr(x) else 8;
        return .{ .disas = .{ .addr = addr, .n = @intCast(@min(@max(n, 1), 4096)) } };
    }
    if (is(verb, &.{"snaps"})) return .list_snaps;
    if (is(verb, &.{"save"})) return .{ .save = try Path.init(it.next() orelse return ParseError.MissingArgument) };
    if (is(verb, &.{ "rs", "rstep" })) {
        const n = if (it.next()) |w| try concreteAddr(w) else 1;
        return .{ .rstep = @max(n, 1) };
    }
    if (is(verb, &.{ "rc", "rcont" })) return .rcont;
    if (is(verb, &.{"lw"})) {
        const addr = try concreteAddr(it.next() orelse return ParseError.MissingArgument);
        const len = if (it.next()) |x| try concreteAddr(x) else 4;
        return .{ .last_write = .{ .addr = addr, .len = @max(len, 1) } };
    }
    if (is(verb, &.{"gdb"})) return .{ .gdb = try Path.init(it.next() orelse return ParseError.MissingArgument) };
    if (is(verb, &.{"goto"})) return .{ .goto = try concreteAddr(it.next() orelse return ParseError.MissingArgument) };
    if (is(verb, &.{"cpu"})) return .{ .cpu = if (it.next()) |w| try concreteAddr(w) else null };
    if (is(verb, &.{ "x", "dump" })) {
        const addr = if (it.next()) |w| try parseAddr(w) else null;
        const len = if (it.next()) |w| try concreteAddr(w) else 64;
        return .{ .examine = .{ .addr = addr, .len = @intCast(len) } };
    }
    if (is(verb, &.{ "b", "break" })) {
        return .{ .set_break = try concreteAddr(it.next() orelse return ParseError.MissingArgument) };
    }
    if (is(verb, &.{ "db", "delete" })) {
        return .{ .del_break = try concreteAddr(it.next() orelse return ParseError.MissingArgument) };
    }
    if (is(verb, &.{ "bl", "breaks" })) return .list_breaks;
    if (is(verb, &.{ "set", "poke" })) {
        const addr = try concreteAddr(it.next() orelse return ParseError.MissingArgument);
        return .{ .write_mem = .{ .addr = addr, .bytes = try decodeHex(&it) } };
    }
    if (is(verb, &.{ "t", "trace" })) {
        const on = if (it.next()) |w|
            !(is(w, &.{ "off", "0", "no" }))
        else
            true;
        return .{ .trace = on };
    }
    if (is(verb, &.{ "snap", "snapshot" })) {
        return .{ .snapshot = try Path.init(it.next() orelse return ParseError.MissingArgument) };
    }
    if (is(verb, &.{"restore"})) {
        return .{ .restore = try Path.init(it.next() orelse return ParseError.MissingArgument) };
    }
    if (is(verb, &.{ "q", "quit", "exit" })) return .quit;
    if (is(verb, &.{ "h", "?", "help" })) return .help;
    return ParseError.UnknownCommand;
}

fn is(word: []const u8, names: []const []const u8) bool {
    for (names) |n| {
        if (std.mem.eql(u8, word, n)) return true;
    }
    return false;
}

/// Decode the remaining words as hex bytes. `90 90 cc` and `9090cc` both work.
fn decodeHex(it: *std.mem.TokenIterator(u8, .any)) ParseError!Bytes {
    var out = Bytes{};
    var pending: ?u8 = null;

    while (it.next()) |word| {
        for (word) |ch| {
            const nibble = std.fmt.charToDigit(ch, 16) catch return ParseError.BadHexBytes;
            if (pending) |hi| {
                if (out.len >= MAX_WRITE_BYTES) return ParseError.TooManyBytes;
                out.buf[out.len] = (hi << 4) | nibble;
                out.len += 1;
                pending = null;
            } else {
                pending = nibble;
            }
        }
    }
    if (pending != null) return ParseError.BadHexBytes; // odd digit count
    if (out.len == 0) return ParseError.MissingArgument;
    return out;
}

pub fn explain(err: ParseError) []const u8 {
    return switch (err) {
        ParseError.UnknownCommand => "unknown command; try `help`",
        ParseError.MissingArgument => "that command needs an argument",
        ParseError.BadNumber => "not a number, and not a symbol in the image",
        ParseError.NeedsConcreteAddress => "that command needs a real address, not `rip`",
        ParseError.BadHexBytes => "bytes must be an even number of hex digits",
        ParseError.TooManyBytes => "too many bytes for one command",
        ParseError.PathTooLong => "that path is too long",
    };
}

/// What the REPL drives. Each call reports failures itself (on `w`) and
/// returns normally; an error return is an I/O failure of the REPL.
pub const Target = struct {
    ctx: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        help: []const u8,
        /// The REPL goes on after a stop the guest cannot continue from
        /// (a target that can go backwards).
        stays_at_stop: bool = false,
        /// Say why the guest stopped, and show the registers if it can go on.
        report: *const fn (ctx: *anyopaque, w: *Io.Writer) anyerror!void,
        /// Can the guest go on from here?
        resumable: *const fn (ctx: *anyopaque) bool,
        cont: *const fn (ctx: *anyopaque, w: *Io.Writer) anyerror!void,
        step: *const fn (ctx: *anyopaque, n: u64, w: *Io.Writer) anyerror!void,
        regs: *const fn (ctx: *anyopaque, w: *Io.Writer) anyerror!void,
        /// The current instruction's address (for `x`, `disas` with none).
        pc: *const fn (ctx: *anyopaque) anyerror!u64,
        examine: *const fn (ctx: *anyopaque, addr: u64, len: usize, w: *Io.Writer) anyerror!void,
        write: *const fn (ctx: *anyopaque, addr: u64, bytes: []const u8, w: *Io.Writer) anyerror!void,
        set_break: *const fn (ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void,
        del_break: *const fn (ctx: *anyopaque, addr: u64, w: *Io.Writer) anyerror!void,
        list_breaks: *const fn (ctx: *anyopaque, w: *Io.Writer) anyerror!void,
        trace: *const fn (ctx: *anyopaque, on: bool, w: *Io.Writer) anyerror!void,
        snapshot: *const fn (ctx: *anyopaque, name: []const u8, w: *Io.Writer) anyerror!void,
        restore: *const fn (ctx: *anyopaque, name: []const u8, w: *Io.Writer) anyerror!void,
        /// Everything else (`reg`, watchpoints, `disas`, `snaps`, `save`,
        /// reverse execution): true if handled, false if this target has
        /// no such command.
        other: ?*const fn (ctx: *anyopaque, cmd: *const Command, w: *Io.Writer) anyerror!bool = null,
    };
};

/// Run the REPL until the user continues to a stop the guest cannot go on
/// from, or quits (false). `in` is the command input.
pub fn replOn(t: Target, in: *Io.Reader, line_limit: usize, err: *Io.Writer) !bool {
    var last: Command = .{ .step = 1 };
    try t.vt.report(t.ctx, err);

    while (true) {
        try err.writeAll("(ladybug) ");
        try err.flush();

        const line = in.takeDelimiter('\n') catch |e| switch (e) {
            error.StreamTooLong => {
                // takeDelimiter peeks, so an over-long line is still sitting in
                // the buffer. Without discarding the rest of it, the next read
                // hits the same error and the prompt spins forever.
                _ = in.discardDelimiterInclusive('\n') catch {};
                try err.print("line too long (limit {d} bytes)\n", .{line_limit});
                continue;
            },
            else => return e,
        } orelse {
            // EOF: treat as continue-to-the-end rather than a silent exit, so
            // piping a script in does not leave the guest half-run.
            try err.writeByte('\n');
            return true;
        };

        var typed: []const u8 = "";
        var cmd = parseVerb(line, &typed) catch |e| {
            try err.print("{s}\n", .{explain(e)});
            continue;
        };
        if (cmd == .repeat) typed = "";
        if (cmd == .repeat) cmd = last;
        if (cmd.isRepeatable()) last = cmd;

        switch (try execute(t, &cmd, typed, err)) {
            .more => {},
            .ended => return true,
            .quit => return false,
        }
        try err.flush();
    }
}

/// What the REPL does after a command.
pub const Flow = enum {
    /// Read the next one.
    more,
    /// The guest stopped where it cannot go on (and the target cannot go
    /// back): the REPL is done.
    ended,
    /// `q`.
    quit,
};

/// Run one command on `t`, its output on `w`. `typed` is the word it was
/// spelled with, for the message about a command this target lacks. The
/// REPL's loop, and the GDB stub's `monitor`.
pub fn execute(t: Target, cmd: *const Command, typed: []const u8, err: *Io.Writer) !Flow {
    switch (cmd.*) {
        .cont => {
            if (!t.vt.resumable(t.ctx)) {
                try err.writeAll("the guest cannot go on from here (step back with rs, rc or goto)\n");
                return .more;
            }
            try t.vt.cont(t.ctx, err);
            try t.vt.report(t.ctx, err);
            if (!t.vt.resumable(t.ctx) and !t.vt.stays_at_stop) return .ended;
        },
        .step => |n| {
            if (!t.vt.resumable(t.ctx)) {
                try err.writeAll("the guest cannot go on from here (step back with rs, rc or goto)\n");
                return .more;
            }
            try t.vt.step(t.ctx, n, err);
            try t.vt.report(t.ctx, err);
            if (!t.vt.resumable(t.ctx) and !t.vt.stays_at_stop) return .ended;
        },
        .regs => try t.vt.regs(t.ctx, err),
        .examine => |e| {
            const at = e.addr orelse try t.vt.pc(t.ctx);
            try t.vt.examine(t.ctx, at, e.len, err);
        },
        .set_break => |addr| try t.vt.set_break(t.ctx, addr, err),
        .del_break => |addr| try t.vt.del_break(t.ctx, addr, err),
        .list_breaks => try t.vt.list_breaks(t.ctx, err),
        .write_mem => |wm| try t.vt.write(t.ctx, wm.addr, wm.bytes.slice(), err),
        .trace => |on| try t.vt.trace(t.ctx, on, err),
        .snapshot => |path| try t.vt.snapshot(t.ctx, path.slice(), err),
        .restore => |path| try t.vt.restore(t.ctx, path.slice(), err),
        .quit => return .quit,
        .help => try err.writeAll(t.vt.help),
        .repeat => {},
        else => {
            const handled = if (t.vt.other) |f| try f(t.ctx, cmd, err) else false;
            if (!handled) {
                if (typed.len > 0) {
                    try err.print("`{s}` is not available here (`help` lists what is)\n", .{typed});
                } else try err.print("that command is not available here (`help` lists what is)\n", .{});
            }
            // A movement command may have ended the run.
            switch (cmd.*) {
                .rstep, .rcont, .goto => if (!t.vt.resumable(t.ctx) and !t.vt.stays_at_stop) return .ended,
                else => {},
            }
        },
    }
    return .more;
}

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

// ---------------------------------------------------------------------------

const testing = std.testing;

fn parseLine(line: []const u8) ParseError!Command {
    return parse(line);
}

test "addresses take hex, decimal and the RIP shorthands" {
    try testing.expectEqual(0x1000, (try parseAddr("0x1000")).?);
    try testing.expectEqual(4096, (try parseAddr("4096")).?);
    try testing.expectEqual(0xdeadbeef, (try parseAddr("0xdead_beef")).?);
    try testing.expectEqual(null, try parseAddr("rip"));
    try testing.expectEqual(null, try parseAddr("pc"));
    try testing.expectEqual(null, try parseAddr("."));
    try testing.expectError(ParseError.BadNumber, parseAddr("zzz"));
    try testing.expectError(ParseError.BadNumber, parseAddr(""));
}

test "the movement commands parse" {
    try testing.expectEqual(Command.cont, try parseLine("c"));
    try testing.expectEqual(Command.cont, try parseLine("continue"));
    try testing.expectEqual(Command{ .step = 1 }, try parseLine("s"));
    try testing.expectEqual(Command{ .step = 20 }, try parseLine("s 20"));
    // Stepping zero times would be a no-op that looks like a hang.
    try testing.expectEqual(Command{ .step = 1 }, try parseLine("s 0"));
    try testing.expectEqual(Command.regs, try parseLine("r"));
    try testing.expectEqual(Command.quit, try parseLine("q"));
}

test "a blank line repeats" {
    try testing.expectEqual(Command.repeat, try parseLine(""));
    try testing.expectEqual(Command.repeat, try parseLine("   \t "));
}

test "only commands that borrow nothing are repeatable" {
    // These hold plain values, so replaying them later is safe.
    try testing.expect((try parseLine("s")).isRepeatable());
    try testing.expect((try parseLine("x 0x1000")).isRepeatable());
    try testing.expect((try parseLine("c")).isRepeatable());
    // These point into a line buffer that will have been overwritten.
    try testing.expect(!(try parseLine("snap /tmp/a")).isRepeatable());
    try testing.expect(!(try parseLine("restore /tmp/a")).isRepeatable());
    try testing.expect(!(try parseLine("set 0x1000 90")).isRepeatable());
}

test "examine defaults to RIP and sixty-four bytes" {
    const c = try parseLine("x");
    try testing.expectEqual(null, c.examine.addr);
    try testing.expectEqual(64, c.examine.len);

    const explicit = try parseLine("x 0x7c00 32");
    try testing.expectEqual(0x7c00, explicit.examine.addr.?);
    try testing.expectEqual(32, explicit.examine.len);
}

test "breakpoint commands need a real address" {
    try testing.expectEqual(Command{ .set_break = 0x1000 }, try parseLine("b 0x1000"));
    try testing.expectEqual(Command{ .del_break = 0x1000 }, try parseLine("db 0x1000"));
    try testing.expectEqual(Command.list_breaks, try parseLine("bl"));
    try testing.expectError(ParseError.MissingArgument, parseLine("b"));
    // `rip` is a reading convenience, not somewhere to plant an int3.
    try testing.expectError(ParseError.NeedsConcreteAddress, parseLine("b rip"));
}

test "writing memory takes hex in either spelling" {
    const spaced = try parseLine("set 0x1000 90 90 cc");
    try testing.expectEqual(0x1000, spaced.write_mem.addr);
    try testing.expectEqualSlices(u8, &.{ 0x90, 0x90, 0xcc }, spaced.write_mem.bytes.slice());

    const packed_bytes = try parseLine("set 0x1000 9090cc");
    try testing.expectEqualSlices(u8, &.{ 0x90, 0x90, 0xcc }, packed_bytes.write_mem.bytes.slice());

    try testing.expectError(ParseError.BadHexBytes, parseLine("set 0x1000 9"));
    try testing.expectError(ParseError.BadHexBytes, parseLine("set 0x1000 zz"));
    try testing.expectError(ParseError.MissingArgument, parseLine("set 0x1000"));
}

test "a set command cannot overrun its buffer" {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(testing.allocator);
    try line.appendSlice(testing.allocator, "set 0x1000 ");
    for (0..MAX_WRITE_BYTES + 8) |_| try line.appendSlice(testing.allocator, "90");

    try testing.expectError(ParseError.TooManyBytes, parse(line.items));
}

test "a command outlives the line it was parsed from" {
    // The whole reason arguments are held by value: the REPL reuses one line
    // buffer, and a repeated command is replayed long after it is overwritten.
    const set_text = "set 0x1000 de ad be ef";
    var line: [64]u8 = undefined;
    @memcpy(line[0..set_text.len], set_text);
    const c = try parse(line[0..set_text.len]);
    @memset(&line, 'X');
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, c.write_mem.bytes.slice());

    const snap_text = "snap /tmp/a.snap";
    var path_line: [64]u8 = undefined;
    @memcpy(path_line[0..snap_text.len], snap_text);
    const p = try parse(path_line[0..snap_text.len]);
    @memset(&path_line, 'X');
    try testing.expectEqualStrings("/tmp/a.snap", p.snapshot.slice());
}

test "tracing toggles" {
    try testing.expectEqual(Command{ .trace = true }, try parseLine("t"));
    try testing.expectEqual(Command{ .trace = true }, try parseLine("t on"));
    try testing.expectEqual(Command{ .trace = false }, try parseLine("t off"));
    try testing.expectEqual(Command{ .trace = false }, try parseLine("trace 0"));
}

test "snapshot commands carry a path" {
    var snap_cmd = try parseLine("snap /tmp/a.snap");
    try testing.expectEqualStrings("/tmp/a.snap", snap_cmd.snapshot.slice());
    var restore_cmd = try parseLine("restore /tmp/a.snap");
    try testing.expectEqualStrings("/tmp/a.snap", restore_cmd.restore.slice());
    try testing.expectError(ParseError.MissingArgument, parseLine("snap"));
    try testing.expectError(ParseError.MissingArgument, parseLine("restore"));
}

test "an unknown command is reported rather than guessed at" {
    try testing.expectError(ParseError.UnknownCommand, parseLine("frobnicate"));
    try testing.expectError(ParseError.UnknownCommand, parseLine("C")); // case matters
}

test "every parse error has an explanation" {
    inline for (@typeInfo(ParseError).error_set.?) |e| {
        try testing.expect(explain(@field(ParseError, e.name)).len > 0);
    }
}

test "the help text mentions every command the parser accepts" {
    for ([_][]const u8{ "c", "s", "r", "x", "b", "db", "bl", "set", "t", "snap", "restore", "q" }) |name| {
        try testing.expect(std.mem.indexOf(u8, HELP, name) != null);
    }
    for ([_][]const u8{ "c", "s", "r", "reg", "x", "disas", "b", "db", "bl", "w ", "rw", "dw", "wl", "set", "t", "snap", "restore", "snaps", "save", "rs", "rc", "goto", "gdb", "q" }) |name| {
        try testing.expect(std.mem.indexOf(u8, EMU_HELP, name) != null);
    }
}

test "the emulator's commands parse" {
    try testing.expectEqual(Command.regs, try parseLine("reg"));
    const sr = try parseLine("reg r3 0x10");
    try testing.expectEqualStrings("r3", sr.set_reg.name.slice());
    try testing.expectEqual(0x10, sr.set_reg.value);
    const w = try parseLine("w 0x20000000");
    try testing.expect(w.watch.write and w.watch.len == 4);
    const rw = try parseLine("rw 0x20000000 8");
    try testing.expect(!rw.watch.write and rw.watch.len == 8);
    try testing.expectEqual(Command{ .del_watch = 0x20 }, try parseLine("dw 0x20"));
    try testing.expectEqual(Command.list_watches, try parseLine("wl"));
    try testing.expectEqual(null, (try parseLine("disas")).disas.addr);
    try testing.expectEqual(16, (try parseLine("disas 0x100 16")).disas.n);
    try testing.expectEqual(Command{ .rstep = 1 }, try parseLine("rs"));
    try testing.expectEqual(Command{ .rstep = 5 }, try parseLine("rs 5"));
    try testing.expectEqual(Command.rcont, try parseLine("rc"));
    try testing.expectEqual(Command{ .goto = 1000 }, try parseLine("goto 1000"));
    try testing.expectEqual(Command.list_snaps, try parseLine("snaps"));
    try testing.expectEqualStrings("a.snap", (try parseLine("save a.snap")).save.slice());
    try testing.expectEqualStrings("127.0.0.1:1234", (try parseLine("gdb 127.0.0.1:1234")).gdb.slice());
}
