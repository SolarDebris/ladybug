//! An interactive debugger over a stopped machine.
//!
//! Deliberately small and gdb-flavoured: the point is to poke at a guest that
//! has hit a breakpoint without leaving the tool. There is no `disassemble`
//! command yet -- that arrives with the disassembler in M5, and a command that
//! could not do what its name says would be worse than a missing one.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const machine_mod = @import("machine.zig");
const Machine = machine_mod.Machine;
const StopReason = machine_mod.StopReason;
const Snapshot = @import("snapshot.zig").Snapshot;
const hexdump = @import("dump.zig").hexdump;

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
            .cont, .step, .regs, .examine, .list_breaks, .help => true,
            else => false,
        };
    }
};

/// Parse an address. Returns null for `rip`, `pc` or `.`, which the caller
/// resolves against the machine.
pub fn parseAddr(word: []const u8) ParseError!?u64 {
    if (std.mem.eql(u8, word, "rip") or std.mem.eql(u8, word, "pc") or
        std.mem.eql(u8, word, "."))
    {
        return null;
    }
    if (word.len == 0) return ParseError.BadNumber;
    return std.fmt.parseInt(u64, word, 0) catch ParseError.BadNumber;
}

fn concreteAddr(word: []const u8) ParseError!u64 {
    return (try parseAddr(word)) orelse ParseError.NeedsConcreteAddress;
}

/// Turn one line of input into a command. The result owns its arguments.
pub fn parse(line: []const u8) ParseError!Command {
    var it = std.mem.tokenizeAny(u8, line, " \t\r\n");
    const verb = it.next() orelse return .repeat;

    if (is(verb, &.{ "c", "cont", "continue" })) return .cont;
    if (is(verb, &.{ "s", "si", "step" })) {
        const n = if (it.next()) |w| try concreteAddr(w) else 1;
        return .{ .step = @max(n, 1) };
    }
    if (is(verb, &.{ "r", "reg", "regs", "info" })) return .regs;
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
        ParseError.BadNumber => "not a number",
        ParseError.NeedsConcreteAddress => "that command needs a real address, not `rip`",
        ParseError.BadHexBytes => "bytes must be an even number of hex digits",
        ParseError.TooManyBytes => "too many bytes for one command",
        ParseError.PathTooLong => "that path is too long",
    };
}

/// Run the REPL until the user continues to a terminal stop, or quits.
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
    const in = &stdin_reader.interface;

    var last: Command = .{ .step = 1 };
    var stop = initial;

    try err.writeAll("\nladybug: ");
    try stop.describe(err);
    try err.writeByte('\n');
    try m.writeRegisters(err);

    while (true) {
        try err.writeAll("(ladybug) ");
        try err.flush();

        const line = in.takeDelimiter('\n') catch |e| switch (e) {
            error.StreamTooLong => {
                // takeDelimiter peeks, so an over-long line is still sitting in
                // the buffer. Without discarding the rest of it, the next read
                // hits the same error and the prompt spins forever.
                _ = in.discardDelimiterInclusive('\n') catch {};
                try err.print("line too long (limit {d} bytes)\n", .{stdin_buf.len});
                continue;
            },
            else => return e,
        } orelse {
            // EOF: treat as continue-to-the-end rather than a silent exit, so
            // piping a script in does not leave the guest half-run.
            try err.writeByte('\n');
            return stop;
        };

        var cmd = parse(line) catch |e| {
            try err.print("{s}\n", .{explain(e)});
            continue;
        };
        if (cmd == .repeat) cmd = last;
        if (cmd.isRepeatable()) last = cmd;

        switch (cmd) {
            .cont => {
                machine_mod.clearInterrupt();
                stop = try m.resumeGuest();
                try report(m, err, stop);
                if (!stop.isResumable()) return stop;
            },
            .step => |n| {
                machine_mod.clearInterrupt();
                for (0..n) |_| {
                    stop = try m.step();
                    if (stop != .step) break;
                }
                try report(m, err, stop);
                if (!stop.isResumable()) return stop;
            },
            .regs => try m.writeRegisters(err),
            .examine => |e| {
                const at = try resolve(m, e.addr);
                if (m.readLinear(at, e.len)) |bytes| {
                    try hexdump(err, at, bytes);
                } else |read_err| {
                    try err.print("cannot read 0x{x}: {t}\n", .{ at, read_err });
                }
            },
            .set_break => |addr| {
                if (m.addBreakpoint(addr)) {
                    try err.print("breakpoint at 0x{x}\n", .{addr});
                } else |e| {
                    try err.print("cannot break at 0x{x}: {t}\n", .{ addr, e });
                }
            },
            .del_break => |addr| {
                if (try m.removeBreakpoint(addr)) {
                    try err.print("removed breakpoint at 0x{x}\n", .{addr});
                } else {
                    try err.print("no breakpoint at 0x{x}\n", .{addr});
                }
            },
            .list_breaks => {
                const list = m.breakpointList();
                if (list.len == 0) try err.writeAll("no breakpoints\n");
                for (list) |addr| try err.print("  0x{x}\n", .{addr});
            },
            .write_mem => |wm| {
                if (m.writeLinear(wm.addr, wm.bytes.slice())) {
                    try err.print("wrote {d} byte(s) at 0x{x}\n", .{ wm.bytes.len, wm.addr });
                } else |e| {
                    try err.print("cannot write 0x{x}: {t}\n", .{ wm.addr, e });
                }
            },
            .trace => |on| {
                m.setTracing(on);
                try err.print("tracing {s}\n", .{if (on) "on" else "off"});
            },
            .snapshot => |path| try writeSnapshot(m, gpa, io, path.slice(), err),
            .restore => |path| try readSnapshot(m, gpa, io, path.slice(), err),
            .quit => return null,
            .help => try err.writeAll(HELP),
            .repeat => {},
        }
        try err.flush();
    }
}

fn report(m: *Machine, err: *Io.Writer, stop: StopReason) !void {
    try err.writeAll("ladybug: ");
    try stop.describe(err);
    try err.writeByte('\n');
    if (stop.isResumable()) try m.writeRegisters(err);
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
}
