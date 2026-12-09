//! The ports a guest uses to talk to ladybug itself.
//!
//! None of these exist on real hardware. They are how a freestanding guest
//! prints, stops, and drives the tracer without needing a serial driver or an
//! agreement about memory layout.

const std = @import("std");
const Signal = @import("signal.zig").Signal;

/// Stop the machine, following qemu's `isa-debug-exit`. Unlike qemu, the value
/// written is the status as-is rather than `(value << 1) | 1`.
pub const PORT_DEBUG_EXIT: u16 = 0xf4;
/// Bochs/qemu debug console: every byte written is echoed to our output. The
/// cheapest `printf` a freestanding guest can have.
pub const PORT_DEBUGCON: u16 = 0xe9;
/// ladybug's own control port.
pub const PORT_CTRL: u16 = 0xf0;

/// Writing a byte here drives the tracer from inside the guest, which is how
/// you skip past setup you do not care about.
pub const CtrlCommand = enum(u8) {
    trace_on = 1,
    trace_off = 2,
    dump_regs = 3,
    breakpoint = 4,

    pub fn fromByte(v: u8) ?CtrlCommand {
        return switch (v) {
            1 => .trace_on,
            2 => .trace_off,
            3 => .dump_regs,
            4 => .breakpoint,
            else => null,
        };
    }
};

/// A write stops the machine and yields the status.
pub const DebugExit = struct {
    pub fn read(_: *DebugExit, _: u16, data: []u8) void {
        @memset(data, 0);
    }

    pub fn write(_: *DebugExit, _: u16, data: []const u8) ?Signal {
        return .{ .shutdown = if (data.len > 0) data[0] else 0 };
    }
};

/// Byte-at-a-time debug console.
pub const DebugCon = struct {
    out: ?*std.Io.Writer = null,
    write_failed: bool = false,

    /// The magic byte bochs returns, so a guest can detect the console is
    /// there before relying on it.
    pub const MAGIC: u8 = 0xe9;

    pub fn read(_: *DebugCon, _: u16, data: []u8) void {
        @memset(data, MAGIC);
    }

    pub fn write(self: *DebugCon, _: u16, data: []const u8) ?Signal {
        const w = self.out orelse return null;
        w.writeAll(data) catch {
            self.write_failed = true;
            return null;
        };
        w.flush() catch {
            self.write_failed = true;
        };
        return null;
    }
};

/// ladybug's control port.
pub const CtrlPort = struct {
    /// Reading returns this, so a guest can tell it is running under ladybug.
    pub const MAGIC = "LBUG";

    pub fn read(_: *CtrlPort, _: u16, data: []u8) void {
        for (data, 0..) |*b, i| b.* = MAGIC[i % MAGIC.len];
    }

    pub fn write(_: *CtrlPort, _: u16, data: []const u8) ?Signal {
        const cmd = CtrlCommand.fromByte(if (data.len > 0) data[0] else 0) orelse return null;
        return switch (cmd) {
            .trace_on => .{ .set_trace = true },
            .trace_off => .{ .set_trace = false },
            .dump_regs => .dump_regs,
            .breakpoint => .breakpoint,
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the debug exit port stops the machine with a status" {
    var dev = DebugExit{};
    try testing.expectEqual(Signal{ .shutdown = 3 }, dev.write(0, &.{3}).?);
    try testing.expectEqual(Signal{ .shutdown = 0 }, dev.write(0, &.{0}).?);
    // A zero-width write should not read past the end of the slice.
    try testing.expectEqual(Signal{ .shutdown = 0 }, dev.write(0, &.{}).?);
}

test "the debug console writes straight through" {
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    var dev = DebugCon{ .out = &w };

    try testing.expectEqual(null, dev.write(0, "hi"));
    try testing.expectEqual(null, dev.write(0, "!"));
    try testing.expectEqualStrings("hi!", w.buffered());
    try testing.expect(!dev.write_failed);
}

test "the debug console reports its magic byte" {
    var dev = DebugCon{};
    var data: [1]u8 = undefined;
    dev.read(0, &data);
    try testing.expectEqual(DebugCon.MAGIC, data[0]);
}

test "the control port maps commands to signals" {
    var dev = CtrlPort{};
    try testing.expectEqual(Signal{ .set_trace = true }, dev.write(0, &.{1}).?);
    try testing.expectEqual(Signal{ .set_trace = false }, dev.write(0, &.{2}).?);
    try testing.expectEqual(Signal.dump_regs, dev.write(0, &.{3}).?);
    try testing.expectEqual(Signal.breakpoint, dev.write(0, &.{4}).?);
    // An unknown command is ignored rather than guessed at.
    try testing.expectEqual(null, dev.write(0, &.{99}));
}

test "the control port identifies ladybug" {
    var dev = CtrlPort{};
    var data: [4]u8 = undefined;
    dev.read(0, &data);
    try testing.expectEqualStrings("LBUG", &data);

    // A one-byte read still gets the first byte of the magic, not garbage.
    var one: [1]u8 = undefined;
    dev.read(0, &one);
    try testing.expectEqual('L', one[0]);
}

test "every control command byte round-trips" {
    inline for (@typeInfo(CtrlCommand).@"enum".fields) |f| {
        try testing.expectEqual(
            @as(CtrlCommand, @enumFromInt(f.value)),
            CtrlCommand.fromByte(f.value).?,
        );
    }
    try testing.expectEqual(null, CtrlCommand.fromByte(0));
    try testing.expectEqual(null, CtrlCommand.fromByte(255));
}
