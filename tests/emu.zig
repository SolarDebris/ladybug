//! The emulator end to end, through the library the way `ladybug emu` uses
//! it: a machine file from `machines/`, the real UART plugin built by `zig
//! build`, and the example firmware from `examples/cortex-m/`.
//!
//! The firmware needs clang and ld.lld (`make -C examples/cortex-m`); where
//! it has not been built these tests skip and say so. A skip is not a pass.

const std = @import("std");
const ladybug = @import("ladybug");
const build_options = @import("build_options");
const testing = std.testing;

const emu = ladybug.emu;

const Run = struct {
    stop: emu.engine.Stop,
    retired: u64,
};

/// Build `machine` with the example plugin, load `firmware`, run it, and
/// collect what the guest printed -- through `Session`, as the CLI does.
fn runFirmware(machine: []const u8, firmware: []const u8, out: *std.Io.Writer, max: ?u64) !Run {
    std.Io.Dir.cwd().access(testing.io, firmware, .{}) catch {
        std.debug.print("\n    SKIPPED: {s} not built (make -C examples/cortex-m). This test proves nothing here.\n", .{firmware});
        return error.SkipZigTest;
    };
    const plugin_path: []const u8 = build_options.uart_plugin;
    var diag = ladybug.session.Diagnostic{};
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = machine,
        .image_path = firmware,
        .plugins = &.{plugin_path},
        .console = out,
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    if (s.boot()) |stop| return .{ .stop = stop, .retired = 0 };
    const stop = try s.run(max);
    return .{ .stop = stop, .retired = s.engine.retired() };
}

test "a broken setup is one error with a message, not a guest stop" {
    var diag = ladybug.session.Diagnostic{};
    try testing.expectError(error.SetupFailed, ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = "machines/does-not-exist.json",
        .image_path = "examples/cortex-m/hello.elf",
    }, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "does-not-exist") != null);
}

test "hello.elf prints hello through the UART plugin and halts" {
    var buf: [64]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    const r = try runFirmware("machines/lm3s6965evb.json", "examples/cortex-m/hello.elf", &out, 100_000);
    try testing.expectEqualStrings("hello\n", out.buffered());
    try testing.expect(r.stop == .halt);
    // Checked against qemu-system-arm -M lm3s6965evb, instruction by
    // instruction, when this was written: 63 retire, the last being the
    // branch-to-self that halts.
    try testing.expectEqual(63, r.retired);
}

test "the flat image runs the same on the generic machine" {
    var buf: [64]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    const r = try runFirmware("machines/cortex-m-generic.json", "examples/cortex-m/hello.bin", &out, 100_000);
    try testing.expectEqualStrings("hello\n", out.buffered());
    try testing.expect(r.stop == .halt);
}
