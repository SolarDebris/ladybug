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
    const plugin_path: []const u8 = build_options.lua_uart;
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
    return .{ .stop = stop, .retired = s.retired() };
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
    const r = try runFirmware("machines/lm3s6965evb.json", build_options.hello_elf, &out, 100_000);
    try testing.expectEqualStrings("hello\n", out.buffered());
    try testing.expect(r.stop == .halt);
    // It reached the idle loop after doing real work.
    try testing.expect(r.retired > 20);
}

test "the flat image runs the same on the generic machine" {
    var buf: [64]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    const r = try runFirmware("machines/cortex-m-generic.json", build_options.hello_bin, &out, 100_000);
    try testing.expectEqualStrings("hello\n", out.buffered());
    try testing.expect(r.stop == .halt);
}

test "a session's optional state is zero-initialised (no garbage resets/injector)" {
    // Regression: Session.create left fields uninitialised, so `resets` was
    // garbage and the first SYSRESETREQ looked like a boot loop.
    std.Io.Dir.cwd().access(testing.io, build_options.hello_elf, .{}) catch return error.SkipZigTest;
    var diag = ladybug.session.Diagnostic{};
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = "machines/cortex-m-generic.json",
        .image_path = build_options.hello_elf,
        .plugins = &.{build_options.lua_uart},
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    try testing.expectEqual(0, s.resets);
    try testing.expect(s.injector == null);
    try testing.expect(s.models == null);
}

test "ARMv6-M: a Cortex-M0 takes every fault as HardFault and reports itself as an M0" {
    // examples/cortex-m0/v6m_test.S, the program also diffed against QEMU
    // -M microbit (identical traces). Three faults -- unaligned LDR, SDIV
    // (v7-M only), UDF -- each land in HardFault, which counts them in r7.
    var diag = ladybug.session.Diagnostic{};
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = "machines/microbit.json",
        .image_path = build_options.v6m_test_elf,
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    try testing.expect(s.boot() == null);
    const stop = try s.run(500);
    try testing.expect(stop == .wfi);
    const r = s.cpuOf(ladybug.arm_m.Frontend).?.state.r;
    try testing.expectEqual(3, r[7]); // three HardFaults
    try testing.expectEqual(3, r[0]);
    try testing.expectEqual(0x410c_c200, r[5]); // CPUID: Cortex-M0 r0p0
    try testing.expectEqual(0x208, r[6]); // CCR: STKALIGN | UNALIGN_TRP, read-only
    try testing.expectEqual(0, s.cpuOf(ladybug.arm_m.Frontend).?.state.ipsr); // back in thread mode
}

test "a Lua plugin error stops the run with plugin-error and the message" {
    var diag = ladybug.session.Diagnostic{};
    var log_buf: [4096]u8 = undefined;
    var log = std.Io.Writer.fixed(&log_buf);
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = build_options.lua_testdir ++ "/baduart-machine.json",
        .image_path = build_options.hello_elf,
        .log_out = &log,
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    try testing.expect(s.boot() == null);
    const stop = try s.run(100_000);
    try testing.expect(stop == .plugin_error);
    try testing.expect(std.mem.indexOf(u8, stop.plugin_error, "baduart: pl011.write:") != null);
    try testing.expect(std.mem.indexOf(u8, stop.plugin_error, "DR write rejected") != null);
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "stack traceback") != null);
}

test "a replay's device round trip leaves the machine as it was" {
    var diag = ladybug.session.Diagnostic{};
    var buf: [64]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = "machines/lm3s6965evb.json",
        .image_path = build_options.hello_elf,
        .plugins = &.{build_options.lua_uart},
        .console = &out,
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    try testing.expect(s.boot() == null);
    try s.roundTripDevices();
    const stop = try s.run(100_000);
    try testing.expect(stop == .halt);
    try testing.expectEqualStrings("hello\n", out.buffered());
}
