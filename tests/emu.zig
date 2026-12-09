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

test "schedule threads: two harts' AMOs on one counter lose no update, and the run says it is not exact (PLAN.md M32 SP-6 item 3)" {
    // Each hart adds 1 to the word at 0x80000100 100,000 times with
    // amoadd.w, then to the word at 0x80000104 once; the one that finds
    // 1 there is the second to finish and powers off (sifive_test). With a
    // plain load-add-store in place of the host atomic, two threads lose
    // updates.
    const code = [_]u32{
        0x00000517, // auipc a0, 0
        0x10050513, // addi  a0, a0, 0x100
        0x000182b7, // lui   t0, 0x18
        0x6a028293, // addi  t0, t0, 0x6a0     (100000)
        0x00100313, // li    t1, 1
        0x0065202f, // amoadd.w zero, t1, (a0)
        0xfff28293, // addi  t0, t0, -1
        0xfe029ce3, // bnez  t0, .-8
        0x00450593, // addi  a1, a0, 4
        0x0065a3af, // amoadd.w t2, t1, (a1)
        0x00038a63, // beqz  t2, spin
        0x00100637, // lui   a2, 0x100         (the test device)
        0x000056b7, // lui   a3, 0x5
        0x55568693, // addi  a3, a3, 0x555     (FINISHER_PASS)
        0x00d62023, // sw    a3, 0(a2)
        0x0000006f, // spin: j spin
    };
    var image: [0x108]u8 = @splat(0);
    for (code, 0..) |w, i| std.mem.writeInt(u32, image[i * 4 ..][0..4], w, .little);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "amo.bin", .data = &image });
    const path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/amo.bin", .{tmp.sub_path});
    defer testing.allocator.free(path);
    // Several harts boot as Linux does: both from QEMU's reset ROM into the
    // "bios" at the start of RAM -- the code above (the kernel image is
    // never reached).
    const machine = try std.fmt.allocPrint(testing.allocator,
        \\{{"name": "t", "arch": "rv32imac", "cpu": "rv32", "cpus": 2, "schedule": "threads",
        \\ "memory": [{{"name": "ram", "kind": "ram", "base": "0x80000000", "size": "256M"}},
        \\            {{"name": "mrom", "kind": "rom", "base": "0x1000", "size": "0xf000", "fill": "0x00"}}],
        \\ "flash": "ram", "boot": "linux", "bios": "{s}", "dtb": "machines/riscv-virt-linux-smp2.dtb",
        \\ "interrupt_controller": {{"kind": "plic", "base": "0xc000000", "clint_base": "0x2000000"}},
        \\ "test_device": "0x100000", "unmapped": "fault",
        \\ "timebase": {{"tick_ns": 8, "count_hz": 10000000, "boot_ticks": 0}}}}
    , .{path});
    defer testing.allocator.free(machine);
    var diag = ladybug.session.Diagnostic{};
    const s = ladybug.session.Session.create(testing.allocator, testing.io, .{
        .machine_path = "threads.json",
        .machine_text = machine,
        .image_path = path,
    }, &diag) catch |e| {
        std.debug.print("\n    setup failed: {s}\n", .{diag.message()});
        return e;
    };
    defer s.destroy();
    try testing.expect(s.notExact());
    try testing.expect(s.boot() == null);
    const stop = try s.run(10_000_000);
    try testing.expect(stop == .halt);
    var b: [8]u8 = undefined;
    try s.sys.space.readBytes(0x8000_0100, &b);
    try testing.expectEqual(200_000, std.mem.readInt(u32, b[0..4], .little));
    try testing.expectEqual(2, std.mem.readInt(u32, b[4..8], .little));
    // Neither instant nor repeatable: no snapshot either way.
    try testing.expectError(error.Unsavable, s.capture());
}
