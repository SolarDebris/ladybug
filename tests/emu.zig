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
const armv7m = ladybug.armv7m;
const loader = ladybug.loader;

const Run = struct {
    stop: emu.engine.Stop,
    retired: u64,
};

/// Build `machine` with the example plugin, load `firmware`, run it, and
/// collect what the guest printed.
fn runFirmware(machine: []const u8, firmware: []const u8, out: *std.Io.Writer, max: ?u64) !Run {
    const gpa = testing.allocator;
    const io = testing.io;

    const text = try std.Io.Dir.cwd().readFileAlloc(io, machine, gpa, .limited(1 << 20));
    defer gpa.free(text);
    var mdiag = emu.machine_file.Diagnostic{};
    var desc = try emu.machine_file.parse(gpa, text, &mdiag);
    defer desc.deinit();

    var image = loader.loadFileFor(gpa, io, firmware, desc.flashRegion().?.base, .arm) catch |e| switch (e) {
        error.FileNotFound => {
            std.debug.print("\n    SKIPPED: {s} not built (make -C examples/cortex-m). This test proves nothing here.\n", .{firmware});
            return error.SkipZigTest;
        },
        else => return e,
    };
    defer image.deinit();

    const plugin_path: []const u8 = build_options.uart_plugin;
    var sdiag = emu.system.Diagnostic{};
    const sys = try emu.system.System.create(gpa, &desc, .{ .plugin_paths = &.{plugin_path}, .console = out }, &sdiag);
    defer sys.destroy();

    const cpu = try armv7m.Cpu.create(gpa, &sys.space, .{
        .vector_table = @truncate(desc.vector_table),
        .num_irq = desc.nvic_irqs orelse 64,
        .prio_bits = @intCast(desc.nvic_prio_bits orelse 8),
        .console = out,
    });
    defer cpu.destroy(gpa);
    sys.irq = cpu.irqSink();

    for (image.segments) |seg| try sys.space.writeBytes(seg.addr, seg.data);

    var engine = emu.engine.Engine(armv7m.Cpu).init(gpa, cpu, &sys.space);
    defer engine.deinit();
    sys.setClock(&engine.env.retired);
    if (cpu.reset()) |s| return .{ .stop = s, .retired = 0 };
    const stop = try engine.run(max);
    return .{ .stop = stop, .retired = engine.retired() };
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
