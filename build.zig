const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Peripheral plugins: shared objects built from C against the public
    // header, installed to zig-out/lib.
    const uart_plugin = addPlugin(b, "lb_uart", "plugins/uart.c", target, optimize);
    b.installArtifact(uart_plugin);
    // Never installed: exists so a test can prove the loader refuses it.
    const bad_abi_plugin = addPlugin(b, "lb_bad_abi", "tests/plugins/bad_abi.c", target, optimize);

    const build_options = b.addOptions();
    build_options.addOptionPath("uart_plugin", uart_plugin.getEmittedBin());
    build_options.addOptionPath("bad_abi_plugin", bad_abi_plugin.getEmittedBin());
    // One module for everything that imports it: two modules over the same
    // generated file is a compile error.
    const build_options_mod = build_options.createModule();

    // libc is linked for dlopen, and for nothing else -- see PLAN.md, ground
    // rule 1. Everything else still goes through std.os.linux.
    const mod = b.addModule("ladybug", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .link_libc = true,
    });
    mod.addImport("build_options", build_options_mod);

    const exe = b.addExecutable(.{
        .name = "ladybug",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "ladybug", .module = mod }},
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    const run_step = b.step("run", "Run ladybug");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run tests");

    const mod_tests = b.addTest(.{ .root_module = mod });
    test_step.dependOn(&b.addRunArtifact(mod_tests).step);

    const exe_tests = b.addTest(.{ .root_module = exe.root_module });
    test_step.dependOn(&b.addRunArtifact(exe_tests).step);

    // The tests that actually boot a guest. They skip themselves where
    // /dev/kvm is missing, and say so.
    const guest_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/guest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "ladybug", .module = mod }},
        }),
    });
    test_step.dependOn(&b.addRunArtifact(guest_tests).step);

    // The emulator end to end: a machine file, the real UART plugin and the
    // example firmware. Skips (loudly) if the firmware has not been built.
    const emu_tests_mod = b.createModule(.{
        .root_source_file = b.path("tests/emu.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "ladybug", .module = mod }},
    });
    emu_tests_mod.addImport("build_options", build_options_mod);
    const emu_tests = b.addTest(.{ .root_module = emu_tests_mod });
    test_step.dependOn(&b.addRunArtifact(emu_tests).step);

    // Cross-check the hand-written plugin ABI against the public header. Unlike
    // the KVM check this needs nothing from the system, so it always runs.
    const plugin_verify_mod = b.createModule(.{
        .root_source_file = b.path("src/plugin_abi_verify.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    plugin_verify_mod.addIncludePath(b.path("include"));
    plugin_verify_mod.addImport("build_options", build_options_mod);
    const plugin_verify = b.addTest(.{ .root_module = plugin_verify_mod });
    test_step.dependOn(&b.addRunArtifact(plugin_verify).step);

    // Cross-check the hand-written KVM ABI against the kernel's own headers.
    //
    // This needs libc and linux/kvm.h, which a machine that only consumes
    // ladybug may not have, so it defaults to on exactly where it can work. The
    // rest of the build never links libc.
    const abi_check = b.option(
        bool,
        "abi-check",
        "Verify src/kvm/abi.zig against linux/kvm.h (default: on if the headers are installed)",
    ) orelse kernelHeadersPresent(b);

    if (abi_check) {
        const verify = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/kvm/abi_verify.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            }),
        });
        test_step.dependOn(&b.addRunArtifact(verify).step);
    }
}

fn kernelHeadersPresent(b: *std.Build) bool {
    std.Io.Dir.accessAbsolute(b.graph.io, "/usr/include/linux/kvm.h", .{}) catch return false;
    return true;
}

/// A peripheral plugin: one C file, built as a shared object against
/// include/ladybug_plugin.h.
fn addPlugin(
    b: *std.Build,
    name: []const u8,
    source: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const m = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    m.addCSourceFile(.{ .file = b.path(source), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    m.addIncludePath(b.path("include"));
    return b.addLibrary(.{ .name = name, .linkage = .dynamic, .root_module = m });
}
