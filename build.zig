const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("ladybug", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });

    const exe = b.addExecutable(.{
        .name = "ladybug",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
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
