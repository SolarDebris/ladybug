const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // Release builds (tools/release.py, PLAN.md M28 PK-1): no debug info in
    // the binary and libladybug. Default: as the optimize mode has it.
    const strip = b.option(bool, "strip", "Strip debug info from ladybug and libladybug (release builds)");
    // The thread sanitizer over ladybug's own code, for a run with a host
    // thread per core (`"schedule": "threads"`, PLAN.md M32 SP-6 item 3).
    const tsan = b.option(bool, "tsan", "Build ladybug with the thread sanitizer") orelse false;

    // Peripheral plugins: shared objects built from C against the public
    // header, installed to zig-out/lib.
    const uart_plugin = addPlugin(b, "lb_uart", "plugins/uart.c", target, optimize);
    b.installArtifact(uart_plugin);
    const timer_plugin = addPlugin(b, "lb_timer", "plugins/timer.c", target, optimize);
    b.installArtifact(timer_plugin);
    // Never installed: exists so a test can prove the loader refuses it.
    const bad_abi_plugin = addPlugin(b, "lb_bad_abi", "tests/plugins/bad_abi.c", target, optimize);
    const v2_plugin = addPlugin(b, "lb_v2", "tests/plugins/v2_plugin.c", target, optimize);
    const v3_plugin = addPlugin(b, "lb_v3", "tests/plugins/v3_plugin.c", target, optimize);
    const abi4_plugin = addPlugin(b, "lb_abi4", "tests/plugins/abi4_plugin.c", target, optimize);

    const build_options = b.addOptions();
    build_options.addOptionPath("uart_plugin", uart_plugin.getEmittedBin());
    build_options.addOptionPath("bad_abi_plugin", bad_abi_plugin.getEmittedBin());
    build_options.addOptionPath("timer_plugin", timer_plugin.getEmittedBin());
    build_options.addOptionPath("v2_plugin", v2_plugin.getEmittedBin());
    build_options.addOptionPath("v3_plugin", v3_plugin.getEmittedBin());
    build_options.addOptionPath("abi4_plugin", abi4_plugin.getEmittedBin());
    build_options.addOptionPath("lua_uart", b.path("plugins/uart.lua"));
    build_options.addOptionPath("lua_timer", b.path("plugins/timer.lua"));
    build_options.addOptionPath("lua_testdir", b.path("tests/plugins/lua"));
    // `ladybug mcp` and `ladybug diff` (src/frontend/pylaunch.zig) run the Python
    // package and the QEMU oracles from the tree they were built from.
    build_options.addOption([]const u8, "src_root", b.pathFromRoot("."));

    // The example Cortex-M firmware, built here with Zig's own clang so
    // `zig build test` needs no external toolchain and never skips the
    // end-to-end tests. The ELF is loaded at its physical addresses; the flat
    // image exercises loading a raw `.bin` at flash.
    const hello_elf = buildCortexMFirmware(b);
    const hello_bin = hello_elf.addObjCopy(.{ .format = .bin });
    build_options.addOptionPath("hello_elf", hello_elf.getEmittedBin());
    build_options.addOptionPath("hello_bin", hello_bin.getOutput());
    const v6m_elf = buildCortexM0Test(b);
    build_options.addOptionPath("v6m_test_elf", v6m_elf.getEmittedBin());
    // One module for everything that imports it: two modules over the same
    // generated file is a compile error.
    const build_options_mod = build_options.createModule();

    // libc is linked for dlopen, and for nothing else -- see PLAN.md, ground
    // rule 1. Everything else still goes through std.os.linux.
    const mod = b.addModule("ladybug", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .link_libc = true,
        .sanitize_thread = if (tsan) true else null,
    });
    mod.addImport("build_options", build_options_mod);
    // Lua, vendored (deps/lua, see deps/lua/VERSION), for peripheral plugins
    // written as scripts. Static, so the binary needs no system Lua.
    const lua = addLua(b, target);
    mod.linkLibrary(lua);
    mod.addIncludePath(b.path("deps/lua/src"));

    // The Lua example plugins, installed next to the native ones so a machine
    // file's "plugin": "uart.lua" finds them in the search directories.
    for ([_][]const u8{ "uart.lua", "timer.lua" }) |f| {
        b.getInstallStep().dependOn(&b.addInstallFileWithDir(b.path(b.fmt("plugins/{s}", .{f})), .lib, f).step);
    }

    // The C API (include/ladybug.h): one library with everything the CLI
    // drives, shared and static, for a program that wants to embed the
    // emulator. Installed with the header.
    const capi_mod = b.createModule(.{
        .root_source_file = b.path("src/frontend/capi_lib.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = true,
        .imports = &.{.{ .name = "ladybug", .module = mod }},
    });
    capi_mod.addIncludePath(b.path("include"));
    const capi_shared = b.addLibrary(.{ .name = "ladybug", .linkage = .dynamic, .root_module = capi_mod });
    b.installArtifact(capi_shared);
    const capi_static = b.addLibrary(.{ .name = "ladybug", .linkage = .static, .root_module = capi_mod });
    b.installArtifact(capi_static);
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(b.path("include/ladybug.h"), "ladybug.h").step);
    // The Python package (the bindings, `ladybug mcp`, `ladybug diff`), for
    // a ladybug installed away from its source tree.
    b.getInstallStep().dependOn(&b.addInstallDirectory(.{
        .source_dir = b.path("python/ladybug"),
        .install_dir = .{ .custom = "share/ladybug/python" },
        .install_subdir = "ladybug",
        .exclude_extensions = &.{".pyc"},
    }).step);

    // The model library (plugins/lib, PLAN.md M28 RH-1) and the high-level
    // handler libraries (plugins/hle, RH-2), with the shipped Lua models the
    // library's manifest names: found there by a ladybug installed away from
    // its source tree (src/rehost/modellib.zig, src/rehost/hle.zig).
    b.getInstallStep().dependOn(&b.addInstallDirectory(.{
        .source_dir = b.path("plugins"),
        .install_dir = .{ .custom = "share/ladybug" },
        .install_subdir = "plugins",
        .include_extensions = &.{ ".lua", ".json" },
    }).step);

    const exe = b.addExecutable(.{
        .name = "ladybug",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .link_libc = true,
            .sanitize_thread = if (tsan) true else null,
            .imports = &.{.{ .name = "ladybug", .module = mod }},
        }),
    });
    b.installArtifact(exe);
    b.installArtifact(hello_elf);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    const run_step = b.step("run", "Run ladybug");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run tests");

    // The C API from C: the header compiled by a C program linked against
    // the static library, driving a real machine.
    const capi_test = b.addExecutable(.{
        .name = "capi_test",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    capi_test.root_module.addCSourceFile(.{ .file = b.path("tests/capi/test_capi.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    capi_test.root_module.addIncludePath(b.path("include"));
    capi_test.root_module.linkLibrary(capi_static);
    const run_capi = b.addRunArtifact(capi_test);
    run_capi.addFileArg(b.path("machines/cortex-m-generic.json"));
    run_capi.addFileArg(hello_elf.getEmittedBin());
    run_capi.addDirectoryArg(b.path("plugins"));
    run_capi.expectExitCode(0);
    test_step.dependOn(&run_capi.step);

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

    // The same for the C API: capi.zig's exports against include/ladybug.h,
    // every signature and struct (PLAN.md M32 ST-8). A disagreement is a
    // compile error listing each one.
    const capi_verify_mod = b.createModule(.{
        .root_source_file = b.path("src/capi_abi_verify.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "ladybug", .module = mod }},
    });
    capi_verify_mod.addIncludePath(b.path("include"));
    const capi_verify = b.addTest(.{ .root_module = capi_verify_mod });
    test_step.dependOn(&b.addRunArtifact(capi_verify).step);

    // The frontend contract (src/emu/contract.zig), from the side a test
    // cannot see: a frontend missing `pc` and with a wrong `mode` must not
    // compile, and the error must name both.
    const contract_fail = b.addSystemCommand(&.{ b.graph.zig_exe, "build-obj", "-fno-emit-bin" });
    contract_fail.addFileArg(b.path("src/contract_fail.zig"));
    contract_fail.addFileInput(b.path("src/emu/contract.zig"));
    contract_fail.addFileInput(b.path("src/emu/engine.zig"));
    contract_fail.expectExitCode(1);
    contract_fail.expectStdErrMatch("missing pub fn pc -- the guest pc");
    contract_fail.expectStdErrMatch("fn mode: is fn (*contract_fail.Half) u32, expected fn (*Half) u64");
    test_step.dependOn(&contract_fail.step);

    // Cross-check the hand-written KVM ABI against the kernel's own headers.
    //
    // This needs libc and linux/kvm.h, which a machine that only consumes
    // ladybug may not have, so it defaults to on exactly where it can work. The
    // rest of the build never links libc.
    const abi_check = b.option(
        bool,
        "abi-check",
        "Verify src/kvm/abi.zig against linux/kvm.h (default: on if the headers are installed and the target is x86-64 Linux)",
    ) orelse (kernelHeadersPresent(b) and kvmTarget(target));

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

/// The hypervisor's ABI (src/kvm/abi.zig) is x86-64 KVM's: for another
/// target linux/kvm.h declares that architecture's structs and the check
/// cannot compile (PLAN.md M32 SP-6).
fn kvmTarget(target: std.Build.ResolvedTarget) bool {
    return target.result.cpu.arch == .x86_64 and target.result.os.tag == .linux;
}

fn kernelHeadersPresent(b: *std.Build) bool {
    std.Io.Dir.accessAbsolute(b.graph.io, "/usr/include/linux/kvm.h", .{}) catch return false;
    return true;
}

/// Lua 5.4 as a static library. Always optimised: it is the plugin
/// interpreter, not code under test, and a Debug build of it would make every
/// scripted MMIO access several times slower.
fn addLua(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Step.Compile {
    const m = b.createModule(.{
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    const sources = [_][]const u8{
        "lapi.c",    "lcode.c",   "lctype.c",   "ldebug.c",   "ldo.c",      "ldump.c",
        "lfunc.c",   "lgc.c",     "llex.c",     "lmem.c",     "lobject.c",  "lopcodes.c",
        "lparser.c", "lstate.c",  "lstring.c",  "ltable.c",   "ltm.c",      "lundump.c",
        "lvm.c",     "lzio.c",    "lauxlib.c",  "lbaselib.c", "lcorolib.c", "lmathlib.c",
        "lstrlib.c", "ltablib.c", "lutf8lib.c",
    };
    m.addCSourceFiles(.{ .root = b.path("deps/lua/src"), .files = &sources, .flags = &.{ "-std=gnu99", "-DLUA_USE_POSIX", "-Dluai_makeseed(L)=0" } });
    return b.addLibrary(.{ .name = "lua", .linkage = .static, .root_module = m });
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

/// Build examples/cortex-m0/v6m_test.S for a Cortex-M0 (ARMv6-M), with
/// Zig's bundled clang: the ARMv6-M behaviour test also compared against QEMU
/// -M microbit.
fn buildCortexM0Test(b: *std.Build) *std.Build.Step.Compile {
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .eabi,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m0 },
    });
    const m = b.createModule(.{
        .target = target,
        .optimize = .ReleaseSmall,
        .strip = false,
        .single_threaded = true,
        .sanitize_c = .off,
        .stack_check = false,
    });
    m.addCSourceFile(.{ .file = b.path("examples/cortex-m0/v6m_test.S"), .flags = &.{} });
    const exe = b.addExecutable(.{ .name = "v6m_test", .root_module = m });
    exe.setLinkerScript(b.path("examples/cortex-m0/link.ld"));
    exe.entry = .{ .symbol_name = "reset" };
    return exe;
}

/// Build examples/cortex-m/hello.c as a Cortex-M ELF, using Zig's bundled
/// clang. No external clang or ld.lld needed.
fn buildCortexMFirmware(b: *std.Build) *std.Build.Step.Compile {
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .eabi,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m3 },
    });
    // ReleaseSmall and no sanitizers, so nothing pulls in Zig's runtime or
    // unwind tables that would not fit in flash.
    const m = b.createModule(.{
        .target = target,
        .optimize = .ReleaseSmall,
        // Keep the symbol table: it costs no flash (the loader reads the
        // program headers) and it is what `--profile`, `lb_symbol` and the
        // examples in docs/python.md look up.
        .strip = false,
        .single_threaded = true,
        .sanitize_c = .off,
        .stack_check = false,
    });
    m.addCSourceFile(.{
        .file = b.path("examples/cortex-m/hello.c"),
        .flags = &.{ "-ffreestanding", "-nostdlib", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-Wall" },
    });
    const exe = b.addExecutable(.{ .name = "hello", .root_module = m });
    exe.setLinkerScript(b.path("examples/cortex-m/link.ld"));
    exe.entry = .{ .symbol_name = "reset_handler" };
    return exe;
}
