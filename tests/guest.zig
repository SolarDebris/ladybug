//! Tests that actually boot a guest.
//!
//! These are the M1 acceptance criteria, and the only tests in the suite that
//! prove the KVM layer works. Everything else checks arithmetic and layout.
//!
//! They need `/dev/kvm`, so they skip themselves where it is missing -- a
//! container without nested virtualisation, most CI. **A skip is not a pass.**
//! Each one prints why it skipped, so run them with `--summary all` and read
//! the output before believing a milestone is done:
//!
//!     zig build test --summary all

const std = @import("std");
const ladybug = @import("ladybug");

const machine = ladybug.machine;
const loader = ladybug.loader;
const Machine = machine.Machine;
const StopReason = machine.StopReason;
const testing = std.testing;

/// Where the long- and protected-mode test guests are loaded.
const LOAD: u64 = 0x10_0000;

/// Build a machine, or skip loudly if this host cannot run one.
fn machineOrSkip(cfg: machine.Config) !Machine {
    return Machine.init(testing.allocator, cfg) catch |e| switch (e) {
        error.KvmUnavailable, error.KvmPermissionDenied => {
            std.debug.print(
                "\n    SKIPPED: cannot open /dev/kvm ({t}). This test proves nothing on this host.\n",
                .{e},
            );
            return error.SkipZigTest;
        },
        else => e,
    };
}

/// A machine with `code` loaded and ready to run at `load`.
fn guest(mode: ladybug.CpuMode, code: []const u8, load: u64) !struct { Machine, loader.Image } {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = mode });
    errdefer m.deinit();

    var image = try loader.flatImage(testing.allocator, code, load);
    errdefer image.deinit();

    try m.load(image);
    return .{ m, image };
}

test "a long mode guest runs and halts" {
    // mov rax, 0x2a ; hlt
    const code = [_]u8{ 0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4 };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.halted, try g[0].run());
    // The guest really executed the mov, so the whole path works: mode setup,
    // page tables, memory slots and the exit loop.
    try testing.expectEqual(0x2a, (try g[0].getRegs()).rax);
    try testing.expectEqual(64, try g[0].currentBits());
}

test "a real mode guest runs and halts" {
    // mov ax, 0x1234 ; hlt   (16-bit encoding)
    const code = [_]u8{ 0xb8, 0x34, 0x12, 0xf4 };
    var g = try guest(.real, &code, 0x7c00);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.halted, try g[0].run());
    try testing.expectEqual(0x1234, (try g[0].getRegs()).rax & 0xffff);
    try testing.expectEqual(16, try g[0].currentBits());
}

test "a protected mode guest runs and halts" {
    // mov eax, 0xcafe ; hlt
    const code = [_]u8{ 0xb8, 0xfe, 0xca, 0x00, 0x00, 0xf4 };
    var g = try guest(.protected, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.halted, try g[0].run());
    try testing.expectEqual(0xcafe, (try g[0].getRegs()).rax);
    // 32-bit protected mode is where a wrong segment limit shows up.
    try testing.expectEqual(32, try g[0].currentBits());
}

test "an unhandled exception surfaces as a triple fault" {
    // ud2, with no IDT installed, so nothing can handle it.
    const code = [_]u8{ 0x0f, 0x0b };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.triple_fault, try g[0].run());
}

test "an interrupt stops the guest before it is entered" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long });
    defer m.deinit();

    // jmp $ -- this guest never exits on its own. An exit budget cannot help
    // here: it is checked between exits, and a spin loop produces none. What
    // rescues you is a signal, which makes KVM_RUN return -EINTR. Set the flag
    // up front so the test is deterministic rather than racing a real Ctrl-C.
    var image = try loader.flatImage(testing.allocator, &.{ 0xeb, 0xfe }, LOAD);
    defer image.deinit();
    try m.load(image);

    machine.installInterruptHandler();
    try std.posix.raise(.INT);
    try testing.expectEqual(StopReason.interrupted, try m.run());
    machine.clearInterrupt();
}

test "guest memory is readable and writable from the host" {
    var g = try guest(.long, &.{0xf4}, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try g[0].memory.write(0x30_0000, "marker");
    try testing.expectEqualSlices(u8, "marker", try g[0].memory.slice(0x30_0000, 6));

    // The image really landed where the loader said it did.
    try testing.expectEqual(0xf4, try g[0].memory.readInt(u8, LOAD));
}

test "the entry point can be overridden" {
    // Two instructions: mov rax,1 at +0, mov rax,2 at +7, hlt at +14.
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .entry = LOAD + 7, // skip the first mov
    });
    defer m.deinit();

    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expectEqual(2, (try m.getRegs()).rax);
}

test "registers can be dumped without a guest running" {
    var g = try guest(.long, &.{0xf4}, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try g[0].writeRegisters(&w);
    const text = w.buffered();

    try testing.expect(std.mem.indexOf(u8, text, "rax") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rip") != null);
    try testing.expect(std.mem.indexOf(u8, text, "efer") != null);
    try testing.expect(std.mem.indexOf(u8, text, "64-bit") != null);
}

test "the identity map really maps device addresses, not just RAM" {
    // The map covers 4 GiB by default while RAM is 32 MiB. A guest read from
    // an address above RAM must reach KVM as an MMIO exit -- which M1 reports
    // as unhandled -- rather than faulting. If the map were clamped to RAM,
    // this would be a triple fault instead, and every MMIO feature in M2 would
    // be dead on arrival.
    const code = [_]u8{
        // movabs rbx, 0xfebf0000 ; mov eax, [rbx] ; hlt
        0x48, 0xbb, 0x00, 0x00, 0xbf, 0xfe, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x03, 0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    const stop = try g[0].run();
    switch (stop) {
        .unhandled => |reason| try testing.expectEqual(ladybug.kvm.abi.Exit.mmio, reason),
        else => {
            std.debug.print("\n    expected an MMIO exit, got {any}\n", .{stop});
            return error.TestUnexpectedResult;
        },
    }
}
