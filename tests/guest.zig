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
const builtin = @import("builtin");
const ladybug = @import("ladybug");

const machine = ladybug.machine;
const loader = ladybug.loader;
const devices = ladybug.devices;
const Snapshot = ladybug.snapshot.Snapshot;
const Machine = machine.Machine;
const StopReason = machine.StopReason;
const testing = std.testing;

/// Where the long- and protected-mode test guests are loaded.
const LOAD: u64 = 0x10_0000;

/// The hypervisor runs x86-64 guests under the host's KVM: an x86-64
/// Linux host. Elsewhere (an aarch64 build under qemu-user, PLAN.md M32
/// SP-6) /dev/kvm, if it opens at all, is not the KVM these guests need.
const kvm_host = builtin.cpu.arch == .x86_64 and builtin.os.tag == .linux;

/// Build a machine, or skip loudly if this host cannot run one.
fn machineOrSkip(cfg: machine.Config) !Machine {
    if (comptime !kvm_host) {
        std.debug.print("\n    SKIPPED: the x86 hypervisor needs an x86-64 Linux host, not {t}-{t}.\n", .{ builtin.cpu.arch, builtin.os.tag });
        return error.SkipZigTest;
    }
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
    // an address above RAM must reach KVM as an MMIO exit rather than
    // faulting. If the map were clamped to RAM, this would be a triple fault
    // instead, and every MMIO feature would be dead on arrival.
    //
    // This test was written in M1, when an MMIO exit ended the run as
    // `unhandled`. Since M2 the exit is answered (undeclared MMIO reads zero)
    // and the guest carries on to its `hlt`, so the evidence is the exit
    // counter and the zero that landed in eax -- not the stop reason.
    const code = [_]u8{
        // mov eax, 0x55 ; movabs rbx, 0xfebf0000 ; mov eax, [rbx] ; hlt
        0xb8, 0x55, 0x00, 0x00, 0x00,
        0x48, 0xbb, 0x00, 0x00, 0xbf,
        0xfe, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x03, 0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.halted, try g[0].run());
    try testing.expectEqual(1, g[0].stats.mmio_exits);
    // The load really completed through the MMIO path: eax was overwritten
    // with what undeclared MMIO reads as.
    try testing.expectEqual(0, (try g[0].getRegs()).rax);
}

// ---------------------------------------------------------------------------
// M2: devices
// ---------------------------------------------------------------------------

/// A machine whose guest output and traces land in caller-owned buffers.
const Captured = struct {
    out: std.Io.Writer,
    trace: std.Io.Writer,

    fn init(out_buf: []u8, trace_buf: []u8) Captured {
        return .{
            .out = std.Io.Writer.fixed(out_buf),
            .trace = std.Io.Writer.fixed(trace_buf),
        };
    }
};

test "a guest can print to the serial port" {
    var out_buf: [256]u8 = undefined;
    var trace_buf: [256]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov dx, 0x3f8 ; mov al,'L' ; out dx,al ; mov al,'B' ; out dx,al ; hlt
    const code = [_]u8{
        0x66, 0xba, 0xf8, 0x03,
        0xb0, 'L',  0xee, 0xb0,
        'B',  0xee, 0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    m.flushDevices();
    try testing.expectEqualStrings("LB", cap.out.buffered());
    try testing.expectEqual(2, m.stats.pio_exits);
}

test "a guest can print to the debug console" {
    var out_buf: [256]u8 = undefined;
    var trace_buf: [256]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov dx, 0xe9 ; mov al,'h' ; out dx,al ; mov al,'i' ; out dx,al ; hlt
    const code = [_]u8{
        0x66, 0xba, 0xe9, 0x00,
        0xb0, 'h',  0xee, 0xb0,
        'i',  0xee, 0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expectEqualStrings("hi", cap.out.buffered());
}

test "writing the debug exit port stops the machine with a status" {
    // mov dx, 0xf4 ; mov al, 7 ; out dx, al ; hlt
    const code = [_]u8{ 0x66, 0xba, 0xf4, 0x00, 0xb0, 0x07, 0xee, 0xf4 };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason{ .shutdown = 7 }, try g[0].run());
    try testing.expectEqual(1, g[0].stats.pio_exits);
    // The hlt after it never ran.
}

test "the control port can dump registers from inside the guest" {
    var out_buf: [256]u8 = undefined;
    var trace_buf: [2048]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov rax, 0x1234 ; mov dx, 0xf0 ; mov al, 3 ; out dx, al ; hlt
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x34, 0x12, 0x00, 0x00,
        0x66, 0xba, 0xf0, 0x00, 0xb0, 0x03, 0xee,
        0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    const text = cap.trace.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "rax") != null);
    try testing.expect(std.mem.indexOf(u8, text, "64-bit") != null);
}

test "a declared MMIO region answers reads with what was written" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long, .mmio_record = true });
    defer m.deinit();

    const backing = try testing.allocator.alloc(u8, 0x1000);
    @memset(backing, 0);
    try m.addMmioRegion(0xfebf_0000, 0x1000, "test-device", .{ .backing = backing });

    // movabs rbx, 0xfebf0000 ; mov dword [rbx], 0xdeadbeef ; mov eax, [rbx] ; hlt
    const code = [_]u8{
        0x48, 0xbb, 0x00, 0x00, 0xbf, 0xfe, 0x00, 0x00, 0x00, 0x00,
        0xc7, 0x03, 0xef, 0xbe, 0xad, 0xde, 0x8b, 0x03, 0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());

    // The backing store gave the value back, so the guest read what it wrote.
    try testing.expectEqual(0xdead_beef, (try m.getRegs()).rax);
    try testing.expectEqual(2, m.stats.mmio_exits);

    const log = m.mmio.log.items;
    try testing.expectEqual(2, log.len);
    try testing.expect(log[0].is_write);
    try testing.expectEqual(0xfebf_0000, log[0].addr);
    try testing.expectEqual(4, log[0].len);
    try testing.expectEqualSlices(u8, &.{ 0xef, 0xbe, 0xad, 0xde }, log[0].data[0..4]);
    try testing.expect(!log[1].is_write);
    // The trace records where the guest was when it touched the device, which
    // is the whole point of watching MMIO.
    try testing.expect(log[1].rip > LOAD);
}

test "an undeclared MMIO address reads as zero and is still logged" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long, .mmio_record = true });
    defer m.deinit();

    // movabs rbx, 0xfee00000 ; mov eax, [rbx] ; hlt
    const code = [_]u8{
        0x48, 0xbb, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x03, 0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expectEqual(0, (try m.getRegs()).rax);
    try testing.expectEqual(1, m.mmio.log.items.len);
    try testing.expectEqual(0xfee0_0000, m.mmio.log.items[0].addr);
}

test "a port with no device reads as all ones and is counted" {
    // mov dx, 0x1234 ; in al, dx ; hlt
    const code = [_]u8{ 0x66, 0xba, 0x34, 0x12, 0xec, 0xf4 };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    try testing.expectEqual(StopReason.halted, try g[0].run());
    try testing.expectEqual(0xff, (try g[0].getRegs()).rax & 0xff);
    try testing.expectEqual(1, g[0].pio.unhandled.get(0x1234).?);
}

test "the exit budget stops a guest that loops on a device" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long, .max_exits = 10 });
    defer m.deinit();

    // movabs rbx, 0xfebf0000 ; loop: mov eax,[rbx] ; jmp loop
    // Every read is an MMIO exit the loop answers and resumes from, so the
    // budget is what ends it. This is the case M1 could not express.
    const code = [_]u8{
        0x48, 0xbb, 0x00, 0x00, 0xbf, 0xfe, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x03, 0xeb, 0xfc,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.limit_reached, try m.run());
    try testing.expectEqual(10, m.stats.exits);
}

test "an ELF image runs from its physical addresses" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long });
    defer m.deinit();

    // mov rax, 0x2a ; hlt, wrapped in a minimal ELF64 at 0x200000.
    const code = [_]u8{ 0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4 };
    const bytes = try buildTestElf(testing.allocator, 0x20_0000, &code);
    var image = try loader.parseOwned(testing.allocator, bytes, 0);
    defer image.deinit();

    try testing.expectEqual(loader.Format.elf64, image.format);
    try m.load(image);
    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expectEqual(0x2a, (try m.getRegs()).rax);
}

/// A minimal ELF64 with one executable PT_LOAD segment at `addr`.
fn buildTestElf(gpa: std.mem.Allocator, addr: u64, code: []const u8) ![]u8 {
    const elf = std.elf;
    const phoff = @sizeOf(elf.Elf64_Ehdr);
    const content_off: usize = 128;
    const buf = try gpa.alloc(u8, content_off + code.len);
    @memset(buf, 0);

    var eh = std.mem.zeroes(elf.Elf64_Ehdr);
    @memcpy(eh.e_ident[0..4], elf.MAGIC);
    eh.e_ident[elf.EI.CLASS] = elf.ELFCLASS64;
    eh.e_ident[elf.EI.DATA] = elf.ELFDATA2LSB;
    eh.e_type = @enumFromInt(2);
    eh.e_machine = .X86_64;
    eh.e_entry = addr;
    eh.e_phoff = phoff;
    eh.e_phentsize = @sizeOf(elf.Elf64_Phdr);
    eh.e_phnum = 1;
    @memcpy(buf[0..@sizeOf(elf.Elf64_Ehdr)], std.mem.asBytes(&eh));

    var ph = std.mem.zeroes(elf.Elf64_Phdr);
    ph.p_type = elf.PT_LOAD;
    ph.p_flags = elf.PF_R | elf.PF_X;
    ph.p_offset = content_off;
    ph.p_vaddr = addr;
    ph.p_paddr = addr;
    ph.p_filesz = code.len;
    ph.p_memsz = code.len;
    @memcpy(buf[phoff..][0..@sizeOf(elf.Elf64_Phdr)], std.mem.asBytes(&ph));

    @memcpy(buf[content_off..], code);
    return buf;
}

test "a real mode guest can print through the serial port" {
    var out_buf: [64]u8 = undefined;
    var trace_buf: [64]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .real,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // 16-bit: mov dx, 0x3f8 ; mov al, 'R' ; out dx, al ; hlt
    const code = [_]u8{ 0xba, 0xf8, 0x03, 0xb0, 'R', 0xee, 0xf4 };
    var image = try loader.flatImage(testing.allocator, &code, 0x7c00);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());
    m.flushDevices();
    try testing.expectEqualStrings("R", cap.out.buffered());
}

// ---------------------------------------------------------------------------
// M3: stepping, breakpoints and watchpoints
// ---------------------------------------------------------------------------

test "a breakpoint stops before its instruction and resumes correctly" {
    // mov rax,1 (+0, 7 bytes) ; mov rax,2 (+7, 7 bytes) ; hlt (+14)
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.addBreakpoint(LOAD + 7);
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.run());

    // The first mov ran; the second has not.
    try testing.expectEqual(1, (try m.getRegs()).rax);
    try testing.expectEqual(LOAD + 7, (try m.getRegs()).rip);

    // Resuming must step off the int3 and put it back, not trap on it forever.
    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
    try testing.expectEqual(2, (try m.getRegs()).rax);
    try testing.expectEqualSlices(u64, &.{LOAD + 7}, m.breakpointList());
}

test "a breakpoint inside a loop fires every iteration" {
    // mov rcx,3 (+0) ; loop: dec rcx (+7) ; jnz loop (+10) ; hlt (+12)
    const code = [_]u8{
        0x48, 0xc7, 0xc1, 0x03, 0,    0,    0,
        0x48, 0xff, 0xc9, 0x75, 0xfb, 0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.addBreakpoint(LOAD + 7);

    // rcx is 3, then 2, then 1 as the loop unwinds.
    for ([_]u64{ 3, 2, 1 }) |expected| {
        try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.run());
        try testing.expectEqual(expected, (try m.getRegs()).rcx);
    }
    // And the guest still runs to completion afterwards.
    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
    try testing.expectEqual(0, (try m.getRegs()).rcx);
}

test "a removed breakpoint puts the guest's own byte back" {
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.addBreakpoint(LOAD + 7);
    // The int3 really is in guest memory...
    try testing.expectEqual(0xcc, try m.memory.readInt(u8, LOAD + 7));

    try testing.expect(try m.removeBreakpoint(LOAD + 7));
    // ...and the original opcode comes back.
    try testing.expectEqual(0x48, try m.memory.readInt(u8, LOAD + 7));
    try testing.expectEqual(0, m.breakpointList().len);
    try testing.expect(!try m.removeBreakpoint(LOAD + 7)); // idempotent

    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expectEqual(2, (try m.getRegs()).rax);
}

test "single stepping advances one instruction at a time" {
    // mov rax,1 (+0) ; mov rbx,2 (+7) ; hlt (+14)
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc3, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try testing.expectEqual(StopReason.step, try m.step());
    try testing.expectEqual(LOAD + 7, (try m.getRegs()).rip);
    try testing.expectEqual(1, (try m.getRegs()).rax);
    try testing.expectEqual(0, (try m.getRegs()).rbx); // the second mov has not run

    try testing.expectEqual(StopReason.step, try m.step());
    try testing.expectEqual(LOAD + 14, (try m.getRegs()).rip);
    try testing.expectEqual(2, (try m.getRegs()).rbx);

    // Stepping onto the hlt stops for the hlt, not for the step.
    try testing.expectEqual(StopReason.halted, try m.step());
}

test "a write watchpoint fires after the store lands" {
    // mov rbx,0x200000 (+0, 7 bytes) ; mov dword [rbx],0x41 (+7, 6 bytes) ; hlt
    const code = [_]u8{
        0x48, 0xc7, 0xc3, 0x00, 0x00, 0x20, 0x00,
        0xc7, 0x03, 0x41, 0x00, 0x00, 0x00, 0xf4,
    };
    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .watchpoints = &.{.{ .addr = 0x20_0000, .kind = .write, .len = 4 }},
    });
    defer m.deinit();

    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    const stop = try m.run();
    try testing.expectEqual(
        StopReason{ .watchpoint = .{ .addr = 0x20_0000, .slot = 0 } },
        stop,
    );
    // A data breakpoint is a trap, not a fault: the write has already landed.
    try testing.expectEqual(0x41, try m.memory.readInt(u32, 0x20_0000));

    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
}

test "tracing produces a line per instruction" {
    var out_buf: [256]u8 = undefined;
    var trace_buf: [4096]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .trace = true,
        .trace_regs = true,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov rax,1 ; mov rbx,2 ; hlt -- three instructions, so three lines.
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc3, 0x02, 0, 0, 0,
        0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());

    const text = cap.trace.buffered();
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
    while (it.next()) |_| lines += 1;
    try testing.expectEqual(3, lines);

    // Each line starts with the linear address of the instruction.
    try testing.expect(std.mem.indexOf(u8, text, "0000000000100000") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0000000000100007") != null);
    // The register deltas annotate the lines after the first.
    try testing.expect(std.mem.indexOf(u8, text, "rax=0x1") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rbx=0x2") != null);
}

test "the step budget bounds a spin loop once tracing is on" {
    var out_buf: [64]u8 = undefined;
    var trace_buf: [8192]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .trace = true,
        .max_steps = 20,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // jmp $ -- produces no exits of its own, so only single-stepping can
    // count it. This is the case neither M1 nor M2 could bound.
    var image = try loader.flatImage(testing.allocator, &.{ 0xeb, 0xfe }, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.limit_reached, try m.run());
    try testing.expectEqual(20, m.stats.steps);
}

test "guest memory is reachable through linear addresses" {
    var g = try guest(.long, &.{0xf4}, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.writeLinear(0x30_0000, "marker");
    const back = try m.readLinear(0x30_0000, 6);
    try testing.expectEqualSlices(u8, "marker", back);

    // ladybug's map is the identity, so the translation is a no-op here --
    // but it is going through KVM_TRANSLATE, not assuming.
    try testing.expectEqual(0x30_0000, m.toPhysical(0x30_0000));
}

test "an int3 the guest planted itself is still reported" {
    // int3 (+0) ; nop (+1) ; hlt (+2). The int3 is the guest's own, so there
    // is no byte of ours to restore -- but it must not be ignored either.
    const code = [_]u8{ 0xcc, 0x90, 0xf4 };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();

    // A breakpoint somewhere else, so that software breakpoints are enabled
    // at all; KVM only reports #BP to us when they are.
    try g[0].addBreakpoint(LOAD + 2);
    try testing.expectEqual(StopReason{ .breakpoint = LOAD }, try g[0].run());
}

test "the guest can drive the tracer through the control port" {
    var out_buf: [64]u8 = undefined;
    var trace_buf: [4096]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov dx,0xf0 (+0) ; mov al,1 (+4) ; out dx,al (+6) -> trace on
    // nop (+7) ; nop (+8)
    // mov al,2 (+9) ; out dx,al (+11) -> trace off
    // nop (+12) ; hlt (+13)
    const code = [_]u8{
        0x66, 0xba, 0xf0, 0x00,
        0xb0, 0x01, 0xee, 0x90,
        0x90, 0xb0, 0x02, 0xee,
        0x90, 0xf4,
    };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expect(!m.tracing());
    try testing.expectEqual(StopReason.halted, try m.run());
    try testing.expect(!m.tracing()); // the guest turned it back off

    const text = cap.trace.buffered();
    // The traced window covers the two nops and the mov/out that ends it, and
    // nothing before the first `out`.
    try testing.expect(std.mem.indexOf(u8, text, "0000000000100007") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0000000000100008") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0000000000100000") == null);
    // ...and nothing after tracing was turned off again.
    try testing.expect(std.mem.indexOf(u8, text, "000000000010000c") == null);
}

test "a device exit does not produce a duplicate trace line" {
    var out_buf: [64]u8 = undefined;
    var trace_buf: [4096]u8 = undefined;
    var cap = Captured.init(&out_buf, &trace_buf);

    var m = try machineOrSkip(.{
        .mem_size = 32 << 20,
        .mode = .long,
        .trace = true,
        .guest_out = &cap.out,
        .trace_out = &cap.trace,
    });
    defer m.deinit();

    // mov dx,0x3f8 (+0) ; mov al,'x' (+4) ; out dx,al (+6) ; hlt (+7)
    // Four instructions, so four trace lines -- the `out` exits to us without
    // retiring anything extra.
    const code = [_]u8{ 0x66, 0xba, 0xf8, 0x03, 0xb0, 'x', 0xee, 0xf4 };
    var image = try loader.flatImage(testing.allocator, &code, LOAD);
    defer image.deinit();
    try m.load(image);

    try testing.expectEqual(StopReason.halted, try m.run());

    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, cap.trace.buffered(), "\n"), '\n');
    while (it.next()) |_| lines += 1;
    try testing.expectEqual(4, lines);
}

// ---------------------------------------------------------------------------
// M4: snapshots
// ---------------------------------------------------------------------------

test "a snapshot rewinds the guest and replays identically" {
    // mov rax,1 (+0) ; mov rax,2 (+7) ; hlt (+14)
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try testing.expectEqual(StopReason.step, try m.step());
    try testing.expectEqual(1, (try m.getRegs()).rax);

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();

    // Run to the end...
    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
    try testing.expectEqual(2, (try m.getRegs()).rax);

    // ...then go back and do it again, with the same outcome.
    try m.restore(snap);
    try testing.expectEqual(1, (try m.getRegs()).rax);
    try testing.expectEqual(LOAD + 7, (try m.getRegs()).rip);
    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
    try testing.expectEqual(2, (try m.getRegs()).rax);
}

test "a snapshot round-trips through a file" {
    const code = [_]u8{ 0x48, 0xc7, 0xc0, 0x09, 0, 0, 0, 0xf4 };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try testing.expectEqual(StopReason.step, try m.step());

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    var reloaded = try Snapshot.fromBytes(testing.allocator, bytes);
    defer reloaded.deinit();
    try testing.expectEqual(9, reloaded.regs.rax);
    try testing.expectEqual(64, reloaded.cpu_bits);
    try testing.expectEqual(m.memory.size(), reloaded.memorySize());

    try m.restore(reloaded);
    try testing.expectEqual(9, (try m.getRegs()).rax);
    try testing.expectEqual(StopReason.halted, try m.resumeGuest());
}

test "a snapshot captures the guest's code, not ladybug's breakpoints" {
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.addBreakpoint(LOAD + 7);
    // The int3 is really in guest RAM...
    try testing.expectEqual(0xcc, try m.memory.readInt(u8, LOAD + 7));

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();

    // ...but the snapshot holds the guest's own opcode. A file that baked in
    // the int3 would trap in a later session at an address nothing marked.
    const region = snap.regions[0];
    try testing.expectEqual(0x48, region.bytes[LOAD + 7]);

    // And the breakpoint is still armed afterwards.
    try testing.expectEqual(0xcc, try m.memory.readInt(u8, LOAD + 7));
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.run());
}

test "breakpoints survive a restore" {
    // mov rcx,3 (+0) ; loop: dec rcx (+7) ; jnz loop (+10) ; hlt (+12)
    const code = [_]u8{
        0x48, 0xc7, 0xc1, 0x03, 0,    0,    0,
        0x48, 0xff, 0xc9, 0x75, 0xfb, 0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    try m.addBreakpoint(LOAD + 7);
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.run());
    try testing.expectEqual(3, (try m.getRegs()).rcx);

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();

    // Carry on to the next iteration, then rewind.
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.resumeGuest());
    try testing.expectEqual(2, (try m.getRegs()).rcx);

    try m.restore(snap);
    try testing.expectEqual(3, (try m.getRegs()).rcx);
    // The snapshot's memory has no int3 in it, so restore has to re-plant it.
    try testing.expectEqual(0xcc, try m.memory.readInt(u8, LOAD + 7));
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.resumeGuest());
    try testing.expectEqual(2, (try m.getRegs()).rcx);
}

test "restoring mid-step-off does not strand a lifted breakpoint" {
    const code = [_]u8{
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0,
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,
        0xf4,
    };
    var g = try guest(.long, &code, LOAD);
    defer g[0].deinit();
    defer g[1].deinit();
    const m = &g[0];

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();

    // Stopping at a breakpoint leaves its int3 lifted, pending the step off.
    try m.addBreakpoint(LOAD + 7);
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.run());
    try testing.expectEqual(0x48, try m.memory.readInt(u8, LOAD + 7)); // lifted

    // Restoring from that state must re-arm rather than leave it lifted.
    try m.restore(snap);
    try testing.expectEqual(0xcc, try m.memory.readInt(u8, LOAD + 7));
    try testing.expectEqual(StopReason{ .breakpoint = LOAD + 7 }, try m.resumeGuest());
}

test "a snapshot captures every memory region" {
    var m = try machineOrSkip(.{ .mem_size = 32 << 20, .mode = .long });
    defer m.deinit();

    var image = try loader.flatImage(testing.allocator, &.{0xf4}, LOAD);
    defer image.deinit();
    try m.load(image);

    try m.memory.write(0x40_0000, "far away");

    var snap = try m.snapshot(testing.allocator);
    defer snap.deinit();
    try testing.expectEqual(m.memory.regions.len, snap.regions.len);
    try testing.expectEqual(m.memory.size(), snap.memorySize());

    // Clobber it, then put it back.
    try m.memory.write(0x40_0000, "clobbered");
    try m.restore(snap);
    try testing.expectEqualSlices(u8, "far away", try m.memory.slice(0x40_0000, 8));
}
