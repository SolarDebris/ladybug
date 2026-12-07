//! Hand-written tests of the Cortex-M system model: exceptions, the NVIC,
//! SysTick, sleep, the special registers, semihosting, and the stops.
//!
//! unicorn models none of this faithfully, so the expected values here are
//! worked out from the architecture manual, and each test says how. The
//! programs are real code: assembled and linked at address 0 by
//! `tools/thumb_blob.py`, with this vector table in front of each:
//!
//!     .word 0x20008000
//!     .word reset, 0, hardfault, 0, 0, 0, 0, 0, 0, 0, svc_handler, 0, 0, pendsv, systick
//!     .word irq0, irq1

const std = @import("std");
const testing = std.testing;

const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Engine = emu.engine.Engine;
const Stop = emu.engine.Stop;
const cpu_mod = @import("cpu.zig");
const Cpu = cpu_mod.Cpu;
const Fault = cpu_mod.Fault;

/// A machine with `code` in flash at 0 (vector table first), run until it
/// stops.
const Sys = struct {
    space: AddressSpace,
    cpu: *Cpu,
    engine: Engine(Cpu),
    console_buf: [256]u8 = undefined,
    console: std.Io.Writer,

    fn init(code: []const u16) !*Sys {
        return initCfg(code, .{ .semihosting = true, .stop_on_fault = true });
    }

    fn initCfg(code: []const u16, cfg: cpu_mod.Config) !*Sys {
        const self = try testing.allocator.create(Sys);
        errdefer testing.allocator.destroy(self);
        self.console = std.Io.Writer.fixed(&self.console_buf);
        self.space = AddressSpace.init(testing.allocator);
        errdefer self.space.deinit();
        try self.space.addRom("flash", 0, 0x10000);
        try self.space.addRam("sram", 0x2000_0000, 0x10000);
        try self.space.writeBytes(0, std.mem.sliceAsBytes(code));
        var c = cfg;
        c.console = &self.console;
        self.cpu = try Cpu.create(testing.allocator, &self.space, c);
        errdefer self.cpu.destroy(testing.allocator);
        if (self.cpu.reset() != null) return error.ResetFailed;
        self.engine = Engine(Cpu).init(testing.allocator, self.cpu, &self.space);
        return self;
    }

    /// As `init`, for a bare program at 0x100 with just SP and PC in the
    /// vector table.
    fn initAt100Cfg(code: []const u16, cfg: cpu_mod.Config) !*Sys {
        var image: [0x100 / 2 + 64]u16 = @splat(0);
        image[0] = 0x8000;
        image[1] = 0x2000;
        image[2] = 0x0101;
        @memcpy(image[0x80..][0..code.len], code);
        return initCfg(image[0 .. 0x80 + code.len], cfg);
    }

    fn initAt100(code: []const u16) !*Sys {
        var image: [0x100 / 2 + 64]u16 = @splat(0);
        image[0] = 0x8000;
        image[1] = 0x2000;
        image[2] = 0x0101;
        @memcpy(image[0x80..][0..code.len], code);
        return init(image[0 .. 0x80 + code.len]);
    }

    fn run(self: *Sys, max: ?u64) !Stop {
        return self.engine.run(max);
    }

    /// An image with a full vector table: reset code at 0x100, and an SVC
    /// handler at 0x180. For the guest-controlled overflow regressions.
    fn initWithSvc(reset_code: []const u16, svc_code: []const u16) !*Sys {
        return initWithSvcCfg(reset_code, svc_code, .{ .semihosting = true, .stop_on_fault = true });
    }

    fn initWithSvcCfg(reset_code: []const u16, svc_code: []const u16, cfg: cpu_mod.Config) !*Sys {
        var image: [0x200]u16 = @splat(0);
        image[0] = 0x8000; // SP low
        image[1] = 0x2000; // SP high = 0x20008000
        image[2] = 0x0101; // reset = 0x100 | thumb
        image[3] = 0x0000;
        // SVC is exception 11: vector table word 11, at halfword 22.
        image[22] = 0x0181; // svc_handler = 0x180 | thumb
        image[23] = 0x0000;
        @memcpy(image[0x80..][0..reset_code.len], reset_code);
        @memcpy(image[0xc0..][0..svc_code.len], svc_code);
        return initCfg(&image, cfg);
    }

    fn deinit(self: *Sys) void {
        self.engine.deinit();
        self.cpu.destroy(testing.allocator);
        self.space.deinit();
        testing.allocator.destroy(self);
    }
};

test "SVC takes the exception, stacks a frame the handler can edit, and returns" {
    // Source (tools/thumb_blob.py, with the vector table in the file header):
    //   .thumb_func
    //   reset:
    //     movs r0, #1
    //     movs r1, #2
    //     svc #5
    //     adds r0, #10
    //     bkpt #0
    //   .thumb_func
    //   svc_handler:
    //     mrs r3, ipsr
    //     ldr r2, [sp]
    //     adds r2, #100
    //     str r2, [sp]
    //     mov r4, lr
    //     bx lr
    //   .thumb_func
    //   hardfault:
    //   .thumb_func
    //   pendsv:
    //   .thumb_func
    //   systick:
    //   .thumb_func
    //   irq0:
    //   .thumb_func
    //   irq1:
    //     bkpt #0xee
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0049, 0x0000, // 0004: .word 0x00000049
        0x0000, 0x0000, // 0008: .word 0x00000000
        0x0061, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c: .word 0x00000061
        0x0053, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x00000053
        0x0061, 0x0000, // 0038: .word 0x00000061
        0x0061, 0x0000, // 003c: .word 0x00000061
        0x0061, 0x0000, // 0040: .word 0x00000061
        0x0061, 0x0000, // 0044: .word 0x00000061
        0x2001, // 0048: movs r0, #0x1
        0x2102, // 004a: movs r1, #0x2
        0xdf05, // 004c: svc #0x5
        0x300a, // 004e: adds r0, #0xa
        0xbe00, // 0050: bkpt #0x0
        0xf3ef, 0x8505, // 0052: mrs r5, ipsr
        0x9a00, // 0056: ldr r2, [sp]
        0x3264, // 0058: adds r2, #0x64
        0x9200, // 005a: str r2, [sp]
        0x4674, // 005c: mov r4, lr
        0x4770, // 005e: bx lr
        0xbeee, // 0060: bkpt #0xee
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x50, .imm = 0 } }, try s.run(1000));
    const r = s.cpu.state.r;
    // The handler saw IPSR 11 (SVCall) and EXC_RETURN "thread, MSP" -- in
    // r5 and r4, which the return leaves alone...
    try testing.expectEqual(11, r[5]);
    try testing.expectEqual(0xffff_fff9, r[4]);
    // ...and read the stacked r0 (1) and wrote back 101, which the return
    // unstacked; the instruction after the SVC then added 10.
    try testing.expectEqual(111, r[0]);
    try testing.expectEqual(2, r[1]);
    // r2 was the handler's scratch, but r0-r3 come back from the frame.
    try testing.expectEqual(0, r[2]);
    // The frame is gone and the core is back in thread mode.
    try testing.expectEqual(0x2000_8000, r[13]);
    try testing.expectEqual(0x0100_0000, s.cpu.xpsr());
}

test "SysTick interrupts wake WFI, and a WFI nothing can wake stops the run" {
    // Source (tools/thumb_blob.py, with the vector table in the file header):
    //   .thumb_func
    //   reset:
    //     ldr r0, =0xe000e010
    //     movs r1, #99
    //     str r1, [r0, #4]
    //     movs r1, #0
    //     str r1, [r0, #8]
    //     movs r1, #7
    //     str r1, [r0]
    //     movs r5, #0
    //   loop:
    //     wfi
    //     cmp r5, #3
    //     bne loop
    //     movs r1, #0
    //     str r1, [r0]
    //     wfi
    //   .thumb_func
    //   systick:
    //     adds r5, #1
    //     bx lr
    //   .thumb_func
    //   hardfault:
    //   .thumb_func
    //   svc_handler:
    //   .thumb_func
    //   pendsv:
    //   .thumb_func
    //   irq0:
    //   .thumb_func
    //   irq1:
    //     bkpt #0xee
    //   .ltorg
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0049, 0x0000, // 0004: .word 0x00000049
        0x0000, 0x0000, // 0008: .word 0x00000000
        0x0069, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c: .word 0x00000069
        0x0069, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x00000069
        0x0069, 0x0000, // 0038: .word 0x00000069
        0x0065, 0x0000, // 003c: .word 0x00000065
        0x0069, 0x0000, // 0040: .word 0x00000069
        0x0069, 0x0000, // 0044: .word 0x00000069
        0x4808, // 0048: ldr r0, [pc, #0x20] @ 0x6c <svc_handler+0x4>
        0x2163, // 004a: movs r1, #0x63
        0x6041, // 004c: str r1, [r0, #0x4]
        0x2100, // 004e: movs r1, #0x0
        0x6081, // 0050: str r1, [r0, #0x8]
        0x2107, // 0052: movs r1, #0x7
        0x6001, // 0054: str r1, [r0]
        0x2500, // 0056: movs r5, #0x0
        0xbf30, // 0058: wfi
        0x2d03, // 005a: cmp r5, #0x3
        0xd1fc, // 005c: bne 0x58 <loop> @ imm = #-0x8
        0x2100, // 005e: movs r1, #0x0
        0x6001, // 0060: str r1, [r0]
        0xbf30, // 0062: wfi
        0x3501, // 0064: adds r5, #0x1
        0x4770, // 0066: bx lr
        0xbeee, // 0068: bkpt #0xee
        0x0000, // 006a: movs r0, r0
        0xe010, 0xe000, // 006c: .word 0xe000e010
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    // Three ticks later the loop exits, turns SysTick off, and sleeps again
    // with nothing left to wake it.
    try testing.expectEqual(Stop{ .wfi = 0x62 }, try s.run(100_000));
    try testing.expectEqual(3, s.cpu.state.r[5]);
}

test "WFI with PRIMASK set wakes on the masked interrupt and goes on without taking it" {
    // Zephyr's idle on ARMv7-M: cpsid i; wfi; cpsie i. The SysTick that
    // ends the WFI stays pending until cpsie takes it (B1.5.19; QEMU's
    // NVIC wakes the core on the running priority alone).
    //   reset:
    //     ldr r0, =0xe000e010
    //     movs r1, #99
    //     str r1, [r0, #4]
    //     movs r1, #0
    //     str r1, [r0, #8]
    //     movs r5, #0
    //     cpsid i
    //     movs r1, #7
    //     str r1, [r0]
    //     wfi
    //     movs r6, r5      @ 0: the handler has not run
    //     movs r1, #0
    //     str r1, [r0]     @ SysTick off; its interrupt stays pending
    //     cpsie i          @ taken here: r5 = 1
    //     wfi              @ nothing left to wake it
    //   systick:
    //     adds r5, #1
    //     bx lr
    //   hardfault: (and nmi, svc, pendsv)
    //     bkpt #0xee
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0041, 0x0000, // 0004: .word 0x00000041
        0x0063, 0x0000, // 0008: .word 0x00000063
        0x0063, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c
        0x0063, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x00000063
        0x0063, 0x0000, // 0038: .word 0x00000063
        0x005f, 0x0000, // 003c: .word 0x0000005f
        0x4808, // 0040: ldr r0, [pc, #32]
        0x2163, // 0042: movs r1, #99
        0x6041, // 0044: str r1, [r0, #4]
        0x2100, // 0046: movs r1, #0
        0x6081, // 0048: str r1, [r0, #8]
        0x2500, // 004a: movs r5, #0
        0xb672, // 004c: cpsid i
        0x2107, // 004e: movs r1, #7
        0x6001, // 0050: str r1, [r0]
        0xbf30, // 0052: wfi
        0x002e, // 0054: movs r6, r5
        0x2100, // 0056: movs r1, #0
        0x6001, // 0058: str r1, [r0]
        0xb662, // 005a: cpsie i
        0xbf30, // 005c: wfi
        0x3501, // 005e: adds r5, #1
        0x4770, // 0060: bx lr
        0xbeee, // 0062: bkpt 0xee
        0xe010, 0xe000, // 0064: .word 0xe000e010
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .wfi = 0x5c }, try s.run(100_000));
    try testing.expectEqual(0, s.cpu.state.r[6]);
    try testing.expectEqual(1, s.cpu.state.r[5]);
}

test "the NVIC takes pended interrupts in priority order once unmasked" {
    // Source (tools/thumb_blob.py, with the vector table in the file header):
    //   .thumb_func
    //   reset:
    //     ldr r0, =0xe000e100
    //     movs r1, #3
    //     str r1, [r0]            @ enable IRQ0 and IRQ1
    //     ldr r0, =0xe000e400
    //     movs r1, #0x80
    //     strb r1, [r0]           @ IRQ0 priority 0x80
    //     movs r1, #0x40
    //     strb r1, [r0, #1]       @ IRQ1 priority 0x40 (more urgent)
    //     movs r6, #0
    //     cpsid i
    //     ldr r0, =0xe000ef00
    //     movs r1, #0
    //     str r1, [r0]            @ STIR: pend IRQ0
    //     movs r1, #1
    //     str r1, [r0]            @ STIR: pend IRQ1
    //     movs r7, #1             @ still masked: runs before either handler
    //     cpsie i
    //     bkpt #0
    //   .thumb_func
    //   irq0:
    //     lsls r6, r6, #4
    //     adds r6, #1             @ IRQ0 runs second
    //     bx lr
    //   .thumb_func
    //   irq1:
    //     lsls r6, r6, #4
    //     adds r6, #2             @ IRQ1 runs first
    //     bx lr
    //   .thumb_func
    //   hardfault:
    //   .thumb_func
    //   svc_handler:
    //   .thumb_func
    //   pendsv:
    //   .thumb_func
    //   systick:
    //     bkpt #0xee
    //   .ltorg
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0049, 0x0000, // 0004: .word 0x00000049
        0x0000, 0x0000, // 0008: .word 0x00000000
        0x0079, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c: .word 0x00000079
        0x0079, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x00000079
        0x0079, 0x0000, // 0038: .word 0x00000079
        0x0079, 0x0000, // 003c: .word 0x00000079
        0x006d, 0x0000, // 0040: .word 0x0000006d
        0x0073, 0x0000, // 0044: .word 0x00000073
        0x480c, // 0048: ldr r0, [pc, #0x30] @ 0x7c <systick+0x4>
        0x2103, // 004a: movs r1, #0x3
        0x6001, // 004c: str r1, [r0]
        0x480c, // 004e: ldr r0, [pc, #0x30] @ 0x80 <systick+0x8>
        0x2180, // 0050: movs r1, #0x80
        0x7001, // 0052: strb r1, [r0]
        0x2140, // 0054: movs r1, #0x40
        0x7041, // 0056: strb r1, [r0, #0x1]
        0x2600, // 0058: movs r6, #0x0
        0xb672, // 005a: cpsid i
        0x4809, // 005c: ldr r0, [pc, #0x24] @ 0x84 <systick+0xc>
        0x2100, // 005e: movs r1, #0x0
        0x6001, // 0060: str r1, [r0]
        0x2101, // 0062: movs r1, #0x1
        0x6001, // 0064: str r1, [r0]
        0x2701, // 0066: movs r7, #0x1
        0xb662, // 0068: cpsie i
        0xbe00, // 006a: bkpt #0x0
        0x0136, // 006c: lsls r6, r6, #0x4
        0x3601, // 006e: adds r6, #0x1
        0x4770, // 0070: bx lr
        0x0136, // 0072: lsls r6, r6, #0x4
        0x3602, // 0074: adds r6, #0x2
        0x4770, // 0076: bx lr
        0xbeee, // 0078: bkpt #0xee
        0x0000, // 007a: movs r0, r0
        0xe100, 0xe000, // 007c: .word 0xe000e100
        0xe400, 0xe000, // 0080: .word 0xe000e400
        0xef00, 0xe000, // 0084: .word 0xe000ef00
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x6a, .imm = 0 } }, try s.run(1000));
    // r7 was set while PRIMASK held both off; then IRQ1 (priority 0x40) ran
    // before IRQ0 (0x80), each shifting r6 left a nibble and adding its id.
    try testing.expectEqual(1, s.cpu.state.r[7]);
    try testing.expectEqual(0x21, s.cpu.state.r[6]);
    try testing.expect(s.cpu.nvic.active.count() == 0);
}

test "special registers: PRIMASK, BASEPRI, switching to PSP, and APSR" {
    // Source (tools/thumb_blob.py, with the vector table in the file header):
    //   .thumb_func
    //   reset:
    //     cpsid i
    //     mrs r0, primask
    //     cpsie i
    //     mrs r1, primask
    //     movs r2, #0x40
    //     msr basepri, r2
    //     mrs r3, basepri
    //     ldr r5, =0x20004000
    //     msr psp, r5
    //     movs r4, #2
    //     msr control, r4
    //     mov r6, sp
    //     mrs r7, msp
    //     mrs r8, control
    //     ldr r9, =0xa0000000
    //     msr apsr_nzcvq, r9
    //     bkpt #0
    //   .thumb_func
    //   hardfault:
    //   .thumb_func
    //   svc_handler:
    //   .thumb_func
    //   pendsv:
    //   .thumb_func
    //   systick:
    //   .thumb_func
    //   irq0:
    //   .thumb_func
    //   irq1:
    //     bkpt #0xee
    //   .ltorg
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0049, 0x0000, // 0004: .word 0x00000049
        0x0000, 0x0000, // 0008: .word 0x00000000
        0x007f, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c: .word 0x0000007f
        0x007f, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x0000007f
        0x007f, 0x0000, // 0038: .word 0x0000007f
        0x007f, 0x0000, // 003c: .word 0x0000007f
        0x007f, 0x0000, // 0040: .word 0x0000007f
        0x007f, 0x0000, // 0044: .word 0x0000007f
        0xb672, // 0048: cpsid i
        0xf3ef, 0x8010, // 004a: mrs r0, primask
        0xb662, // 004e: cpsie i
        0xf3ef, 0x8110, // 0050: mrs r1, primask
        0x2240, // 0054: movs r2, #0x40
        0xf382, 0x8811, // 0056: msr basepri, r2
        0xf3ef, 0x8311, // 005a: mrs r3, basepri
        0x4d08, // 005e: ldr r5, [pc, #0x20] @ 0x80 <systick+0x2>
        0xf385, 0x8809, // 0060: msr psp, r5
        0x2402, // 0064: movs r4, #0x2
        0xf384, 0x8814, // 0066: msr control, r4
        0x466e, // 006a: mov r6, sp
        0xf3ef, 0x8708, // 006c: mrs r7, msp
        0xf3ef, 0x8814, // 0070: mrs r8, control
        0xf04f, 0x4920, // 0074: mov.w r9, #0xa0000000
        0xf389, 0x8800, // 0078: msr apsr_nzcvq, r9
        0xbe00, // 007c: bkpt #0x0
        0xbeee, // 007e: bkpt #0xee
        0x4000, 0x2000, // 0080: .word 0x20004000
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x7c, .imm = 0 } }, try s.run(1000));
    const r = s.cpu.state.r;
    try testing.expectEqual(1, r[0]); // PRIMASK after cpsid i
    try testing.expectEqual(0, r[1]); // ...and after cpsie i
    try testing.expectEqual(0x40, r[3]); // BASEPRI
    // CONTROL.SPSEL=1 in thread mode: SP is now the PSP, MSP is banked.
    try testing.expectEqual(0x2000_4000, r[6]);
    try testing.expectEqual(0x2000_8000, r[7]);
    try testing.expectEqual(2, r[8]);
    try testing.expectEqual(0x2000_4000, r[13]);
    // MSR APSR_nzcvq set N and C.
    try testing.expectEqual(0xa100_0000, s.cpu.xpsr());
}

test "semihosting prints through SYS_WRITE0 and stops on SYS_EXIT" {
    // Source (tools/thumb_blob.py, with the vector table in the file header):
    //   .thumb_func
    //   reset:
    //     movs r0, #4
    //     adr r1, msg
    //     bkpt #0xab
    //     movs r0, #0x18
    //     ldr r1, =0x20026
    //     bkpt #0xab
    //     bkpt #0
    //   .align 2
    //   msg: .asciz "hi\n"
    //   .align 2
    //   .thumb_func
    //   hardfault:
    //   .thumb_func
    //   svc_handler:
    //   .thumb_func
    //   pendsv:
    //   .thumb_func
    //   systick:
    //   .thumb_func
    //   irq0:
    //   .thumb_func
    //   irq1:
    //     bkpt #0xee
    //   .ltorg
    const code = [_]u16{
        0x8000, 0x2000, // 0000: .word 0x20008000
        0x0049, 0x0000, // 0004: .word 0x00000049
        0x0000, 0x0000, // 0008: .word 0x00000000
        0x005d, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 000c: .word 0x0000005d
        0x005d, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, // 002c: .word 0x0000005d
        0x005d, 0x0000, // 0038: .word 0x0000005d
        0x005d, 0x0000, // 003c: .word 0x0000005d
        0x005d, 0x0000, // 0040: .word 0x0000005d
        0x005d, 0x0000, // 0044: .word 0x0000005d
        0x2004, // 0048: movs r0, #0x4
        0xa103, // 004a: adr r1, #12 <reset+0x9>
        0xbeab, // 004c: bkpt #0xab
        0x2018, // 004e: movs r0, #0x18
        0x4903, // 0050: ldr r1, [pc, #0xc] @ 0x60 <systick+0x4>
        0xbeab, // 0052: bkpt #0xab
        0xbe00, // 0054: bkpt #0x0
        0xbf00, // 0056: nop
        0x6968, 0x000a, // 0058: .word 0x000a6968
        0xbeee, // 005c: bkpt #0xee
        0x0000, // 005e: movs r0, r0
        0x0026, 0x0002, // 0060: .word 0x00020026
    };
    const s = try Sys.init(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .halt = 0x52 }, try s.run(1000));
    try testing.expectEqualStrings("hi\n", s.console.buffered());
}

test "a branch to itself with nothing to interrupt it halts" {
    const code = [_]u16{
        0xe7fe, // 0100: b .
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .halt = 0x100 }, try s.run(1000));
}

test "an undefined instruction stops at its own address" {
    const code = [_]u16{
        0x2001, // 0100: movs r0, #1
        0xde01, // 0102: udf #1
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .undefined_instruction = .{ .pc = 0x102, .insn = 0xde01 } }, try s.run(1000));
    try testing.expectEqual(0x102, s.cpu.state.r[15]);
    try testing.expectEqual(1, s.cpu.state.r[0]);
}

test "a budget that runs out inside an IT block resumes correctly" {
    const code = [_]u16{
        0x2000, // 0100: movs r0, #0
        0x2800, // 0102: cmp r0, #0
        0xbf04, // 0104: itt eq
        0x3001, // 0106: addeq r0, #1
        0x3001, // 0108: addeq r0, #1
        0xbe00, // 010a: bkpt #0
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    // Four instructions: up to and including the first addeq.
    try testing.expectEqual(Stop.max_insns, try s.run(4));
    try testing.expectEqual(0x108, s.cpu.state.r[15]);
    try testing.expectEqual(1, s.cpu.state.r[0]);
    // ITT EQ is ITSTATE 0x04; one instruction in, it has advanced to 0x08:
    // still in the block, still "eq". Without restoring it, the second
    // addeq would run unconditionally -- or with the wrong condition.
    try testing.expectEqual(0x08, s.cpu.state.itstate);
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x10a, .imm = 0 } }, try s.run(null));
    try testing.expectEqual(2, s.cpu.state.r[0]);
    try testing.expectEqual(0, s.cpu.state.itstate);
}

test "a faulting POP changes no registers" {
    const code = [_]u16{
        0x4802, // 0100: ldr r0, [pc, #8]
        0x4685, // 0102: mov sp, r0
        0x2407, // 0104: movs r4, #7
        0xbd10, // 0106: pop {r4, pc}
        0xbe00, // 0108: bkpt #0
        0x0000, // 010a: (padding)
        0xfffc, 0x2000, // 010c: .word 0x2000fffc
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    s.space.policy = .fault;
    // r4 comes from the last word of SRAM; PC from the word after, which is
    // not there.
    const stop = try s.run(1000);
    try testing.expectEqual(0x106, stop.mem_fault.pc);
    try testing.expectEqual(0x2001_0000, stop.mem_fault.addr);
    // The instruction is undone, as far as registers go: SP and r4 are what
    // they were before it, so it could be restarted.
    try testing.expectEqual(0x2000_fffc, s.cpu.state.r[13]);
    try testing.expectEqual(7, s.cpu.state.r[4]);
    try testing.expectEqual(0x106, s.cpu.state.r[15]);
}

test "an interworking branch to an even address is an invalid-state stop" {
    const code = [_]u16{
        0x2000, // 0100: movs r0, #0
        0x4700, // 0102: bx r0
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .invalid_state = .{ .pc = 0x102, .target = 0 } }, try s.run(1000));
}

test "the trace shows each instruction's registers after it retires" {
    const code = [_]u16{
        0x2001, // 0100: movs r0, #1
        0x3801, // 0102: subs r0, #1
        0xbe00, // 0104: bkpt #0
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    s.engine.trace_out = &w;
    _ = try s.run(1000);
    try testing.expectEqualStrings(
        "pc=00000100 r0=00000001 r1=00000000 r2=00000000 r3=00000000 r4=00000000 r5=00000000 r6=00000000 " ++
            "r7=00000000 r8=00000000 r9=00000000 r10=00000000 r11=00000000 r12=00000000 sp=20008000 lr=ffffffff xpsr=01000000\n" ++
            "pc=00000102 r0=00000000 r1=00000000 r2=00000000 r3=00000000 r4=00000000 r5=00000000 r6=00000000 " ++
            "r7=00000000 r8=00000000 r9=00000000 r10=00000000 r11=00000000 r12=00000000 sp=20008000 lr=ffffffff xpsr=61000000\n",
        w.buffered(),
    );
}

test "without semihosting, BKPT 0xAB is an ordinary breakpoint" {
    const code = [_]u16{
        0x2004, // 0100: movs r0, #4
        0xbeab, // 0102: bkpt #0xab
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    s.cpu.cfg.semihosting = false;
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x102, .imm = 0xab } }, try s.run(1000));
}

// P0 regressions: guest-controlled arithmetic must wrap to a fault, never
// panic ladybug. Each of these overflowed a u32 before the fix.

test "an SVC with SP just above zero wraps the frame to a fault, not a panic" {
    // reset: SP = 0x10, then svc #0. Stacking eight words from 0x10-0x20
    // underflows to 0xfffffff0, which is unmapped -> lockup.
    const reset = [_]u16{
        0x2010, // movs r0, #0x10
        0xf380, 0x8808, // msr msp, r0
        0xdf00, // svc #0
        0xbe00, // bkpt #0
    };
    const svc = [_]u16{0x4770}; // bx lr
    const s = try Sys.initWithSvc(&reset, &svc);
    defer s.deinit();
    s.space.policy = .fault;
    try testing.expect((try s.run(1000)) == .lockup);
}

test "an exception return with SP near the top wraps, not panics" {
    // svc handler sets MSP = 0xfffffff0 then returns; unstacking reads from
    // 0xfffffff0.. which wraps past the top of memory.
    const reset = [_]u16{
        0xdf00, // svc #0
        0xbe00, // bkpt #0
    };
    const svc = [_]u16{
        0xf06f, 0x000f, // mvn r0, #0xf   (0xfffffff0)
        0xf380, 0x8808, // msr msp, r0
        0x4770, // bx lr
    };
    const s = try Sys.initWithSvc(&reset, &svc);
    defer s.deinit();
    // The unstacked PC/xPSR are garbage; whatever the stop, it must not panic.
    _ = try s.run(1000);
}

test "a VTOR near the top wraps the vector fetch, not panics" {
    // VTOR = 0xffffff80, then pend and enable IRQ0 (exception 16): the vector
    // is fetched from 0xffffff80 + 16*4 = 0xffffffc0, and higher exceptions
    // wrap past the top of the address space.
    const nop = [_]u16{ 0xbf00, 0xe7fe }; // nop ; b .
    const s = try Sys.initWithSvc(&nop, &.{0x4770});
    defer s.deinit();
    s.cpu.nvic.vtor = 0xffff_ff80;
    s.cpu.nvic.enabled.set(16);
    s.cpu.nvic.pending.set(16);
    // beforeBlock takes the exception; the vector fetch wraps to unmapped.
    _ = try s.run(1000);
}

// Fault delivery (default mode). The Sys harness runs with stop_on_fault, so
// these build a CPU that delivers.

const DeliverSys = struct {
    space: AddressSpace,
    cpu: *Cpu,
    engine: Engine(Cpu),

    fn init(code: []const u16) !*DeliverSys {
        const self = try testing.allocator.create(DeliverSys);
        errdefer testing.allocator.destroy(self);
        self.space = AddressSpace.init(testing.allocator);
        errdefer self.space.deinit();
        try self.space.addRom("flash", 0, 0x10000);
        try self.space.addRam("sram", 0x2000_0000, 0x10000);
        try self.space.writeBytes(0, std.mem.sliceAsBytes(code));
        self.cpu = try Cpu.create(testing.allocator, &self.space, .{});
        errdefer self.cpu.destroy(testing.allocator);
        if (self.cpu.reset() != null) return error.ResetFailed;
        self.engine = Engine(Cpu).init(testing.allocator, self.cpu, &self.space);
        return self;
    }
    fn deinit(self: *DeliverSys) void {
        self.engine.deinit();
        self.cpu.destroy(testing.allocator);
        self.space.deinit();
        testing.allocator.destroy(self);
    }
};

test "an enabled UsageFault handler runs on an undefined instruction" {
    // Vector table: SP, reset=0x100, and UsageFault (exception 6) = 0x180.
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101; // reset
    image[3] = 0x0000;
    image[12] = 0x0181; // UsageFault vector (word 6 -> halfword 12) = 0x180 | thumb
    // reset: enable USGFAULTENA (SHCSR bit 18), then udf. Build the SCB write
    // without a literal pool.
    const reset = [_]u16{
        0xf04f, 0x4060, // mov.w r0, #0xe000e000
        0xf2c0, 0x0d24, // movt via addw? -- instead use add to reach 0xe000ed24
    };
    _ = reset;
    // Simpler: drive SHCSR directly, then run a udf at 0x100.
    image[0x80] = 0xde05; // udf #5
    image[0x81] = 0xbe00; // bkpt (handler returns here after skipping? no)
    // UsageFault handler at 0x180: bkpt #0x99 so we can see it ran.
    image[0xc0] = 0xbe99;
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    s.cpu.nvic.shcsr |= 1 << 18; // USGFAULTENA
    const stop = try s.engine.run(1000);
    // The handler ran: we stopped at its bkpt, in handler mode (IPSR 6),
    // with CFSR.UNDEFINSTR recorded.
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x180, .imm = 0x99 } }, stop);
    try testing.expectEqual(6, s.cpu.state.ipsr);
    try testing.expect(s.cpu.nvic.cfsr & Fault.UNDEFINSTR != 0);
}

test "an undefined instruction with no handler escalates to HardFault" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[6] = 0x0181; // HardFault vector (word 3 -> halfword 6) = 0x180
    image[0x80] = 0xde05; // udf #5, no UsageFault handler enabled
    image[0xc0] = 0xbe99; // HardFault handler: bkpt
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    const stop = try s.engine.run(1000);
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x180, .imm = 0x99 } }, stop);
    try testing.expectEqual(3, s.cpu.state.ipsr); // HardFault
    try testing.expect(s.cpu.nvic.hfsr & (1 << 30) != 0); // FORCED
}

test "a fault while in HardFault locks up" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[6] = 0x0181; // HardFault vector
    image[0x80] = 0xde05; // udf -> HardFault
    image[0xc0] = 0xde06; // HardFault handler immediately faults again
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    try testing.expect((try s.engine.run(1000)) == .lockup);
}

test "stop-on-fault reports the fault and does not enter a handler" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[12] = 0x0181; // even an enabled UsageFault handler is not run
    image[0x80] = 0xde05;
    image[0xc0] = 0xbe99;
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    s.cpu.cfg.stop_on_fault = true;
    s.cpu.nvic.shcsr |= 1 << 18;
    const stop = try s.engine.run(1000);
    try testing.expectEqual(Stop{ .undefined_instruction = .{ .pc = 0x100, .insn = 0xde05 } }, stop);
    try testing.expectEqual(0, s.cpu.state.ipsr); // still thread mode
}

test "a fault handler that spins forever is a fault-loop, not a halt" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[6] = 0x0181; // HardFault vector
    image[0x80] = 0xde05; // udf -> HardFault (no handler enabled)
    image[0xc0] = 0xe7fe; // HardFault handler: b .  (stuck)
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    const stop = try s.engine.run(100_000);
    try testing.expect(stop == .fault_loop);
    try testing.expect(stop.isFault());
}

test "the exclusive monitor: STREX succeeds after LDREX, fails after CLREX" {
    // r0=0x20000000; ldrex r1,[r0]; strex r2,r3,[r0] (should succeed, r2=0);
    // ldrex r1,[r0]; clrex; strex r4,r3,[r0] (should fail, r4=1).
    const code = [_]u16{
        0x2000, 0x2101, // wrong; set r0 below via movs/lsls -- easier: build in test
    };
    _ = code;
    // Assemble by hand: use r0 = 0x20000000.
    const prog = [_]u16{
        0xf04f, 0x5000, //  0100: mov.w r0, #0x20000000
        0x2305, //          0104: movs r3, #5
        0xe850, 0x1f00, //  0106: ldrex r1, [r0]
        0xe840, 0x3200, //  010a: strex r2, r3, [r0]
        0xe850, 0x1f00, //  010e: ldrex r1, [r0]
        0xf3bf, 0x8f2f, //  0112: clrex
        0xe840, 0x3400, //  0116: strex r4, r3, [r0]
        0xbe00, //          011a: bkpt
    };
    const s = try Sys.initAt100(&prog);
    defer s.deinit();
    _ = try s.run(1000);
    try testing.expectEqual(0, s.cpu.state.r[2]); // first STREX succeeded
    try testing.expectEqual(1, s.cpu.state.r[4]); // STREX after CLREX failed
    // The successful STREX stored r3 (5); the failed one did not overwrite.
    try testing.expectEqual(5, try s.space.load(0x2000_0000, 4, .little));
}

test "DIV_0_TRP delivers a UsageFault on divide by zero" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[12] = 0x0181; // UsageFault vector
    // reset: r0=100, r1=0, udiv r2,r0,r1 -> div by zero
    image[0x80] = 0x2064; // movs r0, #100
    image[0x81] = 0x2100; // movs r1, #0
    image[0x82] = 0xfbb0; // udiv r2, r0, r1
    image[0x83] = 0xf2f1;
    image[0x84] = 0xbe00; // bkpt (reached only if no trap)
    image[0xc0] = 0xbe77; // UsageFault handler
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    s.cpu.nvic.shcsr |= 1 << 18; // USGFAULTENA
    s.cpu.nvic.ccr |= 1 << 4; // DIV_0_TRP
    const stop = try s.engine.run(1000);
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x180, .imm = 0x77 } }, stop);
    try testing.expect(s.cpu.nvic.cfsr & Fault.DIVBYZERO != 0);
}

test "an unaligned LDM is a UsageFault, not a bus fault" {
    var image: [0x200]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[12] = 0x0181; // UsageFault vector
    // r0 = 0x20000002 (misaligned); ldm r0, {r1, r2}
    image[0x80] = 0xf04f; // mov.w r0, #0x20000002 -- build via movw/movt
    image[0x81] = 0x0000; // (placeholder; set r0 directly below)
    image[0xc0] = 0xbe66; // UsageFault handler
    const s = try DeliverSys.init(&image);
    defer s.deinit();
    s.cpu.nvic.shcsr |= 1 << 18;
    // Put a real LDM at 0x100 and a misaligned base in r0.
    // ldm r0, {r1, r2} = 0xc806
    try s.space.writeBytes(0x100, &.{ 0x06, 0xc8, 0x00, 0xbe });
    s.cpu.state.r[0] = 0x2000_0002;
    const stop = try s.engine.run(1000);
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x180, .imm = 0x66 } }, stop);
    try testing.expect(s.cpu.nvic.cfsr & Fault.UNALIGNED != 0);
}

test "restoreCore re-syncs cached CCR.UNALIGN_TRP" {
    const nop = [_]u16{ 0xbf00, 0xe7fe };
    const s = try Sys.initWithSvc(&nop, &.{0x4770});
    defer s.deinit();

    // A snapshot taken with UNALIGN_TRP set. Drive it through the SCS so the
    // cache is in sync, as a running guest would.
    s.cpu.scsWriteForTest(0xd14, s.cpu.nvic.ccr | (1 << 3));
    try testing.expect(s.cpu.trapUnalignedPtr().*);
    const core = s.cpu.saveCore();

    // Another fuzz input clears it, leaving the cache tracking the clear.
    s.cpu.scsWriteForTest(0xd14, s.cpu.nvic.ccr & ~@as(u32, 1 << 3));
    try testing.expect(!s.cpu.trapUnalignedPtr().*);

    // Restoring the snapshot must bring the cached flag back, not leave it
    // stale -- otherwise the restored run diverges from a fresh one.
    s.cpu.restoreCore(core);
    try testing.expect(s.cpu.trapUnalignedPtr().*);
}

test "SYSRESETREQ warm-resets, keeping RAM, until a boot loop is detected" {
    // reset: RAM[0x20000000]++ ; if it reached 3, bkpt; else SYSRESETREQ.
    // The counter survives the warm reset (RAM is kept), so it reaches 3.
    const code = [_]u16{
        0x8000, 0x2000,
        0x0009, 0x0000, // reset = 0x08 | thumb
        0xf240, 0x0000, 0xf2c2, 0x0000, // r0 = 0x20000000
        0x6801, // ldr r1,[r0]
        0x3101, // adds r1,#1
        0x6001, // str r1,[r0]
        0x2903, // cmp r1,#3
        0xda09, // bge done
        0xf64e, 0x520c, 0xf2ce, 0x0200, // r2 = 0xe000ed0c (AIRCR)
        0xf240, 0x0304, 0xf2c0, 0x53fa, // r3 = 0x05fa0004 (SYSRESETREQ)
        0x6013, // str r3,[r2]
        0xe7fe, // b .
        0xbe00, // done: bkpt
    };
    // Load at 0 with the vector table; reset vector already 0x09.
    var image: [0x40]u16 = @splat(0);
    @memcpy(image[0..code.len], &code);
    const engine_mod = @import("../../../emu.zig").engine;

    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    try space.writeBytes(0, std.mem.sliceAsBytes(&image));
    const cpu = try Cpu.create(testing.allocator, &space, .{});
    defer cpu.destroy(testing.allocator);
    var engine = engine_mod.Engine(Cpu).init(testing.allocator, cpu, &space);
    defer engine.deinit();

    // A reset hook that warm-resets, as Session does.
    const Reset = struct {
        var count: u32 = 0;
        cpu: *Cpu,
        space: *AddressSpace,
        fn hook(ctx: ?*anyopaque, pc: u64) ?engine_mod.Stop {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            count += 1;
            if (count > 100) return .{ .reset_loop = pc };
            return self.cpu.reset();
        }
    };
    Reset.count = 0;
    var reset_ctx = Reset{ .cpu = cpu, .space = &space };
    engine.on_reset = .{ .ctx = &reset_ctx, .func = Reset.hook };
    _ = cpu.reset();

    const stop = try engine.run(10000);
    try testing.expectEqual(engine_mod.Stop{ .bkpt = .{ .pc = 0x2e, .imm = 0 } }, stop);
    // Two warm resets happened (counter 1 -> 2 -> 3), then bkpt.
    try testing.expectEqual(2, Reset.count);
    try testing.expectEqual(3, try space.load(0x2000_0000, 4, .little));
}

test "a write to SP forces word alignment (SP[1:0] are RES0)" {
    // Regression: P2IM CNC's reset handler does `ldr sp, =0x2001ffff`, an
    // unaligned _estack literal. On real ARMv7-M the low two bits of SP are
    // RES0, so SP becomes 0x2001fffc and the first PUSH is aligned. Without the
    // mask SP stayed 0x...ff, the PUSH took an unaligned UsageFault, and the
    // handler's own PUSH faulted again -> lockup.
    //   movw r0, #0x2003
    //   movt r0, #0x2000   ; r0 = 0x20002003 (unaligned)
    //   mov  sp, r0        ; SP must become 0x20002000
    //   push {r0}          ; aligned now -> no fault
    //   bkpt #0
    var s = try Sys.initAt100(&.{
        0xf242, 0x0003, // movw r0, #0x2003
        0xf2c2, 0x0000, // movt r0, #0x2000
        0x4685, // mov sp, r0
        0xb401, // push {r0}
        0xbe00, // bkpt #0
    });
    defer s.deinit();
    // Reaching the bkpt (not a fault/lockup) proves the PUSH was aligned.
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x10c, .imm = 0 } }, try s.run(1000));
    // SP is word-aligned: 0x20002000 after the mov, minus 4 after the push.
    try testing.expectEqual(@as(u32, 0x20001ffc), s.cpu.state.r[13]);
}

// -- ARMv6-M ------------------------------------------------------------------

/// A Cortex-M0 with `code` at 0x100 and a HardFault handler at 0x180 that is
/// just `bkpt #0x11`, delivering faults (not stopping on them).
fn initM0(code: []const u16) !*Sys {
    var image: [0x100]u16 = @splat(0);
    image[0] = 0x8000; // SP = 0x20008000
    image[1] = 0x2000;
    image[2] = 0x0101; // reset = 0x100 | thumb
    image[6] = 0x0181; // HardFault = 0x180 | thumb
    @memcpy(image[0x80..][0..code.len], code);
    image[0xc0] = 0xbe11; // 0x180: bkpt #0x11
    return Sys.initCfg(&image, .{ .model = cpu_mod.Model.named("cortex-m0").?, .num_irq = 32, .prio_bits = 2 });
}

fn expectHardFault(s: *Sys) !void {
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x180, .imm = 0x11 } }, try s.run(100));
    try testing.expectEqual(3, s.cpu.state.ipsr);
    // ARMv6-M has no fault status registers to record anything in.
    try testing.expectEqual(0, s.cpu.nvic.cfsr);
    try testing.expectEqual(0, s.cpu.nvic.hfsr);
}

test "ARMv6-M: a v7-M-only 16-bit instruction (CBZ, IT) is a HardFault" {
    // cbz r0, .+4 -- valid on v7-M, UNDEFINED on v6-M.
    var a = try initM0(&.{0xb100});
    defer a.deinit();
    try expectHardFault(a);
    // The stacked return address is the undefined instruction itself.
    try testing.expectEqual(0x100, try a.space.load(a.cpu.state.r[13] + 24, 4, .little));

    // it eq
    var b = try initM0(&.{0xbf08});
    defer b.deinit();
    try expectHardFault(b);
}

test "ARMv6-M: a v7-M-only 32-bit instruction is a HardFault; BL and MRS are not" {
    // sdiv r0, r0, r1
    var a = try initM0(&.{ 0xfb90, 0xf0f1 });
    defer a.deinit();
    try expectHardFault(a);
    // mrs r3, primask ; bkpt #0
    var b = try initM0(&.{ 0xf3ef, 0x8310, 0xbe00 });
    defer b.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x104, .imm = 0 } }, try b.run(100));
}

test "ARMv6-M: every unaligned access faults, even with CCR untouched" {
    // movs r0,#1 ; lsls r0,#29 ; adds r0,#1 ; ldrh r1,[r0]
    var a = try initM0(&.{ 0x2001, 0x0740, 0x3001, 0x8801 });
    defer a.deinit();
    try expectHardFault(a);
    try testing.expectEqual(0x106, try a.space.load(a.cpu.state.r[13] + 24, 4, .little));
}

test "ARMv6-M: BASEPRI and FAULTMASK do not exist (RAZ/WI)" {
    // movs r0,#0x40 ; msr basepri,r0 ; mrs r1,basepri ; msr faultmask,r0 ;
    // mrs r2,faultmask ; bkpt #0
    var a = try initM0(&.{ 0x2040, 0xf380, 0x8811, 0xf3ef, 0x8111, 0xf380, 0x8813, 0xf3ef, 0x8213, 0xbe00 });
    defer a.deinit();
    a.cpu.state.r[1] = 0xdead;
    a.cpu.state.r[2] = 0xdead;
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x112, .imm = 0 } }, try a.run(100));
    try testing.expectEqual(0, a.cpu.state.r[1]);
    try testing.expectEqual(0, a.cpu.state.r[2]);
    try testing.expectEqual(0, a.cpu.state.basepri);
    try testing.expectEqual(0, a.cpu.state.faultmask);
}

test "ARMv6-M: the smaller SCB -- no fault registers, fixed CCR, no VTOR on an M0, 32 IRQs" {
    var a = try initM0(&.{0xbe00});
    defer a.deinit();
    const scs: u64 = 0xe000_e000;
    // SHCSR, CFSR, SHPR1: RAZ/WI.
    for ([_]u64{ 0xd24, 0xd28, 0xd18 }) |off| {
        try a.space.store(scs + off, 4, .little, 0xffff_ffff);
        try testing.expectEqual(0, try a.space.load(scs + off, 4, .little));
    }
    // CCR is read-only: STKALIGN and UNALIGN_TRP.
    try a.space.store(scs + 0xd14, 4, .little, 0);
    try testing.expectEqual(0x208, try a.space.load(scs + 0xd14, 4, .little));
    // A Cortex-M0 has no VTOR.
    try a.space.store(scs + 0xd08, 4, .little, 0x1000);
    try testing.expectEqual(0, try a.space.load(scs + 0xd08, 4, .little));
    // CPUID is the M0's.
    try testing.expectEqual(0x410c_c200, try a.space.load(scs + 0xd00, 4, .little));
    // Only IRQs 0-31 exist, with 2 priority bits.
    try a.space.store(scs + 0x100, 4, .little, 0xffff_ffff);
    try a.space.store(scs + 0x104, 4, .little, 0xffff_ffff);
    try testing.expectEqual(0xffff_ffff, try a.space.load(scs + 0x100, 4, .little));
    try testing.expectEqual(0, try a.space.load(scs + 0x104, 4, .little));
    try a.space.store(scs + 0x400, 4, .little, 0xffff_ffff);
    try testing.expectEqual(0xc0c0_c0c0, try a.space.load(scs + 0x400, 4, .little));
    // SHPR2/3: only SVCall, PendSV and SysTick have priorities.
    try a.space.store(scs + 0xd1c, 4, .little, 0xffff_ffff);
    try testing.expectEqual(0xc000_0000, try a.space.load(scs + 0xd1c, 4, .little));
    try a.space.store(scs + 0xd20, 4, .little, 0xffff_ffff);
    try testing.expectEqual(0xc0c0_0000, try a.space.load(scs + 0xd20, 4, .little));
}

test "ARMv6-M: an optional SysTick that is absent reads as zero" {
    var image: [0x100]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    image[0x80] = 0xbe00;
    var a = try Sys.initCfg(&image, .{ .model = cpu_mod.Model.named("cortex-m0").?, .systick = false });
    defer a.deinit();
    try a.space.store(0xe000_e014, 4, .little, 1000); // RVR
    try a.space.store(0xe000_e010, 4, .little, 3); // CSR: enable + tickint
    try testing.expectEqual(0, try a.space.load(0xe000_e014, 4, .little));
    try testing.expectEqual(0, try a.space.load(0xe000_e010, 4, .little));
}

test "SP stays word-aligned through base-register writeback too" {
    // Regression (proofreader round 6): writeback bypassed the SP mask.
    //   ldr r0, [sp], #1      ; SP 0x20008001 -> 0x20008000
    //   str r0, [sp, #-2]!    ; SP 0x20007ffe -> 0x20007ffc
    //   ldrb r1, [sp, #3]!    ; SP 0x20007fff -> 0x20007ffc
    //   ldr r2, [sp], #4      ; SP 0x20008000
    //   mov r7, sp ; bkpt #0
    var s = try Sys.initAt100(&.{ 0xf85d, 0x0b01, 0xf84d, 0x0d02, 0xf81d, 0x1f03, 0xf85d, 0x2b04, 0x466f, 0xbe00 });
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x112, .imm = 0 } }, try s.run(100));
    try testing.expectEqual(0x2000_8000, s.cpu.state.r[7]);
    try testing.expectEqual(0x2000_8000, s.cpu.state.r[13]);
}

test "an injected SP is word-aligned" {
    var s = try Sys.initAt100(&.{0xbe00});
    defer s.deinit();
    const sink = s.cpu.regSink();
    sink.set(sink.ctx, 13, 0x2000_1003);
    try testing.expectEqual(0x2000_1000, s.cpu.state.r[13]);
}

test "cpu names ladybug does not model are refused, not run as a Cortex-M3" {
    try testing.expect(cpu_mod.Model.named("cortex-m85") == null);
    try testing.expect(cpu_mod.Model.named("cortex-m35p") == null);
    try testing.expect(cpu_mod.Model.named("bogus") == null);
    try testing.expectEqual(.v8m_main, cpu_mod.Model.named("cortex-m33").?.profile);
    try testing.expectEqual(.v8m_base, cpu_mod.Model.named("cortex-m23").?.profile);
    try testing.expectEqual(.v7m, cpu_mod.Model.named("").?.profile);
    try testing.expectEqual(.v6m, cpu_mod.Model.named("Cortex-M0+").?.profile);
}

test "ARMv6-M: no IABR, and CONTROL.nPRIV only on the M0+" {
    // movs r0, #3 ; msr control, r0 ; mrs r1, control ; bkpt #0
    const prog = [_]u16{ 0x2003, 0xf380, 0x8814, 0xf3ef, 0x8114, 0xbe00 };
    var m0 = try initM0(&prog);
    defer m0.deinit();
    m0.cpu.nvic.active.set(16); // IRQ0 active
    try testing.expectEqual(0, try m0.space.load(0xe000_e300, 4, .little));
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x10a, .imm = 0 } }, try m0.run(100));
    try testing.expectEqual(2, m0.cpu.state.r[1]); // SPSEL only: nPRIV not implemented

    var image: [0x100]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    @memcpy(image[0x80..][0..prog.len], &prog);
    var plus = try Sys.initCfg(&image, .{ .model = cpu_mod.Model.named("cortex-m0+").? });
    defer plus.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x10a, .imm = 0 } }, try plus.run(100));
    try testing.expectEqual(3, plus.cpu.state.r[1]);
}

// -- floating point (FPv4-SP) ---------------------------------------------------

const m4f = cpu_mod.Config{ .model = cpu_mod.Model.named("cortex-m4").?, .stop_on_fault = true };

test "FP: disabled by CPACR is a NOCP UsageFault; enabled, it computes" {
    // vmov.f32 s0, #1.0 with the FPU off.
    var off = try Sys.initAt100Cfg(&.{ 0xeeb7, 0x0a00, 0xbe00 }, m4f);
    defer off.deinit();
    try testing.expect((try off.run(100)) == .undefined_instruction);
    try testing.expect(off.cpu.nvic.cfsr & Fault.NOCP != 0);

    // Enable CP10/CP11, then 1.0 + 2.0 into s2; vmov r0, s2; bkpt.
    var on = try Sys.initAt100Cfg(&.{
        0xf64e, 0x5088, 0xf2ce, 0x0000, // r0 = CPACR
        0xf44f, 0x0170, 0x6001, // r1 = 0xf00000 ; str
        0xf3bf, 0x8f6f, // isb
        0xeeb7, 0x0a00, // vmov.f32 s0, #1.0
        0xeef0, 0x0a00, // vmov.f32 s1, #2.0
        0xee30, 0x1a20, // vadd.f32 s2, s0, s1
        0xee11, 0x0a10, // vmov r0, s2
        0xbe00,
    }, m4f);
    defer on.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x122, .imm = 0 } }, try on.run(100));
    try testing.expectEqual(0x4040_0000, on.cpu.state.r[0]); // 3.0
}

test "FP: an active FP context gets an extended frame, saved lazily and restored" {
    // Thread: enable FP, s0 = 1.0, svc, r3 = s0, r4 = CONTROL, bkpt.
    // Handler: r5 = lr, r2 = CONTROL, s0 = 2.0 (triggers the lazy save),
    // r6 = CONTROL, bx lr.
    var s = try Sys.initWithSvcCfg(&.{
        0xf64e, 0x5088, 0xf2ce, 0x0000, 0xf44f, 0x0170, 0x6001, 0xf3bf, 0x8f4f, 0xf3bf, 0x8f6f,
        0xeeb7, 0x0a00, 0xdf00, 0xee10, 0x3a10, 0xf3ef, 0x8414, 0xbe00,
    }, &.{ 0x4675, 0xf3ef, 0x8214, 0xeeb0, 0x0a00, 0xf3ef, 0x8614, 0x4770 }, m4f);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x124, .imm = 0 } }, try s.run(200));
    const r = s.cpu.state.r;
    try testing.expectEqual(0xffff_ffe9, r[5]); // EXC_RETURN: extended frame, thread, MSP
    try testing.expectEqual(0, r[2]); // the handler starts with no FP context
    try testing.expectEqual(4, r[6]); // ...until it uses FP (CONTROL.FPCA)
    try testing.expectEqual(0x3f80_0000, r[3]); // the thread's s0 came back
    try testing.expectEqual(4, r[4]); // and its FP context is active again
    // The lazily preserved s0 is in the frame, 0x20 above its base.
    const frame: u64 = 0x2000_8000 - 0x68;
    try testing.expectEqual(0x3f80_0000, try s.space.load(frame + 0x20, 4, .little));
    try testing.expectEqual(frame + 0x20, s.cpu.nvic.fpcar);
    try testing.expectEqual(@as(u32, 0), s.cpu.nvic.fpccr & 1); // LSPACT cleared
}

test "LDREX and STREX use their immediate offset" {
    // Regression: the exclusives used to access [Rn] and drop the #imm.
    //   ldr r1, =0x20000100 ; movs r0, #0x55 ; str r0, [r1, #8]
    //   ldrex r2, [r1, #8] ; movs r3, #0x77 ; strex r4, r3, [r1, #8]
    //   ldr r5, [r1, #8] ; ldr r6, [r1] ; bkpt #0
    const code = [_]u16{
        0x4905, 0x2055, 0x6088,
        0xe851, 0x2f02, 0x2377,
        0xe841, 0x3402, 0x688d,
        0x680e, 0xbe00, 0x0000,
        0x0100, 0x2000,
    };
    const s = try Sys.initAt100(&code);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x114, .imm = 0 } }, try s.run(1000));
    const r = s.cpu.state.r;
    try testing.expectEqual(0x55, r[2]); // loaded from +8
    try testing.expectEqual(0, r[4]); // the store succeeded
    try testing.expectEqual(0x77, r[5]); // ...at +8
    try testing.expectEqual(0, r[6]); // and [r1] itself is untouched
}

// -- TrustZone-M -----------------------------------------------------------------

/// A Cortex-M33 with 64 KiB of flash at 0 and 64 KiB of SRAM at 0x20000000,
/// no IDAU: the SAU alone decides. `image` is one of testdata/tz*.bin.
fn initM33(image: []const u8) !*Sys {
    var code: [0x1200 / 2]u16 = @splat(0);
    @memcpy(std.mem.sliceAsBytes(&code)[0..image.len], image);
    return Sys.initCfg(&code, .{ .model = cpu_mod.Model.named("cortex-m33").?, .semihosting = false });
}

test "TrustZone-M: BLXNS, an SG veneer, BXNS, a Non-secure SVC and FNC_RETURN" {
    // testdata/tz.S: Secure boot programs the SAU (NS code at 0x1000, NS
    // data at 0x20008000, an NSC veneer at 0x800), sets VTOR_NS and
    // MSP_NS, then BLXNS into ns_main, which calls the veneer (SG; the
    // Secure function adds 0x100 and returns with BXNS LR), takes an SVC
    // from its own vector table (+0x20), and pops FNC_RETURN into PC.
    const s = try initM33(@embedFile("testdata/tz.bin"));
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x166, .imm = 1 } }, try s.run(10_000));
    const st = s.cpu.state;
    try testing.expectEqual(1, st.secure); // back in Secure state
    try testing.expectEqual(0x121, st.r[5]); // 1 + 0x100 + 0x20
    try testing.expectEqual(0x4444_4444, st.r[4]); // kept across both calls
    try testing.expectEqual(0x2000_4000, st.r[13]); // MSP_S balanced (FNC_RETURN popped its 8 bytes)
    try testing.expectEqual(0x2001_0000, s.cpu.v8.other.msp); // MSP_NS balanced too
    try testing.expectEqual(0, st.ipsr);
}

test "TrustZone-M: a Non-secure load from Secure memory is a SecureFault (AUVIOL)" {
    const s = try initM33(@embedFile("testdata/tz_poke.bin"));
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x170, .imm = 2 } }, try s.run(10_000));
    const st = s.cpu.state;
    try testing.expectEqual(Fault.AUVIOL | Fault.SFARVALID, st.r[1]); // SFSR
    try testing.expectEqual(0x2000_0100, st.r[2]); // SFAR
    try testing.expectEqual(1, st.secure); // SecureFault runs Secure
    try testing.expectEqual(7, st.ipsr);
    // Taken from Non-secure state into a Secure handler: EXC_RETURN has
    // S=0, DCRS=1, ES=1 (thread mode, MSP, no FP frame).
    try testing.expectEqual(0xffff_ffb9, st.r[14]);
}

test "TrustZone-M: Secure code branching into Non-secure memory is INVTRAN" {
    // mov r0, #0x1101 ; bx r0 -- a plain BX to Non-secure code from Secure.
    var image: [0x1200]u8 = @splat(0);
    const src = @embedFile("testdata/tz.bin");
    @memcpy(image[0..src.len], src);
    // Patch the first instructions after the SAU setup's DSB/ISB (the
    // `ldr r4` at the reset path) with: movw r0, #0x1101 ; bx r0.
    const at = std.mem.indexOf(u8, &image, &.{ 0xbf, 0xf3, 0x6f, 0x8f }).? + 4; // isb
    @memcpy(image[at..][0..6], &[_]u8{ 0x41, 0xf2, 0x01, 0x10, 0x00, 0x47 });
    const s = try initM33(image[0..src.len]);
    defer s.deinit();
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x170, .imm = 2 } }, try s.run(10_000));
    try testing.expectEqual(Fault.INVTRAN, s.cpu.state.r[1]);
}

test "TrustZone-M: the Non-secure SCS alias and the banked registers" {
    const s = try initM33(@embedFile("testdata/tz.bin"));
    defer s.deinit();
    _ = try s.run(10_000);
    const c = s.cpu;
    // VTOR_NS was written through 0xe002ed08; the Secure VTOR is untouched.
    try testing.expectEqual(0x1000, c.nvic.vtor_ns);
    try testing.expectEqual(0, c.nvic.vtor);
    // A Secure read of the alias sees the Non-secure bank.
    try testing.expectEqual(0x1000, try s.space.load(0xe002_ed08, 4, .little));
    try testing.expectEqual(0, try s.space.load(0xe000_ed08, 4, .little));
    // The SAU is Secure-only: its registers read as zero through the alias.
    try testing.expectEqual(1, try s.space.load(0xe000_edd0, 4, .little));
    try testing.expectEqual(0, try s.space.load(0xe002_edd0, 4, .little));
}

test "ARMv8-M stack limits: PUSH below MSPLIM faults with STKOF before storing" {
    // ldr r0, =0x20007ff8 ; msr msplim, r0 ; push {r4-r7} ; bkpt #0
    // (SP 0x20008000 - 16 is below the limit.)
    const code = [_]u16{ 0x4802, 0xf380, 0x880a, 0xb4f0, 0xbe00, 0x0000, 0x7ff8, 0x2000 };
    var image: [0x1200 / 2]u16 = @splat(0);
    image[0] = 0x8000;
    image[1] = 0x2000;
    image[2] = 0x0101;
    @memcpy(image[0x80..][0..code.len], &code);
    const s = try Sys.initCfg(&image, .{ .model = cpu_mod.Model.named("cortex-m33").?, .stop_on_fault = true });
    defer s.deinit();
    const stop = try s.run(100);
    try testing.expectEqual(0x106, stop.mem_fault.pc); // stopped at the PUSH (stop_on_fault)
    try testing.expectEqual(0x2000_8000, s.cpu.state.r[13]); // SP unchanged
    try testing.expect(s.cpu.nvic.cfsr & Fault.STKOF != 0);
    try testing.expectEqual(0, try s.space.load(0x2000_7ff0, 4, .little)); // nothing stored
}

test "TrustZone-M: a Non-secure frame stacked into Secure memory derives a SecureFault" {
    // After tz.bin's round trip the SAU is set up and SecureFault enabled.
    // Put the core in Non-secure thread mode with MSP_NS pointing into
    // Secure SRAM, and take a Non-secure SVC: stacking fails (AUVIOL) and
    // the more urgent SecureFault is taken instead, the SVC left pending.
    const s = try initM33(@embedFile("testdata/tz.bin"));
    defer s.deinit();
    _ = try s.run(10_000);
    const c = s.cpu;
    const secure_msp = c.state.r[13];
    c.state.secure = 0;
    c.v8.other = .{ .msp = secure_msp };
    c.state.r[13] = 0x2000_0100; // "MSP_NS", in Secure memory
    c.state.r[15] = 0x1110;
    c.nvic.prio_ns[11] = 0x80; // NS SVCall less urgent than SecureFault
    const svc_ns = @import("nvic.zig").NS_BASE + 11;
    try testing.expect(c.exceptionEntry(svc_ns) == null);
    try testing.expectEqual(Fault.AUVIOL | Fault.SFARVALID, c.nvic.sfsr & (Fault.AUVIOL | Fault.SFARVALID));
    try testing.expectEqual(7, c.state.ipsr);
    try testing.expectEqual(1, c.state.secure);
    try testing.expect(c.nvic.pending.isSet(svc_ns));
}

test "ARMv8.1-M: a Secure-to-Secure interrupt keeps r4-r11" {
    // Regression: every v8.1-M exception entry zeroed r4-r11, which are
    // only stacked (and so only cleared) for a Secure-to-Non-secure entry.
    // SysTick every 38 cycles over a countdown loop, r4/r5/r11 set before.
    const code = [_]u16{
        0x8000, 0x2000, 0x0041, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
        0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
        0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
        0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0067, 0x0000,
        0x2444, 0x2555, 0xf04f, 0x0bbb, 0x2700, 0x4b08, 0x2125, 0x6059,
        0x2100, 0x6099, 0x2107, 0x6019, 0xf240, 0x00c8, 0x3801, 0xd1fd,
        0x2100, 0x6019, 0xbe00, 0x3701, 0x4770, 0x0000, 0xe010, 0xe000,
    };
    for ([_][]const u8{ "cortex-m55", "cortex-m33" }) |name| {
        const s = try Sys.initCfg(&code, .{ .model = cpu_mod.Model.named(name).? });
        defer s.deinit();
        try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x64, .imm = 0 } }, try s.run(10_000));
        const r = s.cpu.state.r;
        try testing.expect(r[7] > 5); // SysTick fired several times
        try testing.expectEqual(0x44, r[4]);
        try testing.expectEqual(0x55, r[5]);
        try testing.expectEqual(0xbb, r[11]);
    }
}

test "self-modifying code in SRAM whose base is not 4 KiB aligned is noticed (proofreader round 13)" {
    // Writes `movs r0,#1; bx lr` to 0x20001900 and calls it, then patches it
    // to `movs r0,#2` (and 0x20001000, on the other region page of the
    // same 4 KiB) and calls it again: the second call must return 2. With
    // SRAM at 0x20000800, TLB page 0x20001000 is two region pages; mapping
    // it let the patch skip the code-page check.
    const code = [_]u16{ 0x8000, 0x2000, 0x0041, 0x0000 } ++ [_]u16{0} ** 28 ++ [_]u16{
        0x4d0a, 0x490b, 0x6029, 0xf045, 0x0601, 0x47b0, 0x4680, 0x4c09, 0x4a09, 0xf000, 0xf807, 0x47b0,
        0x4681, 0xf1b9, 0x0f02, 0xd000, 0xbe02, 0xbe01, 0x6022, 0x602a, 0x4770, 0x0000, 0x1900, 0x2000,
        0x2001, 0x4770, 0x1000, 0x2000, 0x2002, 0x4770,
    };
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRom("flash", 0, 0x10000);
    try space.addRam("sram", 0x2000_0800, 0x8000);
    try space.writeBytes(0, std.mem.sliceAsBytes(&code));
    const cpu = try Cpu.create(testing.allocator, &space, .{});
    defer cpu.destroy(testing.allocator);
    try testing.expect(cpu.reset() == null);
    var e = Engine(Cpu).init(testing.allocator, cpu, &space);
    defer e.deinit();
    e.hot = 1;
    const stop = try e.run(10_000);
    try testing.expectEqual(Stop{ .bkpt = .{ .pc = 0x62, .imm = 1 } }, stop);
}

test "a restored NVIC is made self-consistent, whatever bytes it came from (proofreader round 14)" {
    // A snapshot file is not to be trusted: `restoreCore` takes the NVIC
    // from its bytes, and the bit sets' padding bits -- which `initEmpty`
    // guarantees clear and the id lookups rely on -- could be set.
    const code = [_]u16{ 0x8000, 0x2000, 0x0021, 0x0000 } ++ [_]u16{0} ** 28 ++ [_]u16{ 0xbf00, 0xe7fe };
    const s = try Sys.init(&code);
    defer s.deinit();
    var core = s.cpu.saveCore();
    // Set every bit of each set's last word, and absurd counts.
    const Set = @TypeOf(core.nvic.pending);
    for ([_]*Set{ &core.nvic.enabled, &core.nvic.pending, &core.nvic.active, &core.nvic.level, &core.nvic.itns }) |set| {
        for (&set.masks) |*m| m.* = std.math.maxInt(@TypeOf(m.*));
    }
    core.nvic.num_irq = 0xffff_ffff;
    core.nvic.sau_regions = 200;
    s.cpu.restoreCore(core);
    // Nothing outside the architecture's range survives, and asking for
    // the next exception neither panics nor names one.
    const n = @import("nvic.zig").NUM_IDS;
    var it = s.cpu.nvic.pending.iterator(.{});
    while (it.next()) |i| try testing.expect(i < n);
    try testing.expect(s.cpu.nvic.num_irq <= 256 - 16);
    try testing.expect(s.cpu.nvic.sau_regions <= 8);
    _ = s.cpu.nvic.bestPending();
    // And a run from here does not crash.
    _ = try s.engine.run(50);
}
