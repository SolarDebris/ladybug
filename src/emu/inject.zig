//! Declarative data injection: at a given guest pc, write values -- from the
//! fuzz input stream or fixed -- into registers and memory.
//!
//! This is what makes ladybug a fuzzing harness without a peripheral model.
//! The classic use is "at the return of `recv()`, fill the packet buffer with
//! the fuzz input and set r0 to its length": the firmware then processes
//! attacker-controlled bytes exactly as if they had arrived over the wire,
//! and the fuzzer explores from there. It complements MMIO fuzzing (the
//! `fuzz` unmapped policy) for firmware whose input does not arrive through a
//! peripheral ladybug sees.
//!
//! Injections are described in the machine file (or a file of their own):
//!
//!     "injections": [
//!       { "pc": "0x08001234",
//!         "set": [ { "reg": 0, "value": "input32" },
//!                  { "reg": 1, "value": "0x40" } ],
//!         "write": [ { "addr": "0x20001000", "len": 64, "from": "input" } ] }
//!     ]
//!
//! `value` is a number (fixed) or `input8`/`input16`/`input32` (the next
//! bytes of the input stream). A `write`'s `from` is `input` (that many bytes
//! from the stream) or a fill byte like `"0xff"`.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const InputStream = space_mod.InputStream;

/// Where a value comes from.
pub const Source = union(enum) {
    fixed: u64,
    /// This many bytes from the input stream, little-endian.
    input: u8,
};

pub const SetReg = struct { reg: u8, source: Source };
pub const WriteMem = struct {
    addr: u64,
    len: u64,
    /// null means fill with `fill`; otherwise take `len` bytes from the input.
    from_input: bool,
    fill: u8 = 0,
};

pub const Injection = struct {
    pc: u64,
    sets: []const SetReg,
    writes: []const WriteMem,
};

/// Somewhere to put register values -- the architecture's CPU. `set` takes a
/// register index (r0..r15 for ARM) and a value.
pub const RegSink = struct {
    ctx: *anyopaque,
    set: *const fn (ctx: *anyopaque, reg: u8, value: u64) void,
};

pub const Injector = struct {
    injections: []const Injection,
    space: *AddressSpace,
    input: *InputStream,
    regs: RegSink,

    pub fn apply(self: *Injector, pc: u64) void {
        for (self.injections) |inj| {
            if (inj.pc != pc) continue;
            for (inj.sets) |s| {
                self.regs.set(self.regs.ctx, s.reg, self.value(s.source));
            }
            for (inj.writes) |w| {
                self.applyWrite(w);
            }
        }
    }

    fn value(self: *Injector, src: Source) u64 {
        return switch (src) {
            .fixed => |v| v,
            .input => |n| self.input.take(n) catch 0,
        };
    }

    fn applyWrite(self: *Injector, w: WriteMem) void {
        var i: u64 = 0;
        while (i < w.len) : (i += 1) {
            const byte: u8 = if (w.from_input)
                @truncate(self.input.take(1) catch 0)
            else
                w.fill;
            self.space.writeBytes(w.addr + i, &.{byte}) catch return;
        }
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "an injection sets registers and writes memory from the input" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);
    var input = InputStream{};
    input.reset(&.{ 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb });

    const Regs = struct {
        var vals: [16]u64 = @splat(0);
        fn set(ctx: *anyopaque, reg: u8, value: u64) void {
            _ = ctx;
            vals[reg] = value;
        }
    };
    Regs.vals = @splat(0);
    var dummy: u8 = 0;

    const injections = [_]Injection{.{
        .pc = 0x800,
        .sets = &.{
            .{ .reg = 0, .source = .{ .input = 4 } }, // 0x44332211
            .{ .reg = 1, .source = .{ .fixed = 0x40 } },
        },
        .writes = &.{
            .{ .addr = 0x2000_0000, .len = 2, .from_input = true }, // aa bb
            .{ .addr = 0x2000_0010, .len = 3, .from_input = false, .fill = 0xcc },
        },
    }};

    var inj = Injector{
        .injections = &injections,
        .space = &s,
        .input = &input,
        .regs = .{ .ctx = &dummy, .set = Regs.set },
    };

    // A block at a different pc does nothing.
    inj.apply(0x100);
    try testing.expectEqual(0, Regs.vals[0]);

    inj.apply(0x800);
    try testing.expectEqual(0x4433_2211, Regs.vals[0]);
    try testing.expectEqual(0x40, Regs.vals[1]);
    try testing.expectEqual(0xaa, try s.load(0x2000_0000, 1, .little));
    try testing.expectEqual(0xbb, try s.load(0x2000_0001, 1, .little));
    try testing.expectEqual(0xcccccc, try s.load(0x2000_0010, 3, .little));
}
