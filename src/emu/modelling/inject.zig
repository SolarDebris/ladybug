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

const space_mod = @import("../space.zig");
const AddressSpace = space_mod.AddressSpace;
const InputStream = space_mod.InputStream;

/// Where a value comes from.
pub const Source = union(enum) {
    fixed: u64,
    /// This many bytes from the input stream, little-endian.
    input: u8,
    /// How many bytes this injection's `write`s consumed from the input --
    /// the real length, for `r0 = len` at a `recv()` return.
    written,
    /// How many bytes are left in the input stream.
    input_remaining,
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
            // Writes first, so a `written` register set reflects them.
            var written: u64 = 0;
            for (inj.writes) |w| written += self.applyWrite(w);
            for (inj.sets) |s| {
                self.regs.set(self.regs.ctx, s.reg, self.value(s.source, written));
            }
        }
    }

    fn value(self: *Injector, src: Source, written: u64) u64 {
        return switch (src) {
            .fixed => |v| v,
            .input => |n| blk: {
                // Read up to n bytes without ending the run if short.
                var v: u64 = 0;
                for (0..n) |i| {
                    const b = self.input.nextByteSoftAs(.inject) orelse break;
                    v |= @as(u64, b) << @intCast(i * 8);
                }
                break :blk v;
            },
            .written => written,
            .input_remaining => self.input.remaining(),
        };
    }

    /// Write up to `len` bytes and return how many landed. From the input,
    /// it writes what remains without latching exhaustion -- a short input
    /// injects a short buffer, it does not end the run.
    fn applyWrite(self: *Injector, w: WriteMem) u64 {
        var i: u64 = 0;
        while (i < w.len) : (i += 1) {
            const byte: u8 = if (w.from_input)
                (self.input.nextByteSoftAs(.inject) orelse break)
            else
                w.fill;
            self.space.writeBytes(w.addr + i, &.{byte}) catch break;
        }
        // One hook event for the whole buffer, not one per byte: this is a
        // write ladybug made on the guest's behalf (`Access.host`).
        if (i > 0) self.space.notifyHostWrite(w.addr, i);
        return i;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "an injection sets registers and writes memory from the input" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);
    var input = InputStream{};
    input.reset(&.{ 0xaa, 0xbb, 0x11, 0x22, 0x33, 0x44 });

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

    // Writes run first: the 2-byte write consumes aa,bb; then r0 takes the
    // next four (11,22,33,44) and r1 is fixed.
    inj.apply(0x800);
    try testing.expectEqual(0x4433_2211, Regs.vals[0]);
    try testing.expectEqual(0x40, Regs.vals[1]);
    try testing.expectEqual(0xaa, try s.load(0x2000_0000, 1, .little));
    try testing.expectEqual(0xbb, try s.load(0x2000_0001, 1, .little));
    try testing.expectEqual(0xcccccc, try s.load(0x2000_0010, 3, .little));
}

test "a short input injects what it has and does not end the run" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);
    var input = InputStream{};
    input.reset(&.{ 1, 2, 3 }); // only 3 bytes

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
        .sets = &.{.{ .reg = 0, .source = .written }},
        .writes = &.{.{ .addr = 0x2000_0000, .len = 16, .from_input = true }},
    }};
    var inj = Injector{ .injections = &injections, .space = &s, .input = &input, .regs = .{ .ctx = &dummy, .set = Regs.set } };
    inj.apply(0x800);
    // Three bytes written; r0 is the real length, and the input never latched.
    try testing.expectEqual(3, Regs.vals[0]);
    try testing.expect(!input.exhausted);
    try testing.expectEqual(1, try s.load(0x2000_0000, 1, .little));
    try testing.expectEqual(0, try s.load(0x2000_0003, 1, .little));
}
