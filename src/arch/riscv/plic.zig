//! The PLIC of QEMU's virt (hw/intc/sifive_plic.c as virt configures it):
//! 96 sources (1-95; the device tree's riscv,ndev is 95), 3 priority bits,
//! and two contexts per hart, 2h hart h's M-mode (MEIP) and 2h + 1 its
//! S-mode (SEIP). With several harts (PLAN.md M19) hart 0's `Plic` holds
//! the sources and each hart's own `Plic` its two contexts (`readHarts`,
//! `writeHarts`).
//!
//! As QEMU 11's does it (tests/firmware/riscv t_plic, t_plic2): a source's
//! pending bit is set by each raise of its line (sifive_plic_irq_request:
//! every qemu_set_irq with level 1, so the machine forwards a raise of a
//! line already high, `System.repeat_raises`) and stays set when the line
//! drops; a claim takes the highest-priority source that is pending,
//! enabled, not claimed and above the context's threshold (the lowest
//! number on a tie), clears its pending bit -- a line still high leaves it
//! clear until the device raises it again (PLAN.md M29 EX-2) -- and marks
//! it claimed; a completion of a source below 96 unclaims it. A context's
//! output is high while some source would be claimed.

const std = @import("std");

pub const SOURCES = 96;
const WORDS = (SOURCES + 31) / 32;
const PRIO_MASK: u32 = 7;
pub const SIZE: u64 = 0x60_0000;

pub const Plic = extern struct {
    priority: [SOURCES]u32 = @splat(0),
    pending: [WORDS]u32 = @splat(0),
    claimed: [WORDS]u32 = @splat(0),
    enable: [2][WORDS]u32 = @splat(@splat(0)),
    threshold: [2]u32 = @splat(0),
    /// The lines as the devices drive them (kept, not consulted: QEMU's
    /// PLIC has no level of its own).
    level: [WORDS]u32 = @splat(0),

    /// The source a claim by `ctx` would take, or 0.
    fn best(self: *const Plic, ctx: usize) u32 {
        return self.bestFor(self, ctx);
    }

    /// The source a claim by context `local` of `own` (a hart's contexts)
    /// would take from these sources, or 0.
    fn bestFor(self: *const Plic, own: *const Plic, local: usize) u32 {
        var max_irq: u32 = 0;
        var max_prio = own.threshold[local];
        for (0..WORDS) |i| {
            const ready = self.pending[i] & ~self.claimed[i] & own.enable[local][i];
            if (ready == 0) continue;
            for (0..32) |j| {
                if (ready & (@as(u32, 1) << @intCast(j)) == 0) continue;
                const irq: u32 = @intCast(i * 32 + j);
                if (self.priority[irq] > max_prio) {
                    max_irq = irq;
                    max_prio = self.priority[irq];
                }
            }
        }
        return max_irq;
    }

    /// Context `ctx`'s output line.
    pub fn output(self: *const Plic, ctx: usize) bool {
        return self.best(ctx) != 0;
    }

    /// Context `local` of the hart whose contexts `own` holds.
    pub fn outputFor(self: *const Plic, own: *const Plic, local: usize) bool {
        return self.bestFor(own, local) != 0;
    }

    /// A device drives source `irq`.
    pub fn setLine(self: *Plic, irq: u32, level: bool) void {
        if (irq == 0 or irq >= SOURCES) return;
        const b = @as(u32, 1) << @intCast(irq % 32);
        if (level) {
            self.level[irq / 32] |= b;
            self.pending[irq / 32] |= b;
        } else self.level[irq / 32] &= ~b;
    }

    fn setClaimed(self: *Plic, irq: u32, on: bool) void {
        const b = @as(u32, 1) << @intCast(irq % 32);
        if (on) self.claimed[irq / 32] |= b else self.claimed[irq / 32] &= ~b;
    }

    /// A 32-bit read at `off` (a claim changes state).
    pub fn read(self: *Plic, off: u64) u32 {
        return self.readHarts(&.{self}, off);
    }

    /// A 32-bit read at `off`, these the sources and `harts[h]` hart h's
    /// contexts (as its own contexts 0 and 1).
    pub fn readHarts(self: *Plic, harts: []const *Plic, off: u64) u32 {
        if (off < SOURCES * 4) return self.priority[off / 4];
        if (off >= 0x1000 and off < 0x1000 + WORDS * 4) return self.pending[(off - 0x1000) / 4];
        if (off >= 0x2000 and off < 0x2000 + 2 * harts.len * 0x80) {
            const ctx = (off - 0x2000) / 0x80;
            const w = (off - 0x2000) % 0x80 / 4;
            return if (w < WORDS) harts[ctx / 2].enable[ctx % 2][w] else 0;
        }
        if (off >= 0x20_0000 and off < 0x20_0000 + 2 * harts.len * 0x1000) {
            const ctx = (off - 0x20_0000) / 0x1000;
            const own = harts[ctx / 2];
            switch ((off - 0x20_0000) % 0x1000) {
                0 => return own.threshold[ctx % 2],
                4 => {
                    const irq = self.bestFor(own, ctx % 2);
                    if (irq != 0) {
                        const b = @as(u32, 1) << @intCast(irq % 32);
                        self.pending[irq / 32] &= ~b;
                        self.setClaimed(irq, true);
                    }
                    return irq;
                },
                else => return 0,
            }
        }
        return 0;
    }

    /// A 32-bit write at `off`.
    pub fn write(self: *Plic, off: u64, v: u32) void {
        self.writeHarts(&.{self}, off, v);
    }

    /// A 32-bit write at `off`, the harts' contexts as `readHarts` has them.
    pub fn writeHarts(self: *Plic, harts: []const *Plic, off: u64, v: u32) void {
        if (off < SOURCES * 4) {
            self.priority[off / 4] = v & PRIO_MASK;
        } else if (off >= 0x2000 and off < 0x2000 + 2 * harts.len * 0x80) {
            const ctx = (off - 0x2000) / 0x80;
            const w = (off - 0x2000) % 0x80 / 4;
            if (w < WORDS) harts[ctx / 2].enable[ctx % 2][w] = v;
        } else if (off >= 0x20_0000 and off < 0x20_0000 + 2 * harts.len * 0x1000) {
            const ctx = (off - 0x20_0000) / 0x1000;
            switch ((off - 0x20_0000) % 0x1000) {
                0 => harts[ctx / 2].threshold[ctx % 2] = v & PRIO_MASK,
                4 => if (v < SOURCES) self.setClaimed(v, false),
                else => {},
            }
        }
    }
};

test "claim takes the highest priority above the threshold, completion frees it" {
    var p: Plic = .{};
    p.write(10 * 4, 3);
    p.write(11 * 4, 5);
    p.write(0x2000 + 0x80, (1 << 10) | (1 << 11)); // context 1 (S)
    p.setLine(10, true);
    p.setLine(11, true);
    try std.testing.expect(p.output(1));
    try std.testing.expect(!p.output(0));
    try std.testing.expectEqual(@as(u32, 11), p.read(0x20_1004));
    try std.testing.expectEqual(@as(u32, 10), p.read(0x20_1004));
    try std.testing.expectEqual(@as(u32, 0), p.read(0x20_1004));
    try std.testing.expect(!p.output(1));
    // The lines are still high, but a claim un-pended them: completion
    // leaves 11 idle until its device raises the line again.
    try std.testing.expectEqual(@as(u32, 0), p.read(0x1000));
    p.write(0x20_1004, 11);
    try std.testing.expect(!p.output(1));
    p.setLine(11, true);
    try std.testing.expect(p.output(1));
    // A dropped line leaves pending set.
    p.setLine(11, false);
    try std.testing.expect(p.output(1));
    p.write(0x20_1000, 5);
    try std.testing.expect(!p.output(1)); // 5 is not above the threshold
}

test "two harts: each its own contexts over the one set of sources" {
    var src: Plic = .{};
    var h1: Plic = .{};
    const harts = [_]*Plic{ &src, &h1 };
    src.writeHarts(&harts, 10 * 4, 2);
    // Context 3: hart 1's S-mode.
    src.writeHarts(&harts, 0x2000 + 3 * 0x80, 1 << 10);
    src.setLine(10, true);
    try std.testing.expect(src.outputFor(&h1, 1));
    try std.testing.expect(!src.outputFor(&src, 1));
    try std.testing.expectEqual(@as(u32, 1 << 10), src.readHarts(&harts, 0x2000 + 3 * 0x80));
    try std.testing.expectEqual(@as(u32, 10), src.readHarts(&harts, 0x20_3004));
    try std.testing.expect(!src.outputFor(&h1, 1));
    // Past the last hart's contexts: nothing there.
    try std.testing.expectEqual(@as(u32, 0), src.readHarts(&harts, 0x2000 + 4 * 0x80));
}
