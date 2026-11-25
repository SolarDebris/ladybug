//! The ARM PrimeCell PL190 Vectored Interrupt Controller (the Versatile
//! and ARM926 boards' interrupt controller), as a core device: it collects
//! the peripherals' interrupt lines and drives the CPU's IRQ and FIQ inputs.
//! Modelled after QEMU's pl190.c: 32 sources, 16 vectored slots with a
//! priority stack, software interrupts, FIQ selection.

const std = @import("std");
const Allocator = std.mem.Allocator;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;

pub const SIZE: u32 = 0x1000;

/// Told when the outputs may have changed (so the core can look between
/// instructions).
pub const Notify = struct {
    ctx: ?*anyopaque,
    func: *const fn (ctx: ?*anyopaque) void,
};

pub const Vic = struct {
    /// Raw line levels from the peripherals, and the software interrupts.
    level: u32 = 0,
    soft: u32 = 0,
    enable: u32 = 0,
    fiq_select: u32 = 0,
    protect: u32 = 0,
    vect_addr: [17]u32 = @splat(0),
    vect_ctl: [16]u8 = @splat(0),
    /// Bit n set: priority n (16 is the default vector) is being serviced.
    in_service: u32 = 0,
    notify: Notify,

    pub fn create(gpa: Allocator, space: *AddressSpace, base: u32, notify: Notify) !*Vic {
        const self = try gpa.create(Vic);
        errdefer gpa.destroy(self);
        self.* = .{ .notify = notify };
        try space.addMmio("vic", base, SIZE, .{ .ctx = self, .read = read, .write = write });
        return self;
    }

    pub fn destroy(self: *Vic, gpa: Allocator) void {
        gpa.destroy(self);
    }

    pub fn reset(self: *Vic) void {
        const n = self.notify;
        const lv = self.level;
        self.* = .{ .notify = n, .level = lv };
    }

    fn raw(self: *const Vic) u32 {
        return self.level | self.soft;
    }

    fn irqStatus(self: *const Vic) u32 {
        return self.raw() & self.enable & ~self.fiq_select;
    }

    pub fn irqOut(self: *const Vic) bool {
        // Masked by what is in service at a higher priority.
        const pending = self.irqStatus();
        if (pending == 0) return false;
        const pri = self.priorityOf(pending);
        const served = @ctz(self.in_service | (1 << 17));
        return pri < served;
    }

    pub fn fiqOut(self: *const Vic) bool {
        return self.raw() & self.enable & self.fiq_select != 0;
    }

    /// The best (lowest) priority slot a pending set maps to: the first
    /// enabled vector slot whose source is pending, else 16 (default).
    fn priorityOf(self: *const Vic, pending: u32) u5 {
        for (0..16) |i| {
            const c = self.vect_ctl[i];
            if (c & 0x20 != 0 and pending & (@as(u32, 1) << @intCast(c & 0x1f)) != 0) return @intCast(i);
        }
        return 16;
    }

    pub fn setLine(self: *Vic, irq: u32, high: bool) void {
        if (irq >= 32) return;
        const bitv = @as(u32, 1) << @intCast(irq);
        if (high) self.level |= bitv else self.level &= ~bitv;
        self.notify.func(self.notify.ctx);
    }

    fn read(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self: *Vic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset & ~@as(u64, 3));
        return switch (off) {
            0x000 => self.irqStatus(),
            0x004 => self.raw() & self.enable & self.fiq_select,
            0x008 => self.raw(),
            0x00c => self.fiq_select,
            0x010 => self.enable,
            0x018 => self.soft,
            0x020 => self.protect,
            0x030 => blk: {
                // Reading VECTADDR acknowledges the best pending interrupt.
                const pending = self.irqStatus();
                if (pending == 0) break :blk self.vect_addr[16];
                const pri = self.priorityOf(pending);
                if (pri >= @ctz(self.in_service | (1 << 17))) break :blk self.vect_addr[16];
                self.in_service |= @as(u32, 1) << pri;
                break :blk self.vect_addr[pri];
            },
            0x034 => self.vect_addr[16],
            0x100...0x13c => self.vect_addr[(off - 0x100) / 4],
            0x200...0x23c => self.vect_ctl[(off - 0x200) / 4],
            0xfe0 => 0x90,
            0xfe4 => 0x11,
            0xfe8 => 0x04,
            0xfec => 0x00,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            else => 0,
        };
    }

    fn write(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Vic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset & ~@as(u64, 3));
        const v: u32 = @truncate(value);
        switch (off) {
            0x00c => self.fiq_select = v,
            0x010 => self.enable |= v,
            0x014 => self.enable &= ~v,
            0x018 => self.soft |= v,
            0x01c => self.soft &= ~v,
            0x020 => self.protect = v & 1,
            0x030 => {
                // End of interrupt: the highest-priority one in service.
                if (self.in_service != 0) self.in_service &= self.in_service - 1;
            },
            0x034 => self.vect_addr[16] = v,
            0x100...0x13c => self.vect_addr[(off - 0x100) / 4] = v,
            0x200...0x23c => self.vect_ctl[(off - 0x200) / 4] = @truncate(v & 0x3f),
            else => {},
        }
        self.notify.func(self.notify.ctx);
    }
};
