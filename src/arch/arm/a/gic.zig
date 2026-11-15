//! The Arm Generic Interrupt Controller, version 2 (GICv2), as a core
//! device of a uniprocessor ARMv7-A machine: a distributor and one CPU
//! interface. It collects the peripherals' lines (SPIs, INTIDs 32 and up),
//! the core's own private lines (PPIs 16-31: the generic timer), and the
//! software-generated interrupts (SGIs 0-15), and drives the CPU's IRQ and
//! FIQ inputs.
//!
//! Modelled on QEMU's arm_gic.c as `-M virt -cpu cortex-a15` configures it:
//! 288 interrupts, eight priority bits, no Security Extensions (so GICD_CTLR
//! and GICC_CTLR have the two group enables, and group 0 can be signalled
//! as FIQ), one CPU, so the target registers are RAZ/WI and SGIs are always
//! enabled. A level-sensitive interrupt is pending while its line is high
//! or its pending latch is set; an edge-triggered one only by the latch,
//! which a rising edge sets.
//!
//! What runs is the architecture's priority scheme: an interrupt is
//! signalled when it is enabled, pending, not active, its group is enabled
//! in both halves, its priority is below the priority mask, and its group
//! priority (by the binary point) is higher than the running priority.
//! Acknowledging it (GICC_IAR) makes it active and its priority the running
//! one; GICC_EOIR drops the priority and -- unless GICC_CTLR.EOImode is set,
//! when GICC_DIR does that -- deactivates it.
//!
//! The same model is a GICv3 (`createV3`) as QEMU's `virt,gic-version=3`
//! has it for one AArch64 core with no EL3: a single Security state
//! (GICD_CTLR.DS reads as one, group 0 is signalled as FIQ and group 1 as
//! IRQ), affinity routing always on (ARE reads as one; QEMU has no legacy
//! mode), no LPIs, five bits of priority in the CPU interface (the
//! Cortex-A53/A57's). The distributor keeps the SPIs; the SGIs and PPIs are
//! the redistributor's (its SGI frame, at +0x10000 from its RD frame); the
//! CPU interface is the ICC_* system registers (`icc*`), which the core
//! calls, with IGRPEN0/1 the group enables GICC_CTLR held.

const std = @import("std");
const Allocator = std.mem.Allocator;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;

/// INTIDs: 16 SGIs, 16 PPIs and 256 SPIs, as QEMU's virt board has.
pub const N: u32 = 288;
const W: usize = N / 32;
pub const SPURIOUS: u32 = 1023;
pub const DIST_SIZE: u32 = 0x1000;
pub const CPU_SIZE: u32 = 0x2000;
pub const V3_DIST_SIZE: u32 = 0x10000;
/// One core's redistributor: the RD frame and the SGI frame.
pub const V3_REDIST_SIZE: u32 = 0x20000;
/// The CPU interface's priority bits (GICv3; QEMU's Cortex-A53/A57).
const V3_PRIBITS = 5;
const V3_PRIO_MASK: u32 = (0xff << (8 - V3_PRIBITS)) & 0xff;
const V3_MIN_BPR0: u32 = 7 - V3_PRIBITS;

/// The generic timer's PPIs.
pub const PPI_HYP_TIMER: u32 = 26;
pub const PPI_VIRT_TIMER: u32 = 27;
pub const PPI_SEC_PHYS_TIMER: u32 = 29;
pub const PPI_PHYS_TIMER: u32 = 30;

/// Told when the outputs may have changed (so the core can look between
/// instructions).
pub const Notify = struct {
    ctx: ?*anyopaque,
    func: *const fn (ctx: ?*anyopaque) void,
};

pub const Version = enum(u8) { v2, v3 };

pub const Gic = struct {
    version: Version = .v2,
    /// Bitmaps by INTID.
    enabled: [W]u32 = @splat(0),
    latch: [W]u32 = @splat(0),
    active: [W]u32 = @splat(0),
    /// The input lines' levels.
    level: [W]u32 = @splat(0),
    /// Edge-triggered (GICD_ICFGR's high bit of each field).
    edge: [W]u32 = @splat(0),
    group: [W]u32 = @splat(0),
    prio: [N]u8 = @splat(0),
    dist_ctlr: u32 = 0,
    cpu_ctlr: u32 = 0,
    pmr: u32 = 0,
    bpr: u32 = 0,
    abpr: u32 = 1,
    /// The interrupts acknowledged and not yet priority-dropped, oldest
    /// first; each preempted the one before it, so the last is the
    /// running priority. Bounded by the number of group priorities.
    stack: [128]u16 = @splat(0),
    depth: u8 = 0,
    /// GICv3: GICR_WAKER (ProcessorSleep and ChildrenAsleep, set at
    /// reset), ICC_CTLR_EL1's writable CBPR and EOImode, and GICD_IROUTER
    /// per SPI (kept, never acted on: one core).
    waker: u32 = 0,
    icc_ctlr: u32 = 0,
    irouter: [N]u64 = @splat(0),
    notify: Notify,

    pub fn create(gpa: Allocator, space: *AddressSpace, dist_base: u32, cpu_base: u32, notify: Notify) !*Gic {
        const self = try gpa.create(Gic);
        errdefer gpa.destroy(self);
        self.* = .{ .notify = notify };
        self.reset();
        try space.addMmio("gic_dist", dist_base, DIST_SIZE, .{ .ctx = self, .read = distRead, .write = distWrite });
        try space.addMmio("gic_cpu", cpu_base, CPU_SIZE, .{ .ctx = self, .read = cpuRead, .write = cpuWrite });
        return self;
    }

    /// A GICv3: the distributor at `dist_base` and this core's
    /// redistributor at `redist_base`.
    pub fn createV3(gpa: Allocator, space: *AddressSpace, dist_base: u32, redist_base: u32, notify: Notify) !*Gic {
        const self = try gpa.create(Gic);
        errdefer gpa.destroy(self);
        self.* = .{ .version = .v3, .notify = notify };
        self.reset();
        try space.addMmio("gic_dist", dist_base, V3_DIST_SIZE, .{ .ctx = self, .read = distRead, .write = distWrite });
        try space.addMmio("gic_redist", redist_base, V3_REDIST_SIZE, .{ .ctx = self, .read = redistRead, .write = redistWrite });
        return self;
    }

    pub fn destroy(self: *Gic, gpa: Allocator) void {
        gpa.destroy(self);
    }

    /// Everything to its reset value but the input lines, which belong to
    /// the devices driving them.
    pub fn reset(self: *Gic) void {
        const n = self.notify;
        const lv = self.level;
        const ver = self.version;
        self.* = .{ .version = ver, .notify = n, .level = lv };
        // SGIs are edge-triggered, and on a GICv2 always enabled.
        self.edge[0] = 0xffff;
        if (ver == .v2) {
            self.enabled[0] = 0xffff;
        } else {
            self.waker = 0b110;
            self.bpr = V3_MIN_BPR0;
            self.abpr = V3_MIN_BPR0 + 1;
        }
    }

    fn get(map: *const [W]u32, id: u32) bool {
        return map[id / 32] >> @intCast(id % 32) & 1 != 0;
    }

    fn put(map: *[W]u32, id: u32, on: bool) void {
        const b = @as(u32, 1) << @intCast(id % 32);
        if (on) map[id / 32] |= b else map[id / 32] &= ~b;
    }

    /// Pending: the latch, or a level-sensitive interrupt's line.
    fn pendingWord(self: *const Gic, w: usize) u32 {
        return self.latch[w] | (self.level[w] & ~self.edge[w]);
    }

    fn groupEnabled(self: *const Gic, id: u32) bool {
        const g1 = get(&self.group, id);
        const d = self.dist_ctlr & (if (g1) @as(u32, 2) else 1) != 0;
        const c = self.cpu_ctlr & (if (g1) @as(u32, 2) else 1) != 0;
        return d and c;
    }

    /// The group priority of `p`: the bits above the binary point. A GICv3
    /// takes group 1's from ICC_BPR1_EL1 (the GICv2 ABPR's convention),
    /// unless CBPR shares BPR0's.
    fn groupPrio(self: *const Gic, p: u32, g1: bool) u32 {
        const shift: u5 = if (self.version == .v3 and g1 and self.icc_ctlr & 1 == 0)
            @intCast(@min(self.abpr, 7))
        else
            @intCast(@min(self.bpr, 7) + 1);
        return p & (@as(u32, 0xff) << shift) & 0xff;
    }

    /// The running priority: the priority of the last interrupt
    /// acknowledged and not yet dropped, or 0x100 when idle.
    pub fn running(self: *const Gic) u32 {
        if (self.depth == 0) return 0x100;
        return self.prio[self.stack[self.depth - 1]];
    }

    /// The highest-priority interrupt that could be signalled, before the
    /// running-priority test (what GICC_HPPIR names), or SPURIOUS.
    fn best(self: *const Gic) u32 {
        var id_best: u32 = SPURIOUS;
        var p_best: u32 = 0x100;
        for (0..W) |w| {
            var cand = self.pendingWord(w) & self.enabled[w] & ~self.active[w];
            while (cand != 0) {
                const bitn: u5 = @intCast(@ctz(cand));
                cand &= cand - 1;
                const id: u32 = @as(u32, @intCast(w)) * 32 + bitn;
                if (!self.groupEnabled(id)) continue;
                const p = self.prio[id];
                if (p >= self.pmr) continue;
                if (p < p_best) {
                    p_best = p;
                    id_best = id;
                }
            }
        }
        return id_best;
    }

    /// The interrupt GICC_IAR would return now, or SPURIOUS.
    fn signalled(self: *const Gic) u32 {
        const id = self.best();
        if (id == SPURIOUS) return id;
        const run = self.running();
        const g1 = get(&self.group, id);
        if (run != 0x100 and self.groupPrio(self.prio[id], g1) >= self.groupPrio(run, g1)) return SPURIOUS;
        return id;
    }

    /// Group 0 goes to FIQ: always on a GICv3 with one Security state, on
    /// a GICv2 when GICC_CTLR.FIQEn says so.
    fn fiqGroup0(self: *const Gic, id: u32) bool {
        if (get(&self.group, id)) return false;
        return self.version == .v3 or self.cpu_ctlr & 8 != 0;
    }

    fn eoiMode(self: *const Gic) bool {
        return if (self.version == .v3) self.icc_ctlr & 2 != 0 else self.cpu_ctlr & (1 << 9) != 0;
    }

    pub fn irqOut(self: *const Gic) bool {
        const id = self.signalled();
        return id != SPURIOUS and !self.fiqGroup0(id);
    }

    pub fn fiqOut(self: *const Gic) bool {
        const id = self.signalled();
        return id != SPURIOUS and self.fiqGroup0(id);
    }

    /// A peripheral's line: `irq` is its SPI number (INTID 32 + irq), as a
    /// device tree's `<0 irq flags>` names it.
    pub fn setLine(self: *Gic, irq: u32, high: bool) void {
        if (irq >= N - 32) return;
        self.setInput(irq + 32, high);
    }

    /// A PPI or SPI input by INTID. A rising edge sets an edge-triggered
    /// interrupt's latch.
    pub fn setInput(self: *Gic, id: u32, high: bool) void {
        if (id < 16 or id >= N) return;
        const was = get(&self.level, id);
        if (was == high) return;
        put(&self.level, id, high);
        if (high and get(&self.edge, id)) put(&self.latch, id, true);
        self.notify.func(self.notify.ctx);
    }

    /// The level an input was last set to (`setInput`).
    pub fn inputLevel(self: *const Gic, id: u32) bool {
        if (id >= N) return false;
        return get(&self.level, id);
    }

    /// GICC_IAR (and AIAR): acknowledge the signalled interrupt.
    fn acknowledge(self: *Gic) u32 {
        const id = self.signalled();
        if (id == SPURIOUS) return id;
        put(&self.active, id, true);
        put(&self.latch, id, false);
        if (self.depth < self.stack.len) {
            self.stack[self.depth] = @intCast(id);
            self.depth += 1;
        }
        // An SGI's IAR carries the requesting CPU (always 0 here).
        return id;
    }

    /// GICC_EOIR: drop the running priority of `id`, and deactivate it
    /// unless EOImode splits that off to GICC_DIR.
    fn endOfInterrupt(self: *Gic, id: u32) void {
        if (id >= N) return;
        // The architecture says the EOI should name the running interrupt;
        // QEMU drops the named one wherever it is, and so do we.
        var i: usize = self.depth;
        while (i > 0) {
            i -= 1;
            if (self.stack[i] == id) {
                std.mem.copyForwards(u16, self.stack[i .. self.depth - 1], self.stack[i + 1 .. self.depth]);
                self.depth -= 1;
                break;
            }
        }
        if (!self.eoiMode()) put(&self.active, id, false);
    }

    fn distRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset);
        if (self.version == .v3) return self.v3DistRead(off, size);
        if (off >= 0x400 and off < 0xc00) {
            // The byte-wide registers: priorities, then the targets
            // (RAZ on a uniprocessor GIC).
            var v: u64 = 0;
            for (0..size) |k| {
                const o = off + @as(u32, @intCast(k));
                const b: u64 = if (o < 0x800 and o - 0x400 < N) self.prio[o - 0x400] else 0;
                v |= b << @intCast(8 * k);
            }
            return v;
        }
        const a = off & ~@as(u32, 3);
        const word: u32 = self.distReadWord(a);
        return (word >> @intCast(8 * (off & 3))) & sizeMask(size);
    }

    fn sizeMask(size: u8) u32 {
        return if (size >= 4) 0xffff_ffff else (@as(u32, 1) << @intCast(8 * @as(u32, size))) - 1;
    }

    fn distReadWord(self: *Gic, a: u32) u32 {
        const idx = (a & 0x7f) / 4;
        return switch (a) {
            0x000 => self.dist_ctlr,
            0x004 => (N / 32) - 1, // ITLinesNumber; one CPU; no Security Extensions
            0x008 => 0x0200_043b, // GICD_IIDR, as QEMU's
            0x080...0x0fc => if (idx < W) self.group[idx] else 0,
            0x100...0x17c, 0x180...0x1fc => if (idx < W) self.enabled[idx] else 0,
            0x200...0x27c, 0x280...0x2fc => if (idx < W) self.pendingWord(idx) else 0,
            0x300...0x37c, 0x380...0x3fc => if (idx < W) self.active[idx] else 0,
            0xc00...0xcfc => blk: {
                // Two bits per interrupt, the high one edge (1) or level.
                const first = ((a - 0xc00) / 4) * 16;
                var v: u32 = 0;
                for (0..16) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (id < N and get(&self.edge, id)) v |= @as(u32, 2) << @intCast(2 * k);
                }
                break :blk v;
            },
            0xf10...0xf1c, 0xf20...0xf2c => blk: {
                // CPENDSGIR/SPENDSGIR: a byte per SGI, bit 0 for CPU 0.
                const first = (a & 0xf) / 4 * 4;
                var v: u32 = 0;
                for (0..4) |k| {
                    if (get(&self.latch, first + @as(u32, @intCast(k)))) v |= @as(u32, 1) << @intCast(8 * k);
                }
                break :blk v;
            },
            // The peripheral and component IDs QEMU gives a GICv2.
            0xfd0 => 0x04,
            0xfe0 => 0x90,
            0xfe4 => 0xb4,
            0xfe8 => 0x2b,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            else => 0,
        };
    }

    fn distWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset);
        defer self.notify.func(self.notify.ctx);
        if (self.version == .v3) return self.v3DistWrite(off, size, value);
        if (off >= 0x400 and off < 0xc00) {
            for (0..size) |k| {
                const o = off + @as(u32, @intCast(k));
                if (o < 0x800 and o - 0x400 < N) self.prio[o - 0x400] = @truncate(value >> @intCast(8 * k));
            }
            return;
        }
        // Everything else is word-wide; a narrower write lands in place.
        const a = off & ~@as(u32, 3);
        const sh: u5 = @intCast(8 * (off & 3));
        const v: u32 = @truncate(value << sh);
        const idx = (a & 0x7f) / 4;
        switch (a) {
            0x000 => self.dist_ctlr = v & 3,
            0x080...0x0fc => if (idx < W) {
                self.group[idx] = v;
            },
            0x100...0x17c => if (idx < W) {
                self.enabled[idx] |= v;
            },
            0x180...0x1fc => if (idx < W) {
                self.enabled[idx] &= ~v;
                if (idx == 0) self.enabled[0] |= 0xffff;
            },
            // SGIs are set pending only through GICD_SGIR and SPENDSGIR.
            0x200...0x27c => if (idx < W) {
                self.latch[idx] |= if (idx == 0) v & 0xffff_0000 else v;
            },
            0x280...0x2fc => if (idx < W) {
                self.latch[idx] &= if (idx == 0) ~(v & 0xffff_0000) else ~v;
            },
            0x300...0x37c => if (idx < W) {
                self.active[idx] |= v;
            },
            0x380...0x3fc => if (idx < W) {
                self.active[idx] &= ~v;
            },
            0xc00...0xcfc => {
                const first = ((a - 0xc00) / 4) * 16;
                if (first < 16) return; // the SGIs' configuration is fixed
                for (0..16) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (id < N) put(&self.edge, id, v >> @intCast(2 * k + 1) & 1 != 0);
                }
            },
            0xf00 => {
                // GICD_SGIR: TargetListFilter (25:24), CPUTargetList
                // (23:16), INTID (3:0). CPU 0 is the only one.
                const filter = (v >> 24) & 3;
                const to_me = switch (filter) {
                    0 => (v >> 16) & 1 != 0,
                    2 => true,
                    else => false,
                };
                if (to_me) put(&self.latch, v & 0xf, true);
            },
            0xf10...0xf1c, 0xf20...0xf2c => {
                const first = (a & 0xf) / 4 * 4;
                const set = a >= 0xf20;
                for (0..4) |k| {
                    if (v >> @intCast(8 * k) & 1 != 0) put(&self.latch, first + @as(u32, @intCast(k)), set);
                }
            },
            else => {},
        }
    }

    // -- GICv3 ---------------------------------------------------------------

    /// The registers a GICv3's distributor and its redistributor's SGI
    /// frame lay out alike -- groups, enables, pending, active, priorities,
    /// configuration -- for the INTIDs each holds: the SGI frame 0-31, the
    /// distributor the rest (its first word of each RAZ/WI).
    fn ownsWord(sgi_frame: bool, idx: usize) bool {
        return if (sgi_frame) idx == 0 else idx != 0 and idx < W;
    }

    fn ownsId(sgi_frame: bool, id: u32) bool {
        return if (sgi_frame) id < 32 else id >= 32 and id < N;
    }

    fn v3Read(self: *const Gic, off: u32, size: u8, sgi_frame: bool) u64 {
        if (off >= 0x400 and off < 0x800) {
            var v: u64 = 0;
            for (0..size) |k| {
                const id = off + @as(u32, @intCast(k)) - 0x400;
                if (ownsId(sgi_frame, id)) v |= @as(u64, self.prio[id]) << @intCast(8 * k);
            }
            return v;
        }
        const a = off & ~@as(u32, 3);
        const idx = (a & 0x7f) / 4;
        const own = ownsWord(sgi_frame, idx);
        const word: u32 = switch (a) {
            0x080...0x0fc => if (own) self.group[idx] else 0,
            0x100...0x1fc => if (own) self.enabled[idx] else 0,
            0x200...0x2fc => if (own) self.pendingWord(idx) else 0,
            0x300...0x3fc => if (own) self.active[idx] else 0,
            0xc00...0xcfc => blk: {
                const first = ((a - 0xc00) / 4) * 16;
                var v: u32 = 0;
                for (0..16) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (ownsId(sgi_frame, id) and get(&self.edge, id)) v |= @as(u32, 2) << @intCast(2 * k);
                }
                break :blk v;
            },
            else => 0,
        };
        return (word >> @intCast(8 * (off & 3))) & sizeMask(size);
    }

    fn v3Write(self: *Gic, off: u32, size: u8, value: u64, sgi_frame: bool) void {
        if (off >= 0x400 and off < 0x800) {
            for (0..size) |k| {
                const id = off + @as(u32, @intCast(k)) - 0x400;
                if (ownsId(sgi_frame, id)) self.prio[id] = @truncate(value >> @intCast(8 * k));
            }
            return;
        }
        const a = off & ~@as(u32, 3);
        const v: u32 = @truncate(value << @intCast(8 * (off & 3)));
        const idx = (a & 0x7f) / 4;
        if (a >= 0xc00 and a < 0xd00) {
            const first = ((a - 0xc00) / 4) * 16;
            if (first < 16) return; // the SGIs' configuration is fixed
            for (0..16) |k| {
                const id = first + @as(u32, @intCast(k));
                if (ownsId(sgi_frame, id)) put(&self.edge, id, v >> @intCast(2 * k + 1) & 1 != 0);
            }
            return;
        }
        if (!ownsWord(sgi_frame, idx)) return;
        switch (a) {
            0x080...0x0fc => self.group[idx] = v,
            0x100...0x17c => self.enabled[idx] |= v,
            0x180...0x1fc => self.enabled[idx] &= ~v,
            0x200...0x27c => self.latch[idx] |= v,
            0x280...0x2fc => self.latch[idx] &= ~v,
            0x300...0x37c => self.active[idx] |= v,
            0x380...0x3fc => self.active[idx] &= ~v,
            else => {},
        }
    }

    /// The peripheral and component IDs QEMU gives its GICv3 frames (the
    /// distributor's PIDR0 0x92, a redistributor's 0x93); PIDR2 names
    /// architecture version 3.
    fn v3Id(off: u32, pidr0: u32) ?u32 {
        return switch (off & ~@as(u32, 3)) {
            0xffd0 => 0x44,
            0xffe0 => pidr0,
            0xffe4 => 0xb4,
            0xffe8 => 0x3b,
            0xfff0 => 0x0d,
            0xfff4 => 0xf0,
            0xfff8 => 0x05,
            0xfffc => 0xb1,
            0xffd4, 0xffd8, 0xffdc, 0xffec => 0,
            else => null,
        };
    }

    fn v3DistRead(self: *Gic, off: u32, size: u8) u64 {
        if (off >= 0x6000 and off < 0x8000) {
            const n = (off - 0x6000) / 8;
            if (n < 32 or n >= N) return 0;
            return (self.irouter[n] >> @intCast(8 * (off & 7))) & sizeMask64(size);
        }
        const word: u32 = if (v3Id(off, 0x92)) |v| v else switch (off & ~@as(u32, 3)) {
            // EnableGrp0/1, with ARE and DS reading as one.
            0x000 => self.dist_ctlr | (1 << 4) | (1 << 6),
            // ITLinesNumber; IDbits 16; no LPIs, no Security Extensions.
            0x004 => (N / 32 - 1) | (0xf << 19),
            0x008 => 0x0300_043b,
            else => return self.v3Read(off, size, false),
        };
        return (word >> @intCast(8 * (off & 3))) & sizeMask(size);
    }

    fn v3DistWrite(self: *Gic, off: u32, size: u8, value: u64) void {
        if (off >= 0x6000 and off < 0x8000) {
            const n = (off - 0x6000) / 8;
            if (n < 32 or n >= N) return;
            const sh: u6 = @intCast(8 * (off & 7));
            const m = sizeMask64(size) << sh;
            self.irouter[n] = (self.irouter[n] & ~m) | ((value << sh) & m);
            return;
        }
        if (off & ~@as(u32, 3) == 0) {
            self.dist_ctlr = @as(u32, @truncate(value)) & 3;
            return;
        }
        self.v3Write(off, size, value, false);
    }

    fn sizeMask64(size: u8) u64 {
        return if (size >= 8) ~@as(u64, 0) else (@as(u64, 1) << @intCast(8 * @as(u32, size))) - 1;
    }

    /// The redistributor: its RD frame (CTLR, IIDR, TYPER -- the last
    /// one, of the core with affinity 0 -- and WAKER), then its SGI frame.
    fn redistRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset);
        if (off >= 0x10000) {
            const o = off - 0x10000;
            if (v3Id(o, 0x93)) |v| return v;
            return self.v3Read(o, size, true);
        }
        if (v3Id(off, 0x93)) |v| return v;
        const typer: u64 = 1 << 4; // Last
        return switch (off) {
            0x0004 => 0x0300_043b,
            0x0008 => typer & sizeMask64(size),
            0x000c => typer >> 32,
            0x0014 => self.waker,
            else => 0,
        };
    }

    fn redistWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const off: u32 = @truncate(offset);
        defer self.notify.func(self.notify.ctx);
        if (off >= 0x10000) return self.v3Write(off - 0x10000, size, value, true);
        // GICR_WAKER: ProcessorSleep; ChildrenAsleep follows it at once.
        if (off == 0x0014) self.waker = if (value & 2 != 0) 0b110 else 0;
    }

    /// The CPU interface's system registers (ICC_*_EL1), for the core.
    pub fn iccPmr(self: *const Gic) u64 {
        return self.pmr;
    }

    pub fn iccSetPmr(self: *Gic, v: u64) void {
        self.pmr = @as(u32, @truncate(v)) & V3_PRIO_MASK;
        self.notify.func(self.notify.ctx);
    }

    /// ICC_IAR0/1_EL1: acknowledge the signalled interrupt if it is of
    /// that group.
    pub fn iccAck(self: *Gic, g1: bool) u64 {
        const id = self.signalled();
        if (id == SPURIOUS or get(&self.group, id) != g1) return SPURIOUS;
        defer self.notify.func(self.notify.ctx);
        return self.acknowledge();
    }

    /// ICC_HPPIR0/1_EL1.
    pub fn iccHppir(self: *const Gic, g1: bool) u64 {
        const id = self.best();
        if (id == SPURIOUS or get(&self.group, id) != g1) return SPURIOUS;
        return id;
    }

    /// ICC_EOIR0/1_EL1.
    pub fn iccEoi(self: *Gic, v: u64) void {
        self.endOfInterrupt(@truncate(v & 0xffffff));
        self.notify.func(self.notify.ctx);
    }

    /// ICC_DIR_EL1.
    pub fn iccDir(self: *Gic, v: u64) void {
        const id: u32 = @truncate(v & 0xffffff);
        if (id < N) put(&self.active, id, false);
        self.notify.func(self.notify.ctx);
    }

    /// ICC_RPR_EL1: the running priority, 0xff when idle.
    pub fn iccRpr(self: *const Gic) u64 {
        if (self.depth == 0) return 0xff;
        return self.running() & V3_PRIO_MASK;
    }

    pub fn iccBpr(self: *const Gic, g1: bool) u64 {
        return if (g1) self.abpr else self.bpr;
    }

    pub fn iccSetBpr(self: *Gic, g1: bool, v: u64) void {
        const b: u32 = @truncate(v & 7);
        if (g1) self.abpr = @max(b, V3_MIN_BPR0 + 1) else self.bpr = @max(b, V3_MIN_BPR0);
        self.notify.func(self.notify.ctx);
    }

    /// ICC_CTLR_EL1: A3V, 24 bits of INTID, the priority bits; CBPR and
    /// EOImode writable.
    pub fn iccCtlr(self: *const Gic) u64 {
        return (1 << 15) | (1 << 11) | ((V3_PRIBITS - 1) << 8) | self.icc_ctlr;
    }

    pub fn iccSetCtlr(self: *Gic, v: u64) void {
        self.icc_ctlr = @as(u32, @truncate(v)) & 3;
        self.notify.func(self.notify.ctx);
    }

    /// ICC_IGRPEN0/1_EL1: the CPU interface's group enables.
    pub fn iccIgrpen(self: *const Gic, g1: bool) u64 {
        return self.cpu_ctlr >> @intFromBool(g1) & 1;
    }

    pub fn iccSetIgrpen(self: *Gic, g1: bool, v: u64) void {
        const b: u32 = @as(u32, 1) << @intFromBool(g1);
        if (v & 1 != 0) self.cpu_ctlr |= b else self.cpu_ctlr &= ~b;
        self.notify.func(self.notify.ctx);
    }

    /// ICC_AP0R0/AP1R0_EL1: one bit per active group priority of that
    /// group (32 of them with five priority bits).
    pub fn iccApr(self: *const Gic, g1: bool) u64 {
        var v: u32 = 0;
        for (self.stack[0..self.depth]) |id| {
            if (get(&self.group, id) != g1) continue;
            v |= @as(u32, 1) << @intCast(self.groupPrio(self.prio[id], g1) >> (8 - V3_PRIBITS));
        }
        return v;
    }

    /// ICC_SGI0R/SGI1R/ASGI1R_EL1: an SGI to the cores the affinity and
    /// target list name -- this one only if IRM is clear, the affinity
    /// levels are 0 and the list has bit 0.
    pub fn iccSgi(self: *Gic, v: u64) void {
        const to_me = (v >> 40) & 1 == 0 and v & 1 != 0 and (v >> 16) & 0xff == 0 and
            (v >> 32) & 0xff == 0 and (v >> 48) & 0xff == 0;
        if (to_me) put(&self.latch, @truncate((v >> 24) & 0xf), true);
        self.notify.func(self.notify.ctx);
    }

    fn cpuRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const a: u32 = @truncate(offset & ~@as(u64, 3));
        return switch (a) {
            0x00 => self.cpu_ctlr,
            0x04 => self.pmr,
            0x08 => self.bpr,
            0x0c, 0x20 => blk: {
                const id = self.acknowledge();
                self.notify.func(self.notify.ctx);
                break :blk id;
            },
            0x14 => @min(self.running(), 0xff), // idle reads as 0xff
            0x18, 0x28 => self.best(),
            0x1c => self.abpr,
            // GICC_APR0: one bit per active group priority (with eight
            // priority bits and BPR 0, 128 of them; APR0 holds the first 32).
            0xd0 => blk: {
                var v: u32 = 0;
                for (self.stack[0..self.depth]) |id| {
                    const g = self.groupPrio(self.prio[id], get(&self.group, id)) >> 1;
                    if (g < 32) v |= @as(u32, 1) << @intCast(g);
                }
                break :blk v;
            },
            0xfc => 0x0202_043b, // GICC_IIDR: GICv2, as QEMU's
            else => 0,
        };
    }

    fn cpuWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const a: u32 = @truncate(offset & ~@as(u64, 3));
        const v: u32 = @truncate(value);
        switch (a) {
            // EnableGrp0/1, AckCtl, FIQEn, CBPR, the bypass disables, EOImode.
            0x00 => self.cpu_ctlr = v & 0x3ff,
            0x04 => self.pmr = v & 0xff,
            0x08 => self.bpr = v & 7,
            0x10, 0x24 => self.endOfInterrupt(v & 0x3ff),
            0x1c => self.abpr = @max(v & 7, 1),
            0x1000 => if (v & 0x3ff < N) put(&self.active, v & 0x3ff, false), // GICC_DIR
            else => {},
        }
        self.notify.func(self.notify.ctx);
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

fn nop(ctx: ?*anyopaque) void {
    _ = ctx;
}

fn testGic() Gic {
    var g = Gic{ .notify = .{ .ctx = null, .func = nop } };
    g.reset();
    return g;
}

fn dw(g: *Gic, off: u32, v: u32) void {
    Gic.distWrite(g, off, 4, v);
}

fn cr(g: *Gic, off: u32) u32 {
    return @truncate(Gic.cpuRead(g, off, 4));
}

fn cw(g: *Gic, off: u32, v: u32) void {
    Gic.cpuWrite(g, off, 4, v);
}

test "a level SPI is signalled, acknowledged, and stays pending while its line is high" {
    var g = testGic();
    dw(&g, 0x000, 1);
    cw(&g, 0x00, 1);
    cw(&g, 0x04, 0xf0);
    dw(&g, 0x104, 1 << 1); // INTID 33: SPI 1
    try testing.expect(!g.irqOut());
    g.setLine(1, true);
    try testing.expect(g.irqOut());
    try testing.expectEqual(33, cr(&g, 0x0c));
    // Active and still pending: not signalled again until deactivated.
    try testing.expect(!g.irqOut());
    try testing.expectEqual(SPURIOUS, cr(&g, 0x0c));
    try testing.expectEqual(@as(u32, 1 << 1), @as(u32, @truncate(Gic.distRead(&g, 0x204, 4))));
    cw(&g, 0x10, 33);
    try testing.expect(g.irqOut()); // the line is still high
    g.setLine(1, false);
    try testing.expect(!g.irqOut());
}

test "priority: the mask, preemption by a higher one, and the running priority" {
    var g = testGic();
    dw(&g, 0x000, 1);
    cw(&g, 0x00, 1);
    cw(&g, 0x04, 0x80);
    dw(&g, 0x100, (1 << 27) | (1 << 30));
    Gic.distWrite(&g, 0x400 + 30, 1, 0xa0); // masked by PMR 0x80
    Gic.distWrite(&g, 0x400 + 27, 1, 0x40);
    g.setInput(30, true);
    try testing.expect(!g.irqOut());
    cw(&g, 0x04, 0xf0);
    try testing.expectEqual(30, cr(&g, 0x0c));
    try testing.expectEqual(0xa0, cr(&g, 0x14));
    g.setInput(27, true);
    try testing.expectEqual(27, cr(&g, 0x0c)); // preempts
    try testing.expectEqual(0x40, cr(&g, 0x14));
    cw(&g, 0x10, 27);
    try testing.expectEqual(0xa0, cr(&g, 0x14));
    cw(&g, 0x10, 30);
    try testing.expectEqual(0x100, g.running());
}

test "SGIs through GICD_SGIR, and EOImode splitting the deactivation off" {
    var g = testGic();
    dw(&g, 0x000, 1);
    cw(&g, 0x00, 1 | (1 << 9));
    cw(&g, 0x04, 0xff);
    dw(&g, 0xf00, (2 << 24) | 5); // to this CPU only
    try testing.expectEqual(5, cr(&g, 0x0c));
    cw(&g, 0x10, 5); // priority drop only
    try testing.expectEqual(0x100, g.running());
    try testing.expect(Gic.get(&g.active, 5));
    dw(&g, 0xf00, (2 << 24) | 5);
    try testing.expect(!g.irqOut()); // still active
    cw(&g, 0x1000, 5);
    try testing.expectEqual(5, cr(&g, 0x0c));
    // A list that does not name CPU 0, and filter 1 (everyone else),
    // reach nobody on one CPU.
    dw(&g, 0xf00, (0 << 24) | (2 << 16) | 6);
    try testing.expect(!Gic.get(&g.latch, 6));
    dw(&g, 0xf00, (1 << 24) | 6);
    try testing.expect(!Gic.get(&g.latch, 6));
}

test "an edge-triggered SPI latches on the rising edge only" {
    var g = testGic();
    dw(&g, 0x000, 1);
    cw(&g, 0x00, 1);
    cw(&g, 0x04, 0xf0);
    dw(&g, 0xc08, 2 << 2); // INTID 33 edge (ICFGR2 covers 32..47)
    dw(&g, 0x104, 1 << 1);
    g.setLine(1, true);
    try testing.expectEqual(33, cr(&g, 0x0c));
    cw(&g, 0x10, 33);
    // The line is still high, but there has been no new edge.
    try testing.expect(!g.irqOut());
    g.setLine(1, false);
    g.setLine(1, true);
    try testing.expect(g.irqOut());
    try testing.expectEqual(@as(u32, 0x8), @as(u32, @truncate(Gic.distRead(&g, 0xc08, 4))));
}

fn testGicV3() Gic {
    var g = Gic{ .version = .v3, .notify = .{ .ctx = null, .func = nop } };
    g.reset();
    return g;
}

fn rr(g: *Gic, off: u32) u64 {
    return Gic.redistRead(g, off, 4);
}

test "GICv3: a PPI through the redistributor and the ICC interface, group by group" {
    var g = testGicV3();
    // Out of reset the redistributor is asleep; waking it clears both bits.
    try testing.expectEqual(0b110, rr(&g, 0x14));
    Gic.redistWrite(&g, 0x14, 4, 0);
    try testing.expectEqual(0, rr(&g, 0x14));
    // ARE and DS read as one; the enables are what was written.
    dw(&g, 0x000, (1 << 4) | 2);
    try testing.expectEqual(0x52, Gic.distRead(&g, 0x000, 4));
    Gic.redistWrite(&g, 0x10080, 4, 1 << 30); // group 1
    Gic.redistWrite(&g, 0x10400 + 30, 1, 0x80);
    Gic.redistWrite(&g, 0x10100, 4, 1 << 30);
    g.iccSetPmr(0xff);
    try testing.expectEqual(0xf8, g.iccPmr()); // five priority bits
    g.setInput(30, true);
    try testing.expect(!g.irqOut()); // IGRPEN1 still clear
    g.iccSetIgrpen(true, 1);
    try testing.expect(g.irqOut() and !g.fiqOut());
    try testing.expectEqual(SPURIOUS, g.iccAck(false)); // not group 0's
    try testing.expectEqual(30, g.iccHppir(true));
    try testing.expectEqual(30, g.iccAck(true));
    try testing.expectEqual(0x80, g.iccRpr());
    try testing.expect(g.iccApr(true) != 0);
    g.setInput(30, false);
    g.iccEoi(30);
    try testing.expectEqual(0xff, g.iccRpr());
    try testing.expect(!g.irqOut());
    // The distributor holds no private interrupts: its first words are RAZ/WI.
    dw(&g, 0x100, 0xffff_ffff);
    try testing.expectEqual(0, Gic.distRead(&g, 0x100, 4));
    try testing.expectEqual(1 << 30, rr(&g, 0x10100));
    // Group 0 is signalled as FIQ.
    Gic.redistWrite(&g, 0x10080, 4, 0);
    dw(&g, 0x000, 3);
    g.iccSetIgrpen(false, 1);
    g.setInput(30, true);
    try testing.expect(g.fiqOut() and !g.irqOut());
    try testing.expectEqual(30, g.iccAck(false));
}

test "GICv3: SGIs through ICC_SGI1R_EL1, IROUTER, and the ID registers" {
    var g = testGicV3();
    dw(&g, 0x000, 2);
    g.iccSetIgrpen(true, 1);
    g.iccSetPmr(0xff);
    Gic.redistWrite(&g, 0x10080, 4, 0xffff);
    Gic.redistWrite(&g, 0x10100, 4, 1 << 3); // SGIs are enabled by hand on a GICv3
    g.iccSgi((3 << 24) | 1); // INTID 3, target list {0}
    try testing.expectEqual(3, g.iccAck(true));
    g.iccEoi(3);
    // Another core's affinity, or "everyone else": nobody here.
    g.iccSgi((3 << 24) | (1 << 16) | 1);
    g.iccSgi((3 << 24) | (1 << 40));
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
    // IROUTER keeps what is written, for the SPIs only.
    Gic.distWrite(&g, 0x6000 + 8 * 40, 8, 0x8000_0000_01);
    try testing.expectEqual(0x8000_0000_01, Gic.distRead(&g, 0x6000 + 8 * 40, 8));
    Gic.distWrite(&g, 0x6000 + 8 * 5, 8, 1);
    try testing.expectEqual(0, Gic.distRead(&g, 0x6000 + 8 * 5, 8));
    // PIDR2: architecture version 3; GICR_TYPER: the last redistributor.
    try testing.expectEqual(0x3b, Gic.distRead(&g, 0xffe8, 4));
    try testing.expectEqual(0x3b, rr(&g, 0xffe8));
    try testing.expectEqual(1 << 4, Gic.redistRead(&g, 0x8, 8));
}
