//! The NVIC, SysTick and the rest of the System Control Space.
//!
//! These are part of the core on ARMv7-M, not peripherals: every Cortex-M has
//! them at the same addresses, and firmware cannot run without them. So they
//! are built in here rather than being plugins.
//!
//! Exception numbers throughout, not IRQ numbers: exception 16 is IRQ 0.
//! Priorities are the raw 8-bit register values with the unimplemented low
//! bits masked off; lower is more urgent, and Reset, NMI and HardFault have
//! the fixed negative priorities -3, -2 and -1.

const std = @import("std");

/// Exceptions ladybug tracks: the 16 system exceptions and up to 240 IRQs.
pub const NUM_EXCEPTIONS = 256;
const Set = std.StaticBitSet(NUM_EXCEPTIONS);

pub const RESET = 1;
pub const NMI = 2;
pub const HARDFAULT = 3;
pub const MEMMANAGE = 4;
pub const BUSFAULT = 5;
pub const USAGEFAULT = 6;
pub const SVCALL = 11;
pub const PENDSV = 14;
pub const SYSTICK = 15;
pub const IRQ0 = 16;

pub const SCS_BASE: u32 = 0xe000_e000;
pub const SCS_SIZE: u32 = 0x1000;

pub const FPCCR_RESET: u32 = 0xc000_0000;
pub const FPCCR_ASPEN: u32 = 1 << 31;
pub const FPCCR_LSPEN: u32 = 1 << 30;
pub const FPCCR_LSPACT: u32 = 1 << 0;

/// ARMv6-M's CCR is read-only: STKALIGN and UNALIGN_TRP read as one.
pub const V6M_CCR: u32 = (1 << 9) | (1 << 3);

/// Priority above every configurable one: what execution runs at with no
/// exception active and nothing masked.
pub const THREAD_PRIORITY: i16 = 256;

pub const SysTick = struct {
    /// CSR: bit 0 ENABLE, bit 1 TICKINT, bit 2 CLKSOURCE.
    csr: u32 = 0,
    rvr: u32 = 0,
    cvr: u32 = 0,
    countflag: bool = false,

    pub fn enabled(self: SysTick) bool {
        return self.csr & 1 != 0;
    }

    fn tickint(self: SysTick) bool {
        return self.csr & 2 != 0;
    }

    /// Advance the counter by `ticks`. Returns true if it reached zero with
    /// TICKINT set, i.e. SysTick should be pended.
    ///
    /// The counter counts down to zero, and the tick after that reloads it
    /// from RVR -- so the period is RVR+1 ticks, and a counter that was just
    /// cleared reloads before counting.
    pub fn advance(self: *SysTick, ticks: u64) bool {
        if (!self.enabled()) return false;
        var t = ticks;
        var fired = false;
        while (t > 0) {
            if (self.cvr == 0) {
                self.cvr = self.rvr;
                t -= 1;
                // RVR of zero stops the counter at the next reload.
                if (self.rvr == 0) break;
                continue;
            }
            const step = @min(t, self.cvr);
            self.cvr -= @intCast(step);
            t -= step;
            if (self.cvr == 0) {
                self.countflag = true;
                if (self.tickint()) fired = true;
            }
        }
        return fired;
    }

    /// How many ticks until the counter next raises an interrupt, or null if
    /// it never will. What lets WFI skip ahead instead of stopping.
    pub fn ticksUntilInterrupt(self: SysTick) ?u64 {
        if (!self.enabled() or !self.tickint()) return null;
        if (self.cvr != 0) return self.cvr;
        if (self.rvr == 0) return null;
        return @as(u64, self.rvr) + 1;
    }
};

/// Something a register write asks the core to do that the NVIC cannot do
/// itself.
pub const Effect = enum { none, reset_request };

pub const Nvic = struct {
    /// External interrupts implemented. Reads of ICTR and the enable bits
    /// above this are zero.
    num_irq: u32 = 64,
    /// Mask of implemented priority bits: 8 bits is 0xff, 3 bits 0xe0.
    prio_mask: u8 = 0xff,

    enabled: Set = .initEmpty(),
    pending: Set = .initEmpty(),
    active: Set = .initEmpty(),
    /// The line level each peripheral is driving. A level-sensitive
    /// interrupt still asserted when its handler returns is pended again.
    level: Set = .initEmpty(),
    prio: [NUM_EXCEPTIONS]u8 = @splat(0),

    vtor: u32 = 0,
    prigroup: u3 = 0,
    scr: u32 = 0,
    /// CCR resets with STKALIGN set: exception frames are 8-byte aligned.
    ccr: u32 = 1 << 9,
    shcsr: u32 = 0,
    cfsr: u32 = 0,
    hfsr: u32 = 0,
    mmfar: u32 = 0,
    bfar: u32 = 0,
    /// Cortex-M3 r2p1, as QEMU reports it for `-cpu cortex-m3`.
    cpuid: u32 = 0x410f_c231,
    /// ARMv6-M's smaller System Control Block: no configurable faults or
    /// fault status registers, no PRIGROUP, no STIR, a read-only CCR.
    v6m: bool = false,
    /// SCB.VTOR is implemented (optional on ARMv6-M).
    has_vtor: bool = true,
    /// SysTick is implemented (optional on ARMv6-M).
    has_systick: bool = true,
    /// A floating-point unit, and its identification registers.
    has_fpu: bool = false,
    mvfr: [3]u32 = .{ 0, 0, 0 },
    /// CPACR: CP10/CP11 access (bits 23:20). Reset: no access.
    cpacr: u32 = 0,
    /// FPCCR: ASPEN (31) and LSPEN (30) reset set -- automatic and lazy FP
    /// state preservation -- plus LSPACT (0) and the ready bits.
    fpccr: u32 = FPCCR_RESET,
    /// FPCAR: where lazily preserved FP state goes.
    fpcar: u32 = 0,
    /// FPDSCR: the default FPSCR fields for a new FP context.
    fpdscr: u32 = 0,

    systick: SysTick = .{},

    /// Back to power-on, keeping the configuration (IRQ count, priority
    /// bits) and the vector table base the machine was built with.
    pub fn reset(self: *Nvic, vtor: u32) void {
        self.* = .{
            .num_irq = self.num_irq,
            .prio_mask = self.prio_mask,
            .vtor = vtor,
            .cpuid = self.cpuid,
            .v6m = self.v6m,
            .has_vtor = self.has_vtor,
            .has_systick = self.has_systick,
            .has_fpu = self.has_fpu,
            .mvfr = self.mvfr,
            .ccr = if (self.v6m) V6M_CCR else 1 << 9,
        };
    }

    fn valid(self: Nvic, n: u32) bool {
        return n < IRQ0 + self.num_irq and n < NUM_EXCEPTIONS;
    }

    pub fn pend(self: *Nvic, n: u32) void {
        if (self.valid(n)) self.pending.set(n);
    }

    /// A peripheral driving IRQ line `irq`.
    pub fn setLine(self: *Nvic, irq: u32, high: bool) void {
        const n = IRQ0 + irq;
        if (!self.valid(n)) return;
        if (high) {
            self.level.set(n);
            self.pending.set(n);
        } else self.level.unset(n);
    }

    /// The configured or fixed priority of exception `n`.
    pub fn priority(self: Nvic, n: u32) i16 {
        return switch (n) {
            RESET => -3,
            NMI => -2,
            HARDFAULT => -1,
            else => self.prio[n] & self.prio_mask,
        };
    }

    /// The group priority: the part of a priority that decides preemption.
    /// PRIGROUP says how many low bits are subpriority instead.
    pub fn group(self: Nvic, p: i16) i16 {
        if (p < 0) return p;
        const sub_bits: u4 = @as(u4, self.prigroup) + 1;
        const mask: i16 = ~((@as(i16, 1) << sub_bits) - 1);
        return p & mask;
    }

    /// The priority execution is running at, from the active exceptions and
    /// the mask registers.
    pub fn executionPriority(self: Nvic, primask: u32, faultmask: u32, basepri: u32) i16 {
        var p: i16 = THREAD_PRIORITY;
        var it = self.active.iterator(.{});
        while (it.next()) |n| p = @min(p, self.group(self.priority(@intCast(n))));
        const bp: i16 = @as(u8, @truncate(basepri)) & self.prio_mask;
        if (bp != 0) p = @min(p, self.group(bp));
        if (primask & 1 != 0) p = @min(p, 0);
        if (faultmask & 1 != 0) p = @min(p, -1);
        return p;
    }

    fn isEnabled(self: Nvic, n: u32) bool {
        // System exceptions ladybug raises are always enabled; the
        // configurable faults (4-6) are not raised at all yet.
        return n < IRQ0 or self.enabled.isSet(n);
    }

    /// Is the configurable fault handler for exception `n` enabled in SHCSR?
    /// MEMFAULTENA bit 16, BUSFAULTENA bit 17, USGFAULTENA bit 18.
    pub fn faultEnabled(self: Nvic, n: u32) bool {
        return switch (n) {
            MEMMANAGE => self.shcsr & (1 << 16) != 0,
            BUSFAULT => self.shcsr & (1 << 17) != 0,
            USAGEFAULT => self.shcsr & (1 << 18) != 0,
            else => true,
        };
    }

    /// The most urgent pending, enabled exception, whatever the current
    /// priority. Ties go to the lower exception number, as the architecture
    /// says.
    pub fn bestPending(self: Nvic) ?u32 {
        var best: ?u32 = null;
        var best_p: i16 = std.math.maxInt(i16);
        var it = self.pending.iterator(.{});
        while (it.next()) |i| {
            const n: u32 = @intCast(i);
            if (!self.isEnabled(n)) continue;
            const p = self.priority(n);
            if (p < best_p) {
                best = n;
                best_p = p;
            }
        }
        return best;
    }

    /// The pending exception that should be taken now, if any.
    pub fn preempting(self: Nvic, primask: u32, faultmask: u32, basepri: u32) ?u32 {
        const n = self.bestPending() orelse return null;
        if (self.group(self.priority(n)) < self.executionPriority(primask, faultmask, basepri)) return n;
        return null;
    }

    /// Would exception `n` be taken right now if it were pended?
    pub fn canPreempt(self: Nvic, n: u32, primask: u32, faultmask: u32, basepri: u32) bool {
        return self.group(self.priority(n)) < self.executionPriority(primask, faultmask, basepri);
    }

    /// Is anything pending and enabled, even if masked? WFI wakes on that.
    pub fn anyPending(self: Nvic) bool {
        return self.bestPending() != null;
    }

    fn activeCount(self: Nvic) usize {
        return self.active.count();
    }

    // -- the System Control Space as MMIO --------------------------------------

    /// A read of `size` bytes at `offset` into the SCS. `ipsr` is needed for
    /// ICSR's VECTACTIVE.
    pub fn read(self: *Nvic, offset: u32, size: u8, ipsr: u32) u32 {
        const shift: u5 = @intCast((offset & 3) * 8);
        const w = self.readWord(offset & ~@as(u32, 3), ipsr);
        const mask: u32 = if (size >= 4) 0xffff_ffff else (@as(u32, 1) << @intCast(size * 8)) - 1;
        return (w >> shift) & mask;
    }

    pub fn write(self: *Nvic, offset: u32, size: u8, value: u32) Effect {
        const shift: u5 = @intCast((offset & 3) * 8);
        const mask: u32 = if (size >= 4) 0xffff_ffff else ((@as(u32, 1) << @intCast(size * 8)) - 1) << shift;
        return self.writeWord(offset & ~@as(u32, 3), value << shift, mask);
    }

    fn setWord(self: Nvic, set: Set, word: u32) u32 {
        var v: u32 = 0;
        for (0..32) |b| {
            const n = IRQ0 + word * 32 + @as(u32, @intCast(b));
            if (self.valid(n) and set.isSet(n)) v |= @as(u32, 1) << @intCast(b);
        }
        return v;
    }

    fn applyBits(self: Nvic, set: *Set, word: u32, bits: u32, on: bool) void {
        for (0..32) |b| {
            if (bits & (@as(u32, 1) << @intCast(b)) == 0) continue;
            const n = IRQ0 + word * 32 + @as(u32, @intCast(b));
            if (self.valid(n)) set.setValue(n, on);
        }
    }

    /// After an ICPR write, re-pend any interrupt in the cleared word whose
    /// level line is still asserted.
    fn rependHeldLevels(self: *Nvic, word: u32, bits: u32) void {
        for (0..32) |b| {
            if (bits & (@as(u32, 1) << @intCast(b)) == 0) continue;
            const n = IRQ0 + word * 32 + @as(u32, @intCast(b));
            if (self.valid(n) and self.level.isSet(n)) self.pending.set(n);
        }
    }

    /// Does exception `n` have a configurable priority register? On ARMv6-M
    /// only SVCall, PendSV, SysTick and the IRQs do.
    fn hasPriority(self: Nvic, n: u32) bool {
        if (!self.v6m or n >= IRQ0) return true;
        return n == SVCALL or n == PENDSV or n == SYSTICK;
    }

    fn prioBytes(self: Nvic, first: u32) u32 {
        var v: u32 = 0;
        for (0..4) |i| {
            const n = first + @as(u32, @intCast(i));
            const p: u32 = if (self.valid(n) and self.hasPriority(n)) self.prio[n] & self.prio_mask else 0;
            v |= p << @intCast(i * 8);
        }
        return v;
    }

    fn setPrioBytes(self: *Nvic, first: u32, value: u32, mask: u32) void {
        for (0..4) |i| {
            if ((mask >> @intCast(i * 8)) & 0xff == 0) continue;
            const n = first + @as(u32, @intCast(i));
            if (self.valid(n) and self.hasPriority(n)) self.prio[n] = @as(u8, @truncate(value >> @intCast(i * 8))) & self.prio_mask;
        }
    }

    /// Registers ARMv6-M (or this core's options) does not implement: they
    /// read as zero and ignore writes.
    fn absent(self: Nvic, off: u32) bool {
        if (!self.has_systick and off >= 0x010 and off <= 0x01c) return true;
        if (!self.has_fpu and (off == 0xd88 or (off >= 0xf34 and off <= 0xf48))) return true;
        if (!self.has_vtor and off == 0xd08) return true;
        if (!self.v6m) return false;
        return switch (off) {
            0x004, // ICTR
            0x300...0x33c, // IABR: no active-bit registers
            0xd18, // SHPR1: no configurable faults
            0xd24, // SHCSR
            0xd28,
            0xd2c,
            0xd34,
            0xd38, // CFSR, HFSR, MMFAR, BFAR
            0xf00, // STIR
            => true,
            else => false,
        };
    }

    fn readWord(self: *Nvic, off: u32, ipsr: u32) u32 {
        if (self.absent(off)) return 0;
        return switch (off) {
            0x004 => (self.num_irq + 31) / 32 - 1,
            0x010 => blk: {
                const v = self.systick.csr | (@as(u32, @intFromBool(self.systick.countflag)) << 16);
                self.systick.countflag = false; // cleared by reading
                break :blk v;
            },
            0x014 => self.systick.rvr,
            0x018 => self.systick.cvr,
            0x01c => 0,
            0x100...0x13c => self.setWord(self.enabled, (off - 0x100) / 4),
            0x180...0x1bc => self.setWord(self.enabled, (off - 0x180) / 4),
            0x200...0x23c => self.setWord(self.pending, (off - 0x200) / 4),
            0x280...0x2bc => self.setWord(self.pending, (off - 0x280) / 4),
            0x300...0x33c => self.setWord(self.active, (off - 0x300) / 4),
            0x400...0x5ec => self.prioBytes(IRQ0 + (off - 0x400)),
            0xd00 => self.cpuid,
            0xd04 => blk: {
                var v: u32 = ipsr & 0x1ff;
                if (!self.v6m and self.activeCount() <= 1) v |= 1 << 11; // RETTOBASE
                if (self.bestPending()) |n| v |= (n & 0x1ff) << 12;
                var it = self.pending.iterator(.{});
                while (it.next()) |n| if (n >= IRQ0) {
                    v |= 1 << 22; // ISRPENDING
                    break;
                };
                if (self.pending.isSet(SYSTICK)) v |= 1 << 26;
                if (self.pending.isSet(PENDSV)) v |= 1 << 28;
                if (self.pending.isSet(NMI)) v |= 1 << 31;
                break :blk v;
            },
            0xd08 => self.vtor,
            0xd0c => 0xfa05_0000 | (if (self.v6m) 0 else @as(u32, self.prigroup) << 8),
            0xd10 => self.scr,
            0xd14 => self.ccr,
            0xd18, 0xd1c, 0xd20 => self.prioBytes(4 + (off - 0xd18)),
            0xd24 => self.shcsr,
            0xd28 => self.cfsr,
            0xd88 => self.cpacr,
            0xf34 => self.fpccr,
            0xf38 => self.fpcar,
            0xf3c => self.fpdscr,
            0xf40 => self.mvfr[0],
            0xf44 => self.mvfr[1],
            0xf48 => self.mvfr[2],
            0xd2c => self.hfsr,
            0xd34 => self.mmfar,
            0xd38 => self.bfar,
            else => 0,
        };
    }

    fn writeWord(self: *Nvic, off: u32, value: u32, mask: u32) Effect {
        const v = value & mask;
        if (self.absent(off)) return .none;
        switch (off) {
            0x010 => self.systick.csr = (self.systick.csr & ~mask) | (v & 0x7),
            0x014 => self.systick.rvr = ((self.systick.rvr & ~mask) | v) & 0x00ff_ffff,
            0x018 => {
                // Any write clears the counter and COUNTFLAG.
                self.systick.cvr = 0;
                self.systick.countflag = false;
            },
            0x100...0x13c => self.applyBits(&self.enabled, (off - 0x100) / 4, v, true),
            0x180...0x1bc => self.applyBits(&self.enabled, (off - 0x180) / 4, v, false),
            0x200...0x23c => self.applyBits(&self.pending, (off - 0x200) / 4, v, true),
            0x280...0x2bc => {
                self.applyBits(&self.pending, (off - 0x280) / 4, v, false);
                // A level-sensitive line still asserted stays pending: clearing
                // it via ICPR while the source holds it high re-pends at once.
                self.rependHeldLevels((off - 0x280) / 4, v);
            },
            0x400...0x5ec => self.setPrioBytes(IRQ0 + (off - 0x400), value, mask),
            0xd04 => {
                if (v & (1 << 31) != 0) self.pend(NMI);
                if (v & (1 << 28) != 0) self.pend(PENDSV);
                if (v & (1 << 27) != 0) self.pending.unset(PENDSV);
                if (v & (1 << 26) != 0) self.pend(SYSTICK);
                if (v & (1 << 25) != 0) self.pending.unset(SYSTICK);
            },
            0xd08 => self.vtor = ((self.vtor & ~mask) | v) & 0xffff_ff80,
            0xd0c => {
                // Ignored without the key in the top half.
                if (mask == 0xffff_ffff and v >> 16 == 0x05fa) {
                    if (!self.v6m) self.prigroup = @truncate(v >> 8);
                    if (v & (1 << 2) != 0) return .reset_request;
                }
            },
            0xd10 => self.scr = (self.scr & ~mask) | (v & 0x16),
            0xd14 => if (!self.v6m) {
                self.ccr = (self.ccr & ~mask) | (v & 0x31b);
            },
            0xd18, 0xd1c, 0xd20 => self.setPrioBytes(4 + (off - 0xd18), value, mask),
            0xd24 => self.shcsr = (self.shcsr & ~mask) | v,
            // The fault status registers are write-one-to-clear.
            0xd28 => self.cfsr &= ~v,
            0xd2c => self.hfsr &= ~v,
            0xd34 => self.mmfar = (self.mmfar & ~mask) | v,
            0xd88 => self.cpacr = ((self.cpacr & ~mask) | v) & 0x00f0_0000,
            0xf34 => self.fpccr = ((self.fpccr & ~mask) | v) & 0xc000_017b,
            0xf38 => self.fpcar = ((self.fpcar & ~mask) | v) & 0xffff_fff8,
            0xf3c => self.fpdscr = ((self.fpdscr & ~mask) | v) & 0x07c0_0000,
            0xd38 => self.bfar = (self.bfar & ~mask) | v,
            0xf00 => self.pend(IRQ0 + (v & 0x1ff)),
            else => {},
        }
        return .none;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "systick counts down, fires at zero with TICKINT, and reloads" {
    var st = SysTick{ .csr = 0b011, .rvr = 3 };
    // Counter starts at zero, so the first tick reloads.
    try testing.expect(!st.advance(1));
    try testing.expectEqual(3, st.cvr);
    try testing.expect(!st.advance(2));
    try testing.expect(st.advance(1));
    try testing.expect(st.countflag);
    // Period is RVR+1 ticks.
    try testing.expectEqual(4, st.ticksUntilInterrupt().?);
    try testing.expect(st.advance(4));
}

test "systick does nothing while disabled, and never interrupts without TICKINT" {
    var st = SysTick{ .csr = 0, .rvr = 3 };
    try testing.expect(!st.advance(100));
    try testing.expect(st.ticksUntilInterrupt() == null);
    st.csr = 0b001;
    try testing.expect(!st.advance(100));
    try testing.expect(st.countflag);
    try testing.expect(st.ticksUntilInterrupt() == null);
}

test "enable, pend and priority through the SCS registers" {
    var n = Nvic{};
    // Enable IRQ 5 (exception 21) and give it priority 0x40.
    _ = n.write(0x100, 4, 1 << 5);
    _ = n.write(0x405, 1, 0x40);
    try testing.expectEqual(1 << 5, n.read(0x100, 4, 0));
    try testing.expectEqual(0x40, n.priority(21));
    try testing.expectEqual(0x4000, n.read(0x404, 4, 0));

    // Pend it from software: it is the best pending and preempts thread mode.
    _ = n.write(0x200, 4, 1 << 5);
    try testing.expectEqual(21, n.bestPending().?);
    try testing.expectEqual(21, n.preempting(0, 0, 0).?);
    // PRIMASK holds it off; BASEPRI at its level holds it off too.
    try testing.expect(n.preempting(1, 0, 0) == null);
    try testing.expect(n.preempting(0, 0, 0x40) == null);
    try testing.expectEqual(21, n.preempting(0, 0, 0x80).?);
    // ICSR shows it as VECTPENDING.
    try testing.expectEqual(21, (n.read(0xd04, 4, 0) >> 12) & 0x1ff);
}

test "a disabled interrupt stays pending but is not taken" {
    var n = Nvic{};
    _ = n.write(0x200, 4, 1);
    try testing.expect(n.bestPending() == null);
    _ = n.write(0x100, 4, 1);
    try testing.expectEqual(IRQ0, n.bestPending().?);
}

test "an active exception blocks lower and equal priorities" {
    var n = Nvic{};
    n.prio[SYSTICK] = 0x80;
    n.prio[PENDSV] = 0xc0;
    n.active.set(SYSTICK);
    n.pend(PENDSV);
    try testing.expect(n.preempting(0, 0, 0) == null);
    n.prio[PENDSV] = 0x40;
    try testing.expectEqual(PENDSV, n.preempting(0, 0, 0).?);
}

test "implemented priority bits mask what the registers hold" {
    var n = Nvic{ .prio_mask = 0xe0 };
    _ = n.write(0x400, 1, 0xff);
    try testing.expectEqual(0xe0, n.read(0x400, 1, 0));
}

test "AIRCR needs its key, and SYSRESETREQ asks for a reset" {
    var n = Nvic{};
    try testing.expectEqual(Effect.none, n.write(0xd0c, 4, 0x0000_0304));
    try testing.expectEqual(0, n.prigroup);
    try testing.expectEqual(Effect.reset_request, n.write(0xd0c, 4, 0x05fa_0304));
    try testing.expectEqual(3, n.prigroup);
}

test "a peripheral's level-sensitive line pends and can be lowered" {
    var n = Nvic{};
    n.setLine(2, true);
    try testing.expect(n.pending.isSet(IRQ0 + 2));
    try testing.expect(n.level.isSet(IRQ0 + 2));
    n.setLine(2, false);
    try testing.expect(!n.level.isSet(IRQ0 + 2));
    // Lowering the line does not un-pend: the NVIC latched it.
    try testing.expect(n.pending.isSet(IRQ0 + 2));
}

test "ICPR does not un-pend an interrupt whose line is still held high" {
    var n = Nvic{};
    n.setLine(3, true); // IRQ3 high -> pending
    try testing.expect(n.pending.isSet(IRQ0 + 3));
    // Clear pending via ICPR (word 0, bit 3) while the line is still high.
    _ = n.write(0x280, 4, 1 << 3);
    // It re-pends, because the source still asserts it.
    try testing.expect(n.pending.isSet(IRQ0 + 3));
    // Once the line drops, ICPR clears it for good.
    n.setLine(3, false);
    _ = n.write(0x280, 4, 1 << 3);
    try testing.expect(!n.pending.isSet(IRQ0 + 3));
}
