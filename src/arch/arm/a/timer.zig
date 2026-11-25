//! The ARM generic timer as an ARMv7-A core without the Virtualization
//! Extensions' hypervisor sees it (DDI 0406C, chapter B8): the system
//! counter, the PL1 physical timer and the virtual timer, all in CP15 c14.
//!
//! The counter is the machine clock -- instructions retired plus the time
//! skipped while asleep -- one tick per instruction, so a run is as
//! deterministic with the timer as without it. CNTFRQ is only what the
//! counter claims its frequency is; it resets to QEMU's 62.5 MHz, which is
//! what the virt board's guests are written against. The virtual counter is
//! the physical one less CNTVOFF, which only Hyp mode could set, so here it
//! stays zero and the two count together.
//!
//! Each timer's output -- ENABLE, not IMASK, and the counter at or past
//! CVAL -- is a level on a PPI of the GIC: 30 for the physical timer and
//! 27 for the virtual one.

const std = @import("std");

pub const FREQ_HZ: u32 = 62_500_000;

pub const CTL_ENABLE: u32 = 1;
pub const CTL_IMASK: u32 = 2;
pub const CTL_ISTATUS: u32 = 4;

/// One of the two timers.
pub const Channel = extern struct {
    ctl: u32 = 0,
    cval: u64 = 0,

    /// The condition has been met: the counter is at or past CVAL.
    pub fn met(self: Channel, count: u64) bool {
        return self.ctl & CTL_ENABLE != 0 and count >= self.cval;
    }

    /// The interrupt line.
    pub fn output(self: Channel, count: u64) bool {
        return self.met(count) and self.ctl & CTL_IMASK == 0;
    }

    /// CNTx_CTL as read: ISTATUS reflects the condition whatever IMASK.
    pub fn readCtl(self: Channel, count: u64) u32 {
        return (self.ctl & 3) | (if (self.met(count)) CTL_ISTATUS else 0);
    }

    pub fn writeCtl(self: *Channel, v: u32) void {
        self.ctl = v & 3;
    }

    /// CNTx_TVAL: CVAL less the counter, as a signed 32-bit value.
    pub fn readTval(self: Channel, count: u64) u32 {
        return @truncate(self.cval -% count);
    }

    pub fn writeTval(self: *Channel, count: u64, v: u32) void {
        const d: i64 = @as(i32, @bitCast(v));
        self.cval = count +% @as(u64, @bitCast(d));
    }

    /// The counter value at which the output rises, if it is enabled,
    /// unmasked and has not yet.
    pub fn due(self: Channel, count: u64) ?u64 {
        if (self.ctl & (CTL_ENABLE | CTL_IMASK) != CTL_ENABLE) return null;
        if (count >= self.cval) return null;
        return self.cval;
    }
};

pub const Timer = extern struct {
    frq: u32 = FREQ_HZ,
    /// CNTKCTL: what PL0 may read and see (bits 0 PL0PCTEN, 1 PL0VCTEN,
    /// 8 PL0VTEN, 9 PL0PTEN).
    kctl: u32 = 0,
    phys: Channel = .{},
    virt: Channel = .{},
    /// CNTVOFF: physical less virtual. Zero, with no Hyp mode to set it.
    voff: u64 = 0,

    pub fn virtCount(self: *const Timer, count: u64) u64 {
        return count -% self.voff;
    }

    /// The soonest machine clock at which either output rises, or null.
    pub fn nextDue(self: *const Timer, count: u64) ?u64 {
        var d: ?u64 = self.phys.due(count);
        if (self.virt.due(self.virtCount(count))) |v| {
            const at = v +% self.voff;
            d = if (d) |p| @min(p, at) else at;
        }
        return d;
    }
};

const testing = std.testing;

test "TVAL counts down to the condition, and IMASK hides only the output" {
    var t = Timer{};
    t.phys.writeTval(1000, 50);
    try testing.expectEqual(1050, t.phys.cval);
    try testing.expectEqual(null, t.nextDue(1000)); // not enabled
    t.phys.writeCtl(CTL_ENABLE);
    try testing.expectEqual(@as(?u64, 1050), t.nextDue(1000));
    try testing.expectEqual(10, t.phys.readTval(1040));
    try testing.expect(!t.phys.output(1049));
    try testing.expect(t.phys.output(1050));
    // Past CVAL, TVAL is negative.
    try testing.expectEqual(@as(u32, @bitCast(@as(i32, -5))), t.phys.readTval(1055));
    t.phys.writeCtl(CTL_ENABLE | CTL_IMASK);
    try testing.expect(!t.phys.output(1060));
    try testing.expectEqual(CTL_ENABLE | CTL_IMASK | CTL_ISTATUS, t.phys.readCtl(1060));
    // A negative TVAL sets CVAL in the past: the condition holds at once.
    t.virt.writeCtl(CTL_ENABLE);
    t.virt.writeTval(2000, @bitCast(@as(i32, -1)));
    try testing.expect(t.virt.output(2000));
}
