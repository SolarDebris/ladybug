//! What the ESP32-C3 adds to the RV32 hart (PLAN.md M20, ESP32-C3), as
//! Espressif's QEMU fork has it (esp-develop-9.2.2-20261109): the
//! interrupt matrix (hw/riscv/esp32c3_intmatrix.c), the extra CSRs and
//! the cycle counter of its `EspRISCVCPU` (target/riscv/esp_cpu.c).
//!
//! The matrix maps each of the 62 peripheral sources to one of the CPU's
//! 31 interrupt lines (1-31; 0 is none). A line is asserted while it is
//! enabled, some source mapped to it is high, and its priority is at
//! least the threshold. The CPU takes the lowest asserted line, as an
//! external interrupt (MEIE and MIE allowing) with mcause the line's
//! number and, in vectored mode, the line's vector.

const std = @import("std");

pub const SOURCES = 62;
pub const LINES = 31;
pub const BASE: u64 = 0x600c_2000;
pub const SIZE: u64 = 0x800;

const STATUS_START = 0xf8 / 4;
const STATUS_END = 0x100 / 4;
const PRIO_START = 0x118 / 4;
const PRIO_END = 0x190 / 4;
const ENABLE = 0x104 / 4;
const TYPE = 0x108 / 4;
const THRESH = 0x194 / 4;

pub const IntMatrix = extern struct {
    map: [SOURCES]u8 = @splat(0),
    prio: [LINES + 1]u8 = @splat(0),
    thres: u8 = 0,
    enabled: u64 = 0,
    /// The sources' levels, as the devices drive them.
    levels: u64 = 0,
    /// The lines asserted on the CPU (bit n: line n).
    lines: u32 = 0,

    fn lineLevel(self: *const IntMatrix, line: u32) bool {
        for (0..SOURCES) |i| {
            if (self.map[i] == line and self.levels & (@as(u64, 1) << @intCast(i)) != 0) return true;
        }
        return false;
    }

    fn update(self: *IntMatrix, line: u32) void {
        if (line == 0 or line > LINES) return;
        const on = self.enabled & (@as(u64, 1) << @intCast(line)) != 0 and
            self.lineLevel(line) and self.prio[line] >= self.thres;
        const b = @as(u32, 1) << @intCast(line);
        if (on) self.lines |= b else self.lines &= ~b;
    }

    fn refresh(self: *IntMatrix) void {
        for (1..LINES + 1) |l| self.update(@intCast(l));
    }

    /// A device drives source `n`.
    pub fn setSource(self: *IntMatrix, n: u32, level: bool) void {
        if (n >= SOURCES) return;
        const b = @as(u64, 1) << @intCast(n);
        const was = self.levels & b != 0;
        if (level) self.levels |= b else self.levels &= ~b;
        if (was != level) self.update(self.map[n]);
    }

    pub fn read(self: *const IntMatrix, off: u64) u32 {
        const i = off / 4;
        if (i < SOURCES) return self.map[i];
        if (i >= STATUS_START and i < STATUS_END) return @truncate(self.levels >> @intCast((i - STATUS_START) * 32));
        if (i >= PRIO_START and i < PRIO_END) return self.prio[i - PRIO_START + 1];
        if (i == THRESH) return self.thres;
        if (i == ENABLE) return @truncate(self.enabled);
        return 0;
    }

    pub fn write(self: *IntMatrix, off: u64, value: u32) void {
        const i = off / 4;
        if (i < SOURCES) {
            const old = self.map[i];
            const new: u8 = @truncate(value & 0x1f);
            self.map[i] = new;
            if (old != new) {
                self.update(old);
                self.update(new);
            }
        } else if (i >= PRIO_START and i < PRIO_END) {
            const line: u32 = @intCast(i - PRIO_START + 1);
            self.prio[line] = @truncate(value & 0xf);
            self.update(line);
        } else if (i == THRESH) {
            const p: u8 = @truncate(value & 0xf);
            if (p != self.thres) {
                self.thres = p;
                self.refresh();
            }
        } else if (i == ENABLE) {
            // The fork keeps all 32 bits written (its irq_enabled is 64-bit).
            const prev = self.enabled;
            self.enabled = value;
            for (0..LINES + 1) |l| {
                const b = @as(u64, 1) << @intCast(l);
                if ((prev ^ self.enabled) & b != 0) self.update(@intCast(l));
            }
        }
        _ = TYPE;
    }
};

/// esp_cpu.c's cycle counter: virtual time converted at the CPU's clock
/// (6250 ps a cycle, 160 MHz) between one read and the next, the remainder
/// carried. The first read only notes the time.
pub const CycleCounter = extern struct {
    former_time: u64 = 0,
    former_rem: u64 = 0,
    cycles: u64 = 0,

    pub const divider: u64 = 6250;

    pub fn update(self: *CycleCounter, now: u64) u64 {
        if (self.former_time != 0) {
            const num = (now -% self.former_time) *% 1000 +% self.former_rem;
            self.cycles +%= num / divider;
            self.former_rem = num % divider;
        }
        self.former_time = now;
        return self.cycles;
    }
};

/// RTC_CNTL (hw/misc/esp32c3_rtc_cntl.c), which the fork wires to the
/// CPU's reset: OPTIONS0's SW_SYS_RST and SW_PROCPU_RST reset the machine
/// with the reason RTC_RESET_STATE then reads; the eight scratch registers
/// and the reason outlive a reset (power-on reset is reason 1).
pub const RTC_BASE: u64 = 0x6000_8000;
pub const RTC_SIZE: u64 = 0x800;

pub const Rtc = extern struct {
    options0: u32 = 0,
    reason: u32 = 1,
    scratch: [8]u32 = @splat(0),

    pub fn read(self: *const Rtc, off: u64) u32 {
        return switch (off) {
            0x00 => self.options0,
            0x38 => self.reason,
            0x50, 0x54, 0x58, 0x5c => self.scratch[(off - 0x50) / 4],
            0xb8, 0xbc, 0xc0, 0xc4 => self.scratch[(off - 0xb8) / 4 + 4],
            else => 0,
        };
    }

    /// True if the write asks for a reset.
    pub fn write(self: *Rtc, off: u64, v: u32) bool {
        switch (off) {
            0x00 => {
                self.options0 = v & ~@as(u32, (1 << 31) | (1 << 5));
                if (v & (1 << 31) != 0) {
                    self.reason = 3; // RTC_SW_SYS_RESET
                    return true;
                }
                if (v & (1 << 5) != 0) {
                    self.reason = 12; // RTC_SW_CPU_RESET
                    return true;
                }
            },
            0x50, 0x54, 0x58, 0x5c => self.scratch[(off - 0x50) / 4] = v,
            0xb8, 0xbc, 0xc0, 0xc4 => self.scratch[(off - 0xb8) / 4 + 4] = v,
            else => {},
        }
        return false;
    }
};

/// The CPU state the fork adds.
pub const State = extern struct {
    rtc: Rtc = .{},
    matrix: IntMatrix = .{},
    cc_machine: CycleCounter = .{},
    cc_user: CycleCounter = .{},
    mtvt: u32 = 0,
    utvt: u32 = 0,
    mnxti: u32 = 0,
    mintstatus_alt: u32 = 0,
    mintthresh: u32 = 0,
    uintstatus: u32 = 0,
    mintstatus: u32 = 0,
    mhcr: [16]u32 = @splat(0),
    mexstatus: u32 = 0,
    hwlp_state: u32 = 0,
    pie_state: u32 = 0,
    dsp: [5]u32 = @splat(0),
    ext_ill: u32 = 0,
    /// A software reset waits for the clock (cpu.zig's rtcWrite).
    reset_pending: u32 = 0,
};

/// The CSRs esp_cpu.c's csr ops answer on the ESP32-C3 (it registers its
/// own read and write for them; all exist and none is privileged, since
/// its predicate always allows): the user trap CSRs, the debug
/// triggers, the performance counters and the GPIO CSRs read 0 and ignore
/// writes, but for those it stores.
pub fn isCsr(n: u32) bool {
    return switch (n) {
        // ustatus, uie, utvec, uscratch, uepc, ucause, utval, uip
        0x000, 0x004, 0x005, 0x040, 0x041, 0x042, 0x043, 0x044 => true,
        0x7a0...0x7a5 => true,
        0x007, 0x307, 0x345, 0x346, 0x347, 0xcb1, 0xfb1 => true,
        0x7f0, 0x7f1, 0x7f2, 0x7f3, 0x806, 0x807, 0x809, 0x80a => true,
        0x7c0...0x7cf => true,
        0x7e0, 0x7e1, 0x7e2, 0x800, 0x801, 0x802 => true,
        // mcycle, mcycleh, cycle, cycleh: through the cycle counter
        0xb00, 0xb80, 0xc00, 0xc80 => true,
        else => false,
    };
}

/// Read one (`now`: the virtual time in ns, as the instruction sees it).
pub fn readCsr(s: *State, n: u32, now: u64) u32 {
    return switch (n) {
        0x802 => @truncate(s.cc_user.update(now)),
        0x7e2, 0xb00, 0xc00 => @truncate(s.cc_machine.update(now)),
        0xb80, 0xc80 => @truncate(s.cc_machine.update(now) >> 32),
        0x7c0...0x7cf => s.mhcr[n - 0x7c0],
        0x7e1 => s.mexstatus,
        0x007 => s.utvt,
        0x307 => s.mtvt,
        0x345 => s.mnxti,
        0x346 => s.mintstatus_alt,
        0x347 => s.mintthresh,
        0xcb1 => s.uintstatus,
        0xfb1 => s.mintstatus,
        0x7f1 => s.hwlp_state,
        0x7f2 => s.pie_state,
        0x7f3 => s.dsp[0],
        0x806 => s.dsp[1],
        0x807 => s.dsp[2],
        0x809 => s.dsp[3],
        0x80a => s.dsp[4],
        0x7f0 => s.ext_ill,
        else => 0,
    };
}

pub fn writeCsr(s: *State, n: u32, v: u32, now: u64) void {
    switch (n) {
        0x802 => s.cc_user.cycles = v,
        0x7e2 => s.cc_machine.cycles = v,
        0xb00 => {
            _ = s.cc_machine.update(now);
            s.cc_machine.cycles = (s.cc_machine.cycles & ~@as(u64, 0xffff_ffff)) | v;
        },
        0xb80 => {
            _ = s.cc_machine.update(now);
            s.cc_machine.cycles = (s.cc_machine.cycles & 0xffff_ffff) | @as(u64, v) << 32;
        },
        0x7c0...0x7cf => s.mhcr[n - 0x7c0] = v,
        0x7e1 => s.mexstatus = v,
        0x007 => s.utvt = v,
        0x307 => s.mtvt = v,
        0x345 => s.mnxti = v,
        0x346 => s.mintstatus_alt = v,
        0x347 => s.mintthresh = v & 0xff,
        0xcb1 => s.uintstatus = v,
        0xfb1 => s.mintstatus = v,
        0x7f1 => s.hwlp_state = v & 3,
        0x7f2 => s.pie_state = v & 3,
        0x7f3 => s.dsp[0] = v,
        0x806 => s.dsp[1] = v,
        0x807 => s.dsp[2] = v,
        0x809 => s.dsp[3] = v,
        0x80a => s.dsp[4] = v,
        0x7f0 => s.ext_ill = v,
        else => {},
    }
}

test "the matrix asserts a line by map, enable and priority" {
    var m: IntMatrix = .{};
    m.write(5 * 4, 7); // source 5 -> line 7
    m.setSource(5, true);
    try std.testing.expectEqual(@as(u32, 0), m.lines);
    m.write(ENABLE * 4, 1 << 7);
    // Priority 0 is not below threshold 0: the fork asserts it.
    try std.testing.expectEqual(@as(u32, 1 << 7), m.lines);
    m.write(THRESH * 4, 1);
    try std.testing.expectEqual(@as(u32, 0), m.lines);
    m.write((PRIO_START + 6) * 4, 3);
    try std.testing.expectEqual(@as(u32, 1 << 7), m.lines);
    m.setSource(5, false);
    try std.testing.expectEqual(@as(u32, 0), m.lines);
}

test "the cycle counter carries its remainder" {
    var c: CycleCounter = .{};
    try std.testing.expectEqual(@as(u64, 0), c.update(1000));
    try std.testing.expectEqual(@as(u64, 1), c.update(1010)); // 10 ns = 1.6 cycles
    try std.testing.expectEqual(@as(u64, 3), c.update(1020)); // 1.6 + 1.6 = 3.2
}
