//! What the ESP32-S3 adds around its two LX7 cores (PLAN.md M23, ESP-3),
//! as Espressif's QEMU fork (esp-develop-9.2.2-20261109) has it: the blocks
//! wired to the CPUs themselves, which a peripheral plugin cannot reach --
//!
//!   - the interrupt matrix for both CPUs (hw/xtensa/esp32s3_intc.c): a
//!     0x800-byte block per CPU, a map entry per source (0x200 of them),
//!     the four raw status words at 0x18c of each block; a CPU line is the
//!     OR of the sources mapped to it, forwarded only when it changes;
//!   - RTC_CNTL (hw/misc/esp32s3_rtc_cntl.c): the CPUs' software resets
//!     and stalls, the reset causes and static vector select, the scratch
//!     registers, the RTC time;
//!   - the resets as hw/xtensa/esp32s3.c carries them out: a core resetting
//!     the other resets that core alone, at once, and holds it 20 ms (the
//!     fork's cpu_reset_hold timer); a core resetting itself, or the
//!     digital system's reset, resets the machine -- QEMU's
//!     qemu_system_reset, which resets every device on the system bus
//!     whatever was asked for, while esp32s3_soc_reset resets the cores
//!     asked for and, for the digital system, the interrupt matrix and the
//!     UARTs (on the SoC's own bus). The word at `RESET_SCOPE` tells the
//!     plugins which (1: the peripherals' bus too, 0: not).
//!
//! The CPU-to-CPU interrupts are SYSTEM's (plugins/esp32c3.lua's `system`
//! with `"s3": true`), its lines mapped to sources 79-82 by the machine
//! file. Unlike the ESP32 the APP_CPU runs from power-on (its ROM waits
//! for SYSTEM_CORE_1_CONTROL_1), and the CPUs' clock (CCOUNT's) stays at
//! the core's 40 MHz: the fork's clock-update line does nothing.

const std = @import("std");
const Allocator = std.mem.Allocator;

const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const config = @import("config.zig");
const cpu_mod = @import("cpu.zig");

pub const Cpu = cpu_mod.Core(config.esp32s3).Cpu;

/// Map entries per CPU (ESP32S3_INT_MATRIX_INPUTS); the ones a status
/// word reports (4 words).
pub const SOURCES = 0x200;
const STATUS_SOURCES = 128;
pub const NCPU = 2;

pub const INTC_BASE: u64 = 0x600c_2000;
const INTC_SIZE: u64 = SOURCES * NCPU * 4;
const STATUS_OFF: u64 = 0x18c;
pub const RTC_BASE: u64 = 0x6000_8000;
/// The machine file's word where a reset of the machine says whether the
/// SoC's peripheral bus (the UARTs) is reset as well.
pub const RESET_SCOPE: u64 = 0x7230_0000;
const RTC_SIZE: u64 = 0x200;
/// A matrix entry routing nowhere (INTMATRIX_UNINT_VALUE).
const UNINT = 6;
/// How long a core reset by the other is held (ESP32S3_CPU_RESET_HOLD_NS).
pub const RESET_HOLD_NS: u64 = 20_000_000;

const Reset = struct {
    const poweron: u32 = 1;
    const sw_sys: u32 = 3;
    const sw_cpu: u32 = 12;
};

/// Everything the SoC keeps that a snapshot must hold.
pub const State = extern struct {
    // The interrupt matrix.
    map: [NCPU][SOURCES]u8 = @splat(@splat(UNINT)),
    levels: [SOURCES / 32]u32 = @splat(0),
    out_levels: [NCPU]u32 = @splat(0),
    // RTC_CNTL.
    options0: u32 = 0,
    time_lo: u32 = 0,
    time_hi: u32 = 0,
    time_base_ns: u64 = 0,
    reset_cause: [NCPU]u32 = @splat(Reset.poweron),
    stat_vector_sel: [NCPU]u32 = @splat(1),
    scratch: [8]u32 = @splat(0),
    soc_clk: u32 = 0,
    // esp32s3_rtc_cntl_init: the slow clock RC, the fast clock 8 MHz, the
    // SoC on the crystal.
    rtc_fastclk: u32 = 1,
    rtc_slowclk: u32 = 0,
    slowclk_freq: u32 = 150000,
    sw_cpu_stall: u32 = 0,
    cpu_stall: [NCPU]u32 = @splat(0),
    /// A core reset by the other is held until this clock (the machine's
    /// instruction count; 0 none): the fork's cpu_reset_hold timer.
    hold_until: [NCPU]u64 = @splat(0),
    /// A reset asked for (bit n: CPU n; bit 2: the digital system),
    /// carried out by the core that asked once the clock has moved on.
    reset_req: u32 = 0,
    reset_by: u32 = 0,
    /// The machine reset under way: what it resets (the fork's
    /// requested_reset: bit n CPU n, bit 2 the peripherals' bus).
    requested: u32 = 0,
};

pub const Soc = struct {
    space: *AddressSpace,
    cores: [NCPU]?*Cpu = .{ null, null },
    st: State = .{},
    /// The power-on reset is done (the session's later resets are digital).
    booted: bool = false,

    pub fn create(gpa: Allocator, space: *AddressSpace, primary: *Cpu) !*Soc {
        const self = try gpa.create(Soc);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space };
        self.cores[0] = primary;
        try space.addMmio("intmatrix", INTC_BASE, INTC_SIZE, .{ .ctx = self, .read = matrixRead, .write = matrixWrite });
        try space.addMmio("rtc_cntl", RTC_BASE, RTC_SIZE, .{ .ctx = self, .read = rtcRead, .write = rtcWrite });
        self.reset();
        return self;
    }

    pub fn destroy(self: *Soc, gpa: Allocator) void {
        gpa.destroy(self);
    }

    pub fn addCore(self: *Soc, index: u8, c: *Cpu) void {
        self.cores[index] = c;
    }

    pub fn restoreState(self: *Soc, st: State) void {
        self.st = st;
    }

    /// The machine's power-on reset: RTC_CNTL and the matrix.
    pub fn reset(self: *Soc) void {
        self.st = .{};
        self.matrixReset();
    }

    /// esp32s3_intmatrix_reset_hold: no source asserted, every map entry
    /// 6, the CPUs' lines lowered.
    fn matrixReset(self: *Soc) void {
        const s = &self.st;
        s.levels = @splat(0);
        s.map = @splat(@splat(UNINT));
        for (0..NCPU) |c| {
            s.out_levels[c] = 0;
            if (self.cores[c]) |cpu| for (0..config.esp32s3.extint.len) |i| cpu.setExtint(@intCast(i), false);
        }
    }

    // -- the interrupt matrix ----------------------------------------------

    pub fn irqSink(self: *Soc) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = sourceLine };
    }

    fn sourceLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Soc = @ptrCast(@alignCast(ctx.?));
        self.setSource(irq, level);
    }

    fn levelOf(self: *const Soc, n: usize) bool {
        return self.st.levels[n / 32] & (@as(u32, 1) << @intCast(n % 32)) != 0;
    }

    pub fn setSource(self: *Soc, n: u32, level: bool) void {
        if (n >= SOURCES) return;
        const b = @as(u32, 1) << @intCast(n % 32);
        if (level) self.st.levels[n / 32] |= b else self.st.levels[n / 32] &= ~b;
        for (0..NCPU) |c| self.updateLine(c, self.st.map[c][n]);
    }

    /// esp32s3_intmatrix_update_line.
    fn updateLine(self: *Soc, c: usize, line: u8) void {
        const cpu = self.cores[c] orelse return;
        for (config.esp32s3.extint, 0..) |l, i| {
            if (l != line) continue;
            var level = false;
            for (0..SOURCES) |n| {
                if (self.st.map[c][n] == line and self.levelOf(n)) {
                    level = true;
                    break;
                }
            }
            const bit = @as(u32, 1) << @intCast(line);
            const former = self.st.out_levels[c] & bit != 0;
            if (level != former) {
                self.st.out_levels[c] ^= bit;
                cpu.setExtint(@intCast(i), level);
            }
            return;
        }
    }

    /// The status word an offset is, if any (the same four in both CPUs'
    /// blocks).
    fn statusWord(off: u64) ?u64 {
        const in = off % (SOURCES * 4);
        if (in < STATUS_OFF or in >= STATUS_OFF + 16) return null;
        return (in - STATUS_OFF) / 4;
    }

    fn matrixRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        if (statusWord(off)) |w| {
            var v: u32 = 0;
            for (0..32) |bit| {
                if (self.levelOf(w * 32 + bit)) v |= @as(u32, 1) << @intCast(bit);
            }
            return v;
        }
        const i = off / 4;
        if (i >= SOURCES * NCPU) return 0;
        return self.st.map[i / SOURCES][i % SOURCES];
    }

    fn matrixWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        if (statusWord(off) != null) return;
        const i = off / 4;
        if (i >= SOURCES * NCPU) return;
        const c = i / SOURCES;
        const n = i % SOURCES;
        const old = self.st.map[c][n];
        const new: u8 = @truncate(value & 0x1f);
        self.st.map[c][n] = new;
        if (old != new) {
            self.updateLine(c, old);
            self.updateLine(c, new);
        }
    }

    // -- stalls and holds -------------------------------------------------

    /// esp32s3_update_runstall: held while RTC_CNTL stalls it or a reset
    /// by the other core holds it.
    fn updateStall(self: *Soc, c: usize) void {
        if (self.cores[c]) |cpu| cpu.setStall(self.held(c));
    }

    fn held(self: *Soc, c: usize) bool {
        const s = &self.st;
        return s.cpu_stall[c] != 0 or s.hold_until[c] != 0;
    }

    /// Whether core `c` starts stalled.
    pub fn stalledAtReset(self: *Soc, c: usize) bool {
        return self.st.cpu_stall[c] != 0;
    }

    /// The clock at which core `c`'s hold ends (a deadline of the
    /// machine's), if it is held.
    pub fn holdClock(self: *const Soc, c: usize) ?u64 {
        const h = self.st.hold_until[c];
        return if (h != 0) h else null;
    }

    /// esp32s3_cpu_reset_hold_end at clock `t`: a hold that has run out
    /// lets its core go (unless RTC_CNTL stalls it).
    pub fn tickHolds(self: *Soc, t: u64) void {
        for (0..NCPU) |c| {
            const h = self.st.hold_until[c];
            if (h != 0 and t >= h) {
                self.st.hold_until[c] = 0;
                self.updateStall(c);
            }
        }
    }

    // -- RTC_CNTL -----------------------------------------------------------

    const R = struct {
        const options0 = 0x00;
        const time_update = 0x0c;
        const time0 = 0x10;
        const time1 = 0x14;
        const reset_state = 0x38;
        const store0 = 0x50;
        const clk_conf = 0x74;
        const sw_cpu_stall = 0xbc;
        const store4 = 0xc0;
    };

    fn rtcRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const s = &self.st;
        return switch (off) {
            R.options0 => s.options0,
            R.time_update => 1 << 30,
            R.time0 => s.time_lo,
            R.time1 => s.time_hi,
            R.reset_state => (s.reset_cause[0] & 0x3f) | (s.reset_cause[1] & 0x3f) << 6 |
                (s.stat_vector_sel[1] & 1) << 12 | (s.stat_vector_sel[0] & 1) << 13,
            R.store0, R.store0 + 4, R.store0 + 8, R.store0 + 12 => s.scratch[(off - R.store0) / 4],
            R.clk_conf => (s.soc_clk & 3) << 27 | (s.rtc_fastclk & 1) << 29 | (s.rtc_slowclk & 3) << 30,
            R.sw_cpu_stall => s.sw_cpu_stall,
            R.store4, R.store4 + 4, R.store4 + 8, R.store4 + 12 => s.scratch[(off - R.store4) / 4 + 4],
            else => 0,
        };
    }

    fn rtcWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const s = &self.st;
        var v: u32 = @truncate(value);
        switch (off) {
            R.options0 => {
                if (v & (1 << 31) != 0) {
                    s.reset_cause = @splat(Reset.sw_sys);
                    self.requestReset(7);
                    v &= ~@as(u32, 1 << 31);
                }
                if (v & (1 << 4) != 0) {
                    s.reset_cause[1] = Reset.sw_cpu;
                    self.cpuResetLine(1);
                    v &= ~@as(u32, 1 << 4);
                }
                if (v & (1 << 5) != 0) {
                    s.reset_cause[0] = Reset.sw_cpu;
                    self.cpuResetLine(0);
                    v &= ~@as(u32, 1 << 5);
                }
                s.options0 = v;
                self.rtcUpdateStall();
            },
            R.time_update => if (v & (1 << 31) != 0) {
                const now = self.nowNs();
                const t: u64 = @intCast((@as(u128, now -% s.time_base_ns) * s.slowclk_freq) / std.time.ns_per_s);
                s.time_lo = @truncate(t);
                s.time_hi = @truncate(t >> 32);
            },
            R.reset_state => {
                s.stat_vector_sel[0] = (v >> 13) & 1;
                s.stat_vector_sel[1] = (v >> 12) & 1;
            },
            R.store0, R.store0 + 4, R.store0 + 8, R.store0 + 12 => s.scratch[(off - R.store0) / 4] = v,
            R.clk_conf => {
                s.soc_clk = (v >> 27) & 3;
                s.rtc_fastclk = (v >> 29) & 1;
                s.rtc_slowclk = (v >> 30) & 3;
                const slow = [3]u32{ 150000, 32768, 8000000 / 256 };
                s.slowclk_freq = slow[@min(s.rtc_slowclk, 2)];
            },
            R.sw_cpu_stall => {
                s.sw_cpu_stall = v;
                self.rtcUpdateStall();
            },
            R.store4, R.store4 + 4, R.store4 + 8, R.store4 + 12 => s.scratch[(off - R.store4) / 4 + 4] = v,
            else => {},
        }
    }

    /// A CPU is stalled while its C1 (SW_CPU_STALL) and C0 (OPTIONS0) fields
    /// read 0x86 together.
    fn rtcUpdateStall(self: *Soc) void {
        const s = &self.st;
        const pro = ((s.sw_cpu_stall >> 26) & 0x3f) << 2 | ((s.options0 >> 2) & 3);
        const app = ((s.sw_cpu_stall >> 20) & 0x3f) << 2 | (s.options0 & 3);
        s.cpu_stall[0] = @intFromBool(pro == 0x86);
        s.cpu_stall[1] = @intFromBool(app == 0x86);
        self.updateStall(0);
        self.updateStall(1);
    }

    /// The virtual time now, as the core making the access sees it.
    fn nowNs(self: *Soc) u64 {
        const c = self.space.core;
        const cpu = self.cores[if (c < NCPU) c else 0] orelse self.cores[0].?;
        return cpu.syncedNowNs();
    }

    // -- resets ---------------------------------------------------------------

    /// esp32s3_cpu_reset: core `n`'s reset line. From the other core: that
    /// core alone, now, held for a moment; from itself: the machine's
    /// reset of that core.
    fn cpuResetLine(self: *Soc, n: u32) void {
        const c = self.space.core;
        if (c < NCPU and c != n) {
            const by = self.cores[c] orelse return;
            const at = by.clockAtNs(self.nowNs() + RESET_HOLD_NS);
            self.st.hold_until[n] = at;
            if (self.cores[n]) |cpu| {
                cpu.setStall(true);
                cpu.cpuReset(self.st.stat_vector_sel[n] != 0);
            }
            // timer_mod: a new head of the timers kicks the running core.
            self.space.deadlineArmed(at, null);
            return;
        }
        self.requestReset(@as(u32, 1) << @intCast(n));
    }

    /// qemu_system_reset_request: the core that asked stops; the reset
    /// happens once the clock has moved on (see the core's `beforeBlock`).
    fn requestReset(self: *Soc, what: u32) void {
        const c = self.space.core;
        self.st.reset_req |= what;
        self.st.reset_by = c;
        if (self.cores[if (c < NCPU) c else 0]) |cpu| cpu.waitForReset();
    }

    /// The resets asked for, carried out: true when the machine is reset,
    /// which the session does (every plugin's warm reset, then each core's
    /// `systemReset`) -- every reset that is not one core's of the other.
    pub fn takeResets(self: *Soc) bool {
        const s = &self.st;
        const req = s.reset_req;
        s.reset_req = 0;
        if (req == 0) return false;
        s.requested = req;
        var w: [4]u8 = undefined;
        std.mem.writeInt(u32, &w, @intFromBool(req & 4 != 0), .little);
        self.space.writeBytes(RESET_SCOPE, &w) catch {};
        return true;
    }

    /// esp32s3_soc_reset, for core `c` (the session goes through the cores
    /// from the last to core 0): the peripherals' bus (the matrix) if asked,
    /// the cores asked for; any hold ends, and each core runs or stays
    /// stalled as RTC_CNTL says. RTC_CNTL keeps its state.
    pub fn systemReset(self: *Soc, c: usize) void {
        const s = &self.st;
        if (c == NCPU - 1) {
            if (s.requested & 4 != 0) self.matrixReset();
            s.hold_until = @splat(0);
        }
        if (s.requested & (@as(u32, 1) << @intCast(c)) != 0) {
            if (self.cores[c]) |cpu| cpu.cpuReset(s.stat_vector_sel[c] != 0);
        }
        self.updateStall(c);
        if (c == 0) s.requested = 0;
    }
};
