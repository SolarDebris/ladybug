//! What the ESP32 adds around its two LX6 cores (PLAN.md M23, ESP-2), as
//! Espressif's QEMU fork (esp-develop-9.2.2-20261109) has it: the blocks
//! wired to the CPUs themselves, which a peripheral plugin cannot reach --
//!
//!   - the interrupt matrix for both CPUs (hw/xtensa/esp32_intc.c): 69
//!     sources, each mapped per CPU to one of its interrupts; a CPU line is
//!     the OR of the sources mapped to it, forwarded only when it changes;
//!   - the cross-core interrupts (hw/misc/esp32_crosscore_int.c), sources
//!     24-27;
//!   - DPORT (hw/misc/esp32_dport.c): the APP_CPU's reset, clock gate,
//!     RunStall and boot address, the CPU period select, and each CPU's
//!     flash cache -- DROM0 (0x3f400000) and IRAM0 (0x40000000), 64 pages of
//!     64 KiB through an MMU table, the pages copied from the flash when the
//!     cache is enabled or flushed, an illegal-access trap while disabled;
//!   - RTC_CNTL (hw/misc/esp32_rtc_cntl.c): the CPUs' software resets and
//!     stalls, the reset causes and static vector select, the scratch
//!     registers, the RTC time, the clock selects;
//!   - the clock (esp32_clk_update): the CPUs' rate (CCOUNT's) from
//!     RTC_CNTL's SoC clock and DPORT's period select, and the APB rate the
//!     timers' plugins read from `CLOCK` (word 0 APB Hz, word 1 CPU Hz).
//!
//! The machine file (machines/esp32.json) places the regions these read and
//! write at the addresses below: the flash image, each CPU's cache windows'
//! backing, and the trap regions behind a disabled window.

const std = @import("std");
const Allocator = std.mem.Allocator;

const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const config = @import("config.zig");
const cpu_mod = @import("cpu.zig");

pub const Cpu = cpu_mod.Core(config.esp32).Cpu;

pub const SOURCES = 69;
pub const NCPU = 2;

pub const DPORT_BASE: u64 = 0x3ff0_0000;
/// DPORT's control page (to AES at 0x3ff01000) and the rest of its range
/// past SHA (the MMU tables), to the APB peripherals at 0x3ff40000.
pub const DPORT_LO_SIZE: u64 = 0x1000;
pub const DPORT_HI: u64 = 0x3ff0_4000;
pub const DPORT_HI_SIZE: u64 = 0x3c000;
pub const RTC_BASE: u64 = 0x3ff4_8000;
pub const RTC_SIZE: u64 = 0x140;

/// The flash image (where the SPI flash model reads it, too).
pub const FLASH: u64 = 0x7000_0000;
/// A cache window's backing (CPU c, region r: 0 DROM0, 1 IRAM0), 4 MiB.
pub fn cacheBacking(c: usize, r: usize) u64 {
    return 0x7100_0000 + @as(u64, c) * 0x80_0000 + @as(u64, r) * 0x40_0000;
}
/// What a disabled window reads (QEMU's illegal_access_trap_mem), 4 MiB.
pub fn cacheTrap(c: usize, r: usize) u64 {
    return 0x7400_0000 + (@as(u64, c) * 2 + r) * 0x40_0000;
}
pub const CLOCK: u64 = 0x7230_0000;
/// The windows' guest addresses.
const window_base = [2]u64{ 0x3f40_0000, 0x4000_0000 };
/// What a disabled window reads: DROM0 0xbaadbaad, IRAM0 0.
const ill_retval = [2]u32{ 0xbaadbaad, 0 };
const CACHE_PAGE: u64 = 0x10000;
const PAGES = 64;
const MMU_INVALID: u16 = 0x100;
const MMU_CHANGED: u16 = 0x200;
const MMU_MASK: u16 = 0x1ff;
const SRC_FROM_CPU0 = 24;
const SRC_CACHE_IA = 68;
/// A matrix entry routing nowhere (INTMATRIX_UNINT_VALUE).
const UNINT = 6;

const Reset = struct {
    const poweron: u32 = 1;
    const sw_sys: u32 = 3;
    const sw_cpu: u32 = 12;
};

/// Everything the SoC keeps that a snapshot must hold.
pub const State = extern struct {
    // The interrupt matrix.
    map: [NCPU][SOURCES]u8 = @splat(@splat(UNINT)),
    _pad0: [2]u8 = @splat(0),
    levels: [3]u32 = @splat(0),
    out_levels: [NCPU]u32 = @splat(0),
    // DPORT.
    appcpu_reset: u32 = 1,
    appcpu_clkgate: u32 = 0,
    appcpu_stall: u32 = 0,
    appcpu_boot_addr: u32 = 0,
    cpuperiod_sel: u32 = 0,
    cache_ctrl: [NCPU]u32 = @splat(0),
    cache_ctrl1: [NCPU]u32 = @splat(0),
    ill_trap_en_reg: u32 = 0,
    slave_spi_config: u32 = 0,
    mmu: [NCPU][2][PAGES]u16 = @splat(@splat(@splat(MMU_CHANGED))),
    enabled: [NCPU][2]u8 = @splat(@splat(0)),
    ill_trap_en: [NCPU][2]u8 = @splat(@splat(0)),
    ill_status: [NCPU][2]u8 = @splat(@splat(0)),
    // RTC_CNTL.
    options0: u32 = 0,
    time_lo: u32 = 0,
    time_hi: u32 = 0,
    time_base_ns: u64 = 0,
    reset_cause: [NCPU]u32 = @splat(Reset.poweron),
    stat_vector_sel: [NCPU]u32 = @splat(1),
    scratch: [8]u32 = @splat(0),
    soc_clk: u32 = 0,
    rtc_fastclk: u32 = 1,
    rtc_slowclk: u32 = 0,
    slowclk_freq: u32 = 150000,
    sw_cpu_stall: u32 = 0,
    cpu_stall: [NCPU]u32 = @splat(0),
    // The clock: the APB rate the timers see (QEMU's "apb_freq" properties:
    // 80 MHz for the FRC timers, 40 MHz for the timer groups until the first
    // clock update), the CPU rate.
    apb_hz: u32 = 0,
    cpu_hz: u32 = 40_000_000,
    /// A reset asked for (bit n: CPU n; bit 2: the digital system),
    /// carried out by the core that asked once the clock has moved on.
    reset_req: u32 = 0,
    reset_by: u32 = 0,
};

pub const Soc = struct {
    space: *AddressSpace,
    cores: [NCPU]?*Cpu = .{ null, null },
    st: State = .{},
    /// The cache windows' alias regions (CPU c, region r), by index in the
    /// address space; null when the machine has none.
    windows: [NCPU][2]?usize = @splat(@splat(null)),
    /// The power-on reset is done (the session's later resets are digital).
    booted: bool = false,

    pub fn create(gpa: Allocator, space: *AddressSpace, primary: *Cpu) !*Soc {
        const self = try gpa.create(Soc);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space };
        self.cores[0] = primary;
        for (0..2) |r| {
            var k: usize = 0;
            while (k < CACHE_PAGE) : (k += 4) std.mem.writeInt(u32, ill_pages[r][k..][0..4], ill_retval[r], .little);
        }
        try space.addMmio("dport", DPORT_BASE, DPORT_LO_SIZE, .{ .ctx = self, .read = dportRead, .write = dportWrite });
        try space.addMmio("dport-hi", DPORT_HI, DPORT_HI_SIZE, .{ .ctx = self, .read = dportHiRead, .write = dportHiWrite });
        try space.addMmio("rtc_cntl", RTC_BASE, RTC_SIZE, .{ .ctx = self, .read = rtcRead, .write = rtcWrite });
        for (0..NCPU) |c| for (0..2) |r| {
            // A trap region stands behind each window the machine has.
            const name = window_names[c][r];
            for (space.regions.items, 0..) |reg, i| {
                if (std.mem.eql(u8, reg.name, name) and reg.kind == .alias) self.windows[c][r] = i;
            }
            if (self.windows[c][r] != null) {
                try space.addMmio(trap_names[c][r], cacheTrap(c, r), PAGES * CACHE_PAGE, .{ .ctx = &trap_ctx[c][r], .read = trapRead, .write = trapWrite });
            }
        };
        self.reset();
        return self;
    }

    pub fn destroy(self: *Soc, gpa: Allocator) void {
        gpa.destroy(self);
    }

    pub fn addCore(self: *Soc, index: u8, c: *Cpu) void {
        self.cores[index] = c;
    }

    /// A snapshot's state back: the windows pointed as it had them.
    pub fn restoreState(self: *Soc, st: State) void {
        owner = self;
        self.st = st;
        for (0..NCPU) |c| for (0..2) |r| self.retarget(c, r);
        self.writeClock();
    }

    const window_names = [NCPU][2][]const u8{ .{ "cpu0-drom0", "cpu0-iram0" }, .{ "cpu1-drom0", "cpu1-iram0" } };
    const trap_names = [NCPU][2][]const u8{ .{ "cpu0-drom0-ill", "cpu0-iram0-ill" }, .{ "cpu1-drom0-ill", "cpu1-iram0-ill" } };

    /// The trap regions' callbacks find the SoC through `owner` (one SoC
    /// per process is all a machine has).
    const TrapCtx = struct { c: u8, r: u8 };
    var trap_ctx: [NCPU][2]TrapCtx = .{ .{ .{ .c = 0, .r = 0 }, .{ .c = 0, .r = 1 } }, .{ .{ .c = 1, .r = 0 }, .{ .c = 1, .r = 1 } } };
    var owner: ?*Soc = null;
    /// A page of each window's trap value, what an invalid MMU entry maps.
    var ill_pages: [2][CACHE_PAGE]u8 = undefined;

    /// The machine's reset (esp32_soc_reset with everything requested):
    /// RTC_CNTL, the peripherals' DPORT and matrix.
    pub fn reset(self: *Soc) void {
        owner = self;
        self.st = .{};
        self.rtcClockInit();
        self.digitalReset();
        self.writeClock();
    }

    /// The digital system's reset (DPORT and the matrix; RTC_CNTL keeps).
    pub fn digitalReset(self: *Soc) void {
        const s = &self.st;
        s.appcpu_boot_addr = 0;
        s.appcpu_clkgate = 0;
        s.appcpu_reset = 1;
        s.appcpu_stall = 0;
        s.ill_trap_en_reg = 0;
        for (0..NCPU) |c| for (0..2) |r| {
            s.mmu[c][r] = @splat(MMU_CHANGED);
            s.ill_trap_en[c][r] = 0;
            s.ill_status[c][r] = 0;
        };
        // esp32_intmatrix_reset_hold: no source asserted, every map to 6,
        // the CPUs' lines lowered.
        s.levels = @splat(0);
        s.map = @splat(@splat(UNINT));
        for (0..NCPU) |c| {
            s.out_levels[c] = 0;
            if (self.cores[c]) |cpu| for (0..config.esp32.extint.len) |i| cpu.setExtint(@intCast(i), false);
        }
        self.updateStall(1);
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

    /// esp32_intmatrix_update_line: a CPU line is the OR of the sources
    /// mapped to it; only a change is forwarded, and only to an external
    /// interrupt of the core (6, say, is none).
    fn updateLine(self: *Soc, c: usize, line: u8) void {
        const cpu = self.cores[c] orelse return;
        for (config.esp32.extint, 0..) |l, i| {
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

    fn matrixRead(self: *const Soc, off: u64) u32 {
        const i = off / 4;
        if (i >= SOURCES * NCPU) return 0;
        return self.st.map[i / SOURCES][i % SOURCES];
    }

    fn matrixWrite(self: *Soc, off: u64, v: u32) void {
        const i = off / 4;
        if (i >= SOURCES * NCPU) return;
        const c = i / SOURCES;
        const n = i % SOURCES;
        const old = self.st.map[c][n];
        const new: u8 = @truncate(v & 0x1f);
        self.st.map[c][n] = new;
        if (old != new) {
            self.updateLine(c, old);
            self.updateLine(c, new);
        }
    }

    /// INTR_STATUS_0..2 (PRO), then the same for APP: the sources' levels.
    fn statusRead(self: *const Soc, off: u64) u32 {
        const word = (off / 4) % 3;
        var v: u32 = 0;
        for (0..32) |bit| {
            const n = word * 32 + bit;
            if (n < SOURCES and self.levelOf(n)) v |= @as(u32, 1) << @intCast(bit);
        }
        return v;
    }

    // -- DPORT --------------------------------------------------------------

    const A = struct {
        const appcpu_reset = 0x2c;
        const appcpu_clk = 0x30;
        const appcpu_runstall = 0x34;
        const appcpu_boot_addr = 0x38;
        const cpu_per_conf = 0x3c;
        const pro_cache_ctrl = 0x40;
        const pro_cache_ctrl1 = 0x44;
        const app_cache_ctrl = 0x58;
        const app_cache_ctrl1 = 0x5c;
        const slave_spi_config = 0xc8;
        const crosscore = 0xdc;
        const status = 0xec;
        const matrix = 0x104;
        const matrix_end = 0x104 + SOURCES * NCPU * 4;
        const pro_dcache_dbug0 = 0x3f0;
        const pro_dcache_dbug3 = 0x3fc;
        const app_dcache_dbug0 = 0x418;
        const app_dcache_dbug3 = 0x424;
        const cache_ia_int_en = 0x5a0;
        const mmu_pro = 0x10000;
        const mmu_app = 0x12000;
    };

    fn dportRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const s = &self.st;
        if (off >= A.crosscore and off < A.status) return 0;
        if (off >= A.status and off < A.matrix) return self.statusRead(off - A.status);
        if (off >= A.matrix and off < A.matrix_end) return self.matrixRead(off - A.matrix);
        return switch (off) {
            A.appcpu_reset => s.appcpu_reset,
            A.appcpu_clk => s.appcpu_clkgate,
            A.appcpu_runstall => s.appcpu_stall,
            A.appcpu_boot_addr => s.appcpu_boot_addr,
            A.cpu_per_conf => s.cpuperiod_sel,
            A.pro_cache_ctrl => s.cache_ctrl[0],
            A.pro_cache_ctrl1 => s.cache_ctrl1[0],
            A.app_cache_ctrl => s.cache_ctrl[1],
            A.app_cache_ctrl1 => s.cache_ctrl1[1],
            // In the idle state.
            A.pro_dcache_dbug0, A.app_dcache_dbug0 => 1 << 7,
            A.cache_ia_int_en => s.ill_trap_en_reg,
            A.pro_dcache_dbug3 => @as(u32, s.ill_status[0][0]) << 14 | @as(u32, s.ill_status[0][1]) << 13,
            A.app_dcache_dbug3 => @as(u32, s.ill_status[1][0]) << 14 | @as(u32, s.ill_status[1][1]) << 13,
            A.slave_spi_config => s.slave_spi_config,
            else => 0,
        };
    }

    fn dportWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const s = &self.st;
        var v: u32 = @truncate(value);
        if (off >= A.crosscore and off < A.status) {
            self.setSource(@intCast(SRC_FROM_CPU0 + (off - A.crosscore) / 4), v & 1 != 0);
            return;
        }
        if (off >= A.status and off < A.matrix) return;
        if (off >= A.matrix and off < A.matrix_end) return self.matrixWrite(off - A.matrix, v);
        switch (off) {
            A.appcpu_reset => {
                const old = s.appcpu_reset;
                s.appcpu_reset = v & 1;
                // A pulse of the APP_CPU's reset line (esp32_cpu_reset, n 1).
                if (old != 0 and s.appcpu_reset == 0) self.requestCpuReset(1);
            },
            A.appcpu_clk => {
                s.appcpu_clkgate = v & 1;
                self.updateStall(1);
            },
            A.appcpu_runstall => {
                s.appcpu_stall = v & 1;
                self.updateStall(1);
            },
            A.appcpu_boot_addr => s.appcpu_boot_addr = v,
            A.cpu_per_conf => {
                // The fork wires RTC_CNTL's clk-update line where DPORT's
                // belongs (esp32.c connects rtc_cntl's twice), so this pulse
                // goes nowhere: the period select acts at the next CLK_CONF
                // write.
                s.cpuperiod_sel = v & 3;
            },
            A.pro_cache_ctrl, A.app_cache_ctrl => {
                const c: usize = if (off == A.pro_cache_ctrl) 0 else 1;
                if (v & (1 << 4) != 0) {
                    v |= 1 << 5;
                    v &= ~@as(u32, 1 << 4);
                    for (0..2) |r| {
                        for (&s.mmu[c][r]) |*e| e.* |= MMU_CHANGED;
                        self.cacheSync(c, r);
                    }
                }
                const old = s.cache_ctrl[c];
                s.cache_ctrl[c] = v;
                if (v != old) self.cacheStateUpdate(c);
            },
            A.pro_cache_ctrl1, A.app_cache_ctrl1 => {
                const c: usize = if (off == A.pro_cache_ctrl1) 0 else 1;
                const old = s.cache_ctrl1[c];
                s.cache_ctrl1[c] = v;
                if (v != old) self.cacheStateUpdate(c);
            },
            A.cache_ia_int_en => {
                s.ill_trap_en_reg = v;
                s.ill_trap_en[0][0] = @intFromBool(v & (1 << 14) != 0);
                s.ill_trap_en[0][1] = @intFromBool(v & (1 << 15) != 0);
                s.ill_trap_en[1][0] = @intFromBool(v & (1 << 0) != 0);
                s.ill_trap_en[1][1] = @intFromBool(v & (1 << 1) != 0);
            },
            A.slave_spi_config => s.slave_spi_config = v,
            else => {},
        }
    }

    /// DPORT past SHA: the MMU tables (DROM0's 64 entries, then IRAM0's, for
    /// the PRO_CPU at 0x3ff10000 and the APP_CPU at 0x3ff12000).
    fn mmuSlot(off: u64) ?struct { c: usize, r: usize, i: usize } {
        const a = off + (DPORT_HI - DPORT_BASE);
        inline for (.{ A.mmu_pro, A.mmu_app }, 0..) |base, c| {
            if (a >= base and a < base + 2 * PAGES * 4) {
                const k = (a - base) / 4;
                return .{ .c = c, .r = k / PAGES, .i = k % PAGES };
            }
        }
        return null;
    }

    fn dportHiRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const m = mmuSlot(off) orelse return 0;
        return self.st.mmu[m.c][m.r][m.i] & MMU_MASK;
    }

    fn dportHiWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = size;
        const self: *Soc = @ptrCast(@alignCast(ctx));
        const m = mmuSlot(off) orelse return;
        const e = &self.st.mmu[m.c][m.r][m.i];
        const v: u16 = @truncate(value);
        // set_mmu_entry compares with the entry as kept, its flag too.
        if (value != e.*) e.* = (v & MMU_MASK) | MMU_CHANGED;
    }

    /// esp32_cache_state_update: each window on while the cache is and its
    /// mask bit is clear; turned on, its changed pages are brought in.
    fn cacheStateUpdate(self: *Soc, c: usize) void {
        const s = &self.st;
        const on = s.cache_ctrl[c] & (1 << 3) != 0;
        const masks = [2]u32{ 1 << 4, 1 << 0 };
        for (0..2) |r| {
            const en = on and s.cache_ctrl1[c] & masks[r] == 0;
            if (s.enabled[c][r] == 0 and en) self.cacheSync(c, r);
            if (@intFromBool(en) != s.enabled[c][r]) {
                s.enabled[c][r] = @intFromBool(en);
                self.retarget(c, r);
            }
        }
    }

    /// Point window (c, r) at its pages, or at the trap while disabled.
    fn retarget(self: *Soc, c: usize, r: usize) void {
        const idx = self.windows[c][r] orelse return;
        const reg = &self.space.regions.items[idx];
        const off = reg.base - window_base[r];
        const base = if (self.st.enabled[c][r] != 0) cacheBacking(c, r) else cacheTrap(c, r);
        reg.kind = .{ .alias = base + off };
        self.space.tlb.flush();
    }

    /// esp32_cache_data_sync: each changed page of the window is read from
    /// the flash (an invalid entry fills it with the trap's value).
    fn cacheSync(self: *Soc, c: usize, r: usize) void {
        const s = &self.st;
        for (0..PAGES) |i| {
            const e = s.mmu[c][r][i];
            if (e & MMU_CHANGED == 0) continue;
            const ent = e & MMU_MASK;
            const at = cacheBacking(c, r) + i * CACHE_PAGE;
            if (ent & MMU_INVALID != 0) {
                self.space.writeBytes(at, &ill_pages[r]) catch {};
            } else if (self.space.hostSlice(FLASH + @as(u64, ent) * CACHE_PAGE, CACHE_PAGE)) |src| {
                self.space.writeBytes(at, src) catch {};
            } else |_| {}
            s.mmu[c][r][i] &= ~MMU_CHANGED;
        }
    }

    fn trapRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        const t: *TrapCtx = @ptrCast(@alignCast(ctx));
        const self = owner orelse return 0;
        const rv = ill_retval[t.r];
        const both = @as(u64, rv) | (@as(u64, rv) << 32);
        const shifted = both >> @intCast((off % 4) * 8);
        const mask: u64 = if (size >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size * 8)) - 1;
        if (self.st.ill_trap_en[t.c][t.r] != 0) {
            self.st.ill_status[t.c][t.r] = 1;
            self.setSource(SRC_CACHE_IA, true);
        }
        return shifted & mask;
    }

    fn trapWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = ctx;
        _ = off;
        _ = size;
        _ = value;
    }

    /// The APP_CPU's stall line (esp32_cpu_stall) or the PRO_CPU's.
    fn updateStall(self: *Soc, c: usize) void {
        const s = &self.st;
        const stall = if (c == 0) s.cpu_stall[0] != 0 else s.cpu_stall[1] != 0 or s.appcpu_stall != 0 or s.appcpu_clkgate == 0;
        if (self.cores[c]) |cpu| cpu.setStall(stall);
    }

    /// Whether core `c` starts stalled (the APP_CPU's clock gate is off out
    /// of reset).
    pub fn stalledAtReset(self: *const Soc, c: usize) bool {
        const s = &self.st;
        return if (c == 0) s.cpu_stall[0] != 0 else s.cpu_stall[1] != 0 or s.appcpu_stall != 0 or s.appcpu_clkgate == 0;
    }

    // -- RTC_CNTL -----------------------------------------------------------

    const R = struct {
        const options0 = 0x00;
        const time_update = 0x0c;
        const time0 = 0x10;
        const time1 = 0x14;
        const reset_state = 0x34;
        const store0 = 0x4c;
        const clk_conf = 0x70;
        const sw_cpu_stall = 0xac;
        const store4 = 0xb0;
    };

    fn rtcClockInit(self: *Soc) void {
        const s = &self.st;
        s.rtc_slowclk = 0;
        s.rtc_fastclk = 1;
        s.soc_clk = 0;
        s.slowclk_freq = 150000;
        s.apb_hz = 0; // the devices' own defaults until the first update
        s.cpu_hz = 40_000_000;
    }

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
                    self.requestReset(4);
                    v &= ~@as(u32, 1 << 31);
                }
                if (v & (1 << 4) != 0) {
                    s.reset_cause[1] = Reset.sw_cpu;
                    self.requestCpuReset(1);
                    v &= ~@as(u32, 1 << 4);
                }
                if (v & (1 << 5) != 0) {
                    s.reset_cause[0] = Reset.sw_cpu;
                    self.requestCpuReset(0);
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
                self.clockUpdate();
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

    // -- the clock ------------------------------------------------------------

    /// The virtual time now, as the core making the access sees it.
    fn nowNs(self: *Soc) u64 {
        const c = self.space.core;
        const cpu = self.cores[if (c < NCPU) c else 0] orelse self.cores[0].?;
        return cpu.syncedNowNs();
    }

    /// esp32_clk_update: the APB rate (80 MHz on the PLL, else the 40 MHz
    /// crystal) and the CPUs' (PLL: APB times 1, 2 or 3 by the period
    /// select), each core's CCOUNT rebased to it.
    fn clockUpdate(self: *Soc) void {
        const s = &self.st;
        const mul = [4]u32{ 1, 2, 3, 3 };
        var apb: u32 = 40_000_000;
        var cpu_hz: u32 = 40_000_000;
        if (s.soc_clk == 1) {
            apb = 80_000_000;
            cpu_hz = mul[s.cpuperiod_sel] * apb;
        }
        s.apb_hz = apb;
        const now = self.nowNs();
        s.cpu_hz = cpu_hz;
        for (self.cores) |co| if (co) |cpu| cpu.setClockHz(cpu_hz, now);
        self.writeClock();
    }

    /// The rates the timers' plugins read (0 APB: their defaults).
    fn writeClock(self: *Soc) void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u32, b[0..4], self.st.apb_hz, .little);
        std.mem.writeInt(u32, b[4..8], self.st.cpu_hz, .little);
        self.space.writeBytes(CLOCK, &b) catch {};
    }

    // -- resets ---------------------------------------------------------------

    /// esp32_cpu_reset: CPU `c` reset, its cause SW_CPU_RESET.
    fn requestCpuReset(self: *Soc, c: u32) void {
        self.st.reset_cause[c] = Reset.sw_cpu;
        self.requestReset(@as(u32, 1) << @intCast(c));
    }

    /// qemu_system_reset_request: the core that asked stops; the reset
    /// happens once the clock has moved on (see the core's `beforeBlock`).
    fn requestReset(self: *Soc, what: u32) void {
        const c = self.space.core;
        self.st.reset_req |= what;
        self.st.reset_by = c;
        if (self.cores[if (c < NCPU) c else 0]) |cpu| cpu.waitForReset();
    }

    /// The resets asked for, carried out (esp32_soc_reset for what was
    /// requested): true if the digital system is to be reset as well, which
    /// the session does (the peripherals' plugins, then each core).
    pub fn takeResets(self: *Soc) bool {
        const s = &self.st;
        const req = s.reset_req;
        s.reset_req = 0;
        if (req & 4 != 0) return true;
        for (0..NCPU) |c| {
            if (req & (@as(u32, 1) << @intCast(c)) == 0) continue;
            if (self.cores[c]) |cpu| cpu.cpuReset(s.stat_vector_sel[c] != 0);
        }
        return false;
    }

    /// The session's reset of the machine as a digital reset asked for it:
    /// DPORT, the matrix and the cores; RTC_CNTL keeps its state.
    pub fn systemReset(self: *Soc, c: usize) void {
        if (c == 0) {
            self.digitalReset();
            for (&self.st.ill_status) |*x| x.* = @splat(0);
        }
        if (self.cores[c]) |cpu| {
            cpu.cpuReset(self.st.stat_vector_sel[c] != 0);
            cpu.setStall(self.stalledAtReset(c));
        }
    }
};
