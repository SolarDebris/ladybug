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
const Mpu = @import("mpu.zig").Mpu;

/// Exceptions ladybug tracks: the 16 system exceptions and up to 240 IRQs.
pub const NUM_EXCEPTIONS = 256;
/// With the Security Extension, the Non-secure instance of a banked system
/// exception `n` (MemManage, UsageFault, SVCall, DebugMonitor, PendSV,
/// SysTick) is tracked as `NS_BASE + n`; everything else, and the Secure
/// instances, by exception number. The IPSR only ever shows the number.
pub const NS_BASE = NUM_EXCEPTIONS;
pub const NUM_IDS = NUM_EXCEPTIONS + 16;
const Set = std.StaticBitSet(NUM_IDS);

pub const RESET = 1;
pub const NMI = 2;
pub const HARDFAULT = 3;
pub const MEMMANAGE = 4;
pub const BUSFAULT = 5;
pub const USAGEFAULT = 6;
pub const SECUREFAULT = 7;
pub const SVCALL = 11;
pub const PENDSV = 14;
pub const SYSTICK = 15;
pub const IRQ0 = 16;

pub const SCS_BASE: u32 = 0xe000_e000;
pub const SCS_SIZE: u32 = 0x1000;

pub const AIRCR_SYSRESETREQS: u32 = 1 << 3;
pub const AIRCR_BFHFNMINS: u32 = 1 << 13;
pub const AIRCR_PRIS: u32 = 1 << 14;

/// Is system exception `n` banked between the Security states?
pub fn isBanked(n: u32) bool {
    return switch (n) {
        MEMMANAGE, USAGEFAULT, SVCALL, 12, PENDSV, SYSTICK => true,
        else => false,
    };
}

/// The exception number of an NVIC id (see `NS_BASE`).
pub fn excNumber(id: u32) u32 {
    return if (id >= NS_BASE) id - NS_BASE else id;
}

/// PRIMASK, FAULTMASK and BASEPRI of both Security states: index 0 is
/// Non-secure, 1 Secure (or the only bank, without the Security Extension).
pub const Masks = struct {
    primask: [2]u32 = .{ 0, 0 },
    faultmask: [2]u32 = .{ 0, 0 },
    basepri: [2]u32 = .{ 0, 0 },

    pub fn single(primask: u32, faultmask: u32, basepri: u32) Masks {
        return .{ .primask = .{ 0, primask }, .faultmask = .{ 0, faultmask }, .basepri = .{ 0, basepri } };
    }
};

/// The Implementation Defined Attribution Unit: the SoC's fixed security map
/// under the SAU.
pub const Idau = union(enum) {
    /// No IDAU: the SAU alone decides.
    none,
    /// Arm's SSE-200/SSE-300 subsystems (MPS2 AN505/AN521, MPS3 AN547):
    /// address bit 28 set is Secure; `nsc` (the security controller's
    /// NSCCFG) makes the Secure code (bit 0: 0x1xxxxxxx) or RAM (bit 1:
    /// 0x3xxxxxxx) region Non-secure callable; the system space is exempt.
    armsse: struct { nsc: u2 = 0 },

    pub const Answer = struct { region: ?u8 = null, exempt: bool = false, ns: bool = true, nsc: bool = true };

    pub fn check(self: Idau, addr: u32) Answer {
        return switch (self) {
            .none => .{},
            .armsse => |c| blk: {
                const region: u8 = @intCast(addr >> 28);
                break :blk .{
                    .region = region,
                    .exempt = addr & 0xeff0_0000 == 0xe000_0000,
                    .ns = region & 1 == 0,
                    .nsc = (region == 1 and c.nsc & 1 != 0) or (region == 3 and c.nsc & 2 != 0),
                };
            },
        };
    }
};

/// Addresses the architecture exempts from security attribution.
fn sauExempt(addr: u32, fetch: bool) bool {
    return (fetch and addr >= 0xe000_0000) or
        (addr >= 0xe000_0000 and addr <= 0xe000_2fff) or
        (addr >= 0xe000_e000 and addr <= 0xe000_efff) or
        (addr >= 0xe002_e000 and addr <= 0xe002_efff) or
        (addr >= 0xe004_0000 and addr <= 0xe004_1fff) or
        (addr >= 0xe00f_f000 and addr <= 0xe00f_ffff);
}

/// The answer of a security lookup (DDI 0553 SAttributes): Non-secure or
/// Non-secure callable (neither means Secure), the SAU and IDAU regions
/// for TT, and whether the address was exempt.
pub const Attribution = struct {
    ns: bool = false,
    nsc: bool = false,
    exempt: bool = false,
    srvalid: bool = false,
    sregion: u8 = 0,
    irvalid: bool = false,
    iregion: u8 = 0,
};

pub const FPCCR_RESET: u32 = 0xc000_0000;
pub const FPCCR_ASPEN: u32 = 1 << 31;
pub const FPCCR_LSPEN: u32 = 1 << 30;
pub const FPCCR_LSPACT: u32 = 1 << 0;
// Who a lazily reserved FP context belongs to, and which faults it could
// take (UpdateFPCCR): USER, S, THREAD, and the RDY bits.
pub const FPCCR_USER: u32 = 1 << 1;
pub const FPCCR_S: u32 = 1 << 2;
pub const FPCCR_THREAD: u32 = 1 << 3;
pub const FPCCR_HFRDY: u32 = 1 << 4;
pub const FPCCR_MMRDY: u32 = 1 << 5;
pub const FPCCR_BFRDY: u32 = 1 << 6;
pub const FPCCR_SFRDY: u32 = 1 << 7;
pub const FPCCR_MONRDY: u32 = 1 << 8;
pub const FPCCR_UFRDY: u32 = 1 << 10;
/// The bits of FPCCR a write sets (QEMU's nvic_writel): ARMv7-M's; ARMv8-M's
/// from Secure state, all but RES0 (25:11); and without the Security
/// Extension, where S, SFRDY, TS, CLRONRETS and LSPENS are RAZ/WI.
pub const FPCCR_V7_BITS: u32 = 0xc000_017b;
pub const FPCCR_V8_BITS: u32 = 0xfc00_07ff;
pub const FPCCR_V8_NS_BITS: u32 = 0xd000_077b;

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
pub const Effect = enum { none, reset_request, sau_changed, mpu_changed };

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

    // The banked registers. Without the Security Extension there is one
    // bank, these plain fields; with it they are the Secure bank and the
    // `_ns` fields below the Non-secure one.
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
    /// No Main Extension -- ARMv6-M, or ARMv8-M Baseline: no configurable
    /// faults or fault status registers, no PRIGROUP, no STIR, a read-only
    /// CCR.
    v6m: bool = false,
    /// ARMv8-M: STKALIGN is RES1, IABR and ITNS exist on Baseline too.
    v8m: bool = false,
    /// The Security Extension: banked registers, the SAU, ITNS, and the
    /// Non-secure alias of the SCS.
    security: bool = false,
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

    // -- the Security Extension --
    vtor_ns: u32 = 0,
    prigroup_ns: u3 = 0,
    scr_ns: u32 = 0,
    ccr_ns: u32 = 1 << 9,
    shcsr_ns: u32 = 0,
    /// The Non-secure MMFSR and UFSR (the BFSR is shared, in `cfsr`).
    cfsr_ns: u32 = 0,
    mmfar_ns: u32 = 0,
    cpacr_ns: u32 = 0,
    /// Priorities of the Non-secure instances of the banked exceptions.
    prio_ns: [16]u8 = @splat(0),
    /// The Non-secure SysTick (the Cortex-M33 has one per state).
    systick_ns: SysTick = .{},
    /// AIRCR's Secure-only bits: SYSRESETREQS (3), BFHFNMINS (13), PRIS (14).
    aircr_s: u32 = 0,
    /// NSACR: Non-secure access to CP10/CP11.
    nsacr: u32 = 0,
    /// IRQs that target Non-secure state.
    itns: Set = .initEmpty(),
    sau_regions: u8 = 8,
    sau_ctrl: u32 = 0,
    sau_rnr: u32 = 0,
    sau_rbar: [8]u32 = @splat(0),
    sau_rlar: [8]u32 = @splat(0),
    sfsr: u32 = 0,
    sfar: u32 = 0,
    /// The MPU (PLAN.md M33 FT-2): none (zero regions) unless the core
    /// has one.
    mpu: Mpu = .{},

    /// Back to power-on, keeping the configuration (IRQ count, priority
    /// bits) and the vector table base the machine was built with.
    /// Make a restored NVIC self-consistent, whatever bytes it came from
    /// (a snapshot file is not to be trusted): the bit sets' padding bits
    /// clear -- `initEmpty` guarantees that and the lookups rely on it --
    /// and the IRQ count within the architecture's range.
    pub fn sanitize(self: *Nvic) void {
        for ([_]*Set{ &self.enabled, &self.pending, &self.active, &self.level, &self.itns }) |set| {
            var i: usize = NUM_IDS;
            while (i < @bitSizeOf(Set.MaskInt) * set.masks.len) : (i += 1) {
                const word = i / @bitSizeOf(Set.MaskInt);
                const bit = i % @bitSizeOf(Set.MaskInt);
                set.masks[word] &= ~(@as(Set.MaskInt, 1) << @intCast(bit));
            }
        }
        if (self.num_irq > NUM_EXCEPTIONS - IRQ0) self.num_irq = NUM_EXCEPTIONS - IRQ0;
        if (self.sau_regions > self.sau_rbar.len) self.sau_regions = @intCast(self.sau_rbar.len);
        self.mpu.sanitize();
    }

    pub fn reset(self: *Nvic, vtor: u32) void {
        self.* = .{
            .num_irq = self.num_irq,
            .prio_mask = self.prio_mask,
            .vtor = vtor,
            .cpuid = self.cpuid,
            .v6m = self.v6m,
            .v8m = self.v8m,
            .security = self.security,
            .sau_regions = self.sau_regions,
            .has_vtor = self.has_vtor,
            .has_systick = self.has_systick,
            .has_fpu = self.has_fpu,
            .mvfr = self.mvfr,
            .mpu = blk: {
                var m = self.mpu;
                m.reset();
                break :blk m;
            },
            // ARMv8-M: STKALIGN and NONBASETHRDENA are RES1.
            .ccr = if (self.v6m) V6M_CCR | @intFromBool(self.v8m) else if (self.v8m) (1 << 9) | 1 else 1 << 9,
            .ccr_ns = if (self.v6m) V6M_CCR | @intFromBool(self.v8m) else if (self.v8m) (1 << 9) | 1 else 1 << 9,
        };
    }

    fn bfhfnmins(self: *const Nvic) bool {
        return self.aircr_s & AIRCR_BFHFNMINS != 0;
    }

    fn pris(self: *const Nvic) bool {
        return self.aircr_s & AIRCR_PRIS != 0;
    }

    /// Is `id` an exception (or a Non-secure instance of one) this NVIC has?
    fn valid(self: *const Nvic, id: u32) bool {
        if (id >= NS_BASE) return self.security and id < NUM_IDS and isBanked(id - NS_BASE);
        return id < IRQ0 + self.num_irq and id < NUM_EXCEPTIONS;
    }

    pub fn pend(self: *Nvic, id: u32) void {
        if (self.valid(id)) self.pending.set(id);
    }

    /// The exception `n`, banked for Security state `secure`: the id the
    /// NVIC tracks it by.
    pub fn idFor(self: *const Nvic, n: u32, secure: bool) u32 {
        if (self.security and !secure and isBanked(n)) return NS_BASE + n;
        return n;
    }

    /// Does exception `id` target Secure state? (Always, in effect, without
    /// the Security Extension: there is only the one bank.)
    pub fn targetsSecure(self: *const Nvic, id: u32) bool {
        if (!self.security) return true;
        if (id >= NS_BASE) return false;
        if (id >= IRQ0) return !self.itns.isSet(id);
        return switch (id) {
            NMI, HARDFAULT, BUSFAULT => !self.bfhfnmins(),
            else => true,
        };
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

    /// The configured or fixed priority of exception `id`. With AIRCR.PRIS
    /// set, a configurable priority of a Non-secure exception is squeezed
    /// into the lower half of the range.
    pub fn priority(self: *const Nvic, id: u32) i16 {
        // An id outside the table (only reachable from a corrupt restore
        // that `sanitize` did not catch) has the lowest priority there is.
        if (id >= NUM_IDS) return std.math.maxInt(i16);
        const raw: i16 = switch (id) {
            RESET => -3,
            NMI => -2,
            HARDFAULT => if (self.security and self.bfhfnmins()) -3 else -1,
            else => if (id >= NS_BASE) self.prio_ns[id - NS_BASE] & self.prio_mask else self.prio[id] & self.prio_mask,
        };
        if (raw >= 0 and self.security and self.pris() and !self.targetsSecure(id)) return (raw >> 1) | 0x80;
        return raw;
    }

    /// The group priority: the part of a priority that decides preemption.
    /// PRIGROUP (of the Security state the priority belongs to) says how
    /// many low bits are subpriority instead.
    pub fn group(self: *const Nvic, p: i16) i16 {
        return self.groupIn(p, true);
    }

    fn groupIn(self: *const Nvic, p: i16, secure: bool) i16 {
        if (p < 0) return p;
        const pg = if (secure or !self.security) self.prigroup else self.prigroup_ns;
        const sub_bits: u4 = @as(u4, pg) + 1;
        const mask: i16 = ~((@as(i16, 1) << sub_bits) - 1);
        return p & mask;
    }

    pub fn groupOfId(self: *const Nvic, id: u32) i16 {
        return self.groupOf(id);
    }

    fn groupOf(self: *const Nvic, id: u32) i16 {
        return self.groupIn(self.priority(id), self.targetsSecure(id));
    }

    /// The priority execution is running at, from the active exceptions and
    /// the mask registers of both Security states (DDI 0553,
    /// ExecutionPriority).
    pub fn executionPriorityM(self: *const Nvic, m: Masks) i16 {
        var p: i16 = THREAD_PRIORITY;
        var it = self.active.iterator(.{});
        while (it.next()) |id| p = @min(p, self.groupOf(@intCast(id)));
        if (self.security) {
            const bp: i16 = @as(u8, @truncate(m.basepri[0])) & self.prio_mask;
            if (bp != 0) p = @min(p, self.groupIn(if (self.pris()) (bp >> 1) | 0x80 else bp, false));
        }
        const bps: i16 = @as(u8, @truncate(m.basepri[1])) & self.prio_mask;
        if (bps != 0) p = @min(p, self.groupIn(bps, true));
        if (self.security and m.primask[0] & 1 != 0) p = @min(p, @as(i16, if (self.pris()) 0x80 else 0));
        if (m.primask[1] & 1 != 0) p = @min(p, 0);
        if (self.security and m.faultmask[0] & 1 != 0) {
            p = @min(p, @as(i16, if (self.bfhfnmins()) -1 else if (self.pris()) 0x80 else 0));
        }
        if (m.faultmask[1] & 1 != 0) p = @min(p, @as(i16, if (self.security and self.bfhfnmins()) -3 else -1));
        return p;
    }

    pub fn executionPriority(self: *const Nvic, primask: u32, faultmask: u32, basepri: u32) i16 {
        return self.executionPriorityM(.single(primask, faultmask, basepri));
    }

    fn isEnabled(self: *const Nvic, id: u32) bool {
        if (id >= NUM_IDS) return false;
        // System exceptions are always enabled for pending purposes; the
        // configurable faults are escalated when raised, not here.
        return id < IRQ0 or id >= NS_BASE or self.enabled.isSet(id);
    }

    /// Is the configurable fault handler for exception `id` enabled in
    /// SHCSR (of its Security state)? MEMFAULTENA 16, BUSFAULTENA 17,
    /// USGFAULTENA 18, SECUREFAULTENA 19.
    pub fn faultEnabled(self: *const Nvic, id: u32) bool {
        const ns = id >= NS_BASE;
        const sh = if (ns) self.shcsr_ns else self.shcsr;
        return switch (if (ns) id - NS_BASE else id) {
            MEMMANAGE => sh & (1 << 16) != 0,
            BUSFAULT => self.shcsr & (1 << 17) != 0,
            USAGEFAULT => sh & (1 << 18) != 0,
            SECUREFAULT => self.shcsr & (1 << 19) != 0,
            else => true,
        };
    }

    /// The most urgent pending, enabled exception, whatever the current
    /// priority. Ties go to the lower exception number, as the architecture
    /// says (and, for the two instances of a banked one, to Secure).
    pub fn bestPending(self: *const Nvic) ?u32 {
        var best: ?u32 = null;
        var best_p: i16 = std.math.maxInt(i16);
        var it = self.pending.iterator(.{});
        while (it.next()) |i| {
            if (i >= NUM_IDS) break;
            const id: u32 = @intCast(i);
            if (!self.isEnabled(id)) continue;
            const p = self.priority(id);
            if (p < best_p or (p == best_p and best != null and excNumber(id) < excNumber(best.?))) {
                best = id;
                best_p = p;
            }
        }
        return best;
    }

    /// The pending exception that should be taken now, if any.
    pub fn preemptingM(self: *const Nvic, m: Masks) ?u32 {
        const id = self.bestPending() orelse return null;
        if (self.groupOf(id) < self.executionPriorityM(m)) return id;
        return null;
    }

    pub fn preempting(self: *const Nvic, primask: u32, faultmask: u32, basepri: u32) ?u32 {
        return self.preemptingM(.single(primask, faultmask, basepri));
    }

    /// Would exception `id` be taken right now if it were pended?
    pub fn canPreemptM(self: *const Nvic, id: u32, m: Masks) bool {
        return self.groupOf(id) < self.executionPriorityM(m);
    }

    pub fn canPreempt(self: *const Nvic, id: u32, primask: u32, faultmask: u32, basepri: u32) bool {
        return self.canPreemptM(id, .single(primask, faultmask, basepri));
    }

    /// Could exception `id` be taken at execution priority `running` --
    /// enabled and more urgent? HardFault only against -1 (QEMU's
    /// armv7m_nvic_get_ready_status, for FPCCR's RDY bits).
    pub fn ready(self: *const Nvic, id: u32, running: i16) bool {
        if (id == HARDFAULT) return running > -1;
        return self.isEnabled(id) and self.faultEnabled(id) and self.groupOf(id) < running;
    }

    /// Is anything pending and enabled, even if masked? WFI wakes on that.
    pub fn anyPending(self: *const Nvic) bool {
        return self.bestPending() != null;
    }

    fn activeCount(self: *const Nvic) usize {
        return self.active.count();
    }

    // -- the SAU --------------------------------------------------------------

    /// The security attribution of `addr` (DDI 0553 SecurityCheck, as QEMU's
    /// v8m_security_lookup does it): the SAU's answer, overridden by an
    /// IDAU that says the address is more secure. `fetch` asks for an
    /// instruction fetch.
    pub fn attribution(self: *const Nvic, addr: u32, idau: Idau, fetch: bool, current_secure: bool) Attribution {
        var a = Attribution{};
        const id = idau.check(addr);
        if (fetch and addr >> 28 == 0xf) return a; // always Secure for fetches
        if (id.exempt or sauExempt(addr, fetch)) {
            a.exempt = true;
            a.ns = !current_secure;
            return a;
        }
        if (id.region) |r| {
            a.irvalid = true;
            a.iregion = r;
        }
        switch (self.sau_ctrl & 3) {
            0 => {},
            2 => a.ns = true, // ALLNS
            else => {
                var r: u32 = 0;
                while (r < self.sau_regions) : (r += 1) {
                    const rlar = self.sau_rlar[r];
                    if (rlar & 1 == 0) continue;
                    const base = self.sau_rbar[r] & ~@as(u32, 0x1f);
                    const limit = rlar | 0x1f;
                    if (addr < base or addr > limit) continue;
                    if (a.srvalid) {
                        // Hits in two regions: Secure, no region number.
                        a.ns = false;
                        a.nsc = false;
                        a.sregion = 0;
                        a.srvalid = false;
                        break;
                    }
                    if (rlar & 2 != 0) a.nsc = true else a.ns = true;
                    a.srvalid = true;
                    a.sregion = @intCast(r);
                }
            },
        }
        if (!id.ns) {
            if (a.ns or (!id.nsc and a.nsc)) {
                a.ns = false;
                a.nsc = id.nsc;
            }
        }
        return a;
    }

    // -- the System Control Space as MMIO --------------------------------------

    /// A read of `size` bytes at `offset` into the SCS. `ipsr` is needed for
    /// ICSR's VECTACTIVE.
    pub fn read(self: *Nvic, offset: u32, size: u8, ipsr: u32) u32 {
        return self.readView(offset, size, ipsr, true);
    }

    pub fn write(self: *Nvic, offset: u32, size: u8, value: u32) Effect {
        return self.writeView(offset, size, value, true);
    }

    /// As `read`, through the view of Security state `secure`: the
    /// Secure view of the banked registers, or the Non-secure one (a
    /// Non-secure access, or a Secure one through the NS alias). Without
    /// the Security Extension the view does not matter.
    pub fn readView(self: *Nvic, offset: u32, size: u8, ipsr: u32, secure: bool) u32 {
        const shift: u5 = @intCast((offset & 3) * 8);
        const w = self.readWord(offset & ~@as(u32, 3), ipsr, secure or !self.security);
        const mask: u32 = if (size >= 4) 0xffff_ffff else (@as(u32, 1) << @intCast(size * 8)) - 1;
        return (w >> shift) & mask;
    }

    pub fn writeView(self: *Nvic, offset: u32, size: u8, value: u32, secure: bool) Effect {
        const shift: u5 = @intCast((offset & 3) * 8);
        const mask: u32 = if (size >= 4) 0xffff_ffff else ((@as(u32, 1) << @intCast(size * 8)) - 1) << shift;
        return self.writeWord(offset & ~@as(u32, 3), value << shift, mask, secure or !self.security);
    }

    /// May a view see IRQ exception `n`? The Non-secure view sees only the
    /// IRQs ITNS gives it.
    fn irqVisible(self: *const Nvic, n: u32, secure: bool) bool {
        return secure or self.itns.isSet(n);
    }

    fn setWord(self: *const Nvic, set: Set, word: u32, secure: bool) u32 {
        var v: u32 = 0;
        for (0..32) |b| {
            const n = IRQ0 + word * 32 + @as(u32, @intCast(b));
            if (self.valid(n) and set.isSet(n) and self.irqVisible(n, secure)) v |= @as(u32, 1) << @intCast(b);
        }
        return v;
    }

    fn applyBits(self: *const Nvic, set: *Set, word: u32, bits: u32, on: bool, secure: bool) void {
        for (0..32) |b| {
            if (bits & (@as(u32, 1) << @intCast(b)) == 0) continue;
            const n = IRQ0 + word * 32 + @as(u32, @intCast(b));
            if (self.valid(n) and self.irqVisible(n, secure)) set.setValue(n, on);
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

    /// Does exception `n` have a configurable priority register? Without
    /// the Main Extension only SVCall, PendSV, SysTick and the IRQs do.
    fn hasPriority(self: *const Nvic, n: u32) bool {
        if (!self.v6m or n >= IRQ0) return true;
        return n == SVCALL or n == PENDSV or n == SYSTICK;
    }

    /// Where a view's priority byte for exception `n` lives, or null for
    /// RAZ/WI (QEMU's shpr_bank, and the ITNS rule for IRQs).
    fn prioSlot(self: *Nvic, n: u32, secure: bool) ?*u8 {
        if (!self.valid(n) or !self.hasPriority(n)) return null;
        if (n >= IRQ0) return if (self.irqVisible(n, secure)) &self.prio[n] else null;
        if (!self.security) return &self.prio[n];
        if (isBanked(n)) return if (secure) &self.prio[n] else &self.prio_ns[n];
        return switch (n) {
            BUSFAULT => if (secure or self.bfhfnmins()) &self.prio[n] else null,
            SECUREFAULT => if (secure) &self.prio[n] else null,
            12 => &self.prio[n], // DebugMonitor: not banked
            else => null,
        };
    }

    fn prioBytes(self: *Nvic, first: u32, secure: bool) u32 {
        var v: u32 = 0;
        for (0..4) |i| {
            const n = first + @as(u32, @intCast(i));
            const p: u32 = if (self.prioSlot(n, secure)) |slot| slot.* & self.prio_mask else 0;
            v |= p << @intCast(i * 8);
        }
        return v;
    }

    fn setPrioBytes(self: *Nvic, first: u32, value: u32, mask: u32, secure: bool) void {
        for (0..4) |i| {
            if ((mask >> @intCast(i * 8)) & 0xff == 0) continue;
            const n = first + @as(u32, @intCast(i));
            if (self.prioSlot(n, secure)) |slot| slot.* = @as(u8, @truncate(value >> @intCast(i * 8))) & self.prio_mask;
        }
    }

    /// Registers this core does not implement: they read as zero and ignore
    /// writes.
    fn absent(self: *const Nvic, off: u32) bool {
        if (!self.has_systick and off >= 0x010 and off <= 0x01c) return true;
        if (!self.has_fpu and (off == 0xd88 or off == 0xd8c or (off >= 0xf34 and off <= 0xf48))) return true;
        if (!self.has_vtor and off == 0xd08) return true;
        if (!self.security and ((off >= 0x380 and off <= 0x3bc) or off == 0xd8c or (off >= 0xdd0 and off <= 0xde8))) return true;
        if (!self.v6m) return false;
        return switch (off) {
            0x004, // ICTR
            0xd18, // SHPR1: no configurable faults
            0xd24, // SHCSR
            0xd28,
            0xd2c,
            0xd34,
            0xd38, // CFSR, HFSR, MMFAR, BFAR
            0xf00, // STIR
            => true,
            // IABR: ARMv8-M Baseline has it, ARMv6-M does not.
            0x300...0x33c => !self.v8m,
            else => false,
        };
    }

    fn readWord(self: *Nvic, off: u32, ipsr: u32, secure: bool) u32 {
        if (self.mpu.owns(off)) return self.mpu.read(off, secure);
        if (self.absent(off)) return 0;
        const ns = !secure;
        return switch (off) {
            0x004 => (self.num_irq + 31) / 32 - 1,
            0x010 => blk: {
                const st = if (ns) &self.systick_ns else &self.systick;
                const v = st.csr | (@as(u32, @intFromBool(st.countflag)) << 16);
                st.countflag = false; // cleared by reading
                break :blk v;
            },
            0x014 => (if (ns) &self.systick_ns else &self.systick).rvr,
            0x018 => (if (ns) &self.systick_ns else &self.systick).cvr,
            0x01c => 0,
            0x100...0x13c => self.setWord(self.enabled, (off - 0x100) / 4, secure),
            0x180...0x1bc => self.setWord(self.enabled, (off - 0x180) / 4, secure),
            0x200...0x23c => self.setWord(self.pending, (off - 0x200) / 4, secure),
            0x280...0x2bc => self.setWord(self.pending, (off - 0x280) / 4, secure),
            0x300...0x33c => self.setWord(self.active, (off - 0x300) / 4, secure),
            0x380...0x3bc => if (secure) self.setWord(self.itns, (off - 0x380) / 4, true) else 0,
            0x400...0x5ec => self.prioBytes(IRQ0 + (off - 0x400), secure),
            0xd00 => self.cpuid,
            0xd04 => blk: {
                var v: u32 = ipsr & 0x1ff;
                if (!self.v6m and self.activeCount() <= 1) v |= 1 << 11; // RETTOBASE
                if (self.bestPending()) |id| v |= (excNumber(id) & 0x1ff) << 12;
                var it = self.pending.iterator(.{});
                while (it.next()) |n| if (n >= IRQ0 and n < NS_BASE) {
                    v |= 1 << 22; // ISRPENDING
                    break;
                };
                if (self.pending.isSet(self.idFor(SYSTICK, secure))) v |= 1 << 26;
                if (self.pending.isSet(self.idFor(PENDSV, secure))) v |= 1 << 28;
                if ((secure or self.bfhfnmins()) and self.pending.isSet(NMI)) v |= 1 << 31;
                break :blk v;
            },
            0xd08 => if (ns) self.vtor_ns else self.vtor,
            0xd0c => blk: {
                var v: u32 = 0xfa05_0000;
                if (!self.v6m) v |= @as(u32, if (ns) self.prigroup_ns else self.prigroup) << 8;
                if (self.security) v |= if (ns) self.aircr_s & AIRCR_BFHFNMINS else self.aircr_s;
                break :blk v;
            },
            0xd10 => if (ns) self.scr_ns else self.scr,
            0xd14 => if (ns) self.ccr_ns else self.ccr,
            0xd18, 0xd1c, 0xd20 => self.prioBytes(4 + (off - 0xd18), secure),
            0xd24 => if (ns) self.shcsr_ns | (if (self.bfhfnmins()) self.shcsr & (1 << 17) else 0) else self.shcsr,
            0xd28 => if (ns) (self.cfsr_ns & ~@as(u32, 0xff00)) | (if (self.bfhfnmins()) self.cfsr & 0xff00 else 0) else self.cfsr,
            0xd2c => self.hfsr,
            0xd34 => if (ns) self.mmfar_ns else self.mmfar,
            0xd38 => if (ns and !self.bfhfnmins()) 0 else self.bfar,
            0xd88 => if (ns) self.cpacr_ns else self.cpacr,
            0xd8c => if (secure) self.nsacr else 0,
            0xdd0 => if (secure) self.sau_ctrl else 0,
            0xdd4 => if (secure) self.sau_regions else 0,
            0xdd8 => if (secure) self.sau_rnr else 0,
            0xddc => if (secure and self.sau_rnr < self.sau_regions) self.sau_rbar[self.sau_rnr] else 0,
            0xde0 => if (secure and self.sau_rnr < self.sau_regions) self.sau_rlar[self.sau_rnr] else 0,
            0xde4 => if (secure) self.sfsr else 0,
            0xde8 => if (secure) self.sfar else 0,
            0xf34 => self.fpccr,
            0xf38 => self.fpcar,
            0xf3c => self.fpdscr,
            0xf40 => self.mvfr[0],
            0xf44 => self.mvfr[1],
            0xf48 => self.mvfr[2],
            else => 0,
        };
    }

    fn writeWord(self: *Nvic, off: u32, value: u32, mask: u32, secure: bool) Effect {
        const v = value & mask;
        // The MPU's registers are word-sized (QEMU refuses narrower).
        if (self.mpu.owns(off)) return if (mask == 0xffff_ffff and self.mpu.write(off, v, secure)) .mpu_changed else .none;
        if (self.absent(off)) return .none;
        const ns = !secure;
        switch (off) {
            0x010, 0x014, 0x018 => {
                const st = if (ns) &self.systick_ns else &self.systick;
                switch (off) {
                    0x010 => st.csr = (st.csr & ~mask) | (v & 0x7),
                    0x014 => st.rvr = ((st.rvr & ~mask) | v) & 0x00ff_ffff,
                    else => {
                        // Any write clears the counter and COUNTFLAG.
                        st.cvr = 0;
                        st.countflag = false;
                    },
                }
            },
            0x100...0x13c => self.applyBits(&self.enabled, (off - 0x100) / 4, v, true, secure),
            0x180...0x1bc => self.applyBits(&self.enabled, (off - 0x180) / 4, v, false, secure),
            0x200...0x23c => self.applyBits(&self.pending, (off - 0x200) / 4, v, true, secure),
            0x280...0x2bc => {
                self.applyBits(&self.pending, (off - 0x280) / 4, v, false, secure);
                // A level-sensitive line still asserted stays pending: clearing
                // it via ICPR while the source holds it high re-pends at once.
                self.rependHeldLevels((off - 0x280) / 4, v);
            },
            0x380...0x3bc => if (secure) {
                const word = (off - 0x380) / 4;
                self.applyBits(&self.itns, word, v, true, true);
                self.applyBits(&self.itns, word, ~v & mask, false, true);
            },
            0x400...0x5ec => self.setPrioBytes(IRQ0 + (off - 0x400), value, mask, secure),
            0xd04 => {
                if ((secure or self.bfhfnmins()) and v & (1 << 31) != 0) self.pend(NMI);
                if (v & (1 << 28) != 0) self.pend(self.idFor(PENDSV, secure));
                if (v & (1 << 27) != 0) self.pending.unset(self.idFor(PENDSV, secure));
                if (v & (1 << 26) != 0) self.pend(self.idFor(SYSTICK, secure));
                if (v & (1 << 25) != 0) self.pending.unset(self.idFor(SYSTICK, secure));
            },
            0xd08 => if (ns) {
                self.vtor_ns = ((self.vtor_ns & ~mask) | v) & 0xffff_ff80;
            } else {
                self.vtor = ((self.vtor & ~mask) | v) & 0xffff_ff80;
            },
            0xd0c => {
                // Ignored without the key in the top half.
                if (mask == 0xffff_ffff and v >> 16 == 0x05fa) {
                    if (!self.v6m) {
                        if (ns) self.prigroup_ns = @truncate(v >> 8) else self.prigroup = @truncate(v >> 8);
                    }
                    if (self.security and secure) self.aircr_s = v & (AIRCR_SYSRESETREQS | AIRCR_BFHFNMINS | AIRCR_PRIS);
                    if (v & (1 << 2) != 0 and (secure or self.aircr_s & AIRCR_SYSRESETREQS == 0)) return .reset_request;
                }
            },
            0xd10 => if (ns) {
                self.scr_ns = (self.scr_ns & ~mask) | (v & 0x16);
            } else {
                self.scr = (self.scr & ~mask) | (v & 0x16);
            },
            0xd14 => if (!self.v6m) {
                const ccr = if (ns) &self.ccr_ns else &self.ccr;
                ccr.* = (ccr.* & ~mask) | (v & 0x31b);
                // ARMv8-M: STKALIGN and NONBASETHRDENA are RES1.
                if (self.v8m) ccr.* |= (1 << 9) | 1;
            },
            0xd18, 0xd1c, 0xd20 => self.setPrioBytes(4 + (off - 0xd18), value, mask, secure),
            0xd24 => if (ns) {
                const bf: u32 = if (self.bfhfnmins()) 1 << 17 else 0;
                self.shcsr_ns = (self.shcsr_ns & ~(mask & ~bf)) | (v & ~bf & ~@as(u32, 1 << 19));
                if (bf != 0) self.shcsr = (self.shcsr & ~(mask & bf)) | (v & bf);
            } else {
                self.shcsr = (self.shcsr & ~mask) | v;
            },
            // The fault status registers are write-one-to-clear.
            0xd28 => if (ns) {
                self.cfsr_ns &= ~(v & ~@as(u32, 0xff00));
                if (self.bfhfnmins()) self.cfsr &= ~(v & 0xff00);
            } else {
                self.cfsr &= ~v;
            },
            0xd2c => self.hfsr &= ~v,
            0xd34 => if (ns) {
                self.mmfar_ns = (self.mmfar_ns & ~mask) | v;
            } else {
                self.mmfar = (self.mmfar & ~mask) | v;
            },
            0xd38 => if (secure or self.bfhfnmins()) {
                self.bfar = (self.bfar & ~mask) | v;
            },
            0xd88 => if (ns) {
                self.cpacr_ns = ((self.cpacr_ns & ~mask) | v) & 0x00f0_0000;
            } else {
                self.cpacr = ((self.cpacr & ~mask) | v) & 0x00f0_0000;
            },
            0xd8c => if (secure) {
                self.nsacr = ((self.nsacr & ~mask) | v) & (3 << 10);
            },
            0xdd0 => if (secure) {
                self.sau_ctrl = ((self.sau_ctrl & ~mask) | v) & 3;
                return .sau_changed;
            },
            0xdd8 => if (secure) {
                const r = (self.sau_rnr & ~mask) | v;
                if (r < self.sau_regions) self.sau_rnr = r;
            },
            0xddc => if (secure and self.sau_rnr < self.sau_regions) {
                const reg = &self.sau_rbar[self.sau_rnr];
                reg.* = ((reg.* & ~mask) | v) & ~@as(u32, 0x1f);
                return .sau_changed;
            },
            0xde0 => if (secure and self.sau_rnr < self.sau_regions) {
                const reg = &self.sau_rlar[self.sau_rnr];
                reg.* = ((reg.* & ~mask) | v) & ~@as(u32, 0x1c);
                return .sau_changed;
            },
            0xde4 => if (secure) {
                self.sfsr &= ~v;
            },
            0xde8 => if (secure) {
                self.sfar = (self.sfar & ~mask) | v;
            },
            0xf34 => self.fpccr = ((self.fpccr & ~mask) | v) & (if (!self.v8m) FPCCR_V7_BITS else if (self.security) FPCCR_V8_BITS else FPCCR_V8_NS_BITS),
            0xf38 => self.fpcar = ((self.fpcar & ~mask) | v) & 0xffff_fff8,
            0xf3c => self.fpdscr = ((self.fpdscr & ~mask) | v) & 0x07c0_0000,
            0xf00 => {
                const n = IRQ0 + (v & 0x1ff);
                if (self.irqVisible(n, secure)) self.pend(n);
            },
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
