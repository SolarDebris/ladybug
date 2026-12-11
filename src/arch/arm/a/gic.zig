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
//! With `Notify.secure` (a GICv2 on a core with EL3: QEMU's
//! `virt,secure=on`) it has the Security Extensions as QEMU's arm_gic.c
//! has them: GICD_IGROUPR is the Secure world's; a Non-secure access sees
//! and changes only group 1 interrupts (enables, pending, active,
//! configuration; priorities in the Non-secure view, the upper half of
//! the range, shifted), the Non-secure GICD_CTLR, GICC_CTLR, PMR, BPR and
//! RPR are banked views of the Secure ones, a Non-secure acknowledge
//! never takes a group 0 interrupt, and a Secure one takes group 1 only
//! with AckCtl (1022 otherwise). QEMU has no AIAR, AEOIR or AHPPIR, so
//! neither is here (PLAN.md M33 FT-2's proofreading).
//!
//! With several CPUs (PLAN.md M19, a GICv2 as QEMU's arm_gic.c has it for
//! `-smp N`), each CPU has a `Gic` of its own (`createBanked`): what is
//! banked -- the SGIs' and PPIs' state and priorities, the CPU interface --
//! is its own, and the rest, the SPIs and GICD_CTLR, is kept the same in
//! all of them (`share`). An SPI is signalled to the CPUs GICD_ITARGETSR
//! names; GICD_SGIR sets an SGI pending on the CPUs it targets, from the
//! writing CPU, whose number GICC_IAR returns with it. A register access
//! is the accessing CPU's (the address space's core).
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
    /// The Security Extensions (a GICv2): is the access being made now a
    /// Secure one? Null: no Security Extensions.
    secure: ?*const fn (ctx: ?*anyopaque) bool = null,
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
    /// The active priorities, QEMU's (GICC_APRn and GICC_NSAPRn; a
    /// GICv3's ICC_AP0R0 and ICC_AP1R0): `apr[group]`, a bit per group
    /// priority (a GICv2's 128 of them over four words, a GICv3's 32 in
    /// the first), set at the acknowledge, the group's lowest cleared at
    /// the EOI whatever interrupt it names, and the guest's to write. The
    /// running priority is the lowest bit set (PLAN.md M33 FT-2).
    apr: [2][4]u32 = @splat(@splat(0)),
    /// GICv3: GICR_WAKER (ProcessorSleep and ChildrenAsleep, set at
    /// reset), ICC_CTLR_EL1's writable CBPR and EOImode, and GICD_IROUTER
    /// per SPI (kept, never acted on: one core).
    waker: u32 = 0,
    icc_ctlr: u32 = 0,
    irouter: [N]u64 = @splat(0),
    /// A GICv3's interrupt count, SGIs and PPIs included (QEMU's
    /// `num-irq`): its distributor's registers past it are RAZ/WI and an
    /// input past it is ignored. N (QEMU's virt board's) but where the
    /// machine says otherwise (mps3-an536's 128; PLAN.md M33 FT-2 stage 3).
    nirq: u16 = N,
    notify: Notify,
    /// Several CPUs: this one's number, GICD_ITARGETSR (SPIs), the SPIs
    /// it targets this CPU with as a bitmap, and per SGI the CPUs that
    /// asked for it. Then (not state) every CPU's `Gic`, and the address
    /// space whose core says whose access a register access is.
    cpu_id: u8 = 0,
    targets: [N]u8 = @splat(0),
    tmask: [W]u32 = @splat(0),
    sgi_src: [16]u8 = @splat(0),
    peers: ?*Peers = null,
    space: ?*AddressSpace = null,
    /// The virtualization extension's state, this CPU's (`addVirt`).
    virt: Virt = .{},
    /// A GICv3's virtual CPU interface, this CPU's (PLAN.md M29 CV-1).
    vcpu3: Vcpu3 = .{},
    /// A GICv3 with an ITS (`addIts`): LPIs, this redistributor's; the
    /// ITS itself (CPU 0's GIC's).
    lpis: bool = false,
    lpi: Lpi = .{},
    its: Its = .{},

    pub const Peers = struct {
        gics: [AddressSpace.max_cores]*Gic = undefined,
        n: u8 = 1,
    };

    pub fn create(gpa: Allocator, space: *AddressSpace, dist_base: u32, cpu_base: u32, notify: Notify) !*Gic {
        return createFor(gpa, space, dist_base, cpu_base, notify, 1);
    }

    /// A GICv2 for `cpus` CPUs: this one is CPU 0's (and owns the rest,
    /// `createBanked`).
    pub fn createFor(gpa: Allocator, space: *AddressSpace, dist_base: u32, cpu_base: u32, notify: Notify, cpus: u8) !*Gic {
        const self = try gpa.create(Gic);
        errdefer gpa.destroy(self);
        self.* = .{ .notify = notify };
        if (cpus > 1) {
            const p = try gpa.create(Peers);
            p.* = .{ .n = cpus };
            p.gics[0] = self;
            self.peers = p;
            self.space = space;
        }
        errdefer if (self.peers) |p| gpa.destroy(p);
        self.reset();
        try space.addMmio("gic_dist", dist_base, DIST_SIZE, .{ .ctx = self, .read = distRead, .write = distWrite });
        try space.addMmio("gic_cpu", cpu_base, CPU_SIZE, .{ .ctx = self, .read = cpuRead, .write = cpuWrite });
        return self;
    }

    /// A GICv3: the distributor at `dist_base` and the redistributors
    /// from `redist_base`, one frame pair per core (PLAN.md M25 MC-1); this
    /// one is CPU 0's and owns the rest (`createBanked`).
    pub fn createV3(gpa: Allocator, space: *AddressSpace, dist_base: u32, redist_base: u32, notify: Notify, cpus: u8) !*Gic {
        return createV3Irqs(gpa, space, dist_base, redist_base, notify, cpus, N);
    }

    /// A GICv3 with `nirq` interrupts (a multiple of 32, 64 to N).
    pub fn createV3Irqs(gpa: Allocator, space: *AddressSpace, dist_base: u32, redist_base: u32, notify: Notify, cpus: u8, nirq: u16) !*Gic {
        std.debug.assert(nirq % 32 == 0 and nirq >= 64 and nirq <= N);
        const self = try gpa.create(Gic);
        errdefer gpa.destroy(self);
        self.* = .{ .version = .v3, .notify = notify, .space = space, .nirq = nirq };
        if (cpus > 1) {
            const p = try gpa.create(Peers);
            p.* = .{ .n = cpus };
            p.gics[0] = self;
            self.peers = p;
            self.space = space;
        }
        errdefer if (self.peers) |p| gpa.destroy(p);
        self.reset();
        try space.addMmio("gic_dist", dist_base, V3_DIST_SIZE, .{ .ctx = self, .read = distRead, .write = distWrite });
        try space.addMmio("gic_redist", redist_base, V3_REDIST_SIZE * @as(u32, cpus), .{ .ctx = self, .read = redistRead, .write = redistWrite });
        return self;
    }

    /// CPU `cpu`'s GIC, beside CPU 0's (`createFor`, `createV3`).
    pub fn createBanked(gpa: Allocator, first: *Gic, cpu: u8, notify: Notify) !*Gic {
        const self = try gpa.create(Gic);
        self.* = .{ .version = first.version, .notify = notify, .cpu_id = cpu, .peers = first.peers, .space = first.space, .lpis = first.lpis, .nirq = first.nirq };
        first.peers.?.gics[cpu] = self;
        self.reset();
        return self;
    }

    /// The GICv2m MSI frame QEMU's virt has beside a GICv2 (hw/intc/
    /// arm_gicv2m.c, PLAN.md M25 MC-4): MSI_TYPER names the SPIs (from
    /// INTID 32 + 48, 64 of them), MSI_IIDR QEMU's product ID 'Q', the
    /// identification words zero, and a write of an INTID in range to
    /// MSI_SETSPI_NS pulses it.
    pub fn addV2m(self: *Gic, space: *AddressSpace, base: u32) !void {
        try space.addMmio("gic_v2m", base, 0x1000, .{ .ctx = self, .read = v2mRead, .write = v2mWrite });
    }

    pub const V2M_BASE_SPI: u32 = 32 + 48;
    pub const V2M_NUM_SPI: u32 = 64;

    fn v2mRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = ctx;
        if (size != 4) return 0;
        return switch (offset) {
            0x008 => (V2M_BASE_SPI << 16) | V2M_NUM_SPI,
            0xfcc => 0x51 << 20,
            else => 0,
        };
    }

    fn v2mWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        if (size != 2 and size != 4) return;
        if (offset != 0x040) return;
        const id: u32 = @as(u32, @truncate(value)) & 0x3ff;
        if (id < V2M_BASE_SPI or id >= V2M_BASE_SPI + V2M_NUM_SPI) return;
        // qemu_irq_pulse: the line up and down, which latches the SPI as
        // QEMU's GICv2 does a rising line -- edge-triggered, or enabled.
        const g = view(ctx);
        if (get(&g.edge, id) or get(&g.enabled, id)) g.pendSpi(id);
        g.notify.func(g.notify.ctx);
        g.share();
    }

    pub fn destroy(self: *Gic, gpa: Allocator) void {
        if (self.cpu_id == 0) if (self.peers) |p| gpa.destroy(p);
        gpa.destroy(self);
    }

    /// The GIC of the CPU making the access now.
    fn view(ctx: *anyopaque) *Gic {
        const g: *Gic = @ptrCast(@alignCast(ctx));
        const p = g.peers orelse return g;
        return p.gics[g.space.?.core];
    }

    /// Several CPUs: what is not banked, from this GIC to every other, and
    /// each told its outputs may have changed. On a GICv2 an SPI's active
    /// state is each CPU's own, as QEMU's GICv2 keeps it (one bit per CPU):
    /// active on one, it can still be taken on another (`activeWord`) --
    /// and so is its pending latch (`pendSpi`, `pendingWordAll`: PLAN.md M29
    /// EX-2). A GICv3's distributor has one active and one pending bit per
    /// SPI, and GICD_IROUTER.
    fn share(self: *Gic) void {
        const p = self.peers orelse return;
        self.updateTmask();
        for (p.gics[0..p.n]) |g| {
            if (g == self) continue;
            @memcpy(g.enabled[1..], self.enabled[1..]);
            if (self.version == .v3) @memcpy(g.latch[1..], self.latch[1..]);
            @memcpy(g.level[1..], self.level[1..]);
            @memcpy(g.edge[1..], self.edge[1..]);
            @memcpy(g.group[1..], self.group[1..]);
            @memcpy(g.prio[32..], self.prio[32..]);
            g.targets = self.targets;
            g.dist_ctlr = self.dist_ctlr;
            if (self.version == .v3) {
                @memcpy(g.active[1..], self.active[1..]);
                @memcpy(g.irouter[32..], self.irouter[32..]);
            }
            g.updateTmask();
            g.notify.func(g.notify.ctx);
        }
    }

    /// GICD_ISACTIVER/ICACTIVER's word `idx`: this CPU's own for the SGIs
    /// and PPIs, any CPU's for the SPIs.
    fn activeWord(self: *const Gic, idx: usize) u32 {
        if (self.version == .v3) return self.active[idx];
        const p = self.peers orelse return self.active[idx];
        if (idx == 0) return self.active[0];
        var v: u32 = 0;
        for (p.gics[0..p.n]) |g| v |= g.active[idx];
        return v;
    }

    /// And a write to it: the SPIs' bits on every CPU.
    fn setActiveWord(self: *Gic, idx: usize, v: u32, set: bool) void {
        const p = self.peers orelse {
            if (set) self.active[idx] |= v else self.active[idx] &= ~v;
            return;
        };
        if (idx == 0) {
            if (set) self.active[0] |= v else self.active[0] &= ~v;
            return;
        }
        for (p.gics[0..p.n]) |g| {
            if (set) g.active[idx] |= v else g.active[idx] &= ~v;
        }
    }

    /// A GICv2 with several CPUs keeps an SPI's pending latch per CPU (QEMU's
    /// irq_state.pending, a CPU mask: GIC_DIST_SET_PENDING(irq,
    /// GIC_DIST_TARGET(irq))): set, it is set on the CPUs GICD_ITARGETSR
    /// names now, and stays with them if the targets change. Otherwise (an
    /// SGI or PPI, a GICv3, one CPU) the one latch. A change of targets
    /// moves it (`retarget`).
    fn pendSpi(self: *Gic, id: u32) void {
        if (self.peers) |p| if (self.version == .v2 and id >= 32) {
            for (p.gics[0..p.n], 0..) |g, t| {
                if (self.targets[id] >> @intCast(t) & 1 != 0) put(&g.latch, id, true);
            }
            return;
        };
        put(&self.latch, id, true);
    }

    /// GICD_ITARGETSR written for SPI `id` (a GICv2 with several CPUs): one
    /// pending on some CPU is now pending on the new targets instead (QEMU's
    /// "changing the target of an interrupt that is currently pending
    /// updates the set of CPUs it is pending on").
    fn retarget(self: *Gic, id: u32) void {
        const p = self.peers orelse return;
        if (self.version != .v2) return;
        var any = false;
        for (p.gics[0..p.n]) |g| any = any or get(&g.latch, id);
        if (!any) return;
        for (p.gics[0..p.n], 0..) |g, t| put(&g.latch, id, self.targets[id] >> @intCast(t) & 1 != 0);
    }

    /// GICD_ISPENDR/ICPENDR's word `idx` as read: the SPIs pending on any
    /// CPU (QEMU's gic_test_pending with ALL_CPU_MASK), this CPU's own SGIs
    /// and PPIs.
    fn pendingWordAll(self: *const Gic, idx: usize) u32 {
        var v = self.pendingWord(idx);
        if (idx == 0 or self.version != .v2) return v;
        const p = self.peers orelse return v;
        for (p.gics[0..p.n]) |g| v |= g.latch[idx];
        return v;
    }

    /// The SPIs GICD_ITARGETSR sends this CPU -- on a GICv3, those whose
    /// GICD_IROUTER names its affinity (Aff0 its number, the rest zero):
    /// QEMU's gicv3_cache_target_cpustate, which ignores
    /// Interrupt_Routing_Mode.
    fn updateTmask(self: *Gic) void {
        self.tmask = @splat(0);
        const me = @as(u8, 1) << @intCast(self.cpu_id);
        for (32..N) |id| {
            const to_me = if (self.version == .v3)
                self.irouter[id] & 0xff_00ff_ffff == self.cpu_id
            else
                self.targets[id] & me != 0;
            if (to_me) self.tmask[id / 32] |= @as(u32, 1) << @intCast(id % 32);
        }
    }

    /// The mask of every CPU.
    fn allCpus(self: *const Gic) u8 {
        const n = if (self.peers) |p| p.n else 1;
        return @truncate((@as(u16, 1) << @intCast(n)) - 1);
    }

    /// Everything to its reset value but the input lines, which belong to
    /// the devices driving them.
    pub fn reset(self: *Gic) void {
        const n = self.notify;
        const lv = self.level;
        const ver = self.version;
        self.* = .{ .version = ver, .notify = n, .level = lv, .cpu_id = self.cpu_id, .peers = self.peers, .space = self.space, .lpis = self.lpis, .nirq = self.nirq };
        if (self.lpis) {
            self.itsReset();
            self.lpi.ctlr = LPI_CES;
        }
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

    /// The group priority of `p`: the bits above the binary point. Group
    /// 1's is ICC_BPR1_EL1's or GICC_ABPR's (one more than BPR0's
    /// convention) unless CBPR shares group 0's -- on a GICv2 with or
    /// without the Security Extensions (QEMU's gic_get_group_priority).
    fn groupPrio(self: *const Gic, p: u32, g1: bool) u32 {
        const cbpr = if (self.version == .v3) self.icc_ctlr & 1 != 0 else self.cpu_ctlr & (1 << 4) != 0;
        const shift: u5 = if (g1 and !cbpr)
            @intCast(@min(self.abpr, 7))
        else
            @intCast(@min(self.bpr, 7) + 1);
        return p & (@as(u32, 0xff) << shift) & 0xff;
    }

    /// The running priority, from the active priorities' lowest bit
    /// (QEMU's gic_get_prio_from_apr_bits, icc_highest_active_prio), or
    /// 0x100 when idle.
    pub fn running(self: *const Gic) u32 {
        const shift: u5 = if (self.version == .v3) V3_MIN_BPR0 + 1 else 1;
        for (0..4) |i| {
            const a = self.apr[0][i] | self.apr[1][i];
            if (a != 0) return (@as(u32, @intCast(i)) * 32 + @ctz(a)) << shift;
        }
        return 0x100;
    }

    /// The acknowledge's part: the bit of `p`'s group priority.
    fn activate(self: *Gic, p: u32, g1: bool) void {
        const shift: u5 = if (self.version == .v3) 8 - V3_PRIBITS else 1;
        const level = self.groupPrio(p, g1) >> shift;
        self.apr[@intFromBool(g1)][level / 32] |= @as(u32, 1) << @intCast(level % 32);
    }

    /// The EOI's part: the group's lowest bit goes (gic_drop_prio,
    /// icc_drop_prio).
    fn dropPrio(self: *Gic, g1: bool) void {
        for (&self.apr[@intFromBool(g1)]) |*a| {
            if (a.* == 0) continue;
            a.* &= a.* - 1;
            return;
        }
    }

    /// `id`, pending, may preempt what runs: a GICv2 compares its
    /// priority with the running one (gic_update, gic_acknowledge_irq), a
    /// GICv3 the two group priorities by `id`'s group's binary point
    /// (icc_hppi_can_preempt).
    fn preempts(self: *const Gic, id: u32) bool {
        const run = self.running();
        if (self.version == .v2) return self.prio[id] < run;
        if (run == 0x100) return true;
        const g1 = self.isG1(id);
        return self.groupPrio(self.prioOf(id), g1) < self.groupPrio(run, g1);
    }

    /// An interrupt's priority: an LPI's from its configuration (the one
    /// `best` can name is the cached highest).
    fn prioOf(self: *const Gic, id: u32) u32 {
        return if (id >= LPI_START) self.lpi.hpp_prio else self.prio[id];
    }

    /// Group 1? LPIs always are.
    fn isG1(self: *const Gic, id: u32) bool {
        return id >= LPI_START or get(&self.group, id);
    }

    /// The highest-priority interrupt that could be signalled, before the
    /// running-priority test (what GICC_HPPIR names), or SPURIOUS: on a
    /// GICv3 QEMU's hppi if PMR lets it through (icc_hppi_can_preempt).
    fn best(self: *const Gic) u32 {
        if (self.version == .v3) {
            const id = self.hppiV3();
            if (id == SPURIOUS or self.prioOf(id) >= self.pmr) return SPURIOUS;
            return id;
        }
        return self.bestV2();
    }

    /// A GICv2's, QEMU's current_pending (gic_update, gic_get_best_irq):
    /// the highest-priority pending interrupt by priority alone -- ties
    /// to the lower INTID, whatever its group and that group's enables --
    /// if PMR lets it through; none while the distributor enables neither
    /// group or the CPU interface enables neither. It is HPPIR's and
    /// IAR's; the IRQ or FIQ line also needs its own group's two enables
    /// (`signalled`).
    fn bestV2(self: *const Gic) u32 {
        if (self.dist_ctlr & 3 == 0 or self.cpu_ctlr & 3 == 0) return SPURIOUS;
        var id_best: u32 = SPURIOUS;
        var p_best: u32 = 0x100;
        for (0..W) |w| {
            var cand = self.pendingWord(w) & self.enabled[w] & ~self.active[w];
            // Several CPUs: an SPI goes to the CPUs it targets.
            if (self.peers != null and w > 0) cand &= self.tmask[w];
            while (cand != 0) {
                const bitn: u5 = @intCast(@ctz(cand));
                cand &= cand - 1;
                const id: u32 = @as(u32, @intCast(w)) * 32 + bitn;
                const p = self.prio[id];
                if (p < p_best) {
                    p_best = p;
                    id_best = id;
                }
            }
        }
        if (p_best >= self.pmr) return SPURIOUS;
        return id_best;
    }

    /// A GICv3's highest-priority pending interrupt, QEMU's hppi
    /// (gicr_int_pending, gicd_int_pending, irqbetter): pending, enabled,
    /// not active, of a group the *distributor* enables -- whatever the
    /// CPU interface's ICC_IGRPENn say -- ties to the lower INTID, the
    /// redistributor's best LPI (group 1) after the rest. SPURIOUS when
    /// there is none, when its priority is 0xff, or when ICC_IGRPENn
    /// disables its group (icc_no_enabled_hppi): then nothing is signalled
    /// and HPPIR and IAR read 1023, even with an interrupt of an enabled
    /// group pending at a lower priority. PMR takes no part (ICC_HPPIRn
    /// names an interrupt it masks; `best` applies it).
    fn hppiV3(self: *const Gic) u32 {
        var id_best: u32 = SPURIOUS;
        // An interrupt of priority 0xff is never the one.
        var p_best: u32 = 0xff;
        for (0..W) |w| {
            var cand = self.pendingWord(w) & self.enabled[w] & ~self.active[w];
            // Several CPUs: an SPI goes to the CPUs it targets.
            if (self.peers != null and w > 0) cand &= self.tmask[w];
            while (cand != 0) {
                const bitn: u5 = @intCast(@ctz(cand));
                cand &= cand - 1;
                const id: u32 = @as(u32, @intCast(w)) * 32 + bitn;
                if (self.dist_ctlr & (if (get(&self.group, id)) @as(u32, 2) else 1) == 0) continue;
                const p = self.prio[id];
                if (p < p_best) {
                    p_best = p;
                    id_best = id;
                }
            }
        }
        // `lpiCandidate` has the distributor's group 1 enable and a
        // priority below 0xff; an equal one goes to the lower INTID.
        if (self.lpiCandidate()) |id| {
            if (self.lpi.hpp_prio < p_best) id_best = id;
        }
        if (id_best == SPURIOUS) return SPURIOUS;
        if (self.cpu_ctlr & (if (self.isG1(id_best)) @as(u32, 2) else 1) == 0) return SPURIOUS;
        return id_best;
    }

    /// GICC_HPPIR: the highest pending interrupt -- for a Non-secure read
    /// 1023 if it is group 0, for a Secure one (any, without the Security
    /// Extensions) 1022 if it is group 1 and AckCtl is clear (QEMU's
    /// gic_get_current_pending_irq).
    fn hppir(self: *const Gic, ns: bool) u32 {
        const id = self.best();
        if (id == SPURIOUS) return id;
        const g1 = get(&self.group, id);
        if (ns and !g1) return SPURIOUS;
        if (!ns and g1 and self.cpu_ctlr & (1 << 2) == 0) return 1022;
        return id;
    }

    /// The interrupt that asserts IRQ or FIQ now, or SPURIOUS.
    fn signalled(self: *const Gic) u32 {
        const id = self.best();
        if (id == SPURIOUS) return id;
        if (!self.preempts(id)) return SPURIOUS;
        if (self.version == .v2 and !self.groupEnabled(id)) return SPURIOUS;
        return id;
    }

    /// Group 0 goes to FIQ: always on a GICv3 with one Security state, on
    /// a GICv2 when GICC_CTLR.FIQEn says so.
    fn fiqGroup0(self: *const Gic, id: u32) bool {
        if (self.isG1(id)) return false;
        return self.version == .v3 or self.cpu_ctlr & 8 != 0;
    }

    fn eoiMode(self: *const Gic) bool {
        if (self.version == .v3) return self.icc_ctlr & 2 != 0;
        if (self.nsAccess()) return self.cpu_ctlr & (1 << 10) != 0;
        return self.cpu_ctlr & (1 << 9) != 0;
    }

    /// The Security Extensions are there.
    fn hasSecurity(self: *const Gic) bool {
        return self.version == .v2 and self.notify.secure != null;
    }

    /// The access being made is a Non-secure one, to a GIC with the
    /// Security Extensions.
    fn nsAccess(self: *const Gic) bool {
        if (!self.hasSecurity()) return false;
        return !self.notify.secure.?(self.notify.ctx);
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
        if (irq >= self.nirq - 32) return;
        self.setInput(irq + 32, high);
        if (self.peers != null) self.share();
    }

    /// A PPI or SPI input by INTID. A rising edge sets an edge-triggered
    /// interrupt's latch.
    pub fn setInput(self: *Gic, id: u32, high: bool) void {
        if (id < 16 or id >= self.nirq) return;
        const was = get(&self.level, id);
        if (was == high) return;
        put(&self.level, id, high);
        if (high and get(&self.edge, id)) self.pendSpi(id);
        self.notify.func(self.notify.ctx);
    }

    /// The level an input was last set to (`setInput`).
    pub fn inputLevel(self: *const Gic, id: u32) bool {
        if (id >= N) return false;
        return get(&self.level, id);
    }

    /// GICC_IAR: acknowledge the signalled interrupt.
    fn acknowledge(self: *Gic) u32 {
        return self.acknowledgeAs(self.nsAccess());
    }

    fn acknowledgeAs(self: *Gic, ns: bool) u32 {
        const id = self.best();
        if (id == SPURIOUS) return id;
        if (self.version == .v2) {
            const g1 = get(&self.group, id);
            if (ns and !g1) return SPURIOUS;
            if (!ns and g1 and self.cpu_ctlr & (1 << 2) == 0) return 1022;
        }
        if (!self.preempts(id)) return SPURIOUS;
        self.activate(self.prioOf(id), self.isG1(id));
        if (id >= LPI_START) {
            // An LPI: no active state.
            self.lpiPending(id, false);
            return id;
        }
        put(&self.active, id, true);
        var src: u32 = 0;
        if (self.peers != null and id < 16 and self.version == .v2) {
            // The lowest CPU that asked; pending still while others have.
            const from = self.sgi_src[id];
            src = if (from == 0) 0 else @ctz(from);
            self.sgi_src[id] &= ~(@as(u8, 1) << @intCast(src));
            if (self.sgi_src[id] == 0) put(&self.latch, id, false);
        } else put(&self.latch, id, false);
        // An SGI's IAR carries the requesting CPU.
        self.share();
        return id | src << 10;
    }

    /// GICC_EOIR (QEMU's gic_complete_irq): nothing while no priority is
    /// active; else the lowest active priority of `id`'s group goes --
    /// the architecture says the EOI names the running interrupt, QEMU
    /// does not look -- and `id` is deactivated unless EOImode splits
    /// that off to GICC_DIR.
    fn endOfInterrupt(self: *Gic, id: u32) void {
        if (id >= self.nirq) return;
        if (self.running() == 0x100) return;
        self.dropPrio(get(&self.group, id));
        if (!self.eoiMode()) put(&self.active, id, false);
        self.share();
    }

    /// ICC_EOIR0/1_EL1 (QEMU's icc_eoir_write): ignored unless the group
    /// of the highest active priority is the register's; then that
    /// group's lowest active priority goes and `id` is deactivated,
    /// unless EOImode splits that off to ICC_DIR_EL1.
    fn endOfInterruptV3(self: *Gic, id: u32, g1: bool) void {
        if (id >= self.nirq and !(self.lpis and id >= LPI_START)) return;
        const c0: u32 = @ctz(self.apr[0][0]);
        const c1: u32 = @ctz(self.apr[1][0]);
        if (c0 == 32 and c1 == 32) return;
        if ((c1 < c0) != g1) return;
        self.dropPrio(g1);
        if (!self.eoiMode() and id < self.nirq) put(&self.active, id, false);
        self.share();
    }

    fn distRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self = view(ctx);
        const off: u32 = @truncate(offset);
        if (self.version == .v3) return self.v3DistRead(off, size);
        const ns = self.nsAccess();
        if (off >= 0x400 and off < 0xc00) {
            // The byte-wide registers: priorities, then the targets
            // (RAZ on a uniprocessor GIC).
            var v: u64 = 0;
            for (0..size) |k| {
                const o = off + @as(u32, @intCast(k));
                var b: u64 = if (o < 0x800 and o - 0x400 < N) self.prio[o - 0x400] else 0;
                // Several CPUs: the targets (an SGI's or PPI's, this CPU).
                if (self.peers != null and o >= 0x800 and o - 0x800 < N) {
                    const id = o - 0x800;
                    b = if (id < 32) @as(u64, 1) << @intCast(self.cpu_id) else self.targets[id];
                }
                if (ns and o < 0x800 and o - 0x400 < N) {
                    b = if (get(&self.group, o - 0x400)) (b << 1) & 0xff else 0;
                }
                v |= b << @intCast(8 * k);
            }
            return v;
        }
        const a = off & ~@as(u32, 3);
        var word: u32 = self.distReadWord(a);
        if (ns) word = self.nsDistView(a, word);
        return (word >> @intCast(8 * (off & 3))) & sizeMask(size);
    }

    /// What a Non-secure read of a distributor word sees: GICD_CTLR's
    /// group 1 enable as bit 0, no groups, only group 1's bits elsewhere.
    fn nsDistView(self: *const Gic, a: u32, word: u32) u32 {
        const idx = (a & 0x7f) / 4;
        return switch (a) {
            0x000 => (self.dist_ctlr >> 1) & 1,
            0x080...0x0fc => 0,
            0x100...0x3fc => if (idx < W) word & self.group[idx] else 0,
            0xc00...0xcfc => blk: {
                const first = ((a - 0xc00) / 4) * 16;
                var m: u32 = 0;
                for (0..16) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (id < N and get(&self.group, id)) m |= @as(u32, 3) << @intCast(2 * k);
                }
                break :blk word & m;
            },
            else => word,
        };
    }

    fn sizeMask(size: u8) u32 {
        return if (size >= 4) 0xffff_ffff else (@as(u32, 1) << @intCast(8 * @as(u32, size))) - 1;
    }

    fn distReadWord(self: *Gic, a: u32) u32 {
        const idx = (a & 0x7f) / 4;
        return switch (a) {
            0x000 => self.dist_ctlr,
            // ITLinesNumber; one CPU; SecurityExtn as the GIC has them.
            0x004 => (N / 32) - 1 | (if (self.hasSecurity()) @as(u32, 1 << 10) else 0) |
                (if (self.peers) |p| @as(u32, p.n - 1) << 5 else 0),
            0x008 => 0x0000_043b, // GICD_IIDR, as QEMU 11.1.1 reads it
            0x080...0x0fc => if (idx < W) self.group[idx] else 0,
            0x100...0x17c, 0x180...0x1fc => if (idx < W) self.enabled[idx] else 0,
            0x200...0x27c, 0x280...0x2fc => if (idx < W) self.pendingWordAll(idx) else 0,
            0x300...0x37c, 0x380...0x3fc => if (idx < W) self.activeWord(idx) else 0,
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
                // CPENDSGIR/SPENDSGIR: a byte per SGI, a bit per CPU
                // asking.
                const first = (a & 0xf) / 4 * 4;
                var v: u32 = 0;
                for (0..4) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (self.peers != null) {
                        v |= @as(u32, self.sgi_src[id]) << @intCast(8 * k);
                    } else if (get(&self.latch, id)) v |= @as(u32, 1) << @intCast(8 * k);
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
        const self = view(ctx);
        const off: u32 = @truncate(offset);
        defer self.notify.func(self.notify.ctx);
        defer self.share();
        if (self.version == .v3) return self.v3DistWrite(off, size, value);
        const ns = self.nsAccess();
        if (off >= 0x400 and off < 0xc00) {
            for (0..size) |k| {
                const o = off + @as(u32, @intCast(k));
                if (self.peers != null and o >= 0x800 and o - 0x800 < N and o - 0x800 >= 32) {
                    self.targets[o - 0x800] = @as(u8, @truncate(value >> @intCast(8 * k))) & self.allCpus();
                    self.retarget(o - 0x800);
                } else if (o < 0x800 and o - 0x400 < N) {
                    const b: u8 = @truncate(value >> @intCast(8 * k));
                    if (!ns) {
                        self.prio[o - 0x400] = b;
                    } else if (get(&self.group, o - 0x400)) {
                        self.prio[o - 0x400] = (b >> 1) | 0x80;
                    }
                }
            }
            return;
        }
        // Everything else is word-wide; a narrower write lands in place.
        const a = off & ~@as(u32, 3);
        const sh: u5 = @intCast(8 * (off & 3));
        var v: u32 = @truncate(value << sh);
        const idx = (a & 0x7f) / 4;
        // A Non-secure write reaches group 1's bits only.
        if (ns and a >= 0x100 and a < 0x400) v &= if (idx < W) self.group[idx] else 0;
        switch (a) {
            0x000 => self.dist_ctlr = if (ns) (self.dist_ctlr & ~@as(u32, 2)) | ((v & 1) << 1) else v & 3,
            0x080...0x0fc => if (idx < W and !ns) {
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
                if (idx == 0) {
                    self.latch[0] |= v & 0xffff_0000;
                } else {
                    var bits = v;
                    while (bits != 0) : (bits &= bits - 1) self.pendSpi(@as(u32, @intCast(idx)) * 32 + @ctz(bits));
                }
            },
            // ICPENDR: an SPI's latch on every CPU (QEMU: ALL_CPU_MASK).
            0x280...0x2fc => if (idx < W) {
                if (idx == 0) {
                    self.latch[0] &= ~(v & 0xffff_0000);
                } else if (self.peers) |p| {
                    for (p.gics[0..p.n]) |g| g.latch[idx] &= ~v;
                } else self.latch[idx] &= ~v;
            },
            0x300...0x37c => if (idx < W) {
                self.setActiveWord(idx, v, true);
            },
            0x380...0x3fc => if (idx < W) {
                self.setActiveWord(idx, v, false);
            },
            0xc00...0xcfc => {
                const first = ((a - 0xc00) / 4) * 16;
                if (first < 16) return; // the SGIs' configuration is fixed
                for (0..16) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (ns and id < N and !get(&self.group, id)) continue;
                    if (id < N) put(&self.edge, id, v >> @intCast(2 * k + 1) & 1 != 0);
                }
            },
            0xf00 => if (self.peers) |p| {
                // GICD_SGIR with several CPUs: to the listed ones, all but
                // this one, or this one.
                const me = @as(u8, 1) << @intCast(self.cpu_id);
                const list: u8 = switch ((v >> 24) & 3) {
                    0 => @truncate(v >> 16),
                    1 => self.allCpus() & ~me,
                    2 => me,
                    else => 0,
                };
                const id = v & 0xf;
                for (p.gics[0..p.n], 0..) |g, t| {
                    if (list >> @intCast(t) & 1 == 0) continue;
                    if (ns and !get(&g.group, id)) continue;
                    put(&g.latch, id, true);
                    g.sgi_src[id] |= me;
                    g.notify.func(g.notify.ctx);
                }
            } else {
                // GICD_SGIR: TargetListFilter (25:24), CPUTargetList
                // (23:16), INTID (3:0). CPU 0 is the only one.
                const filter = (v >> 24) & 3;
                const to_me = switch (filter) {
                    0 => (v >> 16) & 1 != 0,
                    2 => true,
                    else => false,
                };
                // A Non-secure write raises group 1 SGIs only.
                if (to_me and !(ns and !get(&self.group, v & 0xf))) put(&self.latch, v & 0xf, true);
            },
            0xf10...0xf1c, 0xf20...0xf2c => {
                const first = (a & 0xf) / 4 * 4;
                const set = a >= 0xf20;
                for (0..4) |k| {
                    const id = first + @as(u32, @intCast(k));
                    if (self.peers != null) {
                        const bits = @as(u8, @truncate(v >> @intCast(8 * k))) & self.allCpus();
                        if (set) self.sgi_src[id] |= bits else self.sgi_src[id] &= ~bits;
                        put(&self.latch, id, self.sgi_src[id] != 0);
                    } else if (v >> @intCast(8 * k) & 1 != 0) put(&self.latch, id, set);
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
    fn ownsWord(self: *const Gic, sgi_frame: bool, idx: usize) bool {
        return if (sgi_frame) idx == 0 else idx != 0 and idx < self.nirq / 32;
    }

    fn ownsId(self: *const Gic, sgi_frame: bool, id: u32) bool {
        return if (sgi_frame) id < 32 else id >= 32 and id < self.nirq;
    }

    fn v3Read(self: *const Gic, off: u32, size: u8, sgi_frame: bool) u64 {
        if (off >= 0x400 and off < 0x800) {
            var v: u64 = 0;
            for (0..size) |k| {
                const id = off + @as(u32, @intCast(k)) - 0x400;
                if (self.ownsId(sgi_frame, id)) v |= @as(u64, self.prio[id]) << @intCast(8 * k);
            }
            return v;
        }
        const a = off & ~@as(u32, 3);
        const idx = (a & 0x7f) / 4;
        const own = self.ownsWord(sgi_frame, idx);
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
                    if (self.ownsId(sgi_frame, id) and get(&self.edge, id)) v |= @as(u32, 2) << @intCast(2 * k);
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
                if (self.ownsId(sgi_frame, id)) self.prio[id] = @truncate(value >> @intCast(8 * k));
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
                if (self.ownsId(sgi_frame, id)) put(&self.edge, id, v >> @intCast(2 * k + 1) & 1 != 0);
            }
            return;
        }
        if (!self.ownsWord(sgi_frame, idx)) return;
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
            if (n < 32 or n >= self.nirq) return 0;
            return (self.irouter[n] >> @intCast(8 * (off & 7))) & sizeMask64(size);
        }
        const word: u32 = if (v3Id(off, 0x92)) |v| v else switch (off & ~@as(u32, 3)) {
            // EnableGrp0/1, with ARE and DS reading as one.
            0x000 => self.dist_ctlr | (1 << 4) | (1 << 6),
            // ITLinesNumber; IDbits 16; A3V and No1N; no LPIs, no Security
            // Extensions.
            0x004 => (@as(u32, self.nirq) / 32 - 1) | (0xf << 19) | (1 << 24) | (1 << 25) | (@as(u32, @intFromBool(self.lpis)) << 17),
            0x008 => 0x0000_043b, // QEMU's gicv3_iidr
            else => return self.v3Read(off, size, false),
        };
        return (word >> @intCast(8 * (off & 3))) & sizeMask(size);
    }

    fn v3DistWrite(self: *Gic, off: u32, size: u8, value: u64) void {
        if (off >= 0x6000 and off < 0x8000) {
            const n = (off - 0x6000) / 8;
            if (n < 32 or n >= self.nirq) return;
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

    /// The redistributor whose frames `offset` falls in (one RD and one
    /// SGI frame per core, in core order), whichever core makes the access.
    fn redistOf(ctx: *anyopaque, offset: u64) struct { *Gic, u32 } {
        const g: *Gic = @ptrCast(@alignCast(ctx));
        const i: usize = @intCast(offset / V3_REDIST_SIZE);
        const off: u32 = @intCast(offset % V3_REDIST_SIZE);
        const p = g.peers orelse return .{ g, off };
        return .{ p.gics[@min(i, p.n - 1)], off };
    }

    /// GICR_TYPER as QEMU builds it: the core's affinity in [63:32],
    /// CommonLPIAff 1, Processor_Number its index, Last on the last one (no
    /// PLPIS: no LPIs).
    fn redistTyper(self: *const Gic) u64 {
        const n = if (self.peers) |p| p.n else 1;
        const last: u64 = if (self.cpu_id + 1 == n) 1 << 4 else 0;
        return (@as(u64, self.cpu_id) << 32) | (1 << 24) | (@as(u64, self.cpu_id) << 8) | last | @intFromBool(self.lpis);
    }

    /// The redistributor: its RD frame (CTLR, IIDR, TYPER and WAKER),
    /// then its SGI frame.
    fn redistRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self, const off = redistOf(ctx, offset);
        if (off >= 0x10000) {
            const o = off - 0x10000;
            if (v3Id(o, 0x93)) |v| return v;
            return self.v3Read(o, size, true);
        }
        if (v3Id(off, 0x93)) |v| return v;
        if (self.redistLpiRead(off, size)) |v| return v;
        const typer = self.redistTyper();
        return switch (off) {
            0x0004 => 0x0000_043b,
            0x0008 => typer & sizeMask64(size),
            0x000c => typer >> 32,
            0x0014 => self.waker,
            else => 0,
        };
    }

    fn redistWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self, const off = redistOf(ctx, offset);
        defer self.notify.func(self.notify.ctx);
        if (off >= 0x10000) return self.v3Write(off - 0x10000, size, value, true);
        if (self.redistLpiWrite(off, size, value)) return;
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
        if (id == SPURIOUS or self.isG1(id) != g1) return SPURIOUS;
        defer self.notify.func(self.notify.ctx);
        return self.acknowledge();
    }

    /// ICC_HPPIR0/1_EL1.
    pub fn iccHppir(self: *const Gic, g1: bool) u64 {
        const id = self.hppiV3();
        if (id == SPURIOUS or self.isG1(id) != g1) return SPURIOUS;
        return id;
    }

    /// ICC_EOIR0/1_EL1.
    pub fn iccEoi(self: *Gic, g1: bool, v: u64) void {
        self.endOfInterruptV3(@truncate(v & 0xffffff), g1);
        self.notify.func(self.notify.ctx);
    }

    /// ICC_DIR_EL1: ignored without EOImode (QEMU's icc_dir_write).
    pub fn iccDir(self: *Gic, v: u64) void {
        const id: u32 = @truncate(v & 0xffffff);
        if (id >= self.nirq or !self.eoiMode()) return;
        put(&self.active, id, false);
        self.notify.func(self.notify.ctx);
        if (id >= 32) self.share();
    }

    /// ICC_RPR_EL1: the running priority, 0xff when idle.
    pub fn iccRpr(self: *const Gic) u64 {
        return @min(self.running(), 0xff);
    }

    /// ICC_BPR0/1_EL1. Under ICC_CTLR.CBPR group 1's reads as BPR0 + 1,
    /// at most 7, and ignores a write, its own value kept underneath
    /// (QEMU's icc_bpr_read, icc_bpr_write).
    pub fn iccBpr(self: *const Gic, g1: bool) u64 {
        if (g1 and self.icc_ctlr & 1 != 0) return @min(self.bpr + 1, 7);
        return if (g1) self.abpr else self.bpr;
    }

    pub fn iccSetBpr(self: *Gic, g1: bool, v: u64) void {
        if (g1 and self.icc_ctlr & 1 != 0) return;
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
    /// group (32 of them with five priority bits), the guest's to write
    /// (QEMU's icc_ap_read, icc_ap_write).
    pub fn iccApr(self: *const Gic, g1: bool) u64 {
        return self.apr[@intFromBool(g1)][0];
    }

    pub fn iccSetApr(self: *Gic, g1: bool, v: u64) void {
        self.apr[@intFromBool(g1)][0] = @truncate(v);
        self.notify.func(self.notify.ctx);
    }

    /// ICC_SGI0R/SGI1R/ASGI1R_EL1, from this GIC's core: an SGI to the
    /// cores the affinity and target list name (Aff3.Aff2.Aff1 zero, Aff0
    /// a core's number), or with IRM to every core but this one -- set
    /// pending on each only if the SGI is of the group the register makes
    /// (`g1`: SGI1R; SGI0R and, with GICD_CTLR.DS, ASGI1R make group 0),
    /// as QEMU's icc_generate_sgi and gicv3_redist_send_sgi.
    pub fn iccSgi(self: *Gic, v: u64, g1: bool) void {
        const irm = (v >> 40) & 1 != 0;
        const aff_ok = (v >> 16) & 0xff == 0 and (v >> 32) & 0xff == 0 and (v >> 48) & 0xff == 0;
        const id: u32 = @truncate((v >> 24) & 0xf);
        var one = [1]*Gic{self};
        const all: []const *Gic = if (self.peers) |p| p.gics[0..p.n] else &one;
        for (all) |g| {
            const hit = if (irm) g != self else aff_ok and g.cpu_id < 16 and (v >> @intCast(g.cpu_id)) & 1 != 0;
            if (!hit or get(&g.group, id) != g1) continue;
            put(&g.latch, id, true);
            g.notify.func(g.notify.ctx);
        }
        self.notify.func(self.notify.ctx);
    }

    /// The CPU interface's registers, each at its exact offset as QEMU's
    /// gic_cpu_read has them: an access inside a register off its first
    /// byte reads zero (and writes nothing), and QEMU has no GICC_AIAR,
    /// GICC_AEOIR or GICC_AHPPIR (0x20, 0x24, 0x28: zero, ignored).
    fn cpuRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self = view(ctx);
        const a: u32 = @truncate(offset);
        const ns = self.nsAccess();
        return switch (a) {
            0x00 => if (ns) (self.cpu_ctlr & ((1 << 1) | (1 << 10))) >> 1 else self.cpu_ctlr,
            0x04 => if (!ns) self.pmr else if (self.pmr & 0x80 != 0) (self.pmr << 1) & 0xff else 0,
            // The Non-secure BPR is ABPR; under CBPR it reads as BPR + 1,
            // at most 7, and ignores a write.
            0x08 => if (!ns) self.bpr else if (self.cpu_ctlr & (1 << 4) != 0) @min(self.bpr + 1, 7) else self.abpr,
            0x0c => blk: {
                const id = self.acknowledgeAs(ns);
                self.notify.func(self.notify.ctx);
                break :blk id;
            },
            0x14 => blk: {
                // Idle reads as 0xff in either view (QEMU's
                // gic_get_running_priority tests it first).
                const r = self.running();
                if (r > 0xff) break :blk 0xff;
                break :blk if (!ns) r else if (r & 0x80 != 0) (r << 1) & 0xff else 0;
            },
            0x18 => self.hppir(ns),
            0x1c => if (ns) 0 else self.abpr,
            // GICC_APR0-3: group 0's active priorities, a bit per group
            // priority (128 of them); a Non-secure read's are the upper
            // half of group 1's (QEMU's gic_apr_ns_view). GICC_NSAPR0-3:
            // group 1's, RAZ/WI to a Non-secure access.
            0xd0, 0xd4, 0xd8, 0xdc => blk: {
                const n = (a - 0xd0) / 4;
                if (!ns) break :blk self.apr[0][n];
                break :blk if (n < 2) self.apr[1][n + 2] else 0;
            },
            0xe0, 0xe4, 0xe8, 0xec => if (ns) 0 else self.apr[1][(a - 0xe0) / 4],
            0xfc => 0x0002_043b, // GICC_IIDR: GICv2, as QEMU 11.1.1 reads it
            else => 0,
        };
    }

    fn cpuWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self = view(ctx);
        const a: u32 = @truncate(offset);
        const v: u32 = @truncate(value);
        const ns = self.nsAccess();
        const sec = self.hasSecurity();
        switch (a) {
            // EnableGrp0/1, AckCtl, FIQEn, CBPR, the bypass disables, EOImode
            // -- with the Security Extensions, the Secure view's EnableGrp0/1,
            // AckCtl, FIQEn, CBPR, EOImodeS and EOImodeNS, and the
            // Non-secure one's EnableGrp1 and EOImodeNS (bits 0 and 9).
            0x00 => {
                if (ns) {
                    const m: u32 = (1 << 1) | (1 << 10);
                    self.cpu_ctlr = (self.cpu_ctlr & ~m) | ((v << 1) & m);
                } else self.cpu_ctlr = v & (if (sec) @as(u32, 0x61f) else 0x21f);
            },
            0x04 => {
                if (!ns) {
                    self.pmr = v & 0xff;
                } else if (self.pmr & 0x80 != 0) self.pmr = 0x80 | ((v & 0xff) >> 1);
            },
            0x08 => if (!ns) {
                self.bpr = v & 7;
            } else if (self.cpu_ctlr & (1 << 4) == 0) {
                self.abpr = @max(v & 7, 1);
            },
            0x10 => {
                const id = v & 0x3ff;
                // A Non-secure EOI of a group 0 interrupt is ignored.
                if (!(sec and ns and id < N and !get(&self.group, id))) self.endOfInterrupt(id);
            },
            0x1c => if (!ns) {
                self.abpr = @max(v & 7, 1);
            },
            0xd0, 0xd4, 0xd8, 0xdc => {
                const n = (a - 0xd0) / 4;
                if (!ns) {
                    self.apr[0][n] = v;
                } else if (n < 2) self.apr[1][n + 2] = v;
            },
            0xe0, 0xe4, 0xe8, 0xec => if (!ns) {
                self.apr[1][(a - 0xe0) / 4] = v;
            },
            // GICC_DIR: ignored without EOImode (QEMU's gic_deactivate_irq).
            0x1000 => if (v & 0x3ff < self.nirq and self.eoiMode() and !(ns and !get(&self.group, v & 0x3ff))) {
                put(&self.active, v & 0x3ff, false);
                self.share();
            },
            else => {},
        }
        self.notify.func(self.notify.ctx);
    }

    // -- the virtualization extension (PLAN.md M25 EL-1) ---------------------
    //
    // QEMU's (hw/intc/arm_gic.c, has-virtualization-extensions): GICH, the
    // hypervisor's view of four list registers per CPU, and GICV, a GICv2
    // CPU interface over them for the guest (Secure, no Security
    // Extensions, five priority bits). Its outputs are the CPU's virtual
    // IRQ and FIQ (`virqOut`, `vfiqOut`) and the maintenance interrupt,
    // PPI 25. As in QEMU they are recomputed (`updateVirt`) only by GICH and
    // GICV accesses, never by the distributor.

    pub const PPI_MAINT: u32 = 25;
    pub const HYP_SIZE: u32 = 0x1000;
    pub const VCPU_SIZE: u32 = 0x2000;
    const NUM_LRS = 4;

    pub const Virt = struct {
        hcr: u32 = 0,
        /// LR0-LR3, and the cell QEMU's bound check (`> num_lrs`) leaves
        /// at 0x110: kept, never used.
        lr: [NUM_LRS + 1]u32 = @splat(0),
        apr: u32 = 0,
        misr: u32 = 0,
        ctlr: u32 = 0,
        pmr: u32 = 0,
        bpr: u32 = 2,
        abpr: u32 = 3,
        running: u32 = 0x100,
        pending: u32 = SPURIOUS,
        irq: bool = false,
        fiq: bool = false,
    };

    /// Map GICH and GICV (QEMU's virt: 0x08030000, 0x08040000).
    pub fn addVirt(self: *Gic, space: *AddressSpace, hyp_base: u32, vcpu_base: u32) !void {
        try space.addMmio("gic_hyp", hyp_base, HYP_SIZE, .{ .ctx = self, .read = hypRead, .write = hypWrite });
        try space.addMmio("gic_vcpu", vcpu_base, VCPU_SIZE, .{ .ctx = self, .read = vcpuRead, .write = vcpuWrite });
    }

    pub fn virqOut(self: *const Gic) bool {
        if (self.version == .v3) return self.vcpu3.irq;
        return self.virt.irq;
    }

    pub fn vfiqOut(self: *const Gic) bool {
        if (self.version == .v3) return self.vcpu3.fiq;
        return self.virt.fiq;
    }

    fn lrState(e: u32) u32 {
        return (e >> 28) & 3;
    }

    fn lrPrio(e: u32) u32 {
        return ((e >> 23) & 0x1f) << 3;
    }

    fn lrGrp1(e: u32) bool {
        return e & (1 << 30) != 0;
    }

    fn lrHw(e: u32) bool {
        return e & (1 << 31) != 0;
    }

    /// Invalid with EOI set and not a hardware interrupt: an EISR bit.
    fn lrIsEoi(e: u32) bool {
        return lrState(e) == 0 and !lrHw(e) and e & (1 << 19) != 0;
    }

    /// Invalid and not waiting to report an EOI: an ELRSR bit.
    fn lrIsFree(e: u32) bool {
        return lrState(e) == 0 and (lrHw(e) or e & (1 << 19) == 0);
    }

    /// The first list register holding `id` in any state but invalid.
    fn lrOf(self: *Gic, id: u32) ?*u32 {
        for (self.virt.lr[0..NUM_LRS]) |*e| {
            if (e.* & 0x3ff == id and lrState(e.*) != 0) return e;
        }
        return null;
    }

    /// The running priority from GICH_APR (one bit per group priority).
    fn virtRunning(apr: u32) u32 {
        return if (apr == 0) 0x100 else @as(u32, @ctz(apr)) << 3;
    }

    /// QEMU's gic_update_virt: the highest-priority pending list register
    /// (State pending, not active and pending; the lowest index of the
    /// lowest priority), what IAR would return, the virtual IRQ/FIQ, then
    /// MISR and the maintenance interrupt.
    fn updateVirt(self: *Gic) void {
        const v = &self.virt;
        v.pending = SPURIOUS;
        v.irq = false;
        v.fiq = false;
        if (v.hcr & 1 != 0 and v.ctlr & 3 != 0) {
            var top: ?u32 = null;
            var bp: u32 = 0x100;
            for (v.lr[0..NUM_LRS]) |e| {
                if (lrState(e) != 1) continue;
                if (lrPrio(e) < bp) {
                    bp = lrPrio(e);
                    top = e;
                }
            }
            if (top) |e| if (bp < v.pmr) {
                v.pending = e & 0x3ff;
                const g1 = lrGrp1(e);
                if (bp < v.running and v.ctlr & (if (g1) @as(u32, 2) else 1) != 0) {
                    if (!g1 and v.ctlr & 8 != 0) v.fiq = true else v.irq = true;
                }
            };
        }
        var eoi: u32 = 0;
        var valid: u32 = 0;
        var pend: u32 = 0;
        for (v.lr[0..NUM_LRS]) |e| {
            if (lrIsEoi(e)) eoi += 1;
            if (lrState(e) != 0) valid += 1;
            if (lrState(e) == 1) pend += 1;
        }
        const h = v.hcr;
        var m: u32 = 0;
        if (eoi != 0) m |= 1;
        if (h & 2 != 0 and valid < 2) m |= 2;
        if (h & 4 != 0 and h >> 27 != 0) m |= 4;
        if (h & 8 != 0 and pend == 0) m |= 8;
        if (h & 0x10 != 0 and v.ctlr & 1 != 0) m |= 0x10;
        if (h & 0x20 != 0 and v.ctlr & 1 == 0) m |= 0x20;
        if (h & 0x40 != 0 and v.ctlr & 2 != 0) m |= 0x40;
        if (h & 0x80 != 0 and v.ctlr & 2 == 0) m |= 0x80;
        v.misr = m;
        self.setInput(PPI_MAINT, h & 1 != 0 and m != 0);
        self.notify.func(self.notify.ctx);
    }

    fn hypRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self = view(ctx);
        const v = &self.virt;
        const a: u32 = @truncate(offset);
        return switch (a) {
            0x00 => v.hcr,
            0x04 => 0x9000_0003, // VTR: four LRs, five priority and preemption bits
            0x08 => (v.ctlr & 0x3ff) | (v.abpr << 18) | (v.bpr << 21) | ((v.pmr >> 3) << 27),
            0x10 => v.misr,
            0x20 => blk: {
                var r: u32 = 0;
                for (v.lr[0..NUM_LRS], 0..) |e, i| {
                    if (lrIsEoi(e)) r |= @as(u32, 1) << @intCast(i);
                }
                break :blk r;
            },
            0x30 => blk: {
                var r: u32 = 0;
                for (v.lr[0..NUM_LRS], 0..) |e, i| {
                    if (lrIsFree(e)) r |= @as(u32, 1) << @intCast(i);
                }
                break :blk r;
            },
            0xf0 => v.apr,
            0x100...0x110 => if (a & 3 == 0) v.lr[(a - 0x100) / 4] else 0,
            else => 0,
        };
    }

    fn hypWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self = view(ctx);
        const v = &self.virt;
        const a: u32 = @truncate(offset);
        const x: u32 = @truncate(value);
        switch (a) {
            0x00 => v.hcr = x & 0xf800_00ff,
            0x08 => {
                v.ctlr = x & 0x21f;
                v.abpr = @max((x >> 18) & 7, 3);
                v.bpr = @max((x >> 21) & 7, 2);
                v.pmr = ((x >> 27) << 3) & 0xf8;
            },
            0xf0 => {
                v.apr = x;
                v.running = virtRunning(x);
            },
            0x100...0x110 => {
                if (a & 3 != 0) return;
                v.lr[(a - 0x100) / 4] = x & 0xff8f_ffff;
            },
            else => return,
        }
        self.updateVirt();
    }

    /// GICV_IAR: the pending list register QEMU would pick, active (its
    /// group priority set in APR, the running priority), not pending.
    fn virtAcknowledge(self: *Gic) u32 {
        const v = &self.virt;
        const id = v.pending;
        if (id >= 1020) return id;
        const e = self.lrOf(id) orelse return SPURIOUS;
        if (lrGrp1(e.*) and v.ctlr & 4 == 0) return 1022;
        const p = lrPrio(e.*);
        if (p >= v.running) return SPURIOUS;
        const b: u5 = @intCast(if (lrGrp1(e.*) and v.ctlr & 0x10 == 0) v.abpr - 1 else v.bpr);
        const gp = p & (@as(u32, 0xffff_ffff) << (b + 1));
        v.apr |= @as(u32, 1) << @intCast((gp >> 3) & 31);
        v.running = gp;
        e.* = (e.* | (2 << 28)) & ~@as(u32, 1 << 28);
        const r = if (id < 16) id | (((e.* >> 10) & 7) << 10) else id;
        self.updateVirt();
        return r;
    }

    /// A list register's interrupt deactivated: with HW its physical one
    /// in the distributor (no update of the physical side, as QEMU); with
    /// EOI set, the register now reports it (EISR, MISR.EOI).
    fn virtClearActive(self: *Gic, e: *u32) void {
        e.* &= ~@as(u32, 2 << 28);
        if (!lrHw(e.*)) return;
        const phys = (e.* >> 10) & 0x3ff;
        if (phys < 16 or phys >= 1020) return;
        if (self.hasSecurity() and !get(&self.group, phys)) return;
        if (phys < 32) put(&self.active, phys, false) else self.setActiveWord(phys / 32, @as(u32, 1) << @intCast(phys % 32), false);
    }

    fn vcpuRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self = view(ctx);
        const v = &self.virt;
        const a: u32 = @truncate(offset); // exact, as `cpuRead`
        return switch (a) {
            0x00 => v.ctlr,
            0x04 => v.pmr,
            0x08 => v.bpr,
            0x0c => self.virtAcknowledge(),
            0x14 => @min(v.running, 0xff),
            0x18 => blk: {
                const id = v.pending;
                if (id >= 1020) break :blk id;
                const e = self.lrOf(id) orelse break :blk SPURIOUS;
                break :blk if (lrGrp1(e.*) and v.ctlr & 4 == 0) 1022 else id;
            },
            0x1c => v.abpr,
            0xd0 => v.apr,
            0xfc => 0x0002_043b,
            else => 0,
        };
    }

    fn vcpuWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self = view(ctx);
        const v = &self.virt;
        const a: u32 = @truncate(offset); // exact, as `cpuRead`
        const x: u32 = @truncate(value);
        switch (a) {
            0x00 => v.ctlr = x & (if (self.hasSecurity()) @as(u32, 0x61f) else 0x21f),
            0x04 => v.pmr = x & 0xf8,
            0x08 => v.bpr = @max(x & 7, 2),
            0x10 => {
                // EOIR: the priority drop always; with EOImode 0 the
                // deactivation too -- or, naming nothing active, EOICount.
                const id = x & 0x3ff;
                if (id >= 1020) return;
                const dropped = v.running < 0x100;
                if (v.apr != 0) v.apr &= v.apr - 1;
                v.running = virtRunning(v.apr);
                if (v.ctlr & (1 << 9) == 0) {
                    const e = self.lrActive(id);
                    if (e) |lr| self.virtClearActive(lr) else if (dropped) v.hcr +%= 1 << 27;
                }
            },
            0x1c => v.abpr = @max(x & 7, 1),
            0xd0 => {
                v.apr = x;
                v.running = virtRunning(x);
            },
            0x1000 => {
                // DIR: with EOImode 1 only.
                const id = x & 0x3ff;
                if (id >= 1020 or v.ctlr & (1 << 9) == 0) return;
                if (self.lrActive(id)) |lr| self.virtClearActive(lr) else v.hcr +%= 1 << 27;
            },
            else => return,
        }
        self.updateVirt();
    }

    /// The first list register holding `id` active (or active and pending).
    fn lrActive(self: *Gic, id: u32) ?*u32 {
        for (self.virt.lr[0..NUM_LRS]) |*e| {
            if (e.* & 0x3ff == id and lrState(e.*) & 2 != 0) return e;
        }
        return null;
    }

    // -- the GICv3 virtual CPU interface (PLAN.md M29 CV-1) -------------------
    //
    // QEMU's (hw/intc/arm_gicv3_cpuif.c) for a Cortex-A53/A57 with EL2:
    // four list registers, five bits of virtual priority and preemption
    // (one AP0R and one AP1R), no NMIs, no virtual LPIs (GICv3, not v4).
    // The hypervisor's view is the ICH_*_EL2 registers; EL1, while
    // HCR_EL2.IMO/FMO route the physical interrupts to EL2, reaches the ICV_*
    // registers through the ICC_* encodings. Its outputs are the core's
    // virtual IRQ and FIQ (`virqOut`, `vfiqOut`; group 0 always FIQ, VFIQEn
    // reading as one) and the maintenance interrupt, PPI 25. As in QEMU,
    // ICH/ICV accesses recompute them, and only those change what they
    // depend on.

    pub const V3_NUM_LRS = 4;
    const V3_VPRIBITS = 5;
    const V3_VPREBITS = 5;
    const V3_MIN_VBPR: u32 = 7 - V3_VPREBITS;

    pub const ICH_HCR = struct {
        pub const EN: u64 = 1 << 0;
        pub const UIE: u64 = 1 << 1;
        pub const LRENPIE: u64 = 1 << 2;
        pub const NPIE: u64 = 1 << 3;
        pub const VGRP0EIE: u64 = 1 << 4;
        pub const VGRP0DIE: u64 = 1 << 5;
        pub const VGRP1EIE: u64 = 1 << 6;
        pub const VGRP1DIE: u64 = 1 << 7;
        pub const TC: u64 = 1 << 10;
        pub const TALL0: u64 = 1 << 11;
        pub const TALL1: u64 = 1 << 12;
        pub const TSEI: u64 = 1 << 13;
        pub const TDIR: u64 = 1 << 14;
        pub const EOICOUNT: u64 = 0x1f << 27;
    };

    const VMCR_VENG0: u64 = 1 << 0;
    const VMCR_VENG1: u64 = 1 << 1;
    const VMCR_VFIQEN: u64 = 1 << 3;
    const VMCR_VCBPR: u64 = 1 << 4;
    const VMCR_VEOIM: u64 = 1 << 9;
    const VMCR_VBPR1_SHIFT = 18;
    const VMCR_VBPR0_SHIFT = 21;
    const VMCR_VPMR_SHIFT = 24;

    const LR_EOI: u64 = 1 << 41;
    const LR_GROUP: u64 = 1 << 60;
    const LR_HW: u64 = 1 << 61;
    const LR_PENDING: u64 = 1 << 62;
    const LR_ACTIVE: u64 = 2 << 62;
    const LR_STATE: u64 = 3 << 62;

    pub const Vcpu3 = struct {
        hcr: u64 = 0,
        vmcr: u64 = VMCR_VFIQEN | ((V3_MIN_VBPR + 1) << VMCR_VBPR1_SHIFT) | (V3_MIN_VBPR << VMCR_VBPR0_SHIFT),
        lr: [V3_NUM_LRS]u64 = @splat(0),
        /// ICH_AP0R0_EL2 and ICH_AP1R0_EL2 (ICV_AP0R0/AP1R0).
        apr: [2]u64 = @splat(0),
        irq: bool = false,
        fiq: bool = false,
    };

    fn lr3State(lr: u64) u64 {
        return lr >> 62;
    }

    fn lr3Prio(lr: u64) u32 {
        return @truncate((lr >> 48) & 0xff);
    }

    fn lr3Group(lr: u64) usize {
        return if (lr & LR_GROUP != 0) 1 else 0;
    }

    fn readVbpr(self: *const Gic, g1: bool) u32 {
        return @truncate((self.vcpu3.vmcr >> (if (g1) VMCR_VBPR1_SHIFT else VMCR_VBPR0_SHIFT)) & 7);
    }

    /// QEMU's write_vbpr: at least the minimum (one more for group 1),
    /// then its low three bits.
    fn writeVbpr(self: *Gic, g1: bool, value: u64) void {
        const min: u64 = V3_MIN_VBPR + @intFromBool(g1);
        const v = @max(value, min) & 7;
        const sh: u6 = if (g1) VMCR_VBPR1_SHIFT else VMCR_VBPR0_SHIFT;
        self.vcpu3.vmcr = (self.vcpu3.vmcr & ~(@as(u64, 7) << sh)) | (v << sh);
    }

    /// The running virtual priority, 0xff when nothing is active.
    fn virtRprio(self: *const Gic) u32 {
        const apr: u32 = @truncate(self.vcpu3.apr[0] | self.vcpu3.apr[1]);
        if (apr == 0) return 0xff;
        return @as(u32, @ctz(apr)) << (V3_MIN_VBPR + 1);
    }

    /// The group priority mask of group `g1` (VCBPR: group 1 uses BPR0).
    fn virtGprioMask(self: *const Gic, g1_in: bool) u32 {
        var g1 = g1_in;
        if (g1 and self.vcpu3.vmcr & VMCR_VCBPR != 0) g1 = false;
        var bpr = self.readVbpr(g1);
        if (g1) bpr -= 1;
        return @as(u32, 0xffff_ffff) << @intCast(bpr + 1);
    }

    /// The highest-priority pending list register of an enabled group
    /// (the lowest index of the lowest priority), or null.
    fn hppvi(self: *const Gic) ?usize {
        const v = &self.vcpu3;
        if (v.vmcr & (VMCR_VENG0 | VMCR_VENG1) == 0) return null;
        var idx: ?usize = null;
        var prio: u32 = 0xff;
        for (v.lr, 0..) |lr, i| {
            if (lr3State(lr) != 1) continue;
            const en = if (lr & LR_GROUP != 0) VMCR_VENG1 else VMCR_VENG0;
            if (v.vmcr & en == 0) continue;
            if (lr3Prio(lr) < prio) {
                prio = lr3Prio(lr);
                idx = i;
            }
        }
        return idx;
    }

    fn virtCanPreempt(self: *const Gic, lr: u64) bool {
        const v = &self.vcpu3;
        if (v.hcr & ICH_HCR.EN == 0) return false;
        const prio = lr3Prio(lr);
        const vpmr: u32 = @truncate((v.vmcr >> VMCR_VPMR_SHIFT) & 0xff);
        if (prio >= vpmr) return false;
        const rprio = self.virtRprio();
        if (rprio == 0xff) return true;
        const mask = self.virtGprioMask(lr & LR_GROUP != 0);
        return prio & mask < rprio & mask;
    }

    /// ICH_EISR_EL2: the list registers invalid, not HW, with EOI set.
    fn virtEoiState(self: *const Gic) u32 {
        var r: u32 = 0;
        for (self.vcpu3.lr, 0..) |lr, i| {
            if (lr & (LR_STATE | LR_HW | LR_EOI) == LR_EOI) r |= @as(u32, 1) << @intCast(i);
        }
        return r;
    }

    /// ICH_MISR_EL2, as QEMU's maintenance_interrupt_state (whose VGRP0D
    /// condition looks at VENG1).
    fn virtMisr(self: *const Gic) u32 {
        const v = &self.vcpu3;
        var valid: u32 = 0;
        var pending = false;
        for (v.lr) |lr| {
            if (lr & LR_STATE != 0) valid += 1;
            if (lr3State(lr) == 1) pending = true;
        }
        const h = v.hcr;
        var m: u32 = 0;
        if (valid < 2 and h & ICH_HCR.UIE != 0) m |= 1 << 1;
        if (!pending and h & ICH_HCR.NPIE != 0) m |= 1 << 3;
        if (self.virtEoiState() != 0) m |= 1 << 0;
        if (h & ICH_HCR.LRENPIE != 0 and h & ICH_HCR.EOICOUNT != 0) m |= 1 << 2;
        if (h & ICH_HCR.VGRP0EIE != 0 and v.vmcr & VMCR_VENG0 != 0) m |= 1 << 4;
        if (h & ICH_HCR.VGRP0DIE != 0 and v.vmcr & VMCR_VENG1 == 0) m |= 1 << 5;
        if (h & ICH_HCR.VGRP1EIE != 0 and v.vmcr & VMCR_VENG1 != 0) m |= 1 << 6;
        if (h & ICH_HCR.VGRP1DIE != 0 and v.vmcr & VMCR_VENG1 == 0) m |= 1 << 7;
        return m;
    }

    /// QEMU's gicv3_cpuif_virt_irq_fiq_update.
    fn virt3IrqFiq(self: *Gic) void {
        const v = &self.vcpu3;
        v.irq = false;
        v.fiq = false;
        if (self.hppvi()) |i| {
            const lr = v.lr[i];
            if (self.virtCanPreempt(lr)) {
                if (lr & LR_GROUP != 0) v.irq = true else v.fiq = true;
            }
        }
        self.notify.func(self.notify.ctx);
    }

    /// QEMU's gicv3_cpuif_virt_update: the outputs and the maintenance
    /// interrupt.
    fn virt3Update(self: *Gic) void {
        self.virt3IrqFiq();
        const maint = self.vcpu3.hcr & ICH_HCR.EN != 0 and self.virtMisr() != 0;
        self.setInput(PPI_MAINT, maint);
    }

    // The hypervisor's registers, ICH_*_EL2.

    pub fn ichHcr(self: *const Gic) u64 {
        return self.vcpu3.hcr;
    }

    pub fn ichSetHcr(self: *Gic, value: u64) void {
        const H = ICH_HCR;
        self.vcpu3.hcr = value & (H.EN | H.UIE | H.LRENPIE | H.NPIE | H.VGRP0EIE | H.VGRP0DIE | H.VGRP1EIE | H.VGRP1DIE | H.TC | H.TALL0 | H.TALL1 | H.TSEI | H.TDIR | H.EOICOUNT);
        self.virt3Update();
    }

    /// ICH_VTR_EL2: four list registers, TDS, A3V, 16 bits of INTID, five
    /// preemption and priority bits; nV4 (QEMU's virt GIC is revision 3).
    pub fn ichVtr(self: *const Gic) u64 {
        _ = self;
        return (V3_NUM_LRS - 1) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 23) | ((V3_VPREBITS - 1) << 26) | ((V3_VPRIBITS - 1) << 29);
    }

    pub fn ichVmcr(self: *const Gic) u64 {
        return self.vcpu3.vmcr;
    }

    pub fn ichSetVmcr(self: *Gic, value: u64) void {
        const keep = VMCR_VENG0 | VMCR_VENG1 | VMCR_VCBPR | VMCR_VEOIM | (@as(u64, 7) << VMCR_VBPR1_SHIFT) | (@as(u64, 7) << VMCR_VBPR0_SHIFT) | (@as(u64, 0xff) << VMCR_VPMR_SHIFT);
        self.vcpu3.vmcr = (value & keep) | VMCR_VFIQEN;
        self.writeVbpr(false, self.readVbpr(false));
        self.writeVbpr(true, self.readVbpr(true));
        self.virt3Update();
    }

    pub fn ichLr(self: *const Gic, n: usize) u64 {
        return self.vcpu3.lr[n];
    }

    /// The priority's bits below the five implemented, and NMI, read as
    /// zero.
    pub fn ichSetLr(self: *Gic, n: usize, value: u64) void {
        self.vcpu3.lr[n] = value & ~(@as(u64, (1 << (8 - V3_VPRIBITS)) - 1) << 48) & ~(@as(u64, 1) << 59);
        self.virt3Update();
    }

    pub fn ichMisr(self: *const Gic) u64 {
        return self.virtMisr();
    }

    pub fn ichEisr(self: *const Gic) u64 {
        return self.virtEoiState();
    }

    pub fn ichElrsr(self: *const Gic) u64 {
        var r: u64 = 0;
        for (self.vcpu3.lr, 0..) |lr, i| {
            if (lr & LR_STATE == 0 and (lr & LR_HW != 0 or lr & LR_EOI == 0)) r |= @as(u64, 1) << @intCast(i);
        }
        return r;
    }

    /// ICH_AP0R0/AP1R0_EL2, and ICV_AP0R0/AP1R0_EL1 (the same state).
    pub fn ichApr(self: *const Gic, g1: bool) u64 {
        return self.vcpu3.apr[@intFromBool(g1)];
    }

    pub fn ichSetApr(self: *Gic, g1: bool, value: u64) void {
        self.vcpu3.apr[@intFromBool(g1)] = value & 0xffff_ffff;
        self.virt3IrqFiq();
    }

    // The guest's registers, ICV_*_EL1.

    pub fn icvPmr(self: *const Gic) u64 {
        return (self.vcpu3.vmcr >> VMCR_VPMR_SHIFT) & 0xff;
    }

    pub fn icvSetPmr(self: *Gic, value: u64) void {
        const p = value & ((0xff << (8 - V3_VPRIBITS)) & 0xff);
        self.vcpu3.vmcr = (self.vcpu3.vmcr & ~(@as(u64, 0xff) << VMCR_VPMR_SHIFT)) | (p << VMCR_VPMR_SHIFT);
        self.virt3IrqFiq();
    }

    pub fn icvBpr(self: *const Gic, g1: bool) u64 {
        if (g1 and self.vcpu3.vmcr & VMCR_VCBPR != 0) return @min(self.readVbpr(false) + 1, 7);
        return self.readVbpr(g1);
    }

    pub fn icvSetBpr(self: *Gic, g1: bool, value: u64) void {
        if (g1 and self.vcpu3.vmcr & VMCR_VCBPR != 0) return;
        self.writeVbpr(g1, value);
        self.virt3IrqFiq();
    }

    pub fn icvIgrpen(self: *const Gic, g1: bool) u64 {
        return (self.vcpu3.vmcr >> @intFromBool(g1)) & 1;
    }

    pub fn icvSetIgrpen(self: *Gic, g1: bool, value: u64) void {
        const b: u64 = if (g1) VMCR_VENG1 else VMCR_VENG0;
        self.vcpu3.vmcr = if (value & 1 != 0) self.vcpu3.vmcr | b else self.vcpu3.vmcr & ~b;
        self.virt3Update();
    }

    /// ICV_CTLR_EL1: A3V, 16 bits of INTID, the priority bits; EOImode
    /// and CBPR are VMCR's VEOIM and VCBPR.
    pub fn icvCtlr(self: *const Gic) u64 {
        var v: u64 = (1 << 15) | (1 << 11) | ((V3_VPRIBITS - 1) << 8);
        if (self.vcpu3.vmcr & VMCR_VEOIM != 0) v |= 2;
        if (self.vcpu3.vmcr & VMCR_VCBPR != 0) v |= 1;
        return v;
    }

    pub fn icvSetCtlr(self: *Gic, value: u64) void {
        var m = self.vcpu3.vmcr & ~(VMCR_VCBPR | VMCR_VEOIM);
        if (value & 1 != 0) m |= VMCR_VCBPR;
        if (value & 2 != 0) m |= VMCR_VEOIM;
        self.vcpu3.vmcr = m;
        self.virt3IrqFiq();
    }

    pub fn icvRpr(self: *const Gic) u64 {
        return self.virtRprio();
    }

    pub fn icvHppir(self: *const Gic, g1: bool) u64 {
        const i = self.hppvi() orelse return SPURIOUS;
        const lr = self.vcpu3.lr[i];
        if ((lr & LR_GROUP != 0) != g1) return SPURIOUS;
        return lr & 0xffff_ffff;
    }

    /// ICV_IAR0/1_EL1: the highest-priority pending list register of the
    /// group, if it can preempt, made active (its group priority set in
    /// the APR); a special INTID in it only loses its pending state.
    pub fn icvAck(self: *Gic, g1: bool) u64 {
        var intid: u64 = SPURIOUS;
        if (self.hppvi()) |i| {
            const lr = self.vcpu3.lr[i];
            if ((lr & LR_GROUP != 0) == g1 and self.virtCanPreempt(lr)) {
                intid = lr & 0xffff_ffff;
                if (intid >= 1020 and intid <= 1023) {
                    self.vcpu3.lr[i] &= ~LR_PENDING;
                } else {
                    const prio = lr3Prio(lr) & self.virtGprioMask(g1);
                    const bitn: u5 = @intCast((prio >> (8 - V3_VPREBITS)) % 32);
                    self.vcpu3.lr[i] = (lr & ~LR_PENDING) | LR_ACTIVE;
                    self.vcpu3.apr[@intFromBool(g1)] |= @as(u64, 1) << bitn;
                }
            }
        }
        self.virt3Update();
        return intid;
    }

    /// The first list register with `irq` active.
    fn virtFindActive(self: *const Gic, irq: u64) ?usize {
        for (self.vcpu3.lr, 0..) |lr, i| {
            if (lr & LR_ACTIVE != 0 and lr & 0xffff_ffff == irq) return i;
        }
        return null;
    }

    /// A list register's interrupt deactivated: with HW its physical
    /// interrupt too (QEMU's icc_deactivate_irq).
    fn virtDeactivate(self: *Gic, i: usize) void {
        const lr = self.vcpu3.lr[i];
        if (lr & LR_HW != 0) {
            const pirq: u32 = @truncate((lr >> 32) & 0x3ff);
            if (pirq < 1020) {
                if (pirq < 32) {
                    put(&self.active, pirq, false);
                } else if (pirq < N) {
                    self.setActiveWord(pirq / 32, @as(u32, 1) << @intCast(pirq % 32), false);
                    self.share();
                }
                self.notify.func(self.notify.ctx);
            }
        }
        self.vcpu3.lr[i] = lr & ~LR_ACTIVE;
    }

    fn virtEoiCountUp(self: *Gic) void {
        const c = ((self.vcpu3.hcr >> 27) + 1) & 0x1f;
        self.vcpu3.hcr = (self.vcpu3.hcr & ~ICH_HCR.EOICOUNT) | (c << 27);
    }

    /// The lowest set bit of the active priorities, cleared; its priority
    /// (or 0xff, none).
    fn virtDropPrio(self: *Gic) u32 {
        const a0: u32 = @truncate(self.vcpu3.apr[0]);
        const a1: u32 = @truncate(self.vcpu3.apr[1]);
        if (a0 == 0 and a1 == 0) return 0xff;
        const c0: u32 = @ctz(a0);
        const c1: u32 = @ctz(a1);
        if (c0 <= c1) {
            self.vcpu3.apr[0] = a0 & (a0 -% 1);
            return c0 << (V3_MIN_VBPR + 1);
        }
        self.vcpu3.apr[1] = a1 & (a1 -% 1);
        return c1 << (V3_MIN_VBPR + 1);
    }

    /// ICV_EOIR0/1_EL1: the priority drop, and -- with EOImode 0, of an
    /// active list register of the group at that priority -- the
    /// deactivation; naming nothing active, EOIcount.
    pub fn icvEoi(self: *Gic, g1: bool, value: u64) void {
        const irq = value & 0xffffff;
        if (irq >= 1020 and irq <= 1023) return;
        const drop = self.virtDropPrio();
        if (drop == 0xff) return;
        if (self.virtFindActive(irq)) |i| {
            const lr = self.vcpu3.lr[i];
            const gp = lr3Prio(lr) & self.virtGprioMask(g1);
            if ((lr & LR_GROUP != 0) == g1 and gp == drop) {
                if (self.vcpu3.vmcr & VMCR_VEOIM == 0 or irq >= 8192) self.virtDeactivate(i);
            }
        } else if (irq < 8192) self.virtEoiCountUp();
        self.virt3Update();
    }

    /// ICV_DIR_EL1: with EOImode 1 only.
    pub fn icvDir(self: *Gic, value: u64) void {
        const irq = value & 0xffffff;
        if (irq >= 1020) return;
        if (self.vcpu3.vmcr & VMCR_VEOIM == 0) return;
        if (self.virtFindActive(irq)) |i| self.virtDeactivate(i) else self.virtEoiCountUp();
        self.virt3Update();
    }

    // -- LPIs and the ITS (PLAN.md M29 CV-1) ----------------------------------
    //
    // QEMU's (hw/intc/arm_gicv3_redist.c, arm_gicv3_its.c) for virt's GICv3
    // with an ITS: GICD_TYPER.LPIS and GICR_TYPER.PLPIS, 16 bits of INTID.
    // A redistributor's LPIs live in guest memory -- the configuration table
    // at GICR_PROPBASER (a byte per LPI: enable in bit 0, the priority in
    // 7:2), the pending table at GICR_PENDBASER (a bit per INTID) -- and
    // the redistributor caches only the highest-priority pending one
    // (`hpp_irq`, `hpp_prio`), rescanning the tables when QEMU does. An
    // acknowledged LPI is not pending and has no active state; its
    // priority is the running one until the EOI drops it.
    //
    // The ITS translates (DeviceID, EventID) to an LPI and a collection
    // (a redistributor) through tables in guest memory in QEMU's layout:
    // the device table (8-byte entries: valid, ITT size, ITT address) and
    // the collection table (8-byte: valid, the target's processor number)
    // at GITS_BASER0/1, flat or two-level, and each device's interrupt
    // translation table (12-byte entries). Its command queue at
    // GITS_CBASER is processed, to the end, on every GITS_CWRITER write
    // (and when the ITS is enabled): MAPD, MAPC, MAPTI, MAPI, INT, CLEAR,
    // DISCARD, INV, INVALL, MOVI, MOVALL, SYNC; a command that cannot read
    // or write its table stalls the queue (GITS_CREADR.Stalled). A write to
    // GITS_TRANSLATER is device 0's event: a CPU's store has no requester
    // ID. No virtual LPIs (a GICv3, not a v4).

    pub const LPI_START: u32 = 8192;
    /// GICR_CTLR.CES: EnableLPIs can be cleared (QEMU's, with LPIs).
    const LPI_CES: u32 = 1 << 1;
    /// GICD_TYPER.IDbits (16 bits of INTID).
    const LPI_IDBITS: u64 = 15;
    pub const ITS_SIZE: u32 = 0x20000;

    pub const Lpi = struct {
        /// GICR_CTLR (EnableLPIs, CES), GICR_PROPBASER and GICR_PENDBASER.
        ctlr: u32 = 0,
        propbaser: u64 = 0,
        pendbaser: u64 = 0,
        hpp_irq: u32 = SPURIOUS,
        hpp_prio: u32 = 0xff,
    };

    pub const TableDesc = struct {
        indirect: bool = false,
        page_sz: u64 = 0,
        entry_sz: u64 = 0,
        base: u64 = 0,
        entries: u64 = 0,
    };

    pub const Its = struct {
        /// GITS_CTLR: Enabled (0) and Quiescent (31, set at reset).
        ctlr: u32 = 1 << 31,
        cbaser: u64 = 0,
        cwriter: u64 = 0,
        creadr: u64 = 0,
        baser: [8]u64 = @splat(0),
        /// What GITS_BASER0/1 and CBASER said when the ITS was enabled.
        dt: TableDesc = .{},
        ct: TableDesc = .{},
        cq_base: u64 = 0,
        cq_entries: u64 = 0,
    };

    /// GITS_TYPER: physical LPIs, 12-byte ITT entries, 16 bits of EventID,
    /// DeviceID and CollectionID (CIL).
    const GITS_TYPER: u64 = 1 | (0xb << 4) | (LPI_IDBITS << 8) | (0xf << 13) | (0xf << 32) | (1 << 36);
    const BASER_RO: u64 = (0x1f << 48) | (0x7 << 56);

    /// Map the ITS (QEMU's virt: 0x08080000, a control and a translation
    /// frame) and give every redistributor LPIs. Called on CPU 0's GIC
    /// before the other CPUs' exist: `createBanked` copies `lpis` to them.
    pub fn addIts(self: *Gic, space: *AddressSpace, base: u32) !void {
        self.lpis = true;
        self.space = space;
        self.lpi.ctlr = LPI_CES;
        self.itsReset();
        try space.addMmio("gic_its", base, ITS_SIZE, .{ .ctx = self, .read = itsRead, .write = itsWrite });
    }

    fn itsReset(self: *Gic) void {
        self.its = .{};
        // GITS_BASER0: the device table, BASER1 the collections; 64K
        // pages, 8-byte entries.
        self.its.baser[0] = (1 << 56) | (2 << 8) | (7 << 48);
        self.its.baser[1] = (4 << 56) | (2 << 8) | (7 << 48);
    }

    fn memRead(self: *Gic, addr: u64, comptime T: type) ?T {
        var b: [@sizeOf(T)]u8 = undefined;
        self.space.?.readBytes(addr, &b) catch return null;
        return std.mem.readInt(T, &b, .little);
    }

    fn memWrite(self: *Gic, addr: u64, comptime T: type, v: T) bool {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .little);
        self.space.?.writeBytesHooked(addr, &b) catch return false;
        return true;
    }

    fn lpiIdbits(self: *const Gic) u64 {
        return @min(self.lpi.propbaser & 0x1f, LPI_IDBITS);
    }

    fn propBase(self: *const Gic) u64 {
        return self.lpi.propbaser & (((@as(u64, 1) << 40) - 1) << 12);
    }

    fn pendBase(self: *const Gic) u64 {
        return self.lpi.pendbaser & (((@as(u64, 1) << 36) - 1) << 16);
    }

    /// QEMU's update_for_one_lpi (GICD_CTLR.DS is one: the priority as
    /// the table has it).
    fn lpiConsider(self: *Gic, irq: u32) void {
        const b = self.memRead(self.propBase() + (irq - LPI_START), u8) orelse 0;
        if (b & 1 == 0) return;
        const prio: u32 = b & 0xfc;
        if (prio < self.lpi.hpp_prio or (prio == self.lpi.hpp_prio and irq <= self.lpi.hpp_irq)) {
            self.lpi.hpp_irq = irq;
            self.lpi.hpp_prio = prio;
        }
    }

    /// QEMU's gicv3_redist_update_lpi_only: the pending table scanned
    /// (the cached INTID left as it was when nothing is pending).
    fn lpiRescan(self: *Gic) void {
        if (self.lpi.ctlr & 1 == 0) return;
        const size = @as(u64, 1) << @intCast(self.lpiIdbits() + 1);
        const base = self.pendBase();
        self.lpi.hpp_prio = 0xff;
        var i: u64 = LPI_START / 8;
        while (i < size / 8) : (i += 1) {
            var pend = self.memRead(base + i, u8) orelse 0;
            while (pend != 0) {
                const bitn: u3 = @intCast(@ctz(pend));
                pend &= pend - 1;
                self.lpiConsider(@intCast(i * 8 + bitn));
            }
        }
    }

    fn lpiUpdate(self: *Gic) void {
        self.lpiRescan();
        self.notify.func(self.notify.ctx);
    }

    /// QEMU's gicv3_redist_lpi_pending: the pending table's bit, and the
    /// cache.
    fn lpiPending(self: *Gic, irq: u32, level: bool) void {
        const addr = self.pendBase() + irq / 8;
        const old = self.memRead(addr, u8) orelse 0;
        const bitm: u8 = @as(u8, 1) << @intCast(irq % 8);
        if ((old & bitm != 0) == level) return;
        _ = self.memWrite(addr, u8, if (level) old | bitm else old & ~bitm);
        if (level) {
            self.lpiConsider(irq);
            self.notify.func(self.notify.ctx);
        } else if (irq == self.lpi.hpp_irq) {
            self.lpiUpdate();
        }
    }

    /// QEMU's gicv3_redist_process_lpi.
    fn lpiProcess(self: *Gic, irq: u32, level: bool) void {
        if (self.lpi.ctlr & 1 == 0 or irq > (@as(u64, 1) << @intCast(self.lpiIdbits() + 1)) - 1 or irq < LPI_START) return;
        self.lpiPending(irq, level);
    }

    /// The pending LPI this redistributor would signal, if any, as `best`
    /// weighs it: LPIs enabled, group 1 enabled in the distributor.
    fn lpiCandidate(self: *const Gic) ?u32 {
        if (!self.lpis or self.lpi.ctlr & 1 == 0 or self.dist_ctlr & 2 == 0 or self.lpi.hpp_prio == 0xff) return null;
        return self.lpi.hpp_irq;
    }

    fn redistLpiRead(self: *const Gic, off: u32, size: u8) ?u64 {
        if (!self.lpis) return null;
        return switch (off) {
            0x0000 => self.lpi.ctlr,
            0x0070 => self.lpi.propbaser & sizeMask64(size),
            0x0074 => self.lpi.propbaser >> 32,
            0x0078 => self.lpi.pendbaser & sizeMask64(size),
            0x007c => self.lpi.pendbaser >> 32,
            else => null,
        };
    }

    fn redistLpiWrite(self: *Gic, off: u32, size: u8, value: u64) bool {
        if (!self.lpis) return false;
        switch (off) {
            0x0000 => {
                if (value & 1 != 0) {
                    self.lpi.ctlr |= 1;
                    self.lpiUpdate();
                } else {
                    self.lpi.ctlr &= ~@as(u32, 1);
                    self.notify.func(self.notify.ctx);
                }
            },
            0x0070 => self.lpi.propbaser = put64(self.lpi.propbaser, 0, size, value),
            0x0074 => self.lpi.propbaser = put64(self.lpi.propbaser, 32, 4, value),
            0x0078 => self.lpi.pendbaser = put64(self.lpi.pendbaser, 0, size, value),
            0x007c => self.lpi.pendbaser = put64(self.lpi.pendbaser, 32, 4, value),
            else => return false,
        }
        return true;
    }

    /// `old` with `size` bytes of `value` at bit `at` (a 32- or 64-bit
    /// register half or whole).
    fn put64(old: u64, comptime at: u6, size: u8, value: u64) u64 {
        const m = sizeMask64(@min(size, 8 - at / 8)) << at;
        return (old & ~m) | ((value << at) & m);
    }

    /// The redistributor the ITS names by processor number.
    fn rdOf(self: *Gic, n: u64) ?*Gic {
        const p = self.peers orelse return if (n == 0) self else null;
        return if (n < p.n) p.gics[n] else null;
    }

    fn cpuCount(self: *const Gic) u64 {
        return if (self.peers) |p| p.n else 1;
    }

    /// QEMU's extract_table_params and extract_cmdq_params.
    fn itsTables(self: *Gic) void {
        const s = &self.its;
        s.dt = .{};
        s.ct = .{};
        for (s.baser) |v| {
            if (v == 0) continue;
            const page_sz: u64 = switch ((v >> 8) & 3) {
                0 => 0x1000,
                1 => 0x4000,
                else => 0x10000,
            };
            const pages = (v & 0xff) + 1;
            const td = switch ((v >> 56) & 7) {
                1 => &s.dt,
                4 => &s.ct,
                else => continue,
            };
            td.* = .{};
            if (v >> 63 == 0) continue;
            // 16 bits of DeviceID (DEVBITS + 1) and of CollectionID
            // (CIDBITS + 1, CIL set).
            const idbits: u6 = 16;
            td.page_sz = page_sz;
            td.indirect = (v >> 62) & 1 != 0;
            td.entry_sz = ((v >> 48) & 0x1f) + 1;
            td.base = if (page_sz == 0x10000)
                (((v >> 16) & 0xffff_ffff) << 16) | (((v >> 12) & 0xf) << 48)
            else
                ((v >> 12) & ((@as(u64, 1) << 36) - 1)) << 12;
            td.entries = if (!td.indirect) (pages * page_sz) / td.entry_sz else ((pages * page_sz) / 8) * (page_sz / td.entry_sz);
            td.entries = @min(td.entries, @as(u64, 1) << idbits);
        }
        s.cq_base = 0;
        s.cq_entries = 0;
        if (s.cbaser >> 63 != 0) {
            s.cq_entries = (((s.cbaser & 0xff) + 1) * 0x1000) / 32;
            s.cq_base = ((s.cbaser >> 12) & ((@as(u64, 1) << 40) - 1)) << 12;
        }
    }

    /// QEMU's table_entry_addr: null for an invalid level-2 table, error
    /// when the level-1 entry cannot be read.
    fn itsEntryAddr(self: *Gic, td: *const TableDesc, idx: u64) error{Mem}!?u64 {
        if (!td.indirect) return td.base + idx * td.entry_sz;
        const l2idx = idx / (td.page_sz / 8);
        const l2 = self.memRead(td.base + l2idx * 8, u64) orelse return error.Mem;
        if (l2 >> 63 == 0) return null;
        const per = td.page_sz / td.entry_sz;
        return (l2 & ((@as(u64, 1) << 51) - 1)) + (idx % per) * td.entry_sz;
    }

    const Dte = struct { valid: bool = false, size: u64 = 0, itt: u64 = 0 };
    const Cte = struct { valid: bool = false, rdbase: u64 = 0 };
    const Ite = struct { valid: bool = false, physical: bool = false, intid: u32 = 0, icid: u32 = 0, doorbell: u32 = 0 };

    const Res = enum { ok, cont, stall };

    fn getDte(self: *Gic, devid: u64) error{Mem}!Dte {
        const a = (try self.itsEntryAddr(&self.its.dt, devid)) orelse return .{};
        const v = self.memRead(a, u64) orelse return error.Mem;
        return .{ .valid = v & 1 != 0, .size = (v >> 1) & 0x1f, .itt = ((v >> 6) & ((@as(u64, 1) << 44) - 1)) << 8 };
    }

    fn getCte(self: *Gic, icid: u64) error{Mem}!Cte {
        const a = (try self.itsEntryAddr(&self.its.ct, icid)) orelse return .{};
        const v = self.memRead(a, u64) orelse return error.Mem;
        return .{ .valid = v & 1 != 0, .rdbase = (v >> 1) & 0xffff };
    }

    fn getIte(self: *Gic, eventid: u64, dte: Dte) error{Mem}!Ite {
        const a = dte.itt + eventid * 12;
        const l = self.memRead(a, u64) orelse return error.Mem;
        const h = self.memRead(a + 8, u32) orelse return error.Mem;
        return .{ .valid = l & 1 != 0, .physical = (l >> 1) & 1 != 0, .intid = @truncate((l >> 2) & 0xff_ffff), .icid = @truncate((l >> 32) & 0xffff), .doorbell = h & 0xff_ffff };
    }

    fn putIte(self: *Gic, eventid: u64, dte: Dte, ite: Ite) bool {
        var l: u64 = 0;
        var h: u32 = 0;
        if (ite.valid) {
            l = 1 | (@as(u64, @intFromBool(ite.physical)) << 1) | (@as(u64, ite.intid & 0xff_ffff) << 2) | (@as(u64, ite.icid & 0xffff) << 32);
            h = ite.doorbell & 0xff_ffff;
        }
        const a = dte.itt + eventid * 12;
        return self.memWrite(a, u64, l) and self.memWrite(a + 8, u32, h);
    }

    fn putEntry(self: *Gic, td: *const TableDesc, idx: u64, v: u64) bool {
        const a = (self.itsEntryAddr(td, idx) catch return false) orelse return true;
        return self.memWrite(a, u64, v);
    }

    /// QEMU's lookup_ite.
    fn lookupIte(self: *Gic, devid: u64, eventid: u64, ite: *Ite, dte: *Dte) Res {
        if (devid >= self.its.dt.entries) return .cont;
        dte.* = self.getDte(devid) catch return .stall;
        if (!dte.valid) return .cont;
        if (eventid >= @as(u64, 1) << @intCast(dte.size + 1)) return .cont;
        ite.* = self.getIte(eventid, dte.*) catch return .stall;
        if (!ite.valid) return .cont;
        return .ok;
    }

    /// QEMU's lookup_cte.
    fn lookupCte(self: *Gic, icid: u64, cte: *Cte) Res {
        if (icid >= self.its.ct.entries) return .cont;
        cte.* = self.getCte(icid) catch return .stall;
        if (!cte.valid) return .cont;
        if (cte.rdbase >= self.cpuCount()) return .cont;
        return .ok;
    }

    const ItsOp = enum { interrupt, clear, discard };

    /// QEMU's do_process_its_cmd: INT, CLEAR, DISCARD, and a
    /// GITS_TRANSLATER write.
    fn itsTranslate(self: *Gic, devid: u64, eventid: u64, op: ItsOp) Res {
        var dte: Dte = .{};
        var ite: Ite = .{};
        const r = self.lookupIte(devid, eventid, &ite, &dte);
        if (r != .ok) return r;
        if (!ite.physical) return .cont;
        var cte: Cte = .{};
        const rc = self.lookupCte(ite.icid, &cte);
        if (rc != .ok) return rc;
        self.rdOf(cte.rdbase).?.lpiProcess(ite.intid, op == .interrupt);
        if (op == .discard) return if (self.putIte(eventid, dte, .{})) .ok else .stall;
        return .ok;
    }

    fn lpiInRange(id: u64) bool {
        return id >= LPI_START and id < @as(u64, 1) << (LPI_IDBITS + 1);
    }

    /// One command; QEMU's process_cmdq's switch.
    fn itsCommand(self: *Gic, pkt: *const [4]u64) Res {
        const devid = pkt[0] >> 32;
        const eventid = pkt[1] & 0xffff_ffff;
        switch (pkt[0] & 0xff) {
            0x03 => return self.itsTranslate(devid, eventid, .interrupt),
            0x04 => return self.itsTranslate(devid, eventid, .clear),
            0x0f => return self.itsTranslate(devid, eventid, .discard),
            0x05 => return .ok, // SYNC: everything is done already
            0x08 => {
                // MAPD
                const size = pkt[1] & 0x1f;
                const itt = (pkt[2] & (((@as(u64, 1) << 44) - 1) << 8)) >> 8;
                const valid = pkt[2] >> 63 != 0;
                if (devid >= self.its.dt.entries) return .cont;
                if (size > LPI_IDBITS) return .cont;
                const v: u64 = if (valid) 1 | (size << 1) | (itt << 6) else 0;
                return if (self.putEntry(&self.its.dt, devid, v)) .ok else .stall;
            },
            0x09 => {
                // MAPC
                const icid = pkt[2] & 0xffff;
                const valid = pkt[2] >> 63 != 0;
                const rdbase = if (valid) ((pkt[2] >> 16) & 0xffff_ffff) & 0xffff else 0;
                if (icid >= self.its.ct.entries) return .cont;
                if (valid and rdbase >= self.cpuCount()) return .cont;
                const v: u64 = if (valid) 1 | (rdbase << 1) else 0;
                return if (self.putEntry(&self.its.ct, icid, v)) .ok else .stall;
            },
            0x0a, 0x0b => {
                // MAPTI, MAPI
                const icid = pkt[2] & 0xffff;
                const pintid = if (pkt[0] & 0xff == 0x0b) eventid else pkt[1] >> 32;
                if (devid >= self.its.dt.entries) return .cont;
                const dte = self.getDte(devid) catch return .stall;
                if (icid >= self.its.ct.entries) return .cont;
                if (!dte.valid) return .cont;
                if (eventid >= @as(u64, 1) << @intCast(dte.size + 1)) return .cont;
                if (!lpiInRange(pintid)) return .cont;
                const ite = Ite{ .valid = true, .physical = true, .intid = @truncate(pintid), .icid = @truncate(icid), .doorbell = SPURIOUS };
                return if (self.putIte(eventid, dte, ite)) .ok else .stall;
            },
            0x0c => {
                // INV
                var dte: Dte = .{};
                var ite: Ite = .{};
                const r = self.lookupIte(devid, eventid, &ite, &dte);
                if (r != .ok) return r;
                if (!ite.physical) return .cont;
                var cte: Cte = .{};
                const rc = self.lookupCte(ite.icid, &cte);
                if (rc != .ok) return rc;
                self.rdOf(cte.rdbase).?.lpiUpdate();
                return .ok;
            },
            0x0d => {
                // INVALL: every redistributor's cache.
                var i: u64 = 0;
                while (i < self.cpuCount()) : (i += 1) self.rdOf(i).?.lpiUpdate();
                return .ok;
            },
            0x01 => {
                // MOVI
                const new_icid = pkt[2] & 0xffff;
                var dte: Dte = .{};
                var ite: Ite = .{};
                const r = self.lookupIte(devid, eventid, &ite, &dte);
                if (r != .ok) return r;
                if (!ite.physical) return .cont;
                var old: Cte = .{};
                var new: Cte = .{};
                const r1 = self.lookupCte(ite.icid, &old);
                if (r1 != .ok) return r1;
                const r2 = self.lookupCte(new_icid, &new);
                if (r2 != .ok) return r2;
                if (old.rdbase != new.rdbase) lpiMove(self.rdOf(old.rdbase).?, self.rdOf(new.rdbase).?, ite.intid);
                ite.icid = @truncate(new_icid);
                return if (self.putIte(eventid, dte, ite)) .ok else .stall;
            },
            0x0e => {
                // MOVALL
                const rd1 = (pkt[2] >> 16) & ((@as(u64, 1) << 36) - 1);
                const rd2 = (pkt[3] >> 16) & ((@as(u64, 1) << 36) - 1);
                if (rd1 >= self.cpuCount() or rd2 >= self.cpuCount()) return .cont;
                if (rd1 == rd2) return .ok;
                lpiMoveAll(self.rdOf(rd1).?, self.rdOf(rd2).?);
                return .ok;
            },
            else => return .ok, // unknown (and the GICv4 commands): skipped
        }
    }

    /// QEMU's gicv3_redist_mov_lpi.
    fn lpiMove(src: *Gic, dest: *Gic, irq: u32) void {
        if (src.lpi.ctlr & 1 == 0 or dest.lpi.ctlr & 1 == 0) return;
        const idbits = @min(src.lpiIdbits(), dest.lpiIdbits());
        if (irq / 8 >= @as(u64, 1) << @intCast(idbits + 1)) return;
        const addr = src.pendBase() + irq / 8;
        const old = src.memRead(addr, u8) orelse 0;
        const bitm: u8 = @as(u8, 1) << @intCast(irq % 8);
        if (old & bitm == 0) return;
        _ = src.memWrite(addr, u8, old & ~bitm);
        if (irq == src.lpi.hpp_irq) src.lpiUpdate();
        dest.lpiPending(irq, true);
    }

    /// QEMU's gicv3_redist_movall_lpis.
    fn lpiMoveAll(src: *Gic, dest: *Gic) void {
        if (src.lpi.ctlr & 1 == 0 or dest.lpi.ctlr & 1 == 0) return;
        const idbits = @min(src.lpiIdbits(), dest.lpiIdbits());
        const size = @as(u64, 1) << @intCast(idbits + 1);
        var i: u64 = LPI_START / 8;
        while (i < size / 8) : (i += 1) {
            const sp = src.memRead(src.pendBase() + i, u8) orelse 0;
            if (sp == 0) continue;
            const dp = dest.memRead(dest.pendBase() + i, u8) orelse 0;
            _ = src.memWrite(src.pendBase() + i, u8, 0);
            _ = dest.memWrite(dest.pendBase() + i, u8, dp | sp);
        }
        src.lpiUpdate();
        dest.lpiUpdate();
    }

    /// QEMU's process_cmdq: from GITS_CREADR to GITS_CWRITER.
    fn itsProcessQueue(self: *Gic) void {
        const s = &self.its;
        if (s.ctlr & 1 == 0) return;
        const wr = (s.cwriter >> 5) & 0x7fff;
        if (wr >= s.cq_entries) return;
        var rd = (s.creadr >> 5) & 0x7fff;
        if (rd >= s.cq_entries) return;
        while (wr != rd) {
            var pkt: [4]u64 = undefined;
            var ok = true;
            for (&pkt, 0..) |*w, k| {
                w.* = self.memRead(s.cq_base + rd * 32 + k * 8, u64) orelse blk: {
                    ok = false;
                    break :blk 0;
                };
            }
            if (!ok or self.itsCommand(&pkt) == .stall) {
                s.creadr |= 1;
                break;
            }
            rd = (rd + 1) % s.cq_entries;
            s.creadr = (s.creadr & ~(@as(u64, 0x7fff) << 5)) | (rd << 5);
        }
    }

    fn itsRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const s = &self.its;
        if (offset >= 0x10000) return 0; // the translation frame: GITS_TRANSLATER is write-only
        const off: u32 = @truncate(offset);
        if (v3Id(off, 0x94)) |v| return v;
        if (size == 8) return switch (off) {
            0x08 => GITS_TYPER,
            0x80 => s.cbaser,
            0x88 => s.cwriter,
            0x90 => s.creadr,
            0x100...0x13f => if (off & 7 == 0) s.baser[(off - 0x100) / 8] else 0,
            else => 0,
        };
        return switch (off) {
            0x00 => s.ctlr,
            0x04 => 0x43b, // QEMU's gicv3_iidr
            0x08 => GITS_TYPER & 0xffff_ffff,
            0x0c => GITS_TYPER >> 32,
            0x80 => s.cbaser & 0xffff_ffff,
            0x84 => s.cbaser >> 32,
            0x88 => s.cwriter & 0xffff_ffff,
            0x8c => s.cwriter >> 32,
            0x90 => s.creadr & 0xffff_ffff,
            0x94 => s.creadr >> 32,
            0x100...0x13f => blk: {
                const v = s.baser[(off - 0x100) / 8];
                break :blk if (off & 4 != 0) v >> 32 else v & 0xffff_ffff;
            },
            else => 0,
        };
    }

    fn itsWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Gic = @ptrCast(@alignCast(ctx));
        const s = &self.its;
        if (offset >= 0x10000) {
            // GITS_TRANSLATER: device 0 (a CPU's store has no requester ID).
            if (offset == 0x10040 and s.ctlr & 1 != 0) _ = self.itsTranslate(0, value & 0xffff_ffff, .interrupt);
            return;
        }
        const off: u32 = @truncate(offset);
        const enabled = s.ctlr & 1 != 0;
        if (size == 8) {
            switch (off) {
                0x80 => if (!enabled) {
                    s.cbaser = value;
                    s.creadr = 0;
                },
                0x88 => {
                    s.cwriter = value & ~@as(u64, 1);
                    if (s.cwriter != s.creadr) self.itsProcessQueue();
                },
                0x90 => s.creadr = value & ~@as(u64, 1), // DS: writable
                0x100...0x13f => if (!enabled and off & 7 == 0) {
                    const i = (off - 0x100) / 8;
                    if (s.baser[i] != 0) s.baser[i] = (s.baser[i] & BASER_RO) | (value & ~BASER_RO);
                },
                else => {},
            }
            return;
        }
        const v = value & 0xffff_ffff;
        switch (off) {
            0x00 => {
                if (v & 1 != 0) {
                    s.ctlr |= 1;
                    self.itsTables();
                    self.itsProcessQueue();
                } else s.ctlr &= ~@as(u32, 1);
            },
            0x80 => if (!enabled) {
                s.cbaser = (s.cbaser & ~@as(u64, 0xffff_ffff)) | v;
                s.creadr = 0;
            },
            0x84 => if (!enabled) {
                s.cbaser = (s.cbaser & 0xffff_ffff) | (v << 32);
                s.creadr = 0;
            },
            0x88 => {
                s.cwriter = (s.cwriter & ~@as(u64, 0xffff_ffff)) | (v & ~@as(u64, 1));
                if (s.cwriter != s.creadr) self.itsProcessQueue();
            },
            0x8c => s.cwriter = (s.cwriter & 0xffff_ffff) | (v << 32),
            0x90 => s.creadr = (s.creadr & ~@as(u64, 0xffff_ffff)) | (v & ~@as(u64, 1)),
            0x94 => s.creadr = (s.creadr & 0xffff_ffff) | (v << 32),
            0x100...0x13f => if (!enabled) {
                const i = (off - 0x100) / 8;
                if (s.baser[i] != 0) {
                    if (off & 4 != 0) {
                        const hi = (v << 32) & ~BASER_RO;
                        s.baser[i] = (s.baser[i] & (BASER_RO | 0xffff_ffff)) | hi;
                    } else {
                        const lo = v & ~BASER_RO;
                        s.baser[i] = (s.baser[i] & (BASER_RO | 0xffff_ffff_0000_0000)) | lo;
                    }
                }
            },
            else => {},
        }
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
    g.iccEoi(true, 30);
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
    g.iccSgi((3 << 24) | 1, true); // INTID 3, target list {0}
    try testing.expectEqual(3, g.iccAck(true));
    g.iccEoi(true, 3);
    // Another core's affinity, or "everyone else": nobody here.
    g.iccSgi((3 << 24) | (1 << 16) | 1, true);
    g.iccSgi((3 << 24) | (1 << 40), true);
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
    // IROUTER keeps what is written, for the SPIs only.
    Gic.distWrite(&g, 0x6000 + 8 * 40, 8, 0x8000_0000_01);
    try testing.expectEqual(0x8000_0000_01, Gic.distRead(&g, 0x6000 + 8 * 40, 8));
    Gic.distWrite(&g, 0x6000 + 8 * 5, 8, 1);
    try testing.expectEqual(0, Gic.distRead(&g, 0x6000 + 8 * 5, 8));
    // PIDR2: architecture version 3; GICR_TYPER: the last redistributor.
    try testing.expectEqual(0x3b, Gic.distRead(&g, 0xffe8, 4));
    try testing.expectEqual(0x3b, rr(&g, 0xffe8));
    try testing.expectEqual((1 << 24) | (1 << 4), Gic.redistRead(&g, 0x8, 8));
}

test "GICv3 with 128 interrupts (mps3-an536): ITLinesNumber 3, the SPIs past 127 RAZ/WI, their lines ignored" {
    var g = Gic{ .version = .v3, .notify = .{ .ctx = null, .func = nop }, .nirq = 128 };
    g.reset();
    try testing.expectEqual(128, g.nirq); // reset keeps it
    try testing.expectEqual(3, Gic.distRead(&g, 0x004, 4) & 0x1f);
    dw(&g, 0x000, 2);
    g.iccSetIgrpen(true, 1);
    g.iccSetPmr(0xff);
    // INTID 127 is the last: its enable, group, priority and IROUTER stick.
    dw(&g, 0x080 + 4 * 3, 0xffff_ffff);
    dw(&g, 0x100 + 4 * 3, 1 << 31);
    try testing.expectEqual(1 << 31, Gic.distRead(&g, 0x100 + 4 * 3, 4));
    Gic.distWrite(&g, 0x400 + 127, 1, 0x40);
    try testing.expectEqual(0x40, Gic.distRead(&g, 0x400 + 127, 1));
    Gic.distWrite(&g, 0x6000 + 8 * 127, 8, 1);
    try testing.expectEqual(1, Gic.distRead(&g, 0x6000 + 8 * 127, 8));
    // INTID 128 up: nothing.
    dw(&g, 0x080 + 4 * 4, 0xffff_ffff);
    dw(&g, 0x100 + 4 * 4, 1);
    dw(&g, 0x200 + 4 * 4, 1);
    try testing.expectEqual(0, Gic.distRead(&g, 0x080 + 4 * 4, 4));
    try testing.expectEqual(0, Gic.distRead(&g, 0x100 + 4 * 4, 4));
    try testing.expectEqual(0, Gic.distRead(&g, 0x200 + 4 * 4, 4));
    Gic.distWrite(&g, 0x400 + 128, 1, 0x40);
    try testing.expectEqual(0, Gic.distRead(&g, 0x400 + 128, 1));
    Gic.distWrite(&g, 0x6000 + 8 * 128, 8, 1);
    try testing.expectEqual(0, Gic.distRead(&g, 0x6000 + 8 * 128, 8));
    g.setLine(96, true); // INTID 128
    try testing.expect(!g.inputLevel(128));
    try testing.expect(!g.irqOut());
    // SPI 95 (INTID 127) is the last line.
    g.setLine(95, true);
    try testing.expect(g.irqOut());
    try testing.expectEqual(127, g.iccAck(true));
    // The default is QEMU's virt's 288.
    var v = testGicV3();
    try testing.expectEqual(8, Gic.distRead(&v, 0x004, 4) & 0x1f);
}

test "GICv3: GICD_IIDR is QEMU's gicv3_iidr, ICC_HPPIR1 names a pending interrupt PMR masks, IAR1 does not take it (PLAN.md M33 FT-2 stage 3)" {
    var g = testGicV3();
    try testing.expectEqual(0x43b, Gic.distRead(&g, 0x008, 4));
    dw(&g, 0x000, 2);
    g.iccSetIgrpen(true, 1);
    dw(&g, 0x080 + 4, 0xffff_ffff);
    dw(&g, 0x100 + 4, 1 << 9);
    Gic.distWrite(&g, 0x400 + 41, 1, 0x60);
    g.iccSetPmr(0x60);
    dw(&g, 0x200 + 4, 1 << 9);
    try testing.expectEqual(41, g.iccHppir(true));
    try testing.expect(!g.irqOut());
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
    g.iccSetPmr(0xf8);
    try testing.expectEqual(41, g.iccAck(true));
}

test "GICv3: a pending interrupt of priority 0xff is none (QEMU's icc_no_enabled_hppi): HPPIR1 and IAR1 read 1023 (PLAN.md M33 FT-2 stage 3 C's proofreading)" {
    var g = testGicV3();
    dw(&g, 0x000, 2);
    g.iccSetIgrpen(true, 1);
    g.iccSetPmr(0xff);
    dw(&g, 0x080 + 4, 0xffff_ffff);
    dw(&g, 0x100 + 4, 1 << 9);
    Gic.distWrite(&g, 0x400 + 41, 1, 0xff);
    dw(&g, 0x200 + 4, 1 << 9);
    try testing.expectEqual(SPURIOUS, g.iccHppir(true));
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
    try testing.expect(!g.irqOut());
    // 0xfe is an interrupt, named though PMR (0xf8) masks it.
    Gic.distWrite(&g, 0x400 + 41, 1, 0xfe);
    try testing.expectEqual(41, g.iccHppir(true));
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
}

test "GICv3: the highest pending is chosen by the distributor's group enables; its group disabled at the CPU interface, nothing is signalled (QEMU's hppi, icc_hppi_can_preempt)" {
    var g = testGicV3();
    dw(&g, 0x000, 3);
    g.iccSetPmr(0xff);
    g.iccSetIgrpen(true, 1);
    Gic.redistWrite(&g, 0x10080, 4, 0xffff_00ff); // SGIs 8-15 group 0
    Gic.redistWrite(&g, 0x10100, 4, 0xffff);
    dw(&g, 0x080 + 4, 0xffff_ffff);
    dw(&g, 0x100 + 4, 1 << 9);
    // SGI 9 (group 0, 0x10) with IGRPEN0 clear, SPI 41 (group 1, 0x60).
    Gic.redistWrite(&g, 0x10400 + 9, 1, 0x10);
    Gic.distWrite(&g, 0x400 + 41, 1, 0x60);
    Gic.redistWrite(&g, 0x10200, 4, 1 << 9);
    dw(&g, 0x200 + 4, 1 << 9);
    try testing.expectEqual(SPURIOUS, g.iccHppir(true));
    try testing.expectEqual(SPURIOUS, g.iccHppir(false));
    try testing.expect(!g.irqOut() and !g.fiqOut());
    try testing.expectEqual(SPURIOUS, g.iccAck(true));
    try testing.expectEqual(SPURIOUS, g.iccAck(false));
    // IGRPEN0 set: SGI 9 as FIQ; while it is active, SPI 41 is named but
    // cannot preempt; after its EOI, SPI 41.
    g.iccSetIgrpen(false, 1);
    try testing.expect(g.fiqOut() and !g.irqOut());
    try testing.expectEqual(9, g.iccAck(false));
    try testing.expectEqual(41, g.iccHppir(true));
    try testing.expect(!g.irqOut());
    g.iccEoi(false, 9);
    try testing.expect(g.irqOut());
    try testing.expectEqual(41, g.iccAck(true));
    g.iccEoi(true, 41);
    // Group 0 disabled at the distributor: SGI 9 is passed over.
    dw(&g, 0x000, 2);
    Gic.redistWrite(&g, 0x10200, 4, 1 << 9);
    dw(&g, 0x200 + 4, 1 << 9);
    try testing.expectEqual(41, g.iccHppir(true));
    try testing.expect(g.irqOut());
}

test "two CPUs: an SGI from CPU 0 to CPU 1 carries its source, SPIs go where ITARGETSR says" {
    const gpa = testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.cores = 2;
    const n: Notify = .{ .ctx = null, .func = nop };
    const g0 = try Gic.createFor(gpa, &space, 0x0800_0000, 0x0801_0000, n, 2);
    defer g0.destroy(gpa);
    const g1 = try Gic.createBanked(gpa, g0, 1, n);
    defer g1.destroy(gpa);
    // Each CPU's interface on, as each CPU's own accesses.
    for ([_]u8{ 0, 1 }) |c| {
        space.core = c;
        dw(g0, 0x000, 1);
        Gic.cpuWrite(g0, 0x00, 4, 1);
        Gic.cpuWrite(g0, 0x04, 4, 0xff);
    }
    // CPU 0 sends SGI 3 to CPU 1 (target list bit 1).
    space.core = 0;
    dw(g0, 0xf00, (2 << 16) | 3);
    try testing.expect(g1.irqOut());
    try testing.expect(!g0.irqOut());
    space.core = 1;
    try testing.expectEqual(@as(u32, 3 | (0 << 10)), cr(g0, 0x0c));
    Gic.cpuWrite(g0, 0x10, 4, 3); // EOI
    // CPU 1 to CPU 0: the IAR names CPU 1.
    dw(g0, 0xf00, (1 << 16) | 5);
    space.core = 0;
    try testing.expectEqual(@as(u32, 5 | (1 << 10)), cr(g0, 0x0c));
    // SPI 40 enabled, targeted at CPU 1 only.
    dw(g0, 0x104, 1 << 8);
    Gic.distWrite(g0, 0x800 + 40, 1, 2);
    g0.setLine(8, true);
    try testing.expect(g1.irqOut());
    space.core = 1;
    // CPU 1's view of ITARGETSR: its own bit for a PPI, the target for the SPI.
    try testing.expectEqual(@as(u64, 2), Gic.distRead(g0, 0x800 + 27, 1));
    try testing.expectEqual(@as(u64, 2), Gic.distRead(g0, 0x800 + 40, 1));
    // TYPER says two CPUs.
    try testing.expectEqual(@as(u32, 1), (@as(u32, @truncate(Gic.distRead(g0, 0x004, 4))) >> 5) & 7);
}

test "two CPUs: a GICv2 SPI's pending latch is each CPU's, set for the targets of the time" {
    const gpa = testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.cores = 2;
    const n: Notify = .{ .ctx = null, .func = nop };
    const g0 = try Gic.createFor(gpa, &space, 0x0800_0000, 0x0801_0000, n, 2);
    defer g0.destroy(gpa);
    const g1 = try Gic.createBanked(gpa, g0, 1, n);
    defer g1.destroy(gpa);
    for ([_]u8{ 0, 1 }) |c| {
        space.core = c;
        dw(g0, 0x000, 1);
        Gic.cpuWrite(g0, 0x00, 4, 1);
        Gic.cpuWrite(g0, 0x04, 4, 0xff);
    }
    space.core = 0;
    // SPI 33 enabled, targeted at both, set pending: CPU 0 takes it, and
    // it is still pending on CPU 1, which takes it too.
    dw(g0, 0x104, 1 << 1);
    Gic.distWrite(g0, 0x800 + 33, 1, 3);
    dw(g0, 0x204, 1 << 1);
    try testing.expectEqual(@as(u32, 33), cr(g0, 0x0c));
    Gic.cpuWrite(g0, 0x10, 4, 33);
    try testing.expect(!g0.irqOut());
    try testing.expect(g1.irqOut());
    try testing.expectEqual(@as(u64, 1 << 1), Gic.distRead(g0, 0x204, 4));
    space.core = 1;
    try testing.expectEqual(@as(u32, 33), cr(g0, 0x0c));
    Gic.cpuWrite(g0, 0x10, 4, 33);
    try testing.expectEqual(@as(u64, 0), Gic.distRead(g0, 0x204, 4));
    // Pending set while it targets CPU 1 moves to CPU 0 with the targets;
    // ICPENDR clears it everywhere.
    Gic.distWrite(g0, 0x800 + 33, 1, 2);
    dw(g0, 0x204, 1 << 1);
    try testing.expect(g1.irqOut());
    Gic.distWrite(g0, 0x800 + 33, 1, 1);
    try testing.expect(g0.irqOut());
    try testing.expect(!g1.irqOut());
    try testing.expectEqual(@as(u64, 1 << 1), Gic.distRead(g0, 0x204, 4));
    dw(g0, 0x284, 1 << 1);
    try testing.expectEqual(@as(u64, 0), Gic.distRead(g0, 0x204, 4));
}

test "GICv3, two CPUs: a redistributor per core, SGI1R by target list and IRM, SPIs where IROUTER says" {
    const gpa = testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.cores = 2;
    const n: Notify = .{ .ctx = null, .func = nop };
    const g0 = try Gic.createV3(gpa, &space, 0x0800_0000, 0x080a_0000, n, 2);
    defer g0.destroy(gpa);
    const g1 = try Gic.createBanked(gpa, g0, 1, n);
    defer g1.destroy(gpa);
    // GICR_TYPER: frame 0 is core 0's, frame 1 core 1's and the last --
    // whichever core reads them.
    space.core = 1;
    try testing.expectEqual(@as(u64, 1 << 24), Gic.redistRead(g0, 0x8, 8));
    try testing.expectEqual(@as(u64, (1 << 32) | (1 << 24) | (1 << 8) | (1 << 4)), Gic.redistRead(g0, 0x20008, 8));
    // Each core's SGIs group 1 and enabled, through its own frame.
    space.core = 0;
    for ([_]u64{ 0, 0x20000 }) |f| {
        Gic.redistWrite(g0, f + 0x10080, 4, 0xffff_ffff);
        Gic.redistWrite(g0, f + 0x10100, 4, 0xffff);
    }
    try testing.expectEqual(@as(u32, 0xffff), g1.enabled[0]);
    for ([_]*Gic{ g0, g1 }) |g| {
        g.iccSetIgrpen(true, 1);
        g.iccSetPmr(0xff);
    }
    Gic.distWrite(g0, 0x000, 4, 2);
    // Core 0 to core 1 by the target list; core 1 to "everyone else".
    g0.iccSgi((5 << 24) | 2, true);
    try testing.expect(g1.irqOut() and !g0.irqOut());
    try testing.expectEqual(@as(u64, 5), g1.iccAck(true)); // no source on a GICv3
    g1.iccEoi(true, 5);
    g1.iccSgi((6 << 24) | (1 << 40), true);
    try testing.expectEqual(@as(u64, 6), g0.iccAck(true));
    g0.iccEoi(true, 6);
    try testing.expect(!g1.irqOut());
    // SGI0R makes group 0, which these SGIs are not: nothing.
    g0.iccSgi((7 << 24) | 2, false);
    try testing.expect(!g1.irqOut());
    // SPI 40 routed to core 1 (Aff0 1); its active bit is the distributor's.
    Gic.distWrite(g0, 0x084, 4, 0xffff_ffff);
    Gic.distWrite(g0, 0x104, 4, 1 << 8);
    Gic.distWrite(g0, 0x6000 + 8 * 40, 8, 1);
    g0.setLine(8, true);
    try testing.expect(g1.irqOut() and g0.iccHppir(true) != 40);
    try testing.expectEqual(@as(u64, 40), g1.iccAck(true));
    space.core = 0;
    try testing.expectEqual(@as(u64, 1 << 8), Gic.distRead(g0, 0x304, 4));
}

test "GICv2m: MSI_TYPER names SPIs 80-143, MSI_SETSPI_NS pulses one, out of range is ignored" {
    var g = testGic();
    try testing.expectEqual(@as(u64, (80 << 16) | 64), Gic.v2mRead(&g, 0x008, 4));
    try testing.expectEqual(@as(u64, 0x51 << 20), Gic.v2mRead(&g, 0xfcc, 4));
    try testing.expectEqual(@as(u64, 0), Gic.v2mRead(&g, 0xfe8, 4));
    // SPI 100 edge-triggered (as Linux sets an MSI) and enabled.
    dw(&g, 0x000, 1);
    cw(&g, 0x00, 1);
    cw(&g, 0x04, 0xff);
    dw(&g, 0xc00 + 4 * (100 / 16), @as(u32, 2) << @intCast(2 * (100 % 16)));
    dw(&g, 0x100 + 4 * (100 / 32), @as(u32, 1) << (100 % 32));
    Gic.v2mWrite(&g, 0x040, 4, 100);
    try testing.expect(g.irqOut());
    try testing.expectEqual(@as(u32, 100), cr(&g, 0x0c));
    cw(&g, 0x10, 100);
    // The line went down again: nothing left pending.
    try testing.expect(!g.irqOut());
    Gic.v2mWrite(&g, 0x040, 4, 79);
    Gic.v2mWrite(&g, 0x040, 4, 144);
    try testing.expect(!g.irqOut());
}

test "the virtual CPU interface: a list register signalled, acknowledged, EOI maintenance" {
    var g = testGic();
    const hw = Gic.hypWrite;
    const hr = Gic.hypRead;
    // LR0: virtual INTID 40, pending, priority 0x50, EOI maintenance.
    hw(&g, 0x100, 4, 40 | (1 << 19) | ((0x50 >> 3) << 23) | (1 << 28));
    try testing.expect(!g.virqOut()); // GICH_HCR.En clear
    hw(&g, 0x08, 4, 1 | (0x1f << 27)); // VMCR: EnGrp0, PMR 0xf8
    hw(&g, 0x00, 4, 1);
    try testing.expect(g.virqOut());
    try testing.expectEqual(@as(u64, 0xe), hr(&g, 0x30, 4)); // ELRSR: LR0 in use
    try testing.expectEqual(@as(u64, 40), Gic.vcpuRead(&g, 0x0c, 4));
    try testing.expect(!g.virqOut());
    try testing.expectEqual(@as(u64, 0x50), Gic.vcpuRead(&g, 0x14, 4)); // RPR
    try testing.expect(!g.inputLevel(Gic.PPI_MAINT));
    Gic.vcpuWrite(&g, 0x10, 4, 40);
    // Deactivated with EOI set: EISR, MISR.EOI, and the maintenance PPI.
    try testing.expectEqual(@as(u64, 1), hr(&g, 0x20, 4));
    try testing.expectEqual(@as(u64, 1), hr(&g, 0x10, 4));
    try testing.expect(g.inputLevel(Gic.PPI_MAINT));
    hw(&g, 0x100, 4, 0);
    try testing.expect(!g.inputLevel(Gic.PPI_MAINT));
    try testing.expectEqual(@as(u64, 0x9000_0003), hr(&g, 0x04, 4));
}

test "GICV's registers are their exact offsets, as GICC's (QEMU's gic_thisvcpu_read is gic_cpu_read)" {
    var g = testGic();
    Gic.vcpuWrite(&g, 0x04, 4, 0xf8);
    try testing.expectEqual(@as(u64, 0xf8), Gic.vcpuRead(&g, 0x04, 4));
    // Off the register's first byte: reads zero, writes nothing.
    for ([_]u64{ 0x05, 0x06, 0x07 }) |off| {
        try testing.expectEqual(@as(u64, 0), Gic.vcpuRead(&g, off, 1));
        Gic.vcpuWrite(&g, off, 1, 0x10);
    }
    try testing.expectEqual(@as(u64, 0xf8), Gic.vcpuRead(&g, 0x04, 4));
    try testing.expectEqual(@as(u64, 0), Gic.vcpuRead(&g, 0xfd, 1)); // GICV_IIDR + 1
    try testing.expectEqual(@as(u64, 0x0002_043b), Gic.vcpuRead(&g, 0xfc, 4));
}

test "GICv3 virtual interface: list registers by priority, the APRs, EOIcount, a HW deactivation, maintenance" {
    var g = testGicV3();
    // Out of reset: VFIQEn, VBPR0 2, VBPR1 3; four free list registers.
    try testing.expectEqual(@as(u64, 0x004c_0008), g.ichVmcr());
    try testing.expectEqual(@as(u64, 0xf), g.ichElrsr());
    try testing.expectEqual(@as(u64, 0x90b8_0003), g.ichVtr());
    const lr = struct {
        fn f(vid: u64, pid: u64, prio: u64, grp1: bool, hw: bool, eoi: bool) u64 {
            return vid | (pid << 32) | (@as(u64, @intFromBool(eoi)) << 41) | (prio << 48) |
                (@as(u64, @intFromBool(grp1)) << 60) | (@as(u64, @intFromBool(hw)) << 61) | (1 << 62);
        }
    }.f;
    g.ichSetLr(0, lr(40, 0, 0x50, true, false, true));
    g.ichSetLr(1, lr(41, 0, 0x2f, true, false, false)); // priority's low bits dropped
    try testing.expectEqual(@as(u64, 0x28), (g.ichLr(1) >> 48) & 0xff);
    g.ichSetVmcr(2 | (0xf8 << 24)); // VENG1, VPMR 0xf8
    try testing.expect(!g.virqOut()); // ICH_HCR_EL2.En clear
    g.ichSetHcr(1);
    try testing.expect(g.virqOut() and !g.vfiqOut());
    try testing.expectEqual(@as(u64, 41), g.icvHppir(true));
    try testing.expectEqual(@as(u64, 1023), g.icvHppir(false));
    try testing.expectEqual(@as(u64, 41), g.icvAck(true));
    try testing.expectEqual(@as(u64, 0x28), g.icvRpr());
    try testing.expectEqual(@as(u64, 1 << 5), g.ichApr(true));
    // 40 cannot preempt 41.
    try testing.expect(!g.virqOut());
    try testing.expectEqual(@as(u64, 1023), g.icvAck(true));
    g.icvEoi(true, 41);
    try testing.expectEqual(@as(u64, 0), g.ichApr(true));
    try testing.expectEqual(@as(u64, 40), g.icvAck(true));
    try testing.expect(!g.inputLevel(Gic.PPI_MAINT));
    g.icvEoi(true, 40);
    // LR0 now invalid with EOI: EISR, MISR.EOI, and the maintenance PPI.
    try testing.expectEqual(@as(u64, 1), g.ichEisr());
    try testing.expectEqual(@as(u64, 1), g.ichMisr());
    try testing.expect(g.inputLevel(Gic.PPI_MAINT));
    // An EOI naming nothing active, a priority dropped: EOIcount.
    g.ichSetApr(true, 1);
    g.icvEoi(true, 77);
    try testing.expectEqual(@as(u64, 1), g.ichHcr() >> 27);
    // A HW list register deactivates its physical interrupt.
    g.ichSetLr(0, 0);
    Gic.put(&g.active, 27, true);
    g.ichSetLr(2, lr(27, 27, 0x60, true, true, false));
    try testing.expectEqual(@as(u64, 27), g.icvAck(true));
    g.icvEoi(true, 27);
    try testing.expect(!Gic.get(&g.active, 27));
    // Group 0 is a virtual FIQ.
    g.ichSetVmcr(3 | (0xf8 << 24));
    g.ichSetLr(3, lr(60, 0, 0x10, false, false, false));
    try testing.expect(g.vfiqOut());
    try testing.expectEqual(@as(u64, 60), g.icvAck(false));
}

test "ITS: MAPC, MAPD, MAPTI and INT make an LPI pending in the redistributor's table; IAR1 takes it" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x4000_0000, 0x10_0000);
    var g = testGicV3();
    try g.addIts(&space, 0x0808_0000);
    try testing.expectEqual(@as(u64, 1), Gic.redistRead(&g, 0x8, 4) & 1); // PLPIS
    try testing.expectEqual(@as(u64, 1 << 17), Gic.distRead(&g, 0x4, 4) & (1 << 17)); // LPIS
    Gic.redistWrite(&g, 0x14, 4, 0);
    dw(&g, 0x000, (1 << 4) | 2);
    g.iccSetPmr(0xf0);
    g.iccSetIgrpen(true, 1);
    const prop: u64 = 0x4001_0000;
    const pend: u64 = 0x4002_0000;
    const devt: u64 = 0x4003_0000;
    const colt: u64 = 0x4004_0000;
    const cmdq: u64 = 0x4005_0000;
    const itt: u64 = 0x4006_0000;
    try space.writeBytes(prop + 1, &.{0x81}); // LPI 8193: enabled, priority 0x80
    Gic.redistWrite(&g, 0x70, 8, prop | 13);
    Gic.redistWrite(&g, 0x78, 8, pend);
    Gic.redistWrite(&g, 0x0, 4, 1);
    Gic.itsWrite(&g, 0x100, 8, devt | (2 << 8) | (1 << 63));
    Gic.itsWrite(&g, 0x108, 8, colt | (2 << 8) | (1 << 63));
    Gic.itsWrite(&g, 0x80, 8, cmdq | (1 << 63));
    Gic.itsWrite(&g, 0x0, 4, 1);
    const cmds = [_][4]u64{
        .{ 0x09, 0, (1 << 63), 0 }, // MAPC 0 -> RD 0
        .{ 0x08, 2, itt | (1 << 63), 0 }, // MAPD device 0, eight events
        .{ 0x0a, 3 | (8193 << 32), 0, 0 }, // MAPTI event 3 -> 8193, collection 0
        .{ 0x03, 3, 0, 0 }, // INT
    };
    for (cmds, 0..) |c, i| {
        for (c, 0..) |w, k| {
            var b: [8]u8 = undefined;
            std.mem.writeInt(u64, &b, w, .little);
            try space.writeBytes(cmdq + i * 32 + k * 8, &b);
        }
    }
    Gic.itsWrite(&g, 0x88, 8, cmds.len << 5);
    try testing.expectEqual(@as(u64, cmds.len << 5), Gic.itsRead(&g, 0x90, 8)); // all done
    var b: [1]u8 = undefined;
    try space.readBytes(pend + 8193 / 8, &b);
    try testing.expectEqual(@as(u8, 2), b[0]);
    try testing.expect(g.irqOut());
    try testing.expectEqual(@as(u64, 8193), g.iccHppir(true));
    try testing.expectEqual(@as(u64, 8193), g.iccAck(true));
    try testing.expectEqual(@as(u64, 0x80), g.iccRpr());
    try space.readBytes(pend + 8193 / 8, &b);
    try testing.expectEqual(@as(u8, 0), b[0]);
    g.iccEoi(true, 8193);
    try testing.expectEqual(@as(u64, 0xff), g.iccRpr());
    try testing.expect(!g.irqOut());
}

test "a GICv3's active priorities are QEMU's: a bit at the acknowledge, the register's group's lowest gone at the EOI whatever it names, written by the guest (PLAN.md M33 FT-2)" {
    var gv = testGicV3();
    const g = &gv;
    g.dist_ctlr = 3;
    g.iccSetPmr(0xff);
    g.iccSetIgrpen(false, 1);
    g.iccSetIgrpen(true, 1);
    for ([_]u32{ 40, 41, 42 }) |id| Gic.put(&g.enabled, id, true);
    Gic.put(&g.group, 40, true);
    Gic.put(&g.group, 41, true);
    g.prio[40] = 0x80;
    g.prio[41] = 0x40;
    g.prio[42] = 0x20; // group 0
    Gic.put(&g.latch, 40, true);
    try testing.expectEqual(@as(u64, 40), g.iccAck(true));
    try testing.expectEqual(@as(u64, 1 << 16), g.iccApr(true));
    Gic.put(&g.latch, 41, true);
    try testing.expectEqual(@as(u64, 41), g.iccAck(true));
    try testing.expectEqual(@as(u64, (1 << 16) | (1 << 8)), g.iccApr(true));
    try testing.expectEqual(@as(u64, 0x40), g.iccRpr());
    // The EOI of 40, out of order: 41's bit goes, 40 is deactivated.
    g.iccEoi(true, 40);
    try testing.expectEqual(@as(u64, 1 << 16), g.iccApr(true));
    try testing.expectEqual(@as(u64, 0x80), g.iccRpr());
    try testing.expect(!Gic.get(&g.active, 40) and Gic.get(&g.active, 41));
    // The other group's register: ignored.
    g.iccEoi(false, 41);
    try testing.expectEqual(@as(u64, 1 << 16), g.iccApr(true));
    try testing.expect(Gic.get(&g.active, 41));
    // A priority rewritten while active changes nothing that runs.
    g.prio[41] = 0;
    try testing.expectEqual(@as(u64, 0x80), g.iccRpr());
    g.iccEoi(true, 41);
    try testing.expectEqual(@as(u64, 0xff), g.iccRpr());
    // Nothing active: the EOI is ignored, the interrupt stays active.
    Gic.put(&g.active, 42, true);
    g.iccEoi(false, 42);
    try testing.expect(Gic.get(&g.active, 42));
    // ICC_DIR without EOImode is ignored.
    g.iccDir(42);
    try testing.expect(Gic.get(&g.active, 42));
    g.iccSetCtlr(2);
    g.iccDir(42);
    try testing.expect(!Gic.get(&g.active, 42));
    g.iccSetCtlr(0);
    // A written register is the running priority: 0x20 masks 42 (0x20).
    g.iccSetApr(false, 1 << 4);
    try testing.expectEqual(@as(u64, 0x20), g.iccRpr());
    Gic.put(&g.latch, 42, true);
    try testing.expect(!g.fiqOut());
    try testing.expectEqual(@as(u64, SPURIOUS), g.iccAck(false));
    g.iccEoi(false, 41);
    try testing.expectEqual(@as(u64, 0), g.iccApr(false));
    try testing.expect(g.fiqOut());
}

test "a GICv2 chooses as QEMU's gic_update: the best by priority whatever its group, HPPIR's and IAR's with its group disabled, the line only with the group's two enables; the running priority is the active priority registers' (PLAN.md M33 FT-2)" {
    var gv = testGic();
    const g = &gv;
    g.dist_ctlr = 3;
    cw(g, 0x00, 0x3ff);
    try testing.expectEqual(@as(u32, 0x21f), cr(g, 0x00));
    cw(g, 0x00, 1); // group 0 only
    cw(g, 0x04, 0xff);
    for ([_]u32{ 40, 41, 42 }) |id| Gic.put(&g.enabled, id, true);
    Gic.put(&g.group, 42, true);
    g.prio[40] = 0x80;
    g.prio[41] = 0x80;
    g.prio[42] = 0x40;
    // Group 1's 42 is the best though its group is disabled: no line,
    // 1022 without AckCtl -- and group 0's 40 waits behind it.
    Gic.put(&g.latch, 40, true);
    Gic.put(&g.latch, 42, true);
    try testing.expect(!g.irqOut() and !g.fiqOut());
    try testing.expectEqual(@as(u32, 1022), cr(g, 0x18));
    try testing.expectEqual(@as(u32, 1022), cr(g, 0x0c));
    cw(g, 0x00, 1 | 4);
    try testing.expectEqual(@as(u32, 42), cr(g, 0x0c));
    try testing.expectEqual(@as(u32, 1), cr(g, 0xe4)); // NSAPR1 bit 0: 0x40
    try testing.expectEqual(@as(u32, 0), cr(g, 0xd4));
    try testing.expectEqual(@as(u32, 0x40), cr(g, 0x14));
    cw(g, 0x10, 42);
    try testing.expectEqual(@as(u32, 0xff), cr(g, 0x14));
    // Equal priorities: the lower INTID.
    Gic.put(&g.latch, 41, true);
    try testing.expect(g.irqOut());
    try testing.expectEqual(@as(u32, 40), cr(g, 0x0c));
    try testing.expectEqual(@as(u32, 1), cr(g, 0xd8)); // APR2 bit 0: 0x80
    try testing.expect(!g.irqOut());
    // The EOI of an interrupt of the other group leaves group 0's bit.
    cw(g, 0x10, 42);
    try testing.expectEqual(@as(u32, 0x80), cr(g, 0x14));
    cw(g, 0x10, 41);
    try testing.expectEqual(@as(u32, 0xff), cr(g, 0x14));
    try testing.expect(Gic.get(&g.active, 40));
    // DIR without EOImode: ignored.
    cw(g, 0x1000, 40);
    try testing.expect(Gic.get(&g.active, 40));
    Gic.put(&g.active, 40, false);
    // A written APR is the running priority.
    cw(g, 0xd0, 1 << 8);
    try testing.expectEqual(@as(u32, 0x10), cr(g, 0x14));
    try testing.expect(!g.irqOut());
    try testing.expectEqual(@as(u32, SPURIOUS), cr(g, 0x0c));
    cw(g, 0xd0, 0);
    // Neither group at the CPU interface: nothing.
    cw(g, 0x00, 0);
    try testing.expectEqual(@as(u32, SPURIOUS), cr(g, 0x18));
}

test "ICC_BPR1 under ICC_CTLR.CBPR reads BPR0 + 1 and ignores a write (icc_bpr_read, icc_bpr_write)" {
    var gv = testGicV3();
    const g = &gv;
    g.iccSetBpr(false, 3);
    g.iccSetBpr(true, 5);
    g.iccSetCtlr(1);
    try testing.expectEqual(@as(u64, 4), g.iccBpr(true));
    g.iccSetBpr(true, 6);
    try testing.expectEqual(@as(u64, 4), g.iccBpr(true));
    g.iccSetBpr(false, 7);
    try testing.expectEqual(@as(u64, 7), g.iccBpr(true));
    g.iccSetCtlr(0);
    try testing.expectEqual(@as(u64, 5), g.iccBpr(true));
}

test "a GICv2's CPU interface registers are their exact offsets, and there is no AIAR, AEOIR or AHPPIR (QEMU's gic_cpu_read)" {
    var gv = testGic();
    const g = &gv;
    dw(g, 0x000, 1);
    cw(g, 0x00, 1);
    cw(g, 0x04, 0xa5);
    try testing.expectEqual(@as(u32, 0xa5), cr(g, 0x04));
    try testing.expectEqual(@as(u32, 0), cr(g, 0x05));
    try testing.expectEqual(@as(u32, 0), cr(g, 0xfd));
    cw(g, 0x05, 0x11);
    try testing.expectEqual(@as(u32, 0xa5), cr(g, 0x04));
    dw(g, 0x104, 1 << 1);
    g.setLine(1, true);
    try testing.expectEqual(@as(u32, 0), cr(g, 0x28));
    try testing.expectEqual(@as(u32, 0), cr(g, 0x20));
    try testing.expectEqual(@as(u32, 0), cr(g, 0x0d));
    try testing.expect(g.irqOut()); // nothing acknowledged it
    try testing.expectEqual(@as(u32, 33), cr(g, 0x0c));
    cw(g, 0x24, 33);
    try testing.expectEqual(@as(u32, 0), cr(g, 0x14)); // priority 0, still running
    cw(g, 0x10, 33);
    try testing.expectEqual(@as(u32, 0xff), cr(g, 0x14));
}
