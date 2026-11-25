//! The interrupt controllers of QEMU's microvm (PLAN.md M14, X86-6), in the
//! core as RISC-V's PLIC and ARM's GIC are: the i8259 pair with its ELCR
//! (hw/intc/i8259.c), the IOAPIC (hw/intc/ioapic.c, version 0x20, 24
//! pins) and the CPU's local APIC with its timer (hw/intc/apic.c,
//! apic_common.c) -- QEMU 11's code, ported as it is, quirks and all.
//!
//! The wiring is microvm's (hw/i386/microvm.c, x86-common.c): an ISA line n
//! drives the PIC's input n and the IOAPIC's pin n -- line 0 the IOAPIC's
//! pin 2 (ioapic_set_irq's remap) --; the slave PIC's output is the
//! master's input 2; the master's output is LINT0 of the local APIC when
//! that accepts it (pic_irq_request). An IOAPIC redirection is an MSI
//! write to the local APIC (apic_send_msi). `hard` is the CPU's
//! CPU_INTERRUPT_HARD request, set and cleared as QEMU's devices do; the
//! CPU acts on it between instructions (`getInterrupt`, QEMU's
//! cpu_get_pic_interrupt).
//!
//! Time is QEMU's virtual clock in nanoseconds, which the CPU passes in;
//! the APIC timer's deadline is `timer_expiry` (-1 when none), which the
//! CPU turns into a clock and fires with `timerFire`.

const std = @import("std");

pub const PIC_MASTER: u16 = 0x20;
pub const PIC_SLAVE: u16 = 0xa0;
pub const ELCR: u16 = 0x4d0;
pub const APIC_BASE: u64 = 0xfee0_0000;
/// The APIC's MMIO window (QEMU's APIC_SPACE_SIZE): its registers in the
/// first 4 KiB, MSI writes anywhere in it.
pub const APIC_SIZE: u64 = 0x10_0000;
pub const IOAPIC_BASE: u64 = 0xfec0_0000;
pub const IOAPIC_SIZE: u64 = 0x1000;

/// One i8259 (PICCommonState).
pub const Pic = extern struct {
    last_irr: u8 = 0,
    irr: u8 = 0,
    imr: u8 = 0,
    isr: u8 = 0,
    priority_add: u8 = 0,
    irq_base: u8 = 0,
    read_reg_select: u8 = 0,
    poll: u8 = 0,
    special_mask: u8 = 0,
    init_state: u8 = 0,
    auto_eoi: u8 = 0,
    rotate_on_auto_eoi: u8 = 0,
    special_fully_nested_mode: u8 = 0,
    init4: u8 = 0,
    single_mode: u8 = 0,
    elcr: u8 = 0,
    elcr_mask: u8 = 0,
    ltim: u8 = 0,
    master: u8 = 0,
    _pad: [5]u8 = @splat(0),

    /// pic_reset_common (ELCR and LTIM survive).
    fn resetCommon(s: *Pic) void {
        s.last_irr = 0;
        s.irr &= s.elcr;
        s.imr = 0;
        s.isr = 0;
        s.priority_add = 0;
        s.irq_base = 0;
        s.read_reg_select = 0;
        s.poll = 0;
        s.special_mask = 0;
        s.init_state = 0;
        s.auto_eoi = 0;
        s.rotate_on_auto_eoi = 0;
        s.special_fully_nested_mode = 0;
        s.init4 = 0;
        s.single_mode = 0;
    }

    /// The highest priority in `mask` (0 is highest), 8 for none.
    fn priority(s: *const Pic, mask: u8) u8 {
        if (mask == 0) return 8;
        var p: u8 = 0;
        while (mask & (@as(u8, 1) << @intCast((p + s.priority_add) & 7)) == 0) p += 1;
        return p;
    }

    /// pic_get_irq: the input the PIC wants serviced, or null.
    fn wanted(s: *const Pic) ?u3 {
        const p = s.priority(s.irr & ~s.imr);
        if (p == 8) return null;
        var mask = s.isr;
        if (s.special_mask != 0) mask &= ~s.imr;
        if (s.special_fully_nested_mode != 0 and s.master != 0) mask &= ~@as(u8, 1 << 2);
        const cur = s.priority(mask);
        if (p < cur) return @intCast((p + s.priority_add) & 7);
        return null;
    }

    /// pic_set_irq, less the output update.
    fn setInput(s: *Pic, irq: u3, level: bool) void {
        const mask = @as(u8, 1) << irq;
        if (s.ltim != 0 or s.elcr & mask != 0) {
            if (level) {
                s.irr |= mask;
                s.last_irr |= mask;
            } else {
                s.irr &= ~mask;
                s.last_irr &= ~mask;
            }
        } else if (level) {
            if (s.last_irr & mask == 0) s.irr |= mask;
            s.last_irr |= mask;
        } else s.last_irr &= ~mask;
    }

    /// pic_intack, less the output update.
    fn intack(s: *Pic, irq: u3) void {
        const b = @as(u8, 1) << irq;
        if (s.auto_eoi != 0) {
            if (s.rotate_on_auto_eoi != 0) s.priority_add = (@as(u8, irq) + 1) & 7;
        } else s.isr |= b;
        if (s.ltim == 0 and s.elcr & b == 0) s.irr &= ~b;
    }
};

/// The IOAPIC (IOAPICCommonState).
pub const Ioapic = extern struct {
    ioredtbl: [PINS]u64 = @splat(LVT_MASKED),
    irr: u32 = 0,
    ioregsel: u8 = 0,
    id: u8 = 0,
    _pad: [2]u8 = @splat(0),

    pub const PINS = 24;
    const VERSION: u32 = 0x20;
    const LVT_MASKED: u64 = 1 << 16;
    const LVT_TRIGGER: u64 = 1 << 15;
    const LVT_REMOTE_IRR: u64 = 1 << 14;
    const LVT_DELIV_STATUS: u64 = 1 << 12;
    const RO_BITS: u64 = LVT_REMOTE_IRR | LVT_DELIV_STATUS;
    const DM_EXTINT: u8 = 7;
};

/// The local APIC (APICCommonState), xAPIC only (qemu64 has no x2APIC).
pub const Lapic = extern struct {
    isr: [8]u32 = @splat(0),
    tmr: [8]u32 = @splat(0),
    irr: [8]u32 = @splat(0),
    lvt: [LVT_NB]u32 = @splat(LVT_MASKED),
    icr: [2]u32 = @splat(0),
    apicbase: u64 = APIC_BASE | BASE_BSP | BASE_ENABLE,
    initial_count_load_time: i64 = 0,
    next_time: i64 = 0,
    /// The timer's deadline (QEMU's timer_expiry), -1 when it is off.
    timer_expiry: i64 = -1,
    initial_count: u32 = 0,
    spurious_vec: u32 = 0xff,
    esr: u32 = 0,
    divide_conf: u32 = 0,
    id: u8 = 0,
    tpr: u8 = 0,
    log_dest: u8 = 0,
    dest_mode: u8 = 0xf,
    count_shift: u8 = 0,
    _pad: [3]u8 = @splat(0),

    pub const LVT_NB = 6;
    const LVT_TIMER = 0;
    const LVT_LINT0 = 3;
    const LVT_MASKED: u32 = 1 << 16;
    const LVT_PERIODIC: u32 = 1 << 17;
    const LVT_LEVEL: u32 = 1 << 15;
    const SV_ENABLE: u32 = 1 << 8;
    const SV_DIRECTED_IO: u32 = 1 << 12;
    pub const BASE_BSP: u64 = 1 << 8;
    pub const BASE_ENABLE: u64 = 1 << 11;
    const VERSION: u32 = 0x14;
    const ESR_ILLEGAL_ADDRESS: u32 = 1 << 7;

    const DM_FIXED = 0;
    const DM_LOWPRI = 1;
    const DM_SMI = 2;
    const DM_NMI = 4;
    const DM_INIT = 5;
    const DM_SIPI = 6;
    const DM_EXTINT = 7;

    fn getBit(tab: *const [8]u32, i: u8) bool {
        return tab[i >> 5] & (@as(u32, 1) << @intCast(i & 31)) != 0;
    }
    fn setBit(tab: *[8]u32, i: u8) void {
        tab[i >> 5] |= @as(u32, 1) << @intCast(i & 31);
    }
    fn resetBit(tab: *[8]u32, i: u8) void {
        tab[i >> 5] &= ~(@as(u32, 1) << @intCast(i & 31));
    }

    /// get_highest_priority_int: the highest set bit, or -1.
    fn highest(tab: *const [8]u32) i16 {
        var i: usize = 8;
        while (i > 0) {
            i -= 1;
            if (tab[i] != 0) return @intCast(i * 32 + 31 - @clz(tab[i]));
        }
        return -1;
    }

    fn ppr(s: *const Lapic) u8 {
        const tpr = s.tpr >> 4;
        var isrv = highest(&s.isr);
        if (isrv < 0) isrv = 0;
        const isrv4: u8 = @intCast(isrv >> 4);
        return if (tpr >= isrv4) s.tpr else isrv4 << 4;
    }

    /// apic_irq_pending: >0 a vector, 0 nothing, <0 one PPR holds back.
    fn irqPending(s: *const Lapic) i16 {
        if (s.spurious_vec & SV_ENABLE == 0) return 0;
        const irrv = highest(&s.irr);
        if (irrv < 0) return 0;
        const p = s.ppr();
        if (p != 0 and (irrv & 0xf0) <= (p & 0xf0)) return -1;
        return irrv;
    }

    /// apic_accept_pic_intr.
    fn acceptsPic(s: *const Lapic) bool {
        const lvt0 = s.lvt[LVT_LINT0];
        return s.apicbase & BASE_ENABLE == 0 or lvt0 & LVT_MASKED == 0;
    }

    /// apic_init_reset.
    fn initReset(s: *Lapic) void {
        s.tpr = 0;
        s.spurious_vec = 0xff;
        s.log_dest = 0;
        s.dest_mode = 0xf;
        s.isr = @splat(0);
        s.tmr = @splat(0);
        s.irr = @splat(0);
        s.lvt = @splat(LVT_MASKED);
        s.esr = 0;
        s.icr = @splat(0);
        s.divide_conf = 0;
        s.count_shift = 0;
        s.initial_count = 0;
        s.initial_count_load_time = 0;
        s.next_time = 0;
        s.timer_expiry = -1;
    }

    /// apic_next_timer: the next deadline after `now`, or null.
    fn nextTimer(s: *Lapic, now: i64) bool {
        s.timer_expiry = -1;
        if (s.lvt[LVT_TIMER] & LVT_MASKED != 0) return false;
        var d: i64 = (now - s.initial_count_load_time) >> @intCast(s.count_shift);
        const ic: i64 = @as(i64, s.initial_count) + 1;
        if (s.lvt[LVT_TIMER] & LVT_PERIODIC != 0) {
            if (s.initial_count == 0) return false;
            // int64 / uint64 in C: an unsigned division.
            const du: u64 = @bitCast(d);
            const icu: u64 = @intCast(ic);
            d = @bitCast((du / icu + 1) *% icu);
        } else {
            if (d >= s.initial_count) return false;
            d = ic;
        }
        s.next_time = s.initial_count_load_time + (d << @intCast(s.count_shift));
        s.timer_expiry = s.next_time;
        return true;
    }

    /// apic_get_current_count.
    fn currentCount(s: *const Lapic, now: i64) u32 {
        const d: i64 = (now - s.initial_count_load_time) >> @intCast(s.count_shift);
        if (s.lvt[LVT_TIMER] & LVT_PERIODIC != 0) {
            const ic: u64 = @as(u64, s.initial_count) + 1;
            return s.initial_count -% @as(u32, @truncate(@as(u64, @bitCast(d)) % ic));
        }
        if (d >= s.initial_count) return 0;
        return s.initial_count - @as(u32, @intCast(d));
    }
};

/// One channel of the i8254 (PITChannelState).
pub const PitChannel = extern struct {
    count_load_time: i64 = 0,
    next_transition_time: i64 = -1,
    count: i32 = 0x10000,
    latched_count: u16 = 0,
    count_latched: u8 = 0,
    status_latched: u8 = 0,
    status: u8 = 0,
    read_state: u8 = 0,
    write_state: u8 = 0,
    write_latch: u8 = 0,
    rw_mode: u8 = 0,
    mode: u8 = 3,
    bcd: u8 = 0,
    gate: u8 = 0,

    const FREQ: u64 = 1_193_182;
    const RW_LSB = 1;
    const RW_MSB = 2;
    const RW_WORD0 = 3;
    const RW_WORD1 = 4;

    fn muldiv(a: u64, b: u64, c: u64) u64 {
        return @truncate(@as(u128, a) * b / c);
    }

    /// The PIT ticks since the count was loaded (as uint64, as QEMU's).
    fn ticks(s: *const PitChannel, now: i64) u64 {
        return muldiv(@bitCast(now -% s.count_load_time), FREQ, 1_000_000_000);
    }

    fn countNow(s: *const PitChannel, now: i64) u16 {
        const d = s.ticks(now);
        const c: u64 = @intCast(s.count);
        return @truncate(switch (s.mode) {
            0, 1, 4, 5 => c -% d,
            3 => c -% ((2 *% d) % c),
            else => c -% (d % c),
        });
    }

    /// pit_get_out.
    fn out(s: *const PitChannel, now: i64) bool {
        const d = s.ticks(now);
        const c: u64 = @intCast(s.count);
        return switch (s.mode) {
            2 => d % c == 0 and d != 0,
            3 => d % c < (c + 1) >> 1,
            4, 5 => d == c,
            else => d >= c,
        };
    }

    /// pit_get_out, for a reader outside (port 0x61 reads channel 2's).
    pub fn outAt(s: *const PitChannel, now: i64) bool {
        return s.out(now);
    }

    /// pit_get_next_transition_time: -1 for none.
    fn nextTransition(s: *const PitChannel, now: i64) i64 {
        const d = s.ticks(now);
        const c: u64 = @intCast(s.count);
        var next: u64 = undefined;
        switch (s.mode) {
            2 => {
                const base = d - d % c;
                next = if (d - base == 0 and d != 0) base + c else base + c + 1;
            },
            3 => {
                const base = d - d % c;
                const period2 = (c + 1) >> 1;
                next = if (d - base < period2) base + period2 else base + c;
            },
            4, 5 => {
                if (d < c) {
                    next = c;
                } else if (d == c) {
                    next = c + 1;
                } else return -1;
            },
            else => {
                if (d < c) next = c else return -1;
            },
        }
        var t: i64 = s.count_load_time +% @as(i64, @bitCast(muldiv(next, 1_000_000_000, FREQ)));
        if (t <= now) t = now + 1;
        return t;
    }
};

pub const PIT_PORT: u16 = 0x40;

pub const Board = extern struct {
    pic: [2]Pic = .{ .{ .master = 1, .elcr_mask = 0xf8 }, .{ .master = 0, .elcr_mask = 0xde } },
    ioapic: Ioapic = .{},
    lapic: Lapic = .{},
    /// The i8254 (hw/timer/i8254.c): channel 0 drives ISA line 0.
    pit: [3]PitChannel = @splat(.{}),
    /// CPU_INTERRUPT_HARD.
    hard: bool = false,
    _pad: [7]u8 = @splat(0),

    /// Power-on: every device's reset (pic_reset, ioapic_reset_common,
    /// apic_reset_common for the BSP).
    pub fn reset(self: *Board) void {
        for (&self.pic) |*p| {
            p.elcr = 0;
            p.ltim = 0;
            p.resetCommon();
        }
        self.ioapic = .{};
        self.lapic.apicbase = APIC_BASE | Lapic.BASE_BSP | Lapic.BASE_ENABLE;
        self.lapic.id = 0;
        self.lapic.initReset();
        self.hard = false;
        // pit_reset_common at virtual time 0, channel 0's timer armed.
        for (&self.pit, 0..) |*c, i| {
            c.* = .{ .mode = 3, .gate = @intFromBool(i != 2), .count_load_time = 0, .count = 0x10000 };
        }
        self.pit[0].next_transition_time = self.pit[0].nextTransition(0);
    }

    // -- the PIT ------------------------------------------------------------------

    /// pit_irq_timer_update for channel 0: its output to ISA line 0 (every
    /// time, as qemu_set_irq is called), and its next transition.
    fn pitUpdate(self: *Board, now: i64) void {
        const s = &self.pit[0];
        const expire = s.nextTransition(now);
        self.setIsaIrq(0, s.out(now));
        s.next_transition_time = expire;
    }

    /// Channel 0's transition is due (pit_irq_timer).
    pub fn pitFire(self: *Board) void {
        self.pitUpdate(self.pit[0].next_transition_time);
    }

    fn pitLoad(self: *Board, n: usize, val_in: u32, now: i64) void {
        const s = &self.pit[n];
        const val: i32 = if (val_in == 0) 0x10000 else @intCast(val_in);
        s.count_load_time = now;
        s.count = val;
        if (n == 0) self.pitUpdate(now);
    }

    /// pit_set_channel_gate (pc's port 0x61 drives channel 2's): a rising
    /// edge restarts the count in modes 1, 2, 3 and 5; channel 0's timer
    /// follows.
    pub fn pitSetGate(self: *Board, n: usize, val: u8, now: i64) void {
        const s = &self.pit[n];
        switch (s.mode) {
            1, 2, 3, 5 => if (s.gate < val) {
                s.count_load_time = now;
                if (n == 0) self.pitUpdate(now);
            },
            else => {},
        }
        s.gate = val;
    }

    fn pitLatch(self: *Board, n: usize, now: i64) void {
        const s = &self.pit[n];
        if (s.count_latched == 0) {
            s.latched_count = s.countNow(now);
            s.count_latched = s.rw_mode;
        }
    }

    pub fn pitWrite(self: *Board, addr_in: u64, val: u8, now: i64) void {
        const addr = addr_in & 3;
        if (addr == 3) {
            const channel = val >> 6;
            if (channel == 3) {
                for (0..3) |n| {
                    const s = &self.pit[n];
                    if (val & (@as(u8, 2) << @intCast(n)) == 0) continue;
                    if (val & 0x20 == 0) self.pitLatch(n, now);
                    if (val & 0x10 == 0 and s.status_latched == 0) {
                        s.status = (@as(u8, @intFromBool(s.out(now))) << 7) | (s.rw_mode << 4) | (s.mode << 1) | s.bcd;
                        s.status_latched = 1;
                    }
                }
            } else {
                const s = &self.pit[channel];
                const access = (val >> 4) & 3;
                if (access == 0) {
                    self.pitLatch(channel, now);
                } else {
                    s.rw_mode = access;
                    s.read_state = access;
                    s.write_state = access;
                    s.mode = (val >> 1) & 7;
                    s.bcd = val & 1;
                }
            }
            return;
        }
        const s = &self.pit[addr];
        switch (s.write_state) {
            PitChannel.RW_MSB => self.pitLoad(addr, @as(u32, val) << 8, now),
            PitChannel.RW_WORD0 => {
                s.write_latch = val;
                s.write_state = PitChannel.RW_WORD1;
            },
            PitChannel.RW_WORD1 => {
                self.pitLoad(addr, s.write_latch | (@as(u32, val) << 8), now);
                s.write_state = PitChannel.RW_WORD0;
            },
            else => self.pitLoad(addr, val, now),
        }
    }

    pub fn pitRead(self: *Board, addr_in: u64, now: i64) u8 {
        const addr = addr_in & 3;
        if (addr == 3) return 0;
        const s = &self.pit[addr];
        if (s.status_latched != 0) {
            s.status_latched = 0;
            return s.status;
        }
        if (s.count_latched != 0) {
            switch (s.count_latched) {
                PitChannel.RW_MSB => {
                    s.count_latched = 0;
                    return @truncate(s.latched_count >> 8);
                },
                PitChannel.RW_WORD0 => {
                    s.count_latched = PitChannel.RW_MSB;
                    return @truncate(s.latched_count);
                },
                else => {
                    s.count_latched = 0;
                    return @truncate(s.latched_count);
                },
            }
        }
        const count = s.countNow(now);
        switch (s.read_state) {
            PitChannel.RW_MSB => return @truncate(count >> 8),
            PitChannel.RW_WORD0 => {
                s.read_state = PitChannel.RW_WORD1;
                return @truncate(count);
            },
            PitChannel.RW_WORD1 => {
                s.read_state = PitChannel.RW_WORD0;
                return @truncate(count >> 8);
            },
            else => return @truncate(count),
        }
    }

    // -- the PICs ---------------------------------------------------------------

    /// pic_update_irq: the slave's output is the master's input 2, the
    /// master's the CPU's (pic_irq_request).
    fn picUpdate(self: *Board, which: usize) void {
        const out = self.pic[which].wanted() != null;
        if (which == 1) {
            self.pic[0].setInput(2, out);
            self.picUpdate(0);
            return;
        }
        if (self.lapic.acceptsPic()) self.deliverPicIntr(out);
    }

    /// pic_get_output of the master.
    fn picOutput(self: *const Board) bool {
        return self.pic[0].wanted() != null;
    }

    /// pic_read_irq: acknowledge, and the vector.
    pub fn picReadIrq(self: *Board) u8 {
        const m = &self.pic[0];
        const s = &self.pic[1];
        var intno: u8 = undefined;
        if (m.wanted()) |irq| {
            if (irq == 2) {
                var irq2: u3 = 7;
                if (s.wanted()) |irq_s| {
                    irq2 = irq_s;
                    s.intack(irq_s);
                    self.picUpdate(1);
                }
                intno = s.irq_base +% irq2;
                m.intack(irq);
                self.picUpdate(0);
            } else {
                intno = m.irq_base +% irq;
                m.intack(irq);
                self.picUpdate(0);
            }
        } else intno = m.irq_base +% 7;
        return intno;
    }

    /// An 8-bit access to the PIC at `which`'s port `addr` (0 or 1).
    pub fn picWrite(self: *Board, which: usize, addr: u64, val: u8) void {
        const s = &self.pic[which];
        if (addr == 0) {
            if (val & 0x10 != 0) {
                s.resetCommon();
                self.picUpdate(which);
                s.init_state = 1;
                s.init4 = val & 1;
                s.single_mode = val & 2;
                s.ltim = val & 8;
            } else if (val & 0x08 != 0) {
                if (val & 0x04 != 0) s.poll = 1;
                if (val & 0x02 != 0) s.read_reg_select = val & 1;
                if (val & 0x40 != 0) s.special_mask = (val >> 5) & 1;
            } else {
                const cmd = val >> 5;
                switch (cmd) {
                    0, 4 => s.rotate_on_auto_eoi = cmd >> 2,
                    1, 5 => {
                        const p = s.priority(s.isr);
                        if (p != 8) {
                            const irq: u3 = @intCast((p + s.priority_add) & 7);
                            s.isr &= ~(@as(u8, 1) << irq);
                            if (cmd == 5) s.priority_add = (@as(u8, irq) + 1) & 7;
                            self.picUpdate(which);
                        }
                    },
                    3 => {
                        s.isr &= ~(@as(u8, 1) << @intCast(val & 7));
                        self.picUpdate(which);
                    },
                    6 => {
                        s.priority_add = (val +% 1) & 7;
                        self.picUpdate(which);
                    },
                    7 => {
                        const irq: u3 = @intCast(val & 7);
                        s.isr &= ~(@as(u8, 1) << irq);
                        s.priority_add = (@as(u8, irq) + 1) & 7;
                        self.picUpdate(which);
                    },
                    else => {},
                }
            }
        } else switch (s.init_state) {
            0 => {
                s.imr = val;
                self.picUpdate(which);
            },
            1 => {
                s.irq_base = val & 0xf8;
                s.init_state = if (s.single_mode != 0) (if (s.init4 != 0) 3 else 0) else 2;
            },
            2 => s.init_state = if (s.init4 != 0) 3 else 0,
            else => {
                s.special_fully_nested_mode = (val >> 4) & 1;
                s.auto_eoi = (val >> 1) & 1;
                s.init_state = 0;
            },
        }
    }

    pub fn picRead(self: *Board, which: usize, addr: u64) u8 {
        const s = &self.pic[which];
        if (s.poll != 0) {
            var ret: u8 = 0;
            if (s.wanted()) |irq| {
                s.intack(irq);
                self.picUpdate(which);
                ret = @as(u8, irq) | 0x80;
            }
            s.poll = 0;
            return ret;
        }
        if (addr == 0) return if (s.read_reg_select != 0) s.isr else s.irr;
        return s.imr;
    }

    pub fn elcrWrite(self: *Board, which: usize, val: u8) void {
        const s = &self.pic[which];
        s.elcr = val & s.elcr_mask;
    }

    pub fn elcrRead(self: *Board, which: usize) u8 {
        return self.pic[which].elcr;
    }

    /// ISA line `n` (gsi_handler): the PIC's input and the IOAPIC's pin.
    pub fn setIsaIrq(self: *Board, n: u32, level: bool) void {
        if (n < 16) {
            const which: usize = if (n < 8) 0 else 1;
            self.pic[which].setInput(@intCast(n & 7), level);
            self.picUpdate(which);
        }
        self.ioapicSetIrq(n, level);
    }

    // -- the IOAPIC ---------------------------------------------------------------

    fn ioapicSetIrq(self: *Board, n_in: u32, level: bool) void {
        const s = &self.ioapic;
        const n = if (n_in == 0) 2 else n_in;
        if (n >= Ioapic.PINS) return;
        const mask = @as(u32, 1) << @intCast(n);
        const entry = s.ioredtbl[n];
        if (entry & Ioapic.LVT_TRIGGER != 0) {
            if (level) {
                s.irr |= mask;
                if (entry & Ioapic.LVT_REMOTE_IRR == 0) self.ioapicService();
            } else s.irr &= ~mask;
        } else if (level and entry & Ioapic.LVT_MASKED == 0) {
            s.irr |= mask;
            self.ioapicService();
        }
    }

    /// ioapic_service: each pending pin's redirection, as an MSI to the
    /// local APIC.
    fn ioapicService(self: *Board) void {
        const s = &self.ioapic;
        for (0..Ioapic.PINS) |i| {
            const mask = @as(u32, 1) << @intCast(i);
            if (s.irr & mask == 0) continue;
            const entry = s.ioredtbl[i];
            if (entry & Ioapic.LVT_MASKED != 0) continue;
            const level = entry & Ioapic.LVT_TRIGGER != 0;
            if (!level) {
                s.irr &= ~mask;
            } else {
                const coalesce = s.ioredtbl[i] & Ioapic.LVT_REMOTE_IRR != 0;
                s.ioredtbl[i] |= Ioapic.LVT_REMOTE_IRR;
                if (coalesce) continue;
            }
            const dm: u8 = @truncate((entry >> 8) & 7);
            const vector: u8 = if (dm == Ioapic.DM_EXTINT) self.picReadIrq() else @truncate(entry);
            const dest: u32 = @truncate((entry >> 56) & 0xff);
            const dest_mode: u1 = @truncate(entry >> 11);
            self.deliverIrq(dest, dest_mode, dm, vector, level);
        }
    }

    /// ioapic_eoi_broadcast.
    fn ioapicEoi(self: *Board, vector: u8) void {
        const s = &self.ioapic;
        for (0..Ioapic.PINS) |n| {
            const entry = s.ioredtbl[n];
            if (@as(u8, @truncate(entry)) != vector or entry & Ioapic.LVT_TRIGGER == 0) continue;
            if (entry & Ioapic.LVT_REMOTE_IRR == 0) continue;
            s.ioredtbl[n] = entry & ~Ioapic.LVT_REMOTE_IRR;
            if (entry & Ioapic.LVT_MASKED == 0 and s.irr & (@as(u32, 1) << @intCast(n)) != 0) self.ioapicService();
        }
    }

    pub fn ioapicRead(self: *Board, off: u64, size: u8) u32 {
        const s = &self.ioapic;
        switch (off & 0xff) {
            0x00 => return s.ioregsel,
            0x10 => {
                if (size != 4) return 0;
                return switch (s.ioregsel) {
                    0, 2 => @as(u32, s.id) << 24,
                    1 => Ioapic.VERSION | ((Ioapic.PINS - 1) << 16),
                    else => blk: {
                        if (s.ioregsel < 0x10) break :blk 0;
                        const index = (s.ioregsel - 0x10) >> 1;
                        if (index >= Ioapic.PINS) break :blk 0;
                        const e = s.ioredtbl[index];
                        break :blk @truncate(if (s.ioregsel & 1 != 0) e >> 32 else e);
                    },
                };
            },
            else => return 0,
        }
    }

    pub fn ioapicWrite(self: *Board, off: u64, size: u8, val: u32) void {
        const s = &self.ioapic;
        switch (off & 0xff) {
            0x00 => s.ioregsel = @truncate(val),
            0x10 => {
                if (size != 4) return;
                switch (s.ioregsel) {
                    0 => s.id = @truncate((val >> 24) & 0xf),
                    1, 2 => {},
                    else => {
                        if (s.ioregsel < 0x10) return;
                        const index = (s.ioregsel - 0x10) >> 1;
                        if (index >= Ioapic.PINS) return;
                        const ro = s.ioredtbl[index] & Ioapic.RO_BITS;
                        if (s.ioregsel & 1 != 0) {
                            s.ioredtbl[index] = (s.ioredtbl[index] & 0xffff_ffff) | (@as(u64, val) << 32);
                        } else {
                            s.ioredtbl[index] = (s.ioredtbl[index] & ~@as(u64, 0xffff_ffff)) | val;
                        }
                        s.ioredtbl[index] = (s.ioredtbl[index] & ~Ioapic.RO_BITS) | ro;
                        // ioapic_fix_edge_remote_irr
                        if (s.ioredtbl[index] & Ioapic.LVT_TRIGGER == 0) s.ioredtbl[index] &= ~Ioapic.LVT_REMOTE_IRR;
                        self.ioapicService();
                    },
                }
            },
            0x40 => if (size == 4) self.ioapicEoi(@truncate(val)),
            else => {},
        }
    }

    // -- the local APIC -------------------------------------------------------------

    /// apic_update_irq (the CPU is always "self": QEMU's timers run on the
    /// vCPU thread under -icount).
    fn apicUpdate(self: *Board) void {
        if (self.lapic.irqPending() > 0) {
            self.hard = true;
        } else if (!self.lapic.acceptsPic() or !self.picOutput()) {
            self.hard = false;
        }
    }

    fn apicSetIrq(self: *Board, vector: u8, level: bool) void {
        const s = &self.lapic;
        Lapic.setBit(&s.irr, vector);
        if (level) Lapic.setBit(&s.tmr, vector) else Lapic.resetBit(&s.tmr, vector);
        self.apicUpdate();
    }

    /// apic_local_deliver.
    fn localDeliver(self: *Board, n: usize) void {
        const lvt = self.lapic.lvt[n];
        if (lvt & Lapic.LVT_MASKED != 0) return;
        switch ((lvt >> 8) & 7) {
            Lapic.DM_EXTINT => self.hard = true,
            Lapic.DM_FIXED => {
                const level = (n == Lapic.LVT_LINT0 or n == Lapic.LVT_LINT0 + 1) and lvt & Lapic.LVT_LEVEL != 0;
                self.apicSetIrq(@truncate(lvt), level);
            },
            // SMI and NMI: nothing here raises them.
            else => {},
        }
    }

    /// apic_deliver_pic_intr.
    fn deliverPicIntr(self: *Board, level: bool) void {
        if (level) return self.localDeliver(Lapic.LVT_LINT0);
        const lvt = self.lapic.lvt[Lapic.LVT_LINT0];
        switch ((lvt >> 8) & 7) {
            Lapic.DM_FIXED => {
                if (lvt & Lapic.LVT_LEVEL == 0) return;
                Lapic.resetBit(&self.lapic.irr, @truncate(lvt));
                self.apicUpdate();
            },
            Lapic.DM_EXTINT => self.apicUpdate(),
            else => {},
        }
    }

    /// apic_check_pic.
    fn checkPic(self: *Board) bool {
        if (!self.lapic.acceptsPic() or !self.picOutput()) return false;
        self.deliverPicIntr(true);
        return true;
    }

    /// apic_deliver_irq for the one CPU (APIC ID 0): does `dest` name it?
    fn deliverIrq(self: *Board, dest: u32, dest_mode: u1, dm: u8, vector: u8, level: bool) void {
        const s = &self.lapic;
        const hit = if (dest_mode == 0)
            dest == 0xffff_ffff or @as(u8, @truncate(dest)) == s.id or dest == 0xff
        else switch (s.dest_mode) {
            0xf => @as(u8, @truncate(dest)) & s.log_dest != 0,
            0x0 => blk: {
                const d: u8 = @truncate(dest);
                break :blk ((d & 0xf0) == 0xf0 or (d & 0xf0) == (s.log_dest & 0xf0)) and d & s.log_dest & 0x0f != 0;
            },
            else => false,
        };
        if (!hit) return;
        switch (dm) {
            Lapic.DM_FIXED, Lapic.DM_LOWPRI, Lapic.DM_EXTINT => self.apicSetIrq(vector, level),
            else => {},
        }
    }

    /// apic_get_interrupt, then the PIC's (cpu_get_pic_interrupt): the
    /// vector to take, or null.
    pub fn getInterrupt(self: *Board) ?u8 {
        const s = &self.lapic;
        if (s.spurious_vec & Lapic.SV_ENABLE != 0) {
            const intno = s.irqPending();
            if (intno == 0 or self.checkPic()) {
                // the PIC's, below
            } else if (intno < 0) {
                return @truncate(s.spurious_vec);
            } else {
                const v: u8 = @intCast(intno);
                Lapic.resetBit(&s.irr, v);
                Lapic.setBit(&s.isr, v);
                self.apicUpdate();
                return v;
            }
        }
        if (!s.acceptsPic()) return null;
        return self.picReadIrq();
    }

    /// The APIC timer's deadline passed: apic_timer.
    pub fn timerFire(self: *Board) void {
        self.localDeliver(Lapic.LVT_TIMER);
        _ = self.lapic.nextTimer(self.lapic.next_time);
    }

    /// A read of the APIC's MMIO window at `off`, at time `now`.
    pub fn apicRead(self: *Board, off: u64, size: u8, now: i64) u32 {
        const s = &self.lapic;
        if (size < 4) return 0;
        if (s.apicbase & Lapic.BASE_ENABLE == 0) return 0xffff_ffff;
        const index = (off >> 4) & 0xff;
        return switch (index) {
            0x02 => @as(u32, s.id) << 24,
            0x03 => Lapic.VERSION | ((Lapic.LVT_NB - 1) << 16),
            0x08 => s.tpr,
            0x09 => 0,
            0x0a => s.ppr(),
            0x0b => 0,
            0x0d => @as(u32, s.log_dest) << 24,
            0x0e => (@as(u32, s.dest_mode) << 28) | 0x0fff_ffff,
            0x0f => s.spurious_vec,
            0x10...0x17 => s.isr[index & 7],
            0x18...0x1f => s.tmr[index & 7],
            0x20...0x27 => s.irr[index & 7],
            0x28 => s.esr,
            0x30, 0x31 => s.icr[index & 1],
            0x32...0x37 => s.lvt[index - 0x32],
            0x38 => s.initial_count,
            0x39 => s.currentCount(now),
            0x3e => s.divide_conf,
            else => blk: {
                s.esr |= Lapic.ESR_ILLEGAL_ADDRESS;
                break :blk 0;
            },
        };
    }

    /// A write to the APIC's MMIO window at `off`, at time `now`: a
    /// register in the first 4 KiB, an MSI anywhere else (or at 0).
    pub fn apicWrite(self: *Board, off: u64, size: u8, val: u32, now: i64) void {
        const s = &self.lapic;
        const index = (off >> 4) & 0xff;
        if (size < 4) return;
        if (off > 0xfff or index == 0) {
            // apic_send_msi
            const dest: u32 = @truncate((off >> 12) & 0xff);
            const dest_mode: u1 = @truncate(off >> 2);
            const vector: u8 = @truncate(val);
            const level = (val >> 15) & 1 != 0;
            const dm: u8 = @truncate((val >> 8) & 7);
            return self.deliverIrq(dest, dest_mode, dm, vector, level);
        }
        switch (index) {
            0x02 => s.id = @truncate(val >> 24),
            0x08 => {
                s.tpr = @truncate(val);
                self.apicUpdate();
            },
            0x0b => {
                // apic_eoi
                const isrv = Lapic.highest(&s.isr);
                if (isrv < 0) return;
                const v: u8 = @intCast(isrv);
                Lapic.resetBit(&s.isr, v);
                if (s.spurious_vec & Lapic.SV_DIRECTED_IO == 0 and Lapic.getBit(&s.tmr, v)) self.ioapicEoi(v);
                self.apicUpdate();
            },
            0x0d => s.log_dest = @truncate(val >> 24),
            0x0e => s.dest_mode = @truncate(val >> 28),
            0x0f => {
                s.spurious_vec = val & 0x1ff;
                self.apicUpdate();
            },
            0x30 => {
                s.icr[0] = val;
                // Fixed IPIs to itself are the only kind one CPU sends
                // that do anything.
                const short = (val >> 18) & 3;
                const dm: u8 = @truncate((val >> 8) & 7);
                const vec: u8 = @truncate(val);
                const level = (val >> 15) & 1 != 0;
                if (dm == Lapic.DM_INIT or dm == Lapic.DM_SIPI) return;
                switch (short) {
                    0 => self.deliverIrq((s.icr[1] >> 24) & 0xff, @truncate(val >> 11), dm, vec, level),
                    1, 2 => switch (dm) {
                        Lapic.DM_FIXED, Lapic.DM_LOWPRI, Lapic.DM_EXTINT => self.apicSetIrq(vec, level),
                        else => {},
                    },
                    else => {},
                }
            },
            0x31 => s.icr[1] = val,
            0x32...0x37 => {
                const n = index - 0x32;
                s.lvt[n] = val;
                if (n == Lapic.LVT_TIMER) {
                    _ = s.nextTimer(now);
                } else if (n == Lapic.LVT_LINT0 and self.checkPic()) {
                    self.apicUpdate();
                }
            },
            0x38 => {
                s.initial_count = val;
                s.initial_count_load_time = now;
                _ = s.nextTimer(now);
            },
            0x3e => {
                s.divide_conf = val & 0xb;
                const v = (s.divide_conf & 3) | ((s.divide_conf >> 1) & 4);
                s.count_shift = @intCast((v + 1) & 7);
            },
            0x03, 0x09, 0x0a, 0x10...0x28, 0x39 => {},
            else => s.esr |= Lapic.ESR_ILLEGAL_ADDRESS,
        }
    }

    /// WRMSR IA32_APIC_BASE (apic_set_base): false for x2APIC (EXTD),
    /// which qemu64 lacks -- #GP. The BSP bit is the CPU's; disabling the
    /// APIC clears SV_ENABLE (and, in QEMU, CPUID's APIC bit, which
    /// nothing here models).
    pub fn setApicBase(self: *Board, val: u64) bool {
        const s = &self.lapic;
        if (val & (1 << 10) != 0) return false;
        s.apicbase = (val & 0xffff_f000) | (s.apicbase & (Lapic.BASE_BSP | Lapic.BASE_ENABLE));
        if (val & Lapic.BASE_ENABLE == 0) {
            s.apicbase &= ~Lapic.BASE_ENABLE;
            s.spurious_vec &= ~Lapic.SV_ENABLE;
        }
        if (s.apicbase & Lapic.BASE_ENABLE == 0 and val & Lapic.BASE_ENABLE != 0) s.apicbase |= Lapic.BASE_ENABLE;
        return true;
    }
};

test "the PIC: init, unmask, a line, acknowledge, EOI" {
    var b: Board = .{};
    b.reset();
    // LINT0 as ExtINT, unmasked: the PIC reaches the CPU.
    b.apicWrite(0x350, 4, 0x700, 0);
    b.picWrite(0, 0, 0x11);
    b.picWrite(0, 1, 0x30);
    b.picWrite(0, 1, 0x04);
    b.picWrite(0, 1, 0x01);
    b.picWrite(0, 1, 0xfe); // only IRQ0
    b.setIsaIrq(0, true);
    try std.testing.expect(b.hard);
    try std.testing.expectEqual(@as(?u8, 0x30), b.getInterrupt());
    try std.testing.expectEqual(@as(u8, 1), b.pic[0].isr);
    b.setIsaIrq(0, false);
    b.picWrite(0, 0, 0x20);
    try std.testing.expectEqual(@as(u8, 0), b.pic[0].isr);
}

test "the APIC timer: one shot, divide by 1" {
    var b: Board = .{};
    b.reset();
    b.apicWrite(0xf0, 4, 0x1ff, 0);
    b.apicWrite(0x3e0, 4, 0xb, 0); // divide by 1: count_shift 0
    b.apicWrite(0x320, 4, 0xef, 0);
    b.apicWrite(0x380, 4, 100, 1000);
    try std.testing.expectEqual(@as(i64, 1101), b.lapic.timer_expiry);
    try std.testing.expectEqual(@as(u32, 50), b.apicRead(0x390, 4, 1050));
    b.timerFire();
    try std.testing.expect(b.hard);
    try std.testing.expectEqual(@as(?u8, 0xef), b.getInterrupt());
    try std.testing.expectEqual(@as(i64, -1), b.lapic.timer_expiry);
}
