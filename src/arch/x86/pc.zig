//! QEMU's `pc` board around the CPU (PLAN.md M14, X86-7): what SeaBIOS
//! (bios-256k.bin) touches on its way to the boot prompt, beyond the
//! interrupt controllers and the PIT it shares with microvm (board.zig).
//! QEMU 11's code, ported as it is:
//!
//!   - the PCI host bridge's configuration ports, 0xcf8 and 0xcfc
//!     (hw/pci/pci_host.c), and PIIX3's reset control register at 0xcf9
//!     (hw/isa/piix.c);
//!   - the configuration space of the three functions on bus 0 with
//!     `-M pc,acpi=off`: 00.0 the i440FX host bridge, 01.0 the PIIX3 ISA
//!     bridge, 01.1 its IDE function (hw/pci/pci.c's write masks, BARs and
//!     reset values; the reset values as QEMU's own config space holds them
//!     after reset);
//!   - the i440FX's PAM registers (hw/pci-host/pam.c): 0xc0000-0xfffff in
//!     thirteen segments, each showing the PCI side (the isa-bios ROM, the
//!     BIOS's top 128 KiB, at 0xe0000-0xfffff; nothing below) or RAM,
//!     read-only (mode 1) or not (2, 3: QEMU's "pam-pci" alias of mode 2
//!     is RAM too); and SMRAM's D_OPEN over 0xa0000-0xbffff (the PCI side
//!     there is nothing: the board has no VGA);
//!   - port 0x61 (hw/audio/pcspk.c: the PIT channel 2 gate and output, the
//!     refresh toggle) and port 0x92 (hw/i386/port92.c: A20, reset);
//!   - the i8042 with its PS/2 keyboard and mouse (hw/input/pckbd.c with
//!     extended-state and no throttle, ps2.c) on ports 0x60 and 0x64, IRQ 1
//!     and 12 -- in the core, not a plugin, because a device's ports are
//!     one range and 0x61 between them is the speaker's;
//!   - the PIIX3 IDE channels at 0x1f0 and 0x170 with no drives: every
//!     register reads 0 (hw/ide/core.c with no block backend on the bus).
//!
//! A segment's bytes live in an ordinary RAM region at its address, so code
//! runs from it at full speed; a mode change swaps the RAM's contents with
//! the PCI side's (RAM a segment is not showing waits in `pam-shadow`, a
//! region at SHADOW_BASE no guest address reaches) and makes the region
//! read-only, writes dropped, where QEMU's is. Not modelled: the IDE's bus
//! master DMA (BAR4), PCI interrupt routing (nothing raises a PCI INTx),
//! A20 masking (SeaBIOS turns A20 on and leaves it: turning it off is
//! logged), a reset by port 0x92, 0xcf9 or the i8042 (logged).

const std = @import("std");
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const AccessError = emu.space.AccessError;
const board_mod = @import("board.zig");

pub const PCI_CONF: u16 = 0xcf8;
pub const PORT61: u16 = 0x61;
pub const PORT92: u16 = 0x92;
pub const KBD_DATA: u16 = 0x60;
pub const KBD_CMD: u16 = 0x64;
pub const IDE0: u16 = 0x1f0;
pub const IDE1: u16 = 0x170;
pub const IDE0_CTL: u16 = 0x3f6;
pub const IDE1_CTL: u16 = 0x376;

/// Where RAM a PAM segment is not showing is kept: above the 40 physical
/// address bits qemu64 has, so no guest access lands there.
pub const SHADOW_BASE: u64 = 1 << 44;

/// The PAM segments and SMRAM's window: [0] 0xf0000 (64 KiB), [1..12]
/// 0xc0000 + 16 KiB each, [13] 0xa0000-0xbffff (SMRAM, D_OPEN).
pub const SEGMENTS = 14;
pub const Segment = struct { base: u64, size: u64, name: []const u8 };
pub const segments: [SEGMENTS]Segment = blk: {
    var s: [SEGMENTS]Segment = undefined;
    s[0] = .{ .base = 0xf0000, .size = 0x10000, .name = "pam-f0000" };
    for (1..13) |i| {
        const base = 0xc0000 + (i - 1) * 0x4000;
        s[i] = .{ .base = base, .size = 0x4000, .name = std.fmt.comptimePrint("pam-{x}", .{base}) };
    }
    s[13] = .{ .base = 0xa0000, .size = 0x20000, .name = "smram-a0000" };
    break :blk s;
};
/// Each segment's place in `pam-shadow`.
fn shadowOff(i: usize) u64 {
    return segments[i].base - 0xa0000;
}
pub const SHADOW_SIZE: u64 = 0x60000;

// -- PCI ----------------------------------------------------------------------

const FUNCS = 3;
/// bus 0: 00.0, 01.0, 01.1.
const devfns = [FUNCS]u8{ 0x00, 0x08, 0x09 };
const I440FX_PAM = 0x59;
const I440FX_PAM_SIZE = 7;
const I440FX_SMRAM = 0x72;
const SMRAM_D_OPEN: u8 = 0x40;

/// The configuration space after reset, as QEMU's holds it (vendor, device,
/// class, the subsystem 1af4:1100, the devices' own registers).
fn resetConfig(f: usize, ram_mb: u64) [256]u8 {
    var c: [256]u8 = @splat(0);
    const put16 = struct {
        fn put(b: *[256]u8, at: usize, v: u16) void {
            std.mem.writeInt(u16, b[at..][0..2], v, .little);
        }
    }.put;
    put16(&c, 0x00, 0x8086);
    put16(&c, 0x2c, 0x1af4);
    put16(&c, 0x2e, 0x1100);
    switch (f) {
        0 => { // i440FX
            put16(&c, 0x02, 0x1237);
            c[0x08] = 0x02;
            put16(&c, 0x0a, 0x0600);
            c[0x57] = @intCast(@min(ram_mb / 8, 255)); // I440FX_COREBOOT_RAM_SIZE
            c[I440FX_SMRAM] = 0x02;
        },
        1 => { // PIIX3
            put16(&c, 0x02, 0x7000);
            put16(&c, 0x06, 0x0200);
            put16(&c, 0x0a, 0x0601);
            c[0x0e] = 0x80;
            c[0x4c] = 0x4d;
            c[0x4e] = 0x03;
            for (0x60..0x64) |i| c[i] = 0x80;
            c[0x69] = 0x02;
            c[0x70] = 0x80;
            c[0x76] = 0x0c;
            c[0x77] = 0x0c;
            c[0x78] = 0x02;
            c[0xa0] = 0x08;
            c[0xa8] = 0x0f;
        },
        else => { // PIIX3 IDE
            put16(&c, 0x02, 0x7010);
            put16(&c, 0x06, 0x0280);
            c[0x09] = 0x80;
            put16(&c, 0x0a, 0x0101);
            c[0x20] = 0x01; // BAR4, bus master DMA: I/O, 16 bytes
        },
    }
    return c;
}

/// pci_init_wmask and pci_register_bar.
const wmasks: [FUNCS][256]u8 = blk: {
    var w: [FUNCS][256]u8 = @splat(@splat(0));
    for (&w, 0..) |*m, f| {
        m[0x0c] = 0xff; // PCI_CACHE_LINE_SIZE
        m[0x3c] = 0xff; // PCI_INTERRUPT_LINE
        // PCI_COMMAND: IO MEMORY MASTER SERR INTX_DISABLE
        m[0x04] = 0x07;
        m[0x05] = 0x05;
        for (0x40..0x100) |i| m[i] = 0xff;
        if (f == 2) {
            m[0x20] = 0xf0;
            m[0x21] = 0xff;
            m[0x22] = 0xff;
            m[0x23] = 0xff;
        }
    }
    break :blk w;
};
/// pci_init_w1cmask: PCI_STATUS's error bits.
const W1C_STATUS: u16 = 0xf900;

// -- the i8042 and PS/2 ---------------------------------------------------------

const PS2_BUFFER_SIZE = 256;
const PS2_QUEUE_SIZE = 16;

/// PS2Queue with PS2State's write_cmd.
pub const Ps2 = extern struct {
    data: [PS2_BUFFER_SIZE]u8 = @splat(0),
    rptr: i32 = 0,
    wptr: i32 = 0,
    cwptr: i32 = -1,
    count: i32 = 0,
    write_cmd: i32 = -1,
    /// The device's IRQ to the controller.
    irq: u8 = 0,
    _pad: [3]u8 = @splat(0),

    fn resetQueue(q: *Ps2) void {
        q.rptr = 0;
        q.wptr = 0;
        q.cwptr = -1;
        q.count = 0;
    }

    fn queueNoirq(q: *Ps2, b: u8) void {
        if (q.count >= PS2_QUEUE_SIZE) return;
        q.data[@intCast(q.wptr)] = b;
        q.wptr += 1;
        if (q.wptr == PS2_BUFFER_SIZE) q.wptr = 0;
        q.count += 1;
    }

    fn cqueueData(q: *Ps2, b: u8) void {
        q.data[@intCast(q.cwptr)] = b;
        q.cwptr += 1;
        if (q.cwptr >= PS2_BUFFER_SIZE) q.cwptr = 0;
        q.count += 1;
    }

    /// ps2_cqueue_N, less the IRQ.
    fn cqueue(q: *Ps2, bytes: []const u8) void {
        q.rptr = (q.rptr - @as(i32, @intCast(bytes.len))) & (PS2_BUFFER_SIZE - 1);
        q.cwptr = q.rptr;
        for (bytes) |b| q.cqueueData(b);
    }

    fn cqueueReset(q: *Ps2) void {
        if (q.cwptr == -1) return;
        const ccount = (q.cwptr - q.rptr) & (PS2_BUFFER_SIZE - 1);
        q.count -= ccount;
        q.rptr = q.cwptr;
        q.cwptr = -1;
    }
};

pub const Kbd = extern struct {
    kbd: Ps2 = .{},
    mouse: Ps2 = .{},
    write_cmd: u8 = 0,
    status: u8 = 0,
    mode: u8 = 0,
    outport: u8 = 0,
    pending: u8 = 0,
    cbdata: u8 = 0,
    obsrc: u8 = 0,
    obdata: u8 = 0,
    // PS2KbdState
    scan_enabled: u8 = 1,
    translate: u8 = 0,
    scancode_set: u8 = 2,
    ledstate: u8 = 0,
    // PS2MouseState
    mouse_status: u8 = 0,
    mouse_resolution: u8 = 0,
    mouse_sample_rate: u8 = 0,
    mouse_wrap: u8 = 0,
    mouse_type: u8 = 0,
    mouse_detect_state: u8 = 0,
    _pad: [6]u8 = @splat(0),

    const STAT_OBF: u8 = 0x01;
    const STAT_SELFTEST: u8 = 0x04;
    const STAT_CMD: u8 = 0x08;
    const STAT_UNLOCKED: u8 = 0x10;
    const STAT_MOUSE_OBF: u8 = 0x20;
    const MODE_KBD_INT: u8 = 0x01;
    const MODE_MOUSE_INT: u8 = 0x02;
    const MODE_DISABLE_KBD: u8 = 0x10;
    const MODE_DISABLE_MOUSE: u8 = 0x20;
    const MODE_KCC: u8 = 0x40;
    const OUT_RESET: u8 = 0x01;
    const OUT_A20: u8 = 0x02;
    const OUT_OBF: u8 = 0x10;
    const OUT_MOUSE_OBF: u8 = 0x20;
    const OUT_ONES: u8 = 0xcc;
    const PENDING_CTRL_KBD: u8 = 0x04;
    const PENDING_CTRL_AUX: u8 = 0x08;
    const PENDING_KBD: u8 = 0x10;
    const PENDING_AUX: u8 = 0x20;
    const OBSRC_KBD: u8 = 0x01;
    const OBSRC_MOUSE: u8 = 0x02;
    const OBSRC_CTRL: u8 = 0x04;
};

/// Everything that changes as the guest runs: a snapshot's part.
pub const State = extern struct {
    cfg: [FUNCS][256]u8 = @splat(@splat(0)),
    config_reg: u32 = 0,
    /// The mode each segment shows (0 the PCI side, 1 RAM read-only, 2 and
    /// 3 RAM).
    seg_mode: [SEGMENTS]u8 = @splat(0),
    port92: u8 = 0,
    data_on: u8 = 0,
    refresh: u8 = 0,
    rcr: u8 = 0,
    kbd: Kbd = .{},
    /// The i8042's IRQ 1 and 12 levels, as last driven.
    irq1: u8 = 0,
    irq12: u8 = 0,
    _pad: [4]u8 = @splat(0),
};

pub const Pc = struct {
    st: State = .{},
    space: *AddressSpace = undefined,
    /// The isa-bios: where its top `isa_size` bytes are (the top of 4 GiB).
    isa_size: u64 = 0,
    ram_mb: u64 = 0,
    log: ?*std.Io.Writer = null,

    /// Map the segments (RAM regions at their addresses) and the shadow.
    pub fn map(self: *Pc, space: *AddressSpace, bios_size: u64, ram_size: u64) !void {
        self.space = space;
        self.isa_size = @min(bios_size, 128 << 10);
        self.ram_mb = ram_size >> 20;
        for (segments) |s| try space.addRam(s.name, s.base, s.size);
        try space.addRam("pam-shadow", SHADOW_BASE, SHADOW_SIZE);
        // The BIOS ROM ignores writes too (QEMU's pc.bios is read-only).
        if (space.resolve(0xffff_fff0)) |found| if (found[0].kind == .rom) {
            found[0].rom_writer = .{ .ctx = self, .write = dropWrite };
        };
    }

    fn dropWrite(ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void {
        _ = ctx;
        _ = addr;
        _ = size;
        _ = value;
    }

    fn note(self: *Pc, comptime fmt: []const u8, args: anytype) void {
        if (self.log) |w| w.print("pc: " ++ fmt ++ "\n", args) catch {};
    }

    /// Power-on: every device's reset; the segments show the PCI side.
    pub fn reset(self: *Pc, board: *board_mod.Board) void {
        const kbd_irq = self.st.irq1 != 0 or self.st.irq12 != 0;
        self.st = .{};
        for (0..FUNCS) |f| self.st.cfg[f] = resetConfig(f, self.ram_mb);
        self.kbdReset();
        if (kbd_irq) {
            board.setIsaIrq(1, false);
            board.setIsaIrq(12, false);
        }
        self.st.kbd.kbd.resetQueue();
        self.st.kbd.mouse.resetQueue();
        // The RAM behind every segment is zero, and each shows the PCI side.
        const sh = self.space.hostSlice(SHADOW_BASE, SHADOW_SIZE) catch unreachable;
        @memset(sh, 0);
        for (0..SEGMENTS) |i| self.show(i);
    }

    /// After a snapshot's restore: the regions' kinds follow the modes.
    pub fn remapAll(self: *Pc) void {
        for (0..SEGMENTS) |i| self.setKind(i);
    }

    // -- PAM -----------------------------------------------------------------------

    fn showsRam(mode: u8) bool {
        return mode != 0;
    }

    fn region(self: *Pc, i: usize) *emu.space.Region {
        return self.space.regionNamed(segments[i].name).?;
    }

    fn setKind(self: *Pc, i: usize) void {
        const r = self.region(i);
        const b = r.bytes().?;
        const m = self.st.seg_mode[i];
        r.kind = if (m >= 2) .{ .ram = b } else .{ .rom = b };
        r.rom_writer = .{ .ctx = self, .write = dropWrite };
        self.space.tlb.flush();
    }

    /// Put the PCI side's bytes in segment `i`'s region.
    fn show(self: *Pc, i: usize) void {
        const s = segments[i];
        const isa_lo = 0x10_0000 - self.isa_size;
        var buf: [4096]u8 = undefined;
        var off: u64 = 0;
        // A page at a time, through writeBytes: blocks translated from the
        // old bytes are dropped.
        while (off < s.size) : (off += buf.len) {
            const a = s.base + off;
            if (a >= isa_lo) {
                self.space.readBytes((0x1_0000_0000 - self.isa_size) + (a - isa_lo), &buf) catch @memset(&buf, 0);
            } else @memset(&buf, 0);
            self.space.writeBytes(a, &buf) catch {};
        }
        self.setKind(i);
    }

    /// pam_update for segment `i`, to `mode`.
    fn setMode(self: *Pc, i: usize, mode: u8) void {
        const old = self.st.seg_mode[i];
        if (old == mode) return;
        const s = segments[i];
        const sh = self.space.hostSlice(SHADOW_BASE + shadowOff(i), s.size) catch unreachable;
        self.st.seg_mode[i] = mode;
        if (showsRam(old) and !showsRam(mode)) {
            const b = self.region(i).bytes().?;
            @memcpy(sh, b);
            self.show(i);
        } else if (!showsRam(old) and showsRam(mode)) {
            self.space.writeBytes(s.base, sh) catch {};
            self.setKind(i);
        } else self.setKind(i);
    }

    /// i440fx_update_memory_mappings.
    fn updateMappings(self: *Pc) void {
        const c = &self.st.cfg[0];
        for (0..13) |i| {
            const v = c[I440FX_PAM + (i + 1) / 2];
            const mode: u8 = (v >> if (i & 1 == 0) 4 else 0) & 3;
            self.setMode(i, mode);
        }
        self.setMode(13, if (c[I440FX_SMRAM] & SMRAM_D_OPEN != 0) 3 else 0);
    }

    // -- the PCI configuration ports -----------------------------------------------

    fn func(addr: u32) ?usize {
        if ((addr >> 16) & 0xff != 0) return null;
        const devfn: u8 = @truncate(addr >> 8);
        for (devfns, 0..) |d, f| if (d == devfn) return f;
        return null;
    }

    /// 0xcf8-0xcff: the address register (a 32-bit access at 0xcf8; any
    /// read of 0xcf8-0xcfb returns it), the RCR at 0xcf9 (bytes), the data
    /// window at 0xcfc.
    pub fn confRead(self: *Pc, off: u64, size: u8) u64 {
        if (off == 1 and size == 1) return self.st.rcr;
        if (off < 4) return self.st.config_reg;
        if (self.st.config_reg & (1 << 31) == 0) return 0xffff_ffff;
        const addr = self.st.config_reg | @as(u32, @intCast(off & 3));
        const f = func(addr) orelse return 0xffff_ffff;
        const a: usize = addr & 0xff;
        const len = @min(size, 256 - a);
        var v: u32 = 0;
        for (0..len) |i| v |= @as(u32, self.st.cfg[f][a + i]) << @intCast(8 * i);
        return v;
    }

    pub fn confWrite(self: *Pc, off: u64, size: u8, v: u64) void {
        if (off == 1 and size == 1) {
            if (v & 4 != 0) self.note("a reset by the RCR (0xcf9 = 0x{x}) is not modelled", .{v});
            self.st.rcr = @truncate(v & 2);
            return;
        }
        if (off < 4) {
            if (off == 0 and size == 4) self.st.config_reg = @truncate(v);
            return;
        }
        if (self.st.config_reg & (1 << 31) == 0) return;
        const addr = self.st.config_reg | @as(u32, @intCast(off & 3));
        const f = func(addr) orelse return;
        const a: usize = addr & 0xff;
        const len = @min(size, 256 - a);
        self.writeConfig(f, a, @truncate(v), len);
    }

    /// pci_default_write_config, then the i440FX's PAM and SMRAM update.
    fn writeConfig(self: *Pc, f: usize, addr: usize, val_in: u32, len: usize) void {
        const c = &self.st.cfg[f];
        var val = val_in;
        for (0..len) |i| {
            const at = addr + i;
            const wm = wmasks[f][at];
            const w1c: u8 = switch (at) {
                0x06 => @truncate(W1C_STATUS),
                0x07 => @truncate(W1C_STATUS >> 8),
                else => 0,
            };
            const b: u8 = @truncate(val);
            c[at] = (c[at] & ~wm) | (b & wm);
            c[at] &= ~(b & w1c);
            val >>= 8;
        }
        if (f == 0 and ((addr < I440FX_PAM + I440FX_PAM_SIZE and I440FX_PAM < addr + len) or
            (addr <= I440FX_SMRAM and I440FX_SMRAM < addr + len)))
        {
            self.updateMappings();
        }
    }

    // -- ports 0x61 and 0x92 -------------------------------------------------------

    /// pcspk_io_read.
    pub fn port61Read(self: *Pc, board: *const board_mod.Board, now: i64) u8 {
        self.st.refresh ^= 1 << 4;
        const ch = &board.pit[2];
        return ch.gate | (self.st.data_on << 1) | self.st.refresh | (@as(u8, @intFromBool(ch.outAt(now))) << 5);
    }

    /// pcspk_io_write.
    pub fn port61Write(self: *Pc, board: *board_mod.Board, v: u8, now: i64) void {
        self.st.data_on = (v >> 1) & 1;
        board.pitSetGate(2, v & 1, now);
    }

    pub fn port92Write(self: *Pc, v: u8) void {
        const old = self.st.port92;
        self.st.port92 = v;
        if (v & 2 == 0) self.note("A20 off (port 0x92 = 0x{x}) is not modelled", .{v});
        if (v & 1 != 0 and old & 1 == 0) self.note("a reset by port 0x92 is not modelled", .{});
    }

    // -- the i8042 -----------------------------------------------------------------

    fn kbdReset(self: *Pc) void {
        const k = &self.st.kbd;
        k.* = .{};
        k.mode = Kbd.MODE_KBD_INT | Kbd.MODE_MOUSE_INT;
        k.status = Kbd.STAT_CMD | Kbd.STAT_UNLOCKED;
        k.outport = Kbd.OUT_RESET | Kbd.OUT_A20 | Kbd.OUT_ONES;
        k.pending = 0;
        // ps2_kbd_reset_hold, ps2_mouse_reset_hold
        k.scan_enabled = 1;
        k.translate = 0;
        k.scancode_set = 2;
    }

    fn kbdUpdateIrqLines(self: *Pc, board: *board_mod.Board) void {
        const k = &self.st.kbd;
        var kbd_level = false;
        var mouse_level = false;
        if (k.status & Kbd.STAT_OBF != 0) {
            if (k.status & Kbd.STAT_MOUSE_OBF != 0) {
                if (k.mode & Kbd.MODE_MOUSE_INT != 0) mouse_level = true;
            } else if (k.mode & Kbd.MODE_KBD_INT != 0 and k.mode & Kbd.MODE_DISABLE_KBD == 0) {
                kbd_level = true;
            }
        }
        self.st.irq1 = @intFromBool(kbd_level);
        self.st.irq12 = @intFromBool(mouse_level);
        board.setIsaIrq(1, kbd_level);
        board.setIsaIrq(12, mouse_level);
    }

    fn kbdPending(self: *const Pc) u8 {
        const k = &self.st.kbd;
        return k.pending & (~k.mode | ~(Kbd.PENDING_KBD | Kbd.PENDING_AUX));
    }

    fn kbdUpdateIrq(self: *Pc, board: *board_mod.Board) void {
        const k = &self.st.kbd;
        const pending = self.kbdPending();
        k.status &= ~(Kbd.STAT_OBF | Kbd.STAT_MOUSE_OBF);
        k.outport &= ~(Kbd.OUT_OBF | Kbd.OUT_MOUSE_OBF);
        if (pending != 0) {
            k.status |= Kbd.STAT_OBF;
            k.outport |= Kbd.OUT_OBF;
            if (pending & Kbd.PENDING_CTRL_KBD != 0) {
                k.obsrc = Kbd.OBSRC_CTRL;
            } else if (pending & Kbd.PENDING_CTRL_AUX != 0) {
                k.status |= Kbd.STAT_MOUSE_OBF;
                k.outport |= Kbd.OUT_MOUSE_OBF;
                k.obsrc = Kbd.OBSRC_CTRL;
            } else if (pending & Kbd.PENDING_KBD != 0) {
                k.obsrc = Kbd.OBSRC_KBD;
            } else {
                k.status |= Kbd.STAT_MOUSE_OBF;
                k.outport |= Kbd.OUT_MOUSE_OBF;
                k.obsrc = Kbd.OBSRC_MOUSE;
            }
        }
        self.kbdUpdateIrqLines(board);
    }

    fn kbdSafeUpdateIrq(self: *Pc, board: *board_mod.Board) void {
        if (self.st.kbd.status & Kbd.STAT_OBF != 0) return;
        if (self.kbdPending() != 0) self.kbdUpdateIrq(board);
    }

    fn kbdDeassertIrq(self: *Pc, board: *board_mod.Board) void {
        const k = &self.st.kbd;
        k.status &= ~(Kbd.STAT_OBF | Kbd.STAT_MOUSE_OBF);
        k.outport &= ~(Kbd.OUT_OBF | Kbd.OUT_MOUSE_OBF);
        self.kbdUpdateIrqLines(board);
    }

    /// A PS/2 device's IRQ to the controller (kbd_update_kbd_irq,
    /// kbd_update_aux_irq).
    fn ps2Irq(self: *Pc, board: *board_mod.Board, aux: bool, level: bool) void {
        const k = &self.st.kbd;
        const bit = if (aux) Kbd.PENDING_AUX else Kbd.PENDING_KBD;
        (if (aux) &k.mouse else &k.kbd).irq = @intFromBool(level);
        if (level) k.pending |= bit else k.pending &= ~bit;
        self.kbdSafeUpdateIrq(board);
    }

    fn ps2Cqueue(self: *Pc, board: *board_mod.Board, bytes: []const u8) void {
        self.st.kbd.kbd.cqueue(bytes);
        self.ps2Irq(board, false, true);
    }

    fn mouseQueue(self: *Pc, board: *board_mod.Board, bytes: []const u8) void {
        const q = &self.st.kbd.mouse;
        if (PS2_QUEUE_SIZE - q.count < bytes.len) return;
        for (bytes) |b| q.queueNoirq(b);
        self.ps2Irq(board, true, true);
    }

    /// ps2_read_data.
    fn ps2Read(self: *Pc, board: *board_mod.Board, aux: bool) u8 {
        const q = if (aux) &self.st.kbd.mouse else &self.st.kbd.kbd;
        if (q.count == 0) {
            var index = q.rptr - 1;
            if (index < 0) index = PS2_BUFFER_SIZE - 1;
            return q.data[@intCast(index)];
        }
        const val = q.data[@intCast(q.rptr)];
        q.rptr += 1;
        if (q.rptr == PS2_BUFFER_SIZE) q.rptr = 0;
        q.count -= 1;
        if (q.rptr == q.cwptr) q.cwptr = -1;
        self.ps2Irq(board, aux, false);
        if (q.count != 0) self.ps2Irq(board, aux, true);
        return val;
    }

    fn kbdQueue(self: *Pc, board: *board_mod.Board, b: u8, aux: bool) void {
        const k = &self.st.kbd;
        k.cbdata = b;
        k.pending &= ~Kbd.PENDING_CTRL_KBD & ~Kbd.PENDING_CTRL_AUX;
        k.pending |= if (aux) Kbd.PENDING_CTRL_AUX else Kbd.PENDING_CTRL_KBD;
        self.kbdSafeUpdateIrq(board);
    }

    fn kbdDequeue(self: *Pc, board: *board_mod.Board) u8 {
        const k = &self.st.kbd;
        const b = k.cbdata;
        k.pending &= ~Kbd.PENDING_CTRL_KBD & ~Kbd.PENDING_CTRL_AUX;
        if (self.kbdPending() != 0) self.kbdUpdateIrq(board);
        return b;
    }

    fn outportWrite(self: *Pc, v: u8) void {
        self.st.kbd.outport = v;
        if (v & 2 == 0) self.note("A20 off (i8042 output port 0x{x}) is not modelled", .{v});
        if (v & 1 == 0) self.note("a reset by the i8042 output port is not modelled", .{});
    }

    pub fn kbdStatusRead(self: *const Pc) u8 {
        return self.st.kbd.status;
    }

    pub fn kbdCommand(self: *Pc, board: *board_mod.Board, val_in: u8) void {
        const k = &self.st.kbd;
        var val = val_in;
        if (val & 0xf0 == 0xf0) val = if (val & 1 == 0) 0xfe else 0xff;
        switch (val) {
            0x20 => self.kbdQueue(board, k.mode, false),
            0x60, 0xd2, 0xd3, 0xd4, 0xd1 => k.write_cmd = val,
            0xa7 => k.mode |= Kbd.MODE_DISABLE_MOUSE,
            0xa8 => {
                k.mode &= ~Kbd.MODE_DISABLE_MOUSE;
                self.kbdSafeUpdateIrq(board);
            },
            0xa9 => self.kbdQueue(board, 0x00, false),
            0xaa => {
                k.status |= Kbd.STAT_SELFTEST;
                self.kbdQueue(board, 0x55, false);
            },
            0xab => self.kbdQueue(board, 0x00, false),
            0xad => k.mode |= Kbd.MODE_DISABLE_KBD,
            0xae => {
                k.mode &= ~Kbd.MODE_DISABLE_KBD;
                self.kbdSafeUpdateIrq(board);
            },
            0xc0 => self.kbdQueue(board, 0x80, false),
            0xd0 => self.kbdQueue(board, k.outport, false),
            0xdf => k.outport |= Kbd.OUT_A20,
            0xdd => {
                k.outport &= ~Kbd.OUT_A20;
                self.note("A20 off (i8042 command 0xdd) is not modelled", .{});
            },
            0xfe => self.note("a reset by the i8042 (command 0x{x}) is not modelled", .{val_in}),
            else => {},
        }
    }

    pub fn kbdDataRead(self: *Pc, board: *board_mod.Board) u8 {
        const k = &self.st.kbd;
        if (k.status & Kbd.STAT_OBF != 0) {
            self.kbdDeassertIrq(board);
            if (k.obsrc & Kbd.OBSRC_KBD != 0) {
                k.obdata = self.ps2Read(board, false);
            } else if (k.obsrc & Kbd.OBSRC_MOUSE != 0) {
                k.obdata = self.ps2Read(board, true);
            } else if (k.obsrc & Kbd.OBSRC_CTRL != 0) {
                k.obdata = self.kbdDequeue(board);
            }
        }
        return k.obdata;
    }

    pub fn kbdDataWrite(self: *Pc, board: *board_mod.Board, val: u8) void {
        const k = &self.st.kbd;
        switch (k.write_cmd) {
            0 => {
                self.ps2WriteKeyboard(board, val);
                k.mode &= ~Kbd.MODE_DISABLE_KBD;
                self.kbdSafeUpdateIrq(board);
            },
            0x60 => {
                k.mode = val;
                k.translate = @intFromBool(k.mode & Kbd.MODE_KCC != 0);
                self.kbdUpdateIrqLines(board);
                self.kbdSafeUpdateIrq(board);
            },
            0xd2 => self.kbdQueue(board, val, false),
            0xd3 => self.kbdQueue(board, val, true),
            0xd1 => self.outportWrite(val),
            0xd4 => {
                self.ps2WriteMouse(board, val);
                k.mode &= ~Kbd.MODE_DISABLE_MOUSE;
                self.kbdSafeUpdateIrq(board);
            },
            else => {},
        }
        k.write_cmd = 0;
    }

    fn ps2ResetKeyboard(self: *Pc) void {
        const k = &self.st.kbd;
        k.scan_enabled = 1;
        k.scancode_set = 2;
        k.kbd.resetQueue();
        k.ledstate = 0;
    }

    /// ps2_write_keyboard.
    fn ps2WriteKeyboard(self: *Pc, board: *board_mod.Board, val: u8) void {
        const k = &self.st.kbd;
        const q = &k.kbd;
        const ACK = 0xfa;
        const RESEND = 0xfe;
        q.cqueueReset();
        switch (q.write_cmd) {
            0xfc => { // KBD_CMD_SET_MAKE_BREAK
                self.ps2Cqueue(board, &.{ACK});
                q.write_cmd = -1;
            },
            0xf0 => { // KBD_CMD_SCANCODE
                if (val == 0) {
                    const translate_table = [4]u8{ 0xff, 0x43, 0x41, 0x3f };
                    self.ps2Cqueue(board, &.{ ACK, if (k.translate != 0) translate_table[k.scancode_set & 3] else k.scancode_set });
                } else if (val >= 1 and val <= 3) {
                    k.scancode_set = val;
                    self.ps2Cqueue(board, &.{ACK});
                } else self.ps2Cqueue(board, &.{RESEND});
                q.write_cmd = -1;
            },
            0xed => { // KBD_CMD_SET_LEDS
                k.ledstate = val;
                self.ps2Cqueue(board, &.{ACK});
                q.write_cmd = -1;
            },
            0xf3 => { // KBD_CMD_SET_RATE
                self.ps2Cqueue(board, &.{ACK});
                q.write_cmd = -1;
            },
            else => switch (val) {
                0x00 => self.ps2Cqueue(board, &.{ACK}),
                0x05 => self.ps2Cqueue(board, &.{RESEND}),
                0xf2 => self.ps2Cqueue(board, &.{ ACK, 0xab, if (k.translate != 0) 0x41 else 0x83 }),
                0xee => self.ps2Cqueue(board, &.{0xee}),
                0xf4 => {
                    k.scan_enabled = 1;
                    self.ps2Cqueue(board, &.{ACK});
                },
                0xf0, 0xed, 0xf3, 0xfc => {
                    q.write_cmd = val;
                    self.ps2Cqueue(board, &.{ACK});
                },
                0xf5 => {
                    self.ps2ResetKeyboard();
                    k.scan_enabled = 0;
                    self.ps2Cqueue(board, &.{ACK});
                },
                0xf6 => {
                    self.ps2ResetKeyboard();
                    k.scan_enabled = 1;
                    self.ps2Cqueue(board, &.{ACK});
                },
                0xff => {
                    self.ps2ResetKeyboard();
                    self.ps2Cqueue(board, &.{ ACK, 0xaa });
                },
                0xfa => self.ps2Cqueue(board, &.{ACK}),
                else => self.ps2Cqueue(board, &.{RESEND}),
            },
        }
    }

    /// ps2_write_mouse (a poll's packet is a still mouse's).
    fn ps2WriteMouse(self: *Pc, board: *board_mod.Board, val: u8) void {
        const k = &self.st.kbd;
        const q = &k.mouse;
        const ACK = 0xfa;
        const STATUS_REMOTE: u8 = 0x40;
        const STATUS_ENABLED: u8 = 0x20;
        const STATUS_SCALE21: u8 = 0x10;
        switch (q.write_cmd) {
            0xf3 => { // AUX_SET_SAMPLE
                k.mouse_sample_rate = val;
                switch (k.mouse_detect_state) {
                    1 => k.mouse_detect_state = if (val == 100) 2 else if (val == 200) 3 else 0,
                    2 => {
                        if (val == 80) k.mouse_type = 3;
                        k.mouse_detect_state = 0;
                    },
                    3 => {
                        if (val == 80) k.mouse_type = 4;
                        k.mouse_detect_state = 0;
                    },
                    else => {
                        if (val == 200) k.mouse_detect_state = 1;
                    },
                }
                self.mouseQueue(board, &.{ACK});
                q.write_cmd = -1;
            },
            0xe8 => { // AUX_SET_RES
                k.mouse_resolution = val;
                self.mouseQueue(board, &.{ACK});
                q.write_cmd = -1;
            },
            else => {
                if (k.mouse_wrap != 0) {
                    if (val == 0xec) {
                        k.mouse_wrap = 0;
                        self.mouseQueue(board, &.{ACK});
                        return;
                    } else if (val != 0xff) {
                        self.mouseQueue(board, &.{val});
                        return;
                    }
                }
                switch (val) {
                    0xe6 => {
                        k.mouse_status &= ~STATUS_SCALE21;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xe7 => {
                        k.mouse_status |= STATUS_SCALE21;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xea => {
                        k.mouse_status &= ~STATUS_REMOTE;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xee => {
                        k.mouse_wrap = 1;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xf0 => {
                        k.mouse_status |= STATUS_REMOTE;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xf2 => self.mouseQueue(board, &.{ ACK, k.mouse_type }),
                    0xe8, 0xf3 => {
                        q.write_cmd = val;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xe9 => self.mouseQueue(board, &.{ ACK, k.mouse_status, k.mouse_resolution, k.mouse_sample_rate }),
                    0xeb => {
                        self.mouseQueue(board, &.{ACK});
                        self.mouseQueue(board, if (k.mouse_type == 3 or k.mouse_type == 4) &.{ 0x08, 0, 0, 0 } else &.{ 0x08, 0, 0 });
                    },
                    0xf4 => {
                        k.mouse_status |= STATUS_ENABLED;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xf5 => {
                        k.mouse_status &= ~STATUS_ENABLED;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xf6 => {
                        k.mouse_sample_rate = 100;
                        k.mouse_resolution = 2;
                        k.mouse_status = 0;
                        self.mouseQueue(board, &.{ACK});
                    },
                    0xff => {
                        k.mouse_sample_rate = 100;
                        k.mouse_resolution = 2;
                        k.mouse_status = 0;
                        k.mouse_type = 0;
                        q.resetQueue();
                        self.mouseQueue(board, &.{ ACK, 0xaa, k.mouse_type });
                    },
                    else => {},
                }
            },
        }
    }
};

test "pc: PCI configuration reads, BAR sizing and PAM" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    try space.addRam("bios", 0xfffe_0000, 0x2_0000);
    var rom: [0x2_0000]u8 = undefined;
    for (&rom, 0..) |*b, i| b.* = @truncate(i *% 7);
    try space.writeBytes(0xfffe_0000, &rom);
    var pc: Pc = .{};
    try pc.map(&space, 0x2_0000, 128 << 20);
    var board: board_mod.Board = .{};
    board.reset();
    pc.reset(&board);
    // 00.0: 8086:1237; 01.0's header type; an empty slot.
    pc.confWrite(0, 4, 0x8000_0000);
    try std.testing.expectEqual(@as(u64, 0x1237_8086), pc.confRead(4, 4));
    pc.confWrite(0, 4, 0x8000_080c);
    try std.testing.expectEqual(@as(u64, 0x80), pc.confRead(6, 1));
    pc.confWrite(0, 4, 0x8000_1000);
    try std.testing.expectEqual(@as(u64, 0xffff_ffff), pc.confRead(4, 4));
    // The IDE's BAR4 sizes as 16 bytes of I/O.
    pc.confWrite(0, 4, 0x8000_0920);
    try std.testing.expectEqual(@as(u64, 1), pc.confRead(4, 4));
    pc.confWrite(4, 4, 0xffff_ffff);
    try std.testing.expectEqual(@as(u64, 0xffff_fff1), pc.confRead(4, 4));
    // 0xf0000 shows the ROM's top 64 KiB, then RAM (zero), then the ROM
    // again with what was written to RAM kept aside.
    var b: [1]u8 = undefined;
    try space.readBytes(0xf0010, &b);
    try std.testing.expectEqual(rom[0x1_0010], b[0]);
    pc.confWrite(0, 4, 0x8000_0058);
    pc.confWrite(4, 4, 0x0000_3000);
    try space.readBytes(0xf0010, &b);
    try std.testing.expectEqual(@as(u8, 0), b[0]);
    try space.store(0xf0010, 1, .little, 0x5a);
    pc.confWrite(4, 4, 0);
    try space.readBytes(0xf0010, &b);
    try std.testing.expectEqual(rom[0x1_0010], b[0]);
    pc.confWrite(4, 4, 0x0000_1000);
    try space.readBytes(0xf0010, &b);
    try std.testing.expectEqual(@as(u8, 0x5a), b[0]);
    // Mode 1 is RAM read-only: the store is dropped.
    try space.store(0xf0010, 1, .little, 0x11);
    try space.readBytes(0xf0010, &b);
    try std.testing.expectEqual(@as(u8, 0x5a), b[0]);
}

test "pc: the i8042's self test and a keyboard reset" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    var pc: Pc = .{};
    pc.space = &space;
    var board: board_mod.Board = .{};
    board.reset();
    pc.kbdReset();
    pc.st.kbd.kbd.resetQueue();
    pc.st.kbd.mouse.resetQueue();
    try std.testing.expectEqual(@as(u8, 0x18), pc.kbdStatusRead());
    pc.kbdCommand(&board, 0xaa);
    try std.testing.expectEqual(@as(u8, 0x1d), pc.kbdStatusRead());
    try std.testing.expectEqual(@as(u8, 0x55), pc.kbdDataRead(&board));
    try std.testing.expectEqual(@as(u8, 0x1c), pc.kbdStatusRead());
    pc.kbdCommand(&board, 0x60);
    pc.kbdDataWrite(&board, 0x30);
    pc.kbdDataWrite(&board, 0xff);
    try std.testing.expectEqual(@as(u8, 0x1d), pc.kbdStatusRead());
    try std.testing.expectEqual(@as(u8, 0xfa), pc.kbdDataRead(&board));
    try std.testing.expectEqual(@as(u8, 0x1d), pc.kbdStatusRead());
    try std.testing.expectEqual(@as(u8, 0xaa), pc.kbdDataRead(&board));
    try std.testing.expectEqual(@as(u8, 0x1c), pc.kbdStatusRead());
}
