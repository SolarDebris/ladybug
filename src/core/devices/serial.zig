//! A 16550A UART -- enough of one for a guest to print and read a console.
//!
//! Only the programming interface matters here: there is no real baud rate and
//! transmission is instantaneous. What has to be right is the handshake a
//! guest performs, because a bootloader polling LSR for a bit that never sets
//! hangs forever rather than failing.

const std = @import("std");

pub const COM1_BASE: u16 = 0x3f8;
pub const COM2_BASE: u16 = 0x2f8;
/// A 16550 occupies eight consecutive ports.
pub const NUM_REGS: u16 = 8;

/// Register offsets from the base port.
pub const REG_DATA: u16 = 0; // RBR (read) / THR (write), or DLL when DLAB=1
pub const REG_IER: u16 = 1; // interrupt enable, or DLM when DLAB=1
pub const REG_IIR_FCR: u16 = 2; // interrupt identification (r) / FIFO control (w)
pub const REG_LCR: u16 = 3; // line control
pub const REG_MCR: u16 = 4; // modem control
pub const REG_LSR: u16 = 5; // line status
pub const REG_MSR: u16 = 6; // modem status
pub const REG_SCR: u16 = 7; // scratch

// Line status bits.
const LSR_DATA_READY: u8 = 0x01;
const LSR_OVERRUN: u8 = 0x02;
const LSR_THR_EMPTY: u8 = 0x20;
const LSR_TRANSMITTER_EMPTY: u8 = 0x40;

const LCR_DLAB: u8 = 0x80;

// Interrupt identification.
const IIR_NONE: u8 = 0x01;
const IIR_THR_EMPTY: u8 = 0x02;
const IIR_RX_DATA: u8 = 0x04;

const IER_RX_DATA: u8 = 0x01;
const IER_THR_EMPTY: u8 = 0x02;

const MCR_LOOPBACK: u8 = 0x10;

/// A real 16550 has a sixteen-byte receive FIFO; past that it sets overrun.
pub const FIFO_LEN: usize = 16;

pub const Serial = struct {
    /// Where transmitted bytes go. Null discards them.
    out: ?*std.Io.Writer = null,
    /// Set if a write to `out` ever failed, so the caller can say so once
    /// rather than silently losing the guest's output.
    write_failed: bool = false,

    rx: [FIFO_LEN]u8 = @splat(0),
    rx_len: usize = 0,

    ier: u8 = 0,
    lcr: u8 = 0x03, // 8N1, the reset value every bootloader assumes
    mcr: u8 = 0x08, // OUT2, which is what gates the IRQ line on a PC
    msr: u8 = 0xb0, // CTS | DSR | DCD asserted: nothing to wait for
    scr: u8 = 0,
    fcr: u8 = 0,
    divisor: u16 = 12, // 9600 baud at the usual 1.8432 MHz clock
    overrun: bool = false,

    pub fn init(out: ?*std.Io.Writer) Serial {
        return .{ .out = out };
    }

    /// Make `data` available to the guest's receive register.
    pub fn queueInput(self: *Serial, data: []const u8) void {
        for (data) |b| {
            if (self.rx_len >= FIFO_LEN) {
                self.overrun = true;
                return;
            }
            self.rx[self.rx_len] = b;
            self.rx_len += 1;
        }
    }

    fn popRx(self: *Serial) u8 {
        if (self.rx_len == 0) return 0;
        const b = self.rx[0];
        std.mem.copyForwards(u8, self.rx[0 .. self.rx_len - 1], self.rx[1..self.rx_len]);
        self.rx_len -= 1;
        self.overrun = false;
        return b;
    }

    fn dlab(self: Serial) bool {
        return self.lcr & LCR_DLAB != 0;
    }

    fn lsr(self: Serial) u8 {
        var v: u8 = LSR_THR_EMPTY | LSR_TRANSMITTER_EMPTY;
        if (self.rx_len > 0) v |= LSR_DATA_READY;
        if (self.overrun) v |= LSR_OVERRUN;
        return v;
    }

    /// Does the device currently want to raise its interrupt line?
    pub fn interruptPending(self: Serial) bool {
        if (self.ier & IER_RX_DATA != 0 and self.rx_len > 0) return true;
        return self.ier & IER_THR_EMPTY != 0;
    }

    pub fn read(self: *Serial, offset: u16) u8 {
        return switch (offset) {
            REG_DATA => if (self.dlab()) @truncate(self.divisor) else self.popRx(),
            REG_IER => if (self.dlab()) @truncate(self.divisor >> 8) else self.ier,
            REG_IIR_FCR => blk: {
                var iir: u8 = IIR_NONE;
                if (self.ier & IER_RX_DATA != 0 and self.rx_len > 0) {
                    iir = IIR_RX_DATA;
                } else if (self.ier & IER_THR_EMPTY != 0) {
                    iir = IIR_THR_EMPTY;
                }
                // The top bits echo the FIFO-enabled state, as on a real part.
                if (self.fcr & 0x01 != 0) iir |= 0xc0;
                break :blk iir;
            },
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => self.lsr(),
            REG_MSR => blk: {
                // In loopback, modem status mirrors what the guest drove on MCR.
                if (self.mcr & MCR_LOOPBACK == 0) break :blk self.msr;
                const m = self.mcr;
                break :blk ((m & 0x0c) << 4) | ((m & 0x02) << 3) | ((m & 0x01) << 5);
            },
            REG_SCR => self.scr,
            else => 0xff,
        };
    }

    pub fn write(self: *Serial, offset: u16, value: u8) void {
        switch (offset) {
            REG_DATA => {
                if (self.dlab()) {
                    self.divisor = (self.divisor & 0xff00) | value;
                    return;
                }
                if (self.mcr & MCR_LOOPBACK != 0) {
                    // Loopback: the byte comes straight back, and must not
                    // reach the console.
                    self.queueInput(&.{value});
                    return;
                }
                self.transmit(value);
            },
            REG_IER => {
                if (self.dlab()) {
                    self.divisor = (self.divisor & 0x00ff) | (@as(u16, value) << 8);
                } else {
                    self.ier = value & 0x0f;
                }
            },
            REG_IIR_FCR => self.fcr = value,
            REG_LCR => self.lcr = value,
            REG_MCR => self.mcr = value,
            REG_LSR, REG_MSR => {}, // read-only
            REG_SCR => self.scr = value,
            else => {},
        }
    }

    fn transmit(self: *Serial, value: u8) void {
        const w = self.out orelse return;
        w.writeByte(value) catch {
            self.write_failed = true;
            return;
        };
        // Flush on newline so guest output appears as it is produced rather
        // than whenever the buffer happens to fill.
        if (value == '\n') w.flush() catch {
            self.write_failed = true;
        };
    }

    pub fn flush(self: *Serial) void {
        const w = self.out orelse return;
        w.flush() catch {
            self.write_failed = true;
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A serial port writing into a caller-owned fixed buffer.
const Harness = struct {
    writer: std.Io.Writer,
    uart: Serial,

    fn init(buf: []u8) Harness {
        return .{ .writer = std.Io.Writer.fixed(buf), .uart = .{} };
    }

    /// The writer has to be pointed at after the struct settles, since the
    /// device holds a pointer to it.
    fn wire(self: *Harness) *Serial {
        self.uart.out = &self.writer;
        return &self.uart;
    }

    fn output(self: *Harness) []const u8 {
        return self.writer.buffered();
    }
};

test "transmitted bytes reach the output" {
    var buf: [64]u8 = undefined;
    var h = Harness.init(&buf);
    const uart = h.wire();

    for ("hi\n") |b| uart.write(REG_DATA, b);
    try testing.expectEqualStrings("hi\n", h.output());
    try testing.expect(!uart.write_failed);
}

test "the transmitter always reports ready" {
    // A guest polls LSR before every byte; if THRE never sets, it hangs.
    var uart = Serial{};
    try testing.expectEqual(LSR_THR_EMPTY, uart.read(REG_LSR) & LSR_THR_EMPTY);
    try testing.expectEqual(0, uart.read(REG_LSR) & LSR_DATA_READY);
}

test "queued input is delivered once, in order" {
    var uart = Serial{};
    uart.queueInput("ab");
    try testing.expectEqual(LSR_DATA_READY, uart.read(REG_LSR) & LSR_DATA_READY);
    try testing.expectEqual('a', uart.read(REG_DATA));
    try testing.expectEqual('b', uart.read(REG_DATA));
    try testing.expectEqual(0, uart.read(REG_LSR) & LSR_DATA_READY);
    // Reading an empty receiver yields zero rather than stale data.
    try testing.expectEqual(0, uart.read(REG_DATA));
}

test "the receive FIFO overruns instead of growing" {
    var uart = Serial{};
    uart.queueInput(&[_]u8{'x'} ** 64);
    try testing.expectEqual(LSR_OVERRUN, uart.read(REG_LSR) & LSR_OVERRUN);

    var n: usize = 0;
    while (uart.read(REG_LSR) & LSR_DATA_READY != 0) : (n += 1) {
        _ = uart.read(REG_DATA);
    }
    try testing.expectEqual(FIFO_LEN, n);
}

test "DLAB switches the divisor latch in and back out" {
    var buf: [16]u8 = undefined;
    var h = Harness.init(&buf);
    const uart = h.wire();

    uart.write(REG_LCR, LCR_DLAB | 0x03);
    uart.write(REG_DATA, 0x01); // DLL
    uart.write(REG_IER, 0x00); // DLM
    try testing.expectEqual(1, uart.divisor); // 115200 baud
    // The latch is readable while DLAB is set.
    try testing.expectEqual(0x01, uart.read(REG_DATA));

    uart.write(REG_LCR, 0x03); // DLAB off
    uart.write(REG_DATA, 'z'); // the same port transmits again
    try testing.expectEqualStrings("z", h.output());
}

test "loopback feeds transmitted bytes back without reaching the console" {
    var buf: [16]u8 = undefined;
    var h = Harness.init(&buf);
    const uart = h.wire();

    uart.write(REG_MCR, MCR_LOOPBACK);
    uart.write(REG_DATA, 'q');
    try testing.expectEqual(LSR_DATA_READY, uart.read(REG_LSR) & LSR_DATA_READY);
    try testing.expectEqual('q', uart.read(REG_DATA));
    try testing.expectEqual(0, h.output().len);
}

test "loopback mirrors modem control onto modem status" {
    var uart = Serial{};
    uart.write(REG_MCR, MCR_LOOPBACK | 0x01); // DTR
    try testing.expectEqual(0x20, uart.read(REG_MSR) & 0x20); // shows up as DSR
}

test "an interrupt is pending only when enabled" {
    var uart = Serial{};
    uart.queueInput("a");
    try testing.expect(!uart.interruptPending()); // IER is clear at reset

    uart.write(REG_IER, IER_RX_DATA);
    try testing.expect(uart.interruptPending());
    try testing.expectEqual(IIR_RX_DATA, uart.read(REG_IIR_FCR) & 0x0f);

    _ = uart.read(REG_DATA);
    try testing.expectEqual(IIR_NONE, uart.read(REG_IIR_FCR) & 0x0f);
}

test "the scratch register round-trips" {
    // Linux probes for a UART by writing and reading the scratch register.
    var uart = Serial{};
    uart.write(REG_SCR, 0x5a);
    try testing.expectEqual(0x5a, uart.read(REG_SCR));
}

test "a full output buffer is recorded rather than silently dropped" {
    var buf: [2]u8 = undefined;
    var h = Harness.init(&buf);
    const uart = h.wire();

    for ("abcd") |b| uart.write(REG_DATA, b);
    try testing.expect(uart.write_failed);
}

test "a serial port with no output discards safely" {
    var uart = Serial{};
    uart.write(REG_DATA, 'x');
    try testing.expect(!uart.write_failed);
}
