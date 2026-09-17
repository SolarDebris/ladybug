//! A 16550A UART, enough of one for a guest to print and read a console.
//!
//! Only the programming interface matters here: there is no real baud rate, no
//! interrupt line unless one is wired up by the caller, and transmission is
//! instantaneous.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// A queue another thread (a stdin reader, say) can push console input into.
pub type SharedInput = Arc<Mutex<VecDeque<u8>>>;

/// A buffer the console transcript is mirrored into, readable from outside the
/// device bus.
pub type SharedLog = Arc<Mutex<Vec<u8>>>;

pub const COM1_BASE: u16 = 0x3f8;
pub const COM2_BASE: u16 = 0x2f8;
pub const UART_REGS: u16 = 8;

// Register offsets from the base port.
const REG_DATA: u16 = 0; // RBR (read) / THR (write), or DLL when DLAB=1
const REG_IER: u16 = 1; // interrupt enable, or DLM when DLAB=1
const REG_IIR_FCR: u16 = 2; // interrupt identification (r) / FIFO control (w)
const REG_LCR: u16 = 3; // line control
const REG_MCR: u16 = 4; // modem control
const REG_LSR: u16 = 5; // line status
const REG_MSR: u16 = 6; // modem status
const REG_SCR: u16 = 7; // scratch

// Line status bits.
const LSR_DATA_READY: u8 = 0x01;
const LSR_OVERRUN: u8 = 0x02;
const LSR_THR_EMPTY: u8 = 0x20;
const LSR_TRANSMITTER_EMPTY: u8 = 0x40;

const LCR_DLAB: u8 = 0x80;

// Interrupt identification: "no interrupt pending" / "receiver data available"
// / "transmitter holding register empty".
const IIR_NONE: u8 = 0x01;
const IIR_RX_DATA: u8 = 0x04;
const IIR_THR_EMPTY: u8 = 0x02;

const IER_RX_DATA: u8 = 0x01;
const IER_THR_EMPTY: u8 = 0x02;

/// A serial port. Bytes the guest transmits go to `out`; bytes pushed with
/// [`Serial::queue_input`] are delivered to the guest.
pub struct Serial {
    base: u16,
    out: Box<dyn Write + Send>,
    rx: VecDeque<u8>,
    ier: u8,
    lcr: u8,
    mcr: u8,
    msr: u8,
    scr: u8,
    fcr: u8,
    divisor: u16,
    overrun: bool,
    /// Everything the guest has transmitted, kept for `--serial-capture`.
    log: Option<SharedLog>,
    input: Option<SharedInput>,
}

impl Serial {
    pub fn new(base: u16, out: Box<dyn Write + Send>) -> Self {
        Serial {
            base,
            out,
            rx: VecDeque::new(),
            ier: 0,
            lcr: 0x03, // 8N1, the reset value every bootloader assumes
            mcr: 0x08, // OUT2, which is what enables the IRQ line on a PC
            msr: 0xb0, // CTS | DSR | DCD asserted: nothing to wait for
            scr: 0,
            fcr: 0,
            divisor: 12, // 9600 baud at the usual 1.8432 MHz clock
            overrun: false,
            log: None,
            input: None,
        }
    }

    /// Take receive data from `src`, which another thread may fill.
    pub fn attach_input(&mut self, src: SharedInput) {
        self.input = Some(src);
    }

    /// Move whatever is waiting on the shared queue into the receive FIFO.
    fn pump(&mut self) {
        let Some(src) = self.input.clone() else {
            return;
        };
        let mut q = match src.lock() {
            Ok(q) => q,
            // A panicking reader thread should not take the VM down with it.
            Err(poisoned) => poisoned.into_inner(),
        };
        while self.rx.len() < 16 {
            match q.pop_front() {
                Some(b) => self.rx.push_back(b),
                None => break,
            }
        }
        if !q.is_empty() && self.rx.len() >= 16 {
            self.overrun = true;
        }
    }

    pub fn base(&self) -> u16 {
        self.base
    }

    /// Mirror everything the guest transmits into `log`.
    pub fn attach_capture(&mut self, log: SharedLog) {
        self.log = Some(log);
    }

    /// Make `data` available to the guest's receive register.
    pub fn queue_input(&mut self, data: &[u8]) {
        // A real 16550 has a 16-byte FIFO; past that it sets the overrun bit.
        for &b in data {
            if self.rx.len() >= 16 {
                self.overrun = true;
                break;
            }
            self.rx.push_back(b);
        }
    }

    fn dlab(&self) -> bool {
        self.lcr & LCR_DLAB != 0
    }

    fn lsr(&self) -> u8 {
        let mut v = LSR_THR_EMPTY | LSR_TRANSMITTER_EMPTY;
        if !self.rx.is_empty() {
            v |= LSR_DATA_READY;
        }
        if self.overrun {
            v |= LSR_OVERRUN;
        }
        v
    }

    /// Does the device currently want to raise its interrupt line?
    pub fn interrupt_pending(&mut self) -> bool {
        self.pump();
        (self.ier & IER_RX_DATA != 0 && !self.rx.is_empty()) || (self.ier & IER_THR_EMPTY != 0)
    }

    pub fn read(&mut self, offset: u16) -> u8 {
        self.pump();
        match offset {
            REG_DATA if self.dlab() => self.divisor as u8,
            REG_DATA => {
                self.overrun = false;
                self.rx.pop_front().unwrap_or(0)
            }
            REG_IER if self.dlab() => (self.divisor >> 8) as u8,
            REG_IER => self.ier,
            REG_IIR_FCR => {
                let mut iir = IIR_NONE;
                if self.ier & IER_RX_DATA != 0 && !self.rx.is_empty() {
                    iir = IIR_RX_DATA;
                } else if self.ier & IER_THR_EMPTY != 0 {
                    iir = IIR_THR_EMPTY;
                }
                // Top bits echo the FIFO-enabled state, as on a real 16550A.
                if self.fcr & 0x01 != 0 {
                    iir |= 0xc0;
                }
                iir
            }
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => self.lsr(),
            REG_MSR => {
                // Loopback: modem status mirrors what the guest drove on MCR.
                if self.mcr & 0x10 != 0 {
                    let m = self.mcr;
                    ((m & 0x0c) << 4) | ((m & 0x02) << 3) | ((m & 0x01) << 5)
                } else {
                    self.msr
                }
            }
            REG_SCR => self.scr,
            _ => 0xff,
        }
    }

    pub fn write(&mut self, offset: u16, value: u8) {
        match offset {
            REG_DATA if self.dlab() => {
                self.divisor = (self.divisor & 0xff00) | value as u16;
            }
            REG_DATA => {
                if self.mcr & 0x10 != 0 {
                    // Loopback mode: the byte comes straight back.
                    self.queue_input(&[value]);
                    return;
                }
                if let Some(log) = &self.log {
                    if let Ok(mut l) = log.lock() {
                        l.push(value);
                    }
                }
                let _ = self.out.write_all(&[value]);
                if value == b'\n' {
                    let _ = self.out.flush();
                }
            }
            REG_IER if self.dlab() => {
                self.divisor = (self.divisor & 0x00ff) | ((value as u16) << 8);
            }
            REG_IER => self.ier = value & 0x0f,
            REG_IIR_FCR => self.fcr = value,
            REG_LCR => self.lcr = value,
            REG_MCR => self.mcr = value,
            REG_LSR | REG_MSR => {} // read-only
            REG_SCR => self.scr = value,
            _ => {}
        }
    }

    pub fn flush(&mut self) {
        let _ = self.out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A `Write` that appends to a shared buffer so tests can inspect output.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn serial() -> (Serial, Sink) {
        let sink = Sink::default();
        (Serial::new(COM1_BASE, Box::new(sink.clone())), sink)
    }

    #[test]
    fn transmitted_bytes_reach_the_output() {
        let (mut s, sink) = serial();
        for b in b"hi\n" {
            s.write(REG_DATA, *b);
        }
        assert_eq!(&*sink.0.lock().unwrap(), b"hi\n");
    }

    #[test]
    fn transmitter_always_reports_ready() {
        // A guest polls LSR before every byte; if THRE never sets it hangs.
        let (mut s, _) = serial();
        assert_eq!(s.read(REG_LSR) & LSR_THR_EMPTY, LSR_THR_EMPTY);
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, 0);
    }

    #[test]
    fn queued_input_is_delivered_once() {
        let (mut s, _) = serial();
        s.queue_input(b"ab");
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, LSR_DATA_READY);
        assert_eq!(s.read(REG_DATA), b'a');
        assert_eq!(s.read(REG_DATA), b'b');
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, 0);
        assert_eq!(s.read(REG_DATA), 0, "reading an empty receiver yields zero");
    }

    #[test]
    fn rx_fifo_overruns_instead_of_growing() {
        let (mut s, _) = serial();
        s.queue_input(&[b'x'; 64]);
        assert_eq!(s.read(REG_LSR) & LSR_OVERRUN, LSR_OVERRUN);
        let mut n = 0;
        while s.read(REG_LSR) & LSR_DATA_READY != 0 {
            s.read(REG_DATA);
            n += 1;
        }
        assert_eq!(n, 16, "the FIFO holds 16 bytes");
    }

    #[test]
    fn dlab_switches_the_divisor_latch_in() {
        let (mut s, sink) = serial();
        s.write(REG_LCR, LCR_DLAB | 0x03);
        s.write(REG_DATA, 0x01); // DLL
        s.write(REG_IER, 0x00); // DLM
        s.write(REG_LCR, 0x03); // DLAB off
        assert_eq!(s.divisor, 1, "115200 baud");
        // With DLAB clear, the same port transmits again.
        s.write(REG_DATA, b'z');
        assert_eq!(&*sink.0.lock().unwrap(), b"z");
    }

    #[test]
    fn loopback_feeds_transmitted_bytes_back() {
        let (mut s, sink) = serial();
        s.write(REG_MCR, 0x10);
        s.write(REG_DATA, b'q');
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, LSR_DATA_READY);
        assert_eq!(s.read(REG_DATA), b'q');
        assert!(
            sink.0.lock().unwrap().is_empty(),
            "loopback must not reach the console"
        );
    }

    #[test]
    fn interrupt_is_pending_only_when_enabled() {
        let (mut s, _) = serial();
        s.queue_input(b"a");
        assert!(!s.interrupt_pending(), "IER is clear at reset");
        s.write(REG_IER, IER_RX_DATA);
        assert!(s.interrupt_pending());
        assert_eq!(s.read(REG_IIR_FCR) & 0x0f, IIR_RX_DATA);
        s.read(REG_DATA);
        assert_eq!(s.read(REG_IIR_FCR) & 0x0f, IIR_NONE);
    }

    #[test]
    fn scratch_register_round_trips() {
        // Linux probes for a UART by writing and reading the scratch register.
        let (mut s, _) = serial();
        s.write(REG_SCR, 0x5a);
        assert_eq!(s.read(REG_SCR), 0x5a);
    }

    #[test]
    fn attached_input_is_pulled_in_on_demand() {
        let (mut s, _) = serial();
        let q: SharedInput = Arc::new(Mutex::new(VecDeque::new()));
        s.attach_input(q.clone());
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, 0);
        q.lock().unwrap().extend(b"zz");
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, LSR_DATA_READY);
        assert_eq!(s.read(REG_DATA), b'z');
        assert_eq!(s.read(REG_DATA), b'z');
        assert_eq!(s.read(REG_LSR) & LSR_DATA_READY, 0);
    }

    #[test]
    fn capture_records_the_console() {
        let (mut s, _) = serial();
        let log: SharedLog = Arc::new(Mutex::new(Vec::new()));
        s.attach_capture(log.clone());
        for b in b"log" {
            s.write(REG_DATA, *b);
        }
        assert_eq!(&*log.lock().unwrap(), b"log");
    }
}
