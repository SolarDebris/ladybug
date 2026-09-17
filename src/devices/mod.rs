//! Device model: port I/O and MMIO dispatch.
//!
//! Anything the guest touches that is not RAM comes back from KVM as an exit,
//! and lands here. For reverse engineering the interesting part is not that the
//! devices are faithful -- they mostly are not -- but that every access is
//! observable and can be answered with whatever value you want.

pub mod serial;

use std::collections::BTreeMap;
use std::fmt;

pub use serial::Serial;

/// Port the guest writes to to stop the machine, following qemu's
/// `isa-debug-exit`.
pub const PORT_DEBUG_EXIT: u16 = 0xf4;
/// Bochs/qemu debug console: every byte written is echoed to our stdout. The
/// cheapest possible `printf` for a freestanding guest.
pub const PORT_DEBUGCON: u16 = 0xe9;
/// ladybug's own control port. See [`CtrlCommand`].
pub const PORT_CTRL: u16 = 0xf0;

/// Something a device wants the VM loop to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmSignal {
    /// Stop the machine with this status.
    Shutdown { status: u32 },
    /// Start or stop instruction tracing.
    SetTrace(bool),
    /// Print the register file.
    DumpRegs,
    /// Stop and hand control to the interactive debugger.
    Breakpoint,
}

/// Commands the guest can issue by writing a byte to [`PORT_CTRL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CtrlCommand {
    TraceOn = 1,
    TraceOff = 2,
    DumpRegs = 3,
    Breakpoint = 4,
}

impl CtrlCommand {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(CtrlCommand::TraceOn),
            2 => Some(CtrlCommand::TraceOff),
            3 => Some(CtrlCommand::DumpRegs),
            4 => Some(CtrlCommand::Breakpoint),
            _ => None,
        }
    }
}

/// A device occupying a range of I/O ports.
pub trait PioDevice: Send {
    /// Name used in traces.
    fn name(&self) -> &str;
    /// Satisfy an `IN`. `offset` is relative to the device's base port.
    fn read(&mut self, offset: u16, data: &mut [u8]);
    /// Handle an `OUT`.
    fn write(&mut self, offset: u16, data: &[u8]) -> Option<VmSignal>;
}

struct PioEntry {
    base: u16,
    len: u16,
    device: Box<dyn PioDevice>,
}

/// Dispatches port I/O exits to devices, keyed by port range.
#[derive(Default)]
pub struct PioBus {
    entries: Vec<PioEntry>,
    /// Ports with no device, and how many times each was touched.
    pub unhandled: BTreeMap<u16, u64>,
    /// Log every access, not just unhandled ones.
    pub trace: bool,
}

impl PioBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `device` at `[base, base+len)`.
    ///
    /// Returns an error if the range overlaps one already claimed -- a silent
    /// overlap would make which device answers depend on registration order.
    pub fn register(
        &mut self,
        base: u16,
        len: u16,
        device: Box<dyn PioDevice>,
    ) -> Result<(), String> {
        let end = base as u32 + len as u32;
        for e in &self.entries {
            let e_end = e.base as u32 + e.len as u32;
            if (base as u32) < e_end && (e.base as u32) < end {
                return Err(format!(
                    "port range {base:#x}..{end:#x} for {} overlaps {} at {:#x}",
                    device.name(),
                    e.device.name(),
                    e.base
                ));
            }
        }
        self.entries.push(PioEntry { base, len, device });
        Ok(())
    }

    fn find(&mut self, port: u16) -> Option<(&mut Box<dyn PioDevice>, u16)> {
        self.entries
            .iter_mut()
            .find(|e| port >= e.base && (port as u32) < e.base as u32 + e.len as u32)
            .map(|e| {
                let off = port - e.base;
                (&mut e.device, off)
            })
    }

    /// Handle an `IN`. Unclaimed ports read as all-ones, which is what an
    /// unpopulated ISA bus does and what probe code expects.
    pub fn read(&mut self, port: u16, data: &mut [u8]) {
        if let Some((dev, off)) = self.find(port) {
            dev.read(off, data);
            if self.trace {
                eprintln!("[pio]  in  {port:#06x} -> {}", hex_bytes(data));
            }
        } else {
            data.fill(0xff);
            *self.unhandled.entry(port).or_insert(0) += 1;
            if self.trace {
                eprintln!("[pio]  in  {port:#06x} -> (unhandled)");
            }
        }
    }

    /// Handle an `OUT`.
    pub fn write(&mut self, port: u16, data: &[u8]) -> Option<VmSignal> {
        if self.trace {
            eprintln!("[pio]  out {port:#06x} <- {}", hex_bytes(data));
        }
        match self.find(port) {
            Some((dev, off)) => dev.write(off, data),
            None => {
                *self.unhandled.entry(port).or_insert(0) += 1;
                None
            }
        }
    }
}

fn hex_bytes(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

// ---------------------------------------------------------------------------
// Built-in devices
// ---------------------------------------------------------------------------

impl PioDevice for Serial {
    fn name(&self) -> &str {
        "serial"
    }

    fn read(&mut self, offset: u16, data: &mut [u8]) {
        // The UART is byte-wide; a wider access reads successive registers.
        for (i, b) in data.iter_mut().enumerate() {
            *b = Serial::read(self, offset + i as u16);
        }
    }

    fn write(&mut self, offset: u16, data: &[u8]) -> Option<VmSignal> {
        for (i, b) in data.iter().enumerate() {
            Serial::write(self, offset + i as u16, *b);
        }
        None
    }
}

/// `isa-debug-exit`: a write stops the machine and yields the status.
pub struct DebugExit;

impl PioDevice for DebugExit {
    fn name(&self) -> &str {
        "debug-exit"
    }

    fn read(&mut self, _offset: u16, data: &mut [u8]) {
        data.fill(0);
    }

    fn write(&mut self, _offset: u16, data: &[u8]) -> Option<VmSignal> {
        let status = data.first().copied().unwrap_or(0) as u32;
        Some(VmSignal::Shutdown { status })
    }
}

/// Byte-at-a-time debug console.
pub struct DebugCon {
    out: Box<dyn std::io::Write + Send>,
}

impl DebugCon {
    pub fn new(out: Box<dyn std::io::Write + Send>) -> Self {
        DebugCon { out }
    }
}

impl PioDevice for DebugCon {
    fn name(&self) -> &str {
        "debugcon"
    }

    fn read(&mut self, _offset: u16, data: &mut [u8]) {
        // Reading the port returns the magic value bochs uses, so a guest can
        // detect that the console is there before relying on it.
        data.fill(0xe9);
    }

    fn write(&mut self, _offset: u16, data: &[u8]) -> Option<VmSignal> {
        use std::io::Write;
        let _ = self.out.write_all(data);
        let _ = self.out.flush();
        None
    }
}

/// ladybug's control port: lets the guest drive the tracer from inside.
pub struct CtrlPort;

impl PioDevice for CtrlPort {
    fn name(&self) -> &str {
        "ladybug-ctrl"
    }

    fn read(&mut self, _offset: u16, data: &mut [u8]) {
        // A magic value so a guest can tell it is running under ladybug.
        let magic = b"LBUG";
        for (i, b) in data.iter_mut().enumerate() {
            *b = magic[i % 4];
        }
    }

    fn write(&mut self, _offset: u16, data: &[u8]) -> Option<VmSignal> {
        match CtrlCommand::from_u8(data.first().copied().unwrap_or(0)) {
            Some(CtrlCommand::TraceOn) => Some(VmSignal::SetTrace(true)),
            Some(CtrlCommand::TraceOff) => Some(VmSignal::SetTrace(false)),
            Some(CtrlCommand::DumpRegs) => Some(VmSignal::DumpRegs),
            Some(CtrlCommand::Breakpoint) => Some(VmSignal::Breakpoint),
            None => None,
        }
    }
}

// ---------------------------------------------------------------------------
// MMIO
// ---------------------------------------------------------------------------

/// How an MMIO region answers the guest.
#[derive(Debug, Clone)]
pub enum MmioPolicy {
    /// Reads return zero; writes are dropped.
    Zero,
    /// Reads return the low bytes of this value; writes are dropped.
    Fixed(u64),
    /// Plain memory, but every access is still visible to us. Useful for
    /// standing in for a device whose registers a driver reads back.
    Backing(Vec<u8>),
}

/// A watched region of the physical address space that is not RAM.
pub struct MmioRegion {
    pub base: u64,
    pub len: u64,
    pub name: String,
    pub policy: MmioPolicy,
    pub reads: u64,
    pub writes: u64,
}

/// One recorded MMIO access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmioAccess {
    pub addr: u64,
    pub len: u32,
    pub is_write: bool,
    pub data: [u8; 8],
    /// Guest RIP at the time of the access, if known.
    pub rip: u64,
}

impl fmt::Display for MmioAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dir = if self.is_write { "write" } else { "read " };
        let bytes = hex_bytes(&self.data[..self.len.min(8) as usize]);
        write!(
            f,
            "[mmio] {dir} {:#012x} ({} bytes) {bytes}  rip={:#x}",
            self.addr, self.len, self.rip
        )
    }
}

/// Dispatches MMIO exits, and keeps a log of them.
#[derive(Default)]
pub struct MmioBus {
    regions: Vec<MmioRegion>,
    /// Every access, when `record` is on.
    pub log: Vec<MmioAccess>,
    pub record: bool,
    pub trace: bool,
    /// Stop recording once the log reaches this many entries, so a runaway
    /// guest cannot exhaust memory.
    pub log_limit: usize,
}

impl MmioBus {
    pub fn new() -> Self {
        MmioBus {
            log_limit: 1 << 20,
            ..Default::default()
        }
    }

    pub fn add_region(&mut self, base: u64, len: u64, name: &str, policy: MmioPolicy) {
        self.regions.push(MmioRegion {
            base,
            len,
            name: name.to_string(),
            policy,
            reads: 0,
            writes: 0,
        });
    }

    pub fn regions(&self) -> &[MmioRegion] {
        &self.regions
    }

    fn index_for(&self, addr: u64) -> Option<usize> {
        self.regions
            .iter()
            .position(|r| addr >= r.base && addr < r.base + r.len)
    }

    /// Answer an MMIO exit. Returns the bytes to hand back for a read.
    pub fn dispatch(
        &mut self,
        addr: u64,
        len: u32,
        is_write: bool,
        data: &[u8],
        rip: u64,
    ) -> [u8; 8] {
        let n = (len as usize).min(8);
        let mut out = [0u8; 8];

        if let Some(i) = self.index_for(addr) {
            let off = (addr - self.regions[i].base) as usize;
            if is_write {
                self.regions[i].writes += 1;
                if let MmioPolicy::Backing(buf) = &mut self.regions[i].policy {
                    let end = (off + n).min(buf.len());
                    if off < buf.len() {
                        buf[off..end].copy_from_slice(&data[..end - off]);
                    }
                }
            } else {
                self.regions[i].reads += 1;
                match &self.regions[i].policy {
                    MmioPolicy::Zero => {}
                    MmioPolicy::Fixed(v) => out.copy_from_slice(&v.to_le_bytes()),
                    MmioPolicy::Backing(buf) => {
                        let end = (off + n).min(buf.len());
                        if off < buf.len() {
                            out[..end - off].copy_from_slice(&buf[off..end]);
                        }
                    }
                }
            }
        }
        // An access outside every declared region reads as zero. Unlike port
        // I/O, all-ones here tends to be read as a valid pointer and sends the
        // guest somewhere confusing.

        let mut record = [0u8; 8];
        let src = if is_write {
            &data[..n.min(data.len())]
        } else {
            &out[..n]
        };
        record[..src.len()].copy_from_slice(src);
        let access = MmioAccess {
            addr,
            len,
            is_write,
            data: record,
            rip,
        };
        if self.trace {
            eprintln!("{access}");
        }
        if self.record && self.log.len() < self.log_limit {
            self.log.push(access);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn unclaimed_ports_read_as_all_ones() {
        let mut bus = PioBus::new();
        let mut data = [0u8; 1];
        bus.read(0x1234, &mut data);
        assert_eq!(data[0], 0xff);
        assert_eq!(bus.unhandled[&0x1234], 1);
        bus.write(0x1234, &[0]);
        assert_eq!(bus.unhandled[&0x1234], 2);
    }

    #[test]
    fn overlapping_registrations_are_refused() {
        let mut bus = PioBus::new();
        bus.register(0x3f8, 8, Box::new(DebugCon::new(Box::new(Sink::default()))))
            .unwrap();
        let err = bus
            .register(0x3fc, 8, Box::new(DebugCon::new(Box::new(Sink::default()))))
            .unwrap_err();
        assert!(err.contains("overlaps"), "{err}");
        // A range that merely abuts is fine.
        bus.register(0x400, 8, Box::new(DebugCon::new(Box::new(Sink::default()))))
            .unwrap();
    }

    #[test]
    fn serial_is_reachable_through_the_bus() {
        let sink = Sink::default();
        let mut bus = PioBus::new();
        bus.register(
            serial::COM1_BASE,
            serial::UART_REGS,
            Box::new(Serial::new(serial::COM1_BASE, Box::new(sink.clone()))),
        )
        .unwrap();

        assert_eq!(bus.write(serial::COM1_BASE, b"A"), None);
        // Offset 5 is LSR: the transmitter must look ready.
        let mut lsr = [0u8; 1];
        bus.read(serial::COM1_BASE + 5, &mut lsr);
        assert_eq!(lsr[0] & 0x20, 0x20);
        assert_eq!(&*sink.0.lock().unwrap(), b"A");
    }

    #[test]
    fn debug_exit_stops_the_machine_with_a_status() {
        let mut bus = PioBus::new();
        bus.register(PORT_DEBUG_EXIT, 1, Box::new(DebugExit))
            .unwrap();
        assert_eq!(
            bus.write(PORT_DEBUG_EXIT, &[3]),
            Some(VmSignal::Shutdown { status: 3 })
        );
    }

    #[test]
    fn debugcon_writes_straight_through() {
        let sink = Sink::default();
        let mut bus = PioBus::new();
        bus.register(
            PORT_DEBUGCON,
            1,
            Box::new(DebugCon::new(Box::new(sink.clone()))),
        )
        .unwrap();
        bus.write(PORT_DEBUGCON, b"h");
        bus.write(PORT_DEBUGCON, b"i");
        assert_eq!(&*sink.0.lock().unwrap(), b"hi");
    }

    #[test]
    fn ctrl_port_maps_commands_to_signals() {
        let mut bus = PioBus::new();
        bus.register(PORT_CTRL, 1, Box::new(CtrlPort)).unwrap();
        assert_eq!(bus.write(PORT_CTRL, &[1]), Some(VmSignal::SetTrace(true)));
        assert_eq!(bus.write(PORT_CTRL, &[2]), Some(VmSignal::SetTrace(false)));
        assert_eq!(bus.write(PORT_CTRL, &[3]), Some(VmSignal::DumpRegs));
        assert_eq!(bus.write(PORT_CTRL, &[4]), Some(VmSignal::Breakpoint));
        assert_eq!(bus.write(PORT_CTRL, &[99]), None);

        let mut magic = [0u8; 4];
        bus.read(PORT_CTRL, &mut magic);
        assert_eq!(&magic, b"LBUG");
    }

    #[test]
    fn mmio_backing_region_round_trips() {
        let mut bus = MmioBus::new();
        bus.add_region(
            0xfebf_0000,
            0x1000,
            "nic",
            MmioPolicy::Backing(vec![0; 0x1000]),
        );
        bus.dispatch(0xfebf_0010, 4, true, &[0xef, 0xbe, 0xad, 0xde], 0x1000);
        let out = bus.dispatch(0xfebf_0010, 4, false, &[], 0x1004);
        assert_eq!(&out[..4], &[0xef, 0xbe, 0xad, 0xde]);
        assert_eq!(bus.regions()[0].reads, 1);
        assert_eq!(bus.regions()[0].writes, 1);
    }

    #[test]
    fn mmio_fixed_and_zero_policies() {
        let mut bus = MmioBus::new();
        bus.add_region(0x1000, 0x10, "zero", MmioPolicy::Zero);
        bus.add_region(0x2000, 0x10, "fixed", MmioPolicy::Fixed(0x5555));
        assert_eq!(bus.dispatch(0x1000, 4, false, &[], 0), [0u8; 8]);
        let v = bus.dispatch(0x2000, 2, false, &[], 0);
        assert_eq!(u16::from_le_bytes([v[0], v[1]]), 0x5555);
    }

    #[test]
    fn unmapped_mmio_reads_as_zero_and_is_recorded() {
        let mut bus = MmioBus::new();
        bus.record = true;
        let out = bus.dispatch(0xfee0_0000, 4, false, &[], 0x400);
        assert_eq!(out, [0u8; 8]);
        assert_eq!(bus.log.len(), 1);
        assert_eq!(bus.log[0].addr, 0xfee0_0000);
        assert_eq!(bus.log[0].rip, 0x400);
        assert!(!bus.log[0].is_write);
    }

    #[test]
    fn mmio_log_is_bounded() {
        let mut bus = MmioBus::new();
        bus.record = true;
        bus.log_limit = 2;
        for i in 0..10 {
            bus.dispatch(0x1000 + i, 1, false, &[], 0);
        }
        assert_eq!(bus.log.len(), 2);
    }

    #[test]
    fn mmio_write_records_the_written_bytes() {
        let mut bus = MmioBus::new();
        bus.record = true;
        bus.dispatch(0x3000, 2, true, &[0x34, 0x12], 0x99);
        assert_eq!(&bus.log[0].data[..2], &[0x34, 0x12]);
        assert!(bus.log[0].is_write);
    }
}
