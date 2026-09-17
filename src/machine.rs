//! The machine itself: memory, vCPU, devices, and the exit loop that ties them
//! together.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::arch::{self, BootLayout, CpuMode, HwBreakpoint};
use crate::devices::serial::{self, SharedInput, SharedLog};
use crate::devices::{
    CtrlPort, DebugCon, DebugExit, MmioBus, MmioPolicy, PioBus, Serial, VmSignal, PORT_CTRL,
    PORT_DEBUGCON, PORT_DEBUG_EXIT,
};
use crate::disas::{hexdump, Disassembler, Insn};
use crate::kvm::bindings::*;
use crate::kvm::{Kvm, VCpu, Vm};
use crate::loader::Image;
use crate::mem::GuestMemory;
use crate::snapshot::Snapshot;

/// Set by the SIGINT handler so a runaway guest can be stopped with Ctrl-C.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_sig: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Make Ctrl-C stop the guest instead of killing ladybug.
pub fn install_interrupt_handler() {
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t);
    }
}

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

pub fn clear_interrupt() {
    INTERRUPTED.store(false, Ordering::SeqCst);
}

/// Where the kernel puts the structures it needs on Intel hosts without
/// unrestricted guest mode. Kept above any plausible small-VM RAM size.
const KERNEL_TSS_ADDR: u64 = 0xfffb_d000;
const KERNEL_IDENTITY_MAP_ADDR: u64 = 0xfffb_c000;

/// How the machine should be built.
#[derive(Debug, Clone)]
pub struct Config {
    pub mem_size: usize,
    pub mode: CpuMode,
    /// Where a flat image goes. `None` means the mode's default.
    pub load_addr: Option<u64>,
    /// Where execution starts. `None` means the image's entry point.
    pub entry: Option<u64>,
    pub stack: Option<u64>,
    pub layout: BootLayout,
    pub serial: bool,
    pub serial_capture: bool,
    pub debugcon: bool,
    pub ctrl_port: bool,
    /// Create the in-kernel PIC/IOAPIC and PIT. Off by default, so that `hlt`
    /// comes back to us as an exit instead of blocking the vCPU forever.
    pub irqchip: bool,
    /// Print every instruction as it executes.
    pub trace: bool,
    /// Also print registers that changed between instructions.
    pub trace_regs: bool,
    /// Stop after this many instructions. 0 means no limit.
    pub max_steps: u64,
    /// Stop after this many VM exits. 0 means no limit.
    pub max_exits: u64,
    pub pio_trace: bool,
    pub mmio_trace: bool,
    pub mmio_record: bool,
    pub breakpoints: Vec<u64>,
    pub watchpoints: Vec<HwBreakpoint>,
    /// Regions to answer MMIO from, as `(base, len, name, policy)`.
    pub mmio_regions: Vec<(u64, u64, String, MmioPolicy)>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mem_size: 64 << 20,
            mode: CpuMode::Long,
            load_addr: None,
            entry: None,
            stack: None,
            layout: BootLayout::default(),
            serial: true,
            serial_capture: false,
            debugcon: true,
            ctrl_port: true,
            irqchip: false,
            trace: false,
            trace_regs: false,
            max_steps: 0,
            max_exits: 0,
            pio_trace: false,
            mmio_trace: false,
            mmio_record: false,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            mmio_regions: Vec::new(),
        }
    }
}

/// Why the guest stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// The guest executed `hlt`.
    Halted,
    /// The guest wrote to the debug-exit port.
    Shutdown { status: u32 },
    /// A triple fault, or anything else that resets the processor. Usually
    /// means an unhandled exception with no IDT in place.
    TripleFault,
    /// Execution reached a software breakpoint.
    Breakpoint { addr: u64 },
    /// A hardware watchpoint fired.
    Watchpoint { addr: u64, slot: usize },
    /// A single-step completed and the caller asked to stop there.
    Step,
    /// The guest asked to break in via the control port.
    GuestBreak,
    /// `max_steps` or `max_exits` was reached.
    LimitReached,
    /// Ctrl-C.
    Interrupted,
    /// KVM could not enter the guest, or the guest state is unusable.
    EntryFailure(String),
}

impl std::fmt::Display for StopReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopReason::Halted => write!(f, "guest halted"),
            StopReason::Shutdown { status } => write!(f, "guest exited with status {status}"),
            StopReason::TripleFault => write!(f, "triple fault (unhandled exception, no IDT)"),
            StopReason::Breakpoint { addr } => write!(f, "breakpoint at {addr:#x}"),
            StopReason::Watchpoint { addr, slot } => {
                write!(f, "watchpoint {slot} at {addr:#x}")
            }
            StopReason::Step => write!(f, "single step"),
            StopReason::GuestBreak => write!(f, "guest requested a break"),
            StopReason::LimitReached => write!(f, "execution limit reached"),
            StopReason::Interrupted => write!(f, "interrupted"),
            StopReason::EntryFailure(m) => write!(f, "{m}"),
        }
    }
}

impl StopReason {
    /// Is this a stop the user can resume from?
    pub fn is_resumable(&self) -> bool {
        matches!(
            self,
            StopReason::Breakpoint { .. }
                | StopReason::Watchpoint { .. }
                | StopReason::Step
                | StopReason::GuestBreak
                | StopReason::LimitReached
                | StopReason::Interrupted
        )
    }

    /// Process exit status to report for this stop.
    pub fn exit_code(&self) -> i32 {
        match self {
            StopReason::Halted | StopReason::Shutdown { status: 0 } => 0,
            StopReason::Shutdown { status } => *status as i32,
            StopReason::TripleFault | StopReason::EntryFailure(_) => 1,
            _ => 0,
        }
    }
}

/// A software breakpoint: an `int3` written over the guest's own byte.
#[derive(Debug, Clone, Copy)]
struct SwBreakpoint {
    original: u8,
    inserted: bool,
}

/// Counters worth reporting after a run.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub exits: u64,
    pub steps: u64,
    pub pio_exits: u64,
    pub mmio_exits: u64,
}

pub struct Machine {
    #[allow(dead_code)]
    kvm: Kvm,
    vm: Vm,
    vcpu: VCpu,
    mem: GuestMemory,
    pio: PioBus,
    mmio: MmioBus,
    cfg: Config,
    /// One disassembler per operand width, so a guest that switches modes is
    /// still traced correctly.
    disas16: Disassembler,
    disas32: Disassembler,
    disas64: Disassembler,
    breakpoints: BTreeMap<u64, SwBreakpoint>,
    /// Address whose `int3` is lifted while we step off a breakpoint.
    stepping_off: Option<u64>,
    /// Single-step even when not tracing (used by the debugger's `step`).
    step_mode: bool,
    trace: bool,
    stats: Stats,
    prev_regs: Option<kvm_regs>,
    serial_input: SharedInput,
    /// Mirror of the guest's console output, when `--serial-capture` is on.
    serial_log: Option<SharedLog>,
}

impl Machine {
    /// Build a VM: memory, one vCPU, the configured devices.
    pub fn new(cfg: Config) -> io::Result<Self> {
        let kvm = Kvm::new()?;
        if kvm.check_extension(KVM_CAP_USER_MEMORY) == 0 {
            return Err(io::Error::other("KVM lacks KVM_CAP_USER_MEMORY"));
        }
        let vm = kvm.create_vm()?;

        // Both of these have to be set before the first vCPU exists, and both
        // must live outside guest RAM.
        let _ = vm.set_identity_map_addr(KERNEL_IDENTITY_MAP_ADDR);
        let _ = vm.set_tss_addr(KERNEL_TSS_ADDR);

        if cfg.irqchip {
            vm.create_irqchip()?;
            vm.create_pit2()?;
        }

        let mem = GuestMemory::new(cfg.mem_size)?;
        for region in mem.regions() {
            // SAFETY: the mapping is owned by `mem`, which outlives the VM, and
            // nothing else writes to it behind KVM's back.
            unsafe {
                vm.set_user_memory_region(
                    region.slot,
                    region.guest_phys_addr,
                    region.size as u64,
                    region.host_addr(),
                    0,
                )?;
            }
        }

        let vcpu = vm.create_vcpu(0)?;

        // Let the guest see the host's CPUID, filtered by what KVM allows.
        // Without this the guest sees nothing and any feature probe fails.
        if kvm.check_extension(KVM_CAP_EXT_CPUID) != 0 {
            match kvm.supported_cpuid(128) {
                Ok(entries) => vcpu.set_cpuid2(&entries)?,
                Err(e) => eprintln!("ladybug: could not query host CPUID: {e}"),
            }
        }

        let serial_input: SharedInput = Arc::new(Mutex::new(VecDeque::new()));
        let serial_log: Option<SharedLog> =
            cfg.serial_capture.then(|| Arc::new(Mutex::new(Vec::new())));
        let mut pio = PioBus::new();
        pio.trace = cfg.pio_trace;

        if cfg.serial {
            let mut uart = Serial::new(serial::COM1_BASE, Box::new(io::stdout()));
            uart.attach_input(serial_input.clone());
            if let Some(log) = &serial_log {
                uart.attach_capture(log.clone());
            }
            pio.register(serial::COM1_BASE, serial::UART_REGS, Box::new(uart))
                .map_err(io::Error::other)?;
        }
        if cfg.debugcon {
            pio.register(
                PORT_DEBUGCON,
                1,
                Box::new(DebugCon::new(Box::new(io::stdout()))),
            )
            .map_err(io::Error::other)?;
        }
        pio.register(PORT_DEBUG_EXIT, 1, Box::new(DebugExit))
            .map_err(io::Error::other)?;
        if cfg.ctrl_port {
            pio.register(PORT_CTRL, 1, Box::new(CtrlPort))
                .map_err(io::Error::other)?;
        }

        let mut mmio = MmioBus::new();
        mmio.trace = cfg.mmio_trace;
        mmio.record = cfg.mmio_record;
        for (base, len, name, policy) in &cfg.mmio_regions {
            mmio.add_region(*base, *len, name, policy.clone());
        }

        let mut machine = Machine {
            kvm,
            vm,
            vcpu,
            mem,
            pio,
            mmio,
            disas16: Disassembler::new(16)?,
            disas32: Disassembler::new(32)?,
            disas64: Disassembler::new(64)?,
            breakpoints: BTreeMap::new(),
            stepping_off: None,
            step_mode: false,
            trace: cfg.trace,
            stats: Stats::default(),
            prev_regs: None,
            serial_input,
            serial_log,
            cfg,
        };
        machine.reset_cpu()?;
        Ok(machine)
    }

    /// Put the vCPU into the configured mode with a clean register file.
    pub fn reset_cpu(&mut self) -> io::Result<()> {
        let mut sregs = self.vcpu.get_sregs()?;
        let mut regs = kvm_regs {
            rflags: arch::RFLAGS_RESERVED1,
            ..Default::default()
        };

        match self.cfg.mode {
            CpuMode::Real => {
                let (_, offset) = arch::setup_real_mode(&mut sregs, 0);
                regs.rip = offset as u64;
            }
            CpuMode::Protected => {
                arch::setup_protected_mode(&self.mem, &mut sregs, &self.cfg.layout)?
            }
            CpuMode::Long => {
                // The identity map deliberately covers more than RAM: a mapped
                // page over a hole produces an MMIO exit we can answer, while
                // an unmapped one only produces a page fault the guest cannot
                // survive without an IDT.
                arch::setup_long_mode(&self.mem, &mut sregs, &self.cfg.layout)?;
            }
        }
        regs.rsp = self.cfg.stack.unwrap_or(self.cfg.layout.stack_addr);
        self.vcpu.set_sregs(&sregs)?;
        self.vcpu.set_regs(&regs)?;

        // Fast strings, and a sane SYSENTER CS. Harmless if the kernel refuses.
        let _ = self.vcpu.set_msrs(&[kvm_msr_entry {
            index: arch::MSR_IA32_MISC_ENABLE,
            reserved: 0,
            data: arch::MSR_IA32_MISC_ENABLE_FAST_STRING,
        }]);
        Ok(())
    }

    /// Write an image into guest RAM and point the vCPU at it.
    pub fn load(&mut self, image: &Image) -> io::Result<()> {
        for seg in &image.segments {
            if !self
                .mem
                .is_backed(seg.addr, seg.data.len() + seg.zero_len as usize)
            {
                return Err(io::Error::other(format!(
                    "segment at {:#x} (+{:#x}) does not fit in {} MiB of guest RAM",
                    seg.addr,
                    seg.data.len() as u64 + seg.zero_len,
                    self.mem.size() >> 20
                )));
            }
            if self.overlaps_reserved(seg.addr, seg.data.len() as u64 + seg.zero_len) {
                eprintln!(
                    "ladybug: warning: segment at {:#x} overlaps the boot structures ladybug \
                     placed at {:#x}..{:#x}; use --gdt-addr/--pt-base to move them",
                    seg.addr,
                    self.cfg.layout.gdt_addr,
                    self.cfg.layout.page_table_base + self.cfg.layout.page_table_bytes()
                );
            }
        }
        image.load_into(&self.mem)?;
        let entry = self.cfg.entry.unwrap_or(image.entry);
        self.set_entry(entry)?;
        Ok(())
    }

    fn overlaps_reserved(&self, addr: u64, len: u64) -> bool {
        let l = &self.cfg.layout;
        let ranges: &[(u64, u64)] = match self.cfg.mode {
            CpuMode::Real => &[],
            CpuMode::Protected => &[(l.gdt_addr, 32)],
            CpuMode::Long => &[(l.gdt_addr, 32), (l.page_table_base, l.page_table_bytes())],
        };
        ranges
            .iter()
            .any(|(base, size)| addr < base + size && *base < addr + len)
    }

    /// Set the instruction pointer, rebuilding the real-mode segment if needed.
    pub fn set_entry(&mut self, entry: u64) -> io::Result<()> {
        let mut regs = self.vcpu.get_regs()?;
        if self.cfg.mode == CpuMode::Real {
            let mut sregs = self.vcpu.get_sregs()?;
            let (_, offset) = arch::setup_real_mode(&mut sregs, entry);
            self.vcpu.set_sregs(&sregs)?;
            regs.rip = offset as u64;
        } else {
            regs.rip = entry;
        }
        self.vcpu.set_regs(&regs)?;
        self.prev_regs = None;
        Ok(())
    }

    pub fn memory(&self) -> &GuestMemory {
        &self.mem
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn mmio_bus(&self) -> &MmioBus {
        &self.mmio
    }

    pub fn pio_bus(&self) -> &PioBus {
        &self.pio
    }

    pub fn vm(&self) -> &Vm {
        &self.vm
    }

    pub fn regs(&self) -> io::Result<kvm_regs> {
        self.vcpu.get_regs()
    }

    pub fn set_regs(&self, regs: &kvm_regs) -> io::Result<()> {
        self.vcpu.set_regs(regs)
    }

    pub fn sregs(&self) -> io::Result<kvm_sregs> {
        self.vcpu.get_sregs()
    }

    pub fn set_tracing(&mut self, on: bool) {
        self.trace = on;
    }

    pub fn tracing(&self) -> bool {
        self.trace
    }

    /// Queue bytes for the guest's serial receive register.
    pub fn serial_input(&self) -> SharedInput {
        self.serial_input.clone()
    }

    /// Everything the guest has printed on the serial console, when capture is
    /// on.
    pub fn captured_serial(&self) -> Option<Vec<u8>> {
        let log = self.serial_log.as_ref()?;
        Some(log.lock().map(|l| l.clone()).unwrap_or_default())
    }

    // -- code inspection ----------------------------------------------------

    /// Operand width the vCPU is currently running at, from CR0/EFER/CS.
    pub fn current_bits(&self) -> io::Result<u32> {
        let s = self.vcpu.get_sregs()?;
        Ok(if s.efer & arch::EFER_LMA != 0 && s.cs.l == 1 {
            64
        } else if s.cr0 & arch::CR0_PE != 0 {
            if s.cs.db == 1 {
                32
            } else {
                16
            }
        } else {
            16
        })
    }

    fn disassembler(&self, bits: u32) -> &Disassembler {
        match bits {
            64 => &self.disas64,
            32 => &self.disas32,
            _ => &self.disas16,
        }
    }

    /// Linear address of the current instruction (`cs.base + rip`).
    pub fn linear_rip(&self, regs: &kvm_regs) -> io::Result<u64> {
        Ok(self.vcpu.get_sregs()?.cs.base.wrapping_add(regs.rip))
    }

    /// Translate a linear address to a physical one using the guest's own
    /// paging, falling back to identity when paging is off or KVM declines.
    pub fn to_physical(&self, linear: u64) -> u64 {
        match self.vcpu.translate(linear) {
            Ok(t) if t.valid != 0 => t.physical_address,
            _ => linear,
        }
    }

    /// Read guest memory through a linear address.
    pub fn read_linear(&self, linear: u64, len: usize) -> io::Result<Vec<u8>> {
        self.mem.read_clamped(self.to_physical(linear), len)
    }

    /// Write guest memory through a linear address.
    pub fn write_linear(&self, linear: u64, data: &[u8]) -> io::Result<()> {
        self.mem.write(self.to_physical(linear), data)
    }

    /// Disassemble `count` instructions at a linear address.
    pub fn disasm_at(&self, linear: u64, count: usize) -> io::Result<Vec<Insn>> {
        let bits = self.current_bits()?;
        // 15 is the longest an x86 instruction can be.
        let bytes = self.read_linear(linear, count * 15 + 15)?;
        self.disassembler(bits).disasm(&bytes, linear, count)
    }

    /// Hexdump guest memory at a linear address.
    pub fn dump_memory(&self, linear: u64, len: usize) -> io::Result<String> {
        Ok(hexdump(linear, &self.read_linear(linear, len)?))
    }

    // -- breakpoints --------------------------------------------------------

    /// Plant a software breakpoint (`int3`) at a linear address.
    pub fn add_breakpoint(&mut self, addr: u64) -> io::Result<()> {
        if self.breakpoints.contains_key(&addr) {
            return Ok(());
        }
        let phys = self.to_physical(addr);
        let original = self.mem.read_u8(phys)?;
        self.breakpoints.insert(
            addr,
            SwBreakpoint {
                original,
                inserted: false,
            },
        );
        self.insert_breakpoint(addr)?;
        Ok(())
    }

    /// Remove a breakpoint and put the guest's byte back.
    pub fn remove_breakpoint(&mut self, addr: u64) -> io::Result<bool> {
        match self.breakpoints.remove(&addr) {
            Some(bp) => {
                if bp.inserted {
                    self.mem.write_u8(self.to_physical(addr), bp.original)?;
                }
                if self.stepping_off == Some(addr) {
                    self.stepping_off = None;
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn breakpoints(&self) -> Vec<u64> {
        self.breakpoints.keys().copied().collect()
    }

    fn insert_breakpoint(&mut self, addr: u64) -> io::Result<()> {
        let phys = self.to_physical(addr);
        if let Some(bp) = self.breakpoints.get_mut(&addr) {
            if !bp.inserted {
                bp.original = self.mem.read_u8(phys)?;
                self.mem.write_u8(phys, 0xcc)?;
                bp.inserted = true;
            }
        }
        Ok(())
    }

    fn lift_breakpoint(&mut self, addr: u64) -> io::Result<()> {
        let phys = self.to_physical(addr);
        if let Some(bp) = self.breakpoints.get_mut(&addr) {
            if bp.inserted {
                self.mem.write_u8(phys, bp.original)?;
                bp.inserted = false;
            }
        }
        Ok(())
    }

    /// Push the current debug configuration down to KVM.
    fn apply_guest_debug(&mut self) -> io::Result<()> {
        let mut control = KVM_GUESTDBG_ENABLE;
        if !self.breakpoints.is_empty() {
            control |= KVM_GUESTDBG_USE_SW_BP;
        }
        if self.trace || self.step_mode || self.stepping_off.is_some() {
            control |= KVM_GUESTDBG_SINGLESTEP;
        }
        let debugregs = if self.cfg.watchpoints.is_empty() {
            [0u64; 8]
        } else {
            control |= KVM_GUESTDBG_USE_HW_BP;
            arch::encode_debugregs(&self.cfg.watchpoints)?
        };
        self.vcpu.set_guest_debug(control, debugregs)
    }

    // -- running ------------------------------------------------------------

    /// Plant the breakpoints the configuration asked for. Called by
    /// [`Self::run`]; call it directly when starting under the debugger, so
    /// they are in place before the first instruction.
    pub fn arm(&mut self) -> io::Result<()> {
        for addr in self.cfg.breakpoints.clone() {
            self.add_breakpoint(addr)?;
        }
        Ok(())
    }

    /// Run until something stops the guest.
    pub fn run(&mut self) -> io::Result<StopReason> {
        self.arm()?;
        self.resume()
    }

    /// Continue a stopped guest.
    pub fn resume(&mut self) -> io::Result<StopReason> {
        clear_interrupt();
        self.step_mode = false;
        loop {
            if let Some(stop) = self.run_once()? {
                return Ok(stop);
            }
        }
    }

    /// Execute a single instruction.
    pub fn step(&mut self) -> io::Result<StopReason> {
        clear_interrupt();
        self.step_mode = true;
        let result = loop {
            match self.run_once()? {
                Some(stop) => break stop,
                // A PIO or MMIO exit is not a retired instruction; keep going
                // until the step actually completes.
                None => continue,
            }
        };
        self.step_mode = false;
        Ok(result)
    }

    /// One trip through the guest. `Ok(None)` means "keep going".
    fn run_once(&mut self) -> io::Result<Option<StopReason>> {
        if interrupted() {
            return Ok(Some(StopReason::Interrupted));
        }
        if self.cfg.max_exits != 0 && self.stats.exits >= self.cfg.max_exits {
            return Ok(Some(StopReason::LimitReached));
        }
        if self.cfg.max_steps != 0 && self.stats.steps >= self.cfg.max_steps {
            return Ok(Some(StopReason::LimitReached));
        }

        if self.trace {
            self.print_trace_line()?;
        }
        self.apply_guest_debug()?;

        self.vcpu.run()?;
        self.stats.exits += 1;

        let reason = self.vcpu.exit_reason();
        match reason {
            KVM_EXIT_IO => {
                self.stats.pio_exits += 1;
                self.handle_io()
            }
            KVM_EXIT_MMIO => {
                self.stats.mmio_exits += 1;
                self.handle_mmio()?;
                Ok(None)
            }
            KVM_EXIT_DEBUG => self.handle_debug(),
            KVM_EXIT_HLT => Ok(Some(StopReason::Halted)),
            KVM_EXIT_SHUTDOWN => Ok(Some(StopReason::TripleFault)),
            KVM_EXIT_INTR => Ok(Some(StopReason::Interrupted)),
            KVM_EXIT_SYSTEM_EVENT => {
                let ev = self.vcpu.system_event();
                Ok(Some(match ev.type_ {
                    KVM_SYSTEM_EVENT_SHUTDOWN => StopReason::Shutdown { status: 0 },
                    KVM_SYSTEM_EVENT_RESET => StopReason::TripleFault,
                    _ => StopReason::EntryFailure(format!("system event {}", ev.type_)),
                }))
            }
            KVM_EXIT_FAIL_ENTRY => {
                let f = self.vcpu.fail_entry();
                Ok(Some(StopReason::EntryFailure(format!(
                    "KVM could not enter the guest (hardware reason {:#x} on cpu {}). \
                     The guest state is usually inconsistent -- check the mode, CR0/CR4/EFER \
                     and the segment setup.",
                    f.hardware_entry_failure_reason, f.cpu
                ))))
            }
            KVM_EXIT_INTERNAL_ERROR => {
                let e = self.vcpu.internal_error();
                Ok(Some(StopReason::EntryFailure(format!(
                    "KVM internal error, suberror {} (often an instruction KVM cannot emulate)",
                    e.suberror
                ))))
            }
            other => Ok(Some(StopReason::EntryFailure(format!(
                "unhandled exit {} ({})",
                other,
                exit_reason_name(other)
            )))),
        }
    }

    fn handle_io(&mut self) -> io::Result<Option<StopReason>> {
        let io_exit = self.vcpu.io_exit();
        let size = io_exit.size as usize;
        let count = io_exit.count as usize;
        if size == 0 || count == 0 {
            return Ok(None);
        }

        if io_exit.direction == KVM_EXIT_IO_OUT {
            // Copy out first: the bus borrows `self` mutably.
            let data = self.vcpu.io_data(&io_exit)?.to_vec();
            let mut stop = None;
            for chunk in data.chunks(size) {
                if let Some(signal) = self.pio.write(io_exit.port, chunk) {
                    if let Some(s) = self.handle_signal(signal)? {
                        stop = Some(s);
                    }
                }
            }
            Ok(stop)
        } else {
            let mut buf = vec![0u8; size * count];
            for chunk in buf.chunks_mut(size) {
                self.pio.read(io_exit.port, chunk);
            }
            self.vcpu.io_data_mut(&io_exit)?.copy_from_slice(&buf);
            Ok(None)
        }
    }

    fn handle_signal(&mut self, signal: VmSignal) -> io::Result<Option<StopReason>> {
        match signal {
            VmSignal::Shutdown { status } => Ok(Some(StopReason::Shutdown { status })),
            VmSignal::SetTrace(on) => {
                self.trace = on;
                Ok(None)
            }
            VmSignal::DumpRegs => {
                eprint!("{}", self.format_regs()?);
                Ok(None)
            }
            VmSignal::Breakpoint => Ok(Some(StopReason::GuestBreak)),
        }
    }

    fn handle_mmio(&mut self) -> io::Result<()> {
        let m = self.vcpu.mmio_exit();
        let rip = self.vcpu.get_regs().map(|r| r.rip).unwrap_or(0);
        let out = self
            .mmio
            .dispatch(m.phys_addr, m.len, m.is_write != 0, &m.data, rip);
        if m.is_write == 0 {
            let n = (m.len as usize).min(8);
            self.vcpu.set_mmio_data(&out[..n]);
        }
        Ok(())
    }

    fn handle_debug(&mut self) -> io::Result<Option<StopReason>> {
        let dbg = self.vcpu.debug_exit();

        // #BP: we planted an int3 here.
        if dbg.exception == 3 {
            let addr = dbg.pc;
            if self.breakpoints.contains_key(&addr) {
                // Put the original byte back and leave RIP where it is, so the
                // guest resumes into its own instruction.
                self.lift_breakpoint(addr)?;
                self.stepping_off = Some(addr);
                let mut regs = self.vcpu.get_regs()?;
                let linear_base = self.vcpu.get_sregs()?.cs.base;
                regs.rip = addr.wrapping_sub(linear_base);
                self.vcpu.set_regs(&regs)?;
                return Ok(Some(StopReason::Breakpoint { addr }));
            }
            // An int3 the guest put there itself.
            return Ok(Some(StopReason::Breakpoint { addr }));
        }

        // #DB: a single step, or a hardware breakpoint.
        self.stats.steps += 1;

        // If we were stepping off a breakpoint, the instruction under it has
        // now run, so the int3 goes back. Do this before anything that can
        // return, or a watchpoint firing on the same instruction would leave
        // the breakpoint disarmed.
        let stepped_off = self.stepping_off.take();
        if let Some(addr) = stepped_off {
            self.insert_breakpoint(addr)?;
        }

        // DR6 bits 0-3 say which debug address register fired.
        let hit = (dbg.dr6 & 0xf) as u32;
        if hit != 0 {
            let slot = hit.trailing_zeros() as usize;
            let addr = self
                .cfg
                .watchpoints
                .get(slot)
                .map(|w| w.addr)
                .unwrap_or(dbg.pc);
            return Ok(Some(StopReason::Watchpoint { addr, slot }));
        }

        if self.step_mode {
            return Ok(Some(StopReason::Step));
        }
        // The step existed only to get past the breakpoint; keep going.
        Ok(None)
    }

    // -- reporting ----------------------------------------------------------

    fn print_trace_line(&mut self) -> io::Result<()> {
        let regs = self.vcpu.get_regs()?;
        let linear = self.linear_rip(&regs)?;
        let bits = self.current_bits()?;
        let bytes = self.read_linear(linear, 16).unwrap_or_default();
        let text = match self.disassembler(bits).one(&bytes, linear) {
            Some(i) => format!("{}  {}", i.byte_column(24), i.text()),
            None => format!("{:<24}  (undecodable)", ""),
        };
        eprintln!("{linear:#018x}  {text}");

        if self.cfg.trace_regs {
            if let Some(prev) = self.prev_regs {
                let diff = diff_regs(&prev, &regs);
                if !diff.is_empty() {
                    eprintln!("{:>18}  {diff}", "");
                }
            }
            self.prev_regs = Some(regs);
        }
        Ok(())
    }

    /// The register file, formatted the way a debugger prints it.
    pub fn format_regs(&self) -> io::Result<String> {
        let r = self.vcpu.get_regs()?;
        let s = self.vcpu.get_sregs()?;
        let mut out = String::new();
        out.push_str(&format!(
            "rax {:#018x}  rbx {:#018x}  rcx {:#018x}  rdx {:#018x}\n",
            r.rax, r.rbx, r.rcx, r.rdx
        ));
        out.push_str(&format!(
            "rsi {:#018x}  rdi {:#018x}  rsp {:#018x}  rbp {:#018x}\n",
            r.rsi, r.rdi, r.rsp, r.rbp
        ));
        out.push_str(&format!(
            "r8  {:#018x}  r9  {:#018x}  r10 {:#018x}  r11 {:#018x}\n",
            r.r8, r.r9, r.r10, r.r11
        ));
        out.push_str(&format!(
            "r12 {:#018x}  r13 {:#018x}  r14 {:#018x}  r15 {:#018x}\n",
            r.r12, r.r13, r.r14, r.r15
        ));
        out.push_str(&format!(
            "rip {:#018x}  rflags {:#010x} {}\n",
            r.rip,
            r.rflags,
            arch::format_rflags(r.rflags)
        ));
        out.push_str(&format!(
            "cs {:#06x} ds {:#06x} es {:#06x} fs {:#06x} gs {:#06x} ss {:#06x}  cs.base {:#x}\n",
            s.cs.selector,
            s.ds.selector,
            s.es.selector,
            s.fs.selector,
            s.gs.selector,
            s.ss.selector,
            s.cs.base
        ));
        out.push_str(&format!(
            "cr0 {:#x}  cr2 {:#x}  cr3 {:#x}  cr4 {:#x}  efer {:#x}  [{}-bit]\n",
            s.cr0,
            s.cr2,
            s.cr3,
            s.cr4,
            s.efer,
            self.current_bits()?
        ));
        Ok(out)
    }

    /// Print registers followed by the next few instructions.
    pub fn print_context(&self, insns: usize) -> io::Result<()> {
        let mut out = io::stderr();
        write!(out, "{}", self.format_regs()?)?;
        let regs = self.vcpu.get_regs()?;
        let linear = self.linear_rip(&regs)?;
        match self.disasm_at(linear, insns) {
            Ok(list) => {
                for (i, insn) in list.iter().enumerate() {
                    let marker = if i == 0 { "->" } else { "  " };
                    writeln!(out, "{marker} {insn}")?;
                }
            }
            Err(e) => writeln!(out, "   (cannot read code at {linear:#x}: {e})")?,
        }
        Ok(())
    }

    // -- snapshots ----------------------------------------------------------

    /// Capture registers and all of RAM.
    pub fn snapshot(&self) -> io::Result<Snapshot> {
        let regions = self
            .mem
            .regions()
            .iter()
            .map(|r| (r.guest_phys_addr, r.as_slice().to_vec()))
            .collect();
        Ok(Snapshot {
            cpu_bits: self.current_bits()?,
            regs: self.vcpu.get_regs()?,
            sregs: self.vcpu.get_sregs()?,
            regions,
        })
    }

    /// Put a captured state back. Breakpoints are re-planted afterwards, since
    /// the snapshot's memory does not contain them.
    pub fn restore(&mut self, snap: &Snapshot) -> io::Result<()> {
        snap.restore_memory(&self.mem)?;
        self.vcpu.set_sregs(&snap.sregs)?;
        self.vcpu.set_regs(&snap.regs)?;
        self.prev_regs = None;
        self.stepping_off = None;
        let addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in addrs {
            if let Some(bp) = self.breakpoints.get_mut(&addr) {
                bp.inserted = false;
            }
            self.insert_breakpoint(addr)?;
        }
        Ok(())
    }
}

/// Registers that changed between two snapshots, as `name=value` pairs.
pub fn diff_regs(a: &kvm_regs, b: &kvm_regs) -> String {
    let pairs: [(&str, u64, u64); 18] = [
        ("rax", a.rax, b.rax),
        ("rbx", a.rbx, b.rbx),
        ("rcx", a.rcx, b.rcx),
        ("rdx", a.rdx, b.rdx),
        ("rsi", a.rsi, b.rsi),
        ("rdi", a.rdi, b.rdi),
        ("rsp", a.rsp, b.rsp),
        ("rbp", a.rbp, b.rbp),
        ("r8", a.r8, b.r8),
        ("r9", a.r9, b.r9),
        ("r10", a.r10, b.r10),
        ("r11", a.r11, b.r11),
        ("r12", a.r12, b.r12),
        ("r13", a.r13, b.r13),
        ("r14", a.r14, b.r14),
        ("r15", a.r15, b.r15),
        ("rflags", a.rflags, b.rflags),
        // rip changes every instruction, so it is deliberately last and only
        // reported when something else did too.
        ("rip", a.rip, b.rip),
    ];
    let mut parts = Vec::new();
    for (name, old, new) in pairs.iter().take(17) {
        if old != new {
            parts.push(format!("{name}={new:#x}"));
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_reasons_map_to_exit_codes() {
        assert_eq!(StopReason::Halted.exit_code(), 0);
        assert_eq!(StopReason::Shutdown { status: 0 }.exit_code(), 0);
        assert_eq!(StopReason::Shutdown { status: 7 }.exit_code(), 7);
        assert_eq!(StopReason::TripleFault.exit_code(), 1);
        assert_eq!(StopReason::EntryFailure("x".into()).exit_code(), 1);
    }

    #[test]
    fn resumable_stops_are_the_debugger_ones() {
        assert!(StopReason::Breakpoint { addr: 0 }.is_resumable());
        assert!(StopReason::Step.is_resumable());
        assert!(StopReason::Interrupted.is_resumable());
        assert!(!StopReason::Halted.is_resumable());
        assert!(!StopReason::TripleFault.is_resumable());
    }

    #[test]
    fn stop_reasons_describe_themselves() {
        assert_eq!(
            StopReason::Breakpoint { addr: 0x1000 }.to_string(),
            "breakpoint at 0x1000"
        );
        assert!(StopReason::TripleFault.to_string().contains("triple fault"));
    }

    #[test]
    fn register_diff_lists_only_changes() {
        let a = kvm_regs {
            rax: 1,
            rip: 0x10,
            ..Default::default()
        };
        let b = kvm_regs {
            rax: 2,
            rbx: 9,
            rip: 0x17,
            ..Default::default()
        };
        let d = diff_regs(&a, &b);
        assert!(d.contains("rax=0x2"), "{d}");
        assert!(d.contains("rbx=0x9"), "{d}");
        assert!(
            !d.contains("rip"),
            "rip changes every step and would be noise: {d}"
        );
        assert_eq!(diff_regs(&a, &a), "");
    }

    #[test]
    fn default_config_keeps_hlt_visible() {
        let cfg = Config::default();
        assert!(!cfg.irqchip, "an in-kernel irqchip would swallow hlt exits");
        assert_eq!(cfg.mode, CpuMode::Long);
        assert_eq!(cfg.mem_size, 64 << 20);
    }
}
