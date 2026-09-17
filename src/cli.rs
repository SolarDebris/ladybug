//! Command-line surface and the argument parsers behind it.

use clap::{Args, Parser, Subcommand};

use crate::arch::{CpuMode, HwBreakpoint, WatchKind};
use crate::devices::MmioPolicy;

#[derive(Parser, Debug)]
#[command(
    name = "ladybug",
    version,
    about = "A KVM hypervisor for reverse engineering and security research",
    long_about = "ladybug boots a blob of code under KVM and lets you watch what it does: \
                  trace every instruction, break on addresses, watch memory, log device \
                  access, and snapshot the whole machine."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
// `Run` carries far more options than the others. This enum is built once per
// process, so the size difference costs nothing worth boxing for.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Boot an image and run it.
    Run(RunArgs),
    /// Report what the host's KVM supports.
    Info,
    /// Disassemble a file without running it.
    Disas(DisasArgs),
    /// Describe a snapshot file.
    Snapshot(SnapshotArgs),
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Image to run: a flat binary, or an ELF32/ELF64 executable.
    pub image: std::path::PathBuf,

    /// Guest RAM, e.g. 64M, 1G.
    #[arg(short = 'm', long, default_value = "64M", value_parser = parse_size)]
    pub memory: usize,

    /// CPU mode to start in: real (16-bit), protected (32-bit) or long (64-bit).
    #[arg(long, default_value = "long")]
    pub mode: CpuMode,

    /// Where to load a flat image. Defaults to 0x7c00 in real mode, 1 MiB
    /// otherwise. Ignored for ELF, which carries its own addresses.
    #[arg(long, value_parser = parse_addr)]
    pub load: Option<u64>,

    /// Start execution here instead of at the image's entry point.
    #[arg(long, value_parser = parse_addr)]
    pub entry: Option<u64>,

    /// Initial stack pointer.
    #[arg(long, value_parser = parse_addr)]
    pub stack: Option<u64>,

    /// How much of the physical address space to identity map in long mode.
    /// Mapping past RAM is intentional: those pages become MMIO exits.
    #[arg(long, default_value = "4G", value_parser = parse_size)]
    pub identity_map: usize,

    /// Guest physical address for the page tables ladybug builds (long mode).
    #[arg(long, default_value = "0x9000", value_parser = parse_addr)]
    pub pt_base: u64,

    /// Guest physical address for the GDT ladybug builds.
    #[arg(long, default_value = "0x500", value_parser = parse_addr)]
    pub gdt_addr: u64,

    /// Print every instruction as it executes.
    #[arg(short = 't', long)]
    pub trace: bool,

    /// With --trace, also show which registers changed.
    #[arg(long)]
    pub trace_regs: bool,

    /// Stop after this many instructions.
    #[arg(long, default_value_t = 0)]
    pub max_steps: u64,

    /// Stop after this many VM exits.
    #[arg(long, default_value_t = 0)]
    pub max_exits: u64,

    /// Break at this address. May be repeated.
    #[arg(short = 'b', long = "break", value_parser = parse_addr)]
    pub breakpoints: Vec<u64>,

    /// Hardware watchpoint: ADDR[:x|w|rw[:LEN]], e.g. 0x2000:w:4. Up to four.
    #[arg(short = 'w', long = "watch", value_parser = parse_watchpoint)]
    pub watchpoints: Vec<HwBreakpoint>,

    /// Log every port I/O access.
    #[arg(long)]
    pub pio_trace: bool,

    /// Log every MMIO access.
    #[arg(long)]
    pub mmio_trace: bool,

    /// Declare an MMIO region: BASE:LEN[:zero|ram|fixed=VALUE[:NAME]].
    #[arg(long = "mmio", value_parser = parse_mmio_region)]
    pub mmio_regions: Vec<MmioRegionSpec>,

    /// Drop into the interactive debugger before the first instruction.
    #[arg(short = 'i', long)]
    pub interactive: bool,

    /// Do not attach a serial port at 0x3f8.
    #[arg(long)]
    pub no_serial: bool,

    /// Forward this process's stdin to the guest's serial port.
    #[arg(long)]
    pub stdin: bool,

    /// Write everything the guest prints on the serial console to this file.
    #[arg(long)]
    pub serial_capture: Option<std::path::PathBuf>,

    /// Create the in-kernel interrupt controller and timer. Off by default so
    /// that `hlt` stops the machine instead of blocking the vCPU.
    #[arg(long)]
    pub irqchip: bool,

    /// Restore this snapshot instead of starting from the loaded image.
    #[arg(long)]
    pub restore: Option<std::path::PathBuf>,

    /// Write a snapshot when the guest stops.
    #[arg(long)]
    pub snapshot: Option<std::path::PathBuf>,

    /// Print registers when the guest stops.
    #[arg(long)]
    pub dump_regs: bool,

    /// Do not print the summary line when the guest stops.
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Args, Debug)]
pub struct DisasArgs {
    /// File to disassemble: a flat binary or an ELF image.
    pub file: std::path::PathBuf,

    /// Operand width.
    #[arg(long, default_value_t = 64, value_parser = parse_bits)]
    pub bits: u32,

    /// Address the first byte corresponds to.
    #[arg(long, default_value = "0", value_parser = parse_addr)]
    pub base: u64,

    /// Skip this many bytes of the file first.
    #[arg(long, default_value = "0", value_parser = parse_addr)]
    pub skip: u64,

    /// Stop after this many instructions.
    #[arg(short = 'n', long, default_value_t = 64)]
    pub count: usize,
}

#[derive(Args, Debug)]
pub struct SnapshotArgs {
    /// Snapshot file to describe.
    pub file: std::path::PathBuf,
}

/// An MMIO region as given on the command line.
#[derive(Debug, Clone)]
pub struct MmioRegionSpec {
    pub base: u64,
    pub len: u64,
    pub name: String,
    pub policy: MmioPolicy,
}

/// Parse an operand width: 16, 32 or 64.
pub fn parse_bits(s: &str) -> Result<u32, String> {
    match s.trim() {
        "16" => Ok(16),
        "32" => Ok(32),
        "64" => Ok(64),
        other => Err(format!("operand width {other:?} is not 16, 32 or 64")),
    }
}

/// Parse `1024`, `0x1000`, `64K`, `128M`, `2G`.
pub fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (body, mult) = match s.chars().last() {
        Some(c @ ('k' | 'K')) => (&s[..s.len() - c.len_utf8()], 1usize << 10),
        Some(c @ ('m' | 'M')) => (&s[..s.len() - c.len_utf8()], 1usize << 20),
        Some(c @ ('g' | 'G')) => (&s[..s.len() - c.len_utf8()], 1usize << 30),
        _ => (s, 1),
    };
    let n = parse_addr(body)? as usize;
    n.checked_mul(mult)
        .ok_or_else(|| format!("{s:?} is too large"))
}

/// Parse an address in hex (`0x...`) or decimal, allowing `_` separators.
pub fn parse_addr(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("expected a number".to_string());
    }
    let (body, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(rest) => (rest, 16),
        None => (s, 10),
    };
    let body: String = body.chars().filter(|c| *c != '_').collect();
    u64::from_str_radix(&body, radix).map_err(|_| format!("{s:?} is not a number"))
}

/// Parse `ADDR[:x|w|rw[:LEN]]`.
pub fn parse_watchpoint(s: &str) -> Result<HwBreakpoint, String> {
    let mut parts = s.split(':');
    let addr = parse_addr(parts.next().unwrap_or_default())?;
    let kind = match parts.next() {
        None | Some("") | Some("w") | Some("write") => WatchKind::Write,
        Some("x") | Some("exec") => WatchKind::Execute,
        Some("rw") | Some("read") => WatchKind::ReadWrite,
        Some(other) => return Err(format!("unknown watch kind {other:?} (x, w, rw)")),
    };
    let len = match parts.next() {
        None | Some("") => {
            if kind == WatchKind::Execute {
                1
            } else {
                4
            }
        }
        Some(l) => parse_addr(l)? as u8,
    };
    Ok(HwBreakpoint { addr, kind, len })
}

/// Parse `BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]`.
pub fn parse_mmio_region(s: &str) -> Result<MmioRegionSpec, String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return Err("expected BASE:LEN[:POLICY[:NAME]]".to_string());
    }
    let base = parse_addr(parts[0])?;
    let len = parse_size(parts[1])? as u64;
    if len == 0 {
        return Err("an MMIO region cannot be zero bytes".to_string());
    }
    let policy = match parts.get(2).copied() {
        None | Some("") | Some("zero") => MmioPolicy::Zero,
        Some("ram") => {
            const MAX: u64 = 64 << 20;
            if len > MAX {
                return Err(format!(
                    "a `ram` MMIO region is backed by host memory; {len:#x} bytes is over the \
                     {MAX:#x} limit"
                ));
            }
            MmioPolicy::Backing(vec![0u8; len as usize])
        }
        Some(p) if p.starts_with("fixed=") => MmioPolicy::Fixed(parse_addr(&p[6..])?),
        Some(other) => {
            return Err(format!(
                "unknown MMIO policy {other:?} (zero, ram, fixed=VALUE)"
            ))
        }
    };
    let name = parts.get(3).copied().unwrap_or("mmio").to_string();
    Ok(MmioRegionSpec {
        base,
        len,
        name,
        policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_take_suffixes() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("64K").unwrap(), 64 * 1024);
        assert_eq!(parse_size("128M").unwrap(), 128 << 20);
        assert_eq!(parse_size("2G").unwrap(), 2 << 30);
        assert_eq!(parse_size("2g").unwrap(), 2 << 30);
        assert_eq!(parse_size("0x1000").unwrap(), 0x1000);
    }

    #[test]
    fn absurd_sizes_are_rejected_not_wrapped() {
        assert!(parse_size("0xffffffffffffffffG").is_err());
        assert!(parse_size("banana").is_err());
        assert!(parse_size("").is_err());
    }

    #[test]
    fn addresses_take_hex_or_decimal() {
        assert_eq!(parse_addr("0x7c00").unwrap(), 0x7c00);
        assert_eq!(parse_addr("31744").unwrap(), 31744);
        assert_eq!(parse_addr("0xdead_beef").unwrap(), 0xdeadbeef);
        assert!(parse_addr("0xzz").is_err());
    }

    #[test]
    fn watchpoints_default_to_four_byte_writes() {
        let w = parse_watchpoint("0x2000").unwrap();
        assert_eq!(w.addr, 0x2000);
        assert_eq!(w.kind, WatchKind::Write);
        assert_eq!(w.len, 4);
    }

    #[test]
    fn watchpoint_kinds_and_lengths() {
        let w = parse_watchpoint("0x1000:x").unwrap();
        assert_eq!(w.kind, WatchKind::Execute);
        assert_eq!(w.len, 1, "execute breakpoints are always one byte");

        let w = parse_watchpoint("0x3000:rw:8").unwrap();
        assert_eq!(w.kind, WatchKind::ReadWrite);
        assert_eq!(w.len, 8);

        assert!(parse_watchpoint("0x1000:sideways").is_err());
    }

    #[test]
    fn mmio_regions_default_to_reading_zero() {
        let r = parse_mmio_region("0xfee00000:4K").unwrap();
        assert_eq!(r.base, 0xfee0_0000);
        assert_eq!(r.len, 4096);
        assert_eq!(r.name, "mmio");
        assert!(matches!(r.policy, MmioPolicy::Zero));
    }

    #[test]
    fn mmio_policies_parse() {
        let r = parse_mmio_region("0x1000:0x100:ram:nic").unwrap();
        assert_eq!(r.name, "nic");
        match r.policy {
            MmioPolicy::Backing(b) => assert_eq!(b.len(), 0x100),
            other => panic!("expected backing memory, got {other:?}"),
        }

        let r = parse_mmio_region("0x1000:8:fixed=0xff").unwrap();
        assert!(matches!(r.policy, MmioPolicy::Fixed(0xff)));
    }

    #[test]
    fn bad_mmio_specs_are_rejected() {
        assert!(parse_mmio_region("0x1000").is_err(), "no length");
        assert!(parse_mmio_region("0x1000:0").is_err(), "zero length");
        assert!(
            parse_mmio_region("0x1000:8:teleport").is_err(),
            "unknown policy"
        );
        // A `ram` region is really allocated, so it must stay sane.
        assert!(parse_mmio_region("0x1000:4G:ram").is_err());
    }

    #[test]
    fn cli_parses_a_typical_run() {
        let cli = Cli::try_parse_from([
            "ladybug",
            "run",
            "-m",
            "128M",
            "--mode",
            "real",
            "--trace",
            "-b",
            "0x7c00",
            "-b",
            "0x7c1f",
            "-w",
            "0x500:w:2",
            "boot.bin",
        ])
        .unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected a run")
        };
        assert_eq!(args.memory, 128 << 20);
        assert_eq!(args.mode, CpuMode::Real);
        assert!(args.trace);
        assert_eq!(args.breakpoints, vec![0x7c00, 0x7c1f]);
        assert_eq!(args.watchpoints.len(), 1);
        assert_eq!(args.watchpoints[0].len, 2);
        assert_eq!(args.image.to_str().unwrap(), "boot.bin");
    }

    #[test]
    fn run_defaults_are_sensible() {
        let cli = Cli::try_parse_from(["ladybug", "run", "kernel.elf"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected a run")
        };
        assert_eq!(args.memory, 64 << 20);
        assert_eq!(args.mode, CpuMode::Long);
        assert!(!args.trace);
        assert!(!args.irqchip, "the irqchip stays off unless asked for");
        assert_eq!(args.max_steps, 0);
        assert_eq!(args.identity_map, 4 << 30);
        assert_eq!(args.pt_base, 0x9000);
        assert_eq!(args.gdt_addr, 0x500);
    }

    #[test]
    fn boot_structure_addresses_can_be_moved() {
        let cli = Cli::try_parse_from([
            "ladybug",
            "run",
            "--pt-base",
            "0x200000",
            "--gdt-addr",
            "0x800",
            "--identity-map",
            "1G",
            "k.bin",
        ])
        .unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected a run")
        };
        assert_eq!(args.pt_base, 0x200000);
        assert_eq!(args.gdt_addr, 0x800);
        assert_eq!(args.identity_map, 1 << 30);
    }

    #[test]
    fn disas_parses() {
        let cli = Cli::try_parse_from([
            "ladybug", "disas", "--bits", "16", "--base", "0x7c00", "-n", "10", "mbr.bin",
        ])
        .unwrap();
        let Command::Disas(args) = cli.command else {
            panic!("expected disas")
        };
        assert_eq!(args.bits, 16);
        assert_eq!(args.base, 0x7c00);
        assert_eq!(args.count, 10);
    }

    #[test]
    fn an_unknown_cpu_mode_is_rejected() {
        assert!(Cli::try_parse_from(["ladybug", "run", "--mode", "sideways", "x"]).is_err());
        assert!(Cli::try_parse_from(["ladybug", "disas", "--bits", "8", "x"]).is_err());
    }
}
