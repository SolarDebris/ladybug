//! `ladybug` -- the command-line front end.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use clap::Parser;

use ladybug::cli::{Cli, Command, DisasArgs, RunArgs, SnapshotArgs};
use ladybug::debugger;
use ladybug::devices::serial::SharedInput;
use ladybug::disas::Disassembler;
use ladybug::kvm::bindings::*;
use ladybug::kvm::Kvm;
use ladybug::loader;
use ladybug::machine::{Config, Machine, StopReason};
use ladybug::snapshot::Snapshot;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("ladybug: {e}");
            ExitCode::from(1u8)
        }
    }
}

fn dispatch(cli: Cli) -> io::Result<u8> {
    match cli.command {
        Command::Run(args) => cmd_run(args),
        Command::Info => cmd_info(),
        Command::Disas(args) => cmd_disas(args),
        Command::Snapshot(args) => cmd_snapshot(args),
    }
}

fn cmd_run(args: RunArgs) -> io::Result<u8> {
    let load_addr = args.load.unwrap_or_else(|| args.mode.default_load_addr());
    let image = loader::load_file(&args.image, load_addr)?;

    // A breakpoint or watchpoint is only useful if something stops for it.
    let interactive =
        args.interactive || !args.breakpoints.is_empty() || !args.watchpoints.is_empty();
    if interactive && args.stdin {
        eprintln!(
            "ladybug: --stdin and the interactive debugger both read the terminal; \
             serial input is disabled"
        );
    }

    let cfg = Config {
        mem_size: args.memory,
        layout: ladybug::arch::BootLayout {
            gdt_addr: args.gdt_addr,
            idt_addr: args.gdt_addr + 0x20,
            page_table_base: args.pt_base,
            identity_map_size: args.identity_map as u64,
            ..Default::default()
        },
        mode: args.mode,
        load_addr: args.load,
        entry: args.entry,
        stack: args.stack,
        serial: !args.no_serial,
        serial_capture: args.serial_capture.is_some(),
        trace: args.trace,
        trace_regs: args.trace_regs,
        max_steps: args.max_steps,
        max_exits: args.max_exits,
        pio_trace: args.pio_trace,
        mmio_trace: args.mmio_trace,
        mmio_record: args.mmio_trace,
        breakpoints: args.breakpoints.clone(),
        watchpoints: args.watchpoints.clone(),
        mmio_regions: args
            .mmio_regions
            .iter()
            .map(|r| (r.base, r.len, r.name.clone(), r.policy.clone()))
            .collect(),
        irqchip: args.irqchip,
        ..Default::default()
    };

    ladybug::machine::install_interrupt_handler();
    let mut machine = Machine::new(cfg)?;
    machine.load(&image)?;

    if let Some(path) = &args.restore {
        let snap = Snapshot::from_bytes(&std::fs::read(path)?)?;
        machine.restore(&snap)?;
        if !args.quiet {
            eprintln!(
                "ladybug: restored {} ({} MiB of RAM, rip {:#x})",
                path.display(),
                snap.memory_size() >> 20,
                snap.regs.rip
            );
        }
    }

    if !args.quiet {
        let regs = machine.regs()?;
        eprintln!(
            "ladybug: {} image, {}-bit, {} MiB RAM, entry {:#x}",
            image.format,
            args.mode.bits(),
            args.memory >> 20,
            machine.linear_rip(&regs)?
        );
    }

    if args.stdin && !interactive {
        spawn_stdin_reader(machine.serial_input());
    }

    machine.arm()?;
    let stop = if interactive {
        match debugger::repl(&mut machine, StopReason::Step)? {
            Some(s) => s,
            None => return Ok(0),
        }
    } else {
        machine.resume()?
    };

    finish(&machine, &args, &stop)?;
    Ok(stop.exit_code() as u8)
}

/// Report the stop, and write out whatever the user asked to keep.
fn finish(machine: &Machine, args: &RunArgs, stop: &StopReason) -> io::Result<()> {
    io::stdout().flush()?;

    if !args.quiet {
        let s = machine.stats();
        eprintln!(
            "\nladybug: {stop} after {} exits ({} instructions, {} pio, {} mmio)",
            s.exits, s.steps, s.pio_exits, s.mmio_exits
        );
    }

    if args.dump_regs || matches!(stop, StopReason::TripleFault | StopReason::EntryFailure(_)) {
        eprint!("{}", machine.format_regs()?);
    }

    if args.mmio_trace {
        let unhandled = &machine.pio_bus().unhandled;
        if !unhandled.is_empty() {
            eprintln!("ladybug: ports with no device:");
            for (port, count) in unhandled {
                eprintln!("  {port:#06x}  {count} access(es)");
            }
        }
        for r in machine.mmio_bus().regions() {
            eprintln!(
                "ladybug: mmio {} at {:#x}: {} reads, {} writes",
                r.name, r.base, r.reads, r.writes
            );
        }
    }

    if let Some(path) = &args.serial_capture {
        if let Some(bytes) = machine.captured_serial() {
            std::fs::write(path, &bytes)?;
            if !args.quiet {
                eprintln!(
                    "ladybug: wrote {} serial bytes to {}",
                    bytes.len(),
                    path.display()
                );
            }
        }
    }

    if let Some(path) = &args.snapshot {
        let snap = machine.snapshot()?;
        std::fs::write(path, snap.to_bytes())?;
        if !args.quiet {
            eprintln!("ladybug: wrote snapshot to {}", path.display());
        }
    }
    Ok(())
}

fn spawn_stdin_reader(queue: SharedInput) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        loop {
            match io::stdin().read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => match queue.lock() {
                    Ok(mut q) => q.extend(&buf[..n]),
                    Err(_) => break,
                },
            }
        }
    });
}

fn cmd_info() -> io::Result<u8> {
    let kvm = Kvm::new()?;
    println!("KVM API version:      {}", kvm.api_version()?);
    println!("vCPU mmap size:       {} bytes", kvm.vcpu_mmap_size());
    println!(
        "max vCPUs:            {}",
        kvm.check_extension(KVM_CAP_MAX_VCPUS)
    );
    println!(
        "max memory slots:     {}",
        kvm.check_extension(KVM_CAP_NR_MEMSLOTS)
    );

    let caps: [(&str, u64); 7] = [
        ("user memory", KVM_CAP_USER_MEMORY),
        ("set TSS address", KVM_CAP_SET_TSS_ADDR),
        ("extended CPUID", KVM_CAP_EXT_CPUID),
        ("guest debug", KVM_CAP_SET_GUEST_DEBUG),
        ("in-kernel irqchip", KVM_CAP_IRQCHIP),
        ("xsave", KVM_CAP_XSAVE),
        ("immediate exit", KVM_CAP_IMMEDIATE_EXIT),
    ];
    println!("\ncapabilities:");
    for (name, cap) in caps {
        let v = kvm.check_extension(cap);
        println!("  {name:<20} {}", if v != 0 { "yes" } else { "NO" });
    }

    match kvm.supported_cpuid(128) {
        Ok(entries) => {
            println!("\nCPUID leaves the guest may see: {}", entries.len());
            for e in entries.iter().filter(|e| e.function == 0x8000_0001) {
                let lm = e.edx & (1 << 29) != 0;
                println!("  long mode:           {}", if lm { "yes" } else { "NO" });
            }
        }
        Err(e) => println!("\ncould not query supported CPUID: {e}"),
    }
    Ok(0)
}

fn cmd_disas(args: DisasArgs) -> io::Result<u8> {
    let bytes = std::fs::read(&args.file)?;
    let image = loader::parse(&bytes, args.base)?;

    let d = Disassembler::new(args.bits)?;
    if image.format == loader::Format::Flat {
        let start = (args.skip as usize).min(bytes.len());
        for insn in d.disasm(&bytes[start..], args.base + args.skip, args.count)? {
            println!("{insn}");
        }
        return Ok(0);
    }

    println!("{} image, entry {:#x}", image.format, image.entry);
    for seg in &image.segments {
        println!(
            "\nsegment {:#x}..{:#x} {} ({} bytes in file)",
            seg.addr,
            seg.end(),
            seg.perms(),
            seg.data.len()
        );
        if !seg.executable {
            continue;
        }
        for insn in d.disasm(&seg.data, seg.addr, args.count)? {
            println!("{insn}");
        }
    }
    Ok(0)
}

fn cmd_snapshot(args: SnapshotArgs) -> io::Result<u8> {
    let snap = Snapshot::from_bytes(&std::fs::read(&args.file)?)?;
    println!("ladybug snapshot: {}-bit guest", snap.cpu_bits);
    println!("rip    {:#018x}", snap.regs.rip);
    println!("rsp    {:#018x}", snap.regs.rsp);
    println!("rflags {:#010x}", snap.regs.rflags);
    println!(
        "cr0 {:#x}  cr3 {:#x}  cr4 {:#x}  efer {:#x}",
        snap.sregs.cr0, snap.sregs.cr3, snap.sregs.cr4, snap.sregs.efer
    );
    println!("\nmemory regions:");
    for (gpa, data) in &snap.regions {
        println!("  {gpa:#014x}  {} MiB", data.len() >> 20);
    }

    let bits = match snap.cpu_bits {
        16 | 32 | 64 => snap.cpu_bits,
        _ => 64,
    };
    let d = Disassembler::new(bits)?;
    let linear = snap.sregs.cs.base.wrapping_add(snap.regs.rip);
    // The snapshot holds physical memory; with paging on this is only right for
    // an identity map, which is what ladybug itself builds.
    if let Some((gpa, data)) = snap
        .regions
        .iter()
        .find(|(gpa, d)| linear >= *gpa && linear < gpa + d.len() as u64)
    {
        let off = (linear - gpa) as usize;
        let end = (off + 64).min(data.len());
        println!("\ncode at rip:");
        for insn in d.disasm(&data[off..end], linear, 8)? {
            println!("  {insn}");
        }
    }
    Ok(0)
}
