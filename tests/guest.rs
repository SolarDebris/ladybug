//! Tests that actually boot a guest.
//!
//! These need `/dev/kvm`, so they skip themselves where it is missing (a
//! container without nested virtualisation, most CI). On a machine with KVM
//! they are the real proof that the ABI, the mode setup and the exit loop are
//! right; nothing else in the suite can show that.
//!
//! Run them explicitly with:
//!
//!   cargo test --test guest -- --nocapture

use ladybug::arch::{CpuMode, HwBreakpoint, WatchKind};
use ladybug::devices::MmioPolicy;
use ladybug::loader;
use ladybug::machine::{Config, Machine, StopReason};

/// Skip the body unless this host can run a VM.
macro_rules! needs_kvm {
    () => {
        if !std::path::Path::new("/dev/kvm").exists() {
            eprintln!("skipping: /dev/kvm is not available on this host");
            return;
        }
    };
}

const LOAD: u64 = 0x10_0000;

fn machine(mode: CpuMode, code: &[u8], load: u64) -> Machine {
    let cfg = Config {
        mem_size: 32 << 20,
        mode,
        // Keep the console quiet unless a test asks for it.
        serial: false,
        debugcon: false,
        ..Default::default()
    };
    let mut m = Machine::new(cfg).expect("creating the VM");
    m.load(&loader::flat_image(code, load))
        .expect("loading the image");
    m
}

#[test]
fn long_mode_guest_runs_and_halts() {
    needs_kvm!();
    // mov rax, 0x2a ; hlt
    let code = [0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert_eq!(
        m.regs().unwrap().rax,
        0x2a,
        "the guest really executed the mov"
    );
    assert_eq!(m.current_bits().unwrap(), 64);
}

#[test]
fn real_mode_guest_runs() {
    needs_kvm!();
    // mov ax, 0x1234 ; hlt   (16-bit encoding)
    let code = [0xb8, 0x34, 0x12, 0xf4];
    let mut m = machine(CpuMode::Real, &code, 0x7c00);
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert_eq!(m.regs().unwrap().rax & 0xffff, 0x1234);
    assert_eq!(m.current_bits().unwrap(), 16);
}

#[test]
fn protected_mode_guest_runs() {
    needs_kvm!();
    // mov eax, 0xcafe ; hlt
    let code = [0xb8, 0xfe, 0xca, 0x00, 0x00, 0xf4];
    let mut m = machine(CpuMode::Protected, &code, LOAD);
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert_eq!(m.regs().unwrap().rax, 0xcafe);
    assert_eq!(m.current_bits().unwrap(), 32);
}

#[test]
fn writing_the_debug_exit_port_stops_the_machine() {
    needs_kvm!();
    // mov dx, 0xf4 ; mov al, 7 ; out dx, al ; hlt
    let code = [0x66, 0xba, 0xf4, 0x00, 0xb0, 0x07, 0xee, 0xf4];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    assert_eq!(m.run().unwrap(), StopReason::Shutdown { status: 7 });
    assert_eq!(m.stats().pio_exits, 1);
}

#[test]
fn serial_output_reaches_the_capture_buffer() {
    needs_kvm!();
    // mov dx, 0x3f8 ; mov al, 'L' ; out dx, al ; mov al, 'B' ; out dx, al ; hlt
    let code = [
        0x66, 0xba, 0xf8, 0x03, 0xb0, b'L', 0xee, 0xb0, b'B', 0xee, 0xf4,
    ];
    let cfg = Config {
        mem_size: 32 << 20,
        mode: CpuMode::Long,
        serial: true,
        serial_capture: true,
        debugcon: false,
        ..Default::default()
    };
    let mut m = Machine::new(cfg).unwrap();
    m.load(&loader::flat_image(&code, LOAD)).unwrap();
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert_eq!(m.captured_serial().unwrap(), b"LB");
}

#[test]
fn an_unmapped_device_address_becomes_an_mmio_exit() {
    needs_kvm!();
    // movabs rbx, 0xfebf0000 ; mov dword [rbx], 0xdeadbeef ; mov eax, [rbx] ; hlt
    let code = [
        0x48, 0xbb, 0x00, 0x00, 0xbf, 0xfe, 0x00, 0x00, 0x00, 0x00, // movabs rbx
        0xc7, 0x03, 0xef, 0xbe, 0xad, 0xde, // mov [rbx], 0xdeadbeef
        0x8b, 0x03, // mov eax, [rbx]
        0xf4,
    ];
    let cfg = Config {
        mem_size: 32 << 20,
        mode: CpuMode::Long,
        serial: false,
        debugcon: false,
        mmio_record: true,
        mmio_regions: vec![(
            0xfebf_0000,
            0x1000,
            "test-device".into(),
            MmioPolicy::Backing(vec![0; 0x1000]),
        )],
        ..Default::default()
    };
    let mut m = Machine::new(cfg).unwrap();
    m.load(&loader::flat_image(&code, LOAD)).unwrap();
    assert_eq!(m.run().unwrap(), StopReason::Halted);

    let log = &m.mmio_bus().log;
    assert_eq!(log.len(), 2, "one write and one read: {log:?}");
    assert!(log[0].is_write);
    assert_eq!(log[0].addr, 0xfebf_0000);
    assert_eq!(&log[0].data[..4], &0xdeadbeefu32.to_le_bytes());
    assert!(!log[1].is_write);
    // The backing store gave the value back, so the guest read what it wrote.
    assert_eq!(m.regs().unwrap().rax, 0xdead_beef);
}

#[test]
fn an_undeclared_mmio_address_reads_as_zero() {
    needs_kvm!();
    // movabs rbx, 0xfee00000 ; mov eax, [rbx] ; hlt
    let code = [
        0x48, 0xbb, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x03, 0xf4,
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert_eq!(m.regs().unwrap().rax, 0);
    assert_eq!(m.stats().mmio_exits, 1);
}

#[test]
fn a_breakpoint_stops_before_its_instruction() {
    needs_kvm!();
    // mov rax, 1 ; mov rax, 2 ; hlt
    let code = [
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0, // +0
        0x48, 0xc7, 0xc0, 0x02, 0, 0, 0,    // +7
        0xf4, // +14
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    m.add_breakpoint(LOAD + 7).unwrap();

    let stop = m.run().unwrap();
    assert_eq!(stop, StopReason::Breakpoint { addr: LOAD + 7 });
    assert_eq!(
        m.regs().unwrap().rax,
        1,
        "the first mov ran, the second did not"
    );
    assert_eq!(m.regs().unwrap().rip, LOAD + 7);

    // Resuming must step over the int3 and put it back, not loop on it.
    assert_eq!(m.resume().unwrap(), StopReason::Halted);
    assert_eq!(m.regs().unwrap().rax, 2);
    assert_eq!(
        m.breakpoints(),
        vec![LOAD + 7],
        "the breakpoint is still armed"
    );
}

#[test]
fn a_breakpoint_in_a_loop_fires_every_time() {
    needs_kvm!();
    // mov rcx, 3 ; loop_top: dec rcx ; jnz loop_top ; hlt
    let code = [
        0x48, 0xc7, 0xc1, 0x03, 0, 0, 0, // +0  mov rcx, 3
        0x48, 0xff, 0xc9, // +7  dec rcx
        0x75, 0xfb, // +10 jnz -5
        0xf4, // +12 hlt
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    m.add_breakpoint(LOAD + 7).unwrap();

    for expected in [3u64, 2, 1] {
        let stop = m.run().unwrap();
        assert_eq!(stop, StopReason::Breakpoint { addr: LOAD + 7 });
        assert_eq!(m.regs().unwrap().rcx, expected);
    }
    assert_eq!(m.resume().unwrap(), StopReason::Halted);
}

#[test]
fn single_stepping_advances_one_instruction_at_a_time() {
    needs_kvm!();
    // mov rax, 1 ; mov rbx, 2 ; hlt
    let code = [
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0, 0x48, 0xc7, 0xc3, 0x02, 0, 0, 0, 0xf4,
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);

    assert_eq!(m.step().unwrap(), StopReason::Step);
    assert_eq!(m.regs().unwrap().rip, LOAD + 7);
    assert_eq!(m.regs().unwrap().rax, 1);
    assert_eq!(m.regs().unwrap().rbx, 0, "the second mov has not run yet");

    assert_eq!(m.step().unwrap(), StopReason::Step);
    assert_eq!(m.regs().unwrap().rip, LOAD + 14);
    assert_eq!(m.regs().unwrap().rbx, 2);

    assert_eq!(m.step().unwrap(), StopReason::Halted);
}

#[test]
fn a_write_watchpoint_fires() {
    needs_kvm!();
    // mov rbx, 0x200000 ; mov dword [rbx], 0x41 ; hlt
    let code = [
        0x48, 0xc7, 0xc3, 0x00, 0x00, 0x20, 0x00, // mov rbx, 0x200000
        0xc7, 0x03, 0x41, 0x00, 0x00, 0x00, // mov dword [rbx], 0x41
        0xf4,
    ];
    let cfg = Config {
        mem_size: 32 << 20,
        mode: CpuMode::Long,
        serial: false,
        debugcon: false,
        watchpoints: vec![HwBreakpoint {
            addr: 0x20_0000,
            kind: WatchKind::Write,
            len: 4,
        }],
        ..Default::default()
    };
    let mut m = Machine::new(cfg).unwrap();
    m.load(&loader::flat_image(&code, LOAD)).unwrap();

    let stop = m.run().unwrap();
    assert_eq!(
        stop,
        StopReason::Watchpoint {
            addr: 0x20_0000,
            slot: 0
        }
    );
    assert_eq!(
        m.memory().read_u32(0x20_0000).unwrap(),
        0x41,
        "a watchpoint is a trap"
    );
}

#[test]
fn an_unhandled_exception_surfaces_as_a_triple_fault() {
    needs_kvm!();
    // ud2 -- there is no IDT, so this cannot be handled.
    let code = [0x0f, 0x0b];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    assert_eq!(m.run().unwrap(), StopReason::TripleFault);
}

#[test]
fn the_execution_limit_stops_a_runaway_guest() {
    needs_kvm!();
    // jmp $ -- the guest never stops on its own.
    let cfg = Config {
        mem_size: 32 << 20,
        mode: CpuMode::Long,
        serial: false,
        debugcon: false,
        max_steps: 50,
        ..Default::default()
    };
    let mut m = Machine::new(cfg).unwrap();
    m.load(&loader::flat_image(&[0xeb, 0xfe], LOAD)).unwrap();
    assert_eq!(m.run().unwrap(), StopReason::LimitReached);
    assert!(m.stats().steps >= 50);
}

#[test]
fn snapshot_and_restore_rewind_the_guest() {
    needs_kvm!();
    // mov rax, 1 ; mov rax, 2 ; hlt
    let code = [
        0x48, 0xc7, 0xc0, 0x01, 0, 0, 0, 0x48, 0xc7, 0xc0, 0x02, 0, 0, 0, 0xf4,
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);

    m.step().unwrap();
    assert_eq!(m.regs().unwrap().rax, 1);
    let snap = m.snapshot().unwrap();

    // Run to the end, then go back to the snapshot and run again.
    assert_eq!(m.resume().unwrap(), StopReason::Halted);
    assert_eq!(m.regs().unwrap().rax, 2);

    m.restore(&snap).unwrap();
    assert_eq!(m.regs().unwrap().rax, 1);
    assert_eq!(m.regs().unwrap().rip, LOAD + 7);
    assert_eq!(m.resume().unwrap(), StopReason::Halted);
    assert_eq!(
        m.regs().unwrap().rax,
        2,
        "the replay produced the same result"
    );
}

#[test]
fn a_snapshot_round_trips_through_a_file() {
    needs_kvm!();
    use ladybug::snapshot::Snapshot;
    let code = [0x48, 0xc7, 0xc0, 0x09, 0, 0, 0, 0xf4];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    m.step().unwrap();

    let bytes = m.snapshot().unwrap().to_bytes();
    let reloaded = Snapshot::from_bytes(&bytes).unwrap();
    assert_eq!(reloaded.regs.rax, 9);
    assert_eq!(reloaded.cpu_bits, 64);

    m.restore(&reloaded).unwrap();
    assert_eq!(m.regs().unwrap().rax, 9);
}

#[test]
fn the_guest_can_drive_the_tracer_through_the_control_port() {
    needs_kvm!();
    // mov dx, 0xf0 ; mov al, 1 (trace on) ; out dx, al ; nop ; mov al, 2 ; out dx, al ; hlt
    let code = [
        0x66, 0xba, 0xf0, 0x00, 0xb0, 0x01, 0xee, 0x90, 0xb0, 0x02, 0xee, 0xf4,
    ];
    let mut m = machine(CpuMode::Long, &code, LOAD);
    assert!(!m.tracing());
    assert_eq!(m.run().unwrap(), StopReason::Halted);
    assert!(
        !m.tracing(),
        "the guest turned tracing back off before halting"
    );
    assert_eq!(m.stats().pio_exits, 2);
}

#[test]
fn reading_guest_memory_follows_the_page_tables() {
    needs_kvm!();
    let code = [0xf4];
    let m = machine(CpuMode::Long, &code, LOAD);
    m.write_linear(0x30_0000, b"marker").unwrap();
    assert_eq!(m.read_linear(0x30_0000, 6).unwrap(), b"marker");
    // ladybug's map is the identity, so linear and physical agree.
    assert_eq!(m.to_physical(0x30_0000), 0x30_0000);
}

#[test]
fn disassembly_of_live_guest_code_matches_what_was_loaded() {
    needs_kvm!();
    let code = [0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4];
    let m = machine(CpuMode::Long, &code, LOAD);
    let insns = m.disasm_at(LOAD, 2).unwrap();
    assert_eq!(insns[0].text(), "mov rax, 0x2a");
    assert_eq!(insns[1].text(), "hlt");
}
