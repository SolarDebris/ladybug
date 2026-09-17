//! End-to-end tests of the subcommands that do not need `/dev/kvm`.

use std::process::Command;

fn ladybug() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ladybug"))
}

fn scratch(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("ladybug-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn disassembles_a_flat_binary() {
    // mov rax, 0x2a ; hlt
    let path = scratch("flat64.bin", &[0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4]);
    let out = ladybug()
        .args(["disas", "--base", "0x100000"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("mov rax, 0x2a"), "{text}");
    assert!(text.contains("hlt"), "{text}");
    assert!(text.contains("0x0000000000100000"), "{text}");
}

#[test]
fn disassembly_width_changes_the_decoding() {
    let path = scratch("width.bin", &[0x40, 0x50]);
    let as32 = ladybug()
        .args(["disas", "--bits", "32"])
        .arg(&path)
        .output()
        .unwrap();
    let as64 = ladybug()
        .args(["disas", "--bits", "64"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&as32.stdout).contains("inc"));
    assert!(String::from_utf8_lossy(&as64.stdout).contains("push"));
}

#[test]
fn skip_offsets_the_first_byte() {
    let path = scratch("skip.bin", &[0xcc, 0xcc, 0x90]);
    let out = ladybug()
        .args(["disas", "--base", "0x1000", "--skip", "2", "-n", "1"])
        .arg(&path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("nop"), "{text}");
    assert!(
        text.contains("0x0000000000001002"),
        "address must include the skip: {text}"
    );
}

#[test]
fn a_missing_file_fails_cleanly() {
    let out = ladybug()
        .args(["disas", "/nonexistent/nope.bin"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("ladybug:"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn a_corrupt_snapshot_fails_cleanly() {
    let path = scratch("bad.snap", b"definitely not a snapshot");
    let out = ladybug().arg("snapshot").arg(&path).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("magic"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn snapshot_describes_a_written_snapshot() {
    use ladybug::kvm::bindings::{kvm_regs, kvm_sregs};
    use ladybug::snapshot::Snapshot;

    let snap = Snapshot {
        cpu_bits: 64,
        // mov rax, 0x2a ; hlt, sitting at the start of the region below.
        regs: kvm_regs {
            rip: 0x1000,
            rsp: 0x8000,
            rflags: 0x202,
            ..Default::default()
        },
        sregs: kvm_sregs {
            cr3: 0x9000,
            ..Default::default()
        },
        regions: vec![(0x1000, vec![0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0, 0xf4])],
    };
    let path = scratch("good.snap", &snap.to_bytes());

    let out = ladybug().arg("snapshot").arg(&path).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("64-bit guest"), "{text}");
    assert!(text.contains("0x0000000000001000"), "{text}");
    // It should also disassemble the code at rip.
    assert!(text.contains("mov rax, 0x2a"), "{text}");
}

#[test]
fn run_without_kvm_explains_itself() {
    if std::path::Path::new("/dev/kvm").exists() {
        return; // This host has KVM; the failure path is not reachable.
    }
    let path = scratch("hlt.bin", &[0xf4]);
    let out = ladybug().arg("run").arg(&path).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("/dev/kvm"), "{err}");
    assert!(
        err.contains("nested virtualisation"),
        "the message should say what to check: {err}"
    );
}

#[test]
fn help_lists_every_subcommand() {
    let out = ladybug().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for sub in ["run", "info", "disas", "snapshot"] {
        assert!(text.contains(sub), "{sub} missing from help: {text}");
    }
}
