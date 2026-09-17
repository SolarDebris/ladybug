//! An interactive debugger over a stopped [`Machine`].
//!
//! Deliberately small and gdb-flavoured: the point is to poke at a guest that
//! has hit a breakpoint without leaving the tool.

use std::io::{self, BufRead, Write};

use crate::machine::{Machine, StopReason};

/// A parsed debugger command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Continue,
    Step(u64),
    Regs,
    /// `x <addr> <len>`
    Examine {
        addr: Option<u64>,
        len: usize,
    },
    /// `disas <addr> <count>`
    Disassemble {
        addr: Option<u64>,
        count: usize,
    },
    Break(u64),
    DeleteBreak(u64),
    ListBreaks,
    /// `set <addr> <hex bytes>`
    Write {
        addr: u64,
        bytes: Vec<u8>,
    },
    Trace(bool),
    Snapshot(String),
    Restore(String),
    Quit,
    Help,
    /// Blank line: repeat whatever came last.
    Repeat,
}

/// Parse an address: hex with `0x`, plain decimal, or `rip` for the current
/// instruction pointer (resolved by the caller).
pub fn parse_addr(s: &str) -> Result<Option<u64>, String> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("rip") || s.eq_ignore_ascii_case("pc") || s == "." {
        return Ok(None);
    }
    let (body, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(rest) => (rest, 16),
        None => (s, 10),
    };
    let body: String = body.chars().filter(|c| *c != '_').collect();
    u64::from_str_radix(&body, radix)
        .map(Some)
        .map_err(|_| format!("{s:?} is not an address"))
}

fn parse_len(s: &str) -> Result<usize, String> {
    parse_addr(s)?
        .map(|v| v as usize)
        .ok_or_else(|| format!("{s:?} is not a length"))
}

/// Turn one line of input into a [`Command`].
pub fn parse_command(line: &str) -> Result<Command, String> {
    let mut parts = line.split_whitespace();
    let Some(verb) = parts.next() else {
        return Ok(Command::Repeat);
    };
    let args: Vec<&str> = parts.collect();

    match verb {
        "c" | "cont" | "continue" => Ok(Command::Continue),
        "s" | "step" | "si" => {
            let n = match args.first() {
                Some(a) => parse_len(a)? as u64,
                None => 1,
            };
            Ok(Command::Step(n.max(1)))
        }
        "r" | "reg" | "regs" | "info" => Ok(Command::Regs),
        "x" | "dump" => Ok(Command::Examine {
            addr: match args.first() {
                Some(a) => parse_addr(a)?,
                None => None,
            },
            len: match args.get(1) {
                Some(l) => parse_len(l)?,
                None => 64,
            },
        }),
        "d" | "dis" | "disas" | "disassemble" => Ok(Command::Disassemble {
            addr: match args.first() {
                Some(a) => parse_addr(a)?,
                None => None,
            },
            count: match args.get(1) {
                Some(c) => parse_len(c)?,
                None => 8,
            },
        }),
        "b" | "break" => {
            let a = args.first().ok_or("usage: b <addr>")?;
            parse_addr(a)?
                .map(Command::Break)
                .ok_or_else(|| "usage: b <addr>".to_string())
        }
        "db" | "delete" => {
            let a = args.first().ok_or("usage: db <addr>")?;
            parse_addr(a)?
                .map(Command::DeleteBreak)
                .ok_or_else(|| "usage: db <addr>".to_string())
        }
        "bl" | "breaks" => Ok(Command::ListBreaks),
        "set" | "poke" => {
            let a = args.first().ok_or("usage: set <addr> <hex bytes>")?;
            let addr = parse_addr(a)?.ok_or("usage: set <addr> <hex bytes>")?;
            let hex: String = args[1..].concat();
            if hex.is_empty() || !hex.len().is_multiple_of(2) {
                return Err("bytes must be an even number of hex digits".to_string());
            }
            let bytes = hex::decode(&hex).map_err(|e| format!("bad hex: {e}"))?;
            Ok(Command::Write { addr, bytes })
        }
        "t" | "trace" => Ok(Command::Trace(!matches!(
            args.first().copied(),
            Some("off") | Some("0") | Some("no")
        ))),
        "snap" | "snapshot" => Ok(Command::Snapshot(
            args.first().ok_or("usage: snap <file>")?.to_string(),
        )),
        "restore" => Ok(Command::Restore(
            args.first().ok_or("usage: restore <file>")?.to_string(),
        )),
        "q" | "quit" | "exit" => Ok(Command::Quit),
        "h" | "?" | "help" => Ok(Command::Help),
        other => Err(format!("unknown command {other:?}; try `help`")),
    }
}

pub const HELP: &str = "\
  c                     continue
  s [n]                 step one (or n) instructions
  r                     registers
  x [addr] [len]        hexdump memory (default: at rip, 64 bytes)
  d [addr] [count]      disassemble (default: at rip, 8 instructions)
  b <addr>              set a breakpoint
  db <addr>             delete a breakpoint
  bl                    list breakpoints
  set <addr> <hex>      write bytes into guest memory
  t [on|off]            toggle instruction tracing
  snap <file>           write a snapshot
  restore <file>        load a snapshot
  q                     quit
Addresses are linear; `rip` or `.` means the current instruction.";

/// Run the REPL until the user continues, quits, or the guest stops for good.
///
/// Returns the reason the guest finally stopped, or `None` if the user quit.
pub fn repl(machine: &mut Machine, mut stop: StopReason) -> io::Result<Option<StopReason>> {
    let stdin = io::stdin();
    let mut last = Command::Step(1);

    eprintln!("\nladybug: {stop}");
    machine.print_context(4)?;

    loop {
        eprint!("(ladybug) ");
        io::stderr().flush()?;

        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            eprintln!();
            return Ok(Some(stop));
        }

        let cmd = match parse_command(&line) {
            Ok(Command::Repeat) => last.clone(),
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                continue;
            }
        };
        last = cmd.clone();

        match cmd {
            Command::Continue => {
                stop = machine.resume()?;
                eprintln!("\nladybug: {stop}");
                if !stop.is_resumable() {
                    return Ok(Some(stop));
                }
                machine.print_context(4)?;
            }
            Command::Step(n) => {
                for _ in 0..n {
                    stop = machine.step()?;
                    if !matches!(stop, StopReason::Step) {
                        eprintln!("ladybug: {stop}");
                        break;
                    }
                }
                if !stop.is_resumable() {
                    return Ok(Some(stop));
                }
                machine.print_context(4)?;
            }
            Command::Regs => eprint!("{}", machine.format_regs()?),
            Command::Examine { addr, len } => {
                let at = resolve(machine, addr)?;
                match machine.dump_memory(at, len) {
                    Ok(d) => eprint!("{d}"),
                    Err(e) => eprintln!("cannot read {at:#x}: {e}"),
                }
            }
            Command::Disassemble { addr, count } => {
                let at = resolve(machine, addr)?;
                match machine.disasm_at(at, count) {
                    Ok(list) => {
                        for i in list {
                            eprintln!("   {i}");
                        }
                    }
                    Err(e) => eprintln!("cannot read {at:#x}: {e}"),
                }
            }
            Command::Break(addr) => match machine.add_breakpoint(addr) {
                Ok(()) => eprintln!("breakpoint at {addr:#x}"),
                Err(e) => eprintln!("cannot break at {addr:#x}: {e}"),
            },
            Command::DeleteBreak(addr) => match machine.remove_breakpoint(addr)? {
                true => eprintln!("removed breakpoint at {addr:#x}"),
                false => eprintln!("no breakpoint at {addr:#x}"),
            },
            Command::ListBreaks => {
                let bps = machine.breakpoints();
                if bps.is_empty() {
                    eprintln!("no breakpoints");
                }
                for b in bps {
                    eprintln!("  {b:#x}");
                }
            }
            Command::Write { addr, bytes } => match machine.write_linear(addr, &bytes) {
                Ok(()) => eprintln!("wrote {} bytes at {addr:#x}", bytes.len()),
                Err(e) => eprintln!("cannot write {addr:#x}: {e}"),
            },
            Command::Trace(on) => {
                machine.set_tracing(on);
                eprintln!("tracing {}", if on { "on" } else { "off" });
            }
            Command::Snapshot(path) => match machine.snapshot() {
                Ok(s) => match std::fs::write(&path, s.to_bytes()) {
                    Ok(()) => eprintln!("wrote snapshot to {path}"),
                    Err(e) => eprintln!("cannot write {path}: {e}"),
                },
                Err(e) => eprintln!("cannot snapshot: {e}"),
            },
            Command::Restore(path) => {
                match std::fs::read(&path).and_then(|b| crate::snapshot::Snapshot::from_bytes(&b)) {
                    Ok(s) => match machine.restore(&s) {
                        Ok(()) => {
                            eprintln!("restored {path}");
                            machine.print_context(4)?;
                        }
                        Err(e) => eprintln!("cannot restore: {e}"),
                    },
                    Err(e) => eprintln!("cannot read {path}: {e}"),
                }
            }
            Command::Quit => return Ok(None),
            Command::Help => eprintln!("{HELP}"),
            Command::Repeat => {}
        }
    }
}

fn resolve(machine: &Machine, addr: Option<u64>) -> io::Result<u64> {
    match addr {
        Some(a) => Ok(a),
        None => {
            let regs = machine.regs()?;
            machine.linear_rip(&regs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_accept_hex_and_decimal() {
        assert_eq!(parse_addr("0x1000").unwrap(), Some(0x1000));
        assert_eq!(parse_addr("4096").unwrap(), Some(4096));
        assert_eq!(parse_addr("0xdead_beef").unwrap(), Some(0xdeadbeef));
        assert_eq!(parse_addr("  0X10 ").unwrap(), Some(0x10));
    }

    #[test]
    fn rip_is_a_deferred_address() {
        assert_eq!(parse_addr("rip").unwrap(), None);
        assert_eq!(parse_addr("pc").unwrap(), None);
        assert_eq!(parse_addr(".").unwrap(), None);
    }

    #[test]
    fn garbage_addresses_are_rejected() {
        assert!(parse_addr("zzz").is_err());
        assert!(parse_addr("0xzz").is_err());
        assert!(parse_addr("").is_err());
    }

    #[test]
    fn short_commands_parse() {
        assert_eq!(parse_command("c").unwrap(), Command::Continue);
        assert_eq!(parse_command("continue").unwrap(), Command::Continue);
        assert_eq!(parse_command("s").unwrap(), Command::Step(1));
        assert_eq!(parse_command("s 20").unwrap(), Command::Step(20));
        assert_eq!(parse_command("r").unwrap(), Command::Regs);
        assert_eq!(parse_command("q").unwrap(), Command::Quit);
        assert_eq!(parse_command("").unwrap(), Command::Repeat);
        assert_eq!(parse_command("   ").unwrap(), Command::Repeat);
    }

    #[test]
    fn examine_defaults_to_rip() {
        assert_eq!(
            parse_command("x").unwrap(),
            Command::Examine {
                addr: None,
                len: 64
            }
        );
        assert_eq!(
            parse_command("x 0x7c00 32").unwrap(),
            Command::Examine {
                addr: Some(0x7c00),
                len: 32
            }
        );
    }

    #[test]
    fn disassemble_defaults() {
        assert_eq!(
            parse_command("d").unwrap(),
            Command::Disassemble {
                addr: None,
                count: 8
            }
        );
        assert_eq!(
            parse_command("disas 0x1000 3").unwrap(),
            Command::Disassemble {
                addr: Some(0x1000),
                count: 3
            }
        );
    }

    #[test]
    fn breakpoint_commands() {
        assert_eq!(parse_command("b 0x1000").unwrap(), Command::Break(0x1000));
        assert_eq!(
            parse_command("db 0x1000").unwrap(),
            Command::DeleteBreak(0x1000)
        );
        assert_eq!(parse_command("bl").unwrap(), Command::ListBreaks);
        assert!(parse_command("b").is_err(), "a breakpoint needs an address");
        assert!(
            parse_command("b rip").is_err(),
            "`rip` is not a breakpoint address"
        );
    }

    #[test]
    fn writing_memory_takes_hex_bytes() {
        assert_eq!(
            parse_command("set 0x1000 90 90 cc").unwrap(),
            Command::Write {
                addr: 0x1000,
                bytes: vec![0x90, 0x90, 0xcc]
            }
        );
        assert_eq!(
            parse_command("set 0x1000 9090").unwrap(),
            Command::Write {
                addr: 0x1000,
                bytes: vec![0x90, 0x90]
            }
        );
        assert!(parse_command("set 0x1000 9").is_err(), "odd digit count");
        assert!(parse_command("set 0x1000 zz").is_err(), "not hex");
        assert!(parse_command("set 0x1000").is_err(), "nothing to write");
    }

    #[test]
    fn trace_toggles() {
        assert_eq!(parse_command("t").unwrap(), Command::Trace(true));
        assert_eq!(parse_command("t on").unwrap(), Command::Trace(true));
        assert_eq!(parse_command("t off").unwrap(), Command::Trace(false));
        assert_eq!(parse_command("trace 0").unwrap(), Command::Trace(false));
    }

    #[test]
    fn snapshot_commands_need_a_path() {
        assert_eq!(
            parse_command("snap /tmp/a.snap").unwrap(),
            Command::Snapshot("/tmp/a.snap".into())
        );
        assert_eq!(
            parse_command("restore /tmp/a.snap").unwrap(),
            Command::Restore("/tmp/a.snap".into())
        );
        assert!(parse_command("snap").is_err());
    }

    #[test]
    fn unknown_commands_explain_themselves() {
        let e = parse_command("frobnicate").unwrap_err();
        assert!(e.contains("frobnicate"), "{e}");
        assert!(e.contains("help"), "{e}");
    }
}
