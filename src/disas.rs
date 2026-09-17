//! Disassembly and hexdumps, used by the tracer and the interactive debugger.

use std::io;

use capstone::arch::BuildsCapstone;
use capstone::arch::BuildsCapstoneSyntax;
use capstone::prelude::*;

use crate::arch::CpuMode;

/// One decoded instruction, owned so it can outlive the Capstone handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

impl Insn {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// `41 54` style byte column, padded to a fixed width so columns line up.
    pub fn byte_column(&self, width: usize) -> String {
        let hex: String = self
            .bytes
            .iter()
            .map(|b| format!("{b:02x} "))
            .collect::<String>();
        format!("{hex:<width$}")
    }

    pub fn text(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }
}

impl std::fmt::Display for Insn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:#018x}  {}  {}",
            self.addr,
            self.byte_column(24),
            self.text()
        )
    }
}

/// An x86 disassembler pinned to one operand width.
pub struct Disassembler {
    cs: Capstone,
    bits: u32,
}

impl Disassembler {
    pub fn new(bits: u32) -> io::Result<Self> {
        let mode = match bits {
            16 => arch::x86::ArchMode::Mode16,
            32 => arch::x86::ArchMode::Mode32,
            64 => arch::x86::ArchMode::Mode64,
            other => {
                return Err(io::Error::other(format!(
                    "cannot disassemble {other}-bit code (16, 32 or 64)"
                )))
            }
        };
        let cs = Capstone::new()
            .x86()
            .mode(mode)
            .syntax(arch::x86::ArchSyntax::Intel)
            .detail(false)
            .build()
            .map_err(|e| io::Error::other(format!("initialising capstone: {e}")))?;
        Ok(Disassembler { cs, bits })
    }

    pub fn for_mode(mode: CpuMode) -> io::Result<Self> {
        Self::new(mode.bits())
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Decode at most `count` instructions starting at `addr`.
    pub fn disasm(&self, code: &[u8], addr: u64, count: usize) -> io::Result<Vec<Insn>> {
        let insns = self
            .cs
            .disasm_count(code, addr, count)
            .map_err(|e| io::Error::other(format!("disassembling at {addr:#x}: {e}")))?;
        Ok(insns
            .iter()
            .map(|i| Insn {
                addr: i.address(),
                bytes: i.bytes().to_vec(),
                mnemonic: i.mnemonic().unwrap_or("(bad)").to_string(),
                operands: i.op_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// Decode exactly one instruction, or `None` if the bytes do not form one.
    pub fn one(&self, code: &[u8], addr: u64) -> Option<Insn> {
        self.disasm(code, addr, 1)
            .ok()
            .and_then(|v| v.into_iter().next())
    }
}

/// `xxd`-style dump: address, hex bytes, ASCII.
pub fn hexdump(addr: u64, data: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        let base = addr + (row * 16) as u64;
        out.push_str(&format!("{base:#018x}  "));
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_64_bit_code() {
        let d = Disassembler::new(64).unwrap();
        // 48 c7 c0 2a 00 00 00   mov rax, 0x2a
        // f4                     hlt
        let code = [0x48, 0xc7, 0xc0, 0x2a, 0x00, 0x00, 0x00, 0xf4];
        let insns = d.disasm(&code, 0x1000, 8).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "mov");
        assert_eq!(insns[0].operands, "rax, 0x2a");
        assert_eq!(insns[0].addr, 0x1000);
        assert_eq!(insns[0].len(), 7);
        assert_eq!(insns[1].mnemonic, "hlt");
        assert_eq!(insns[1].addr, 0x1007);
    }

    #[test]
    fn the_same_bytes_decode_differently_per_mode() {
        // 0x40 is `inc eax` in 32-bit code but a REX prefix in 64-bit code.
        let code = [0x40, 0x50];
        let d32 = Disassembler::new(32).unwrap();
        assert_eq!(d32.one(&code, 0).unwrap().mnemonic, "inc");
        let d64 = Disassembler::new(64).unwrap();
        let i = d64.one(&code, 0).unwrap();
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.len(), 2, "the REX prefix belongs to the push");
    }

    #[test]
    fn decodes_16_bit_code() {
        let d = Disassembler::new(16).unwrap();
        // cd 10   int 0x10   -- the BIOS video call a boot sector makes
        let i = d.one(&[0xcd, 0x10], 0x7c00).unwrap();
        assert_eq!(i.mnemonic, "int");
        assert_eq!(i.operands, "0x10");
    }

    #[test]
    fn branch_targets_are_absolute() {
        let d = Disassembler::new(64).unwrap();
        // eb fe  -- jmp to self, the classic "park here" loop
        let i = d.one(&[0xeb, 0xfe], 0x4000).unwrap();
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.operands, "0x4000");
    }

    #[test]
    fn undecodable_bytes_do_not_panic() {
        let d = Disassembler::new(64).unwrap();
        // 0xff 0xff is not a complete instruction.
        assert!(d.one(&[0xff, 0xff], 0).is_none());
        assert_eq!(d.disasm(&[], 0, 4).unwrap().len(), 0);
    }

    #[test]
    fn disasm_stops_at_the_requested_count() {
        let d = Disassembler::new(64).unwrap();
        let code = [0x90; 16];
        assert_eq!(d.disasm(&code, 0, 4).unwrap().len(), 4);
        assert_eq!(d.disasm(&code, 0, 100).unwrap().len(), 16);
    }

    #[test]
    fn unsupported_width_is_rejected() {
        assert!(Disassembler::new(8).is_err());
    }

    #[test]
    fn hexdump_layout() {
        let dump = hexdump(0x1000, b"ladybug!");
        assert!(
            dump.starts_with("0x0000000000001000  6c 61 64 79 62 75 67 21"),
            "{dump}"
        );
        assert!(dump.trim_end().ends_with("|ladybug!|"), "{dump}");
        // A short row still lines the ASCII column up with a full one.
        let full = hexdump(0, &[0x41; 16]);
        let short = hexdump(0, &[0x41; 3]);
        let col = |s: &str| s.find('|').unwrap();
        assert_eq!(col(&full), col(&short));
    }

    #[test]
    fn hexdump_renders_unprintables_as_dots() {
        let dump = hexdump(0, &[0x00, 0x1f, 0x7f, 0x80]);
        assert!(dump.contains("|....|"), "{dump}");
    }

    #[test]
    fn instruction_display_is_aligned() {
        let d = Disassembler::new(64).unwrap();
        let i = d.one(&[0xf4], 0x10).unwrap();
        let s = i.to_string();
        assert!(s.starts_with("0x0000000000000010"), "{s}");
        assert!(s.ends_with("hlt"), "{s}");
    }
}
