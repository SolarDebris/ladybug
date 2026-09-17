//! Getting code into the guest: flat binaries and ELF images.
//!
//! "Flat" means the file is the memory image -- a boot sector, a shellcode
//! blob, a dumped ROM. ELF images are placed at their physical addresses, which
//! is what a freestanding kernel built with a linker script expects.

use std::io;
use std::path::Path;

use crate::mem::GuestMemory;

/// One chunk of a loaded image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub addr: u64,
    pub data: Vec<u8>,
    /// Bytes to zero past the end of `data` (`.bss`).
    pub zero_len: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Segment {
    pub fn end(&self) -> u64 {
        self.addr + self.data.len() as u64 + self.zero_len
    }

    pub fn perms(&self) -> String {
        format!(
            "{}{}{}",
            if self.readable { 'r' } else { '-' },
            if self.writable { 'w' } else { '-' },
            if self.executable { 'x' } else { '-' },
        )
    }
}

/// A program ready to be written into guest memory.
#[derive(Debug, Clone)]
pub struct Image {
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Flat,
    Elf32,
    Elf64,
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Format::Flat => write!(f, "flat"),
            Format::Elf32 => write!(f, "ELF32"),
            Format::Elf64 => write!(f, "ELF64"),
        }
    }
}

impl Image {
    /// Copy every segment into guest RAM.
    pub fn load_into(&self, mem: &GuestMemory) -> io::Result<()> {
        for seg in &self.segments {
            mem.write(seg.addr, &seg.data)?;
            if seg.zero_len > 0 {
                let zeros = vec![0u8; seg.zero_len as usize];
                mem.write(seg.addr + seg.data.len() as u64, &zeros)?;
            }
        }
        Ok(())
    }

    /// Highest address the image touches.
    pub fn end(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.end())
            .max()
            .unwrap_or(self.entry)
    }

    pub fn lowest(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.addr)
            .min()
            .unwrap_or(self.entry)
    }
}

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;

/// Read a file and parse it as ELF, or fall back to treating it as a flat
/// image loaded at `flat_addr`.
pub fn load_file(path: &Path, flat_addr: u64) -> io::Result<Image> {
    let bytes = std::fs::read(path)
        .map_err(|e| io::Error::new(e.kind(), format!("reading {}: {e}", path.display())))?;
    parse(&bytes, flat_addr)
}

/// Parse `bytes` as ELF if it looks like ELF, otherwise as a flat image.
pub fn parse(bytes: &[u8], flat_addr: u64) -> io::Result<Image> {
    if bytes.len() >= 4 && &bytes[..4] == ELF_MAGIC {
        parse_elf(bytes)
    } else {
        Ok(flat_image(bytes, flat_addr))
    }
}

/// Treat the whole file as one executable blob at `addr`.
pub fn flat_image(bytes: &[u8], addr: u64) -> Image {
    Image {
        entry: addr,
        segments: vec![Segment {
            addr,
            data: bytes.to_vec(),
            zero_len: 0,
            readable: true,
            writable: true,
            executable: true,
        }],
        format: Format::Flat,
    }
}

fn need(bytes: &[u8], off: usize, len: usize, what: &str) -> io::Result<()> {
    if off.checked_add(len).is_none_or(|end| end > bytes.len()) {
        return Err(io::Error::other(format!(
            "truncated ELF: {what} at offset {off:#x} needs {len} bytes, file is {:#x}",
            bytes.len()
        )));
    }
    Ok(())
}

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Parse an ELF32 or ELF64 little-endian x86 image, taking `PT_LOAD` segments
/// at their *physical* addresses.
pub fn parse_elf(bytes: &[u8]) -> io::Result<Image> {
    need(bytes, 0, 20, "ELF header")?;
    let class = bytes[4];
    if bytes[5] != ELFDATA2LSB {
        return Err(io::Error::other(
            "only little-endian ELF images are supported",
        ));
    }
    let machine = u16le(bytes, 18);
    match (class, machine) {
        (ELFCLASS32, EM_386) | (ELFCLASS64, EM_X86_64) => {}
        (ELFCLASS32, m) | (ELFCLASS64, m) => {
            return Err(io::Error::other(format!(
                "ELF machine type {m} is not x86 (expected {EM_386} or {EM_X86_64})"
            )))
        }
        (c, _) => return Err(io::Error::other(format!("unknown ELF class {c}"))),
    }
    let is64 = class == ELFCLASS64;

    let (entry, phoff, phentsize, phnum) = if is64 {
        need(bytes, 0, 64, "ELF64 header")?;
        (
            u64le(bytes, 24),
            u64le(bytes, 32) as usize,
            u16le(bytes, 54) as usize,
            u16le(bytes, 56) as usize,
        )
    } else {
        need(bytes, 0, 52, "ELF32 header")?;
        (
            u32le(bytes, 24) as u64,
            u32le(bytes, 28) as usize,
            u16le(bytes, 42) as usize,
            u16le(bytes, 44) as usize,
        )
    };

    let min_phentsize = if is64 { 56 } else { 32 };
    if phentsize < min_phentsize {
        return Err(io::Error::other(format!(
            "ELF program header entry size {phentsize} is smaller than the {min_phentsize}-byte \
             header it must hold"
        )));
    }

    let mut segments = Vec::new();
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        need(bytes, off, min_phentsize, "program header")?;
        let p_type = u32le(bytes, off);
        if p_type != PT_LOAD {
            continue;
        }
        let (p_offset, p_paddr, p_filesz, p_memsz, p_flags) = if is64 {
            (
                u64le(bytes, off + 8) as usize,
                u64le(bytes, off + 24),
                u64le(bytes, off + 32),
                u64le(bytes, off + 40),
                u32le(bytes, off + 4),
            )
        } else {
            (
                u32le(bytes, off + 4) as usize,
                u32le(bytes, off + 12) as u64,
                u32le(bytes, off + 16) as u64,
                u32le(bytes, off + 20) as u64,
                u32le(bytes, off + 24),
            )
        };
        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz {
            return Err(io::Error::other(format!(
                "ELF segment {i} claims {p_filesz:#x} bytes in the file but only {p_memsz:#x} in \
                 memory"
            )));
        }
        need(bytes, p_offset, p_filesz as usize, "segment contents")?;
        segments.push(Segment {
            addr: p_paddr,
            data: bytes[p_offset..p_offset + p_filesz as usize].to_vec(),
            zero_len: p_memsz - p_filesz,
            readable: p_flags & PF_R != 0,
            writable: p_flags & PF_W != 0,
            executable: p_flags & PF_X != 0,
        });
    }

    if segments.is_empty() {
        return Err(io::Error::other("ELF image has no PT_LOAD segments to run"));
    }

    Ok(Image {
        entry,
        segments,
        format: if is64 { Format::Elf64 } else { Format::Elf32 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_files_load_where_asked() {
        let img = parse(&[0x90, 0xf4], 0x7c00).unwrap();
        assert_eq!(img.format, Format::Flat);
        assert_eq!(img.entry, 0x7c00);
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].addr, 0x7c00);
        assert_eq!(img.segments[0].data, vec![0x90, 0xf4]);
        assert_eq!(img.end(), 0x7c02);
    }

    /// Build a minimal but well-formed ELF64 with one PT_LOAD segment.
    fn elf64(entry: u64, paddr: u64, data: &[u8], memsz: u64) -> Vec<u8> {
        let phoff = 64usize;
        let content_off = 128usize;
        let mut b = vec![0u8; content_off + data.len()];
        b[..4].copy_from_slice(ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[6] = 1; // EV_CURRENT
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        b[24..32].copy_from_slice(&entry.to_le_bytes());
        b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let p = phoff;
        b[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&(content_off as u64).to_le_bytes());
        b[p + 16..p + 24].copy_from_slice(&paddr.to_le_bytes()); // p_vaddr
        b[p + 24..p + 32].copy_from_slice(&paddr.to_le_bytes()); // p_paddr
        b[p + 32..p + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        b[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
        b[content_off..].copy_from_slice(data);
        b
    }

    #[test]
    fn elf64_segments_land_at_their_physical_addresses() {
        let bytes = elf64(0x10_0100, 0x10_0000, &[0xcc, 0xcc, 0xcc], 0x1000);
        let img = parse(&bytes, 0).unwrap();
        assert_eq!(img.format, Format::Elf64);
        assert_eq!(img.entry, 0x10_0100);
        assert_eq!(img.segments.len(), 1);
        let seg = &img.segments[0];
        assert_eq!(seg.addr, 0x10_0000);
        assert_eq!(seg.data, vec![0xcc, 0xcc, 0xcc]);
        assert_eq!(seg.zero_len, 0x1000 - 3, "the rest of p_memsz is .bss");
        assert_eq!(seg.perms(), "r-x");
        assert_eq!(img.end(), 0x10_1000);
    }

    #[test]
    fn elf_bss_is_zeroed_in_guest_memory() {
        let bytes = elf64(0x1000, 0x1000, &[0xaa; 4], 64);
        let img = parse(&bytes, 0).unwrap();
        let mem = GuestMemory::new(1 << 20).unwrap();
        // Dirty the region first so zeroing is observable.
        mem.write(0x1000, &[0xff; 64]).unwrap();
        img.load_into(&mem).unwrap();
        assert_eq!(mem.slice(0x1000, 4).unwrap(), &[0xaa; 4]);
        assert!(mem.slice(0x1004, 60).unwrap().iter().all(|&b| b == 0));
    }

    #[test]
    fn non_x86_elf_is_rejected() {
        let mut bytes = elf64(0, 0, &[0x90], 1);
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        let err = parse(&bytes, 0).unwrap_err();
        assert!(err.to_string().contains("not x86"), "{err}");
    }

    #[test]
    fn big_endian_elf_is_rejected() {
        let mut bytes = elf64(0, 0, &[0x90], 1);
        bytes[5] = 2; // ELFDATA2MSB
        assert!(parse(&bytes, 0)
            .unwrap_err()
            .to_string()
            .contains("little-endian"));
    }

    #[test]
    fn truncated_elf_is_an_error_not_a_panic() {
        let bytes = elf64(0x1000, 0x1000, &[0x90; 8], 8);
        for cut in [4, 20, 40, 64, 100] {
            let err = parse(&bytes[..cut], 0);
            assert!(err.is_err(), "a {cut}-byte ELF should not parse");
        }
    }

    #[test]
    fn segment_claiming_more_file_than_memory_is_rejected() {
        let mut bytes = elf64(0x1000, 0x1000, &[0x90; 8], 8);
        // p_memsz = 1 while p_filesz = 8.
        bytes[64 + 40..64 + 48].copy_from_slice(&1u64.to_le_bytes());
        let err = parse(&bytes, 0).unwrap_err();
        assert!(err.to_string().contains("in the file but only"), "{err}");
    }

    #[test]
    fn elf_with_no_loadable_segments_is_rejected() {
        let mut bytes = elf64(0x1000, 0x1000, &[0x90], 1);
        bytes[64..68].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        let err = parse(&bytes, 0).unwrap_err();
        assert!(err.to_string().contains("no PT_LOAD"), "{err}");
    }

    #[test]
    fn a_segment_pointing_outside_the_file_is_rejected() {
        let mut bytes = elf64(0x1000, 0x1000, &[0x90; 8], 8);
        // p_offset far past the end.
        bytes[64 + 8..64 + 16].copy_from_slice(&0xffff_0000u64.to_le_bytes());
        assert!(parse(&bytes, 0).is_err());
    }

    #[test]
    fn elf32_is_parsed_too() {
        let phoff = 52usize;
        let content_off = 96usize;
        let data = [0xeb, 0xfe]; // jmp $
        let mut b = vec![0u8; content_off + data.len()];
        b[..4].copy_from_slice(ELF_MAGIC);
        b[4] = ELFCLASS32;
        b[5] = ELFDATA2LSB;
        b[18..20].copy_from_slice(&EM_386.to_le_bytes());
        b[24..28].copy_from_slice(&0x2000u32.to_le_bytes()); // e_entry
        b[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
        b[42..44].copy_from_slice(&32u16.to_le_bytes());
        b[44..46].copy_from_slice(&1u16.to_le_bytes());
        b[phoff..phoff + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[phoff + 4..phoff + 8].copy_from_slice(&(content_off as u32).to_le_bytes());
        b[phoff + 8..phoff + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        b[phoff + 12..phoff + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        b[phoff + 16..phoff + 20].copy_from_slice(&2u32.to_le_bytes());
        b[phoff + 20..phoff + 24].copy_from_slice(&2u32.to_le_bytes());
        b[phoff + 24..phoff + 28].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        b[content_off..].copy_from_slice(&data);

        let img = parse(&b, 0).unwrap();
        assert_eq!(img.format, Format::Elf32);
        assert_eq!(img.entry, 0x2000);
        assert_eq!(img.segments[0].addr, 0x2000);
        assert_eq!(img.segments[0].data, data.to_vec());
    }
}
