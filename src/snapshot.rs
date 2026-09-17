//! VM snapshots: the whole machine state in one file.
//!
//! The point is being able to park a guest at an interesting moment -- just
//! after a decryption stub has unpacked itself, say -- and come back to exactly
//! that state as many times as you like. It is also the foundation for
//! snapshot-and-restore fuzzing.
//!
//! The format is written field by field rather than by dumping structs, so a
//! snapshot stays readable across kernels whose `kvm_sregs` layout differs.

use std::io;

use crate::kvm::bindings::{kvm_dtable, kvm_regs, kvm_segment, kvm_sregs};
use crate::mem::GuestMemory;

pub const MAGIC: &[u8; 8] = b"LDYBSNP\0";
pub const VERSION: u32 = 1;

/// A captured machine state.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub cpu_bits: u32,
    pub regs: kvm_regs,
    pub sregs: kvm_sregs,
    /// `(guest physical address, contents)` for every RAM region.
    pub regions: Vec<(u64, Vec<u8>)>,
}

struct Writer(Vec<u8>);

impl Writer {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn segment(&mut self, s: &kvm_segment) {
        self.u64(s.base);
        self.u32(s.limit);
        self.u16(s.selector);
        for b in [
            s.type_, s.present, s.dpl, s.db, s.s, s.l, s.g, s.avl, s.unusable,
        ] {
            self.u8(b);
        }
    }
    fn dtable(&mut self, d: &kvm_dtable) {
        self.u64(d.base);
        self.u16(d.limit);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.pos + n > self.bytes.len() {
            return Err(io::Error::other(format!(
                "truncated snapshot: wanted {n} bytes at offset {}, file is {} bytes",
                self.pos,
                self.bytes.len()
            )));
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn segment(&mut self) -> io::Result<kvm_segment> {
        Ok(kvm_segment {
            base: self.u64()?,
            limit: self.u32()?,
            selector: self.u16()?,
            type_: self.u8()?,
            present: self.u8()?,
            dpl: self.u8()?,
            db: self.u8()?,
            s: self.u8()?,
            l: self.u8()?,
            g: self.u8()?,
            avl: self.u8()?,
            unusable: self.u8()?,
            padding: 0,
        })
    }
    fn dtable(&mut self) -> io::Result<kvm_dtable> {
        Ok(kvm_dtable {
            base: self.u64()?,
            limit: self.u16()?,
            padding: [0; 3],
        })
    }
}

const GP_REGS: usize = 18;

impl Snapshot {
    /// Serialise to the on-disk representation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.0.extend_from_slice(MAGIC);
        w.u32(VERSION);
        w.u32(self.cpu_bits);

        let r = &self.regs;
        for v in [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rsp, r.rbp, r.r8, r.r9, r.r10, r.r11,
            r.r12, r.r13, r.r14, r.r15, r.rip, r.rflags,
        ] {
            w.u64(v);
        }

        let s = &self.sregs;
        for seg in [&s.cs, &s.ds, &s.es, &s.fs, &s.gs, &s.ss, &s.tr, &s.ldt] {
            w.segment(seg);
        }
        w.dtable(&s.gdt);
        w.dtable(&s.idt);
        for v in [s.cr0, s.cr2, s.cr3, s.cr4, s.cr8, s.efer, s.apic_base] {
            w.u64(v);
        }
        for v in s.interrupt_bitmap {
            w.u64(v);
        }

        w.u32(self.regions.len() as u32);
        for (gpa, data) in &self.regions {
            w.u64(*gpa);
            w.u64(data.len() as u64);
            w.0.extend_from_slice(data);
        }
        w.0
    }

    /// Parse the on-disk representation.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let mut r = Reader { bytes, pos: 0 };
        if r.take(8)? != MAGIC {
            return Err(io::Error::other("not a ladybug snapshot (bad magic)"));
        }
        let version = r.u32()?;
        if version != VERSION {
            return Err(io::Error::other(format!(
                "snapshot version {version}, this build writes {VERSION}"
            )));
        }
        let cpu_bits = r.u32()?;

        let mut gp = [0u64; GP_REGS];
        for slot in gp.iter_mut() {
            *slot = r.u64()?;
        }
        let regs = kvm_regs {
            rax: gp[0],
            rbx: gp[1],
            rcx: gp[2],
            rdx: gp[3],
            rsi: gp[4],
            rdi: gp[5],
            rsp: gp[6],
            rbp: gp[7],
            r8: gp[8],
            r9: gp[9],
            r10: gp[10],
            r11: gp[11],
            r12: gp[12],
            r13: gp[13],
            r14: gp[14],
            r15: gp[15],
            rip: gp[16],
            rflags: gp[17],
        };

        let mut sregs = kvm_sregs {
            cs: r.segment()?,
            ds: r.segment()?,
            es: r.segment()?,
            fs: r.segment()?,
            gs: r.segment()?,
            ss: r.segment()?,
            tr: r.segment()?,
            ldt: r.segment()?,
            gdt: r.dtable()?,
            idt: r.dtable()?,
            ..Default::default()
        };
        sregs.cr0 = r.u64()?;
        sregs.cr2 = r.u64()?;
        sregs.cr3 = r.u64()?;
        sregs.cr4 = r.u64()?;
        sregs.cr8 = r.u64()?;
        sregs.efer = r.u64()?;
        sregs.apic_base = r.u64()?;
        for slot in sregs.interrupt_bitmap.iter_mut() {
            *slot = r.u64()?;
        }

        let count = r.u32()? as usize;
        let mut regions = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            let gpa = r.u64()?;
            let len = r.u64()? as usize;
            regions.push((gpa, r.take(len)?.to_vec()));
        }
        Ok(Snapshot {
            cpu_bits,
            regs,
            sregs,
            regions,
        })
    }

    /// Copy the snapshot's RAM back into `mem`.
    pub fn restore_memory(&self, mem: &GuestMemory) -> io::Result<()> {
        for (gpa, data) in &self.regions {
            mem.write(*gpa, data)?;
        }
        Ok(())
    }

    /// Total bytes of RAM captured.
    pub fn memory_size(&self) -> usize {
        self.regions.iter().map(|(_, d)| d.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Snapshot {
        let mut sregs = kvm_sregs {
            cs: kvm_segment {
                base: 0,
                limit: 0xffff_ffff,
                selector: 0x08,
                type_: 0xb,
                present: 1,
                dpl: 0,
                db: 0,
                s: 1,
                l: 1,
                g: 1,
                avl: 0,
                unusable: 0,
                padding: 0,
            },
            cr0: 0x8005_0033,
            cr3: 0x9000,
            efer: 0x500,
            gdt: kvm_dtable {
                base: 0x500,
                limit: 31,
                padding: [0; 3],
            },
            ..Default::default()
        };
        sregs.interrupt_bitmap[2] = 0xdead;

        Snapshot {
            cpu_bits: 64,
            regs: kvm_regs {
                rax: 1,
                rbx: 2,
                rip: 0x10_0000,
                rflags: 0x202,
                r15: 0xf,
                ..Default::default()
            },
            sregs,
            regions: vec![(0, vec![0xab; 4096]), (0x1_0000_0000, vec![0xcd; 16])],
        }
    }

    #[test]
    fn round_trips_through_bytes() {
        let s = sample();
        let back = Snapshot::from_bytes(&s.to_bytes()).unwrap();
        assert_eq!(back.cpu_bits, 64);
        assert_eq!(back.regs, s.regs);
        assert_eq!(back.sregs, s.sregs);
        assert_eq!(back.regions, s.regions);
    }

    #[test]
    fn segment_details_survive() {
        let back = Snapshot::from_bytes(&sample().to_bytes()).unwrap();
        assert_eq!(back.sregs.cs.l, 1);
        assert_eq!(back.sregs.cs.limit, 0xffff_ffff);
        assert_eq!(back.sregs.cs.selector, 0x08);
        assert_eq!(back.sregs.gdt.limit, 31);
        assert_eq!(back.sregs.interrupt_bitmap[2], 0xdead);
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut b = sample().to_bytes();
        b[0] = b'X';
        assert!(Snapshot::from_bytes(&b)
            .unwrap_err()
            .to_string()
            .contains("bad magic"));
    }

    #[test]
    fn version_mismatch_is_rejected() {
        let mut b = sample().to_bytes();
        b[8..12].copy_from_slice(&99u32.to_le_bytes());
        assert!(Snapshot::from_bytes(&b)
            .unwrap_err()
            .to_string()
            .contains("version 99"));
    }

    #[test]
    fn truncation_is_an_error_not_a_panic() {
        let b = sample().to_bytes();
        for cut in [0, 7, 12, 100, 300, b.len() - 1] {
            assert!(
                Snapshot::from_bytes(&b[..cut]).is_err(),
                "{cut} bytes should not parse"
            );
        }
    }

    #[test]
    fn a_lying_region_count_does_not_allocate_wildly() {
        let s = sample();
        let mut b = s.to_bytes();
        // The region count sits just before the two region records.
        let count_off = b.len() - (8 + 8 + 4096) - (8 + 8 + 16) - 4;
        assert_eq!(
            u32::from_le_bytes(b[count_off..count_off + 4].try_into().unwrap()),
            2
        );
        b[count_off..count_off + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        // Parsing must fail on the missing data rather than reserving for four
        // billion regions up front.
        assert!(Snapshot::from_bytes(&b).is_err());
    }

    #[test]
    fn restores_memory_contents() {
        let mem = GuestMemory::new(1 << 20).unwrap();
        let snap = Snapshot {
            cpu_bits: 64,
            regs: kvm_regs::default(),
            sregs: kvm_sregs::default(),
            regions: vec![(0x1000, b"restored".to_vec())],
        };
        snap.restore_memory(&mem).unwrap();
        assert_eq!(mem.slice(0x1000, 8).unwrap(), b"restored");
        assert_eq!(snap.memory_size(), 8);
    }
}
