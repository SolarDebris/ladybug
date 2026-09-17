//! Guest physical memory: host anonymous mappings handed to KVM as memory slots.

use std::io;

/// Start of the classic PCI/MMIO hole below 4 GiB. RAM is split around it so
/// that guest physical addresses keep their usual meaning; anything the guest
/// touches inside the hole comes back to us as `KVM_EXIT_MMIO`.
pub const MMIO_GAP_START: u64 = 0xd000_0000;
pub const MMIO_GAP_END: u64 = 0x1_0000_0000;

/// One contiguous span of guest RAM backed by a host mapping.
pub struct MemoryRegion {
    pub slot: u32,
    pub guest_phys_addr: u64,
    pub size: usize,
    host_addr: *mut u8,
}

impl MemoryRegion {
    fn new(slot: u32, guest_phys_addr: u64, size: usize) -> io::Result<Self> {
        // SAFETY: a fresh anonymous private mapping; no fd or existing address
        // is involved.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(MemoryRegion {
            slot,
            guest_phys_addr,
            size,
            host_addr: addr as *mut u8,
        })
    }

    pub fn host_addr(&self) -> u64 {
        self.host_addr as u64
    }

    pub fn end(&self) -> u64 {
        self.guest_phys_addr + self.size as u64
    }

    pub fn contains(&self, gpa: u64) -> bool {
        gpa >= self.guest_phys_addr && gpa < self.end()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the mapping is `size` readable bytes and lives as long as
        // `self`. The guest may be writing concurrently, which is why callers
        // must treat what they read as a racy snapshot.
        unsafe { std::slice::from_raw_parts(self.host_addr, self.size) }
    }

    #[allow(clippy::mut_from_ref)]
    fn as_mut_slice(&self) -> &mut [u8] {
        // SAFETY: as above, and the mapping is writable.
        unsafe { std::slice::from_raw_parts_mut(self.host_addr, self.size) }
    }
}

impl Drop for MemoryRegion {
    fn drop(&mut self) {
        // SAFETY: we mapped exactly this pointer and length.
        unsafe { libc::munmap(self.host_addr as *mut libc::c_void, self.size) };
    }
}

// The mapping is owned by this struct and stays put for its whole life.
unsafe impl Send for MemoryRegion {}
unsafe impl Sync for MemoryRegion {}

/// The guest's physical address space.
pub struct GuestMemory {
    regions: Vec<MemoryRegion>,
}

impl GuestMemory {
    /// Allocate `size` bytes of RAM, split around the MMIO hole if needed.
    pub fn new(size: usize) -> io::Result<Self> {
        let mut regions = Vec::new();
        let size = size as u64;
        if size <= MMIO_GAP_START {
            regions.push(MemoryRegion::new(0, 0, size as usize)?);
        } else {
            regions.push(MemoryRegion::new(0, 0, MMIO_GAP_START as usize)?);
            let above = size - MMIO_GAP_START;
            regions.push(MemoryRegion::new(1, MMIO_GAP_END, above as usize)?);
        }
        Ok(GuestMemory { regions })
    }

    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// Total bytes of RAM across all regions.
    pub fn size(&self) -> usize {
        self.regions.iter().map(|r| r.size).sum()
    }

    fn region_for(&self, gpa: u64) -> Option<&MemoryRegion> {
        self.regions.iter().find(|r| r.contains(gpa))
    }

    /// Is `[gpa, gpa+len)` entirely inside one region?
    pub fn is_backed(&self, gpa: u64, len: usize) -> bool {
        match self.region_for(gpa) {
            Some(r) => gpa.saturating_add(len as u64) <= r.end(),
            None => false,
        }
    }

    /// Borrow `[gpa, gpa+len)`. Fails if it leaves a single region -- reads
    /// never silently straddle the MMIO hole.
    pub fn slice(&self, gpa: u64, len: usize) -> io::Result<&[u8]> {
        let r = self.region_for(gpa).ok_or_else(|| unmapped(gpa))?;
        let off = (gpa - r.guest_phys_addr) as usize;
        if off + len > r.size {
            return Err(io::Error::other(format!(
                "guest read at {gpa:#x} (+{len:#x}) runs past the end of the region at {:#x}",
                r.guest_phys_addr
            )));
        }
        Ok(&r.as_slice()[off..off + len])
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> io::Result<()> {
        buf.copy_from_slice(self.slice(gpa, buf.len())?);
        Ok(())
    }

    pub fn write(&self, gpa: u64, data: &[u8]) -> io::Result<()> {
        let r = self.region_for(gpa).ok_or_else(|| unmapped(gpa))?;
        let off = (gpa - r.guest_phys_addr) as usize;
        if off + data.len() > r.size {
            return Err(io::Error::other(format!(
                "guest write at {gpa:#x} (+{:#x}) runs past the end of the region at {:#x}",
                data.len(),
                r.guest_phys_addr
            )));
        }
        r.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_u8(&self, gpa: u64) -> io::Result<u8> {
        Ok(self.slice(gpa, 1)?[0])
    }

    pub fn write_u8(&self, gpa: u64, v: u8) -> io::Result<()> {
        self.write(gpa, &[v])
    }

    pub fn read_u16(&self, gpa: u64) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.slice(gpa, 2)?.try_into().unwrap()))
    }

    pub fn read_u32(&self, gpa: u64) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.slice(gpa, 4)?.try_into().unwrap()))
    }

    pub fn read_u64(&self, gpa: u64) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.slice(gpa, 8)?.try_into().unwrap()))
    }

    pub fn write_u16(&self, gpa: u64, v: u16) -> io::Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }

    pub fn write_u32(&self, gpa: u64, v: u32) -> io::Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }

    pub fn write_u64(&self, gpa: u64, v: u64) -> io::Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }

    /// Read up to `len` bytes, stopping at the end of the containing region.
    /// Handy for dumping around an address without knowing the layout.
    pub fn read_clamped(&self, gpa: u64, len: usize) -> io::Result<Vec<u8>> {
        let r = self.region_for(gpa).ok_or_else(|| unmapped(gpa))?;
        let off = (gpa - r.guest_phys_addr) as usize;
        let n = len.min(r.size - off);
        Ok(r.as_slice()[off..off + n].to_vec())
    }
}

fn unmapped(gpa: u64) -> io::Error {
    io::Error::other(format!(
        "guest physical address {gpa:#x} is not backed by RAM"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_memory_is_one_region() {
        let m = GuestMemory::new(2 * 1024 * 1024).unwrap();
        assert_eq!(m.regions().len(), 1);
        assert_eq!(m.size(), 2 * 1024 * 1024);
        assert_eq!(m.regions()[0].guest_phys_addr, 0);
    }

    #[test]
    fn read_write_roundtrip() {
        let m = GuestMemory::new(1 << 20).unwrap();
        m.write(0x1000, b"ladybug").unwrap();
        let mut buf = [0u8; 7];
        m.read(0x1000, &mut buf).unwrap();
        assert_eq!(&buf, b"ladybug");

        m.write_u64(0x2000, 0xdead_beef_cafe_babe).unwrap();
        assert_eq!(m.read_u64(0x2000).unwrap(), 0xdead_beef_cafe_babe);
        assert_eq!(m.read_u32(0x2000).unwrap(), 0xcafe_babe);
        assert_eq!(m.read_u16(0x2000).unwrap(), 0xbabe);
        assert_eq!(m.read_u8(0x2000).unwrap(), 0xbe);
    }

    #[test]
    fn fresh_memory_is_zeroed() {
        let m = GuestMemory::new(1 << 20).unwrap();
        assert!(m.slice(0, 4096).unwrap().iter().all(|&b| b == 0));
    }

    #[test]
    fn out_of_bounds_is_an_error_not_a_crash() {
        let m = GuestMemory::new(1 << 20).unwrap();
        assert!(m.slice(1 << 20, 1).is_err());
        assert!(m.slice((1 << 20) - 4, 8).is_err());
        assert!(m.write(1 << 21, b"x").is_err());
        assert!(!m.is_backed((1 << 20) - 4, 8));
        assert!(m.is_backed((1 << 20) - 8, 8));
    }

    #[test]
    fn read_clamped_stops_at_the_region_edge() {
        let m = GuestMemory::new(1 << 20).unwrap();
        let v = m.read_clamped((1 << 20) - 16, 64).unwrap();
        assert_eq!(v.len(), 16);
    }

    #[test]
    fn large_memory_is_split_around_the_mmio_hole() {
        // 4 GiB of RAM: everything below the hole, then the remainder above 4 GiB.
        let m = GuestMemory::new(4 << 30).unwrap();
        assert_eq!(m.regions().len(), 2);
        assert_eq!(m.regions()[0].guest_phys_addr, 0);
        assert_eq!(m.regions()[0].end(), MMIO_GAP_START);
        assert_eq!(m.regions()[1].guest_phys_addr, MMIO_GAP_END);
        assert_eq!(m.size(), 4 << 30);
        // The hole itself is not RAM.
        assert!(!m.is_backed(MMIO_GAP_START, 1));
        assert!(m.is_backed(MMIO_GAP_END, 1));
    }
}
