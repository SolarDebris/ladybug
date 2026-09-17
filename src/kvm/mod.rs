//! Safe-ish wrappers over the `/dev/kvm` ioctl interface.
//!
//! Three handles, matching the kernel's three file descriptors:
//!
//! * [`Kvm`]    -- the `/dev/kvm` system fd: version and capability queries.
//! * [`Vm`]     -- a VM fd: memory slots, in-kernel irqchip, vCPU creation.
//! * [`VCpu`]   -- a vCPU fd plus its mmap'd `struct kvm_run` shared page.

pub mod bindings;
pub mod ioctl;

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

use bindings::*;
use ioctl::{ioctl, ioctl_ptr, ioctl_ref, ioctl_val};

/// Handle on `/dev/kvm`.
pub struct Kvm {
    fd: File,
    vcpu_mmap_size: usize,
}

impl Kvm {
    /// Open `/dev/kvm` and check that the kernel speaks the stable ABI.
    pub fn new() -> io::Result<Self> {
        Self::open_with_path("/dev/kvm")
    }

    pub fn open_with_path(path: &str) -> io::Result<Self> {
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "opening {path}: {e}. Is KVM available (nested virtualisation \
                     enabled, `kvm_intel`/`kvm_amd` loaded) and are you in the `kvm` group?"
                    ),
                )
            })?;
        let kvm = Kvm {
            fd,
            vcpu_mmap_size: 0,
        };

        let version = ioctl(kvm.as_raw_fd(), KVM_GET_API_VERSION)?;
        if version != KVM_API_VERSION {
            return Err(io::Error::other(format!(
                "unexpected KVM API version {version} (expected {KVM_API_VERSION})"
            )));
        }
        let size = ioctl(kvm.as_raw_fd(), KVM_GET_VCPU_MMAP_SIZE)? as usize;
        Ok(Kvm {
            fd: kvm.fd,
            vcpu_mmap_size: size,
        })
    }

    pub fn api_version(&self) -> io::Result<i32> {
        ioctl(self.as_raw_fd(), KVM_GET_API_VERSION)
    }

    /// `KVM_CHECK_EXTENSION`: 0 means unsupported, otherwise a cap-specific value.
    pub fn check_extension(&self, cap: u64) -> i32 {
        ioctl_val(self.as_raw_fd(), KVM_CHECK_EXTENSION, cap).unwrap_or(0)
    }

    /// Size of the `struct kvm_run` mapping shared with each vCPU.
    pub fn vcpu_mmap_size(&self) -> usize {
        self.vcpu_mmap_size
    }

    /// `KVM_GET_SUPPORTED_CPUID`: the host CPUID leaves KVM will let a guest see.
    ///
    /// `hint` is where the buffer starts. When it is too small the kernel
    /// returns `E2BIG` after writing the count it needs into `nent`, so the
    /// call is retried at that size.
    pub fn supported_cpuid(&self, hint: usize) -> io::Result<Vec<kvm_cpuid_entry2>> {
        let mut capacity = hint.max(1);
        for _ in 0..4 {
            let mut buf = CpuidBuffer::new(capacity);
            buf.set_nent(capacity as u32);
            // SAFETY: the buffer is laid out as a kvm_cpuid2 with `capacity`
            // trailing entries, which is what nent claims.
            let r =
                unsafe { ioctl_ptr(self.as_raw_fd(), KVM_GET_SUPPORTED_CPUID, buf.as_mut_ptr()) };
            match r {
                Ok(_) => return Ok(buf.entries().to_vec()),
                Err(e) if e.raw_os_error() == Some(libc::E2BIG) => {
                    let needed = buf.raw_nent() as usize;
                    capacity = if needed > capacity {
                        needed
                    } else {
                        capacity * 2
                    };
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other(
            "KVM_GET_SUPPORTED_CPUID kept reporting E2BIG however much room it was given",
        ))
    }

    /// `KVM_CREATE_VM`.
    pub fn create_vm(&self) -> io::Result<Vm> {
        let raw = ioctl(self.as_raw_fd(), KVM_CREATE_VM)?;
        // SAFETY: the kernel just handed us this descriptor and nothing else
        // owns it.
        let fd = unsafe { File::from_raw_fd(raw) };
        Ok(Vm {
            fd,
            vcpu_mmap_size: self.vcpu_mmap_size,
        })
    }
}

impl AsRawFd for Kvm {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// A virtual machine.
pub struct Vm {
    fd: File,
    vcpu_mmap_size: usize,
}

impl Vm {
    /// Register a host memory range as guest physical memory.
    ///
    /// # Safety
    /// `userspace_addr` must stay mapped, writable, and untouched by anything
    /// that would move it for as long as the slot is registered.
    pub unsafe fn set_user_memory_region(
        &self,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: u64,
        userspace_addr: u64,
        flags: u32,
    ) -> io::Result<()> {
        let mut region = kvm_userspace_memory_region {
            slot,
            flags,
            guest_phys_addr,
            memory_size,
            userspace_addr,
        };
        ioctl_ref(self.as_raw_fd(), KVM_SET_USER_MEMORY_REGION, &mut region)?;
        Ok(())
    }

    /// Where the kernel may place the 3-page TSS it needs on Intel hosts that
    /// lack unrestricted guest mode. Must not overlap guest RAM.
    pub fn set_tss_addr(&self, addr: u64) -> io::Result<()> {
        ioctl_val(self.as_raw_fd(), KVM_SET_TSS_ADDR, addr)?;
        Ok(())
    }

    /// Where the kernel may place its identity-map page table, same caveat.
    pub fn set_identity_map_addr(&self, addr: u64) -> io::Result<()> {
        let mut a = addr;
        // SAFETY: this ioctl's payload is a single __u64.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_SET_IDENTITY_MAP_ADDR, &mut a)? };
        Ok(())
    }

    /// Create the in-kernel PIC and IOAPIC.
    pub fn create_irqchip(&self) -> io::Result<()> {
        ioctl(self.as_raw_fd(), KVM_CREATE_IRQCHIP)?;
        Ok(())
    }

    /// Create the in-kernel PIT.
    pub fn create_pit2(&self) -> io::Result<()> {
        let mut cfg = kvm_pit_config::default();
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_CREATE_PIT2, &mut cfg)? };
        Ok(())
    }

    /// `KVM_CREATE_VCPU` and mmap its shared run page.
    pub fn create_vcpu(&self, id: u64) -> io::Result<VCpu> {
        let raw = ioctl_val(self.as_raw_fd(), KVM_CREATE_VCPU, id)?;
        // SAFETY: fresh descriptor from the kernel, solely owned here.
        let fd = unsafe { File::from_raw_fd(raw) };
        VCpu::new(fd, id, self.vcpu_mmap_size)
    }
}

impl AsRawFd for Vm {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// A virtual CPU and its shared `struct kvm_run` page.
pub struct VCpu {
    fd: File,
    id: u64,
    run: *mut u8,
    run_size: usize,
}

impl VCpu {
    fn new(fd: File, id: u64, run_size: usize) -> io::Result<Self> {
        if run_size == 0 {
            return Err(io::Error::other("KVM reported a zero-sized vcpu mmap"));
        }
        // SAFETY: mapping the vCPU fd at offset 0 for the size the kernel told
        // us to use is exactly the documented protocol.
        let run = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                run_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if run == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(VCpu {
            fd,
            id,
            run: run as *mut u8,
            run_size,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    fn header(&self) -> &kvm_run_header {
        // SAFETY: the mapping is at least one page, so the 32-byte header is
        // always inside it, and it is correctly aligned by mmap.
        unsafe { &*(self.run as *const kvm_run_header) }
    }

    fn header_mut(&mut self) -> &mut kvm_run_header {
        // SAFETY: see `header`.
        unsafe { &mut *(self.run as *mut kvm_run_header) }
    }

    pub fn exit_reason(&self) -> u32 {
        self.header().exit_reason
    }

    pub fn ready_for_interrupt_injection(&self) -> bool {
        self.header().ready_for_interrupt_injection != 0
    }

    /// Ask KVM to leave the guest at the next opportunity. Safe to set from
    /// another thread (e.g. a Ctrl-C handler) while the vCPU is running.
    pub fn set_immediate_exit(&mut self, on: bool) {
        self.header_mut().immediate_exit = on as u8;
    }

    /// Read one arm of the exit-information union.
    ///
    /// # Safety
    /// Only valid for the arm matching the current `exit_reason`.
    unsafe fn union_arm<T: Copy>(&self) -> T {
        debug_assert!(KVM_RUN_UNION_OFFSET + std::mem::size_of::<T>() <= self.run_size);
        std::ptr::read_unaligned(self.run.add(KVM_RUN_UNION_OFFSET) as *const T)
    }

    pub fn io_exit(&self) -> KvmRunIo {
        // SAFETY: caller checks exit_reason == KVM_EXIT_IO; reading the wrong
        // arm yields garbage but cannot read out of bounds (see debug_assert).
        unsafe { self.union_arm::<KvmRunIo>() }
    }

    pub fn mmio_exit(&self) -> KvmRunMmio {
        // SAFETY: as above, for KVM_EXIT_MMIO.
        unsafe { self.union_arm::<KvmRunMmio>() }
    }

    pub fn debug_exit(&self) -> KvmRunDebug {
        // SAFETY: as above, for KVM_EXIT_DEBUG.
        unsafe { self.union_arm::<KvmRunDebug>() }
    }

    pub fn fail_entry(&self) -> KvmRunFailEntry {
        // SAFETY: as above, for KVM_EXIT_FAIL_ENTRY.
        unsafe { self.union_arm::<KvmRunFailEntry>() }
    }

    pub fn internal_error(&self) -> KvmRunInternal {
        // SAFETY: as above, for KVM_EXIT_INTERNAL_ERROR.
        unsafe { self.union_arm::<KvmRunInternal>() }
    }

    pub fn system_event(&self) -> KvmRunSystemEvent {
        // SAFETY: as above, for KVM_EXIT_SYSTEM_EVENT.
        unsafe { self.union_arm::<KvmRunSystemEvent>() }
    }

    /// The PIO data buffer that `kvm_run.io.data_offset` points at.
    pub fn io_data(&self, io: &KvmRunIo) -> io::Result<&[u8]> {
        let off = io.data_offset as usize;
        let len = io.size as usize * io.count as usize;
        if off.checked_add(len).is_none_or(|end| end > self.run_size) {
            return Err(io::Error::other(
                "PIO data buffer outside the kvm_run mapping",
            ));
        }
        // SAFETY: bounds checked against the mapping length just above.
        Ok(unsafe { std::slice::from_raw_parts(self.run.add(off), len) })
    }

    /// Mutable view of the same buffer, for satisfying an IN.
    pub fn io_data_mut(&mut self, io: &KvmRunIo) -> io::Result<&mut [u8]> {
        let off = io.data_offset as usize;
        let len = io.size as usize * io.count as usize;
        if off.checked_add(len).is_none_or(|end| end > self.run_size) {
            return Err(io::Error::other(
                "PIO data buffer outside the kvm_run mapping",
            ));
        }
        // SAFETY: bounds checked against the mapping length just above.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.run.add(off), len) })
    }

    /// Write back the data an MMIO read produced.
    pub fn set_mmio_data(&mut self, data: &[u8]) {
        let len = data.len().min(8);
        // SAFETY: mmio.data lives at union offset + 8 and is 8 bytes long,
        // comfortably inside the one-page-minimum mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.run.add(KVM_RUN_UNION_OFFSET + 8),
                len,
            );
        }
    }

    /// Enter the guest. Returns once the vCPU exits; inspect [`Self::exit_reason`].
    pub fn run(&mut self) -> io::Result<()> {
        match ioctl(self.as_raw_fd(), KVM_RUN) {
            Ok(_) => Ok(()),
            // KVM_RUN reports an interrupted entry as -EINTR with the exit
            // reason already set to KVM_EXIT_INTR; that is a normal exit.
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn get_regs(&self) -> io::Result<kvm_regs> {
        let mut regs = kvm_regs::default();
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_GET_REGS, &mut regs)? };
        Ok(regs)
    }

    pub fn set_regs(&self, regs: &kvm_regs) -> io::Result<()> {
        let mut regs = *regs;
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_SET_REGS, &mut regs)? };
        Ok(())
    }

    pub fn get_sregs(&self) -> io::Result<kvm_sregs> {
        let mut sregs = kvm_sregs::default();
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_GET_SREGS, &mut sregs)? };
        Ok(sregs)
    }

    pub fn set_sregs(&self, sregs: &kvm_sregs) -> io::Result<()> {
        let mut sregs = *sregs;
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_SET_SREGS, &mut sregs)? };
        Ok(())
    }

    /// Configure single-stepping and hardware/software breakpoints.
    pub fn set_guest_debug(&self, control: u32, debugreg: [u64; 8]) -> io::Result<()> {
        let mut dbg = kvm_guest_debug {
            control,
            pad: 0,
            arch: kvm_guest_debug_arch { debugreg },
        };
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_SET_GUEST_DEBUG, &mut dbg)? };
        Ok(())
    }

    /// Walk the guest's own page tables: virtual address -> physical address.
    pub fn translate(&self, gva: u64) -> io::Result<kvm_translation> {
        let mut t = kvm_translation {
            linear_address: gva,
            ..Default::default()
        };
        // SAFETY: payload type matches the request number.
        unsafe { ioctl_ref(self.as_raw_fd(), KVM_TRANSLATE, &mut t)? };
        Ok(t)
    }

    /// `KVM_SET_CPUID2`: decide what CPUID leaves the guest sees.
    pub fn set_cpuid2(&self, entries: &[kvm_cpuid_entry2]) -> io::Result<()> {
        let mut buf = CpuidBuffer::new(entries.len());
        buf.set_nent(entries.len() as u32);
        buf.entries_mut().copy_from_slice(entries);
        // SAFETY: the buffer is a kvm_cpuid2 with exactly nent trailing entries.
        unsafe { ioctl_ptr(self.as_raw_fd(), KVM_SET_CPUID2, buf.as_mut_ptr())? };
        Ok(())
    }

    /// `KVM_SET_MSRS`. Returns the number of MSRs the kernel accepted.
    pub fn set_msrs(&self, entries: &[kvm_msr_entry]) -> io::Result<usize> {
        let mut buf = MsrBuffer::new(entries);
        // SAFETY: the buffer is a kvm_msrs with exactly nmsrs trailing entries.
        let n = unsafe { ioctl_ptr(self.as_raw_fd(), KVM_SET_MSRS, buf.as_mut_ptr())? };
        Ok(n as usize)
    }

    /// `KVM_GET_MSRS` for the given indices, in the same order.
    pub fn get_msrs(&self, indices: &[u32]) -> io::Result<Vec<kvm_msr_entry>> {
        let entries: Vec<kvm_msr_entry> = indices
            .iter()
            .map(|&index| kvm_msr_entry {
                index,
                reserved: 0,
                data: 0,
            })
            .collect();
        let mut buf = MsrBuffer::new(&entries);
        // SAFETY: as above.
        unsafe { ioctl_ptr(self.as_raw_fd(), KVM_GET_MSRS, buf.as_mut_ptr())? };
        Ok(buf.entries().to_vec())
    }
}

impl AsRawFd for VCpu {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Drop for VCpu {
    fn drop(&mut self) {
        if !self.run.is_null() {
            // SAFETY: we mapped exactly this pointer and length in `new`.
            unsafe { libc::munmap(self.run as *mut libc::c_void, self.run_size) };
        }
    }
}

// A vCPU handle is not `Sync` (the run page is shared mutable state) but it can
// be moved to the thread that will drive it.
unsafe impl Send for VCpu {}

// ---------------------------------------------------------------------------
// Variable-length ioctl payload helpers
// ---------------------------------------------------------------------------

/// Backing store for a `struct kvm_cpuid2` plus its trailing entry array.
struct CpuidBuffer {
    bytes: Vec<u8>,
    capacity: usize,
}

impl CpuidBuffer {
    const HEADER: usize = std::mem::size_of::<kvm_cpuid2_header>();
    const ENTRY: usize = std::mem::size_of::<kvm_cpuid_entry2>();

    fn new(capacity: usize) -> Self {
        CpuidBuffer {
            bytes: vec![0u8; Self::HEADER + capacity * Self::ENTRY],
            capacity,
        }
    }

    fn set_nent(&mut self, nent: u32) {
        self.bytes[..4].copy_from_slice(&nent.to_ne_bytes());
    }

    /// The count field as the kernel left it, unclamped. After `E2BIG` this is
    /// how many entries it wants.
    fn raw_nent(&self) -> u32 {
        u32::from_ne_bytes(self.bytes[..4].try_into().unwrap())
    }

    fn nent(&self) -> usize {
        (self.raw_nent() as usize).min(self.capacity)
    }

    fn entries(&self) -> &[kvm_cpuid_entry2] {
        // SAFETY: the tail of the allocation is `capacity` entries of plain
        // integers; nent is clamped to capacity above.
        unsafe {
            std::slice::from_raw_parts(
                self.bytes.as_ptr().add(Self::HEADER) as *const kvm_cpuid_entry2,
                self.nent(),
            )
        }
    }

    fn entries_mut(&mut self) -> &mut [kvm_cpuid_entry2] {
        let n = self.nent();
        // SAFETY: see `entries`.
        unsafe {
            std::slice::from_raw_parts_mut(
                self.bytes.as_mut_ptr().add(Self::HEADER) as *mut kvm_cpuid_entry2,
                n,
            )
        }
    }

    fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        self.bytes.as_mut_ptr() as *mut libc::c_void
    }
}

/// Backing store for a `struct kvm_msrs` plus its trailing entry array.
struct MsrBuffer {
    bytes: Vec<u8>,
    count: usize,
}

impl MsrBuffer {
    const HEADER: usize = std::mem::size_of::<kvm_msrs_header>();
    const ENTRY: usize = std::mem::size_of::<kvm_msr_entry>();

    fn new(entries: &[kvm_msr_entry]) -> Self {
        let mut bytes = vec![0u8; Self::HEADER + entries.len() * Self::ENTRY];
        bytes[..4].copy_from_slice(&(entries.len() as u32).to_ne_bytes());
        for (i, e) in entries.iter().enumerate() {
            let off = Self::HEADER + i * Self::ENTRY;
            bytes[off..off + 4].copy_from_slice(&e.index.to_ne_bytes());
            bytes[off + 8..off + 16].copy_from_slice(&e.data.to_ne_bytes());
        }
        MsrBuffer {
            bytes,
            count: entries.len(),
        }
    }

    fn entries(&self) -> &[kvm_msr_entry] {
        // SAFETY: the tail of the allocation holds exactly `count` entries.
        unsafe {
            std::slice::from_raw_parts(
                self.bytes.as_ptr().add(Self::HEADER) as *const kvm_msr_entry,
                self.count,
            )
        }
    }

    fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        self.bytes.as_mut_ptr() as *mut libc::c_void
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_buffer_roundtrip() {
        let mut buf = CpuidBuffer::new(4);
        buf.set_nent(2);
        assert_eq!(buf.nent(), 2);
        buf.entries_mut()[1].function = 0x8000_0001;
        buf.entries_mut()[1].edx = 1 << 29; // long mode
        assert_eq!(buf.entries()[1].function, 0x8000_0001);
        assert_eq!(buf.entries()[0].function, 0);
    }

    #[test]
    fn cpuid_nent_is_clamped_to_capacity() {
        // The kernel writes nent back; a bogus value must not let us build an
        // out-of-bounds slice.
        let mut buf = CpuidBuffer::new(2);
        buf.set_nent(9999);
        assert_eq!(buf.nent(), 2);
        assert_eq!(buf.entries().len(), 2);
    }

    #[test]
    fn raw_nent_is_unclamped_so_e2big_can_be_acted_on() {
        let mut buf = CpuidBuffer::new(2);
        buf.set_nent(37);
        assert_eq!(
            buf.raw_nent(),
            37,
            "the kernel's requested size must survive"
        );
        assert_eq!(buf.nent(), 2, "but slicing still stays in bounds");
    }

    #[test]
    fn msr_buffer_layout() {
        let entries = [
            kvm_msr_entry {
                index: 0xc000_0080,
                reserved: 0,
                data: 0x500,
            },
            kvm_msr_entry {
                index: 0x174,
                reserved: 0,
                data: 0x10,
            },
        ];
        let buf = MsrBuffer::new(&entries);
        assert_eq!(u32::from_ne_bytes(buf.bytes[..4].try_into().unwrap()), 2);
        assert_eq!(buf.entries()[0].index, 0xc000_0080);
        assert_eq!(buf.entries()[0].data, 0x500);
        assert_eq!(buf.entries()[1].index, 0x174);
    }
}
