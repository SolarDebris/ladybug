//! Linux `ioctl()` request-number encoding, plus thin wrappers around the raw
//! syscall.
//!
//! The kernel packs four fields into the 32-bit request number:
//!
//! ```text
//!  31 30 29                16 15            8 7             0
//! +-----+--------------------+---------------+---------------+
//! | dir |        size        |     type      |      nr       |
//! +-----+--------------------+---------------+---------------+
//! ```
//!
//! This is the `asm-generic` layout, which is what x86 uses. We encode the
//! numbers ourselves instead of pulling in a bindgen'd header so that the KVM
//! ABI we speak is visible in the source and reviewable.

use std::io;
use std::os::unix::io::RawFd;

pub const IOC_NRBITS: u32 = 8;
pub const IOC_TYPEBITS: u32 = 8;
pub const IOC_SIZEBITS: u32 = 14;

pub const IOC_NRSHIFT: u32 = 0;
pub const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
pub const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
pub const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

pub const IOC_NONE: u32 = 0;
pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;

/// Encode a request number from its four fields.
pub const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u64 {
    ((dir << IOC_DIRSHIFT)
        | (ty << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | (size << IOC_SIZESHIFT)) as u64
}

/// `_IO(ty, nr)` -- no payload.
pub const fn io(ty: u32, nr: u32) -> u64 {
    ioc(IOC_NONE, ty, nr, 0)
}

/// `_IOR(ty, nr, T)` -- kernel writes a `T` back to userspace.
pub const fn ior(ty: u32, nr: u32, size: u32) -> u64 {
    ioc(IOC_READ, ty, nr, size)
}

/// `_IOW(ty, nr, T)` -- userspace passes a `T` down.
pub const fn iow(ty: u32, nr: u32, size: u32) -> u64 {
    ioc(IOC_WRITE, ty, nr, size)
}

/// `_IOWR(ty, nr, T)` -- `T` is both input and output.
pub const fn iowr(ty: u32, nr: u32, size: u32) -> u64 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

/// `ioctl(fd, req)` with no argument. Returns the kernel's non-negative result.
pub fn ioctl(fd: RawFd, req: u64) -> io::Result<i32> {
    // SAFETY: `req` takes no argument, so nothing is dereferenced.
    let r = unsafe { libc::ioctl(fd, req as _) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `ioctl(fd, req, arg)` where `arg` is passed by value (an integer).
pub fn ioctl_val(fd: RawFd, req: u64, arg: u64) -> io::Result<i32> {
    // SAFETY: the request numbers we use with this helper take an integer
    // argument, not a pointer.
    let r = unsafe { libc::ioctl(fd, req as _, arg) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `ioctl(fd, req, &mut arg)` where the kernel reads and/or writes `*arg`.
///
/// # Safety
/// `req` must be the request number whose payload type is `T`; otherwise the
/// kernel will read or write past the end of `arg`.
pub unsafe fn ioctl_ref<T>(fd: RawFd, req: u64, arg: &mut T) -> io::Result<i32> {
    let r = libc::ioctl(fd, req as _, arg as *mut T);
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `ioctl(fd, req, ptr)` for variable-length payloads (`kvm_cpuid2`, `kvm_msrs`).
///
/// # Safety
/// `ptr` must point to a correctly initialised payload for `req`, including
/// however many trailing array entries its count field claims.
pub unsafe fn ioctl_ptr(fd: RawFd, req: u64, ptr: *mut libc::c_void) -> io::Result<i32> {
    let r = libc::ioctl(fd, req as _, ptr);
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-checked against the numbers the kernel actually computes for
    // `linux/kvm.h` on x86_64. If these drift, every ioctl in the crate is
    // talking to the wrong handler.
    #[test]
    fn known_request_numbers() {
        const KVMIO: u32 = 0xAE;
        // _IO(KVMIO, 0x00)
        assert_eq!(io(KVMIO, 0x00), 0xAE00);
        // _IO(KVMIO, 0x01) -- KVM_CREATE_VM
        assert_eq!(io(KVMIO, 0x01), 0xAE01);
        // _IOW(KVMIO, 0x46, struct kvm_userspace_memory_region) -- 32 bytes
        assert_eq!(iow(KVMIO, 0x46, 32), 0x4020_AE46);
        // _IOR(KVMIO, 0x81, struct kvm_regs) -- 144 bytes
        assert_eq!(ior(KVMIO, 0x81, 144), 0x8090_AE81);
        // _IOW(KVMIO, 0x82, struct kvm_regs)
        assert_eq!(iow(KVMIO, 0x82, 144), 0x4090_AE82);
        // _IOWR(KVMIO, 0x05, struct kvm_cpuid2) -- 8 byte header
        assert_eq!(iowr(KVMIO, 0x05, 8), 0xC008_AE05);
    }

    #[test]
    fn field_shifts_match_asm_generic() {
        assert_eq!(IOC_TYPESHIFT, 8);
        assert_eq!(IOC_SIZESHIFT, 16);
        assert_eq!(IOC_DIRSHIFT, 30);
    }
}
