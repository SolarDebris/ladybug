//! Hand-written KVM ABI for x86_64, transcribed from `include/uapi/linux/kvm.h`.
//!
//! Only the parts ladybug needs are here. Every struct is `#[repr(C)]` and has
//! a size assertion in the test module, because a wrong size silently corrupts
//! the ioctl request number (the size is encoded into it) and the kernel will
//! reject or, worse, misinterpret the call.

#![allow(non_camel_case_types)]

use super::ioctl::{io, ior, iow, iowr};

pub const KVMIO: u32 = 0xAE;

/// The only API version the kernel has ever reported for the stable ABI.
pub const KVM_API_VERSION: i32 = 12;

// ---------------------------------------------------------------------------
// ioctls on /dev/kvm
// ---------------------------------------------------------------------------

pub const KVM_GET_API_VERSION: u64 = io(KVMIO, 0x00);
pub const KVM_CREATE_VM: u64 = io(KVMIO, 0x01);
pub const KVM_CHECK_EXTENSION: u64 = io(KVMIO, 0x03);
pub const KVM_GET_VCPU_MMAP_SIZE: u64 = io(KVMIO, 0x04);
pub const KVM_GET_SUPPORTED_CPUID: u64 = iowr(KVMIO, 0x05, 8);

// ---------------------------------------------------------------------------
// ioctls on a VM fd
// ---------------------------------------------------------------------------

pub const KVM_CREATE_VCPU: u64 = io(KVMIO, 0x41);
pub const KVM_SET_USER_MEMORY_REGION: u64 =
    iow(KVMIO, 0x46, std::mem::size_of::<kvm_userspace_memory_region>() as u32);
pub const KVM_SET_TSS_ADDR: u64 = io(KVMIO, 0x47);
pub const KVM_SET_IDENTITY_MAP_ADDR: u64 = iow(KVMIO, 0x48, 8);
pub const KVM_CREATE_IRQCHIP: u64 = io(KVMIO, 0x60);
pub const KVM_CREATE_PIT2: u64 = iow(KVMIO, 0x77, std::mem::size_of::<kvm_pit_config>() as u32);

// ---------------------------------------------------------------------------
// ioctls on a vCPU fd
// ---------------------------------------------------------------------------

pub const KVM_RUN: u64 = io(KVMIO, 0x80);
pub const KVM_GET_REGS: u64 = ior(KVMIO, 0x81, std::mem::size_of::<kvm_regs>() as u32);
pub const KVM_SET_REGS: u64 = iow(KVMIO, 0x82, std::mem::size_of::<kvm_regs>() as u32);
pub const KVM_GET_SREGS: u64 = ior(KVMIO, 0x83, std::mem::size_of::<kvm_sregs>() as u32);
pub const KVM_SET_SREGS: u64 = iow(KVMIO, 0x84, std::mem::size_of::<kvm_sregs>() as u32);
pub const KVM_TRANSLATE: u64 = iowr(KVMIO, 0x85, std::mem::size_of::<kvm_translation>() as u32);
pub const KVM_INTERRUPT: u64 = iow(KVMIO, 0x86, 4);
pub const KVM_SET_MSRS: u64 = iow(KVMIO, 0x89, 8);
pub const KVM_GET_MSRS: u64 = iowr(KVMIO, 0x88, 8);
pub const KVM_SET_CPUID2: u64 = iow(KVMIO, 0x90, 8);
pub const KVM_SET_GUEST_DEBUG: u64 =
    iow(KVMIO, 0x9b, std::mem::size_of::<kvm_guest_debug>() as u32);

// ---------------------------------------------------------------------------
// Capabilities (KVM_CHECK_EXTENSION)
// ---------------------------------------------------------------------------

pub const KVM_CAP_IRQCHIP: u64 = 0;
pub const KVM_CAP_HLT: u64 = 1;
pub const KVM_CAP_USER_MEMORY: u64 = 3;
pub const KVM_CAP_SET_TSS_ADDR: u64 = 4;
pub const KVM_CAP_EXT_CPUID: u64 = 7;
pub const KVM_CAP_NR_VCPUS: u64 = 9;
pub const KVM_CAP_NR_MEMSLOTS: u64 = 10;
pub const KVM_CAP_MP_STATE: u64 = 14;
pub const KVM_CAP_SET_GUEST_DEBUG: u64 = 23;
pub const KVM_CAP_XSAVE: u64 = 42;
pub const KVM_CAP_MAX_VCPUS: u64 = 66;
pub const KVM_CAP_IMMEDIATE_EXIT: u64 = 136;

// ---------------------------------------------------------------------------
// Exit reasons (kvm_run.exit_reason)
// ---------------------------------------------------------------------------

pub const KVM_EXIT_UNKNOWN: u32 = 0;
pub const KVM_EXIT_EXCEPTION: u32 = 1;
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HYPERCALL: u32 = 3;
pub const KVM_EXIT_DEBUG: u32 = 4;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_SET_TPR: u32 = 11;
pub const KVM_EXIT_TPR_ACCESS: u32 = 12;
pub const KVM_EXIT_NMI: u32 = 16;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;
pub const KVM_EXIT_SYSTEM_EVENT: u32 = 24;

pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

/// Human-readable name for an exit reason, for diagnostics.
pub fn exit_reason_name(reason: u32) -> &'static str {
    match reason {
        KVM_EXIT_UNKNOWN => "UNKNOWN",
        KVM_EXIT_EXCEPTION => "EXCEPTION",
        KVM_EXIT_IO => "IO",
        KVM_EXIT_HYPERCALL => "HYPERCALL",
        KVM_EXIT_DEBUG => "DEBUG",
        KVM_EXIT_HLT => "HLT",
        KVM_EXIT_MMIO => "MMIO",
        KVM_EXIT_IRQ_WINDOW_OPEN => "IRQ_WINDOW_OPEN",
        KVM_EXIT_SHUTDOWN => "SHUTDOWN",
        KVM_EXIT_FAIL_ENTRY => "FAIL_ENTRY",
        KVM_EXIT_INTR => "INTR",
        KVM_EXIT_SET_TPR => "SET_TPR",
        KVM_EXIT_TPR_ACCESS => "TPR_ACCESS",
        KVM_EXIT_NMI => "NMI",
        KVM_EXIT_INTERNAL_ERROR => "INTERNAL_ERROR",
        KVM_EXIT_SYSTEM_EVENT => "SYSTEM_EVENT",
        _ => "?",
    }
}

// ---------------------------------------------------------------------------
// Guest debug control bits (kvm_guest_debug.control)
// ---------------------------------------------------------------------------

pub const KVM_GUESTDBG_ENABLE: u32 = 0x0000_0001;
pub const KVM_GUESTDBG_SINGLESTEP: u32 = 0x0000_0002;
pub const KVM_GUESTDBG_USE_SW_BP: u32 = 0x0001_0000;
pub const KVM_GUESTDBG_USE_HW_BP: u32 = 0x0002_0000;
pub const KVM_GUESTDBG_INJECT_DB: u32 = 0x0004_0000;
pub const KVM_GUESTDBG_INJECT_BP: u32 = 0x0008_0000;

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_userspace_memory_region {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct kvm_regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct kvm_segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct kvm_dtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

pub const KVM_NR_INTERRUPTS: usize = 256;

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct kvm_sregs {
    pub cs: kvm_segment,
    pub ds: kvm_segment,
    pub es: kvm_segment,
    pub fs: kvm_segment,
    pub gs: kvm_segment,
    pub ss: kvm_segment,
    pub tr: kvm_segment,
    pub ldt: kvm_segment,
    pub gdt: kvm_dtable,
    pub idt: kvm_dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; (KVM_NR_INTERRUPTS + 63) / 64],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_translation {
    pub linear_address: u64,
    pub physical_address: u64,
    pub valid: u8,
    pub writeable: u8,
    pub usermode: u8,
    pub pad: [u8; 5],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_guest_debug_arch {
    pub debugreg: [u64; 8],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_guest_debug {
    pub control: u32,
    pub pad: u32,
    pub arch: kvm_guest_debug_arch,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct kvm_pit_config {
    pub flags: u32,
    pub pad: [u32; 15],
}

impl Default for kvm_pit_config {
    fn default() -> Self {
        Self { flags: 0, pad: [0; 15] }
    }
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_cpuid_entry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

/// Header of the variable-length `kvm_cpuid2`; entries follow in memory.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_cpuid2_header {
    pub nent: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_msr_entry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

/// Header of the variable-length `kvm_msrs`; entries follow in memory.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct kvm_msrs_header {
    pub nmsrs: u32,
    pub pad: u32,
}

/// The fixed head of `struct kvm_run`.
///
/// Everything past this point is a large union whose layout shifts between
/// kernel versions, so we stop the struct here and read the arms we care about
/// out of the shared page at their (stable) offsets. See [`KvmRunIo`] and
/// [`KvmRunMmio`]. The mapping itself is `KVM_GET_VCPU_MMAP_SIZE` bytes long,
/// which is always at least a page.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct kvm_run_header {
    pub request_interrupt_window: u8,
    pub immediate_exit: u8,
    pub padding1: [u8; 6],
    pub exit_reason: u32,
    pub ready_for_interrupt_injection: u8,
    pub if_flag: u8,
    pub flags: u16,
    pub cr8: u64,
    pub apic_base: u64,
}

/// Byte offset of the exit-information union inside `struct kvm_run`.
pub const KVM_RUN_UNION_OFFSET: usize = 32;

/// `kvm_run.io` -- the `KVM_EXIT_IO` arm of the union.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunIo {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    pub data_offset: u64,
}

/// `kvm_run.mmio` -- the `KVM_EXIT_MMIO` arm of the union.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunMmio {
    pub phys_addr: u64,
    pub data: [u8; 8],
    pub len: u32,
    pub is_write: u8,
}

/// `kvm_run.debug.arch` -- the `KVM_EXIT_DEBUG` arm of the union.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunDebug {
    pub exception: u32,
    pub pad: u32,
    pub pc: u64,
    pub dr6: u64,
    pub dr7: u64,
}

/// `kvm_run.fail_entry`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunFailEntry {
    pub hardware_entry_failure_reason: u64,
    pub cpu: u32,
}

/// `kvm_run.internal` -- `KVM_EXIT_INTERNAL_ERROR`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunInternal {
    pub suberror: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

/// `kvm_run.system_event`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct KvmRunSystemEvent {
    pub type_: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

pub const KVM_SYSTEM_EVENT_SHUTDOWN: u32 = 1;
pub const KVM_SYSTEM_EVENT_RESET: u32 = 2;
pub const KVM_SYSTEM_EVENT_CRASH: u32 = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    /// Sizes the kernel computes for these structs on x86_64. The ioctl request
    /// numbers embed them, so a mismatch means every call is malformed.
    #[test]
    fn abi_struct_sizes() {
        assert_eq!(size_of::<kvm_userspace_memory_region>(), 32);
        assert_eq!(size_of::<kvm_regs>(), 144);
        assert_eq!(size_of::<kvm_segment>(), 24);
        assert_eq!(size_of::<kvm_dtable>(), 16);
        assert_eq!(size_of::<kvm_sregs>(), 312);
        assert_eq!(size_of::<kvm_translation>(), 24);
        assert_eq!(size_of::<kvm_guest_debug>(), 72);
        assert_eq!(size_of::<kvm_pit_config>(), 64);
        assert_eq!(size_of::<kvm_cpuid_entry2>(), 40);
        assert_eq!(size_of::<kvm_msr_entry>(), 16);
        assert_eq!(size_of::<kvm_run_header>(), KVM_RUN_UNION_OFFSET);
    }

    #[test]
    fn derived_ioctl_numbers() {
        assert_eq!(KVM_GET_API_VERSION, 0xAE00);
        assert_eq!(KVM_CREATE_VM, 0xAE01);
        assert_eq!(KVM_RUN, 0xAE80);
        assert_eq!(KVM_SET_USER_MEMORY_REGION, 0x4020_AE46);
        assert_eq!(KVM_GET_REGS, 0x8090_AE81);
        assert_eq!(KVM_SET_REGS, 0x4090_AE82);
        assert_eq!(KVM_GET_SREGS, 0x8138_AE83);
        assert_eq!(KVM_SET_SREGS, 0x4138_AE84);
        assert_eq!(KVM_SET_CPUID2, 0x4008_AE90);
        assert_eq!(KVM_SET_GUEST_DEBUG, 0x4048_AE9B);
    }

    /// The union arms are read at a fixed offset, so their own layout has to be
    /// exactly what `kvm.h` declares.
    #[test]
    fn union_arm_layout() {
        assert_eq!(size_of::<KvmRunIo>(), 16);
        assert_eq!(size_of::<KvmRunMmio>(), 24);
        // mmio.data sits immediately after the 8-byte phys_addr.
        let m = KvmRunMmio::default();
        let base = &m as *const _ as usize;
        assert_eq!(&m.data as *const _ as usize - base, 8);
        assert_eq!(&m.len as *const _ as usize - base, 16);
    }
}
