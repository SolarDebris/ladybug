//! The KVM ABI for x86_64, transcribed from `include/uapi/linux/kvm.h`.
//!
//! These are hand-written `extern struct`s rather than a `@cImport` of the
//! kernel headers, so that ladybug builds and cross-compiles with no libc and
//! no kernel headers present. The risk that buys -- a struct drifting from what
//! the kernel expects -- is bought back by `abi_verify.zig`, which `@cImport`s
//! the real headers and asserts every size, offset and ioctl number here
//! matches. `zig build test` runs it automatically wherever the headers exist.
//!
//! Getting a size wrong is not a cosmetic bug: the ioctl request number encodes
//! `@sizeOf` of its payload, so a wrong struct silently produces a request
//! number the kernel does not recognise, or worse, one it recognises as
//! something else.

const std = @import("std");
const IOCTL = std.os.linux.IOCTL;

/// The `'K'`-ish type byte every KVM ioctl carries.
pub const KVMIO: u8 = 0xAE;

/// The only API version the stable ABI has ever reported.
pub const API_VERSION: i32 = 12;

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

pub const kvm_userspace_memory_region = extern struct {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
};

pub const MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const MEM_READONLY: u32 = 1 << 1;

pub const kvm_regs = extern struct {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
};

pub const kvm_segment = extern struct {
    base: u64,
    limit: u32,
    selector: u16,
    type: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
};

pub const kvm_dtable = extern struct {
    base: u64,
    limit: u16,
    padding: [3]u16,
};

pub const NR_INTERRUPTS: usize = 256;

pub const kvm_sregs = extern struct {
    cs: kvm_segment,
    ds: kvm_segment,
    es: kvm_segment,
    fs: kvm_segment,
    gs: kvm_segment,
    ss: kvm_segment,
    tr: kvm_segment,
    ldt: kvm_segment,
    gdt: kvm_dtable,
    idt: kvm_dtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [std.math.divCeil(usize, NR_INTERRUPTS, 64) catch unreachable]u64,
};

pub const kvm_translation = extern struct {
    linear_address: u64,
    physical_address: u64,
    valid: u8,
    writeable: u8,
    usermode: u8,
    pad: [5]u8,
};

pub const kvm_guest_debug_arch = extern struct {
    debugreg: [8]u64,
};

pub const kvm_guest_debug = extern struct {
    control: u32,
    pad: u32,
    arch: kvm_guest_debug_arch,
};

pub const kvm_pit_config = extern struct {
    flags: u32,
    pad: [15]u32,
};

pub const kvm_cpuid_entry2 = extern struct {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [3]u32,
};

/// Header of the variable-length `kvm_cpuid2`; `nent` entries follow in memory.
pub const kvm_cpuid2 = extern struct {
    nent: u32,
    padding: u32,
};

pub const kvm_msr_entry = extern struct {
    index: u32,
    reserved: u32,
    data: u64,
};

/// Header of the variable-length `kvm_msrs`; `nmsrs` entries follow in memory.
pub const kvm_msrs = extern struct {
    nmsrs: u32,
    pad: u32,
};

/// The guest's own debug registers (not the ones `kvm_guest_debug` plants).
/// The x87, MXCSR and the XMM registers (FXSAVE's layout, in pieces).
pub const kvm_fpu = extern struct {
    /// ST(0)-ST(7), 10 bytes used of each 16.
    fpr: [8][16]u8,
    fcw: u16,
    fsw: u16,
    /// The abridged tag word: a bit per physical register, 1 if in use.
    ftwx: u8,
    pad1: u8,
    last_opcode: u16,
    last_ip: u64,
    last_dp: u64,
    xmm: [16][16]u8,
    mxcsr: u32,
    pad2: u32,
};

/// The XSAVE area in its standard format: FXSAVE's 512 bytes first.
pub const kvm_xsave = extern struct {
    region: [1024]u32,
};

pub const kvm_debugregs = extern struct {
    db: [4]u64,
    dr6: u64,
    dr7: u64,
    flags: u64,
    reserved: [9]u64,
};

// ---------------------------------------------------------------------------
// ioctls
//
// `IOCTL.IOR`/`IOW`/`IOWR` take the payload *type* and fold `@sizeOf` into the
// request number at comptime, so these cannot drift from the structs above the
// way a hand-encoded size could.
// ---------------------------------------------------------------------------

// On the /dev/kvm system fd.
pub const GET_API_VERSION = IOCTL.IO(KVMIO, 0x00);
pub const CREATE_VM = IOCTL.IO(KVMIO, 0x01);
pub const CHECK_EXTENSION = IOCTL.IO(KVMIO, 0x03);
pub const GET_VCPU_MMAP_SIZE = IOCTL.IO(KVMIO, 0x04);
pub const GET_SUPPORTED_CPUID = IOCTL.IOWR(KVMIO, 0x05, kvm_cpuid2);

// On a VM fd.
pub const CREATE_VCPU = IOCTL.IO(KVMIO, 0x41);
pub const SET_USER_MEMORY_REGION = IOCTL.IOW(KVMIO, 0x46, kvm_userspace_memory_region);
pub const SET_TSS_ADDR = IOCTL.IO(KVMIO, 0x47);
pub const SET_IDENTITY_MAP_ADDR = IOCTL.IOW(KVMIO, 0x48, u64);
pub const CREATE_IRQCHIP = IOCTL.IO(KVMIO, 0x60);
pub const CREATE_PIT2 = IOCTL.IOW(KVMIO, 0x77, kvm_pit_config);

// On a vCPU fd.
pub const RUN = IOCTL.IO(KVMIO, 0x80);
pub const GET_REGS = IOCTL.IOR(KVMIO, 0x81, kvm_regs);
pub const SET_REGS = IOCTL.IOW(KVMIO, 0x82, kvm_regs);
pub const GET_SREGS = IOCTL.IOR(KVMIO, 0x83, kvm_sregs);
pub const SET_SREGS = IOCTL.IOW(KVMIO, 0x84, kvm_sregs);
pub const TRANSLATE = IOCTL.IOWR(KVMIO, 0x85, kvm_translation);
pub const INTERRUPT = IOCTL.IOW(KVMIO, 0x86, u32);
pub const GET_MSRS = IOCTL.IOWR(KVMIO, 0x88, kvm_msrs);
pub const SET_MSRS = IOCTL.IOW(KVMIO, 0x89, kvm_msrs);
pub const SET_CPUID2 = IOCTL.IOW(KVMIO, 0x90, kvm_cpuid2);
pub const SET_GUEST_DEBUG = IOCTL.IOW(KVMIO, 0x9b, kvm_guest_debug);
pub const GET_FPU = IOCTL.IOR(KVMIO, 0x8c, kvm_fpu);
pub const GET_XSAVE = IOCTL.IOR(KVMIO, 0xa4, kvm_xsave);
pub const SET_FPU = IOCTL.IOW(KVMIO, 0x8d, kvm_fpu);
pub const GET_DEBUGREGS = IOCTL.IOR(KVMIO, 0xa1, kvm_debugregs);
pub const SET_DEBUGREGS = IOCTL.IOW(KVMIO, 0xa2, kvm_debugregs);

// ---------------------------------------------------------------------------
// Capabilities (CHECK_EXTENSION)
// ---------------------------------------------------------------------------

pub const CAP = struct {
    pub const IRQCHIP: u32 = 0;
    pub const HLT: u32 = 1;
    pub const USER_MEMORY: u32 = 3;
    pub const SET_TSS_ADDR: u32 = 4;
    pub const EXT_CPUID: u32 = 7;
    pub const NR_VCPUS: u32 = 9;
    pub const NR_MEMSLOTS: u32 = 10;
    pub const MP_STATE: u32 = 14;
    pub const SET_GUEST_DEBUG: u32 = 23;
    pub const XSAVE: u32 = 42;
    pub const MAX_VCPUS: u32 = 66;
    pub const IMMEDIATE_EXIT: u32 = 136;
};

// ---------------------------------------------------------------------------
// Exit reasons
// ---------------------------------------------------------------------------

pub const Exit = enum(u32) {
    unknown = 0,
    exception = 1,
    io = 2,
    hypercall = 3,
    debug = 4,
    hlt = 5,
    mmio = 6,
    irq_window_open = 7,
    shutdown = 8,
    fail_entry = 9,
    intr = 10,
    set_tpr = 11,
    tpr_access = 12,
    nmi = 16,
    internal_error = 17,
    system_event = 24,
    _,

    /// A name for diagnostics, including for reasons this build predates.
    pub fn name(self: Exit) []const u8 {
        return switch (self) {
            .unknown => "UNKNOWN",
            .exception => "EXCEPTION",
            .io => "IO",
            .hypercall => "HYPERCALL",
            .debug => "DEBUG",
            .hlt => "HLT",
            .mmio => "MMIO",
            .irq_window_open => "IRQ_WINDOW_OPEN",
            .shutdown => "SHUTDOWN",
            .fail_entry => "FAIL_ENTRY",
            .intr => "INTR",
            .set_tpr => "SET_TPR",
            .tpr_access => "TPR_ACCESS",
            .nmi => "NMI",
            .internal_error => "INTERNAL_ERROR",
            .system_event => "SYSTEM_EVENT",
            _ => "?",
        };
    }
};

pub const IO_IN: u8 = 0;
pub const IO_OUT: u8 = 1;

// ---------------------------------------------------------------------------
// Guest debug control bits
// ---------------------------------------------------------------------------

pub const GUESTDBG = struct {
    pub const ENABLE: u32 = 0x0000_0001;
    pub const SINGLESTEP: u32 = 0x0000_0002;
    pub const USE_SW_BP: u32 = 0x0001_0000;
    pub const USE_HW_BP: u32 = 0x0002_0000;
    pub const INJECT_DB: u32 = 0x0004_0000;
    pub const INJECT_BP: u32 = 0x0008_0000;
};

// ---------------------------------------------------------------------------
// struct kvm_run
//
// Only the fixed head is modelled. Past it is a large union whose layout moves
// between kernel versions, so the arms we care about are read out of the shared
// page at their (stable) offsets instead of being mirrored wholesale.
// ---------------------------------------------------------------------------

pub const kvm_run = extern struct {
    request_interrupt_window: u8,
    immediate_exit: u8,
    padding1: [6]u8,
    exit_reason: Exit,
    ready_for_interrupt_injection: u8,
    if_flag: u8,
    flags: u16,
    cr8: u64,
    apic_base: u64,
};

/// Byte offset of the exit-information union inside `struct kvm_run`.
pub const RUN_UNION_OFFSET: usize = @sizeOf(kvm_run);

pub const RunIo = extern struct {
    direction: u8,
    size: u8,
    port: u16,
    count: u32,
    data_offset: u64,
};

pub const RunMmio = extern struct {
    phys_addr: u64,
    data: [8]u8,
    len: u32,
    is_write: u8,
};

pub const RunDebug = extern struct {
    exception: u32,
    pad: u32,
    pc: u64,
    dr6: u64,
    dr7: u64,
};

pub const RunFailEntry = extern struct {
    hardware_entry_failure_reason: u64,
    cpu: u32,
};

pub const RunInternal = extern struct {
    suberror: u32,
    ndata: u32,
    data: [16]u64,
};

pub const RunSystemEvent = extern struct {
    type: u32,
    ndata: u32,
    data: [16]u64,
};

pub const SYSTEM_EVENT_SHUTDOWN: u32 = 1;
pub const SYSTEM_EVENT_RESET: u32 = 2;
pub const SYSTEM_EVENT_CRASH: u32 = 3;

// ---------------------------------------------------------------------------
// Self-checks that do not need the kernel headers.
//
// `abi_verify.zig` checks these same structs against `linux/kvm.h`; these
// literals are the second opinion, so that a build with no headers available
// still catches a typo in a field list.
// ---------------------------------------------------------------------------

test "structure sizes match the kernel's" {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(32, @sizeOf(kvm_userspace_memory_region));
    try expectEqual(144, @sizeOf(kvm_regs));
    try expectEqual(24, @sizeOf(kvm_segment));
    try expectEqual(16, @sizeOf(kvm_dtable));
    try expectEqual(312, @sizeOf(kvm_sregs));
    try expectEqual(24, @sizeOf(kvm_translation));
    try expectEqual(72, @sizeOf(kvm_guest_debug));
    try expectEqual(64, @sizeOf(kvm_pit_config));
    try expectEqual(40, @sizeOf(kvm_cpuid_entry2));
    try expectEqual(16, @sizeOf(kvm_msr_entry));
    try expectEqual(32, @sizeOf(kvm_run));
}

test "ioctl request numbers are the documented ones" {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(0xAE00, GET_API_VERSION);
    try expectEqual(0xAE01, CREATE_VM);
    try expectEqual(0xAE80, RUN);
    try expectEqual(0x4020_AE46, SET_USER_MEMORY_REGION);
    try expectEqual(0x8090_AE81, GET_REGS);
    try expectEqual(0x4090_AE82, SET_REGS);
    try expectEqual(0x8138_AE83, GET_SREGS);
    try expectEqual(0x4138_AE84, SET_SREGS);
    try expectEqual(0x4008_AE90, SET_CPUID2);
    try expectEqual(0x4048_AE9B, SET_GUEST_DEBUG);
}

test "the kvm_run union arms sit where we expect" {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(32, RUN_UNION_OFFSET);
    try expectEqual(16, @sizeOf(RunIo));
    try expectEqual(24, @sizeOf(RunMmio));
    // mmio.data follows the 8-byte phys_addr, and len follows the 8 data bytes.
    try expectEqual(8, @offsetOf(RunMmio, "data"));
    try expectEqual(16, @offsetOf(RunMmio, "len"));
    // The head's own fields have to land where the C struct puts them.
    try expectEqual(8, @offsetOf(kvm_run, "exit_reason"));
    try expectEqual(16, @offsetOf(kvm_run, "cr8"));
}

test "unknown exit reasons still print something" {
    try std.testing.expectEqualStrings("MMIO", Exit.mmio.name());
    try std.testing.expectEqualStrings("?", @as(Exit, @enumFromInt(9999)).name());
}
