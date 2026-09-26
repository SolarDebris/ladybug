//! The `/dev/kvm` handle: version and capability queries, and VM creation.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const Allocator = std.mem.Allocator;

const abi = @import("abi.zig");
const ioctl = @import("ioctl.zig");
const Vm = @import("vm.zig").Vm;
const VarBuffer = @import("vcpu.zig").VarBuffer;

pub const DEFAULT_PATH = "/dev/kvm";

pub const Error = ioctl.Error || error{
    /// There is no `/dev/kvm`: no KVM module, or no virtualisation extensions
    /// (inside a VM, that usually means nested virtualisation is off).
    KvmUnavailable,
    /// `/dev/kvm` exists but this process may not open it -- almost always a
    /// missing `kvm` group membership.
    KvmPermissionDenied,
    /// The kernel reports an API version ladybug does not speak.
    ApiVersionMismatch,
    /// KVM reported a zero-sized `kvm_run` mapping.
    BadVcpuMmapSize,
    /// The kernel kept asking for a larger buffer than we would grow to.
    CpuidTooLarge,
    OpenFailed,
};

pub const Kvm = struct {
    fd: posix.fd_t,
    /// Size of the `kvm_run` mapping shared with each vCPU.
    vcpu_mmap_size: usize,

    pub fn open() Error!Kvm {
        return openPath(DEFAULT_PATH);
    }

    pub fn openPath(path: [:0]const u8) Error!Kvm {
        const fd = posix.openatZ(posix.AT.FDCWD, path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch |e| {
            return switch (e) {
                error.FileNotFound => Error.KvmUnavailable,
                error.AccessDenied, error.PermissionDenied => Error.KvmPermissionDenied,
                else => Error.OpenFailed,
            };
        };
        errdefer _ = linux.close(fd);

        const version: i32 = @intCast(try ioctl.callNone(fd, abi.GET_API_VERSION));
        if (version != abi.API_VERSION) return Error.ApiVersionMismatch;

        const size = try ioctl.callNone(fd, abi.GET_VCPU_MMAP_SIZE);
        if (size == 0) return Error.BadVcpuMmapSize;

        return .{ .fd = fd, .vcpu_mmap_size = size };
    }

    pub fn deinit(self: *Kvm) void {
        _ = linux.close(self.fd);
        self.* = undefined;
    }

    pub fn apiVersion(self: Kvm) ioctl.Error!i32 {
        return @intCast(try ioctl.callNone(self.fd, abi.GET_API_VERSION));
    }

    /// `KVM_CHECK_EXTENSION`: zero means unsupported, otherwise a value whose
    /// meaning depends on the capability. Query failures read as unsupported,
    /// which is the useful answer for a capability probe.
    pub fn checkExtension(self: Kvm, cap: u32) i32 {
        const rc = ioctl.call(self.fd, abi.CHECK_EXTENSION, cap) catch return 0;
        return @intCast(rc);
    }

    pub fn createVm(self: Kvm) ioctl.Error!Vm {
        const raw = try ioctl.callNone(self.fd, abi.CREATE_VM);
        return .{ .fd = @intCast(raw), .vcpu_mmap_size = self.vcpu_mmap_size };
    }

    /// The CPUID leaves KVM will let a guest see.
    ///
    /// Caller owns the returned slice. `hint` is where the buffer starts: when
    /// it is too small the kernel returns `E2BIG` *after* writing the count it
    /// needs into `nent`, so the call is retried at that size. Getting this
    /// wrong leaves the guest with no CPUID at all.
    pub fn supportedCpuid(self: Kvm, gpa: Allocator, hint: usize) ![]abi.kvm_cpuid_entry2 {
        var capacity = @max(hint, 1);
        var attempts: usize = 0;
        while (attempts < 4) : (attempts += 1) {
            var buf = try VarBuffer.init(gpa, abi.kvm_cpuid2, abi.kvm_cpuid_entry2, capacity);
            defer buf.deinit(gpa);
            buf.setCount(@intCast(capacity));

            if (ioctl.call(self.fd, abi.GET_SUPPORTED_CPUID, @intFromPtr(buf.bytes.ptr))) |_| {
                return gpa.dupe(abi.kvm_cpuid_entry2, buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2));
            } else |e| switch (e) {
                error.TooBig => {
                    const needed = buf.rawCount();
                    capacity = if (needed > capacity) needed else capacity * 2;
                },
                else => return e,
            }
        }
        return Error.CpuidTooLarge;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "opening a path that is not there reports KvmUnavailable" {
    try testing.expectError(Error.KvmUnavailable, Kvm.openPath("/dev/definitely-not-kvm"));
}

test "opening something that is not KVM fails cleanly" {
    // /dev/null opens fine but does not answer KVM_GET_API_VERSION.
    const result = Kvm.openPath("/dev/null");
    try testing.expectError(Error.NotSupported, result);
}
