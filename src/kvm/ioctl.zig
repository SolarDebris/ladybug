//! A checked wrapper around the raw `ioctl` syscall.
//!
//! Every KVM call in ladybug goes through here so that failures arrive as a
//! typed error the caller can branch on, rather than a `-1` and a global.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

pub const Error = error{
    /// EPERM/EACCES -- usually not in the `kvm` group.
    PermissionDenied,
    /// EINVAL -- the argument or, more often for KVM, the guest state is
    /// inconsistent.
    InvalidArgument,
    /// EFAULT -- we handed the kernel a bad pointer. A ladybug bug.
    BadAddress,
    /// ENOMEM.
    OutOfMemory,
    /// ENOSYS/ENOTTY -- this kernel does not have the call at all.
    NotSupported,
    /// E2BIG -- the buffer was too small; the kernel wrote the size it wants.
    TooBig,
    /// EBUSY.
    Busy,
    /// ENODEV -- KVM is there but no hardware virtualisation is available.
    NoDevice,
    /// EINTR -- a signal arrived. For `KVM_RUN` this is normal, see `vcpu.enter`.
    Interrupted,
    /// Something the mapping above does not cover.
    Unexpected,
};

/// `ioctl(fd, request, arg)`, returning the kernel's non-negative result.
pub fn call(fd: posix.fd_t, request: u32, arg: usize) Error!usize {
    const rc = linux.ioctl(fd, request, arg);
    // `linux.errno`, not `posix.errno`: this is a raw syscall return, with
    // the error encoded in the value. Once libc is linked (for plugins),
    // `posix.errno` instead reads libc's `errno` global on a -1 -- which a raw
    // syscall never sets -- and a failed ioctl comes back as success.
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .PERM, .ACCES => Error.PermissionDenied,
        .INVAL => Error.InvalidArgument,
        .FAULT => Error.BadAddress,
        .NOMEM => Error.OutOfMemory,
        .NOSYS, .NOTTY => Error.NotSupported,
        .@"2BIG" => Error.TooBig,
        .BUSY => Error.Busy,
        .NODEV => Error.NoDevice,
        .INTR => Error.Interrupted,
        else => Error.Unexpected,
    };
}

/// `ioctl(fd, request)` for calls that take no argument.
pub fn callNone(fd: posix.fd_t, request: u32) Error!usize {
    return call(fd, request, 0);
}

/// `ioctl(fd, request, &value)` where the kernel reads and/or writes `*value`.
///
/// The request number must be the one whose payload type is `T`, or the kernel
/// will read or write past the end of `value`. Every caller in ladybug pairs
/// them from `abi.zig`, where the number is derived from the type.
pub fn callRef(fd: posix.fd_t, request: u32, value: anytype) Error!usize {
    const info = @typeInfo(@TypeOf(value));
    comptime std.debug.assert(info == .pointer);
    return call(fd, request, @intFromPtr(value));
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a call on a non-ioctl fd reports NotSupported rather than panicking" {
    const fd = posix.openatZ(posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0) catch
        return error.SkipZigTest;
    defer _ = linux.close(fd);

    // /dev/null does not implement KVM's ioctls, so the kernel says ENOTTY.
    try testing.expectError(Error.NotSupported, callNone(fd, 0xAE00));
}

test "a bad file descriptor is an error, not a crash" {
    // KVM's ioctls are an x86-64 Linux host's: elsewhere (qemu-user answers
    // an ioctl it does not know with ENOTTY before it looks at the fd) the
    // errno says nothing about this code (PLAN.md M32 SP-6).
    const builtin = @import("builtin");
    if (comptime !(builtin.cpu.arch == .x86_64 and builtin.os.tag == .linux)) {
        std.debug.print("\n    SKIPPED: KVM's ioctls need an x86-64 Linux host.\n", .{});
        return error.SkipZigTest;
    }
    try testing.expectError(Error.Unexpected, callNone(-1, 0xAE00));
}
