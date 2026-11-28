//! The few host calls made outside the KVM layer, for a build on a host
//! other than Linux (PLAN.md M28 PK-1: the macOS release).
//!
//! On Linux these are exactly the `std.os.linux` calls they replace (ground
//! rule 1: libc is linked for dlopen, not for this). Elsewhere a raw Linux
//! syscall would compile -- `std.os.linux` builds for any CPU -- and then
//! do something else entirely at run time, so they go through libc, which
//! every build links.

const std = @import("std");
const builtin = @import("builtin");

pub const is_linux = builtin.os.tag == .linux;

/// Monotonic nanoseconds.
pub fn monotonicNs() u64 {
    if (is_linux) {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
    }
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Sleep for `ns` (under a second), ignoring interruptions.
pub fn sleepNs(ns: u64) void {
    if (is_linux) {
        const ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(ns) };
        _ = std.os.linux.nanosleep(&ts, null);
        return;
    }
    const ts = std.c.timespec{ .sec = 0, .nsec = @intCast(ns) };
    _ = std.c.nanosleep(&ts, null);
}

/// write(2) on a raw fd: the count written, or null on an error.
pub fn write(fd: i32, bytes: []const u8) ?usize {
    if (is_linux) {
        const r = std.os.linux.write(fd, bytes.ptr, bytes.len);
        return if (std.os.linux.errno(r) == .SUCCESS) r else null;
    }
    const r = std.c.write(fd, bytes.ptr, bytes.len);
    return if (r < 0) null else @intCast(r);
}

/// read(2) on a raw fd, as the raw syscall's return: a count, or (on an
/// error) a value no buffer is that long -- the forkserver's callers test
/// for the length they asked for.
pub fn read(fd: i32, bytes: []u8) usize {
    if (is_linux) return std.os.linux.read(fd, bytes.ptr, bytes.len);
    const r = std.c.read(fd, bytes.ptr, bytes.len);
    return if (r < 0) std.math.maxInt(usize) else @intCast(r);
}

pub fn getpid() i32 {
    if (is_linux) return std.os.linux.getpid();
    return std.c.getpid();
}

test "monotonic time moves forward across a sleep" {
    const a = monotonicNs();
    sleepNs(2 * std.time.ns_per_ms);
    try std.testing.expect(monotonicNs() >= a + std.time.ns_per_ms);
    try std.testing.expect(getpid() > 0);
}
