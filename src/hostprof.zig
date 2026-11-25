//! A host-side sampling profiler for ladybug itself, for machines without
//! perf (or where ptrace is refused): with `LADYBUG_HOSTPROF=FILE` in the
//! environment, SIGPROF fires every 250 us of CPU time and records the
//! interrupted RIP; at exit FILE gets one hex address a line, after a copy
//! of /proc/self/maps (lines starting `#`) so they can be symbolized
//! (tools/hostprof.py). Addresses in no mapped file are JIT-compiled guest
//! code. Linux x86-64 only; a no-op anywhere else.
const std = @import("std");
const builtin = @import("builtin");

const enabled = builtin.os.tag == .linux and builtin.cpu.arch == .x86_64;
const max_samples = 1 << 22;

var samples: []u64 = &.{};
var count: std.atomic.Value(usize) = .init(0);
var out_path: ?[*:0]const u8 = null;

/// Start sampling if the environment asks for it.
pub fn start() void {
    if (!enabled) return;
    const path = std.c.getenv("LADYBUG_HOSTPROF") orelse return;
    samples = std.heap.page_allocator.alloc(u64, max_samples) catch return;
    out_path = path;
    var act = std.posix.Sigaction{
        .handler = .{ .sigaction = onProf },
        .mask = std.posix.sigemptyset(),
        .flags = std.posix.SA.RESTART | std.posix.SA.SIGINFO,
    };
    std.posix.sigaction(.PROF, &act, null);
    // A run that is killed (a boot stopped at its prompt) still writes.
    var term = std.posix.Sigaction{
        .handler = .{ .handler = onTerm },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.TERM, &term, null);
    const tv = [4]isize{ 0, 250, 0, 250 }; // itimerval: interval, value (s, us)
    _ = std.os.linux.syscall3(.setitimer, 2, @intFromPtr(&tv), 0);
}

fn onProf(_: std.posix.SIG, _: *const std.posix.siginfo_t, ctx: ?*anyopaque) callconv(.c) void {
    const uc: [*]const u8 = @ptrCast(ctx orelse return);
    // ucontext_t: uc_flags, uc_link, uc_stack (24 bytes), then gregs[];
    // REG_RIP is gregs[16].
    const rip = std.mem.readInt(u64, uc[40 + 16 * 8 ..][0..8], .little);
    const i = count.fetchAdd(1, .monotonic);
    if (i < samples.len) samples[i] = rip;
}

fn onTerm(_: std.posix.SIG) callconv(.c) void {
    finish();
    std.c._exit(143);
}

/// Stop sampling and write the file.
pub fn finish() void {
    if (!enabled) return;
    const path = out_path orelse return;
    const zero = [4]isize{ 0, 0, 0, 0 };
    _ = std.os.linux.syscall3(.setitimer, 2, @intFromPtr(&zero), 0);
    const f = std.c.fopen(path, "w") orelse return;
    defer _ = std.c.fclose(f);
    const fd = std.c.open("/proc/self/maps", .{});
    if (fd >= 0) {
        defer _ = std.c.close(fd);
        var maps: [1 << 16]u8 = undefined;
        var len: usize = 0;
        while (len < maps.len) {
            const r = std.c.read(fd, maps[len..].ptr, maps.len - len);
            if (r <= 0) break;
            len += @intCast(r);
        }
        var it = std.mem.splitScalar(u8, maps[0..len], '\n');
        while (it.next()) |l| {
            if (l.len == 0) continue;
            _ = std.c.fwrite("# ", 1, 2, f);
            _ = std.c.fwrite(l.ptr, 1, l.len, f);
            _ = std.c.fwrite("\n", 1, 1, f);
        }
    }
    const n = @min(count.load(.monotonic), samples.len);
    var buf: [24]u8 = undefined;
    for (samples[0..n]) |a| {
        const s = std.fmt.bufPrint(&buf, "{x}\n", .{a}) catch continue;
        _ = std.c.fwrite(s.ptr, 1, s.len, f);
    }
}
