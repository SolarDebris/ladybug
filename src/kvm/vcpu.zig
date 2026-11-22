//! A virtual CPU: its file descriptor and the `struct kvm_run` page it shares
//! with the kernel.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const Allocator = std.mem.Allocator;

const abi = @import("abi.zig");
const ioctl = @import("ioctl.zig");

pub const Error = ioctl.Error || error{
    /// `kvm_run.io.data_offset` pointed outside the shared page.
    BadIoDataOffset,
};

pub const VCpu = struct {
    fd: posix.fd_t,
    id: u32,
    /// The `struct kvm_run` mapping. Only its fixed head is modelled as a
    /// struct; the exit-information union is read out by offset.
    run_page: []align(std.heap.page_size_min) u8,

    pub fn deinit(self: *VCpu) void {
        posix.munmap(self.run_page);
        _ = linux.close(self.fd);
        self.* = undefined;
    }

    /// The fixed head of the shared page.
    pub fn header(self: VCpu) *abi.kvm_run {
        return @ptrCast(@alignCast(self.run_page.ptr));
    }

    pub fn exitReason(self: VCpu) abi.Exit {
        return self.header().exit_reason;
    }

    pub fn readyForInterruptInjection(self: VCpu) bool {
        return self.header().ready_for_interrupt_injection != 0;
    }

    /// Ask KVM to leave the guest at the next opportunity. Safe to set from
    /// another thread -- a Ctrl-C handler, say -- while the vCPU is running.
    pub fn setImmediateExit(self: VCpu, on: bool) void {
        self.header().immediate_exit = @intFromBool(on);
    }

    /// Read one arm of the exit-information union. Only meaningful for the arm
    /// matching the current exit reason; reading the wrong one yields nonsense
    /// but cannot read out of bounds, since the mapping is at least a page.
    fn unionArm(self: VCpu, comptime T: type) T {
        comptime std.debug.assert(abi.RUN_UNION_OFFSET + @sizeOf(T) <= 4096);
        const arm = self.run_page[abi.RUN_UNION_OFFSET..][0..@sizeOf(T)];
        return std.mem.bytesToValue(T, arm);
    }

    pub fn ioExit(self: VCpu) abi.RunIo {
        return self.unionArm(abi.RunIo);
    }

    pub fn mmioExit(self: VCpu) abi.RunMmio {
        return self.unionArm(abi.RunMmio);
    }

    pub fn debugExit(self: VCpu) abi.RunDebug {
        return self.unionArm(abi.RunDebug);
    }

    pub fn failEntry(self: VCpu) abi.RunFailEntry {
        return self.unionArm(abi.RunFailEntry);
    }

    pub fn internalError(self: VCpu) abi.RunInternal {
        return self.unionArm(abi.RunInternal);
    }

    pub fn systemEvent(self: VCpu) abi.RunSystemEvent {
        return self.unionArm(abi.RunSystemEvent);
    }

    /// The port-I/O data buffer that `kvm_run.io.data_offset` points at.
    pub fn ioData(self: VCpu, io: abi.RunIo) Error![]u8 {
        const off: usize = @intCast(io.data_offset);
        const len = @as(usize, io.size) * @as(usize, io.count);
        if (off +| len > self.run_page.len) return Error.BadIoDataOffset;
        return self.run_page[off .. off + len];
    }

    /// Hand back the bytes an MMIO read produced.
    pub fn setMmioData(self: VCpu, data: []const u8) void {
        const n = @min(data.len, 8);
        const dest = self.run_page[abi.RUN_UNION_OFFSET + @offsetOf(abi.RunMmio, "data") ..][0..n];
        @memcpy(dest, data[0..n]);
    }

    /// Enter the guest. Returns when the vCPU exits; the reason is in
    /// `exitReason`.
    pub fn enter(self: VCpu) ioctl.Error!void {
        _ = ioctl.callNone(self.fd, abi.RUN) catch |e| switch (e) {
            // KVM_RUN reports an interrupted entry as -EINTR with exit_reason
            // already set to KVM_EXIT_INTR. That is an ordinary exit.
            error.Interrupted => return,
            else => return e,
        };
    }

    pub fn getRegs(self: VCpu) ioctl.Error!abi.kvm_regs {
        var regs: abi.kvm_regs = undefined;
        _ = try ioctl.callRef(self.fd, abi.GET_REGS, &regs);
        return regs;
    }

    pub fn setRegs(self: VCpu, regs: abi.kvm_regs) ioctl.Error!void {
        var copy = regs;
        _ = try ioctl.callRef(self.fd, abi.SET_REGS, &copy);
    }

    pub fn getSregs(self: VCpu) ioctl.Error!abi.kvm_sregs {
        var sregs: abi.kvm_sregs = undefined;
        _ = try ioctl.callRef(self.fd, abi.GET_SREGS, &sregs);
        return sregs;
    }

    pub fn setSregs(self: VCpu, sregs: abi.kvm_sregs) ioctl.Error!void {
        var copy = sregs;
        _ = try ioctl.callRef(self.fd, abi.SET_SREGS, &copy);
    }

    /// Configure single-stepping and hardware/software breakpoints.
    pub fn setGuestDebug(self: VCpu, control: u32, debugreg: [8]u64) ioctl.Error!void {
        var dbg = abi.kvm_guest_debug{
            .control = control,
            .pad = 0,
            .arch = .{ .debugreg = debugreg },
        };
        _ = try ioctl.callRef(self.fd, abi.SET_GUEST_DEBUG, &dbg);
    }

    /// Walk the guest's own page tables: linear address -> physical address.
    pub fn translate(self: VCpu, linear: u64) ioctl.Error!abi.kvm_translation {
        var t = std.mem.zeroes(abi.kvm_translation);
        t.linear_address = linear;
        _ = try ioctl.callRef(self.fd, abi.TRANSLATE, &t);
        return t;
    }

    /// Decide what CPUID leaves the guest sees.
    pub fn setCpuid2(self: VCpu, gpa: Allocator, entries: []const abi.kvm_cpuid_entry2) !void {
        var buf = try VarBuffer.init(gpa, abi.kvm_cpuid2, abi.kvm_cpuid_entry2, entries.len);
        defer buf.deinit(gpa);
        buf.setCount(@intCast(entries.len));
        @memcpy(buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2), entries);
        _ = try ioctl.call(self.fd, abi.SET_CPUID2, @intFromPtr(buf.bytes.ptr));
    }

    /// Read model-specific registers: each entry's `index` in, its `data`
    /// out. Returns how many the kernel read -- it stops at the first one
    /// it does not know, so the rest keep the data they came with.
    pub fn getMsrs(self: VCpu, gpa: Allocator, entries: []abi.kvm_msr_entry) !usize {
        var buf = try VarBuffer.init(gpa, abi.kvm_msrs, abi.kvm_msr_entry, entries.len);
        defer buf.deinit(gpa);
        buf.setCount(@intCast(entries.len));
        @memcpy(buf.entries(abi.kvm_msrs, abi.kvm_msr_entry), entries);
        const n = try ioctl.call(self.fd, abi.GET_MSRS, @intFromPtr(buf.bytes.ptr));
        @memcpy(entries, buf.entries(abi.kvm_msrs, abi.kvm_msr_entry));
        return n;
    }

    /// The x87, MXCSR and XMM state. Read through KVM_GET_XSAVE, not
    /// KVM_GET_FPU: on a host with XSAVES the latter copies the saved
    /// legacy area as it lies, and a component in its init state was never
    /// written there (MXCSR read 0 after reset on a Zen 3); XSAVE's copy
    /// fills those in.
    pub fn getFpu(self: VCpu) ioctl.Error!abi.kvm_fpu {
        var x = std.mem.zeroes(abi.kvm_xsave);
        _ = try ioctl.callRef(self.fd, abi.GET_XSAVE, &x);
        const b = std.mem.asBytes(&x.region);
        var f = std.mem.zeroes(abi.kvm_fpu);
        f.fcw = std.mem.readInt(u16, b[0..2], .little);
        f.fsw = std.mem.readInt(u16, b[2..4], .little);
        f.ftwx = b[4];
        f.last_opcode = std.mem.readInt(u16, b[6..8], .little);
        f.last_ip = std.mem.readInt(u64, b[8..16], .little);
        f.last_dp = std.mem.readInt(u64, b[16..24], .little);
        f.mxcsr = std.mem.readInt(u32, b[24..28], .little);
        for (&f.fpr, 0..) |*r, i| r.* = b[32 + 16 * i ..][0..16].*;
        for (&f.xmm, 0..) |*r, i| r.* = b[160 + 16 * i ..][0..16].*;
        return f;
    }

    pub fn setFpu(self: VCpu, f: abi.kvm_fpu) ioctl.Error!void {
        var copy = f;
        _ = try ioctl.callRef(self.fd, abi.SET_FPU, &copy);
    }

    /// The guest's own DR0-3, DR6 and DR7.
    pub fn getDebugRegs(self: VCpu) ioctl.Error!abi.kvm_debugregs {
        var d = std.mem.zeroes(abi.kvm_debugregs);
        _ = try ioctl.callRef(self.fd, abi.GET_DEBUGREGS, &d);
        return d;
    }

    pub fn setDebugRegs(self: VCpu, d: abi.kvm_debugregs) ioctl.Error!void {
        var copy = d;
        _ = try ioctl.callRef(self.fd, abi.SET_DEBUGREGS, &copy);
    }

    /// Set model-specific registers. Returns how many the kernel accepted.
    pub fn setMsrs(self: VCpu, gpa: Allocator, entries: []const abi.kvm_msr_entry) !usize {
        var buf = try VarBuffer.init(gpa, abi.kvm_msrs, abi.kvm_msr_entry, entries.len);
        defer buf.deinit(gpa);
        buf.setCount(@intCast(entries.len));
        @memcpy(buf.entries(abi.kvm_msrs, abi.kvm_msr_entry), entries);
        return ioctl.call(self.fd, abi.SET_MSRS, @intFromPtr(buf.bytes.ptr));
    }
};

/// Backing store for KVM's variable-length payloads: a fixed header whose
/// first `u32` is a count, followed by that many entries.
///
/// Allocated as `u64`s so the header and the entries are both properly
/// aligned however the allocator feels about byte slices.
pub const VarBuffer = struct {
    bytes: []u8,
    words: []u64,
    capacity: usize,

    pub fn init(gpa: Allocator, comptime Header: type, comptime Entry: type, capacity: usize) !VarBuffer {
        const header_words = @divExact(@sizeOf(Header), 8);
        const entry_words = @divExact(@sizeOf(Entry), 8);
        const words = try gpa.alloc(u64, header_words + capacity * entry_words);
        @memset(words, 0);
        return .{ .bytes = std.mem.sliceAsBytes(words), .words = words, .capacity = capacity };
    }

    pub fn deinit(self: *VarBuffer, gpa: Allocator) void {
        gpa.free(self.words);
        self.* = undefined;
    }

    pub fn setCount(self: *VarBuffer, n: u32) void {
        std.mem.writeInt(u32, self.bytes[0..4], n, .little);
    }

    /// The count field as the kernel left it, unclamped. After `TooBig` this is
    /// how many entries it wants.
    pub fn rawCount(self: VarBuffer) u32 {
        return std.mem.readInt(u32, self.bytes[0..4], .little);
    }

    /// The count, clamped to what was actually allocated -- so a bogus value
    /// written back by the kernel cannot produce an out-of-bounds slice.
    pub fn count(self: VarBuffer) usize {
        return @min(self.rawCount(), self.capacity);
    }

    pub fn entries(self: VarBuffer, comptime Header: type, comptime Entry: type) []Entry {
        const base: [*]Entry = @ptrCast(@alignCast(self.bytes.ptr + @sizeOf(Header)));
        return base[0..self.count()];
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "variable-length buffers lay out header then entries" {
    var buf = try VarBuffer.init(testing.allocator, abi.kvm_cpuid2, abi.kvm_cpuid_entry2, 4);
    defer buf.deinit(testing.allocator);

    try testing.expectEqual(8 + 4 * 40, buf.bytes.len);
    buf.setCount(2);
    try testing.expectEqual(2, buf.count());

    const e = buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2);
    try testing.expectEqual(2, e.len);
    e[1].function = 0x8000_0001;
    e[1].edx = 1 << 29; // long mode
    try testing.expectEqual(0x8000_0001, buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2)[1].function);
    try testing.expectEqual(0, buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2)[0].function);
}

test "a count written back by the kernel cannot overrun the allocation" {
    var buf = try VarBuffer.init(testing.allocator, abi.kvm_cpuid2, abi.kvm_cpuid_entry2, 2);
    defer buf.deinit(testing.allocator);

    // What KVM does on E2BIG: it writes the size it wants into nent.
    buf.setCount(9999);
    try testing.expectEqual(9999, buf.rawCount()); // still readable, to retry with
    try testing.expectEqual(2, buf.count()); // but slicing stays in bounds
    try testing.expectEqual(2, buf.entries(abi.kvm_cpuid2, abi.kvm_cpuid_entry2).len);
}

test "msr buffers use the same layout" {
    var buf = try VarBuffer.init(testing.allocator, abi.kvm_msrs, abi.kvm_msr_entry, 2);
    defer buf.deinit(testing.allocator);
    try testing.expectEqual(8 + 2 * 16, buf.bytes.len);

    buf.setCount(2);
    const e = buf.entries(abi.kvm_msrs, abi.kvm_msr_entry);
    e[0] = .{ .index = 0xc000_0080, .reserved = 0, .data = 0x500 };
    try testing.expectEqual(0xc000_0080, buf.entries(abi.kvm_msrs, abi.kvm_msr_entry)[0].index);
    try testing.expectEqual(0x500, buf.entries(abi.kvm_msrs, abi.kvm_msr_entry)[0].data);
}
