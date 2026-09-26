//! A virtual machine: memory slots, the in-kernel devices, and vCPUs.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

const abi = @import("abi.zig");
const ioctl = @import("ioctl.zig");
const VCpu = @import("vcpu.zig").VCpu;

pub const Vm = struct {
    fd: posix.fd_t,
    vcpu_mmap_size: usize,

    pub fn deinit(self: *Vm) void {
        _ = linux.close(self.fd);
        self.* = undefined;
    }

    /// Register a host mapping as guest physical memory.
    ///
    /// The mapping must stay put, writable, and not be moved by anything for as
    /// long as the slot is registered -- `GuestMemory` owns its mappings for
    /// exactly the machine's lifetime, which is what makes this safe.
    pub fn setUserMemoryRegion(
        self: Vm,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: u64,
        userspace_addr: u64,
        flags: u32,
    ) ioctl.Error!void {
        var region = abi.kvm_userspace_memory_region{
            .slot = slot,
            .flags = flags,
            .guest_phys_addr = guest_phys_addr,
            .memory_size = memory_size,
            .userspace_addr = userspace_addr,
        };
        _ = try ioctl.callRef(self.fd, abi.SET_USER_MEMORY_REGION, &region);
    }

    /// Where the kernel may put the three-page TSS it needs on Intel hosts
    /// without unrestricted guest mode. Must be outside guest RAM, and must be
    /// set before any vCPU exists.
    pub fn setTssAddr(self: Vm, addr: u64) ioctl.Error!void {
        _ = try ioctl.call(self.fd, abi.SET_TSS_ADDR, @intCast(addr));
    }

    /// Where the kernel may put its identity-map page table. Same constraints
    /// as `setTssAddr`.
    pub fn setIdentityMapAddr(self: Vm, addr: u64) ioctl.Error!void {
        var a = addr;
        _ = try ioctl.callRef(self.fd, abi.SET_IDENTITY_MAP_ADDR, &a);
    }

    /// Create the in-kernel PIC and IOAPIC.
    ///
    /// Off by default in ladybug: with an in-kernel irqchip, `hlt` blocks the
    /// vCPU inside the kernel, where without one it comes back as
    /// `KVM_EXIT_HLT` -- which is what a tool for watching code wants.
    pub fn createIrqchip(self: Vm) ioctl.Error!void {
        _ = try ioctl.callNone(self.fd, abi.CREATE_IRQCHIP);
    }

    /// Create the in-kernel PIT.
    pub fn createPit2(self: Vm) ioctl.Error!void {
        var cfg = std.mem.zeroes(abi.kvm_pit_config);
        _ = try ioctl.callRef(self.fd, abi.CREATE_PIT2, &cfg);
    }

    /// Create a vCPU and map its shared `kvm_run` page.
    pub fn createVcpu(self: Vm, id: u32) !VCpu {
        const raw = try ioctl.call(self.fd, abi.CREATE_VCPU, id);
        const fd: posix.fd_t = @intCast(raw);
        errdefer _ = linux.close(fd);

        if (self.vcpu_mmap_size == 0) return error.BadVcpuMmapSize;
        const page = try posix.mmap(
            null,
            self.vcpu_mmap_size,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        return .{ .fd = fd, .id = id, .run_page = page };
    }
};
