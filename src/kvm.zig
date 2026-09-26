//! The KVM layer: the ABI, and safe handles for the three file descriptors the
//! kernel hands out -- `/dev/kvm`, a VM, and a vCPU.

pub const abi = @import("kvm/abi.zig");
pub const ioctl = @import("kvm/ioctl.zig");

pub const Kvm = @import("kvm/system.zig").Kvm;
pub const Vm = @import("kvm/vm.zig").Vm;
pub const VCpu = @import("kvm/vcpu.zig").VCpu;
pub const VarBuffer = @import("kvm/vcpu.zig").VarBuffer;

pub const SystemError = @import("kvm/system.zig").Error;
pub const VCpuError = @import("kvm/vcpu.zig").Error;

test {
    _ = abi;
    _ = ioctl;
    _ = @import("kvm/system.zig");
    _ = @import("kvm/vm.zig");
    _ = @import("kvm/vcpu.zig");
}
