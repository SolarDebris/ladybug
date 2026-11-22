//! Checks `abi.zig` against the kernel's own `linux/kvm.h`.
//!
//! This is the safety net that lets the rest of ladybug speak to KVM through
//! hand-written structs with no libc and no headers: if a field is the wrong
//! width, a struct is missing padding, or an ioctl number is built from the
//! wrong type, the compiler catches it here against the real definitions.
//!
//! It needs libc and the kernel UAPI headers, so it is a separate module that
//! `build.zig` only adds when `/usr/include/linux/kvm.h` exists. Force it on or
//! off with `zig build test -Dabi-check=true|false`.

const std = @import("std");
const abi = @import("abi.zig");

const c = @cImport({
    @cInclude("linux/kvm.h");
});

const expectEqual = std.testing.expectEqual;

/// Assert that `Ours` has the same size as `Theirs`, and that each named field
/// sits at the same offset in both.
fn expectLayout(comptime Ours: type, comptime Theirs: type, comptime fields: []const []const u8) !void {
    try expectEqual(@sizeOf(Theirs), @sizeOf(Ours));
    inline for (fields) |f| {
        try expectEqual(@offsetOf(Theirs, f), @offsetOf(Ours, f));
    }
}

test "kvm_userspace_memory_region" {
    try expectLayout(abi.kvm_userspace_memory_region, c.struct_kvm_userspace_memory_region, &.{
        "slot", "flags", "guest_phys_addr", "memory_size", "userspace_addr",
    });
}

test "kvm_regs" {
    try expectLayout(abi.kvm_regs, c.struct_kvm_regs, &.{
        "rax", "rbx",    "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
        "r8",  "r9",     "r10", "r11", "r12", "r13", "r14", "r15",
        "rip", "rflags",
    });
}

test "kvm_segment and kvm_dtable" {
    try expectLayout(abi.kvm_segment, c.struct_kvm_segment, &.{
        "base", "limit", "selector", "type", "present", "dpl",
        "db",   "s",     "l",        "g",    "avl",     "unusable",
    });
    try expectLayout(abi.kvm_dtable, c.struct_kvm_dtable, &.{ "base", "limit" });
}

test "kvm_sregs" {
    try expectLayout(abi.kvm_sregs, c.struct_kvm_sregs, &.{
        "cs",        "ds",               "es",  "fs",  "gs",  "ss",  "tr",  "ldt",
        "gdt",       "idt",              "cr0", "cr2", "cr3", "cr4", "cr8", "efer",
        "apic_base", "interrupt_bitmap",
    });
}

test "kvm_translation" {
    try expectLayout(abi.kvm_translation, c.struct_kvm_translation, &.{
        "linear_address", "physical_address", "valid", "writeable", "usermode",
    });
}

test "kvm_guest_debug" {
    try expectLayout(abi.kvm_guest_debug, c.struct_kvm_guest_debug, &.{ "control", "arch" });
    try expectEqual(@sizeOf(c.struct_kvm_guest_debug_arch), @sizeOf(abi.kvm_guest_debug_arch));
}

test "kvm_debugregs" {
    try expectLayout(abi.kvm_debugregs, c.struct_kvm_debugregs, &.{ "db", "dr6", "dr7", "flags", "reserved" });
}

test "kvm_pre_fault_memory" {
    try expectLayout(abi.kvm_pre_fault_memory, c.struct_kvm_pre_fault_memory, &.{ "gpa", "size", "flags" });
}

test "kvm_pit_config" {
    try expectLayout(abi.kvm_pit_config, c.struct_kvm_pit_config, &.{"flags"});
}

test "cpuid and msr payloads" {
    try expectLayout(abi.kvm_cpuid_entry2, c.struct_kvm_cpuid_entry2, &.{
        "function", "index", "flags", "eax", "ebx", "ecx", "edx",
    });
    try expectLayout(abi.kvm_msr_entry, c.struct_kvm_msr_entry, &.{ "index", "data" });
    // The variable-length headers: only the fixed part is ours to model, and
    // its size is what the ioctl number is built from.
    try expectEqual(@sizeOf(c.struct_kvm_cpuid2), @sizeOf(abi.kvm_cpuid2));
    try expectEqual(@sizeOf(c.struct_kvm_msrs), @sizeOf(abi.kvm_msrs));
}

test "the fixed head of kvm_run" {
    try expectEqual(@offsetOf(c.struct_kvm_run, "exit_reason"), @offsetOf(abi.kvm_run, "exit_reason"));
    try expectEqual(@offsetOf(c.struct_kvm_run, "cr8"), @offsetOf(abi.kvm_run, "cr8"));
    try expectEqual(@offsetOf(c.struct_kvm_run, "apic_base"), @offsetOf(abi.kvm_run, "apic_base"));
    // Everything past apic_base is the union, which is what we read by offset.
    try expectEqual(@offsetOf(c.struct_kvm_run, "apic_base") + 8, abi.RUN_UNION_OFFSET);
}

test "ioctl request numbers match the kernel macros" {
    try expectEqual(@as(u32, c.KVM_GET_API_VERSION), abi.GET_API_VERSION);
    try expectEqual(@as(u32, c.KVM_CREATE_VM), abi.CREATE_VM);
    try expectEqual(@as(u32, c.KVM_CHECK_EXTENSION), abi.CHECK_EXTENSION);
    try expectEqual(@as(u32, c.KVM_GET_VCPU_MMAP_SIZE), abi.GET_VCPU_MMAP_SIZE);
    try expectEqual(@as(u32, c.KVM_GET_SUPPORTED_CPUID), abi.GET_SUPPORTED_CPUID);

    try expectEqual(@as(u32, c.KVM_CREATE_VCPU), abi.CREATE_VCPU);
    try expectEqual(@as(u32, c.KVM_SET_USER_MEMORY_REGION), abi.SET_USER_MEMORY_REGION);
    try expectEqual(@as(u32, c.KVM_SET_TSS_ADDR), abi.SET_TSS_ADDR);
    try expectEqual(@as(u32, c.KVM_SET_IDENTITY_MAP_ADDR), abi.SET_IDENTITY_MAP_ADDR);
    try expectEqual(@as(u32, c.KVM_CREATE_IRQCHIP), abi.CREATE_IRQCHIP);
    try expectEqual(@as(u32, c.KVM_CREATE_PIT2), abi.CREATE_PIT2);

    try expectEqual(@as(u32, c.KVM_RUN), abi.RUN);
    try expectEqual(@as(u32, c.KVM_GET_REGS), abi.GET_REGS);
    try expectEqual(@as(u32, c.KVM_SET_REGS), abi.SET_REGS);
    try expectEqual(@as(u32, c.KVM_GET_SREGS), abi.GET_SREGS);
    try expectEqual(@as(u32, c.KVM_SET_SREGS), abi.SET_SREGS);
    try expectEqual(@as(u32, c.KVM_TRANSLATE), abi.TRANSLATE);
    try expectEqual(@as(u32, c.KVM_INTERRUPT), abi.INTERRUPT);
    try expectEqual(@as(u32, c.KVM_GET_MSRS), abi.GET_MSRS);
    try expectEqual(@as(u32, c.KVM_GET_DEBUGREGS), abi.GET_DEBUGREGS);
    try expectEqual(@as(u32, c.KVM_SET_DEBUGREGS), abi.SET_DEBUGREGS);
    try expectEqual(@as(u32, c.KVM_PRE_FAULT_MEMORY), abi.PRE_FAULT_MEMORY);
    try expectEqual(@as(u32, c.KVM_SET_MSRS), abi.SET_MSRS);
    try expectEqual(@as(u32, c.KVM_SET_CPUID2), abi.SET_CPUID2);
    try expectEqual(@as(u32, c.KVM_SET_GUEST_DEBUG), abi.SET_GUEST_DEBUG);
}

test "exit reasons and capability numbers match" {
    try expectEqual(@as(u32, c.KVM_EXIT_IO), @intFromEnum(abi.Exit.io));
    try expectEqual(@as(u32, c.KVM_EXIT_MMIO), @intFromEnum(abi.Exit.mmio));
    try expectEqual(@as(u32, c.KVM_EXIT_HLT), @intFromEnum(abi.Exit.hlt));
    try expectEqual(@as(u32, c.KVM_EXIT_DEBUG), @intFromEnum(abi.Exit.debug));
    try expectEqual(@as(u32, c.KVM_EXIT_SHUTDOWN), @intFromEnum(abi.Exit.shutdown));
    try expectEqual(@as(u32, c.KVM_EXIT_FAIL_ENTRY), @intFromEnum(abi.Exit.fail_entry));
    try expectEqual(@as(u32, c.KVM_EXIT_INTERNAL_ERROR), @intFromEnum(abi.Exit.internal_error));
    try expectEqual(@as(u32, c.KVM_EXIT_SYSTEM_EVENT), @intFromEnum(abi.Exit.system_event));

    try expectEqual(@as(u32, c.KVM_CAP_USER_MEMORY), abi.CAP.USER_MEMORY);
    try expectEqual(@as(u32, c.KVM_CAP_SET_GUEST_DEBUG), abi.CAP.SET_GUEST_DEBUG);
    try expectEqual(@as(u32, c.KVM_CAP_EXT_CPUID), abi.CAP.EXT_CPUID);
    try expectEqual(@as(u32, c.KVM_CAP_IMMEDIATE_EXIT), abi.CAP.IMMEDIATE_EXIT);
    try expectEqual(@as(u32, c.KVM_CAP_MAX_VCPUS), abi.CAP.MAX_VCPUS);

    try expectEqual(@as(u32, c.KVM_GUESTDBG_ENABLE), abi.GUESTDBG.ENABLE);
    try expectEqual(@as(u32, c.KVM_GUESTDBG_SINGLESTEP), abi.GUESTDBG.SINGLESTEP);
    try expectEqual(@as(u32, c.KVM_GUESTDBG_USE_SW_BP), abi.GUESTDBG.USE_SW_BP);
    try expectEqual(@as(u32, c.KVM_GUESTDBG_USE_HW_BP), abi.GUESTDBG.USE_HW_BP);

    try expectEqual(@as(i32, c.KVM_API_VERSION), abi.API_VERSION);
}
