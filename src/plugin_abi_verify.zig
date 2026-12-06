//! Checks `plugin.zig`'s hand-written mirror of `include/ladybug_plugin.h`
//! against the header itself, field by field. The same arrangement as
//! `kvm/abi_verify.zig`: the header is the contract, and the compiler proves
//! the Zig side agrees with it rather than trusting a transcription.

const std = @import("std");
const plugin = @import("emu/plugins/plugin.zig");
const c = @cImport(@cInclude("ladybug_plugin.h"));

fn expectSameLayout(comptime Zig: type, comptime C: type) !void {
    try std.testing.expectEqual(@sizeOf(C), @sizeOf(Zig));
    inline for (@typeInfo(Zig).@"struct".fields) |f| {
        try std.testing.expectEqual(@offsetOf(C, f.name), @offsetOf(Zig, f.name));
    }
}

test "the ABI version matches the header" {
    try std.testing.expectEqual(c.LB_PLUGIN_ABI_VERSION, plugin.ABI_VERSION);
    try std.testing.expectEqualStrings(c.LB_PLUGIN_INIT_SYMBOL, plugin.INIT_SYMBOL);
}

test "every struct matches the header's layout" {
    try expectSameLayout(plugin.HostApi, c.lb_host_api);
    try expectSameLayout(plugin.Peripheral, c.lb_peripheral);
    try expectSameLayout(plugin.Hooks, c.lb_hooks);
    try expectSameLayout(plugin.Desc, c.lb_plugin);
}
