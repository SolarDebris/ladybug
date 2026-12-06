//! Crash triage: run a crashing input once more with taint tracking, and say
//! whether the input steered the fault.
//!
//! This is the address-space half of the taint machinery in `ir/taint.zig`.
//! The tracker needs a memory shadow -- which bytes are input-derived -- and
//! that is a property of the address space: an unmapped read under the `fuzz`
//! policy is a taint *source* (it hands the guest fuzz bytes), and RAM carries
//! the taint that stores put there. This wraps an `AddressSpace` as that
//! shadow.
//!
//! It is used only for the triage replay (`emu --triage`), never during a
//! campaign, so a per-byte hash set is fine: only the handful of bytes an
//! input actually taints are stored.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../emu/space.zig");
const AddressSpace = space_mod.AddressSpace;
const taint = @import("../ir/taint.zig");

pub const Shadow = struct {
    gpa: Allocator,
    space: *AddressSpace,
    /// Addresses (byte-granular) holding input-derived data written by the
    /// guest. Unmapped-`fuzz` reads are sources regardless of this set.
    tainted: std.AutoHashMapUnmanaged(u64, void) = .empty,

    pub fn init(gpa: Allocator, space: *AddressSpace) Shadow {
        return .{ .gpa = gpa, .space = space };
    }

    pub fn deinit(self: *Shadow) void {
        self.tainted.deinit(self.gpa);
    }

    pub fn memShadow(self: *Shadow) taint.MemShadow {
        return .{ .ctx = self, .readTaint = readTaint, .writeTaint = writeTaint };
    }

    fn readTaint(ctx: *anyopaque, addr: u64, n: u8) bool {
        const self: *Shadow = @ptrCast(@alignCast(ctx));
        // A read of an address nothing maps, under the fuzz policy, returns
        // bytes from the fuzz input: the taint source.
        if (self.space.policy == .fuzz and self.space.resolve(addr) == null) return true;
        var i: u64 = addr;
        while (i < addr + n) : (i += 1) {
            if (self.tainted.contains(i)) return true;
        }
        return false;
    }

    fn writeTaint(ctx: *anyopaque, addr: u64, n: u8, tainted: bool) void {
        const self: *Shadow = @ptrCast(@alignCast(ctx));
        var i: u64 = addr;
        while (i < addr + n) : (i += 1) {
            if (tainted) {
                self.tainted.put(self.gpa, i, {}) catch {};
            } else {
                _ = self.tainted.remove(i);
            }
        }
    }

    /// Mark `[addr, addr+n)` as input-derived, for an injection that writes the
    /// fuzz input straight into a RAM buffer (so a later load of it is tainted).
    pub fn seed(self: *Shadow, addr: u64, n: u64) void {
        var i: u64 = addr;
        while (i < addr + n) : (i += 1) self.tainted.put(self.gpa, i, {}) catch {};
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "an unmapped-fuzz read is a source and RAM carries stored taint" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x2000_0000, 0x1000);
    space.policy = .fuzz;

    var sh = Shadow.init(testing.allocator, &space);
    defer sh.deinit();
    const ms = sh.memShadow();

    // Nothing is mapped at 0x4000_0000 -> a fuzz source.
    try testing.expect(ms.readTaint(ms.ctx, 0x4000_0000, 4));
    // RAM starts clean.
    try testing.expect(!ms.readTaint(ms.ctx, 0x2000_0010, 4));
    // A tainted store lands in RAM and reads back tainted; a clean store clears.
    ms.writeTaint(ms.ctx, 0x2000_0010, 4, true);
    try testing.expect(ms.readTaint(ms.ctx, 0x2000_0012, 1));
    ms.writeTaint(ms.ctx, 0x2000_0010, 4, false);
    try testing.expect(!ms.readTaint(ms.ctx, 0x2000_0010, 4));
}

test "under a non-fuzz policy an unmapped address is not a source" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    space.policy = .log;
    var sh = Shadow.init(testing.allocator, &space);
    defer sh.deinit();
    const ms = sh.memShadow();
    try testing.expect(!ms.readTaint(ms.ctx, 0x4000_0000, 4));
}
