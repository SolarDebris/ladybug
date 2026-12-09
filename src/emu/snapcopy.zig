//! A core's snapshot part, copied field by field (PLAN.md M32 ST-9).
//!
//! Every core keeps what a snapshot captures in a `Core` struct beside its
//! `Cpu`: the fields of the `Cpu` that change as the guest runs, with no
//! pointers or configuration. `Core`'s layout is the snapshot file's
//! (`snapfile.layoutHash`), so it is written out by hand; the copies
//! between it and the `Cpu` are not. `Copy(Cpu, Core, spec)` copies each
//! `Core` field from and to the `Cpu` field of the same name and type, and
//! hands the rest to the core:
//!
//! - `spec.custom` names the `Core` fields that are not such a copy (a
//!   device's registers as canonical bytes, a shared block's state): the
//!   core's `saveCustom(self, *Core)` fills them, and its
//!   `afterRestore(self, *const Core)` puts them back.
//! - `afterRestore` runs after the copy, for what is derived (caches
//!   flushed, flags re-derived, transient fields cleared).
//! - `spec.not_state` names every `Cpu` field that is not in `Core`, each
//!   with a comment saying why (configuration, a pointer, a cache, a flag
//!   that lives inside one block). `check` (run whenever `save` or
//!   `restore` is compiled, and by each core's test) fails the build when
//!   a `Cpu` field is in neither, so a new field is classified before it
//!   can be silently left out of a snapshot.

const std = @import("std");

pub const Spec = struct {
    /// `Core` fields the core's hooks write and read.
    custom: []const []const u8 = &.{},
    /// `Cpu` fields that are not snapshot state.
    not_state: []const []const u8,
};

fn contains(comptime list: []const []const u8, comptime name: []const u8) bool {
    for (list) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

pub fn Copy(comptime Cpu: type, comptime Core: type, comptime spec: Spec) type {
    return struct {
        /// The build fails, naming every field, unless each `Cpu` field is
        /// in `Core` or in `not_state` (not both), each `not_state` and
        /// `custom` name is a field, and each plain `Core` field has a
        /// `Cpu` field of its type.
        pub fn check() void {
            comptime {
                @setEvalBranchQuota(100_000);
                var bad: []const u8 = "";
                for (@typeInfo(Cpu).@"struct".fields) |f| {
                    const in_core = @hasField(Core, f.name);
                    const listed = contains(spec.not_state, f.name);
                    if (!in_core and !listed) bad = bad ++ "\n  Cpu." ++ f.name ++ " is neither in Core nor in the not-state list: classify it";
                    if (in_core and listed) bad = bad ++ "\n  Cpu." ++ f.name ++ " is in Core and in the not-state list";
                }
                for (spec.not_state) |n| {
                    if (!@hasField(Cpu, n)) bad = bad ++ "\n  the not-state list names " ++ n ++ ", which Cpu does not have";
                }
                for (spec.custom) |n| {
                    if (!@hasField(Core, n)) bad = bad ++ "\n  the custom list names " ++ n ++ ", which Core does not have";
                }
                for (@typeInfo(Core).@"struct".fields) |f| {
                    if (contains(spec.custom, f.name)) continue;
                    if (!@hasField(Cpu, f.name)) {
                        bad = bad ++ "\n  Core." ++ f.name ++ " has no Cpu field of its name: copy it or list it as custom";
                    } else if (@FieldType(Cpu, f.name) != f.type) {
                        bad = bad ++ "\n  Core." ++ f.name ++ " and Cpu." ++ f.name ++ " differ in type: list it as custom";
                    }
                }
                if (bad.len != 0) @compileError("snapshot fields of " ++ @typeName(Cpu) ++ " (PLAN.md M32 ST-9):" ++ bad);
            }
        }

        /// The `Core` of `cpu`: every plain field copied, the custom ones
        /// from `cpu.saveCustom`.
        pub fn save(cpu: *const Cpu) Core {
            comptime check();
            var c: Core = undefined;
            inline for (@typeInfo(Core).@"struct".fields) |f| {
                if (comptime contains(spec.custom, f.name)) continue;
                @field(c, f.name) = @field(cpu.*, f.name);
            }
            if (spec.custom.len != 0) cpu.saveCustom(&c);
            return c;
        }

        /// Put `c` back into `cpu`: every plain field, then
        /// `cpu.afterRestore` for the custom ones and what is derived.
        pub fn restore(cpu: *Cpu, c: *const Core) void {
            comptime check();
            inline for (@typeInfo(Core).@"struct".fields) |f| {
                if (comptime contains(spec.custom, f.name)) continue;
                @field(cpu.*, f.name) = @field(c.*, f.name);
            }
            cpu.afterRestore(c);
        }
    };
}

test "Copy: plain fields both ways, custom ones and what is derived through the hooks" {
    const T = struct {
        const Blob = struct { x: u32 };
        const Cpu = struct {
            a: u32 = 0,
            b: ?u64 = null,
            blob: *Blob,
            cache: u32 = 0,
            restored: bool = false,

            const Core = struct { a: u32, b: ?u64, blob: u32 };
            const snap = Copy(@This(), Core, .{
                .custom = &.{"blob"},
                .not_state = &.{ "cache", "restored" },
            });

            fn saveCustom(self: *const @This(), c: *Core) void {
                c.blob = self.blob.x;
            }

            fn afterRestore(self: *@This(), c: *const Core) void {
                self.blob.x = c.blob;
                self.cache = 0;
                self.restored = true;
            }
        };
    };
    var b1: T.Blob = .{ .x = 7 };
    var b2: T.Blob = .{ .x = 0 };
    const one: T.Cpu = .{ .a = 1, .b = 2, .blob = &b1, .cache = 5 };
    var two: T.Cpu = .{ .blob = &b2, .cache = 9 };
    const c = T.Cpu.snap.save(&one);
    try std.testing.expectEqual(@as(u32, 1), c.a);
    try std.testing.expectEqual(@as(?u64, 2), c.b);
    try std.testing.expectEqual(@as(u32, 7), c.blob);
    T.Cpu.snap.restore(&two, &c);
    try std.testing.expectEqual(@as(u32, 1), two.a);
    try std.testing.expectEqual(@as(?u64, 2), two.b);
    try std.testing.expectEqual(@as(u32, 7), b2.x);
    try std.testing.expectEqual(@as(u32, 0), two.cache);
    try std.testing.expect(two.restored);
    try std.testing.expect(two.blob == &b2);
}
