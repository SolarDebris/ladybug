//! `ladybug triage` (PLAN.md M28 RH-4). Being written.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    _ = gpa;
    _ = io;
    _ = args;
    _ = out;
    try err.writeAll("ladybug triage: not yet\n");
    return 2;
}
