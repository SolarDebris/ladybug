//! `ladybug` -- command-line front end.

const std = @import("std");
const Io = std.Io;
const ladybug = @import("ladybug");

const usage =
    \\ladybug -- a hypervisor for reverse engineering and security research
    \\
    \\usage: ladybug <command> [options]
    \\
    \\commands:
    \\  run <image>     boot an image and run it
    \\  info            report what this host's KVM supports
    \\  disas <file>    disassemble a file without running it
    \\  snapshot <file> describe a snapshot
    \\
    \\  -h, --help      show this message
    \\  -V, --version   show the version
    \\
;

pub const Command = enum {
    run,
    info,
    disas,
    snapshot,
    help,
    version,

    /// Map an argv word to a command. Returns null for anything unrecognised.
    pub fn parse(word: []const u8) ?Command {
        const table = .{
            .{ "run", Command.run },
            .{ "info", Command.info },
            .{ "disas", Command.disas },
            .{ "disassemble", Command.disas },
            .{ "snapshot", Command.snapshot },
            .{ "help", Command.help },
            .{ "-h", Command.help },
            .{ "--help", Command.help },
            .{ "version", Command.version },
            .{ "-V", Command.version },
            .{ "--version", Command.version },
        };
        inline for (table) |entry| {
            if (std.mem.eql(u8, word, entry[0])) return entry[1];
        }
        return null;
    }
};

/// Exit status for a command that exists but has not been built yet. Distinct
/// from 1 (the guest or the tool failed) and 2 (bad usage).
const EXIT_UNIMPLEMENTED: u8 = 3;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const io = init.io;

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const out = &stdout_writer.interface;
    defer out.flush() catch {};

    if (args.len < 2) {
        try out.writeAll(usage);
        try out.flush();
        std.process.exit(2);
    }

    const command = Command.parse(args[1]) orelse {
        try out.flush();
        std.debug.print("ladybug: unknown command '{s}'\n\n{s}", .{ args[1], usage });
        std.process.exit(2);
    };

    switch (command) {
        .help => try out.writeAll(usage),
        .version => try out.print("ladybug {s}\n", .{ladybug.version}),
        .run, .info, .disas, .snapshot => {
            try out.flush();
            std.debug.print(
                \\ladybug: '{s}' is not implemented yet.
                \\
                \\The project is being rewritten in Zig; see PLAN.md for the
                \\staged plan and what lands when. The KVM ABI layer
                \\(src/kvm/abi.zig) is in place and verified against the
                \\kernel headers -- run `zig build test` to see that.
                \\
            , .{@tagName(command)});
            std.process.exit(EXIT_UNIMPLEMENTED);
        },
    }
}

test "command words map to commands" {
    try std.testing.expectEqual(Command.run, Command.parse("run").?);
    try std.testing.expectEqual(Command.info, Command.parse("info").?);
    try std.testing.expectEqual(Command.disas, Command.parse("disas").?);
    try std.testing.expectEqual(Command.disas, Command.parse("disassemble").?);
    try std.testing.expectEqual(Command.snapshot, Command.parse("snapshot").?);
}

test "help and version have both long and short spellings" {
    try std.testing.expectEqual(Command.help, Command.parse("-h").?);
    try std.testing.expectEqual(Command.help, Command.parse("--help").?);
    try std.testing.expectEqual(Command.version, Command.parse("-V").?);
    try std.testing.expectEqual(Command.version, Command.parse("--version").?);
}

test "unknown words are rejected rather than guessed at" {
    try std.testing.expect(Command.parse("frobnicate") == null);
    try std.testing.expect(Command.parse("") == null);
    try std.testing.expect(Command.parse("RUN") == null);
}

test "the usage text lists every command a user can type" {
    for ([_][]const u8{ "run", "info", "disas", "snapshot" }) |name| {
        try std.testing.expect(std.mem.indexOf(u8, usage, name) != null);
    }
}
