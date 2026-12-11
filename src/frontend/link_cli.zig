//! `ladybug link FILE` (PLAN.md M33 FT-12): a linked set of machines, each
//! booted as `emu` boots it, run on one clock (src/core/linkset.zig).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const linkset = @import("../core/linkset.zig");
const linksnap = @import("../core/linksnap.zig");
const linkpeer = @import("../core/linkpeer.zig");
const lua_plugin = @import("../emu.zig").lua_plugin;
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const AgentJson = @import("agent_json.zig");
const instrument = @import("../analysis/instrument.zig");
const hle_mod = @import("../rehost/hle.zig");

pub const usage =
    \\usage: ladybug link FILE [options]
    \\
    \\Run the machines a link file names on one clock, joined by its links
    \\(docs/link.md). Each member boots as `ladybug emu` boots it; the set
    \\runs in slices no longer than the shortest link's latency.
    \\
    \\  --json               one ladybug.link/1 object on stdout
    \\  --max-time T         stop at set time T (ns, or with us, ms, s)
    \\  --quantum NS         the slice, in place of the file's (at most the
    \\                       least latency of the links)
    \\  --trace-dir D        each member's trace in D/<member>.trace, its log
    \\                       lines (stderr's) in D/<member>.log
    \\  --link-log D         write each end's link log, D/<member>.<device>.lbinput
    \\  --replay-member M    run member M alone, its arrivals from the link
    \\                       logs in --link-log D
    \\  --state-hash         each member's state hash at the end
    \\  --snapshot-out F     save the set (LBLINK) where the run ends
    \\  --snapshot-at T      with --snapshot-out: save it at the first
    \\                       boundary at or after set time T, and run on
    \\  --restore F          start from a saved set, not from power-on
    \\
    \\Exit status: the first stopped member's, as emu's (0 at --max-time);
    \\2 usage, 3 setup.
    \\
;

const EXIT_USAGE: u8 = 2;
const EXIT_SETUP: u8 = 3;

const Opts = struct {
    file: []const u8 = "",
    json: bool = false,
    max_time: ?u64 = null,
    quantum: ?u64 = null,
    trace_dir: []const u8 = "",
    link_log: []const u8 = "",
    replay_member: []const u8 = "",
    state_hash: bool = false,
    snapshot_out: []const u8 = "",
    snapshot_at: ?u64 = null,
    restore: []const u8 = "",
};

/// A time: ns, or a number with ns, us, ms or s after it.
fn parseTime(s: []const u8) ?u64 {
    const units = [_]struct { []const u8, u64 }{ .{ "ns", 1 }, .{ "us", 1000 }, .{ "ms", 1_000_000 }, .{ "s", 1_000_000_000 } };
    for (units) |u| if (std.mem.endsWith(u8, s, u[0])) {
        const n = std.fmt.parseInt(u64, s[0 .. s.len - u[0].len], 10) catch return null;
        return std.math.mul(u64, n, u[1]) catch null;
    };
    return std.fmt.parseInt(u64, s, 10) catch null;
}

fn parse(args: []const []const u8, err: *Io.Writer) !?Opts {
    var o: Opts = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const val = struct {
            fn f(xs: []const []const u8, k: *usize, e: *Io.Writer, name: []const u8) !?[]const u8 {
                if (k.* + 1 >= xs.len) {
                    try e.print("ladybug link: {s} needs a value\n", .{name});
                    return null;
                }
                k.* += 1;
                return xs[k.*];
            }
        }.f;
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try err.writeAll(usage);
            return null;
        } else if (std.mem.eql(u8, a, "--json")) {
            o.json = true;
        } else if (std.mem.eql(u8, a, "--state-hash")) {
            o.state_hash = true;
        } else if (std.mem.eql(u8, a, "--max-time")) {
            const v = (try val(args, &i, err, a)) orelse return null;
            o.max_time = parseTime(v) orelse {
                try err.print("ladybug link: --max-time {s}: not a time\n", .{v});
                return null;
            };
        } else if (std.mem.eql(u8, a, "--quantum")) {
            const v = (try val(args, &i, err, a)) orelse return null;
            o.quantum = parseTime(v) orelse {
                try err.print("ladybug link: --quantum {s}: not a time\n", .{v});
                return null;
            };
        } else if (std.mem.eql(u8, a, "--trace-dir")) {
            o.trace_dir = (try val(args, &i, err, a)) orelse return null;
        } else if (std.mem.eql(u8, a, "--link-log")) {
            o.link_log = (try val(args, &i, err, a)) orelse return null;
        } else if (std.mem.eql(u8, a, "--replay-member")) {
            o.replay_member = (try val(args, &i, err, a)) orelse return null;
        } else if (std.mem.eql(u8, a, "--snapshot-out")) {
            o.snapshot_out = (try val(args, &i, err, a)) orelse return null;
        } else if (std.mem.eql(u8, a, "--restore")) {
            o.restore = (try val(args, &i, err, a)) orelse return null;
        } else if (std.mem.eql(u8, a, "--snapshot-at")) {
            const v = (try val(args, &i, err, a)) orelse return null;
            o.snapshot_at = parseTime(v) orelse {
                try err.print("ladybug link: --snapshot-at {s}: not a time\n", .{v});
                return null;
            };
        } else if (a.len > 0 and a[0] == '-') {
            try err.print("ladybug link: unknown option '{s}'\n\n{s}", .{ a, usage });
            return null;
        } else if (o.file.len == 0) {
            o.file = a;
        } else {
            try err.print("ladybug link: one link file only ('{s}')\n", .{a});
            return null;
        }
    }
    if (o.file.len == 0) {
        try err.writeAll(usage);
        return null;
    }
    if (o.replay_member.len > 0 and o.link_log.len == 0) {
        try err.writeAll("ladybug link: --replay-member replays from --link-log DIR\n");
        return null;
    }
    if (o.replay_member.len > 0 and (o.snapshot_out.len > 0 or o.restore.len > 0)) {
        try err.writeAll("ladybug link: --replay-member runs one member from its link logs, from power-on: a snapshot is the whole set's (--snapshot-out, --restore)\n");
        return null;
    }
    if (o.snapshot_at != null and o.snapshot_out.len == 0) {
        try err.writeAll("ladybug link: --snapshot-at says when; --snapshot-out FILE where to\n");
        return null;
    }
    return o;
}

/// One member's parts beside its session.
const Part = struct {
    s: ?*Session = null,
    /// A scripted peer: its console is its log lines (dev:log, print).
    peer: ?*linkpeer.Peer = null,
    console: AgentJson.Keep = undefined,
    console_buf: [256]u8 = undefined,
    console_on: bool = false,
    trace_file: ?Io.File = null,
    trace_buf: [1 << 16]u8 = undefined,
    trace_fw: Io.File.Writer = undefined,
    log_file: ?Io.File = null,
    log_buf: [4096]u8 = undefined,
    log_fw: Io.File.Writer = undefined,
    instr: ?instrument.Core = null,
    hle: ?*hle_mod.Hle = null,
    boot_stop: ?Stop = null,
};

/// An end's link log, or a link's pcap, being written: to the file, and
/// kept (a snapshot holds what was written so far).
const LogOut = struct {
    file: Io.File,
    buf: [4096]u8 = undefined,
    fw: Io.File.Writer = undefined,
    tee: linksnap.Tee = undefined,
};

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    const o = (try parse(args, err)) orelse return EXIT_USAGE;
    const text = Io.Dir.cwd().readFileAlloc(io, o.file, gpa, .limited(1 << 20)) catch |e| {
        try err.print("ladybug link: cannot read '{s}': {t}\n", .{ o.file, e });
        return EXIT_SETUP;
    };
    defer gpa.free(text);
    var diag: linkset.Diagnostic = .{};
    var lf = linkset.LinkFile.parse(gpa, text, std.fs.path.dirname(o.file) orelse "", &diag) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => {
            try err.print("ladybug link: {s}: {s}\n", .{ o.file, diag.message() });
            return EXIT_SETUP;
        },
    };
    defer lf.deinit();
    const only: ?usize = if (o.replay_member.len > 0) lf.memberIndex(o.replay_member) orelse {
        try err.print("ladybug link: --replay-member: no member \"{s}\" in '{s}'\n", .{ o.replay_member, o.file });
        return EXIT_SETUP;
    } else null;

    if (o.trace_dir.len > 0) Io.Dir.cwd().createDirPath(io, o.trace_dir) catch |e| {
        try err.print("ladybug link: cannot create '{s}': {t}\n", .{ o.trace_dir, e });
        return EXIT_SETUP;
    };
    if (o.link_log.len > 0 and only == null) Io.Dir.cwd().createDirPath(io, o.link_log) catch |e| {
        try err.print("ladybug link: cannot create '{s}': {t}\n", .{ o.link_log, e });
        return EXIT_SETUP;
    };

    const parts = try gpa.alloc(Part, lf.members.len);
    defer gpa.free(parts);
    for (parts) |*p| p.* = .{};
    defer for (parts) |*p| {
        if (p.hle) |h| h.destroy();
        if (p.instr) |*x| x.deinit();
        if (p.s) |s| s.destroy();
        if (p.peer) |x| x.destroy();
        if (p.console_on) p.console.deinit();
        if (p.trace_file) |f| {
            p.trace_fw.interface.flush() catch {};
            f.close(io);
        }
        if (p.log_file) |f| {
            p.log_fw.interface.flush() catch {};
            f.close(io);
        }
    };
    const sessions = try gpa.alloc(?*Session, lf.members.len);
    defer gpa.free(sessions);
    @memset(sessions, null);
    const peers = try gpa.alloc(?*linkpeer.Peer, lf.members.len);
    defer gpa.free(peers);
    @memset(peers, null);
    // Peers never stop: a set of them alone runs to --max-time.
    if (only == null and o.max_time == null) {
        for (lf.members) |m| {
            if (m.script == null) break;
        } else {
            try err.print("ladybug link: every member of '{s}' is a scripted peer, and a peer never stops: give --max-time\n", .{o.file});
            return EXIT_USAGE;
        }
    }

    for (lf.members, parts, 0..) |m, *p, mi| {
        if (only) |k| if (k != mi) continue;
        p.console = .init(gpa, null, .head, 1 << 20, &p.console_buf);
        p.console_on = true;
        if (m.script) |path| {
            var ld: lua_plugin.Diagnostic = .{};
            p.peer = linkpeer.Peer.create(gpa, io, m.name, path, m.model, m.args_json, &p.console.interface, &ld) catch |e| switch (e) {
                error.OutOfMemory => return e,
                error.PeerFailed => {
                    try err.print("ladybug link: member \"{s}\": {s}\n", .{ m.name, ld.text() });
                    return EXIT_SETUP;
                },
            };
            peers[mi] = p.peer;
            continue;
        }
        var log_out: *Io.Writer = err;
        if (o.trace_dir.len > 0) {
            p.trace_file = try createIn(io, o.trace_dir, m.name, ".trace", err) orelse return EXIT_SETUP;
            p.trace_fw = .init(p.trace_file.?, io, &p.trace_buf);
            p.log_file = try createIn(io, o.trace_dir, m.name, ".log", err) orelse return EXIT_SETUP;
            p.log_fw = .init(p.log_file.?, io, &p.log_buf);
            log_out = &p.log_fw.interface;
        }
        var sdiag = session_mod.Diagnostic{};
        p.s = Session.create(gpa, io, .{
            .machine_path = m.machine,
            .image_path = m.image,
            .console = &p.console.interface,
            .log_out = log_out,
            .fault_log = log_out,
        }, &sdiag) catch |e| switch (e) {
            error.SetupFailed => {
                try err.print("ladybug link: member \"{s}\": {s}\n", .{ m.name, sdiag.message() });
                return EXIT_SETUP;
            },
            else => return e,
        };
        const s = p.s.?;
        sessions[mi] = s;
        if (s.notExact()) {
            try err.print("ladybug link: member \"{s}\": \"schedule\": \"threads\" is not exact, and a linked set is\n", .{m.name});
            return EXIT_SETUP;
        }
        if (p.trace_file != null) s.setTrace(&p.trace_fw.interface);
        // As `emu` sets it up with no options.
        s.setOpt(true, false, true, true, true, true, false, null, null, null, false, false);
        s.setTraceOpt(true);
        s.setJit(null, null, null);
        p.boot_stop = s.boot();
        p.instr = instrument.Core.init(gpa, s);
        p.hle = hle_mod.Hle.fromMachine(gpa, io, s, &p.instr.?, m.machine, &.{}, &p.console.interface, log_out) catch |e| {
            if (e != error.SetupFailed) try err.print("ladybug link: member \"{s}\": hle: {t}\n", .{ m.name, e });
            return EXIT_SETUP;
        };
        try p.instr.?.attach();
    }

    const set = linkset.Set.init(gpa, &lf, sessions, .{ .quantum_ns = o.quantum, .peers = peers }, &diag) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => {
            try err.print("ladybug link: {s}: {s}\n", .{ o.file, diag.message() });
            return EXIT_SETUP;
        },
    };
    defer set.deinit();
    set.startPeers(&diag) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => {
            try err.print("ladybug link: {s}: {s}\n", .{ o.file, diag.message() });
            return EXIT_SETUP;
        },
    };
    // A member that stopped in its reset is stopped from the start.
    for (parts, set.members) |p, *m| if (p.boot_stop) |b| {
        m.stop = b;
    };

    // From a saved set: every member's state and the coordinator's, or
    // nothing (linksnap.zig checks the whole file first).
    var image: ?linksnap.Image = null;
    defer if (image) |*x| x.deinit();
    if (o.restore.len > 0) {
        const bytes = Io.Dir.cwd().readFileAlloc(io, o.restore, gpa, .unlimited) catch |e| {
            try err.print("ladybug link: cannot read snapshot '{s}': {t}\n", .{ o.restore, e });
            return EXIT_SETUP;
        };
        defer gpa.free(bytes);
        image = linksnap.Image.read(gpa, bytes, &diag) catch |e| switch (e) {
            error.OutOfMemory => return e,
            error.Refused => {
                try err.print("ladybug link: cannot restore '{s}': {s}\n", .{ o.restore, diag.message() });
                return EXIT_SETUP;
            },
        };
        const img = &image.?;
        if (o.max_time) |mt| if (mt < img.now_ns) {
            try err.print("ladybug link: --max-time {d} ns is before the snapshot's time, {d} ns: a set does not run backwards\n", .{ mt, img.now_ns });
            return EXIT_USAGE;
        };
        // The logs and pcaps this run writes must go on from the saved
        // run's: checked before anything is restored.
        if (missingLog(set, img, o.link_log.len > 0)) |what| {
            try err.print("ladybug link: cannot restore '{s}': the run that saved it did not write {s}, so what came before the snapshot is not there to go on from\n", .{ o.restore, what });
            return EXIT_SETUP;
        }
        linksnap.restore(gpa, set, img, &diag) catch |e| switch (e) {
            error.OutOfMemory => return e,
            error.Refused => {
                try err.print("ladybug link: cannot restore '{s}': {s}\n", .{ o.restore, diag.message() });
                return EXIT_SETUP;
            },
        };
        // It goes on at the slice it ran at, unless told another.
        if (o.quantum == null) set.quantum_ns = img.quantum_ns;
        for (parts, img.members) |*p, mi| {
            if (!p.console_on) continue;
            // What a peer's create logged is not the restored run's: its
            // log is the saved one's, then what it logs from here.
            if (p.peer != null) {
                p.console.interface.flush() catch {};
                p.console.kept.clearRetainingCapacity();
            }
            try p.console.kept.appendSlice(gpa, mi.console);
            p.console.dropped = mi.console_dropped;
        }
    }

    // A member replayed alone gets its arrivals, and where the set ended,
    // from its ends' link logs: one with no end has none.
    if (only) |k| {
        const has_end = for (set.ends) |e| {
            if (e.member == &set.members[k]) break true;
        } else for (set.eth_ends) |e| {
            if (e.member == &set.members[k]) break true;
        } else for (set.can_ends) |e| {
            if (e.member == &set.members[k]) break true;
        } else false;
        if (!has_end) {
            try err.print("ladybug link: --replay-member {s}: it is the end of no link, so no link log holds its run (it ran as `emu` runs it)\n", .{o.replay_member});
            return EXIT_SETUP;
        }
    }

    // The link logs: written, or (one member alone) replayed.
    var logs: std.ArrayList(*LogOut) = .empty;
    defer {
        for (logs.items) |l| {
            l.fw.interface.flush() catch {};
            l.file.close(io);
            l.tee.deinit();
            gpa.destroy(l);
        }
        logs.deinit(gpa);
    }
    // Each end's and each link's, in the order a snapshot has them: UART
    // ends, Ethernet ends, CAN ends, Ethernet links, CAN links.
    const n_ends = set.ends.len + set.eth_ends.len + set.can_ends.len;
    const sinks = try gpa.alloc(?*LogOut, n_ends + set.eth_links.len + set.can_links.len);
    defer gpa.free(sinks);
    @memset(sinks, null);
    // UART ends, then Ethernet ends, then CAN ends.
    if (o.link_log.len > 0) for (0..n_ends) |ei| {
        const n_ue = set.ends.len + set.eth_ends.len;
        const uart: ?*linkset.End = if (ei < set.ends.len) set.ends[ei] else null;
        const eth: ?*linkset.EthEnd = if (uart == null and ei < n_ue) set.eth_ends[ei - set.ends.len] else null;
        const can: ?*linkset.CanEnd = if (ei >= n_ue) set.can_ends[ei - n_ue] else null;
        const member = if (uart) |e| e.member else if (eth) |e| e.member else can.?.member;
        const device = if (uart) |e| e.device else if (eth) |e| e.device else can.?.device;
        if (!member.built()) continue;
        var name_buf: [512]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "{s}.{s}", .{ member.name, device }) catch {
            try err.print("ladybug link: the end {s}:{s} has too long a name\n", .{ member.name, device });
            return EXIT_SETUP;
        };
        if (only != null) {
            var path_buf: [std.fs.max_path_bytes]u8 = undefined;
            const path = std.fmt.bufPrint(&path_buf, "{s}/{s}.lbinput", .{ o.link_log, name }) catch {
                try err.print("ladybug link: '{s}' is too long a path\n", .{o.link_log});
                return EXIT_SETUP;
            };
            const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30)) catch |x| {
                try err.print("ladybug link: cannot read the link log '{s}': {t}\n", .{ path, x });
                return EXIT_SETUP;
            };
            defer gpa.free(bytes);
            (if (uart) |e| set.replayFrom(e, bytes, &diag) else if (eth) |e| set.replayEthFrom(e, bytes, &diag) else set.replayCanFrom(can.?, bytes, &diag)) catch |x| switch (x) {
                error.OutOfMemory => return x,
                else => {
                    try err.print("ladybug link: cannot replay '{s}': {s}\n", .{ path, diag.message() });
                    return EXIT_SETUP;
                },
            };
        } else {
            const f = try createIn(io, o.link_log, name, ".lbinput", err) orelse return EXIT_SETUP;
            const l = gpa.create(LogOut) catch |x| {
                f.close(io);
                return x;
            };
            l.* = .{ .file = f };
            l.fw = .init(f, io, &l.buf);
            l.tee = .init(gpa, &l.fw.interface);
            logs.append(gpa, l) catch |x| {
                f.close(io);
                gpa.destroy(l);
                return x;
            };
            sinks[ei] = l;
            const w = &l.tee.interface;
            if (image) |*img| {
                // The saved run's log so far, then this run's records.
                const lg = img.logs.?;
                const had = (if (uart != null) lg.uart[ei] else if (eth != null) lg.eth[ei - set.ends.len] else lg.can[ei - n_ue]).?;
                w.writeAll(had) catch {};
                if (uart) |e| {
                    e.log = w;
                } else if (eth) |e| {
                    e.log = w;
                } else can.?.flog.log = w;
            } else if (uart) |e| {
                set.logTo(e, w) catch {};
            } else if (eth) |e| {
                set.logEthTo(e, w) catch {};
            } else set.logCanTo(can.?, w) catch {};
        }
    };

    // Each Ethernet and CAN link's pcap, where the link file names one
    // (not for a member replayed alone: the others' frames are not there).
    if (only == null) for (0..set.eth_links.len + set.can_links.len) |li| {
        const eth: ?*linkset.EthLink = if (li < set.eth_links.len) set.eth_links[li] else null;
        const can: ?*linkset.CanLink = if (eth == null) set.can_links[li - set.eth_links.len] else null;
        const path = (if (eth) |l| l.spec.pcap else can.?.spec.pcap) orelse continue;
        const f = Io.Dir.cwd().createFile(io, path, .{}) catch |x| {
            try err.print("ladybug link: cannot create the pcap '{s}': {t}\n", .{ path, x });
            return EXIT_SETUP;
        };
        const p = gpa.create(LogOut) catch |x| {
            f.close(io);
            return x;
        };
        p.* = .{ .file = f };
        p.fw = .init(f, io, &p.buf);
        p.tee = .init(gpa, &p.fw.interface);
        logs.append(gpa, p) catch |x| {
            f.close(io);
            gpa.destroy(p);
            return x;
        };
        sinks[n_ends + li] = p;
        const w = &p.tee.interface;
        if (image) |*img| {
            const lg = img.logs.?;
            w.writeAll((if (eth != null) lg.eth_pcap[li] else lg.can_pcap[li - set.eth_links.len]).?) catch {};
            if (eth) |l| l.pcap = w else can.?.pcap = w;
        } else if (eth) |l| l.pcapTo(w) catch {
            l.pcap_failed = true;
        } else can.?.pcapTo(w) catch {
            can.?.pcap_failed = true;
        };
    };

    const restored_ns: ?u64 = if (image != null) set.now_ns else null;
    var saved_ns: ?u64 = null;
    var ended: linkset.Set.Ended = undefined;
    if (o.snapshot_at) |t| {
        // To the first boundary at or after T -- one the run has anyway,
        // so taking the snapshot moves nothing -- then on.
        const q = set.quantum_ns;
        var target = if (t <= set.now_ns) set.now_ns else (std.math.divCeil(u64, t, q) catch unreachable) *| q;
        if (o.max_time) |mt| target = @min(target, mt);
        ended = set.run(target) catch |e| {
            try err.print("ladybug link: internal error while running: {t}\n", .{e});
            return EXIT_SETUP;
        };
        if (!try saveSet(gpa, io, set, parts, sinks, o.snapshot_out, err)) return EXIT_SETUP;
        saved_ns = set.now_ns;
    }
    ended = set.run(o.max_time) catch |e| {
        try err.print("ladybug link: internal error while running: {t}\n", .{e});
        return EXIT_SETUP;
    };
    // Where the run ends, before its logs get their last records. The
    // trace lines its members hold -- each one's last instruction, not
    // final until its next starts -- are the snapshot's, for the run that
    // restores it to write: not this one.
    if (o.snapshot_out.len > 0 and saved_ns == null) {
        if (!try saveSet(gpa, io, set, parts, sinks, o.snapshot_out, err)) return EXIT_SETUP;
        saved_ns = set.now_ns;
        for (set.members) |m| if (m.s) |s| s.dropHeldTraces();
    }
    set.releaseTraces();
    set.endLogs(ended);
    for (parts) |*p| {
        if (p.console_on) p.console.interface.flush() catch {};
        if (p.trace_file != null) p.trace_fw.interface.flush() catch {};
    }

    // The exit status: the first stopped member's, in the file's order.
    var code: u8 = 0;
    for (set.members) |m| if (m.stop) |st| {
        code = AgentJson.exitFor(st, .none);
        break;
    };

    for (set.members) |m| if (m.peer) |p| if (p.failure.message()) |msg| {
        try err.print("ladybug link: member \"{s}\": {s}\n", .{ m.name, msg });
    };

    if (o.json) {
        try writeJson(out, set, &lf, parts, ended, code, o.state_hash, restored_ns, if (saved_ns) |t| .{ .path = o.snapshot_out, .time_ns = t } else null);
    } else {
        for (set.members, parts) |m, *p| {
            if (m.peer) |peer| {
                try out.print("--- {s} (a scripted peer's log) ---\n", .{m.name});
                try out.writeAll(p.console.bytes());
                if (p.console.bytes().len > 0 and p.console.bytes()[p.console.bytes().len - 1] != '\n') try out.writeByte('\n');
                try out.print("--- {s}: {s}, {d} event(s)\n", .{ m.name, if (m.stop != null) "stopped by its script's error" else "a scripted peer", peer.events });
                continue;
            }
            const s = m.s orelse continue;
            try out.print("--- {s} (console) ---\n", .{m.name});
            try out.writeAll(p.console.bytes());
            if (p.console.bytes().len > 0 and p.console.bytes()[p.console.bytes().len - 1] != '\n') try out.writeByte('\n');
            try out.print("--- {s}: ", .{m.name});
            if (m.stop) |st| {
                try out.writeAll("stop: ");
                try st.describe(out);
                try out.print(" at {d} ns", .{m.stop_ns});
            } else try out.writeAll("running");
            try out.print(", {d} instructions, clock {d}\n", .{ s.retired(), s.machineClock() });
            if (o.state_hash) try out.print("state: {x:0>16} retired={d}\n", .{ std.hash.Wyhash.hash(0, s.stateBytes()), s.retired() });
        }
        for (set.links) |l| try out.print("link uart {s}:{s} <-> {s}:{s}: {d} and {d} byte(s) sent\n", .{
            l.ends[0].member.name, l.ends[0].device, l.ends[1].member.name, l.ends[1].device, l.sent[0], l.sent[1],
        });
        for (set.eth_links) |l| {
            try out.writeAll(if (l.spec.kind == .radio) "link radio" else "link ethernet");
            for (l.ends) |e| try out.print(" {s}:{s} ({d} frame(s), {d} bytes)", .{ e.member.name, e.device, e.frames, e.bytes });
            try out.writeAll(" sent");
            // A radio frame timed at the bound, not where its header said.
            if (l.late != 0 or l.early != 0) try out.print("; {d} late, {d} early (not at the time their headers gave)", .{ l.late, l.early });
            try out.writeAll("\n");
        }
        for (set.can_links) |l| {
            try out.writeAll("link can");
            for (l.ends) |e| try out.print(" {s}:{s} ({d} frame(s), {d} data bytes)", .{ e.member.name, e.device, e.frames, e.bytes });
            try out.writeAll(" sent\n");
        }
        try out.print("link: {s} at {d} ns (quantum {d} ns)\n", .{ @tagName(ended), set.now_ns, set.quantum_ns });
        if (restored_ns) |t| try out.print("link: restored from {s} at {d} ns\n", .{ o.restore, t });
    }
    for (set.ends) |e| if (e.log_failed) try err.print("ladybug link: could not write all of {s}:{s}'s link log\n", .{ e.member.name, e.device });
    for (set.eth_ends) |e| if (e.log_failed) try err.print("ladybug link: could not write all of {s}:{s}'s link log\n", .{ e.member.name, e.device });
    for (set.eth_links) |l| if (l.pcap_failed) try err.print("ladybug link: could not write all of the pcap '{s}'\n", .{l.spec.pcap orelse ""});
    for (set.can_ends) |e| if (e.flog.failed) try err.print("ladybug link: could not write all of {s}:{s}'s link log\n", .{ e.member.name, e.device });
    for (set.can_links) |l| if (l.pcap_failed) try err.print("ladybug link: could not write all of the pcap '{s}'\n", .{l.spec.pcap orelse ""});
    return code;
}

/// What a run restored from `img` would write and the saved run did not:
/// null when every link log (`want_logs`) and pcap it writes has its
/// beginning in the snapshot.
fn missingLog(set: *linkset.Set, img: *const linksnap.Image, want_logs: bool) ?[]const u8 {
    const lg = img.logs orelse {
        if (want_logs) return "link logs (--link-log)";
        for (set.eth_links) |l| if (l.spec.pcap != null) return "the links' pcaps";
        for (set.can_links) |l| if (l.spec.pcap != null) return "the links' pcaps";
        return null;
    };
    if (want_logs) {
        if (lg.uart.len != set.ends.len or lg.eth.len != set.eth_ends.len or lg.can.len != set.can_ends.len) return "these ends' link logs";
        for ([_][]const ?[]const u8{ lg.uart, lg.eth, lg.can }) |list| for (list) |x| if (x == null) return "link logs (--link-log)";
    }
    if (lg.eth_pcap.len != set.eth_links.len or lg.can_pcap.len != set.can_links.len) return "these links' pcaps";
    for (set.eth_links, lg.eth_pcap) |l, x| if (l.spec.pcap != null and x == null) return "an Ethernet link's pcap (the link file's \"pcap\")";
    for (set.can_links, lg.can_pcap) |l, x| if (l.spec.pcap != null and x == null) return "a CAN link's pcap (the link file's \"pcap\")";
    return null;
}

/// `--snapshot-out`: the set now (a boundary) to `path`. False when it
/// cannot be (said on `err`).
fn saveSet(gpa: Allocator, io: Io, set: *linkset.Set, parts: []Part, sinks: []const ?*LogOut, path: []const u8, err: *Io.Writer) !bool {
    const consoles = try gpa.alloc(linksnap.Extra.Console, parts.len);
    defer gpa.free(consoles);
    for (parts, consoles) |*p, *c| {
        c.* = .{};
        if (!p.console_on) continue;
        p.console.interface.flush() catch {};
        c.* = .{ .bytes = p.console.bytes(), .dropped = p.console.dropped };
    }
    const kept = try gpa.alloc(?[]const u8, sinks.len);
    defer gpa.free(kept);
    for (sinks, kept) |sk, *k| k.* = if (sk) |l| l.tee.kept.items else null;
    const a = set.ends.len;
    const b = a + set.eth_ends.len;
    const c = b + set.can_ends.len;
    const d = c + set.eth_links.len;
    var diag: linksnap.Diagnostic = .{};
    const bytes = linksnap.save(gpa, set, .{ .consoles = consoles, .logs = .{
        .uart = kept[0..a],
        .eth = kept[a..b],
        .can = kept[b..c],
        .eth_pcap = kept[c..d],
        .can_pcap = kept[d..],
    } }, &diag) catch |e| switch (e) {
        error.OutOfMemory => return e,
        error.Refused => {
            try err.print("ladybug link: cannot snapshot: {s}\n", .{diag.message()});
            return false;
        },
    };
    defer gpa.free(bytes);
    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes }) catch |e| {
        try err.print("ladybug link: cannot write '{s}': {t}\n", .{ path, e });
        return false;
    };
    try err.print("snapshot: {s} at {d} ns ({d} bytes)\n", .{ path, set.now_ns, bytes.len });
    return true;
}

fn createIn(io: Io, dir: []const u8, name: []const u8, ext: []const u8, err: *Io.Writer) !?Io.File {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrint(&buf, "{s}/{s}{s}", .{ dir, name, ext }) catch {
        try err.print("ladybug link: '{s}/{s}{s}' is too long a path\n", .{ dir, name, ext });
        return null;
    };
    return Io.Dir.cwd().createFile(io, path, .{}) catch |e| {
        try err.print("ladybug link: cannot create '{s}': {t}\n", .{ path, e });
        return null;
    };
}

/// The `ladybug.link/1` object (docs/json.md).
fn writeJson(out: *Io.Writer, set: *linkset.Set, lf: *const linkset.LinkFile, parts: []Part, ended: linkset.Set.Ended, code: u8, state_hash: bool, restored_ns: ?u64, saved: ?struct { path: []const u8, time_ns: u64 }) !void {
    var jw: std.json.Stringify = .{ .writer = out };
    try jw.beginObject();
    try jw.objectField("schema");
    try jw.write(AgentJson.schema.link);
    try jw.objectField("exit_code");
    try jw.write(code);
    try jw.objectField("ended");
    try jw.write(@tagName(ended));
    try jw.objectField("time_ns");
    try jw.write(set.now_ns);
    try jw.objectField("quantum_ns");
    try jw.write(set.quantum_ns);
    if (restored_ns) |t| {
        try jw.objectField("restored_ns");
        try jw.write(t);
    }
    if (saved) |sv| {
        try jw.objectField("snapshot");
        try jw.beginObject();
        try jw.objectField("path");
        try jw.write(sv.path);
        try jw.objectField("time_ns");
        try jw.write(sv.time_ns);
        try jw.endObject();
    }
    try jw.objectField("members");
    try jw.beginArray();
    for (set.members, parts, lf.members) |m, *p, spec| {
        if (m.peer) |peer| {
            try jw.beginObject();
            try jw.objectField("name");
            try jw.write(m.name);
            try jw.objectField("script");
            try jw.write(spec.script.?);
            try jw.objectField("model");
            try jw.write(spec.model);
            try jw.objectField("stopped");
            try jw.write(m.stop != null);
            if (peer.failure.message()) |msg| {
                try jw.objectField("stop_ns");
                try jw.write(m.stop_ns);
                try jw.objectField("error");
                try jw.write(msg);
            }
            try jw.objectField("events");
            try jw.write(peer.events);
            try jw.objectField("console");
            try jw.write(p.console.bytes());
            try jw.endObject();
            continue;
        }
        const s = m.s orelse continue;
        try jw.beginObject();
        try jw.objectField("name");
        try jw.write(m.name);
        try jw.objectField("stopped");
        try jw.write(m.stop != null);
        if (m.stop != null) {
            try jw.objectField("stop_ns");
            try jw.write(m.stop_ns);
        }
        try jw.objectField("clock");
        try jw.write(s.machineClock());
        try jw.objectField("member_time_ns");
        try jw.write(m.clock.ns(s.machineClock()));
        if (state_hash) {
            var hb: [16]u8 = undefined;
            try jw.objectField("state_hash");
            try jw.write(std.fmt.bufPrint(&hb, "{x:0>16}", .{std.hash.Wyhash.hash(0, s.stateBytes())}) catch unreachable);
        }
        try jw.objectField("emu");
        try jw.beginWriteRaw();
        try AgentJson.writeEmu(jw.writer, s, .{
            .image = spec.image,
            .machine = spec.machine,
            .stop = m.stop orelse .max_insns,
            .code = if (m.stop) |st| AgentJson.exitFor(st, .none) else 0,
            .console = p.console.bytes(),
            .console_dropped = p.console.dropped,
        });
        jw.endWriteRaw();
        try jw.endObject();
    }
    try jw.endArray();
    try jw.objectField("links");
    try jw.beginArray();
    for (set.links) |l| {
        try jw.beginObject();
        try jw.objectField("kind");
        try jw.write(@tagName(l.spec.kind));
        try jw.objectField("ends");
        try jw.beginArray();
        for (l.ends) |e| {
            var nb: [256]u8 = undefined;
            try jw.write(std.fmt.bufPrint(&nb, "{s}:{s}", .{ e.member.name, e.device }) catch e.device);
        }
        try jw.endArray();
        try jw.objectField("baud");
        try jw.write(l.spec.baud);
        try jw.objectField("latency_ns");
        try jw.write(l.spec.latencyNs());
        try jw.objectField("bytes");
        try jw.write(l.sent);
        try jw.endObject();
    }
    for (set.eth_links) |l| {
        try jw.beginObject();
        try jw.objectField("kind");
        try jw.write(@tagName(l.spec.kind));
        try jw.objectField("ends");
        try jw.beginArray();
        for (l.ends) |e| {
            var nb: [256]u8 = undefined;
            try jw.write(std.fmt.bufPrint(&nb, "{s}:{s}", .{ e.member.name, e.device }) catch e.device);
        }
        try jw.endArray();
        if (l.spec.kind == .radio) {
            try jw.objectField("loss");
            try jw.write(@as(f64, @floatFromInt(l.spec.loss_ppm)) / 1_000_000.0);
            try jw.objectField("seed");
            try jw.write(l.spec.seed);
            try jw.objectField("malformed");
            try jw.write(l.malformed);
            try jw.objectField("late");
            try jw.write(l.late);
            try jw.objectField("early");
            try jw.write(l.early);
        } else {
            try jw.objectField("rate");
            try jw.write(l.spec.rate);
        }
        try jw.objectField("latency_ns");
        try jw.write(l.spec.latencyNs());
        try jw.objectField("frames");
        try jw.beginArray();
        for (l.ends) |e| try jw.write(e.frames);
        try jw.endArray();
        try jw.objectField("bytes");
        try jw.beginArray();
        for (l.ends) |e| try jw.write(e.bytes);
        try jw.endArray();
        try jw.endObject();
    }
    for (set.can_links) |l| {
        try jw.beginObject();
        try jw.objectField("kind");
        try jw.write(@tagName(l.spec.kind));
        try jw.objectField("ends");
        try jw.beginArray();
        for (l.ends) |e| {
            var nb: [256]u8 = undefined;
            try jw.write(std.fmt.bufPrint(&nb, "{s}:{s}", .{ e.member.name, e.device }) catch e.device);
        }
        try jw.endArray();
        try jw.objectField("bitrate");
        try jw.write(l.spec.bitrate);
        try jw.objectField("latency_ns");
        try jw.write(l.spec.latencyNs());
        try jw.objectField("frames");
        try jw.beginArray();
        for (l.ends) |e| try jw.write(e.frames);
        try jw.endArray();
        try jw.objectField("bytes");
        try jw.beginArray();
        for (l.ends) |e| try jw.write(e.bytes);
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
    try jw.endObject();
    try out.writeByte('\n');
}

test "a time with its unit" {
    try std.testing.expectEqual(@as(?u64, 1500), parseTime("1500"));
    try std.testing.expectEqual(@as(?u64, 3_000), parseTime("3us"));
    try std.testing.expectEqual(@as(?u64, 20_000_000), parseTime("20ms"));
    try std.testing.expectEqual(@as(?u64, 2_000_000_000), parseTime("2s"));
    try std.testing.expectEqual(@as(?u64, null), parseTime("2h"));
}
