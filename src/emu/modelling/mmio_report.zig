//! The peripheral report (`emu --mmio-report FILE`, PLAN.md M27 AG-2):
//! what an agent reads to decide what to model next.
//!
//! An address-space hook, like `mmio_stats`, records every guest access
//! that lands outside RAM and ROM -- on a device window the machine file
//! maps, or on nothing at all -- per register and per access site (pc,
//! address). From the order of the accesses it finds the patterns that say
//! what a device must do:
//!
//!   - a *poll loop*: one pc reading one register again and again with no
//!     other device access in between. Which bits it tests is M10f's IR
//!     inference (`mmio_infer`, run by the engine's `inferPending` on the
//!     block that made the read): the report queues each new read site on
//!     a `mmio_model.Registry` and reads the inferred model back. Whether
//!     the loop was left (the value changed) or is still spinning at the
//!     stop says whether the bit is the problem.
//!   - *write then read back*: a register read after it was written --
//!     either it echoes what was written (a configuration register:
//!     storage is enough) or not (a status register, or a read-only one).
//!   - a register *read once*: an ID, a calibration value or a reset
//!     cause, read at init.
//!
//! Each register gets a suggestion (`ro`, `rw`, bits to hold set or
//! clear) that `ladybug scaffold` turns into a Lua model. With an SVD
//! (`--svd`), windows, registers and the tested bits get their names.
//!
//! `--stop-on unmodelled` is this hook too: the first access no region
//! claims ends the run (through `on_unmodelled`), and the report -- if
//! asked for -- holds everything up to it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stringify = std.json.Stringify;

const space_mod = @import("../space.zig");
const AddressSpace = space_mod.AddressSpace;
const Access = space_mod.Access;
const mmio_model = @import("mmio_model.zig");
const Model = mmio_model.Model;
const Key = mmio_model.Key;
const agent_json = @import("../../frontend/agent_json.zig");
const Symbols = agent_json.Symbols;
const svd = @import("../../analysis/svd.zig");

/// Consecutive reads of one site, with no other device access between,
/// that make a poll loop.
pub const POLL_MIN: u64 = 8;
const MAX_VALUES = 8;
/// Sites listed per register in the JSON (the busiest).
const MAX_SITES = 8;

const Values = struct {
    v: [MAX_VALUES]u64 = @splat(0),
    n: u8 = 0,
    many: bool = false,

    fn note(self: *Values, x: u64) void {
        for (self.v[0..self.n]) |s| if (s == x) return;
        if (self.n < MAX_VALUES) {
            self.v[self.n] = x;
            self.n += 1;
        } else self.many = true;
    }

    fn items(self: *const Values) []const u64 {
        return self.v[0..self.n];
    }
};

pub const Window = struct {
    /// The machine file's name for the device, or null when nothing maps
    /// the page (an unmodelled window is one 4 KiB page).
    name: ?[]const u8,
    base: u64,
    size: u64,
    reads: u64 = 0,
    writes: u64 = 0,
};

pub const Reg = struct {
    /// Where the accesses land: the device's address (through a bit-band
    /// window or an MMU, not the one the guest named).
    addr: u64,
    window: u32,
    width: u8 = 0,
    reads: u64 = 0,
    writes: u64 = 0,
    /// Of those, the ones through an alias or a bit-band window: counted,
    /// but their values (a bit-band access's is one bit) are not the
    /// register's and are not kept.
    aliased: u64 = 0,
    read_values: Values = .{},
    written_values: Values = .{},
    last_written: ?u64 = null,
    last_write_pc: u64 = 0,
    /// Reads that came after a write: how many, how many returned what
    /// was last written, and the first that did not.
    rb_count: u64 = 0,
    rb_match: u64 = 0,
    rb_mismatch: ?struct { write_pc: u64, read_pc: u64, written: u64, read: u64 } = null,
    first_pc: u64 = 0,
    first_value: u64 = 0,
};

pub const Site = struct {
    pc: u64,
    /// The address as the guest issued it: what M10f's models are keyed
    /// by.
    addr: u64,
    /// The register it lands on (`Reg.addr`).
    reg: u64,
    reads: u64 = 0,
    writes: u64 = 0,
    /// The current run of back-to-back reads, and the longest.
    run: u64 = 0,
    max_run: u64 = 0,
    prev: u64 = 0,
    first_value: u64 = 0,
    /// The distinct values read here: a site whose reads keep changing
    /// (a counter, a random number) is not waiting for anything.
    values: Values = .{},
    /// A run of at least POLL_MIN reads that ended with a different value:
    /// the loop's exit.
    left: ?struct { from: u64, to: u64, after: u64 } = null,
};

pub const Report = struct {
    gpa: Allocator,
    space: *AddressSpace,
    /// Not counting (a timeline's replay re-runs what it counted already).
    paused: bool = false,
    windows: std.ArrayList(Window) = .empty,
    regs: std.AutoArrayHashMapUnmanaged(u64, Reg) = .empty,
    sites: std.AutoArrayHashMapUnmanaged(Key, Site) = .empty,
    /// The site of the last device access, for runs.
    last: ?Key = null,
    /// Where inferred models come from: the session's registry under
    /// `"unmapped": "fuzz"` with models, else one of the report's own
    /// (null under `fuzz` without models: inferring there would change
    /// what reads return).
    registry: ?*mmio_model.Registry = null,
    own_registry: ?mmio_model.Registry = null,
    queued: std.AutoHashMapUnmanaged(Key, void) = .empty,
    /// `--stop-on unmodelled`: called once, at the first access no region
    /// claims.
    on_unmodelled: ?struct { ctx: ?*anyopaque, func: *const fn (?*anyopaque) void } = null,
    unmodelled: ?agent_json.Cause.Access = null,
    /// With an SVD, an unmodelled window is the peripheral it names.
    device: ?*const svd.Device = null,

    /// Make the report and, where it may, its inference registry.
    /// `install` it afterwards (the registry pointer is into `self`).
    pub fn init(gpa: Allocator, space: *AddressSpace) Report {
        return .{ .gpa = gpa, .space = space };
    }

    pub fn deinit(self: *Report) void {
        if (self.own_registry != null and self.space.models == &self.own_registry.?) self.space.models = null;
        if (self.own_registry) |*r| r.deinit();
        self.windows.deinit(self.gpa);
        self.regs.deinit(self.gpa);
        self.sites.deinit(self.gpa);
        self.queued.deinit(self.gpa);
    }

    /// Hook it into the address space, and arrange for poll sites' models
    /// to be inferred.
    pub fn install(self: *Report) !void {
        if (self.space.models) |m| {
            self.registry = m;
        } else if (self.space.policy != .fuzz) {
            // Under `log` and `fault` the registry decides nothing a read
            // returns; the engine only infers into it.
            self.own_registry = mmio_model.Registry.init(self.gpa);
            self.space.models = &self.own_registry.?;
            self.registry = &self.own_registry.?;
        }
        try self.space.addHook(.{ .ctx = self, .func = onAccess });
    }

    fn windowFor(self: *Report, landed: u64, region: ?*space_mod.Region) !u32 {
        var base, var size, const name = if (region) |r| .{ r.base, r.size, @as(?[]const u8, r.name) } else .{ landed & ~@as(u64, 0xfff), @as(u64, 0x1000), @as(?[]const u8, null) };
        // Unmodelled, with an SVD: the peripheral it names, not the page.
        if (region == null) if (self.device) |d| if (d.find(landed)) |h| {
            base = h.peripheral.base;
            size = h.peripheral.size;
        };
        for (self.windows.items, 0..) |w, i| if (w.base == base and w.size == size) return @intCast(i);
        try self.windows.append(self.gpa, .{ .name = name, .base = base, .size = size });
        return @intCast(self.windows.items.len - 1);
    }

    fn onAccess(ctx: ?*anyopaque, a: Access) ?u64 {
        const self: *Report = @ptrCast(@alignCast(ctx.?));
        if (a.kind == .fetch or a.host or self.paused) return null;
        if (a.phase == .before) {
            // Under `"unmapped": "fault"` an access to nothing fails, and
            // there is no after: it is recorded here, as it is issued (a
            // read with the value 0).
            if (self.space.policy != .fault or self.space.resolve(a.pa) != null) return null;
            if (a.addr >= space_mod.io_base) return null; // x86 ports never fault
            self.record(a, a.pa, null) catch {};
            self.noteUnmodelled(a);
            return null;
        }
        // Where it landed, as mmio_stats asks (a bit-band write lands on
        // the device byte; behind an MMU only the translation says).
        const landed = a.phys orelse if (a.pa != 0) a.pa else a.addr;
        var region: ?*space_mod.Region = null;
        if (self.space.resolve(landed)) |found| {
            switch (found[0].kind) {
                .mmio => region = found[0],
                else => return null,
            }
        }
        self.record(a, landed, region) catch {};
        if (region == null) self.noteUnmodelled(a);
        return null;
    }

    fn noteUnmodelled(self: *Report, a: Access) void {
        if (self.on_unmodelled == null or self.unmodelled != null) return;
        self.unmodelled = .{ .pc = a.pc, .kind = a.kind.name(), .addr = a.addr, .size = a.size, .value = a.value };
        self.on_unmodelled.?.func(self.on_unmodelled.?.ctx);
    }

    fn record(self: *Report, a: Access, landed: u64, region: ?*space_mod.Region) !void {
        // A bit-band access lands on a byte: count it against its word.
        const at = if (a.aliased) landed & ~@as(u64, 3) else landed;
        const gop = try self.regs.getOrPut(self.gpa, at);
        if (!gop.found_existing) gop.value_ptr.* = .{ .addr = at, .window = try self.windowFor(landed, region), .first_pc = a.pc, .first_value = a.value };
        const r = gop.value_ptr;
        const w = &self.windows.items[r.window];
        if (a.aliased) {
            r.aliased += 1;
            if (a.kind == .write) {
                r.writes += 1;
                w.writes += 1;
            } else {
                r.reads += 1;
                w.reads += 1;
            }
            return;
        }
        r.width = @max(r.width, a.size);
        const key = Key{ .pc = a.pc, .addr = a.addr };
        const sg = try self.sites.getOrPut(self.gpa, key);
        if (!sg.found_existing) sg.value_ptr.* = .{ .pc = a.pc, .addr = a.addr, .reg = landed, .first_value = a.value };
        const s = sg.value_ptr;
        const same = if (self.last) |l| l.pc == key.pc and l.addr == key.addr else false;
        self.last = key;
        if (a.kind == .write) {
            r.writes += 1;
            w.writes += 1;
            s.writes += 1;
            s.run = 0;
            r.written_values.note(a.value);
            r.last_written = a.value;
            r.last_write_pc = a.pc;
            return;
        }
        r.reads += 1;
        w.reads += 1;
        r.read_values.note(a.value);
        if (r.last_written) |lw| {
            r.rb_count += 1;
            if (lw == a.value) {
                r.rb_match += 1;
            } else if (r.rb_mismatch == null) r.rb_mismatch = .{ .write_pc = r.last_write_pc, .read_pc = a.pc, .written = lw, .read = a.value };
        }
        s.reads += 1;
        s.values.note(a.value);
        if (same and s.run > 0) {
            s.run += 1;
            if (a.value != s.prev and s.run > POLL_MIN and s.left == null) s.left = .{ .from = s.prev, .to = a.value, .after = s.run - 1 };
        } else s.run = 1;
        s.max_run = @max(s.max_run, s.run);
        s.prev = a.value;
        // A new read site: have the engine infer what it tests.
        if (!sg.found_existing) if (self.registry) |m| if (!m.isModelled(key)) {
            if (!self.queued.contains(key)) {
                try self.queued.put(self.gpa, key, {});
                try m.pending.append(m.gpa, key);
            }
        };
    }

    /// The bits a site's IR tests, from the inferred model.
    pub fn testedMask(self: *const Report, key: Key) ?u64 {
        const m = self.registry orelse return null;
        if (m.sites.get(key)) |site| switch (site.model) {
            .bitextract => |b| return (if (b.bits >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(b.bits)) - 1) << b.shift,
            .masked => |mask| return mask,
            else => {},
        };
        // A shape only the report's analysis follows (`lsls #21; bpl`,
        // `bgez`): the bits its branch tests. It overrides a `set` of {0}
        // (a zero compare of what is left after the shift).
        return m.tested.get(key);
    }

    pub fn inferred(self: *const Report, key: Key) ?Model {
        const m = self.registry orelse return null;
        const site = m.sites.get(key) orelse return null;
        // Under `fuzz`, a site no inference touched keeps the default.
        return if (site.model == .fuzz) null else site.model;
    }

    // -- the patterns ---------------------------------------------------------------

    pub const Poll = struct {
        site: *const Site,
        mask: ?u64,
        /// Still spinning when the run stopped.
        stuck: bool,
        /// The value it keeps reading (stuck), or read before it left.
        seen: u64,
        /// A loop that compares the whole value with constants (M10f's
        /// `set` model): a value it leaves on, and the constants.
        want: ?u64 = null,
        compared: []const u64 = &.{},
        /// `want` is a guess: nothing was inferred.
        guess: bool = false,
    };

    /// Is `s` a poll loop, and what does it wait for?
    pub fn poll(self: *const Report, s: *const Site) ?Poll {
        if (s.max_run < POLL_MIN) return null;
        const key = Key{ .pc = s.pc, .addr = s.addr };
        const stuck = if (self.last) |l| l.pc == s.pc and l.addr == s.addr and s.run >= POLL_MIN else false;
        var mask = self.testedMask(key);
        // Nothing inferred and the value keeps changing: not a wait.
        if (mask == null and self.inferred(key) == null and (s.values.n > 2 or s.values.many)) return null;
        if (mask == null) if (s.left) |l| {
            if (l.from != l.to) mask = l.from ^ l.to;
        };
        const seen = if (stuck) s.prev else if (s.left) |l| l.from else s.prev;
        var p = Poll{ .site = s, .mask = mask, .stuck = stuck, .seen = seen };
        if (self.testedMask(key) == null) if (self.inferred(key)) |m| if (m == .set and m.set.len > 0) {
            // It loops while the value is `seen`: if that is one of the
            // constants, any other value leaves (1, or 0 if it waits on
            // a 1 going away); else the loop waits for a constant.
            p.compared = m.set;
            p.mask = null;
            var hit = false;
            for (m.set) |v| hit = hit or v == seen;
            p.want = if (!hit) m.set[0] else if (seen == 0) 1 else 0;
        };
        if (p.mask == null and p.want == null) {
            // Nothing inferred (a test the analysis does not follow, such
            // as Thumb's `cmp`, whose flag arithmetic hides the compare):
            // guess that anything but what it keeps reading ends it.
            p.want = if (seen == 0) 1 else 0;
            p.guess = true;
        }
        return p;
    }

    /// The suggestion for a register (docs/json.md "suggest").
    pub const Suggest = struct {
        model: []const u8,
        value: u64,
        set_bits: u64 = 0,
        clear_bits: u64 = 0,
        why: []const u8,
    };

    pub fn suggest(self: *const Report, r: *const Reg, reset: ?u64) Suggest {
        var set: u64 = 0;
        var clear: u64 = 0;
        for (self.sites.values()) |*s| {
            if (s.reg != r.addr) continue;
            const p = self.poll(s) orelse continue;
            if (p.want) |v| {
                set |= v & ~p.seen;
                clear |= ~v & p.seen;
                continue;
            }
            const m = p.mask orelse continue;
            // It loops while it reads `seen`: it wants the tested bits
            // the other way.
            set |= m & ~p.seen;
            clear |= m & p.seen;
        }
        // Unmodelled, a register reads 0 whatever was written: a read-back
        // that differs says nothing about the register.
        const unmodelled = self.windows.items[r.window].name == null;
        // Unmodelled reads are all 0: the SVD's reset value says more.
        const base = reset orelse if (r.reads > 0 and !unmodelled) r.first_value else 0;
        const value = (base | set) & ~clear;
        if (set != 0 or clear != 0)
            return .{ .model = if (r.writes > 0) "rw" else "ro", .value = value, .set_bits = set, .clear_bits = clear, .why = if (r.writes > 0) "polled and written: storage, with the bits it waits for held" else "polled: hold the bits it waits for" };
        if (r.writes > 0 and (r.rb_count == 0 or r.rb_match * 2 >= r.rb_count))
            return .{ .model = "rw", .value = value, .why = if (r.rb_count > 0) "reads back what was written: storage" else "written, never read back: storage" };
        if (r.reads == 1 and r.writes == 0)
            return .{ .model = "rw", .value = value, .why = "read once, not written (yet): an ID, calibration or reset-cause register, or one the code writes later -- storage at its reset value serves both" };
        if (r.writes > 0 and unmodelled)
            return .{ .model = "rw", .value = value, .why = "written; nothing modelled it, so reads gave 0: storage first" };
        if (r.writes > 0)
            return .{ .model = "rw", .value = value, .why = "written, and reads back something else: a status or self-clearing register" };
        return .{ .model = "rw", .value = value, .why = "read, not written (yet): storage at its reset value" };
    }

    // -- output -----------------------------------------------------------------------

    pub const Context = struct {
        syms: ?*const Symbols = null,
        device: ?*const svd.Device = null,
        image: []const u8 = "",
        machine: []const u8 = "",
        svd_path: ?[]const u8 = null,
        retired: u64 = 0,
    };

    fn svdHit(ctx: Context, addr: u64) ?svd.Device.Hit {
        const d = ctx.device orelse return null;
        return d.find(addr);
    }

    /// `USART1.SR` or `0x40011000`, into buf.
    fn regName(ctx: Context, addr: u64, buf: []u8) []const u8 {
        if (svdHit(ctx, addr)) |h| if (h.register) |r| return std.fmt.bufPrint(buf, "{s}.{s}", .{ h.peripheral.name, r.name }) catch r.name;
        return std.fmt.bufPrint(buf, "0x{x:0>8}", .{addr}) catch "";
    }

    fn bitList(mask: u64, buf: []u8) []const u8 {
        var w = Io.Writer.fixed(buf);
        var first = true;
        var m = mask;
        while (m != 0) {
            const b = @ctz(m);
            m &= m - 1;
            if (!first) w.writeAll(",") catch break;
            first = false;
            w.print("{d}", .{b}) catch break;
        }
        return w.buffered();
    }

    /// One pattern's sentence.
    fn pollSummary(self: *const Report, ctx: Context, p: Poll, w: *Io.Writer) !void {
        _ = self;
        var nb: [96]u8 = undefined;
        var bb: [96]u8 = undefined;
        var sb: [256]u8 = undefined;
        const name = regName(ctx, p.site.reg, &nb);
        if (p.mask) |m| {
            const bits = bitList(m, &bb);
            const want_one = m & ~p.seen;
            try w.print("{s} at pc 0x{x:0>8}", .{ if (p.stuck) "waits" else "waited", p.site.pc });
            if (ctx.syms) |s| if (s.format(p.site.pc, &sb)) |n| try w.print(" ({s})", .{n});
            try w.print(" for bit{s} {s} of {s}", .{ if (@popCount(m) > 1) "s" else "", bits, name });
            if (svdHit(ctx, p.site.reg)) |h| if (h.register) |r| {
                var fb: [128]u8 = undefined;
                const f = svd.fieldNames(r, m, &fb);
                if (f.len > 0) try w.print(" [{s}]", .{f});
            };
            if (want_one == m) try w.writeAll(" to be set") else if (want_one == 0) try w.writeAll(" to clear") else try w.writeAll(" to change");
            try w.print("; read 0x{x}", .{p.seen});
        } else if (p.guess) {
            try w.print("{s} at pc 0x{x:0>8}", .{ if (p.stuck) "spins" else "spun", p.site.pc });
            if (ctx.syms) |s| if (s.format(p.site.pc, &sb)) |n| try w.print(" ({s})", .{n});
            try w.print(" reading {s} (what it tests was not inferred; a guess: a value other than 0x{x}); read 0x{x}", .{ name, p.seen, p.seen });
        } else if (p.want) |v| {
            try w.print("{s} at pc 0x{x:0>8}", .{ if (p.stuck) "waits" else "waited", p.site.pc });
            if (ctx.syms) |s| if (s.format(p.site.pc, &sb)) |n| try w.print(" ({s})", .{n});
            var hit = false;
            for (p.compared) |c| hit = hit or c == p.seen;
            if (hit) {
                try w.print(" for {s} to be other than 0x{x}", .{ name, p.seen });
            } else try w.print(" for {s} to be 0x{x}", .{ name, v });
            try w.writeAll(" (compared with");
            for (p.compared) |c| try w.print(" 0x{x}", .{c});
            try w.print("); read 0x{x}", .{p.seen});
        } else {
            try w.print("{s} at pc 0x{x:0>8}", .{ if (p.stuck) "spins" else "spun", p.site.pc });
            if (ctx.syms) |s| if (s.format(p.site.pc, &sb)) |n| try w.print(" ({s})", .{n});
            try w.print(" reading {s} (which bits it tests was not inferred); read 0x{x}", .{ name, p.seen });
        }
        if (p.stuck) {
            try w.print(" {d} times in a row, still waiting at the stop", .{p.site.run});
        } else if (p.site.left) |l| {
            try w.print(" {d} times, then 0x{x}", .{ l.after, l.to });
        } else try w.print(" up to {d} times in a row, then went on with the value unchanged (a timeout)", .{p.site.max_run});
    }

    pub fn writeJson(self: *Report, w: *Io.Writer, ctx: Context) !void {
        var jw: Stringify = .{ .writer = w, .options = .{ .whitespace = .indent_1 } };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(agent_json.schema.mmio_report);
        try jw.objectField("image");
        try jw.write(ctx.image);
        try jw.objectField("machine");
        try jw.write(ctx.machine);
        try jw.objectField("svd");
        try jw.write(ctx.svd_path);
        try jw.objectField("retired");
        try jw.write(ctx.retired);
        try jw.objectField("inference");
        try jw.write(self.registry != null);
        try jw.objectField("unmodelled_stop");
        if (self.unmodelled) |u| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(&jw, u.pc);
            try jw.objectField("symbol");
            if (ctx.syms) |s| try s.write(&jw, u.pc) else try jw.write(null);
            try jw.objectField("access");
            try jw.write(u.kind);
            try jw.objectField("address");
            try agent_json.hex(&jw, u.addr);
            try jw.objectField("size");
            try jw.write(u.size);
            try jw.endObject();
        } else try jw.write(null);

        var line: Io.Writer.Allocating = .init(self.gpa);
        defer line.deinit();

        // How far the run got, in numbers (PLAN.md M28 RH-1: the measure
        // two machines are compared by). `sites` only grows as a boot gets
        // further: each distinct instruction that touched a device.
        try jw.objectField("summary");
        {
            var unmodelled: usize = 0;
            for (self.windows.items) |win| unmodelled += @intFromBool(win.name == null);
            var pcs: std.AutoHashMapUnmanaged(u64, void) = .empty;
            defer pcs.deinit(self.gpa);
            var stuck: usize = 0;
            var first: ?*const Site = null;
            for (self.sites.values()) |*s| {
                try pcs.put(self.gpa, s.pc, {});
                const p = self.poll(s) orelse continue;
                if (!p.stuck) continue;
                stuck += 1;
                if (first == null) first = s;
            }
            try jw.beginObject();
            try jw.objectField("windows");
            try jw.write(self.windows.items.len);
            try jw.objectField("unmodelled_windows");
            try jw.write(unmodelled);
            try jw.objectField("registers");
            try jw.write(self.regs.count());
            try jw.objectField("sites");
            try jw.write(pcs.count());
            try jw.objectField("stuck_polls");
            try jw.write(stuck);
            try jw.objectField("first_stuck");
            if (first) |s| {
                line.clearRetainingCapacity();
                try self.pollSummary(ctx, self.poll(s).?, &line.writer);
                try jw.write(line.written());
            } else try jw.write(null);
            try jw.endObject();
        }

        // The patterns first: what an agent acts on.
        try jw.objectField("patterns");
        try jw.beginArray();
        // Stuck polls, then polls that were left, then the rest.
        for ([_]bool{ true, false }) |want_stuck| for (self.sites.values()) |*s| {
            const p = self.poll(s) orelse continue;
            if (p.stuck != want_stuck) continue;
            line.clearRetainingCapacity();
            try self.pollSummary(ctx, p, &line.writer);
            try jw.beginObject();
            try jw.objectField("kind");
            try jw.write("poll");
            try jw.objectField("address");
            try agent_json.hex(&jw, s.reg);
            try jw.objectField("register");
            try writeRegName(&jw, ctx, s.reg);
            try jw.objectField("pc");
            try agent_json.hex(&jw, s.pc);
            try jw.objectField("symbol");
            if (ctx.syms) |sy| try sy.write(&jw, s.pc) else try jw.write(null);
            try jw.objectField("mask");
            try agent_json.hexOpt(&jw, p.mask);
            try jw.objectField("seen");
            try agent_json.hex(&jw, p.seen);
            if (p.want) |v| {
                try jw.objectField("want");
                try agent_json.hex(&jw, v);
                try jw.objectField("guess");
                try jw.write(p.guess);
            }
            try jw.objectField("stuck");
            try jw.write(p.stuck);
            try jw.objectField("reads");
            try jw.write(s.reads);
            try jw.objectField("max_run");
            try jw.write(s.max_run);
            if (s.left) |l| {
                try jw.objectField("left_with");
                try agent_json.hex(&jw, l.to);
            }
            try jw.objectField("summary");
            try jw.write(line.written());
            try jw.endObject();
        };
        for (self.regs.values()) |*r| {
            // The M profile's AIRCR: VECTKEY is written 0x05fa and reads
            // 0xfa05 by design -- not a finding (AG-7: it was the G474's
            // second pattern, ahead of real ones).
            const aircr_key = r.addr == 0xe000_ed0c and r.rb_match != r.rb_count and
                if (r.rb_mismatch) |mm| (mm.written ^ mm.read) & 0xffff == 0 and mm.written >> 16 == 0x05fa else false;
            if (r.rb_count > 0 and !aircr_key) {
                line.clearRetainingCapacity();
                var nb: [96]u8 = undefined;
                const name = regName(ctx, r.addr, &nb);
                if (r.rb_match == r.rb_count) {
                    try line.writer.print("{s} reads back what was written ({d} of {d} reads after a write): storage is enough", .{ name, r.rb_match, r.rb_count });
                } else {
                    const mm = r.rb_mismatch.?;
                    if (self.windows.items[r.window].name == null) {
                        try line.writer.print("{s}: 0x{x} written at pc 0x{x:0>8}, then read at pc 0x{x:0>8}; nothing models it, so the read gave 0x{x}: model it as storage first", .{ name, mm.written, mm.write_pc, mm.read_pc, mm.read });
                    } else try line.writer.print("{s}: 0x{x} written at pc 0x{x:0>8}, then 0x{x} read at pc 0x{x:0>8} ({d} of {d} reads after a write differ): a status or read-only register", .{ name, mm.written, mm.write_pc, mm.read, mm.read_pc, r.rb_count - r.rb_match, r.rb_count });
                }
                try jw.beginObject();
                try jw.objectField("kind");
                try jw.write("read_back");
                try jw.objectField("address");
                try agent_json.hex(&jw, r.addr);
                try jw.objectField("register");
                try writeRegName(&jw, ctx, r.addr);
                try jw.objectField("reads_after_write");
                try jw.write(r.rb_count);
                try jw.objectField("matched");
                try jw.write(r.rb_match);
                try jw.objectField("summary");
                try jw.write(line.written());
                try jw.endObject();
            }
            if (r.reads == 1 and r.writes == 0) {
                line.clearRetainingCapacity();
                var nb: [96]u8 = undefined;
                var sb: [256]u8 = undefined;
                try line.writer.print("{s} is read once, at pc 0x{x:0>8}", .{ regName(ctx, r.addr, &nb), r.first_pc });
                if (ctx.syms) |s| if (s.format(r.first_pc, &sb)) |n| try line.writer.print(" ({s})", .{n});
                try line.writer.print(", and gave 0x{x}: an ID, calibration or reset-cause register read at init", .{r.read_values.v[0]});
                try jw.beginObject();
                try jw.objectField("kind");
                try jw.write("read_once");
                try jw.objectField("address");
                try agent_json.hex(&jw, r.addr);
                try jw.objectField("register");
                try writeRegName(&jw, ctx, r.addr);
                try jw.objectField("pc");
                try agent_json.hex(&jw, r.first_pc);
                try jw.objectField("value");
                try agent_json.hex(&jw, r.read_values.v[0]);
                try jw.objectField("summary");
                try jw.write(line.written());
                try jw.endObject();
            }
        }
        try jw.endArray();

        // The windows and their registers, by address.
        const order = try self.gpa.alloc(u32, self.windows.items.len);
        defer self.gpa.free(order);
        for (order, 0..) |*o, i| o.* = @intCast(i);
        std.mem.sort(u32, order, self.windows.items, struct {
            fn lt(ws: []const Window, a: u32, b: u32) bool {
                return ws[a].base < ws[b].base;
            }
        }.lt);
        const reg_order = try self.gpa.alloc(u64, self.regs.count());
        defer self.gpa.free(reg_order);
        @memcpy(reg_order, self.regs.keys());
        std.mem.sort(u64, reg_order, {}, std.sort.asc(u64));

        try jw.objectField("windows");
        try jw.beginArray();
        for (order) |wi| {
            const win = self.windows.items[wi];
            try jw.beginObject();
            try jw.objectField("name");
            try jw.write(win.name);
            try jw.objectField("modelled");
            try jw.write(win.name != null);
            try jw.objectField("base");
            try agent_json.hex(&jw, win.base);
            try jw.objectField("size");
            try agent_json.hex(&jw, win.size);
            try jw.objectField("svd_peripheral");
            if (svdHit(ctx, win.base) orelse svdHit(ctx, firstRegIn(self, wi) orelse win.base)) |h| try jw.write(h.peripheral.name) else try jw.write(null);
            try jw.objectField("reads");
            try jw.write(win.reads);
            try jw.objectField("writes");
            try jw.write(win.writes);
            try jw.objectField("registers");
            try jw.beginArray();
            for (reg_order) |addr| {
                const r = self.regs.getPtr(addr).?;
                if (r.window != wi) continue;
                try self.writeReg(&jw, ctx, r, win);
            }
            try jw.endArray();
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
        try w.writeByte('\n');
    }

    fn firstRegIn(self: *const Report, wi: u32) ?u64 {
        var lo: ?u64 = null;
        for (self.regs.values()) |r| if (r.window == wi) {
            lo = if (lo) |l| @min(l, r.addr) else r.addr;
        };
        return lo;
    }

    fn writeRegName(jw: *Stringify, ctx: Context, addr: u64) !void {
        if (svdHit(ctx, addr)) |h| if (h.register) |r| {
            var b: [128]u8 = undefined;
            try jw.write(std.fmt.bufPrint(&b, "{s}.{s}", .{ h.peripheral.name, r.name }) catch r.name);
            return;
        };
        try jw.write(null);
    }

    fn writeReg(self: *Report, jw: *Stringify, ctx: Context, r: *const Reg, win: Window) !void {
        const hit = svdHit(ctx, r.addr);
        const svd_reg = if (hit) |h| h.register else null;
        try jw.beginObject();
        try jw.objectField("address");
        try agent_json.hex(jw, r.addr);
        try jw.objectField("offset");
        try agent_json.hex(jw, r.addr -% win.base);
        try jw.objectField("name");
        try jw.write(if (svd_reg) |x| x.name else null);
        try jw.objectField("width");
        try jw.write(r.width);
        try jw.objectField("reads");
        try jw.write(r.reads);
        try jw.objectField("writes");
        try jw.write(r.writes);
        if (r.aliased > 0) {
            try jw.objectField("aliased");
            try jw.write(r.aliased);
        }
        try jw.objectField("values_read");
        try jw.beginArray();
        for (r.read_values.items()) |v| try agent_json.hex(jw, v);
        try jw.endArray();
        if (r.read_values.many) {
            try jw.objectField("values_read_more");
            try jw.write(true);
        }
        try jw.objectField("values_written");
        try jw.beginArray();
        for (r.written_values.items()) |v| try agent_json.hex(jw, v);
        try jw.endArray();
        if (r.written_values.many) {
            try jw.objectField("values_written_more");
            try jw.write(true);
        }
        if (svd_reg) |x| {
            try jw.objectField("reset");
            try agent_json.hex(jw, x.reset);
        }
        try jw.objectField("suggest");
        const sg = self.suggest(r, if (svd_reg) |x| x.reset else null);
        try jw.beginObject();
        try jw.objectField("model");
        try jw.write(sg.model);
        try jw.objectField("value");
        try agent_json.hex(jw, sg.value);
        try jw.objectField("set_bits");
        try agent_json.hex(jw, sg.set_bits);
        try jw.objectField("clear_bits");
        try agent_json.hex(jw, sg.clear_bits);
        try jw.objectField("why");
        try jw.write(sg.why);
        try jw.endObject();

        // The busiest sites.
        var list: std.ArrayList(*const Site) = .empty;
        defer list.deinit(self.gpa);
        for (self.sites.values()) |*s| if (s.reg == r.addr) try list.append(self.gpa, s);
        std.mem.sort(*const Site, list.items, {}, struct {
            fn lt(_: void, a: *const Site, b: *const Site) bool {
                if (a.reads + a.writes != b.reads + b.writes) return a.reads + a.writes > b.reads + b.writes;
                return a.pc < b.pc;
            }
        }.lt);
        try jw.objectField("sites");
        try jw.beginArray();
        for (list.items[0..@min(list.items.len, MAX_SITES)]) |s| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(jw, s.pc);
            try jw.objectField("symbol");
            if (ctx.syms) |sy| try sy.write(jw, s.pc) else try jw.write(null);
            try jw.objectField("reads");
            try jw.write(s.reads);
            try jw.objectField("writes");
            try jw.write(s.writes);
            if (self.inferred(.{ .pc = s.pc, .addr = s.addr })) |m| {
                try jw.objectField("inferred");
                try writeModel(jw, m);
            }
            if (self.registry) |reg| if (reg.tested.get(.{ .pc = s.pc, .addr = s.addr })) |t| {
                try jw.objectField("tested");
                try agent_json.hex(jw, t);
            };
            try jw.endObject();
        }
        try jw.endArray();
        if (list.items.len > MAX_SITES) {
            try jw.objectField("more_sites");
            try jw.write(list.items.len - MAX_SITES);
        }
        try jw.endObject();
    }

    /// A few lines on stderr: the counts and each pattern's sentence.
    pub fn summary(self: *Report, w: *Io.Writer, ctx: Context, path: []const u8) !void {
        var unmod: usize = 0;
        for (self.windows.items) |win| unmod += @intFromBool(win.name == null);
        try w.print("mmio-report: {s}: {d} register(s) in {d} window(s), {d} of them unmodelled\n", .{ path, self.regs.count(), self.windows.items.len, unmod });
        var n: usize = 0;
        for ([_]bool{ true, false }) |want| for (self.sites.values()) |*s| {
            const p = self.poll(s) orelse continue;
            if (p.stuck != want) continue;
            if (n == 12) break;
            n += 1;
            try w.writeAll("  poll: ");
            try self.pollSummary(ctx, p, w);
            try w.writeByte('\n');
        };
    }
};

fn writeModel(jw: *Stringify, m: Model) !void {
    try jw.beginObject();
    try jw.objectField("model");
    try jw.write(m.name());
    switch (m) {
        .constant => |v| {
            try jw.objectField("value");
            try agent_json.hex(jw, v);
        },
        .bitextract => |b| {
            try jw.objectField("bits");
            try jw.write(b.bits);
            try jw.objectField("shift");
            try jw.write(b.shift);
        },
        .masked => |mask| {
            try jw.objectField("mask");
            try agent_json.hex(jw, mask);
        },
        .set => |vals| {
            try jw.objectField("values");
            try jw.beginArray();
            for (vals) |v| try agent_json.hex(jw, v);
            try jw.endArray();
        },
        .fuzz => |f| {
            try jw.objectField("width");
            try jw.write(f.width);
        },
        .passthrough => {},
    }
    try jw.endObject();
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const Dev = struct {
    status: u64 = 0,
    regs: [4]u64 = @splat(0),
    fn read(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const d: *Dev = @ptrCast(@alignCast(ctx));
        if (off == 0) return d.status;
        return d.regs[@intCast(off / 4)];
    }
    fn write(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
        _ = size;
        const d: *Dev = @ptrCast(@alignCast(ctx));
        if (off == 4) d.regs[1] = value; // CR: storage
        // 8: write-only-ish, reads 0
    }
};

fn rd(s: *AddressSpace, pc: u64, addr: u64) !u64 {
    return s.access(.read, addr, 4, 0, .{ .pc = pc });
}
fn wr(s: *AddressSpace, pc: u64, addr: u64, v: u64) !void {
    _ = try s.access(.write, addr, 4, v, .{ .pc = pc });
}

test "the report finds a poll loop, a read-back and a read-once register" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0x2000_0000, 0x1000);
    var dev = Dev{};
    try s.addMmio("uart", 0x4000_0000, 0x100, .{ .ctx = &dev, .read = Dev.read, .write = Dev.write });

    var rep = Report.init(testing.allocator, &s);
    defer rep.deinit();
    try rep.install();
    try testing.expect(rep.registry != null);

    // CR written then read back (storage); 0x8 written, reads 0.
    try wr(&s, 0x100, 0x4000_0004, 0x2d);
    try testing.expectEqual(0x2d, try rd(&s, 0x104, 0x4000_0004));
    try wr(&s, 0x108, 0x4000_0008, 1);
    _ = try rd(&s, 0x10c, 0x4000_0008);
    // A poll on the status register: 20 reads of 0, then bit 5 comes up.
    for (0..20) |_| _ = try rd(&s, 0x200, 0x4000_0000);
    dev.status = 0x20;
    _ = try rd(&s, 0x200, 0x4000_0000);
    // An unmapped register read once, and a second poll still spinning.
    _ = try rd(&s, 0x300, 0x5000_0010);
    for (0..10) |_| _ = try rd(&s, 0x400, 0x5000_0014);
    // RAM is not a register.
    _ = try rd(&s, 0x500, 0x2000_0000);

    try testing.expectEqual(5, rep.regs.count());
    // The status poll: left after 20 reads with 0x20, so the changed bit
    // is what it waited for (no IR here: the engine never ran).
    const st = rep.sites.getPtr(.{ .pc = 0x200, .addr = 0x4000_0000 }).?;
    const p = rep.poll(st).?;
    try testing.expect(!p.stuck);
    try testing.expectEqual(0x20, p.mask.?);
    try testing.expectEqual(0, p.seen);
    try testing.expectEqual(20, st.left.?.after);
    // The second poll is stuck, with no mask known.
    const p2 = rep.poll(rep.sites.getPtr(.{ .pc = 0x400, .addr = 0x5000_0014 }).?).?;
    try testing.expect(p2.stuck);
    try testing.expect(p2.mask == null);
    // Reads were queued for inference, once each.
    try testing.expectEqual(rep.queued.count(), rep.registry.?.pending.items.len);

    const sg_status = rep.suggest(rep.regs.getPtr(0x4000_0000).?, null);
    try testing.expectEqualStrings("ro", sg_status.model);
    try testing.expectEqual(0x20, sg_status.set_bits);
    const sg_cr = rep.suggest(rep.regs.getPtr(0x4000_0004).?, null);
    try testing.expectEqualStrings("rw", sg_cr.model);
    const cr = rep.regs.getPtr(0x4000_0004).?;
    try testing.expectEqual(1, cr.rb_match);
    const r8 = rep.regs.getPtr(0x4000_0008).?;
    try testing.expectEqual(0, r8.rb_match);
    try testing.expectEqual(1, r8.rb_count);

    // The JSON: windows by device and by page, the patterns first.
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try rep.writeJson(&out.writer, .{ .image = "fw.elf", .machine = "m.json" });
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try testing.expectEqualStrings("ladybug.mmio-report/1", root.get("schema").?.string);
    const pats = root.get("patterns").?.array.items;
    try testing.expectEqualStrings("poll", pats[0].object.get("kind").?.string);
    try testing.expect(pats[0].object.get("stuck").?.bool); // the stuck one first
    try testing.expectEqualStrings("0x50000014", pats[0].object.get("address").?.string);
    var kinds: [3]usize = @splat(0);
    for (pats) |pt| {
        const k = pt.object.get("kind").?.string;
        if (std.mem.eql(u8, k, "poll")) kinds[0] += 1 else if (std.mem.eql(u8, k, "read_back")) kinds[1] += 1 else if (std.mem.eql(u8, k, "read_once")) kinds[2] += 1;
    }
    try testing.expectEqual([3]usize{ 2, 2, 1 }, kinds);
    const wins = root.get("windows").?.array.items;
    try testing.expectEqual(2, wins.len);
    try testing.expectEqualStrings("uart", wins[0].object.get("name").?.string);
    try testing.expect(wins[1].object.get("name").? == .null);
    try testing.expectEqualStrings("0x50000000", wins[1].object.get("base").?.string);
}

test "--stop-on unmodelled calls back once, at the first unclaimed access" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    var dev = Dev{};
    try s.addMmio("uart", 0x4000_0000, 0x100, .{ .ctx = &dev, .read = Dev.read, .write = Dev.write });
    var rep = Report.init(testing.allocator, &s);
    defer rep.deinit();
    var calls: u32 = 0;
    rep.on_unmodelled = .{ .ctx = &calls, .func = struct {
        fn f(ctx: ?*anyopaque) void {
            const c: *u32 = @ptrCast(@alignCast(ctx.?));
            c.* += 1;
        }
    }.f };
    try rep.install();
    _ = try rd(&s, 0x10, 0x4000_0000);
    try testing.expectEqual(0, calls);
    try wr(&s, 0x14, 0x6000_0000, 7);
    _ = try rd(&s, 0x18, 0x6000_0004);
    try testing.expectEqual(1, calls);
    try testing.expectEqual(0x6000_0000, rep.unmodelled.?.addr);
    try testing.expectEqualStrings("write", rep.unmodelled.?.kind);
    try testing.expectEqual(0x14, rep.unmodelled.?.pc);
}

test "an SVD names the registers and the bits a poll waits for" {
    const text =
        \\<device><name>T</name><peripherals><peripheral><name>USART1</name><baseAddress>0x40000000</baseAddress>
        \\<registers><register><name>SR</name><addressOffset>0</addressOffset><resetValue>0xc0</resetValue>
        \\<fields><field><name>RXNE</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field></fields></register>
        \\</registers></peripheral></peripherals></device>
    ;
    var d = try svd.parse(testing.allocator, text);
    defer d.deinit();
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    var rep = Report.init(testing.allocator, &s);
    defer rep.deinit();
    try rep.install();
    for (0..12) |_| _ = try rd(&s, 0x80, 0x4000_0000);
    // As the engine's inference would record it: a 1-bit test of bit 5.
    try rep.registry.?.setInferred(.{ .pc = 0x80, .addr = 0x4000_0000 }, .{ .bitextract = .{ .bits = 1, .shift = 5 } });
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const p = rep.poll(rep.sites.getPtr(.{ .pc = 0x80, .addr = 0x4000_0000 }).?).?;
    try rep.pollSummary(.{ .device = &d }, p, &out.writer);
    try testing.expectEqualStrings("waits at pc 0x00000080 for bit 5 of USART1.SR [RXNE] to be set; read 0x0 12 times in a row, still waiting at the stop", out.written());
    // The suggestion starts from the SVD's reset value, with bit 5 held.
    const sg = rep.suggest(rep.regs.getPtr(0x4000_0000).?, 0xc0);
    try testing.expectEqual(0xe0, sg.value);
}
