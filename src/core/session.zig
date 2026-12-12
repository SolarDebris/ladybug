//! A firmware session: a machine file, its plugins, a CPU, the firmware
//! loaded, and an engine ready to run it.
//!
//! Everything `ladybug emu` and `ladybug fuzz` do before the first
//! instruction, as a library call. A harness drives a `Session` the same
//! way the CLI does, and a setup failure comes back as one error with a
//! message ready to show -- so a caller can tell "the machine could not be
//! built" (exit status 3) apart from anything the guest did.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const emu = @import("../emu.zig");
const arm = @import("../arch/arm.zig");
const mips = @import("../arch/mips.zig");
const riscv = @import("../arch/riscv.zig");
const xtensa = @import("../arch/xtensa.zig");
const x86 = @import("../arch/x86.zig");
const loader = @import("loader.zig");

/// Every architecture a session runs, as its frontend: the one place the
/// session names them. A frontend is its arch module's `Frontend`, a
/// namespace that declares
///
///   name         the architecture's name in traces and snapshots
///                ("arm-m"), and the core's tag here
///   arch_names   the machine file "arch" values it takes, for the message
///                that refuses any other
///   Cpu, State   the CPU and the state the IR works on (whose schema,
///                `emu.trace.schemaOf(State)`, names the registers)
///   status_reg   the register the core composes rather than stores
///                (`Session.derivedReg`), and `status(cpu)` reads it
///   claims(desc) whether a machine file is this frontend's
///   create(setup) the CPU for the machine file, with the image (and what a
///                Linux boot needs beside it) loaded: see `Setup`
///   elfArch(cpu) the ELF machine its images are
///   loadAddr(a)  where an image segment linked at `a` is written
///   reset(cpu, entry) the core's reset, `entry` the image's
///   traceFlags(cpu) the trace formatter's flags
///   saveCore(cpu) the core's part of a snapshot (`Cpu.Core`, whose layout
///                hash a snapshot carries)
///   listing(cpu, w, bytes, addr) the disassembly, in the core's current
///                instruction set
///
///   gdb          (optional) the GDB stub's register table and target
///                description (src/frontend/gdbstub/regs.zig); without one, `emu
///                --gdb` says so
///
/// Adding an architecture is one entry here and one module.
pub const frontends = [_]type{
    arm.m.Frontend,
    arm.a.Frontend,
    arm.a64.Frontend,
    mips.Frontend,
    riscv.Frontend,
    riscv.Frontend64,
    xtensa.FrontendDc233c,
    xtensa.FrontendLx106,
    xtensa.FrontendEsp32,
    xtensa.FrontendEsp32s3,
    x86.Frontend,
};

/// A core of frontend `F`: its CPU and the engine running it.
pub fn Slot(comptime F: type) type {
    comptime emu.contract.checkFrontend(F);
    return struct {
        pub const Frontend = F;
        cpu: *F.Cpu,
        engine: emu.engine.Engine(F.Cpu),
    };
}

/// The CPU and engine, one field per frontend, named by its `name`.
pub const Core = Core: {
    var names: [frontends.len][]const u8 = undefined;
    var types: [frontends.len]type = undefined;
    for (frontends, &names, &types) |F, *n, *t| {
        n.* = F.name;
        t.* = Slot(F);
    }
    const Tag = @Enum(u8, .exhaustive, &names, &std.simd.iota(u8, frontends.len));
    break :Core @Union(.auto, Tag, &names, &types, &@splat(.{}));
};

pub const RunError = emu.engine.Engine(frontends[0].Cpu).RunError;
pub const Stop = emu.engine.Stop;

pub const Options = struct {
    machine_path: []const u8,
    image_path: []const u8,
    /// Plugins to load up front (`--plugin`).
    plugins: []const []const u8 = &.{},
    /// Where to look for plugins named without a path. Empty means next to
    /// the running binary (`<exe>/../lib`, `<exe>`) and the machine file.
    search_dirs: []const []const u8 = &.{},
    /// Guest console output (UART TX, semihosting).
    console: ?*Io.Writer = null,
    /// Diagnostics: unmapped-access lines, plugin log lines.
    log_out: ?*Io.Writer = null,
    /// Override the machine file's `"semihosting"`.
    semihosting: ?bool = null,
    /// Stop at the first fault instead of delivering it as an exception.
    stop_on_fault: bool = false,
    /// Where per-fault notes go (stderr for `ladybug emu`).
    fault_log: ?*Io.Writer = null,
    /// Override the machine file's vector table base.
    vector_table: ?u64 = null,
    /// Per-site MMIO model file (`--mmio-models`), loaded if it exists.
    mmio_models: []const u8 = "",
    /// Where `saveModels` writes discovered/inferred sites. Empty = don't
    /// write (a replay must not edit the input model file).
    mmio_models_out: []const u8 = "",
    /// A model registry without a file (a concolic run's `--sym-mmio`
    /// writes models into it).
    mmio_registry: bool = false,
    /// Stop at a SYSRESETREQ instead of performing a warm reset.
    stop_on_reset: bool = false,
    /// Where a raw image goes, instead of the machine's flash (`--base`).
    image_base: ?u64 = null,
    /// The entry point, instead of the image's (`--entry`).
    image_entry: ?u64 = null,
    /// The image's format, instead of detecting it (`--format`).
    image_format: ?loader.Format = null,
    /// The machine file's text, instead of reading `machine_path` (which
    /// then only names it): a machine made in memory, as `ladybug triage`
    /// makes one to lift code with (PLAN.md M28 RH-4).
    machine_text: ?[]const u8 = null,
    /// Override the machine file's `"schedule"` (`--schedule`): `threads`
    /// runs each core on its own host thread, not exactly (PLAN.md M32
    /// SP-6 item 3).
    schedule: ?emu.schedule.Schedule = null,
};

/// Why setup failed, as one line for the user.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var w = Io.Writer.fixed(&self.buf);
        w.print(fmt, args) catch {};
        self.len = w.buffered().len;
    }
};

/// How many block hooks a session will take beyond the plugins'.
pub const max_block_hooks = 4;

pub const Error = error{
    /// The machine could not be built or the firmware not loaded; see the
    /// diagnostic. Distinct from anything the guest does.
    SetupFailed,
} || Allocator.Error;

/// What a frontend's `create` builds its core from: the session as far as
/// it is built (the machine file in `s.desc`, the system and its memory in
/// `s.sys`), the options, and where a refusal goes. `create` makes the CPU,
/// `adopt`s it, loads the image (`loadImage`) and whatever a Linux boot
/// puts beside it; the session does the rest.
pub const Setup = struct {
    s: *Session,
    gpa: Allocator,
    io: Io,
    opts: Options,
    diag: *Diagnostic,
    /// The machine's flash region's base: where a flat image goes.
    flash_base: u64,
    /// Where `loadInitrd` put the machine's initramfs: [start, end).
    initrd: ?[2]u64 = null,

    /// Refuse the machine, saying why: `return setup.fail(...)`.
    pub fn fail(self: *Setup, comptime fmt: []const u8, args: anytype) Error {
        self.diag.set(fmt, args);
        return Error.SetupFailed;
    }

    /// Make `cpu` the session's core, the machine's interrupts its.
    pub fn adopt(self: *Setup, comptime F: type, cpu: *F.Cpu) void {
        self.s.sys.setIrqSink(cpu.irqSink());
        self.s.core = @unionInit(Core, F.name, .{ .cpu = cpu, .engine = undefined });
    }

    /// Load the firmware image into the machine's memory, a flat one at
    /// `at`.
    pub fn loadImage(self: *Setup, comptime F: type, cpu: *const F.Cpu, at: u64) Error!void {
        const s = self.s;
        const path = self.opts.image_path;
        // No image: the memory is filled some other way (`emu --from-kvm`).
        if (path.len == 0) {
            s.image = .{ .entry = 0, .segments = &.{}, .format = .flat, .bytes = &.{}, .gpa = self.gpa };
            return;
        }
        var fdiag = loader.FormatDiagnostic{};
        s.image = loader.loadFileWith(self.gpa, self.io, path, .{ .base = self.opts.image_base orelse at, .arch = F.elfArch(cpu), .format = self.opts.image_format, .diag = &fdiag }) catch |e| {
            if (fdiag.line > 0) return self.fail("cannot load '{s}': {t} at line {d}", .{ path, e, fdiag.line });
            return self.fail("cannot load '{s}': {t}{s}{s}", .{ path, e, if (fdiag.detail.len > 0) ": " else "", fdiag.detail });
        };
        errdefer s.image.deinit();
        if (self.opts.image_entry) |e| s.image.entry = e;
        for (s.image.segments) |seg| {
            const to = F.loadAddr(seg.addr);
            s.sys.space.writeBytes(to, seg.data) catch |e| {
                return self.fail("'{s}': segment at 0x{x:0>8} ({d} bytes) is not in the machine's memory: {t}", .{ path, seg.addr, seg.data.len, e });
            };
            // .bss: zeroed in place, never a buffer the size of the segment
            // (a hostile memsz of 0xdfffffff must not allocate 3.5 GiB).
            s.sys.space.zeroBytes(to +% seg.data.len, seg.zero_len) catch |e| {
                return self.fail("'{s}': .bss at 0x{x:0>8} is not in the machine's memory: {t}", .{ path, seg.addr +% seg.data.len, e });
            };
        }
    }

    /// A file named by the machine file, relative to it, up to `limit` bytes.
    pub fn readBeside(self: *Setup, name: []const u8, limit: usize, what: []const u8) Error![]u8 {
        const gpa = self.gpa;
        const machine_dir = std.fs.path.dirname(self.opts.machine_path) orelse ".";
        const path = if (std.fs.path.isAbsolute(name)) name else std.fs.path.join(gpa, &.{ machine_dir, name }) catch return Error.OutOfMemory;
        defer if (path.ptr != name.ptr) gpa.free(path);
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, gpa, .limited(limit)) catch |e| {
            return self.fail("cannot read the {s} '{s}': {t}", .{ what, path, e });
        };
    }

    /// The machine file's device tree's size (its header's totalsize).
    pub fn dtbSize(self: *Setup) Error!u64 {
        const bytes = try self.readDtb();
        defer self.gpa.free(bytes);
        if (bytes.len < 8) return self.fail("the device tree is too short", .{});
        return std.mem.readInt(u32, bytes[4..8], .big);
    }

    /// The machine file's `"initrd"`, into RAM at `at` (as QEMU's -initrd);
    /// the device tree then names it in /chosen.
    pub fn loadInitrd(self: *Setup, at: u64) Error!void {
        const bytes = try self.readBeside(self.s.desc.initrd.?, 256 << 20, "initrd");
        defer self.gpa.free(bytes);
        self.s.sys.space.writeBytes(at, bytes) catch |e| {
            return self.fail("the initrd ({d} bytes) at 0x{x:0>8} is not in the machine's memory: {t}", .{ bytes.len, at, e });
        };
        self.initrd = .{ at, at + bytes.len };
    }

    /// The device tree as the kernel gets it: the machine file's, with
    /// /chosen's linux,initrd-start/-end if there is an initrd (as QEMU's
    /// riscv_load_initrd sets them: 64-bit values).
    fn readDtb(self: *Setup) Error![]u8 {
        const bytes = try self.readBeside(self.s.desc.dtb.?, 2 << 20, "device tree");
        const r = self.initrd orelse return bytes;
        defer self.gpa.free(bytes);
        var lo: [8]u8 = undefined;
        var hi: [8]u8 = undefined;
        std.mem.writeInt(u64, &lo, r[0], .big);
        std.mem.writeInt(u64, &hi, r[1], .big);
        return @import("fdt.zig").withChosen(self.gpa, bytes, &.{
            .{ .name = "linux,initrd-start", .value = &lo },
            .{ .name = "linux,initrd-end", .value = &hi },
        }) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail("cannot add the initrd to the device tree: {t}", .{e}),
        };
    }

    /// The machine file's device tree, into RAM at `at` -- after the
    /// kernel, which must not run into it.
    pub fn loadDtb(self: *Setup, at: u32) Error!void {
        const s = self.s;
        const bytes = try self.readDtb();
        defer self.gpa.free(bytes);
        for (s.image.segments) |seg| {
            if (seg.addr + seg.data.len + seg.zero_len > at and seg.addr < at + bytes.len) {
                return self.fail("'{s}' (0x{x:0>8}, {d} bytes) runs into the device tree at 0x{x:0>8}", .{ self.opts.image_path, seg.addr, seg.data.len, at });
            }
        }
        s.sys.space.writeBytes(at, bytes) catch |e| {
            return self.fail("the device tree at 0x{x:0>8} is not in the machine's memory: {t}", .{ at, e });
        };
    }
};

/// Heap-allocated and never moved: the engine and the plugins hold pointers
/// into it.
pub const Session = struct {
    gpa: Allocator,
    text: []u8,
    desc: emu.machine_file.Machine,
    sys: *emu.system.System,
    /// Core 0 -- the only one, unless the machine has several (`extra`).
    core: Core,
    /// Cores 1.. of a machine with several ("cpus", PLAN.md M19), and how
    /// they take turns (`runSmp`).
    extra: []Core = &.{},
    smp: ?*Smp = null,
    /// Each core on its own host thread (`"schedule": "threads"`), in
    /// place of `smp`'s turns: not exact (`Threads`).
    threads: ?*Threads = null,
    /// The core the inspecting calls (the pc, the registers, a
    /// disassembly) and the debugger mean.
    focus: u8 = 0,
    image: loader.Image,
    models: ?emu.mmio_model.Registry = null,
    models_path: []const u8 = "",
    resets: u32 = 0,
    injector: ?emu.inject.Injector = null,
    /// The binary trace, while one is being recorded (`setTraceRecorder`).
    trace_rec: ?*emu.trace.Recorder = null,
    io: ?Io = null,
    image_path: []const u8 = "",
    /// Why the last `apply` refused a snapshot.
    snap_diag: Diagnostic = .{},
    /// The last `apply` refused only what `force` overrides (the machine
    /// file, the image or a plugin differs): a layout, memory map or
    /// peripheral mismatch is refused forced or not, and so is a state
    /// the machine cannot take (PLAN.md M33 FT-2's finding: the CLI's
    /// "--force to restore anyway" was offered for every refusal).
    snap_forcible: bool = false,
    /// Block hooks beyond the plugins': instrumentation, coverage, a
    /// profile. Few enough to fan out with no allocation.
    block_hooks: [max_block_hooks]?emu.engine.BlockHook = @splat(null),
    search_buf: [3][]const u8 = undefined,
    /// The default plugin search directories, when this session made them.
    owned_dirs: [2][]u8 = .{ &.{}, &.{} },
    /// The machine clock `runUntil` may not pass, while one runs (several
    /// cores: `runSmp` and `roundTop` stop there). Null otherwise.
    time_limit: ?u64 = null,

    /// How many cores the machine has.
    pub fn coreCount(self: *const Session) usize {
        return 1 + self.extra.len;
    }

    /// Core `i` (0 the first).
    pub fn coreAt(self: *Session, i: usize) *Core {
        return if (i == 0) &self.core else &self.extra[i - 1];
    }

    /// The core in focus (`focus`).
    pub fn cur(self: *Session) *Core {
        return self.coreAt(self.focus);
    }

    /// Put core `i` in focus: what the registers, the pc and memory read
    /// through the MMU are (its translation installed in the address
    /// space until the next run puts the running core's back).
    pub fn setFocus(self: *Session, i: u8) void {
        if (i >= self.coreCount()) return;
        self.focus = i;
        const sm = self.smp orelse return;
        switch (self.coreAt(i).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "bindSpace")) c.cpu.bindSpace(),
        }
        self.sys.space.tlb.flush();
        if (sm.bound) |b| if (b != i) {
            sm.bound = null;
        };
    }

    /// The directory ladybug's own code lives in: beside the `ladybug`
    /// binary when this is the CLI, and beside `libladybug.so` when
    /// another program (a Python script, say) drove it through the C API.
    /// Taken from the mapping that holds this function, because in that
    /// case the running executable is the Python interpreter and its
    /// directory means nothing -- which is what made a machine file whose
    /// peripherals are named without a path fail from Python. Falls back
    /// to the executable's directory where that cannot be worked out.
    fn codeDirAlloc(io: Io, gpa: Allocator) Allocator.Error![]u8 {
        if (builtin.os.tag == .linux) found: {
            // A /proc file reports a size of zero, so it has to be read
            // until EOF rather than in one piece from its stat.
            var file = Io.Dir.cwd().openFile(io, "/proc/self/maps", .{}) catch break :found;
            defer file.close(io);
            const text = gpa.alloc(u8, 1 << 21) catch break :found;
            defer gpa.free(text);
            var rbuf: [4096]u8 = undefined;
            var fr = file.reader(io, &rbuf);
            var len: usize = 0;
            while (len < text.len) {
                const n = fr.interface.readSliceShort(text[len..]) catch break;
                if (n == 0) break;
                len += n;
            }
            const want = @intFromPtr(&codeDirAlloc);
            var lines = std.mem.tokenizeScalar(u8, text[0..len], '\n');
            while (lines.next()) |line| {
                // "<lo>-<hi> perms offset dev inode   /path/to/file"
                const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
                const dash = std.mem.indexOfScalar(u8, line[0..sp], '-') orelse continue;
                const lo = std.fmt.parseInt(usize, line[0..dash], 16) catch continue;
                const hi = std.fmt.parseInt(usize, line[dash + 1 .. sp], 16) catch continue;
                if (want < lo or want >= hi) continue;
                const slash = std.mem.indexOfScalar(u8, line, '/') orelse continue;
                const path = std.mem.trimEnd(u8, line[slash..], " \t");
                const dir = std.fs.path.dirname(path) orelse continue;
                if (dir.len != 0) return gpa.dupe(u8, dir);
            }
        }
        return std.process.executableDirPathAlloc(io, gpa) catch gpa.dupe(u8, ".");
    }

    pub fn create(gpa: Allocator, io: Io, opts: Options, diag: *Diagnostic) Error!*Session {
        const self = try gpa.create(Session);
        errdefer gpa.destroy(self);
        // Initialise every field with a default up front: `gpa.create` returns
        // uninitialised memory, so a field left unset (models/injector/resets
        // when the machine has none) would otherwise be garbage.
        self.* = .{
            .gpa = gpa,
            .text = &.{},
            .desc = undefined,
            .sys = undefined,
            .core = undefined,
            .image = undefined,
        };
        errdefer for (self.owned_dirs) |d| gpa.free(d);
        self.io = io;
        self.image_path = opts.image_path;

        self.text = if (opts.machine_text) |t| try gpa.dupe(u8, t) else Io.Dir.cwd().readFileAlloc(io, opts.machine_path, gpa, .limited(1 << 20)) catch |e| {
            diag.set("cannot read machine file '{s}': {t}", .{ opts.machine_path, e });
            return Error.SetupFailed;
        };
        errdefer gpa.free(self.text);

        var mdiag = emu.machine_file.Diagnostic{};
        self.desc = emu.machine_file.parse(gpa, self.text, &mdiag) catch |e| {
            if (mdiag.fieldName().len > 0) {
                diag.set("{s}: {t} at '{s}'", .{ opts.machine_path, e, mdiag.fieldName() });
            } else diag.set("{s}: {t}", .{ opts.machine_path, e });
            return Error.SetupFailed;
        };
        errdefer self.desc.deinit();

        if (!claimed(&self.desc)) {
            diag.set("{s}: architecture '{s}' is not supported yet ({s} are)", .{ opts.machine_path, self.desc.arch, supported });
            return Error.SetupFailed;
        }
        if (opts.schedule) |sched| {
            if (sched.refusal(self.desc.cpus, self.desc.timebase != null)) |why| {
                diag.set("{s}: schedule {s}: {s}", .{ opts.machine_path, sched.name(), why });
                return Error.SetupFailed;
            }
            self.desc.schedule = sched;
        }
        const flash = self.desc.flashRegion() orelse {
            diag.set("{s}: no flash region to load a flat image into", .{opts.machine_path});
            return Error.SetupFailed;
        };

        const machine_dir = std.fs.path.dirname(opts.machine_path) orelse ".";
        var search = opts.search_dirs;
        if (search.len == 0) {
            // A bare plugin name belongs to the machine file that names
            // it, so its own directory is looked in first; then where
            // ladybug's own code lives, which is where `zig build`
            // installs the plugins it ships.
            const code_dir = try codeDirAlloc(io, gpa);
            self.owned_dirs[0] = code_dir;
            var n: usize = 0;
            self.search_buf[n] = machine_dir;
            n += 1;
            self.search_buf[n] = code_dir;
            n += 1;
            // Beside the `ladybug` binary is `bin`, whose plugins are
            // installed one directory over in `lib`. Beside the library
            // that is already where they are.
            if (!std.mem.eql(u8, std.fs.path.basename(code_dir), "lib")) {
                const lib = try std.fs.path.join(gpa, &.{ code_dir, "..", "lib" });
                self.owned_dirs[1] = lib;
                self.search_buf[n] = lib;
                n += 1;
            }
            search = self.search_buf[0..n];
        }

        var sdiag = emu.system.Diagnostic{};
        self.sys = emu.system.System.create(gpa, &self.desc, .{
            .plugin_paths = opts.plugins,
            .search_dirs = search,
            .machine_dir = machine_dir,
            .console = opts.console,
            .log_out = opts.log_out,
            .io = io,
        }, &sdiag) catch |e| {
            const subject = sdiag.subjectText();
            switch (e) {
                error.PluginLoadFailed => if (sdiag.plugin.plugin_abi != 0 and
                    (sdiag.plugin.plugin_abi < emu.plugin.ABI_MIN_COMPAT or sdiag.plugin.plugin_abi > emu.plugin.ABI_VERSION))
                {
                    diag.set("plugin {s}: built for plugin ABI {d}, ladybug accepts {d} to {d}", .{ subject, sdiag.plugin.plugin_abi, emu.plugin.ABI_MIN_COMPAT, emu.plugin.ABI_VERSION });
                } else if (sdiag.lua.len != 0) {
                    diag.set("plugin {s}: {s}", .{ subject, sdiag.lua.text() });
                } else {
                    diag.set("plugin {s}: {s}", .{ subject, sdiag.plugin.text() });
                },
                error.CreateRefused => if (sdiag.lua.len != 0)
                    diag.set("peripheral {s}: {s}", .{ subject, sdiag.lua.text() })
                else
                    diag.set("peripheral {s}: the plugin's create refused it", .{subject}),
                error.PluginNotFound => {
                    // Name the directories actually searched, and the file
                    // names actually looked for: a name that already ends
                    // in .lua is a script, not a native plugin.
                    var dbuf: [512]u8 = undefined;
                    var dw = Io.Writer.fixed(&dbuf);
                    for (search, 0..) |d, i| dw.print("{s}{s}", .{ if (i == 0) "" else ", ", if (d.len == 0) "." else d }) catch break;
                    const dirs = dw.buffered();
                    if (std.mem.endsWith(u8, subject, ".lua"))
                        diag.set("plugin '{s}' not found: give a path, --plugin it, or put {s} in one of {s}", .{ subject, subject, dirs })
                    else
                        diag.set("plugin '{s}' not found: give a path, --plugin it, or put liblb_{s}.so or {s}.lua in one of {s} (matched against each plugin's own name, not its file name)", .{ subject, subject, subject, dirs });
                },
                error.ModelNotFound => diag.set("no peripheral model {s}", .{subject}),
                error.BadBuiltin => diag.set("built-in model '{s}' is misconfigured", .{subject}),
                error.HostFileFailed => diag.set("host file: {s}", .{subject}),
                error.NetFailed => diag.set("network port: {s}", .{subject}),
                error.UsbFailed => diag.set("USB port: {s}", .{subject}),
                error.FlashControllerNotFound => diag.set("a rom region's \"writes\" names '{s}', which is not a plugin peripheral with a rom_write callback", .{subject}),
                else => diag.set("{t} ({s})", .{ e, subject }),
            }
            return Error.SetupFailed;
        };
        errdefer self.sys.destroy();

        // Regions that start as a host file (a mask ROM), before the image.
        for (self.desc.memory) |r| if (r.file) |f| {
            var ld = Setup{ .s = self, .gpa = gpa, .io = io, .opts = opts, .diag = diag, .flash_base = flash.base };
            const bytes = try ld.readBeside(f, @intCast(r.size + 1), "memory file");
            defer gpa.free(bytes);
            if (bytes.len > r.size) return ld.fail("{s}: memory region '{s}': '{s}' is larger than the region (0x{x} bytes)", .{ opts.machine_path, r.name, f, r.size });
            self.sys.space.writeBytes(r.base, bytes) catch return ld.fail("{s}: memory region '{s}': cannot write '{s}' at 0x{x}", .{ opts.machine_path, r.name, f, r.base });
        };

        inline for (frontends) |F| {
            if (F.claims(&self.desc)) {
                var setup = Setup{ .s = self, .gpa = gpa, .io = io, .opts = opts, .diag = diag, .flash_base = flash.base };
                const cpu = try F.create(&setup);
                errdefer cpu.destroy(gpa);
                errdefer self.image.deinit();
                if (self.desc.initrd != null and setup.initrd == null) {
                    diag.set("{s}: an \"initrd\" goes with a RISC-V \"boot\": \"linux\" only", .{opts.machine_path});
                    return Error.SetupFailed;
                }
                try self.addCores(F, &setup, cpu);
                errdefer self.destroyCores();
                try self.finish(gpa, io, opts, diag);
                return self;
            }
        }
        unreachable; // `claimed` said one would
    }

    /// Cores 1.. of a machine with several (its "cpus"), made by the
    /// frontend's `createSecondary` beside `primary`.
    fn addCores(self: *Session, comptime F: type, setup: *Setup, primary: *F.Cpu) Error!void {
        const n = self.desc.cpus;
        if (n <= 1) return;
        if (comptime !@hasDecl(F, "createSecondary")) {
            return setup.fail("{s}: \"cpus\": {d}, but ladybug's {s} has one core", .{ setup.opts.machine_path, n, F.name });
        } else {
            if (self.desc.schedule.parallel() and !threadable(F.name))
                return setup.fail("{s}: schedule threads: not on ladybug's {s} (ARM A, AArch64 and RISC-V have it)", .{ setup.opts.machine_path, F.name });
            const gpa = self.gpa;
            self.smp = try gpa.create(Smp);
            self.smp.?.* = .{ .n = n, .tick_ns = if (self.desc.timebase) |t| t.tick_ns else 1, .schedule = self.desc.schedule };
            // QEMU's boot stub ran before the image's entry (the frontend's
            // `smp_boot_ticks`): the machine clock starts that far on.
            if (comptime @hasDecl(F, "smp_boot_ticks")) self.smp.?.boot = if (self.desc.timebase) |t| t.boot_ticks else 0;
            self.smp.?.resetSchedule();
            self.extra = try gpa.alloc(Core, n - 1);
            var made: usize = 0;
            errdefer {
                for (self.extra[0..made]) |*c| switch (c.*) {
                    inline else => |x| x.cpu.destroy(gpa),
                };
                gpa.free(self.extra);
                self.extra = &.{};
                gpa.destroy(self.smp.?);
                self.smp = null;
            }
            for (self.extra, 1..) |*slot, i| {
                const cpu = try F.createSecondary(setup, primary, @intCast(i));
                slot.* = @unionInit(Core, F.name, .{ .cpu = cpu, .engine = undefined });
                made += 1;
            }
            try self.sys.space.setCores(n);
        }
    }

    /// The frontends whose shared state (the GIC, the ACLINT and PLIC, a
    /// broadcast TLB invalidation) a host thread per core has been made
    /// safe for (PLAN.md M32 SP-6 item 3).
    fn threadable(comptime name: []const u8) bool {
        return std.mem.eql(u8, name, "arm-a") or std.mem.eql(u8, name, "arm-a64") or
            std.mem.eql(u8, name, "riscv32") or std.mem.eql(u8, name, "riscv64");
    }

    /// Undo `addCores` (before the engines exist).
    fn destroyCores(self: *Session) void {
        for (self.extra) |*c| switch (c.*) {
            inline else => |x| x.cpu.destroy(self.gpa),
        };
        if (self.extra.len > 0) self.gpa.free(self.extra);
        self.extra = &.{};
        if (self.smp) |p| self.gpa.destroy(p);
        self.smp = null;
    }

    fn claimed(desc: *const emu.machine_file.Machine) bool {
        inline for (frontends) |F| if (F.claims(desc)) return true;
        return false;
    }

    /// Every frontend's machine file "arch" values, for the refusal.
    const supported = supported: {
        var list: []const u8 = "";
        for (frontends, 0..) |F, i| list = list ++ (if (i == 0) "" else ", ") ++ F.arch_names;
        break :supported list;
    };

    /// Everything after the CPU and the image: MMIO models, the engine and
    /// its hooks, injections.
    fn finish(self: *Session, gpa: Allocator, io: Io, opts: Options, diag: *Diagnostic) Error!void {

        // MMIO models for the fuzz policy. A registry is created when either a
        // model file is given (to load) or an output file is given (to
        // discover into).
        self.models = null;
        self.models_path = opts.mmio_models_out;
        if (opts.mmio_models.len > 0 or opts.mmio_models_out.len > 0 or opts.mmio_registry) {
            self.models = emu.mmio_model.Registry.init(gpa);
            if (opts.mmio_models.len > 0) {
                self.models.?.loadFile(io, opts.mmio_models) catch |e| {
                    diag.set("cannot read MMIO model file '{s}': {t}", .{ opts.mmio_models, e });
                    return Error.SetupFailed;
                };
            }
            self.sys.space.models = &self.models.?;
        }

        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                c.engine = @TypeOf(c.engine).init(gpa, c.cpu, &self.sys.space);
                c.engine.timer = self.sys.timerSource();
                c.engine.health = self.sys.health();
                self.sys.setClock(&c.engine.clock);
                // Several cores: a core asleep or yielding ends its turn
                // (`runSmp`), and the clock is the scheduler's.
                c.engine.smp = self.desc.schedule.takesTurns();
                c.engine.core_index = @intCast(ci);
                c.engine.hold_trace = self.desc.schedule.traceByArrival();
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exactTime")) {
                    if (c.cpu.exactTime()) {
                        const h = c.engine.clockHook();
                        self.sys.setClockSync(.{ .ctx = h.ctx, .func = h.func });
                    }
                }
                if (self.sys.hasBlockHooks()) c.engine.on_block = .{ .ctx = self.sys, .func = onBlock };
                if (!opts.stop_on_reset) c.engine.on_reset = .{ .ctx = self, .func = onReset };
                if (self.desc.injections.len > 0 and ci == 0) {
                    self.injector = .{
                        .injections = self.desc.injections,
                        .space = &self.sys.space,
                        .input = &self.sys.space.input,
                        .regs = c.cpu.regSink(),
                    };
                    c.engine.on_pc = .{ .ctx = self, .func = onPcInject };
                }
            },
        };
        if (self.smp != null) {
            self.sys.space.deadline_hook = .{ .ctx = self, .func = deadlineArmed };
            self.sys.space.kick_hook = .{ .ctx = self, .func = kickRunning };
            self.bindCore(0);
        }
        if (self.desc.schedule.parallel()) try self.setupThreads(io);
        // The machine is built and the image loaded: a snapshot holds what
        // is written from here on.
        self.markLoaded();
    }

    /// The trace lines the cores hold (`Engine.hold_trace`), out: the end
    /// of a run.
    pub fn releaseTraces(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.releaseHeldTrace(),
        };
    }

    /// The pc of the trace line each core holds (null: none), core 0
    /// first; the caller's. A snapshot of a traced run that is to go on
    /// tracing exactly needs them (`holdTraces`): the line of the last
    /// instruction before the cut is not final until the next one starts.
    pub fn heldTraces(self: *Session, gpa: Allocator) Allocator.Error![]?u64 {
        const out = try gpa.alloc(?u64, self.coreCount());
        for (out, 0..) |*o, ci| switch (self.coreAt(ci).*) {
            inline else => |*c| o.* = c.engine.heldTrace(),
        };
        return out;
    }

    /// Hold those lines again (after a restore), each rendered from its
    /// core's state now. Cores past `pcs` hold nothing.
    pub fn holdTraces(self: *Session, pcs: []const ?u64) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.reholdTrace(if (ci < pcs.len) pcs[ci] else null),
        };
    }

    /// Forget the held lines, unwritten (`Engine.dropHeldTrace`).
    pub fn dropHeldTraces(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.dropHeldTrace(),
        };
    }

    /// Trace every retired instruction to `w` (null: off).
    pub fn setTrace(self: *Session, w: ?*Io.Writer) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.trace_out = w,
        };
    }

    /// The block optimiser on or off, and the IR dumps (`-d op,op_opt`).
    /// Join hot chains into superblock traces (M12.P S1).
    pub fn setTraceOpt(self: *Session, on: bool) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.trace_opt = on,
        };
    }

    /// Machine code for hot compact blocks (M12.P S4): on or off, after how
    /// many compact runs, and the code cache's size in MiB.
    /// Null `on` keeps the engine's default.
    pub fn setJit(self: *Session, on: ?bool, after: ?u32, cache_mib: ?u32) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                if (on) |o| c.engine.jit_on = o and @import("../ir.zig").jit.supported;
                if (after) |n| c.engine.jit_after = n;
                if (cache_mib) |m| c.engine.jit_cache_size = @as(usize, m) << 20;
            },
        };
    }

    /// Direct chaining between machine-code blocks (on by default).
    pub fn setJitChain(self: *Session, on: bool) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.jit_chain = on,
        };
    }

    /// Block runs before any trace is built.
    pub fn setTraceWarmup(self: *Session, n: u64) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.trace_warmup = n,
        };
    }

    /// Superblock traces built and how often one ran, for `--engine-stats`.
    pub fn traceStats(self: *Session) struct { built: u64, runs: u64, blocks: u64, insns: u64, translations: u64, flushes: u64, evictions: u64, invalidations: u64, remaps: u64, rechecks: u64, chained: u64, jit_blocks: u64, jit_bytes: u64, jit_resets: u64, patched: u64, patches: u64 } {
        return switch (self.core) {
            inline else => |*c| .{
                .built = c.engine.stats.traces,
                .runs = c.engine.stats.trace_runs,
                .blocks = c.engine.stats.blocks_run,
                .insns = c.engine.retired(),
                .translations = c.engine.stats.translations,
                .flushes = c.engine.stats.flushes,
                .evictions = c.engine.stats.evictions,
                .invalidations = c.engine.stats.invalidations,
                .remaps = c.engine.stats.remaps,
                .rechecks = c.engine.stats.rechecks,
                .chained = c.engine.stats.chained,
                .jit_blocks = if (c.engine.jit) |j| j.blocks else 0,
                .jit_bytes = if (c.engine.jit) |j| j.used else 0,
                .jit_resets = if (c.engine.jit) |j| j.resets else 0,
                .patched = c.engine.stats.patched,
                .patches = if (c.engine.jit) |j| j.patches else 0,
            },
        };
    }

    pub fn setOpt(self: *Session, on: bool, promote: bool, chain: bool, compact: bool, fast_mem: bool, exit_live: bool, deferral: bool, after: ?u8, defer_after: ?u8, dump: ?*Io.Writer, op: bool, op_opt: bool) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                c.engine.fast_mem = fast_mem;
                if (after) |n| c.engine.hot = n;
                if (defer_after) |n| c.engine.defer_after = n;
                if (c.engine.defer_after < c.engine.hot) c.engine.defer_after = c.engine.hot;
                c.engine.exit_live = exit_live;
                c.engine.opt_options.deferral = deferral;
                c.engine.optimize = on;
                c.engine.chain = chain;
                c.engine.compact = compact;
                c.engine.opt_options = .{ .promote = promote, .promote_all = promote, .deferral = deferral };
                c.engine.dump_out = dump;
                c.engine.dump = .{ .op = op, .op_opt = op_opt };
            },
        };
    }

    /// Attach a taint tracker to the interpreter (null: detach).
    pub fn setTaint(self: *Session, t: ?*@import("../ir.zig").taint.Tracker) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.env.taint = t,
        };
    }

    /// Attach a symbolic tracker to the interpreter (null: detach; PLAN.md
    /// M33 FT-13).
    pub fn setSym(self: *Session, t: ?*@import("../ir.zig").sym.Tracker) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.env.sym = t,
        };
    }

    /// Instructions retired so far.
    pub fn retired(self: *Session) u64 {
        var n: u64 = 0;
        for (0..self.coreCount()) |i| n += switch (self.coreAt(i).*) {
            inline else => |*c| c.engine.retired(),
        };
        return n;
    }

    /// The CPU, for callers that know which frontend the machine is
    /// (null if it is another's).
    pub fn cpuOf(self: *Session, comptime F: type) ?*F.Cpu {
        return switch (self.cur().*) {
            inline else => |c| if (@TypeOf(c.cpu) == *F.Cpu) c.cpu else null,
        };
    }

    /// The CPU state the IR works on.
    pub fn stateBytes(self: *Session) []u8 {
        return switch (self.cur().*) {
            inline else => |c| c.cpu.stateBytes(),
        };
    }

    /// Reset the core: the M profile through its vector table, the others
    /// at the image's entry point (a bare-metal boot).
    fn resetCpu(self: *Session) ?Stop {
        var s: ?Stop = null;
        var i = self.coreCount();
        // The secondaries first, so core 0's reset is the last word on what
        // they share (an interrupt controller's per-core parts).
        while (i > 0) {
            i -= 1;
            const r = switch (self.coreAt(i).*) {
                inline else => |c| @TypeOf(c).Frontend.reset(c.cpu, self.image.entry),
            };
            if (i == 0) s = r;
        }
        if (self.smp) |sm| sm.resetSchedule();
        if (self.trace_rec) |r| r.event(.{ .kind = .reset, .to = self.programCounter() });
        return s;
    }

    /// Disassemble `n` instructions from `addr` (virtual, with an MMU on)
    /// in the core's current instruction set.
    pub fn disassemble(self: *Session, addr: u64, n: u32, w: *Io.Writer) !void {
        var buf: [4096]u8 = undefined;
        var len: usize = @min(buf.len, @as(usize, n) * 4);
        // As many bytes as are readable, up to what n instructions need.
        while (len > 0) : (len -= 2) {
            if (self.sys.space.readVirtual(addr, buf[0..len])) |_| break else |_| {}
        }
        if (len == 0) {
            try w.print("cannot read 0x{x:0>8}\n", .{addr});
            return;
        }
        var text: Io.Writer.Allocating = .init(self.gpa);
        defer text.deinit();
        switch (self.cur().*) {
            inline else => |c| try @TypeOf(c).Frontend.listing(c.cpu, &text.writer, buf[0..len], addr),
        }
        var lines = std.mem.splitScalar(u8, text.written(), '\n');
        var k: u32 = 0;
        while (lines.next()) |l| : (k += 1) {
            if (k == n or l.len == 0) break;
            try w.print("{s}\n", .{l});
        }
    }

    /// Lift the block at `pc` into `out` (an empty block) without running
    /// it: core 0's lifter, in its current instruction set. Static analysis
    /// over the frontends' own lifters (`ladybug triage`, PLAN.md M28 RH-4).
    pub fn liftAt(self: *Session, pc: u64, max_insns: u32, out: *@import("../ir.zig").Block) emu.engine.TranslateError!void {
        switch (self.coreAt(0).*) {
            inline else => |c| try c.cpu.translate(&self.sys.space, pc, c.cpu.mode(), max_insns, out),
        }
    }

    /// Stop the run in progress after the instruction being executed (a
    /// watchpoint's hook): the budget is spent.
    pub fn stopSoon(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.env.budget = 0,
        };
    }

    /// Breakpoints (null: none), and every block in the exact form while
    /// debugging.
    pub fn setDebug(self: *Session, breaks: ?*const std.AutoHashMapUnmanaged(u64, void), exact: bool) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                c.engine.env.breaks = breaks;
                c.engine.debug_exact = exact;
            },
        };
    }

    // -- instrumentation (M12.SI I1) -------------------------------------------

    /// Called for every block translated (null: nobody is listening).
    pub fn setTranslateHook(self: *Session, h: ?emu.engine.TranslateHook) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.on_translate = h,
        };
    }

    /// Called before the instruction at one of the hook's pcs, which may
    /// then redirect the pc or stop the run.
    pub fn setInsnHook(self: *Session, h: ?@import("../ir.zig").interp.InsnHook) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                c.engine.env.on_insn = h;
                // Every block works out again whether it holds one of the
                // hook's pcs.
                c.engine.hook_gen +%= 1;
                if (c.engine.hook_gen == 0) c.engine.hook_gen = 1;
            },
        };
    }

    /// Where the cores send exception events now (core 0's: they all
    /// share one), so a new sink can pass them on.
    pub fn eventSink(self: *Session) ?emu.trace.EventSink {
        return switch (self.coreAt(0).*) {
            inline else => |*c| c.cpu.trace_events,
        };
    }

    /// Where the cores send exception entry, return and reset.
    pub fn setEventSink(self: *Session, sink: ?emu.trace.EventSink) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.cpu.trace_events = sink,
        };
    }

    /// Add a block hook, keeping the ones already there (the plugins',
    /// the session's own). At most `max_block_hooks` of them.
    pub fn addBlockHook(self: *Session, h: emu.engine.BlockHook) void {
        for (&self.block_hooks) |*slot| {
            if (slot.* == null) {
                slot.* = h;
                break;
            }
        }
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.on_block = .{ .ctx = self, .func = fanOutBlock },
        };
    }

    /// Called after every instruction retires, on every core (null: off).
    /// Every block runs in the exact form while one is set.
    pub fn setRetireObserver(self: *Session, h: ?@import("../ir.zig").interp.RetireHook) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.retire_observer = h,
        };
    }

    /// Every block hook, in the order they were added.
    fn fanOutBlock(ctx: ?*anyopaque, pc: u64) void {
        const self: *Session = @ptrCast(@alignCast(ctx.?));
        if (self.sys.hasBlockHooks()) onBlock(self.sys, pc);
        for (self.block_hooks) |h| if (h) |x| x.func(x.ctx, pc);
    }

    /// Stop the run at the next block boundary.
    pub fn requestStop(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.requestStop(),
        };
    }

    /// The next run does the between-blocks work at its start again, as a
    /// fuzzer's restore does.
    pub fn resumeFresh(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.resume_at = .fresh,
        };
    }

    /// The next run goes straight into the block at the pc, skipping the
    /// between-blocks work and the stop-at check there (the last run
    /// stopped on a stop at a pc, a breakpoint, or inside a block).
    pub fn resumesInBlock(self: *Session) bool {
        return switch (self.cur().*) {
            inline else => |c| c.engine.resume_at == .after_hooks,
        };
    }

    /// A register the core composes rather than stores: the M profile's
    /// `xpsr`, the A profile's `cpsr`. Read-only -- the pieces are the
    /// state, and writing the whole would have to take it apart -- and
    /// offered wherever a register name is taken, since that is what a
    /// script or a debugger means by "the flags".
    pub fn derivedReg(self: *Session, name: []const u8) ?u64 {
        return switch (self.cur().*) {
            inline else => |c| if (std.mem.eql(u8, name, @TypeOf(c).Frontend.status_reg)) @TypeOf(c).Frontend.status(c.cpu) else null,
        };
    }

    /// Start the instruction count over, as a power-on reset does for a
    /// machine driven through the C API. Memory keeps what the guest
    /// wrote; a snapshot is how an exact starting point is kept.
    pub fn resetCounters(self: *Session) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.resetCounters(),
        };
    }

    /// The name of the composed register this architecture has.
    pub fn derivedRegName(self: *Session) [:0]const u8 {
        return switch (self.core) {
            inline else => |c| @TypeOf(c).Frontend.status_reg,
        };
    }

    /// The address of an ELF symbol of the loaded image, if it has one.
    pub fn symbol(self: *Session, name: []const u8) ?u64 {
        return self.image.symbolAddr(name);
    }

    /// Stop the next run when the pc reaches `pc` at a block start (null:
    /// never).
    pub fn setStopAt(self: *Session, pc: ?u64) void {
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| c.engine.stop_at = pc,
        };
    }

    /// The program counter.
    pub fn programCounter(self: *Session) u64 {
        return switch (self.cur().*) {
            inline else => |c| c.cpu.pc(),
        };
    }

    /// The architecture's name in a binary trace, and its text formatter.
    pub fn traceArch(self: *Session) emu.trace.ArchInfo {
        return switch (self.core) {
            inline else => |c| .{
                .arch = @TypeOf(c).Frontend.name,
                .cpu = self.desc.cpu,
                .flags = @TypeOf(c).Frontend.traceFlags(c.cpu) | (if (self.smp != null) emu.trace.FLAG_SMP else 0),
                .schema = comptime emu.trace.schemaOf(@TypeOf(c).Frontend.State),
            },
        };
    }

    /// The text-trace formatter for a binary trace's architecture name.
    pub fn traceFormatter(arch: []const u8) ?emu.trace.Formatter {
        inline for (frontends) |F| {
            if (std.mem.eql(u8, arch, F.name)) return .{ .func = F.Cpu.formatTrace, .state_size = @sizeOf(F.State) };
        }
        return null;
    }

    // -- snapshots (M12.SI S1) -------------------------------------------------

    pub const Snapshot = emu.snapfile.Snapshot;

    /// `NotExact`: the machine runs `"schedule": "threads"`, whose cores
    /// stop at no one instant (`threads_refused`).
    pub const CaptureError = error{ Unsavable, ReadFailed, NotExact } || Allocator.Error;

    /// What this machine is: ladybug, the core, the hashes of the machine
    /// file, the image and each plugin (by content, so the same files at
    /// another path are the same machine).
    fn provenance(self: *Session, a: Allocator) CaptureError!emu.snapfile.Provenance {
        var p = emu.snapfile.Provenance{
            .ladybug = @import("../root.zig").version,
            .arch = self.traceArch().arch,
            .cpu = self.desc.cpu,
            .machine = emu.snapfile.sha256(self.text),
            .image = self.imageHash(),
            .image_path = try a.dupe(u8, self.image_path),
        };
        var list: std.ArrayList(emu.snapfile.Plugin) = .empty;
        for (self.pluginPaths(a) catch return error.OutOfMemory) |path| {
            const io = self.io orelse return error.ReadFailed;
            const bytes = Io.Dir.cwd().readFileAlloc(io, path, a, .unlimited) catch return error.ReadFailed;
            try list.append(a, .{ .name = std.fs.path.basename(path), .hash = emu.snapfile.sha256(bytes) });
        }
        p.plugins = list.items;
        return p;
    }

    /// Every plugin file loaded: native libraries, then Lua scripts.
    fn pluginPaths(self: *Session, a: Allocator) Allocator.Error![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        for (self.sys.paths.items) |p| try out.append(a, p);
        for (self.sys.scripts.items) |sc| try out.append(a, sc.path);
        return out.items;
    }

    /// What an input log is recorded on, and checked against: the machine
    /// file and the image, hashed as a snapshot's provenance has them.
    pub fn inputIdentity(self: *Session) emu.input_log.Identity {
        return .{ .machine = emu.snapfile.sha256(self.text), .image = self.imageHash() };
    }

    /// Give console input a timeline (live, recorded or replayed): devices
    /// see only what had arrived when they ask, and the timeline's end
    /// stops the run at the next block boundary.
    pub fn setConsoleTimeline(self: *Session, t: *emu.input_log.Timeline) void {
        self.sys.space.console_in.timeline = t;
        switch (self.core) {
            inline else => |*c| t.stop = &c.engine.stop_requested,
        }
    }

    /// The image, as loaded: its segments' addresses, bytes and .bss.
    fn imageHash(self: *Session) [32]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        for (self.image.segments) |seg| {
            h.update(std.mem.asBytes(&seg.addr));
            h.update(std.mem.asBytes(&@as(u64, seg.data.len)));
            h.update(seg.data);
            h.update(std.mem.asBytes(&@as(u64, seg.zero_len)));
        }
        h.update(std.mem.asBytes(&self.image.entry));
        return h.finalResult();
    }

    /// Forget which pages the image load wrote: a snapshot holds the pages
    /// written since (called once the machine is built).
    pub fn markLoaded(self: *Session) void {
        self.sys.space.clearTouched();
    }

    /// The machine's whole state now, as a snapshot (between runs: the
    /// state is exact).
    pub fn capture(self: *Session) CaptureError!Snapshot {
        return self.captureWith(true);
    }

    /// `capture`, with or without the memory pages and the provenance (a
    /// snapshot tree keeps memory its own way, and never leaves the
    /// process).
    pub fn captureWith(self: *Session, full: bool) CaptureError!Snapshot {
        // Under threads the cores' states are of no one instant, and the
        // run that follows a restore could not be the run that followed
        // the capture: refused (PLAN.md M32 SP-6, docs/snapshot-format.md).
        if (self.threads != null) return error.NotExact;
        var snap = Snapshot.init(self.gpa);
        errdefer snap.deinit();
        const a = snap.allocator();
        if (full) snap.prov = try self.provenance(a);
        snap.state = try a.dupe(u8, self.stateBytes());
        switch (self.core) {
            inline else => |c| {
                const F = @TypeOf(c).Frontend;
                const core = F.saveCore(c.cpu);
                snap.schema = comptime emu.trace.schemaOf(F.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(F.Cpu.Core);
                snap.core = try a.dupe(u8, &emu.snapfile.canonicalBytes(@TypeOf(core), &core));
            },
        }
        const sp = &self.sys.space;
        var regions: std.ArrayList(emu.snapfile.Region) = .empty;
        var pages: std.ArrayList(emu.snapfile.Page) = .empty;
        for (sp.regions.items, 0..) |*r, i| {
            try regions.append(a, .{ .name = r.name, .base = r.base, .size = r.size, .kind = regionKind(r) });
            if (!full or r.bytes() == null) continue;
            var it = r.touched.iterator(.{});
            while (it.next()) |p| {
                const data = sp.pageBytes(i, p) orelse continue;
                try pages.append(a, .{ .region = @intCast(i), .index = @intCast(p), .data = try a.dupe(u8, data) });
            }
        }
        snap.regions = regions.items;
        snap.pages = pages.items;

        var devs = self.sys.saveDevices(self.gpa) catch |e| switch (e) {
            error.Unsavable => return error.Unsavable,
            error.OutOfMemory => return error.OutOfMemory,
        };
        defer devs.deinit();
        const out = try a.alloc(emu.snapfile.Device, devs.blobs.len);
        for (out, self.sys.peripherals.items, devs.blobs, devs.deadlines) |*d, p, b, t| {
            d.* = .{ .name = p.name, .blob = if (b) |x| try a.dupe(u8, x) else null, .timers = t };
        }
        snap.devices = out;
        const nat = try a.alloc([]const u8, devs.natives.len);
        for (nat, devs.natives) |*d, b| d.* = try a.dupe(u8, b);
        snap.natives = nat;
        snap.irq_high = try a.dupe(emu.system.IrqHigh, devs.irq_high);

        switch (self.core) {
            inline else => |*c| snap.engine = .{
                .retired = c.engine.retired(),
                .sleep_offset = c.engine.sleep_offset,
                .clock = c.engine.clock,
                .fault_pc = c.engine.last_fault_pc,
                .faults_here = c.engine.faults_here,
                .fault_retired = c.engine.last_fault_retired,
                .resume_at = @intFromEnum(c.engine.resume_at),
                .resets = self.resets,
                .input_pos = sp.input.pos,
                .input_exhausted = sp.input.exhausted,
                .console_pos = sp.console_in.pos,
            },
        }
        if (sp.console_in.timeline) |t| {
            const p = t.position(&sp.console_in);
            snap.engine.console_seen = p.seen;
            snap.engine.console_hash = p.hash;
            snap.engine.console_q_at = p.q_at;
            snap.engine.console_q_ord = p.q_ord;
        }
        if (sp.models) |m| {
            const st = try m.saveState(self.gpa);
            defer self.gpa.free(st);
            snap.models = try a.dupe(u64, st);
        }
        // Several cores: the scheduler, and cores 1.. as core 0 is above.
        if (self.smp) |sm| {
            snap.smp = try sm.encode(a);
            const cores = try a.alloc(emu.snapfile.ExtraCore, self.extra.len);
            for (cores, self.extra) |*xc, *slot| switch (slot.*) {
                inline else => |*c| {
                    const core = @TypeOf(c.*).Frontend.saveCore(c.cpu);
                    xc.* = .{
                        .state = try a.dupe(u8, c.cpu.stateBytes()),
                        .core = try a.dupe(u8, &emu.snapfile.canonicalBytes(@TypeOf(core), &core)),
                        .engine = .{
                            .retired = c.engine.retired(),
                            .sleep_offset = c.engine.sleep_offset,
                            .clock = c.engine.clock,
                            .resume_at = @intFromEnum(c.engine.resume_at),
                            .fault_pc = c.engine.last_fault_pc,
                            .faults_here = c.engine.faults_here,
                            .fault_retired = c.engine.last_fault_retired,
                        },
                    };
                },
            };
            snap.cores = cores;
        }
        return snap;
    }

    fn regionKind(r: *const emu.space.Region) u8 {
        return switch (r.kind) {
            .ram => 0,
            .rom => 1,
            .mmio => 2,
            .alias => 3,
            else => 4,
        };
    }

    pub const ApplyError = error{Refused} || Allocator.Error;

    /// Is `snap` from this machine? Null if so; else why not (in
    /// `snap_diag`). Compares the machine file, the image and the plugins
    /// by content, and the CPU layout.
    pub fn checkSnapshot(self: *Session, snap: *const Snapshot) Allocator.Error!?[]const u8 {
        return if (try self.snapshotMismatch(snap, false)) |_| self.snap_diag.message() else null;
    }

    /// How a snapshot is not this machine's: by `content` (the machine
    /// file's, the image's or a plugin's bytes: `--force` restores it all
    /// the same), or by `structure` (the architecture, the CPU state's
    /// layout, the memory map, the peripherals: nothing could go back).
    pub const Mismatch = enum { content, structure };

    /// The first way `snap` is not this machine's (why in `snap_diag`), or
    /// null. With `structure_only` the content is not compared.
    fn snapshotMismatch(self: *Session, snap: *const Snapshot, structure_only: bool) Allocator.Error!?Mismatch {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const d = &self.snap_diag;
        if (!std.mem.eql(u8, snap.prov.arch, self.traceArch().arch)) {
            d.set("the snapshot is of an {s} core, this machine is {s}", .{ snap.prov.arch, self.traceArch().arch });
            return .structure;
        }
        if (!structure_only) if (try self.contentMismatch(snap, arena.allocator())) return .content;
        return self.structureMismatch(snap);
    }

    fn contentMismatch(self: *Session, snap: *const Snapshot, arena: Allocator) Allocator.Error!bool {
        const d = &self.snap_diag;
        if (!std.mem.eql(u8, &snap.prov.machine, &emu.snapfile.sha256(self.text))) {
            d.set("the machine file differs from the one the snapshot was taken on", .{});
            return true;
        }
        if (!std.mem.eql(u8, &snap.prov.image, &self.imageHash())) {
            d.set("the image differs from the one the snapshot was taken on ({s})", .{snap.prov.image_path});
            return true;
        }
        const mine = self.provenance(arena) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                d.set("cannot read this machine's plugins to compare them", .{});
                return true;
            },
        };
        if (mine.plugins.len != snap.prov.plugins.len) {
            d.set("the machine loads {d} plugin(s), the snapshot {d}", .{ mine.plugins.len, snap.prov.plugins.len });
            return true;
        }
        for (mine.plugins, snap.prov.plugins) |m, s| {
            if (!std.mem.eql(u8, &m.hash, &s.hash)) {
                d.set("plugin {s} differs from the snapshot's {s}", .{ m.name, s.name });
                return true;
            }
        }
        return false;
    }

    fn structureMismatch(self: *Session, snap: *const Snapshot) ?Mismatch {
        const d = &self.snap_diag;
        const schema, const layout = switch (self.core) {
            inline else => |c| comptime .{
                emu.trace.schemaOf(@TypeOf(c).Frontend.State),
                emu.snapfile.layoutHash(@TypeOf(c).Frontend.Cpu.Core),
            },
        };
        var same = schema.len == snap.schema.len;
        if (same) for (schema, snap.schema) |x, y| {
            if (!std.mem.eql(u8, x.name, y.name) or x.offset != y.offset or x.size != y.size) same = false;
        };
        if (!same or layout != snap.core_layout) {
            d.set("the CPU state layout differs (a snapshot from another ladybug build: {s})", .{snap.prov.ladybug});
            return .structure;
        }
        const sp = &self.sys.space;
        if (snap.regions.len != sp.regions.items.len) {
            d.set("the memory map differs ({d} regions, the snapshot {d})", .{ sp.regions.items.len, snap.regions.len });
            return .structure;
        }
        for (snap.regions, sp.regions.items) |x, r| {
            if (x.base != r.base or x.size != r.size or !std.mem.eql(u8, x.name, r.name)) {
                d.set("the memory map differs at region {s}", .{r.name});
                return .structure;
            }
        }
        if (snap.devices.len != self.sys.peripherals.items.len or snap.natives.len != self.sys.natives.items.len) {
            d.set("the peripherals differ from the snapshot's", .{});
            return .structure;
        }
        for (snap.devices, self.sys.peripherals.items) |x, p| {
            if (!std.mem.eql(u8, x.name, p.name)) {
                d.set("the peripherals differ: {s} where the snapshot has {s}", .{ p.name, x.name });
                return .structure;
            }
        }
        return null;
    }

    /// Put the machine in the state `snap` holds. Unless `force`, refuse a
    /// snapshot of another machine (`checkSnapshot`). Forced, a first
    /// difference of content (machine file, image, plugins) is passed
    /// over, and one of structure (architecture, CPU layout, memory map,
    /// peripherals) with the content the same is still refused.
    pub fn apply(self: *Session, snap: *const Snapshot, force: bool) ApplyError!void {
        self.snap_forcible = false;
        if (self.threads != null) {
            self.snap_diag.set("restoring a snapshot{s}", .{threads_refused});
            return error.Refused;
        }
        if (try self.snapshotMismatch(snap, false)) |kind| {
            if (!force or kind == .structure) {
                self.snap_forcible = kind == .content;
                return error.Refused;
            }
            // Forced past other content, the structure behind it is not
            // compared: the MCP server's reload and fork candidates carry
            // a state onto another machine file this way (the `fork` gate
            // check: 21 regions onto 6), each region and device taken by
            // what the loop below finds (PLAN.md M33 FT-12 proofreading, 8).
        }
        const sp = &self.sys.space;
        // Console input under a timeline (a replay, a recording) must be
        // able to carry on from where the snapshot's run had got to.
        if (sp.console_in.timeline) |t| {
            var d: emu.input_log.Diagnostic = .{};
            if (t.checkRestore(&sp.console_in, consolePosition(snap), &d)) |m| {
                self.snap_diag.set("{s}", .{m});
                return error.Refused;
            }
        }
        // A snapshot holds every page written since the image was loaded,
        // as it was then. Anything written since -- this machine may have
        // run on past the snapshot, or be another run of it -- has to go
        // back to what the image left there, or memory would be a mixture
        // of the two.
        for (sp.regions.items, 0..) |*r, i| {
            if (r.bytes() == null) continue;
            var it = r.touched.iterator(.{});
            while (it.next()) |page| {
                if (snap.page(@intCast(i), @intCast(page)) != null) continue;
                self.resetPageToImage(i, page);
            }
        }
        for (snap.pages) |p| sp.putPage(p.region, p.index, p.data) catch {
            self.snap_diag.set("page {d} of region {d} does not fit the machine", .{ p.index, p.region });
            return error.Refused;
        };
        try self.applyState(snap);
    }

    /// Put page `page` of region `region` back to what the freshly built
    /// machine had: the region's fill, with the image's bytes over it.
    /// What a restore does to a page the snapshot does not carry (one
    /// written after it was taken).
    fn resetPageToImage(self: *Session, region: usize, page: usize) void {
        const sp = &self.sys.space;
        sp.resetPage(region, page);
        const r = &sp.regions.items[region];
        const lo = r.base + (page << emu.space.PAGE_SHIFT);
        const hi = lo + emu.space.PAGE_SIZE;
        for (self.image.segments) |seg| {
            // The bytes the loader wrote, then its .bss tail.
            const parts = [_]struct { at: u64, len: u64, data: ?[]const u8 }{
                .{ .at = seg.addr, .len = seg.data.len, .data = seg.data },
                .{ .at = seg.addr +% seg.data.len, .len = seg.zero_len, .data = null },
            };
            for (parts) |part| {
                if (part.len == 0) continue;
                const from = @max(lo, part.at);
                const to = @min(hi, part.at +% part.len);
                if (to <= from) continue;
                if (part.data) |d| {
                    sp.writeBytes(from, d[@intCast(from - part.at)..@intCast(to - part.at)]) catch {};
                } else sp.zeroBytes(from, to - from) catch {};
            }
        }
    }

    fn consolePosition(snap: *const Snapshot) emu.input_log.Timeline.Position {
        const e = snap.engine;
        // Taken with no timeline: no query yet, as of the snapshot's clock
        // (so a replay's input from before it is not taken for unread).
        const none = e.console_q_at == 0 and e.console_q_ord == 0;
        const clock = if (e.clock != 0) e.clock else e.retired +% e.sleep_offset;
        return .{ .seen = e.console_seen, .hash = e.console_hash, .q_at = if (none) clock else e.console_q_at, .q_ord = e.console_q_ord };
    }

    /// `applyState`'s devices when the snapshot's are not the machine's,
    /// matched by name; the built-in models only if they line up.
    fn applyDevicesByName(self: *Session, snap: *const Snapshot) ApplyError!void {
        for (self.sys.peripherals.items) |p| {
            for (snap.devices) |d| if (std.mem.eql(u8, d.name, p.name)) {
                p.instance.restore(d.blob) catch {
                    self.snap_diag.set("peripheral '{s}' refused its saved state", .{p.name});
                    return error.Refused;
                };
                p.instance.timers = d.timers;
                break;
            };
        }
        self.sys.timersReplaced();
        if (snap.natives.len == self.sys.natives.items.len) {
            for (self.sys.natives.items, snap.natives) |m, nb| m.restore(nb);
        }
        self.sys.irq_high.clearRetainingCapacity();
        self.sys.irq_high.appendSlice(self.sys.gpa, snap.irq_high) catch {};
    }

    /// Everything of `snap` but its memory pages, unchecked: the core, the
    /// devices, the clock and the input positions. For a snapshot of this
    /// very session (a snapshot tree).
    pub fn applyState(self: *Session, snap: *const Snapshot) ApplyError!void {
        const sp = &self.sys.space;
        // As many cores as the machine has.
        if (snap.cores.len != self.extra.len or (self.smp != null and !Smp.decodable(snap.smp))) {
            self.snap_diag.set("the snapshot has {d} core(s), the machine {d}", .{ snap.cores.len + 1, self.coreCount() });
            return error.Refused;
        }
        switch (self.core) {
            inline else => |c| {
                const CoreState = @TypeOf(c).Frontend.Cpu.Core;
                if (snap.core.len != @sizeOf(CoreState)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(CoreState, snap.core));
            },
        }
        // A forced restore onto another device set (the machine file
        // edited between the save and the restore: MCP's reload, a fork's
        // candidate): each device takes the saved state of the one with
        // its name, one the snapshot does not have stays as it is.
        if (snap.devices.len != self.sys.peripherals.items.len) {
            try self.applyDevicesByName(snap);
        } else {
            // The devices, through the system's own restore.
            var st = emu.system.DeviceState{
                .gpa = self.gpa,
                .blobs = try self.gpa.alloc(?[]u8, snap.devices.len),
                .deadlines = try self.gpa.alloc(emu.device.Timers, snap.devices.len),
                .natives = try self.gpa.alloc([]u8, snap.natives.len),
                .irq_high = try self.gpa.dupe(emu.system.IrqHigh, snap.irq_high),
            };
            for (st.blobs) |*b| b.* = null;
            for (st.natives) |*b| b.* = &.{};
            defer st.deinit();
            for (snap.devices, 0..) |d, i| {
                st.blobs[i] = if (d.blob) |b| try self.gpa.dupe(u8, b) else null;
                st.deadlines[i] = d.timers;
            }
            for (snap.natives, 0..) |b, i| st.natives[i] = try self.gpa.dupe(u8, b);
            self.sys.restoreDevices(&st) catch {
                self.snap_diag.set("a peripheral refused its saved state{s}{s}", .{ if (self.sys.failure.message()) |_| ": " else "", self.sys.failure.message() orelse "" });
                return error.Refused;
            };
        }
        const e = snap.engine;
        switch (self.core) {
            inline else => |*c| {
                c.engine.env.retired = e.retired;
                c.engine.sleep_offset = e.sleep_offset;
                c.engine.resume_at = std.enums.fromInt(@TypeOf(c.engine.resume_at), e.resume_at) orelse .fresh;
                // Only a resume inside a block keeps its own clock (see
                // `snapfile.Engine.clock`); anything else derives it, so an
                // older snapshot without one still restores.
                c.engine.clock = if (c.engine.resume_at == .after_hooks and e.clock != 0) e.clock else e.retired +% e.sleep_offset;
                c.engine.last_fault_pc = e.fault_pc;
                c.engine.faults_here = e.faults_here;
                c.engine.last_fault_retired = e.fault_retired;
                if (sp.code_written) c.engine.flush();
                // The restored core may translate differently (its own
                // TTBRs, ASID, SCTLR): every block is checked again.
                c.engine.remap(3);
            },
        }
        // Cores 1.., and where the scheduler was.
        for (snap.cores, self.extra) |x, *slot| switch (slot.*) {
            inline else => |*c| {
                const CoreState = @TypeOf(c.*).Frontend.Cpu.Core;
                if (x.core.len != @sizeOf(CoreState) or x.state.len != c.cpu.stateBytes().len) return error.Refused;
                @memcpy(c.cpu.stateBytes(), x.state);
                c.cpu.restoreCore(std.mem.bytesToValue(CoreState, x.core));
                c.engine.env.retired = x.engine.retired;
                c.engine.sleep_offset = x.engine.sleep_offset;
                c.engine.resume_at = std.enums.fromInt(@TypeOf(c.engine.resume_at), x.engine.resume_at) orelse .fresh;
                c.engine.clock = if (c.engine.resume_at == .after_hooks and x.engine.clock != 0) x.engine.clock else x.engine.retired +% x.engine.sleep_offset;
                c.engine.last_fault_pc = x.engine.fault_pc;
                c.engine.faults_here = x.engine.faults_here;
                c.engine.last_fault_retired = x.engine.fault_retired;
                if (sp.code_written) c.engine.flush();
                c.engine.remap(3);
            },
        };
        if (self.smp) |sm| {
            sm.decode(snap.smp);
            // The engine's half of a pending kick (`deadlineArmed` sets both
            // on the running core; the turn's end clears both).
            if (sm.next) |i| switch (self.coreAt(i).*) {
                inline else => |*c| c.engine.kicked = sm.kicked,
            };
            // The space, the clock and the devices' view follow the core
            // whose turn it was.
            const b = sm.bound orelse 0;
            sm.bound = null;
            self.bindCore(b);
        }
        self.resets = e.resets;
        sp.input.pos = @min(e.input_pos, sp.input.data.len);
        sp.input.exhausted = e.input_exhausted;
        sp.console_in.pos = @min(e.console_pos, sp.console_in.data.len);
        if (sp.console_in.timeline) |t| t.restore(consolePosition(snap));
        if (sp.models) |m| m.restoreState(snap.models);
    }

    /// Record a binary trace into `rec` (null: stop): the machine and the
    /// state now, then every instruction, memory access, exception and
    /// reset. `sync` is flushed before each text trace write (see
    /// `Engine.trace_sync`).
    pub fn setTraceRecorder(self: *Session, rec: ?*emu.trace.Recorder, sync: ?*Io.Writer) Allocator.Error!void {
        if (rec) |r| {
            // Core 0's state first; several cores' turns then say whose.
            const st = switch (self.core) {
                inline else => |c| c.cpu.stateBytes(),
            };
            try r.begin(self.traceArch(), st, &self.sys.space);
            if (self.smp) |sm| if (sm.bound) |b| r.switchCore(b);
            try self.sys.space.addHook(r.memHook());
        }
        self.trace_rec = rec;
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                c.engine.trace_rec = rec;
                c.engine.trace_sync = sync;
                c.cpu.trace_events = if (rec) |r| r.eventSink() else null;
            },
        };
    }

    /// Write discovered/edited models back to the model file, so new sites
    /// persist across runs like Fuzzware's config.yml.
    /// The MMIO model registry, made now if the session was created
    /// without one (the C API's machines: `lb_solve`'s `mmio`, which
    /// drops it again with `dropModels`). While it is there, unmapped
    /// reads under the `fuzz` policy go through its sites' models, as
    /// with `--mmio-models`.
    pub fn ensureModels(self: *Session) *emu.mmio_model.Registry {
        if (self.models == null) {
            self.models = emu.mmio_model.Registry.init(self.gpa);
            self.sys.space.models = &self.models.?;
        }
        return &self.models.?;
    }

    /// Undo `ensureModels`: the registry and every model in it go, and
    /// unmapped reads take the fuzz input directly again. Only for a
    /// registry `ensureModels` made (the caller knows).
    pub fn dropModels(self: *Session) void {
        if (self.models) |*m| {
            self.sys.space.models = null;
            m.deinit();
            self.models = null;
        }
    }

    pub fn saveModels(self: *Session, io: Io) !void {
        if (self.models) |*m| {
            if (self.models_path.len > 0) try m.saveFile(io, self.models_path);
        }
    }

    pub fn destroy(self: *Session) void {
        const gpa = self.gpa;
        if (self.models) |*m| m.deinit();
        // The secondaries first: core 0 owns what they share.
        var i = self.coreCount();
        while (i > 0) {
            i -= 1;
            switch (self.coreAt(i).*) {
                inline else => |*c| {
                    c.engine.deinit();
                    c.cpu.destroy(gpa);
                },
            }
        }
        if (self.extra.len > 0) gpa.free(self.extra);
        if (self.smp) |p| gpa.destroy(p);
        if (self.threads) |t| {
            for (t.views[0..t.shared.n]) |v| if (v) |x| x.destroyView(gpa);
            t.shared.deinit();
            self.sys.space.mt = null;
            gpa.destroy(t);
        }
        self.image.deinit();
        self.sys.destroy();
        self.desc.deinit();
        gpa.free(self.text);
        for (self.owned_dirs) |d| gpa.free(d);
        gpa.destroy(self);
    }

    /// Reset the CPU to the vector table. A non-null result means it could
    /// not even start (a bad vector table).
    pub fn boot(self: *Session) ?Stop {
        self.sys.reset(.cold); // power-on reset of every peripheral
        return self.resetCpu();
    }

    /// The largest number of guest-requested warm resets before ladybug
    /// assumes a boot loop and stops.
    pub const RESET_BUDGET: u32 = 100;

    /// Perform a warm reset: the CPU re-reads the vector table and every
    /// peripheral resets, but RAM and ROM are kept -- as SYSRESETREQ does on
    /// hardware. Returns a stop after too many (a boot loop), or if the reset
    /// itself fails.
    fn onReset(ctx: ?*anyopaque, pc: u64) ?Stop {
        const self: *Session = @ptrCast(@alignCast(ctx.?));
        self.resets += 1;
        if (self.resets > RESET_BUDGET) return .{ .reset_loop = @truncate(pc) };
        // A warm reset: plugins keep their non-volatile state (flash, UICR).
        self.sys.reset(.warm);
        if (self.resetCpu()) |s| return s;
        return null;
    }

    /// Save every device and restore it straight away, as a fuzz snapshot
    /// restore would: Lua plugin state is rebuilt in its saved layout, so a
    /// replay of a fuzz input iterates tables in the same order the fuzz
    /// run did.
    pub fn roundTripDevices(self: *Session) !void {
        var st = try self.sys.saveDevices(self.gpa);
        defer st.deinit();
        try self.sys.restoreDevices(&st);
    }

    pub fn run(self: *Session, max_insns: ?u64) RunError!Stop {
        if (self.threads != null) return self.runThreads(max_insns);
        if (self.smp != null) return self.runSmp(max_insns);
        return switch (self.core) {
            inline else => |*c| c.engine.run(max_insns),
        };
    }

    /// The machine clock: instructions retired plus the time skipped while
    /// asleep (every core's, with several), in the machine's ticks.
    pub fn machineClock(self: *Session) u64 {
        if (self.smp) |sm| return sm.clock;
        return switch (self.core) {
            inline else => |*c| c.engine.env.retired +% c.engine.sleep_offset,
        };
    }

    /// The machine clock at the instruction running now, to the
    /// instruction even in the middle of a block (PLAN.md M33 FT-12: when a
    /// byte a device writes leaves on a link). `machineClock` between runs;
    /// inside one, the running core's retired count, which the engine keeps
    /// exact at every device access, plus the time skipped asleep -- not
    /// the clock a device reads (`icount`), which on a machine without
    /// exact time is the block's start, and in a block a run was cut in
    /// and resumed, a start before the cut. With several cores, the bound
    /// core's count in its turn (which starts at the shared clock), and the
    /// shared clock between turns (a warp moves it, not the core's count).
    pub fn accessClock(self: *Session) u64 {
        if (self.smp) |sm| return switch (self.coreAt(sm.bound orelse 0).*) {
            inline else => |*x| @max(sm.clock, x.engine.env.retired +% x.engine.sleep_offset),
        };
        return switch (self.core) {
            inline else => |*x| x.engine.env.retired +% x.engine.sleep_offset,
        };
    }

    /// Run until the machine clock reaches `limit` (`.max_insns`), or
    /// something stops the guest first (PLAN.md M33 FT-12: a linked set's
    /// slice). A cut the guest cannot see, as `run(max_insns)`'s: a core
    /// awake runs the instructions to the limit; one asleep skips ahead to
    /// it at most, the rest of its sleep the next run's (`Engine.time_limit`);
    /// with several cores the turn under way is cut there and the all-idle
    /// skip at the top of the loop stops there (`roundTop`). A run in
    /// slices is the run in one, its trace too (the held line stays held
    /// across each cut; `releaseTraces` at the end). Not with one host
    /// thread per core (`threads`), which is refused before it gets here.
    /// A clock already past `limit` (an instruction's extra ticks ran over
    /// the last one) runs nothing.
    pub fn runUntil(self: *Session, limit: u64) RunError!Stop {
        std.debug.assert(self.threads == null);
        if (self.smp != null) {
            self.time_limit = limit;
            defer self.time_limit = null;
            return self.runSmp(null);
        }
        switch (self.core) {
            inline else => |*c| {
                c.engine.time_limit = limit;
                defer c.engine.time_limit = null;
                // The run ends at a block boundary: the core's own clock
                // is brought up to it (a snapshot of the set here is then
                // the same bytes whatever the engine last noted).
                const Note = struct {
                    fn boundary(cc: anytype) void {
                        if (comptime !@hasDecl(@TypeOf(cc.cpu.*), "noteClock")) return;
                        if (cc.engine.resume_at == .fresh) cc.cpu.noteClock(cc.engine.env.retired +% cc.engine.sleep_offset);
                    }
                };
                while (true) {
                    const now = c.engine.env.retired +% c.engine.sleep_offset;
                    if (now >= limit) {
                        Note.boundary(c);
                        return .max_insns;
                    }
                    const ret0 = c.engine.env.retired;
                    const st = try c.engine.run(limit - now);
                    if (st != .max_insns) {
                        // A stop: the held line goes, as the solo run's
                        // return there let it.
                        if (!c.engine.hold_trace) c.engine.releaseHeldTrace();
                        return st;
                    }
                    // No progress at all would spin (a sleep cut at the
                    // limit leaves the clock there, and returns above).
                    if (c.engine.env.retired == ret0 and c.engine.env.retired +% c.engine.sleep_offset == now) {
                        Note.boundary(c);
                        return .max_insns;
                    }
                }
            },
        }
    }

    // -- several cores (PLAN.md M19) ---------------------------------------------

    /// How the cores take turns: QEMU 11's round-robin TCG under -icount
    /// (accel/tcg/tcg-accel-ops-rr.c's rr_cpu_thread_fn, -icount.c). A
    /// round starts at the "top of the loop": with every core idle the
    /// clock warps to the next deadline (sleep=off; rr's kick timer is
    /// stopped meanwhile and restarted after), timers due fire, and the
    /// round's per-core budget is the instructions to the soonest deadline
    /// divided by the cores (`icount_percpu_budget`). Each core then runs
    /// in order for that budget or to the deadline, whichever is sooner
    /// (`icount_prepare_for_run`), its turn ending early when it sleeps or
    /// yields; one with no time left runs nothing, which is where QEMU
    /// fires the timers due -- and where rr's kick timer, firing, sets that
    /// core's exit request, which skips its next turn and starts the round
    /// after at it. The clock is one for all the cores: every core's
    /// instructions plus the warps, QEMU's icount.
    pub const Smp = struct {
        n: u8,
        /// The machine clock (each engine's `clock` is set to it for its
        /// turn), and the time warped over while every core was idle.
        clock: u64 = 0,
        warped: u64 = 0,
        /// QEMU's `cpu`: the core whose turn is next, null past the last.
        next: ?u8 = 0,
        in_round: bool = false,
        /// The round's per-core budget.
        budget: u64 = 0,
        /// What is left of the turn under way (null: between turns).
        slice_left: ?u64 = null,
        /// rr's kick timer: its deadline (null while stopped) and the
        /// exit requests it left.
        kick_at: ?u64 = null,
        exit_req: [max_cores]bool = @splat(false),
        /// ns per instruction (the machine's timebase; 1 without).
        tick_ns: u32 = 1,
        /// Which core the address space is bound to.
        bound: ?u8 = null,
        /// Unused (M22 D3): a core's conditional store compares the bytes
        /// its exclusive load read, as QEMU's does, which is all another
        /// core's stores can change. Kept for the snapshot format.
        mon_bytes: [max_cores][16]u8 = @splat(@splat(0)),
        mon_ok: [max_cores]bool = @splat(false),
        /// Turns taken (for --engine-stats).
        turns: u64 = 0,
        /// The running core was kicked (`deadlineArmed`).
        kicked: bool = false,
        /// A core asked for a reset (`resetAsked`) while another ran, which
        /// gets a short turn first (`reset_cut`); see `endTurn`.
        reset_req: bool = false,
        reset_cut: bool = false,
        /// A core just let run (out of RunStall, out of a reset): its exit
        /// request starts a round at it, whose first turn the fork's traces
        /// give one instruction less than the round's budget.
        fresh: [max_cores]bool = @splat(false),
        /// The turn under way is such a first one.
        fresh_turn: bool = false,
        /// Whose round-robin this is (the machine file's "schedule",
        /// PLAN.md M31 ST-3). Every kick is round-robin TCG's kick of all
        /// the vCPUs (rr_kick_vcpu_thread: qemu_cpu_kick, qemu_timer_notify_cb,
        /// the due deadline icount_handle_deadline notifies at the top of
        /// rr's loop; PLAN.md M23 ESP-3, M29 EX-1). What happens to the exit
        /// requests then is QEMU 11.1.1's (accel/tcg/cpu-exec.c's
        /// cpu_handle_interrupt leaves the running core's set, so it skips
        /// its next turn too; cpu_exit kicks every vCPU, rr's kick timer's
        /// included), or on Espressif's fork (QEMU 9.2) the running core
        /// takes its own exit request, rr's kick timer exits the running core
        /// alone, and a machine reset keeps the clock (`esp_fork`); or
        /// M19-M25's, kept for the ESP32 (`esp_fork_kick_one`): a kick ends
        /// the running core's turn alone, and nothing kicks at the top of the
        /// loop (PLAN.md M29 EX-1: the S3's kick-all made the ESP32's console
        /// further from the fork's).
        schedule: emu.schedule.Schedule = .single,
        /// Where the clock starts (`smp_boot_ticks`).
        boot: u64 = 0,
        /// The clock of the last top of rr's loop that kicked every core for a
        /// deadline due (`roundTop`).
        top_kick: u64 = std.math.maxInt(u64),

        pub const max_cores = emu.machine_file.max_cpus;

        /// TCG_KICK_PERIOD, NANOSECONDS_PER_SECOND / 10, in instructions.
        fn kickPeriod(self: *const Smp) u64 {
            return std.time.ns_per_s / 10 / self.tick_ns;
        }

        /// The furthest icount_get_limit looks: INT32_MAX ns.
        fn limitCap(self: *const Smp) u64 {
            return (std.math.maxInt(i32) + @as(u64, self.tick_ns) - 1) / self.tick_ns;
        }

        const enc_len = 8 * 7 + 4 + max_cores * 2 + max_cores * 16;

        /// The scheduler's state as bytes (a snapshot's SMP section).
        fn encode(self: *const Smp, a: Allocator) Allocator.Error![]u8 {
            const out = try a.alloc(u8, enc_len);
            var w = Io.Writer.fixed(out);
            const none = std.math.maxInt(u64);
            w.writeInt(u64, self.clock, .little) catch unreachable;
            w.writeInt(u64, self.warped, .little) catch unreachable;
            w.writeInt(u64, if (self.next) |x| x else none, .little) catch unreachable;
            w.writeInt(u64, self.budget, .little) catch unreachable;
            w.writeInt(u64, self.slice_left orelse none, .little) catch unreachable;
            w.writeInt(u64, self.kick_at orelse none, .little) catch unreachable;
            w.writeInt(u64, self.turns, .little) catch unreachable;
            w.writeByte(@intFromBool(self.in_round)) catch unreachable;
            w.writeByte(self.bound orelse 0xff) catch unreachable;
            // A kick pending: a stop (the caller's budget) can come right
            // after the instruction that kicked, before the engine ends the
            // turn; the restored run must end it there too (PLAN.md M22).
            w.writeByte(@intFromBool(self.kicked)) catch unreachable;
            w.writeByte(@as(u8, @intFromBool(self.reset_req)) | @as(u8, @intFromBool(self.reset_cut)) << 1) catch unreachable;
            for (self.exit_req) |x| w.writeByte(@intFromBool(x)) catch unreachable;
            for (self.mon_ok) |x| w.writeByte(@intFromBool(x)) catch unreachable;
            for (self.mon_bytes) |m| w.writeAll(&m) catch unreachable;
            return out;
        }

        fn decodable(bytes: []const u8) bool {
            return bytes.len == enc_len;
        }

        fn decode(self: *Smp, bytes: []const u8) void {
            var r = Io.Reader.fixed(bytes);
            const none = std.math.maxInt(u64);
            self.clock = r.takeInt(u64, .little) catch unreachable;
            self.warped = r.takeInt(u64, .little) catch unreachable;
            const next = r.takeInt(u64, .little) catch unreachable;
            self.next = if (next == none) null else @intCast(next);
            self.budget = r.takeInt(u64, .little) catch unreachable;
            const sl = r.takeInt(u64, .little) catch unreachable;
            self.slice_left = if (sl == none) null else sl;
            const k = r.takeInt(u64, .little) catch unreachable;
            self.kick_at = if (k == none) null else k;
            self.turns = r.takeInt(u64, .little) catch unreachable;
            self.in_round = (r.takeByte() catch unreachable) != 0;
            const b = r.takeByte() catch unreachable;
            self.bound = if (b == 0xff) null else b;
            self.kicked = (r.takeByte() catch unreachable) != 0;
            const rr = r.takeByte() catch unreachable;
            self.reset_req = rr & 1 != 0;
            self.reset_cut = rr & 2 != 0;
            for (&self.exit_req) |*x| x.* = (r.takeByte() catch unreachable) != 0;
            for (&self.mon_ok) |*x| x.* = (r.takeByte() catch unreachable) != 0;
            for (&self.mon_bytes) |*m| r.readSliceAll(m) catch unreachable;
        }

        fn resetSchedule(self: *Smp) void {
            const n = self.n;
            const tick = self.tick_ns;
            const sched = self.schedule;
            const keep = sched.resetKeepsClock();
            // A machine reset under way (the fork's machines: the ESP32-S3)
            // keeps the virtual clock, which QEMU's system reset does not
            // touch; the vCPUs paused for it, rr's kick timer starts afresh.
            const start = self.boot;
            const clock = if (keep) self.clock else start;
            const warped = if (keep) self.warped else 0;
            // ... and the turn the reset came in goes on (the engine carries
            // the reset out in the middle of its run).
            const slice = if (keep) self.slice_left else null;
            self.* = .{ .n = n, .tick_ns = tick, .schedule = sched, .boot = start, .clock = clock, .warped = warped, .slice_left = slice };
            // rr_start_kick_timer, as the vCPU thread starts (before QEMU's
            // boot stub: `boot`).
            self.kick_at = (if (keep) self.clock else self.clock - start) + self.kickPeriod();
        }
    };

    /// Point the address space, the devices' clock and the core's engine
    /// at core `i`, for its turn.
    fn bindCore(self: *Session, i: u8) void {
        const sm = self.smp.?;
        self.sys.space.switchCore(i);
        if (self.trace_rec) |r| r.switchCore(i);
        switch (self.coreAt(i).*) {
            inline else => |*c| {
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "bindSpace")) c.cpu.bindSpace();
                // The machine clock, as this core's engine counts it.
                c.engine.sleep_offset = sm.clock -% c.engine.env.retired;
                c.engine.clock = sm.clock;
                self.sys.setClock(&c.engine.clock);
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exactTime")) {
                    if (c.cpu.exactTime()) {
                        const h = c.engine.clockHook();
                        self.sys.setClockSync(.{ .ctx = h.ctx, .func = h.func });
                    }
                }
            },
        }
        sm.bound = i;
    }

    /// A timer of the machine's was armed for `at` (by core `core`'s own
    /// timer, or a device's): if it now comes before every other deadline,
    /// the running core is kicked -- its turn ends after the instruction,
    /// and its next is skipped for a new round -- as QEMU's timer_mod,
    /// finding a new head, has qemu_timer_notify_cb kick the vCPU so its
    /// budget is worked out again.
    fn deadlineArmed(ctx: *anyopaque, at: u64, core: ?u8) void {
        const self: *Session = @ptrCast(@alignCast(ctx));
        const sm = self.smp orelse return;
        if (sm.slice_left == null) return; // between turns: no core runs
        if (!sm.schedule.deadlineKicksAll()) return self.deadlineArmedOne(at, core);
        if (at == emu.device.NOTIFY_ALL or at == 0) return self.kickAll();
        if (core == null) {
            // timer_mod_ns's rearm: the device's new timer heads QEMU's list
            // only when no other timer is due before it or with it (one
            // armed for the same time stays ahead), a core's or the kick
            // timer's included.
            var n: usize = 0;
            for (self.sys.peripherals.items) |p| {
                const by = p.instance.machineDeadlinesBy(at);
                if (by.earlier) return;
                n += by.n;
            }
            if (n > 1) return;
            for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
                inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDue")) {
                    if (c.cpu.nextDue() <= at) return;
                },
            };
            if (sm.kick_at) |k| if (k <= at) return;
            return self.kickAll();
        }
        // A core's own timer: the core's other deadlines are left out (it
        // passes the soonest of them that is not the one armed, as `at` when
        // that comes first), every other one counted. QEMU's timer list is
        // ordered by ns, not by instruction: a core whose deadlines are not
        // on a tick (a RISC-V hart's, from mtimecmp) says when in ns
        // (`nextDueNs`), the rest are compared at their tick.
        const tick: u64 = sm.tick_ns;
        const bt: u64 = if (self.desc.timebase) |t| t.boot_ticks else 0;
        var at_ns: u64 = (at + bt) * tick;
        switch (self.coreAt(core.?).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDueNs")) {
                if (c.cpu.nextDueNs()) |ns| at_ns = ns;
            },
        }
        var head: ?u64 = if (self.sys.nextMachineDeadline()) |d| (d + bt) * tick else null;
        for (0..self.coreCount()) |i| {
            if (core.? == i) continue;
            switch (self.coreAt(i).*) {
                inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDue")) {
                    const due = c.cpu.nextDue();
                    if (due != std.math.maxInt(u64)) {
                        var ns = (due + bt) * tick;
                        if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDueNs")) {
                            if (c.cpu.nextDueNs()) |x| ns = x;
                        }
                        head = if (head) |x| @min(x, ns) else ns;
                    }
                },
            }
        }
        if (sm.kick_at) |k| head = if (head) |x| @min(x, (k + bt) * tick) else (k + bt) * tick;
        if (head) |h| if (h <= at_ns) return;
        self.kickAll();
    }

    /// `deadlineArmed` as M19-M25 had it (`esp_fork_kick_one`): a kick ends the
    /// running core's turn alone (and leaves its exit request).
    fn deadlineArmedOne(self: *Session, at: u64, core: ?u8) void {
        const sm = self.smp.?;
        if (at == emu.device.NOTIFY_ALL) return self.kickAll();
        var head: ?u64 = self.sys.nextMachineDeadline();
        for (0..self.coreCount()) |i| {
            if (core) |k| if (k == i) continue;
            switch (self.coreAt(i).*) {
                inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDue")) {
                    const due = c.cpu.nextDue();
                    if (due != std.math.maxInt(u64)) head = if (head) |x| @min(x, due) else due;
                },
            }
        }
        if (sm.kick_at) |k| head = if (head) |x| @min(x, k) else k;
        if (core == null) {
            if (head) |h| if (h < at) return;
        } else if (head) |h| if (h <= at) return;
        const i = sm.next orelse return;
        sm.kicked = true;
        switch (self.coreAt(i).*) {
            inline else => |*c| {
                c.engine.kicked = true;
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exitRequestPtr")) c.cpu.exitRequestPtr().* = true;
            },
        }
    }

    /// rr_kick_vcpu_thread (an exit request on every vCPU), from the running
    /// one: its turn ends after the instruction, and every other core's
    /// exit request is left set -- the round ends when it reaches the next,
    /// which starts a new one (`Instance.notifyEventAll`). The running
    /// core's own stays set too on QEMU 11.1.1 (`kicked`: it skips its next
    /// turn); the fork's cpu_exec takes it (`kickedKeepsExitRequest`).
    fn kickAll(self: *Session) void {
        const sm = self.smp.?;
        const i = sm.next orelse return;
        for (0..self.coreCount()) |k| {
            if (k != i) sm.exit_req[k] = true;
        }
        if (sm.schedule.kickedKeepsExitRequest()) sm.kicked = true;
        switch (self.coreAt(i).*) {
            inline else => |*c| {
                c.engine.kicked = true;
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exitRequestPtr")) c.cpu.exitRequestPtr().* = true;
            },
        }
    }

    /// QEMU's qemu_cpu_kick from the vCPU thread in round-robin mode (a core
    /// released from RunStall, say): the running core's turn ends after the
    /// instruction, as a timer's kick does (`deadlineArmed`).
    ///
    /// The core released (`core`) does not run the rest of the round: the
    /// fork's trace has its first turn begin a new one (its budget the time
    /// to the next deadline, halved), as an exit request of its own would.
    fn kickRunning(ctx: *anyopaque, at: u64, core: ?u8) void {
        const self: *Session = @ptrCast(@alignCast(ctx));
        const sm = self.smp orelse return;
        // at 1: a reset asked for (qemu_system_reset_request: the core that
        // asked stops, its turn ending as it sleeps).
        if (at == 1) {
            sm.reset_req = true;
            return;
        }
        if (sm.slice_left == null) return;
        // QEMU 11.1.1's qemu_cpu_kick is rr_kick_vcpu_thread (an exit
        // request on every vCPU): `kickAll`.
        if (sm.schedule.kickWakesAll()) return self.kickAll();
        const i = sm.next orelse return;
        if (core) |k| if (k != i) {
            sm.exit_req[k] = true;
            if (sm.schedule.freshTurnShort()) sm.fresh[k] = true;
        };
        sm.kicked = true;
        switch (self.coreAt(i).*) {
            inline else => |*c| {
                c.engine.kicked = true;
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exitRequestPtr")) c.cpu.exitRequestPtr().* = true;
            },
        }
    }

    /// The soonest virtual-clock deadline: a device timer's, a core's own
    /// timer's, and (unless left out) rr's kick timer.
    fn soonest(self: *Session, kick: bool) ?u64 {
        const sm = self.smp.?;
        // The warp (no kick) goes to the host polls too, or console input
        // would never be looked at while every core sleeps.
        var d: ?u64 = if (kick) self.sys.nextMachineDeadline() else self.sys.nextDeadline();
        for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextDue")) {
                const due = c.cpu.nextDue();
                if (due != std.math.maxInt(u64)) d = if (d) |x| @min(x, due) else due;
            },
        };
        if (kick) if (sm.kick_at) |k| {
            d = if (d) |x| @min(x, k) else k;
        };
        return d;
    }

    /// icount_get_limit: instructions to the soonest deadline, at most
    /// INT32_MAX ns' worth.
    fn limitNow(self: *Session) u64 {
        const sm = self.smp.?;
        const cap = sm.limitCap();
        const d = self.soonest(true) orelse return cap;
        return if (d <= sm.clock) 0 else @min(d - sm.clock, cap);
    }

    /// Does core `i` have something to do at the clock now: awake, or
    /// asleep with an interrupt that would wake it (QEMU's cpu_has_work)?
    fn coreHasWork(self: *Session, i: usize) bool {
        const now = self.smp.?.clock;
        return switch (self.coreAt(i).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "hasWork")) c.cpu.hasWork(now) else !c.cpu.isSleeping(),
        };
    }

    fn allIdle(self: *Session) bool {
        for (0..self.coreCount()) |i| if (self.coreHasWork(i)) return false;
        return true;
    }

    /// The top of rr's loop: wait out an all-idle machine (the clock
    /// warping to each deadline, the devices' timers firing there), restart
    /// the kick timer, fire what is due, and work out the round's budget.
    /// A stop if nothing can ever wake a core.
    fn roundTop(self: *Session) ?Stop {
        const sm = self.smp.?;
        if (sm.next) |c| sm.exit_req[c] = false;
        var spins: u32 = 0;
        const was_idle = self.allIdle();
        while (self.allIdle()) {
            if (self.stopAsked()) |s| return s;
            sm.kick_at = null; // rr_stop_kick_timer
            // Every core idle: a reset asked for waits for the warp (the
            // core that asked has work once the clock has moved).
            sm.reset_req = false;
            // A run bounded by time (`runUntil`): the warp stops at the
            // limit, and the next run's top goes on from there -- what is
            // due comes after it, so nothing fires at the cut, not even
            // what is due at the limit itself: a linked set puts its
            // arrivals in there first (PLAN.md M33 FT-12).
            if (self.time_limit) |lim| if (self.soonest(false)) |d| if (d >= lim) {
                if (lim > sm.clock) {
                    const by = lim - sm.clock;
                    sm.clock = lim;
                    sm.warped +%= by;
                    for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
                        inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "onWarp")) c.cpu.onWarp(lim, by),
                    };
                }
                return .max_insns;
            };
            const d = self.soonest(false) orelse {
                // A reset some core asked for (QEMU's qemu_system_reset_request
                // stops it) is carried out with nothing to warp to first.
                var released = false;
                for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
                    inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "releaseReset")) {
                        if (c.cpu.releaseReset()) released = true;
                    },
                };
                if (released) continue;
                return self.idleStop();
            };
            if (d > sm.clock) {
                const by = d - sm.clock;
                sm.clock = d;
                sm.warped +%= by;
                for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
                    inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "onWarp")) c.cpu.onWarp(d, by),
                };
            }
            self.serviceAt(sm.clock);
            spins += 1;
            if (spins >= 1 << 20) {
                if (!self.sys.space.console_in.awaiting()) return self.idleStop();
                spins = 0;
            }
        }
        // Every core was idle: QEMU 11's rr loop calls qemu_notify_event,
        // whose bottom half (icount_notify_exit) kicks every core -- each
        // exit request set, so this round ends at its first core and the
        // next at every other that has not run since (PLAN.md M31 EX-6).
        if (was_idle and sm.schedule.idleTopKicksAll()) @memset(sm.exit_req[0..sm.n], true);
        if (sm.kick_at == null) sm.kick_at = sm.clock + sm.kickPeriod(); // rr_start_kick_timer
        // Each core's queued work (a PSCI CPU_ON), as rr_wait_io_event runs it.
        for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "runQueuedWork")) c.cpu.runQueuedWork(),
        };
        // icount_handle_deadline: what is due now fires (the kick timer
        // too, with no core running to kick). Its qemu_clock_notify kicks
        // every vCPU (rr_kick_vcpu_thread): every exit request set -- this
        // round ends before the first core runs, and the next at the second.
        // A core's own timer QEMU fires here too; ladybug's core fires it when
        // it next runs (its beforeBlock), so one due at a top at this clock
        // already was kicked for (`top_kick`) -- or every top would kick
        // again, and no core would ever run.
        var due_now = false;
        if (self.sys.nextMachineDeadline()) |d| due_now = due_now or d <= sm.clock;
        if (sm.kick_at) |k| due_now = due_now or k <= sm.clock;
        if (sm.top_kick != sm.clock) if (self.soonest(true)) |d| {
            due_now = due_now or d <= sm.clock;
        };
        if (due_now and sm.schedule.dueAtTopKicksAll()) {
            for (0..sm.n) |k| sm.exit_req[k] = true;
            sm.top_kick = sm.clock;
        }
        self.serviceAt(sm.clock);
        if (sm.kick_at.? <= sm.clock) sm.kick_at = sm.clock + sm.kickPeriod();
        const limit = self.limitNow();
        sm.budget = limit / sm.n;
        if (sm.budget == 0) sm.budget = limit;
        if (sm.next == null) sm.next = 0;
        sm.in_round = true;
        return null;
    }

    /// The devices' timers due by `now`, with the clock they read at it --
    /// and, but on the fork's machines, the cores' own (`fireTimers`):
    /// QEMU's qemu_clock_run_timers fires every virtual-clock timer due,
    /// a core's included, whether or not that core runs next (PLAN.md M29
    /// EX-1).
    fn serviceAt(self: *Session, now: u64) void {
        const sm = self.smp.?;
        const b = sm.bound orelse 0;
        switch (self.coreAt(b).*) {
            inline else => |*c| c.engine.clock = now,
        }
        self.sys.serviceTimers(now);
        if (sm.schedule.serviceFiresCoreTimers()) for (0..self.coreCount()) |k| switch (self.coreAt(k).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "fireTimers")) c.cpu.fireTimers(now),
        };
    }

    /// A stop asked for while every core sleeps (the end of a console
    /// input log): core 0's engine holds the request.
    fn stopAsked(self: *Session) ?Stop {
        for (0..self.coreCount()) |i| switch (self.coreAt(i).*) {
            inline else => |*c| if (c.engine.stop_requested) {
                c.engine.stop_requested = false;
                return .{ .requested = c.cpu.pc() };
            },
        };
        return null;
    }

    /// Nothing can wake any core: core 0's sleep stop.
    fn idleStop(self: *Session) Stop {
        return switch (self.core) {
            inline else => |c| c.cpu.sleepStop(),
        };
    }

    fn endTurn(self: *Session, i: u8) void {
        const sm = self.smp.?;
        sm.slice_left = null;
        sm.turns += 1;
        if (sm.reset_cut) {
            // The paused machine resumes: the reset goes ahead, rr's kick
            // timer starts afresh (stopped while every vCPU was paused), and a
            // new round begins at the first core.
            sm.reset_cut = false;
            sm.reset_req = false;
            // The paused core had entered its next block: that dump pairs
            // its last line, before the reset.
            switch (self.coreAt(i).*) {
                inline else => |*c| c.engine.releaseHeldTrace(),
            }
            for (0..self.coreCount()) |k| switch (self.coreAt(k).*) {
                inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "releaseReset")) {
                    _ = c.cpu.releaseReset();
                },
            };
            // The core that ran is the one reset (the fork's ESP32: the
            // APP_CPU by the PRO_CPU): its first turn after starts a round.
            sm.exit_req[i] = true;
            if (sm.schedule.freshTurnShort()) sm.fresh[i] = true;
            sm.kick_at = sm.clock + sm.kickPeriod();
            sm.next = 0;
            sm.in_round = false;
            return;
        }
        if (i + 1 < sm.n) {
            sm.next = i + 1;
        } else {
            sm.next = null;
            sm.in_round = false;
        }
    }

    /// `run` on a machine with several cores: the cores in turn (`Smp`)
    /// until something stops one, `max_insns` bounding the instructions
    /// all of them retire. A stop in the middle of a turn leaves the turn
    /// to finish in the next run, so a run in pieces is the run in one.
    fn runSmp(self: *Session, max_insns: ?u64) RunError!Stop {
        const sm = self.smp.?;
        var left = max_insns;
        while (true) {
            if (left) |l| if (l == 0) return .max_insns;
            if (self.time_limit) |lim| if (sm.clock >= lim) return .max_insns;
            if (sm.slice_left == null) {
                if (!sm.in_round) if (self.roundTop()) |s| return s;
                // The top's warp reached the limit: the turn starts in
                // the next run.
                if (self.time_limit) |lim| if (sm.clock >= lim) return .max_insns;
                const i = sm.next.?;
                // A core with work queued (a PSCI CPU_ON), or one the kick
                // timer asked to exit, ends the round here; the next starts
                // with it.
                const queued = switch (self.coreAt(i).*) {
                    inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "hasQueuedWork")) c.cpu.hasQueuedWork() else false,
                };
                if (queued or sm.exit_req[i]) {
                    sm.in_round = false;
                    continue;
                }
                var slice = @min(self.limitNow(), sm.budget);
                // A reset asked for while this core runs: QEMU's main loop
                // pauses every vCPU to carry it out, which in the fork's
                // traces lets the running one do two more instructions; then
                // the reset, with no clock warp (not every core was idle).
                if (sm.reset_req and self.coreHasWork(i)) {
                    slice = @min(slice, 2);
                    sm.reset_cut = true;
                }
                sm.fresh_turn = sm.fresh[i];
                if (sm.fresh[i]) {
                    sm.fresh[i] = false;
                    slice -|= 1;
                }
                // With no time left the timers due fire as the core is
                // prepared, and the kick timer kicks it. On QEMU 11.1.1
                // (icount_prepare_for_run with no budget) the timers' firing
                // is icount_notify_aio_contexts, whose qemu_clock_notify kicks
                // every vCPU (cpu_exit on the one prepared, and 11's cpu_exit
                // is qemu_cpu_kick: rr_kick_vcpu_thread), this one's exit
                // request left set too; on the fork, the kick timer's
                // rr_kick_next_cpu exits this core alone.
                if (slice == 0) {
                    if (sm.kick_at) |k| if (k <= sm.clock) {
                        sm.kick_at = sm.clock + sm.kickPeriod();
                        sm.exit_req[i] = true;
                    };
                    if (sm.schedule.emptyTurnKicksAll()) {
                        @memset(sm.exit_req[0..sm.n], true);
                        self.serviceAt(sm.clock);
                    }
                }
                sm.slice_left = slice;
                self.bindCore(i);
                // A turn starts as cpu_exec does: a fresh look at the pc,
                // the interrupts first -- even in the middle of a block,
                // where the last turn ran out.
                switch (self.coreAt(i).*) {
                    inline else => |*c| c.engine.resume_at = .fresh,
                }
            }
            const i = sm.next.?;
            if (sm.bound != i) self.bindCore(i);
            self.focus = i;
            var want = if (left) |l| @min(l, sm.slice_left.?) else sm.slice_left.?;
            // A run bounded by time cuts the turn at the limit, as a budget
            // does; the core keeps its held trace line across that cut
            // alone (`Engine.time_limit`), as the uncut turn would.
            var cut_by_time = false;
            if (self.time_limit) |lim| if (lim - sm.clock < want) {
                want = lim - sm.clock;
                cut_by_time = true;
            };
            var stop: Stop = undefined;
            var ran: u64 = 0;
            var used: u64 = 0;
            var over = false;
            switch (self.coreAt(i).*) {
                inline else => |*c| {
                    const ret0 = c.engine.env.retired;
                    c.engine.sleep_offset = sm.clock -% ret0;
                    c.engine.time_limit = if (cut_by_time) self.time_limit else null;
                    defer c.engine.time_limit = null;
                    stop = try c.engine.run(want);
                    const now = c.engine.env.retired +% c.engine.sleep_offset;
                    used = now -% sm.clock;
                    sm.clock = now;
                    ran = c.engine.env.retired - ret0;
                    over = c.engine.turn_over;
                    // Held only across the cut itself: a turn that ended
                    // first (asleep, kicked, a stop) lets its line go, as
                    // the uncut run's return there did.
                    const at_cut = stop == .max_insns and !over and (c.engine.env.budget orelse 1) == 0;
                    if (cut_by_time and !at_cut and !c.engine.hold_trace) c.engine.releaseHeldTrace();
                },
            }
            if (left) |*l| l.* -|= ran;
            sm.slice_left = sm.slice_left.? -| used;
            if (over) {
                // A kick is cpu_exit: the exit request stays until the
                // round reaches the core again.
                if (sm.kicked) sm.exit_req[i] = true;
                sm.kicked = false;
                self.endTurn(i);
                continue;
            }
            // A kick as the slice ran out: the exit request all the same.
            if (sm.kicked and stop == .max_insns and sm.slice_left.? == 0) {
                sm.exit_req[i] = true;
                sm.kicked = false;
                switch (self.coreAt(i).*) {
                    inline else => |*c| c.engine.kicked = false,
                }
            }
            switch (stop) {
                .max_insns => {
                    if (sm.slice_left.? == 0) {
                        // A fresh first turn out of budget: the fork's trace has
                        // the next block's dump come (pairing the turn's last
                        // line, `Engine.hold_trace`) and its instruction not
                        // run -- the turn's instruction short of the budget.
                        // That instruction's time passes all the same, but where
                        // it is an I/O access (whose count QEMU rewinds).
                        if (sm.fresh_turn) switch (self.coreAt(i).*) {
                            inline else => |*c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "nextIsIo")) {
                                if (c.engine.hold_trace) c.engine.releaseHeldTrace();
                                if (!c.cpu.nextIsIo()) {
                                    c.engine.sleep_offset +%= 1;
                                    sm.clock +%= 1;
                                }
                            },
                        };
                        self.endTurn(i);
                        continue;
                    }
                    // The caller's budget, or instructions that faulted
                    // (retired, but not in the clock): carry on.
                    if (left) |l| if (l == 0) return .max_insns;
                    continue;
                },
                else => {
                    self.focus = i;
                    return stop;
                },
            }
        }
    }

    // -- one host thread per core (PLAN.md M32 SP-6 item 3) -------------------

    /// Each core on its own host thread, as QEMU's MTTCG: for fuzzing and
    /// rehosting on several cores, where QEMU's schedule is not wanted.
    /// Not exact -- which core reaches a lock first, and so everything after,
    /// is the host's -- and said so (`notExact`, the --json object, a line on
    /// stderr); snapshots are refused. What the cores share is behind the
    /// machine lock or owned by one thread (src/emu/mt.zig).
    pub const Threads = struct {
        shared: emu.mt.Shared,
        /// Each core's view of the address space (`AddressSpace.makeView`).
        views: [emu.mt.max_cores]?*emu.space.AddressSpace = @splat(null),
        /// The first stop a core met, and the first error.
        stop: ?Stop = null,
        err: ?RunError = null,
        /// Instructions the run may still retire, all cores together.
        left: std.atomic.Value(u64) = .init(0),
        budgeted: bool = false,
        /// Warps with no core finding work since (`mtWarp`).
        spins: u32 = 0,

        /// A core's run between looks at the stop flag and the budget:
        /// small, so a budget is shared out, not taken whole by the first
        /// core to ask.
        const chunk: u64 = 1 << 16;
    };

    /// Not QEMU's schedule: the run's result is the host's (`Threads`).
    pub fn notExact(self: *const Session) bool {
        return self.threads != null;
    }

    /// How every refusal of a threads run ends: "<what> is not available
    /// with "schedule": "threads" (not exact)" (docs/machine-file.md).
    pub const threads_refused = " is not available with \"schedule\": \"threads\" (not exact)";

    /// What a threads run takes is an allowlist, decided in two places
    /// that refuse by default: the CLI's options (`cli.threadsRefusedOption`)
    /// and the C API's calls (`capi.threads_allowed`). This is the third,
    /// the run's own: whatever is attached to the cores or the address
    /// space beyond what a threads run is built for -- the cores' engines
    /// bare but for their block hooks (which run under the machine lock),
    /// the devices and plugins, and no address-space hook -- is named here,
    /// and the run refuses to start (`runThreads`). Null: nothing is.
    /// An instruction hook runs inside a block, without the lock, on every
    /// core's thread at once; a trace, taint, coverage, breakpoints and
    /// the like have one writer and promise an exact order of events.
    pub fn threadsRefusal(self: *Session) ?[]const u8 {
        if (self.threads == null) return null;
        if (self.sys.space.hooks.items.len != 0)
            return "an address-space hook (a watchpoint, --mmio-stats, --mmio-log, --mmio-report, --stop-on unmodelled, --sanitize, a memory hook)" ++ threads_refused;
        for (0..self.coreCount()) |ci| switch (self.coreAt(ci).*) {
            inline else => |*c| {
                const e = &c.engine;
                if (e.env.on_insn != null)
                    return "an instruction hook (--script, --hle, a machine file's \"hle\", lb_hook_add)" ++ threads_refused;
                if (e.on_translate != null)
                    return "a translation hook (--script, lb_hook_add)" ++ threads_refused;
                if (e.trace_out != null or e.trace_rec != null or e.retire_observer != null)
                    return "a trace (--trace, --trace-out, lb_trace_text, lb_trace_binary, the timeline)" ++ threads_refused;
                if (e.env.taint != null)
                    return "taint tracking (--taint, --dataflow, --triage)" ++ threads_refused;
                if (e.env.cmplog != null)
                    return "comparison logging (the fuzzer's cmplog)" ++ threads_refused;
                if (e.env.sym != null)
                    return "a concolic run (--sym)" ++ threads_refused;
                if (e.env.breaks != null or e.debug_exact)
                    return "a breakpoint (the debuggers, lb_breakpoint_add)" ++ threads_refused;
                if (e.coverage != null)
                    return "coverage" ++ threads_refused;
                if (e.stop_at != null or e.on_pc != null)
                    return "a stop or an injection at a pc (--start, --snapshot-at pc=, lb_run_to, a machine file's \"injections\")" ++ threads_refused;
                if (c.cpu.trace_events != null)
                    return "an exception-event hook (--mmio-log, a binary trace, lb_hook_add)" ++ threads_refused;
            },
        };
        return null;
    }

    fn setupThreads(self: *Session, io: Io) Error!void {
        const gpa = self.gpa;
        const n: u8 = @intCast(self.coreCount());
        const t = try gpa.create(Threads);
        t.* = .{ .shared = emu.mt.Shared.init(io, gpa, n, &self.sys.space) };
        self.threads = t;
        const hub = &self.sys.space;
        hub.materializeAll();
        hub.mt = &t.shared;
        hub.deadline_hook = .{ .ctx = self, .func = mtDeadlineArmed };
        hub.kick_hook = .{ .ctx = self, .func = mtKick };
        // The devices' accesses are physical; the cores translate in their
        // own views.
        hub.mmu = null;
        hub.tlb.flush();
        for (0..n) |i| {
            const v = try hub.makeView(gpa, @intCast(i));
            t.views[i] = v;
            t.shared.views[i] = v;
            switch (self.coreAt(i).*) {
                inline else => |*c| {
                    if (comptime @hasField(@TypeOf(c.cpu.*), "space")) c.cpu.space = v;
                    c.engine.space = v;
                    c.engine.env.memory = v.memory();
                    c.engine.mt = &t.shared;
                    c.engine.mt_sleep = .{ .ctx = self, .func = mtSleep };
                    c.engine.smp = false;
                    if (comptime @hasDecl(@TypeOf(c.cpu.*), "bindSpace")) c.cpu.bindSpace();
                    if (comptime @hasDecl(@TypeOf(c.cpu.*), "exitRequestPtr")) t.shared.exit_req[i] = c.cpu.exitRequestPtr();
                },
            }
        }
        // The devices read the machine clock.
        self.sys.setClock(&t.shared.clock);
        self.sys.clock.sync = null;
    }

    /// `run` under threads: every core's engine on its own host thread (core
    /// 0's on this one) until one stops -- the others stop at their next
    /// boundary -- or the cores together retire `max_insns`.
    fn runThreads(self: *Session, max_insns: ?u64) RunError!Stop {
        const t = self.threads.?;
        const sh = &t.shared;
        const hub = &self.sys.space;
        hub.mmu = null;
        sh.stopping.store(false, .release);
        t.stop = null;
        t.err = null;
        t.spins = 0;
        t.budgeted = max_insns != null;
        t.left.store(max_insns orelse std.math.maxInt(u64), .release);
        if (max_insns) |m| if (m == 0) return .max_insns;
        // Something attached that a threads run cannot honour: no run. The
        // front ends refuse it first, by name; this is what a path they do
        // not know of meets (a stop the CLI and the C API report as a
        // setup error).
        if (self.threadsRefusal()) |why| return .{ .plugin_error = why };
        // Where the machine clock stands: the furthest core's.
        for (0..sh.n) |i| switch (self.coreAt(i).*) {
            inline else => |*c| sh.clock = @max(sh.clock, c.engine.env.retired +% c.engine.sleep_offset),
        };
        var handles: [emu.mt.max_cores]?std.Thread = @splat(null);
        var spawned: usize = 1;
        for (1..sh.n) |i| {
            handles[i] = std.Thread.spawn(.{}, threadMain, .{ self, @as(u8, @intCast(i)) }) catch {
                t.err = error.OutOfMemory;
                sh.stopAll();
                break;
            };
            spawned += 1;
        }
        if (t.err == null) self.threadMain(0);
        for (handles[1..spawned]) |h| if (h) |x| x.join();
        // The core in focus translates for the inspecting calls (the pc's
        // disassembly, a backtrace) until the next run.
        if (t.views[self.focus]) |v| hub.mmu = v.mmu;
        hub.tlb.flush();
        if (t.err) |e| return e;
        return t.stop orelse .max_insns;
    }

    fn threadMain(self: *Session, i: u8) void {
        const t = self.threads.?;
        const sh = &t.shared;
        sh.enterThread(i);
        defer emu.mt.Shared.leaveThread();
        while (!sh.stopping.load(.acquire)) {
            var want = Threads.chunk;
            if (t.budgeted) {
                var have = t.left.load(.acquire);
                while (true) {
                    if (have == 0) {
                        self.threadStop(i, .max_insns);
                        return;
                    }
                    want = @min(Threads.chunk, have);
                    have = t.left.cmpxchgWeak(have, have - want, .acq_rel, .acquire) orelse break;
                }
            }
            var ran: u64 = 0;
            const r = switch (self.coreAt(i).*) {
                inline else => |*c| blk: {
                    const before = c.engine.env.retired;
                    const x = c.engine.run(want);
                    ran = c.engine.env.retired -% before;
                    break :blk x;
                },
            };
            if (t.budgeted and ran < want) _ = t.left.fetchAdd(want - ran, .acq_rel);
            const stop = r catch |e| {
                sh.lock();
                if (t.err == null) t.err = e;
                sh.unlock();
                sh.stopAll();
                return;
            };
            if (stop == .max_insns) continue;
            self.threadStop(i, stop);
            return;
        }
    }

    /// Core `i` met `stop`: the first is the run's, and every core stops.
    fn threadStop(self: *Session, i: u8, stop: Stop) void {
        const t = self.threads.?;
        const sh = &t.shared;
        sh.lock();
        if (t.stop == null) {
            t.stop = stop;
            self.focus = i;
        }
        sh.unlock();
        sh.stopAll();
    }

    /// Core `i` asleep, on its own thread with the machine lock held once:
    /// wait until it has something to do at the machine clock (an interrupt,
    /// a CPU_ON), its own deadline comes, or the run stops. With every other
    /// core asleep too, warp the clock instead (`mtWarp`).
    fn mtSleep(ctx: *anyopaque, i: u8) ?Stop {
        const self: *Session = @ptrCast(@alignCast(ctx));
        const t = self.threads.?;
        const sh = &t.shared;
        while (true) {
            if (sh.stopping.load(.acquire)) return null;
            const now = sh.clock;
            if (self.coreHasWorkAt(i, now)) {
                switch (self.coreAt(i).*) {
                    inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "runQueuedWork")) c.cpu.runQueuedWork(),
                }
                t.spins = 0;
                return null;
            }
            // An interrupt for it is noticed from here on (`Shared.release`).
            if (sh.exit_req[i]) |p| p.* = false;
            const wake = self.coreWake(i, now) orelse std.math.maxInt(u64);
            if (wake <= now) return null;
            if (sh.sleepers + 1 >= sh.n) {
                if (self.mtWarp(i)) |stop| return stop;
                continue;
            }
            sh.sleep(i, wake);
        }
    }

    /// Every core asleep: the machine clock warps to the soonest deadline
    /// (a core's own, a device's, a host poll's), the devices' timers due
    /// there fire, and the cores that now have work are woken -- the exact
    /// scheduler's top of the loop (`roundTop`). A stop if nothing can ever
    /// wake a core.
    fn mtWarp(self: *Session, i: u8) ?Stop {
        const t = self.threads.?;
        const sh = &t.shared;
        var d: ?u64 = self.sys.nextDeadline();
        for (0..sh.n) |k| {
            if (k != i and !sh.asleep[k]) continue;
            if (self.coreWake(@intCast(k), sh.clock)) |w| d = if (d) |x| @min(x, w) else w;
        }
        const to = d orelse return switch (self.coreAt(i).*) {
            inline else => |c| c.cpu.sleepStop(),
        };
        if (to > sh.clock) sh.clock = to;
        self.sys.serviceTimers(sh.clock);
        t.spins += 1;
        if (t.spins >= 1 << 20) {
            if (!self.sys.space.console_in.awaiting()) return switch (self.coreAt(i).*) {
                inline else => |c| c.cpu.sleepStop(),
            };
            t.spins = 0;
        }
        // Whoever has work now is marked awake, so this core does not warp
        // again past them.
        for (0..sh.n) |k| {
            if (k == i or !sh.asleep[k]) continue;
            if (self.coreHasWorkAt(@intCast(k), sh.clock) or sh.clock >= sh.wake_at[k]) {
                sh.asleep[k] = false;
                sh.sleepers -= 1;
                sh.wakeAll();
            }
        }
        return null;
    }

    fn coreHasWorkAt(self: *Session, i: u8, now: u64) bool {
        return switch (self.coreAt(i).*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c.cpu.*), "hasWork")) c.cpu.hasWork(now) else !c.cpu.isSleeping(),
        };
    }

    /// When core `i`'s own timers wake it, from `now`.
    fn coreWake(self: *Session, i: u8, now: u64) ?u64 {
        return switch (self.coreAt(i).*) {
            inline else => |c| c.cpu.wakeDeadline(now),
        };
    }

    /// A timer armed: a core's own for another core asleep (a RISC-V hart's
    /// mtimecmp written by another) has that core look at its deadline
    /// again. A device's needs nothing: the cores awake service it, and
    /// `mtWarp` sees it.
    fn mtDeadlineArmed(ctx: *anyopaque, at: u64, core: ?u8) void {
        _ = at;
        const self: *Session = @ptrCast(@alignCast(ctx));
        const sh = &self.threads.?.shared;
        if (core) |c| if (c != sh.hub.core) sh.kickSleepers();
    }

    /// A core released (PSCI CPU_ON) or a reset asked for: every core asleep
    /// looks again.
    fn mtKick(ctx: *anyopaque, at: u64, core: ?u8) void {
        _ = at;
        _ = core;
        const self: *Session = @ptrCast(@alignCast(ctx));
        self.threads.?.shared.kickSleepers();
    }

    pub const StartError = error{StartUnreached} || RunError;

    /// Run from the current state until a start point is reached, without
    /// consuming the fuzz input -- so `emu` can replay a fuzz crash: reach the
    /// same snapshot point the fuzzer did, then feed the input and continue.
    /// `pc` stops at a block boundary; `region` at the first read of a named
    /// region.
    pub fn reachStart(self: *Session, pc: ?u64, region: ?[]const u8, max_insns: u64) StartError!void {
        switch (self.core) {
            inline else => |*c| {
                if (pc) |target| {
                    c.engine.stop_at = target;
                    defer c.engine.stop_at = null;
                    if (try c.engine.run(max_insns) != .requested) return error.StartUnreached;
                } else if (region) |name| {
                    const r = self.sys.space.regionNamed(name) orelse return error.StartUnreached;
                    const E = @TypeOf(c.engine);
                    var trig = RegionTrigger{ .lo = r.base, .hi = r.end(), .ctx = &c.engine, .stop = struct {
                        fn f(ctx: *anyopaque) void {
                            const e: *E = @ptrCast(@alignCast(ctx));
                            e.requestStop();
                        }
                    }.f };
                    try self.sys.space.addHook(.{ .ctx = &trig, .func = RegionTrigger.hook });
                    defer _ = self.sys.space.hooks.pop();
                    if (try c.engine.run(max_insns) != .requested) return error.StartUnreached;
                }
                // A replay continues from the start point as the fuzzer's
                // restore does: the between-blocks work there runs again.
                c.engine.resume_at = .fresh;
            },
        }
    }

    /// A fuzzer over this session's machine, whatever its frontend. It
    /// boots (`boot`, as `emu` does before a replay's `reachStart`) and
    /// snapshots on `prime`; the session must not be run separately while
    /// it is in use. A machine with several cores is refused: the fuzz
    /// snapshot holds one core, not the scheduler's state.
    pub fn fuzzer(self: *Session, opts: emu.fuzz.Options) (Allocator.Error || error{UnsupportedArch})!*emu.fuzz.Fuzzer {
        if (self.coreCount() > 1) return error.UnsupportedArch;
        var o = opts;
        // The boot-loop budget is per input, not per campaign.
        if (o.reset_counter == null) o.reset_counter = &self.resets;
        const core = switch (self.core) {
            inline else => |*c| emu.fuzz.Core.of(@TypeOf(c.cpu.*), c.cpu, &c.engine, .{ .ctx = self, .func = fuzzBoot }),
        };
        return emu.fuzz.Fuzzer.create(self.gpa, self.sys, core, o);
    }

    fn fuzzBoot(ctx: ?*anyopaque) ?Stop {
        const self: *Session = @ptrCast(@alignCast(ctx.?));
        return self.boot();
    }

    fn onBlock(ctx: ?*anyopaque, pc: u64) void {
        const sys: *emu.system.System = @ptrCast(@alignCast(ctx.?));
        sys.onBlock(pc);
    }

    /// A one-shot hook that stops the engine at the first read of a region,
    /// for the `mmio` start point.
    const RegionTrigger = struct {
        lo: u64,
        hi: u64,
        ctx: *anyopaque,
        stop: *const fn (ctx: *anyopaque) void,
        armed: bool = true,
        fn hook(ctx: ?*anyopaque, access: emu.space.Access) ?u64 {
            const self: *RegionTrigger = @ptrCast(@alignCast(ctx.?));
            if (self.armed and access.kind == .read and access.phase == .before and
                access.addr >= self.lo and access.addr < self.hi)
            {
                self.armed = false;
                self.stop(self.ctx);
            }
            return null;
        }
    };

    /// Pre-lookup hook: apply data injections. Runs before the block is
    /// fetched, so an injection that sets the PC redirects correctly.
    fn onPcInject(ctx: ?*anyopaque, pc: u64) void {
        const self: *Session = @ptrCast(@alignCast(ctx.?));
        if (self.injector) |*inj| inj.apply(pc);
    }
};
