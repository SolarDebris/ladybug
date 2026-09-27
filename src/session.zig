//! A firmware session: a machine file, its plugins, a CPU, the firmware
//! loaded, and an engine ready to run it.
//!
//! Everything `ladybug emu` and `ladybug fuzz` do before the first
//! instruction, as a library call. A harness drives a `Session` the same
//! way the CLI does, and a setup failure comes back as one error with a
//! message ready to show -- so a caller can tell "the machine could not be
//! built" (exit status 3) apart from anything the guest did.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const emu = @import("emu.zig");
const arm_m = @import("arch/arm.zig").m;
const loader = @import("loader.zig");

pub const Engine = emu.engine.Engine(arm_m.Cpu);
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
    /// Stop at a SYSRESETREQ instead of performing a warm reset.
    stop_on_reset: bool = false,
};

/// Why setup failed, as one line for the user.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var w = Io.Writer.fixed(&self.buf);
        w.print(fmt, args) catch {};
        self.len = w.buffered().len;
    }
};

pub const Error = error{
    /// The machine could not be built or the firmware not loaded; see the
    /// diagnostic. Distinct from anything the guest does.
    SetupFailed,
} || Allocator.Error;

/// Heap-allocated and never moved: the engine and the plugins hold pointers
/// into it.
pub const Session = struct {
    gpa: Allocator,
    text: []u8,
    desc: emu.machine_file.Machine,
    sys: *emu.system.System,
    cpu: *arm_m.Cpu,
    engine: Engine,
    image: loader.Image,
    models: ?emu.mmio_model.Registry = null,
    models_path: []const u8 = "",
    resets: u32 = 0,
    injector: ?emu.inject.Injector = null,
    search_buf: [3][]const u8 = undefined,
    /// The default plugin search directories, when this session made them.
    owned_dirs: [2][]u8 = .{ &.{}, &.{} },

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
            .cpu = undefined,
            .engine = undefined,
            .image = undefined,
        };
        errdefer for (self.owned_dirs) |d| gpa.free(d);

        self.text = Io.Dir.cwd().readFileAlloc(io, opts.machine_path, gpa, .limited(1 << 20)) catch |e| {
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

        if (!self.desc.isMProfile()) {
            diag.set("{s}: architecture '{s}' is not supported yet (armv6m, armv7m, armv8m.base, armv8m.main and armv8.1m.main are)", .{ opts.machine_path, self.desc.arch });
            return Error.SetupFailed;
        }
        const flash = self.desc.flashRegion() orelse {
            diag.set("{s}: no flash region to load a flat image into", .{opts.machine_path});
            return Error.SetupFailed;
        };

        const machine_dir = std.fs.path.dirname(opts.machine_path) orelse ".";
        var search = opts.search_dirs;
        var lib_dir: []const u8 = "";
        if (search.len == 0) {
            const exe_dir = std.process.executableDirPathAlloc(io, gpa) catch try gpa.dupe(u8, ".");
            self.owned_dirs[0] = exe_dir;
            const lib = try std.fs.path.join(gpa, &.{ exe_dir, "..", "lib" });
            self.owned_dirs[1] = lib;
            lib_dir = lib;
            self.search_buf = .{ lib_dir, exe_dir, machine_dir };
            search = &self.search_buf;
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
                error.PluginNotFound => diag.set("plugin '{s}' not found: give a path, --plugin it, or put liblb_{s}.so or {s}.lua in {s} (matched against each plugin's own name, not its file name)", .{ subject, subject, subject, lib_dir }),
                error.ModelNotFound => diag.set("no peripheral model {s}", .{subject}),
                error.BadBuiltin => diag.set("built-in model '{s}' is misconfigured", .{subject}),
                error.FlashControllerNotFound => diag.set("a rom region's \"writes\" names '{s}', which is not a plugin peripheral with a rom_write callback", .{subject}),
                else => diag.set("{t} ({s})", .{ e, subject }),
            }
            return Error.SetupFailed;
        };
        errdefer self.sys.destroy();

        // No "cpu": the arch's representative core ("armv6m" is a Cortex-M0,
        // "armv8m.main" a Cortex-M33).
        const march = self.desc.mArch().?;
        const cpu_name = if (self.desc.cpu.len == 0) march.defaultCpu() else self.desc.cpu;
        var model = arm_m.cpu.Model.named(cpu_name) orelse {
            diag.set("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, self.desc.cpu, arm_m.cpu.Model.known });
            return Error.SetupFailed;
        };
        // "fpu" overrides the core's FPU, and puts the FP registers in traces.
        var trace_fp = false;
        if (self.desc.fpu) |name| {
            model.fpu = arm_m.cpu.Model.fpuNamed(name) orelse {
                diag.set("{s}: unknown fpu '{s}' (none, fpv4-sp, fpv5-sp, fpv5-dp)", .{ opts.machine_path, name });
                return Error.SetupFailed;
            };
            if (model.fpu != null and model.profile == .v6m) {
                diag.set("{s}: an ARMv6-M core has no FPU", .{opts.machine_path});
                return Error.SetupFailed;
            }
            trace_fp = model.fpu != null;
        }
        const is_v6m = model.profile == .v6m;
        const arch_ok = switch (march) {
            .v6m => is_v6m,
            // "armv7m" is also where a v6-M cpu name used to go.
            .v7m => model.profile == .v7m or model.profile == .v7em or is_v6m,
            .v8m_base => model.profile == .v8m_base,
            .v8m_main => model.profile == .v8m_main,
            .v81m_main => model.profile == .v81m_main,
        };
        if (self.desc.isV6m() != is_v6m or !arch_ok) {
            diag.set("{s}: cpu '{s}' is not an {s} core", .{ opts.machine_path, cpu_name, self.desc.arch });
            return Error.SetupFailed;
        }
        self.cpu = arm_m.Cpu.create(gpa, &self.sys.space, .{
            .model = model,
            .systick = self.desc.systick,
            .vector_table = @truncate(opts.vector_table orelse self.desc.vector_table),
            // ARMv6-M cores implement 32 IRQs and 2 priority bits.
            .num_irq = self.desc.nvic_irqs orelse if (is_v6m) 32 else 64,
            .prio_bits = @intCast(self.desc.nvic_prio_bits orelse if (is_v6m) @as(u32, 2) else 8),
            .console = opts.console,
            .semihosting = opts.semihosting orelse self.desc.semihosting,
            .stop_on_fault = opts.stop_on_fault,
            .fault_log = opts.fault_log,
            .trace_fp = trace_fp,
            .idau = switch (self.desc.idau) {
                .none => .none,
                .armsse => .{ .armsse = .{ .nsc = self.desc.idau_nsc } },
            },
            .vector_table_ns = @truncate(self.desc.vector_table_ns),
            .irq_trigger = if (self.desc.interrupts) |it| .{
                .mode = if (it.round_robin) .round_robin else .fuzzed,
                .every = it.every,
                .irqs = it.irqs,
            } else null,
        }) catch |e| {
            diag.set("cannot map the Cortex-M system control space: {t}", .{e});
            return Error.SetupFailed;
        };
        errdefer self.cpu.destroy(gpa);
        self.sys.setIrqSink(self.cpu.irqSink());

        self.image = loader.loadFileFor(gpa, io, opts.image_path, flash.base, .arm) catch |e| {
            diag.set("cannot load '{s}': {t}", .{ opts.image_path, e });
            return Error.SetupFailed;
        };
        errdefer self.image.deinit();
        for (self.image.segments) |seg| {
            self.sys.space.writeBytes(seg.addr, seg.data) catch |e| {
                diag.set("'{s}': segment at 0x{x:0>8} ({d} bytes) is not in the machine's memory: {t}", .{ opts.image_path, seg.addr, seg.data.len, e });
                return Error.SetupFailed;
            };
            // .bss: zeroed in place, never a buffer the size of the segment
            // (a hostile memsz of 0xdfffffff must not allocate 3.5 GiB).
            self.sys.space.zeroBytes(seg.addr +% seg.data.len, seg.zero_len) catch |e| {
                diag.set("'{s}': .bss at 0x{x:0>8} is not in the machine's memory: {t}", .{ opts.image_path, seg.addr +% seg.data.len, e });
                return Error.SetupFailed;
            };
        }

        // MMIO models for the fuzz policy. A registry is created when either a
        // model file is given (to load) or an output file is given (to
        // discover into).
        self.models = null;
        self.models_path = opts.mmio_models_out;
        if (opts.mmio_models.len > 0 or opts.mmio_models_out.len > 0) {
            self.models = emu.mmio_model.Registry.init(gpa);
            if (opts.mmio_models.len > 0) {
                self.models.?.loadFile(io, opts.mmio_models) catch |e| {
                    diag.set("cannot read MMIO model file '{s}': {t}", .{ opts.mmio_models, e });
                    return Error.SetupFailed;
                };
            }
            self.sys.space.models = &self.models.?;
        }

        self.engine = Engine.init(gpa, self.cpu, &self.sys.space);
        self.engine.timer = self.sys.timerSource();
        self.engine.health = self.sys.health();
        self.sys.setClock(&self.engine.clock);

        self.engine.on_block = .{ .ctx = self.sys, .func = onBlock };
        if (!opts.stop_on_reset) self.engine.on_reset = .{ .ctx = self, .func = onReset };
        if (self.desc.injections.len > 0) {
            self.injector = .{
                .injections = self.desc.injections,
                .space = &self.sys.space,
                .input = &self.sys.space.input,
                .regs = self.cpu.regSink(),
            };
            self.engine.on_pc = .{ .ctx = self, .func = onPcInject };
        }
        return self;
    }

    /// Write discovered/edited models back to the model file, so new sites
    /// persist across runs like Fuzzware's config.yml.
    pub fn saveModels(self: *Session, io: Io) !void {
        if (self.models) |*m| {
            if (self.models_path.len > 0) try m.saveFile(io, self.models_path);
        }
    }

    pub fn destroy(self: *Session) void {
        const gpa = self.gpa;
        if (self.models) |*m| m.deinit();
        self.engine.deinit();
        self.image.deinit();
        self.cpu.destroy(gpa);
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
        return self.cpu.reset();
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
        if (self.cpu.reset()) |s| return s;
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

    pub fn run(self: *Session, max_insns: ?u64) Engine.RunError!Stop {
        return self.engine.run(max_insns);
    }

    pub const StartError = error{StartUnreached} || Engine.RunError;

    /// Run from the current state until a start point is reached, without
    /// consuming the fuzz input -- so `emu` can replay a fuzz crash: reach the
    /// same snapshot point the fuzzer did, then feed the input and continue.
    /// `pc` stops at a block boundary; `region` at the first read of a named
    /// region.
    pub fn reachStart(self: *Session, pc: ?u64, region: ?[]const u8, max_insns: u64) StartError!void {
        if (pc) |target| {
            self.engine.stop_at = target;
            defer self.engine.stop_at = null;
            if (try self.engine.run(max_insns) != .requested) return error.StartUnreached;
        } else if (region) |name| {
            const r = self.sys.space.regionNamed(name) orelse return error.StartUnreached;
            var trig = RegionTrigger{ .lo = r.base, .hi = r.end(), .engine = &self.engine };
            try self.sys.space.addHook(.{ .ctx = &trig, .func = RegionTrigger.hook });
            defer _ = self.sys.space.hooks.pop();
            if (try self.engine.run(max_insns) != .requested) return error.StartUnreached;
        }
    }

    /// A fuzzer over this session's machine. It boots and snapshots on
    /// `prime`; the session must not be run separately while it is in use.
    pub fn fuzzer(self: *Session, opts: emu.fuzz.Options) Allocator.Error!*emu.fuzz.Fuzzer {
        var o = opts;
        // The boot-loop budget is per input, not per campaign.
        if (o.reset_counter == null) o.reset_counter = &self.resets;
        return emu.fuzz.Fuzzer.create(self.gpa, self.sys, self.cpu, &self.engine, o);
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
        engine: *Engine,
        armed: bool = true,
        fn hook(ctx: ?*anyopaque, access: emu.space.Access) ?u64 {
            const self: *RegionTrigger = @ptrCast(@alignCast(ctx.?));
            if (self.armed and access.kind == .read and access.phase == .before and
                access.addr >= self.lo and access.addr < self.hi)
            {
                self.armed = false;
                self.engine.requestStop();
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
