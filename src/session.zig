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

const emu = @import("emu.zig");
const arm_m = @import("arch/arm.zig").m;
const arm_a = @import("arch/arm.zig").a;
const arm_common = @import("arch/arm.zig").common;
const arm_a64 = @import("arch/arm.zig").a64;
const mips = @import("arch/mips.zig");
const riscv = @import("arch/riscv.zig");
const loader = @import("loader.zig");

pub const Engine = emu.engine.Engine(arm_m.Cpu);
pub const AEngine = emu.engine.Engine(arm_a.Cpu);
pub const A64Engine = emu.engine.Engine(arm_a64.Cpu);
pub const MipsEngine = emu.engine.Engine(mips.Cpu);
pub const RiscvEngine = emu.engine.Engine(riscv.Cpu);
pub const RunError = Engine.RunError;

/// The CPU and engine, per architecture family.
pub const Core = union(enum) {
    m: struct { cpu: *arm_m.Cpu, engine: Engine },
    a: struct { cpu: *arm_a.Cpu, engine: AEngine },
    a64: struct { cpu: *arm_a64.Cpu, engine: A64Engine },
    mips: struct { cpu: *mips.Cpu, engine: MipsEngine },
    riscv: struct { cpu: *riscv.Cpu, engine: RiscvEngine },
};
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
    /// Where a raw image goes, instead of the machine's flash (`--base`).
    image_base: ?u64 = null,
    /// The entry point, instead of the image's (`--entry`).
    image_entry: ?u64 = null,
    /// The image's format, instead of detecting it (`--format`).
    image_format: ?loader.Format = null,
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

/// How many block hooks a session will take beyond the plugins'.
pub const max_block_hooks = 4;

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
    core: Core,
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
    /// Block hooks beyond the plugins': instrumentation, coverage, a
    /// profile. Few enough to fan out with no allocation.
    block_hooks: [max_block_hooks]?emu.engine.BlockHook = @splat(null),
    search_buf: [3][]const u8 = undefined,
    /// The default plugin search directories, when this session made them.
    owned_dirs: [2][]u8 = .{ &.{}, &.{} },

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

        if (!self.desc.isMProfile() and self.desc.aArch() == null and self.desc.mipsArch() == null and !self.desc.isRiscv()) {
            diag.set("{s}: architecture '{s}' is not supported yet (armv6m, armv7m, armv8m.base, armv8m.main, armv8.1m.main, armv4t, armv5te, armv7a, armv8a, mips32r2, mips32r2el, rv32imac are)", .{ opts.machine_path, self.desc.arch });
            return Error.SetupFailed;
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
                error.FlashControllerNotFound => diag.set("a rom region's \"writes\" names '{s}', which is not a plugin peripheral with a rom_write callback", .{subject}),
                else => diag.set("{t} ({s})", .{ e, subject }),
            }
            return Error.SetupFailed;
        };
        errdefer self.sys.destroy();

        if (self.desc.aArch()) |aarch| {
            if (aarch == .v8a) {
                try self.createA64(gpa, io, opts, flash.base, diag);
            } else try self.createA(gpa, io, opts, aarch, flash.base, diag);
            return self;
        }
        if (self.desc.mipsArch()) |march| {
            try self.createMips(gpa, io, opts, march, flash.base, diag);
            return self;
        }
        if (self.desc.isRiscv()) {
            try self.createRiscv(gpa, io, opts, flash.base, diag);
            return self;
        }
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
        const mcpu = arm_m.Cpu.create(gpa, &self.sys.space, .{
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
        errdefer mcpu.destroy(gpa);
        self.sys.setIrqSink(mcpu.irqSink());
        self.core = .{ .m = .{ .cpu = mcpu, .engine = undefined } };
        try self.loadImage(gpa, io, opts, flash.base, diag);
        errdefer self.image.deinit();
        try self.finish(gpa, io, opts, diag);
        return self;
    }

    /// Load the firmware image into the machine's memory.
    fn loadImage(self: *Session, gpa: Allocator, io: Io, opts: Options, flash_base: u64, diag: *Diagnostic) Error!void {
        const elf_arch: loader.ElfArch = switch (self.core) {
            .a64 => .aarch64,
            .mips => |c| if (c.cpu.cfg.endian == .big) .mips else .mipsel,
            .riscv => .riscv32,
            else => .arm,
        };
        var fdiag = loader.FormatDiagnostic{};
        self.image = loader.loadFileWith(gpa, io, opts.image_path, .{ .base = opts.image_base orelse flash_base, .arch = elf_arch, .format = opts.image_format, .diag = &fdiag }) catch |e| {
            if (fdiag.line > 0) {
                diag.set("cannot load '{s}': {t} at line {d}", .{ opts.image_path, e, fdiag.line });
            } else diag.set("cannot load '{s}': {t}{s}{s}", .{ opts.image_path, e, if (fdiag.detail.len > 0) ": " else "", fdiag.detail });
            return Error.SetupFailed;
        };
        errdefer self.image.deinit();
        if (opts.image_entry) |e| self.image.entry = e;
        for (self.image.segments) |seg| {
            // A MIPS image is linked at KSEG0 or KSEG1 addresses, which
            // are the low 512 MiB of physical memory. (The image keeps its
            // own addresses: they are what its hash covers.)
            const at = if (self.core == .mips and seg.addr >= 0x8000_0000 and seg.addr < 0xc000_0000) seg.addr & 0x1fff_ffff else seg.addr;
            self.sys.space.writeBytes(at, seg.data) catch |e| {
                diag.set("'{s}': segment at 0x{x:0>8} ({d} bytes) is not in the machine's memory: {t}", .{ opts.image_path, seg.addr, seg.data.len, e });
                return Error.SetupFailed;
            };
            // .bss: zeroed in place, never a buffer the size of the segment
            // (a hostile memsz of 0xdfffffff must not allocate 3.5 GiB).
            self.sys.space.zeroBytes(at +% seg.data.len, seg.zero_len) catch |e| {
                diag.set("'{s}': .bss at 0x{x:0>8} is not in the machine's memory: {t}", .{ opts.image_path, seg.addr +% seg.data.len, e });
                return Error.SetupFailed;
            };
        }
    }

    /// The A-profile CPU (ARMv4T/v5TE): its model, the core interrupt
    /// controller, the image, the engine.
    fn createA(self: *Session, gpa: Allocator, io: Io, opts: Options, aarch: emu.machine_file.Machine.AArch, flash_base: u64, diag: *Diagnostic) Error!void {
        const cpu_name = if (self.desc.cpu.len == 0) aarch.defaultCpu() else self.desc.cpu;
        const model = arm_a.cpu.Model.named(cpu_name) orelse {
            diag.set("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, arm_a.cpu.Model.known });
            return Error.SetupFailed;
        };
        const want: @TypeOf(model.arch) = switch (aarch) {
            .v4t => .v4t,
            .v5te => .v5te,
            .v7a => .v7a,
            .v8a => unreachable, // createA64
        };
        if (model.arch != want) {
            diag.set("{s}: cpu '{s}' is not an {s} core", .{ opts.machine_path, cpu_name, self.desc.arch });
            return Error.SetupFailed;
        }
        // A Linux boot puts the kernel and the device tree where QEMU's
        // `-kernel` does on the same board.
        var load_at = flash_base;
        var dtb_at: ?u32 = null;
        if (self.desc.boot == .linux) {
            const ram = self.desc.flashRegion().?;
            if (self.desc.dtb == null) {
                diag.set("{s}: \"boot\": \"linux\" needs a \"dtb\"", .{opts.machine_path});
                return Error.SetupFailed;
            }
            load_at = ram.base + 0x10000;
            dtb_at = @truncate(ram.base + @min(ram.size / 2, 128 << 20));
        }
        if (self.desc.interrupt_controller) |ic| if (ic.kind == .gicv3) {
            diag.set("{s}: a GICv3 needs an AArch64 core", .{opts.machine_path});
            return Error.SetupFailed;
        };
        const acpu = arm_a.Cpu.create(gpa, &self.sys.space, .{
            .model = model,
            .high_vectors = self.desc.high_vectors,
            .vic_base = if (self.desc.interrupt_controller) |ic| (if (ic.kind == .pl190) @as(u32, @truncate(ic.base)) else null) else null,
            .gic = if (self.desc.interrupt_controller) |ic| (if (ic.kind == .gicv2) .{
                .dist = @truncate(ic.base),
                .cpu = @truncate(ic.cpu_base orelse ic.base + 0x10000),
            } else null) else null,
            .fault_log = opts.fault_log,
            .stop_on_fault = opts.stop_on_fault,
            .console = opts.console,
            .psci = self.desc.psci,
            .linux_dtb = dtb_at,
        }) catch |e| {
            diag.set("cannot create the {s} core: {t}", .{ cpu_name, e });
            return Error.SetupFailed;
        };
        errdefer acpu.destroy(gpa);
        self.sys.setIrqSink(acpu.irqSink());
        self.core = .{ .a = .{ .cpu = acpu, .engine = undefined } };
        try self.loadImage(gpa, io, opts, load_at, diag);
        errdefer self.image.deinit();
        if (dtb_at) |at| try self.loadDtb(gpa, io, opts, at, diag);
        try self.finish(gpa, io, opts, diag);
    }

    /// An AArch64 core (ARMv8-A). A64-1: a bare-metal boot at EL1.
    fn createA64(self: *Session, gpa: Allocator, io: Io, opts: Options, flash_base: u64, diag: *Diagnostic) Error!void {
        const cpu_name = if (self.desc.cpu.len == 0) "cortex-a53" else self.desc.cpu;
        const model = arm_a64.cpu.Model.named(cpu_name) orelse {
            diag.set("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, arm_a64.cpu.Model.known });
            return Error.SetupFailed;
        };
        // A Linux boot puts the Image and the device tree where QEMU's
        // `-kernel` does: the Image at RAM + its text_offset, moved past
        // QEMU's 2 MiB boot stub when that is smaller; the tree at RAM +
        // min(RAM/2, 128 MiB), as on 32-bit ARM; x0 = the tree.
        var load_at = flash_base;
        var dtb_at: ?u64 = null;
        if (self.desc.boot == .linux) {
            const ram = self.desc.flashRegion().?;
            if (self.desc.dtb == null) {
                diag.set("{s}: \"boot\": \"linux\" needs a \"dtb\"", .{opts.machine_path});
                return Error.SetupFailed;
            }
            const text_offset = arm64TextOffset(io, opts.image_path) orelse {
                diag.set("{s}: not an arm64 Linux Image (no \"ARM\\x64\" magic)", .{opts.image_path});
                return Error.SetupFailed;
            };
            load_at = ram.base + (if (text_offset < 2 << 20) text_offset + (2 << 20) else text_offset);
            dtb_at = ram.base + @min(ram.size / 2, 128 << 20);
        }
        const cpu = arm_a64.Cpu.create(gpa, &self.sys.space, .{
            .model = model,
            .fault_log = opts.fault_log,
            .stop_on_fault = opts.stop_on_fault,
            .console = opts.console,
            .psci = self.desc.psci,
            .gic = if (self.desc.interrupt_controller) |ic| switch (ic.kind) {
                .gicv2 => .{ .dist = @truncate(ic.base), .cpu = @truncate(ic.cpu_base orelse ic.base + 0x10000) },
                .gicv3 => .{ .v3 = true, .dist = @truncate(ic.base), .cpu = @truncate(ic.redist_base orelse ic.base + 0xa0000) },
                .pl190, .clint, .plic => null,
            } else null,
            .trace_fp = self.desc.fpu != null,
            .linux_dtb = dtb_at,
        }) catch |e| {
            diag.set("cannot create the {s} core: {t}", .{ cpu_name, e });
            return Error.SetupFailed;
        };
        errdefer cpu.destroy(gpa);
        self.sys.setIrqSink(cpu.irqSink());
        self.core = .{ .a64 = .{ .cpu = cpu, .engine = undefined } };
        try self.loadImage(gpa, io, opts, load_at, diag);
        errdefer self.image.deinit();
        if (dtb_at) |at| try self.loadDtb(gpa, io, opts, @intCast(at), diag);
        try self.finish(gpa, io, opts, diag);
    }

    /// An arm64 Linux Image's text_offset (header bytes 8-15), if the file
    /// is one: "ARM\x64" at offset 0x38.
    fn arm64TextOffset(io: Io, path: []const u8) ?u64 {
        var file = Io.Dir.cwd().openFile(io, path, .{}) catch return null;
        defer file.close(io);
        var hdr: [64]u8 = undefined;
        var buf: [64]u8 = undefined;
        var r = file.reader(io, &buf);
        r.interface.readSliceAll(&hdr) catch return null;
        if (!std.mem.eql(u8, hdr[0x38..0x3c], "ARM\x64")) return null;
        return std.mem.readInt(u64, hdr[8..16], .little);
    }

    /// A MIPS32 core. MIPS-1: a bare-metal boot in kernel mode, entered
    /// as QEMU's Malta boot stub enters a `-kernel` ELF.
    fn createMips(self: *Session, gpa: Allocator, io: Io, opts: Options, march: emu.machine_file.Machine.MipsArch, flash_base: u64, diag: *Diagnostic) Error!void {
        const cpu_name = if (self.desc.cpu.len == 0) "24kc" else self.desc.cpu;
        const model = mips.cpu.Model.named(cpu_name) orelse {
            diag.set("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, mips.cpu.Model.known });
            return Error.SetupFailed;
        };
        const ram = self.desc.flashRegion().?;
        const tb = self.desc.timebase;
        const cpu = mips.Cpu.create(gpa, &self.sys.space, .{
            .model = model,
            .endian = march.endian(),
            // The low RAM: what the Malta decodes below its I/O at 256 MiB.
            .ram_size = @truncate(@min(ram.size, 256 << 20)),
            .fault_log = opts.fault_log,
            .stop_on_fault = opts.stop_on_fault,
            .console = opts.console,
            .tick_ns = if (tb) |t| t.tick_ns else 1,
            .count_hz = if (tb) |t| t.count_hz else 500_000_000,
            .boot_ticks = if (tb) |t| t.boot_ticks else 0,
            .exact_time = tb != null,
        }) catch |e| {
            diag.set("cannot create the {s} core: {t}", .{ cpu_name, e });
            return Error.SetupFailed;
        };
        errdefer cpu.destroy(gpa);
        self.sys.setIrqSink(cpu.irqSink());
        self.core = .{ .mips = .{ .cpu = cpu, .engine = undefined } };
        try self.loadImage(gpa, io, opts, flash_base, diag);
        errdefer self.image.deinit();
        if (self.desc.boot == .linux) try self.mipsPromEnv(gpa, opts, ram.size, march.endian(), diag);
        try self.finish(gpa, io, opts, diag);
    }

    /// A RISC-V32 core, entered in M-mode as QEMU's virt enters a
    /// `-kernel` after its reset ROM: a1 the device tree's address (the
    /// top of RAM less 2 MiB, aligned down to 2 MiB), a2 the
    /// fw_dynamic_info's.
    fn createRiscv(self: *Session, gpa: Allocator, io: Io, opts: Options, flash_base: u64, diag: *Diagnostic) Error!void {
        const cpu_name = if (self.desc.cpu.len == 0) "rv32" else self.desc.cpu;
        const model = riscv.cpu.Model.named(cpu_name) orelse {
            diag.set("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, riscv.cpu.Model.known });
            return Error.SetupFailed;
        };
        const ram = self.desc.flashRegion().?;
        const ram_end = @min(ram.base + ram.size, 0x1_0000_0000);
        const tb = self.desc.timebase;
        // A Linux boot, as QEMU's virt lays out -bios, -kernel and its device
        // tree: the firmware at the start of RAM, the kernel at the next 4 MiB
        // after it, the device tree as high as RAM goes, on 2 MiB.
        const linux = self.desc.boot == .linux;
        var bios: []u8 = &.{};
        defer gpa.free(bios);
        var dtb_size: u64 = 2 << 20;
        var kernel_at = flash_base;
        if (linux) {
            if (self.desc.bios == null or self.desc.dtb == null) {
                diag.set("{s}: a RISC-V \"boot\": \"linux\" needs a \"bios\" and a \"dtb\"", .{opts.machine_path});
                return Error.SetupFailed;
            }
            bios = try self.readBeside(gpa, io, opts, self.desc.bios.?, 4 << 20, "firmware", diag);
            kernel_at = std.mem.alignForward(u64, ram.base + bios.len, 4 << 20);
            dtb_size = try self.dtbSize(gpa, io, opts, diag);
        }
        const fdt_at = (ram_end - dtb_size) & ~@as(u64, (2 << 20) - 1);
        const cpu = riscv.Cpu.create(gpa, &self.sys.space, .{
            .model = model,
            .fdt_addr = @truncate(fdt_at),
            .fault_log = opts.fault_log,
            .stop_on_fault = opts.stop_on_fault,
            .console = opts.console,
            .tick_ns = if (tb) |t| t.tick_ns else 1,
            .boot_ticks = if (tb) |t| t.boot_ticks else 0,
            .time_hz = if (tb) |t| t.count_hz else 10_000_000,
            .exact_time = tb != null,
            .aclint_base = if (self.desc.interrupt_controller) |ic| switch (ic.kind) {
                .clint => @truncate(ic.base),
                .plic => @truncate(ic.clint_base orelse 0x0200_0000),
                else => null,
            } else null,
            .plic_base = if (self.desc.interrupt_controller) |ic| (if (ic.kind == .plic) @as(u32, @truncate(ic.base)) else null) else null,
            .test_base = if (self.desc.test_device) |t| @truncate(t) else null,
            .boot_entry = if (linux) @truncate(ram.base) else null,
        }) catch |e| {
            diag.set("cannot create the {s} core: {t}", .{ cpu_name, e });
            return Error.SetupFailed;
        };
        errdefer cpu.destroy(gpa);
        self.sys.setIrqSink(cpu.irqSink());
        self.core = .{ .riscv = .{ .cpu = cpu, .engine = undefined } };
        try self.loadImage(gpa, io, opts, kernel_at, diag);
        errdefer self.image.deinit();
        if (linux) {
            self.sys.space.writeBytes(ram.base, bios) catch |e| {
                diag.set("the firmware does not fit at 0x{x:0>8}: {t}", .{ ram.base, e });
                return Error.SetupFailed;
            };
            try self.loadDtb(gpa, io, opts, @truncate(fdt_at), diag);
            try self.riscvResetRom(@truncate(ram.base), @truncate(fdt_at), @truncate(kernel_at), diag, opts);
        }
        try self.finish(gpa, io, opts, diag);
    }

    /// A file named by the machine file, relative to it, up to `limit` bytes.
    fn readBeside(self: *Session, gpa: Allocator, io: Io, opts: Options, name: []const u8, limit: usize, what: []const u8, diag: *Diagnostic) Error![]u8 {
        _ = self;
        const machine_dir = std.fs.path.dirname(opts.machine_path) orelse ".";
        const path = if (std.fs.path.isAbsolute(name)) name else std.fs.path.join(gpa, &.{ machine_dir, name }) catch return Error.OutOfMemory;
        defer if (path.ptr != name.ptr) gpa.free(path);
        return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(limit)) catch |e| {
            diag.set("cannot read the {s} '{s}': {t}", .{ what, path, e });
            return Error.SetupFailed;
        };
    }

    /// The machine file's device tree's size (its header's totalsize).
    fn dtbSize(self: *Session, gpa: Allocator, io: Io, opts: Options, diag: *Diagnostic) Error!u64 {
        const bytes = try self.readBeside(gpa, io, opts, self.desc.dtb.?, 2 << 20, "device tree", diag);
        defer gpa.free(bytes);
        if (bytes.len < 8) {
            diag.set("the device tree is too short", .{});
            return Error.SetupFailed;
        }
        return std.mem.readInt(u32, bytes[4..8], .big);
    }

    /// QEMU's virt reset ROM at 0x1000 for -bios with -kernel
    /// (riscv_setup_rom_reset_vec): the six instructions, the firmware's
    /// address and the device tree's (64-bit), and the fw_dynamic_info
    /// OpenSBI reads through a2 -- magic "OSBI", version 2, the kernel's
    /// address, S-mode next, no options, boot hart 0.
    fn riscvResetRom(self: *Session, start: u32, fdt: u32, kernel: u32, diag: *Diagnostic, opts: Options) Error!void {
        const words = [_]u32{
            0x00000297, 0x02828613, 0xf1402573, 0x0202a583, 0x0182a283, 0x00028067,
            start,      0,          fdt,        0,
            0x4942534f, 2,          kernel,     1,          0,          0,
        };
        var bytes: [words.len * 4]u8 = undefined;
        for (words, 0..) |w, i| std.mem.writeInt(u32, bytes[i * 4 ..][0..4], w, .little);
        self.sys.space.writeBytes(0x1000, &bytes) catch |e| {
            diag.set("{s}: a RISC-V Linux boot wants the reset ROM at 0x1000: {t}", .{ opts.machine_path, e });
            return Error.SetupFailed;
        };
    }

    /// What QEMU's Malta leaves for a `-kernel` beside the register state
    /// (hw/mips/malta.c): the PROM environment at physical 0x2000 -- a
    /// table of KSEG0 pointers, argv[0], argv[1] (the command line), then
    /// the variables, each string in its own 256 bytes from 0x2040, the
    /// table ended by a null -- and the board ID in the boot ROM's
    /// revision word (0x420: a Malta with a CoreLV).
    fn mipsPromEnv(self: *Session, gpa: Allocator, opts: Options, ram_size: u64, endian: std.builtin.Endian, diag: *Diagnostic) Error!void {
        var low_buf: [24]u8 = undefined;
        var all_buf: [24]u8 = undefined;
        const low = std.fmt.bufPrint(&low_buf, "{d}", .{@min(ram_size, 256 << 20)}) catch unreachable;
        const all = std.fmt.bufPrint(&all_buf, "{d}", .{ram_size}) catch unreachable;
        var strings: [12][]const u8 = undefined;
        var n: usize = 0;
        for ([_][]const u8{ std.fs.path.basename(opts.image_path), self.desc.cmdline, "memsize", low, "ememsize", all, "modetty0", "38400n8r" }) |s| {
            strings[n] = s;
            n += 1;
        }
        if (self.desc.rngseed) |seed| {
            strings[n] = "rngseed";
            strings[n + 1] = seed;
            n += 2;
        }
        const area = gpa.alloc(u8, 0x40 + (n + 1) * 0x100) catch return Error.OutOfMemory;
        defer gpa.free(area);
        @memset(area, 0);
        for (strings[0..n], 0..) |s, i| {
            if (s.len >= 0x100) {
                diag.set("{s}: a PROM environment string is longer than 255 bytes", .{opts.machine_path});
                return Error.SetupFailed;
            }
            const at = 0x40 + i * 0x100;
            std.mem.writeInt(u32, area[i * 4 ..][0..4], 0x8000_2000 + @as(u32, @intCast(at)), endian);
            @memcpy(area[at..][0..s.len], s);
        }
        self.sys.space.writeBytes(0x2000, area) catch |e| {
            diag.set("{s}: the PROM environment at 0x2000 is not in RAM: {t}", .{ opts.machine_path, e });
            return Error.SetupFailed;
        };
        var id: [4]u8 = undefined;
        std.mem.writeInt(u32, &id, 0x420, endian);
        self.sys.space.writeBytes(0x1fc0_0010, &id) catch |e| {
            diag.set("{s}: a MIPS Linux boot wants the boot ROM at 0x1fc00000: {t}", .{ opts.machine_path, e });
            return Error.SetupFailed;
        };
    }

    /// The machine file's device tree, into RAM at `at` -- after the
    /// kernel, which must not run into it.
    fn loadDtb(self: *Session, gpa: Allocator, io: Io, opts: Options, at: u32, diag: *Diagnostic) Error!void {
        const name = self.desc.dtb.?;
        const machine_dir = std.fs.path.dirname(opts.machine_path) orelse ".";
        const path = if (std.fs.path.isAbsolute(name)) name else std.fs.path.join(gpa, &.{ machine_dir, name }) catch return Error.OutOfMemory;
        defer if (path.ptr != name.ptr) gpa.free(path);
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(2 << 20)) catch |e| {
            diag.set("cannot read the device tree '{s}': {t}", .{ path, e });
            return Error.SetupFailed;
        };
        defer gpa.free(bytes);
        for (self.image.segments) |seg| {
            if (seg.addr + seg.data.len + seg.zero_len > at and seg.addr < at + bytes.len) {
                diag.set("'{s}' (0x{x:0>8}, {d} bytes) runs into the device tree at 0x{x:0>8}", .{ opts.image_path, seg.addr, seg.data.len, at });
                return Error.SetupFailed;
            }
        }
        self.sys.space.writeBytes(at, bytes) catch |e| {
            diag.set("the device tree at 0x{x:0>8} is not in the machine's memory: {t}", .{ at, e });
            return Error.SetupFailed;
        };
    }

    /// Everything after the CPU and the image: MMIO models, the engine and
    /// its hooks, injections.
    fn finish(self: *Session, gpa: Allocator, io: Io, opts: Options, diag: *Diagnostic) Error!void {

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

        switch (self.core) {
            inline else => |*c| {
                c.engine = @TypeOf(c.engine).init(gpa, c.cpu, &self.sys.space);
                c.engine.timer = self.sys.timerSource();
                c.engine.health = self.sys.health();
                self.sys.setClock(&c.engine.clock);
                if (comptime @hasDecl(@TypeOf(c.cpu.*), "exactTime")) {
                    if (c.cpu.exactTime()) {
                        const h = c.engine.clockHook();
                        self.sys.setClockSync(.{ .ctx = h.ctx, .func = h.func });
                    }
                }
                if (self.sys.hasBlockHooks()) c.engine.on_block = .{ .ctx = self.sys, .func = onBlock };
                if (!opts.stop_on_reset) c.engine.on_reset = .{ .ctx = self, .func = onReset };
                if (self.desc.injections.len > 0) {
                    self.injector = .{
                        .injections = self.desc.injections,
                        .space = &self.sys.space,
                        .input = &self.sys.space.input,
                        .regs = c.cpu.regSink(),
                    };
                    c.engine.on_pc = .{ .ctx = self, .func = onPcInject };
                }
            },
        }
        // The machine is built and the image loaded: a snapshot holds what
        // is written from here on.
        self.markLoaded();
    }

    /// Trace every retired instruction to `w` (null: off).
    pub fn setTrace(self: *Session, w: ?*Io.Writer) void {
        switch (self.core) {
            inline else => |*c| c.engine.trace_out = w,
        }
    }

    /// The block optimiser on or off, and the IR dumps (`-d op,op_opt`).
    /// Join hot chains into superblock traces (M12.P S1).
    pub fn setTraceOpt(self: *Session, on: bool) void {
        switch (self.core) {
            inline else => |*c| c.engine.trace_opt = on,
        }
    }

    /// Machine code for hot compact blocks (M12.P S4): on or off, after how
    /// many compact runs, and the code cache's size in MiB.
    /// Null `on` keeps the engine's default.
    pub fn setJit(self: *Session, on: ?bool, after: ?u32, cache_mib: ?u32) void {
        switch (self.core) {
            inline else => |*c| {
                if (on) |o| c.engine.jit_on = o and @import("ir.zig").jit.supported;
                if (after) |n| c.engine.jit_after = n;
                if (cache_mib) |m| c.engine.jit_cache_size = @as(usize, m) << 20;
            },
        }
    }

    /// Direct chaining between machine-code blocks (on by default).
    pub fn setJitChain(self: *Session, on: bool) void {
        switch (self.core) {
            inline else => |*c| c.engine.jit_chain = on,
        }
    }

    /// Block runs before any trace is built.
    pub fn setTraceWarmup(self: *Session, n: u64) void {
        switch (self.core) {
            inline else => |*c| c.engine.trace_warmup = n,
        }
    }

    /// Superblock traces built and how often one ran, for `--engine-stats`.
    pub fn traceStats(self: *Session) struct { built: u64, runs: u64, blocks: u64, insns: u64, translations: u64, flushes: u64, invalidations: u64, remaps: u64, rechecks: u64, chained: u64, jit_blocks: u64, jit_bytes: u64, jit_resets: u64 } {
        return switch (self.core) {
            inline else => |*c| .{
                .built = c.engine.stats.traces,
                .runs = c.engine.stats.trace_runs,
                .blocks = c.engine.stats.blocks_run,
                .insns = c.engine.retired(),
                .translations = c.engine.stats.translations,
                .flushes = c.engine.stats.flushes,
                .invalidations = c.engine.stats.invalidations,
                .remaps = c.engine.stats.remaps,
                .rechecks = c.engine.stats.rechecks,
                .chained = c.engine.stats.chained,
                .jit_blocks = if (c.engine.jit) |j| j.blocks else 0,
                .jit_bytes = if (c.engine.jit) |j| j.used else 0,
                .jit_resets = if (c.engine.jit) |j| j.resets else 0,
            },
        };
    }

    pub fn setOpt(self: *Session, on: bool, promote: bool, chain: bool, compact: bool, fast_mem: bool, exit_live: bool, deferral: bool, after: ?u8, defer_after: ?u8, dump: ?*Io.Writer, op: bool, op_opt: bool) void {
        switch (self.core) {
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
        }
    }

    /// Attach a taint tracker to the interpreter (null: detach).
    pub fn setTaint(self: *Session, t: ?*@import("ir.zig").taint.Tracker) void {
        switch (self.core) {
            inline else => |*c| c.engine.env.taint = t,
        }
    }

    /// Instructions retired so far.
    pub fn retired(self: *Session) u64 {
        return switch (self.core) {
            inline else => |*c| c.engine.retired(),
        };
    }

    /// The M-profile CPU, for callers that know the machine is one.
    pub fn mCpu(self: *Session) ?*arm_m.Cpu {
        return switch (self.core) {
            .m => |c| c.cpu,
            else => null,
        };
    }

    /// The A-profile CPU, likewise.
    pub fn aCpu(self: *Session) ?*arm_a.Cpu {
        return switch (self.core) {
            .a => |c| c.cpu,
            else => null,
        };
    }

    /// The CPU state the IR works on.
    pub fn stateBytes(self: *Session) []u8 {
        return switch (self.core) {
            inline else => |c| c.cpu.stateBytes(),
        };
    }

    /// Reset the core: the M profile through its vector table, the A
    /// profile at the image's entry point (a bare-metal boot).
    fn resetCpu(self: *Session) ?Stop {
        const s = switch (self.core) {
            .m => |c| c.cpu.reset(),
            .a => |c| c.cpu.resetAt(@truncate(self.image.entry)),
            .a64 => |c| c.cpu.resetAt(self.image.entry),
            .mips => |c| c.cpu.resetAt(self.image.entry),
            .riscv => |c| c.cpu.resetAt(self.image.entry),
        };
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
        switch (self.core) {
            .m => |c| try arm_common.disas.listingFor(&text.writer, c.cpu.cfg.model.profile, buf[0..len], @truncate(addr)),
            .a => |c| if (c.cpu.state.ctl & (1 << 5) != 0) {
                try arm_common.disas.listingFor(&text.writer, .v7em, buf[0..len], @truncate(addr));
            } else {
                var off: usize = 0;
                while (off + 4 <= len) : (off += 4) {
                    const word = std.mem.readInt(u32, buf[off..][0..4], .little);
                    const pc: u32 = @truncate(addr + off);
                    try text.writer.print("{x:0>8}:  {x:0>8}   ", .{ pc, word });
                    try arm_common.disas.format(&text.writer, arm_common.decode_a32.decodeA32(c.cpu.cfg.model.arch, word), pc);
                    try text.writer.writeByte('\n');
                }
            },
            .a64 => try arm_a64.disas.listing(&text.writer, buf[0..len], addr),
            // No MIPS disassembler yet (MIPS-6): the words.
            .mips => |c| {
                var off: usize = 0;
                while (off + 4 <= len) : (off += 4) {
                    const word = std.mem.readInt(u32, buf[off..][0..4], c.cpu.cfg.endian);
                    try text.writer.print("{x:0>8}:  {x:0>8}\n", .{ addr + off, word });
                }
            },
            .riscv => try riscv.disas.listing(&text.writer, buf[0..len], @truncate(addr)),
        }
        var lines = std.mem.splitScalar(u8, text.written(), '\n');
        var k: u32 = 0;
        while (lines.next()) |l| : (k += 1) {
            if (k == n or l.len == 0) break;
            try w.print("{s}\n", .{l});
        }
    }

    /// Stop the run in progress after the instruction being executed (a
    /// watchpoint's hook): the budget is spent.
    pub fn stopSoon(self: *Session) void {
        switch (self.core) {
            inline else => |*c| c.engine.env.budget = 0,
        }
    }

    /// Breakpoints (null: none), and every block in the exact form while
    /// debugging.
    pub fn setDebug(self: *Session, breaks: ?*const std.AutoHashMapUnmanaged(u64, void), exact: bool) void {
        switch (self.core) {
            inline else => |*c| {
                c.engine.env.breaks = breaks;
                c.engine.debug_exact = exact;
            },
        }
    }

    // -- instrumentation (M12.SI I1) -------------------------------------------

    /// Called for every block translated (null: nobody is listening).
    pub fn setTranslateHook(self: *Session, h: ?emu.engine.TranslateHook) void {
        switch (self.core) {
            inline else => |*c| c.engine.on_translate = h,
        }
    }

    /// Called before the instruction at one of the hook's pcs, which may
    /// then redirect the pc or stop the run.
    pub fn setInsnHook(self: *Session, h: ?@import("ir.zig").interp.InsnHook) void {
        switch (self.core) {
            inline else => |*c| {
                c.engine.env.on_insn = h;
                // Every block works out again whether it holds one of the
                // hook's pcs.
                c.engine.hook_gen +%= 1;
                if (c.engine.hook_gen == 0) c.engine.hook_gen = 1;
            },
        }
    }

    /// Where the cores send exception entry, return and reset.
    pub fn setEventSink(self: *Session, sink: ?emu.trace.EventSink) void {
        switch (self.core) {
            inline else => |*c| c.cpu.trace_events = sink,
        }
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
        switch (self.core) {
            inline else => |*c| c.engine.on_block = .{ .ctx = self, .func = fanOutBlock },
        }
    }

    /// Every block hook, in the order they were added.
    fn fanOutBlock(ctx: ?*anyopaque, pc: u64) void {
        const self: *Session = @ptrCast(@alignCast(ctx.?));
        if (self.sys.hasBlockHooks()) onBlock(self.sys, pc);
        for (self.block_hooks) |h| if (h) |x| x.func(x.ctx, pc);
    }

    /// Stop the run at the next block boundary.
    pub fn requestStop(self: *Session) void {
        switch (self.core) {
            inline else => |*c| c.engine.requestStop(),
        }
    }

    /// The next run does the between-blocks work at its start again, as a
    /// fuzzer's restore does.
    pub fn resumeFresh(self: *Session) void {
        switch (self.core) {
            inline else => |*c| c.engine.resume_at = .fresh,
        }
    }

    /// A register the core composes rather than stores: the M profile's
    /// `xpsr`, the A profile's `cpsr`. Read-only -- the pieces are the
    /// state, and writing the whole would have to take it apart -- and
    /// offered wherever a register name is taken, since that is what a
    /// script or a debugger means by "the flags".
    pub fn derivedReg(self: *Session, name: []const u8) ?u64 {
        return switch (self.core) {
            .m => |c| if (std.mem.eql(u8, name, "xpsr")) c.cpu.xpsr() else null,
            .a => |c| if (std.mem.eql(u8, name, "cpsr")) c.cpu.cpsr() else null,
            .a64 => |c| if (std.mem.eql(u8, name, "pstate")) c.cpu.pstate() else null,
            .mips => |c| if (std.mem.eql(u8, name, "status")) c.cpu.status() else null,
            .riscv => |c| if (std.mem.eql(u8, name, "mstatus")) c.cpu.status() else null,
        };
    }

    /// Start the instruction count over, as a power-on reset does for a
    /// machine driven through the C API. Memory keeps what the guest
    /// wrote; a snapshot is how an exact starting point is kept.
    pub fn resetCounters(self: *Session) void {
        switch (self.core) {
            inline else => |*c| c.engine.resetCounters(),
        }
    }

    /// The name of the composed register this architecture has.
    pub fn derivedRegName(self: *Session) [:0]const u8 {
        return switch (self.core) {
            .m => "xpsr",
            .a => "cpsr",
            .a64 => "pstate",
            .mips => "status",
            .riscv => "mstatus",
        };
    }

    /// The address of an ELF symbol of the loaded image, if it has one.
    pub fn symbol(self: *Session, name: []const u8) ?u64 {
        return self.image.symbolAddr(name);
    }

    /// Stop the next run when the pc reaches `pc` at a block start (null:
    /// never).
    pub fn setStopAt(self: *Session, pc: ?u64) void {
        switch (self.core) {
            inline else => |*c| c.engine.stop_at = pc,
        }
    }

    /// The program counter.
    pub fn programCounter(self: *Session) u64 {
        return switch (self.core) {
            inline else => |c| c.cpu.pc(),
        };
    }

    /// The architecture's name in a binary trace, and its text formatter.
    pub fn traceArch(self: *Session) emu.trace.ArchInfo {
        const cpu_name = self.desc.cpu;
        return switch (self.core) {
            .m => |c| .{ .arch = "arm-m", .cpu = cpu_name, .flags = c.cpu.traceFlags(), .schema = comptime emu.trace.schemaOf(arm_m.cpu.State) },
            .a => .{ .arch = "arm-a", .cpu = cpu_name, .flags = 0, .schema = comptime emu.trace.schemaOf(arm_a.cpu.State) },
            .a64 => |c| .{ .arch = "arm-a64", .cpu = cpu_name, .flags = c.cpu.traceFlags(), .schema = comptime emu.trace.schemaOf(arm_a64.cpu.State) },
            .mips => |c| .{ .arch = "mips32", .cpu = cpu_name, .flags = c.cpu.traceFlags(), .schema = comptime emu.trace.schemaOf(mips.cpu.State) },
            .riscv => |c| .{ .arch = "riscv32", .cpu = cpu_name, .flags = c.cpu.traceFlags(), .schema = comptime emu.trace.schemaOf(riscv.cpu.State) },
        };
    }

    /// The text-trace formatter for a binary trace's architecture name.
    pub fn traceFormatter(arch: []const u8) ?emu.trace.Formatter {
        if (std.mem.eql(u8, arch, "arm-m")) return .{ .func = arm_m.Cpu.formatTrace, .state_size = @sizeOf(arm_m.cpu.State) };
        if (std.mem.eql(u8, arch, "arm-a")) return .{ .func = arm_a.Cpu.formatTrace, .state_size = @sizeOf(arm_a.cpu.State) };
        if (std.mem.eql(u8, arch, "arm-a64")) return .{ .func = arm_a64.Cpu.formatTrace, .state_size = @sizeOf(arm_a64.cpu.State) };
        if (std.mem.eql(u8, arch, "mips32")) return .{ .func = mips.Cpu.formatTrace, .state_size = @sizeOf(mips.cpu.State) };
        if (std.mem.eql(u8, arch, "riscv32")) return .{ .func = riscv.Cpu.formatTrace, .state_size = @sizeOf(riscv.cpu.State) };
        return null;
    }

    // -- snapshots (M12.SI S1) -------------------------------------------------

    pub const Snapshot = emu.snapfile.Snapshot;

    pub const CaptureError = error{ Unsavable, ReadFailed } || Allocator.Error;

    /// What this machine is: ladybug, the core, the hashes of the machine
    /// file, the image and each plugin (by content, so the same files at
    /// another path are the same machine).
    fn provenance(self: *Session, a: Allocator) CaptureError!emu.snapfile.Provenance {
        var p = emu.snapfile.Provenance{
            .ladybug = @import("root.zig").version,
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
        var snap = Snapshot.init(self.gpa);
        errdefer snap.deinit();
        const a = snap.allocator();
        if (full) snap.prov = try self.provenance(a);
        snap.state = try a.dupe(u8, self.stateBytes());
        switch (self.core) {
            .m => |c| {
                var core = c.cpu.saveCore();
                // A stop naming a plugin's message is not a state to carry.
                if (core.stop) |s| if (s == .plugin_error) {
                    core.stop = null;
                };
                if (core.deferred_stop) |s| if (s == .plugin_error) {
                    core.deferred_stop = null;
                };
                snap.schema = comptime emu.trace.schemaOf(arm_m.cpu.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(arm_m.Cpu.Core);
                snap.core = try a.dupe(u8, std.mem.asBytes(&core));
            },
            .a => |c| {
                const core = c.cpu.saveCore();
                snap.schema = comptime emu.trace.schemaOf(arm_a.cpu.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(arm_a.Cpu.Core);
                snap.core = try a.dupe(u8, std.mem.asBytes(&core));
            },
            .a64 => |c| {
                const core = c.cpu.saveCore();
                snap.schema = comptime emu.trace.schemaOf(arm_a64.cpu.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(arm_a64.Cpu.Core);
                snap.core = try a.dupe(u8, std.mem.asBytes(&core));
            },
            .mips => |c| {
                const core = c.cpu.saveCore();
                snap.schema = comptime emu.trace.schemaOf(mips.cpu.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(mips.Cpu.Core);
                snap.core = try a.dupe(u8, std.mem.asBytes(&core));
            },
            .riscv => |c| {
                const core = c.cpu.saveCore();
                snap.schema = comptime emu.trace.schemaOf(riscv.cpu.State);
                snap.core_layout = comptime emu.snapfile.layoutHash(riscv.Cpu.Core);
                snap.core = try a.dupe(u8, std.mem.asBytes(&core));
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
        if (sp.models) |m| {
            const st = try m.saveState(self.gpa);
            defer self.gpa.free(st);
            snap.models = try a.dupe(u64, st);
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
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const d = &self.snap_diag;
        if (!std.mem.eql(u8, snap.prov.arch, self.traceArch().arch)) {
            d.set("the snapshot is of an {s} core, this machine is {s}", .{ snap.prov.arch, self.traceArch().arch });
            return d.message();
        }
        if (!std.mem.eql(u8, &snap.prov.machine, &emu.snapfile.sha256(self.text))) {
            d.set("the machine file differs from the one the snapshot was taken on", .{});
            return d.message();
        }
        if (!std.mem.eql(u8, &snap.prov.image, &self.imageHash())) {
            d.set("the image differs from the one the snapshot was taken on ({s})", .{snap.prov.image_path});
            return d.message();
        }
        const mine = self.provenance(arena.allocator()) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                d.set("cannot read this machine's plugins to compare them", .{});
                return d.message();
            },
        };
        if (mine.plugins.len != snap.prov.plugins.len) {
            d.set("the machine loads {d} plugin(s), the snapshot {d}", .{ mine.plugins.len, snap.prov.plugins.len });
            return d.message();
        }
        for (mine.plugins, snap.prov.plugins) |m, s| {
            if (!std.mem.eql(u8, &m.hash, &s.hash)) {
                d.set("plugin {s} differs from the snapshot's {s}", .{ m.name, s.name });
                return d.message();
            }
        }
        const schema = switch (self.core) {
            .m => comptime emu.trace.schemaOf(arm_m.cpu.State),
            .a => comptime emu.trace.schemaOf(arm_a.cpu.State),
            .a64 => comptime emu.trace.schemaOf(arm_a64.cpu.State),
            .mips => comptime emu.trace.schemaOf(mips.cpu.State),
            .riscv => comptime emu.trace.schemaOf(riscv.cpu.State),
        };
        const layout = switch (self.core) {
            .m => comptime emu.snapfile.layoutHash(arm_m.Cpu.Core),
            .a => comptime emu.snapfile.layoutHash(arm_a.Cpu.Core),
            .a64 => comptime emu.snapfile.layoutHash(arm_a64.Cpu.Core),
            .mips => comptime emu.snapfile.layoutHash(mips.Cpu.Core),
            .riscv => comptime emu.snapfile.layoutHash(riscv.Cpu.Core),
        };
        var same = schema.len == snap.schema.len;
        if (same) for (schema, snap.schema) |x, y| {
            if (!std.mem.eql(u8, x.name, y.name) or x.offset != y.offset or x.size != y.size) same = false;
        };
        if (!same or layout != snap.core_layout) {
            d.set("the CPU state layout differs (a snapshot from another ladybug build: {s})", .{snap.prov.ladybug});
            return d.message();
        }
        const sp = &self.sys.space;
        if (snap.regions.len != sp.regions.items.len) {
            d.set("the memory map differs ({d} regions, the snapshot {d})", .{ sp.regions.items.len, snap.regions.len });
            return d.message();
        }
        for (snap.regions, sp.regions.items) |x, r| {
            if (x.base != r.base or x.size != r.size or !std.mem.eql(u8, x.name, r.name)) {
                d.set("the memory map differs at region {s}", .{r.name});
                return d.message();
            }
        }
        if (snap.devices.len != self.sys.peripherals.items.len or snap.natives.len != self.sys.natives.items.len) {
            d.set("the peripherals differ from the snapshot's", .{});
            return d.message();
        }
        for (snap.devices, self.sys.peripherals.items) |x, p| {
            if (!std.mem.eql(u8, x.name, p.name)) {
                d.set("the peripherals differ: {s} where the snapshot has {s}", .{ p.name, x.name });
                return d.message();
            }
        }
        return null;
    }

    /// Put the machine in the state `snap` holds. Unless `force`, refuse a
    /// snapshot of another machine (`checkSnapshot`). The memory map,
    /// peripherals and CPU layout must match even when forced.
    pub fn apply(self: *Session, snap: *const Snapshot, force: bool) ApplyError!void {
        if (try self.checkSnapshot(snap)) |_| {
            const d = self.snap_diag.message();
            const structural = std.mem.indexOf(u8, d, "layout") != null or std.mem.indexOf(u8, d, "memory map") != null or
                std.mem.indexOf(u8, d, "peripherals") != null or std.mem.indexOf(u8, d, "core,") != null;
            if (!force or structural) return error.Refused;
        }
        const sp = &self.sys.space;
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

    /// Everything of `snap` but its memory pages, unchecked: the core, the
    /// devices, the clock and the input positions. For a snapshot of this
    /// very session (a snapshot tree).
    pub fn applyState(self: *Session, snap: *const Snapshot) ApplyError!void {
        const sp = &self.sys.space;
        switch (self.core) {
            .m => |c| {
                if (snap.core.len != @sizeOf(arm_m.Cpu.Core)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(arm_m.Cpu.Core, snap.core));
            },
            .a => |c| {
                if (snap.core.len != @sizeOf(arm_a.Cpu.Core)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(arm_a.Cpu.Core, snap.core));
            },
            .a64 => |c| {
                if (snap.core.len != @sizeOf(arm_a64.Cpu.Core)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(arm_a64.Cpu.Core, snap.core));
            },
            .mips => |c| {
                if (snap.core.len != @sizeOf(mips.Cpu.Core)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(mips.Cpu.Core, snap.core));
            },
            .riscv => |c| {
                if (snap.core.len != @sizeOf(riscv.Cpu.Core)) return error.Refused;
                c.cpu.restoreCore(std.mem.bytesToValue(riscv.Cpu.Core, snap.core));
            },
        }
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
        self.resets = e.resets;
        sp.input.pos = @min(e.input_pos, sp.input.data.len);
        sp.input.exhausted = e.input_exhausted;
        sp.console_in.pos = @min(e.console_pos, sp.console_in.data.len);
        if (sp.models) |m| m.restoreState(snap.models);
    }

    /// Record a binary trace into `rec` (null: stop): the machine and the
    /// state now, then every instruction, memory access, exception and
    /// reset. `sync` is flushed before each text trace write (see
    /// `Engine.trace_sync`).
    pub fn setTraceRecorder(self: *Session, rec: ?*emu.trace.Recorder, sync: ?*Io.Writer) Allocator.Error!void {
        if (rec) |r| {
            try r.begin(self.traceArch(), self.stateBytes(), &self.sys.space);
            try self.sys.space.addHook(r.memHook());
        }
        self.trace_rec = rec;
        switch (self.core) {
            inline else => |*c| {
                c.engine.trace_rec = rec;
                c.engine.trace_sync = sync;
                c.cpu.trace_events = if (rec) |r| r.eventSink() else null;
            },
        }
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
        switch (self.core) {
            inline else => |*c| {
                c.engine.deinit();
                c.cpu.destroy(gpa);
            },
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

    pub fn run(self: *Session, max_insns: ?u64) Engine.RunError!Stop {
        return switch (self.core) {
            inline else => |*c| c.engine.run(max_insns),
        };
    }

    pub const StartError = error{StartUnreached} || Engine.RunError;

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

    /// A fuzzer over this session's machine. It boots and snapshots on
    /// `prime`; the session must not be run separately while it is in use.
    pub fn fuzzer(self: *Session, opts: emu.fuzz.Options) (Allocator.Error || error{UnsupportedArch})!*emu.fuzz.Fuzzer {
        var o = opts;
        // The boot-loop budget is per input, not per campaign.
        if (o.reset_counter == null) o.reset_counter = &self.resets;
        return switch (self.core) {
            .m => |*c| emu.fuzz.Fuzzer.create(self.gpa, self.sys, c.cpu, &c.engine, o),
            .a, .a64, .mips, .riscv => error.UnsupportedArch, // the fuzzer drives M-profile cores only, so far
        };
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
