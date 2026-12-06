//! Xtensa as a session runs it (`session.frontends`): a core of one
//! configuration on QEMU's xtfpga boards, entered as `-kernel` enters an
//! ELF -- at its entry, with a2 the boot parameter tags the board writes at
//! the top of the system ROM's first 128 KiB. `For(cfg)` is the frontend of
//! a configuration: dc233c's ("xtensa" machines with `"cpu": "dc233c"`, the
//! default) and lx106's.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../core/loader.zig");
const session = @import("../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const config = @import("config.zig");
const Config = config.Config;
const cpu_mod = @import("cpu.zig");
const disas = @import("disas.zig");

pub fn For(comptime cfg: Config) type {
    return struct {
        const C = cpu_mod.Core(cfg);

        pub const name = "xtensa_" ++ cfg.name;
        pub const arch_names = "xtensa (cpu " ++ cfg.name ++ ")";
        pub const Cpu = C.Cpu;
        pub const State = cpu_mod.State;
        pub const status_reg = "ps";

        pub fn claims(desc: *const Machine) bool {
            if (!std.mem.eql(u8, desc.arch, "xtensa")) return false;
            const c = if (desc.cpu.len == 0) "dc233c" else desc.cpu;
            return std.ascii.eqlIgnoreCase(c, cfg.name);
        }

        /// The board's tags: BP_TAG_FIRST, the memory (sysram's size), an
        /// empty command line (QEMU passes its -append, "" without), and
        /// BP_TAG_LAST, at the 256-byte boundary below them in the ROM.
        pub fn create(b: *Setup) session.Error!*Cpu {
            const desc = &b.s.desc;
            const opts = b.opts;
            const ram = desc.flashRegion().?;
            const tb = desc.timebase;
            const tagptr: u32 = (cfg.sysrom + 0x20000 - 33) & ~@as(u32, 0xff);
            const cpu = Cpu.create(b.gpa, &b.s.sys.space, .{
                .fault_log = opts.fault_log,
                .stop_on_fault = opts.stop_on_fault,
                .tick_ns = if (tb) |t| t.tick_ns else 1,
                .exact_time = tb != null,
                .boot_a2 = tagptr,
            }) catch |e| {
                return b.fail("cannot create the {s} core: {t}", .{ cfg.name, e });
            };
            errdefer cpu.destroy(b.gpa);
            b.adopt(@This(), cpu);
            try b.loadImage(@This(), cpu, b.flash_base);
            errdefer b.s.image.deinit();
            var tags: [36]u8 = @splat(0);
            const words = [_]u32{ 0x7b0b, 0x000c1003, 0x1000, @truncate(ram.base), @truncate(ram.base + ram.size), 0x00041001, 0, 0x7e0b };
            for (words, 0..) |w, i| std.mem.writeInt(u32, tags[i * 4 ..][0..4], w, .little);
            b.s.sys.space.writeBytes(tagptr, tags[0 .. words.len * 4]) catch |e| {
                return b.fail("{s}: the boot parameter tags at 0x{x:0>8} are not in the system ROM: {t}", .{ opts.machine_path, tagptr, e });
            };
            // QEMU 11's xtfpga writes its -kernel boot stub (j; the entry and
            // the tags' address as literals; l32r a0; l32r a2; jx a0) at the
            // core's pc as board init sees it -- 0, before the reset -- so at
            // physical 0, where the system RAM of dc233c's board has it in
            // sight of the guest (lx106's board has nothing there).
            const entry: u32 = @truncate(b.s.image.entry);
            var stub = [_]u8{
                0x06, 0x02, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                0x01, 0xfe, 0xff, 0x21, 0xfe, 0xff, 0xa0, 0x00, 0x00,
            };
            std.mem.writeInt(u32, stub[4..8], entry, .little);
            std.mem.writeInt(u32, stub[8..12], tagptr, .little);
            // (The image's own bytes there would win: QEMU copies them in at
            // reset, after the board's init.)
            const covered = for (b.s.image.segments) |seg| {
                if (seg.addr < stub.len) break true;
            } else false;
            if (!covered) b.s.sys.space.writeBytes(0, &stub) catch {};
            return cpu;
        }

        pub fn elfArch(_: *const Cpu) loader.ElfArch {
            return .xtensa;
        }

        pub fn loadAddr(addr: u64) u64 {
            return addr;
        }

        pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
            return cpu.resetAt(entry);
        }

        pub fn status(cpu: *Cpu) u64 {
            return cpu.status();
        }

        pub fn traceFlags(cpu: *const Cpu) u32 {
            return cpu.traceFlags();
        }

        pub fn saveCore(cpu: *const Cpu) Cpu.Core {
            return cpu.saveCore();
        }

        pub fn listing(_: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
            try disas.listing(cfg, w, bytes, @truncate(addr));
        }
    };
}

pub const Dc233c = For(config.dc233c);
pub const Lx106 = For(config.lx106);

/// The ESP32 (PLAN.md M23, ESP-2): two LX6 cores of the `esp32` config on
/// Espressif's fork's `-M esp32`, as machines/esp32.json describes it. Each
/// core boots its own copy of the mask ROM ("bios" for the PRO_CPU and the
/// same name with "-app" before ".bin" for the APP_CPU, as the fork's
/// pc-bios has them) at the reset vector; the image is the SPI flash. The
/// SoC's CPU-side blocks are `esp32.Soc`'s.
pub const Esp32 = struct {
    const cfg = config.esp32;
    const C = cpu_mod.Core(cfg);
    const soc_mod = @import("esp32.zig");

    pub const name = "xtensa_esp32";
    pub const arch_names = "xtensa (cpu esp32)";
    /// Espressif's fork's round-robin (QEMU 9.2's: session.zig's
    /// `Smp.fork`), its kicks the running core's alone (`Smp.kick_one`):
    /// the S3's kick-all made the console further from the fork's (PLAN.md
    /// M29 EX-1).
    pub const rr_fork = {};
    pub const rr_kick_one = {};
    pub const Cpu = C.Cpu;
    pub const State = cpu_mod.State;
    pub const status_reg = "ps";

    /// Where the machine keeps each CPU's ROM (its 0x40000000 alias).
    pub const rom_at = [2]u64{ 0x7200_0000, 0x7210_0000 };
    const rom_size = 0x70000;
    const prid = [2]u32{ 0xcdcd, 0xabab };

    pub fn claims(desc: *const Machine) bool {
        return std.mem.eql(u8, desc.arch, "xtensa") and std.ascii.eqlIgnoreCase(desc.cpu, cfg.name);
    }

    fn options(b: *Setup, index: u8) cpu_mod.Options {
        const tb = b.s.desc.timebase;
        return .{
            .fault_log = b.opts.fault_log,
            .stop_on_fault = b.opts.stop_on_fault,
            .tick_ns = if (tb) |t| t.tick_ns else 1,
            .exact_time = tb != null,
            .prid = prid[index],
            .index = index,
        };
    }

    fn loadRom(b: *Setup, path: []const u8, at: u64) session.Error!void {
        const gpa = b.gpa;
        const rom = try b.readBeside(path, rom_size + 1, "ROM");
        defer gpa.free(rom);
        b.s.sys.space.writeBytes(at, rom) catch |e| {
            return b.fail("{s}: the ROM does not fit at 0x{x:0>8}: {t}", .{ b.opts.machine_path, at, e });
        };
    }

    pub fn create(b: *Setup) session.Error!*Cpu {
        const desc = &b.s.desc;
        const gpa = b.gpa;
        const bios = desc.bios orelse return b.fail("{s}: an esp32 machine needs its ROM as \"bios\"", .{b.opts.machine_path});
        const cpu = Cpu.create(gpa, &b.s.sys.space, options(b, 0)) catch |e| {
            return b.fail("cannot create the esp32 core: {t}", .{e});
        };
        errdefer cpu.destroy(gpa);
        cpu.soc = soc_mod.Soc.create(gpa, &b.s.sys.space, cpu) catch |e| {
            return b.fail("{s}: cannot map the ESP32's DPORT and RTC_CNTL: {t}", .{ b.opts.machine_path, e });
        };
        b.adopt(@This(), cpu);
        try b.loadImage(@This(), cpu, b.flash_base);
        errdefer b.s.image.deinit();
        if (b.s.image.format == .elf32) {
            // As the fork's -kernel: the ELF loaded where it says, no ROM
            // (empty, zero), and unless it starts at the reset vector, a
            // stub there in the PRO_CPU's ROM jumping to its entry.
            const entry: u32 = @truncate(b.s.image.entry);
            if (entry != cfg.reset_vector) {
                var stub = [_]u8{ 0x06, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0x01, 0xff, 0xff, 0xa0, 0x00, 0x00 };
                std.mem.writeInt(u32, stub[4..8], entry, .little);
                b.s.sys.space.writeBytes(rom_at[0] + (cfg.reset_vector - cfg.vecbase), &stub) catch |e| {
                    return b.fail("{s}: the boot stub: {t}", .{ b.opts.machine_path, e });
                };
            }
            return cpu;
        }
        try loadRom(b, bios, rom_at[0]);
        if (desc.cpus > 1) {
            if (!std.mem.endsWith(u8, bios, ".bin")) {
                return b.fail("{s}: the \"bios\" must end in .bin (the APP_CPU's is beside it, -app.bin)", .{b.opts.machine_path});
            }
            const app = std.fmt.allocPrint(gpa, "{s}-app.bin", .{bios[0 .. bios.len - 4]}) catch return session.Error.OutOfMemory;
            defer gpa.free(app);
            try loadRom(b, app, rom_at[1]);
        }
        return cpu;
    }

    /// The APP_CPU, stalled until DPORT starts it.
    pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
        if (index > 1) return b.fail("{s}: the ESP32 has two cores", .{b.opts.machine_path});
        const cpu = Cpu.createSecondary(b.gpa, primary, index, options(b, index)) catch |e| {
            return b.fail("cannot create the APP_CPU: {t}", .{e});
        };
        primary.soc.?.addCore(index, cpu);
        return cpu;
    }

    pub fn elfArch(_: *const Cpu) loader.ElfArch {
        return .xtensa;
    }

    pub fn loadAddr(addr: u64) u64 {
        return addr;
    }

    /// The power-on reset (the session's boot, the APP_CPU first): every
    /// register from scratch at the reset vector, the SoC's blocks to their
    /// reset state. A later reset of the machine (a digital reset asked for
    /// by RTC_CNTL) is the fork's esp32_soc_reset: the cores keep their
    /// registers.
    pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
        _ = entry;
        const sc = cpu.soc.?;
        const index = cpu.opts.index;
        if (!sc.booted) {
            _ = cpu.resetAt(cfg.reset_vector);
            if (index == 0) {
                sc.reset();
                sc.booted = true;
            }
            cpu.setStall(sc.stalledAtReset(index));
            return null;
        }
        sc.systemReset(index);
        return null;
    }

    pub fn status(cpu: *Cpu) u64 {
        return cpu.status();
    }

    pub fn traceFlags(cpu: *const Cpu) u32 {
        return cpu.traceFlags();
    }

    pub fn saveCore(cpu: *const Cpu) Cpu.Core {
        return cpu.saveCore();
    }

    pub fn listing(_: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
        try disas.listing(cfg, w, bytes, @truncate(addr));
    }
};

/// The ESP32-S3 (PLAN.md M23, ESP-3): two LX7 cores of the `esp32s3` config
/// on Espressif's fork's `-M esp32s3`, as machines/esp32s3.json describes it.
/// Each core has its own copy of the mask ROM ("bios": the fork loads the
/// same image for both) at 0x40000000; both run from power-on (the
/// APP_CPU's ROM waits for its entry in SYSTEM_CORE_1_CONTROL_1). The image
/// is the SPI flash. The SoC's CPU-side blocks are `esp32s3.Soc`'s.
pub const Esp32s3 = struct {
    const cfg = config.esp32s3;
    const C = cpu_mod.Core(cfg);
    const soc_mod = @import("esp32s3.zig");

    pub const name = "xtensa_esp32s3";
    pub const arch_names = "xtensa (cpu esp32s3)";
    /// Espressif's fork's round-robin (QEMU 9.2's: session.zig's
    /// `Smp.fork`), as -M esp32s3's traces show it.
    pub const rr_fork = {};
    pub const Cpu = C.Cpu;
    pub const State = cpu_mod.State;
    pub const status_reg = "ps";

    /// Where the machine keeps each CPU's ROM (its 0x40000000 alias).
    pub const rom_at = [2]u64{ 0x7200_0000, 0x7210_0000 };
    const rom_size = 0x60000;
    const prid = [2]u32{ 0xcdcd, 0xabab };

    pub fn claims(desc: *const Machine) bool {
        return std.mem.eql(u8, desc.arch, "xtensa") and std.ascii.eqlIgnoreCase(desc.cpu, cfg.name);
    }

    fn options(b: *Setup, index: u8) cpu_mod.Options {
        const tb = b.s.desc.timebase;
        return .{
            .fault_log = b.opts.fault_log,
            .stop_on_fault = b.opts.stop_on_fault,
            .tick_ns = if (tb) |t| t.tick_ns else 1,
            .exact_time = tb != null,
            .prid = prid[index],
            .index = index,
        };
    }

    fn loadRom(b: *Setup, path: []const u8, at: u64) session.Error!void {
        const gpa = b.gpa;
        const rom = try b.readBeside(path, rom_size + 1, "ROM");
        defer gpa.free(rom);
        b.s.sys.space.writeBytes(at, rom) catch |e| {
            return b.fail("{s}: the ROM does not fit at 0x{x:0>8}: {t}", .{ b.opts.machine_path, at, e });
        };
    }

    pub fn create(b: *Setup) session.Error!*Cpu {
        const desc = &b.s.desc;
        const gpa = b.gpa;
        const bios = desc.bios orelse return b.fail("{s}: an esp32s3 machine needs its ROM as \"bios\"", .{b.opts.machine_path});
        const cpu = Cpu.create(gpa, &b.s.sys.space, options(b, 0)) catch |e| {
            return b.fail("cannot create the esp32s3 core: {t}", .{e});
        };
        errdefer cpu.destroy(gpa);
        cpu.soc = soc_mod.Soc.create(gpa, &b.s.sys.space, cpu) catch |e| {
            return b.fail("{s}: cannot map the ESP32-S3's interrupt matrix and RTC_CNTL: {t}", .{ b.opts.machine_path, e });
        };
        b.adopt(@This(), cpu);
        try b.loadImage(@This(), cpu, b.flash_base);
        errdefer b.s.image.deinit();
        if (b.s.image.format == .elf32) {
            // As the fork's -kernel: the ELF loaded where it says, no ROM
            // (empty, zero), and unless it starts at the reset vector, a
            // stub there in the PRO_CPU's ROM jumping to its entry.
            const entry: u32 = @truncate(b.s.image.entry);
            if (entry != cfg.reset_vector) {
                var stub = [_]u8{ 0x06, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0x01, 0xff, 0xff, 0xa0, 0x00, 0x00 };
                std.mem.writeInt(u32, stub[4..8], entry, .little);
                b.s.sys.space.writeBytes(rom_at[0] + (cfg.reset_vector - cfg.vecbase), &stub) catch |e| {
                    return b.fail("{s}: the boot stub: {t}", .{ b.opts.machine_path, e });
                };
            }
            return cpu;
        }
        try loadRom(b, bios, rom_at[0]);
        if (desc.cpus > 1) try loadRom(b, bios, rom_at[1]);
        return cpu;
    }

    /// The APP_CPU, running from power-on as the PRO_CPU does.
    pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
        if (index > 1) return b.fail("{s}: the ESP32-S3 has two cores", .{b.opts.machine_path});
        const cpu = Cpu.createSecondary(b.gpa, primary, index, options(b, index)) catch |e| {
            return b.fail("cannot create the APP_CPU: {t}", .{e});
        };
        primary.soc.?.addCore(index, cpu);
        return cpu;
    }

    pub fn elfArch(_: *const Cpu) loader.ElfArch {
        return .xtensa;
    }

    pub fn loadAddr(addr: u64) u64 {
        return addr;
    }

    /// The power-on reset (the session's boot, the APP_CPU first): every
    /// register from scratch at the reset vector, the SoC's blocks to their
    /// reset state; a later reset of the machine is a digital one.
    pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
        _ = entry;
        const sc = cpu.soc.?;
        const index = cpu.opts.index;
        if (!sc.booted) {
            _ = cpu.resetAt(cfg.reset_vector);
            if (index == 0) {
                sc.reset();
                sc.booted = true;
            }
            cpu.setStall(sc.stalledAtReset(index));
            return null;
        }
        sc.systemReset(index);
        return null;
    }

    pub fn status(cpu: *Cpu) u64 {
        return cpu.status();
    }

    pub fn traceFlags(cpu: *const Cpu) u32 {
        return cpu.traceFlags();
    }

    pub fn saveCore(cpu: *const Cpu) Cpu.Core {
        return cpu.saveCore();
    }

    pub fn listing(_: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
        try disas.listing(cfg, w, bytes, @truncate(addr));
    }
};
