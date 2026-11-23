//! Xtensa as a session runs it (`session.frontends`): a core of one
//! configuration on QEMU's xtfpga boards, entered as `-kernel` enters an
//! ELF -- at its entry, with a2 the boot parameter tags the board writes at
//! the top of the system ROM's first 128 KiB. `For(cfg)` is the frontend of
//! a configuration: dc233c's ("xtensa" machines with `"cpu": "dc233c"`, the
//! default) and lx106's.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../loader.zig");
const session = @import("../../session.zig");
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
