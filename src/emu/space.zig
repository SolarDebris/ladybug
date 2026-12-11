//! The emulated physical address space: what a guest load, store or fetch
//! reaches when there is no KVM underneath.
//!
//! A flat list of regions -- RAM, ROM, MMIO and aliases -- and one function,
//! `access`, that every guest access goes through. That single choke point is
//! the design: tracing, fuzzing and data injection all attach there, and
//! nothing that touches guest memory can go around it.
//!
//! Endianness is a property of the *access*, not of the space. Memory is bytes;
//! a big-endian MIPS load and a little-endian Cortex-M load of the same four
//! bytes produce different values, and an MMIO device sees the logical value
//! either way rather than a byte-swapped one.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

const interp = @import("../ir/interp.zig");
const MemOp = @import("../ir/op.zig").MemOp;
const mmio_model = @import("modelling/mmio_model.zig");
const input_log = @import("io/input_log.zig");
const streams = @import("../fuzz/streams.zig");
const Schedule = @import("schedule.zig").Schedule;
const mt = @import("mt.zig");

/// Pages for dirty tracking and code invalidation. 4 KiB matches the host and
/// is fine-grained enough that a fuzz input dirties a handful, not thousands.
pub const PAGE_SHIFT: u6 = 12;
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;

pub const Endian = std.builtin.Endian;

/// The largest RAM or ROM region ladybug will back with host memory. A
/// machine file describing a 3 GiB region is almost always a typo or a
/// hostile input; a real one this large should say so by raising it.
pub const MAX_REGION_BYTES: u64 = 1 << 30;

/// Shared with the interpreter, which is where they are defined so the IR
/// does not depend on this module.
pub const AccessKind = interp.AccessKind;
pub const AccessError = interp.MemError;

/// What happens when the guest touches an address nothing claims.
pub const UnmappedPolicy = enum {
    /// Reads return zero, writes are dropped, and each is logged. The default,
    /// because firmware pokes at peripherals nobody modelled and usually
    /// survives a zero.
    log,
    /// Stop the guest.
    fault,
    /// Reads are satisfied from the fuzz input stream, writes are dropped.
    /// This is the Fuzzware/P2IM approach: the peripherals are whatever the
    /// input says they are.
    fuzz,

    pub fn parse(s: []const u8) ?UnmappedPolicy {
        return std.meta.stringToEnum(UnmappedPolicy, s);
    }
};

/// A peripheral, as the address space sees it. Offsets are relative to the
/// region base; the value is the logical value in the access's endianness.
/// x86's port space: a 64 KiB window of the physical space above anything
/// a CPU addresses (52 bits), where IN and OUT are accesses at `io_base +
/// port` and a machine file maps a device with `"io": PORT`.
pub const io_base: u64 = 1 << 52;

pub const Device = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, offset: u64, size: u8) u64,
    write: *const fn (ctx: *anyopaque, offset: u64, size: u8, value: u64) void,
    /// Error-returning variants. When set, the address space uses these
    /// instead, so a device can signal a bus error (`AccessError.BusError`).
    read_checked: ?*const fn (ctx: *anyopaque, offset: u64, size: u8) AccessError!u64 = null,
    write_checked: ?*const fn (ctx: *anyopaque, offset: u64, size: u8, value: u64) AccessError!void = null,
};

/// Address translation, for an architecture with an MMU (ARMv7-A, AArch64,
/// MIPS). The address space asks it to turn every guest virtual address into
/// a physical one before resolving regions, so devices, RAM and the
/// code-page tracking all see physical addresses while hooks see the address
/// the instruction issued. The MMU belongs to the architecture (it reads the
/// translation registers, keeps the TLB, and records the architectural fault
/// detail -- FSR/FAR, ESR/FAR -- for its own fault handler); a refusal comes
/// back as `AccessError.Translation`. Null for M-profile cores: identity.
///
/// Privilege is the MMU's to know from its CPU's current mode; `unpriv`
/// marks an access that must be checked as unprivileged regardless (LDRT).
/// The engine keys translated blocks by (pc, arch mode), so an architecture
/// with an MMU folds the translation regime and ASID into its mode word and
/// asks for a cache flush on TLB maintenance or a TTBR/SCTLR write.
pub const Mmu = struct {
    ctx: *anyopaque,
    translate: *const fn (ctx: *anyopaque, va: u64, kind: AccessKind, unpriv: bool) AccessError!u64,
    /// For the fast memory path (M12.P S2): the physical address of the
    /// 4 KiB page at `page_va` if *every* byte of it translates the same
    /// way and allows `kind` at the core's current privilege and security
    /// state, else null. No side effects -- no fault recorded, nothing
    /// the guest can see -- because it is asked speculatively, after a
    /// slow access succeeded, to decide whether the next one may skip the
    /// translation. Null (the default): the page is never on the fast
    /// path while this MMU is installed.
    ///
    /// The contract that makes caching the answer safe: whenever anything
    /// that `probe` depends on changes -- the tables, the registers that
    /// select them, privilege, security state -- the MMU's owner flushes
    /// `AddressSpace.tlb`. A permission the page does not have is simply
    /// not cached, so that access still goes the slow way and its fault is
    /// as exact as ever.
    probe: ?*const fn (ctx: *anyopaque, page_va: u64, kind: AccessKind) ?u64 = null,
    /// The translation never changes the address; it only checks the access
    /// (the ARMv8-M Security Extension's attribution). What a trace or a
    /// fault report looks up by address is then the address itself.
    identity: bool = false,
    /// A check of the whole access, after `translate` passed its first
    /// byte: for protection finer than a page that an access can straddle
    /// (RISC-V's PMP faults an access that is not wholly inside the entry
    /// that matches it). Null (the default): none.
    check: ?*const fn (ctx: *anyopaque, pa: u64, size: u8, kind: AccessKind, unpriv: bool) AccessError!void = null,
    /// Where an access is split in two, each part translated on its own:
    /// QEMU's TARGET_PAGE_SIZE for the core. 4 KiB (`AddressSpace.PAGE`)
    /// but for an MPU (PMSA, A/R and M profile), where QEMU keeps 1 KiB
    /// pages (target/arm/cpu.c's pagebits = 10), so an unaligned access
    /// crossing a 1 KiB boundary has its second part checked against the
    /// regions too. A power of two, at most `AddressSpace.PAGE`.
    granule: u64 = AddressSpace.PAGE,
};

/// A failed guest access (`AddressSpace.last_fault`).
pub const FailedAccess = struct { kind: AccessKind, va: u64, pa: ?u64, err: AccessError };

/// Where guest stores to a ROM region go when a flash controller claims them
/// (the machine file's `"writes"`). `addr` is the absolute guest address. The
/// store changes nothing by itself; the controller programs flash through
/// host-side writes, or returns an error for a bus fault.
pub const RomWriter = struct {
    ctx: *anyopaque,
    write: *const fn (ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void,
};

/// Bytes the fuzzer controls. MMIO reads under the `fuzz` policy take their
/// values from here, a few bytes at a time, in order.
pub const InputStream = struct {
    data: []const u8 = &.{},
    pos: usize = 0,
    /// Set the first time a read finds the stream empty. A peripheral plugin
    /// cannot return an error through the C ABI, so the engine polls this
    /// between blocks to end the run -- otherwise a plugin that swallows the
    /// failure leaves the guest spinning until the instruction budget.
    exhausted: bool = false,
    /// A live source (`--console-in -`, the terminal): what arrives on it
    /// is appended to `data` as it comes, so a run with one is not
    /// reproducible. Null for a file read whole.
    live: ?*Live = null,
    /// When each byte arrived, for console input that is live, recorded or
    /// replayed (`input_log.Timeline`): a device then sees only what had
    /// arrived by the time it asks. Null: all of `data` is there from the
    /// start.
    timeline: ?*input_log.Timeline = null,
    /// A typed fuzz input whole (`setFuzz`): the devices' named streams.
    /// Empty for a plain input.
    typed: []const u8 = &.{},
    /// How many inputs this stream was given (`reset`, `setFuzz`): a port
    /// reading a named stream with a cursor of its own (`"net"`/`"usb"`
    /// with `"fuzz": "NAME"`) starts again when it changes. 0: none yet.
    epoch: u32 = 0,
    /// Told of every byte taken, with who took it: a concolic run
    /// attributes each byte to its consumer (src/analysis/solve.zig,
    /// PLAN.md M33 FT-13). Null on every other run.
    watch: ?Watch = null,
    /// Set (only while `watch` is) by the space around a bit-band
    /// read-modify-write's access to its target: what that takes is the
    /// window's, not the guest access's own value.
    derived: bool = false,

    /// Who took input bytes.
    pub const Consumer = enum {
        /// The space's `fuzz` policy for an unmapped guest access: its
        /// value is the bytes, little-endian.
        access,
        /// A bit-band read-modify-write's access to its target.
        bitband,
        /// An MMIO model (`mmio_model`): its value is `xform` of the bytes.
        model,
        /// A device (a plugin, USB, network).
        device,
        /// The fuzzed interrupt trigger.
        irq,
        /// Data injection.
        inject,
    };

    /// What an MMIO model made of the bytes it took.
    pub const Transform = union(enum) {
        none,
        /// The bytes themselves (a `fuzz` model).
        bytes,
        /// The low `bits` bits, shifted left by `shift`.
        bitextract: struct { bits: u8, shift: u6 },
        /// The low bits scattered onto the mask's set bits (PDEP).
        masked: u64,
        /// An index into a set of values: the byte modulo their count
        /// picks one.
        set: []const u64,
    };

    pub const Take = struct {
        pos: usize,
        len: u8,
        by: Consumer,
        xform: Transform = .none,
        /// A typed input's named stream the bytes are of, `pos` in its
        /// record's data (a device saying what it hands the guest:
        /// `dev:fuzz_took`); empty: this stream's own `data`.
        stream: []const u8 = "",
    };
    pub const Watch = struct { ctx: *anyopaque, took: *const fn (ctx: *anyopaque, t: Take) void };

    pub const Live = struct {
        fd: std.posix.fd_t,
        gpa: Allocator,
        buf: std.ArrayList(u8) = .empty,
        eof: bool = false,
    };

    /// The next `size` bytes as a little-endian value, for a device.
    pub fn take(self: *InputStream, size: u8) AccessError!u64 {
        return self.takeAs(size, .device, .none);
    }

    /// `take`, saying who takes them (`watch`).
    pub fn takeAs(self: *InputStream, size: u8, by: Consumer, xform: Transform) AccessError!u64 {
        if (self.pos + size > self.data.len) {
            self.exhausted = true;
            return AccessError.InputExhausted;
        }
        var v: u64 = 0;
        for (0..size) |i| v |= @as(u64, self.data[self.pos + i]) << @intCast(i * 8);
        if (size > 0) if (self.watch) |w| w.took(w.ctx, .{ .pos = self.pos, .len = size, .by = if (self.derived) .bitband else by, .xform = xform });
        self.pos += size;
        return v;
    }

    /// New data; a `watch` stays.
    pub fn reset(self: *InputStream, data: []const u8) void {
        const w = self.watch;
        self.* = .{ .data = data, .watch = w, .epoch = self.epoch +% 1 };
    }

    /// A fuzz input (the fuzzer's exec, `emu --input`, the C API's): a
    /// typed one (fuzz/streams.zig, PLAN.md M33 FT-5) gives this stream its
    /// default record and keeps the whole for the devices' named streams; a
    /// plain one is all of this stream, as `reset` makes it.
    pub fn setFuzz(self: *InputStream, input: []const u8) void {
        if (!streams.isTyped(input)) return self.reset(input);
        const w = self.watch;
        self.* = .{ .data = streams.defaultOf(input), .typed = input, .watch = w, .epoch = self.epoch +% 1 };
    }

    /// Has a fuzz input been given -- bytes for this stream, or a typed
    /// input's named streams?
    pub fn given(self: *const InputStream) bool {
        return self.data.len > 0 or self.typed.len > 0;
    }

    /// The typed input's record named `name` (null: none, or a plain input).
    pub fn named(self: *const InputStream, name: []const u8) ?streams.Record {
        return streams.find(self.typed, name);
    }

    /// Bytes left in the stream.
    pub fn remaining(self: *const InputStream) usize {
        return self.data.len - self.pos;
    }

    /// One byte, or null at end -- without latching `exhausted`. For data
    /// injection, where running short of input is not the end of the run.
    pub fn nextByteSoft(self: *InputStream) ?u8 {
        return self.nextByteSoftAs(.device);
    }

    /// `nextByteSoft`, saying who takes it (`watch`).
    pub fn nextByteSoftAs(self: *InputStream, by: Consumer) ?u8 {
        if (self.pos >= self.data.len) self.poll();
        if (self.pos >= self.data.len) return null;
        if (self.watch) |w| w.took(w.ctx, .{ .pos = self.pos, .len = 1, .by = by });
        defer self.pos += 1;
        return self.data[self.pos];
    }

    /// Can more input still come: a live source that is open, or a
    /// replayed log with input or its end still ahead?
    pub fn awaiting(self: *const InputStream) bool {
        if (self.timeline) |t| return t.awaiting(self);
        const l = self.live orelse return false;
        return !l.eof;
    }

    /// Is a byte waiting? Reads what a live source has, without blocking.
    pub fn pending(self: *InputStream) bool {
        if (self.pos >= self.data.len) self.poll();
        return self.pos < self.data.len;
    }

    /// Take what a live source has ready, without waiting for more. The
    /// bytes already read stay where they are (`pos` indexes them).
    pub fn poll(self: *InputStream) void {
        const l = self.live orelse return;
        if (l.eof) return;
        var fds = [_]std.posix.pollfd{.{ .fd = l.fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, 0) catch return;
        if (ready == 0) return;
        var tmp: [4096]u8 = undefined;
        const n = std.posix.read(l.fd, &tmp) catch 0;
        if (n == 0) {
            l.eof = true;
            return;
        }
        l.buf.appendSlice(l.gpa, tmp[0..n]) catch return;
        self.data = l.buf.items;
    }
};

pub const Region = struct {
    name: []const u8,
    base: u64,
    size: u64,
    kind: Kind,
    /// RAM and ROM: one bit per page (relative to `base`) written since the
    /// last snapshot or restore, and one per page something was translated
    /// from. Bitsets rather than a set of page numbers, so marking a store
    /// really is a bit-set.
    dirty: std.DynamicBitSetUnmanaged = .{},
    code: std.DynamicBitSetUnmanaged = .{},
    /// With several cores: per core, the pages that core's engine has
    /// blocks from (allocated by `setCores`; unallocated, `code` alone). `code` is then their
    /// union, so one engine forgetting its blocks on a page -- a flush, or
    /// dropping the page after a write -- leaves the page marked while
    /// another core still runs blocks from it.
    /// Out of line: `resolve` walks the regions, and eight bitsets inline
    /// made every Region two cache lines longer.
    code_core: ?*[AddressSpace.max_cores]std.DynamicBitSetUnmanaged = null,
    /// RAM and ROM: one bit per page written since `clearTouched` (the
    /// session calls it once the image is loaded). Never cleared by a
    /// snapshot or restore: a snapshot file holds exactly these pages.
    touched: std.DynamicBitSetUnmanaged = .{},
    /// ROM only: the flash controller guest stores are routed to, if any.
    rom_writer: ?RomWriter = null,
    /// RAM and ROM: the bytes are an anonymous mapping (`mapBacking`), not
    /// the allocator's.
    mapped: bool = false,
    /// What the region holds where nothing has been written: 0 for RAM,
    /// the erased value for flash. What a page not in a snapshot is reset
    /// to, under the image (`AddressSpace.resetPage`).
    fill: u8 = 0,
    /// A mapped region with a nonzero fill (erased flash) is filled a page
    /// at a time, when something first touches the page: `filled` has a
    /// bit per page done. Null: filled already (or zero, which a fresh
    /// mapping is).
    lazy_fill: ?u8 = null,
    filled: std.DynamicBitSetUnmanaged = .{},
    /// The cores that see it (bit n: core n): a region seen by some cores
    /// only (the ESP32's per-CPU ROM, RTC fast memory and cache windows,
    /// QEMU's cpu-specific memory) may share its addresses with another
    /// that the other cores see.
    cores: u8 = 0xff,

    /// Make `[off, off+len)` (region-relative) hold its fill if nothing has
    /// yet. Every path to the bytes goes through here first: guest
    /// accesses, host slices, snapshots.
    pub inline fn materialize(self: *Region, off: u64, len: u64) void {
        const f = self.lazy_fill orelse return;
        self.fillPages(f, off, len);
    }

    fn fillPages(self: *Region, f: u8, off: u64, len: u64) void {
        if (len == 0) return;
        const b = self.bytes().?;
        var p: usize = @intCast(off >> PAGE_SHIFT);
        const last: usize = @intCast((off + len - 1) >> PAGE_SHIFT);
        while (p <= last) : (p += 1) {
            if (self.filled.isSet(p)) continue;
            const lo = p << PAGE_SHIFT;
            @memset(b[lo..@min(lo + PAGE_SIZE, b.len)], f);
            self.filled.set(p);
        }
    }

    pub const Kind = union(enum) {
        /// Owned bytes, writable.
        ram: []u8,
        /// Owned bytes; guest writes fail with `ReadOnly`. Loading an image
        /// into it goes through `writeBytes`, which is not a guest access.
        rom: []u8,
        mmio: Device,
        /// Another view of `target`: accesses are redirected there. How the
        /// Cortex-M boot alias of flash at 0x0 is expressed.
        alias: u64,
        /// A Cortex-M bit-band alias: each word in this region is one bit of
        /// a byte in the region at `target`. Accesses are turned into a
        /// bit read or a read-modify-write of the target byte, through the
        /// normal path, so they reach RAM and peripherals alike.
        bitband: u64,
    };

    pub fn end(self: Region) u64 {
        return self.base + self.size;
    }

    pub fn contains(self: Region, addr: u64) bool {
        return addr >= self.base and addr - self.base < self.size;
    }

    pub fn bytes(self: Region) ?[]u8 {
        return switch (self.kind) {
            .ram, .rom => |b| b,
            else => null,
        };
    }

    fn pageOf(self: Region, addr: u64) usize {
        return @intCast((addr - self.base) >> PAGE_SHIFT);
    }
};

/// One guest access, as a hook sees it.
pub const Access = struct {
    kind: AccessKind,
    /// `before` runs ahead of the access and may replace a read's value;
    /// `after` runs once it is done and sees what really happened.
    phase: enum { before, after },
    addr: u64,
    size: u8,
    /// Before a write: the value about to be written. After any access: the
    /// value written or read (the read value zero-extended from `size`).
    /// Before a read: zero -- there is no value yet.
    value: u64,
    /// The guest instruction that made the access. For a fetch this is the
    /// block being translated: fetch hooks fire at translation time, once per
    /// block, not every time the block runs. Use a block hook to see
    /// execution. Zero for a host write (`host`), which no guest
    /// instruction made.
    pc: u64 = 0,
    /// Where the access lands, after aliases and bit-band windows: the
    /// bytes that actually change. Equal to `addr` for a direct access.
    /// What a watchpoint matches and what "who wrote this byte?" is
    /// answered in.
    pa: u64 = 0,
    /// How many bytes `pa` covers: `size`, or 1 for the byte a bit-band
    /// write modifies, or the whole range of a host write.
    pa_size: u64 = 0,
    /// ladybug wrote this on the guest's behalf -- a peripheral's DMA or
    /// page erase, data injection -- rather than the guest itself. The
    /// bytes are already in memory when the hook is called (there is no
    /// `before` phase), and `value` is the first few of them.
    host: bool = false,
    /// The access went through an alias or a bit-band window, so `pa` is
    /// not `addr`.
    aliased: bool = false,
    signed: bool = false,
    endian: Endian = .little,
    /// After an access through an MMU: the physical address it used (null
    /// before it, without an MMU, or for an access split across pages).
    /// `pa` stays the issued address there -- what a watchpoint matches.
    phys: ?u64 = null,
};

/// Called for every guest access, twice: see `Access.phase`. In the `before`
/// phase of a read the hook may return a replacement value, which is how data
/// injection works -- the guest reads what the hook says. The return value is
/// ignored everywhere else.
pub const Hook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, access: Access) ?u64,
    /// The address range it cares about. Null (the default) means every
    /// access, which also turns the fast memory path off everywhere; a
    /// hook with a range leaves the pages it does not cover on the fast
    /// path, and is not called for accesses outside it.
    lo: u64 = 0,
    hi: u64 = 0,
    ranged: bool = false,

    /// Does this hook want `a`? A ranged hook is asked about an access
    /// that touches its range as issued *or* as it lands (an alias of the
    /// bytes it watches).
    pub fn covers(self: Hook, a: Access) bool {
        if (!self.ranged) return true;
        if (a.addr < self.hi and self.lo < a.addr + a.size) return true;
        return a.pa < self.hi and self.lo < a.pa + @max(a.pa_size, 1);
    }

    /// Does it cover any of `[lo, hi)`?
    pub fn overlaps(self: Hook, lo: u64, hi: u64) bool {
        return !self.ranged or (lo < self.hi and self.lo < hi);
    }
};

pub const Stats = struct {
    unmapped_reads: u64 = 0,
    unmapped_writes: u64 = 0,
    fuzz_bytes: u64 = 0,
};

pub const AddressSpace = struct {
    gpa: Allocator,
    regions: std.ArrayList(Region) = .empty,
    policy: UnmappedPolicy = .log,
    input: InputStream = .{},
    /// A second, non-terminating input stream: console/UART receive data,
    /// fed by `--console-in`. Running out of it is not the end of the run
    /// (unlike the fuzz `input`), so an interactive firmware just waits.
    console_in: InputStream = .{},
    /// Address translation; null (identity) unless the architecture has an
    /// MMU. See `Mmu`.
    mmu: ?Mmu = null,
    /// The most recent guest access that failed: its VA, the PA it
    /// translated to (null when translation itself refused it), and the
    /// error. Recorded on the failing path only, so the engine can describe
    /// a fault from the access's own translation -- with its own privilege
    /// (LDRT) -- instead of translating again.
    last_fault: ?FailedAccess = null,
    /// Per-site MMIO models for the `fuzz` policy. When set, an unmapped read
    /// draws through the model for its `(pc, addr)` rather than a raw
    /// full-width chunk of the input.
    models: ?*mmio_model.Registry = null,
    hooks: std.ArrayList(Hook) = .empty,
    /// Where `log` policy lines go. Null drops them; the counters still count.
    log_out: ?*std.Io.Writer = null,
    stats: Stats = .{},
    /// Set when a store lands on a page that holds translated code. The engine
    /// polls and clears it, and throws its block cache away when it is set.
    code_written: bool = false,
    /// Which code pages were written since the engine last looked, as
    /// `codeKey`s, so it can drop the blocks on those pages and keep the
    /// rest (M12.P S4 step 0). `written_all`: too many to list, or a write
    /// that could not say which page -- drop everything.
    written: [written_max]u64 = undefined,
    written_n: u8 = 0,
    written_all: bool = false,
    /// Set by `takeWrittenCode`: whether the running core's engine had
    /// blocks on any page it returned (with several cores, from the
    /// per-core code bits; otherwise always). False lets the engine skip
    /// scanning its cache for blocks it cannot have.
    written_mine: bool = true,
    /// With several cores: the code pages the running core itself wrote
    /// since its engine last looked -- what the other cores' engines are
    /// told (`takeWrittenCode`). Not `written`, which also holds what the
    /// others told this one: passing those back made every code write
    /// bounce between two cores' engines at every turn for the rest of
    /// the run, each dropping and retranslating the page's blocks.
    own_written: PeerWritten = .{},
    /// With several cores (PLAN.md M19): the core making the accesses now
    /// (`switchCore`), how many there are, and per core the code pages
    /// another core's engine took (`takeWrittenCode`) that this core's
    /// engine has yet to drop -- every engine has its own block cache.
    core: u8 = 0,
    cores: u8 = 1,
    /// The core mask the next region added gets (`forCores`).
    next_cores: u8 = 0xff,
    /// Several cores: told when a timer of the machine's is armed (a core's
    /// own, `core` its number, or a device's, null), so the scheduler can
    /// do what QEMU's qemu_timer_notify_cb does when a new deadline comes
    /// first (`Session.Smp`).
    deadline_hook: ?DeadlineHook = null,
    /// Several cores: kick the core running now (QEMU's qemu_cpu_kick in
    /// round-robin mode: rr_kick_vcpu_thread exits whichever runs), as a
    /// core released from RunStall does.
    kick_hook: ?DeadlineHook = null,
    /// How the cores take turns (the machine file's "schedule", put here
    /// by `System.create`: the space is every core's handle on the
    /// machine). The cores ask it instead of testing flags of their own
    /// (PLAN.md M31 ST-3).
    schedule: Schedule = .single,
    peer_written: [max_cores]PeerWritten = @splat(.{}),
    /// One host thread per core (`"schedule": "threads"`, src/emu/mt.zig):
    /// the cores' shared state and the machine lock, on the machine's space
    /// (the hub, the devices') and on each core's view of it (`makeView`).
    /// Null on every exact schedule: nothing below that tests it runs.
    /// A view's `hooks`, `policy`, `log_out`, `models`, `input`,
    /// `console_in` and `stats` are not its own: they are the hub's,
    /// reached through `hubOf` (PLAN.md M32 SP-6 item 3's follow-up).
    mt: ?*mt.Shared = null,
    /// Under threads, a RISC-V AMO's read of something not RAM (a device):
    /// the machine lock is held from that read to the AMO's store, which
    /// is then made without reading again (`memLoad`, `memCmpxchg`). The
    /// address read; null when no such hold is in flight.
    rmw_hold: ?u64 = null,
    /// Set (when not null) by every write to a code page: an architecture
    /// whose code is written as it runs (x86, which has no flush
    /// instruction) points it at its exit request, so the running block
    /// ends after the store and what follows is lifted afresh.
    smc_exit: ?*bool = null,
    /// While the engine translates a block: the code pages its fetches
    /// touched (`fetchPages`).
    fetch_rec: [fetch_rec_max]u64 = undefined,
    fetch_n: u8 = 0,
    fetch_many: bool = false,
    /// ... and which virtual page each fetch went through to which
    /// physical one (`VPage`), so the engine can tell, after translation
    /// changes, whether the block still means the same code.
    fetch_map: [fetch_rec_max]VPage = undefined,
    fetch_map_n: u8 = 0,
    fetch_map_many: bool = false,
    fetch_recording: bool = false,
    /// Index of the region the last access hit. Firmware is overwhelmingly
    /// sequential within one region, so this is right most of the time.
    last: usize = 0,
    /// The guest instruction whose access is in flight, while one is: a
    /// write ladybug makes underneath it (a flash controller programming
    /// a page) is that instruction's doing, and is reported with its pc.
    in_access_pc: ?u64 = null,
    /// The physical address the last access through `accessPlain` used,
    /// for the hooks' `Access.phys`.
    last_phys: ?u64 = null,
    /// The fast memory path (`interp.Tlb`): the compact form reads and
    /// writes RAM and ROM pages through it directly. Filled by `tlbFill`,
    /// flushed here wherever a page's standing can change.
    tlb: interp.Tlb = .{ .fill = tlbFill, .ctx = undefined },

    pub fn init(gpa: Allocator) AddressSpace {
        return .{ .gpa = gpa };
    }

    /// The space that owns what every core shares: this one, or under
    /// threads the hub this view was made from. The hooks, the unmapped
    /// policy and its log, the MMIO models, the input streams and the
    /// counters live there only, so a hook added after the views were
    /// made is seen by them, and an unmapped access by any core is counted
    /// once, on the machine's space.
    pub inline fn hubOf(self: *AddressSpace) *AddressSpace {
        return if (self.mt) |m| m.hub else self;
    }

    /// Does an access's guest address name its physical address -- no MMU,
    /// or one that only checks (`Mmu.identity`)?
    pub fn identityMapped(self: *const AddressSpace) bool {
        return if (self.mmu) |m| m.identity else true;
    }

    /// The TLB, bound to this space (the space must not move afterwards).
    pub fn tlbPtr(self: *AddressSpace) *interp.Tlb {
        self.tlb.ctx = self;
        return &self.tlb;
    }

    /// Fill the fast path's entry for the page holding `addr`: only a page
    /// that is RAM or ROM from end to end (through an alias), with no memory
    /// hook and no MMU (a hook must see every access; a translation may
    /// change under the entry). Writable if RAM and not holding code -- a
    /// store to code goes the slow way, which flushes the block cache.
    fn tlbFill(ctx: *anyopaque, addr: u64) ?interp.Tlb.Entry {
        const self: *AddressSpace = @ptrCast(@alignCast(ctx));
        const va_page = addr & ~(interp.Tlb.page_size - 1);
        // Under an MMU the entry maps the virtual page to the physical
        // one, with the permissions the translation gives it right now.
        var page_base = va_page;
        var can_read = true;
        var can_write = true;
        if (self.mmu) |m| {
            const probe = m.probe orelse return null;
            const pr = probe(m.ctx, va_page, .read);
            const pw = probe(m.ctx, va_page, .write);
            if (pr == null and pw == null) return null;
            if (pr != null and pw != null and pr.? != pw.?) return null;
            page_base = pr orelse pw.?;
            can_read = pr != null;
            can_write = pw != null;
        }
        // A hook watching any of this page must see every access to it,
        // by the address the guest named or where it lands.
        for (self.hubOf().hooks.items) |h| {
            if (h.overlaps(va_page, va_page + interp.Tlb.page_size)) return null;
            if (h.overlaps(page_base, page_base + interp.Tlb.page_size)) return null;
        }
        const lo = self.resolve(page_base) orelse return null;
        const hi = self.resolve(page_base + interp.Tlb.page_size - 1) orelse return null;
        const r = lo[0];
        if (hi[0] != r or hi[1] - lo[1] != interp.Tlb.page_size - 1) return null;
        // The region's own pages (dirty, code) count from its base: only a
        // TLB page that is exactly one of them can be mapped, or a first
        // store would mark one region page and write two, and a code page
        // could be mapped writable (a region, or an alias target, not
        // 4 KiB aligned).
        if ((lo[1] - r.base) % interp.Tlb.page_size != 0) return null;
        const b = r.bytes() orelse return null;
        const off = lo[1] - r.base;
        r.materialize(off, interp.Tlb.page_size);
        const page = r.pageOf(lo[1]);
        return .{
            .tag = addr >> interp.Tlb.page_shift,
            .host = b[@intCast(off)..].ptr,
            .read = can_read,
            .write = can_write and r.kind == .ram and !r.code.isSet(page),
        };
    }

    /// `Tlb.recheck` for a core's view: is the page at `addr` still one a
    /// store may write straight (not code)?
    fn tlbRecheck(ctx: *anyopaque, addr: u64) bool {
        const e = tlbFill(ctx, addr) orelse return false;
        return e.write;
    }

    pub fn deinit(self: *AddressSpace) void {
        for (self.regions.items) |*r| {
            if (r.bytes()) |b| {
                if (r.mapped) std.posix.munmap(@alignCast(b)) else self.gpa.free(b);
            }
            r.dirty.deinit(self.gpa);
            r.code.deinit(self.gpa);
            if (r.code_core) |cc| {
                for (cc) |*c| c.deinit(self.gpa);
                self.gpa.destroy(cc);
            }
            r.touched.deinit(self.gpa);
            r.filled.deinit(self.gpa);
        }
        self.regions.deinit(self.gpa);
        self.hooks.deinit(self.gpa);
        self.* = undefined;
    }

    pub const MapError = error{
        /// The new region overlaps one already mapped.
        Overlap,
        /// Zero size, or a range that wraps the address space.
        BadRange,
        /// A backed region larger than `MAX_REGION_BYTES`.
        RegionTooLarge,
    } || Allocator.Error;

    fn checkRange(self: *AddressSpace, base: u64, size: u64) MapError!void {
        if (size == 0) return MapError.BadRange;
        const top = std.math.add(u64, base, size) catch return MapError.BadRange;
        for (self.regions.items) |r| {
            if (r.cores & self.next_cores == 0) continue;
            if (base < r.end() and r.base < top) return MapError.Overlap;
        }
    }

    /// The next region added is seen by the cores of `mask` only.
    pub fn forCores(self: *AddressSpace, mask: u8) void {
        self.next_cores = mask;
    }

    fn takeCores(self: *AddressSpace) u8 {
        defer self.next_cores = 0xff;
        return self.next_cores;
    }

    fn addBacked(self: *AddressSpace, name: []const u8, base: u64, size: u64, fill: u8, rom: bool) MapError!void {
        try self.checkRange(base, size);
        if (size > MAX_REGION_BYTES) return MapError.RegionTooLarge;
        const len = std.math.cast(usize, size) orelse return MapError.BadRange;
        const mapped_b = mapBacking(len);
        const b = mapped_b orelse try self.gpa.alloc(u8, len);
        errdefer if (mapped_b) |m| std.posix.munmap(@alignCast(m)) else self.gpa.free(b);
        // A fresh mapping is already zero, and its pages cost nothing until
        // touched; a nonzero fill (erased flash) is written a page at a time
        // as pages are first used (`Region.materialize`).
        if (mapped_b == null) @memset(b, fill);
        const pages: usize = @intCast((size + PAGE_SIZE - 1) >> PAGE_SHIFT);
        var dirty = try std.DynamicBitSetUnmanaged.initEmpty(self.gpa, pages);
        errdefer dirty.deinit(self.gpa);
        var code = try std.DynamicBitSetUnmanaged.initEmpty(self.gpa, pages);
        errdefer code.deinit(self.gpa);
        var touched = try std.DynamicBitSetUnmanaged.initEmpty(self.gpa, pages);
        errdefer touched.deinit(self.gpa);
        const lazy = mapped_b != null and fill != 0;
        var filled = try std.DynamicBitSetUnmanaged.initEmpty(self.gpa, if (lazy) pages else 0);
        errdefer filled.deinit(self.gpa);
        self.tlb.flush();
        try self.regions.append(self.gpa, .{
            .name = name,
            .base = base,
            .size = size,
            .kind = if (rom) .{ .rom = b } else .{ .ram = b },
            .dirty = dirty,
            .code = code,
            .touched = touched,
            .fill = fill,
            .mapped = mapped_b != null,
            .lazy_fill = if (lazy) fill else null,
            .filled = filled,
            .cores = self.takeCores(),
        });
        if (self.cores > 1) try self.allocCodeCores(&self.regions.items[self.regions.items.len - 1]);
    }

    /// A large region's backing straight from the kernel: zeroed pages
    /// faulted in only when used (most of a 192K SRAM, say, never is), and
    /// for a region of 2 MiB or more, huge pages where the kernel offers
    /// them, so filling 2 MiB of erased flash is one fault, not 512. Null:
    /// use the allocator (small regions, other hosts, a failed mapping).
    fn mapBacking(len: usize) ?[]u8 {
        if (builtin.os.tag != .linux or len < 64 << 10) return null;
        const huge = 2 << 20;
        if (len < huge) {
            return std.posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0) catch null;
        }
        // Huge pages need a 2 MiB-aligned range: map a little more, trim.
        const m = std.posix.mmap(null, len + huge, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0) catch return null;
        const start = std.mem.alignForward(usize, @intFromPtr(m.ptr), huge);
        const head = start - @intFromPtr(m.ptr);
        if (head > 0) std.posix.munmap(@alignCast(m[0..head]));
        const tail_at = head + std.mem.alignForward(usize, len, std.heap.page_size_min);
        if (tail_at < m.len) std.posix.munmap(@alignCast(m[tail_at..]));
        const body: []align(std.heap.page_size_min) u8 = @alignCast(m[head..][0..len]);
        std.posix.madvise(body.ptr, body.len, std.os.linux.MADV.HUGEPAGE) catch {};
        return body;
    }

    /// Map zero-filled RAM.
    pub fn addRam(self: *AddressSpace, name: []const u8, base: u64, size: u64) MapError!void {
        return self.addBacked(name, base, size, 0, false);
    }

    /// Map ROM, erased to 0xff as flash is.
    pub fn addRom(self: *AddressSpace, name: []const u8, base: u64, size: u64) MapError!void {
        return self.addBacked(name, base, size, 0xff, true);
    }

    /// Map RAM or ROM filled with `fill` (the machine file's `"fill"`).
    pub fn addMemory(self: *AddressSpace, name: []const u8, base: u64, size: u64, fill: u8, rom: bool) MapError!void {
        return self.addBacked(name, base, size, fill, rom);
    }

    /// Route guest stores to the ROM region called `name` to `writer`.
    pub fn setRomWriter(self: *AddressSpace, name: []const u8, writer: RomWriter) error{NoSuchRom}!void {
        for (self.regions.items) |*r| {
            if (r.kind == .rom and std.mem.eql(u8, r.name, name)) {
                r.rom_writer = writer;
                return;
            }
        }
        return error.NoSuchRom;
    }

    pub fn addMmio(self: *AddressSpace, name: []const u8, base: u64, size: u64, dev: Device) MapError!void {
        try self.checkRange(base, size);
        self.tlb.flush();
        try self.regions.append(self.gpa, .{ .name = name, .base = base, .size = size, .kind = .{ .mmio = dev }, .cores = self.takeCores() });
    }

    pub fn addAlias(self: *AddressSpace, name: []const u8, base: u64, size: u64, target: u64) MapError!void {
        self.tlb.flush();
        try self.checkRange(base, size);
        // The whole aliased range must be addressable, or resolving an
        // address near its top would overflow.
        _ = std.math.add(u64, target, size) catch return MapError.BadRange;
        try self.regions.append(self.gpa, .{ .name = name, .base = base, .size = size, .kind = .{ .alias = target }, .cores = self.takeCores() });
    }

    /// A bit-band alias: `size` bytes at `base` (32 MiB for the 1 MiB
    /// standard windows) map bit-by-bit onto the byte region at `target`.
    pub fn addBitband(self: *AddressSpace, name: []const u8, base: u64, size: u64, target: u64) MapError!void {
        self.tlb.flush();
        try self.checkRange(base, size);
        try self.regions.append(self.gpa, .{ .name = name, .base = base, .size = size, .kind = .{ .bitband = target }, .cores = self.takeCores() });
    }

    pub fn addHook(self: *AddressSpace, hook: Hook) Allocator.Error!void {
        const hub = self.hubOf();
        hub.tlb.flush(); // the pages it watches must leave the fast path
        // ... in every core's view too, at its next boundary.
        if (hub.mt) |m| for (0..m.n) |c| m.request(@intCast(c), mt.Req.tlb_flush);
        try hub.hooks.append(hub.gpa, hook);
    }

    /// Remove the hooks `addHook` was given with this `ctx` and `func`.
    pub fn removeHook(self: *AddressSpace, ctx: ?*anyopaque, func: *const fn (ctx: ?*anyopaque, access: Access) ?u64) void {
        const hub = self.hubOf();
        var i: usize = 0;
        while (i < hub.hooks.items.len) {
            const h = hub.hooks.items[i];
            if (h.ctx == ctx and h.func == func) {
                _ = hub.hooks.orderedRemove(i);
            } else i += 1;
        }
        // Pages a hook kept off the fast path may go back on it.
        hub.tlb.flush();
        if (hub.mt) |m| for (0..m.n) |c| m.request(@intCast(c), mt.Req.tlb_flush);
    }

    /// The region containing `addr`, with aliases followed. Returns the
    /// region and the address translated into it.
    pub fn resolve(self: *AddressSpace, addr: u64) ?struct { *Region, u64 } {
        var a = addr;
        // An alias of an alias is legal but a cycle is not; bound the chase.
        for (0..4) |_| {
            const r = self.find(a) orelse return null;
            switch (r.kind) {
                // `addAlias` checked target+size fits, so this cannot wrap.
                .alias => |target| a = target + (a - r.base),
                else => return .{ r, a },
            }
        }
        return null;
    }

    fn find(self: *AddressSpace, addr: u64) ?*Region {
        const items = self.regions.items;
        const me = @as(u8, 1) << @intCast(self.core & 7);
        if (self.last < items.len and items[self.last].contains(addr) and items[self.last].cores & me != 0) return &items[self.last];
        for (items, 0..) |*r, i| {
            if (r.contains(addr) and r.cores & me != 0) {
                self.last = i;
                return r;
            }
        }
        return null;
    }

    /// The one entry point for guest accesses. `load`, `store` and `fetch`
    /// are thin wrappers, and so is the interpreter's `Memory`.
    pub fn access(
        self: *AddressSpace,
        kind: AccessKind,
        addr: u64,
        size: u8,
        value: u64,
        info: Info,
    ) AccessError!u64 {
        // Nothing is listening: do the access and nothing else. This is
        // where an MMIO-heavy guest spends its time, so it pays for no
        // hook that is not there.
        const hooks = &self.hubOf().hooks;
        if (hooks.items.len == 0) return self.accessPlain(kind, addr, size, value, info);
        // Under threads a hook is the machine's: one thread at a time.
        if (self.mt) |m| m.lock();
        defer if (self.mt) |m| m.unlock();
        // Where the access lands: a watchpoint on a byte must fire however
        // the guest reached it (through a RAM alias, through a bit-band
        // window), so the hooks are told the resolved address as well as
        // the issued one. Only worked out when something is listening.
        const land = self.landing(addr, size);
        var a = Access{
            .kind = kind,
            .phase = .before,
            .addr = addr,
            .size = size,
            .value = if (kind == .write) value else 0,
            .pc = info.pc,
            .signed = info.signed,
            .endian = info.endian,
            .pa = land.pa,
            .pa_size = land.len,
            .aliased = land.pa != addr,
        };
        var override: ?u64 = null;
        for (hooks.items) |h| {
            if (!h.covers(a)) continue;
            if (h.func(h.ctx, a)) |v| {
                if (kind == .read) override = v & sizeMask(size);
            }
        }
        const outer_pc = self.in_access_pc;
        self.in_access_pc = info.pc;
        defer self.in_access_pc = outer_pc;

        self.last_phys = null;
        const result = override orelse try self.accessPlain(kind, addr, size, value, info);

        {
            a.phase = .after;
            if (!self.identityMapped()) a.phys = self.last_phys;
            a.value = if (kind == .write) value & sizeMask(size) else result;
            // A bit-band write changed one byte of the target, not the
            // word the guest wrote: report the byte as it now stands, so
            // a watchpoint on it sees what happened.
            if (land.bitband and kind == .write) a.value = self.peek(land.pa, 1);
            for (hooks.items) |h| {
                if (!h.covers(a)) continue;
                _ = h.func(h.ctx, a);
            }
        }
        return result;
    }

    /// What `access` is told about an access beyond the bytes themselves.
    pub const Info = struct { endian: Endian = .little, pc: u64 = 0, signed: bool = false, unpriv: bool = false };

    /// The access itself, with no hooks in it: translate (splitting an
    /// access that straddles a page) and do it.
    fn accessPlain(self: *AddressSpace, kind: AccessKind, addr: u64, size: u8, value: u64, info: Info) AccessError!u64 {
        // Through an MMU, an access that crosses a page is two accesses:
        // each part translated on its own (both before either is done).
        if (self.mmu) |m| if (size > 1 and (addr & (m.granule - 1)) + size > m.granule)
            return self.splitAccess(kind, addr, size, value, m.granule, info.endian, info.pc, info.unpriv);
        const pa = self.translate(kind, addr, info.unpriv) catch |e| {
            self.last_fault = .{ .kind = kind, .va = addr, .pa = null, .err = e };
            return e;
        };
        if (size > 1) if (self.mmu) |m| if (m.check) |c| c(m.ctx, pa, size, kind, info.unpriv) catch |e| {
            self.last_fault = .{ .kind = kind, .va = addr, .pa = null, .err = e };
            return e;
        };
        self.last_phys = pa;
        return self.accessRaw(kind, pa, size, info.endian, value, info.pc) catch |e| {
            self.last_fault = .{ .kind = kind, .va = addr, .pa = pa, .err = e };
            return e;
        };
    }

    const Landing = struct { pa: u64, len: u64, bitband: bool = false };

    /// Where an access to `addr` lands: through aliases to the region
    /// that holds the bytes, and through a bit-band window to the byte it
    /// selects. Behind an MMU the issued address is all there is.
    fn landing(self: *AddressSpace, addr: u64, size: u8) Landing {
        if (!self.identityMapped()) return .{ .pa = addr, .len = size };
        const found = self.resolve(addr) orelse return .{ .pa = addr, .len = size };
        const r = found[0];
        if (r.kind == .bitband) {
            // As `accessRaw`: each aliased word selects one bit of a byte
            // of the target.
            const off = found[1] - r.base;
            const target = r.kind.bitband + off / 32;
            // The target may itself be an alias.
            const inner = self.resolve(target) orelse return .{ .pa = target, .len = 1, .bitband = true };
            return .{ .pa = inner[1], .len = 1, .bitband = true };
        }
        return .{ .pa = found[1], .len = size };
    }

    /// Host-side peek of up to 8 bytes, little-endian, for a hook's
    /// report. Zero where there is nothing to read.
    fn peek(self: *AddressSpace, addr: u64, size: u8) u64 {
        var buf: [8]u8 = @splat(0);
        self.readBytes(addr, buf[0..size]) catch return 0;
        return std.mem.readInt(u64, &buf, .little);
    }

    /// The smallest translation granule: an access through the MMU is split
    /// where it crosses a multiple of this.
    pub const PAGE: u64 = 0x1000;

    /// A page-crossing access through the MMU: both parts are translated
    /// first, then the bytes go to each part's physical address, in order.
    /// A device a page-crossing access reaches sees it as single bytes. (On
    /// the M profile the Security Extension's check is an Mmu too, so an
    /// unaligned MMIO access across 4 KiB on a TrustZone core is split.)
    fn splitAccess(self: *AddressSpace, kind: AccessKind, addr: u64, size: u8, value: u64, granule: u64, endian: Endian, pc: u64, unpriv: bool) AccessError!u64 {
        const first: u64 = granule - (addr & (granule - 1));
        var pas: [2]u64 = undefined;
        for (&pas, [_]u64{ addr, addr +% first }) |*pa, va| {
            pa.* = self.translate(kind, va, unpriv) catch |e| {
                self.last_fault = .{ .kind = kind, .va = va, .pa = null, .err = e };
                return e;
            };
        }
        // Pages that are physically contiguous: the access has one physical
        // address after all, for the hooks (a trace records the bytes there).
        if (pas[1] == pas[0] + first) self.last_phys = pas[0];
        var bytes: [8]u8 = undefined;
        if (kind == .write) writeValue(bytes[0..size], value, endian);
        for (0..size) |i| {
            const pa = if (i < first) pas[0] + i else pas[1] + (i - first);
            const b = self.accessRaw(kind, pa, 1, endian, bytes[i], pc) catch |e| {
                self.last_fault = .{ .kind = kind, .va = addr +% i, .pa = pa, .err = e };
                return e;
            };
            if (kind != .write) bytes[i] = @truncate(b);
        }
        return if (kind == .write) value else readValue(bytes[0..size], endian);
    }

    fn accessRaw(self: *AddressSpace, kind: AccessKind, addr: u64, size: u8, endian: Endian, value: u64, pc: u64) AccessError!u64 {
        const found = self.resolve(addr) orelse return self.unmapped(kind, addr, size, endian, pc, value);
        const r = found[0];
        const a = found[1];
        const off = a - r.base;
        if (size > r.size - off) return AccessError.Straddle;

        if (r.kind == .bitband) {
            // Each aliased word selects one bit of the target. The
            // read-modify-write touches the target at the *access* size,
            // aligned down -- as the hardware (and QEMU) do -- so a word
            // access to a peripheral register keeps its other bits.
            const target_base = r.kind.bitband;
            const bit_word = off / 4;
            const target = target_base + bit_word / 8;
            const aligned = target & ~@as(u64, size - 1);
            const bit: u6 = @intCast((target - aligned) * 8 + bit_word % 8);
            // Input the target's read takes is the window's, not the
            // guest access's value (a concolic run's `InputStream.watch`).
            const in = &self.hubOf().input;
            const was = in.derived;
            if (in.watch != null) in.derived = true;
            defer in.derived = was;
            var word = try self.accessRaw(.read, aligned, size, endian, 0, pc);
            if (kind == .write) {
                if (value & 1 != 0) word |= (@as(u64, 1) << bit) else word &= ~(@as(u64, 1) << bit);
                _ = try self.accessRaw(.write, aligned, size, endian, word, pc);
                return value;
            }
            return (word >> bit) & 1;
        }

        switch (r.kind) {
            .ram, .rom => |b| {
                r.materialize(off, size);
                const bytes = b[@intCast(off)..][0..size];
                if (kind == .write) {
                    if (r.kind == .rom) {
                        const w = r.rom_writer orelse return AccessError.ReadOnly;
                        if (self.mt) |m| m.lock();
                        defer if (self.mt) |m| m.unlock();
                        try w.write(w.ctx, a, size, value & sizeMask(size));
                        return value;
                    }
                    writeValue(bytes, value, endian);
                    self.noteWrite(r, a, size);
                    return value;
                }
                return readValue(bytes, endian);
            },
            .mmio => |dev| {
                // A device is the machine's: one thread at a time.
                if (self.mt) |m| m.lock();
                defer if (self.mt) |m| m.unlock();
                if (kind == .write) {
                    if (dev.write_checked) |f| {
                        try f(dev.ctx, off, size, value & sizeMask(size));
                    } else dev.write(dev.ctx, off, size, value & sizeMask(size));
                    return value;
                }
                if (dev.read_checked) |f| return (try f(dev.ctx, off, size)) & sizeMask(size);
                return dev.read(dev.ctx, off, size) & sizeMask(size);
            },
            .alias, .bitband => unreachable,
        }
    }

    fn unmapped(self: *AddressSpace, kind: AccessKind, addr: u64, size: u8, endian: Endian, pc: u64, value: u64) AccessError!u64 {
        if (self.mt) |m| m.lock();
        defer if (self.mt) |m| m.unlock();
        // The machine's counters, policy and input, not a view's copy.
        const sh = self.hubOf();
        if (kind == .write) sh.stats.unmapped_writes += 1 else sh.stats.unmapped_reads += 1;
        // Fetching from nowhere is never survivable: there is no instruction to
        // run, and inventing one would send the guest somewhere meaningless.
        if (kind == .fetch) return AccessError.Unmapped;
        // x86's port window: a port nothing claims reads all ones and
        // drops writes, whatever the policy (QEMU's unassigned ports).
        if (addr >= io_base and addr - io_base < 0x1_0000) return if (kind == .write) 0 else sizeMask(size);
        switch (sh.policy) {
            .fault => return AccessError.Unmapped,
            .log => {
                if (sh.log_out) |w| {
                    w.print("unmapped {s} {d} bytes at 0x{x:0>8}\n", .{ kind.name(), size, addr }) catch {};
                }
                return 0;
            },
            .fuzz => {
                if (sh.models) |m| {
                    // Per-site model: the value depends on where the code read
                    // it, and consumption is the model's width, not the access
                    // width -- so a mutation stays local to one register.
                    if (kind == .write) {
                        m.write(pc, addr, size, endian, value);
                        return 0;
                    }
                    // A model's value is the register's; the access
                    // sees its own width of it, as a device read does
                    // (a 7-bit `bitextract` shifted by 2 under an
                    // `ldrb` gave the register 0x1fc). A `passthrough`
                    // read gets the bytes written at its own address, in
                    // its byte order.
                    return m.readAs(pc, addr, size, endian, &sh.input) & sizeMask(size);
                }
                if (kind == .write) return 0;
                sh.stats.fuzz_bytes += size;
                return sh.input.takeAs(size, .access, .none);
            },
        }
    }

    pub fn load(self: *AddressSpace, addr: u64, size: u8, endian: Endian) AccessError!u64 {
        return self.access(.read, addr, size, 0, .{ .endian = endian });
    }

    pub fn store(self: *AddressSpace, addr: u64, size: u8, endian: Endian, value: u64) AccessError!void {
        _ = try self.access(.write, addr, size, value, .{ .endian = endian });
    }

    /// An instruction fetch, at translation time. Separate from `load` so a
    /// hook can tell code from data, and so the page is remembered as holding
    /// code.
    pub fn fetch(self: *AddressSpace, addr: u64, size: u8, endian: Endian) AccessError!u64 {
        const v = try self.access(.fetch, addr, size, 0, .{ .endian = endian, .pc = addr });
        // Code pages are tracked physically, so a write through any alias or
        // mapping of the page is noticed.
        const pa = try self.translate(.fetch, addr, false);
        self.recordFetchMap(addr, pa);
        // A fetch that straddles into the next virtual page went through
        // that page's translation too.
        const last_va = addr +% size -% 1;
        if ((last_va ^ addr) >> interp.Tlb.page_shift != 0) {
            self.recordFetchMap(last_va, try self.translate(.fetch, last_va, false));
        }
        if (self.resolve(pa)) |found| {
            const r = found[0];
            if (r.kind == .ram or r.kind == .rom) {
                const last = @min(found[1] + size - 1, r.end() - 1);
                var p = r.pageOf(found[1]);
                while (p <= r.pageOf(last)) : (p += 1) {
                    // A page that now holds code: its fast-path entry, if
                    // any, was writable.
                    if (!r.code.isSet(p)) {
                        self.tlb.flush();
                        // Every other core's entry for the page stops
                        // taking stores now, not at its next boundary:
                        // a store it made after this fetch would
                        // otherwise go unnoticed (QEMU's tlb_reset_dirty
                        // on every vCPU). The bit first, with a full
                        // barrier: a core installing an entry meanwhile
                        // looks at it again after (`Tlb.recheck`).
                        if (self.mt) |m| if (r.bytes()) |b| {
                            const w = &r.code.masks[p / @bitSizeOf(usize)];
                            _ = @atomicRmw(usize, w, .Or, @as(usize, 1) << @intCast(p % @bitSizeOf(usize)), .seq_cst);
                            const host = b[@intCast(@as(u64, p) << PAGE_SHIFT)..].ptr;
                            for (m.views[0..m.n], 0..) |view, c| if (c != self.core) if (view) |x| x.revokeWrite(host);
                        };
                    }
                    r.code.set(p);
                    if (r.code_core) |cc| if (cc[self.core].bit_length != 0) cc[self.core].set(p);
                    self.recordFetchPage(r, p);
                }
            }
        }
        return v;
    }

    pub const written_max = 32;
    pub const fetch_rec_max = 4;

    pub const max_cores = 8;

    pub const DeadlineHook = struct {
        ctx: *anyopaque,
        func: *const fn (ctx: *anyopaque, at: u64, core: ?u8) void,
    };

    /// A timer of the machine's was armed for clock `at` (see
    /// `deadline_hook`).
    pub fn deadlineArmed(self: *AddressSpace, at: u64, core: ?u8) void {
        if (self.deadline_hook) |h| h.func(h.ctx, at, core);
    }

    /// The running core's turn ends after this instruction (`kick_hook`);
    /// `released`, a core just let run, starts the round after.
    pub fn kickRunning(self: *AddressSpace, released: ?u8) void {
        if (self.kick_hook) |h| h.func(h.ctx, 0, released);
    }

    /// Core `core` asked for a reset (`kick_hook` with 1).
    pub fn resetAsked(self: *AddressSpace, core: u8) void {
        if (self.kick_hook) |h| h.func(h.ctx, 1, core);
    }

    /// Code pages written that one core's engine still has to drop.
    pub const PeerWritten = struct {
        keys: [written_max]u64 = undefined,
        n: u8 = 0,
        all: bool = false,

        fn add(self: *PeerWritten, k: u64) void {
            if (self.all) return;
            for (self.keys[0..self.n]) |x| if (x == k) return;
            if (self.n == written_max) {
                self.all = true;
                return;
            }
            self.keys[self.n] = k;
            self.n += 1;
        }
    };

    /// Core `i` makes the accesses from now on: it gets the code writes the
    /// others' engines took since it last ran (as written now, so its engine
    /// drops those blocks at its next boundary), and the fast path forgets
    /// what it had mapped for the core before -- the MMU is the new core's
    /// (its `bindSpace` installs it).
    /// Run `n` cores on this space: each region gets a code-page bitset per
    /// core (`Region.code_core`), as regions added later do.
    pub fn setCores(self: *AddressSpace, n: u8) Allocator.Error!void {
        self.cores = n;
        if (n > 1) for (self.regions.items) |*r| try self.allocCodeCores(r);
    }

    fn allocCodeCores(self: *AddressSpace, r: *Region) Allocator.Error!void {
        const cc = r.code_core orelse blk: {
            const n = try self.gpa.create([max_cores]std.DynamicBitSetUnmanaged);
            n.* = @splat(.{});
            r.code_core = n;
            break :blk n;
        };
        for (cc[0..self.cores]) |*c| {
            if (c.bit_length == 0) c.* = try std.DynamicBitSetUnmanaged.initEmpty(self.gpa, r.code.bit_length);
        }
    }

    pub fn switchCore(self: *AddressSpace, i: u8) void {
        self.core = i;
        self.tlb.flush();
        self.importPeerWritten(&self.peer_written[i]);
    }

    /// The code pages other cores' engines wrote (`p`), as written now: this
    /// core's engine drops those blocks at its next boundary.
    fn importPeerWritten(self: *AddressSpace, p: *PeerWritten) void {
        defer p.* = .{};
        if (!p.all and p.n == 0) return;
        self.code_written = true;
        if (p.all) {
            self.written_all = true;
            return;
        }
        for (p.keys[0..p.n]) |k| {
            if (self.written_all) break;
            var seen = false;
            for (self.written[0..self.written_n]) |x| if (x == k) {
                seen = true;
            };
            if (seen) continue;
            if (self.written_n == written_max) {
                self.written_all = true;
                break;
            }
            self.written[self.written_n] = k;
            self.written_n += 1;
        }
    }

    /// A virtual page fetched from and the physical page it translated to,
    /// both `Tlb.page_size` aligned.
    pub const VPage = struct { va: u64, pa: u64 };

    /// A code page's identity: which region, which page of it. Physical,
    /// as code pages are tracked: a write through any alias or mapping
    /// names the same page.
    pub fn codeKey(region: usize, page: usize) u64 {
        return (@as(u64, @intCast(region)) << 32) | @as(u64, @intCast(page));
    }

    fn regionIndex(self: *const AddressSpace, r: *const Region) usize {
        return (@intFromPtr(r) - @intFromPtr(self.regions.items.ptr)) / @sizeOf(Region);
    }

    /// A write landed on a page holding code: remember which.
    fn noteCodeWrite(self: *AddressSpace, r: *const Region, page: usize) void {
        // The machine's own space under threads (a device's DMA, a host
        // write): no core runs on it, so every core's engine is told.
        if (self.mt) |m| if (m.hub == self) {
            m.lock();
            defer m.unlock();
            const key = codeKey(self.regionIndex(r), page);
            for (0..m.n) |c| {
                self.peer_written[c].add(key);
                m.request(@intCast(c), mt.Req.peer_written);
            }
            return;
        };
        self.code_written = true;
        if (self.smc_exit) |p| p.* = true;
        if (self.written_all) {
            if (self.cores > 1) self.own_written.add(codeKey(self.regionIndex(r), page));
            return;
        }
        const key = codeKey(self.regionIndex(r), page);
        if (self.cores > 1) self.own_written.add(key);
        for (self.written[0..self.written_n]) |k| if (k == key) return;
        if (self.written_n == written_max) {
            self.written_all = true;
            return;
        }
        self.written[self.written_n] = key;
        self.written_n += 1;
    }

    /// The code pages written since the last call, or null for "too many
    /// to say, drop everything". Clears the record, and forgets that those
    /// pages held code: the engine is about to drop every block on them,
    /// and retranslating marks them again.
    pub fn takeWrittenCode(self: *AddressSpace) ?[]const u64 {
        defer {
            self.code_written = false;
            self.written_n = 0;
            self.written_all = false;
        }
        // Every other core's engine has blocks of its own to drop on the
        // pages this core wrote (what the others wrote, they were told).
        if (self.cores > 1) {
            const own = &self.own_written;
            defer own.* = .{};
            // Under threads the lists are the hub's, the lock held.
            const peers = if (self.mt) |m| &m.hub.peer_written else &self.peer_written;
            for (0..self.cores) |c| {
                if (c == self.core) continue;
                const p = &peers[c];
                if (own.all) p.all = true else for (own.keys[0..own.n]) |k| p.add(k);
                if (self.mt) |m| if (own.all or own.n != 0) m.request(@intCast(c), mt.Req.peer_written);
            }
        }
        if (self.written_all) return null;
        self.written_mine = false;
        for (self.written[0..self.written_n]) |k| {
            const ri: usize = @intCast(k >> 32);
            if (ri >= self.regions.items.len) {
                self.written_mine = true;
                continue;
            }
            const own = if (self.regions.items[ri].code_core) |cc| &cc[self.core] else null;
            if (own == null or own.?.bit_length == 0 or own.?.isSet(@intCast(k & 0xffff_ffff))) self.written_mine = true;
        }
        for (self.written[0..self.written_n]) |k| {
            const ri: usize = @intCast(k >> 32);
            if (ri < self.regions.items.len) self.unsetCode(&self.regions.items[ri], @intCast(k & 0xffff_ffff));
        }
        return self.written[0..self.written_n];
    }

    /// The running core's engine no longer has blocks from page `p` of `r`:
    /// unmarked unless another core's engine still has.
    fn unsetCode(self: *AddressSpace, r: *Region, p: usize) void {
        if (r.code_core) |cc| {
            const own = &cc[self.core];
            if (own.bit_length != 0) own.unset(p);
            for (cc) |*c| if (c.bit_length != 0 and c.isSet(p)) return;
        }
        r.code.unset(p);
    }

    /// Start recording the code pages fetches touch (one block's
    /// translation).
    pub fn beginFetchPages(self: *AddressSpace) void {
        self.fetch_n = 0;
        self.fetch_many = false;
        self.fetch_map_n = 0;
        self.fetch_map_many = false;
        self.fetch_recording = true;
    }

    /// The virtual-to-physical pages `beginFetchPages` recorded, or null
    /// if there were more than fit. Call after `endFetchPages`.
    pub fn fetchMap(self: *const AddressSpace) ?[]const VPage {
        if (self.fetch_map_many) return null;
        return self.fetch_map[0..self.fetch_map_n];
    }

    fn recordFetchMap(self: *AddressSpace, va: u64, pa: u64) void {
        if (!self.fetch_recording or self.fetch_map_many) return;
        const m = VPage{ .va = va & ~(interp.Tlb.page_size - 1), .pa = pa & ~(interp.Tlb.page_size - 1) };
        for (self.fetch_map[0..self.fetch_map_n]) |e| if (e.va == m.va) return;
        if (self.fetch_map_n == fetch_rec_max) {
            self.fetch_map_many = true;
            return;
        }
        self.fetch_map[self.fetch_map_n] = m;
        self.fetch_map_n += 1;
    }

    /// What `beginFetchPages` recorded: the pages, or null if there were
    /// more than fit (the block is then dropped on any code write).
    pub fn endFetchPages(self: *AddressSpace) ?[]const u64 {
        self.fetch_recording = false;
        if (self.fetch_many) return null;
        return self.fetch_rec[0..self.fetch_n];
    }

    fn recordFetchPage(self: *AddressSpace, r: *const Region, page: usize) void {
        if (!self.fetch_recording or self.fetch_many) return;
        const key = codeKey(self.regionIndex(r), page);
        for (self.fetch_rec[0..self.fetch_n]) |k| if (k == key) return;
        if (self.fetch_n == fetch_rec_max) {
            self.fetch_many = true;
            return;
        }
        self.fetch_rec[self.fetch_n] = key;
        self.fetch_n += 1;
    }

    /// The physical address for `va`: through the MMU if there is one.
    pub fn translate(self: *AddressSpace, kind: AccessKind, va: u64, unpriv: bool) AccessError!u64 {
        const m = self.mmu orelse return va;
        return m.translate(m.ctx, va, kind, unpriv);
    }

    /// The interpreter's view of this space.
    pub fn memory(self: *AddressSpace) interp.Memory {
        return .{ .ctx = self, .load = memLoad, .store = memStore, .cmpxchg = memCmpxchg };
    }

    /// A compare-and-swap that is one to every other core's thread
    /// (`Env.parallel`): on RAM a host atomic on the bytes; elsewhere (a
    /// device, ROM, a misaligned one) a load and a store under the machine
    /// lock. The value read (zero-extended), as `cmpxchg` returns it.
    fn memCmpxchg(ctx: *anyopaque, addr: u64, info: interp.AccessInfo, expected: u64, new: u64) AccessError!u64 {
        const self: *AddressSpace = @ptrCast(@alignCast(ctx));
        const size = info.mem.size.bytes();
        const mask = sizeMask(size);
        // The store half of an AMO whose read took the lock (`memLoad`):
        // what was read is what the AMO computed from, so it stores
        // without reading the device again.
        if (info.rmw) if (self.rmw_hold) |held| if (held == addr) {
            defer self.releaseRmw();
            try memStore(ctx, addr, info, new);
            return expected & mask;
        };
        if (size <= 8 and addr % size == 0 and self.hubOf().hooks.items.len == 0) host: {
            const pa = self.translate(.write, addr, info.mem.unpriv) catch |e| {
                self.last_fault = .{ .kind = .write, .va = addr, .pa = null, .err = e };
                return e;
            };
            if (size > 1) if (self.mmu) |m| if (m.check) |c| c(m.ctx, pa, size, .write, info.mem.unpriv) catch |e| {
                self.last_fault = .{ .kind = .write, .va = addr, .pa = null, .err = e };
                return e;
            };
            const found = self.resolve(pa) orelse break :host;
            const r = found[0];
            if (r.kind != .ram) break :host;
            const off = found[1] - r.base;
            if (size > r.size - off) break :host;
            const b = r.kind.ram;
            r.materialize(off, size);
            const p = b[@intCast(off)..].ptr;
            const swap = info.mem.endian != builtin.cpu.arch.endian();
            switch (size) {
                inline 1, 2, 4, 8 => |n| {
                    const T = std.meta.Int(.unsigned, n * 8);
                    const want: T = @truncate(expected & mask);
                    const put: T = @truncate(new & mask);
                    const ptr: *T = @ptrCast(@alignCast(p));
                    const e = if (swap) @byteSwap(want) else want;
                    const got = @cmpxchgStrong(T, ptr, e, if (swap) @byteSwap(put) else put, .seq_cst, .seq_cst) orelse {
                        self.noteWrite(r, found[1], size);
                        return want;
                    };
                    return if (swap) @byteSwap(got) else got;
                },
                else => unreachable,
            }
        }
        if (self.mt) |m| m.lock();
        defer if (self.mt) |m| m.unlock();
        const old = try memLoad(ctx, addr, info);
        if (old == expected & mask) try memStore(ctx, addr, info, new);
        return old;
    }

    /// Is `va` RAM as the core would reach it now? Asked through the
    /// MMU's probe (`debugPa`), which records no fault and touches no
    /// page-table bit; a page it cannot say is taken as not RAM, and the
    /// access then goes the locked way, faulting as it would.
    fn isRam(self: *AddressSpace, va: u64) bool {
        const pa = self.debugPa(va) orelse return false;
        const found = self.resolve(pa) orelse return false;
        return found[0].kind == .ram;
    }

    /// The lock an AMO's read took (`memLoad`), let go: after its store,
    /// or by the engine after a block that never reached it.
    pub fn releaseRmw(self: *AddressSpace) void {
        if (self.rmw_hold == null) return;
        self.rmw_hold = null;
        self.mt.?.unlock();
    }

    /// A 128-bit host compare-and-swap at virtual `addr` (16-byte aligned,
    /// little-endian RAM): AArch64's STXP under `"schedule": "threads"`.
    /// True if it stored, false if memory held something else, null if it
    /// cannot be one host atomic (a translation fault, not RAM, a hook) --
    /// the caller then takes the ordinary path, which raises what is due.
    pub fn cmpxchg128(self: *AddressSpace, addr: u64, expected: u128, new: u128) ?bool {
        if (comptime !host_cas128) return null;
        if (addr % 16 != 0 or self.hubOf().hooks.items.len != 0) return null;
        const pa = self.translate(.write, addr, false) catch return null;
        if (self.mmu) |m| if (m.check) |c| c(m.ctx, pa, 16, .write, false) catch return null;
        const found = self.resolve(pa) orelse return null;
        const r = found[0];
        if (r.kind != .ram) return null;
        const off = found[1] - r.base;
        if (16 > r.size - off) return null;
        r.materialize(off, 16);
        const p: *u128 = @ptrCast(@alignCast(r.kind.ram[@intCast(off)..].ptr));
        const e = std.mem.nativeToLittle(u128, expected);
        if (@cmpxchgStrong(u128, p, e, std.mem.nativeToLittle(u128, new), .seq_cst, .seq_cst) != null) return false;
        self.noteWrite(r, found[1], 16);
        return true;
    }

    /// The host has a 128-bit compare-and-swap Zig's builtin will emit:
    /// AArch64 (LDXP/STXP or CASP), x86-64 with CMPXCHG16B (every x86-64
    /// CPU since 2008, but not the baseline target, which a release build
    /// may name -- there STXP takes the plain sequence).
    pub const host_cas128 = switch (builtin.cpu.arch) {
        .aarch64 => true,
        .x86_64 => std.Target.x86.featureSetHas(builtin.cpu.features, .cx16),
        else => false,
    };

    fn memLoad(ctx: *anyopaque, addr: u64, info: interp.AccessInfo) AccessError!u64 {
        const self: *AddressSpace = @ptrCast(@alignCast(ctx));
        // An AMO's read under threads, of something not RAM: the machine
        // lock stays held until its store (`memCmpxchg`), so a device is
        // read once and written once with no other core between, as QEMU's
        // MTTCG does an atomic it cannot do on host memory (with every
        // other vCPU stopped). RAM takes the host compare-and-swap loop.
        if (info.rmw) if (self.mt) |m| if (!self.isRam(addr)) {
            m.lock();
            const v = self.access(.read, addr, info.mem.size.bytes(), 0, .{
                .endian = info.mem.endian,
                .pc = info.pc,
                .signed = info.mem.signed,
                .unpriv = info.mem.unpriv,
            }) catch |e| {
                m.unlock();
                return e;
            };
            self.rmw_hold = addr;
            return v;
        };
        return self.access(.read, addr, info.mem.size.bytes(), 0, .{
            .endian = info.mem.endian,
            .pc = info.pc,
            .signed = info.mem.signed,
            .unpriv = info.mem.unpriv,
        });
    }

    fn memStore(ctx: *anyopaque, addr: u64, info: interp.AccessInfo, value: u64) AccessError!void {
        const self: *AddressSpace = @ptrCast(@alignCast(ctx));
        _ = try self.access(.write, addr, info.mem.size.bytes(), value, .{
            .endian = info.mem.endian,
            .pc = info.pc,
            .unpriv = info.mem.unpriv,
        });
    }

    /// Mark `[addr, addr+len)` of region `r` dirty, and notice a write over
    /// code. `addr` is already resolved into `r`.
    fn noteWrite(self: *AddressSpace, r: *Region, addr: u64, len: u64) void {
        if (len == 0) return;
        const last = @min(addr + len - 1, r.end() - 1);
        var p = r.pageOf(addr);
        const end_page = r.pageOf(last);
        while (p <= end_page) : (p += 1) {
            if (self.mt != null) {
                // Other cores' threads set bits in the same words.
                setAtomic(&r.dirty, p);
                setAtomic(&r.touched, p);
            } else {
                r.dirty.set(p);
                r.touched.set(p);
            }
            if (r.code.isSet(p)) self.noteCodeWrite(r, p);
        }
    }

    fn setAtomic(b: *std.DynamicBitSetUnmanaged, p: usize) void {
        const mask = @as(usize, 1) << @intCast(p % @bitSizeOf(usize));
        const w = &b.masks[p / @bitSizeOf(usize)];
        if (@atomicLoad(usize, w, .monotonic) & mask == 0) _ = @atomicRmw(usize, w, .Or, mask, .monotonic);
    }

    // -- one host thread per core (PLAN.md M32 SP-6 item 3) -----------------------

    /// Core `core`'s view of this space, for its own thread: the same
    /// regions, devices and hooks, its own TLB, MMU, fault and code-write
    /// records. Freed with `destroyView`, never `deinit` (the regions are
    /// this space's).
    pub fn makeView(self: *AddressSpace, gpa: Allocator, core: u8) Allocator.Error!*AddressSpace {
        const v = try gpa.create(AddressSpace);
        v.* = self.*;
        v.core = core;
        v.mmu = null;
        v.last_fault = null;
        v.code_written = false;
        v.written_n = 0;
        v.written_all = false;
        v.written_mine = true;
        v.own_written = .{};
        v.peer_written = @splat(.{});
        v.fetch_n = 0;
        v.fetch_many = false;
        v.fetch_map_n = 0;
        v.fetch_map_many = false;
        v.fetch_recording = false;
        v.last = 0;
        v.in_access_pc = null;
        v.last_phys = null;
        v.tlb = .{ .fill = tlbFill, .ctx = v, .recheck = tlbRecheck };
        // What every core shares is the hub's, reached through `hubOf`,
        // not copied: a copy of the hook list would miss the hooks added
        // after this, and point at freed memory once the hub's list grew;
        // a copy of the counters would count where nobody reads.
        v.hooks = .empty;
        v.stats = .{};
        v.rmw_hold = null;
        return v;
    }

    pub fn destroyView(v: *AddressSpace, gpa: Allocator) void {
        gpa.destroy(v);
    }

    /// Every region filled now, not as each page is first touched: a fill
    /// racing a store from another core's thread would undo it.
    pub fn materializeAll(self: *AddressSpace) void {
        for (self.regions.items) |*r| r.materialize(0, r.size);
    }

    /// At a block boundary, on the core's own thread with the machine lock
    /// held: what other threads asked of this view (`mt.Req`).
    pub fn mtService(self: *AddressSpace) void {
        const m = self.mt orelse return;
        const r = m.takeRequests(self.core);
        if (r == 0) return;
        if (r & mt.Req.tlb_flush != 0) self.tlb.flush();
        if (r & mt.Req.peer_written != 0) self.importPeerWritten(&m.hub.peer_written[self.core]);
        if (r & mt.Req.remote != 0) m.drainRemote(self.core);
    }

    /// No entry of this view's TLB (any privilege set) stores straight to
    /// the host page `host` any longer: it has become code. Called from
    /// another core's thread, so each flag is cleared with an atomic store
    /// the fast path's byte load sees (a store already past it completes,
    /// as on QEMU).
    pub fn revokeWrite(self: *AddressSpace, host: [*]u8) void {
        const t = &self.tlb;
        for (&t.entries) |*e| if (e.tag != interp.Tlb.no_tag and e.host == host) @atomicStore(bool, &e.write, false, .release);
        for (&t.saved) |*s| for (&s.entries) |*e| if (e.tag != interp.Tlb.no_tag and e.host == host) @atomicStore(bool, &e.write, false, .release);
    }

    /// The core making this access: this view's, or -- on the hub, which
    /// the devices hold -- the one holding the machine lock.
    pub fn accessor(self: *const AddressSpace) u8 {
        if (self.mt) |m| return m.hub.core;
        return self.core;
    }

    /// Forget which pages were written: from here on `touched` is what
    /// differs from the memory as it is now (the loaded image).
    pub fn clearTouched(self: *AddressSpace) void {
        for (self.regions.items) |*r| r.touched.unsetAll();
    }

    /// Start dirty tracking afresh (a snapshot tree's node was taken or
    /// restored): the next store through the fast path must mark its page.
    pub fn clearDirty(self: *AddressSpace) void {
        for (self.regions.items) |*r| r.dirty.unsetAll();
        self.tlb.flush();
    }

    /// Overwrite one whole page of a RAM or ROM region from a snapshot:
    /// not a guest access, but marked written (and a code page noticed) as
    /// a host write is.
    pub fn putPage(self: *AddressSpace, region: usize, page: usize, data: []const u8) error{BadPage}!void {
        if (region >= self.regions.items.len) return error.BadPage;
        const r = &self.regions.items[region];
        const b = r.bytes() orelse return error.BadPage;
        const off = page << PAGE_SHIFT;
        if (off >= b.len) return error.BadPage;
        const n = @min(PAGE_SIZE, b.len - off);
        if (data.len != n) return error.BadPage;
        r.materialize(off, n);
        @memcpy(b[off..][0..n], data);
        self.noteWrite(r, r.base + off, n);
    }

    /// Put one page of a RAM or ROM region back to the region's fill, as a
    /// freshly built machine has it. The caller overlays the image.
    pub fn resetPage(self: *AddressSpace, region: usize, page: usize) void {
        const data = self.pageBytes(region, page) orelse return;
        const r = &self.regions.items[region];
        @memset(data, r.fill);
        self.noteWrite(r, r.base + (page << PAGE_SHIFT), data.len);
    }

    /// The bytes of one page of a RAM or ROM region (the last may be short).
    pub fn pageBytes(self: *AddressSpace, region: usize, page: usize) ?[]u8 {
        const r = &self.regions.items[region];
        const b = r.bytes() orelse return null;
        const off = page << PAGE_SHIFT;
        if (off >= b.len) return null;
        const n = @min(PAGE_SIZE, b.len - off);
        r.materialize(off, n);
        return b[off..][0..n];
    }

    /// Forget which pages held code. The engine calls this when it flushes its
    /// block cache, since every page will be re-registered as it retranslates.
    /// With several cores only the running core's engine flushed: the pages
    /// the other engines still have blocks from stay marked.
    pub fn clearCodePages(self: *AddressSpace) void {
        for (self.regions.items) |*r| {
            if (r.code_core) |cc| {
                const own = &cc[self.core];
                if (own.bit_length != 0) own.unsetAll();
                r.code.unsetAll();
                for (cc) |*c| if (c.bit_length != 0) r.code.setUnion(c.*);
            } else r.code.unsetAll();
        }
        self.code_written = false;
        self.written_n = 0;
        self.written_all = false;
        self.tlb.flush(); // entries of former code pages may be writable again
    }

    // -- host-side access -------------------------------------------------------

    pub const HostError = error{ Unmapped, Straddle };

    /// Write bytes without it being a guest access: no hooks, ROM is
    /// writable, MMIO is not. What a loader uses to put an image in flash,
    /// and what data injection uses to change memory at a breakpoint.
    pub fn writeBytes(self: *AddressSpace, addr: u64, data: []const u8) HostError!void {
        const found = self.resolve(addr) orelse return HostError.Unmapped;
        const dst = try self.hostSlice(addr, data.len);
        @memcpy(dst, data);
        self.noteWrite(found[0], found[1], data.len);
    }

    /// A write ladybug makes on the guest's behalf: a peripheral's DMA or
    /// page erase, data injection. The bytes go in as `writeBytes` does,
    /// and the hooks are told (`Access.host`), so a watchpoint, the
    /// debugger's store log and the binary trace do not miss a change to
    /// memory that no guest instruction made.
    pub fn writeBytesHooked(self: *AddressSpace, addr: u64, data: []const u8) HostError!void {
        try self.writeBytes(addr, data);
        self.notifyHost(addr, data.len);
    }

    /// `fillBytes`, told to the hooks as `writeBytesHooked` is.
    pub fn fillBytesHooked(self: *AddressSpace, addr: u64, value: u8, len: u64) HostError!void {
        try self.fillBytes(addr, value, len);
        self.notifyHost(addr, len);
    }

    /// Tell the hooks about bytes already written on the guest's behalf
    /// (a caller that wrote them itself, byte by byte).
    pub fn notifyHostWrite(self: *AddressSpace, addr: u64, len: u64) void {
        self.notifyHost(addr, len);
    }

    fn notifyHost(self: *AddressSpace, addr: u64, len: u64) void {
        const hooks = &self.hubOf().hooks;
        if (hooks.items.len == 0 or len == 0) return;
        const land = self.landing(addr, 1);
        const a = Access{
            .kind = .write,
            .phase = .after,
            .addr = addr,
            .size = @intCast(@min(len, 8)),
            .value = self.peek(addr, @intCast(@min(len, 8))),
            // Underneath a guest access (a flash controller programming
            // what the guest stored), that instruction is responsible.
            .pc = self.in_access_pc orelse 0,
            .pa = land.pa,
            // A host write is to physical memory: say so, so that behind an
            // MMU a recorder still knows what the bytes landed on.
            .phys = land.pa,
            .pa_size = len,
            .host = true,
            .aliased = land.pa != addr,
        };
        for (hooks.items) |h| {
            if (!h.covers(a)) continue;
            _ = h.func(h.ctx, a);
        }
    }

    pub fn readBytes(self: *AddressSpace, addr: u64, buf: []u8) HostError!void {
        @memcpy(buf, try self.hostSlice(addr, buf.len));
    }

    /// The physical address a debugger or a script means by `va`: through
    /// the MMU as the core would read it now, or `va` itself without one.
    /// Asked through `Mmu.probe`, so no fault is recorded (the walk may
    /// fill the core's TLB, which a TLB is always allowed to do). Null when
    /// the current mapping does not let the core read it.
    pub fn debugPa(self: *AddressSpace, va: u64) ?u64 {
        const m = self.mmu orelse return va;
        if (m.identity) return va;
        const probe = m.probe orelse return null;
        const page = probe(m.ctx, va & ~@as(u64, 0xfff), .read) orelse return null;
        return page | (va & 0xfff);
    }

    /// `readBytes` at a virtual address, a page at a time (`debugPa`).
    pub fn readVirtual(self: *AddressSpace, va: u64, buf: []u8) HostError!void {
        var i: usize = 0;
        while (i < buf.len) {
            const at = va + i;
            const n = @min(buf.len - i, 0x1000 - @as(usize, @intCast(at & 0xfff)));
            const pa = self.debugPa(at) orelse return HostError.Unmapped;
            try self.readBytes(pa, buf[i..][0..n]);
            i += n;
        }
    }

    /// `writeBytes` at a virtual address, a page at a time (`debugPa`).
    pub fn writeVirtual(self: *AddressSpace, va: u64, data: []const u8) HostError!void {
        var i: usize = 0;
        while (i < data.len) {
            const at = va + i;
            const n = @min(data.len - i, 0x1000 - @as(usize, @intCast(at & 0xfff)));
            const pa = self.debugPa(at) orelse return HostError.Unmapped;
            try self.writeBytes(pa, data[i..][0..n]);
            i += n;
        }
    }

    /// Zero `[addr, addr+len)` in backing memory, without allocating a buffer
    /// the size of the range. What a loader uses for `.bss`: a bad segment is
    /// rejected by the bounds check before a single byte is touched.
    pub fn zeroBytes(self: *AddressSpace, addr: u64, len: u64) HostError!void {
        return self.fillBytes(addr, 0, len);
    }

    /// Set `[addr, addr+len)` to `value` in backing memory (a flash erase).
    pub fn fillBytes(self: *AddressSpace, addr: u64, value: u8, len: u64) HostError!void {
        if (len == 0) return;
        const n = std.math.cast(usize, len) orelse return HostError.Straddle;
        const found = self.resolve(addr) orelse return HostError.Unmapped;
        const dst = try self.hostSlice(addr, n);
        @memset(dst, value);
        self.noteWrite(found[0], found[1], n);
    }

    /// Borrow backing bytes for `[addr, addr+len)`, following aliases.
    pub fn hostSlice(self: *AddressSpace, addr: u64, len: usize) HostError![]u8 {
        const found = self.resolve(addr) orelse return HostError.Unmapped;
        const b = found[0].bytes() orelse return HostError.Unmapped;
        const off = found[1] - found[0].base;
        if (len > b.len - off) return HostError.Straddle;
        found[0].materialize(off, len);
        return b[@intCast(off)..][0..len];
    }

    // -- snapshots ---------------------------------------------------------------

    /// Capture every RAM and ROM byte, and start tracking writes from here.
    ///
    /// The capture is a full copy, paid once. What makes restore cheap is the
    /// dirty bits: only pages written since the capture are copied back, so a
    /// fuzz input that touches a stack and a few globals restores in a few
    /// page copies whatever the size of RAM. See PLAN.md for why this rather
    /// than copy-on-write.
    pub fn snapshot(self: *AddressSpace, gpa: Allocator) Allocator.Error!Snapshot {
        var images = try gpa.alloc([]u8, self.regions.items.len);
        var filled: usize = 0;
        errdefer {
            for (images[0..filled]) |img| gpa.free(img);
            gpa.free(images);
        }
        for (self.regions.items, 0..) |*r, i| {
            if (r.bytes()) |b| r.materialize(0, b.len);
            images[i] = try gpa.dupe(u8, r.bytes() orelse &.{});
            filled = i + 1;
        }
        for (self.regions.items) |*r| r.dirty.unsetAll();
        self.tlb.flush(); // the next store through an entry must mark its page dirty
        return .{ .gpa = gpa, .images = images, .region_count = self.regions.items.len };
    }

    pub const RestoreError = error{
        /// The snapshot was taken of a space with a different region list.
        LayoutChanged,
    };

    /// Put back every page written since `snap` was taken (or since the last
    /// restore), and clear the dirty bits. Returns how many pages were copied.
    pub fn restore(self: *AddressSpace, snap: *const Snapshot) RestoreError!usize {
        if (snap.region_count != self.regions.items.len) return RestoreError.LayoutChanged;
        for (self.regions.items, 0..) |r, i| {
            if (snap.images[i].len != (if (r.bytes()) |b| b.len else 0)) return RestoreError.LayoutChanged;
        }
        var copied: usize = 0;
        for (self.regions.items, 0..) |*r, i| {
            // `filled` is left alone: `snapshot` materialised every page of
            // the region, so every page is filled by now and stays so.
            const b = r.bytes() orelse continue;
            var it = r.dirty.iterator(.{});
            while (it.next()) |p| {
                const off = p << PAGE_SHIFT;
                const len = @min(PAGE_SIZE, b.len - off);
                @memcpy(b[off..][0..len], snap.images[i][off..][0..len]);
                // Only a restored page that held code can have made a cached
                // block stale. Flushing on every restore would throw the
                // whole cache away between fuzz inputs.
                if (r.code.isSet(p)) self.noteCodeWrite(r, p);
                copied += 1;
            }
            r.dirty.unsetAll();
        }
        self.tlb.flush(); // as after `snapshot`
        return copied;
    }

    pub fn regionNamed(self: *AddressSpace, name: []const u8) ?*Region {
        for (self.regions.items) |*r| {
            if (std.mem.eql(u8, r.name, name)) return r;
        }
        return null;
    }
};

/// Every RAM and ROM byte at one moment. Restore it with
/// `AddressSpace.restore`, into the same space it was taken from.
pub const Snapshot = struct {
    gpa: Allocator,
    /// One per region, in region order; empty for MMIO and aliases.
    images: [][]u8,
    region_count: usize,

    pub fn deinit(self: *Snapshot) void {
        for (self.images) |img| self.gpa.free(img);
        self.gpa.free(self.images);
        self.* = undefined;
    }
};

pub fn sizeMask(size: u8) u64 {
    return if (size >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size * 8)) - 1;
}

fn readValue(bytes: []const u8, endian: Endian) u64 {
    var v: u64 = 0;
    for (0..bytes.len) |i| {
        const b: u64 = bytes[if (endian == .little) i else bytes.len - 1 - i];
        v |= b << @intCast(i * 8);
    }
    return v;
}

fn writeValue(bytes: []u8, value: u64, endian: Endian) void {
    for (0..bytes.len) |i| {
        const b: u8 = @truncate(value >> @intCast(i * 8));
        bytes[if (endian == .little) i else bytes.len - 1 - i] = b;
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "ram round-trips in either endianness" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);

    try s.store(0x2000_0000, 4, .little, 0x1122_3344);
    try testing.expectEqual(0x1122_3344, try s.load(0x2000_0000, 4, .little));
    // The same bytes, read big-endian, are the other way round.
    try testing.expectEqual(0x4433_2211, try s.load(0x2000_0000, 4, .big));
    try testing.expectEqual(0x44, try s.load(0x2000_0000, 1, .little));
    try testing.expectEqual(0x3344, try s.load(0x2000_0000, 2, .little));
}

test "64- and 128-bit guest accesses through the interpreter, in either byte order" {
    const Block = @import("../ir/block.zig").Block;
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);
    var state: [48]u8 = @splat(0);
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const q = try b.addGlobal("q", .v128, 0);
    const x = try b.addGlobal("x", .i64, 16);
    const y = try b.addGlobal("y", .i64, 24);
    const z = try b.addGlobal("z", .v128, 32);
    const at = try b.constant(.i32, 0x2000_0010);
    try b.mov(.v128, q, try b.constantV128(0x0f0e0d0c0b0a0908_0706050403020100));
    try b.guestStore(.v128, at, q, .{ .size = .o });
    try b.guestLoad(.i64, x, at, .{ .size = .q });
    try b.guestLoad(.i64, y, try b.constant(.i32, 0x2000_0018), .{ .size = .q, .endian = .big });
    try b.guestLoad(.v128, z, at, .{ .size = .o, .endian = .big });
    try b.exitTb(0);
    try b.verify();
    var scratch: [16]u64 = undefined;
    var env = interp.Env{ .state = &state, .memory = s.memory() };
    _ = try interp.run(&b, &env, &scratch);
    try testing.expectEqual(0x0706050403020100, std.mem.readInt(u64, state[16..24], .little));
    try testing.expectEqual(0x08090a0b0c0d0e0f, std.mem.readInt(u64, state[24..32], .little));
    // Big-endian 128 bits: byte 0 is the most significant.
    try testing.expectEqual(0x0001020304050607_08090a0b0c0d0e0f, std.mem.readInt(u128, state[32..48], .little));
    // A 128-bit access that needs alignment faults when it is not aligned.
    var c = Block.init(testing.allocator);
    defer c.deinit();
    const w = try c.newTemp(.v128);
    try c.guestLoad(.v128, w, try c.constant(.i32, 0x2000_0008), .{ .size = .o, .align_required = true });
    try c.exitTb(0);
    try testing.expect((try interp.run(&c, &env, &scratch)) == .mem_fault);
    // A 128-bit load whose second half is unmapped reports that half.
    s.policy = .fault;
    var d = Block.init(testing.allocator);
    defer d.deinit();
    const w2 = try d.newTemp(.v128);
    try d.guestLoad(.v128, w2, try d.constant(.i32, 0x2000_0ff8), .{ .size = .o });
    try d.exitTb(0);
    const ex = try interp.run(&d, &env, &scratch);
    try testing.expectEqual(0x2000_1000, ex.mem_fault.addr);
}

test "a large region's fill appears page by page, on every path" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    // 4 MiB of erased flash: mapped, filled only where touched.
    try s.addMemory("flash", 0x0800_0000, 4 << 20, 0xff, true);
    try s.addRam("sram", 0x2000_0000, 1 << 20);
    const r = &s.regions.items[0];
    try testing.expect(r.mapped and r.lazy_fill != null);
    try testing.expectEqual(0, r.filled.count());
    // A guest read sees the fill.
    try testing.expectEqual(0xffff_ffff, try s.load(0x0810_0000, 4, .little));
    try testing.expectEqual(1, r.filled.count());
    // An image write fills the rest of its page first.
    try s.writeBytes(0x0800_0002, &.{ 1, 2 });
    try testing.expectEqual(0x0201_ffff, try s.load(0x0800_0000, 4, .little));
    try testing.expectEqual(0xffff_ffff, try s.load(0x0800_0ffc, 4, .little));
    // A host read of untouched pages, across a page boundary.
    var buf: [8]u8 = undefined;
    try s.readBytes(0x0830_0ffc, &buf);
    try testing.expectEqualSlices(u8, &(.{0xff} ** 8), &buf);
    // Zero-filled RAM needs nothing.
    try testing.expectEqual(0, try s.load(0x2008_0000, 4, .little));
    // A snapshot has every byte, fill included.
    var snap = try s.snapshot(testing.allocator);
    defer snap.deinit();
    try testing.expectEqual(0xff, snap.images[0][3 << 20]);
    try testing.expectEqual(r.filled.bit_length, r.filled.count());
}

test "the fast memory path maps whole RAM and ROM pages, and nothing that must be watched" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x4000);
    try s.addRom("flash", 0x0800_0000, 0x4000);
    try s.addAlias("boot", 0, 0x4000, 0x0800_0000);
    try s.addRam("tiny", 0x3000_0000, 0x800); // smaller than a page
    const tlb = s.tlbPtr();
    // RAM: readable and writable, the host pointer at the page.
    const ram = tlb.fill(tlb.ctx, 0x2000_1234).?;
    try testing.expect(ram.read and ram.write and ram.first_write);
    try testing.expectEqual(0x2000_1234 >> interp.Tlb.page_shift, ram.tag);
    try s.store(0x2000_1000, 4, .little, 0x1122_3344);
    try testing.expectEqual(0x44, ram.host[0]);
    // ROM: read-only; through the alias, the same bytes.
    const rom = tlb.fill(tlb.ctx, 0x0800_2000).?;
    try testing.expect(rom.read and !rom.write);
    const via = tlb.fill(tlb.ctx, 0x2000).?;
    try testing.expect(via.host == rom.host and via.tag == 2);
    // A region smaller than a page: never.
    try testing.expect(tlb.fill(tlb.ctx, 0x3000_0100) == null);
    // A region whose base is not 4 KiB aligned: its pages are not the
    // TLB's, so none of it is mapped (proofreader round 13).
    try s.addRam("odd", 0x4000_0800, 0x4000);
    try testing.expect(tlb.fill(tlb.ctx, 0x4000_1000) == null);
    try testing.expect(tlb.fill(tlb.ctx, 0x4000_2000) == null);
    // A page that holds code is not writable, and marking it flushes.
    tlb.miss(0x2000_2000);
    try testing.expect(tlb.slot(0x2000_2000).tag != interp.Tlb.no_tag);
    _ = try s.fetch(0x2000_2010, 2, .little);
    try testing.expect(tlb.slot(0x2000_2000).tag == interp.Tlb.no_tag);
    try testing.expect(!tlb.fill(tlb.ctx, 0x2000_2000).?.write);
    // A snapshot and a restore flush (dirty tracking starts over).
    tlb.miss(0x2000_0000);
    var snap = try s.snapshot(testing.allocator);
    defer snap.deinit();
    try testing.expect(tlb.slot(0x2000_0000).tag == interp.Tlb.no_tag);
    tlb.miss(0x2000_0000);
    _ = try s.restore(&snap);
    try testing.expect(tlb.slot(0x2000_0000).tag == interp.Tlb.no_tag);
    // A hook must see every access: nothing is mapped while one exists.
    const H = struct {
        fn f(_: ?*anyopaque, _: Access) ?u64 {
            return null;
        }
    };
    tlb.miss(0x2000_0000);
    try s.addHook(.{ .func = H.f });
    try testing.expect(tlb.slot(0x2000_0000).tag == interp.Tlb.no_tag);
    try testing.expect(tlb.fill(tlb.ctx, 0x2000_0000) == null);
}

test "rom rejects guest writes but takes an image" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRom("flash", 0, 0x1000);

    // Erased flash reads as ones.
    try testing.expectEqual(0xffff_ffff, try s.load(0, 4, .little));
    try testing.expectError(AccessError.ReadOnly, s.store(0, 4, .little, 0));
    try s.writeBytes(0, &.{ 0x78, 0x56, 0x34, 0x12 });
    try testing.expectEqual(0x1234_5678, try s.load(0, 4, .little));
}

test "an alias reads through to its target" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRom("flash", 0x0800_0000, 0x1000);
    try s.addAlias("boot", 0, 0x1000, 0x0800_0000);
    try s.writeBytes(0x0800_0010, &.{0xab});
    try testing.expectEqual(0xab, try s.load(0x10, 1, .little));
    // And so does the host-side view.
    var b: [1]u8 = undefined;
    try s.readBytes(0x10, &b);
    try testing.expectEqual(0xab, b[0]);
}

test "overlapping or wrapping regions are refused" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("a", 0x1000, 0x1000);
    try testing.expectError(AddressSpace.MapError.Overlap, s.addRam("b", 0x1800, 0x1000));
    try testing.expectError(AddressSpace.MapError.BadRange, s.addRam("c", 0x9000, 0));
    try testing.expectError(AddressSpace.MapError.BadRange, s.addRam("w", std.math.maxInt(u64) - 0xff, 0x1000));
    try testing.expectError(AddressSpace.MapError.BadRange, s.addAlias("x", 0x10_0000, 0x1000, std.math.maxInt(u64) - 0x10));
    try s.addRam("d", 0x2000, 0x1000);
}

test "an access across a region edge is an error, not a guess" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("a", 0x1000, 0x1000);
    try testing.expectError(AccessError.Straddle, s.load(0x1ffe, 4, .little));
}

const TestDevice = struct {
    last_write: u64 = 0,
    last_offset: u64 = 0,
    fn read(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = ctx;
        _ = size;
        return 0xa000 + offset;
    }
    fn write(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self: *TestDevice = @ptrCast(@alignCast(ctx));
        self.last_write = value;
        self.last_offset = offset;
    }
    fn device(self: *TestDevice) Device {
        return .{ .ctx = self, .read = read, .write = write };
    }
};

test "mmio dispatches with region-relative offsets and logical values" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    var dev = TestDevice{};
    try s.addMmio("uart", 0x4000_c000, 0x1000, dev.device());

    try testing.expectEqual(0xa004, try s.load(0x4000_c004, 4, .little));
    // A big-endian store hands the device the value, not swapped bytes.
    try s.store(0x4000_c008, 4, .big, 0x41);
    try testing.expectEqual(0x41, dev.last_write);
    try testing.expectEqual(8, dev.last_offset);
}

test "unmapped accesses follow the policy" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();

    // log: zero, counted.
    try testing.expectEqual(0, try s.load(0x5000_0000, 4, .little));
    try s.store(0x5000_0000, 4, .little, 1);
    try testing.expectEqual(1, s.stats.unmapped_reads);
    try testing.expectEqual(1, s.stats.unmapped_writes);

    s.policy = .fault;
    try testing.expectError(AccessError.Unmapped, s.load(0x5000_0000, 4, .little));

    // fuzz: reads come from the input, in order, until it runs out.
    s.policy = .fuzz;
    s.input.reset(&.{ 0x01, 0x02, 0x03 });
    try testing.expectEqual(0x0201, try s.load(0x5000_0000, 2, .little));
    try testing.expectEqual(0x03, try s.load(0x5000_0000, 1, .little));
    try testing.expect(!s.input.exhausted);
    try testing.expectError(AccessError.InputExhausted, s.load(0x5000_0000, 1, .little));
    try testing.expect(s.input.exhausted);

    // A typed input (PLAN.md M33 FT-5): unmapped reads take its default
    // record only; a device's named record is beside it, unread.
    const typed = "LBS1" ++ "\x03dev\x01\x03\x00\xaa\xbb\xcc" ++ "\x00\x00\x02\x00\x34\x12";
    s.input.setFuzz(typed);
    try testing.expect(s.input.given());
    try testing.expectEqual(0x1234, try s.load(0x5000_0000, 2, .little));
    try testing.expectError(AccessError.InputExhausted, s.load(0x5000_0000, 1, .little));
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc }, s.input.named("dev").?.data);
    try testing.expect(s.input.named("other") == null);
    // A plain one: all of it, and no named records.
    s.input.setFuzz(&.{ 0x07, 0x08 });
    try testing.expectEqual(0x0807, try s.load(0x5000_0000, 2, .little));
    try testing.expect(s.input.named("dev") == null);
    s.input.reset(&.{});
    try testing.expect(!s.input.given());

    // Whatever the policy, fetching from nowhere is fatal.
    s.policy = .log;
    try testing.expectError(AccessError.Unmapped, s.fetch(0x5000_0000, 2, .little));
}

test "an MMIO model's value wider than its access is cut to the access (PLAN.md M33 FT-13)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    var m = mmio_model.Registry.init(testing.allocator);
    defer m.deinit();
    s.policy = .fuzz;
    s.models = &m;
    // 7 bits shifted by 2 reach bit 8: a byte read sees bits 0..7 only.
    try m.put(.{ .pc = 0, .addr = 0x4000_0000 }, .{ .bitextract = .{ .bits = 7, .shift = 2 } });
    s.input.reset(&.{ 0xff, 0xff });
    try testing.expectEqual(0xfc, try s.load(0x4000_0000, 1, .little));
    try testing.expectEqual(0x1fc, try s.load(0x4000_0000, 2, .little));
}

test "a passthrough read gets the bytes its own address holds, in either byte order (PLAN.md M33 FT-13)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    var m = mmio_model.Registry.init(testing.allocator);
    defer m.deinit();
    s.policy = .fuzz;
    s.models = &m;
    for ([_]u64{ 0x4000_0000, 0x4000_0001, 0x4000_0002, 0x4000_0003 }) |a| try m.put(.{ .pc = 0, .addr = a }, .passthrough);
    for ([_]Endian{ .big, .little }) |e| {
        try s.store(0x4000_0000, 4, e, 0x1122_3344);
        // A word read back whole, and a byte and a halfword at an offset:
        // big-endian, the byte at the word's address is its top (MIPS's
        // `sw` then `lbu`); little-endian, its bottom.
        try testing.expectEqual(0x1122_3344, try s.load(0x4000_0000, 4, e));
        try testing.expectEqual(@as(u64, if (e == .big) 0x11 else 0x44), try s.load(0x4000_0000, 1, e));
        try testing.expectEqual(@as(u64, if (e == .big) 0x44 else 0x11), try s.load(0x4000_0003, 1, e));
        try testing.expectEqual(@as(u64, if (e == .big) 0x3344 else 0x1122), try s.load(0x4000_0002, 2, e));
        // A byte stored into the word is in the next word read.
        try s.store(0x4000_0001, 1, e, 0xaa);
        try testing.expectEqual(@as(u64, if (e == .big) 0x11aa_3344 else 0x1122_aa44), try s.load(0x4000_0000, 4, e));
    }
}

test "hooks see each access before and after, and can inject a read" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);

    const Log = struct {
        var before: u32 = 0;
        var after: u32 = 0;
        var last_after: Access = undefined;
        fn hook(ctx: ?*anyopaque, a: Access) ?u64 {
            _ = ctx;
            switch (a.phase) {
                .before => {
                    before += 1;
                    if (a.kind == .read and a.addr == 0x2000_0010) return 0xdead_beef;
                },
                .after => {
                    after += 1;
                    last_after = a;
                },
            }
            return null;
        }
    };
    Log.before = 0;
    Log.after = 0;
    try s.addHook(.{ .func = Log.hook });

    try s.store(0x2000_0010, 4, .little, 7);
    try testing.expectEqual(0xdead_beef, try s.load(0x2000_0010, 4, .little));
    // The store really landed; only the hooked address reads differently.
    var raw: [4]u8 = undefined;
    try s.readBytes(0x2000_0010, &raw);
    try testing.expectEqual(7, std.mem.readInt(u32, &raw, .little));

    // The after phase carries the value the guest actually got.
    _ = try s.access(.read, 0x2000_0010, 4, 0, .{ .pc = 0x800, .signed = true });
    try testing.expectEqual(0xdead_beef, Log.last_after.value);
    try testing.expectEqual(0x800, Log.last_after.pc);
    try testing.expect(Log.last_after.signed);
    try testing.expectEqual(3, Log.before);
    try testing.expectEqual(3, Log.after);
}

test "writes mark pages dirty, and a write to code is noticed" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x4000);
    const r = s.regionNamed("sram").?;

    try s.store(0x2000_1ffe, 4, .little, 0);
    // A store straddling a page boundary dirties both pages.
    try testing.expect(r.dirty.isSet(1));
    try testing.expect(r.dirty.isSet(2));
    try testing.expect(!r.dirty.isSet(0));

    _ = try s.fetch(0x2000_3000, 2, .little);
    try testing.expect(!s.code_written);
    try s.store(0x2000_3004, 4, .little, 0);
    try testing.expect(s.code_written);
    s.clearCodePages();
    try testing.expect(!s.code_written);
}

test "a code write reaches the other core's engine once, and does not come back" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    s.cores = 2;
    try s.addRam("sram", 0x2000_0000, 0x4000);
    _ = try s.fetch(0x2000_3000, 2, .little);
    // Core 0 writes the code page: its engine drops it, core 1's is told.
    s.switchCore(0);
    try s.store(0x2000_3004, 4, .little, 0);
    try testing.expectEqual(1, s.takeWrittenCode().?.len);
    try testing.expectEqual(1, s.peer_written[1].n);
    // Core 1's engine drops it at its turn, and tells core 0 nothing.
    s.switchCore(1);
    try testing.expect(s.code_written);
    try testing.expectEqual(1, s.takeWrittenCode().?.len);
    try testing.expectEqual(0, s.peer_written[0].n);
    s.switchCore(0);
    try testing.expect(!s.code_written);
    // A write of core 1's own (the page translated again) does go to core 0.
    _ = try s.fetch(0x2000_3000, 2, .little);
    s.switchCore(1);
    try s.store(0x2000_3008, 4, .little, 0);
    _ = s.takeWrittenCode();
    try testing.expectEqual(1, s.peer_written[0].n);
}

test "one core's flush or drop leaves marked the pages another core runs code from" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x4000);
    try s.setCores(2);
    // Both cores translate from page 3; core 0 also from page 2.
    s.switchCore(0);
    _ = try s.fetch(0x2000_3000, 2, .little);
    _ = try s.fetch(0x2000_2000, 2, .little);
    s.switchCore(1);
    _ = try s.fetch(0x2000_3000, 2, .little);
    // Core 1's engine flushes: core 0's pages stay code, so its write is seen.
    s.clearCodePages();
    s.switchCore(0);
    try s.store(0x2000_3004, 4, .little, 0);
    try testing.expect(s.code_written);
    // Core 0's engine drops page 3 (it had blocks there).
    try testing.expectEqual(1, s.takeWrittenCode().?.len);
    try testing.expect(s.written_mine);
    const r = s.regionNamed("sram").?;
    try testing.expect(!r.code.isSet(3));
    try testing.expect(r.code.isSet(2));
    // Core 1 translates page 2 again, core 0 flushes: page 2 stays code.
    s.switchCore(1);
    _ = try s.fetch(0x2000_2000, 2, .little);
    s.switchCore(0);
    s.clearCodePages();
    try testing.expect(r.code.isSet(2));
    s.switchCore(0);
    try s.store(0x2000_2000, 4, .little, 0);
    try testing.expect(s.code_written);
    // Core 0 flushed, so page 2's blocks are core 1's alone: core 0's
    // engine has nothing to scan for.
    _ = s.takeWrittenCode();
    try testing.expect(!s.written_mine);
}

test "a host write dirties every page it covers, and notices code" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0, 0x5000);
    const r = s.regionNamed("sram").?;
    _ = try s.fetch(0x2800, 2, .little);

    var big: [0x3000]u8 = @splat(0xaa);
    try s.writeBytes(0x800, &big);
    // Pages 0 through 3 -- including the two in the middle.
    for (0..4) |p| try testing.expect(r.dirty.isSet(p));
    try testing.expect(!r.dirty.isSet(4));
    try testing.expect(s.code_written);
}

test "restore puts back exactly the pages written since the snapshot" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x10000);
    try s.store(0x2000_0000, 4, .little, 0x1111);

    var snap = try s.snapshot(testing.allocator);
    defer snap.deinit();

    try s.store(0x2000_0000, 4, .little, 0x2222);
    try s.store(0x2000_8004, 4, .little, 0x3333);
    try testing.expectEqual(2, try s.restore(&snap));
    try testing.expectEqual(0x1111, try s.load(0x2000_0000, 4, .little));
    try testing.expectEqual(0, try s.load(0x2000_8004, 4, .little));

    // Nothing written since, so nothing to copy -- the property a fuzzer's
    // restore loop depends on.
    try testing.expectEqual(0, try s.restore(&snap));

    // And it can be restored again and again.
    try s.store(0x2000_0000, 4, .little, 0x4444);
    try testing.expectEqual(1, try s.restore(&snap));
    try testing.expectEqual(0x1111, try s.load(0x2000_0000, 4, .little));
}

test "restoring data pages does not throw away translated code" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0, 0x4000);
    _ = try s.fetch(0x0, 2, .little);
    var snap = try s.snapshot(testing.allocator);
    defer snap.deinit();

    try s.store(0x3000, 4, .little, 1);
    _ = try s.restore(&snap);
    try testing.expect(!s.code_written);

    try s.store(0x0, 2, .little, 1);
    s.code_written = false;
    _ = try s.restore(&snap);
    try testing.expect(s.code_written);
}

test "a snapshot refuses a space whose layout changed" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("a", 0, 0x1000);
    var snap = try s.snapshot(testing.allocator);
    defer snap.deinit();
    try s.addRam("b", 0x1000, 0x1000);
    try testing.expectError(AddressSpace.RestoreError.LayoutChanged, s.restore(&snap));
}

test "threads: a page fetched as code stops taking stores through another core's TLB at once (PLAN.md M32 SP-6)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x4000);
    s.cores = 2;
    var sh = mt.Shared.init(testing.io, testing.allocator, 2, &s);
    defer sh.deinit();
    s.materializeAll();
    s.mt = &sh;
    defer s.mt = null;
    const v0 = try s.makeView(testing.allocator, 0);
    defer v0.destroyView(testing.allocator);
    const v1 = try s.makeView(testing.allocator, 1);
    defer v1.destroyView(testing.allocator);
    sh.views[0] = v0;
    sh.views[1] = v1;
    v1.tlb.miss(0x1000);
    v1.tlb.miss(0x2000);
    try testing.expect(v1.tlb.slot(0x1000).write);
    // Core 0 translates code at 0x1000: core 1's entry for that page (and
    // only that page) goes read-only, before core 1's next boundary.
    _ = try v0.fetch(0x1000, 4, .little);
    try testing.expect(!v1.tlb.slot(0x1000).write);
    try testing.expect(v1.tlb.slot(0x1000).read);
    try testing.expect(v1.tlb.slot(0x2000).write);
}

test "threads: the views share the hub's hooks and counters, a hook added after them included (PLAN.md M32 SP-6 item 3)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x4000);
    s.cores = 2;
    s.policy = .log;
    var sh = mt.Shared.init(testing.io, testing.allocator, 2, &s);
    defer sh.deinit();
    s.materializeAll();
    s.mt = &sh;
    defer s.mt = null;
    const v0 = try s.makeView(testing.allocator, 0);
    defer v0.destroyView(testing.allocator);
    const v1 = try s.makeView(testing.allocator, 1);
    defer v1.destroyView(testing.allocator);
    sh.views[0] = v0;
    sh.views[1] = v1;
    // Enough hooks that the hub's list moves: a view holding a copy of it
    // would call through freed memory, and would never see these.
    const Count = struct {
        fn f(ctx: ?*anyopaque, a: Access) ?u64 {
            if (a.phase == .before) @as(*u32, @ptrCast(@alignCast(ctx.?))).* += 1;
            return null;
        }
    };
    var calls: [9]u32 = @splat(0);
    for (&calls) |*c| try s.addHook(.{ .ctx = c, .func = Count.f });
    // Every view was asked to drop its fast-path entries.
    try testing.expect(sh.takeRequests(1) & mt.Req.tlb_flush != 0);
    _ = try v1.load(0x100, 4, .little);
    for (calls) |c| try testing.expectEqual(1, c);
    // An unmapped access by either core counts on the hub, the
    // machine's counters.
    _ = try v0.load(0x9000, 4, .little);
    try v1.store(0x9000, 4, .little, 1);
    try testing.expectEqual(1, s.stats.unmapped_reads);
    try testing.expectEqual(1, s.stats.unmapped_writes);
    try testing.expect(!mt.Shared.held());
}

test "threads: an AMO's read of a device is its one read, and its store follows under the same hold (PLAN.md M32 SP-6 item 3)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    const Dev = struct {
        reads: u32 = 0,
        writes: u32 = 0,
        last: u64 = 0,
        fn read(ctx: *anyopaque, _: u64, _: u8) u64 {
            const d: *@This() = @ptrCast(@alignCast(ctx));
            d.reads += 1;
            // A FIFO: each read pops, and the next reads another value.
            return d.reads * 10;
        }
        fn write(ctx: *anyopaque, _: u64, _: u8, v: u64) void {
            const d: *@This() = @ptrCast(@alignCast(ctx));
            d.writes += 1;
            d.last = v;
        }
    };
    var dev = Dev{};
    try s.addMmio("fifo", 0x2000, 0x100, .{ .ctx = &dev, .read = Dev.read, .write = Dev.write });
    s.cores = 2;
    var sh = mt.Shared.init(testing.io, testing.allocator, 2, &s);
    defer sh.deinit();
    s.materializeAll();
    s.mt = &sh;
    defer s.mt = null;
    const v = try s.makeView(testing.allocator, 0);
    defer v.destroyView(testing.allocator);
    sh.views[0] = v;
    const mem = v.memory();
    const info = interp.AccessInfo{ .pc = 0, .mem = .{ .size = .l }, .rmw = true };
    // The lifted AMO: read, add 1, compare-and-swap what was read.
    const old = try mem.load(mem.ctx, 0x2000, info);
    try testing.expect(mt.Shared.held());
    const got = try mem.cmpxchg.?(mem.ctx, 0x2000, info, old, old + 1);
    try testing.expectEqual(old, got);
    try testing.expectEqual(1, dev.reads);
    try testing.expectEqual(1, dev.writes);
    try testing.expectEqual(11, dev.last);
    try testing.expect(!mt.Shared.held());
    try testing.expectEqual(null, v.rmw_hold);
    // On RAM it is the host compare-and-swap, with no hold.
    try s.writeBytes(0x100, &.{ 5, 0, 0, 0 });
    const r = try mem.load(mem.ctx, 0x100, info);
    try testing.expect(!mt.Shared.held());
    try testing.expectEqual(5, try mem.cmpxchg.?(mem.ctx, 0x100, info, r, r + 1));
    var b: [4]u8 = undefined;
    try s.readBytes(0x100, &b);
    try testing.expectEqual(6, b[0]);
}

test "threads: STXP's 128-bit compare-and-swap stores both doublewords or neither" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    try s.writeBytes(0x100, &.{ 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0 });
    var b: [16]u8 = undefined;
    if (comptime !AddressSpace.host_cas128) {
        try testing.expect(s.cmpxchg128(0x100, 0, 0) == null);
        return;
    }
    // The high doubleword differs: nothing stored.
    try testing.expectEqual(false, s.cmpxchg128(0x100, (@as(u128, 3) << 64) | 1, 7).?);
    try s.readBytes(0x100, &b);
    try testing.expectEqual(2, b[8]);
    try testing.expectEqual(true, s.cmpxchg128(0x100, (@as(u128, 2) << 64) | 1, (@as(u128, 9) << 64) | 8).?);
    try s.readBytes(0x100, &b);
    try testing.expectEqual(8, b[0]);
    try testing.expectEqual(9, b[8]);
    // Misaligned, or not RAM: not one host atomic.
    try testing.expect(s.cmpxchg128(0x108, 0, 0) == null);
    try testing.expect(s.cmpxchg128(0x2000, 0, 0) == null);
}

test "a region larger than the cap is refused, not allocated" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testing.expectError(AddressSpace.MapError.RegionTooLarge, s.addRam("huge", 0, (1 << 30) + 1));
}

test "a bit-band alias sets a bit without disturbing the others" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x1000);
    try s.addBitband("sram-bb", 0x2200_0000, 0x2000000, 0x2000_0000);

    // Seed a word with other bits set, then set bit 0 via its alias word.
    try s.store(0x2000_0000, 4, .little, 0x0300);
    try testing.expectEqual(0, try s.load(0x2200_0000 + 0 * 4, 4, .little));
    try s.store(0x2200_0000 + 0 * 4, 4, .little, 1); // set bit 0
    // The RMW is at the word access size, so 0x300 is preserved -> 0x301.
    try testing.expectEqual(0x0301, try s.load(0x2000_0000, 4, .little));
    try testing.expectEqual(1, try s.load(0x2200_0000 + 0 * 4, 4, .little));

    // A high bit of the same word: alias word 9 -> bit 9.
    try testing.expectEqual(1, try s.load(0x2200_0000 + 9 * 4, 4, .little)); // 0x300 has bit 9
    try s.store(0x2200_0000 + 9 * 4, 4, .little, 0); // clear bit 9
    try testing.expectEqual(0x0101, try s.load(0x2000_0000, 4, .little));
}

test "a failed access records its own translation (an unprivileged refusal stays one)" {
    var sp = AddressSpace.init(std.testing.allocator);
    defer sp.deinit();
    sp.policy = .fault;
    try sp.addRam("ram", 0x1000, 0x1000);
    // An MMU that maps VA 0x8000 to 0x1000, but only for privileged code.
    const M = struct {
        fn tr(ctx: *anyopaque, va: u64, kind: AccessKind, unpriv: bool) AccessError!u64 {
            _ = ctx;
            _ = kind;
            if (unpriv) return AccessError.Translation;
            return va - 0x7000;
        }
    };
    var dummy: u8 = 0;
    sp.mmu = .{ .ctx = &dummy, .translate = M.tr };
    try std.testing.expectError(AccessError.Translation, sp.access(.read, 0x8000, 4, 0, .{ .unpriv = true }));
    const f = sp.last_fault.?;
    try std.testing.expectEqual(@as(?u64, null), f.pa);
    try std.testing.expectEqual(AccessError.Translation, f.err);
    // A bus error after a good translation keeps the PA.
    try std.testing.expectError(AccessError.Unmapped, sp.access(.read, 0x9800, 4, 0, .{}));
    try std.testing.expectEqual(@as(?u64, 0x2800), sp.last_fault.?.pa);
}

test "through an MMU, a page-crossing access is split and each half translated" {
    var sp = AddressSpace.init(std.testing.allocator);
    defer sp.deinit();
    sp.policy = .fault;
    try sp.addRam("ram", 0x10000, 0x4000);
    // VA page 0x1000 -> PA 0x12000, VA page 0x2000 -> PA 0x10000: the two
    // halves land far apart.
    const M = struct {
        fn tr(ctx: *anyopaque, va: u64, kind: AccessKind, unpriv: bool) AccessError!u64 {
            _ = ctx;
            _ = kind;
            _ = unpriv;
            return switch (va & ~@as(u64, 0xfff)) {
                0x1000 => 0x12000 + (va & 0xfff),
                0x2000 => 0x10000 + (va & 0xfff),
                else => AccessError.Translation,
            };
        }
    };
    var dummy: u8 = 0;
    sp.mmu = .{ .ctx = &dummy, .translate = M.tr };
    try sp.store(0x1ffe, 4, .little, 0xddccbbaa);
    sp.mmu = null;
    try std.testing.expectEqual(0xbbaa, try sp.load(0x12ffe, 2, .little));
    try std.testing.expectEqual(0xddcc, try sp.load(0x10000, 2, .little));
    sp.mmu = .{ .ctx = &dummy, .translate = M.tr };
    try std.testing.expectEqual(0xddccbbaa, try sp.load(0x1ffe, 4, .little));
    try std.testing.expectEqual(0xaabbccdd, try sp.load(0x1ffe, 4, .big));
    // The second page untranslatable: nothing is written, the fault names it.
    try std.testing.expectError(AccessError.Translation, sp.store(0x2ffe, 4, .little, 0));
    try std.testing.expectEqual(@as(u64, 0x3000), sp.last_fault.?.va);
}

test "a PMSA core's MPU splits an access at 1 KiB: the second part is checked on its own (PLAN.md M33 FT-2)" {
    var sp = AddressSpace.init(std.testing.allocator);
    defer sp.deinit();
    sp.policy = .fault;
    try sp.addRam("ram", 0, 0x2000);
    // An identity check that refuses writes to 0x400-0x7ff (a read-only
    // 1 KiB region), as QEMU's get_phys_addr_pmsav7 does for its page.
    const M = struct {
        fn tr(ctx: *anyopaque, va: u64, kind: AccessKind, unpriv: bool) AccessError!u64 {
            _ = ctx;
            _ = unpriv;
            if (kind == .write and va >= 0x400 and va < 0x800) return AccessError.Translation;
            return va;
        }
    };
    var dummy: u8 = 0;
    // Split at 4 KiB (the A profile's VMSA): only the first byte is
    // checked, and the store lands in the protected bytes.
    sp.mmu = .{ .ctx = &dummy, .translate = M.tr, .identity = true };
    try sp.store(0x3fe, 4, .little, 0x11223344);
    try std.testing.expectEqual(0x1122, try sp.load(0x400, 2, .little));
    // Split at 1 KiB (QEMU's TARGET_PAGE_BITS 10 for PMSA): the second
    // part faults, the fault names it, and nothing is written.
    sp.mmu = .{ .ctx = &dummy, .translate = M.tr, .identity = true, .granule = 0x400 };
    try std.testing.expectError(AccessError.Translation, sp.store(0x7fe, 4, .little, 0x55667788));
    try std.testing.expectError(AccessError.Translation, sp.store(0x3fe, 4, .little, 0xaabbccdd));
    try std.testing.expectEqual(@as(u64, 0x400), sp.last_fault.?.va);
    try std.testing.expectEqual(0x3344, try sp.load(0x3fe, 2, .little));
    // A read of the same bytes is allowed, and still one value.
    try std.testing.expectEqual(0x11223344, try sp.load(0x3fe, 4, .little));
}

test "a hook sees where a write lands, and what ladybug writes for the guest (proofreader round 15)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("sram", 0x2000_0000, 0x2000);
    try s.addAlias("sram-alias", 0x3000_0000, 0x2000, 0x2000_0000);
    try s.addBitband("sram-bitband", 0x2200_0000, 0x0200_0000, 0x2000_0000);
    const Seen = struct {
        var list: [8]Access = undefined;
        var n: usize = 0;
        fn hook(_: ?*anyopaque, a: Access) ?u64 {
            if (a.phase != .after or a.kind != .write) return null;
            if (n < list.len) list[n] = a;
            n += 1;
            return null;
        }
    };
    Seen.n = 0;
    try s.addHook(.{ .func = Seen.hook });

    // A write through an alias lands in the target region.
    try s.store(0x3000_0100, 4, .little, 0x1122_3344);
    try testing.expectEqual(1, Seen.n);
    try testing.expectEqual(0x3000_0100, Seen.list[0].addr);
    try testing.expectEqual(0x2000_0100, Seen.list[0].pa);
    try testing.expect(Seen.list[0].aliased and !Seen.list[0].host);

    // A bit-band write lands on the one byte it modifies, and reports it.
    Seen.n = 0;
    try s.store(0x2000_0300, 1, .little, 0);
    const bit0 = 0x2200_0000 + (0x300 * 32);
    try s.store(bit0, 4, .little, 1);
    try testing.expectEqual(2, Seen.n);
    try testing.expectEqual(0x2000_0300, Seen.list[1].pa);
    try testing.expectEqual(1, Seen.list[1].pa_size);
    try testing.expectEqual(1, Seen.list[1].value);
    try testing.expect(Seen.list[1].aliased);

    // A write ladybug makes for the guest (a plugin's DMA or fill).
    Seen.n = 0;
    try s.writeBytesHooked(0x2000_0400, &.{ 1, 2, 3, 4 });
    try s.fillBytesHooked(0x2000_0500, 0xff, 1024);
    try testing.expectEqual(2, Seen.n);
    try testing.expect(Seen.list[0].host and Seen.list[0].pa == 0x2000_0400);
    try testing.expectEqual(4, Seen.list[0].pa_size);
    try testing.expectEqual(0x0403_0201, Seen.list[0].value);
    try testing.expect(Seen.list[1].host);
    try testing.expectEqual(1024, Seen.list[1].pa_size);
    // ...and a plain host write (an image load, a snapshot restore) does not.
    Seen.n = 0;
    try s.writeBytes(0x2000_0600, &.{9});
    try testing.expectEqual(0, Seen.n);
}
