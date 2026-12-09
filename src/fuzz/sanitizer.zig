//! Firmware sanitizers (PLAN.md M28 FZ-4): bugs that do not crash, made
//! into stops a fuzzer counts.
//!
//! Heap: the allocator is hooked by symbol at its entry and its return,
//! through the target's calling convention (`fuzz.Abi`). An allocation's
//! size grows by two redzones and the pointer handed back moves past the
//! first, so the bytes either side of every chunk are the sanitizer's; a
//! freed chunk is held in a quarantine (the free that releases it is a
//! later one, whose argument is swapped for the oldest held chunk), so a
//! use after free touches memory nothing has reused. Every guest access
//! outside the allocator is checked against the chunks: a redzone is a
//! heap-buffer-overflow, a held chunk a use-after-free; a free of a held
//! chunk is a double-free, of a pointer inside a chunk an invalid-free.
//!
//! Beside the heap: a write to the image's code (its executable
//! sections), an access to the null page where nothing is mapped, and a
//! write to the bottom of the running FreeRTOS task's stack (from
//! `pxCurrentTCB`'s `pxStack`), with FreeRTOS's 0xa5 fill there checked
//! as a canary when the task is switched out.
//!
//! A finding requests a stop: the run ends at the next block boundary,
//! and `finding` says what happened -- the access, and for the heap the
//! chunk with where it was allocated and freed.
//!
//! The allocator's own accesses (its headers, its free lists, a realloc's
//! copy) are not checked: a call in progress makes every access its own.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../emu/space.zig");
const AddressSpace = space_mod.AddressSpace;
const fuzz = @import("fuzz.zig");
const Abi = fuzz.Abi;

pub const redzone: u64 = 16;
pub const quarantine_chunks = 16;
pub const quarantine_bytes: u64 = 4096;
/// The stack guard: this many bytes at the bottom of a task's stack.
pub const stack_guard: u64 = 32;

pub const Kind = enum {
    heap_buffer_overflow,
    use_after_free,
    double_free,
    invalid_free,
    null_deref,
    code_write,
    stack_overflow,

    pub fn name(self: Kind) []const u8 {
        return switch (self) {
            .heap_buffer_overflow => "heap-buffer-overflow",
            .use_after_free => "use-after-free",
            .double_free => "double-free",
            .invalid_free => "invalid-free",
            .null_deref => "null-deref",
            .code_write => "code-write",
            .stack_overflow => "stack-overflow",
        };
    }
};

/// An allocator function, by what its arguments are.
pub const Func = struct {
    addr: u64,
    role: Role,
    /// Argument numbers (0-based) of the size, the count (calloc) and the
    /// pointer (free, realloc).
    size_arg: u8 = 0,
    n_arg: u8 = 0,
    ptr_arg: u8 = 0,

    pub const Role = enum { malloc, calloc, realloc, free };

    pub const Named = struct { name: []const u8, func: Func };

    /// The allocators the sanitizer knows, by symbol (addresses left 0).
    pub const known = [_]Named{
        .{ .name = "malloc", .func = .{ .addr = 0, .role = .malloc } },
        .{ .name = "calloc", .func = .{ .addr = 0, .role = .calloc, .n_arg = 0, .size_arg = 1 } },
        .{ .name = "realloc", .func = .{ .addr = 0, .role = .realloc, .ptr_arg = 0, .size_arg = 1 } },
        .{ .name = "free", .func = .{ .addr = 0, .role = .free } },
        // newlib's reentrant forms: the reent pointer first.
        .{ .name = "_malloc_r", .func = .{ .addr = 0, .role = .malloc, .size_arg = 1 } },
        .{ .name = "_calloc_r", .func = .{ .addr = 0, .role = .calloc, .n_arg = 1, .size_arg = 2 } },
        .{ .name = "_realloc_r", .func = .{ .addr = 0, .role = .realloc, .ptr_arg = 1, .size_arg = 2 } },
        .{ .name = "_free_r", .func = .{ .addr = 0, .role = .free, .ptr_arg = 1 } },
        // FreeRTOS.
        .{ .name = "pvPortMalloc", .func = .{ .addr = 0, .role = .malloc } },
        .{ .name = "vPortFree", .func = .{ .addr = 0, .role = .free } },
        // Zephyr.
        .{ .name = "k_malloc", .func = .{ .addr = 0, .role = .malloc } },
        .{ .name = "k_calloc", .func = .{ .addr = 0, .role = .calloc, .n_arg = 0, .size_arg = 1 } },
        .{ .name = "k_free", .func = .{ .addr = 0, .role = .free } },
        // ESP-IDF: (size, caps), (n, size, caps), (ptr, size, caps), (ptr).
        .{ .name = "heap_caps_malloc", .func = .{ .addr = 0, .role = .malloc } },
        .{ .name = "heap_caps_calloc", .func = .{ .addr = 0, .role = .calloc, .n_arg = 0, .size_arg = 1 } },
        .{ .name = "heap_caps_realloc", .func = .{ .addr = 0, .role = .realloc, .ptr_arg = 0, .size_arg = 1 } },
        .{ .name = "heap_caps_free", .func = .{ .addr = 0, .role = .free } },
    };

    pub fn byName(name: []const u8) ?Func {
        for (known) |k| if (std.mem.eql(u8, k.name, name)) return k.func;
        return null;
    }
};

/// One allocation the sanitizer handed out.
pub const Chunk = struct {
    /// What the allocator returned: the leading redzone starts here.
    base: u64,
    /// What the program asked for, starting at `user()`.
    size: u64,
    state: enum { live, held } = .live,
    /// The allocator's caller (its return address).
    alloc_pc: u64,
    free_pc: u64 = 0,
    /// The allocation's backtrace, outermost first, when one was kept
    /// (a triage replay's); `alloc_pc` always.
    frames: [max_frames]u64 = @splat(0),
    n_frames: u8 = 0,

    pub const max_frames = 8;

    pub fn user(self: Chunk) u64 {
        return self.base + redzone;
    }
    pub fn end(self: Chunk) u64 {
        return self.base + self.size + 2 * redzone;
    }
};

pub const Finding = struct {
    kind: Kind,
    /// The instruction that made the access (or called the free).
    pc: u64,
    /// The address accessed (or freed).
    addr: u64,
    size: u8 = 0,
    write: bool = false,
    /// The chunk it concerns, for the heap's kinds.
    chunk: ?Chunk = null,
    /// The stack's bottom, for a stack overflow.
    stack: u64 = 0,

    /// One line, as `fuzz` and `emu` print it after `stop: sanitizer `.
    pub fn describe(self: Finding, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{s}", .{self.kind.name()});
        switch (self.kind) {
            .double_free, .invalid_free => try w.print(" of 0x{x:0>8} at pc=0x{x:0>8}", .{ self.addr, self.pc }),
            else => if (self.size > 0)
                try w.print(" {s} of {d} at 0x{x:0>8}, pc=0x{x:0>8}", .{ if (self.write) "write" else "read", self.size, self.addr, self.pc })
            else
                try w.print(" at 0x{x:0>8}, pc=0x{x:0>8}", .{ self.addr, self.pc }),
        }
        if (self.chunk) |c| {
            try w.print("; chunk 0x{x:0>8} of {d} bytes allocated from 0x{x:0>8}", .{ c.user(), c.size, c.alloc_pc });
            if (c.state == .held) try w.print(", freed from 0x{x:0>8}", .{c.free_pc});
        }
        if (self.kind == .stack_overflow) try w.print("; the stack's bottom 0x{x:0>8}", .{self.stack});
    }
};

/// A call into the allocator, not yet returned.
const Pending = struct {
    call: Abi.Call,
    func: Func,
    size: u64,
    /// realloc: the chunk it was handed (by base).
    old_base: u64 = 0,
    frames: [Chunk.max_frames]u64 = @splat(0),
    n_frames: u8 = 0,
};

pub const Options = struct {
    /// The allocators, by entry address (`Func.known` resolved).
    funcs: []const Func = &.{},
    /// The image's code: writes there are findings.
    code: []const [2]u64 = &.{},
    /// Check the null page (0 .. 0xfff) where nothing is mapped.
    null_page: bool = true,
    /// FreeRTOS's `pxCurrentTCB`, and where `pxStack` is in a TCB.
    current_tcb: ?u64 = null,
    tcb_stack_offset: u64 = 48,
    ptr_size: u8 = 4,
};

pub const Sanitizer = struct {
    gpa: Allocator,
    space: *AddressSpace,
    abi: Abi,
    opts: Options,
    /// Called on a finding: stop the run.
    stop: struct { ctx: ?*anyopaque, func: *const fn (ctx: ?*anyopaque) void },
    /// Checks are on (a fuzz exec); allocations are tracked either way.
    armed: bool = false,

    // -- state: saved at the fuzz snapshot, restored for each exec --------
    /// Live and held chunks, by `base`.
    chunks: std.ArrayList(Chunk) = .empty,
    /// Held chunks' bases, oldest first.
    held: std.ArrayList(u64) = .empty,
    held_bytes: u64 = 0,
    pending: std.ArrayList(Pending) = .empty,
    /// The running task's stack bottom (0: none known), and whether its
    /// guard held FreeRTOS's fill when it was switched in.
    task_stack: u64 = 0,
    task_filled: bool = false,

    finding: ?Finding = null,
    /// A traced run's shadow call stack, for allocation backtraces.
    bt: ?*const fuzz.Backtrace = null,

    pub fn init(gpa: Allocator, space: *AddressSpace, abi: Abi, opts: Options, stop_ctx: ?*anyopaque, stop_fn: *const fn (ctx: ?*anyopaque) void) Sanitizer {
        return .{ .gpa = gpa, .space = space, .abi = abi, .opts = opts, .stop = .{ .ctx = stop_ctx, .func = stop_fn } };
    }

    pub fn deinit(self: *Sanitizer) void {
        self.chunks.deinit(self.gpa);
        self.held.deinit(self.gpa);
        self.pending.deinit(self.gpa);
    }

    /// The memory hook to add to the address space.
    pub fn hook(self: *Sanitizer) space_mod.Hook {
        return .{ .ctx = self, .func = onAccess };
    }

    // -- snapshots -----------------------------------------------------------

    pub const State = struct {
        chunks: []Chunk,
        held: []u64,
        held_bytes: u64,
        pending: []Pending,
        task_stack: u64,
        task_filled: bool,

        pub fn deinit(self: *State, gpa: Allocator) void {
            gpa.free(self.chunks);
            gpa.free(self.held);
            gpa.free(self.pending);
        }
    };

    pub fn save(self: *Sanitizer) Allocator.Error!State {
        const chunks = try self.gpa.dupe(Chunk, self.chunks.items);
        errdefer self.gpa.free(chunks);
        const held = try self.gpa.dupe(u64, self.held.items);
        errdefer self.gpa.free(held);
        return .{
            .chunks = chunks,
            .held = held,
            .held_bytes = self.held_bytes,
            .pending = try self.gpa.dupe(Pending, self.pending.items),
            .task_stack = self.task_stack,
            .task_filled = self.task_filled,
        };
    }

    pub fn restore(self: *Sanitizer, st: *const State) Allocator.Error!void {
        self.chunks.clearRetainingCapacity();
        try self.chunks.appendSlice(self.gpa, st.chunks);
        self.held.clearRetainingCapacity();
        try self.held.appendSlice(self.gpa, st.held);
        self.held_bytes = st.held_bytes;
        self.pending.clearRetainingCapacity();
        try self.pending.appendSlice(self.gpa, st.pending);
        self.task_stack = st.task_stack;
        self.task_filled = st.task_filled;
        self.finding = null;
    }

    // -- the chunk table -----------------------------------------------------

    /// The index of the chunk whose extent (redzones included) holds
    /// `addr`.
    fn find(self: *const Sanitizer, addr: u64) ?usize {
        const items = self.chunks.items;
        // The last chunk starting at or below `addr`.
        var lo: usize = 0;
        var hi: usize = items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (items[mid].base <= addr) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const i = lo - 1;
        return if (addr < items[i].end()) i else null;
    }

    fn findBase(self: *const Sanitizer, base: u64) ?usize {
        const i = self.find(base) orelse return null;
        return if (self.chunks.items[i].base == base) i else null;
    }

    fn insert(self: *Sanitizer, c: Chunk) Allocator.Error!void {
        // A chunk the allocator handed out again overlaps nothing we hold:
        // drop any stale record it covers (a chunk released without us).
        var k: usize = 0;
        while (k < self.chunks.items.len) {
            const o = self.chunks.items[k];
            if (o.base < c.end() and c.base < o.end()) {
                _ = self.chunks.orderedRemove(k);
            } else k += 1;
        }
        var at: usize = 0;
        while (at < self.chunks.items.len and self.chunks.items[at].base < c.base) at += 1;
        try self.chunks.insert(self.gpa, at, c);
    }

    fn report(self: *Sanitizer, f: Finding) void {
        if (self.finding != null) return;
        self.finding = f;
        self.stop.func(self.stop.ctx);
    }

    // -- calls ---------------------------------------------------------------

    /// Before the block at `pc` (cleaned): an allocator's entry, or the
    /// return of the call in progress.
    pub fn onPc(self: *Sanitizer, pc: u64) void {
        if (self.pending.items.len > 0) {
            const top = &self.pending.items[self.pending.items.len - 1];
            if (pc == top.call.ret_addr and self.abi.sp() == top.call.sp) {
                const p = self.pending.pop().?;
                self.returned(p) catch {};
                return;
            }
            // Inside the allocator: its own calls are its business.
            return;
        }
        for (self.opts.funcs) |f| if (f.addr == pc) {
            self.entered(f) catch {};
            return;
        };
    }

    fn entered(self: *Sanitizer, f: Func) Allocator.Error!void {
        const abi = self.abi;
        const call = abi.entry();
        var p = Pending{ .call = call, .func = f, .size = 0 };
        if (self.bt) |bt| {
            // The shadow stack has seen this block already: the call's
            // return address may be on it.
            var fr = bt.items();
            if (fr.len > 0 and fr[fr.len - 1] == call.ret_addr) fr = fr[0 .. fr.len - 1];
            const n = @min(fr.len, Chunk.max_frames - 1);
            @memcpy(p.frames[0..n], fr[fr.len - n ..]);
            p.frames[n] = call.ret_addr;
            p.n_frames = @intCast(n + 1);
        }
        switch (f.role) {
            .malloc => {
                p.size = self.padded(abi.arg(call, f.size_arg));
                abi.setArg(call, f.size_arg, p.size + 2 * redzone);
            },
            .calloc => {
                const n = abi.arg(call, f.n_arg);
                const sz = abi.arg(call, f.size_arg);
                // calloc's own overflow check, which the rewrite to one
                // block takes away: an n*sz past the word cannot be had.
                const total = std.math.mul(u64, n, sz) catch std.math.maxInt(u64);
                p.size = self.padded(total);
                abi.setArg(call, f.n_arg, 1);
                abi.setArg(call, f.size_arg, p.size + 2 * redzone);
            },
            .realloc => {
                const ptr = abi.arg(call, f.ptr_arg);
                p.size = self.padded(abi.arg(call, f.size_arg));
                if (ptr != 0) {
                    const i = self.find(ptr) orelse {
                        // Not ours (allocated before we looked): let it be.
                        return;
                    };
                    const c = self.chunks.items[i];
                    if (c.state == .held) {
                        self.report(.{ .kind = .use_after_free, .pc = call.ret_addr, .addr = ptr, .chunk = c });
                        return;
                    }
                    if (ptr != c.user()) {
                        self.report(.{ .kind = .invalid_free, .pc = call.ret_addr, .addr = ptr, .chunk = c });
                        return;
                    }
                    abi.setArg(call, f.ptr_arg, c.base);
                    p.old_base = c.base;
                }
                abi.setArg(call, f.size_arg, p.size + 2 * redzone);
            },
            .free => {
                const ptr = abi.arg(call, f.ptr_arg);
                if (ptr == 0) return;
                const i = self.find(ptr) orelse return; // not ours
                const c = &self.chunks.items[i];
                if (c.state == .held) {
                    if (self.armed) self.report(.{ .kind = .double_free, .pc = call.ret_addr, .addr = ptr, .chunk = c.* });
                    abi.setArg(call, f.ptr_arg, 0);
                    return;
                }
                if (ptr != c.user()) {
                    if (self.armed) self.report(.{ .kind = .invalid_free, .pc = call.ret_addr, .addr = ptr, .chunk = c.* });
                    abi.setArg(call, f.ptr_arg, 0);
                    return;
                }
                // Hold it; release the oldest held chunk instead (or
                // nothing: free(NULL)).
                c.state = .held;
                c.free_pc = call.ret_addr;
                try self.held.append(self.gpa, c.base);
                self.held_bytes += c.size;
                var release: u64 = 0;
                if (self.held.items.len > quarantine_chunks or self.held_bytes > quarantine_bytes) {
                    release = self.held.orderedRemove(0);
                    if (self.findBase(release)) |j| {
                        self.held_bytes -|= self.chunks.items[j].size;
                        _ = self.chunks.orderedRemove(j);
                    }
                }
                abi.setArg(call, f.ptr_arg, release);
            },
        }
        try self.pending.append(self.gpa, p);
    }

    /// The largest request the guest's word can carry.
    fn wordMax(self: *const Sanitizer) u64 {
        return if (self.opts.ptr_size >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(8 * self.opts.ptr_size)) - 1;
    }

    /// The user size to record for a request of `size`, such that
    /// `result + 2 * redzone` fits the guest's word. A request too big for
    /// that is made the word's maximum less the redzones, so the allocator
    /// is asked for all-ones -- which fails, as the request would have:
    /// truncated to the register it would have become a small block
    /// recorded as a huge one (malloc(0xFFFFFFF0) as malloc(0x10)).
    fn padded(self: *const Sanitizer, size: u64) u64 {
        const most = self.wordMax() - 2 * redzone;
        return if (size > most) most else size;
    }

    fn returned(self: *Sanitizer, p: Pending) Allocator.Error!void {
        const abi = self.abi;
        const r = abi.result(p.call);
        switch (p.func.role) {
            .free => {},
            .malloc, .calloc, .realloc => {
                // A failed call changes nothing: after a failed realloc the
                // old chunk is still the guest's (free(old) must find it).
                if (r == 0) return;
                if (p.func.role == .realloc and p.old_base != 0) {
                    // The old chunk is the allocator's again (moved or not).
                    if (self.findBase(p.old_base)) |j| _ = self.chunks.orderedRemove(j);
                }
                var c = Chunk{ .base = r, .size = p.size, .alloc_pc = p.call.ret_addr };
                c.frames = p.frames;
                c.n_frames = p.n_frames;
                try self.insert(c);
                abi.setResult(p.call, r + redzone);
            },
        }
    }

    // -- accesses ------------------------------------------------------------

    fn onAccess(ctx: ?*anyopaque, a: space_mod.Access) ?u64 {
        const self: *Sanitizer = @ptrCast(@alignCast(ctx.?));
        if (a.kind == .fetch or a.host) return null;
        const write = a.kind == .write;
        // A task switch: FreeRTOS's pxCurrentTCB written (by the kernel,
        // inside or outside a call: watched either way).
        if (self.opts.current_tcb) |tcb| if (write and a.phase == .after and a.addr == tcb) {
            self.taskSwitch(a.value, a.pc);
            return null;
        };
        if (a.phase != .before or !self.armed) return null;
        if (self.pending.items.len > 0) return null;
        self.check(a.addr, a.size, write, a.pc);
        return null;
    }

    fn check(self: *Sanitizer, addr: u64, size: u8, write: bool, pc: u64) void {
        if (self.finding != null) return;
        const last = addr +% @max(size, 1) -% 1;
        for ([_]u64{ addr, last }) |x| if (self.find(x)) |i| {
            const c = self.chunks.items[i];
            const in_user = x >= c.user() and x < c.user() + c.size;
            if (!in_user) {
                return self.report(.{ .kind = .heap_buffer_overflow, .pc = pc, .addr = addr, .size = size, .write = write, .chunk = c });
            }
            if (c.state == .held) {
                return self.report(.{ .kind = .use_after_free, .pc = pc, .addr = addr, .size = size, .write = write, .chunk = c });
            }
        };
        if (self.opts.null_page and addr < 0x1000 and self.space.resolve(addr) == null) {
            return self.report(.{ .kind = .null_deref, .pc = pc, .addr = addr, .size = size, .write = write });
        }
        if (write) {
            for (self.opts.code) |r| if (addr < r[1] and last >= r[0]) {
                return self.report(.{ .kind = .code_write, .pc = pc, .addr = addr, .size = size, .write = true });
            };
            if (self.task_stack != 0 and addr < self.task_stack + stack_guard and last >= self.task_stack) {
                return self.report(.{ .kind = .stack_overflow, .pc = pc, .addr = addr, .size = size, .write = true, .stack = self.task_stack });
            }
        }
    }

    fn readWord(self: *Sanitizer, addr: u64) ?u64 {
        var b: [8]u8 = @splat(0);
        const n = self.opts.ptr_size;
        if (!self.abi.read(addr, b[0..n])) return null;
        // The guest's byte order is the address space's; the targets here
        // are little-endian (a big-endian TCB reads byte-swapped).
        return std.mem.readInt(u64, &b, .little);
    }

    fn guardFilled(self: *Sanitizer, bottom: u64) bool {
        var g: [stack_guard]u8 = undefined;
        if (!self.abi.read(bottom, &g)) return false;
        for (g) |x| if (x != 0xa5) return false;
        return true;
    }

    fn taskSwitch(self: *Sanitizer, tcb: u64, pc: u64) void {
        // The task switched out: its fill must be intact.
        if (self.armed and self.task_stack != 0 and self.task_filled and !self.guardFilled(self.task_stack)) {
            self.report(.{ .kind = .stack_overflow, .pc = pc, .addr = self.task_stack, .stack = self.task_stack });
        }
        self.task_stack = 0;
        self.task_filled = false;
        if (tcb == 0) return;
        const bottom = self.readWord(tcb + self.opts.tcb_stack_offset) orelse return;
        self.task_stack = bottom;
        self.task_filled = self.guardFilled(bottom);
    }
};

/// The executable sections of an ELF image (SHF_ALLOC | SHF_EXECINSTR),
/// as address ranges. Empty for anything that is not an ELF.
pub fn codeRanges(gpa: Allocator, elf_bytes: []const u8) Allocator.Error![][2]u64 {
    var list: std.ArrayList([2]u64) = .empty;
    errdefer list.deinit(gpa);
    const b = elf_bytes;
    if (b.len < 0x34 or !std.mem.eql(u8, b[0..4], "\x7fELF")) return list.toOwnedSlice(gpa);
    const is64 = b[4] == 2;
    const e: std.builtin.Endian = if (b[5] == 2) .big else .little;
    const rd = struct {
        fn u(bytes: []const u8, off: u64, n: u8, en: std.builtin.Endian) ?u64 {
            if (off + n > bytes.len) return null;
            return switch (n) {
                2 => std.mem.readInt(u16, bytes[off..][0..2], en),
                4 => std.mem.readInt(u32, bytes[off..][0..4], en),
                8 => std.mem.readInt(u64, bytes[off..][0..8], en),
                else => null,
            };
        }
    }.u;
    const w: u8 = if (is64) 8 else 4;
    const shoff = rd(b, if (is64) 0x28 else 0x20, w, e) orelse return list.toOwnedSlice(gpa);
    const shentsize = rd(b, if (is64) 0x3a else 0x2e, 2, e) orelse return list.toOwnedSlice(gpa);
    const shnum = rd(b, if (is64) 0x3c else 0x30, 2, e) orelse return list.toOwnedSlice(gpa);
    for (0..shnum) |k| {
        const sh = shoff + k * shentsize;
        const flags = rd(b, sh + 8, w, e) orelse break;
        const addr = rd(b, sh + 8 + w, w, e) orelse break;
        const size = rd(b, sh + 8 + 3 * @as(u64, w), w, e) orelse break;
        if (flags & 0x6 == 0x6 and size > 0) try list.append(gpa, .{ addr, addr + size });
    }
    return list.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// An ABI over a handful of fake registers, for the tests.
const FakeAbi = struct {
    args: [4]u64 = @splat(0),
    ret: u64 = 0,
    ra: u64 = 0x500,
    sp_v: u64 = 0x2000_8000,
    mem: []const u8 = &.{},

    fn abi(self: *FakeAbi) Abi {
        return .{ .ctx = self, .vt = &vt };
    }
    fn from(c: *anyopaque) *FakeAbi {
        return @ptrCast(@alignCast(c));
    }
    fn entry(c: *anyopaque) Abi.Call {
        const s = from(c);
        return .{ .ret_addr = s.ra, .sp = s.sp_v };
    }
    fn arg(c: *anyopaque, _: Abi.Call, i: u8) u64 {
        return from(c).args[i];
    }
    fn setArg(c: *anyopaque, _: Abi.Call, i: u8, v: u64) void {
        from(c).args[i] = v;
    }
    fn result(c: *anyopaque, _: Abi.Call) u64 {
        return from(c).ret;
    }
    fn setResult(c: *anyopaque, _: Abi.Call, v: u64) void {
        from(c).ret = v;
    }
    fn sp(c: *anyopaque) u64 {
        return from(c).sp_v;
    }
    fn link(_: *anyopaque) ?u64 {
        return null;
    }
    fn read(c: *anyopaque, addr: u64, buf: []u8) bool {
        const s = from(c);
        if (addr + buf.len > s.mem.len) return false;
        @memcpy(buf, s.mem[addr..][0..buf.len]);
        return true;
    }
    fn clean(_: *anyopaque, pc: u64) u64 {
        return pc;
    }
    const vt = Abi.VTable{ .entry = entry, .arg = arg, .setArg = setArg, .result = result, .setResult = setResult, .sp = sp, .link = link, .read = read, .cleanPc = clean };
};

const Stopped = struct {
    n: u32 = 0,
    fn hit(c: ?*anyopaque) void {
        const s: *Stopped = @ptrCast(@alignCast(c.?));
        s.n += 1;
    }
};

fn testSpace() !*AddressSpace {
    const s = try testing.allocator.create(AddressSpace);
    s.* = AddressSpace.init(testing.allocator);
    return s;
}

const MALLOC = 0x100;
const FREE = 0x200;

fn malloc(san: *Sanitizer, fa: *FakeAbi, size: u64, got: u64) u64 {
    fa.args[0] = size;
    san.onPc(MALLOC);
    // The allocator sees the size with both redzones.
    std.debug.assert(fa.args[0] == size + 2 * redzone);
    fa.ret = got;
    san.onPc(fa.ra);
    return fa.ret;
}

fn free(san: *Sanitizer, fa: *FakeAbi, ptr: u64) u64 {
    fa.args[0] = ptr;
    san.onPc(FREE);
    const passed = fa.args[0];
    san.onPc(fa.ra);
    return passed;
}

test "an allocation is padded, its redzones are overflows, and a held chunk is a use after free" {
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    var fa = FakeAbi{};
    var st = Stopped{};
    const funcs = [_]Func{ .{ .addr = MALLOC, .role = .malloc }, .{ .addr = FREE, .role = .free } };
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .funcs = &funcs, .null_page = false }, &st, Stopped.hit);
    defer san.deinit();
    san.armed = true;

    const p = malloc(&san, &fa, 10, 0x2000_0000);
    try testing.expectEqual(0x2000_0000 + redzone, p);
    san.check(p, 4, true, 0x400);
    san.check(p + 9, 1, false, 0x400);
    try testing.expectEqual(null, san.finding);
    // One past the end: the trailing redzone.
    san.check(p + 10, 1, true, 0x404);
    try testing.expectEqual(Kind.heap_buffer_overflow, san.finding.?.kind);
    try testing.expectEqual(0x404, san.finding.?.pc);
    try testing.expectEqual(0x500, san.finding.?.chunk.?.alloc_pc);
    try testing.expectEqual(1, st.n);
    san.finding = null;
    // Before the start: the leading one, read.
    san.check(p - 1, 1, false, 0x408);
    try testing.expectEqual(Kind.heap_buffer_overflow, san.finding.?.kind);
    san.finding = null;

    // Freed: held, so the free passes NULL on (nothing is released yet).
    try testing.expectEqual(0, free(&san, &fa, p));
    san.check(p + 2, 2, false, 0x40c);
    try testing.expectEqual(Kind.use_after_free, san.finding.?.kind);
    san.finding = null;
    // Freed again.
    _ = free(&san, &fa, p);
    try testing.expectEqual(Kind.double_free, san.finding.?.kind);
}

test "the quarantine releases its oldest chunk through a later free" {
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    var fa = FakeAbi{};
    var st = Stopped{};
    const funcs = [_]Func{ .{ .addr = MALLOC, .role = .malloc }, .{ .addr = FREE, .role = .free } };
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .funcs = &funcs, .null_page = false }, &st, Stopped.hit);
    defer san.deinit();
    san.armed = true;
    var ptrs: [quarantine_chunks + 1]u64 = undefined;
    for (&ptrs, 0..) |*q, k| q.* = malloc(&san, &fa, 8, 0x2000_0000 + k * 64);
    for (ptrs[0..quarantine_chunks]) |q| try testing.expectEqual(0, free(&san, &fa, q));
    // The seventeenth free releases the first chunk (its base).
    try testing.expectEqual(0x2000_0000, free(&san, &fa, ptrs[quarantine_chunks]));
    try testing.expectEqual(null, san.finding);
    // ... which is no longer watched: the allocator may hand it out.
    san.check(ptrs[0], 4, false, 0);
    try testing.expectEqual(null, san.finding);
}

test "accesses inside the allocator are its own, and the state restores" {
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    var fa = FakeAbi{};
    var st = Stopped{};
    const funcs = [_]Func{ .{ .addr = MALLOC, .role = .malloc }, .{ .addr = FREE, .role = .free } };
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .funcs = &funcs, .null_page = false }, &st, Stopped.hit);
    defer san.deinit();
    const p = malloc(&san, &fa, 16, 0x2000_0100);
    var snap = try san.save();
    defer snap.deinit(testing.allocator);
    san.armed = true;
    fa.args[0] = p;
    san.onPc(FREE); // in the free
    try testing.expectEqual(1, san.pending.items.len);
    _ = Sanitizer.onAccess(&san, .{ .kind = .write, .phase = .before, .addr = p - 4, .size = 4, .value = 0 });
    try testing.expectEqual(null, san.finding);
    try san.restore(&snap);
    try testing.expectEqual(0, san.pending.items.len);
    try testing.expectEqual(.live, san.chunks.items[0].state);
}

test "a task switch reads the stack bottom, and a write there or a spoilt fill is an overflow" {
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    // A TCB at 0x40 whose pxStack (at 48) is 0x100; the stack's fill.
    var mem: [0x200]u8 = @splat(0);
    std.mem.writeInt(u32, mem[0x40 + 48 ..][0..4], 0x100, .little);
    @memset(mem[0x100..0x120], 0xa5);
    var fa = FakeAbi{ .mem = &mem };
    var st = Stopped{};
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .null_page = false, .current_tcb = 0x10 }, &st, Stopped.hit);
    defer san.deinit();
    san.armed = true;
    _ = Sanitizer.onAccess(&san, .{ .kind = .write, .phase = .after, .addr = 0x10, .size = 4, .value = 0x40 });
    try testing.expectEqual(0x100, san.task_stack);
    try testing.expect(san.task_filled);
    san.check(0x200 - 8, 4, true, 0x1234);
    try testing.expectEqual(null, san.finding);
    san.check(0x110, 4, true, 0x1238);
    try testing.expectEqual(Kind.stack_overflow, san.finding.?.kind);
    san.finding = null;
    // The fill spoilt (by something the hook did not see): the switch out
    // catches it.
    mem[0x104] = 0;
    _ = Sanitizer.onAccess(&san, .{ .kind = .write, .phase = .after, .addr = 0x10, .size = 4, .value = 0 });
    try testing.expectEqual(Kind.stack_overflow, san.finding.?.kind);
}

const CALLOC = 0x300;
const REALLOC = 0x400;

/// One call: the arguments in, the allocator's answer out. Returns what
/// the guest got back.
fn call2(san: *Sanitizer, fa: *FakeAbi, entry_pc: u64, a0: u64, a1: u64, got: u64) u64 {
    fa.args[0] = a0;
    fa.args[1] = a1;
    san.onPc(entry_pc);
    fa.ret = got;
    san.onPc(fa.ra);
    return fa.ret;
}

test "a failed realloc keeps the old chunk: freeing it after passes its base" {
    // PLAN.md M32 BUG-5: the old chunk was forgotten before `r == 0` was
    // tested, so free(old) then passed `base + redzone` to the guest's free.
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    var fa = FakeAbi{};
    var st = Stopped{};
    const funcs = [_]Func{
        .{ .addr = MALLOC, .role = .malloc },
        .{ .addr = FREE, .role = .free },
        .{ .addr = REALLOC, .role = .realloc, .ptr_arg = 0, .size_arg = 1 },
    };
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .funcs = &funcs, .null_page = false }, &st, Stopped.hit);
    defer san.deinit();
    san.armed = true;
    const p = malloc(&san, &fa, 16, 0x2000_0000);
    // realloc(p, 64) fails.
    try testing.expectEqual(0, call2(&san, &fa, REALLOC, p, 64, 0));
    try testing.expectEqual(0x2000_0000, fa.args[0]); // the allocator saw the base
    // p is still the guest's, redzones and all.
    san.check(p + 16, 1, true, 0x404);
    try testing.expectEqual(Kind.heap_buffer_overflow, san.finding.?.kind);
    san.finding = null;
    // And freeing it holds it (nothing passed on), not a raw pointer.
    try testing.expectEqual(0, free(&san, &fa, p));
    try testing.expectEqual(null, san.finding);
    // A realloc that succeeds does replace it.
    const q = malloc(&san, &fa, 8, 0x2000_1000);
    try testing.expectEqual(0x2000_2000 + redzone, call2(&san, &fa, REALLOC, q, 32, 0x2000_2000));
    san.check(q, 4, false, 0x408);
    try testing.expectEqual(null, san.finding);
    san.check(0x2000_2000 + redzone + 31, 1, false, 0x40c);
    try testing.expectEqual(null, san.finding);
}

test "a size the redzones would wrap, or calloc's n*sz overflow, asks for the impossible" {
    // PLAN.md M32 BUG-5: size + 2*redzone was truncated to the register:
    // malloc(0xFFFFFFF0) became malloc(0x10), recorded as 4 GiB.
    const space = try testSpace();
    defer {
        space.deinit();
        testing.allocator.destroy(space);
    }
    var fa = FakeAbi{};
    var st = Stopped{};
    const funcs = [_]Func{
        .{ .addr = MALLOC, .role = .malloc },
        .{ .addr = CALLOC, .role = .calloc, .n_arg = 0, .size_arg = 1 },
        .{ .addr = REALLOC, .role = .realloc, .ptr_arg = 0, .size_arg = 1 },
    };
    var san = Sanitizer.init(testing.allocator, space, fa.abi(), .{ .funcs = &funcs, .null_page = false, .ptr_size = 4 }, &st, Stopped.hit);
    defer san.deinit();
    san.armed = true;
    // malloc(0xFFFFFFF0): the allocator is asked for the most a word can
    // say, and fails as it would have.
    fa.args[0] = 0xFFFF_FFF0;
    san.onPc(MALLOC);
    try testing.expectEqual(0xFFFF_FFFF, fa.args[0]);
    fa.ret = 0;
    san.onPc(fa.ra);
    try testing.expectEqual(0, fa.ret);
    try testing.expectEqual(0, san.chunks.items.len);
    // calloc(0x10000, 0x10001): n*sz overflows 32 bits.
    fa.args[0] = 0x10000;
    fa.args[1] = 0x10001;
    san.onPc(CALLOC);
    try testing.expectEqual(1, fa.args[0]);
    try testing.expectEqual(0xFFFF_FFFF, fa.args[1]);
    fa.ret = 0;
    san.onPc(fa.ra);
    try testing.expectEqual(0, san.chunks.items.len);
    // realloc(p, 0xFFFFFFF8): the same, and p stays.
    const p = malloc(&san, &fa, 4, 0x2000_0000);
    fa.args[0] = p;
    fa.args[1] = 0xFFFF_FFF8;
    san.onPc(REALLOC);
    try testing.expectEqual(0x2000_0000, fa.args[0]);
    try testing.expectEqual(0xFFFF_FFFF, fa.args[1]);
    fa.ret = 0;
    san.onPc(fa.ra);
    try testing.expectEqual(1, san.chunks.items.len);
    try testing.expectEqual(4, san.chunks.items[0].size);
    // An ordinary calloc is still one padded block.
    try testing.expectEqual(0x2000_1000 + redzone, call2(&san, &fa, CALLOC, 3, 4, 0x2000_1000));
    try testing.expectEqual(12, san.chunks.items[1].size);
    try testing.expectEqual(null, san.finding);
}
