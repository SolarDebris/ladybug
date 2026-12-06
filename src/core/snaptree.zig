//! A tree of snapshots in memory (M12.SI S4): many named states of one
//! session, each stored as the pages written since its parent, restored
//! cheaply. What the debugger's named snapshots are, and what reverse
//! execution's keyframes will be (Part 2b).
//!
//! The root holds a copy of all of RAM and ROM. Every other node holds
//! only the pages dirty since the node it was taken from: the one last
//! taken or restored, its parent. Going to node X from the current state
//! (derived from node B plus the pages dirty since) rewrites every page
//! that can differ -- dirty now, or held by a node on the path from B or
//! from X up to the root -- with its value at X: the nearest node on X's
//! path to the root that holds it, else the root's copy. The rest of the
//! machine (core, devices, clock) is kept whole in each node; it is small.

const std = @import("std");
const Allocator = std.mem.Allocator;
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const emu = @import("../emu.zig");

pub const Page = struct { region: u32, index: u32, data: []u8 };

pub const Node = struct {
    name: []u8,
    parent: ?usize,
    /// Pages dirty since the parent (empty for the root, whose memory is
    /// `Tree.root`).
    pages: []Page,
    /// The core, devices and clock (no memory, no provenance).
    state: Session.Snapshot,
    /// Instructions retired when it was taken.
    retired: u64,
};

pub const Tree = struct {
    gpa: Allocator,
    s: *Session,
    root: ?emu.space.Snapshot = null,
    nodes: std.ArrayList(Node) = .empty,
    /// The node the current state derives from (the last taken or
    /// restored), plus the pages dirty since.
    base: ?usize = null,

    pub fn init(gpa: Allocator, s: *Session) Tree {
        return .{ .gpa = gpa, .s = s };
    }

    pub fn deinit(self: *Tree) void {
        for (self.nodes.items) |*n| self.freeNode(n);
        self.nodes.deinit(self.gpa);
        if (self.root) |*r| r.deinit();
    }

    fn freeNode(self: *Tree, n: *Node) void {
        self.gpa.free(n.name);
        for (n.pages) |p| self.gpa.free(p.data);
        self.gpa.free(n.pages);
        n.state.deinit();
    }

    /// Throw every node away: the machine is no longer a run of what they
    /// describe (a snapshot file was restored over it), so the next `take`
    /// starts a new tree with its own copy of memory.
    pub fn reset(self: *Tree) void {
        for (self.nodes.items) |*n| self.freeNode(n);
        self.nodes.clearRetainingCapacity();
        if (self.root) |*r| r.deinit();
        self.root = null;
        self.base = null;
    }

    pub fn find(self: *const Tree, name: []const u8) ?usize {
        for (self.nodes.items, 0..) |n, i| if (std.mem.eql(u8, n.name, name)) return i;
        return null;
    }

    pub const TakeError = Session.CaptureError || error{NameTaken};

    /// Take a snapshot of the state now, named `name`; returns its index.
    pub fn take(self: *Tree, name: []const u8) TakeError!usize {
        if (self.find(name) != null) return error.NameTaken;
        const sp = &self.s.sys.space;
        var state = try self.s.captureWith(false);
        errdefer state.deinit();
        const nm = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(nm);
        var pages: std.ArrayList(Page) = .empty;
        errdefer {
            for (pages.items) |p| self.gpa.free(p.data);
            pages.deinit(self.gpa);
        }
        if (self.root == null) {
            // The first: a copy of all memory (which also starts dirty
            // tracking afresh).
            self.root = try sp.snapshot(self.gpa);
        } else {
            for (sp.regions.items, 0..) |*r, i| {
                if (r.bytes() == null) continue;
                var it = r.dirty.iterator(.{});
                while (it.next()) |p| {
                    const data = sp.pageBytes(i, p) orelse continue;
                    try pages.append(self.gpa, .{ .region = @intCast(i), .index = @intCast(p), .data = try self.gpa.dupe(u8, data) });
                }
            }
            sp.clearDirty();
        }
        try self.nodes.append(self.gpa, .{
            .name = nm,
            .parent = self.base,
            .pages = try pages.toOwnedSlice(self.gpa),
            .state = state,
            .retired = self.s.retired(),
        });
        self.base = self.nodes.items.len - 1;
        return self.base.?;
    }

    /// The value of page (region, index) at node `x`: the nearest node on
    /// its path to the root that holds it, else the root's copy.
    fn pageAt(self: *const Tree, x: usize, region: u32, index: u32) ?[]const u8 {
        var at: ?usize = x;
        while (at) |i| : (at = self.nodes.items[i].parent) {
            for (self.nodes.items[i].pages) |p| if (p.region == region and p.index == index) return p.data;
        }
        const img = self.root.?.images[region];
        const off = @as(usize, index) << emu.space.PAGE_SHIFT;
        if (off >= img.len) return null;
        return img[off..@min(off + emu.space.PAGE_SIZE, img.len)];
    }

    /// Put the machine in node `x`'s state.
    pub fn restore(self: *Tree, x: usize) Session.ApplyError!void {
        const sp = &self.s.sys.space;
        // Every page that can differ between now and x.
        var set: std.AutoArrayHashMapUnmanaged(u64, void) = .empty;
        defer set.deinit(self.gpa);
        for (sp.regions.items, 0..) |*r, i| {
            if (r.bytes() == null) continue;
            var it = r.dirty.iterator(.{});
            while (it.next()) |p| try set.put(self.gpa, @as(u64, i) << 32 | p, {});
        }
        for ([_]?usize{ self.base, x }) |start| {
            var at = start;
            while (at) |i| : (at = self.nodes.items[i].parent) {
                for (self.nodes.items[i].pages) |p| try set.put(self.gpa, @as(u64, p.region) << 32 | p.index, {});
            }
        }
        for (set.keys()) |k| {
            const region: u32 = @intCast(k >> 32);
            const index: u32 = @truncate(k);
            const data = self.pageAt(x, region, index) orelse continue;
            sp.putPage(region, index, data) catch return error.Refused;
        }
        try self.s.applyState(&self.nodes.items[x].state);
        sp.clearDirty();
        self.base = x;
    }

    /// Is `x` a leaf? Only a leaf's pages are nobody else's baseline.
    pub fn isLeaf(self: *const Tree, x: usize) bool {
        for (self.nodes.items) |n| if (n.parent == x) return false;
        return true;
    }

    /// Give up node `x`: its pages are freed and it can no longer be
    /// restored. Only a leaf that is not the current base goes -- another
    /// node's pages are only meaningful on top of its parent's -- so
    /// asking for an interior node is a no-op, and the node keeps its
    /// place in the list (indices elsewhere stay valid) with an empty
    /// page set and the name `(forgotten)`.
    pub fn forget(self: *Tree, x: usize) void {
        if (x >= self.nodes.items.len or self.base == x or !self.isLeaf(x)) return;
        const n = &self.nodes.items[x];
        if (std.mem.eql(u8, n.name, "(forgotten)")) return;
        for (n.pages) |p| self.gpa.free(p.data);
        self.gpa.free(n.pages);
        n.pages = &.{};
        n.state.deinit();
        n.state = Session.Snapshot.init(self.gpa);
        self.gpa.free(n.name);
        n.name = self.gpa.dupe(u8, "(forgotten)") catch &.{};
        n.parent = null;
    }
};
