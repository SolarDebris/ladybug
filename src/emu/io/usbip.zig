//! The USB/IP wire format (PLAN.md M28 IO-3): what Linux's usbip-host
//! (the server, `usbipd`) and vhci-hcd (the client) say to each other, as
//! documented in the kernel's Documentation/usb/usbip_protocol.rst. All
//! fields are big-endian.
//!
//! Before a device is imported the connection carries operations: an
//! 8-byte header (version 0x0111, a code, a status) and a body --
//! OP_REQ_DEVLIST is answered with OP_REP_DEVLIST (every exported device
//! and its interfaces), OP_REQ_IMPORT (a bus ID) with OP_REP_IMPORT (the
//! device). After a successful import the same connection carries URBs:
//! 48-byte headers, USBIP_CMD_SUBMIT (an URB to run, with its OUT data)
//! answered by USBIP_RET_SUBMIT (its status, and IN data), and
//! USBIP_CMD_UNLINK (cancel one) answered by USBIP_RET_UNLINK.
//!
//! This file is the format only; src/emu/io/usbdev.zig is the server.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const VERSION: u16 = 0x0111;
pub const OP_REQ_DEVLIST: u16 = 0x8005;
pub const OP_REP_DEVLIST: u16 = 0x0005;
pub const OP_REQ_IMPORT: u16 = 0x8003;
pub const OP_REP_IMPORT: u16 = 0x0003;

pub const CMD_SUBMIT: u32 = 1;
pub const CMD_UNLINK: u32 = 2;
pub const RET_SUBMIT: u32 = 3;
pub const RET_UNLINK: u32 = 4;

pub const DIR_OUT: u32 = 0;
pub const DIR_IN: u32 = 1;

/// The URB header (`usbip_header_basic`) and CMD_SUBMIT's fields.
pub const HEADER_LEN = 48;

/// linux/usb.h's URB_ZERO_PACKET: end a bulk OUT that fills its last
/// packet with a zero-length packet.
pub const URB_ZERO_PACKET: u32 = 0x0040;

/// Linux errno values, as URB statuses travel (negated).
pub const ECONNRESET: i32 = 104;
pub const EPIPE: i32 = 32;
pub const ETIMEDOUT: i32 = 110;
pub const EOVERFLOW: i32 = 75;
pub const EPROTO: i32 = 71;
pub const ESHUTDOWN: i32 = 108;

/// linux/usb/ch9.h's enum usb_device_speed.
pub const SPEED_FULL: u32 = 2;

/// What OP_REP_DEVLIST and OP_REP_IMPORT say about the device -- from its
/// own descriptors (usbdev.zig reads them when the device first connects).
pub const DeviceInfo = struct {
    path: []const u8 = "/sys/devices/platform/ladybug/usb1/1-1",
    busid: []const u8 = "1-1",
    busnum: u32 = 1,
    devnum: u32 = 2,
    speed: u32 = SPEED_FULL,
    vid: u16 = 0,
    pid: u16 = 0,
    bcd_device: u16 = 0,
    class: u8 = 0,
    subclass: u8 = 0,
    protocol: u8 = 0,
    config_value: u8 = 0,
    num_configs: u8 = 0,
    /// (class, subclass, protocol) per interface (alternate setting 0).
    interfaces: []const [3]u8 = &.{},

    pub fn devid(self: *const DeviceInfo) u32 {
        return self.busnum << 16 | self.devnum;
    }
};

fn put16(out: *std.ArrayList(u8), gpa: Allocator, v: u16) Allocator.Error!void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    try out.appendSlice(gpa, &b);
}

fn put32(out: *std.ArrayList(u8), gpa: Allocator, v: u32) Allocator.Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try out.appendSlice(gpa, &b);
}

fn putFixed(out: *std.ArrayList(u8), gpa: Allocator, s: []const u8, n: usize) Allocator.Error!void {
    const k = @min(s.len, n - 1);
    try out.appendSlice(gpa, s[0..k]);
    try out.appendNTimes(gpa, 0, n - k);
}

/// `usbip_usb_device`: 312 bytes.
pub fn writeDevice(out: *std.ArrayList(u8), gpa: Allocator, d: *const DeviceInfo) Allocator.Error!void {
    try putFixed(out, gpa, d.path, 256);
    try putFixed(out, gpa, d.busid, 32);
    try put32(out, gpa, d.busnum);
    try put32(out, gpa, d.devnum);
    try put32(out, gpa, d.speed);
    try put16(out, gpa, d.vid);
    try put16(out, gpa, d.pid);
    try put16(out, gpa, d.bcd_device);
    try out.appendSlice(gpa, &.{ d.class, d.subclass, d.protocol, d.config_value, d.num_configs, @intCast(@min(d.interfaces.len, 255)) });
}

pub fn opHeader(out: *std.ArrayList(u8), gpa: Allocator, code: u16, status: u32) Allocator.Error!void {
    try put16(out, gpa, VERSION);
    try put16(out, gpa, code);
    try put32(out, gpa, status);
}

/// OP_REP_DEVLIST with one device (or none).
pub fn repDevlist(out: *std.ArrayList(u8), gpa: Allocator, dev: ?*const DeviceInfo) Allocator.Error!void {
    try opHeader(out, gpa, OP_REP_DEVLIST, 0);
    try put32(out, gpa, if (dev != null) 1 else 0);
    const d = dev orelse return;
    try writeDevice(out, gpa, d);
    for (d.interfaces) |i| try out.appendSlice(gpa, &.{ i[0], i[1], i[2], 0 });
}

/// OP_REP_IMPORT: status 0 and the device, or status 1 alone.
pub fn repImport(out: *std.ArrayList(u8), gpa: Allocator, dev: ?*const DeviceInfo) Allocator.Error!void {
    try opHeader(out, gpa, OP_REP_IMPORT, if (dev != null) 0 else 1);
    if (dev) |d| try writeDevice(out, gpa, d);
}

pub const Header = struct {
    command: u32,
    seqnum: u32,
    devid: u32,
    direction: u32,
    ep: u32,
    // CMD_SUBMIT
    flags: u32 = 0,
    length: u32 = 0,
    start_frame: u32 = 0,
    packets: u32 = 0,
    interval: u32 = 0,
    setup: [8]u8 = @splat(0),
    // CMD_UNLINK
    unlink_seqnum: u32 = 0,

    /// Iso packet descriptors following a CMD_SUBMIT (and its OUT data).
    pub fn isoCount(self: *const Header) u32 {
        return if (self.packets == 0xffffffff) 0 else self.packets;
    }
};

pub fn parseHeader(b: *const [HEADER_LEN]u8) Header {
    const r = struct {
        fn at(x: *const [HEADER_LEN]u8, o: usize) u32 {
            return std.mem.readInt(u32, x[o..][0..4], .big);
        }
    }.at;
    var h: Header = .{ .command = r(b, 0), .seqnum = r(b, 4), .devid = r(b, 8), .direction = r(b, 12), .ep = r(b, 16) };
    if (h.command == CMD_SUBMIT) {
        h.flags = r(b, 20);
        h.length = r(b, 24);
        h.start_frame = r(b, 28);
        h.packets = r(b, 32);
        h.interval = r(b, 36);
        @memcpy(&h.setup, b[40..48]);
    } else if (h.command == CMD_UNLINK) {
        h.unlink_seqnum = r(b, 20);
    }
    return h;
}

/// A CMD_SUBMIT header (for the tests and for clients written in Zig).
pub fn cmdSubmit(out: *std.ArrayList(u8), gpa: Allocator, seqnum: u32, devid: u32, dir_in: bool, ep: u32, flags: u32, length: u32, setup: [8]u8) Allocator.Error!void {
    try put32(out, gpa, CMD_SUBMIT);
    try put32(out, gpa, seqnum);
    try put32(out, gpa, devid);
    try put32(out, gpa, if (dir_in) DIR_IN else DIR_OUT);
    try put32(out, gpa, ep);
    try put32(out, gpa, flags);
    try put32(out, gpa, length);
    try put32(out, gpa, 0);
    try put32(out, gpa, 0xffffffff);
    try put32(out, gpa, 0);
    try out.appendSlice(gpa, &setup);
}

/// USBIP_RET_SUBMIT, then the IN data.
pub fn retSubmit(out: *std.ArrayList(u8), gpa: Allocator, seqnum: u32, status: i32, actual: u32, in_data: []const u8) Allocator.Error!void {
    try put32(out, gpa, RET_SUBMIT);
    try put32(out, gpa, seqnum);
    try put32(out, gpa, 0);
    try put32(out, gpa, 0);
    try put32(out, gpa, 0);
    try put32(out, gpa, @bitCast(status));
    try put32(out, gpa, actual);
    try put32(out, gpa, 0); // start_frame
    try put32(out, gpa, 0); // number_of_packets (not iso)
    try put32(out, gpa, 0); // error_count
    try out.appendNTimes(gpa, 0, 8);
    try out.appendSlice(gpa, in_data);
}

/// USBIP_RET_UNLINK.
pub fn retUnlink(out: *std.ArrayList(u8), gpa: Allocator, seqnum: u32, status: i32) Allocator.Error!void {
    try put32(out, gpa, RET_UNLINK);
    try put32(out, gpa, seqnum);
    try put32(out, gpa, 0);
    try put32(out, gpa, 0);
    try put32(out, gpa, 0);
    try put32(out, gpa, @bitCast(status));
    try out.appendNTimes(gpa, 0, 24);
}

/// What OP_REP_DEVLIST needs from a configuration descriptor (and its
/// interface descriptors): the configuration value and, per interface at
/// alternate setting 0, its class triple. `ifaces` is filled up to its
/// length; the count found is returned.
pub fn parseConfig(desc: []const u8, config_value: *u8, ifaces: [][3]u8) usize {
    var n: usize = 0;
    if (desc.len >= 9 and desc[1] == 2) config_value.* = desc[5];
    var at: usize = 0;
    while (at + 2 <= desc.len) {
        const len = desc[at];
        if (len < 2) break;
        if (desc[at + 1] == 4 and at + 9 <= desc.len and desc[at + 3] == 0 and n < ifaces.len) {
            ifaces[n] = .{ desc[at + 5], desc[at + 6], desc[at + 7] };
            n += 1;
        }
        at += len;
    }
    return n;
}

test "usbip: devlist and import replies" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const d: DeviceInfo = .{ .vid = 0x0483, .pid = 0x5740, .class = 2, .config_value = 1, .num_configs = 1, .interfaces = &.{ .{ 2, 2, 1 }, .{ 10, 0, 0 } } };
    try repDevlist(&out, gpa, &d);
    try std.testing.expectEqual(@as(usize, 8 + 4 + 312 + 8), out.items.len);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 1 }, out.items[0..12]);
    try std.testing.expectEqualStrings("1-1", out.items[12 + 256 ..][0..3]);
    // vid/pid after path, busid, busnum, devnum, speed.
    try std.testing.expectEqual(@as(u16, 0x0483), std.mem.readInt(u16, out.items[12 + 256 + 32 + 12 ..][0..2], .big));
    try std.testing.expectEqual(@as(u8, 2), out.items[12 + 311]); // bNumInterfaces
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 0, 0 }, out.items[out.items.len - 4 ..]);
    out.clearRetainingCapacity();
    try repImport(&out, gpa, null);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x11, 0x00, 0x03, 0, 0, 0, 1 }, out.items);
}

test "usbip: URB headers both ways" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try cmdSubmit(&out, gpa, 7, 0x10002, true, 0, 0, 18, .{ 0x80, 6, 0, 1, 0, 0, 18, 0 });
    const h = parseHeader(out.items[0..HEADER_LEN]);
    try std.testing.expectEqual(CMD_SUBMIT, h.command);
    try std.testing.expectEqual(@as(u32, 7), h.seqnum);
    try std.testing.expectEqual(DIR_IN, h.direction);
    try std.testing.expectEqual(@as(u32, 18), h.length);
    try std.testing.expectEqual(@as(u32, 0), h.isoCount());
    try std.testing.expectEqual(@as(u8, 6), h.setup[1]);
    out.clearRetainingCapacity();
    try retSubmit(&out, gpa, 7, -EPIPE, 0, "");
    try std.testing.expectEqual(@as(usize, 48), out.items.len);
    try std.testing.expectEqual(@as(u32, @bitCast(@as(i32, -32))), std.mem.readInt(u32, out.items[20..24], .big));
    out.clearRetainingCapacity();
    try retUnlink(&out, gpa, 9, -ECONNRESET);
    try std.testing.expectEqual(@as(usize, 48), out.items.len);
}

test "usbip: a configuration descriptor's interfaces" {
    // CDC-ACM: a configuration, IAD-less: comm interface 0 (2/2/1) with
    // functional descriptors, data interface 1 (10/0/0) with two endpoints.
    const cfg = [_]u8{ 9, 2, 67, 0, 2, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 2, 2, 1, 0, 5, 0x24, 0, 0x10, 1, 7, 5, 0x82, 3, 8, 0, 0x10, 9, 4, 1, 0, 2, 10, 0, 0, 0, 7, 5, 1, 2, 64, 0, 0, 7, 5, 0x81, 2, 64, 0, 0 };
    var cv: u8 = 0;
    var ifs: [4][3]u8 = undefined;
    const n = parseConfig(&cfg, &cv, &ifs);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqual(@as(u8, 1), cv);
    try std.testing.expectEqual([3]u8{ 2, 2, 1 }, ifs[0]);
    try std.testing.expectEqual([3]u8{ 10, 0, 0 }, ifs[1]);
}
