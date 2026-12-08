//! The ESP32-S3's TIE (PLAN.md M23, ESP-3): the vector unit's state and the
//! helpers its instructions call, as Espressif's QEMU fork has them
//! (target/xtensa/translate_tie_esp32s3.c, esp-develop-9.2.2-20261109).
//! The lifter (lift.zig's `tie`) follows each of the fork's translators:
//! the address arithmetic and the loads and stores are IR, in the fork's
//! order; what the fork does in a helper is `helper` here, the same
//! computation on the same state, its C integer arithmetic kept (the
//! truncations to the lane's type, the sign of each operation, the host's
//! shift counts taken modulo the operand's width as an x86-64 build of the
//! fork computes them).
//!
//! The state is laid out as the fork's CPUXtensaEsp32s3State (cpu_esp32s3.h)
//! is, so that a helper reading or writing past a register -- the fork's
//! byte shifts with a SAR_BYTE or a count above 16 do -- lands on what the
//! fork's would; what would fall outside the structure reads 0 and is not
//! written.

const std = @import("std");

/// CPUXtensaEsp32s3State: Q[8], ACCQ[2] (QACC_L, QACC_H: 160 bits each),
/// UA_STATE, ACCX (40 bits), SAR_BYTE, FFT_BIT_WIDTH, GPIO_OUT, the
/// temporaries of EE.FFT.AMS.S16.ST.INCP.
pub const State = extern struct {
    q: [8][16]u8 align(16) = @splat(@splat(0)),
    accq: [2][20]u8 = @splat(@splat(0)),
    _pad0: [8]u8 = @splat(0),
    ua: [16]u8 = @splat(0),
    accx: i64 = 0,
    sar_byte: u8 = 0,
    fft_width: u8 = 0,
    gpio_out: u8 = 0,
    _pad1: [5]u8 = @splat(0),
    temp: [16]u8 = @splat(0),
    temp_asm: [2]i16 = @splat(0),
    _pad2: [12]u8 = @splat(0),

    comptime {
        std.debug.assert(@sizeOf(State) == 240);
        std.debug.assert(@offsetOf(State, "ua") == 176);
        std.debug.assert(@offsetOf(State, "accx") == 192);
        std.debug.assert(@offsetOf(State, "temp_asm") == 224);
    }

    fn flat(self: *State) *[240]u8 {
        return std.mem.asBytes(self);
    }
    /// Byte `i` of Q register `r`, `i` past 15 reaching on through the
    /// structure as the fork's `Q[r].u8[i]` does.
    fn qb(self: *State, r: u32, i: i64) u8 {
        const off = @as(i64, r) * 16 + i;
        if (off < 0 or off >= 240) return 0;
        return self.flat()[@intCast(off)];
    }
    fn setQb(self: *State, r: u32, i: i64, v: u8) void {
        const off = @as(i64, r) * 16 + i;
        if (off < 0 or off >= 240) return;
        self.flat()[@intCast(off)] = v;
    }

    fn u8_(self: *State, r: u32, i: u32) u8 {
        return self.q[r][i];
    }
    fn s8(self: *State, r: u32, i: u32) i8 {
        return @bitCast(self.q[r][i]);
    }
    fn u16_(self: *State, r: u32, i: u32) u16 {
        return std.mem.readInt(u16, self.q[r][i * 2 ..][0..2], .little);
    }
    fn s16(self: *State, r: u32, i: u32) i16 {
        return @bitCast(self.u16_(r, i));
    }
    fn u32_(self: *State, r: u32, i: u32) u32 {
        return std.mem.readInt(u32, self.q[r][i * 4 ..][0..4], .little);
    }
    fn s32(self: *State, r: u32, i: u32) i32 {
        return @bitCast(self.u32_(r, i));
    }
    fn u64_(self: *State, r: u32, i: u32) u64 {
        return std.mem.readInt(u64, self.q[r][i * 8 ..][0..8], .little);
    }
    fn set8(self: *State, r: u32, i: u32, v: anytype) void {
        self.q[r][i] = @truncate(@as(u64, @bitCast(@as(i64, v))));
    }
    fn set16(self: *State, r: u32, i: u32, v: anytype) void {
        std.mem.writeInt(u16, self.q[r][i * 2 ..][0..2], @truncate(@as(u64, @bitCast(@as(i64, v)))), .little);
    }
    fn set32(self: *State, r: u32, i: u32, v: anytype) void {
        std.mem.writeInt(u32, self.q[r][i * 4 ..][0..4], @truncate(@as(u64, @bitCast(@as(i64, v)))), .little);
    }
    fn set64(self: *State, r: u32, i: u32, v: u64) void {
        std.mem.writeInt(u64, self.q[r][i * 8 ..][0..8], v, .little);
    }
};

/// QACC_reg: a QACC as 8 20-bit lanes and, separately, 4 40-bit lanes
/// (two unions in the fork's struct, each its own storage).
const Qacc = struct {
    s20: [8]i32 = @splat(0),
    s40: [4]i64 = @splat(0),

    /// load_qacc: both views of the 160 bits, sign-extended.
    fn load(src: *const [20]u8) Qacc {
        var d: Qacc = .{};
        for (0..4) |i| {
            const b = src[i * 5 ..][0..5];
            const lo: u32 = (@as(u32, b[2]) << 16) | (@as(u32, b[1]) << 8) | b[0];
            d.s20[i * 2] = @as(i32, @bitCast(lo << 12)) >> 12;
            const hi: u32 = (@as(u32, b[4]) << 12) | (@as(u32, b[3]) << 4) | (b[2] >> 4);
            d.s20[i * 2 + 1] = @as(i32, @bitCast(hi << 12)) >> 12;
            const w: u64 = (@as(u64, b[4]) << 32) | (@as(u64, b[3]) << 24) | (@as(u64, b[2]) << 16) | (@as(u64, b[1]) << 8) | b[0];
            d.s40[i] = @as(i64, @bitCast(w << 24)) >> 24;
        }
        return d;
    }

    /// save_qacc20: the low 20 bits of each 20-bit lane.
    fn save20(self: *const Qacc, dest: *[20]u8) void {
        for (0..4) |i| {
            const a: u32 = @bitCast(self.s20[i * 2]);
            const c: u32 = @bitCast(self.s20[i * 2 + 1]);
            dest[i * 5 + 0] = @truncate(a);
            dest[i * 5 + 1] = @truncate(a >> 8);
            dest[i * 5 + 2] = @truncate(((a >> 16) & 0xf) | ((c << 4) & 0xf0));
            dest[i * 5 + 3] = @truncate(c >> 4);
            dest[i * 5 + 4] = @truncate(c >> 12);
        }
    }

    /// save_qacc40: the low 5 bytes of each 40-bit lane.
    fn save40(self: *const Qacc, dest: *[20]u8) void {
        for (0..4) |i| {
            const v: u64 = @bitCast(self.s40[i]);
            for (0..5) |m| dest[i * 5 + m] = @truncate(v >> @intCast(8 * m));
        }
    }
};

// The fork's enums (translate_tie_esp32s3.c), as the generated table's
// parameters give them.
pub const Addr = struct {
    pub const nop = 0;
    pub const inc16 = 1;
    pub const dec16 = 2;
    pub const ip = 3;
    pub const xp = 4;
    pub const ldbc_inc1 = 5;
};
pub const Vldbc = struct {
    pub const b8 = 0;
    pub const b16 = 1;
    pub const b32 = 2;
};
pub const Ldqa = struct {
    pub const u8_ = 0;
    pub const s8 = 1;
    pub const u16_ = 2;
    pub const s16 = 3;
    pub const u32_ = 4;
    pub const s32 = 5;
};
pub const Vmul = struct {
    pub const nop = 0;
    pub const s8 = 1;
    pub const u8_ = 2;
    pub const s16 = 3;
    pub const u16_ = 4;
    pub const s8xs8 = 5;
    pub const s8lx16 = 6;
    pub const s8hx16 = 7;
    pub const s32 = 8;
    pub const qup = 9;
};
pub const Ldst = struct {
    pub const load = 0;
    pub const store = 1;
};
pub const Wrur = struct {
    pub const accx_0 = 0;
    pub const accx_1 = 1;
    pub const qacc_h_0 = 2;
    pub const qacc_h_4 = 6;
    pub const qacc_l_0 = 7;
    pub const qacc_l_4 = 11;
    pub const gpio_out = 12;
    pub const sar_byte = 13;
    pub const fft_bit_width = 14;
    pub const ua_state_0 = 15;
    pub const ua_state_3 = 18;
};
pub const Zero = struct {
    pub const qacc = 0;
    pub const accx = 1;
    pub const qx = 2;
};
pub const Movi = struct {
    pub const a = 0;
    pub const q = 1;
};
pub const Vcmp = struct {
    pub const eq = 0;
    pub const lt = 1;
    pub const gt = 2;
};
pub const Bw = struct {
    pub const or_ = 0;
    pub const and_ = 1;
    pub const xor = 2;
    pub const not = 3;
    pub const shift_left = 4;
    pub const shift_right = 5;
};
pub const Gpio = struct {
    pub const mask = 0;
    pub const set = 1;
    pub const clr = 2;
    pub const in = 3;
};
pub const Arith = struct {
    pub const add = 0;
    pub const sub = 1;
};

/// The fork's helpers (HELPER(x) in translate_tie_esp32s3.c), by `Fn`. The
/// call's first argument packs the helper and its translation-time
/// constants (`ctl`); the other three are the values only known at run time.
pub const Fn = enum(u8) {
    vld_64,
    ldqa_64,
    set_sar_byte,
    vldhbc_16,
    vldbc,
    vst_64,
    zero,
    wur,
    rur,
    mv_qr,
    fft_vst_64,
    mov_qacc,
    movi_q,
    movi_a,
    vzip,
    vunzip,
    vadds,
    vsubs,
    vmul,
    cmul,
    vmulas_accx,
    vmulas_qacc,
    vmulas_qup,
    vsmulas,
    srcmb_qacc,
    vrelu,
    vprelu,
    vmax,
    vmin,
    vcmp,
    bw_logic,
    sxci_2q,
    srcq_64_rd,
    vsx32,
    src_q,
    r2bf_st_low,
    r2bf_st_high,
    r2bf,
    fft_cmul_ld,
    fft_cmul_st_low,
    fft_cmul_st_high,
    bitrev,
    fft_ams_s16,
    fft_ams_st_0_low,
    fft_ams_st_0_high,
    fft_ams_st_1_low,
    fft_ams_st_1_high,
    fft_ams_st_at,
    fft_ams_s16_uqup,
    fft_ams_ld_uaup,
    fft_ams_s16_decp,
    fft_ams_exchange_q,
    wr_mask_gpio,
    ld_accx,
    srs_accx,
    ld_qacc_h_32,
    ld_qacc_l_128,
    st_qacc_h_32,
    st_qacc_l_128,
    st_accx,
    ld_ua_state,
    st_ua_state,
    ldxq_32,
    stxq_32,
    ldstxq_addr,
};

/// `ctl`: the helper in the low byte, constant k (0-6) in byte k + 1.
pub fn ctl(f: Fn, consts: []const u32) u64 {
    var v: u64 = @intFromEnum(f);
    for (consts, 0..) |c, i| {
        std.debug.assert(c < 256);
        v |= @as(u64, c) << @intCast(8 * (i + 1));
    }
    return v;
}

fn kc(c: u64, i: u6) u32 {
    return @truncate((c >> (8 * (i + 1))) & 0xff);
}

/// C's `int >> n` on an x86-64 host: the count taken modulo 32.
fn sar32(v: i32, n: u32) i32 {
    return v >> @intCast(n & 31);
}
fn shr32(v: u32, n: u32) u32 {
    return v >> @intCast(n & 31);
}
fn shl32(v: i32, n: u32) i32 {
    return @bitCast(@as(u32, @bitCast(v)) << @intCast(n & 31));
}
fn sar64(v: i64, n: u32) i64 {
    return v >> @intCast(n & 63);
}

fn lanes16(v: u64) [4]i16 {
    var r: [4]i16 = undefined;
    for (0..4) |i| r[i] = @bitCast(@as(u16, @truncate(v >> @intCast(16 * i))));
    return r;
}
fn pack16(r: [4]i16) u64 {
    var v: u64 = 0;
    for (0..4) |i| v |= @as(u64, @as(u16, @bitCast(r[i]))) << @intCast(16 * i);
    return v;
}
fn trunc16(v: anytype) i16 {
    return @bitCast(@as(u16, @truncate(@as(u64, @bitCast(@as(i64, v))))));
}
fn trunc8(v: anytype) i8 {
    return @bitCast(@as(u8, @truncate(@as(u64, @bitCast(@as(i64, v))))));
}

/// `(int64_t)((int32_t)a * (int32_t)b)`: an int product, wrapped as the
/// host's is.
fn mul32(a: i32, b: i32) i64 {
    return @as(i32, @truncate(@as(i64, a) * b));
}

/// The fork's helper `ctl` names, on `st`, with the run-time arguments.
pub fn helper(st: *State, c: u64, x: u64, y: u64, z: u64) u64 {
    _ = z;
    const f: Fn = @enumFromInt(@as(u8, @truncate(c)));
    const k0 = kc(c, 0);
    const k1 = kc(c, 1);
    const k2 = kc(c, 2);
    const k3 = kc(c, 3);
    const k4 = kc(c, 4);
    const k5 = kc(c, 5);
    const x32: u32 = @truncate(x);
    const y32: u32 = @truncate(y);
    switch (f) {
        // (vec, low_high; data)
        .vld_64 => st.set64(k0, k1, x),
        // (data_type, low_high; data)
        .ldqa_64 => {
            const qacc = &st.accq[k1];
            var q: Qacc = .{};
            switch (k0) {
                Ldqa.u8_ => {
                    for (0..8) |i| q.s20[i] = @as(u8, @truncate(x >> @intCast(8 * i)));
                    q.save20(qacc);
                },
                Ldqa.s8 => {
                    for (0..8) |i| q.s20[i] = @as(i8, @bitCast(@as(u8, @truncate(x >> @intCast(8 * i)))));
                    q.save20(qacc);
                },
                Ldqa.u16_ => {
                    for (0..4) |i| q.s40[i] = @as(u16, @truncate(x >> @intCast(16 * i)));
                    q.save40(qacc);
                },
                Ldqa.s16 => {
                    for (0..4) |i| q.s40[i] = @as(i16, @bitCast(@as(u16, @truncate(x >> @intCast(16 * i)))));
                    q.save40(qacc);
                },
                else => {},
            }
        },
        .set_sar_byte => st.sar_byte = @truncate(x),
        // (vec; data)
        .vldhbc_16 => {
            for (0..4) |i| {
                const d: u16 = @truncate(x >> @intCast(16 * i));
                st.set16(k0, @intCast(i * 2), d);
                st.set16(k0, @intCast(i * 2 + 1), d);
            }
        },
        // (vec, bc_bits; data)
        .vldbc => switch (k1) {
            Vldbc.b8 => for (0..16) |i| st.set8(k0, @intCast(i), x32 & 0xff),
            Vldbc.b16 => for (0..8) |i| st.set16(k0, @intCast(i), x32 & 0xffff),
            Vldbc.b32 => for (0..4) |i| st.set32(k0, @intCast(i), x32),
            else => {},
        },
        // (vec, low_high) -> data
        .vst_64 => return st.u64_(k0, k1),
        // (kind, index)
        .zero => switch (k0) {
            Zero.qacc => st.accq = @splat(@splat(0)),
            Zero.accx => st.accx = 0,
            Zero.qx => st.q[k1] = @splat(0),
            else => {},
        },
        // (reg; data)
        .wur => switch (k0) {
            Wrur.accx_0 => {
                const v: u64 = @bitCast(st.accx);
                st.accx = @bitCast(((v & 0xffffffff00000000) | x32) & 0x000000ffffffffff);
            },
            Wrur.accx_1 => {
                const v: u64 = @bitCast(st.accx);
                st.accx = @bitCast(((v & 0xffffffff) | (@as(u64, x32) << 32)) & 0x000000ffffffffff);
            },
            Wrur.qacc_l_0...Wrur.qacc_l_4 => {
                const idx = k0 - Wrur.qacc_l_0;
                for (0..4) |i| st.accq[0][i + 4 * idx] = @truncate(x32 >> @intCast(8 * i));
            },
            Wrur.qacc_h_0...Wrur.qacc_h_4 => {
                const idx = k0 - Wrur.qacc_h_0;
                for (0..4) |i| st.accq[1][i + 4 * idx] = @truncate(x32 >> @intCast(8 * i));
            },
            Wrur.gpio_out => st.gpio_out = @truncate(x32),
            Wrur.sar_byte => st.sar_byte = @truncate(x32),
            Wrur.fft_bit_width => st.fft_width = @truncate(x32),
            Wrur.ua_state_0...Wrur.ua_state_3 => {
                const idx = k0 - Wrur.ua_state_0;
                std.mem.writeInt(u32, st.ua[idx * 4 ..][0..4], x32, .little);
            },
            else => {},
        },
        // (reg) -> data
        .rur => {
            const v: u64 = @bitCast(st.accx);
            return switch (k0) {
                Wrur.accx_0 => @as(u32, @truncate(v)),
                Wrur.accx_1 => @as(u32, @truncate(v >> 32)),
                Wrur.qacc_l_0...Wrur.qacc_l_4 => std.mem.readInt(u32, st.accq[0][4 * (k0 - Wrur.qacc_l_0) ..][0..4], .little),
                Wrur.qacc_h_0...Wrur.qacc_h_4 => std.mem.readInt(u32, st.accq[1][4 * (k0 - Wrur.qacc_h_0) ..][0..4], .little),
                Wrur.gpio_out => st.gpio_out,
                Wrur.sar_byte => st.sar_byte,
                Wrur.fft_bit_width => st.fft_width,
                Wrur.ua_state_0...Wrur.ua_state_3 => std.mem.readInt(u32, st.ua[4 * (k0 - Wrur.ua_state_0) ..][0..4], .little),
                else => 0,
            };
        },
        .mv_qr => {
            for (0..16) |i| st.q[k0][i] = st.q[k1][i];
        },
        // (qv, sar2, low_high) -> data
        .fft_vst_64 => {
            const lo, const hi = if (k2 == 0) .{ st.u32_(k0, 3), st.u32_(k0, 2) } else .{ st.u32_(k0, 1), st.u32_(k0, 0) };
            return @as(u64, shr32(lo, k1)) | (@as(u64, shr32(hi, k1)) << 32);
        },
        // (data_type, qr)
        .mov_qacc => {
            var l: Qacc = .{};
            var h: Qacc = .{};
            switch (k0) {
                Ldqa.u8_ => {
                    for (0..8) |i| {
                        l.s20[i] = st.u8_(k1, @intCast(i));
                        h.s20[i] = st.u8_(k1, @intCast(i + 8));
                    }
                    l.save20(&st.accq[0]);
                    h.save20(&st.accq[1]);
                },
                Ldqa.s8 => {
                    for (0..8) |i| {
                        l.s20[i] = st.s8(k1, @intCast(i));
                        h.s20[i] = st.s8(k1, @intCast(i + 8));
                    }
                    l.save20(&st.accq[0]);
                    h.save20(&st.accq[1]);
                },
                Ldqa.u16_ => {
                    for (0..4) |i| {
                        l.s40[i] = st.u16_(k1, @intCast(i));
                        h.s40[i] = st.u16_(k1, @intCast(i + 4));
                    }
                    l.save40(&st.accq[0]);
                    h.save40(&st.accq[1]);
                },
                Ldqa.s16 => {
                    for (0..4) |i| {
                        l.s40[i] = st.s16(k1, @intCast(i));
                        h.s40[i] = st.s16(k1, @intCast(i + 4));
                    }
                    l.save40(&st.accq[0]);
                    h.save40(&st.accq[1]);
                },
                else => {},
            }
        },
        // (qr, sel; data)
        .movi_q => st.set32(k0, k1, x32),
        // (qr, sel) -> data
        .movi_a => return st.u32_(k0, k1),
        // (qs0, qs1, width)
        .vzip, .vunzip => {
            const c0 = st.q[k0];
            const c1 = st.q[k1];
            const w: u32 = switch (k2) {
                Vldbc.b8 => 1,
                Vldbc.b16 => 2,
                Vldbc.b32 => 4,
                else => return 0,
            };
            const n = 8 / w;
            for (0..n) |i| {
                for (0..w) |b| {
                    if (f == .vzip) {
                        st.q[k0][(i * 2 + 0) * w + b] = c0[i * w + b];
                        st.q[k0][(i * 2 + 1) * w + b] = c1[i * w + b];
                        st.q[k1][(i * 2 + 0) * w + b] = c0[(i + n) * w + b];
                        st.q[k1][(i * 2 + 1) * w + b] = c1[(i + n) * w + b];
                    } else {
                        st.q[k0][i * w + b] = c0[(i * 2 + 0) * w + b];
                        st.q[k0][(i + n) * w + b] = c1[(i * 2 + 0) * w + b];
                        st.q[k1][i * w + b] = c0[(i * 2 + 1) * w + b];
                        st.q[k1][(i + n) * w + b] = c1[(i * 2 + 1) * w + b];
                    }
                }
            }
        },
        // (qz, qx, qy, op_type)
        .vadds, .vsubs => {
            const sub = f == .vsubs;
            const qz = k0;
            const qx = k1;
            const qy = k2;
            switch (k3) {
                Ldqa.s8 => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: i32 = st.s8(qx, i);
                    const b: i32 = st.s8(qy, i);
                    var r = trunc16(if (sub) a - b else a + b);
                    if (r > 0x7f) r = 0x7f;
                    if (r < -0x7f) r = -0x7f;
                    st.set8(qz, i, r);
                },
                Ldqa.s16 => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: i32 = st.s16(qx, i);
                    const b: i32 = st.s16(qy, i);
                    var r: i32 = if (sub) a - b else a + b;
                    if (r > 0x7fff) r = 0x7fff;
                    if (r < -0x7fff) r = -0x7fff;
                    st.set16(qz, i, r);
                },
                Ldqa.s32 => for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: i64 = st.s32(qx, i);
                    const b: i64 = st.s32(qy, i);
                    var r: i64 = if (sub) a - b else a + b;
                    if (r > 0x7fffffff) r = 0x7fffffff;
                    if (r < -0x7fffffff) r = -0x7fffffff;
                    st.set32(qz, i, r);
                },
                Ldqa.u8_ => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: i32 = st.u8_(qx, i);
                    const b: i32 = st.u8_(qy, i);
                    // uint16_t: a difference below zero wraps, and saturates.
                    var r: u16 = @truncate(@as(u32, @bitCast(if (sub) a - b else a + b)));
                    if (r > 0xff) r = 0xff;
                    st.set8(qz, i, r);
                },
                Ldqa.u16_ => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: u32 = st.u16_(qx, i);
                    const b: u32 = st.u16_(qy, i);
                    var r: u32 = if (sub) a -% b else a + b;
                    if (r > 0xffff) r = 0xffff;
                    st.set16(qz, i, r);
                },
                Ldqa.u32_ => for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    const a: u64 = st.u32_(qx, i);
                    const b: u64 = st.u32_(qy, i);
                    var r: u64 = if (sub) a -% b else a + b;
                    if (r > 0xffffffff) r = 0xffffffff;
                    st.set32(qz, i, @as(i64, @bitCast(r)));
                },
                else => {},
            }
        },
        // (qz, qx, qy, op_type; sar)
        .vmul => {
            const qz = k0;
            const qx = k1;
            const qy = k2;
            switch (k3) {
                Vmul.s8 => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    const r = trunc16(sar32(@as(i32, st.s8(qx, i)) * st.s8(qy, i), x32));
                    st.set8(qz, i, r);
                },
                Vmul.u8_ => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    const r = trunc16(sar32(@as(i32, st.u8_(qx, i)) * st.u8_(qy, i), x32));
                    st.set8(qz, i, r);
                },
                Vmul.s16 => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    const r = sar32(@as(i32, st.s16(qx, i)) * st.s16(qy, i), x32);
                    st.set16(qz, i, r);
                },
                Vmul.u16_ => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    const r = shr32(@as(u32, st.u16_(qx, i)) * st.u16_(qy, i), x32);
                    st.set16(qz, i, r);
                },
                else => {},
            }
        },
        // (qz, qx, qy, op_type; sar)
        .cmul => {
            const qz = k0;
            const qx = k1;
            const qy = k2;
            const base: u32 = if (k3 == 1 or k3 == 3) 4 else 0;
            if (k3 > 3) return 0;
            const conj = k3 >= 2;
            var j: u32 = 0;
            while (j < 4) : (j += 2) {
                const a = base + j;
                const ra = @as(i32, st.s16(qx, a)) * st.s16(qy, a);
                const rb = @as(i32, st.s16(qx, a + 1)) * st.s16(qy, a + 1);
                st.set16(qz, a, sar32(if (conj) ra +% rb else ra -% rb, x32));
                const rc = @as(i32, st.s16(qx, a)) * st.s16(qy, a + 1);
                const rd = @as(i32, st.s16(qx, a + 1)) * st.s16(qy, a);
                st.set16(qz, a + 1, sar32(if (conj) rc -% rd else rc +% rd, x32));
            }
        },
        // (qx, qy, op_type)
        .vmulas_accx => {
            const qx = k0;
            const qy = k1;
            switch (k2) {
                Vmul.s8, Vmul.s16 => {
                    const n: u32 = if (k2 == Vmul.s8) 16 else 8;
                    for (0..n) |ii| {
                        const i: u32 = @intCast(ii);
                        const p: i32 = if (k2 == Vmul.s8) @as(i32, st.s8(qx, i)) * st.s8(qy, i) else @as(i32, st.s16(qx, i)) *% st.s16(qy, i);
                        st.accx +%= p;
                    }
                    if (st.accx > 0x7fffffffff) st.accx = 0x7fffffffff;
                    if (st.accx < -0x7fffffffff) st.accx = -0x7fffffffff;
                },
                Vmul.u8_ => {
                    for (0..16) |ii| {
                        const i: u32 = @intCast(ii);
                        st.accx +%= @as(i32, st.u8_(qx, i)) * st.u8_(qy, i);
                    }
                    if (st.accx > 0xffffffffff) st.accx = 0xffffffffff;
                    if (st.accx < 0) st.accx = 0;
                },
                Vmul.u16_ => {
                    for (0..8) |ii| {
                        const i: u32 = @intCast(ii);
                        st.accx +%= @as(u32, st.u16_(qx, i)) *% st.u16_(qy, i);
                    }
                    if (st.accx > 0xffffffffff) st.accx = 0xffffffffff;
                    if (st.accx < 0) st.accx = 0;
                },
                else => {},
            }
        },
        // (qx, qy, op_type)
        .vmulas_qacc => {
            const qx = k0;
            const qy = k1;
            var l = Qacc.load(&st.accq[0]);
            var h = Qacc.load(&st.accq[1]);
            switch (k2) {
                Vmul.s8 => {
                    for (0..8) |ii| {
                        const i: u32 = @intCast(ii);
                        l.s20[i] +%= @as(i32, st.s8(qx, i)) * st.s8(qy, i);
                        if (l.s20[i] > 0x7ffff) l.s20[i] = 0x7ffff;
                        if (l.s20[i] < -0x7ffff) l.s20[i] = -0x7ffff;
                        h.s20[i] +%= @as(i32, st.s8(qx, i + 8)) * st.s8(qy, i + 8);
                        if (h.s20[i] > 0x7ffff) h.s20[i] = 0x7ffff;
                        if (h.s20[i] < -0x7ffff) h.s20[i] = -0x7ffff;
                    }
                    l.save20(&st.accq[0]);
                    h.save20(&st.accq[1]);
                },
                Vmul.u8_ => {
                    for (0..8) |ii| {
                        const i: u32 = @intCast(ii);
                        var lu: u32 = @bitCast(l.s20[i]);
                        lu +%= @as(u32, st.u8_(qx, i)) * st.u8_(qy, i);
                        // The fork's -0xfffff.
                        if (lu > 0xfffff) lu = 0xfff00001;
                        l.s20[i] = @bitCast(lu);
                        var hu: u32 = @bitCast(h.s20[i]);
                        hu +%= @as(u32, st.u8_(qx, i + 8)) * st.u8_(qy, i + 8);
                        if (hu > 0xfffff) hu = 0xfff00001;
                        h.s20[i] = @bitCast(hu);
                    }
                    l.save20(&st.accq[0]);
                    h.save20(&st.accq[1]);
                },
                Vmul.s16 => {
                    for (0..4) |ii| {
                        const i: u32 = @intCast(ii);
                        l.s40[i] +%= @as(i64, st.s16(qx, i)) * st.s16(qy, i);
                        if (l.s40[i] > 0x7fffffffff) l.s40[i] = 0x7fffffffff;
                        if (l.s40[i] < -0x7fffffffff) l.s40[i] = -0x7fffffffff;
                        h.s40[i] +%= @as(i64, st.s16(qx, i + 4)) * st.s16(qy, i + 4);
                        if (h.s40[i] > 0x7fffffffff) h.s40[i] = 0x7fffffffff;
                        if (h.s40[i] < -0x7fffffffff) h.s40[i] = -0x7fffffffff;
                    }
                    l.save40(&st.accq[0]);
                    h.save40(&st.accq[1]);
                },
                Vmul.u16_ => {
                    for (0..4) |ii| {
                        const i: u32 = @intCast(ii);
                        var lu: u64 = @bitCast(l.s40[i]);
                        lu +%= @as(u64, st.u16_(qx, i)) * st.u16_(qy, i);
                        if (lu > 0xffffffffff) lu = 0xffffffffff;
                        l.s40[i] = @bitCast(lu);
                        var hu: u64 = @bitCast(h.s40[i]);
                        hu +%= @as(u64, st.u16_(qx, i + 4)) * st.u16_(qy, i + 4);
                        if (hu > 0xffffffffff) hu = 0xffffffffff;
                        h.s40[i] = @bitCast(hu);
                    }
                    l.save40(&st.accq[0]);
                    h.save40(&st.accq[1]);
                },
                else => {},
            }
        },
        // (qs0, qs1)
        .vmulas_qup => {
            const shift: i64 = st.sar_byte;
            var i: i64 = 0;
            while (i < 16 - shift) : (i += 1) st.setQb(k0, i, st.qb(k0, i + shift));
            i = 16 - shift;
            while (i < 16) : (i += 1) st.setQb(k0, i, st.qb(k1, i - (16 - shift)));
        },
        // (qx, qy, op_type, sel)
        .vsmulas => {
            const qx = k0;
            const qy = k1;
            var l = Qacc.load(&st.accq[0]);
            var h = Qacc.load(&st.accq[1]);
            if (k2 == Vmul.s8) {
                const t: i32 = st.s8(qy, k3 & 15);
                for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    l.s20[i] +%= @as(i32, st.s8(qx, i)) * t;
                    if (l.s20[i] > 0x7ffff) l.s20[i] = 0x7ffff;
                    if (l.s20[i] < -0x7ffff) l.s20[i] = -0x7ffff;
                    h.s20[i] +%= @as(i32, st.s8(qx, i + 8)) * t;
                    if (h.s20[i] > 0x7ffff) h.s20[i] = 0x7ffff;
                    if (h.s20[i] < -0x7ffff) h.s20[i] = -0x7ffff;
                }
                l.save20(&st.accq[0]);
                h.save20(&st.accq[1]);
            } else if (k2 == Vmul.s16) {
                const t: i32 = st.s16(qy, k3 & 7);
                for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    l.s40[i] +%= @as(i32, st.s16(qx, i)) *% t;
                    if (l.s40[i] > 0x7fffffffff) l.s40[i] = 0x7fffffffff;
                    if (l.s40[i] < -0x7fffffffff) l.s40[i] = -0x7fffffffff;
                    h.s40[i] +%= @as(i32, st.s16(qx, i + 4)) *% t;
                    if (h.s40[i] > 0x7fffffffff) h.s40[i] = 0x7fffffffff;
                    if (h.s40[i] < -0x7fffffffff) h.s40[i] = -0x7fffffffff;
                }
                l.save40(&st.accq[0]);
                h.save40(&st.accq[1]);
            }
        },
        // (qu, op_type, sel; a0)
        .srcmb_qacc => {
            const qu = k0;
            var l = Qacc.load(&st.accq[0]);
            var h = Qacc.load(&st.accq[1]);
            if (k1 == Vmul.s8) {
                for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    l.s20[i] = sar32(l.s20[i], x32);
                    h.s20[i] = sar32(h.s20[i], x32);
                    st.set8(qu, i, l.s20[i]);
                    st.set8(qu, i + 8, h.s20[i]);
                    if (l.s20[i] > 0x7f) st.set8(qu, i, 0x7f);
                    if (l.s20[i] < -0x7f) st.set8(qu, i, 0x80);
                    if (h.s20[i] > 0x7f) st.set8(qu, i + 8, 0x7f);
                    if (h.s20[i] < -0x7f) st.set8(qu, i + 8, 0x80);
                }
                l.save20(&st.accq[0]);
                h.save20(&st.accq[1]);
            } else if (k1 == Vmul.s16) {
                for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    l.s40[i] = sar64(l.s40[i], x32);
                    h.s40[i] = sar64(h.s40[i], x32);
                    st.set16(qu, i, l.s40[i]);
                    st.set16(qu, i + 4, h.s40[i]);
                    if (l.s40[i] > 0x7fff) st.set16(qu, i, 0x7fff);
                    if (l.s40[i] < -0x7fff) st.set16(qu, i, 0x8000);
                    if (h.s40[i] > 0x7fff) st.set16(qu, i + 4, 0x7fff);
                    if (h.s40[i] < -0x7fff) st.set16(qu, i + 4, 0x8000);
                }
                l.save40(&st.accq[0]);
                h.save40(&st.accq[1]);
            }
        },
        // (qs, op_type; ax, ay)
        .vrelu => {
            const qs = k0;
            const ax: i32 = @bitCast(x32);
            if (k1 == Vmul.s8) {
                for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    if (st.s8(qs, i) <= 0) {
                        const m = trunc16(sar32(@as(i32, st.s8(qs, i)) * trunc16(ax), y32));
                        st.set8(qs, i, m);
                    }
                }
            } else if (k1 == Vmul.s16) {
                for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    if (st.s16(qs, i) <= 0) {
                        const m = sar32(@as(i32, st.s16(qs, i)) *% ax, y32);
                        st.set16(qs, i, m);
                    }
                }
            }
        },
        // (qz, qx, qy, op_type; ay)
        .vprelu => {
            const qz = k0;
            const qx = k1;
            const qy = k2;
            if (k3 == Vmul.s8) {
                for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    if (st.s8(qx, i) <= 0) {
                        st.set8(qz, i, trunc16(sar32(@as(i32, st.s8(qx, i)) * st.s8(qy, i), x32)));
                    } else {
                        st.set8(qz, i, st.s8(qx, i));
                    }
                }
            } else if (k3 == Vmul.s16) {
                for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    if (st.s16(qx, i) <= 0) {
                        st.set16(qz, i, sar32(@as(i32, st.s16(qx, i)) * st.s16(qy, i), x32));
                    } else {
                        st.set16(qz, i, st.s16(qx, i));
                    }
                }
            }
        },
        // (qz, qx, qy, op_type)
        .vmax, .vmin => {
            const qz = k0;
            const qx = k1;
            const qy = k2;
            const mx = f == .vmax;
            switch (k3) {
                Vmul.s8 => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    const a = st.s8(qx, i);
                    const b = st.s8(qy, i);
                    st.set8(qz, i, if (if (mx) a >= b else a <= b) a else b);
                },
                Vmul.s16 => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    const a = st.s16(qx, i);
                    const b = st.s16(qy, i);
                    st.set16(qz, i, if (if (mx) a >= b else a <= b) a else b);
                },
                Vmul.s32 => for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    const a = st.s32(qx, i);
                    const b = st.s32(qy, i);
                    st.set32(qz, i, if (if (mx) a >= b else a <= b) a else b);
                },
                else => {},
            }
        },
        // (qz, qx, qy, op_type, op_sel)
        .vcmp => {
            const qz = k0;
            const qx = k1;
            const qy = k2;
            const t = struct {
                fn cmp(sel: u32, a: i64, b: i64) bool {
                    return switch (sel) {
                        Vcmp.eq => a == b,
                        Vcmp.lt => a < b,
                        else => a > b,
                    };
                }
            };
            if (k4 > 2) return 0;
            switch (k3) {
                Vmul.s8 => for (0..16) |ii| {
                    const i: u32 = @intCast(ii);
                    st.set8(qz, i, if (t.cmp(k4, st.s8(qx, i), st.s8(qy, i))) @as(i32, 0xff) else 0);
                },
                Vmul.s16 => for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    st.set16(qz, i, if (t.cmp(k4, st.s16(qx, i), st.s16(qy, i))) @as(i32, 0xffff) else 0);
                },
                Vmul.s32 => for (0..4) |ii| {
                    const i: u32 = @intCast(ii);
                    st.set32(qz, i, if (t.cmp(k4, st.s32(qx, i), st.s32(qy, i))) @as(i64, 0xffffffff) else 0);
                },
                else => {},
            }
        },
        // (qz, qx, qy, op_type)
        .bw_logic => {
            for (0..16) |i| {
                const a = st.q[k1][i];
                const b = st.q[k2][i];
                st.q[k0][i] = switch (k3) {
                    Bw.or_ => a | b,
                    Bw.and_ => a & b,
                    Bw.xor => a ^ b,
                    Bw.not => ~a,
                    else => st.q[k0][i],
                };
            }
        },
        // (qs0, qs1, op_type; sar)
        .sxci_2q => {
            const qs0 = k0;
            const qs1 = k1;
            const shift: i64 = @as(i32, @bitCast(x32)) +% 1;
            var tmp: [32]u8 = undefined;
            for (0..16) |i| {
                tmp[i] = st.q[qs0][i];
                tmp[i + 16] = st.q[qs1][i];
            }
            const T = struct {
                fn at(a: *const [32]u8, i: i64) u8 {
                    return if (i >= 0 and i < 32) a[@intCast(i)] else 0;
                }
            };
            if (k2 == Bw.shift_left) {
                var i: i64 = 0;
                while (i < @min(shift, 240)) : (i += 1) st.setQb(qs0, i, 0);
                i = @max(shift, -240);
                while (i < 16) : (i += 1) st.setQb(qs0, i, T.at(&tmp, i - shift));
                for (0..16) |j| st.setQb(qs1, @intCast(j), T.at(&tmp, 16 - shift + @as(i64, @intCast(j))));
            } else if (k2 == Bw.shift_right) {
                for (0..16) |j| st.setQb(qs0, @intCast(j), T.at(&tmp, @as(i64, @intCast(j)) + shift));
                var i: i64 = 0;
                i = @max(i, -240);
                while (i < 16 - shift) : (i += 1) st.setQb(qs1, i, T.at(&tmp, i + shift + 16));
                i = @max(16 - shift, -240);
                while (i < 16) : (i += 1) st.setQb(qs1, i, 0);
            }
        },
        // (qs0, qs1, low_high) -> data
        .srcq_64_rd => {
            const shift: usize = st.sar_byte;
            var tmp: [48]u8 = @splat(0);
            for (0..16) |i| {
                tmp[i] = st.q[k0][i];
                tmp[i + 16] = st.q[k1][i];
            }
            const at = shift + @as(usize, k2) * 8;
            if (k2 > 1) return st.u64_(k0, 0);
            var r: u64 = 0;
            for (0..8) |i| {
                const b: u8 = if (at + i < tmp.len) tmp[at + i] else 0;
                r |= @as(u64, b) << @intCast(8 * i);
            }
            return r;
        },
        // (qa, qs, op_type; sar)
        .vsx32 => {
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                if (k2 == Bw.shift_right) st.set32(k0, i, sar32(st.s32(k1, i), x32));
            }
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                if (k2 == Bw.shift_left) st.set32(k0, i, shl32(st.s32(k1, i), x32));
            }
        },
        // (qa, qs0, qs1, op_type)
        .src_q => {
            const sv: i64 = st.sar_byte;
            var tmp: [16]u8 = @splat(0);
            var i: i64 = 0;
            while (i < 16 - sv) : (i += 1) tmp[@intCast(i)] = st.qb(k1, i + sv);
            i = 0;
            while (i < sv) : (i += 1) {
                const d = 16 - sv + i;
                if (d >= 0 and d < 16) tmp[@intCast(d)] = st.qb(k2, i);
            }
            st.q[k0] = tmp;
            if (k3 == Vmul.qup) st.q[k1] = st.q[k2];
        },
        // (qa0, qx, qy, sar4) -> data
        .r2bf_st_low, .r2bf_st_high => {
            const qa0 = k0;
            const qx = k1;
            const qy = k2;
            if (f == .r2bf_st_low) {
                for (0..8) |ii| {
                    const i: u32 = @intCast(ii);
                    st.set16(qa0, i, @as(i32, st.s16(qx, i)) - st.s16(qy, i));
                }
            }
            const base: u32 = if (f == .r2bf_st_low) 0 else 4;
            var r: [4]i16 = undefined;
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                r[i] = trunc16(sar32(@as(i32, st.s16(qx, i + base)) + st.s16(qy, i + base), k3));
            }
            return pack16(r);
        },
        // (qa0, qa1, qx, qy, sel2)
        .r2bf => {
            const qx = k2;
            const qy = k3;
            var a: [8]i16 = @splat(0);
            var b: [8]i16 = @splat(0);
            const ia: [4]u32 = if (k4 == 1) .{ 0, 1, 4, 5 } else .{ 0, 1, 2, 3 };
            const ib: [4]u32 = if (k4 == 1) .{ 2, 3, 6, 7 } else .{ 4, 5, 6, 7 };
            if (k4 == 0 or k4 == 1) {
                for (0..4) |i| {
                    a[i] = st.s16(qx, ia[i]);
                    a[i + 4] = st.s16(qy, ia[i]);
                    b[i] = st.s16(qx, ib[i]);
                    b[i + 4] = st.s16(qy, ib[i]);
                }
            }
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                st.set16(k0, i, @as(i32, a[i]) + b[i]);
            }
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                st.set16(k0, i + 4, @as(i32, a[i]) - b[i]);
            }
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                st.set16(k1, i, @as(i32, a[i + 4]) + b[i + 4]);
            }
            for (0..4) |ii| {
                const i: u32 = @intCast(ii);
                st.set16(k1, i + 4, @as(i32, a[i + 4]) - b[i + 4]);
            }
        },
        // (qz, qx, qy, sel8; sar)
        .fft_cmul_ld => {
            if (k3 > 5) return 0;
            // The first lane is stored before the second is computed (qz
            // may be qx or qy).
            st.set16(k0, (k3 / 2) * 2, cmulPair(st, k1, k2, k3, x32)[0]);
            st.set16(k0, (k3 / 2) * 2 + 1, cmulPair(st, k1, k2, k3, x32)[1]);
        },
        // (qx, qy, qv, sel8, upd4, sar4; sar) -> data
        .fft_cmul_st_low => {
            const qx = k0;
            const qv = k2;
            var r: [4]i16 = @splat(0);
            switch (k4) {
                0 => for (0..4) |i| {
                    r[i] = st.s16(qv, @intCast(i));
                },
                1 => for (0..4) |i| {
                    r[i] = trunc16(sar32(st.s16(qx, @intCast(i)), k5));
                },
                2 => {
                    r[0] = trunc16(sar32(st.s16(qx, 0), k5));
                    r[1] = trunc16(sar32(st.s16(qx, 1), k5));
                    r[2] = st.s16(qv, 4);
                    r[3] = st.s16(qv, 5);
                },
                else => {},
            }
            return pack16(r);
        },
        .fft_cmul_st_high => {
            const qx = k0;
            const qv = k2;
            const p: [2]i16 = if (k3 <= 7) cmulPair(st, k0, k1, k3, x32) else .{ 0, 0 };
            var r: [4]i16 = @splat(0);
            switch (k4) {
                0, 1 => r = .{ st.s16(qv, 4), st.s16(qv, 5), p[0], p[1] },
                2 => r = .{ trunc16(sar32(st.s16(qx, 2), k5)), trunc16(sar32(st.s16(qx, 3), k5)), p[0], p[1] },
                else => {},
            }
            return pack16(r);
        },
        // (qa; as)
        .bitrev => {
            for (0..8) |ii| {
                const i: u32 = @intCast(ii);
                const v: u16 = @truncate(x32 +% i);
                st.set16(k0, i, v);
                const rev: i16 = @bitCast(reverse(v, st.fft_width));
                if (@as(i32, rev) > st.u16_(k0, i)) st.set16(k0, i, rev);
            }
        },
        // (qz, qz1, qx, qy, qm, sel2; sar)
        .fft_ams_s16, .fft_ams_s16_uqup, .fft_ams_s16_decp => {
            const lane: u32 = switch (f) {
                .fft_ams_s16 => 2,
                .fft_ams_s16_uqup => 0,
                else => 4,
            };
            ams(st, k0, k1, k2, k3, k4, k5, x32, lane);
        },
        // (qv, qz1, qx, qy, qm; as0, sar) -> data
        .fft_ams_st_0_low, .fft_ams_st_1_low => {
            const one = f == .fft_ams_st_1_low;
            const as0 = lanes16(x32);
            var r: [4]i16 = undefined;
            if (one) {
                r = .{ as0[0], as0[1], st.s16(k0, 0), st.s16(k0, 1) };
            } else {
                r = .{ as0[0] >> 1, as0[1] >> 1, st.s16(k0, 0) >> 1, st.s16(k0, 1) >> 1 };
            }
            return pack16(r);
        },
        .fft_ams_st_0_high, .fft_ams_st_1_high => {
            const one = f == .fft_ams_st_1_high;
            const qv = k0;
            const qz1 = k1;
            const qx = k2;
            const qy = k3;
            const qm = k4;
            const sar = y32;
            var r: [4]i16 = undefined;
            if (one) {
                r = .{ st.s16(qv, 2), st.s16(qv, 3), st.s16(qv, 4), st.s16(qv, 5) };
            } else {
                r = .{ st.s16(qv, 2) >> 1, st.s16(qv, 3) >> 1, st.s16(qv, 4) >> 1, st.s16(qv, 5) >> 1 };
            }
            const t0 = trunc16(@as(i32, st.s16(qx, 6)) + st.s16(qy, 6));
            const t1 = trunc16(@as(i32, st.s16(qx, 7)) - st.s16(qy, 7));
            const d6: i32 = @as(i32, st.s16(qx, 6)) - st.s16(qy, 6);
            const s7: i32 = @as(i32, st.s16(qx, 7)) + st.s16(qy, 7);
            const m6: i32 = st.s16(qm, 6);
            const m7: i32 = st.s16(qm, 7);
            var t: i64 = undefined;
            var t2: i16 = undefined;
            var t3: i16 = undefined;
            if (one) {
                t = mul32(s7, m7);
                t += mul32(d6, m6);
                t2 = trunc16(sar64(t, sar));
                t = mul32(s7, m6);
                t -= mul32(d6, m7);
                t3 = trunc16(sar64(t, sar));
            } else {
                t = mul32(d6, m6);
                t -= mul32(s7, m7);
                t2 = trunc16(sar64(t, sar));
                t = mul32(d6, m7);
                t += mul32(s7, m6);
                t3 = trunc16(sar64(t, sar));
            }
            const t4 = trunc16(@as(i32, t1) + t3);
            const t5 = trunc16(@as(i32, t0) + t2);
            st.set16(qz1, 6, @as(i32, t0) - t2);
            st.set16(qz1, 7, @as(i32, t3) - t1);
            st.temp_asm[1] = t4;
            st.temp_asm[0] = t5;
            return pack16(r);
        },
        .fft_ams_st_at => return @as(u32, @as(u16, @bitCast(st.temp_asm[0]))) | (@as(u32, @as(u16, @bitCast(st.temp_asm[1]))) << 16),
        // (qu; data_low, data_high)
        .fft_ams_ld_uaup => {
            var in: [32]u8 = undefined;
            @memcpy(in[0..16], &st.ua);
            std.mem.writeInt(u64, in[16..24], x, .little);
            std.mem.writeInt(u64, in[24..32], y, .little);
            const shift: usize = st.sar_byte;
            for (0..16) |i| st.q[k0][i] = if (i + shift < 32) in[i + shift] else 0;
            @memcpy(&st.ua, in[16..32]);
        },
        // (qu)
        .fft_ams_exchange_q => {
            const a = st.s32(k0, 0);
            st.set32(k0, 0, st.s32(k0, 3));
            st.set32(k0, 3, a);
            const b = st.s32(k0, 1);
            st.set32(k0, 1, st.s32(k0, 2));
            st.set32(k0, 2, b);
        },
        // (op_type; as, ax) -> data
        .wr_mask_gpio => {
            const g: u32 = st.gpio_out;
            switch (k0) {
                Gpio.mask => st.gpio_out = @truncate((g & ~y32) | (x32 & y32)),
                Gpio.set => st.gpio_out = @truncate(g | x32),
                Gpio.clr => st.gpio_out = @truncate(g & ~x32),
                Gpio.in => return st.gpio_out,
                else => {},
            }
        },
        // (; data)
        .ld_accx => st.accx = @bitCast(x & 0x000000ffffffffff),
        // (; shift) -> data
        .srs_accx => {
            st.accx = sar64(st.accx, x32);
            return @as(u32, @truncate(@as(u64, @bitCast(st.accx))));
        },
        // (op_type; data)
        .ld_qacc_h_32 => {
            const qacc = &st.accq[if (k0 == Wrur.qacc_l_0) 0 else 1];
            for (0..4) |i| qacc[16 + i] = @truncate(x32 >> @intCast(8 * i));
        },
        // (op_type, index; data)
        .ld_qacc_l_128 => {
            const qacc = &st.accq[if (k0 == Wrur.qacc_l_0) 0 else 1];
            for (0..8) |i| {
                const at = i + k1 * 8;
                if (at < 20) qacc[at] = @truncate(x >> @intCast(8 * i));
            }
        },
        // (op_type) -> data
        .st_qacc_h_32 => {
            const qacc = &st.accq[if (k0 == Wrur.qacc_l_0) 0 else 1];
            return std.mem.readInt(u32, qacc[16..20], .little);
        },
        // (op_type, index) -> data
        .st_qacc_l_128 => {
            const qacc = &st.accq[if (k0 == Wrur.qacc_l_0) 0 else 1];
            var r: u64 = 0;
            for (0..8) |i| {
                const at = i + k1 * 8;
                const b: u8 = if (at < 20) qacc[at] else 0;
                r |= @as(u64, b) << @intCast(8 * i);
            }
            return r;
        },
        .st_accx => return @as(u64, @bitCast(st.accx)) & 0x000000ffffffffff,
        // (low_high; data)
        .ld_ua_state => std.mem.writeInt(u64, st.ua[k0 * 8 ..][0..8], x, .little),
        // (low_high) -> data
        .st_ua_state => return std.mem.readInt(u64, st.ua[k0 * 8 ..][0..8], .little),
        // (qu, sel4; data)
        .ldxq_32 => st.set32(k0, k1, x32),
        // (qv, sel4) -> data
        .stxq_32 => return st.u32_(k0, k1),
        // (qs, sel8) -> offset
        .ldstxq_addr => {
            const off: i32 = st.s16(k0, k1);
            return @as(u32, @bitCast(off *% 4 -% 4));
        },
    }
    return 0;
}

/// fft_cmul's pair for `sel8` (shared by EE.FFT.CMUL.S16.LD.XP and
/// .ST.XP's high half): lanes 2*(sel8/2) and the next, conjugated on odd.
fn cmulPair(st: *State, qx: u32, qy: u32, sel8: u32, sar: u32) [2]i16 {
    const a = (sel8 / 2) * 2;
    const x0: i32 = st.s16(qx, a);
    const x1: i32 = st.s16(qx, a + 1);
    const y0: i32 = st.s16(qy, a);
    const y1: i32 = st.s16(qy, a + 1);
    var t: i64 = undefined;
    var r: [2]i16 = undefined;
    if (sel8 % 2 == 0) {
        t = mul32(x0, y0);
        t += mul32(x1, y1);
        r[0] = trunc16(sar64(t, sar));
        t = mul32(x1, y0);
        t -= mul32(x0, y1);
        r[1] = trunc16(sar64(t, sar));
    } else {
        t = mul32(x0, y0);
        t -= mul32(x1, y1);
        r[0] = trunc16(sar64(t, sar));
        t = mul32(x1, y0);
        t += mul32(x0, y1);
        r[1] = trunc16(sar64(t, sar));
    }
    return r;
}

/// fft_ams_s16 and its two variants, at lanes `l` and `l + 1`.
fn ams(st: *State, qz: u32, qz1: u32, qx: u32, qy: u32, qm: u32, sel2: u32, sar: u32, l: u32) void {
    const t0 = trunc16(@as(i32, st.s16(qx, l)) + st.s16(qy, l));
    const t1 = trunc16(@as(i32, st.s16(qx, l + 1)) - st.s16(qy, l + 1));
    var t2: i16 = 0;
    var t3: i16 = 0;
    const d0: i32 = @as(i32, st.s16(qx, l)) - st.s16(qy, l);
    const s1: i32 = @as(i32, st.s16(qx, l + 1)) + st.s16(qy, l + 1);
    const m0: i32 = st.s16(qm, l);
    const m1: i32 = st.s16(qm, l + 1);
    if (sel2 == 0) {
        var t = mul32(d0, m0);
        t -= mul32(s1, m1);
        t2 = trunc16(sar64(t, sar));
        t = mul32(d0, m1);
        t += mul32(s1, m0);
        t3 = trunc16(sar64(t, sar));
    }
    if (sel2 == 1) {
        var t = mul32(s1, m1);
        t += mul32(d0, m0);
        t2 = trunc16(sar64(t, sar));
        t = mul32(s1, m0);
        t -= mul32(d0, m1);
        t3 = trunc16(sar64(t, sar));
    }
    st.set16(qz, l, @as(i32, t0) + t2);
    st.set16(qz, l + 1, @as(i32, t1) + t3);
    st.set16(qz1, l, @as(i32, t0) - t2);
    st.set16(qz1, l + 1, @as(i32, t3) - t1);
}

/// The fork's reverse(): `order` low bits of `x` reversed, its `1 << i`
/// taking the count modulo 32 as the host's shift does.
fn reverse(x: u16, order: u32) u16 {
    var r: u16 = 0;
    var i: u32 = 0;
    while (i < order) : (i += 1) {
        if (@as(u32, x) & (@as(u32, 1) << @intCast(i & 31)) != 0) {
            const sh = (order -% i -% 1) & 31;
            r |= @truncate(@as(u32, 1) << @intCast(sh));
        }
    }
    return r;
}

test "qacc 20- and 40-bit views round-trip" {
    var b: [20]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @truncate(i * 37 + 11);
    const q = Qacc.load(&b);
    var c: [20]u8 = undefined;
    q.save20(&c);
    try std.testing.expectEqualSlices(u8, &b, &c);
    q.save40(&c);
    try std.testing.expectEqualSlices(u8, &b, &c);
}

test "vadds.s8 saturates at +-127, vsubs.u8 below zero to 0xff" {
    var st: State = .{};
    st.q[1] = @splat(0x70);
    st.q[2] = @splat(0x20);
    _ = helper(&st, ctl(.vadds, &.{ 0, 1, 2, Ldqa.s8 }), 0, 0, 0);
    try std.testing.expectEqual(@as(u8, 0x7f), st.q[0][0]);
    _ = helper(&st, ctl(.vsubs, &.{ 0, 2, 1, Ldqa.u8_ }), 0, 0, 0);
    try std.testing.expectEqual(@as(u8, 0xff), st.q[0][3]);
}
