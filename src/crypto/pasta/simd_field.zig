//! Portable 8-wide SIMD (`@Vector(8, u64)`) radix-2^29 Montgomery arithmetic for Pasta fields.
//!
//! Exploits the sparse Pasta prime shape in radix 2^29 (`R = 2^261`):
//! `m[0] == 1` (`-m^{-1} mod 2^29 == 2^29 - 1`, zero multiply for `k`),
//! `m[5..8] == 0` (zero multiplies), and `m[8] == 2^22` (pure shift).
//! On AVX-512 CPUs this maps to 512-bit `vpmuludq`/`vpaddq` (8 lanes/instruction);
//! on AVX2/NEON/other targets Zig lowers `@Vector(8, u64)` cleanly to native SIMD.

const std = @import("std");
const assert = std.debug.assert;

pub const lanes: usize = 8;
pub const V = @Vector(lanes, u64);
pub const Elem = [9]V;

const mask29: u64 = (1 << 29) - 1;
const v_mask29: V = @splat(mask29);

inline fn mul32(a: V, b: V) V {
    comptime {
        assert(lanes == 8);
        assert(mask29 < (@as(u64, 1) << 30));
    }
    const a32: @Vector(lanes, u32) = @truncate(a);
    const b32: @Vector(lanes, u32) = @truncate(b);
    return @as(V, a32) *% @as(V, b32);
}

fn limbs29_from_u256(comptime v: u256) [9]u64 {
    var out: [9]u64 = undefined;
    inline for (0..9) |i| out[i] = @truncate((v >> (29 * i)) & mask29);
    assert(out[8] <= mask29);
    assert(out[0] == @as(u64, @truncate(v & mask29)));
    return out;
}

fn splat_u256(comptime v: u256) Elem {
    const l = limbs29_from_u256(v);
    var out: Elem = undefined;
    inline for (0..9) |i| out[i] = @splat(l[i]);
    assert(out[0][0] == l[0]);
    assert(out[8][0] == l[8]);
    return out;
}

fn make_bias(comptime p: u256, comptime mult: comptime_int) [9]u64 {
    comptime {
        assert(mult >= 2 and mult <= 8);
        const mp: comptime_int = mult * @as(comptime_int, p);
        var l: [9]u64 = undefined;
        for (0..9) |i| l[i] = @intCast((mp >> (29 * i)) & ((1 << 29) - 1));
        var b: [9]u64 = undefined;
        b[0] = l[0] + (1 << 29);
        for (1..8) |i| b[i] = l[i] + (1 << 29) - 1;
        b[8] = l[8] - 1;
        var sum: comptime_int = 0;
        for (0..9) |i| sum += @as(comptime_int, b[i]) << (29 * i);
        assert(sum == mp);
        return b;
    }
}

pub fn SimdField(comptime F: type) type {
    const p: u256 = F.modulus_u256;
    const m = limbs29_from_u256(p);
    const r_u256: u256 = @intCast((@as(u512, 1) << 261) % p);
    const r2_u256: u256 = @intCast((@as(u512, r_u256) * @as(u512, r_u256)) % p);
    const to_261_u256: u256 = @intCast((@as(u512, 1) << 266) % p);
    const to_256_u256: u256 = @intCast((@as(u512, 1) << 256) % p);

    comptime {
        assert(m[0] == 1);
        assert(m[5] == 0 and m[6] == 0 and m[7] == 0);
        assert(m[8] == (@as(u64, 1) << 22));
    }

    const vm1: V = @splat(m[1]);
    const vm2: V = @splat(m[2]);
    const vm3: V = @splat(m[3]);
    const vm4: V = @splat(m[4]);

    const bias_2p: [9]u64 = make_bias(p, 2);
    const bias_4p: [9]u64 = make_bias(p, 4);

    return struct {
        pub const one: Elem = splat_u256(r_u256);
        pub const r2: Elem = splat_u256(r2_u256);
        pub const factor_to_261: Elem = splat_u256(to_261_u256);
        pub const factor_to_256: Elem = splat_u256(to_256_u256);

        pub inline fn splat_elem(comptime elem: F) Elem {
            const v: u256 = blk: {
                const l = elem.to_limbs();
                break :blk @as(u256, l[0]) | (@as(u256, l[1]) << 64) |
                    (@as(u256, l[2]) << 128) | (@as(u256, l[3]) << 192);
            };
            const mont261: u256 = @intCast((@as(u512, v) * @as(u512, r_u256)) % p);
            comptime assert(mont261 < p);
            return splat_u256(mont261);
        }

        /// Packs 8 raw 4x64-bit little-endian limb arrays into 9x29-bit SIMD form.
        pub fn pack_raw(inputs: [lanes][4]u64) Elem {
            var out: Elem = undefined;
            inline for (0..9) |i| out[i] = @splat(0);
            inline for (0..lanes) |lane| {
                const w = inputs[lane];
                out[0][lane] = w[0] & mask29;
                out[1][lane] = (w[0] >> 29) & mask29;
                out[2][lane] = ((w[0] >> 58) | (w[1] << 6)) & mask29;
                out[3][lane] = (w[1] >> 23) & mask29;
                out[4][lane] = ((w[1] >> 52) | (w[2] << 12)) & mask29;
                out[5][lane] = (w[2] >> 17) & mask29;
                out[6][lane] = ((w[2] >> 46) | (w[3] << 18)) & mask29;
                out[7][lane] = (w[3] >> 11) & mask29;
                out[8][lane] = w[3] >> 40;
            }
            assert(out[8][0] < (1 << 24));
            assert(out[0][0] <= mask29);
            return out;
        }

        /// Packs 8 normal `< p` values into `2^261` Montgomery SIMD form.
        pub fn pack_normal(inputs: [lanes][4]u64) Elem {
            comptime assert(m[0] == 1);
            assert(inputs[0][3] < (@as(u64, 1) << 63));
            return mul(pack_raw(inputs), r2);
        }

        /// Packs 8 `F` elements (`2^256` Mont) into `2^261` Montgomery SIMD form.
        pub fn pack_mont256(inputs: [lanes]F) Elem {
            var raw: [lanes][4]u64 = undefined;
            inline for (0..lanes) |lane| raw[lane] = inputs[lane].limbs;
            assert(raw[0][3] < (@as(u64, 1) << 63));
            return mul(pack_raw(raw), factor_to_261);
        }

        /// Reduces an unreduced 9x29-bit lane value (`< 6*p`) to canonical `[4]u64 < p`.
        fn lane_to_canonical_u64x4(e: Elem, comptime lane: usize) [4]u64 {
            var c: u64 = 0;
            var l: [9]u64 = undefined;
            inline for (0..8) |i| {
                const v = e[i][lane] + c;
                l[i] = v & mask29;
                c = v >> 29;
            }
            l[8] = e[8][lane] + c;
            var u: u264 = 0;
            inline for (0..9) |i| u += @as(u264, l[i]) << (29 * i);
            var step: u32 = 0;
            while (step < 6 and u >= p) : (step += 1) u -= p;
            assert(u < p);
            assert(step <= 6);
            return .{
                @truncate(u),
                @truncate(u >> 64),
                @truncate(u >> 128),
                @truncate(u >> 192),
            };
        }

        /// Unpacks 8 already-`2^256`-Montgomery SIMD values directly to canonical `F` (zero muls).
        pub fn unpack_raw_mont256(e: Elem) [lanes]F {
            var out: [lanes]F = undefined;
            inline for (0..lanes) |lane| {
                out[lane] = .{ .limbs = lane_to_canonical_u64x4(e, lane) };
            }
            assert(out[0].limbs[3] < (@as(u64, 1) << 63));
            assert(out[7].limbs[3] < (@as(u64, 1) << 63));
            return out;
        }

        /// Converts 8 `2^261` Montgomery SIMD values to canonical normal `[4]u64 < p`.
        pub fn unpack_normal(e: Elem) [lanes][4]u64 {
            const reduced = from_mont261(e);
            var out: [lanes][4]u64 = undefined;
            inline for (0..lanes) |lane| out[lane] = lane_to_canonical_u64x4(reduced, lane);
            assert(out[0][3] < (@as(u64, 1) << 63));
            assert(out[7][3] < (@as(u64, 1) << 63));
            return out;
        }

        /// Converts 8 `2^261` Montgomery SIMD values back to canonical `F` (`2^256` Mont).
        pub fn unpack_mont256(e: Elem) [lanes]F {
            const conv = mul(e, factor_to_256);
            var out: [lanes]F = undefined;
            inline for (0..lanes) |lane| {
                out[lane] = .{ .limbs = lane_to_canonical_u64x4(conv, lane) };
            }
            assert(out[0].limbs[3] < (@as(u64, 1) << 63));
            assert(out[7].limbs[3] < (@as(u64, 1) << 63));
            return out;
        }

        inline fn carry_prop(t: *[9]V) void {
            comptime assert(mask29 == (1 << 29) - 1);
            inline for (0..8) |j| {
                t[j + 1] +%= t[j] >> @splat(29);
                t[j] &= v_mask29;
            }
            assert(t[0][0] <= mask29);
        }

        /// 8-wide CIOS Montgomery multiplication mod `p` (`R = 2^261`, outputs `< 2*p`).
        pub fn mul(a: Elem, b: Elem) Elem {
            comptime {
                assert(m[0] == 1);
                assert(m[8] == (@as(u64, 1) << 22));
            }
            var t: [10]V = @splat(@splat(0));
            inline for (0..9) |i| {
                const ai = a[i];
                inline for (0..9) |j| t[j] +%= mul32(ai, b[j]);
                const k = (@as(V, @splat(0)) -% t[0]) & v_mask29;
                const c0 = (t[0] +% k) >> @splat(29);
                t[0] = t[1] +% c0 +% mul32(k, vm1);
                t[1] = t[2] +% mul32(k, vm2);
                t[2] = t[3] +% mul32(k, vm3);
                t[3] = t[4] +% mul32(k, vm4);
                t[4] = t[5];
                t[5] = t[6];
                t[6] = t[7];
                t[7] = t[8] +% (k << @splat(22));
                t[8] = t[9];
                t[9] = @splat(0);
            }
            var out: Elem = t[0..9].*;
            carry_prop(&out);
            return out;
        }

        /// 8-wide dedicated SOS Montgomery squaring mod `p` (`45 + 36 = 81` vector muls).
        pub fn sq(a: Elem) Elem {
            comptime {
                assert(m[0] == 1);
                assert(m[8] == (@as(u64, 1) << 22));
            }
            var t: [18]V = @splat(@splat(0));
            inline for (0..9) |i| {
                t[2 * i] +%= mul32(a[i], a[i]);
                const a2 = a[i] << @splat(1);
                inline for (i + 1..9) |j| t[i + j] +%= mul32(a2, a[j]);
            }
            inline for (0..9) |i| {
                const k = (@as(V, @splat(0)) -% t[i]) & v_mask29;
                const c0 = (t[i] +% k) >> @splat(29);
                t[i + 1] +%= c0 +% mul32(k, vm1);
                t[i + 2] +%= mul32(k, vm2);
                t[i + 3] +%= mul32(k, vm3);
                t[i + 4] +%= mul32(k, vm4);
                t[i + 8] +%= k << @splat(22);
            }
            var out: Elem = t[9..18].*;
            carry_prop(&out);
            return out;
        }

        /// 8-wide Montgomery reduction `a * 2^{-261} mod p` (`36` vector muls).
        pub fn from_mont261(a: Elem) Elem {
            comptime {
                assert(m[0] == 1);
                assert(m[8] == (@as(u64, 1) << 22));
            }
            var t: [18]V = @splat(@splat(0));
            inline for (0..9) |i| t[i] = a[i];
            inline for (0..9) |i| {
                const k = (@as(V, @splat(0)) -% t[i]) & v_mask29;
                const c0 = (t[i] +% k) >> @splat(29);
                t[i + 1] +%= c0 +% mul32(k, vm1);
                t[i + 2] +%= mul32(k, vm2);
                t[i + 3] +%= mul32(k, vm3);
                t[i + 4] +%= mul32(k, vm4);
                t[i + 8] +%= k << @splat(22);
            }
            var out: Elem = t[9..18].*;
            carry_prop(&out);
            return out;
        }

        pub inline fn add(a: Elem, b: Elem) Elem {
            comptime assert(m[0] == 1);
            var out: Elem = undefined;
            inline for (0..9) |i| out[i] = a[i] +% b[i];
            carry_prop(&out);
            return out;
        }

        /// Borrow-free `a + 2*p - b` (valid for carry-propagated `b < p` / `b[8] < 2^23`).
        pub inline fn sub_2p(a: Elem, b: Elem) Elem {
            comptime assert(m[0] == 1);
            var out: Elem = undefined;
            inline for (0..9) |i| out[i] = a[i] +% @as(V, @splat(bias_2p[i])) -% b[i];
            carry_prop(&out);
            return out;
        }

        /// Borrow-free `a + 4*p - b` (valid for carry-propagated `b < 4*p - 2^232`).
        pub inline fn sub(a: Elem, b: Elem) Elem {
            comptime assert(m[0] == 1);
            var out: Elem = undefined;
            inline for (0..9) |i| out[i] = a[i] +% @as(V, @splat(bias_4p[i])) -% b[i];
            carry_prop(&out);
            return out;
        }
    };
}

const testing = std.testing;

test "8-wide SIMD radix-2^29 Montgomery ops match pallas Fp and Fq" {
    const pallas = @import("pallas.zig");
    inline for (.{ pallas.Fp, pallas.Fq }) |F| {
        const S = SimdField(F);
        var prng = std.Random.DefaultPrng.init(0x5349_4d44_4671_3239);
        const rng = prng.random();
        for (0..32) |_| {
            var a: [lanes]F = undefined;
            var b: [lanes]F = undefined;
            for (0..lanes) |i| {
                var w1: [64]u8 = undefined;
                var w2: [64]u8 = undefined;
                rng.bytes(&w1);
                rng.bytes(&w2);
                a[i] = F.from_bytes_wide(w1);
                b[i] = F.from_bytes_wide(w2);
            }
            const sa = S.pack_mont256(a);
            const sb = S.pack_mont256(b);
            const prod = S.unpack_mont256(S.mul(sa, sb));
            const sqd = S.unpack_mont256(S.sq(sa));
            const diff = S.unpack_mont256(S.mul(S.sub(sa, sb), S.one));
            const sum = S.unpack_mont256(S.mul(S.add(sa, sb), S.one));
            const norm = S.unpack_normal(sa);
            for (0..lanes) |i| {
                try testing.expect(prod[i].eql(a[i].mul(b[i])));
                try testing.expect(sqd[i].eql(a[i].square()));
                try testing.expect(diff[i].eql(a[i].sub(b[i])));
                try testing.expect(sum[i].eql(a[i].add(b[i])));
                try testing.expectEqual(a[i].to_limbs(), norm[i]);
            }
        }
    }
}
