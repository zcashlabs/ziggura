//! Division-free Gallant-Lambert-Vanstone (GLV) scalar decomposition for Vesta.
//!
//! Vesta (`y^2 = x^3 + 5` over `Fq`, prime order `p = |Fp|`) admits the efficient
//! endomorphism `phi(x, y) = (beta_q * x, y) = [lambda_p](x, y)`. Any canonical
//! scalar `k in [0, p)` decomposes into `k = s0 + s1 * lambda_p (mod p)` with
//! `|s0|, |s1| < 2^127`, halving the window count of Vesta multi-scalar multiplications.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");

pub const Fp = pallas.Fp;
pub const Fq = pallas.Fq;

pub const beta_q_u256: u256 =
    0x06819a58283e528e511db4d81cf70f5a0fed467d47c033af2aa9d2e050aa0e4f;
pub const lambda_p_u256: u256 =
    0x12ccca834acdba712caad5dc57aab1b01d1f8bd237ad31491dad5ebdfdfe4ab9;
pub const order: u256 = pallas.fp_modulus;

pub const beta_q: Fq = Fq.from_u256_comptime(beta_q_u256);

const a: u128 = 0x49e69d1640f049157fcae1c700000000;
const c: u128 = 0x49e69d1640a899538cb1279300000001;
const b: u128 = a + c;

// Precomputed 312-bit Babai rounding reciprocals: round(c * 2^312 / p), round(b * 2^312 / p).
// With shift S = 312, |g/2^S - c/p| <= 2^-313, so for all k < p < 2^255:
// |eps_m|, |eps_n| <= 1/2 + p/2^313 < 1/2 + 2^-58, guaranteeing
// |x|, |y| <= (1/2 + 2^-58) * (c + b) < 0.87 * 2^127 < 2^127.
const babai_shift: u16 = 312;
const g1: u256 = (@as(u512, c) * (@as(u512, 1) << babai_shift) + order / 2) / order;
const g2: u256 = (@as(u512, b) * (@as(u512, 1) << babai_shift) + order / 2) / order;

comptime {
    @setEvalBranchQuota(20_000);
    assert((@as(u384, c) + @as(u384, b) * lambda_p_u256) % order == 0);
    assert((@as(u384, a) + order - (@as(u384, c) * lambda_p_u256) % order) % order == 0);
    assert(@as(u256, c) * c + @as(u256, a) * b == order);
    assert((g1 >> 192) == 0);
    assert((g2 >> 192) == 0);
    assert(order < (@as(u256, 1) << 255));
    assert((@as(u256, c) + b) * 51 / 100 < (@as(u256, 1) << 127));
    assert(beta_q.square().mul(beta_q).eql(Fq.one));
    assert(!beta_q.eql(Fq.one));
}

pub const Split = struct {
    lo: [2]u64,
    hi: [2]u64,
    lo_neg: bool,
    hi_neg: bool,
};

inline fn limbs_to_u256(l: [4]u64) u256 {
    comptime {
        assert(@sizeOf([4]u64) == 32);
        assert(@bitSizeOf(u256) == 256);
    }
    return @as(u256, l[0]) |
        (@as(u256, l[1]) << 64) |
        (@as(u256, l[2]) << 128) |
        (@as(u256, l[3]) << 192);
}

/// Computes `round(k * g / 2^312)` for a 255-bit scalar `k` and 186-bit reciprocal `g`.
inline fn mul_shift(k: u256, comptime g: u256) u128 {
    comptime {
        assert((g >> 192) == 0);
        assert(babai_shift == 312);
    }
    const prod: u512 = @as(u512, k) * @as(u512, g);
    const rounded: u512 = (prod + (@as(u512, 1) << (babai_shift - 1))) >> babai_shift;
    return @intCast(rounded);
}

/// Decomposes canonical scalar limbs `k < p` into signed 127-bit halves `(lo, hi)`
/// satisfying `(±lo) + (±hi) * lambda_p == k (mod p)` with `lo, hi < 2^127`.
pub inline fn split(limbs: [4]u64) Split {
    comptime {
        assert(a < (@as(u128, 1) << 127));
        assert(c < (@as(u128, 1) << 127));
    }
    const k = limbs_to_u256(limbs);
    assert(k < order);
    const m: u128 = mul_shift(k, g1);
    const n: u128 = mul_shift(k, g2);

    // x = k - m*c - n*a (exact in signed 256-bit arithmetic, |x| < 2^127).
    const sub_x: u256 = @as(u256, m) * @as(u256, c) + @as(u256, n) * @as(u256, a);
    const lo_neg = k < sub_x;
    const abs_x_u256: u256 = if (lo_neg) sub_x - k else k - sub_x;
    assert(abs_x_u256 < (@as(u256, 1) << 127));
    const abs_x: u128 = @intCast(abs_x_u256);

    // y = n*c - m*b (exact in signed 256-bit arithmetic, |y| < 2^127).
    const nc: u256 = @as(u256, n) * @as(u256, c);
    const mb: u256 = @as(u256, m) * @as(u256, b);
    const hi_neg = nc < mb;
    const abs_y_u256: u256 = if (hi_neg) mb - nc else nc - mb;
    assert(abs_y_u256 < (@as(u256, 1) << 127));
    const abs_y: u128 = @intCast(abs_y_u256);

    return .{
        .lo = .{ @truncate(abs_x), @truncate(abs_x >> 64) },
        .hi = .{ @truncate(abs_y), @truncate(abs_y >> 64) },
        .lo_neg = lo_neg,
        .hi_neg = hi_neg,
    };
}

/// Extracts signed Booth window digit in `[-2^(c-1), +2^(c-1)]` from a 127-bit unsigned scalar.
pub inline fn signed_window_127(
    comptime window_bits: u32,
    limbs: [2]u64,
    window_index: u32,
) i32 {
    const half: i32 = @as(i32, 1) << @intCast(window_bits - 1);
    const radix: i32 = half * 2;
    const bit_offset: u32 = window_index * window_bits;
    const current: i32 = if (bit_offset >= 128) 0 else blk: {
        const li: u32 = bit_offset >> 6;
        const bi: u32 = bit_offset & 63;
        const sr: u6 = @intCast(bi);
        const mask: u64 = (@as(u64, 1) << window_bits) - 1;
        var raw: u64 = limbs[li] >> sr;
        if (bi + window_bits > 64 and li == 0) {
            raw |= limbs[1] << @intCast(64 - bi);
        }
        break :blk @intCast(raw & mask);
    };
    const carry_in: i32 = if (window_index == 0) 0 else blk: {
        const prev = bit_offset - 1;
        break :blk @intCast((limbs[prev >> 6] >> @intCast(prev & 63)) & 1);
    };
    const carry_out: i32 = if (current >= half) 1 else 0;
    const digit: i32 = current + carry_in - (carry_out * radix);
    comptime {
        assert(window_bits >= 4);
        assert(window_bits <= 13);
    }
    return digit;
}

const testing = std.testing;

test "Vesta GLV split reconstructs scalars mod p with exact 127-bit bounds" {
    const vesta = @import("vesta.zig");
    const g = vesta.Point.generator;
    const phi_g = vesta.Point{ .x = g.x.mul(beta_q), .y = g.y, .z = g.z };
    try testing.expect(g.mul(Fp.from_u256_comptime(lambda_p_u256)).eql(phi_g));

    var prng = std.Random.DefaultPrng.init(0x5665_7374_6147_4c56);
    const edges = [_]u256{
        0,
        1,
        2,
        a,
        b,
        c,
        lambda_p_u256,
        order - lambda_p_u256,
        order / 2,
        order / 2 + 1,
        (@as(u256, 1) << 128) - 1,
        @as(u256, 1) << 128,
        @as(u256, 1) << 254,
        order - 2,
        order - 1,
        0x3f0ac9d10c44d68f24ff7df1c39952c7ff7a83c22f8e383d144dba474bdab8b0,
        0x3fbbbcca71b3fe1a7d4845dc879d665b92efeaa6a33e2c14e0fa9a68470878fc,
        0x3f806de02e82778cf40150378f8c1344d9076e519668df9b45490d16c1b1be56,
    };
    for (0..4096) |i| {
        const k = if (i < edges.len) edges[i] else prng.random().int(u256) % order;
        const limbs = [4]u64{
            @truncate(k),
            @truncate(k >> 64),
            @truncate(k >> 128),
            @truncate(k >> 192),
        };
        const sp = split(limbs);
        const lo_u: u128 = @as(u128, sp.lo[0]) | (@as(u128, sp.lo[1]) << 64);
        const hi_u: u128 = @as(u128, sp.hi[0]) | (@as(u128, sp.hi[1]) << 64);
        try testing.expect(lo_u < (@as(u128, 1) << 127));
        try testing.expect(hi_u < (@as(u128, 1) << 127));
        const x: i256 = if (sp.lo_neg) -@as(i256, lo_u) else @as(i256, lo_u);
        const y: i256 = if (sp.hi_neg) -@as(i256, hi_u) else @as(i256, hi_u);
        const recomb = @as(i512, x) + @as(i512, y) * @as(i512, lambda_p_u256);
        try testing.expectEqual(k, @as(u256, @intCast(@mod(recomb, @as(i512, order)))));
    }
}
