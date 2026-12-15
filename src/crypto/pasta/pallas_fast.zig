//! Fast Pallas RedPallas verification and 4-way batch point decompression.
//!
//! Eliminates 384-bit division in GLV scalar splitting via Babai multiply-shift,
//! precomputes affine width-7 odd-multiple tables for the fixed Orchard spend-auth
//! and binding basepoints, and decodes four compressed Pallas points in parallel
//! via `Fp.sqrt_x4`.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");
const glv = @import("glv.zig");

const Fp = pallas.Fp;
const Fq = pallas.Fq;
const Affine = pallas.Affine;
const Point = pallas.Point;

const beta_fp: Fp = Fp.from_u256_comptime(glv.beta);
const order: u256 = glv.order;
const a: u128 = 0x49e69d1640a899538cb1279300000000;
const c: u128 = 0x49e69d1640f049157fcae1c700000001;
const b: u128 = a + c;

// Precomputed 312-bit Babai rounding reciprocals for Pallas order q.
// With shift S = 312, |g/2^S - a/q| <= 2^-313, so for all k < q < 2^255:
// |eps_m|, |eps_n| <= 1/2 + q/2^313 < 1/2 + 2^-58, guaranteeing
// |x|, |y| <= (1/2 + 2^-58) * (a + b) < 0.87 * 2^127 < 2^127 - 64.
const babai_shift: u16 = 312;
const g1: u256 = (@as(u512, a) * (@as(u512, 1) << babai_shift) + order / 2) / order;
const g2: u256 = (@as(u512, b) * (@as(u512, 1) << babai_shift) + order / 2) / order;

const fixed_odd_count: usize = 32; // width-7 wNAF: odd multiples 1, 3, ..., 63

comptime {
    @setEvalBranchQuota(20_000);
    assert(@as(u256, a) * a + @as(u256, b) * c == order);
    assert((g1 >> 192) == 0);
    assert((g2 >> 192) == 0);
    assert(order < (@as(u256, 1) << 255));
    assert((@as(u256, a) + b) * 51 / 100 < (@as(u256, 1) << 127) - 64);
    assert(fixed_odd_count == 32);
}

inline fn mul_shift(k: u256, comptime g: u256) u128 {
    comptime {
        assert((g >> 192) == 0);
        assert(babai_shift == 312);
    }
    const prod: u512 = @as(u512, k) * @as(u512, g);
    const rounded: u512 = (prod + (@as(u512, 1) << (babai_shift - 1))) >> babai_shift;
    return @intCast(rounded);
}

/// Division-free Pallas GLV split: returns `[x, y]` with `|x|, |y| < 2^127 - 64`
/// satisfying `x + y * lambda == k (mod q)`.
pub inline fn split_limbs(limbs: [4]u64) [2]i128 {
    comptime {
        assert(a < (@as(u128, 1) << 127));
        assert(c < (@as(u128, 1) << 127));
    }
    const k: u256 = @as(u256, limbs[0]) |
        (@as(u256, limbs[1]) << 64) |
        (@as(u256, limbs[2]) << 128) |
        (@as(u256, limbs[3]) << 192);
    assert(k < order);
    const m: u128 = mul_shift(k, g1);
    const n: u128 = mul_shift(k, g2);

    const sub_x: u256 = @as(u256, m) * @as(u256, a) + @as(u256, n) * @as(u256, c);
    const abs_x: u256 = if (k < sub_x) sub_x - k else k - sub_x;
    assert(abs_x < (@as(u256, 1) << 127) - 64);
    const x: i128 = if (k < sub_x) -@as(i128, @intCast(abs_x)) else @as(i128, @intCast(abs_x));

    const na: u256 = @as(u256, n) * @as(u256, a);
    const mb: u256 = @as(u256, m) * @as(u256, b);
    const abs_y: u256 = if (na < mb) mb - na else na - mb;
    assert(abs_y < (@as(u256, 1) << 127) - 64);
    const y: i128 = if (na < mb) -@as(i128, @intCast(abs_y)) else @as(i128, @intCast(abs_y));
    return .{ x, y };
}

/// Width-7 signed non-adjacent form for a 127-bit signed GLV half-scalar.
fn recode_w7(scalar: i128) glv.Digits {
    var digits: glv.Digits = @splat(0);
    var remaining = @abs(scalar);
    for (&digits) |*digit| {
        if ((remaining & 1) == 1) {
            const bits: u7 = @truncate(remaining);
            const low: i8 = @as(i7, @bitCast(bits));
            assert(@abs(low) < 2 * fixed_odd_count and (@abs(low) & 1) == 1);
            digit.* = if (scalar < 0) -low else low;
            if (low < 0) remaining += @abs(low) else remaining -= @abs(low);
        }
        remaining >>= 1;
    }
    assert(remaining == 0);
    return digits;
}

const FixedTables = struct {
    spend: [fixed_odd_count]Affine,
    binding: [fixed_odd_count]Affine,
};

var fixed_tables: FixedTables = undefined;
var fixed_once = std.once(init_fixed_tables);

fn build_fixed_table(base: Point, out: *[fixed_odd_count]Affine) void {
    assert(!base.is_identity());
    const twice = base.double();
    var jac: [fixed_odd_count]Point = undefined;
    jac[0] = base;
    for (1..fixed_odd_count) |i| jac[i] = jac[i - 1].add(twice);
    var scratch: [fixed_odd_count]Fp = undefined;
    Point.batch_normalize(&jac, out, &scratch);
    assert(!out[0].is_identity());
    assert(!out[fixed_odd_count - 1].is_identity());
}

fn init_fixed_tables() void {
    build_fixed_table(Point.spend_auth_base, &fixed_tables.spend);
    build_fixed_table(Point.binding_base, &fixed_tables.binding);
}

inline fn add_fixed_digit(
    acc: Point,
    table: *const [fixed_odd_count]Affine,
    digit: i8,
    comptime endo: bool,
) Point {
    if (digit == 0) return acc;
    var term = table[@abs(digit) >> 1];
    if (digit < 0) term.y = term.y.neg();
    if (endo) term.x = term.x.mul(beta_fp);
    return acc.add_affine_fast(term);
}

fn odd_multiples_vk_affine(vk: Affine) [glv.odd_count]Affine {
    assert(vk.infinity or !vk.x.is_zero());
    var out: [glv.odd_count]Affine = @splat(Affine.identity);
    if (vk.infinity) return out;

    const base = Point.from_affine(vk);
    const twice = base.double_fast();
    var jac: [glv.odd_count]Point = undefined;
    jac[0] = base;
    jac[1] = twice.add_affine_fast(vk);
    for (2..glv.odd_count) |i| jac[i] = jac[i - 1].add_fast(twice);

    out[0] = vk;
    var pref: [glv.odd_count]Fp = undefined;
    var cur = Fp.one;
    for (1..glv.odd_count) |i| {
        pref[i] = cur;
        if (!jac[i].z.is_zero()) cur = cur.mul(jac[i].z);
    }
    var inv = cur.invert().?;
    var j: usize = glv.odd_count;
    while (j > 1) {
        j -= 1;
        if (jac[j].z.is_zero()) {
            out[j] = Affine.identity;
            continue;
        }
        const z_inv = pref[j].mul(inv);
        inv = inv.mul(jac[j].z);
        const z2 = z_inv.square();
        out[j] = .{ .x = jac[j].x.mul(z2), .y = jac[j].y.mul(z2.mul(z_inv)), .infinity = false };
    }
    assert(!cur.is_zero());
    return out;
}

inline fn add_vk_digit(
    acc: Point,
    table: *const [glv.odd_count]Affine,
    digit: i8,
    comptime endo: bool,
) Point {
    if (digit == 0) return acc;
    var term = table[@abs(digit) >> 1];
    if (term.infinity) return acc;
    if (digit < 0) term.y = term.y.neg();
    if (endo) term.x = term.x.mul(beta_fp);
    return acc.add_affine_fast(term);
}

/// Computes `[s]base(kind) + [neg_c]vk` using precomputed width-7 affine tables for `base`.
pub fn mul_fixed_and_vk(kind: pallas.Kind, s: Fq, vk: Affine, neg_c: Fq) Point {
    fixed_once.call();
    const base_tbl = switch (kind) {
        .spend => &fixed_tables.spend,
        .binding => &fixed_tables.binding,
    };
    const sp_s = split_limbs(s.to_limbs());
    const sp_c = split_limbs(neg_c.to_limbs());
    const d0 = recode_w7(sp_s[0]);
    const d1 = recode_w7(sp_s[1]);
    const d2 = glv.recode(sp_c[0]);
    const d3 = glv.recode(sp_c[1]);
    const vk_tbl = odd_multiples_vk_affine(vk);

    var acc = Point.identity;
    var i: u32 = d0.len;
    while (i != 0) {
        i -= 1;
        acc = acc.double_fast();
        acc = add_fixed_digit(acc, base_tbl, d0[i], false);
        acc = add_fixed_digit(acc, base_tbl, d1[i], true);
        acc = add_vk_digit(acc, &vk_tbl, d2[i], false);
        acc = add_vk_digit(acc, &vk_tbl, d3[i], true);
    }
    assert(i == 0);
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

/// Fast projective-to-affine equality check (3 field muls instead of 6).
pub fn eql_affine(p: Point, r: Affine) bool {
    if (p.z.is_zero() or r.infinity) {
        return p.z.is_zero() and r.infinity;
    }
    const z2 = p.z.square();
    if (!p.x.eql(r.x.mul(z2))) return false;
    const z3 = z2.mul(p.z);
    assert(!p.z.is_zero());
    assert(!r.infinity);
    return p.y.eql(r.y.mul(z3));
}

/// Batch-decodes 8 compressed Pallas points (identity allowed) using 8-wide SIMD `Fp.sqrt_x8`.
/// Returns `null` if any of the 8 encodings is non-canonical or not on the Pallas curve.
pub fn decode_batch8(raws: [8][32]u8) ?[8]Affine {
    var xs: [8]Fp = undefined;
    var rhs: [8]Fp = undefined;
    var signs: [8]u1 = undefined;
    var is_id: [8]bool = undefined;

    inline for (0..8) |i| {
        var xb = raws[i];
        signs[i] = @truncate(xb[31] >> 7);
        xb[31] &= 0x7f;
        var or_all: u8 = 0;
        for (xb) |byte| or_all |= byte;
        if (or_all == 0) {
            if (signs[i] != 0) return null;
            is_id[i] = true;
            xs[i] = Fp.zero;
            rhs[i] = Fp.zero;
        } else {
            is_id[i] = false;
            const x = Fp.from_bytes(xb) catch return null;
            xs[i] = x;
            rhs[i] = x.square().mul(x).add(pallas.curve_b);
        }
    }

    const roots = Fp.sqrt_x8(rhs);
    var out: [8]Affine = undefined;
    inline for (0..8) |i| {
        if (is_id[i]) {
            out[i] = Affine.identity;
        } else {
            const y_root = roots[i] orelse return null;
            const want_odd = (signs[i] == 1);
            const y = if (y_root.is_odd() == want_odd) y_root else y_root.neg();
            if (y.is_odd() != want_odd) return null;
            out[i] = .{ .x = xs[i], .y = y, .infinity = false };
        }
    }
    assert(out.len == 8);
    assert(out[0].infinity or !out[0].x.is_zero());
    return out;
}

/// Batch-decodes 4 compressed Pallas points (identity allowed) using one `Fp.sqrt_x4`.
/// Returns `null` if any of the 4 encodings is non-canonical or not on the Pallas curve.
pub fn decode_batch4(raws: [4][32]u8) ?[4]Affine {
    var xs: [4]Fp = undefined;
    var rhs: [4]Fp = undefined;
    var signs: [4]u1 = undefined;
    var is_id: [4]bool = undefined;

    inline for (0..4) |i| {
        var xb = raws[i];
        signs[i] = @truncate(xb[31] >> 7);
        xb[31] &= 0x7f;
        var or_all: u8 = 0;
        for (xb) |byte| or_all |= byte;
        if (or_all == 0) {
            if (signs[i] != 0) return null;
            is_id[i] = true;
            xs[i] = Fp.zero;
            rhs[i] = Fp.zero;
        } else {
            is_id[i] = false;
            const x = Fp.from_bytes(xb) catch return null;
            xs[i] = x;
            rhs[i] = x.square().mul(x).add(pallas.curve_b);
        }
    }

    const roots = Fp.sqrt_x4(rhs);
    var out: [4]Affine = undefined;
    inline for (0..4) |i| {
        if (is_id[i]) {
            out[i] = Affine.identity;
        } else {
            const y_root = roots[i] orelse return null;
            const want_odd = (signs[i] == 1);
            const y = if (y_root.is_odd() == want_odd) y_root else y_root.neg();
            if (y.is_odd() != want_odd) return null;
            out[i] = .{ .x = xs[i], .y = y, .infinity = false };
        }
    }
    assert(out.len == 4);
    assert(out[0].infinity or !out[0].x.is_zero());
    return out;
}

const testing = std.testing;

test "Pallas fast fixed-base mul and batch4 decode match reference" {
    var prng = std.Random.DefaultPrng.init(0x5061_6c6c_6173_4673);
    const rng = prng.random();
    for (0..64) |_| {
        var b1: [64]u8 = undefined;
        var b2: [64]u8 = undefined;
        rng.bytes(&b1);
        rng.bytes(&b2);
        const s = Fq.from_bytes_wide(b1);
        const c_neg = Fq.from_bytes_wide(b2);
        const vk = Point.generator.mul(c_neg).to_affine();

        const fast_s = mul_fixed_and_vk(.spend, s, vk, c_neg);
        const ref_s = Point.mul_double(Point.spend_auth_base, s, Point.from_affine(vk), c_neg);
        try testing.expect(fast_s.eql(ref_s));

        const fast_b = mul_fixed_and_vk(.binding, s, vk, c_neg);
        const ref_b = Point.mul_double(Point.binding_base, s, Point.from_affine(vk), c_neg);
        try testing.expect(fast_b.eql(ref_b));
    }

    const pts = [4]Affine{
        Affine.identity,
        Affine.generator,
        Affine.spend_auth_base,
        Affine.binding_base,
    };
    var enc: [4][32]u8 = undefined;
    for (0..4) |i| enc[i] = pts[i].to_bytes();
    const dec = decode_batch4(enc).?;
    for (0..4) |i| try testing.expect(dec[i].eql(pts[i]));

    var bad = enc;
    bad[0][31] = 0x80; // non-canonical identity
    try testing.expect(decode_batch4(bad) == null);
}

test "Pallas fast GLV split stays within 127-bit bounds on Babai boundary scalars" {
    const boundary_scalars = [_]u256{
        0x3f4f115e15a2ec7dab1f171685642e00757f151970f03a1d33deee54a8fb9de1,
        0x3e63fd4f24043a1f43dd91db930bc38479c07a2688445425a33a16b3dfda6566,
        0x3ecaa66160d9e0623c6a3635a27b67fd004fda373152d978c6d7accc6890a41f,
        0x3f20d1a82903426cbf63deff44327a773823d36d701badbd9d2d2a63f7110a81,
        0,
        1,
        order - 1,
    };
    const vk = Point.generator.to_affine();
    for (boundary_scalars) |k| {
        const limbs = [4]u64{
            @truncate(k),
            @truncate(k >> 64),
            @truncate(k >> 128),
            @truncate(k >> 192),
        };
        const sp = split_limbs(limbs);
        const recomb = @as(i512, sp[0]) + @as(i512, sp[1]) * @as(i512, glv.lambda);
        try testing.expectEqual(k, @as(u256, @intCast(@mod(recomb, @as(i512, order)))));
        _ = recode_w7(sp[0]);
        _ = recode_w7(sp[1]);
        const fq = Fq.from_u256_comptime(0).add(Fq.from_bytes_wide(blk: {
            var buf: [64]u8 = @splat(0);
            std.mem.writeInt(u256, buf[0..32], k, .little);
            break :blk buf;
        }));
        const fast = mul_fixed_and_vk(.spend, fq, vk, Fq.one);
        const ref = Point.spend_auth_base.mul(fq).add(Point.generator);
        try testing.expect(fast.eql(ref));
    }
}
