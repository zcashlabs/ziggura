//! Public group operations for the randomized Groth16 batch equation.
//! Coefficients are one-use verifier randomness. Never use variable-time
//! multiplication here with a signing key or a witness.
const std = @import("std");
const assert = std.debug.assert;
const Fp = @import("fp.zig").Fp;
const Fr = @import("fr.zig").Fr;
const g1 = @import("g1.zig");
const A = g1.G1Affine;
const P = g1.G1Projective;

pub const capacity = 64;

/// Signed radix-16 expansion. The extra digit at position 32 consumes the
/// carry from bit 127. The digit at position zero has no incoming carry.
fn digit(value: u128, pos: u32) i32 {
    assert(pos <= 32);
    const bits = pos * 4;
    const nibble: i32 = if (pos == 32) 0 else @intCast((value >> @intCast(bits)) & 15);
    const carry: i32 = if (pos == 0) 0 else @intCast((value >> @intCast(bits - 1)) & 1);
    const signed = if (nibble >= 8) nibble - 16 else nibble;
    const d = signed + carry;
    assert(d >= -8 and d <= 8);
    return d;
}

/// One independent multiple per variable A term. Only the significant digits
/// require doubling. The first coefficient in a batch can be exactly one.
pub fn scale(base: *const A, value: u128) P {
    assert(base.is_valid_repr());
    if (value == 0 or base.infinity) return P.identity;
    if (value == 1) return base.to_projective();
    var multiples: [8]P = undefined;
    multiples[0] = base.to_projective();
    for (1..multiples.len) |i| multiples[i] = multiples[i - 1].add_mixed(base);
    var out = P.identity;
    var pos: u32 = 33;
    while (pos != 0) {
        pos -= 1;
        if (!out.is_identity()) {
            inline for (0..4) |_| out = out.double();
        }
        const d = digit(value, pos);
        if (d == 0) continue;
        const term = &multiples[@abs(d) - 1];
        out = if (d > 0) out.add(term) else out.sub(term);
    }
    assert(out.is_valid_repr());
    return out;
}

/// Evaluate the single weighted C sum using eight buckets per window.
pub fn sum(points: []const A, weights: []const u128) P {
    assert(points.len == weights.len);
    assert(points.len <= capacity);
    var out = P.identity;
    var pos: u32 = 33;
    while (pos > 0) {
        pos -= 1;
        if (pos < 32) {
            inline for (0..4) |_| out = out.double();
        }
        var buckets: [8]P = @splat(P.identity);
        for (points, weights) |*point, z| {
            const d = digit(z, pos);
            if (d == 0) continue;
            const bucket = &buckets[@abs(d) - 1];
            bucket.* = if (d > 0) bucket.add_mixed(point) else bucket.add_mixed(&point.neg());
        }
        var running = P.identity;
        var j: u32 = buckets.len;
        while (j > 0) {
            j -= 1;
            if (!buckets[j].is_identity()) running = running.add(&buckets[j]);
            if (!running.is_identity()) out = out.add(&running);
        }
    }
    assert(out.is_valid_repr());
    return out;
}

/// The key has very few bases. Interleave the scalar bits so every public input
/// shares one doubling chain and each addition uses the affine base directly.
pub fn public_inputs(bases: []const A, scalars: []const Fr) P {
    assert(bases.len == scalars.len);
    assert(bases.len <= 16);
    var raw: [16][4]u64 = undefined;
    for (scalars, 0..) |*s, i| raw[i] = s.to_raw();
    var out = P.identity;
    var remaining: u32 = 255;
    while (remaining > 0) {
        remaining -= 1;
        out = out.double();
        const bit: u6 = @truncate(remaining);
        for (bases, 0..) |*base, i| {
            if ((raw[i][remaining / 64] >> bit) & 1 != 0) out = out.add_mixed(base);
        }
    }
    assert(out.is_valid_repr());
    return out;
}

/// Homogeneous coordinates (X/Z, Y/Z). Batch-invert only nonzero denominators.
pub fn normalize(points: []const P, out: []A) void {
    assert(points.len == out.len);
    assert(points.len <= capacity);
    var prefix: [capacity]Fp = undefined;
    var product = Fp.one;
    for (points, 0..) |*point, i| {
        prefix[i] = product;
        if (!point.is_identity()) product = product.mul(&point.z);
    }
    var inverse = product.invert() orelse unreachable;
    var i: u32 = @intCast(points.len);
    while (i > 0) {
        i -= 1;
        const point = &points[i];
        if (point.is_identity()) {
            out[i] = A.identity;
        } else {
            const k = prefix[i].mul(&inverse);
            inverse = inverse.mul(&point.z);
            out[i] = .{ .x = point.x.mul(&k), .y = point.y.mul(&k), .infinity = false };
        }
        assert(out[i].is_on_curve());
    }
    assert(inverse.is_one());
}

test "batch weights reconstruct through carry and agree with independent scalar products" {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(0x20ce_1596_282d_ae12);
    var values: [capacity]u128 = undefined;
    for (&values) |*v| v.* = rng.random().int(u128);
    const max = std.math.maxInt(u128);
    values[0..9].* = .{ 0, 1, 7, 8, 15, 16, 1 << 127, max - 1, max };
    var points: [capacity]A = undefined;
    var scaled: [capacity]P = undefined;
    var affine: [capacity]A = undefined;
    var expected = P.identity;
    var inputs: [16]Fr = undefined;
    for (values, 0..) |v, i| {
        var integer: i256 = 0;
        for (0..33) |n| integer += @as(i256, digit(v, @intCast(n))) << @intCast(n * 4);
        try t.expectEqual(@as(i256, v), integer);
        points[i] = switch (i % 5) {
            0 => A.identity,
            1 => A.generator.neg(),
            else => A.generator.to_projective().mul_scalar(&Fr.from_u64(i)).to_affine(),
        };
        const scalar = Fr.from_raw_unchecked(.{ @truncate(v), @truncate(v >> 64), 0, 0 });
        const term = points[i].to_projective().mul_scalar(&scalar);
        expected = expected.add(&term);
        scaled[i] = scale(&points[i], v);
        try t.expect(term.eql(&scaled[i]));
        if (i < inputs.len) inputs[i] = if (i % 2 == 0) scalar else scalar.neg();
        if (i == 0 or i == 6 or i == 31 or i == 63) {
            try t.expect(expected.eql(&sum(points[0 .. i + 1], values[0 .. i + 1])));
        }
    }
    normalize(&scaled, &affine);
    for (&affine, &scaled) |*a, *p| try t.expect(a.eql(&p.to_affine()));
    const reference = g1.multi_scalar_mul(points[0..16], &inputs);
    try t.expect(reference.eql(&public_inputs(points[0..16], &inputs)));
}
