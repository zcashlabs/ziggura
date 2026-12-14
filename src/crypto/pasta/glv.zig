//! Public Pallas scalars for simultaneous verification (Gallant-Lambert-Vanstone).
//! The two cube roots are the Fp and Fq ZETA values from pasta_curves
//! (MIT OR Apache-2.0). The endomorphism is (x,y) -> (beta*x,y).
const std = @import("std");
const assert = std.debug.assert;

pub const beta: u256 = 0x12ccca834acdba712caad5dc57aab1b01d1f8bd237ad31491dad5ebdfdfe4ab9;
pub const lambda: u256 = 0x06819a58283e528e511db4d81cf70f5a0fed467d47c033af2aa9d2e050aa0e4f;
pub const order: u256 = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001;
const a: u128 = 0x49e69d1640a899538cb1279300000000;
const c: u128 = 0x49e69d1640f049157fcae1c700000001;
const b: u128 = a + c;

comptime {
    // (a,b), (-c,a) form a basis for x + lambda*y == 0 (mod order).
    assert((a + @as(u384, b) * lambda) % order == 0);
    assert((@as(u384, a) * lambda - c) % order == 0);
    assert(@as(u256, a) * a + @as(u256, b) * c == order);
    assert(@as(u256, a) + c < 1 << 128);
    assert(@as(u256, a) + b < 1 << 128);
}

/// Round the two basis coordinates of (k,0) to the nearest integer.
/// The rounding errors are each at most 1/2, so the residual components
/// are bounded by (a+c)/2 and (a+b)/2 respectively.
pub fn split(k: u256) [2]i128 {
    assert(k < order);
    const m: i258 = @intCast((@as(u384, k) * a + order / 2) / order);
    const n: i258 = @intCast((@as(u384, k) * b + order / 2) / order);
    const x = @as(i258, k) - m * a - n * c;
    const y = n * a - m * b;
    assert(@abs(x) <= (@as(u256, a) + c) / 2);
    assert(@abs(y) <= (@as(u256, a) + b) / 2);
    return .{ @intCast(x), @intCast(y) };
}

pub const odd_count = 8;
pub const Digits = [128]i8;

/// Signed, width-five non-adjacent form for a public scalar component.
pub fn recode(scalar: i128) Digits {
    var digits: Digits = @splat(0);
    var remaining = @abs(scalar);
    for (&digits) |*digit| {
        if (remaining & 1 == 1) {
            const bits: u5 = @truncate(remaining);
            const low: i8 = @as(i5, @bitCast(bits));
            assert(@abs(low) < 2 * odd_count and @abs(low) % 2 == 1);
            digit.* = if (scalar < 0) -low else low;
            if (low < 0) remaining += @abs(low) else remaining -= @abs(low);
        }
        remaining >>= 1;
    }
    assert(remaining == 0);
    return digits;
}

fn check_digits(scalar: i128) !void {
    assert(odd_count == 8);
    var value: i256 = 0;
    var gap: u32 = 0;
    for (recode(scalar), 0..) |digit, bit| {
        if (digit != 0) {
            try std.testing.expect(gap == 0);
            try std.testing.expect(@abs(digit) < 16 and @abs(digit) % 2 == 1);
            value += @as(i256, digit) << @intCast(bit);
            gap = 5;
        }
        gap -|= 1;
    }
    assert(gap <= 4);
    try std.testing.expectEqual(scalar, value);
}

test "GLV signed digits cover both signs, carry to bit 127 and every odd multiple" {
    try check_digits(std.math.minInt(i128));
    try check_digits(std.math.maxInt(i128));
    for (0..128) |i| {
        const power = @as(i128, 1) << @intCast(i);
        try check_digits(power);
        try check_digits(power -% 1);
        try check_digits(1 -% power);
    }
    for (0..1024) |i| try check_digits(@as(i128, @intCast(i)) - 512);
}

test "GLV residuals reconstruct public scalars modulo the Pallas group order" {
    var prng = std.Random.DefaultPrng.init(0x7142_0bcc_d2ec_596a);
    const edges = [_]u256{
        0,              1,        2,              a,         b,
        c,              lambda,   order - lambda, order / 2, order / 2 + 1,
        (1 << 128) - 1, 1 << 128, 1 << 254,       order - 2, order - 1,
    };
    for (0..2048) |i| {
        const k = if (i < edges.len) edges[i] else prng.random().int(u256) % order;
        const parts = split(k);
        const recombined = @as(i512, parts[0]) + @as(i512, parts[1]) * lambda;
        try std.testing.expectEqual(k, @mod(recombined, order));
        try check_digits(parts[0]);
        try check_digits(parts[1]);
    }
}
