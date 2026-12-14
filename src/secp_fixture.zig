//! Public, deterministic secp256k1 fixture points for tests and offline simulations.
//! The scalars and nonces are test data. Never pass secret material to this variable-time path.
//! Zig 0.15.2 basePoint.mul produced different fixture bytes on optimized big-endian AArch64.
//! Keep one public multiplication path for all targets, independent of verify_digest.
const std = @import("std");
const assert = std.debug.assert;
const Curve = std.crypto.ecc.Secp256k1;

pub fn point(bytes: [32]u8, endian: std.builtin.Endian) Curve {
    assert(!std.mem.allEqual(u8, &bytes, 0));
    const result = Curve.basePoint.mulPublic(bytes, endian) catch unreachable;
    assert(!result.z.isZero());
    return result;
}

test "public fixture scalar 01..20 gives the same SEC1 point in both byte orders" {
    // Independent affine double-and-add over p = 2^256 - 2^32 - 977, big-endian bytes 1..32.
    const expected_hex = "0284bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0";
    var expected: [33]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, expected_hex);
    var scalar: [32]u8 = undefined;
    for (&scalar, 1..) |*byte, i| byte.* = @intCast(i);
    try std.testing.expectEqual(expected, point(scalar, .big).toCompressedSec1());
    std.mem.reverse(u8, &scalar);
    try std.testing.expectEqual(expected, point(scalar, .little).toCompressedSec1());
}
