//! Transparent Zcash script cryptography: RIPEMD-160, HASH160, and secp256k1 ECDSA verification.
//!
//! All core operations run in bounded stack memory with zero heap allocation and no I/O.
//! ECDSA verification enforces strict BIP-66 DER encoding and canonical secp256k1 encodings,
//! while accepting both low-S and high-S signatures as required by Zcash block consensus.

const std = @import("std");
const assert = std.debug.assert;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;
const secp_fixture = @import("../testing/root.zig").secp_fixture;

const ripemd160_digest_len: u32 = 20;
const ripemd160_block_len: u32 = 64;
const ripemd160_pad_threshold: u32 = 56;
const ripemd160_words_per_block: u32 = 16;
const ripemd160_rounds_count: u32 = 5;
const ripemd160_steps_per_round: u32 = 16;
const ripemd160_steps_total: u32 = ripemd160_rounds_count * ripemd160_steps_per_round;

const sha256_digest_len: u32 = 32;
const scalar_bytes_len: u32 = 32;
const pubkey_compressed_len: u32 = 33;
const pubkey_uncompressed_len: u32 = 65;

const der_len_min: u32 = 8;
const der_len_max: u32 = 72;
const der_int_len_min: u32 = 1;
const der_int_len_max: u32 = 33;
const der_tag_sequence: u8 = 0x30;
const der_tag_integer: u8 = 0x02;

const pubkey_prefix_compressed_even: u8 = 0x02;
const pubkey_prefix_compressed_odd: u8 = 0x03;
const pubkey_prefix_uncompressed: u8 = 0x04;
const pubkey_prefix_hybrid_even: u8 = 0x06;
const pubkey_prefix_hybrid_odd: u8 = 0x07;

const secp256k1_order: u256 = Secp256k1.scalar.field_order;
const secp256k1_field_prime: u256 = Secp256k1.Fe.field_order;

const ripemd160_iv = [5]u32{
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
    0xC3D2E1F0,
};

const ripemd160_k_left = [ripemd160_rounds_count]u32{
    0x00000000,
    0x5A827999,
    0x6ED9EBA1,
    0x8F1BBCDC,
    0xA953FD4E,
};

const ripemd160_k_right = [ripemd160_rounds_count]u32{
    0x50A28BE6,
    0x5C4DD124,
    0x6D703EF3,
    0x7A6D76E9,
    0x00000000,
};

const ripemd160_r_left = [ripemd160_steps_total]u4{
    0, 1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
    7, 4,  13, 1,  10, 6,  15, 3,  12, 0, 9,  5,  2,  14, 11, 8,
    3, 10, 14, 4,  9,  15, 8,  1,  2,  7, 0,  6,  13, 11, 5,  12,
    1, 9,  11, 10, 0,  8,  12, 4,  13, 3, 7,  15, 14, 5,  6,  2,
    4, 0,  5,  9,  7,  12, 2,  10, 14, 1, 3,  8,  11, 6,  15, 13,
};

const ripemd160_r_right = [ripemd160_steps_total]u4{
    5,  14, 7,  0, 9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12,
    6,  11, 3,  7, 0, 13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,
    15, 5,  1,  3, 7, 14, 6,  9,  11, 8,  12, 2,  10, 0,  4,  13,
    8,  6,  4,  1, 3, 11, 15, 0,  5,  12, 2,  13, 9,  7,  10, 14,
    12, 15, 10, 4, 1, 5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11,
};

const ripemd160_s_left = [ripemd160_steps_total]u5{
    11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,
    7,  6,  8,  13, 11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12,
    11, 13, 6,  7,  14, 9,  13, 15, 14, 8,  13, 6,  5,  12, 7,  5,
    11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,  8,  6,  5,  12,
    9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6,
};

const ripemd160_s_right = [ripemd160_steps_total]u5{
    8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,
    9,  13, 15, 7,  12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11,
    9,  7,  15, 11, 8,  6,  6,  14, 12, 13, 5,  14, 13, 13, 7,  5,
    15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,  12, 5,  15, 8,
    8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11,
};

comptime {
    assert(ripemd160_digest_len == 20);
    assert(ripemd160_block_len == ripemd160_words_per_block * @sizeOf(u32));
    assert(ripemd160_pad_threshold + @sizeOf(u64) == ripemd160_block_len);
    assert(ripemd160_steps_total == 80);
    assert(Sha256.digest_length == sha256_digest_len);
    assert(Secp256k1.scalar.encoded_length == scalar_bytes_len);
    assert(Secp256k1.Fe.encoded_length == scalar_bytes_len);
    assert(pubkey_compressed_len == 1 + scalar_bytes_len);
    assert(pubkey_uncompressed_len == 1 + 2 * scalar_bytes_len);
    assert(der_len_min == 2 + 2 * (2 + der_int_len_min));
    assert(der_len_max == 2 + 2 * (2 + der_int_len_max));
    assert(secp256k1_order ==
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141);
    assert(secp256k1_field_prime ==
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F);
    assert(secp256k1_order < secp256k1_field_prime);
    // Single subtraction reduces any u256 modulo n because 2^256 < 2*n.
    assert(std.math.maxInt(u256) - secp256k1_order < secp256k1_order);

    // Verify RIPEMD-160 schedule tables match the Dobbertin-Bosselaers-Preneel specification.
    for (0..ripemd160_rounds_count) |round| {
        var left_mask: u16 = 0;
        var right_mask: u16 = 0;
        for (0..ripemd160_steps_per_round) |i| {
            const idx = round * ripemd160_steps_per_round + i;
            const pi_idx = round * ripemd160_steps_per_round + ((9 * i + 5) % 16);
            assert(ripemd160_r_right[idx] == ripemd160_r_left[pi_idx]);
            assert(ripemd160_s_left[idx] >= 5);
            assert(ripemd160_s_left[idx] <= 15);
            assert(ripemd160_s_right[idx] >= 5);
            assert(ripemd160_s_right[idx] <= 15);
            left_mask |= @as(u16, 1) << ripemd160_r_left[idx];
            right_mask |= @as(u16, 1) << ripemd160_r_right[idx];
        }
        assert(left_mask == 0xFFFF);
        assert(right_mask == 0xFFFF);
    }
}

/// Computes the 20-byte RIPEMD-160 digest of `bytes`.
pub fn ripemd160(bytes: []const u8) [20]u8 {
    var hasher = Ripemd160.init();
    hasher.update(bytes);
    const digest = hasher.final();
    assert(digest.len == ripemd160_digest_len);
    assert(hasher.bytes_hashed == @as(u64, bytes.len));
    return digest;
}

/// Computes Bitcoin/Zcash HASH160: RIPEMD-160(SHA-256(bytes)).
pub fn hash160(bytes: []const u8) [20]u8 {
    var sha_digest: [sha256_digest_len]u8 = undefined;
    Sha256.hash(bytes, &sha_digest, .{});
    const digest = ripemd160(&sha_digest);
    assert(sha_digest.len == sha256_digest_len);
    assert(digest.len == ripemd160_digest_len);
    return digest;
}

/// Verifies a Zcash transparent script secp256k1 ECDSA signature over a precomputed
/// 32-byte message `digest` without applying any additional hash function.
///
/// Enforces strict BIP-66 DER signature encoding, canonical in-range scalars (1 <= r, s < n),
/// and valid secp256k1 public keys (compressed 0x02/0x03, uncompressed 0x04, and hybrid
/// 0x06/0x07 with matching Y parity). Accepts both low-S and high-S signatures as permitted
/// by Zcash block consensus. Fails closed by returning `false` on any malformed or invalid input.
pub fn verify_digest(
    digest: [32]u8,
    signature_der: []const u8,
    pubkey: []const u8,
) bool {
    const signature = parse_der_signature(signature_der) catch return false;
    const pubkey_point = parse_pubkey(pubkey) catch return false;
    assert(digest.len == scalar_bytes_len);
    assert(!signature.r.isZero());
    return verify_parsed(digest, signature, pubkey_point);
}

const Ripemd160 = struct {
    state: [5]u32,
    buffer: [ripemd160_block_len]u8,
    buffer_len: u32,
    bytes_hashed: u64,

    fn init() Ripemd160 {
        const hasher = Ripemd160{
            .state = ripemd160_iv,
            .buffer = [_]u8{0} ** ripemd160_block_len,
            .buffer_len = 0,
            .bytes_hashed = 0,
        };
        assert(hasher.buffer_len == 0);
        assert(hasher.bytes_hashed == 0);
        return hasher;
    }

    fn update(self: *Ripemd160, bytes: []const u8) void {
        assert(self.buffer_len < ripemd160_block_len);

        const bytes_hashed_before = self.bytes_hashed;
        self.bytes_hashed +%= @as(u64, bytes.len);

        var remaining = bytes;
        if (self.buffer_len > 0) {
            const space: u32 = ripemd160_block_len - self.buffer_len;
            const take: u32 = @intCast(@min(remaining.len, @as(usize, space)));
            @memcpy(self.buffer[self.buffer_len .. self.buffer_len + take], remaining[0..take]);
            self.buffer_len += take;
            remaining = remaining[take..];

            if (self.buffer_len == ripemd160_block_len) {
                ripemd160_compress(&self.state, &self.buffer);
                self.buffer_len = 0;
            }
        }

        const full_blocks_count = remaining.len / ripemd160_block_len;
        for (0..full_blocks_count) |_| {
            assert(self.buffer_len == 0);
            const block_ptr: *const [ripemd160_block_len]u8 = remaining[0..ripemd160_block_len];
            ripemd160_compress(&self.state, block_ptr);
            remaining = remaining[ripemd160_block_len..];
        }

        assert(remaining.len < ripemd160_block_len);
        if (remaining.len > 0) {
            assert(self.buffer_len == 0);
            const tail_len: u32 = @intCast(remaining.len);
            @memcpy(self.buffer[0..tail_len], remaining);
            self.buffer_len = tail_len;
        }

        assert(self.buffer_len < ripemd160_block_len);
        assert(self.bytes_hashed == bytes_hashed_before +% @as(u64, bytes.len));
    }

    fn final(self: *Ripemd160) [ripemd160_digest_len]u8 {
        assert(self.buffer_len < ripemd160_block_len);

        // Append the mandatory 0x80 terminator byte before zero-padding.
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if (self.buffer_len > ripemd160_pad_threshold) {
            @memset(self.buffer[self.buffer_len..ripemd160_block_len], 0);
            ripemd160_compress(&self.state, &self.buffer);
            self.buffer_len = 0;
        }

        assert(self.buffer_len <= ripemd160_pad_threshold);
        @memset(self.buffer[self.buffer_len..ripemd160_pad_threshold], 0);

        const bit_len: u64 = self.bytes_hashed *% 8;
        std.mem.writeInt(
            u64,
            self.buffer[ripemd160_pad_threshold..ripemd160_block_len],
            bit_len,
            .little,
        );
        ripemd160_compress(&self.state, &self.buffer);
        self.buffer_len = 0;

        var digest: [ripemd160_digest_len]u8 = undefined;
        for (0..5) |word_index| {
            const offset = word_index * @sizeOf(u32);
            std.mem.writeInt(u32, digest[offset..][0..4], self.state[word_index], .little);
        }
        assert(self.buffer_len == 0);
        return digest;
    }
};

fn ripemd160_round_fn(round: u32, x: u32, y: u32, z: u32) u32 {
    assert(round < ripemd160_rounds_count);
    return switch (round) {
        0 => x ^ y ^ z,
        1 => (x & y) | (~x & z),
        2 => (x | ~y) ^ z,
        3 => (x & z) | (y & ~z),
        4 => x ^ (y | ~z),
        else => unreachable,
    };
}

fn ripemd160_step_line(
    line: *[5]u32,
    round: u32,
    word: u32,
    constant: u32,
    shift: u5,
) void {
    assert(round < ripemd160_rounds_count);
    assert(shift >= 5);
    assert(shift <= 15);

    const mixed = line[0] +%
        ripemd160_round_fn(round, line[1], line[2], line[3]) +%
        word +%
        constant;
    const next_b = std.math.rotl(u32, mixed, shift) +% line[4];
    const next_d = std.math.rotl(u32, line[2], 10);

    line[0] = line[4];
    line[4] = line[3];
    line[3] = next_d;
    line[2] = line[1];
    line[1] = next_b;
}

fn ripemd160_compress(state: *[5]u32, block: *const [ripemd160_block_len]u8) void {
    assert(block.len == ripemd160_block_len);

    var words: [ripemd160_words_per_block]u32 = undefined;
    for (0..ripemd160_words_per_block) |i| {
        words[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .little);
    }

    var left = state.*;
    var right = state.*;

    for (0..ripemd160_rounds_count) |round_usize| {
        const round: u32 = @intCast(round_usize);
        const right_round: u32 = (ripemd160_rounds_count - 1) - round;
        assert(round + right_round == ripemd160_rounds_count - 1);

        for (0..ripemd160_steps_per_round) |step_in_round| {
            const step = round_usize * ripemd160_steps_per_round + step_in_round;
            ripemd160_step_line(
                &left,
                round,
                words[ripemd160_r_left[step]],
                ripemd160_k_left[round],
                ripemd160_s_left[step],
            );
            ripemd160_step_line(
                &right,
                right_round,
                words[ripemd160_r_right[step]],
                ripemd160_k_right[round],
                ripemd160_s_right[step],
            );
        }
    }

    const next_h0 = state[1] +% left[2] +% right[3];
    state[1] = state[2] +% left[3] +% right[4];
    state[2] = state[3] +% left[4] +% right[0];
    state[3] = state[4] +% left[0] +% right[1];
    state[4] = state[0] +% left[1] +% right[2];
    state[0] = next_h0;
}

const DerSignature = struct {
    r: Secp256k1.scalar.Scalar,
    s: Secp256k1.scalar.Scalar,
};

const DerSignatureError = error{
    InvalidLength,
    InvalidSequenceTag,
    InvalidSequenceLength,
    InvalidIntegerTag,
    InvalidIntegerLength,
    NegativeInteger,
    NonMinimalInteger,
    OutOfRangeScalar,
};

const PubkeyError = error{
    InvalidLength,
    InvalidPrefix,
    NonCanonicalCoordinate,
    NotOnCurve,
    InvalidHybridParity,
    IdentityPoint,
};

/// Parses a single strict DER positive integer into a non-zero canonical secp256k1 scalar.
fn parse_der_scalar(bytes: []const u8) DerSignatureError!Secp256k1.scalar.Scalar {
    if (bytes.len < der_int_len_min) return error.InvalidIntegerLength;
    if (bytes.len > der_int_len_max) return error.InvalidIntegerLength;
    // DER integers are signed two's complement; a set MSB denotes a negative value.
    if ((bytes[0] & 0x80) != 0) return error.NegativeInteger;
    // Leading 0x00 is only valid when required to prevent a set MSB from indicating negativity.
    if (bytes.len > 1) {
        if (bytes[0] == 0x00) {
            if ((bytes[1] & 0x80) == 0) return error.NonMinimalInteger;
        }
    }

    var scalar_be = [_]u8{0} ** scalar_bytes_len;
    if (bytes.len == der_int_len_max) {
        // Any 33-byte positive integer with a non-zero leading byte is >= 2^256 > n.
        if (bytes[0] != 0x00) return error.OutOfRangeScalar;
        assert((bytes[1] & 0x80) != 0);
        scalar_be = bytes[1..der_int_len_max].*;
    } else {
        const start_offset = scalar_bytes_len - bytes.len;
        @memcpy(scalar_be[start_offset..], bytes);
    }

    const scalar = Secp256k1.scalar.Scalar.fromBytes(scalar_be, .big) catch {
        return error.OutOfRangeScalar;
    };
    if (scalar.isZero()) return error.OutOfRangeScalar;

    assert(!scalar.isZero());
    assert(std.mem.eql(u8, &scalar.toBytes(.big), &scalar_be));
    return scalar;
}

/// Parses a strict BIP-66 DER-encoded ECDSA signature (without a trailing sighash byte).
fn parse_der_signature(signature_der: []const u8) DerSignatureError!DerSignature {
    if (signature_der.len < der_len_min) return error.InvalidLength;
    if (signature_der.len > der_len_max) return error.InvalidLength;

    const total_len: u32 = @intCast(signature_der.len);
    assert(total_len >= der_len_min);
    assert(total_len <= der_len_max);

    if (signature_der[0] != der_tag_sequence) return error.InvalidSequenceTag;
    if (@as(u32, signature_der[1]) != total_len - 2) return error.InvalidSequenceLength;
    if (signature_der[2] != der_tag_integer) return error.InvalidIntegerTag;

    const r_len: u32 = signature_der[3];
    if (r_len < der_int_len_min) return error.InvalidIntegerLength;
    if (r_len > der_int_len_max) return error.InvalidIntegerLength;

    const s_tag_index: u32 = 4 + r_len;
    // Require room for the S tag, S length byte, and at least one S value byte.
    if (s_tag_index + 2 >= total_len) return error.InvalidLength;
    if (signature_der[s_tag_index] != der_tag_integer) return error.InvalidIntegerTag;

    const s_len: u32 = signature_der[s_tag_index + 1];
    if (s_len < der_int_len_min) return error.InvalidIntegerLength;
    if (s_len > der_int_len_max) return error.InvalidIntegerLength;

    const s_start: u32 = s_tag_index + 2;
    if (s_start + s_len != total_len) return error.InvalidSequenceLength;
    assert(s_start + s_len == signature_der.len);

    const r = try parse_der_scalar(signature_der[4..s_tag_index]);
    const s = try parse_der_scalar(signature_der[s_start .. s_start + s_len]);
    assert(!r.isZero());
    assert(!s.isZero());

    return .{ .r = r, .s = s };
}

fn point_on_curve(x: Secp256k1.Fe, y: Secp256k1.Fe) bool {
    const lhs = y.sq();
    const rhs = x.sq().mul(x).add(Secp256k1.B);
    return lhs.equivalent(rhs);
}

/// Parses a secp256k1 public key in compressed (33-byte), uncompressed (65-byte), or hybrid
/// (65-byte 0x06/0x07 with matching Y parity) SEC1 encoding. Rejects the identity element,
/// non-canonical coordinates, mismatched hybrid parity, and off-curve points.
fn parse_pubkey(pubkey: []const u8) PubkeyError!Secp256k1 {
    const point = switch (pubkey.len) {
        pubkey_compressed_len => try parse_pubkey_compressed(pubkey[0..pubkey_compressed_len]),
        pubkey_uncompressed_len => try parse_pubkey_uncompressed(
            pubkey[0..pubkey_uncompressed_len],
        ),
        else => return error.InvalidLength,
    };
    assert(!point.z.isZero());
    assert(point_on_curve(point.x, point.y));
    return point;
}

fn parse_pubkey_compressed(pubkey: *const [pubkey_compressed_len]u8) PubkeyError!Secp256k1 {
    const is_odd = switch (pubkey[0]) {
        pubkey_prefix_compressed_even => false,
        pubkey_prefix_compressed_odd => true,
        else => return error.InvalidPrefix,
    };

    const x = Secp256k1.Fe.fromBytes(pubkey[1..pubkey_compressed_len].*, .big) catch {
        return error.NonCanonicalCoordinate;
    };
    const y = Secp256k1.recoverY(x, is_odd) catch return error.NotOnCurve;
    assert(y.isOdd() == is_odd);
    assert(point_on_curve(x, y));

    const point = Secp256k1{ .x = x, .y = y, .z = Secp256k1.Fe.one };
    point.rejectIdentity() catch return error.IdentityPoint;
    return point;
}

fn parse_pubkey_uncompressed(pubkey: *const [pubkey_uncompressed_len]u8) PubkeyError!Secp256k1 {
    const hybrid_expected_odd: ?bool = switch (pubkey[0]) {
        pubkey_prefix_uncompressed => null,
        pubkey_prefix_hybrid_even => false,
        pubkey_prefix_hybrid_odd => true,
        else => return error.InvalidPrefix,
    };

    const x = Secp256k1.Fe.fromBytes(pubkey[1..33].*, .big) catch {
        return error.NonCanonicalCoordinate;
    };
    const y = Secp256k1.Fe.fromBytes(pubkey[33..65].*, .big) catch {
        return error.NonCanonicalCoordinate;
    };

    if (hybrid_expected_odd) |expected_odd| {
        if (y.isOdd() != expected_odd) return error.InvalidHybridParity;
    }

    // Check the curve equation directly so off-curve (0, 1) is never confused with identity.
    if (!point_on_curve(x, y)) return error.NotOnCurve;

    const point = Secp256k1{ .x = x, .y = y, .z = Secp256k1.Fe.one };
    point.rejectIdentity() catch return error.IdentityPoint;
    assert(point_on_curve(x, y));
    if (hybrid_expected_odd) |expected_odd| assert(y.isOdd() == expected_odd);
    return point;
}

/// Reduces a 32-byte big-endian unsigned integer modulo the secp256k1 subgroup order `n`.
fn reduce_u256_mod_order(bytes_be: [scalar_bytes_len]u8) Secp256k1.scalar.Scalar {
    const value = std.mem.readInt(u256, &bytes_be, .big);
    const reduced = if (value < secp256k1_order) value else value - secp256k1_order;
    assert(reduced < secp256k1_order);

    var reduced_be: [scalar_bytes_len]u8 = undefined;
    std.mem.writeInt(u256, &reduced_be, reduced, .big);
    const scalar = Secp256k1.scalar.Scalar.fromBytes(reduced_be, .big) catch unreachable;
    assert(std.mem.readInt(u256, &scalar.toBytes(.big), .big) == reduced);
    return scalar;
}

fn verify_parsed(
    digest: [scalar_bytes_len]u8,
    signature: DerSignature,
    pubkey_point: Secp256k1,
) bool {
    assert(!signature.r.isZero());
    assert(!signature.s.isZero());

    const z = reduce_u256_mod_order(digest);
    const s_inv = signature.s.invert();
    assert(signature.s.mul(s_inv).equivalent(Secp256k1.scalar.Scalar.one));

    const base_scalar = z.mul(s_inv);
    const pubkey_scalar = signature.r.mul(s_inv);
    assert(!pubkey_scalar.isZero());

    const r_point = Secp256k1.mulDoubleBasePublic(
        Secp256k1.basePoint,
        base_scalar.toBytes(.little),
        pubkey_point,
        pubkey_scalar.toBytes(.little),
        .little,
    ) catch return false;

    const affine_r = r_point.affineCoordinates();
    assert(point_on_curve(affine_r.x, affine_r.y));

    const v = reduce_u256_mod_order(affine_r.x.toBytes(.big));
    return v.equivalent(signature.r);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn test_hex_to_array(comptime len: usize, comptime hex: []const u8) [len]u8 {
    comptime assert(hex.len == len * 2);
    var out: [len]u8 = undefined;
    const written = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(written.len == len);
    return out;
}

fn test_hex_to_slice(out: []u8, hex: []const u8) []const u8 {
    assert(hex.len % 2 == 0);
    assert(out.len >= hex.len / 2);
    return std.fmt.hexToBytes(out, hex) catch unreachable;
}

fn test_encode_der_int(out: []u8, scalar_be: [scalar_bytes_len]u8) u32 {
    assert(out.len >= 2 + der_int_len_max);
    var first_non_zero: u32 = 0;
    while (first_non_zero < scalar_bytes_len - 1) : (first_non_zero += 1) {
        if (scalar_be[first_non_zero] != 0) break;
    }
    const payload = scalar_be[first_non_zero..scalar_bytes_len];
    const needs_pad: u32 = if ((payload[0] & 0x80) != 0) 1 else 0;
    const int_len: u32 = @as(u32, @intCast(payload.len)) + needs_pad;
    assert(int_len >= der_int_len_min);
    assert(int_len <= der_int_len_max);

    out[0] = der_tag_integer;
    out[1] = @intCast(int_len);
    var pos: u32 = 2;
    if (needs_pad == 1) {
        out[pos] = 0x00;
        pos += 1;
    }
    @memcpy(out[pos .. pos + payload.len], payload);
    return pos + @as(u32, @intCast(payload.len));
}

fn test_encode_der_sig(
    out: *[der_len_max]u8,
    r_be: [scalar_bytes_len]u8,
    s_be: [scalar_bytes_len]u8,
) []const u8 {
    const r_written = test_encode_der_int(out[2..], r_be);
    const s_written = test_encode_der_int(out[2 + r_written ..], s_be);
    const body_len = r_written + s_written;
    assert(body_len + 2 >= der_len_min);
    assert(body_len + 2 <= der_len_max);
    out[0] = der_tag_sequence;
    out[1] = @intCast(body_len);
    return out[0 .. 2 + body_len];
}

fn test_sign_digest_for_test(
    digest: [scalar_bytes_len]u8,
    secret_key: Secp256k1.scalar.Scalar,
    nonce_k: Secp256k1.scalar.Scalar,
) DerSignature {
    assert(!secret_key.isZero());
    assert(!nonce_k.isZero());

    const r_point = secp_fixture.point(nonce_k.toBytes(.little), .little);
    const r = reduce_u256_mod_order(r_point.affineCoordinates().x.toBytes(.big));
    assert(!r.isZero());

    const z = reduce_u256_mod_order(digest);
    const s = nonce_k.invert().mul(z.add(r.mul(secret_key)));
    assert(!s.isZero());
    return .{ .r = r, .s = s };
}

fn test_pubkey_hybrid(point: Secp256k1, matching_parity: bool) [pubkey_uncompressed_len]u8 {
    var out = point.toUncompressedSec1();
    const y_is_odd = (out[64] & 1) != 0;
    const use_odd = if (matching_parity) y_is_odd else !y_is_odd;
    out[0] = if (use_odd) pubkey_prefix_hybrid_odd else pubkey_prefix_hybrid_even;
    assert(out[0] == pubkey_prefix_hybrid_even or out[0] == pubkey_prefix_hybrid_odd);
    return out;
}

test "ripemd160 official reference vectors and block boundaries" {
    // Official Dobbertin, Bosselaers, Preneel (1996) reference vectors plus block boundaries.
    const Vector = struct { input: []const u8, expected_hex: *const [40]u8 };
    const vectors = [_]Vector{
        .{ .input = "", .expected_hex = "9c1185a5c5e9fc54612808977ee8f548b2258d31" },
        .{ .input = "a", .expected_hex = "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe" },
        .{ .input = "abc", .expected_hex = "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc" },
        .{ .input = "message digest", .expected_hex = "5d0689ef49d2fae572b881b123a85ffa21595f36" },
        .{
            .input = "abcdefghijklmnopqrstuvwxyz",
            .expected_hex = "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        },
        .{
            .input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            .expected_hex = "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
        },
        .{
            .input = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            .expected_hex = "b0e20b6e3116640286ed3a87a5713079b21f5189",
        },
        .{
            .input = "1234567890" ** 8,
            .expected_hex = "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
        },
        .{ .input = "a" ** 55, .expected_hex = "0d8a8c9063a48576a7c97e9f95253a6e53ff6765" },
        .{ .input = "a" ** 56, .expected_hex = "e72334b46c83cc70bef979e15453706c95b888be" },
        .{ .input = "a" ** 64, .expected_hex = "9dfb7d374ad924f3f88de96291c33e9abed53e32" },
        .{ .input = "a" ** 128, .expected_hex = "8dfdfb32b2ed5cb41a73478b4fd60cc5b4648b15" },
    };

    for (vectors) |vec| {
        var expected: [ripemd160_digest_len]u8 = undefined;
        _ = test_hex_to_slice(&expected, vec.expected_hex);
        const actual = ripemd160(vec.input);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }

    // Vector 9: 1,000,000 repetitions of 'a' via bounded stack streaming chunks.
    const chunk = [_]u8{'a'} ** 1000;
    var hasher = Ripemd160.init();
    for (0..1000) |_| {
        hasher.update(&chunk);
    }
    const million_expected = test_hex_to_array(20, "52783243c1697bdbe16d37f97f68f08325dc1528");
    const million_actual = hasher.final();
    try testing.expectEqualSlices(u8, &million_expected, &million_actual);
}

test "hash160 independent Bitcoin and Zcash known vectors" {
    // Empty input.
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_array(20, "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"),
        &hash160(""),
    );

    // Satoshi Bitcoin Genesis coinbase uncompressed pubkey (1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa).
    const satoshi_pk = test_hex_to_array(
        65,
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb6" ++
            "49f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
    );
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_array(20, "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"),
        &hash160(&satoshi_pk),
    );

    // secp256k1 generator G compressed and uncompressed.
    const g_compressed = Secp256k1.basePoint.toCompressedSec1();
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_array(20, "751e76e8199196d454941c45d1b3a323f1433bd6"),
        &hash160(&g_compressed),
    );
    const g_uncompressed = Secp256k1.basePoint.toUncompressedSec1();
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_array(20, "91b24bf9f5288532960ac687abb035127b1d28a5"),
        &hash160(&g_uncompressed),
    );

    // Real Zcash ZIP-243 Test Vector 3 pubkey -> P2PKH scriptCode hash160.
    const zip243_pk = test_hex_to_array(
        33,
        "0365ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f",
    );
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_array(20, "507173527b4c3318a2aecd793bf1cfed705950cf"),
        &hash160(&zip243_pk),
    );
}

test "verify_digest real Zcash ZIP-243 testnet tx vector including high-S and hybrid keys" {
    // Zcash testnet tx 97d8814886d07fc12bbac90c089a10f90906cbb53402ee26e576ef99276c492d
    // from ZIP-243 Test Vector 3 (precomputed BLAKE2b-256 sighash, no additional SHA-256).
    const digest = test_hex_to_array(
        32,
        "f3148f80dfab5e573d5edfe7a850f5fd39234f80b5429d3a57edcc11e34c585b",
    );
    const sig_low_s = test_hex_to_array(
        71,
        "3045022100a61e5d557568c2ddc1d9b03a7173c6ce7c996c4daecab007ac8f34bee01e6b97" ++
            "02204d38fdc0bcf2728a69fde78462a10fb45a9baa27873e6a5fc45fb5c76764202a",
    );
    // High-S twin (n - s = 0xb2c7023f430d8d759602187b9d5ef04a601332bf280a35dbfb72a8c568d22117).
    const sig_high_s = test_hex_to_array(
        72,
        "3046022100a61e5d557568c2ddc1d9b03a7173c6ce7c996c4daecab007ac8f34bee01e6b97" ++
            "022100b2c7023f430d8d759602187b9d5ef04a601332bf280a35dbfb72a8c568d22117",
    );
    const pk_compressed = test_hex_to_array(
        33,
        "0365ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f",
    );
    const pk_uncompressed = test_hex_to_array(
        65,
        "0465ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f" ++
            "e1aedd673ce2a0542d97c5b4e5024327f3cf308e12d7b5c924856c629ce40207",
    );
    var pk_hybrid_odd = pk_uncompressed;
    pk_hybrid_odd[0] = pubkey_prefix_hybrid_odd;
    var pk_hybrid_even_bad = pk_uncompressed;
    pk_hybrid_even_bad[0] = pubkey_prefix_hybrid_even;

    try testing.expect(verify_digest(digest, &sig_low_s, &pk_compressed));
    try testing.expect(verify_digest(digest, &sig_high_s, &pk_compressed));
    try testing.expect(verify_digest(digest, &sig_low_s, &pk_uncompressed));
    try testing.expect(verify_digest(digest, &sig_high_s, &pk_uncompressed));
    try testing.expect(verify_digest(digest, &sig_low_s, &pk_hybrid_odd));
    try testing.expect(verify_digest(digest, &sig_high_s, &pk_hybrid_odd));

    // Hybrid key with mismatched parity must fail.
    try testing.expect(!verify_digest(digest, &sig_low_s, &pk_hybrid_even_bad));

    // Appending the sighash byte (0x01) makes DER non-strict and must fail.
    var sig_with_sighash: [72]u8 = undefined;
    @memcpy(sig_with_sighash[0..71], &sig_low_s);
    sig_with_sighash[71] = 0x01;
    try testing.expect(!verify_digest(digest, &sig_with_sighash, &pk_compressed));

    // Passing SHA-256(digest) must fail, proving verify_digest does not re-hash.
    var rehashed: [32]u8 = undefined;
    Sha256.hash(&digest, &rehashed, .{});
    try testing.expect(!verify_digest(rehashed, &sig_low_s, &pk_compressed));
}

test "verify_digest single-byte mutation boundaries on ZIP-243 testnet tx vector" {
    const digest = test_hex_to_array(
        32,
        "f3148f80dfab5e573d5edfe7a850f5fd39234f80b5429d3a57edcc11e34c585b",
    );
    const sig_low_s = test_hex_to_array(
        71,
        "3045022100a61e5d557568c2ddc1d9b03a7173c6ce7c996c4daecab007ac8f34bee01e6b97" ++
            "02204d38fdc0bcf2728a69fde78462a10fb45a9baa27873e6a5fc45fb5c76764202a",
    );
    const pk_compressed = test_hex_to_array(
        33,
        "0365ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f",
    );
    const pk_uncompressed = test_hex_to_array(
        65,
        "0465ffea3efa3908918a8b8627724af852fc9b86d7375b103ab0543cf418bcaa7f" ++
            "e1aedd673ce2a0542d97c5b4e5024327f3cf308e12d7b5c924856c629ce40207",
    );

    // Every single-byte mutation in digest, DER signature, or compressed pubkey must fail.
    for (0..digest.len) |i| {
        var mutated = digest;
        mutated[i] ^= 0x01;
        try testing.expect(!verify_digest(mutated, &sig_low_s, &pk_compressed));
    }
    for (0..sig_low_s.len) |i| {
        var mutated = sig_low_s;
        mutated[i] ^= 0x01;
        try testing.expect(!verify_digest(digest, &mutated, &pk_compressed));
    }
    for (0..pk_compressed.len) |i| {
        var mutated = pk_compressed;
        mutated[i] ^= 0x01;
        try testing.expect(!verify_digest(digest, &sig_low_s, &mutated));
    }
    // In uncompressed pubkey (odd Y), only prefix 0x04 -> 0x07 (valid hybrid odd) remains valid.
    for (0..pk_uncompressed.len) |i| {
        var mutated = pk_uncompressed;
        mutated[i] ^= 0x03;
        const expected = (i == 0);
        try testing.expectEqual(expected, verify_digest(digest, &sig_low_s, &mutated));
    }
}

test "verify_digest boundary vectors: R.x>=n, z=0, short sign-pad, and min DER" {
    // 1. R.x = n + 2 < p (tests R.x mod n reduction) with high-S boundary s = (n-1)/2 + 1.
    const rx_ge_n_digest = test_hex_to_array(
        32,
        "15b9824d86fc37ba2d4a418196e49850b82e3beda64984a050a90617afc176b5",
    );
    const rx_ge_n_sig = test_hex_to_array(
        39,
        "302502010202207fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1",
    );
    const rx_ge_n_pk = test_hex_to_array(
        65,
        "0419ab1ea3924ce8ccaca95b5423952e08ef6b01cd69882b89d8ed02830f0fe2d2" ++
            "05a97be3e8ed4812e0b7f67a07e7371910f25b57c9d974e16a2739dae02e6742",
    );
    var rx_ge_n_pk_hybrid_even = rx_ge_n_pk;
    rx_ge_n_pk_hybrid_even[0] = pubkey_prefix_hybrid_even;
    var rx_ge_n_pk_hybrid_odd_bad = rx_ge_n_pk;
    rx_ge_n_pk_hybrid_odd_bad[0] = pubkey_prefix_hybrid_odd;
    try testing.expect(verify_digest(rx_ge_n_digest, &rx_ge_n_sig, &rx_ge_n_pk));
    try testing.expect(verify_digest(rx_ge_n_digest, &rx_ge_n_sig, &rx_ge_n_pk_hybrid_even));
    try testing.expect(!verify_digest(rx_ge_n_digest, &rx_ge_n_sig, &rx_ge_n_pk_hybrid_odd_bad));

    // 2. z == 0 via both digest = 0 and digest = n (tests u1 = 0 and digest >= n reduction).
    const z_zero_sig = test_hex_to_array(
        71,
        "30450220774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb" ++
            "022100c046f0b54fb18687b0c9e8a1764fae1000213987b3564fbdb7817fc5f74ff4b6",
    );
    const z_zero_pk = test_hex_to_array(
        33,
        "025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc",
    );
    const digest_zero = [_]u8{0} ** 32;
    var digest_order: [32]u8 = undefined;
    std.mem.writeInt(u256, &digest_order, secp256k1_order, .big);
    try testing.expect(verify_digest(digest_zero, &z_zero_sig, &z_zero_pk));
    try testing.expect(verify_digest(digest_order, &z_zero_sig, &z_zero_pk));

    // 3. Minimal 8-byte strict DER signature (r = 1, s = 1) and cancellation R == identity.
    const min_der_digest = test_hex_to_array(
        32,
        "f8c00d579730f4fe56228269d6053e18b3a9d58f6649dc602023ce0a752bb9bc",
    );
    const min_der_sig = test_hex_to_array(8, "3006020101020101");
    const min_der_pk = test_hex_to_array(
        33,
        "03cb24acb77fd1b6471cb8ca2762335980a23e2a1351b8dbb2cfc4f2c41ba9a2b3",
    );
    try testing.expect(verify_digest(min_der_digest, &min_der_sig, &min_der_pk));

    const neg_g_pk = Secp256k1.basePoint.neg().toCompressedSec1();
    const cancel_digest = [_]u8{0} ** 31 ++ [_]u8{1};
    try testing.expect(!verify_digest(cancel_digest, &min_der_sig, &neg_g_pk));

    // 4. Short sign-padded DER integers (0x00 0x81 and 0x00 0x80).
    const short_pad_digest = [_]u8{0} ** 31 ++ [_]u8{0x80};
    const short_pad_sig = test_hex_to_array(10, "30080202008102020080");
    const short_pad_pk = test_hex_to_array(
        33,
        "0334005d9938be23ee55b5d90da450775bf5571913d7b34353fc25e12d02a2d463",
    );
    try testing.expect(verify_digest(short_pad_digest, &short_pad_sig, &short_pad_pk));
}

test "verify_digest boundary vectors: low-S max, high-S min, and max 72-byte DER" {
    const g_pk = Secp256k1.basePoint.toCompressedSec1();
    const low_s_max_digest = test_hex_to_array(
        32,
        "39fb806bbe128292cfbabf916a3f83265e374e9b22596394142654d373c5a25b",
    );
    const low_s_max_sig = test_hex_to_array(
        71,
        "3045022100c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" ++
            "02207fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
    );
    const high_s_min_digest = test_hex_to_array(
        32,
        "39fb806bbe128292cfbabf916a3f83265e374e9b22596394142654d373c5a25d",
    );
    const high_s_min_sig = test_hex_to_array(
        71,
        "3045022100c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" ++
            "02207fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1",
    );
    const max_der_digest = test_hex_to_array(
        32,
        "39fb806bbe128292cfbabf916a3f83265e374e9b22596394142654d373c5a25a",
    );
    const max_der_sig = test_hex_to_array(
        72,
        "3046022100c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" ++
            "022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
    );
    try testing.expect(verify_digest(low_s_max_digest, &low_s_max_sig, &g_pk));
    try testing.expect(verify_digest(high_s_min_digest, &high_s_min_sig, &g_pk));
    try testing.expect(verify_digest(max_der_digest, &max_der_sig, &g_pk));
}

test "verify_digest adversarial non-strict DER structure corpus" {
    const valid_pk = test_hex_to_array(
        33,
        "03cb24acb77fd1b6471cb8ca2762335980a23e2a1351b8dbb2cfc4f2c41ba9a2b3",
    );
    const valid_digest = test_hex_to_array(
        32,
        "f8c00d579730f4fe56228269d6053e18b3a9d58f6649dc602023ce0a752bb9bc",
    );
    const valid_sig = test_hex_to_array(8, "3006020101020101");
    try testing.expect(verify_digest(valid_digest, &valid_sig, &valid_pk));

    for (0..valid_sig.len) |prefix_len| {
        try testing.expect(!verify_digest(valid_digest, valid_sig[0..prefix_len], &valid_pk));
    }

    const Case = struct { hex: []const u8, err: DerSignatureError };
    const cases = [_]Case{
        .{ .hex = "", .err = error.InvalidLength },
        .{ .hex = "30", .err = error.InvalidLength },
        .{ .hex = "30050201010201", .err = error.InvalidLength },
        .{ .hex = "3106020101020101", .err = error.InvalidSequenceTag },
        .{ .hex = "3007020101020101", .err = error.InvalidSequenceLength },
        .{ .hex = "3005020101020101", .err = error.InvalidSequenceLength },
        .{ .hex = "308106020101020101", .err = error.InvalidSequenceLength },
        .{ .hex = "30800201010201010000", .err = error.InvalidSequenceLength },
        .{ .hex = "300602010102010100", .err = error.InvalidSequenceLength },
        .{ .hex = "300702010102010100", .err = error.InvalidSequenceLength },
        .{ .hex = "3006030101020101", .err = error.InvalidIntegerTag },
        .{ .hex = "3006020101030101", .err = error.InvalidIntegerTag },
        .{ .hex = "30050200020101", .err = error.InvalidLength },
        .{ .hex = "3006020002020101", .err = error.InvalidIntegerLength },
        .{ .hex = "3006020201010200", .err = error.InvalidLength },
        .{ .hex = "3006020101020001", .err = error.InvalidIntegerLength },
        .{ .hex = "3006020180020101", .err = error.NegativeInteger },
        .{ .hex = "3006020101020180", .err = error.NegativeInteger },
        .{ .hex = "300702020001020101", .err = error.NonMinimalInteger },
        .{ .hex = "300702010102020001", .err = error.NonMinimalInteger },
        .{ .hex = "30070202007f020101", .err = error.NonMinimalInteger },
        .{ .hex = "30070201010202007f", .err = error.NonMinimalInteger },
        .{ .hex = "300702020000020101", .err = error.NonMinimalInteger },
    };

    var buf: [96]u8 = undefined;
    for (cases) |c| {
        const bad_der = test_hex_to_slice(&buf, c.hex);
        try testing.expectError(c.err, parse_der_signature(bad_der));
        try testing.expect(!verify_digest(valid_digest, bad_der, &valid_pk));
    }
}

test "verify_digest adversarial out-of-range scalar DER corpus" {
    const valid_pk = test_hex_to_array(
        33,
        "03cb24acb77fd1b6471cb8ca2762335980a23e2a1351b8dbb2cfc4f2c41ba9a2b3",
    );
    const valid_digest = test_hex_to_array(
        32,
        "f8c00d579730f4fe56228269d6053e18b3a9d58f6649dc602023ce0a752bb9bc",
    );

    const Case = struct { hex: []const u8, err: DerSignatureError };
    const cases = [_]Case{
        .{ .hex = "3006020100020101", .err = error.OutOfRangeScalar },
        .{ .hex = "3006020101020100", .err = error.OutOfRangeScalar },
        .{
            .hex = "3025022080000000000000000000000000000000" ++
                "00000000000000000000000000000001020101",
            .err = error.NegativeInteger,
        },
        .{
            .hex = "3026022100fffffffffffffffffffffffffffffffe" ++
                "baaedce6af48a03bbfd25e8cd0364141020101",
            .err = error.OutOfRangeScalar,
        },
        .{
            .hex = "3026020101022100fffffffffffffffffffffffffffffffe" ++
                "baaedce6af48a03bbfd25e8cd0364141",
            .err = error.OutOfRangeScalar,
        },
        .{
            .hex = "3026022100fffffffffffffffffffffffffffffffe" ++
                "baaedce6af48a03bbfd25e8cd0364142020101",
            .err = error.OutOfRangeScalar,
        },
        .{
            .hex = "3026022100ffffffffffffffffffffffffffffffff" ++
                "ffffffffffffffffffffffffffffffff020101",
            .err = error.OutOfRangeScalar,
        },
        .{
            .hex = "302602210100000000000000000000000000000000" ++
                "00000000000000000000000000000001020101",
            .err = error.OutOfRangeScalar,
        },
        .{
            .hex = "30270222000080000000000000000000000000000000" ++
                "00000000000000000000000000000001020101",
            .err = error.InvalidIntegerLength,
        },
    };

    var buf: [96]u8 = undefined;
    for (cases) |c| {
        const bad_der = test_hex_to_slice(&buf, c.hex);
        try testing.expectError(c.err, parse_der_signature(bad_der));
        try testing.expect(!verify_digest(valid_digest, bad_der, &valid_pk));
    }
}

test "verify_digest adversarial public key lengths and prefixes" {
    const valid_digest = test_hex_to_array(
        32,
        "39fb806bbe128292cfbabf916a3f83265e374e9b22596394142654d373c5a25b",
    );
    const valid_sig = test_hex_to_array(
        71,
        "3045022100c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" ++
            "02207fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
    );
    const g_comp = Secp256k1.basePoint.toCompressedSec1();
    const g_uncomp = Secp256k1.basePoint.toUncompressedSec1();

    // Empty, 1-byte identity 0x00, and wrong-length keys.
    try testing.expectError(error.InvalidLength, parse_pubkey(""));
    try testing.expectError(error.InvalidLength, parse_pubkey(&[_]u8{0x00}));
    try testing.expectError(error.InvalidLength, parse_pubkey(g_comp[0..32]));
    try testing.expectError(error.InvalidLength, parse_pubkey(g_uncomp[0..64]));
    try testing.expect(!verify_digest(valid_digest, &valid_sig, &[_]u8{0x00}));

    var extra_comp: [34]u8 = undefined;
    @memcpy(extra_comp[0..33], &g_comp);
    extra_comp[33] = 0x00;
    try testing.expectError(error.InvalidLength, parse_pubkey(&extra_comp));

    // Invalid prefixes for 33-byte and 65-byte keys.
    const bad_comp_prefixes = [_]u8{ 0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xFF };
    for (bad_comp_prefixes) |prefix| {
        var pk = g_comp;
        pk[0] = prefix;
        try testing.expectError(error.InvalidPrefix, parse_pubkey(&pk));
        try testing.expect(!verify_digest(valid_digest, &valid_sig, &pk));
    }
    const bad_uncomp_prefixes = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x05, 0x08, 0xFF };
    for (bad_uncomp_prefixes) |prefix| {
        var pk = g_uncomp;
        pk[0] = prefix;
        try testing.expectError(error.InvalidPrefix, parse_pubkey(&pk));
        try testing.expect(!verify_digest(valid_digest, &valid_sig, &pk));
    }
    // G.y is even, so 0x06 is valid hybrid and 0x07 is invalid hybrid parity.
    var g_hybrid = g_uncomp;
    g_hybrid[0] = pubkey_prefix_hybrid_even;
    try testing.expect(verify_digest(valid_digest, &valid_sig, &g_hybrid));
    g_hybrid[0] = pubkey_prefix_hybrid_odd;
    try testing.expectError(error.InvalidHybridParity, parse_pubkey(&g_hybrid));
    try testing.expect(!verify_digest(valid_digest, &valid_sig, &g_hybrid));
}

test "verify_digest adversarial public key coordinates and off-curve traps" {
    const valid_digest = test_hex_to_array(
        32,
        "39fb806bbe128292cfbabf916a3f83265e374e9b22596394142654d373c5a25b",
    );
    const valid_sig = test_hex_to_array(
        71,
        "3045022100c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" ++
            "02207fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
    );
    const g_uncomp = Secp256k1.basePoint.toUncompressedSec1();

    // Off-curve (0, 1) (Zig's AffineCoordinates.identityElement trap) and (0, 0).
    var pk_zero_one = [_]u8{0} ** 65;
    pk_zero_one[0] = pubkey_prefix_uncompressed;
    pk_zero_one[64] = 1;
    try testing.expectError(error.NotOnCurve, parse_pubkey(&pk_zero_one));
    try testing.expect(!verify_digest(valid_digest, &valid_sig, &pk_zero_one));
    pk_zero_one[64] = 0;
    try testing.expectError(error.NotOnCurve, parse_pubkey(&pk_zero_one));

    // Compressed x = 0 (0^3 + 7 = 7 is not a square mod p).
    var pk_x_zero = [_]u8{0} ** 33;
    pk_x_zero[0] = pubkey_prefix_compressed_even;
    try testing.expectError(error.NotOnCurve, parse_pubkey(&pk_x_zero));

    // Non-canonical x == p and y == p coordinates.
    var p_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &p_bytes, secp256k1_field_prime, .big);
    var pk_comp_p = [_]u8{pubkey_prefix_compressed_even} ++ p_bytes;
    try testing.expectError(error.NonCanonicalCoordinate, parse_pubkey(&pk_comp_p));
    var pk_uncomp_xp = g_uncomp;
    @memcpy(pk_uncomp_xp[1..33], &p_bytes);
    try testing.expectError(error.NonCanonicalCoordinate, parse_pubkey(&pk_uncomp_xp));
    var pk_uncomp_yp = g_uncomp;
    @memcpy(pk_uncomp_yp[33..65], &p_bytes);
    try testing.expectError(error.NonCanonicalCoordinate, parse_pubkey(&pk_uncomp_yp));

    // Off-curve perturbation of valid uncompressed key.
    var pk_off_curve = g_uncomp;
    pk_off_curve[64] ^= 0x02;
    try testing.expectError(error.NotOnCurve, parse_pubkey(&pk_off_curve));
    try testing.expect(!verify_digest(valid_digest, &valid_sig, &pk_off_curve));
}

test "seeded property test: ECDSA roundtrip, high-S, hybrid keys, and bit-flip rejection" {
    var prng = std.Random.DefaultPrng.init(0x5A434153_485F5443);
    const random = prng.random();

    for (0..64) |_| {
        var sk_raw: [32]u8 = undefined;
        var k_raw: [32]u8 = undefined;
        var digest: [32]u8 = undefined;
        random.bytes(&sk_raw);
        random.bytes(&k_raw);
        random.bytes(&digest);

        const sk = reduce_u256_mod_order(sk_raw);
        const k = reduce_u256_mod_order(k_raw);
        if (sk.isZero() or k.isZero()) continue;

        const pub_point = secp_fixture.point(sk.toBytes(.little), .little);
        const sig = test_sign_digest_for_test(digest, sk, k);
        const sig_alt_s = DerSignature{ .r = sig.r, .s = sig.s.neg() };

        var der_buf: [der_len_max]u8 = undefined;
        var der_alt_buf: [der_len_max]u8 = undefined;
        const der = test_encode_der_sig(&der_buf, sig.r.toBytes(.big), sig.s.toBytes(.big));
        const der_alt = test_encode_der_sig(
            &der_alt_buf,
            sig_alt_s.r.toBytes(.big),
            sig_alt_s.s.toBytes(.big),
        );

        const pk_comp = pub_point.toCompressedSec1();
        const pk_uncomp = pub_point.toUncompressedSec1();
        const pk_hybrid_ok = test_pubkey_hybrid(pub_point, true);
        const pk_hybrid_bad = test_pubkey_hybrid(pub_point, false);

        // Both s and (n - s) verify under compressed, uncompressed, and matching hybrid keys.
        try testing.expect(verify_digest(digest, der, &pk_comp));
        try testing.expect(verify_digest(digest, der_alt, &pk_comp));
        try testing.expect(verify_digest(digest, der, &pk_uncomp));
        try testing.expect(verify_digest(digest, der_alt, &pk_uncomp));
        try testing.expect(verify_digest(digest, der, &pk_hybrid_ok));
        try testing.expect(verify_digest(digest, der_alt, &pk_hybrid_ok));
        try testing.expect(!verify_digest(digest, der, &pk_hybrid_bad));

        // Flipping any digest bit invalidates verification.
        var bad_digest = digest;
        bad_digest[random.uintLessThan(usize, 32)] ^= @as(u8, 1) << random.int(u3);
        try testing.expect(!verify_digest(bad_digest, der, &pk_comp));

        // Truncating DER by one byte invalidates verification.
        try testing.expect(!verify_digest(digest, der[0 .. der.len - 1], &pk_comp));

        // Wrong public key invalidates verification.
        const other_pk = pub_point.add(Secp256k1.basePoint).toCompressedSec1();
        try testing.expect(!verify_digest(digest, der, &other_pk));
    }
}

test "seeded property test: malformed and truncated fuzz inputs never panic" {
    var prng = std.Random.DefaultPrng.init(0xDEADBEEF_1337CAFE);
    const random = prng.random();

    var digest: [32]u8 = undefined;
    var sig_buf: [96]u8 = undefined;
    var pk_buf: [96]u8 = undefined;

    for (0..512) |_| {
        random.bytes(&digest);
        const sig_len = random.uintLessThan(usize, sig_buf.len + 1);
        const pk_len = random.uintLessThan(usize, pk_buf.len + 1);
        random.bytes(sig_buf[0..sig_len]);
        random.bytes(pk_buf[0..pk_len]);

        // Random bytes have negligible probability of forming a valid signature and must not trap.
        try testing.expect(!verify_digest(digest, sig_buf[0..sig_len], pk_buf[0..pk_len]));
    }
}

test "seeded property test: ripemd160 streaming equivalence and hash160 composition" {
    var prng = std.Random.DefaultPrng.init(0xC0FFEE42_99887766);
    const random = prng.random();

    var msg_buf: [320]u8 = undefined;
    const interesting_lengths = [_]u32{
        0, 1, 2, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256, 320,
    };

    for (interesting_lengths) |len| {
        const msg = msg_buf[0..len];
        random.bytes(msg);

        const direct_rmd = ripemd160(msg);
        var streamed = Ripemd160.init();
        var offset: u32 = 0;
        while (offset < len) {
            const step = 1 + random.uintLessThan(u32, @min(len - offset, 37));
            streamed.update(msg[offset .. offset + step]);
            offset += step;
        }
        try testing.expectEqualSlices(u8, &direct_rmd, &streamed.final());

        // Verify hash160(msg) == ripemd160(sha256(msg)).
        var sha_out: [32]u8 = undefined;
        Sha256.hash(msg, &sha_out, .{});
        try testing.expectEqualSlices(u8, &ripemd160(&sha_out), &hash160(msg));

        if (len > 0) {
            const flip_idx = random.uintLessThan(u32, len);
            msg[flip_idx] ^= 0x01;
            try testing.expect(!std.mem.eql(u8, &direct_rmd, &ripemd160(msg)));
            try testing.expect(!std.mem.eql(u8, &ripemd160(&sha_out), &hash160(msg)));
        }
    }
}
