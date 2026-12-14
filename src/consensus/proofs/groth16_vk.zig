//! Bellman Groth16 verifying key loader and zero-copy prepared pairing verifier.
//!
//! Provenance and licensing of embedded Zcash public verifying keys (no proving parameters):
//! - `src/params/groth16-sapling-spend.bin` (1,636 bytes, ic_len=8) and
//!   `src/params/groth16-sapling-output.bin` (1,444 bytes, ic_len=6):
//!   Extracted via `tools/fixtures/groth16_keys.py` from `zakura-sapling-crypto`
//!   (`../common/crates/sapling-crypto/src/circuit/bundled/{spend,output}.vk`,
//!   dual-licensed MIT OR Apache-2.0, Copyright The Zakura Contributors; upstream Zcash
//!   Sapling parameters by Electric Coin Company and Zcash contributors, MIT OR Apache-2.0).
//! - `src/params/groth16-sprout.bin` (1,828 bytes, ic_len=10):
//!   Extracted via `tools/fixtures/groth16_keys.py` from `zakura-consensus`
//!   (`../zakura/crates/zakura-consensus/src/primitives/groth16/sprout-groth16.vk`,
//!   dual-licensed MIT OR Apache-2.0, Copyright The Zakura Contributors / Zcash Foundation;
//!   upstream Zcash Sprout Groth16 ceremony parameters, MIT OR Apache-2.0).
//! - Bellman verifying key serialization layout and Groth16 pairing equation follow
//!   `bellman` (MIT OR Apache-2.0) and Zcash Protocol Specification §5.4.10.
const std = @import("std");
const assert = std.debug.assert;
const bls12 = @import("../../crypto/root.zig").bls12;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = error{
    InvalidKeyLength,
    InvalidKeyDigest,
    InvalidKeyCount,
    InvalidKeyPoint,
    IdentityKeyPoint,
    InvalidProofLength,
    InvalidProofEncoding,
    IdentityProofPoint,
    InvalidProof,
};

pub const vk_fixed_size: u32 = 868;
pub const g1_uncompressed_size: u32 = bls12.g1.uncompressed_size;
pub const g2_uncompressed_size: u32 = bls12.g2.uncompressed_size;
pub const proof_size: u32 = bls12.groth16_proof_size;

pub const sapling_spend_ic_count: u32 = 8;
pub const sapling_output_ic_count: u32 = 6;
pub const sprout_ic_count: u32 = 10;

pub const sapling_spend_vk_bytes = @embedFile("../../params/groth16-sapling-spend.bin");
pub const sapling_output_vk_bytes = @embedFile("../../params/groth16-sapling-output.bin");
pub const sprout_vk_bytes = @embedFile("../../params/groth16-sprout.bin");

pub const sapling_spend_sha256: [32]u8 = .{
    0xe0, 0xe8, 0x47, 0xa3, 0x93, 0x7c, 0xe7, 0x89,
    0x89, 0xe3, 0x41, 0x6e, 0x90, 0x84, 0x39, 0xa1,
    0xd8, 0x53, 0x28, 0x78, 0x63, 0x64, 0x50, 0x95,
    0xd5, 0xe2, 0xbb, 0xad, 0xee, 0xec, 0x98, 0x69,
};

pub const sapling_output_sha256: [32]u8 = .{
    0xd7, 0xa6, 0x55, 0xf6, 0xf5, 0x87, 0x45, 0xf1,
    0x7b, 0xf5, 0x34, 0x46, 0x82, 0xd2, 0x5d, 0x15,
    0x96, 0x7e, 0x39, 0xb5, 0x75, 0xd0, 0x72, 0x33,
    0x5e, 0x14, 0xac, 0xe0, 0xa8, 0x71, 0xbd, 0x0c,
};

pub const sprout_sha256: [32]u8 = .{
    0x4f, 0x88, 0x94, 0xd5, 0x45, 0x65, 0x96, 0xe9,
    0x12, 0xd8, 0xa5, 0x5c, 0x13, 0x8c, 0x15, 0x5f,
    0x33, 0x81, 0x31, 0xea, 0x4e, 0xc7, 0x47, 0x84,
    0x7b, 0x5d, 0xd6, 0xdb, 0xa5, 0xef, 0xab, 0xdc,
};

/// Fixed-capacity prepared Groth16 verifying key with zero heap allocation and no
/// self-referential slices. Initialize in-place via `init_from_bellman_vk`.
pub fn PreparedKey(comptime ic_count: u32) type {
    comptime assert(ic_count >= 2);
    comptime assert(ic_count <= 16);

    return struct {
        alpha_g1_beta_g2: bls12.Gt,
        neg_gamma_g2: bls12.G2Prepared,
        neg_delta_g2: bls12.G2Prepared,
        ic: [ic_count]bls12.G1Affine,

        const Self = @This();
        pub const input_count: u32 = ic_count - 1;
        pub const encoded_size: u32 = vk_fixed_size + ic_count * g1_uncompressed_size;

        /// Parse a canonical Bellman `.vk` blob and precompute pairing tables in-place.
        pub fn init_from_bellman_vk(
            out: *Self,
            raw: []const u8,
            expected_sha256: ?*const [32]u8,
        ) Error!void {
            try init_prepared_key_parts(
                ic_count,
                raw,
                expected_sha256,
                &out.alpha_g1_beta_g2,
                &out.neg_gamma_g2,
                &out.neg_delta_g2,
                &out.ic,
            );
            assert(!out.alpha_g1_beta_g2.is_one());
            assert(!out.neg_gamma_g2.infinity);
        }

        /// Verify e(A, B) * e(acc, -gamma) * e(C, -delta) == e(alpha, beta).
        /// Rejects malformed encodings, off-subgroup points, and any identity proof point.
        pub fn verify(
            self: *const Self,
            proof_bytes: []const u8,
            inputs: *const [input_count]bls12.Fr,
        ) Error!void {
            assert(self.alpha_g1_beta_g2.is_canonical());
            assert(!self.neg_gamma_g2.infinity);
            return verify_prepared_parts(
                &self.alpha_g1_beta_g2,
                &self.neg_gamma_g2,
                &self.neg_delta_g2,
                &self.ic,
                proof_bytes,
                inputs,
            );
        }
    };
}

fn init_prepared_key_parts(
    comptime ic_count: u32,
    raw: []const u8,
    expected_sha256: ?*const [32]u8,
    alpha_beta_out: *bls12.Gt,
    neg_gamma_out: *bls12.G2Prepared,
    neg_delta_out: *bls12.G2Prepared,
    ic_out: *[ic_count]bls12.G1Affine,
) Error!void {
    const expected_len: u32 = vk_fixed_size + ic_count * g1_uncompressed_size;
    if (raw.len != expected_len) return error.InvalidKeyLength;
    if (expected_sha256) |expected| {
        var actual: [32]u8 = undefined;
        Sha256.hash(raw, &actual, .{});
        if (!std.mem.eql(u8, &actual, expected)) return error.InvalidKeyDigest;
    }
    const alpha_g1 = try decode_vk_g1(raw[0..96]);
    _ = try decode_vk_g1(raw[96..192]); // beta_g1 validated even though unused in verify.
    const beta_g2 = try decode_vk_g2(raw[192..384]);
    const gamma_g2 = try decode_vk_g2(raw[384..576]);
    _ = try decode_vk_g1(raw[576..672]); // delta_g1 validated even though unused in verify.
    const delta_g2 = try decode_vk_g2(raw[672..864]);

    const parsed_ic_len = std.mem.readInt(u32, raw[864..868], .big);
    if (parsed_ic_len != ic_count) return error.InvalidKeyCount;

    var i: u32 = 0;
    while (i < ic_count) : (i += 1) {
        const start = vk_fixed_size + i * g1_uncompressed_size;
        ic_out[i] = try decode_vk_g1(raw[start..][0..g1_uncompressed_size]);
    }
    assert(i == ic_count);

    alpha_beta_out.* = bls12.pairing(&alpha_g1, &beta_g2);
    const neg_gamma = gamma_g2.neg();
    const neg_delta = delta_g2.neg();
    bls12.G2Prepared.init(neg_gamma_out, &neg_gamma);
    bls12.G2Prepared.init(neg_delta_out, &neg_delta);

    assert(alpha_beta_out.is_canonical());
    assert(!alpha_beta_out.is_one());
    assert(!neg_gamma_out.infinity);
    assert(!neg_delta_out.infinity);
}

fn verify_prepared_parts(
    alpha_g1_beta_g2: *const bls12.Gt,
    neg_gamma_g2: *const bls12.G2Prepared,
    neg_delta_g2: *const bls12.G2Prepared,
    ic: []const bls12.G1Affine,
    proof_bytes: []const u8,
    inputs: []const bls12.Fr,
) Error!void {
    assert(ic.len == inputs.len + 1);
    assert(!neg_gamma_g2.infinity);
    assert(!neg_delta_g2.infinity);

    const proof = try decode_non_identity_proof(proof_bytes);
    const linear = bls12.weighted.public_inputs(ic[1..], inputs);
    const acc = linear.add_mixed(&ic[0]).to_affine();
    assert(acc.is_on_curve());

    var b_prep: bls12.G2Prepared = undefined;
    bls12.G2Prepared.init(&b_prep, &proof.b);
    assert(!b_prep.infinity);

    const lhs = bls12.multi_miller_loop_prepared(&.{
        .{ .p = &proof.a, .q = &b_prep },
        .{ .p = &acc, .q = neg_gamma_g2 },
        .{ .p = &proof.c, .q = neg_delta_g2 },
    }).final_exponentiation();
    assert(lhs.is_canonical());
    if (!lhs.eql(alpha_g1_beta_g2)) return error.InvalidProof;
}

/// Decode a 192-byte compressed Groth16 proof, rejecting any point at infinity.
pub fn decode_non_identity_proof(bytes: []const u8) Error!bls12.Groth16Proof {
    if (bytes.len != proof_size) return error.InvalidProofLength;
    const proof = bls12.Groth16Proof.decode(bytes) catch return error.InvalidProofEncoding;
    if (proof.a.is_identity() or proof.b.is_identity() or proof.c.is_identity()) {
        return error.IdentityProofPoint;
    }
    assert(proof.a.is_on_curve());
    assert(proof.b.is_on_curve());
    assert(proof.c.is_on_curve());
    return proof;
}

fn decode_vk_g1(bytes: *const [g1_uncompressed_size]u8) Error!bls12.G1Affine {
    comptime assert(g1_uncompressed_size == 96);
    const pt = bls12.G1Affine.from_uncompressed(bytes) catch return error.InvalidKeyPoint;
    if (pt.is_identity()) return error.IdentityKeyPoint;
    assert(pt.is_on_curve());
    assert(!pt.is_identity());
    return pt;
}

fn decode_vk_g2(bytes: *const [g2_uncompressed_size]u8) Error!bls12.G2Affine {
    comptime assert(g2_uncompressed_size == 192);
    const pt = bls12.G2Affine.from_uncompressed(bytes) catch return error.InvalidKeyPoint;
    if (pt.is_identity()) return error.IdentityKeyPoint;
    assert(pt.is_on_curve());
    assert(!pt.is_identity());
    return pt;
}

comptime {
    assert(vk_fixed_size == 3 * g1_uncompressed_size + 3 * g2_uncompressed_size + 4);
    assert(sapling_spend_vk_bytes.len == PreparedKey(sapling_spend_ic_count).encoded_size);
    assert(sapling_output_vk_bytes.len == PreparedKey(sapling_output_ic_count).encoded_size);
    assert(sprout_vk_bytes.len == PreparedKey(sprout_ic_count).encoded_size);
}

// --- Tests ---

test "embedded Sapling Spend, Sapling Output, and Sprout VKs parse and verify digests" {
    var spend: PreparedKey(sapling_spend_ic_count) = undefined;
    try spend.init_from_bellman_vk(sapling_spend_vk_bytes, &sapling_spend_sha256);
    try std.testing.expect(!spend.alpha_g1_beta_g2.is_one());

    var output: PreparedKey(sapling_output_ic_count) = undefined;
    try output.init_from_bellman_vk(sapling_output_vk_bytes, &sapling_output_sha256);
    try std.testing.expect(!output.alpha_g1_beta_g2.is_one());

    var sprout: PreparedKey(sprout_ic_count) = undefined;
    try sprout.init_from_bellman_vk(sprout_vk_bytes, &sprout_sha256);
    try std.testing.expect(!sprout.alpha_g1_beta_g2.is_one());

    // All three Zcash circuits share the same Powers-of-Tau Phase-1 (alpha, beta),
    // while Phase-2 circuit-specific IC[0] elements are distinct.
    try std.testing.expect(spend.alpha_g1_beta_g2.eql(&output.alpha_g1_beta_g2));
    try std.testing.expect(spend.alpha_g1_beta_g2.eql(&sprout.alpha_g1_beta_g2));
    try std.testing.expect(!spend.ic[0].eql(&output.ic[0]));
    try std.testing.expect(!spend.ic[0].eql(&sprout.ic[0]));
    try std.testing.expect(!output.ic[0].eql(&sprout.ic[0]));
}

test "Bellman VK loader rejects truncated, mutated, wrong-count, and identity keys" {
    var key: PreparedKey(sapling_output_ic_count) = undefined;

    const truncated = sapling_output_vk_bytes[0 .. sapling_output_vk_bytes.len - 1];
    try std.testing.expectError(
        error.InvalidKeyLength,
        key.init_from_bellman_vk(truncated, null),
    );
    var bad_digest = sapling_output_sha256;
    bad_digest[0] ^= 1;
    try std.testing.expectError(
        error.InvalidKeyDigest,
        key.init_from_bellman_vk(sapling_output_vk_bytes, &bad_digest),
    );

    var bad_count = sapling_output_vk_bytes.*;
    std.mem.writeInt(u32, bad_count[864..868], sapling_output_ic_count + 1, .big);
    try std.testing.expectError(
        error.InvalidKeyCount,
        key.init_from_bellman_vk(&bad_count, null),
    );

    var bad_point = sapling_output_vk_bytes.*;
    bad_point[0] = 0xff;
    try std.testing.expectError(
        error.InvalidKeyPoint,
        key.init_from_bellman_vk(&bad_point, null),
    );

    var id_point = sapling_output_vk_bytes.*;
    @memset(id_point[0..96], 0);
    id_point[0] = 0x40; // Canonical uncompressed G1 identity.
    try std.testing.expectError(
        error.IdentityKeyPoint,
        key.init_from_bellman_vk(&id_point, null),
    );
}

test "decode_non_identity_proof rejects identity A, identity B, identity C, and short proofs" {
    const valid: bls12.Groth16Proof = .{
        .a = bls12.G1Affine.generator,
        .b = bls12.G2Affine.generator,
        .c = bls12.G1Affine.generator,
    };
    const raw = valid.encode();
    _ = try decode_non_identity_proof(&raw);
    try std.testing.expectError(error.InvalidProofLength, decode_non_identity_proof(raw[0..191]));

    const id_g1 = bls12.G1Affine.identity.to_compressed();
    const id_g2 = bls12.G2Affine.identity.to_compressed();

    var bad_a = raw;
    @memcpy(bad_a[0..48], &id_g1);
    try std.testing.expectError(error.IdentityProofPoint, decode_non_identity_proof(&bad_a));

    var bad_b = raw;
    @memcpy(bad_b[48..144], &id_g2);
    try std.testing.expectError(error.IdentityProofPoint, decode_non_identity_proof(&bad_b));

    var bad_c = raw;
    @memcpy(bad_c[144..192], &id_g1);
    try std.testing.expectError(error.IdentityProofPoint, decode_non_identity_proof(&bad_c));
}
