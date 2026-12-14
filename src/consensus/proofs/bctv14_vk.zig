//! Historical Zcash Sprout BCTV14 verifying key loader and 5-equation pairing verifier on BN254.
//!
//! Provenance and licensing:
//! - BCTV14 proof system: Ben-Sasson, Chiesa, Tromer, Virza (2014), "Succinct Non-Interactive
//!   Zero Knowledge for a von Neumann Architecture", USENIX Security 2014.
//! - Zcash Sprout JoinSplit proof encoding, BN254 curve parameters, and verifying key SHA-256:
//!   Zcash Protocol Specification §5.4.9.1 and §5.4.10.1.
//! - Embedded public verifying key `src/params/sprout-verifying.key` (1,449 bytes, no proving
//!   secrets): Zcash Sprout MPC ceremony parameters (MIT OR Apache-2.0), sourced from
//!   https://download.z.cash/downloads/sprout-verifying.key and pinned to the exact Zcash
//!   Protocol Specification §5.4.10.1 (`protocol.tex`) SHA-256 digest
//!   `4bd498dae0aacfd8e98dc306338d017d9c08dd0918ead18172bd0aec2fc5df82`.
//! - Binary verifying key serialization layout (`r1cs_ppzksnark_verification_key` with
//!   uncompressed Montgomery LE coordinates and ASCII sparse-vector header): `libsnark`
//!   (MIT License, SCIPR Lab / Electric Coin Company).
const std = @import("std");
const assert = std.debug.assert;
const bn254 = @import("../../crypto/root.zig").bn254;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = error{
    InvalidKeyLength,
    InvalidKeyDigest,
    InvalidKeyHeader,
    InvalidKeyPoint,
    IdentityKeyPoint,
    InvalidProofLength,
    InvalidProofEncoding,
    InvalidProofSubgroup,
    InvalidProof,
};

pub const proof_size: u32 = 296;
pub const sprout_ic_count: u32 = 10;
pub const sprout_input_count: u32 = sprout_ic_count - 1;
pub const sprout_vk_size: u32 = 1449;

const libsnark_g1_size: u32 = bn254.g1.libsnark_uncompressed_size;
const libsnark_g2_size: u32 = bn254.g2.libsnark_uncompressed_size;
const sparse_header_offset: u32 = 840;
const ic_rest_offset: u32 = 864;
const expected_sparse_header: *const [24]u8 = "9\n9\n0\n1\n2\n3\n4\n5\n6\n7\n8\n9\n";

/// Embedded public Zcash Sprout BCTV14 verifying key (1,449 bytes).
pub const sprout_vk_bytes = @embedFile("../../params/sprout-verifying.key");

/// Pinned SHA-256 digest of `sprout-verifying.key` per Zcash Protocol Specification §5.4.10.1.
pub const sprout_vk_sha256: [32]u8 = .{
    0x4b, 0xd4, 0x98, 0xda, 0xe0, 0xaa, 0xcf, 0xd8,
    0xe9, 0x8d, 0xc3, 0x06, 0x33, 0x8d, 0x01, 0x7d,
    0x9c, 0x08, 0xdd, 0x09, 0x18, 0xea, 0xd1, 0x81,
    0x72, 0xbd, 0x0a, 0xec, 0x2f, 0xc5, 0xdf, 0x82,
};

/// Decoded Zcash BCTV14 proof (8 non-identity BN254 curve points, 296 wire bytes).
pub const Proof = struct {
    a: bn254.G1Affine,
    a_prime: bn254.G1Affine,
    b: bn254.G2Affine,
    b_prime: bn254.G1Affine,
    c: bn254.G1Affine,
    c_prime: bn254.G1Affine,
    k: bn254.G1Affine,
    h: bn254.G1Affine,

    /// Decode a 296-byte Zcash BCTV14 proof, enforcing canonical coordinates, curve membership,
    /// non-identity (undefined in Zcash compressed format), and prime-order G2 subgroup on `b`.
    pub fn decode(bytes: []const u8) Error!Proof {
        if (bytes.len != proof_size) return error.InvalidProofLength;
        const a = try decode_proof_g1(bytes[0..33]);
        const a_prime = try decode_proof_g1(bytes[33..66]);
        const b = try decode_proof_g2(bytes[66..131]);
        const b_prime = try decode_proof_g1(bytes[131..164]);
        const c = try decode_proof_g1(bytes[164..197]);
        const c_prime = try decode_proof_g1(bytes[197..230]);
        const k = try decode_proof_g1(bytes[230..263]);
        const h = try decode_proof_g1(bytes[263..296]);
        assert(!a.is_identity() and !b.is_identity() and !h.is_identity());
        assert(b.is_on_curve());
        return .{
            .a = a,
            .a_prime = a_prime,
            .b = b,
            .b_prime = b_prime,
            .c = c,
            .c_prime = c_prime,
            .k = k,
            .h = h,
        };
    }

    pub fn encode(self: *const Proof) [proof_size]u8 {
        assert(!self.a.is_identity() and !self.b.is_identity());
        assert(!self.c.is_identity() and !self.h.is_identity());
        var out: [proof_size]u8 = undefined;
        @memcpy(out[0..33], &self.a.to_zcash_compressed());
        @memcpy(out[33..66], &self.a_prime.to_zcash_compressed());
        @memcpy(out[66..131], &self.b.to_zcash_compressed());
        @memcpy(out[131..164], &self.b_prime.to_zcash_compressed());
        @memcpy(out[164..197], &self.c.to_zcash_compressed());
        @memcpy(out[197..230], &self.c_prime.to_zcash_compressed());
        @memcpy(out[230..263], &self.k.to_zcash_compressed());
        @memcpy(out[263..296], &self.h.to_zcash_compressed());
        return out;
    }
};

/// Fixed-size, zero-heap prepared BCTV14 verifying key (~118 KiB).
/// Initialize once in-place via `init_from_libsnark_vk`.
pub const PreparedVerifyingKey = struct {
    alpha_b_g1: bn254.G1Affine,
    gamma_beta_g1: bn254.G1Affine,
    ic: [sprout_ic_count]bn254.G1Affine,
    alpha_a_g2: bn254.G2Prepared,
    alpha_c_g2: bn254.G2Prepared,
    gamma_g2: bn254.G2Prepared,
    gamma_beta_g2: bn254.G2Prepared,
    r_c_z_g2: bn254.G2Prepared,
    neg_g2_gen: bn254.G2Prepared,

    /// Parse, digest-check, subgroup-validate, and precompute a libsnark BCTV14 verifying key.
    pub fn init_from_libsnark_vk(
        out: *PreparedVerifyingKey,
        raw: []const u8,
        expected_sha256: ?*const [32]u8,
    ) Error!void {
        if (raw.len != sprout_vk_size) return error.InvalidKeyLength;
        if (expected_sha256) |expected| {
            var actual: [32]u8 = undefined;
            Sha256.hash(raw, &actual, .{});
            if (!std.mem.eql(u8, &actual, expected)) return error.InvalidKeyDigest;
        }
        if (!std.mem.eql(u8, raw[sparse_header_offset..ic_rest_offset], expected_sparse_header)) {
            return error.InvalidKeyHeader;
        }

        const alpha_a = try decode_vk_g2(raw[0..129]);
        out.alpha_b_g1 = try decode_vk_g1(raw[129..194]);
        const alpha_c = try decode_vk_g2(raw[194..323]);
        const gamma = try decode_vk_g2(raw[323..452]);
        out.gamma_beta_g1 = try decode_vk_g1(raw[452..517]);
        const gamma_beta = try decode_vk_g2(raw[517..646]);
        const r_c_z = try decode_vk_g2(raw[646..775]);
        out.ic[0] = try decode_vk_g1(raw[775..840]);

        var i: u32 = 0;
        while (i < sprout_input_count) : (i += 1) {
            const start = ic_rest_offset + i * libsnark_g1_size;
            out.ic[1 + i] = try decode_vk_g1(raw[start..][0..libsnark_g1_size]);
        }
        assert(i == sprout_input_count);

        const neg_g2 = bn254.G2Affine.generator.neg();
        bn254.G2Prepared.init(&out.alpha_a_g2, &alpha_a);
        bn254.G2Prepared.init(&out.alpha_c_g2, &alpha_c);
        bn254.G2Prepared.init(&out.gamma_g2, &gamma);
        bn254.G2Prepared.init(&out.gamma_beta_g2, &gamma_beta);
        bn254.G2Prepared.init(&out.r_c_z_g2, &r_c_z);
        bn254.G2Prepared.init(&out.neg_g2_gen, &neg_g2);

        assert(!out.alpha_a_g2.infinity and !out.r_c_z_g2.infinity);
        assert(!out.neg_g2_gen.infinity);
    }

    /// Verify all 5 BCTV14 pairing equations for a 296-byte proof and 9 public Fr inputs.
    pub fn verify(
        self: *const PreparedVerifyingKey,
        proof_bytes: []const u8,
        inputs: *const [sprout_input_count]bn254.Fr,
    ) Error!void {
        assert(!self.alpha_a_g2.infinity);
        assert(!self.neg_g2_gen.infinity);

        const proof = try Proof.decode(proof_bytes);
        var b_prep: bn254.G2Prepared = undefined;
        bn254.G2Prepared.init(&b_prep, &proof.b);
        assert(!b_prep.infinity);

        // Eq 1: e(g_A, alphaA_g2) == e(g_A', G2)
        if (!bn254.pairing_check_prepared(&.{
            .{ .p = &proof.a, .q = &self.alpha_a_g2 },
            .{ .p = &proof.a_prime, .q = &self.neg_g2_gen },
        })) return error.InvalidProof;

        // Eq 2: e(alphaB_g1, g_B) == e(g_B', G2)
        if (!bn254.pairing_check_prepared(&.{
            .{ .p = &self.alpha_b_g1, .q = &b_prep },
            .{ .p = &proof.b_prime, .q = &self.neg_g2_gen },
        })) return error.InvalidProof;

        // Eq 3: e(g_C, alphaC_g2) == e(g_C', G2)
        if (!bn254.pairing_check_prepared(&.{
            .{ .p = &proof.c, .q = &self.alpha_c_g2 },
            .{ .p = &proof.c_prime, .q = &self.neg_g2_gen },
        })) return error.InvalidProof;

        // Accumulate public inputs: acc = ic[0] + sum(inputs[i] * ic[i + 1]).
        const acc = bn254.multi_scalar_mul(self.ic[1..], inputs).add_mixed(&self.ic[0]);
        const acc_a = acc.add_mixed(&proof.a);
        const acc_a_aff = acc_a.to_affine();
        const acc_a_c_aff = acc_a.add_mixed(&proof.c).to_affine();
        const neg_h = proof.h.neg();
        const neg_k = proof.k.neg();
        assert(acc_a_aff.is_on_curve() and acc_a_c_aff.is_on_curve());

        // Eq 4: e(acc + g_A, g_B) == e(g_H, rC_Z_g2) * e(g_C, G2)
        if (!bn254.pairing_check_prepared(&.{
            .{ .p = &acc_a_aff, .q = &b_prep },
            .{ .p = &neg_h, .q = &self.r_c_z_g2 },
            .{ .p = &proof.c, .q = &self.neg_g2_gen },
        })) return error.InvalidProof;

        // Eq 5: e(acc + g_A + g_C, gamma_beta_g2) * e(gamma_beta_g1, g_B) == e(g_K, gamma_g2)
        if (!bn254.pairing_check_prepared(&.{
            .{ .p = &acc_a_c_aff, .q = &self.gamma_beta_g2 },
            .{ .p = &self.gamma_beta_g1, .q = &b_prep },
            .{ .p = &neg_k, .q = &self.gamma_g2 },
        })) return error.InvalidProof;
    }
};

fn decode_proof_g1(bytes: *const [bn254.g1.zcash_compressed_size]u8) Error!bn254.G1Affine {
    comptime assert(bn254.g1.zcash_compressed_size == 33);
    const pt = bn254.G1Affine.from_zcash_compressed(bytes) catch return error.InvalidProofEncoding;
    assert(pt.is_on_curve() and !pt.is_identity());
    return pt;
}

fn decode_proof_g2(bytes: *const [bn254.g2.zcash_compressed_size]u8) Error!bn254.G2Affine {
    comptime assert(bn254.g2.zcash_compressed_size == 65);
    const pt = bn254.G2Affine.from_zcash_compressed(bytes) catch |err| switch (err) {
        error.NotInSubgroup => return error.InvalidProofSubgroup,
        else => return error.InvalidProofEncoding,
    };
    assert(pt.is_on_curve() and !pt.is_identity());
    return pt;
}

fn decode_vk_g1(bytes: *const [libsnark_g1_size]u8) Error!bn254.G1Affine {
    comptime assert(libsnark_g1_size == 65);
    const pt = bn254.G1Affine.from_libsnark_uncompressed(bytes) catch |err| switch (err) {
        error.IdentityPoint => return error.IdentityKeyPoint,
        else => return error.InvalidKeyPoint,
    };
    assert(pt.is_on_curve() and !pt.is_identity());
    return pt;
}

fn decode_vk_g2(bytes: *const [libsnark_g2_size]u8) Error!bn254.G2Affine {
    comptime assert(libsnark_g2_size == 129);
    const pt = bn254.G2Affine.from_libsnark_uncompressed(bytes) catch |err| switch (err) {
        error.IdentityPoint => return error.IdentityKeyPoint,
        else => return error.InvalidKeyPoint,
    };
    assert(pt.is_on_curve() and !pt.is_identity());
    return pt;
}

comptime {
    assert(proof_size == 7 * bn254.g1.zcash_compressed_size + bn254.g2.zcash_compressed_size);
    assert(sparse_header_offset == 5 * libsnark_g2_size + 3 * libsnark_g1_size);
    assert(ic_rest_offset == sparse_header_offset + expected_sparse_header.len);
    assert(sprout_vk_size == ic_rest_offset + sprout_input_count * libsnark_g1_size);
    assert(sprout_vk_bytes.len == sprout_vk_size);
}

// --- Tests ---

test "embedded Sprout BCTV14 verifying key passes pinned SHA-256 and curve/subgroup checks" {
    var pvk: PreparedVerifyingKey = undefined;
    try pvk.init_from_libsnark_vk(sprout_vk_bytes, &sprout_vk_sha256);
    try std.testing.expect(!pvk.alpha_a_g2.infinity);
    try std.testing.expect(!pvk.alpha_c_g2.infinity);
    try std.testing.expect(!pvk.gamma_g2.infinity);
    try std.testing.expect(!pvk.gamma_beta_g2.infinity);
    try std.testing.expect(!pvk.r_c_z_g2.infinity);
    try std.testing.expect(!pvk.neg_g2_gen.infinity);
    try std.testing.expect(!pvk.alpha_b_g1.eql(&pvk.gamma_beta_g1));
    try std.testing.expect(!pvk.ic[0].eql(&pvk.ic[1]));
}

test "BCTV14 VK loader rejects truncated, bad-digest, bad-header, bad-point, and identity keys" {
    var pvk: PreparedVerifyingKey = undefined;

    try std.testing.expectError(
        error.InvalidKeyLength,
        pvk.init_from_libsnark_vk(sprout_vk_bytes[0 .. sprout_vk_size - 1], null),
    );

    var bad_digest = sprout_vk_sha256;
    bad_digest[0] ^= 0x01;
    try std.testing.expectError(
        error.InvalidKeyDigest,
        pvk.init_from_libsnark_vk(sprout_vk_bytes, &bad_digest),
    );

    var bad_header = sprout_vk_bytes.*;
    bad_header[sparse_header_offset] = '8';
    try std.testing.expectError(
        error.InvalidKeyHeader,
        pvk.init_from_libsnark_vk(&bad_header, null),
    );

    var bad_point = sprout_vk_bytes.*;
    bad_point[1] ^= 0x01;
    try std.testing.expectError(
        error.InvalidKeyPoint,
        pvk.init_from_libsnark_vk(&bad_point, null),
    );

    var id_g2 = sprout_vk_bytes.*;
    id_g2[0] = '1';
    try std.testing.expectError(error.IdentityKeyPoint, pvk.init_from_libsnark_vk(&id_g2, null));

    var id_g1 = sprout_vk_bytes.*;
    id_g1[129] = '1';
    try std.testing.expectError(error.IdentityKeyPoint, pvk.init_from_libsnark_vk(&id_g1, null));
}

test "BCTV14 Proof.decode round-trips and rejects short, bad-flag, non-canonical, off-subgroup" {
    const valid: Proof = .{
        .a = bn254.G1Affine.generator,
        .a_prime = bn254.G1Affine.generator,
        .b = bn254.G2Affine.generator,
        .b_prime = bn254.G1Affine.generator,
        .c = bn254.G1Affine.generator,
        .c_prime = bn254.G1Affine.generator,
        .k = bn254.G1Affine.generator,
        .h = bn254.G1Affine.generator,
    };
    const raw = valid.encode();
    const dec = try Proof.decode(&raw);
    try std.testing.expect(dec.a.eql(&bn254.G1Affine.generator));
    try std.testing.expect(dec.b.eql(&bn254.G2Affine.generator));

    try std.testing.expectError(error.InvalidProofLength, Proof.decode(raw[0 .. proof_size - 1]));

    var bad_g1 = raw;
    bad_g1[0] = 0x04;
    try std.testing.expectError(error.InvalidProofEncoding, Proof.decode(&bad_g1));

    var bad_g2_big = raw;
    @memset(bad_g2_big[67..131], 0xff);
    try std.testing.expectError(error.InvalidProofEncoding, Proof.decode(&bad_g2_big));

    // Off-subgroup BN254 E2(Fq2) curve point in g_B slot MUST return InvalidProofSubgroup.
    var off_sub = raw;
    _ = try std.fmt.hexToBytes(
        off_sub[66..131],
        "0b0000000000000000000000000000000000000000000000000000000000000000" ++
            "60c89ce5c263405370a08b6d0302b0bb2f02d522d0e3951a7841182db0f9fa8f",
    );
    try std.testing.expectError(error.InvalidProofSubgroup, Proof.decode(&off_sub));
}
