//! Native Zig BLS12-381 pairing arithmetic and Groth16 verification primitives for Zcash.
//! Zero heap allocation, zero recursion, canonical Zcash encodings, fail-closed validation.
const std = @import("std");
const assert = std.debug.assert;

pub const fp = @import("fp.zig");
pub const fr = @import("fr.zig");
pub const fp2 = @import("fp2.zig");
pub const fp6 = @import("fp6.zig");
pub const fp12 = @import("fp12.zig");
pub const g1 = @import("g1.zig");
pub const g2 = @import("g2.zig");
pub const pairing_mod = @import("pairing.zig");
pub const weighted = @import("weighted.zig");

pub const Fp = fp.Fp;
pub const Fr = fr.Fr;
pub const Fp2 = fp2.Fp2;
pub const Fp6 = fp6.Fp6;
pub const Fp12 = fp12.Fp12;
pub const G1Affine = g1.G1Affine;
pub const G1Projective = g1.G1Projective;
pub const G2Affine = g2.G2Affine;
pub const G2Projective = g2.G2Projective;
pub const G2Prepared = pairing_mod.G2Prepared;
pub const LineCoeffs = pairing_mod.LineCoeffs;
pub const Gt = pairing_mod.Gt;
pub const MillerLoopResult = pairing_mod.MillerLoopResult;
pub const Pair = pairing_mod.Pair;
pub const PreparedPair = pairing_mod.PreparedPair;

pub const Error = fp.Error || fr.Error || g1.Error || g2.Error || error{
    InvalidInputCount,
};

pub const groth16_proof_size: u32 = g1.compressed_size + g2.compressed_size + g1.compressed_size;

pub const multi_scalar_mul = g1.multi_scalar_mul;
pub const miller_loop = pairing_mod.miller_loop;
pub const miller_loop_prepared = pairing_mod.miller_loop_prepared;
pub const multi_miller_loop = pairing_mod.multi_miller_loop;
pub const multi_miller_loop_prepared = pairing_mod.multi_miller_loop_prepared;
pub const pairing = pairing_mod.pairing;
pub const pairing_check = pairing_mod.pairing_check;
pub const pairing_check_prepared = pairing_mod.pairing_check_prepared;

/// Zcash Groth16 proof in compressed wire form: A (48B G1) || B (96B G2) || C (48B G1).
pub const Groth16Proof = struct {
    a: G1Affine,
    b: G2Affine,
    c: G1Affine,

    pub fn decode(bytes: []const u8) Error!Groth16Proof {
        comptime assert(groth16_proof_size == 192);
        if (bytes.len != groth16_proof_size) return error.InvalidLength;
        const a = try G1Affine.from_compressed(bytes[0..48]);
        const b = try G2Affine.from_compressed(bytes[48..144]);
        const c = try G1Affine.from_compressed(bytes[144..192]);
        assert(a.is_on_curve());
        assert(b.is_on_curve());
        assert(c.is_on_curve());
        return .{ .a = a, .b = b, .c = c };
    }

    pub fn encode(self: *const Groth16Proof) [groth16_proof_size]u8 {
        assert(self.a.is_valid_repr());
        assert(self.b.is_valid_repr());
        assert(self.c.is_valid_repr());
        var out: [groth16_proof_size]u8 = undefined;
        const a_bytes = self.a.to_compressed();
        const b_bytes = self.b.to_compressed();
        const c_bytes = self.c.to_compressed();
        @memcpy(out[0..48], &a_bytes);
        @memcpy(out[48..144], &b_bytes);
        @memcpy(out[144..192], &c_bytes);
        return out;
    }
};

/// Precomputed Groth16 verifying key with borrowed IC slice (zero heap allocation).
pub const PreparedVerifyingKey = struct {
    alpha_g1_beta_g2: Gt,
    neg_gamma_g2: G2Prepared,
    neg_delta_g2: G2Prepared,
    ic: []const G1Affine,

    /// Initialize in-place so the ~40 KiB prepared G2 tables are never copied on the stack.
    pub fn init(
        out: *PreparedVerifyingKey,
        alpha_g1: *const G1Affine,
        beta_g2: *const G2Affine,
        gamma_g2: *const G2Affine,
        delta_g2: *const G2Affine,
        ic: []const G1Affine,
    ) Error!void {
        if (ic.len == 0) return error.InvalidInputCount;
        try validate_g1(alpha_g1);
        try validate_g2(beta_g2);
        try validate_g2(gamma_g2);
        try validate_g2(delta_g2);
        for (ic) |*pt| try validate_g1(pt);

        out.alpha_g1_beta_g2 = pairing(alpha_g1, beta_g2);
        const neg_gamma = gamma_g2.neg();
        const neg_delta = delta_g2.neg();
        G2Prepared.init(&out.neg_gamma_g2, &neg_gamma);
        G2Prepared.init(&out.neg_delta_g2, &neg_delta);
        out.ic = ic;
        assert(out.alpha_g1_beta_g2.is_canonical());
        assert(out.ic.len >= 1);
    }

    /// Compute ic[0] + sum_{i=0}^{k-1} public_inputs[i] * ic[i + 1].
    pub fn accumulate_inputs(
        self: *const PreparedVerifyingKey,
        public_inputs: []const Fr,
    ) Error!G1Affine {
        assert(self.ic.len >= 1);
        if (public_inputs.len + 1 != self.ic.len) return error.InvalidInputCount;
        const linear = multi_scalar_mul(self.ic[1..], public_inputs);
        const acc = linear.add_mixed(&self.ic[0]).to_affine();
        assert(acc.is_valid_repr());
        assert(acc.is_on_curve());
        return acc;
    }

    /// Verify e(A, B) * e(acc, -gamma) * e(C, -delta) == e(alpha, beta).
    pub fn verify_proof(
        self: *const PreparedVerifyingKey,
        proof: *const Groth16Proof,
        public_inputs: []const Fr,
    ) Error!bool {
        assert(self.alpha_g1_beta_g2.is_canonical());
        assert(proof.a.is_valid_repr());
        assert(proof.b.is_valid_repr());
        assert(proof.c.is_valid_repr());
        const acc = try self.accumulate_inputs(public_inputs);
        var b_prep: G2Prepared = undefined;
        G2Prepared.init(&b_prep, &proof.b);
        const lhs = multi_miller_loop_prepared(&.{
            .{ .p = &proof.a, .q = &b_prep },
            .{ .p = &acc, .q = &self.neg_gamma_g2 },
            .{ .p = &proof.c, .q = &self.neg_delta_g2 },
        }).final_exponentiation();
        assert(lhs.is_canonical());
        return lhs.eql(&self.alpha_g1_beta_g2);
    }

    /// Decode a 192-byte compressed Groth16 proof and verify against public inputs.
    pub fn verify_proof_bytes(
        self: *const PreparedVerifyingKey,
        proof_bytes: []const u8,
        public_inputs: []const Fr,
    ) Error!bool {
        assert(self.ic.len >= 1);
        const proof = try Groth16Proof.decode(proof_bytes);
        assert(proof.a.is_on_curve());
        return self.verify_proof(&proof, public_inputs);
    }
};

fn validate_g1(point: *const G1Affine) Error!void {
    assert(point.is_valid_repr());
    if (!point.is_on_curve()) return error.NotOnCurve;
    if (!point.is_torsion_free()) return error.NotInSubgroup;
    assert(point.is_on_curve());
}

fn validate_g2(point: *const G2Affine) Error!void {
    assert(point.is_valid_repr());
    if (!point.is_on_curve()) return error.NotOnCurve;
    if (!point.is_torsion_free()) return error.NotInSubgroup;
    assert(point.is_on_curve());
}

comptime {
    assert(groth16_proof_size == 192);
    assert(fp.byte_size == 48);
    assert(fr.byte_size == 32);
    assert(g1.compressed_size == 48);
    assert(g2.compressed_size == 96);
}

// --- Tests ---

test {
    // Pull in every submodule's test suite when testing src/crypto/bls12/root.zig.
    _ = fp;
    _ = fr;
    _ = fp2;
    _ = fp6;
    _ = fp12;
    _ = g1;
    _ = weighted;
    _ = g2;
    _ = pairing_mod;
}

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 62) - 1;
    return Fr.from_raw_unchecked(raw);
}

test "Groth16 end-to-end verification with compressed proof bytes and public inputs" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_3136);
    const rng = prng.random();

    const alpha = random_fr(rng);
    const beta = random_fr(rng);
    const gamma = random_fr(rng);
    const delta = random_fr(rng);
    const ic0_s = random_fr(rng);
    const ic1_s = random_fr(rng);
    const ic2_s = random_fr(rng);
    const x1 = random_fr(rng);
    const x2 = random_fr(rng);

    const l_scalar = ic0_s.add(&ic1_s.mul(&x1)).add(&ic2_s.mul(&x2));
    const a_s = random_fr(rng);
    const b_s = random_fr(rng);
    const c_s = a_s.mul(&b_s)
        .sub(&alpha.mul(&beta))
        .sub(&l_scalar.mul(&gamma))
        .mul(&delta.invert().?);

    const alpha_g1 = G1Projective.generator.mul_scalar(&alpha).to_affine();
    const beta_g2 = G2Projective.generator.mul_scalar(&beta).to_affine();
    const gamma_g2 = G2Projective.generator.mul_scalar(&gamma).to_affine();
    const delta_g2 = G2Projective.generator.mul_scalar(&delta).to_affine();
    const ic = [_]G1Affine{
        G1Projective.generator.mul_scalar(&ic0_s).to_affine(),
        G1Projective.generator.mul_scalar(&ic1_s).to_affine(),
        G1Projective.generator.mul_scalar(&ic2_s).to_affine(),
    };

    var pvk: PreparedVerifyingKey = undefined;
    try PreparedVerifyingKey.init(&pvk, &alpha_g1, &beta_g2, &gamma_g2, &delta_g2, &ic);

    const proof: Groth16Proof = .{
        .a = G1Projective.generator.mul_scalar(&a_s).to_affine(),
        .b = G2Projective.generator.mul_scalar(&b_s).to_affine(),
        .c = G1Projective.generator.mul_scalar(&c_s).to_affine(),
    };
    const proof_bytes = proof.encode();
    const inputs = [_]Fr{ x1, x2 };
    try std.testing.expect(try pvk.verify_proof_bytes(&proof_bytes, &inputs));

    // Wrong public input fails closed, wrong input count returns explicit error.
    const wrong_inputs = [_]Fr{ x1.add(&Fr.one), x2 };
    try std.testing.expect(!(try pvk.verify_proof_bytes(&proof_bytes, &wrong_inputs)));
    try std.testing.expectError(
        error.InvalidInputCount,
        pvk.verify_proof_bytes(&proof_bytes, inputs[0..1]),
    );

    // Identity proof rejected by pairing equation without crashing.
    const id_proof: Groth16Proof = .{
        .a = G1Affine.identity,
        .b = G2Affine.identity,
        .c = G1Affine.identity,
    };
    const id_bytes = id_proof.encode();
    try std.testing.expect(!(try pvk.verify_proof_bytes(&id_bytes, &inputs)));
}

test "Groth16 proof decoding rejects truncated and off-subgroup points" {
    const valid: Groth16Proof = .{
        .a = G1Affine.generator,
        .b = G2Affine.generator,
        .c = G1Affine.generator,
    };
    const raw = valid.encode();
    try std.testing.expect((try Groth16Proof.decode(&raw)).a.eql(&G1Affine.generator));
    try std.testing.expectError(error.InvalidLength, Groth16Proof.decode(raw[0..191]));

    var bad_a = raw;
    @memset(bad_a[0..48], 0);
    bad_a[0] = 0x80; // (0, 2) 3-torsion point on E1, not in G1.
    try std.testing.expectError(error.NotInSubgroup, Groth16Proof.decode(&bad_a));

    var bad_b = raw;
    @memset(bad_b[48..144], 0);
    bad_b[48] = 0x80;
    bad_b[95] = 2;
    bad_b[143] = 1; // x = 1 + 2u on E2, not in G2.
    try std.testing.expectError(error.NotInSubgroup, Groth16Proof.decode(&bad_b));

    var bad_c = raw;
    @memset(bad_c[144..192], 0);
    bad_c[144] = 0x80;
    bad_c[191] = 4; // x = 4 on E1, not in G1.
    try std.testing.expectError(error.NotInSubgroup, Groth16Proof.decode(&bad_c));
}

test "PreparedVerifyingKey rejects empty IC and off-subgroup VK points" {
    var pvk: PreparedVerifyingKey = undefined;
    try std.testing.expectError(
        error.InvalidInputCount,
        PreparedVerifyingKey.init(
            &pvk,
            &G1Affine.generator,
            &G2Affine.generator,
            &G2Affine.generator,
            &G2Affine.generator,
            &.{},
        ),
    );

    // Off-subgroup G1 point in VK rejected.
    const x4 = Fp.from_u64(4);
    const y4 = x4.square().mul(&x4).add(&Fp.four).sqrt().?;
    const off_g1: G1Affine = .{ .x = x4, .y = y4, .infinity = false };
    const ic = [_]G1Affine{G1Affine.generator};
    try std.testing.expectError(
        error.NotInSubgroup,
        PreparedVerifyingKey.init(
            &pvk,
            &off_g1,
            &G2Affine.generator,
            &G2Affine.generator,
            &G2Affine.generator,
            &ic,
        ),
    );
}
