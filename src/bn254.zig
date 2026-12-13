//! Native Zig BN254 (alt_bn128) pairing arithmetic for historical Zcash BCTV14 verification.
//! Zero heap allocation, zero recursion, canonical Zcash & libsnark encodings, fail-closed checks.
const std = @import("std");
const assert = std.debug.assert;

pub const fp = @import("bn254/fp.zig");
pub const fr = @import("bn254/fr.zig");
pub const fp2 = @import("bn254/fp2.zig");
pub const fp6 = @import("bn254/fp6.zig");
pub const fp12 = @import("bn254/fp12.zig");
pub const g1 = @import("bn254/g1.zig");
pub const g2 = @import("bn254/g2.zig");
pub const pairing_mod = @import("bn254/pairing.zig");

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

pub const Error = fp.Error || fr.Error || g1.Error || g2.Error;

pub const multi_scalar_mul = g1.multi_scalar_mul;
pub const miller_loop = pairing_mod.miller_loop;
pub const miller_loop_prepared = pairing_mod.miller_loop_prepared;
pub const multi_miller_loop = pairing_mod.multi_miller_loop;
pub const multi_miller_loop_prepared = pairing_mod.multi_miller_loop_prepared;
pub const pairing = pairing_mod.pairing;
pub const pairing_check = pairing_mod.pairing_check;
pub const pairing_check_prepared = pairing_mod.pairing_check_prepared;

comptime {
    assert(fp.byte_size == 32);
    assert(fr.byte_size == 32);
    assert(fr.capacity_bits == 253);
    assert(g1.zcash_compressed_size == 33);
    assert(g2.zcash_compressed_size == 65);
    assert(g1.libsnark_uncompressed_size == 65);
    assert(g2.libsnark_uncompressed_size == 129);
    assert(pairing_mod.line_coeff_count == 102);
}

// --- Tests ---

test {
    // Pull in every submodule's test suite when testing src/bn254.zig.
    _ = fp;
    _ = fr;
    _ = fp2;
    _ = fp6;
    _ = fp12;
    _ = g1;
    _ = g2;
    _ = pairing_mod;
}

test "BN254 facade prepared multi-pairing check matches direct pairing" {
    const s3 = Fr.from_u64(3);
    const s5 = Fr.from_u64(5);
    const s15 = Fr.from_u64(15);
    const p3 = G1Projective.generator.mul_scalar(&s3).to_affine();
    const q5 = G2Projective.generator.mul_scalar(&s5).to_affine();
    const p15_neg = G1Projective.generator.mul_scalar(&s15).to_affine().neg();

    var prep_q5: G2Prepared = undefined;
    var prep_g2: G2Prepared = undefined;
    G2Prepared.init(&prep_q5, &q5);
    G2Prepared.init(&prep_g2, &G2Affine.generator);

    try std.testing.expect(pairing_check_prepared(&.{
        .{ .p = &p3, .q = &prep_q5 },
        .{ .p = &p15_neg, .q = &prep_g2 },
    }));
    try std.testing.expect(!pairing_check_prepared(&.{
        .{ .p = &p3, .q = &prep_q5 },
        .{ .p = &p15_neg.neg(), .q = &prep_g2 },
    }));
}
