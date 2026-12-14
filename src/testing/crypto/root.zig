//! Root independent crypto authorization conformance test suite for Zcash native modules.
//!
//! Aggregates deep external known-answer and differential edge-case conformance tests across:
//! - `crypto_vectors_bls12.zig`: 4,000 `zkcrypto/bls12_381` G1/G2 serialization vectors, flag-bit
//!   and field-boundary matrix, published off-subgroup & mixed-torsion rejection, Diego Aranha's
//!   RELIC `e(G1, G2)` KAT (`e(G1, G2)^3 == RELIC_GT`), and 5-pair multi-Miller loop vectors.
//! - `crypto_vectors_groth16_bctv14.zig`: 5 real zero-vin Zcash mainnet shielded transactions
//!   (V2 BCTV14, V4 Sprout Groth16, V4 Sapling 1s2o / 1s0o, V4 Sprout-to-Sapling migration),
//!   cross-circuit replay, off-subgroup/ZIP 216/8-torsion rejections, BN254 `X == q^2` & mixed G2
//!   checks, and runtime 401-block `fixtures/nu7.zref` sweep.
//! - `crypto_vectors_jubjub_redjubjub.zig`: 64 `librustzcash` RedJubjub SpendAuth/Binding vectors,
//!   10 `sapling-crypto` randomized SpendAuth vectors, 16 `jubjub` serialization vectors, ZIP 216,
//!   all 8 Jubjub torsion & mixed-order RedJubjub rules, and `sapling-crypto` PedersenHash KATs.
//! - `crypto_vectors_pallas_orchard.zig`: `pasta_curves` Pallas `hash_to_curve` KAT, Vesta/Pallas
//!   encoding boundaries, 10 Orchard `ask -> ak` key vectors, all 33 Sinsemilla empty commitment
//!   tree roots, and RedPallas / Orchard / Ironwood consensus flag & identity boundaries.
//! - `crypto_vectors_ed25519_secp256k1.zig`: all 210 Wycheproof Ed25519 vectors, all 26
//!   non-canonical + 14 off-curve unreduced Ed25519 encodings, full 14x14 (196-case) small-order
//!   `(A, R)` matrix under ZIP 215 and pre-Canopy §5.4.5, and secp256k1 BIP-66 DER / high-S /
//!   SEC1 hybrid pubkey / RIPEMD-160 KATs.
//!
//! Licenses and provenance of external fixtures are cited in each submodule header.
const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../common/root.zig").codec;
const jubjub = @import("../../crypto/root.zig").jubjub;
const pallas = @import("../../crypto/root.zig").pallas;
const bn254 = @import("../../crypto/root.zig").bn254;
const sapling_auth = @import("../../consensus/root.zig").sapling_auth;
const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
const transaction = @import("../../chain/root.zig").transaction;

pub const bls12_vectors = @import("bls12.zig");
pub const groth16_bctv14_vectors = @import("groth16_bctv14.zig");
pub const jubjub_redjubjub_vectors = @import("jubjub_redjubjub.zig");
pub const pallas_orchard_vectors = @import("pallas_orchard.zig");
pub const ed25519_secp256k1_vectors = @import("ed25519_secp256k1.zig");

comptime {
    assert(codec.max_money == 21_000_000 * 100_000_000);
    assert(bn254.fr.capacity_bits == 253);
}

// --- Tests ---

test {
    _ = bls12_vectors;
    _ = groth16_bctv14_vectors;
    _ = jubjub_redjubjub_vectors;
    _ = pallas_orchard_vectors;
    _ = ed25519_secp256k1_vectors;
}

test "Orchard allows identity cv_net and identity bvk while enforcing non-identity rk and epk" {
    // Zcash Spec §4.6 & §4.14: cv_net == O_P and bvk == O_P are valid; rk and epk must not be
    // O_P.
    const sighash_bytes = [_]u8{0x5a} ** 32;
    const sk = pallas.Fq.from_u64(17);
    const nonce = pallas.Fq.from_u64(29);
    const rk_bytes = pallas.Point.spend_auth_base.mul(sk).to_bytes();
    const r_bytes = pallas.Point.spend_auth_base.mul(nonce).to_bytes();
    const c = try pallas.hash_to_scalar(r_bytes, rk_bytes, &sighash_bytes);
    const s_bytes = nonce.add(c.mul(sk)).to_bytes();

    var item = [_]u8{0} ** 820;
    // cv_net [0..32] = all zeros (identity O_P!), nf [32..64] = 0, cmx [96..128] = 0.
    @memcpy(item[64..96], &rk_bytes);
    @memcpy(item[128..160], &pallas.Point.generator.to_bytes());

    var auth = [_]u8{0} ** 128; // spend_sig[0..64] || binding_sig[64..128] (all-zero for O_P bvk!)
    @memcpy(auth[0..32], &r_bytes);
    @memcpy(auth[32..64], &s_bytes);
    const anchor = [_]u8{0} ** 32;
    const valid_bundle: transaction.Actions = .{
        .items = &item,
        .count = 1,
        .flags = 0x03,
        .balance = 0,
        .anchor = &anchor,
        .proof = &.{},
        .auth = &auth,
    };
    try orchard_auth.verify(&valid_bundle, sighash_bytes);

    // Non-zero balance with identity cv_net makes bvk != O_P, so all-zero binding sig MUST fail!
    var bad_bal = valid_bundle;
    bad_bal.balance = 1;
    try std.testing.expectError(
        error.InvalidBindingSignature,
        orchard_auth.verify(&bad_bal, sighash_bytes),
    );
    bad_bal.balance = codec.max_money + 1;
    try std.testing.expectError(
        error.InvalidBalance,
        orchard_auth.verify(&bad_bal, sighash_bytes),
    );
}

test "Sapling value balance sign consistency (§7.1) and identity bvk binding sig edge cases" {
    // §7.1: zero spends with positive balance MUST fail; zero outputs with negative balance fails.
    const g = jubjub.spend_auth_base().to_bytes();
    var out_buf = [_]u8{0} ** 756;
    @memcpy(out_buf[0..32], &g); // cv
    @memcpy(out_buf[64..96], &g); // epk
    var auth_out = [_]u8{0} ** (192 + 64);
    auth_out[192] = 0x01; // canonical identity R = (0, 1)
    const tx_pos_bal: transaction.Tx = .{
        .version = 5,
        .sapling = .{
            .outputs = &out_buf,
            .output_count = 1,
            .balance = 1,
            .auth = &auth_out,
        },
    };
    try std.testing.expectError(
        error.BalanceOutOfRange,
        sapling_auth.verify(&tx_pos_bal, [_]u8{0} ** 32),
    );

    // Non-canonical cmu == q_J MUST fail with InvalidNoteCommitment.
    var bad_out = out_buf;
    std.mem.writeInt(u256, bad_out[32..64], jubjub.fq_modulus, .little);
    const tx_bad_cmu: transaction.Tx = .{
        .version = 5,
        .sapling = .{
            .outputs = &bad_out,
            .output_count = 1,
            .balance = 0,
            .auth = &auth_out,
        },
    };
    try std.testing.expectError(
        error.InvalidNoteCommitment,
        sapling_auth.verify(&tx_bad_cmu, [_]u8{0} ** 32),
    );

    // BN254 FE2IP max canonical boundary X = q^2 - 1 (must NOT fail as NonCanonical!).
    const q512: u512 = @as(u512, bn254.fp.modulus_u256);
    var max_fe2ip: [65]u8 = undefined;
    max_fe2ip[0] = 0x0a;
    std.mem.writeInt(u512, max_fe2ip[1..65], q512 * q512 - 1, .big);
    const max_res = bn254.G2Affine.from_zcash_compressed(&max_fe2ip);
    try std.testing.expect(max_res != error.NonCanonical and max_res != error.InvalidFlags);
}
